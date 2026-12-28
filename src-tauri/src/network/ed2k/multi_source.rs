use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::Context;
use digest::Digest;
use flate2::read::ZlibDecoder;
use futures::stream::{FuturesUnordered, StreamExt};
use futures::FutureExt;
use md4::Md4;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

use crate::bandwidth::limiter::BandwidthLimiter;
use crate::sharing::manager::TransferControl;
use crate::types::Ed2kDownloadLimits;

use super::chunk_selection::ChunkSelector;
use super::comments::CommentManager;
use super::credits::CreditManager;
use super::peer_sessions;
use super::part_tracker::PartTracker;
use super::sources::SourceManager;
use super::tcp_obfuscation::{self, Rc4Reader, Rc4Writer};
use super::transfer::CompressedPartAccumulator;
use super::transfer::{
    desynced_io_error, expire_outstanding_ranges, is_filtered_source_ip, is_packet_stream_desynced,
    packet_stream_desynced_error, push_outstanding_batch, refresh_outstanding_range,
    take_completed_outstanding_range, touch_pipelined_behind, DownloadEvent, OutstandingRange,
    PacketStreamDesynced,
};

mod feed_worker;
mod web_worker;

/// Shared registry of active download trackers so the shutdown path can
/// persist `.part.met` files even when download tasks are aborted.
pub type SharedTrackerRegistry = Arc<parking_lot::Mutex<HashMap<String, Arc<RwLock<PartTracker>>>>>;

/// Drop this worker's registry row only if it still owns the slot.
/// StartDownload can insert a replacement Arc under the same transfer id
/// while a timed-out predecessor is still unwinding; a bare `remove(id)`
/// would delete the live worker's tracker.
/// RAII guard that removes this worker's `PartTracker` from
/// `SharedTrackerRegistry` on every exit path — normal return, `?`/`bail!`,
/// or `JoinHandle::abort()` on Stop/Pause — without touching a newer worker's
/// replacement tracker.
struct TrackerRegistryGuard {
    registry: SharedTrackerRegistry,
    transfer_id: String,
    tracker: Arc<RwLock<PartTracker>>,
}

impl Drop for TrackerRegistryGuard {
    fn drop(&mut self) {
        unregister_own_tracker(&self.registry, &self.transfer_id, &self.tracker);
    }
}

fn unregister_own_tracker(
    registry: &SharedTrackerRegistry,
    transfer_id: &str,
    tracker: &Arc<RwLock<PartTracker>>,
) {
    let mut reg = registry.lock();
    if reg
        .get(transfer_id)
        .is_some_and(|registered| Arc::ptr_eq(registered, tracker))
    {
        reg.remove(transfer_id);
    }
}

/// Shared per-peer "known missing parts" hints. Populated by source
/// workers when a peer accepts our upload request and then drops the
/// TCP connection with zero bytes transferred — a strong signal that
/// the peer doesn't actually hold the byte range we asked for,
/// regardless of what its `OP_FILESTATUS` claimed. Consulted by the
/// retry coordinator and the post-handshake filter so we stop
/// re-assigning the same part to a peer that has just demonstrated it
/// can't serve it.
///
/// Key: `(peer_ip_string, peer_port)`.
/// Value: a `Vec<bool>` of length `part_count`; `vec[i] == true` means
/// the peer is confirmed not to hold part `i`. Entries are only ever
/// added to — we never upgrade a `false` back to "might have it"
/// within a transfer because the failure was already observed.
pub(crate) type SharedPeerMissingParts = Arc<std::sync::Mutex<HashMap<(String, u16), Vec<bool>>>>;

/// Ceiling on peers tracked in [`SharedPeerMissingParts`]. Generous enough that
/// an ordinary swarm never reaches it, and small enough that a long-running
/// download cannot accumulate a per-peer vector for every peer it ever met.
const MAX_PEERS_MISSING_PARTS: usize = 4096;

/// Ceiling on remembered discovered sources for one transfer. Far above the
/// number a transfer can usefully dial, and low enough that the per-round clone
/// of the list stays cheap. See [`remember_injected_source`].
const MAX_INJECTED_SOURCES: usize = 2048;

/// Test whether `peers_missing_parts` is known to say peer `(ip, port)`
/// does NOT have part `part_idx`. Returns `false` for unknown peers
/// (no entry) and for parts inside a peer's recorded vector that are
/// still `false` (i.e. we haven't observed a failure on that part yet).
pub(crate) fn peer_confirmed_missing_part(
    map: &SharedPeerMissingParts,
    peer_ip: &str,
    peer_port: u16,
    part_idx: usize,
) -> bool {
    if let Ok(guard) = map.lock() {
        if let Some(v) = guard.get(&(peer_ip.to_string(), peer_port)) {
            return v.get(part_idx).copied().unwrap_or(false);
        }
    }
    false
}

pub(super) fn corrupt_part_indices_on_disk(
    path: &std::path::Path,
    file_size: u64,
    expected_part_hashes: &[[u8; 16]],
) -> anyhow::Result<Vec<usize>> {
    let part_count = file_size.div_ceil(super::hash::PARTSIZE) as usize;
    if part_count == 0 {
        return Ok(Vec::new());
    }
    if expected_part_hashes.len() < part_count {
        return Ok((0..part_count).collect());
    }

    let mut file = std::fs::File::open(path)?;
    let actual_len = file.metadata()?.len();
    if actual_len != file_size {
        return Ok((0..part_count).collect());
    }

    let mut buf = vec![0u8; 1024 * 1024];
    let mut corrupt = Vec::new();
    let mut remaining_file = file_size;

    for (part_idx, expected_hash) in expected_part_hashes.iter().take(part_count).enumerate() {
        let part_len = remaining_file.min(super::hash::PARTSIZE);
        let mut part_remaining = part_len;
        let mut hasher = Md4::new();

        while part_remaining > 0 {
            use std::io::Read;
            let to_read = (part_remaining as usize).min(buf.len());
            let read = file.read(&mut buf[..to_read])?;
            if read == 0 {
                corrupt.extend(part_idx..part_count);
                return Ok(corrupt);
            }
            hasher.update(&buf[..read]);
            part_remaining -= read as u64;
        }

        let actual_hash: [u8; 16] = hasher.finalize().into();
        if &actual_hash != expected_hash {
            corrupt.push(part_idx);
        }
        remaining_file = remaining_file.saturating_sub(part_len);
    }

    Ok(corrupt)
}

/// Parts of a `.part` that cannot be read back, or that read back wrong.
///
/// Unlike [`corrupt_part_indices_on_disk`], a read error costs only the part
/// it falls in rather than the whole diagnosis: re-downloading that part
/// rewrites its sectors, which is what lets a drive remap a bad one. Parts are
/// only compared when a full hashset is known. `Err` only when the file cannot
/// be opened or sized at all.
pub(super) fn unreadable_or_corrupt_parts_on_disk(
    path: &std::path::Path,
    file_size: u64,
    expected_part_hashes: &[[u8; 16]],
) -> anyhow::Result<Vec<usize>> {
    use std::io::{Read, Seek, SeekFrom};
    let part_count = file_size.div_ceil(super::hash::PARTSIZE) as usize;
    let mut file = std::fs::File::open(path)?;
    if file.metadata()?.len() != file_size {
        return Ok((0..part_count).collect());
    }
    let hashes = (expected_part_hashes.len() >= part_count).then_some(expected_part_hashes);
    let mut buf = vec![0u8; 1024 * 1024];
    let mut bad = Vec::new();
    for part_idx in 0..part_count {
        let start = part_idx as u64 * super::hash::PARTSIZE;
        let mut remaining = (file_size - start).min(super::hash::PARTSIZE);
        let mut hasher = Md4::new();
        let mut readable = file.seek(SeekFrom::Start(start)).is_ok();
        while readable && remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            match file.read(&mut buf[..want]) {
                Ok(0) => readable = false,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    remaining -= n as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => readable = false,
            }
        }
        let wrong = readable
            && hashes.is_some_and(|h| <[u8; 16]>::from(hasher.finalize()) != h[part_idx]);
        if !readable || wrong {
            bad.push(part_idx);
        }
    }
    Ok(bad)
}

/// Inconclusive final verifications in a row before the `.part` is re-read
/// part by part, tolerating read errors, instead of verified again.
pub(super) const FINAL_VERIFY_INCONCLUSIVE_LIMIT: u32 = 3;
/// Wait before re-verifying after the first inconclusive attempt; doubles for
/// each further one below [`FINAL_VERIFY_INCONCLUSIVE_LIMIT`].
pub(super) const FINAL_VERIFY_RETRY_BASE_SECS: u64 = 30;

/// Consecutive inconclusive final verifications per transfer id. Kept here
/// rather than on the worker because each attempt ends the worker and
/// re-queues the download.
fn final_verify_inconclusive_runs() -> &'static std::sync::Mutex<HashMap<String, u32>> {
    static RUNS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, u32>>> =
        std::sync::OnceLock::new();
    RUNS.get_or_init(Default::default)
}

pub(super) fn prior_inconclusive_final_verifies(transfer_id: &str) -> u32 {
    final_verify_inconclusive_runs()
        .lock()
        .map(|runs| runs.get(transfer_id).copied().unwrap_or(0))
        .unwrap_or(0)
}

fn note_inconclusive_final_verify(transfer_id: &str) -> u32 {
    let Ok(mut runs) = final_verify_inconclusive_runs().lock() else {
        return FINAL_VERIFY_INCONCLUSIVE_LIMIT;
    };
    let n = runs.entry(transfer_id.to_string()).or_insert(0);
    *n = n.saturating_add(1);
    *n
}

pub(crate) fn clear_inconclusive_final_verifies(transfer_id: &str) {
    if let Ok(mut runs) = final_verify_inconclusive_runs().lock() {
        runs.remove(transfer_id);
    }
}

/// How long to wait before a final verification that follows `prior`
/// inconclusive ones. None before the first, and none once the part-by-part
/// fallback has run: that re-opened parts, so this attempt follows a download.
pub(super) fn final_verify_retry_delay(prior: u32) -> std::time::Duration {
    if prior == 0 || prior >= FINAL_VERIFY_INCONCLUSIVE_LIMIT {
        return std::time::Duration::ZERO;
    }
    std::time::Duration::from_secs(FINAL_VERIFY_RETRY_BASE_SECS << (prior - 1))
}

/// Whether a finished file's digests show its Ember pin `ember_expected` to be
/// wrong: the file is the one its ed2k hash and, when pinned, its AICH root
/// name, and its BLAKE3 is not the pin.
///
/// Only once the ed2k hash matched: if both are wrong the bytes are, and that
/// is the ed2k mismatch path's to repair. Read as a bad pin, a corrupt block
/// failed the download for good and dropped a pin nothing had shown to be
/// wrong. Only once the AICH pin matched too, so a mismatch reported this way
/// says every other check passed, which is what lets the event loop drop a
/// remote pin and finish on the others; an AICH miss is reported as that.
pub(super) fn ember_pin_refuted(
    digests: &super::hash::FileDigests,
    expected_ed2k: &str,
    expected_aich: Option<[u8; 20]>,
    ember_expected: [u8; 32],
) -> bool {
    digests.ed2k == expected_ed2k
        && expected_aich.is_none_or(|aich| digests.aich == Some(aich))
        && digests.ember.is_some_and(|got| got != ember_expected)
}

/// What a failed final whole-file check does to the gap list.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum FinalVerifyRecovery {
    /// These parts are wrong on disk; re-open them for download.
    Reopen(Vec<usize>),
    /// Nothing shows the bytes are wrong. Keep every part and verify again
    /// on the next attempt.
    Reverify,
    /// Even a part-by-part re-read cannot find what to re-download. Retrying
    /// cannot help; the user has to look at the drive.
    Unreadable,
}

/// Recovery once the part-by-part fallback has run: re-open what it found,
/// or give up if it found nothing (or could not open the file).
pub(super) fn tolerant_final_verify_recovery(diagnosis: Option<Vec<usize>>) -> FinalVerifyRecovery {
    match diagnosis {
        Some(parts) if !parts.is_empty() => FinalVerifyRecovery::Reopen(parts),
        _ => FinalVerifyRecovery::Unreadable,
    }
}

/// Count `recovery` against this transfer's run of inconclusive verifications
/// and escalate once the run reaches [`FINAL_VERIFY_INCONCLUSIVE_LIMIT`].
///
/// A digest that was actually computed ends the run. The count survives the
/// fallback's own re-open, so a part that still cannot be read after being
/// downloaded again goes straight back to the fallback, and a `.part` that
/// reads fine part by part but never as a whole ends as `Unreadable` rather
/// than cycling.
pub(super) async fn settle_final_verify_recovery(
    transfer_id: &str,
    recovery: FinalVerifyRecovery,
    part_path: PathBuf,
    file_size: u64,
    expected_part_hashes: Vec<[u8; 16]>,
) -> FinalVerifyRecovery {
    if recovery != FinalVerifyRecovery::Reverify {
        clear_inconclusive_final_verifies(transfer_id);
        return recovery;
    }
    if note_inconclusive_final_verify(transfer_id) < FINAL_VERIFY_INCONCLUSIVE_LIMIT {
        return FinalVerifyRecovery::Reverify;
    }
    let diagnosis = tokio::task::spawn_blocking(move || {
        unreadable_or_corrupt_parts_on_disk(&part_path, file_size, &expected_part_hashes)
    })
    .await
    .ok()
    .and_then(Result::ok);
    let settled = tolerant_final_verify_recovery(diagnosis);
    if settled == FinalVerifyRecovery::Unreadable {
        clear_inconclusive_final_verifies(transfer_id);
    }
    settled
}

/// Decide the recovery after the whole-file ed2k digest mismatched.
///
/// `diagnosis` is [`corrupt_part_indices_on_disk`]'s answer, `None` when that
/// re-read failed. An empty diagnosis only re-opens everything when the
/// hashset it was checked against does not reproduce the file hash: when it
/// does, parts that all match imply a file that matches, so the mismatch came
/// from the read, not the data.
pub(super) fn final_verify_recovery(
    diagnosis: Option<Vec<usize>>,
    hashset_reproduces_file_hash: bool,
    part_count: usize,
) -> FinalVerifyRecovery {
    match diagnosis {
        None => FinalVerifyRecovery::Reverify,
        Some(parts) if !parts.is_empty() => FinalVerifyRecovery::Reopen(parts),
        Some(_) if hashset_reproduces_file_hash => FinalVerifyRecovery::Reverify,
        Some(_) => FinalVerifyRecovery::Reopen((0..part_count).collect()),
    }
}

/// Re-read the `.part` part by part after a whole-file digest mismatch and
/// decide what to re-open. See [`final_verify_recovery`].
pub(super) async fn diagnose_final_hash_mismatch(
    part_path: PathBuf,
    file_hash: [u8; 16],
    file_size: u64,
    expected_part_hashes: Vec<[u8; 16]>,
) -> FinalVerifyRecovery {
    let part_count = file_size.div_ceil(super::hash::PARTSIZE) as usize;
    let hashset_ok =
        super::transfer::verify_hashset(&file_hash, &expected_part_hashes, file_size);
    let diagnosis = tokio::task::spawn_blocking(move || {
        corrupt_part_indices_on_disk(&part_path, file_size, &expected_part_hashes)
    })
    .await
    .ok()
    .and_then(Result::ok);
    final_verify_recovery(diagnosis, hashset_ok, part_count)
}

/// Record that peer `(ip, port)` dropped the TCP connection immediately
/// after accepting our upload request, with zero bytes of part data
/// received. Marks `part_idx` (and optionally a list of any other
/// parts that were queued behind it on the same session) as confirmed
/// missing for that peer. Creates the peer's vector lazily sized to
/// `part_count`.
pub(crate) fn record_peer_missing_parts(
    map: &SharedPeerMissingParts,
    peer_ip: &str,
    peer_port: u16,
    part_count: usize,
    primary_part_idx: usize,
    also_suspect: &[usize],
) {
    if let Ok(mut guard) = map.lock() {
        // Bounded, because an entry is created whenever a peer grants a slot
        // and then FINs with zero part bytes — ordinary behaviour for
        // overloaded and anti-leecher-modded clients — and source exchange and
        // KAD keep feeding fresh peers for the life of the download. Nothing
        // removed one, and each costs `part_count` bytes: roughly 10 KB per
        // peer for a 100 GB file, so a multi-day transfer that met a few
        // thousand such peers held tens to hundreds of MB for a map that only
        // exists to skip re-assigning parts.
        //
        // Evicting an arbitrary entry is safe in a way pruning most caches is
        // not: forgetting a peer's missing-part set only means it becomes a
        // candidate for that part again, which is the same answer as never
        // having met it. Erring towards re-asking beats erring towards an
        // unbounded map.
        if guard.len() >= MAX_PEERS_MISSING_PARTS
            && !guard.contains_key(&(peer_ip.to_string(), peer_port))
        {
            if let Some(victim) = guard.keys().next().cloned() {
                guard.remove(&victim);
            }
        }
        let entry = guard
            .entry((peer_ip.to_string(), peer_port))
            .or_insert_with(|| vec![false; part_count]);
        if entry.len() < part_count {
            entry.resize(part_count, false);
        }
        if primary_part_idx < entry.len() {
            entry[primary_part_idx] = true;
        }
        for &p in also_suspect {
            if p < entry.len() {
                entry[p] = true;
            }
        }
    }
}

/// Maximum accepted on-wire ed2k packet length for a download connection.
/// The largest legitimate single packet is a file's hashset (16 bytes/part:
/// ~1.7 MiB even for a 1 TB file) or one ~180 KiB block, so 2 MiB is a wide
/// safety margin while keeping a malicious/buggy source from making us buffer
/// up to 10 MiB per connection (the prior cap) — multiplied across multi-source
/// slots that was a real memory-pressure vector. Mirrors the upload server's
/// own packet-length hardening.
const MAX_WIRE_PACKET_LEN: usize = 2 * 1024 * 1024;

/// Maximum peer-supplied OP_FILEDESC comment length we read/allocate. eMule
/// file comments are short; the declared length is an attacker-controlled u32,
/// so clamp before slicing/allocating to avoid a cheap per-packet
/// memory-pressure vector (matches `transfer.rs`).
const MAX_PEER_COMMENT_LEN: usize = 8 * 1024;

/// eMule-style adaptive pipelining: keeps 1-3 request packets outstanding.
/// Module-level so the cross-part pipelining helpers below the per-source
/// download function can refer to it without re-declaring.
const MAX_BLOCKS_PER_REQUEST: usize = 3;

async fn write_part_request_batch<W>(
    writer: &mut W,
    file_hash: &[u8; 16],
    batch: &[(u64, u64)],
    needs_i64: bool,
) -> std::io::Result<()>
where
    W: AsyncWriteExt + Unpin + ?Sized,
{
    use super::messages::{OP_EDONKEYHEADER, OP_EMULEPROT, OP_REQUESTPARTS, OP_REQUESTPARTS_I64};
    let (req_payload, req_proto, req_op) = if needs_i64 {
        (
            super::messages::build_request_parts_i64(file_hash, batch),
            OP_EMULEPROT,
            OP_REQUESTPARTS_I64,
        )
    } else {
        (
            super::messages::build_request_parts(file_hash, batch),
            OP_EDONKEYHEADER,
            OP_REQUESTPARTS,
        )
    };
    write_packet_async_ms(writer, req_proto, req_op, &req_payload).await
}

/// Drop blocks from an already-cut batch that are no longer missing.
///
/// `batches` is cut once, on part entry, and then streamed out across the whole
/// part. Another worker on the same part — the deliberate endgame pile-on that
/// `in_progress_claims` documents — can fill any of those ranges in the
/// meantime, and nothing re-checked them before the request went out: the peer
/// sent the data and the write path dropped it against the gap list. That is a
/// duplicate download paid for at both ends, and on a file smaller than one
/// part, where every source is necessarily on the same part, it roughly doubled
/// the bytes off the wire.
///
/// eMule cannot reach this state. It tops its pending list up one block at a
/// time straight from the live gap list
/// (`CPartFile::GetNextEmptyBlockInPart`, `PartFile.cpp:1775`), so a range that
/// filled while it was working is simply never asked for.
///
/// Only ranges already on disk are dropped, so this cannot strand bytes: a
/// range with no gap left needs no request, and gap-filling never reverses
/// except through `invalidate_range`, which reopens the range for the block
/// list cut after it. An emptied batch is skipped rather than sent, because an
/// OP_REQUESTPARTS carrying no range asks the peer for nothing.
async fn drop_filled_blocks(
    tracker: &Arc<RwLock<PartTracker>>,
    batch: &[(u64, u64)],
) -> Vec<(u64, u64)> {
    let t = tracker.read().await;
    batch
        .iter()
        .copied()
        .filter(|&(start, end)| !t.fillable_subranges(start, end).is_empty())
        .collect()
}

/// The blocks of `batches[sent_idx]` to ask this peer for now.
///
/// What [`drop_filled_blocks`] keeps, less blocks another worker has asked its
/// peer for and not yet received while this worker's own list still holds
/// blocks nobody has asked for. Those move to a batch at the back, so they are
/// asked for last and only if still missing. Dropping filled blocks was not
/// enough on its own: `batches` is cut once on part entry, when a second worker
/// starting the same part sees at most the first one's opening request, so the
/// two walked the same list front to back and asked their peers for the same
/// blocks before either had landed — on a file smaller than one part, where
/// every source shares the part, most of the file came off the wire twice.
/// eMule never asks a second client for a block already requested
/// (`CPartFile::IsAlreadyRequested`, `PartFile.cpp:1672`). A block in flight
/// elsewhere is still asked for once nothing else is left, which is the
/// endgame pile-on `in_progress_claims` documents, so nothing is stranded.
///
/// `batches[sent_idx]` is left holding what is returned, so the record of what
/// went out — read when the peer's answer arrives, and when it is re-asserted —
/// is what was actually sent.
async fn next_request_batch(
    tracker: &Arc<RwLock<PartTracker>>,
    batches: &mut Vec<Vec<(u64, u64)>>,
    sent_idx: usize,
    worker: usize,
) -> Vec<(u64, u64)> {
    let t = tracker.read().await;
    let missing = |&(start, end): &(u64, u64)| !t.fillable_subranges(start, end).is_empty();
    let busy = t.requested_by_others(worker);
    let elsewhere =
        |&(start, end): &(u64, u64)| busy.iter().any(|&(rs, re)| rs < end && re > start);
    let wanted: Vec<(u64, u64)> = batches[sent_idx].iter().copied().filter(missing).collect();
    let (held, free): (Vec<(u64, u64)>, Vec<(u64, u64)>) =
        wanted.iter().copied().partition(elsewhere);
    let defer = !held.is_empty()
        && (!free.is_empty()
            || batches[sent_idx + 1..]
                .iter()
                .flatten()
                .any(|block| missing(block) && !elsewhere(block)));
    drop(t);
    let batch = if defer {
        batches.push(held);
        free
    } else {
        wanted
    };
    batches[sent_idx] = batch.clone();
    batch
}

/// Ask again, in this pass, for a received range whose disk write failed.
/// The write left its gap open, but the request it answered is retired like
/// any other, so nothing else in the pass would ask for it. Goes on the
/// pipelined part's list when the range is that part's; [`next_request_batch`]
/// trims whatever has landed meanwhile.
fn requeue_unwritten_range(
    batches: &mut Vec<Vec<(u64, u64)>>,
    pipelined: Option<&mut PipelinedNext>,
    current_part: usize,
    (start, end): (u64, u64),
) {
    if start >= end {
        return;
    }
    let range_part = (start / super::hash::PARTSIZE) as usize;
    match pipelined {
        Some(p) if range_part != current_part && p.part_idx == range_part => {
            p.batches.push(vec![(start, end)]);
        }
        _ => batches.push(vec![(start, end)]),
    }
}

/// The part a source worker has already sent its first request for while
/// still receiving the current one (see `download_parts_from_source`).
struct PipelinedNext {
    part_idx: usize,
    all_blocks: Vec<(u64, u64)>,
    batches: Vec<Vec<(u64, u64)>>,
    sent_idx: usize,
    needs_i64: bool,
    outstanding_ranges: Vec<OutstandingRange>,
}

/// A peer's OP_ANSWERSOURCES or OP_ANSWERSOURCES2: register the sources it
/// named and hand the reachable ones to the network loop for this download.
///
/// Taken wherever the worker reads packets, not only once data flows. eMule
/// answers the OP_REQUESTSOURCES2 inside our OP_MULTIPACKET on its own, ahead
/// of the OP_MULTIPACKETANSWER (`ListenSocket.cpp`, "We still send the source
/// packet separately"), and a standalone request is usually answered while we
/// sit in its queue. Read only in the data loop, those answers were dropped,
/// and the `SOURCECLIENTREASKS` gap already started kept us from asking again
/// for 40 minutes.
fn is_source_answer(proto: u8, opcode: u8, payload: &[u8]) -> bool {
    use super::messages::{OP_ANSWERSOURCES, OP_ANSWERSOURCES2, OP_EMULEPROT};
    proto == OP_EMULEPROT
        && ((opcode == OP_ANSWERSOURCES && payload.len() >= 18)
            || (opcode == OP_ANSWERSOURCES2 && payload.len() >= 19))
}

/// The key an OP_PUBLICKEY carries, framed as eMule requires
/// (`CUpDownClient::ProcessPublicKeyPacket`): a length byte equal to the rest
/// of the payload, 10 to 250 bytes in all. eMule drops anything else.
pub(super) fn public_key_from_packet(payload: &[u8]) -> Option<&[u8]> {
    let (&len, key) = payload.split_first()?;
    ((10..=250).contains(&payload.len()) && usize::from(len) == key.len()).then_some(key)
}

#[allow(clippy::too_many_arguments)]
async fn take_source_answer(
    opcode: u8,
    payload: &[u8],
    peer_sx_version: u8,
    file_hash: &[u8; 16],
    transfer_id: &str,
    source_mgr: Option<&Arc<RwLock<SourceManager>>>,
    event_tx: Option<&mpsc::Sender<DownloadEvent>>,
    is_rejected: &(dyn Fn(&Ipv4Addr, u16) -> bool + Sync),
    src_idx: usize,
) {
    use super::messages::{
        parse_answer_sources, parse_answer_sources2, source_exchange_hybrid_id,
        source_exchange_id_to_ipv4, SourceExchange2Entry, OP_ANSWERSOURCES,
    };
    let label = if opcode == OP_ANSWERSOURCES {
        "OP_ANSWERSOURCES"
    } else {
        "OP_ANSWERSOURCES2"
    };
    let parsed = if opcode == OP_ANSWERSOURCES {
        parse_answer_sources(payload, peer_sx_version).map(|(version, hash, entries)| {
            let entries = entries
                .into_iter()
                .map(|e| SourceExchange2Entry {
                    source_id: e.source_id,
                    tcp_port: e.tcp_port,
                    server_ip: e.server_ip,
                    server_port: e.server_port,
                    user_hash: e.user_hash,
                    crypt_options: e.crypt_options,
                })
                .collect::<Vec<_>>();
            (version, hash, entries)
        })
    } else {
        parse_answer_sources2(payload)
    };
    let (version, entries) = match parsed {
        Ok((version, answer_hash, entries)) if answer_hash == *file_hash => (version, entries),
        Ok((_, answer_hash, _)) => {
            debug!(
                "Ignoring {label} from multi-source peer {src_idx} for different file {}",
                hex::encode(answer_hash)
            );
            return;
        }
        Err(e) => {
            debug!("Failed to parse {label} from multi-source peer {src_idx}: {e}");
            return;
        }
    };
    let mut sx_count = 0u32;
    let mut sx_entries: Vec<super::transfer::SourceExchangeEntry> = Vec::new();
    for entry in entries {
        if entry.tcp_port == 0 {
            continue;
        }
        let uh = entry.user_hash.unwrap_or([0u8; 16]);
        let co = entry.crypt_options.unwrap_or(0);
        // LowID SX source: `entry.source_id` is the peer's server-assigned
        // client ID. We cannot dial it, but can ask the named server for a
        // callback, the same path server-discovered LowID sources take. eMule
        // keeps these (`PartFile.cpp::AddClientSources`); dropping them halved
        // the source pool of a well-seeded file on a LowID-heavy network.
        // Normalised to eMule's hybrid (host-order) ID first: for SX versions
        // below 3 the wire ID is byte-swapped, so a raw `< 16M` test would
        // read a LowID as a HighID.
        let hybrid_id = source_exchange_hybrid_id(version, entry.source_id);
        if hybrid_id < 16_777_216 {
            // Without a server there is no way to reach it (eMule's
            // `CanAddSource` gate on a bogus server address).
            if entry.server_ip == 0 || entry.server_port == 0 {
                continue;
            }
            if let Some(sm) = source_mgr {
                sm.write().await.register_lowid_source(
                    *file_hash,
                    hybrid_id,
                    entry.tcp_port,
                    entry.server_ip,
                    entry.server_port,
                    uh,
                    co,
                    // Another peer passed this on; the server address is only
                    // how the callback gets relayed.
                    Some(crate::types::SourceOrigin::Exchange),
                );
            }
            sx_count += 1;
            continue;
        }
        let ip = source_exchange_id_to_ipv4(version, entry.source_id);
        if is_filtered_source_ip(&ip) || is_rejected(&ip, entry.tcp_port) {
            continue;
        }
        if let Some(sm) = source_mgr {
            sm.write().await.register_source_full_server(
                *file_hash,
                ip,
                entry.tcp_port,
                0,
                entry.server_ip,
                entry.server_port,
                uh,
                co,
                // Another peer handed us this address. `entry.server_ip` names
                // the server *that peer* uses, not who told us.
                Some(crate::types::SourceOrigin::Exchange),
            );
        }
        sx_entries.push(super::transfer::SourceExchangeEntry {
            ip,
            tcp_port: entry.tcp_port,
            user_hash: uh,
            crypt_options: co,
        });
        sx_count += 1;
    }
    if sx_count > 0 {
        debug!("Source exchange: registered {sx_count} sources from multi-source peer {src_idx}");
        if let Some(etx) = event_tx {
            let _ = etx
                .send(DownloadEvent::SourceExchange {
                    transfer_id: transfer_id.to_string(),
                    file_hash: *file_hash,
                    sources: sx_entries,
                })
                .await;
        }
    }
}

/// Record what one download session has proven once SecIdent verified
/// `user_hash` on it: the binding it passed (display only), and a key-link
/// proof that waited for the user hash's first proven key, checked against
/// that key now and linked if it verifies.
async fn note_session_ember_links(
    credit_mgr: &RwLock<CreditManager>,
    user_hash: [u8; 16],
    our_user_hash: &[u8; 16],
    bound: Option<[u8; 16]>,
    key_link: &mut super::key_link::KeyLinkSession,
    addr: SocketAddr,
) {
    let proven_key = {
        let mut cm = credit_mgr.write().await;
        if let Some(ember_hash) = bound {
            cm.note_session_bound_ember(user_hash, ember_hash);
        }
        cm.proven_public_key(&user_hash).map(<[u8]>::to_vec)
    };
    if let Some(signer) =
        proven_key.and_then(|key| key_link.note_secident(&key, &user_hash, our_user_hash))
    {
        super::key_link::link_proven_key(credit_mgr, user_hash, &signer, addr).await;
    }
}

/// Persist a snapshot after releasing the tracker lock. The shared
/// per-path coordinator in `part_tracker` preserves snapshot order.
async fn spawn_save_snapshot(snap: super::part_tracker::SaveSnapshot) {
    super::part_tracker::save_snapshot_async(snap).await;
}

async fn save_snapshot_now(snap: super::part_tracker::SaveSnapshot, context: &'static str) {
    let _ = context;
    super::part_tracker::save_snapshot_async(snap).await;
}

/// Per-download cap on simultaneously *held* source connections
/// (connecting + actively-queued + transferring). The permit is held for
/// the whole `download_parts_from_source` lifetime — EXCEPT that a source
/// which detaches to a connectionless `OnQueue` state (Path B, under permit
/// pressure) releases its permit so a waiting source can take it. That is
/// how a popular file ends up *queued* on far more peers than it holds open
/// sockets to, mirroring eMule (which keeps a large per-file source pool but
/// only a bounded number of live connections). The machine-wide ceiling is
/// `GLOBAL_CONN_LIMITER` (eMule `maxconnections`).
///
/// The cap is [`per_download_conn_cap`]: an even share of the download side of
/// that ceiling, never under [`MIN_SOURCES_PER_DOWNLOAD`]. eMule has no
/// per-file cap at all; a flat 50 left one running download using 50 of the
/// ~375 connections downloads may hold at the default `maxconnections`.
const MIN_SOURCES_PER_DOWNLOAD: usize = 50;
const SOURCE_INJECTION_WAIT_SECS: u64 = 10;

/// Multi-source download workers running now, each holding a
/// [`RunningDownloadGuard`]. The divisor of [`per_download_conn_cap`].
static RUNNING_DOWNLOADS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct RunningDownloadGuard;

impl RunningDownloadGuard {
    fn enter() -> Self {
        RUNNING_DOWNLOADS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self
    }
}

impl Drop for RunningDownloadGuard {
    fn drop(&mut self) {
        RUNNING_DOWNLOADS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Live source connections one download may hold when `running` downloads
/// share a configured `max_connections` of `max`.
fn per_download_share(max: usize, running: usize) -> usize {
    let download_side = max.saturating_sub(listener_reserve(max));
    (download_side / running.max(1)).max(MIN_SOURCES_PER_DOWNLOAD)
}

/// [`per_download_share`] for the configured budget and the downloads running
/// now. Read live, so it follows a settings change and downloads starting or
/// ending.
fn per_download_conn_cap() -> usize {
    use std::sync::atomic::Ordering;
    let max = GLOBAL_CONN_LIMITER
        .get()
        .map_or(FALLBACK_CONN_LIMIT, |l| l.desired_max.load(Ordering::Acquire));
    per_download_share(max, RUNNING_DOWNLOADS.load(Ordering::Acquire))
}

/// How often a source waiting for a per-download permit re-reads
/// [`per_download_conn_cap`], so a share that grew reaches it.
const SOURCE_BUDGET_RECHECK: std::time::Duration = std::time::Duration::from_secs(2);

/// One download's source-connection permits, resized to
/// [`per_download_conn_cap`] as the share changes.
struct SourceConnBudget {
    sem: tokio::sync::Semaphore,
    /// Permits the semaphore holds in total, handed out ones included.
    size: std::sync::Mutex<usize>,
}

impl SourceConnBudget {
    fn new(cap: usize) -> Self {
        Self {
            sem: tokio::sync::Semaphore::new(cap),
            size: std::sync::Mutex::new(cap),
        }
    }

    /// Grow to `target` at once. Shrinking only reclaims free permits; ones
    /// backing a live connection come off on a later call, after it ends.
    fn resize(&self, target: usize) {
        let mut size = self.size.lock().unwrap_or_else(|p| p.into_inner());
        if target > *size {
            self.sem.add_permits(target - *size);
            *size = target;
        } else if target < *size {
            *size -= self.sem.forget_permits(*size - target);
        }
    }

    fn is_full(&self) -> bool {
        self.sem.available_permits() == 0
    }
}

/// The machine-wide cap on client TCP connections, wired from
/// `AppSettings::max_connections` (eMule's `maxconnections`). Installed at
/// network start and resized on settings change.
///
/// Both directions draw on it, which is what makes the setting mean what it
/// says. eMule counts every `CClientReqSocket` in one list regardless of who
/// dialled whom — the constructor registers it at `ListenSocket.cpp:62`, and
/// `GetOpenSockets()` is that list's length — so `TooManySockets()` gates
/// inbound accepts and outbound connects against a single number. Ember used
/// to apply the same setting to each direction separately, which let a user
/// who asked for 500 end up holding closer to 1000.
///
/// A held connection takes one unit for its lifetime; for downloads, detaching
/// to `OnQueue` releases it. See [`listener_reserve`] for how the two
/// directions are arbitrated.
static GLOBAL_CONN_LIMITER: std::sync::OnceLock<GlobalConnLimiter> = std::sync::OnceLock::new();

/// Fallback ceiling if a caller reaches the budget before `start_network` has
/// installed the configured one. Matches `AppSettings::max_connections`'s own
/// default so the behaviour is the same either way.
const FALLBACK_CONN_LIMIT: usize = 500;

fn conn_limiter() -> &'static GlobalConnLimiter {
    GLOBAL_CONN_LIMITER.get_or_init(|| GlobalConnLimiter::new(FALLBACK_CONN_LIMIT))
}

/// Capacity kept available to the upload listener however many download
/// sources are running.
///
/// eMule has no equivalent, and arbitrates the other way round: inbound accepts
/// and outbound download connects compete first-come-first-served, and only
/// upload *promotion* is exempt from the cap — `CUploadQueue::AddUpNextClient`
/// dials a waiter with `TryToConnect(true)` (`UploadQueue.cpp:208`) where the
/// download path passes `false` (`DownloadClient.cpp:209`). Holding a slice
/// back is strictly friendlier than that exemption: it gives the same
/// guarantee — peers that want to download *from* us are never crowded out by
/// our own downloads — without letting the total exceed the number the user
/// configured, which is the whole point of sharing one budget.
fn listener_reserve(max: usize) -> usize {
    (max / 4).min(max.saturating_sub(1))
}

/// How long a download waits for capacity outside [`listener_reserve`] before
/// it is allowed to draw on the reserve itself. See the loop in
/// [`acquire_global_dl_conn`] for why the floor is not permanent.
const MAX_LISTENER_FLOOR_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Longest a parked download sleeps before re-testing the floor. Only reached
/// when no connection was released in the meantime.
const LISTENER_FLOOR_RECHECK: std::time::Duration = std::time::Duration::from_secs(1);

/// One connection held by the upload listener against the shared budget.
/// Releases on drop, exactly as [`GlobalConnPermit`] does for a download.
pub struct ListenerConnPermit {
    limiter: &'static GlobalConnLimiter,
}

impl Drop for ListenerConnPermit {
    fn drop(&mut self) {
        self.limiter
            .in_use
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        self.limiter.notify.notify_waiters();
    }
}

/// Take one connection from the shared budget for the upload listener.
///
/// Non-blocking, because the accept loop's only choices are to admit now or
/// drop the peer; it cannot park. `headroom` is extra capacity *above* the
/// configured ceiling, used solely by the eD2K server's HighID port-test so a
/// saturated pool can never cost us a HighID.
pub fn try_acquire_listener_conn(headroom: usize) -> Option<ListenerConnPermit> {
    use std::sync::atomic::Ordering;
    let l = conn_limiter();
    let ceiling = l
        .desired_max
        .load(Ordering::Acquire)
        .saturating_add(headroom);
    let mut cur = l.in_use.load(Ordering::Acquire);
    loop {
        if cur >= ceiling {
            return None;
        }
        match l
            .in_use
            .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Some(ListenerConnPermit { limiter: l }),
            Err(actual) => cur = actual,
        }
    }
}

/// `(in_use, configured_max)` for the shared budget.
pub fn shared_conn_snapshot() -> (usize, usize) {
    use std::sync::atomic::Ordering;
    let l = conn_limiter();
    (
        l.in_use.load(Ordering::Acquire),
        l.desired_max.load(Ordering::Acquire),
    )
}

struct GlobalConnLimiter {
    sem: Arc<tokio::sync::Semaphore>,
    current_max: std::sync::atomic::AtomicUsize,
    desired_max: std::sync::atomic::AtomicUsize,
    in_use: std::sync::atomic::AtomicUsize,
    notify: tokio::sync::Notify,
    resize_lock: std::sync::Mutex<()>,
}

struct GlobalConnPermit {
    _permit: tokio::sync::OwnedSemaphorePermit,
    limiter: &'static GlobalConnLimiter,
}

impl Drop for GlobalConnPermit {
    fn drop(&mut self) {
        self.limiter
            .in_use
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        self.limiter.notify.notify_waiters();
    }
}

impl GlobalConnLimiter {
    fn new(max: usize) -> Self {
        let max = max.clamp(1, tokio::sync::Semaphore::MAX_PERMITS);
        Self {
            sem: Arc::new(tokio::sync::Semaphore::new(max)),
            current_max: std::sync::atomic::AtomicUsize::new(max),
            desired_max: std::sync::atomic::AtomicUsize::new(max),
            in_use: std::sync::atomic::AtomicUsize::new(0),
            notify: tokio::sync::Notify::new(),
            resize_lock: std::sync::Mutex::new(()),
        }
    }

    fn set_max(&self, new_max: usize) {
        use std::sync::atomic::Ordering;
        let new_max = new_max.clamp(1, tokio::sync::Semaphore::MAX_PERMITS);
        // Recover a poisoned resize lock rather than skip the resize — the
        // guarded region only touches the semaphore + counter, both of which
        // stay consistent regardless of where a previous panic landed.
        let _g = self.resize_lock.lock().unwrap_or_else(|p| p.into_inner());
        self.desired_max.store(new_max, Ordering::SeqCst);
        let cur = self.current_max.load(Ordering::SeqCst);
        if new_max > cur {
            self.sem.add_permits(new_max - cur);
            self.current_max.store(new_max, Ordering::SeqCst);
        } else if new_max < cur {
            // Best-effort shrink: only reclaim permits that are free right
            // now. A permit backing a live connection keeps it alive; the cap
            // re-tightens naturally as those connections end and re-acquire.
            let want = cur - new_max;
            let mut removed = 0;
            while removed < want {
                match self.sem.try_acquire() {
                    Ok(p) => {
                        p.forget();
                        removed += 1;
                    }
                    Err(_) => break,
                }
            }
            self.current_max.store(cur - removed, Ordering::SeqCst);
        }
        self.notify.notify_waiters();
    }
}

/// Install or resize the machine-wide connection cap. Idempotent; safe to call
/// from the network-start path and the settings-update arm.
pub fn set_global_conn_limit(max: usize) {
    // Not `get` then `set`: a `conn_limiter()` call landing between the two
    // installs the fallback ceiling, the `set` is refused, and the configured
    // limit is ignored until the next settings change.
    let mut installed = false;
    let limiter = GLOBAL_CONN_LIMITER.get_or_init(|| {
        installed = true;
        GlobalConnLimiter::new(max)
    });
    if !installed {
        limiter.set_max(max);
    }
}

// --- Path B telemetry -------------------------------------------------------
//
// Lightweight machine-wide counters so a real run can confirm the queued-source
// model is behaving and the constants are tuned right. Read by the network
// loop's periodic summary (`pathb_event_counts` / `global_conn_stats`).
// Monotonic since process start; cheap relaxed atomics on hot-ish paths.
static QUEUE_DETACH_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PUSH_GRANT_DIVERSION_COUNT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
static SLOW_ROTATE_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static GLOBAL_DL_ACQUIRE_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static GLOBAL_DL_CONTENDED_COUNT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// A deep-queued source detached under connection pressure (Stage 3).
pub(crate) fn note_queue_detach() {
    QUEUE_DETACH_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// An inbound uploader reconnect was diverted into an active download (Stage 4
/// push-grant). Called from the upload listener.
pub fn note_push_grant_diversion() {
    PUSH_GRANT_DIVERSION_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// A slow-but-alive source was rotated out to free a contended slot.
fn note_slow_rotate() {
    SLOW_ROTATE_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// `(detaches, push-grant diversions, slow-source rotations)` since start.
pub fn pathb_event_counts() -> (u64, u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (
        QUEUE_DETACH_COUNT.load(Relaxed),
        PUSH_GRANT_DIVERSION_COUNT.load(Relaxed),
        SLOW_ROTATE_COUNT.load(Relaxed),
    )
}

/// Snapshot of the machine-wide connection budget for telemetry:
/// `(in_use, max, total_acquires, contended_acquires)`.
///
/// `in_use` and `max` cover both directions since the budget was shared; the
/// two acquire counters remain download-only, which is what they have always
/// measured. `None` before the limiter is installed, unlike
/// [`shared_conn_snapshot`], which force-installs it — telemetry should report
/// "not started yet" rather than bring the budget into being as a side effect.
pub fn global_conn_stats() -> Option<(usize, usize, u64, u64)> {
    use std::sync::atomic::Ordering;
    let l = GLOBAL_CONN_LIMITER.get()?;
    let max = l.desired_max.load(Ordering::SeqCst);
    let in_use = l.in_use.load(Ordering::SeqCst);
    Some((
        in_use,
        max,
        GLOBAL_DL_ACQUIRE_COUNT.load(Ordering::Relaxed),
        GLOBAL_DL_CONTENDED_COUNT.load(Ordering::Relaxed),
    ))
}

/// Whether the global cap currently has zero free permits (every download
/// connection slot is in use). Used by trickle-source rotation to confirm the
/// slot it would free is actually contended before dropping a slow source.
fn global_dl_conn_contended() -> bool {
    GLOBAL_CONN_LIMITER.get().is_some_and(|l| {
        l.in_use.load(std::sync::atomic::Ordering::Acquire)
            >= l.desired_max.load(std::sync::atomic::Ordering::Acquire)
    })
}

/// Acquire one global download-connection permit, waiting if the cap is hit.
/// Returns `None` only if the limiter was never installed (pre-startup), in
/// which case the caller proceeds uncapped rather than stalling.
///
/// `priority_ord` is the download's eMule priority ordinal (see
/// `TransferManager::priority_ordinal`: verylow=0 .. release=5). It implements
/// the documented "downloads: relative source-slot allocation across our own
/// transfers": lower-priority downloads must leave a reserve of free permits so
/// a higher-priority download always finds a slot under contention. `high`/
/// `release` reserve nothing (may use every permit); `normal`/`auto` leave a
/// small reserve; `low`/`verylow` leave a larger one. A bounded max-wait keeps
/// low-priority downloads from being starved forever when pressure persists —
/// they still make progress, just yield slots to higher-priority files first.
/// Decrements `in_use` on drop unless disarmed after a successful acquire.
/// Prevents a permanent budget leak when cancel drops the future between the
/// `in_use` bump and `sem.acquire_owned()` completing (N2).
struct InUseAcquireGuard {
    limiter: &'static GlobalConnLimiter,
    armed: bool,
}

impl Drop for InUseAcquireGuard {
    fn drop(&mut self) {
        if self.armed {
            self.limiter
                .in_use
                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            self.limiter.notify.notify_waiters();
        }
    }
}

impl InUseAcquireGuard {
    fn disarm(mut self) {
        self.armed = false;
    }
}

async fn acquire_global_dl_conn(priority_ord: u8) -> Option<GlobalConnPermit> {
    use std::sync::atomic::Ordering;
    let l = GLOBAL_CONN_LIMITER.get()?;
    GLOBAL_DL_ACQUIRE_COUNT.fetch_add(1, Ordering::Relaxed);

    let max = l.desired_max.load(Ordering::SeqCst);
    // The listener's share is not negotiable and is added to every tier,
    // including the ones that reserve nothing for their own siblings: it is a
    // floor against the *other direction*, not a priority ordering among our
    // downloads. The soft wait below can time out and proceed into a priority
    // reserve, but never into this one — `listener_floor` in the loop is what
    // makes it hard.
    // Priority only. The listener's share is enforced as a floor in the loop
    // below, not here: folding it in made `reserve` non-zero for every tier,
    // so `high`/`release` — the tiers that are supposed to wait for nothing —
    // sat out the full `MAX_RESERVE_WAIT` before reaching a check that would
    // have blocked them at the same threshold anyway.
    let reserve = match priority_ord {
        4 | 5 => 0,                                    // high / release
        2 | 3 => (max / 5).min(max.saturating_sub(1)), // normal / auto (~20%)
        _ => (max * 2 / 5).min(max.saturating_sub(1)), // low / verylow (~40%)
    };
    if reserve > 0 {
        const MAX_RESERVE_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
        let start = std::time::Instant::now();
        let mut counted = false;
        while max.saturating_sub(l.in_use.load(Ordering::Acquire)) <= reserve
            && start.elapsed() < MAX_RESERVE_WAIT
        {
            if !counted {
                GLOBAL_DL_CONTENDED_COUNT.fetch_add(1, Ordering::Relaxed);
                counted = true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    } else if l.in_use.load(Ordering::Acquire) >= max {
        GLOBAL_DL_CONTENDED_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    // How long a download defers to the listener's reserve before taking from
    // it. Matches `MAX_RESERVE_WAIT` above, which is the same trade for the
    // per-priority reserve.
    let listener_floor_deadline = std::time::Instant::now() + MAX_LISTENER_FLOOR_WAIT;
    loop {
        // Register the waiter before the capacity check below. `Notified`
        // only enrolls when it is first polled, and every release site uses
        // `notify_waiters()`, which wakes whoever is enrolled *now* and
        // stores no permit — so a slot freed between the check and the await
        // was missed outright and the task slept on capacity that already
        // existed, while still holding one of the download's per-file
        // connection slots.
        let notified = l.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let desired = l.desired_max.load(Ordering::Acquire);
        // Downloads stop short of the configured ceiling so the upload listener
        // always has somewhere to put an arriving peer (see `listener_reserve`)
        // — but only for a bounded time. The listener has no reciprocal cap: it
        // may take the whole budget, so an enforced-forever floor would let a
        // node with a busy upload queue park every source dial indefinitely,
        // which is worse than briefly lending the listener's share back. eMule
        // does not park at all here — `TryToConnect` simply fails when
        // `TooManySockets()` and the source is retried later
        // (`DownloadClient.cpp:209`) — so yielding after a wait is already more
        // patient than the client we follow.
        let floor = if std::time::Instant::now() < listener_floor_deadline {
            desired.saturating_sub(listener_reserve(desired))
        } else {
            desired
        };
        let active = l.in_use.load(Ordering::Acquire);
        if active < floor {
            if l.in_use
                .compare_exchange(active, active + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // Guard covers cancel-drop and Closed; GlobalConnPermit takes
                // over the decrement once ownership is fully established.
                let guard = InUseAcquireGuard {
                    limiter: l,
                    armed: true,
                };
                match l.sem.clone().acquire_owned().await {
                    Ok(permit) => {
                        guard.disarm();
                        return Some(GlobalConnPermit {
                            _permit: permit,
                            limiter: l,
                        });
                    }
                    Err(_) => {
                        return None;
                    }
                }
            }
            continue;
        }
        // Bounded, so the listener-floor deadline above can actually come due.
        // A release always notifies, so this timeout only fires when nothing
        // has moved — exactly the case where the floor needs re-evaluating.
        let _ = tokio::time::timeout(LISTENER_FLOOR_RECHECK, notified).await;
    }
}

/// How long a source that has delivered data may then deliver none before it
/// gives its dial slot to a fresh candidate, while connections are contended
/// (see [`idle_source_rotation_due`]).
const TRICKLE_SLOW_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// eMule's `DOWNLOADTIMEOUT`: a downloading source that sends no data block
/// for this long is dropped.
const DOWNLOAD_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(super::dead_sources::DOWNLOADTIMEOUT_SECS as u64);

/// The first-data budget for a part's requests. eMule uses `DOWNLOADTIMEOUT`
/// for this too; a shorter wait cuts off peers that accept and never send
/// while still giving a slow uploader time to start.
const INITIAL_DATA_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// When a worker in its receive loop gives the peer up: [`DOWNLOAD_TIMEOUT`]
/// after the last data block once one has come (eMule's
/// `m_dwLastBlockReceived`), before that [`INITIAL_DATA_TIMEOUT`] after the
/// part's requests went out. Requests we send do not move it; only data does.
fn receive_deadline(
    got_any_data: bool,
    last_data_at: std::time::Instant,
    data_loop_start: std::time::Instant,
    now: std::time::Instant,
) -> std::time::Instant {
    data_deadline(got_any_data, last_data_at, data_loop_start)
        .max(now + std::time::Duration::from_secs(1))
}

/// [`receive_deadline`] without the second it always leaves for data that is
/// already buffered.
fn data_deadline(
    got_any_data: bool,
    last_data_at: std::time::Instant,
    data_loop_start: std::time::Instant,
) -> std::time::Instant {
    if got_any_data {
        last_data_at + DOWNLOAD_TIMEOUT
    } else {
        data_loop_start + INITIAL_DATA_TIMEOUT
    }
}

/// Whether the time for data is up with no further read owed: the deadline
/// has passed and the last packet handled was not file data. Otherwise each
/// such packet earned another second, and a peer sending nothing else held
/// the slot for good.
fn receive_time_is_up(
    last_packet_was_data: bool,
    deadline: std::time::Instant,
    now: std::time::Instant,
) -> bool {
    !last_packet_was_data && now >= deadline
}

/// A packet carrying file data, packed or not.
fn is_file_data(proto: u8, opcode: u8) -> bool {
    use super::messages::{
        OP_COMPRESSEDPART, OP_COMPRESSEDPART_I64, OP_EDONKEYHEADER, OP_EMULEPROT, OP_SENDINGPART,
        OP_SENDINGPART_I64,
    };
    matches!(
        (proto, opcode),
        (OP_EDONKEYHEADER, OP_SENDINGPART)
            | (OP_EMULEPROT, OP_SENDINGPART_I64 | OP_COMPRESSEDPART | OP_COMPRESSEDPART_I64)
    )
}

/// Whether a source on one of our dial slots should give it up for a fresh
/// candidate, contention aside: it sent data on this part and has sent none
/// for [`TRICKLE_SLOW_WINDOW`]. One still delivering keeps the slot however
/// slow it is, as eMule never drops a working upload slot. Adopted streams
/// hold no dial slot and are never rotated.
fn idle_source_rotation_due(
    got_any_data: bool,
    holds_dial_slot: bool,
    since_last_data: std::time::Duration,
    packet_in_progress: bool,
) -> bool {
    got_any_data
        && holds_dial_slot
        && !packet_in_progress
        && since_last_data >= TRICKLE_SLOW_WINDOW
}

/// This download at its connection share, or the machine-wide cap saturated.
fn source_connections_contended(active_count: &AtomicU32) -> bool {
    active_count.load(Ordering::Relaxed) >= per_download_conn_cap() as u32
        || global_dl_conn_contended()
}

/// Minimum spacing between new outbound source dials, machine-wide. Paces
/// connection attempts so bursty source injection and the Path B
/// detach/re-dial cycle can't trigger a connection storm (eMule similarly
/// rations new connection attempts per control tick).
const OUTBOUND_DIAL_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_millis(40);
static OUTBOUND_DIAL_GATE: std::sync::OnceLock<tokio::sync::Mutex<std::time::Instant>> =
    std::sync::OnceLock::new();

/// eMule's `MaxConperFive`, the "New Connections / 5s" setting: how many new
/// client connections, in either direction, one five-second window may count
/// before we stop opening more (`CListenSocket::TooManySockets`, with the
/// window reset every five seconds by `CListenSocket::Process`,
/// `UploadQueue.cpp:1085`). `0` turns the limit off.
///
/// Only our own dials wait on it. eMule's accept path passes `bIgnoreInterval`
/// (`ListenSocket.cpp:2524`) and merely counts the connection: one that has
/// reached us has already crossed the router, so refusing it protects nothing
/// and turns away a peer that wanted our files. eMule also shrinks the budget
/// during connection spikes (`GetMaxConperFiveModifier`); that only ever makes
/// it stricter, and is not reproduced here.
static NEW_CONNS_PER_FIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(20);
const NEW_CONN_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);
/// When the current window opened, and how many connections it has counted.
static NEW_CONN_WINDOW_STATE: std::sync::Mutex<Option<(std::time::Instant, usize)>> =
    std::sync::Mutex::new(None);

/// Apply the "New Connections / 5s" setting. Safe to call at start and on
/// every settings change.
pub fn set_new_connections_per_five(budget: usize) {
    NEW_CONNS_PER_FIVE.store(budget, std::sync::atomic::Ordering::Relaxed);
}

/// Count a connection the upload listener accepted toward the window.
pub fn note_inbound_connection() {
    let mut window = NEW_CONN_WINDOW_STATE.lock().unwrap_or_else(|p| p.into_inner());
    let budget = NEW_CONNS_PER_FIVE.load(std::sync::atomic::Ordering::Relaxed);
    let _ = admit_new_connection(&mut window, budget, std::time::Instant::now(), false);
}

/// Count a new connection in the window, or, for an outbound one that finds
/// the window full, say how long until it reopens. Inbound connections are
/// always counted and never refused.
fn admit_new_connection(
    window: &mut Option<(std::time::Instant, usize)>,
    budget: usize,
    now: std::time::Instant,
    outbound: bool,
) -> Option<std::time::Duration> {
    let (started, count) = match *window {
        Some((started, count)) if now.saturating_duration_since(started) < NEW_CONN_WINDOW => {
            (started, count)
        }
        _ => (now, 0),
    };
    if outbound && budget > 0 && count >= budget {
        *window = Some((started, count));
        return Some(NEW_CONN_WINDOW.saturating_sub(now.saturating_duration_since(started)));
    }
    *window = Some((started, count + 1));
    None
}

/// How long until the "New Connections / 5s" window has room for a dial,
/// without taking a place in it. `None` when there is room now.
fn new_connection_window_wait(
    window: &Option<(std::time::Instant, usize)>,
    budget: usize,
    now: std::time::Instant,
) -> Option<std::time::Duration> {
    match *window {
        Some((started, count))
            if budget > 0
                && count >= budget
                && now.saturating_duration_since(started) < NEW_CONN_WINDOW =>
        {
            Some(NEW_CONN_WINDOW.saturating_sub(now.saturating_duration_since(started)))
        }
        _ => None,
    }
}

fn outbound_dial_window_wait() -> Option<std::time::Duration> {
    let window = NEW_CONN_WINDOW_STATE.lock().unwrap_or_else(|p| p.into_inner());
    let budget = NEW_CONNS_PER_FIVE.load(std::sync::atomic::Ordering::Relaxed);
    new_connection_window_wait(&window, budget, std::time::Instant::now())
}

/// Take this dial's place in the window, or say how long until it reopens.
fn try_admit_outbound_dial() -> Option<std::time::Duration> {
    let mut window = NEW_CONN_WINDOW_STATE.lock().unwrap_or_else(|p| p.into_inner());
    let budget = NEW_CONNS_PER_FIVE.load(std::sync::atomic::Ordering::Relaxed);
    admit_new_connection(&mut window, budget, std::time::Instant::now(), true)
}

/// A slot in the shared connection budget for a download dial, taken only
/// once the "New Connections / 5s" window has room for it.
///
/// The window is waited out without a slot of that budget (the caller holds its
/// download's share by then). Accepts count toward it too, so a
/// busy sharer can keep it full for a while, and a dial parked on a slot in
/// the meantime is one requester the listener turns away — enough of them, and
/// after [`MAX_LISTENER_FLOOR_WAIT`] they reach into the listener's reserve as
/// well. eMule never holds a socket while its window is full: the download
/// simply does not connect that tick (`TooManySockets`).
///
/// Gives up without a slot once the download is cancelled or paused: a busy
/// window can stay full for a long time, and the caller checks the control
/// straight after.
async fn acquire_dial_slot(control: &TransferControl) -> Option<GlobalConnPermit> {
    loop {
        if control.is_cancelled() || control.is_paused() {
            return None;
        }
        let priority_ord = control.download_priority_ordinal();
        if let Some(wait) = outbound_dial_window_wait() {
            tokio::time::sleep(wait.max(std::time::Duration::from_millis(1))).await;
            continue;
        }
        let permit = acquire_global_dl_conn(priority_ord).await;
        match try_admit_outbound_dial() {
            None => return permit,
            // Another dial took the last place while this one waited for a slot.
            Some(wait) => {
                drop(permit);
                tokio::time::sleep(wait.max(std::time::Duration::from_millis(1))).await;
            }
        }
    }
}

/// Space our own dials by `OUTBOUND_DIAL_MIN_INTERVAL`. The lock is not held
/// across the sleep: each caller reserves its place, releases it, then waits.
async fn space_outbound_dial() {
    let gate = OUTBOUND_DIAL_GATE.get_or_init(|| {
        tokio::sync::Mutex::new(std::time::Instant::now() - OUTBOUND_DIAL_MIN_INTERVAL)
    });
    let wait = {
        let mut last = gate.lock().await;
        let now = std::time::Instant::now();
        let scheduled = (*last + OUTBOUND_DIAL_MIN_INTERVAL).max(now);
        *last = scheduled;
        scheduled.saturating_duration_since(now)
    };
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
}

/// Identity of a peer we currently hold a live download connection to, used to
/// suppress futile duplicate dials. The user hash is preferred — it is stable
/// across the peer's listening port and reachable route, so a LowID source
/// adopted through a KAD/server callback (on its ephemeral inbound port) and
/// that same peer's stale direct list entry (on its advertised port) resolve to
/// one identity. We fall back to the dotted IP only when the source metadata
/// carries no hash yet.
#[derive(Clone, PartialEq, Eq, Hash)]
enum LivePeerId {
    Hash([u8; 16]),
    Ip(String),
    /// Not connected yet, perhaps: a task that set out to dial this address
    /// and has not ended. Keeps a second one from queueing up behind it.
    Dialling(String, u16),
}

fn live_peer_id(user_hash: &[u8; 16], peer_ip: &str) -> LivePeerId {
    if *user_hash != [0u8; 16] {
        LivePeerId::Hash(*user_hash)
    } else {
        LivePeerId::Ip(peer_ip.to_string())
    }
}

/// Per-transfer set of peer identities that have a live source connection.
/// Keyed by transfer id so concurrent downloads can't cross-suppress each
/// other; entries are added once a source's handshake converges and removed via
/// `LivePeerGuard` when the source task ends, so a peer that drops becomes
/// dialable again. This is what stops the retry loop from re-dialing (and
/// timing out on) a LowID peer we already reach via an adopted callback stream.
type LivePeerSet = std::collections::HashMap<String, std::collections::HashSet<LivePeerId>>;
static LIVE_PEER_IDS: std::sync::OnceLock<std::sync::Mutex<LivePeerSet>> =
    std::sync::OnceLock::new();

fn live_peer_ids() -> &'static std::sync::Mutex<LivePeerSet> {
    LIVE_PEER_IDS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// True if some source for `transfer_id` already holds a live connection to the
/// peer identified by `id`.
fn is_live_peer(transfer_id: &str, id: &LivePeerId) -> bool {
    let map = live_peer_ids().lock().unwrap_or_else(|p| p.into_inner());
    map.get(transfer_id).is_some_and(|s| s.contains(id))
}

/// Whether `transfer_id` has a live source connection to the peer at `ip`, or
/// to the one with `user_hash` wherever it connected from. Covers Ember peers,
/// whose connections `peer_sessions::is_busy` keeps apart.
pub(crate) fn has_live_session(transfer_id: &str, user_hash: Option<[u8; 16]>, ip: Ipv4Addr) -> bool {
    let ip = ip.to_string();
    is_live_peer(transfer_id, &live_peer_id(&user_hash.unwrap_or_default(), &ip))
        || is_live_peer(transfer_id, &LivePeerId::Ip(ip))
}

/// Claim `id` as live for `transfer_id`. Returns `true` if we are the first
/// claimant (caller owns the slot and must hold a `LivePeerGuard` to release
/// it), `false` if another source is already connected to this peer (caller is
/// a duplicate and should bail without releasing anything).
fn claim_live_peer(transfer_id: &str, id: LivePeerId) -> bool {
    let mut map = live_peer_ids().lock().unwrap_or_else(|p| p.into_inner());
    map.entry(transfer_id.to_string()).or_default().insert(id)
}

fn release_live_peer(transfer_id: &str, id: &LivePeerId) {
    let mut map = live_peer_ids().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(set) = map.get_mut(transfer_id) {
        set.remove(id);
        if set.is_empty() {
            map.remove(transfer_id);
        }
    }
}

/// RAII release of a claimed `LivePeerId`, covering every task exit path
/// (`?`, `bail!`, early `return`, normal completion).
struct LivePeerGuard {
    transfer_id: String,
    id: LivePeerId,
}
impl Drop for LivePeerGuard {
    fn drop(&mut self) {
        release_live_peer(&self.transfer_id, &self.id);
    }
}

/// A source connection past its handshake. Owns both halves so that, however
/// the download session ends, a peer still waiting on requests it sent us
/// over this socket gets the connection passed to the upload server instead
/// of closed (see [`peer_sessions::HeldRequests`]).
struct PeerConnection {
    reader: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
    writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    held: Arc<peer_sessions::HeldRequests>,
    tap: Arc<super::source_browse::Tap>,
    peer_addr: SocketAddr,
    peer_user_hash: [u8; 16],
    hello_caps: super::messages::PeerCapabilities,
    session: Option<peer_sessions::PeerSession>,
}

impl PeerConnection {
    fn new(
        reader: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
        writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
        peer_addr: SocketAddr,
        peer_user_hash: [u8; 16],
        hello_caps: super::messages::PeerCapabilities,
        session: Option<peer_sessions::PeerSession>,
    ) -> Self {
        let held = Arc::new(peer_sessions::HeldRequests::default());
        let (reader, writer, tap) = super::source_browse::tap_connection(
            reader,
            writer,
            peer_addr,
            peer_user_hash,
            &hello_caps,
            true,
        );
        Self {
            reader: Box::new(peer_sessions::HoldingReader::new(reader, held.clone())),
            writer: Box::new(peer_sessions::FrameTrackingWriter::new(
                writer,
                held.clone(),
            )),
            held,
            tap,
            peer_addr,
            peer_user_hash,
            hello_caps,
            session,
        }
    }
}

impl Drop for PeerConnection {
    fn drop(&mut self) {
        if !self.held.ready_for_handover() {
            if self.tap.capturing() {
                super::source_browse::linger(
                    self.tap.clone(),
                    std::mem::replace(&mut self.reader, Box::new(tokio::io::empty())),
                    std::mem::replace(&mut self.writer, Box::new(tokio::io::sink())),
                    self.session.take(),
                );
            }
            return;
        }
        self.held.release();
        let handover = peer_sessions::DownloadHandover {
            peer_addr: self.peer_addr,
            reader: std::mem::replace(&mut self.reader, Box::new(tokio::io::empty())),
            writer: std::mem::replace(&mut self.writer, Box::new(tokio::io::sink())),
            peer_user_hash: self.peer_user_hash,
            hello_caps: std::mem::take(&mut self.hello_caps),
            session: self.session.take(),
            tap: Some(self.tap.clone()),
        };
        match peer_sessions::hand_over(handover) {
            Ok(()) => {
                debug!(
                    "Passing connection to {} to the upload server: the peer asked us for files on it",
                    self.peer_addr
                );
            }
            Err(rejected) => {
                if self.tap.capturing() {
                    let rejected = *rejected;
                    super::source_browse::linger(
                        self.tap.clone(),
                        rejected.reader,
                        rejected.writer,
                        rejected.session,
                    );
                }
            }
        }
    }
}

/// Max *silence* tolerated on a single handshake-phase packet read
/// (hello / emule-info / file-status / hashset). The timer resets whenever a
/// packet arrives, so a responsive peer is never cut off. Kept far below the
/// 100s in-transfer no-data timeout (`DOWNLOADTIMEOUT_SECS`): a peer that
/// accepts TCP then stalls the handshake would otherwise pin one of the
/// download's [`per_download_conn_cap`] connection slots for the full transfer timeout,
/// starving queued live sources. eMule likewise uses a short establishment
/// timeout and re-asks slow peers on a later cycle rather than holding the
/// socket open.
pub(super) const HANDSHAKE_READ_TIMEOUT_SECS: u64 = 20;

/// Timeout for the outbound TCP connect to a peer. A peer we can't reach in
/// this window is treated as dead for this attempt and re-asked later. The OS
/// SYN-retransmit timeout on Windows is ~21s, so this mostly just trims the
/// tail for half-reachable hosts and bounds the obf→plain retry cost.
pub(super) const PEER_CONNECT_TIMEOUT_SECS: u64 = 15;

/// Why `CreditManager::set_public_key` refused a source's key, for its log
/// line: a peer that sent no user hash names no one to bind a key to.
fn refused_key_reason(peer_user_hash: &[u8; 16]) -> &'static str {
    if *peer_user_hash == [0u8; 16] {
        "it sent no user hash"
    } else {
        "a different key is already bound to this user hash"
    }
}

/// A TCP stream + identity that has already been established by another
/// part of the system (typically the upload listener after recognising
/// an inbound KAD/server callback). Used to avoid the wasted-redial bug
/// where a LowID peer connects back to us via callback, we recognise
/// it, then throw away the inbound socket and try a fresh outbound to
/// a firewalled IP — which always fails with `stage:hello_wait:
/// forcibly closed`. By the time this struct is built the peer has
/// already exchanged Hello with us in `upload.rs`, so we know
/// `peer_user_hash`; `emule_info_done` records whether the EmuleInfo
/// round-trip was also completed (true for obfuscated callbacks,
/// where the obfuscation handshake also negotiates the eMule
/// extensions).
pub struct EstablishedStream {
    pub reader: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
    pub writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    pub peer_user_hash: [u8; 16],
    pub emule_info_done: bool,
    /// Capabilities parsed from the peer's Hello (and EmuleInfo, when the
    /// upload listener already exchanged it). Threaded through so the adopt
    /// path formats its file request exactly the way the peer expects.
    /// Crucially this carries the peer's `extended_requests_ver`: eMule's
    /// uploader reads the part-status block appended to OP_REQUESTFILENAME
    /// based on the requester's advertised version (UploadClient.cpp
    /// `ProcessExtendedInfo`). We always advertise a modern version in the
    /// HelloAnswer the listener sent, so if we omit that block (which the
    /// old `PeerCapabilities::default()` did, ext_ver=0) the peer does a
    /// short read on an empty buffer, throws, and FINs — the
    /// `stage:file_status_wait (round 0) unexpected end of file` we saw for
    /// every adopted callback source.
    pub peer_caps: crate::network::ed2k::messages::PeerCapabilities,
    /// The friend whose connect-back for a friend transfer this is, over the
    /// secure session that transfer exists for. `None` for every plain
    /// callback (server, KAD buddy, Ember DHT), which is held to the same
    /// friends-only rule as a stream we dialed.
    pub friend_connect_back: Option<[u8; 16]>,
}

/// Pairing of an established peer stream with the synthesised
/// `DownloadSource` metadata the rest of the multi-source machinery
/// expects. Sent into a running `MultiSourceDownload` via
/// `new_established_rx` instead of `new_source_rx` so the worker takes
/// the "use this stream" path instead of the "dial this address" path.
pub struct EstablishedSource {
    pub source: DownloadSource,
    pub stream: EstablishedStream,
}

/// Target kernel TCP receive buffer for outbound peer sockets.
///
/// Windows' TCP auto-tuning ramps the receive window in stages and starts
/// from ~64 KiB, which is tight for high-bandwidth ED2K peers (at 10 MB/s
/// on a LAN-ish RTT a 64 KiB window caps us near 6 MB/s regardless of
/// what the peer is willing to ship). Pre-sizing to 1 MiB removes that
/// slow-ramp window without harming anything at low speeds — the kernel
/// only uses as much as the sender is actually filling, and `SockRef`'s
/// `set_recv_buffer_size` is advisory (the OS is free to clamp lower, it
/// just won't clamp higher-than-default).
const PEER_RECV_BUFFER_BYTES: usize = 1024 * 1024;

/// Apply the standard low-latency + high-throughput socket tuning to a
/// freshly-connected outbound peer TCP stream: disable Nagle's algorithm
/// (OP_SENDINGPART packets are bursty, we don't want 40 ms per-batch
/// coalescing) and pre-size the receive buffer so the TCP window can grow
/// past Windows' stingy initial 64 KiB. Both are best-effort — `let _ =`
/// — because a failure here is never worth aborting a peer connection
/// over, and both are compatible with every ED2K peer we've ever seen
/// (they're strictly local socket-level knobs, invisible on the wire).
pub(crate) fn tune_peer_stream(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let sref = socket2::SockRef::from(stream);
    let _ = sref.set_recv_buffer_size(PEER_RECV_BUFFER_BYTES);
}

/// Whether an error represents the remote peer dropping the connection
/// (reset/aborted/FIN) rather than a timeout or protocol error. Used to
/// decide whether a cleartext handshake is worth retrying with obfuscation:
/// many modern eMule clients silently RST a plain connection (`os error
/// 10054` on Windows) when they want obfuscation, or FIN it (unexpected EOF).
pub(super) fn is_connection_reset(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            match io_err.kind() {
                std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::BrokenPipe => return true,
                _ => {}
            }
        }
        let s = cause.to_string();
        if s.contains("forcibly closed")
            || s.contains("10054")
            || s.contains("reset by peer")
            || s.contains("unexpected end of file")
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InjectionWaitAction {
    Continue,
    StartDeadline,
    Break,
}

/// Whether the worker must give up immediately because there is nowhere for
/// bytes to come from.
///
/// Starting with no *dialable* source is legitimate and is the whole point of
/// the firewalled-callback paths: a transfer whose only known peer is parked in
/// `WaitCallbackKad` / `LowToLowIp` / `EmberRelay` needs a live worker so the
/// established stream can be injected when the Ember `CALLBACK_REQ` or the
/// LowID↔LowID broker lands. Bailing on an empty source vector killed that
/// worker before it ever polled `new_established_rx`, which turned the feature
/// into a flap loop: the transfer went Active, failed with "no sources
/// available", classified `Transient`, returned to `Searching`, and started the
/// same doomed worker on the next retry tick.
///
/// So the test is not "are there sources now" but "can a source still arrive".
fn no_source_can_ever_arrive(
    sources_empty: bool,
    has_source_rx: bool,
    has_established_rx: bool,
) -> bool {
    sources_empty && !has_source_rx && !has_established_rx
}

/// How many of a worker's past request ranges [`RecentRequests`] keeps: every
/// block of the part being received and of the one pipelined behind it.
const MAX_RECENT_REQUESTS: usize =
    2 * super::hash::PARTSIZE.div_ceil(super::messages::EMBLOCKSIZE) as usize;

/// Every range this worker has asked its peer for, newest last, kept after it
/// leaves the outstanding set. An uploader serves requests in order and can be
/// well behind, so an answer to a request that has expired, or that belongs to
/// a part this worker has since moved past, is still one we asked for.
///
/// Each range is kept once: a re-asked range moves to the back rather than
/// pushing an older one out. Everything ever asked is also kept, merged, so a
/// very late answer is told apart from a block never asked for.
#[derive(Default)]
struct RecentRequests {
    ranges: std::collections::VecDeque<(u64, u64)>,
    /// Sorted, disjoint runs of every range ever asked of this peer.
    ever: Vec<(u64, u64)>,
}

impl RecentRequests {
    fn record(&mut self, batch: &[(u64, u64)]) {
        for &range in batch {
            if let Some(pos) = self.ranges.iter().position(|r| *r == range) {
                self.ranges.remove(pos);
            } else if self.ranges.len() >= MAX_RECENT_REQUESTS {
                self.ranges.pop_front();
            }
            self.ranges.push_back(range);
            self.note_ever(range);
        }
    }

    fn note_ever(&mut self, (start, end): (u64, u64)) {
        if start >= end {
            return;
        }
        let mut merged = (start, end);
        self.ever.retain(|&(s, e)| {
            if s <= merged.1 && e >= merged.0 {
                merged = (merged.0.min(s), merged.1.max(e));
                false
            } else {
                true
            }
        });
        let at = self.ever.partition_point(|&(s, _)| s < merged.0);
        self.ever.insert(at, merged);
    }

    fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.ranges.iter().copied()
    }

    /// Whether a block starting at `start` lies in anything ever asked of
    /// this peer.
    fn was_requested(&self, start: u64) -> bool {
        let at = self.ever.partition_point(|&(s, _)| s <= start);
        at > 0 && start < self.ever[at - 1].1
    }
}

/// Where a received block `[start, end)` may be written up to, or `None` when
/// `start` lies in no range we requested from this peer.
///
/// eMule writes a block only inside one of its own pending requests to that
/// client (`ProcessBlockPacket`, DownloadClient.cpp:1003-1033). Accepting any
/// block that overlapped a gap let one peer write into ranges other sources
/// were fetching — the per-part MD4 then failed on the honest sources too —
/// and fragment the gap list toward `MAX_GAP_ENTRIES`, which every worker then
/// walked under the tracker lock. Requested ranges that touch are merged, so a
/// packet spanning two adjacent blocks of one request is still whole.
fn requested_block_end(
    start: u64,
    end: u64,
    requested: impl IntoIterator<Item = (u64, u64)>,
) -> Option<u64> {
    let mut ranges: Vec<(u64, u64)> = requested.into_iter().filter(|&(s, e)| s < e).collect();
    ranges.sort_unstable();
    let mut run: Option<(u64, u64)> = None;
    for (s, e) in ranges {
        match run.as_mut() {
            Some((_, run_end)) if s <= *run_end => *run_end = (*run_end).max(e),
            _ => {
                if run.is_some_and(|(run_start, run_end)| run_start <= start && start < run_end) {
                    break;
                }
                run = Some((s, e));
            }
        }
    }
    run.filter(|&(run_start, run_end)| run_start <= start && start < run_end)
        .map(|(_, run_end)| end.min(run_end))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadTimeoutAction {
    /// Every byte of the file landed while this worker sat in its read.
    /// Outranks the rest: whatever this source was waiting for, the file no
    /// longer needs it, and the part claim it holds is the only thing keeping
    /// `all_complete_and_settled` false and the transfer out of Verifying.
    FileComplete,
    /// Nothing outstanding and no batch left to send, once this part has
    /// received data. Before that, a window emptied by the request timeout is
    /// a peer slow to start, which eMule gives `DOWNLOADTIMEOUT` (100 s).
    RequestsDrained,
    /// Slot granted but not a byte has arrived. eMule stays connected and
    /// re-states the request rather than dropping a peer that may just be
    /// slow to start.
    Reassert,
    /// Slot granted, still nothing, and the patience budget is spent.
    GiveUpNoData,
    /// Was transferring, then went silent past `DOWNLOADTIMEOUT_SECS`.
    GiveUpStalled,
}

/// What a worker does when its read deadline expires.
///
/// Extracted for the same reason as [`injection_wait_action`]: the branch it
/// replaces sits inside a `select!` inside the receive loop, where the only way
/// to reach it from a test is a live socket and a real timer.
fn read_timeout_action(
    file_complete: bool,
    outstanding_empty: bool,
    batches_drained: bool,
    got_any_data: bool,
    reasserts_used: u32,
    max_reasserts: u32,
    within_patience_budget: bool,
    has_blocks: bool,
) -> ReadTimeoutAction {
    if file_complete {
        return ReadTimeoutAction::FileComplete;
    }
    if got_any_data {
        if outstanding_empty && batches_drained {
            return ReadTimeoutAction::RequestsDrained;
        }
        return ReadTimeoutAction::GiveUpStalled;
    }
    if reasserts_used < max_reasserts && within_patience_budget && has_blocks {
        return ReadTimeoutAction::Reassert;
    }
    ReadTimeoutAction::GiveUpNoData
}

/// Whose user hash a part that failed its MD4 is reported under: this
/// worker's peer only when the bytes it wrote into the part cover all of it.
/// Short of that it may have sent none of the bad bytes, and the event loop
/// would pair its hash with the address of whoever did.
fn corrupt_part_sender(
    credited_bytes: u64,
    part_len: u64,
    peer_user_hash: [u8; 16],
) -> Option<[u8; 16]> {
    (credited_bytes >= part_len).then_some(peer_user_hash)
}

fn injection_wait_action(
    pending_handles_empty: bool,
    injection_channel_open: bool,
    has_deadline: bool,
    deadline_elapsed: bool,
) -> InjectionWaitAction {
    if !pending_handles_empty {
        return InjectionWaitAction::Continue;
    }
    if !injection_channel_open || deadline_elapsed {
        return InjectionWaitAction::Break;
    }
    if !has_deadline {
        return InjectionWaitAction::StartDeadline;
    }
    InjectionWaitAction::Continue
}

/// Aborts every tracked per-source task when the parent worker is dropped
/// (JoinHandle::abort on StartDownload does not reach detached children).
struct SourceAbortSet {
    handles: std::sync::Mutex<Vec<tokio::task::AbortHandle>>,
}

impl SourceAbortSet {
    fn new() -> Self {
        Self {
            handles: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn track<T>(&self, handle: &tokio::task::JoinHandle<T>) {
        if let Ok(mut v) = self.handles.lock() {
            // Drop handles whose task has already finished before appending.
            // Five spawn sites feed this set and nothing else drains it until
            // the worker is dropped, so a long download that cycles through
            // sources across retry rounds otherwise retains one handle — and
            // the task allocation it keeps alive — per attempt ever made.
            // Aborting a finished task is a no-op, so the only thing these
            // rows cost is memory.
            v.retain(|h| !h.is_finished());
            v.push(handle.abort_handle());
        }
    }
}

impl Drop for SourceAbortSet {
    fn drop(&mut self) {
        if let Ok(mut v) = self.handles.lock() {
            for h in v.drain(..) {
                h.abort();
            }
        }
    }
}

enum DropReleaseOp {
    InProgress { parts: Vec<usize>, worker: usize },
    WriteRanges(Vec<(u64, u64)>),
    Frequency(Vec<bool>),
}

type DropReleaseTx = tokio::sync::mpsc::UnboundedSender<DropReleaseOp>;

fn spawn_drop_release_worker(
    tracker: Arc<RwLock<PartTracker>>,
    chunk_sel: Arc<RwLock<ChunkSelector>>,
) -> DropReleaseTx {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    // Detached: Drop of the parent must not abort this, or in-flight Drop
    // sends from aborted source tasks would have nowhere to land.
    tokio::spawn(async move {
        while let Some(op) = rx.recv().await {
            match op {
                DropReleaseOp::InProgress { parts, worker } => {
                    let mut t = tracker.write().await;
                    for p in parts {
                        t.release_in_progress(p);
                    }
                    t.clear_in_flight_requests(worker);
                }
                DropReleaseOp::WriteRanges(ranges) => {
                    let mut t = tracker.write().await;
                    for (s, e) in ranges {
                        t.release_write_reservation(s, e);
                    }
                }
                DropReleaseOp::Frequency(avail) => {
                    chunk_sel.write().await.remove_source(&avail);
                }
            }
        }
    });
    tx
}

/// RAII guard owning ONE source worker's per-part in-progress claims,
/// releasing them on drop so a task that exits via `?` or `bail!` cannot
/// leave a part stuck as "somebody is downloading this".
///
/// The tracker counts claims rather than storing a flag, and this guard is
/// the only thing that increments or decrements it. `active` therefore
/// doubles as the de-duplication set: the pipelined / resumed / stale-skip
/// paths all re-claim the part they are already working on, and counting
/// those again would leave a claim behind that nothing releases.
/// Also owns this worker's published in-flight request ranges, so they are
/// dropped on the same exit paths as its part claims. The ranges are advisory,
/// but a worker that never withdrew them would keep steering its peers' block
/// ordering long after it stopped asking for anything.
struct InProgressGuard {
    tracker: Arc<RwLock<PartTracker>>,
    active: Vec<usize>,
    worker: usize,
    drop_tx: Option<DropReleaseTx>,
}

impl InProgressGuard {
    fn new(tracker: Arc<RwLock<PartTracker>>, worker: usize) -> Self {
        Self {
            tracker,
            active: Vec::new(),
            worker,
            drop_tx: None,
        }
    }

    fn with_release_tx(
        tracker: Arc<RwLock<PartTracker>>,
        worker: usize,
        drop_tx: DropReleaseTx,
    ) -> Self {
        Self {
            tracker,
            active: Vec::new(),
            worker,
            drop_tx: Some(drop_tx),
        }
    }

    /// Publish what this worker currently has requested and unreceived, so other
    /// workers cutting a block list can order around it.
    async fn publish_in_flight(
        &self,
        outstanding: &[OutstandingRange],
        pipelined: Option<&PipelinedNext>,
    ) {
        let ranges: Vec<(u64, u64)> = outstanding
            .iter()
            .chain(pipelined.into_iter().flat_map(|p| p.outstanding_ranges.iter()))
            .map(|r| (r.start, r.end))
            .collect();
        self.tracker
            .write()
            .await
            .publish_in_flight_requests(self.worker, ranges);
    }

    /// Claim `part_idx` for this source. Idempotent per guard.
    async fn claim(&mut self, part_idx: usize) {
        if self.active.contains(&part_idx) {
            return;
        }
        self.tracker.write().await.claim_in_progress(part_idx);
        self.active.push(part_idx);
    }

    /// [`Self::claim`] while the caller already holds the tracker write guard,
    /// so choosing an unclaimed part and claiming it cannot be interleaved.
    fn claim_locked(&mut self, part_idx: usize, tracker: &mut PartTracker) {
        if self.active.contains(&part_idx) {
            return;
        }
        tracker.claim_in_progress(part_idx);
        self.active.push(part_idx);
    }

    /// Release this source's claim on `part_idx` while the caller already
    /// holds the tracker write guard, so the release lands in the same
    /// critical section as the surrounding gap-map update.
    fn release_locked(&mut self, part_idx: usize, tracker: &mut PartTracker) {
        if let Some(pos) = self.active.iter().position(|&p| p == part_idx) {
            self.active.swap_remove(pos);
            tracker.release_in_progress(part_idx);
        }
    }
}

/// Release tracker claims from `Drop` without fire-and-forget tasks.
///
/// A leaked in-progress claim or write reservation is a gap no worker can
/// fill. `try_write` is the fast path; otherwise block until the lock is
/// available. Never spawn a detached task from Drop.
fn release_tracker_claims<T, F>(tracker: &Arc<RwLock<PartTracker>>, claims: T, apply: F)
where
    F: FnOnce(&mut PartTracker, T),
{
    if let Ok(mut t) = tracker.try_write() {
        apply(&mut t, claims);
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| {
            handle.block_on(async {
                let mut t = tracker.write().await;
                apply(&mut t, claims);
            });
        });
        return;
    }
    tracing::warn!("release_tracker_claims: no tokio runtime and tracker busy; leaking claim");
}

fn release_chunk_frequency(chunk_sel: Arc<RwLock<ChunkSelector>>, avail: Vec<bool>) {
    if let Ok(mut sel) = chunk_sel.try_write() {
        sel.remove_source(&avail);
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| {
            handle.block_on(async {
                chunk_sel.write().await.remove_source(&avail);
            });
        });
        return;
    }
    tracing::warn!(
        "WireAvailabilityGuard: no runtime and chunk selector busy; leaking source frequency"
    );
}

impl Drop for InProgressGuard {
    fn drop(&mut self) {
        let to_clear = std::mem::take(&mut self.active);
        let worker = self.worker;
        if let Some(tx) = &self.drop_tx {
            if tx
                .send(DropReleaseOp::InProgress {
                    parts: to_clear.clone(),
                    worker,
                })
                .is_ok()
            {
                return;
            }
        }
        release_tracker_claims(&self.tracker, to_clear, move |t, parts| {
            for p in parts {
                t.release_in_progress(p);
            }
            t.clear_in_flight_requests(worker);
        });
    }
}

/// RAII holder for the gap sub-ranges one source worker has taken out of
/// circulation while it writes them to disk.
///
/// The tracker write guard used to span `PartFileWriter::write().await` so
/// that no other worker could claim the same gap between the
/// `fillable_subranges` snapshot and the commit. But that write is an mpsc
/// round-trip to a single per-file writer thread whose FIFO also carries
/// other workers' `sync_data()` and 9.28 MB `hash_part_md4()` operations, so
/// the exclusive hold could last an unrelated fsync or MD4 — and every
/// tracker reader, including the main network event loop, queued behind it.
///
/// A reservation keeps the same anti-double-write invariant without the long
/// hold: reserved sub-ranges are invisible to every other worker's
/// `reserve_write_subranges` until they are committed or released. Releasing
/// is mandatory on EVERY exit path — a leaked reservation is a gap no worker
/// is ever allowed to fill again — hence RAII, mirroring `InProgressGuard`.
struct WriteReservation {
    tracker: Arc<RwLock<PartTracker>>,
    reserved: Vec<(u64, u64)>,
    drop_tx: Option<DropReleaseTx>,
}

impl WriteReservation {
    #[cfg(test)]
    async fn acquire(tracker: &Arc<RwLock<PartTracker>>, start: u64, end: u64) -> Self {
        Self::acquire_with_release(tracker, start, end, None).await
    }

    async fn acquire_with_release(
        tracker: &Arc<RwLock<PartTracker>>,
        start: u64,
        end: u64,
        drop_tx: Option<DropReleaseTx>,
    ) -> Self {
        let reserved = tracker.write().await.reserve_write_subranges(start, end);
        Self {
            tracker: tracker.clone(),
            reserved,
            drop_tx,
        }
    }

    fn ranges(&self) -> &[(u64, u64)] {
        &self.reserved
    }

    /// Commit the first `committed` sub-ranges (the ones that reached disk —
    /// writes stop at the first failure, so the successes are always a
    /// prefix) and hand the rest back, in one short critical section.
    /// Returns the bytes the commit transitioned from missing to present.
    async fn finish(&mut self, committed: usize) -> u64 {
        if self.reserved.is_empty() {
            return 0;
        }
        // Take the lock BEFORE moving the ranges out of `self`. If this task is
        // aborted while parked on the write lock, `Drop` has to still find them
        // in `self.reserved` to release — taking them first meant the local
        // vector died with the dropped future and `Drop` saw an empty set, so
        // the reservation leaked and left a gap no worker is ever allowed to
        // fill again (see this struct's doc comment).
        let mut t = self.tracker.write().await;
        let reserved = std::mem::take(&mut self.reserved);
        let mut newly_written = 0u64;
        for (i, &(gs, ge)) in reserved.iter().enumerate() {
            if i < committed {
                newly_written = newly_written.saturating_add(t.commit_write_reservation(gs, ge));
            } else {
                t.release_write_reservation(gs, ge);
            }
        }
        newly_written
    }
}

impl Drop for WriteReservation {
    fn drop(&mut self) {
        if self.reserved.is_empty() {
            return;
        }
        let to_release = std::mem::take(&mut self.reserved);
        if let Some(tx) = &self.drop_tx {
            if tx
                .send(DropReleaseOp::WriteRanges(to_release.clone()))
                .is_ok()
            {
                return;
            }
        }
        release_tracker_claims(&self.tracker, to_release, |t, ranges| {
            for (s, e) in ranges {
                t.release_write_reservation(s, e);
            }
        });
    }
}

/// Outcome of one reserve → write → commit cycle over a received block.
struct GapWriteOutcome {
    /// Sub-ranges that reached disk and were committed to the gap map.
    written_subranges: Vec<(u64, u64)>,
    /// Bytes the commit transitioned from missing to present.
    newly_written: u64,
    /// Cleared when a non-ENOSPC write error aborted the remaining
    /// sub-ranges. Earlier successes are still committed.
    write_ok: bool,
    /// Set on ENOSPC. The caller raises its own `stage:insufficient_disk`
    /// error — after the commit has already run, so bytes that did reach
    /// disk are never left unrepresented in the gap map.
    disk_full: Option<String>,
}

/// Write the still-missing sub-ranges of a received block with NO tracker
/// lock held across the disk I/O. `label` distinguishes the compressed
/// variant in the log line.
async fn write_gap_subranges_ms(
    tracker: &Arc<RwLock<PartTracker>>,
    output: &super::write_coordinator::PartFileWriter,
    start: u64,
    data: &[u8],
    src_idx: usize,
    label: &str,
    drop_tx: Option<&DropReleaseTx>,
) -> GapWriteOutcome {
    let end = start.saturating_add(data.len() as u64);
    let mut reservation =
        WriteReservation::acquire_with_release(tracker, start, end, drop_tx.cloned()).await;
    let mut written_subranges = Vec::with_capacity(reservation.ranges().len());
    let mut write_ok = true;
    let mut disk_full = None;

    for &(gs, ge) in reservation.ranges() {
        let off = (gs - start) as usize;
        let len = (ge - gs) as usize;
        match output.write(gs, data[off..off + len].to_vec()).await {
            Ok(()) => written_subranges.push((gs, ge)),
            Err(e) => {
                tracing::warn!(
                    "source {src_idx}: {label}disk write failed at start={gs} ({len} bytes): {e}"
                );
                if e.kind() == std::io::ErrorKind::StorageFull
                    || super::transfer::is_disk_full_error(&e.to_string())
                {
                    disk_full = Some(e.to_string());
                } else {
                    write_ok = false;
                }
                break;
            }
        }
    }

    let newly_written = reservation.finish(written_subranges.len()).await;
    GapWriteOutcome {
        written_subranges,
        newly_written,
        write_ok,
        disk_full,
    }
}

/// A source that can provide parts of a file.
#[derive(Debug, Clone)]
pub struct DownloadSource {
    pub peer_ip: String,
    pub peer_port: u16,
    pub available_parts: Vec<bool>,
    /// Remote peer's user hash -- when set, outgoing TCP obfuscation is attempted.
    pub peer_user_hash: Option<[u8; 16]>,
    pub peer_connect_options: Option<u8>,
}

/// Coordinates downloading a single file from multiple sources.
/// Each source downloads different parts to maximize throughput.
pub struct MultiSourceDownload {
    pub transfer_id: String,
    pub file_hash: [u8; 16],
    pub file_name: String,
    pub file_size: u64,
    pub sources: Vec<DownloadSource>,
    pub download_folders: crate::storage::part_folders::SharedDownloadFolders,
    pub user_hash: [u8; 16],
    /// Read when each connection opens, so a rename mid-download is what
    /// every later session announces.
    pub nickname: Arc<tokio::sync::RwLock<String>>,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub bandwidth_limiter: Arc<BandwidthLimiter>,
    pub control: Arc<TransferControl>,
    pub source_manager: Option<Arc<RwLock<SourceManager>>>,
    pub comment_manager: Option<Arc<RwLock<CommentManager>>>,
    pub credit_manager: Option<Arc<RwLock<CreditManager>>>,
    pub shared_buddy_info: Option<super::upload::SharedBuddyInfo>,
    pub obfuscation_enabled: bool,
    pub server_addr: Option<SocketAddr>,
    /// Channel for receiving new sources discovered during the download
    pub new_source_rx: Option<mpsc::Receiver<DownloadSource>>,
    /// Parallel injection channel for sources that arrive *with an
    /// already-handshaked TCP stream* — typically a LowID peer that
    /// reached us via KAD or server callback. Routed to the
    /// "skip connect+Hello, use this stream" code path in
    /// `download_parts_from_source`. Separate from `new_source_rx`
    /// because the payload type (carries a `Box<dyn AsyncRead/Write>`)
    /// is fundamentally different from the lightweight metadata
    /// `DownloadSource` and we don't want to perturb the dozens of
    /// existing send sites that operate on the metadata channel.
    /// Stays `None` for downloads that never receive a callback.
    pub new_established_rx: Option<mpsc::Receiver<EstablishedSource>>,
    pub ed2k_limits: Ed2kDownloadLimits,
    /// Our Ember identity hash, sent in EmuleInfo for friend identification
    pub ember_hash: [u8; 16],
    /// Our Ed25519 public key, advertised in `OP_EMBER_HELLO` so peer
    /// uploaders can cryptographically bind our `ember_hash` to a key
    /// we control (`verify_ember_hash_binding`).
    pub ed25519_public_key: [u8; 32],
    /// Our Ed25519 secret key, for key-link proofs (`super::key_link`) and
    /// the feed worker's direct QUIC and secure dials; never serialized to
    /// the network or the DB. Kept alongside the struct so each download
    /// task has it without round-tripping through shared state.
    pub ed25519_secret_key: [u8; 32],
    /// Live friend user-hash set for detecting friend connections
    pub friend_hashes: Option<Arc<RwLock<std::collections::HashSet<[u8; 16]>>>>,
    /// Pre-built Ember Peer Exchange payload (shared across tasks, read-only).
    pub ember_payload: crate::network::ember::SharedEmberPayload,
    /// Generation counter for detecting payload changes (for periodic re-sends).
    pub ember_payload_generation: crate::network::ember::EmberPayloadGeneration,
    /// IP filter for blocking known-bad ranges on SX receive
    pub ip_filter: Option<crate::network::kad::ip_filter::SharedIpFilter>,
    /// Banned peer IPs for rejecting SX sources
    pub banned_ips: Option<super::upload::SharedBannedIps>,
    /// Our external IP for self-source prevention
    pub external_ip: Option<std::net::Ipv4Addr>,
    /// Shared pending AICH recovery retries
    pub aich_pending: Option<super::transfer::SharedAichPending>,
    /// Trusted AICH master from EPX / `aich_cache` when known before any
    /// peer HashSet2 arrives. Seeded into recovery so we do not wait for
    /// a first wire pin when a verified root is already available.
    pub trusted_aich_master: Option<[u8; 20]>,
    /// AICH master explicitly supplied by the user-selected link/collection.
    /// Unlike opportunistic EPX/cache roots this must match the final bytes
    /// before preview or completion.
    pub expected_aich_master: Option<[u8; 20]>,
    /// GeoIP reader for country code lookups
    pub geoip: crate::geoip::GeoIpReader,
    /// Shared registry so the shutdown path can save our tracker
    pub tracker_registry: Option<SharedTrackerRegistry>,
    /// Expected Ember content BLAKE3 (slice 18). All-zero skips verify.
    pub ember_file_hash: [u8; 32],
    /// Lock-free counter the per-source workers bump on every
    /// peer-to-peer Source Exchange packet they send or receive
    /// (`OP_REQUESTSOURCES` / `OP_ANSWERSOURCES`). Ember EPX is
    /// counted on `epx_overhead`. Drained into the Source Exchange
    /// overhead row.
    pub sx_overhead: crate::storage::statistics::SharedSxOverheadCounters,
    /// Ember Peer Exchange (`OP_EMBER_SOURCEEXCHANGE`) wire bytes.
    /// Drained into `OverheadCategory::Epx`.
    pub epx_overhead: crate::storage::statistics::SharedSxOverheadCounters,
    /// Same idea as `sx_overhead`, but for file-open/queue handshake bytes
    /// (hashset request/answer, StartUploadReq/AcceptUploadReq/QueueFull/
    /// QueueRanking). Drained into `OverheadCategory::FileRequest`.
    pub file_req_overhead: crate::storage::statistics::SharedFileReqOverheadCounters,
}

async fn check_control(control: &TransferControl) -> anyhow::Result<()> {
    if control.is_cancelled() {
        anyhow::bail!("cancelled by user");
    }
    // Pause tears the worker down (PauseDownload aborts the parent). Do not
    // busy-wait here — that parked the parent forever and left children
    // holding sockets until a hard JoinHandle abort (N3).
    if control.is_paused() {
        anyhow::bail!("cancelled while paused");
    }
    Ok(())
}

/// Per-source ENOSPC is not a peer fault — it is transfer-level Insufficient.
/// Source tasks set this flag; the parent bails so `DownloadEvent::Failed`
/// can run `mark_download_insufficient` instead of retrying forever.
fn note_disk_full(flag: &AtomicBool, err: &anyhow::Error) {
    if super::transfer::is_disk_full_error(&err.to_string()) {
        flag.store(true, Ordering::Relaxed);
    }
}

fn disk_full_hit(flag: &AtomicBool) -> bool {
    flag.load(Ordering::Relaxed)
}

/// Resolves once a source task has found the disk full.
async fn wait_for_disk_full(flag: &AtomicBool) {
    while !disk_full_hit(flag) {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// Resolves once there is nothing left for a retry round to do: the file is
/// complete, by a stream adopted or a source dialled between rounds, or the
/// disk is full.
async fn wait_for_rounds_moot(tracker: &Arc<RwLock<PartTracker>>, disk_full: &AtomicBool) {
    while !disk_full_hit(disk_full) && !tracker.read().await.all_complete_and_settled() {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

fn disk_full_error() -> anyhow::Error {
    anyhow::anyhow!("stage:insufficient_disk disk write failed")
}

/// Grace window a per-source task gets, after its control is cancelled, to
/// shut down gracefully on its own before the outer task `select!` force-drops
/// it.
///
/// eMule's `CPartFile::PauseFile` (which `StopFile` calls) walks its source
/// list and sends `OP_CANCELTRANSFER` to every peer it is actively downloading
/// from, so the uploader frees our slot immediately instead of waiting to
/// notice a vanished TCP socket. Our per-source download lives inside
/// `download_parts_from_source`; when it is actively in the data-receive loop
/// it reacts to cancellation by sending that same packet and then returning.
/// The outer `select!` that races the whole future against `wait_cancelled()`
/// would otherwise drop the future mid-send, so this backstop waits a short,
/// bounded window first. If the task is parked in a phase that cannot send the
/// packet (TCP connect / handshake — where the peer isn't an active uploader
/// anyway), the function will not return on its own and this still force-drops
/// it within the grace window, keeping Stop/Cancel near-immediate.
/// Wait until every source task has returned, or until the file is complete
/// and settled, in which case the rest are aborted.
///
/// A source waiting in a remote queue may not return for up to
/// `queue_wait_secs`. Checked once before waiting, a file another source
/// finished meanwhile sat unverified at 100% until then. That only holds
/// while a queued source holds no part claim: `download_parts_from_source`
/// claims a part only once the peer has granted a slot, and releases every
/// queued-ahead claim before an in-session re-queue wait.
async fn wait_for_sources_unless_settled<T>(
    tracker: &Arc<RwLock<PartTracker>>,
    handles: &[tokio::task::JoinHandle<T>],
) {
    loop {
        if handles.iter().all(|h| h.is_finished()) {
            return;
        }
        if tracker.read().await.all_complete_and_settled() {
            for h in handles {
                h.abort();
            }
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

async fn cancel_with_grace(control: &TransferControl) {
    // Pause and cancel both tear down the wire transfer; wait for either so
    // per-source tasks exit cooperatively instead of only on hard abort (N1/N3).
    control.wait_cancel_or_pause().await;
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
}

/// Acquire a per-file source permit, aborting immediately on cancel/pause so
/// waiters do not park forever behind pause holders (N4).
async fn acquire_source_permit<'a>(
    budget: &'a SourceConnBudget,
    control: &TransferControl,
) -> anyhow::Result<tokio::sync::SemaphorePermit<'a>> {
    budget.resize(per_download_conn_cap());
    // Kept across rechecks, so a waiting source keeps its place in the queue.
    let acquire = budget.sem.acquire();
    let stop = control.wait_cancel_or_pause();
    tokio::pin!(acquire, stop);
    loop {
        tokio::select! {
            result = &mut acquire => {
                return result.map_err(|_| anyhow::anyhow!("download cancelled"));
            }
            _ = &mut stop => {
                return Err(anyhow::anyhow!("cancelled by user"));
            }
            _ = tokio::time::sleep(SOURCE_BUDGET_RECHECK) => {
                budget.resize(per_download_conn_cap());
            }
        }
    }
}

/// Both permits a dial needs: one of its download's `budget`, then what `slot`
/// waits for, the machine-wide connection slot.
///
/// In that order, so nothing waits for its file's share while holding a
/// machine-wide slot. A file with more sources than its share used to park the
/// rest of them on slots no socket was using, until the listener turned peers
/// away and other downloads could not dial. A dial waiting for its slot keeps
/// only a place among its own file's, and a stream that is already open takes
/// a share if one is free and goes ahead without one, so nothing is held up by
/// that. Both queues are first come, first served, and whoever holds a slot
/// never waits here again, so neither can wait on the other.
async fn share_then_slot<'a, T>(
    budget: &'a SourceConnBudget,
    control: &TransferControl,
    slot: impl std::future::Future<Output = T>,
) -> anyhow::Result<(tokio::sync::SemaphorePermit<'a>, T)> {
    let share = acquire_source_permit(budget, control).await?;
    let slot = slot.await;
    check_control(control).await?;
    Ok((share, slot))
}

/// How a source session that did not fail ended, which sets the peer's redial
/// cooldown in the retry rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEnd {
    /// It delivered what it was asked for, or never got as far as asking.
    Finished,
    /// It was given up before the peer was asked for the file, for something
    /// that passes: it does not count as an ask.
    NotAsked,
    /// We are on the peer's queue: it rotated us out (`OP_OUTOFPARTREQS`)
    /// and did not take us back before the in-session wait ran out.
    Queued,
    /// The peer holds nothing we still need.
    NoNeededParts,
}

/// Per-peer redial cooldown class, keyed by what the last session with it
/// came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CooldownKind {
    /// Never queued us, or failed before it could: eMule's `MIN_REQUESTTIME`.
    /// Uploaders ban a user hash that re-asks faster.
    Unknown,
    /// Queued us: eMule's `FILEREASKTIME` (`DownloadClient.cpp:1889`).
    Queued,
    /// Had nothing we need: eMule re-asks those at twice `FILEREASKTIME`.
    NoNeededParts,
}

impl CooldownKind {
    fn cooldown(self) -> std::time::Duration {
        let secs = match self {
            CooldownKind::Unknown => super::dead_sources::MIN_REQUESTTIME_SECS,
            CooldownKind::Queued => super::dead_sources::FILEREASKTIME_SECS,
            CooldownKind::NoNeededParts => 2 * super::dead_sources::FILEREASKTIME_SECS,
        };
        std::time::Duration::from_secs(secs as u64)
    }
}

/// The cooldown a source task's ending earns its peer, or `None` when the
/// ending says nothing about when to ask it again.
fn cooldown_for_session_end(result: &anyhow::Result<SessionEnd>) -> Option<CooldownKind> {
    match result {
        Ok(SessionEnd::Finished | SessionEnd::NotAsked) => None,
        Ok(SessionEnd::Queued) => Some(CooldownKind::Queued),
        Ok(SessionEnd::NoNeededParts) => Some(CooldownKind::NoNeededParts),
        Err(e) => {
            let error = e.to_string();
            if super::transfer::is_no_needed_parts_error(&error) {
                Some(CooldownKind::NoNeededParts)
            } else if super::transfer::is_queue_state_error(&error) {
                Some(CooldownKind::Queued)
            } else {
                None
            }
        }
    }
}

/// What source tasks learned about their peers, read by the retry rounds.
#[derive(Default)]
struct SourceOutcomes {
    /// Cooldowns earned since the last round took them.
    cooldowns: HashMap<(String, u16), CooldownKind>,
    /// Peers that answered they do not share the file. Not asked again by
    /// this worker.
    no_file: HashSet<(String, u16)>,
    /// Peers whose last dial asked them nothing, with when they may be dialled
    /// again, in place of the cooldown that dial started.
    not_asked: HashMap<(String, u16), std::time::Instant>,
}

/// How soon a peer whose dial asked it nothing is dialled again: whatever
/// ended the dial may still stand.
const NOT_ASKED_REDIAL: std::time::Duration = std::time::Duration::from_secs(60);

type SharedSourceOutcomes = Arc<std::sync::Mutex<SourceOutcomes>>;

fn note_session_end(
    outcomes: &SharedSourceOutcomes,
    ip: &str,
    port: u16,
    result: &anyhow::Result<SessionEnd>,
) {
    let mut outcomes = outcomes.lock().unwrap_or_else(|p| p.into_inner());
    let key = (ip.to_string(), port);
    if let Err(e) = result {
        if super::transfer::is_no_file_error(&e.to_string()) {
            const MAX_NO_FILE_PEERS: usize = 8_192;
            if outcomes.no_file.len() < MAX_NO_FILE_PEERS {
                outcomes.no_file.insert(key.clone());
            }
        }
    }
    if matches!(result, Ok(SessionEnd::NotAsked)) {
        outcomes.not_asked.insert(key.clone(), std::time::Instant::now() + NOT_ASKED_REDIAL);
    } else {
        outcomes.not_asked.remove(&key);
    }
    if let Some(kind) = cooldown_for_session_end(result) {
        outcomes.cooldowns.insert(key, kind);
    }
}

fn peer_lacks_file(outcomes: &SharedSourceOutcomes, ip: &str, port: u16) -> bool {
    outcomes
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .no_file
        .contains(&(ip.to_string(), port))
}

/// How long a retry round leaves `source` alone apart from its own cooldown:
/// what is left of `MIN_REQUESTTIME` since we last asked it, or a minute while
/// a connection with it is open or another of our downloads holds its queue.
/// Assigned then it would be skipped undialled and use up the round.
fn peer_hold_off(source: &DownloadSource, file_hash: &[u8; 16]) -> std::time::Duration {
    let Ok(ip) = source.peer_ip.parse::<Ipv4Addr>() else {
        return std::time::Duration::ZERO;
    };
    let (user_hash, port) = (source.peer_user_hash, source.peer_port);
    let asked = peer_sessions::upload_request_wait(user_hash, ip, &[port], file_hash).unwrap_or_default();
    let taken = peer_sessions::is_busy(user_hash, ip, port)
        || peer_sessions::queued_for_other_file(user_hash, ip, &[port], file_hash).is_some();
    if taken {
        asked.max(NOT_ASKED_REDIAL)
    } else {
        asked
    }
}

/// Whether a source handed over while the run's other sources are at work may
/// be dialled there and then. The gates of a retry round: the peer shares the
/// file, its redial cooldown is over, and it was not sent an upload request
/// within `MIN_REQUESTTIME`. One turned away here is remembered for a round.
fn may_dial_on_arrival(
    history: &HashMap<(String, u16), (std::time::Instant, CooldownKind)>,
    outcomes: &SharedSourceOutcomes,
    source: &DownloadSource,
    file_hash: &[u8; 16],
) -> bool {
    let key = (source.peer_ip.clone(), source.peer_port);
    // Not taken into the history before the next round starts.
    let (earned, not_asked) = {
        let outcomes = outcomes.lock().unwrap_or_else(|p| p.into_inner());
        if outcomes.no_file.contains(&key) {
            return false;
        }
        (outcomes.cooldowns.get(&key).copied(), outcomes.not_asked.get(&key).copied())
    };
    let cooled = match not_asked {
        Some(again_at) => std::time::Instant::now() >= again_at,
        None => history
            .get(&key)
            .is_none_or(|(at, kind)| at.elapsed() >= earned.unwrap_or(*kind).cooldown()),
    };
    cooled
        && source.peer_ip.parse::<Ipv4Addr>().is_ok_and(|ip| {
            peer_sessions::upload_request_wait(source.peer_user_hash, ip, &[source.peer_port], file_hash)
                .is_none()
        })
}

/// Tell the network loop that a source it handed over is not being dialled, so
/// that it is offered again in a minute; unsaid, its row reads as on its way
/// to a dial. One that lacks the file is not wanted back.
async fn release_handed_over(
    event_tx: &mpsc::Sender<DownloadEvent>,
    transfer_id: &str,
    outcomes: &SharedSourceOutcomes,
    source: &DownloadSource,
) {
    if peer_lacks_file(outcomes, &source.peer_ip, source.peer_port) {
        return;
    }
    let _ = event_tx
        .send(DownloadEvent::SourceDetail {
            transfer_id: transfer_id.to_string(),
            ip: source.peer_ip.clone(),
            port: source.peer_port,
            status: "parts_busy".to_string(),
            queue_rank: None,
            speed: 0,
            transferred: 0,
            client_software: String::new(),
            peer_name: String::new(),
            failure_kind: None,
            available_parts: None,
            total_parts: None,
            country_code: None,
        })
        .await;
}

/// Take a source handed over while the run's other sources are at work: `Some`
/// when it is to be dialled now, otherwise it is given back. Remembered for
/// the rounds either way.
async fn take_handed_over(
    source: DownloadSource,
    injected: &mut Vec<DownloadSource>,
    history: &HashMap<(String, u16), (std::time::Instant, CooldownKind)>,
    outcomes: &SharedSourceOutcomes,
    file_hash: &[u8; 16],
    event_tx: &mpsc::Sender<DownloadEvent>,
    transfer_id: &str,
) -> Option<DownloadSource> {
    remember_injected_source(injected, source.clone());
    if may_dial_on_arrival(history, outcomes, &source, file_hash) {
        return Some(source);
    }
    release_handed_over(event_tx, transfer_id, outcomes, &source).await;
    None
}

/// Outcome of an in-session re-queue attempt after `OP_OUTOFPARTREQS`.
/// `Promoted` means the peer accepted us back into an active upload
/// slot on the same TCP connection — caller should reset per-session
/// state and re-enter the per-part loop. Any other variant means the
/// session is dead and the caller should fall through to clean exit
/// (`OP_END_OF_DOWNLOAD` + TCP close).
enum InSessionRequeueResult {
    /// Peer sent `OP_ACCEPTUPLOADREQ` — we have a fresh slot.
    Promoted,
    /// Peer responded with `OP_QUEUEFULL` (no room in their queue) or
    /// the timeout elapsed without promotion.
    Timeout(String),
    /// TCP read failed mid-wait — connection is gone.
    Disconnected(String),
    /// Other sources finished the file while we waited.
    FileComplete,
    /// The peer said it no longer has the file (`OP_FILEREQANSNOFIL`), as
    /// one does whose download of it was cancelled.
    NoFile,
}

/// Wait on the SAME TCP connection that just signalled `OP_OUTOFPARTREQS`
/// for the peer to hand us the next slot. Waits up to `timeout_secs` for
/// the peer to either:
///   * promote us with `OP_ACCEPTUPLOADREQ` → `Promoted`
///   * reject us with `OP_QUEUEFULL` → `Timeout`
///   * say it no longer has `file_hash` (`OP_FILEREQANSNOFIL`) → `NoFile`
///   * stay silent past the deadline → `Timeout`
///   * close the TCP socket → `Disconnected`
///
/// Nothing is sent. The uploader re-queues us itself when it rotates us
/// out (`SendOutOfPartReqsAndAddToWaitingQueue`, UploadClient.cpp:487-500,
/// and our own uploader after `OP_OUTOFPARTREQS`), and eMule's downloader
/// only moves to `DS_ONQUEUE` (ListenSocket.cpp:583-589). A fresh
/// `OP_STARTUPLOADREQ` here reaches `AddRequestCount` (UploadQueue.cpp:528)
/// and, inside `MIN_REQUESTTIME` of our previous ask, is a strike toward
/// eMule's `BADCLIENTBAN` "Aggressive behaviour" ban.
///
/// An idle eMule socket times out after `CONNECTION_TIMEOUT` (40 s), so a
/// disconnect here is the normal outcome and we stay on its queue; the
/// uploader dials us (or we reask) when our turn comes.
async fn try_in_session_requeue<R>(
    reader: &mut R,
    file_hash: &[u8; 16],
    timeout_secs: u64,
    control: &TransferControl,
    tracker: &Arc<RwLock<PartTracker>>,
) -> InSessionRequeueResult
where
    R: AsyncReadExt + Unpin + ?Sized,
{
    use super::messages::*;

    let queue_start = std::time::Instant::now();
    loop {
        if let Err(e) = check_control(control).await {
            return InSessionRequeueResult::Disconnected(format!("cancelled: {e:#}"));
        }
        if tracker.read().await.all_complete() {
            return InSessionRequeueResult::FileComplete;
        }
        let elapsed = queue_start.elapsed().as_secs();
        if elapsed >= timeout_secs {
            return InSessionRequeueResult::Timeout(format!(
                "no OP_ACCEPTUPLOADREQ within {timeout_secs}s"
            ));
        }
        let poll_secs = timeout_secs.saturating_sub(elapsed).clamp(1, 5);
        let result = read_packet_within_ms(
            reader,
            std::time::Duration::from_secs(poll_secs),
            std::time::Duration::from_secs(HANDSHAKE_READ_TIMEOUT_SECS),
        )
        .await;
        let (proto, opcode, _payload) = match result {
            Ok(Some(p)) => p,
            Ok(None) => continue,
            Err(e) => {
                return InSessionRequeueResult::Disconnected(format!(
                    "read failed during re-queue: {e:#}"
                ));
            }
        };
        if proto == OP_EDONKEYHEADER && opcode == OP_ACCEPTUPLOADREQ {
            return InSessionRequeueResult::Promoted;
        }
        if proto == OP_EMULEPROT && opcode == OP_QUEUEFULL {
            return InSessionRequeueResult::Timeout("peer queue is full".to_string());
        }
        if proto == OP_EDONKEYHEADER && opcode == OP_FILEREQANSNOFIL && _payload.get(..16) == Some(&file_hash[..]) {
            return InSessionRequeueResult::NoFile;
        }
        // Anything else (queue-rank updates, comment packets, EPX
        // re-sends, etc.) is just noise during the re-queue wait —
        // ignore and keep waiting for OP_ACCEPTUPLOADREQ.
    }
}

/// Recompute a fresh `part_queue` for an in-session re-queue, picking
/// one part as a seed (cross-part pipelining + post-iteration extend
/// will grow it from there). Mirrors the same two-stage selection
/// (strict, then relaxed fallback) used by the initial assignment and
/// `pre_pipeline_next_part_ms`.
async fn seed_fresh_part_queue_after_requeue(
    chunk_sel: &Option<Arc<RwLock<ChunkSelector>>>,
    tracker: &Arc<RwLock<PartTracker>>,
    source_available: &[bool],
    control: &Arc<TransferControl>,
) -> Vec<usize> {
    let Some(cs) = chunk_sel.as_ref() else {
        return Vec::new();
    };
    let cs = cs.read().await;

    let (completed, in_prog, remaining, part_count, gap_bytes) = {
        let t = tracker.read().await;
        (
            t.completed_parts().to_vec(),
            t.in_progress_flags(),
            t.remaining_count(),
            t.part_count,
            t.part_gap_bytes_vec(),
        )
    };
    if remaining == 0 {
        return Vec::new();
    }
    let avail = if source_available.is_empty() {
        vec![true; part_count]
    } else {
        source_available.to_vec()
    };
    let pp = control.is_preview_priority();
    let prefer_higher = remaining <= 3 && part_count > 1;
    let active: Vec<usize> = in_prog
        .iter()
        .enumerate()
        .filter(|(_, &ip)| ip)
        .map(|(i, _)| i)
        .collect();

    let mut next_part = cs.select_part(
        &completed,
        &in_prog,
        &avail,
        &active,
        &gap_bytes,
        pp,
        prefer_higher,
    );
    if next_part.is_none() {
        let no_in_progress = vec![false; part_count];
        next_part = cs.select_part(
            &completed,
            &no_in_progress,
            &avail,
            &active,
            &gap_bytes,
            pp,
            prefer_higher,
        );
    }
    next_part.map(|p| vec![p]).unwrap_or_default()
}

impl MultiSourceDownload {
    /// Run the multi-source download.
    ///
    /// Thin panic-isolating wrapper around [`Self::run_inner`]. Download workers
    /// are spawned detached, so a panic escaping here would silently kill the
    /// task without emitting a `Failed` event — leaving the transfer stuck
    /// "active" in the UI and leaking its handle/source state. Converting the
    /// panic to an `Err` lets each caller's existing failure path clean up.
    /// Mirrors the upload server's `catch_unwind` in `upload.rs`.
    pub async fn run(self, event_tx: mpsc::Sender<DownloadEvent>) -> anyhow::Result<()> {
        match std::panic::AssertUnwindSafe(self.run_inner(event_tx))
            .catch_unwind()
            .await
        {
            Ok(result) => result,
            Err(panic) => {
                let msg = panic
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic".to_string());
                Err(anyhow::anyhow!(
                    "multi-source download worker panicked: {msg}"
                ))
            }
        }
    }

    async fn run_inner(mut self, event_tx: mpsc::Sender<DownloadEvent>) -> anyhow::Result<()> {
        let max_dl = self.ed2k_limits.max_download_bytes;
        if self.file_size > max_dl {
            anyhow::bail!(
                "file size {} exceeds maximum allowed ({})",
                self.file_size,
                max_dl
            );
        }

        if self.file_size == 0 {
            if self.file_hash != super::hash::empty_ed2k_file_md4() {
                anyhow::bail!(
                    "zero-byte ed2k file requires file hash {}",
                    hex::encode(super::hash::empty_ed2k_file_md4())
                );
            }
            if let Some(expected_aich) = self.expected_aich_master {
                use sha1::Digest;
                let actual: [u8; 20] = sha1::Sha1::digest([]).into();
                if actual != expected_aich {
                    anyhow::bail!(
                        "Expected AICH hash mismatch: expected {}, got {}",
                        hex::encode(expected_aich),
                        hex::encode(actual)
                    );
                }
            }
            let _ = event_tx
                .send(DownloadEvent::SourcesUpdate {
                    transfer_id: self.transfer_id.clone(),
                    total: self.sources.len() as u32,
                    active: 0,
                    queued: 0,
                })
                .await;
            let _ = event_tx
                .send(DownloadEvent::Verifying {
                    transfer_id: self.transfer_id.clone(),
                })
                .await;
            let zero_name = crate::sharing::name_tag::completed_download_name(
                &self
                    .control
                    .seal_pending_rename()
                    .unwrap_or_else(|| self.file_name.clone()),
            );
            let download_dir = self.download_folders.read().current.clone();
            let zero_final = super::transfer::finalize_zero_ed2k_file(
                &self.transfer_id,
                &zero_name,
                self.file_hash,
                &download_dir,
            )
            .await?;
            let _ = event_tx
                .send(DownloadEvent::Progress {
                    transfer_id: self.transfer_id.clone(),
                    downloaded: 0,
                    transferred: None,
                    total: 0,
                })
                .await;
            let _ = event_tx
                .send(DownloadEvent::Completed {
                    transfer_id: self.transfer_id.clone(),
                    final_path: Some(zero_final.to_string_lossy().into_owned()),
                    part_hashes: Vec::new(),
                    ember_verified: false,
                    generation: Some(self.control.generation()),
                })
                .await;
            return Ok(());
        }

        if no_source_can_ever_arrive(
            self.sources.is_empty(),
            self.new_source_rx.is_some(),
            self.new_established_rx.is_some(),
        ) {
            anyhow::bail!("no sources available");
        }

        if self.control.is_cancelled() {
            anyhow::bail!("cancelled by user");
        }

        info!(
            "Starting multi-source download of {} from {} sources",
            hex::encode(self.file_hash),
            self.sources.len()
        );

        let (part_root, temp_dir) =
            super::transfer::prepare_part_dir(&self.download_folders, &self.transfer_id).await?;
        let allowed_roots = vec![part_root.to_string_lossy().into_owned()];

        let part_path = temp_dir.join(format!("{}.part", self.transfer_id));
        let file_size = self.file_size;
        let load_path = part_path.clone();
        let expected_file_hash = self.file_hash;
        let mut pt = tokio::task::spawn_blocking(move || {
            PartTracker::new_with_identity(file_size, &load_path, expected_file_hash)
        })
        .await
        .map_err(|e| anyhow::anyhow!("part tracker load task failed: {e}"))?;
        pt.set_file_hash(self.file_hash);
        pt.set_file_name(&self.file_name);
        super::transfer::apply_control_rename(&self.control, &mut pt);
        let tracker = Arc::new(RwLock::new(pt));

        let _tracker_registry_guard = self.tracker_registry.as_ref().map(|registry| {
            registry
                .lock()
                .insert(self.transfer_id.clone(), tracker.clone());
            TrackerRegistryGuard {
                registry: registry.clone(),
                transfer_id: self.transfer_id.clone(),
                tracker: tracker.clone(),
            }
        });

        // If .part.met shows progress but the .part file is missing, the tracker
        // is stale (e.g. user deleted the file manually).  Reset so we don't get
        // stuck in an infinite retry loop trying to open a nonexistent file.
        {
            let needs_reset = {
                let t = tracker.read().await;
                t.completed_bytes() > 0 && !part_path.exists()
            };
            if needs_reset {
                warn!(
                    "Part tracker shows progress but .part file is missing for {} — resetting",
                    self.transfer_id
                );
                let snap = {
                    let mut t = tracker.write().await;
                    *t = PartTracker::new_empty(self.file_size, &part_path);
                    t.set_file_hash(self.file_hash);
                    t.set_file_name(&self.file_name);
                    super::transfer::apply_control_rename(&self.control, &mut t);
                    t.snapshot_for_save()
                };
                spawn_save_snapshot(snap).await;
            }
        }

        // Ensure the output file exists at the right length without truncating an existing
        // non-empty .part when .part.met reports 0 completed bytes (metadata load failure).
        {
            let completed_bytes = tracker.read().await.completed_bytes();
            let pp = part_path.clone();
            let fs = self.file_size;
            let tid = self.transfer_id.clone();
            let allowed = allowed_roots.clone();
            tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                let existing_len = if pp.exists() {
                    std::fs::metadata(&pp)?.len()
                } else {
                    0
                };
                let resuming = completed_bytes > 0 || existing_len > 0;
                if resuming {
                    if completed_bytes == 0 && existing_len > 0 && existing_len != fs {
                        warn!(
                            "Preserving non-empty .part ({existing_len} bytes, expected {fs}) for {tid} while resume metadata shows no completed bytes — \
                             .part.met may be missing or corrupt"
                        );
                    }
                }
                let (_verified, f) = crate::security::filesystem::open_or_create_approved(
                    &pp,
                    &allowed,
                    !resuming,
                )?;
                if !resuming {
                    crate::storage::part_folders::forget_part_allocation(&tid);
                }
                if fs > 0 && f.metadata()?.len() != fs {
                    // Sparse, so the length costs no disk space until data
                    // arrives: a download that never progresses takes none,
                    // and a block far into the file is not preceded by NTFS
                    // writing zeros up to it. A filesystem without sparse
                    // files just takes the length as before.
                    let _ = super::preview::mark_sparse(&f);
                    f.set_len(fs)?;
                }
                if let Ok(allocated) = super::preview::allocated_bytes(&f) {
                    crate::storage::part_folders::note_part_allocation(
                        &tid,
                        allocated,
                        Some(std::time::Instant::now()),
                    );
                }
                Ok(())
            })
            .await
            .map_err(|e| anyhow::anyhow!("spawn_blocking: {e}"))?
            .map_err(|e| {
                super::transfer::download_folder_error("creating the part file", &part_root, e)
            })?;
        }

        let _ = event_tx
            .send(DownloadEvent::PartFileReady {
                transfer_id: self.transfer_id.clone(),
                file_hash: self.file_hash,
                file_size: self.file_size,
                file_name: self.file_name.clone(),
            })
            .await;

        // Publish initial preview-readiness so the UI's Preview button is
        // correct on resume (when the first part is already verified on disk)
        // before any new block arrives. The progress aggregator keeps it fresh
        // as parts verify during the download.
        self.control.set_preview_ready(self.expected_aich_master.is_none() && {
            let t = tracker.read().await;
            let name = super::transfer::completed_download_name(t.file_name(), &self.file_name);
            t.is_preview_ready(&name, self.file_size)
        });

        // Shared rarest-first chunk selector for dynamic part assignment
        let part_count = {
            let t = tracker.read().await;
            t.part_count
        };

        let chunk_selector = {
            let mut cs = ChunkSelector::new(part_count);
            cs.update_frequencies(&self.sources);
            Arc::new(RwLock::new(cs))
        };
        let drop_tx = spawn_drop_release_worker(tracker.clone(), chunk_selector.clone());
        let source_aborts = SourceAbortSet::new();

        let queue_wait_secs = self.ed2k_limits.queue_wait_secs;

        // Pre-assign initial parts to each source using rarest-first.
        // eMule-style: when there are more sources than parts, allow multiple
        // sources to compete for the same part (first to finish wins).
        // Cap at MAX_SOURCES_PER_PART to avoid excessive connections.
        const MAX_SOURCES_PER_PART: usize = 5;
        let mut source_parts: Vec<Vec<usize>> = vec![Vec::new(); self.sources.len()];
        {
            let cs = chunk_selector.read().await;
            let mut assigned: Vec<bool> = vec![false; part_count];
            let mut part_source_count: Vec<usize> = vec![0; part_count];
            let mut active: Vec<usize> = Vec::new();

            {
                let t = tracker.read().await;
                let completed = t.completed_parts();
                for (p, &done) in completed.iter().enumerate() {
                    if done {
                        assigned[p] = true;
                    }
                }
            }

            let preview_prio = self.control.is_preview_priority();
            let (endgame_prefer_avail, gap_bytes, tracker_in_progress) = {
                let t = tracker.read().await;
                (
                    t.remaining_count() <= 3 && part_count > 1,
                    t.part_gap_bytes_vec(),
                    t.in_progress_flags(),
                )
            };

            // First pass: unique part per source where possible (rarest-first).
            //
            // Fix A: peers whose availability we don't yet know (the
            // server-discovery path doesn't populate `available_parts`)
            // used to be fed through the rarity-based selector with a
            // fabricated `vec![true; part_count]`. For small files in
            // the endgame branch that selector would gamble on the
            // rare tail part — and when the peer turned out to not
            // hold it, it would `OP_ACCEPTUPLOADREQ` us and then FIN
            // the TCP connection right after our `OP_REQUESTPARTS`,
            // wasting the whole handshake and the retry cooldown
            // window. Since part 0 is universally held by any peer
            // that has any of the file (it's the first part everyone
            // downloads / shares), deterministically assign the
            // lowest still-needed part to unknown-availability peers
            // so their first handshake reliably produces bytes. The
            // real rarity balancing takes over on the second round,
            // once we've learned the peer's actual bitmap via
            // `OP_FILESTATUS`.
            // `source_parts` is built one entry per source, so iterating it is
            // the same walk as indexing by source.
            for (src_idx, chosen_for_src) in source_parts.iter_mut().enumerate() {
                let src = &self.sources[src_idx];
                let src_is_unknown = src.available_parts.is_empty();

                let chosen_part = if src_is_unknown {
                    (0..part_count).find(|&p| {
                        !assigned[p] && !tracker_in_progress.get(p).copied().unwrap_or(false)
                    })
                } else {
                    cs.select_part(
                        &assigned,
                        &tracker_in_progress,
                        &src.available_parts,
                        &active,
                        &gap_bytes,
                        preview_prio,
                        endgame_prefer_avail,
                    )
                };

                if let Some(p) = chosen_part {
                    chosen_for_src.push(p);
                    part_source_count[p] += 1;
                    assigned[p] = true;
                    active.push(p);
                }
            }

            // Second pass: sources that got no part compete for existing parts
            // (allows multiple sources to try the same part for small files).
            // Uses rarest-first selection with the MAX_SOURCES_PER_PART cap
            // enforced by marking over-subscribed parts as completed.
            //
            // Fix A: same unknown-availability treatment as the first
            // pass — pick the lowest non-excluded part rather than
            // letting the rarity selector re-randomise ties onto a
            // rare tail we don't yet know the peer can serve.
            for (src_idx, chosen_for_src) in source_parts.iter_mut().enumerate() {
                if !chosen_for_src.is_empty() {
                    continue;
                }
                let src = &self.sources[src_idx];
                let src_is_unknown = src.available_parts.is_empty();

                let completed_parts = {
                    let t = tracker.read().await;
                    t.completed_parts().to_vec()
                };
                let mut excluded: Vec<bool> = completed_parts;
                for p in 0..part_count {
                    if part_source_count[p] >= MAX_SOURCES_PER_PART {
                        excluded[p] = true;
                    }
                }

                let chosen_part = if src_is_unknown {
                    (0..part_count).find(|&p| !excluded[p])
                } else {
                    let no_in_progress = vec![false; part_count];
                    cs.select_part(
                        &excluded,
                        &no_in_progress,
                        &src.available_parts,
                        &active,
                        &gap_bytes,
                        preview_prio,
                        endgame_prefer_avail,
                    )
                };

                if let Some(p) = chosen_part {
                    chosen_for_src.push(p);
                    part_source_count[p] += 1;
                }
            }
        }

        // Seed live verification from resumed .part.met metadata; a peer may
        // refresh this later, but resume must not wait for another hashset.
        //
        // The resumed set gets the same `verify_hashset` treatment as anything
        // a peer hands us: it is authoritative for every per-part MD4 from here
        // on, the hashset request below is skipped while it is non-empty, and
        // `install_verified_part_hashes` refuses to replace a non-empty set —
        // so a corrupt sidecar hashset would otherwise pin the download into a
        // permanent verify-fail / re-download loop with no way to recover.
        let resumed_part_hashes = {
            let resumed = tracker.read().await.part_hashes().to_vec();
            if resumed.is_empty()
                || super::transfer::verify_hashset(&self.file_hash, &resumed, self.file_size)
            {
                resumed
            } else {
                warn!(
                    "Resumed .part.met hashset for {} failed verification against {} — discarding it and re-fetching from a peer",
                    self.file_name,
                    hex::encode(self.file_hash),
                );
                let snap = {
                    let mut t = tracker.write().await;
                    t.clear_part_hashes_and_verified();
                    t.snapshot_for_save()
                };
                spawn_save_snapshot(snap).await;
                Vec::new()
            }
        };
        let part_hashes: Arc<RwLock<Vec<[u8; 16]>>> = Arc::new(RwLock::new(resumed_part_hashes));
        // Seed from EPX/cache when available. HashSet2 pins only when the
        // catalog expected root matches, or eMule's quorum of source networks
        // agrees (see `consider_hashset2_aich_pin`).
        let shared_aich_master =
            SharedAichPin::new(self.trusted_aich_master, self.expected_aich_master);
        if self.trusted_aich_master.is_some() {
            debug!(
                "Seeded trusted AICH master for multi-source download {}",
                self.transfer_id
            );
        }

        // Source status counters (shared by all per-source tasks).
        //
        // `total_sources` is the Sources column's `yy`, which is the size of the
        // source list — a gauge of *distinct* peers, not a count of attempts. It
        // used to be bumped once per commit below, and committing the same peer
        // more than once is routine rather than exceptional: one released as
        // `parts_busy` is deliberately re-offered about a minute later, an
        // inbound callback can be adopted after its earlier session ended, and
        // every retry round re-dials known sources once their cooldown expires.
        // So a handful of peers walked the total upwards for as long as the
        // download ran, and the column ended up reporting several times the
        // sources that had ever existed. `known_sources` is what keeps it
        // distinct; a peer that dies still counts, matching both eMule's srclist
        // and `TransferManager::apply_source_column_counts`.
        let mut known_sources: HashSet<(String, u16)> = self
            .sources
            .iter()
            .map(|source| (source.peer_ip.clone(), source.peer_port))
            .collect();
        let total_sources = Arc::new(AtomicU32::new(known_sources.len() as u32));
        let active_count = Arc::new(AtomicU32::new(0));
        let queued_count = Arc::new(AtomicU32::new(0));

        let _ = event_tx
            .send(DownloadEvent::SourcesUpdate {
                transfer_id: self.transfer_id.clone(),
                total: total_sources.load(Ordering::Relaxed),
                active: 0,
                queued: 0,
            })
            .await;

        // Progress aggregator channel: i64 signals used as a trigger
        // (value ignored); actual progress is read from the tracker to
        // avoid double-counting overlapping sources. Capacity 4096 (was
        // 256): with up to `per_download_conn_cap` sources each pushing a
        // signal per ~180 KiB block, 256 was easily filled while the
        // aggregator was waiting on `event_tx_clone.send().await`,
        // back-pressuring every source coroutine.
        let (progress_tx, mut progress_rx) = mpsc::channel::<(usize, i64)>(4096);
        let transfer_id = self.transfer_id.clone();
        let file_size = self.file_size;
        let event_tx_clone = event_tx.clone();
        let agg_active = active_count.clone();
        let agg_queued = queued_count.clone();
        let agg_total = total_sources.clone();
        let agg_tracker = tracker.clone();
        let agg_control = self.control.clone();
        let agg_file_name = self.file_name.clone();
        let agg_requires_final_aich = self.expected_aich_master.is_some();
        let agg_chunk_selector = chunk_selector.clone();
        let progress_gate = ProgressGate::new(tracker.read().await.transferred_counter());
        let agg_gate = progress_gate.clone();

        // Coalesce Progress / SourcesUpdate emissions to a fixed cadence
        // (~200 ms). The previous design fired one `transfer-progress`
        // Tauri event per received block, which saturated the webview
        // main thread with up to thousands of events/sec on a healthy
        // swarm. The DB persist side is already throttled, so the only
        // consumer that benefits from sub-second granularity is the UI,
        // and 200 ms is well below human flicker perception.
        let aggregator = tokio::spawn(async move {
            let mut last_active: u32 = 0;
            let mut last_queued: u32 = 0;
            let mut last_total: u32 = agg_total.load(Ordering::Relaxed);
            let mut pending_progress = false;
            // Wire bytes are counted lock-free with no signal on
            // `progress_rx`, so a peer sending only duplicates is seen here.
            let agg_wire = agg_tracker.read().await.transferred_counter();
            let mut last_seen_wire = agg_wire.load(Ordering::Relaxed);
            let refresh_preview = |t: &PartTracker| {
                // By the tracker's name, which a rename updates.
                let name = super::transfer::completed_download_name(t.file_name(), &agg_file_name);
                agg_control.set_preview_ready(
                    !agg_requires_final_aich && t.is_preview_ready(&name, file_size),
                );
            };
            let mut interval = tokio::time::interval(PROGRESS_EMIT_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip the immediate first tick so we don't emit before any
            // data arrives.
            interval.tick().await;
            let mut next_complete_check = tokio::time::Instant::now();

            loop {
                tokio::select! {
                    sig = progress_rx.recv() => {
                        match sig {
                            Some(_) => { pending_progress = true; }
                            None => break,
                        }
                    }
                    _ = interval.tick() => {
                        if tokio::time::Instant::now() >= next_complete_check {
                            next_complete_check = tokio::time::Instant::now() + SEEN_COMPLETE_RECHECK;
                            if complete_source_count(&*agg_chunk_selector.read().await) > 0 {
                                let _ = event_tx_clone
                                    .send(DownloadEvent::SeenComplete {
                                        transfer_id: transfer_id.clone(),
                                    })
                                    .await;
                            }
                        }
                        let cur_active = agg_active.load(Ordering::Relaxed);
                        let cur_queued = agg_queued.load(Ordering::Relaxed);
                        let cur_total = agg_total.load(Ordering::Relaxed);
                        let sources_changed = cur_active != last_active
                            || cur_queued != last_queued
                            || cur_total != last_total;
                        let wire_now = agg_wire.load(Ordering::Relaxed);
                        let wire_moved = wire_now != last_seen_wire;
                        last_seen_wire = wire_now;

                        if pending_progress || wire_moved || sources_changed {
                            // This is the cadence at which the first part
                            // finishes + verifies mid-download.
                            refresh_preview(&*agg_tracker.read().await);
                            // The gate skips an emit when nothing changed
                            // (e.g. only a negative correction that landed at
                            // the same total). Wire bytes count too:
                            // duplicate blocks do not move `progress_bytes`,
                            // and skipping those left `last_received` stale so
                            // a live download flashed Stalled every health tick.
                            if agg_gate
                                .emit(
                                    &agg_tracker,
                                    &event_tx_clone,
                                    &transfer_id,
                                    file_size,
                                    pending_progress,
                                    false,
                                )
                                .await
                            {
                                pending_progress = false;
                            }

                            if sources_changed {
                                last_active = cur_active;
                                last_queued = cur_queued;
                                last_total = cur_total;
                                let _ = event_tx_clone
                                    .send(DownloadEvent::SourcesUpdate {
                                        transfer_id: transfer_id.clone(),
                                        total: cur_total,
                                        active: cur_active,
                                        queued: cur_queued,
                                    })
                                    .await;
                            }
                        }
                    }
                }
            }
            // Final flush so the UI sees the final byte count when the
            // last source closes.
            refresh_preview(&*agg_tracker.read().await);
            agg_gate
                .emit(&agg_tracker, &event_tx_clone, &transfer_id, file_size, pending_progress, true)
                .await;
        });

        // This download's share of source connections (avoids overwhelming
        // the network with dozens of simultaneous TCP handshakes to unreachable peers)
        let _running = RunningDownloadGuard::enter();
        let conn_budget = Arc::new(SourceConnBudget::new(per_download_conn_cap()));
        let disk_full = Arc::new(AtomicBool::new(false));

        // Tracks "what stage did this peer reach?" per peer, so we
        // can cool peers that queued us for eMule's 29 min
        // (`FILEREASKTIME`, `DownloadClient.cpp:1889` DS_ONQUEUE) vs.
        // peers that only failed at hello/connect. Matching eMule's
        // per-state cooldown is what lets the retry loop keep a
        // download alive for hours while peers climb their queue by
        // user_hash recognition, without hammering peers that refused
        // our TCP connect.
        //
        // `CooldownKind::Queued` is set when a source task ends on the
        // peer's queue (peer dropped our TCP while queued, queue_full,
        // queue_timeout, OutOfPartReqs, or an in-session re-queue that ran
        // out) — i.e. the peer accepted our file request and put us in
        // their upload queue at some point. `CooldownKind::NoNeededParts`
        // when it held nothing we need. `CooldownKind::Unknown` is the seed
        // state for every source and the state after a hello/file_status-
        // phase failure. Those still wait `MIN_REQUESTTIME` (~10 min):
        // faster than that is how Ember got itself banned, after which
        // the same two HighIDs RST every dial and the UI paints them
        // Failed.
        //
        // Declared out here (not inside the retry-round loop) so the
        // initial source tasks can populate it the same way the retry
        // tasks do — otherwise the first-attempt peers wouldn't get their
        // cooldown promoted after the initial round and would be hammered
        // at the hello-fail interval by round 1.
        let source_outcomes: SharedSourceOutcomes = Arc::default();

        // Shared "peer confirmed missing parts" registry — populated
        // from inside `download_parts_from_source` when a peer accepts
        // our upload request and then FINs the connection with zero
        // bytes of part data received. Read back here at every retry
        // round boundary (and by the post-handshake filter inside the
        // task) to avoid re-assigning the same part to a peer that's
        // already demonstrated it can't serve it, which used to show
        // up as the same source failing with `early eof` on every
        // retry round until we ran out of budget. See
        // `SharedPeerMissingParts` for the exact semantics.
        let peers_missing_parts: SharedPeerMissingParts =
            Arc::new(std::sync::Mutex::new(HashMap::new()));

        // Per-file writer with its own dedicated thread. Replaces the
        // previous `Arc<Mutex<File>>` pattern that serialized all writers
        // on a single OS-mutex and burned a `spawn_blocking` slot per
        // 180 KiB block. See `network::ed2k::write_coordinator`.
        let shared_part_file = super::write_coordinator::PartFileWriter::open(
            part_path.clone(),
            allowed_roots.clone(),
            Some(self.control.discarding_flag()),
        )
        .await
        .map_err(|e| {
            super::transfer::download_folder_error("opening the part file", &part_root, e)
        })?;

        // Stopped before the final verification, which it must not race.
        let rehash_sweep = {
            let tracker = tracker.clone();
            let part_hashes = part_hashes.clone();
            let output = shared_part_file.clone();
            let mut guard =
                InProgressGuard::with_release_tx(tracker.clone(), usize::MAX, drop_tx.clone());
            let file_hash = self.file_hash;
            let event_tx = event_tx.clone();
            tokio::spawn(async move {
                let mut skip = HashSet::new();
                let mut tick = tokio::time::interval(UNVERIFIED_PART_SWEEP_INTERVAL);
                loop {
                    tick.tick().await;
                    rehash_unverified_parts(
                        &tracker,
                        &part_hashes,
                        &output,
                        &mut guard,
                        &mut skip,
                        &file_hash,
                        &event_tx,
                    )
                    .await;
                }
            })
        };
        source_aborts.track(&rehash_sweep);

        // Spawn per-source download tasks
        let mut handles = Vec::new();
        let mut initial_dialled = vec![false; self.sources.len()];
        for (src_idx, parts) in source_parts.into_iter().enumerate() {
            if parts.is_empty() {
                // `update_frequencies` above already counted this source's
                // bitmap into `total_sources` / `part_frequency`, and the
                // matching `remove_source` lives inside the task we are about
                // to skip — so the contribution leaked for the worker's whole
                // lifetime. `select_part` derives its rarity zones from
                // `total_sources`, so an inflated count pushes every part into
                // the "very rare" tier and flattens rarest-first, and the
                // inflated frequencies misorder `sorted_incomplete` in the
                // retry rounds. Easiest way to reach it: resume a partially
                // complete download whose peer holds only parts we finished.
                let avail = &self.sources[src_idx].available_parts;
                if !avail.is_empty() {
                    chunk_selector.write().await.remove_source(avail);
                }
                continue;
            }
            initial_dialled[src_idx] = true;
            let source = self.sources[src_idx].clone();
            let tracker = tracker.clone();
            let part_path = part_path.clone();
            let file_hash = self.file_hash;
            let file_size = self.file_size;
            let user_hash = self.user_hash;
            let nickname = self.nickname.read().await.clone();
            let tcp_port = self.tcp_port;
            let udp_port = self.udp_port;
            let bw = self.bandwidth_limiter.clone();
            let progress_tx = progress_tx.clone();
            let ph = part_hashes.clone();
            let aich_m = shared_aich_master.clone();
            let src_active = active_count.clone();
            let src_queued = queued_count.clone();
            let sm_clone = self.source_manager.clone();
            let cm_clone = self.credit_manager.clone();
            let cmt_clone = self.comment_manager.clone();
            let cs_clone = chunk_selector.clone();
            let src_avail = self.sources[src_idx].available_parts.clone();
            let etx_clone = event_tx.clone();
            let tid_clone = self.transfer_id.clone();
            let bi_clone = self.shared_buddy_info.clone();
            let ctrl_clone = self.control.clone();
            let obf_enabled = self.obfuscation_enabled;
            let hello_server = self.server_addr;
            let src_ember_hash = self.ember_hash;
            let src_ember_pubkey = self.ed25519_public_key;
            let src_ember_secret = self.ed25519_secret_key;
            let nick_for_src = self.nickname.read().await.clone();
            let sem_clone = conn_budget.clone();
            let qw = queue_wait_secs;
            let shared_out = shared_part_file.clone();
            let epx_payload = self.ember_payload.clone();
            let epx_gen = self.ember_payload_generation.clone();
            let aich_p = self.aich_pending.clone();
            let sx_ipf = self.ip_filter.clone();
            let sx_ban = self.banned_ips.clone();
            let sx_ext = self.external_ip;
            let geo_clone = self.geoip.clone();
            let fh_clone = self.friend_hashes.clone();
            let sx_oh = self.sx_overhead.clone();
            let epx_oh = self.epx_overhead.clone();
            let file_req_oh = self.file_req_overhead.clone();

            let fail_etx = event_tx.clone();
            let fail_tid = self.transfer_id.clone();
            let fail_ip = source.peer_ip.clone();
            let fail_port = source.peer_port;
            let init_outcomes = source_outcomes.clone();
            let init_missing_parts = peers_missing_parts.clone();
            let init_src_ip = source.peer_ip.clone();
            let init_src_port = source.peer_port;
            let init_disk_full = disk_full.clone();
            let src_drop_tx = drop_tx.clone();
            let handle = tokio::spawn(async move {
                let freq_avail =
                    WireAvailabilityGuard::counted(&cs_clone, src_avail.clone(), &src_drop_tx);
                sem_clone.resize(per_download_conn_cap());
                if sem_clone.is_full() {
                    let _ = fail_etx
                        .send(DownloadEvent::SourceDetail {
                            transfer_id: fail_tid.clone(),
                            ip: fail_ip.clone(),
                            port: fail_port,
                            status: "too_many_conns".to_string(),
                            queue_rank: None,
                            speed: 0,
                            transferred: 0,
                            client_software: String::new(),
                            peer_name: String::new(),
                            failure_kind: None,
                            available_parts: None,
                            total_parts: None,
                            country_code: None,
                        })
                        .await;
                }
                let cancel_ctrl = ctrl_clone.clone();
                let result = tokio::select! {
                    res = download_parts_from_source(
                        src_idx,
                        &source,
                        &parts,
                        tracker,
                        &part_path,
                        &file_hash,
                        file_size,
                        &user_hash,
                        &nickname,
                        tcp_port,
                        udp_port,
                        bw,
                        progress_tx,
                        ph,
                        aich_m,
                        src_active.clone(),
                        src_queued.clone(),
                        sm_clone,
                        cm_clone,
                        cmt_clone,
                        Some(cs_clone.clone()),
                        src_avail,
                        Some(etx_clone),
                        tid_clone,
                        bi_clone,
                        ctrl_clone,
                        obf_enabled,
                        hello_server,
                        qw,
                        Some(shared_out),
                        epx_payload.clone(),
                        epx_gen.clone(),
                        aich_p,
                        sx_ipf,
                        sx_ban,
                        sx_ext,
                        geo_clone.clone(),
                        fh_clone.clone(),
                        src_ember_hash,
                        src_ember_pubkey,
                        src_ember_secret,
                        nick_for_src.clone(),
                        sx_oh.clone(),
                        epx_oh.clone(),
                        file_req_oh.clone(),
                        // No pre-established stream — this is the initial-
                        // sources path; we always dial these peers fresh.
                        None,
                        init_missing_parts,
                        Some(src_drop_tx),
                        &sem_clone,
                    ) => res,
                    _ = cancel_with_grace(&cancel_ctrl) => Err(anyhow::anyhow!("cancelled by user")),
                };

                freq_avail.release().await;

                // The retry rounds read this at their boundaries for the
                // peer's next cooldown (see `CooldownKind`).
                note_session_end(&init_outcomes, &init_src_ip, init_src_port, &result);
                if let Err(e) = &result {
                    let err_str = e.to_string();
                    let is_queue_related = super::transfer::is_queue_state_error(&err_str);
                    // Un-suppress the queue_detached case at info
                    // level. It used to exit silently; now we log
                    // that the peer is cooling down instead of
                    // leaving the user wondering why a queued source
                    // disappeared. Other failures stay at warn.
                    if super::transfer::is_queue_detached_error(&err_str) {
                        info!(
                            "Source {} ({}): TCP dropped while queued — cooling down before re-dial",
                            src_idx, fail_ip,
                        );
                    } else if super::transfer::is_user_cancel_error(&err_str) {
                        // User Stop/Cancel/Pause — a clean teardown, not a
                        // source failure. Skip the "failed" SourceDetail so we
                        // don't penalize (and eventually evict) a good peer.
                        info!("Source {} ({}): stopped by user", src_idx, fail_ip);
                    } else if is_queue_related {
                        info!(
                            "Source {} ({}): on queue ({err_str}) — cooling down before re-dial",
                            src_idx, fail_ip,
                        );
                    } else {
                        note_disk_full(&init_disk_full, e);
                        warn!("Source {} ({}) failed: {e:#}", src_idx, fail_ip);
                        let _ = fail_etx
                            .send(DownloadEvent::SourceDetail {
                                transfer_id: fail_tid,
                                ip: fail_ip,
                                port: fail_port,
                                status: "failed".to_string(),
                                queue_rank: None,
                                speed: 0,
                                transferred: 0,
                                client_software: String::new(),
                                peer_name: String::new(),
                                failure_kind: Some(super::transfer::classify_error(&err_str)),
                                available_parts: None,
                                total_parts: None,
                                country_code: None,
                            })
                            .await;
                    }
                }
                (src_idx, parts, result)
            });
            source_aborts.track(&handle);
            handles.push(handle);
        }

        // Web sources (`s=` links), one worker each under one dispatcher task
        // (which also picks up mirrors added while this runs), beside every
        // phase below rather than inside the first one. In `handles` they held
        // up the retry rounds: a slow mirror on a large file, or one resting
        // after a failure, kept the peers that dropped out from being asked
        // again until it finished. They are waited for once the retry rounds
        // are over instead, so a file whose only source is a mirror still runs
        // until the mirror is done, and they report progress through their own
        // aggregator because the first phase's is awaited before those rounds.
        // `source_aborts` stops them on every early exit.
        let web_urls = super::web_sources::ready(&self.file_hash);
        let mut web_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let (web_progress_tx, web_progress_rx) = mpsc::channel::<(usize, i64)>(1024);
        let web_agg = tokio::spawn(forward_progress(
            web_progress_rx,
            tracker.clone(),
            progress_gate.clone(),
            event_tx.clone(),
            self.transfer_id.clone(),
            self.file_size,
        ));
        source_aborts.track(&web_agg);
        if !web_urls.is_empty() {
            info!(
                "Download {} has {} web source(s)",
                self.transfer_id,
                web_urls.len()
            );
        }
        // Always, even with none ready now: one may be added while this runs.
        let web_working = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let template = web_worker::WebWorker {
                url: String::new(),
                worker: WEB_WORKER_INDEX_BASE,
                transfer_id: self.transfer_id.clone(),
                file_hash: self.file_hash,
                file_size: self.file_size,
                tracker: tracker.clone(),
                output: shared_part_file.clone(),
                part_hashes: part_hashes.clone(),
                bandwidth: self.bandwidth_limiter.clone(),
                control: self.control.clone(),
                progress_tx: web_progress_tx.clone(),
                event_tx: event_tx.clone(),
                drop_tx: drop_tx.clone(),
                active_count: active_count.clone(),
                disk_full: disk_full.clone(),
                working: web_working.clone(),
                ip_filter: self.ip_filter.clone(),
                banned_ips: self.banned_ips.clone(),
            };
            let handle = tokio::spawn(web_worker::dispatch(template, total_sources.clone()));
            source_aborts.track(&handle);
            web_handles.push(handle);
        }
        // A feed's publisher, streamed from as a mirror is fetched from, and
        // waited on, stopped and counted with them.
        {
            let template = feed_worker::FeedWorker {
                worker: FEED_WORKER_INDEX,
                transfer_id: self.transfer_id.clone(),
                file_size: self.file_size,
                expected_blake3: self.ember_file_hash,
                tracker: tracker.clone(),
                output: shared_part_file.clone(),
                bandwidth: self.bandwidth_limiter.clone(),
                control: self.control.clone(),
                progress_tx: web_progress_tx.clone(),
                event_tx: event_tx.clone(),
                drop_tx: drop_tx.clone(),
                active_count: active_count.clone(),
                disk_full: disk_full.clone(),
                working: web_working.clone(),
                our_hash: self.ember_hash,
                our_public_key: self.ed25519_public_key,
                our_secret_key: self.ed25519_secret_key,
                ip_filter: self.ip_filter.clone(),
                banned_ips: self.banned_ips.clone(),
                credit_manager: self.credit_manager.clone(),
            };
            let first = crate::network::feed_direct::stream_ready(&self.transfer_id)
                .then(|| web_worker::Working::new(&web_working));
            let handle = tokio::spawn(feed_worker::dispatch(template, first, total_sources.clone()));
            source_aborts.track(&handle);
            web_handles.push(handle);
        }
        // Held only by the workers from here, so the aggregator ends with them.
        drop(web_progress_tx);

        // Wait for all initial sources and accept new sources as they arrive
        let mut next_src_idx = self.sources.len();
        let mut injected_sources: Vec<DownloadSource> = Vec::new();

        // Hold the source-injection receiver in an outer-scope Option so it
        // survives the active-source phase and can be polled during the
        // retry-rounds cooldown sleep below — otherwise a fresh KAD or
        // server source arriving while we wait out a dropped peer's
        // 29-min cooldown would be silently dropped because the
        // receiver had gone out of scope.
        let mut post_phase_new_source_rx: Option<mpsc::Receiver<DownloadSource>> = None;

        // Same rescue for the established-stream (KAD/server callback) channel.
        // Previously `new_established_rx` was a local INSIDE the
        // initial-injection-wait block below, so it was dropped the moment we
        // proceeded to retry rounds. Because we only send the KAD `CallbackReq`
        // as retry rounds begin, the firewalled peer almost always connects
        // back AFTER that point — landing on a CLOSED established channel in
        // `network/mod.rs`, which then discarded the live stream (and, worse,
        // tore down the transfer's injection senders). That is the concrete
        // cause of sources sitting in "Waiting for callback" forever while
        // eMule, on the same network, adopts them and transfers. Hoisting the
        // receiver here lets the retry phase keep adopting callbacks.
        let mut post_phase_new_established_rx: Option<mpsc::Receiver<EstablishedSource>> = None;

        if let Some(metadata_rx) = self.new_source_rx.take() {
            // Held as an `Option` for the same reason as
            // `new_established_rx` below: a closed channel has its receiver
            // dropped so the select! arm falls to the `std::future::pending()`
            // sentinel instead of resolving `None` on every turn.
            let mut new_source_rx = Some(metadata_rx);
            // Established-stream injection channel — populated by the
            // KAD/server callback path in `network/mod.rs` when a
            // LowID peer connects back to our upload listener for a
            // file we're already downloading. Stays None (no-op) when
            // no callback ever arrives for this transfer; the
            // `std::future::pending()` sentinel below makes the
            // select! arm uncostly when the channel doesn't exist.
            let mut new_established_rx = self.new_established_rx.take();
            let abort_handles: Vec<tokio::task::AbortHandle> =
                handles.iter().map(|h| h.abort_handle()).collect();
            let mut pending_futs: FuturesUnordered<
                tokio::task::JoinHandle<(usize, Vec<usize>, anyhow::Result<SessionEnd>)>,
            > = handles.into_iter().collect();
            let mut injected_abort_handles: Vec<tokio::task::AbortHandle> = Vec::new();
            // Concurrent loop: wait for handles to complete while accepting new sources.
            // When all initial sources finish but parts remain, keep listening for
            // injected sources (from ongoing KAD/server discovery) for up to 60 seconds
            // before falling through to retry rounds.
            let mut injection_deadline: Option<tokio::time::Instant> = None;
            let mut injection_channel_open = true;
            loop {
                if let Err(e) = check_control(&self.control).await {
                    // Abort detached per-source tasks before draining so cancel/
                    // pause does not leave writers live after the parent exits (N1).
                    for ah in &abort_handles {
                        ah.abort();
                    }
                    for ah in &injected_abort_handles {
                        ah.abort();
                    }
                    while pending_futs.next().await.is_some() {}
                    return Err(e);
                }
                if disk_full_hit(&disk_full) {
                    for ah in &abort_handles {
                        ah.abort();
                    }
                    for ah in &injected_abort_handles {
                        ah.abort();
                    }
                    while pending_futs.next().await.is_some() {}
                    return Err(disk_full_error());
                }
                // Settled, not merely byte-complete — the same predicate, and
                // for the same reason, as the `else` branch below. Every
                // production caller passes `new_source_rx: Some(..)`, so this
                // is the branch that actually runs, and it was the one still
                // breaking on `all_complete()`: the bytes of a part whose MD4
                // has just failed are all present, so the gap has not
                // reappeared yet and the file looks finished while an AICH
                // round-trip is still in flight. Breaking here reached the
                // unconditional aborts below and killed the repair, turning a
                // ~180 KiB re-fetch into a failed whole-file verification and
                // a re-download. The other two exits from this loop both
                // require `pending_futs.is_empty()`, so no repair can be in
                // flight at either of them.
                let all_done = {
                    let t = tracker.read().await;
                    t.all_complete_and_settled()
                };
                if all_done {
                    break;
                }
                let deadline_elapsed = injection_deadline
                    .map(|deadline| tokio::time::Instant::now() >= deadline)
                    .unwrap_or(false);
                match injection_wait_action(
                    pending_futs.is_empty(),
                    injection_channel_open,
                    injection_deadline.is_some(),
                    deadline_elapsed,
                ) {
                    InjectionWaitAction::StartDeadline => {
                        info!("All source tasks done, waiting up to {}s for new sources via injection", SOURCE_INJECTION_WAIT_SECS);
                        injection_deadline = Some(
                            tokio::time::Instant::now()
                                + std::time::Duration::from_secs(SOURCE_INJECTION_WAIT_SECS),
                        );
                    }
                    InjectionWaitAction::Break => {
                        if !injection_channel_open {
                            info!("All source tasks done and source injection channel is closed; proceeding to retry rounds");
                        } else {
                            info!("Source injection deadline reached, proceeding to retry rounds");
                        }
                        break;
                    }
                    InjectionWaitAction::Continue => {}
                }

                tokio::select! {
                    result = async {
                        if pending_futs.is_empty() {
                            // Idle pacing: was 2s, now 250ms. The
                            // `select!` already wakes immediately when a
                            // new source is injected via `new_source_rx`,
                            // so this only matters when *no* source
                            // arrives — and 250ms is responsive enough
                            // for the periodic re-check of completion /
                            // outer state without burning CPU.
                            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                            None
                        } else {
                            pending_futs.next().await
                        }
                    } => {
                        match result {
                            Some(Ok((src_idx, parts, Ok(_)))) => {
                                tracing::debug!(
                                    "source task {src_idx} completed for parts {:?}",
                                    parts
                                );
                            }
                            Some(Ok((src_idx, parts, Err(e)))) => {
                                tracing::debug!(
                                    "source task {src_idx} for parts {:?} ended with error: {e}",
                                    parts
                                );
                            }
                            Some(Err(e)) if e.is_cancelled() => {
                                tracing::debug!("source task cancelled: {e}");
                            }
                            Some(Err(e)) => {
                                tracing::warn!("source task join failed: {e}");
                            }
                            None => {}
                        }
                    }
                    _ = self.control.wait_cancelled() => {
                        while pending_futs.next().await.is_some() {}
                        anyhow::bail!("cancelled by user");
                    }
                    // Accept new source from the injection channel
                    new_src = async {
                        match &mut new_source_rx {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if let Some(source) = new_src {
                            if peer_lacks_file(&source_outcomes, &source.peer_ip, source.peer_port) {
                                continue;
                            }
                            // Compute parts FIRST, before incrementing
                            // counters / emitting `SourcesUpdate` /
                            // touching `chunk_selector.total_sources`.
                            // Previously we bumped `total_sources` and
                            // emitted the event before the `parts.is_empty()`
                            // check below — when no part could be assigned
                            // (chunk selector returns None: every part
                            // already in_progress / done), the `continue`
                            // left the counter and UI total inflated for
                            // the lifetime of the download. Compute first,
                            // commit only on success.
                            let parts = {
                                match select_part_for_new_source(
                                    &chunk_selector,
                                    &tracker,
                                    &source.available_parts,
                                    self.control.is_preview_priority(),
                                )
                                .await
                                {
                                    Some(p) => vec![p],
                                    None => Vec::new(),
                                }
                            };
                            if parts.is_empty() {
                                // Source not usable right now (e.g. all
                                // parts already in progress). Soft-release
                                // PFS so rediscovery can re-inject later
                                // (~60s), matching the inject-path comment.
                                let _ = event_tx
                                    .send(DownloadEvent::SourceDetail {
                                        transfer_id: self.transfer_id.clone(),
                                        ip: source.peer_ip.clone(),
                                        port: source.peer_port,
                                        status: "parts_busy".to_string(),
                                        queue_rank: None,
                                        speed: 0,
                                        transferred: 0,
                                        client_software: String::new(),
                                        peer_name: String::new(),
                                        failure_kind: None,
                                        available_parts: None,
                                        total_parts: None,
                                        country_code: None,
                                    })
                                    .await;
                                continue;
                            }

                            // Commit: assign an idx, bump counters, emit
                            // `SourcesUpdate`, and update the chunk
                            // selector — only now that we know the
                            // source will actually start a worker task.
                            //
                            // The deadline reset belongs here too, for the
                            // same "commit only on success" reason. Clearing
                            // it above the `parts.is_empty()` check let an
                            // UNUSABLE source restart the countdown: a peer
                            // with no assignable part gets `parts_busy`,
                            // which `set_parts_busy` deliberately arms for
                            // re-injection ~60s later, so a handful of such
                            // peers delivered an injection more often than
                            // every `SOURCE_INJECTION_WAIT_SECS` and the
                            // deadline never elapsed. Its only job is to fall
                            // through to the retry rounds — the sole path
                            // that re-dials known sources once their cooldown
                            // expires — so the worker parked here instead,
                            // Active with no throughput, never failing and
                            // never re-queueing.
                            injection_deadline = None;
                            let src_idx = next_src_idx;
                            next_src_idx += 1;
                            let new_total = commit_known_source(
                                &mut known_sources,
                                &total_sources,
                                &source.peer_ip,
                                source.peer_port,
                            );
                            let _ = event_tx
                                .send(DownloadEvent::SourcesUpdate {
                                    transfer_id: self.transfer_id.clone(),
                                    total: new_total,
                                    active: active_count.load(Ordering::Relaxed),
                                    queued: queued_count.load(Ordering::Relaxed),
                                })
                                .await;
                            // Spelled as `add_source` rather than open-coded, so
                            // that grepping the add/remove pair finds it. The
                            // matching `remove_source` is at the bottom of the
                            // task spawned just below.
                            chunk_selector
                                .write()
                                .await
                                .add_source(&source.available_parts);
                            info!("Injecting new source {}:{} (idx {src_idx}) into active download", source.peer_ip, source.peer_port);
                            remember_injected_source(&mut injected_sources, source.clone());
                            let src = source.clone();
                            let trk = tracker.clone();
                            let pp = part_path.clone();
                            let fh = self.file_hash;
                            let fs = self.file_size;
                            let uh = self.user_hash;
                            let nn = self.nickname.read().await.clone();
                            let tp = self.tcp_port;
                            let up = self.udp_port;
                            let bw = self.bandwidth_limiter.clone();
                            let _ptx = event_tx.clone();
                            let ph = part_hashes.clone();
                            let aich_m = shared_aich_master.clone();
                            let sa = active_count.clone();
                            let sq = queued_count.clone();
                            let sm = self.source_manager.clone();
                            let cm = self.credit_manager.clone();
                            let cmt = self.comment_manager.clone();
                            let cs = chunk_selector.clone();
                            let avail = source.available_parts.clone();
                            let etx = event_tx.clone();
                            let tid = self.transfer_id.clone();
                            let bi = self.shared_buddy_info.clone();
                            let ctrl = self.control.clone();
                            let sem = conn_budget.clone();

                            let fail_etx = event_tx.clone();
                            let fail_tid = self.transfer_id.clone();
                            let fail_ip = source.peer_ip.clone();
                            let fail_port = source.peer_port;

                            let inj_progress_tx = progress_tx.clone();
                            let obf_enabled = self.obfuscation_enabled;
                            let hello_server = self.server_addr;
                            let inj_ember_hash = self.ember_hash;
                            let inj_ember_pubkey = self.ed25519_public_key;
                            let inj_ember_secret = self.ed25519_secret_key;
                            let inj_nick = self.nickname.read().await.clone();
                            let inj_qw = queue_wait_secs;
                            let inj_shared_out = shared_part_file.clone();
                            let inj_epx = self.ember_payload.clone();
                            let inj_epx_gen = self.ember_payload_generation.clone();
                            let inj_aich_p = self.aich_pending.clone();
                            let inj_ipf = self.ip_filter.clone();
                            let inj_ban = self.banned_ips.clone();
                            let inj_ext = self.external_ip;
                            let inj_geo = self.geoip.clone();
                            let inj_fh = self.friend_hashes.clone();
                            let inj_sx_oh = self.sx_overhead.clone();
                            let inj_epx_oh = self.epx_overhead.clone();
                            let inj_file_req_oh = self.file_req_overhead.clone();
                            let inj_missing_parts = peers_missing_parts.clone();
                            let inj_disk_full = disk_full.clone();
                            let inj_outcomes = source_outcomes.clone();
                            let src_drop_tx = drop_tx.clone();
                            let handle = tokio::spawn(async move {
                                // Paired with the `add_source` at the injection
                                // site above, before this task was spawned.
                                let freq_avail =
                                    WireAvailabilityGuard::counted(&cs, avail.clone(), &src_drop_tx);
                                let cancel_ctrl = ctrl.clone();
                                let result = tokio::select! {
                                    res = download_parts_from_source(
                                        src_idx, &src, &parts, trk, &pp, &fh, fs, &uh, &nn,
                                        tp, up, bw, inj_progress_tx, ph, aich_m, sa, sq, sm, cm,
                                        cmt, Some(cs.clone()), avail, Some(etx), tid, bi, ctrl,
                                        obf_enabled, hello_server, inj_qw,
                                        Some(inj_shared_out), inj_epx, inj_epx_gen,
                                        inj_aich_p,
                                        inj_ipf, inj_ban, inj_ext,
                                        inj_geo, inj_fh,
                                        inj_ember_hash,
                                        inj_ember_pubkey,
                                        inj_ember_secret,
                                        inj_nick,
                                        inj_sx_oh,
                                        inj_epx_oh,
                                        inj_file_req_oh,
                                        // Metadata-only injection (peer
                                        // discovered via KAD/server source
                                        // exchange); no pre-handshaked
                                        // stream available.
                                        None,
                                        inj_missing_parts,
                                        Some(src_drop_tx),
                                        &sem,
                                    ) => res,
                                    _ = cancel_with_grace(&cancel_ctrl) => Err(anyhow::anyhow!("cancelled by user")),
                                };
                                freq_avail.release().await;
                                // A KAD / server / source-exchange discovered peer
                                // that queued us needs the same FILEREASKTIME
                                // cooldown as an initial one: re-dialed at the
                                // hello-fail floor, its queue position is thrown away.
                                note_session_end(&inj_outcomes, &fail_ip, fail_port, &result);
                                if let Err(e) = &result {
                                    note_disk_full(&inj_disk_full, e);
                                    let err_str = e.to_string();
                                    if super::transfer::should_emit_source_failed(&err_str) {
                                        warn!("Injected source {} ({}) failed: {e:#}", src_idx, fail_ip);
                                        let _ = fail_etx.send(DownloadEvent::SourceDetail {
                                            transfer_id: fail_tid,
                                            ip: fail_ip,
                                            port: fail_port,
                                            status: "failed".to_string(),
                                            queue_rank: None,
                                            speed: 0,
                                            transferred: 0,
                                            client_software: String::new(),
                                            peer_name: String::new(),
                                            failure_kind: Some(super::transfer::classify_error(&err_str)),
                                            available_parts: None,
                                            total_parts: None,
                                            country_code: None,
                                        }).await;
                                    }
                                }
                                (src_idx, parts, result)
                            });
                            source_aborts.track(&handle);
                            injected_abort_handles.push(handle.abort_handle());
                            pending_futs.push(handle);
                        } else {
                            // Drop the receiver, not just the flag. Keeping it
                            // meant `recv()` resolved `None` instantly on every
                            // later turn, so with source tasks still pending
                            // (`injection_wait_action` returns `Continue`) the
                            // loop spun at full CPU re-taking `tracker.read()`.
                            // The established arm below already does this.
                            new_source_rx = None;
                            injection_channel_open = false;
                            if pending_futs.is_empty() {
                                info!("Source injection channel closed with no active source tasks left; proceeding to retry rounds");
                                break;
                            }
                        }
                    }
                    // Accept a pre-handshaked stream from the
                    // established-source channel. Same wiring as the
                    // metadata path above except we pass the supplied
                    // reader/writer/peer_user_hash through as
                    // `pre_established` so `download_parts_from_source`
                    // skips its own connect+Hello+EmuleInfo dance.
                    // Without this branch, when a LowID peer reaches
                    // us via KAD callback for a file we're already
                    // downloading, network/mod.rs would otherwise just
                    // metadata-inject the peer into `new_source_rx`,
                    // which then triggers a fresh outbound connect that
                    // can't reach a LowID peer behind NAT — every such
                    // injection failed with `stage:hello_wait: forcibly
                    // closed` before this fix.
                    new_est = async {
                        match &mut new_established_rx {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if let Some(es) = new_est {
                            let source = es.source;
                            let stream = es.stream;

                            // Compute parts BEFORE bumping counters /
                            // emitting events / mutating the chunk
                            // selector — same reasoning as the
                            // metadata-injection arm above. If no
                            // part can be assigned, the live stream
                            // is dropped (nothing else to do with it
                            // — only one task can read each TCP
                            // socket) but we don't pollute counters /
                            // UI totals. Without this ordering, an
                            // unusable callback inflates `total_sources`
                            // and the UI's source count permanently.
                            let parts = {
                                match select_part_for_new_source(
                                    &chunk_selector,
                                    &tracker,
                                    &source.available_parts,
                                    self.control.is_preview_priority(),
                                )
                                .await
                                {
                                    Some(p) => vec![p],
                                    None => Vec::new(),
                                }
                            };
                            if parts.is_empty() {
                                debug!(
                                    "Pre-established source {}:{} has no assignable parts; dropping stream",
                                    source.peer_ip, source.peer_port,
                                );
                                let _ = event_tx
                                    .send(DownloadEvent::SourceDetail {
                                        transfer_id: self.transfer_id.clone(),
                                        ip: source.peer_ip.clone(),
                                        port: source.peer_port,
                                        status: "parts_busy".to_string(),
                                        queue_rank: None,
                                        speed: 0,
                                        transferred: 0,
                                        client_software: String::new(),
                                        peer_name: String::new(),
                                        failure_kind: None,
                                        available_parts: None,
                                        total_parts: None,
                                        country_code: None,
                                    })
                                    .await;
                                drop(stream);
                                continue;
                            }

                            // Commit phase: only now that we know the
                            // worker will actually run, bump counters
                            // and update the chunk selector. The
                            // injection deadline is reset here rather
                            // than on entry for the same reason — see
                            // the metadata arm above.
                            injection_deadline = None;
                            let src_idx = next_src_idx;
                            next_src_idx += 1;
                            let new_total = commit_known_source(
                                &mut known_sources,
                                &total_sources,
                                &source.peer_ip,
                                source.peer_port,
                            );
                            let _ = event_tx
                                .send(DownloadEvent::SourcesUpdate {
                                    transfer_id: self.transfer_id.clone(),
                                    total: new_total,
                                    active: active_count.load(Ordering::Relaxed),
                                    queued: queued_count.load(Ordering::Relaxed),
                                })
                                .await;
                            // Spelled as `add_source` rather than open-coded, so
                            // that grepping the add/remove pair finds it. The
                            // matching `remove_source` is at the bottom of the
                            // task spawned just below.
                            chunk_selector
                                .write()
                                .await
                                .add_source(&source.available_parts);
                            info!(
                                "Injecting pre-established source {}:{} (idx {src_idx}) into active download",
                                source.peer_ip, source.peer_port,
                            );
                            // Not a firewalled peer, for the retry rounds to
                            // dial: nobody listens where it connected from.
                            if stream.peer_caps.is_high_id() {
                                remember_injected_source(&mut injected_sources, source.clone());
                            }
                            let src = source.clone();
                            let trk = tracker.clone();
                            let pp = part_path.clone();
                            let fh = self.file_hash;
                            let fs = self.file_size;
                            let uh = self.user_hash;
                            let nn = self.nickname.read().await.clone();
                            let tp = self.tcp_port;
                            let up = self.udp_port;
                            let bw = self.bandwidth_limiter.clone();
                            let _ptx = event_tx.clone();
                            let ph = part_hashes.clone();
                            let aich_m = shared_aich_master.clone();
                            let sa = active_count.clone();
                            let sq = queued_count.clone();
                            let sm = self.source_manager.clone();
                            let cm = self.credit_manager.clone();
                            let cmt = self.comment_manager.clone();
                            let cs = chunk_selector.clone();
                            let avail = source.available_parts.clone();
                            let etx = event_tx.clone();
                            let tid = self.transfer_id.clone();
                            let bi = self.shared_buddy_info.clone();
                            let ctrl = self.control.clone();
                            let sem = conn_budget.clone();

                            let fail_etx = event_tx.clone();
                            let fail_tid = self.transfer_id.clone();
                            let fail_ip = source.peer_ip.clone();
                            let fail_port = source.peer_port;

                            let inj_progress_tx = progress_tx.clone();
                            let obf_enabled = self.obfuscation_enabled;
                            let hello_server = self.server_addr;
                            let inj_ember_hash = self.ember_hash;
                            let inj_ember_pubkey = self.ed25519_public_key;
                            let inj_ember_secret = self.ed25519_secret_key;
                            let inj_nick = self.nickname.read().await.clone();
                            let inj_qw = queue_wait_secs;
                            let inj_shared_out = shared_part_file.clone();
                            let inj_epx = self.ember_payload.clone();
                            let inj_epx_gen = self.ember_payload_generation.clone();
                            let inj_aich_p = self.aich_pending.clone();
                            let inj_ipf = self.ip_filter.clone();
                            let inj_ban = self.banned_ips.clone();
                            let inj_ext = self.external_ip;
                            let inj_geo = self.geoip.clone();
                            let inj_fh = self.friend_hashes.clone();
                            let inj_sx_oh = self.sx_overhead.clone();
                            let inj_epx_oh = self.epx_overhead.clone();
                            let inj_file_req_oh = self.file_req_overhead.clone();
                            let inj_missing_parts = peers_missing_parts.clone();
                            let inj_disk_full = disk_full.clone();
                            let inj_outcomes = source_outcomes.clone();
                            let src_drop_tx = drop_tx.clone();
                            let handle = tokio::spawn(async move {
                                // Paired with the `add_source` at the injection
                                // site above, before this task was spawned.
                                let freq_avail =
                                    WireAvailabilityGuard::counted(&cs, avail.clone(), &src_drop_tx);
                                let cancel_ctrl = ctrl.clone();
                                let result = tokio::select! {
                                    res = download_parts_from_source(
                                        src_idx, &src, &parts, trk, &pp, &fh, fs, &uh, &nn,
                                        tp, up, bw, inj_progress_tx, ph, aich_m, sa, sq, sm, cm,
                                        cmt, Some(cs.clone()), avail, Some(etx), tid, bi, ctrl,
                                        obf_enabled, hello_server, inj_qw,
                                        Some(inj_shared_out), inj_epx, inj_epx_gen,
                                        inj_aich_p,
                                        inj_ipf, inj_ban, inj_ext,
                                        inj_geo, inj_fh,
                                        inj_ember_hash,
                                        inj_ember_pubkey,
                                        inj_ember_secret,
                                        inj_nick,
                                        inj_sx_oh,
                                        inj_epx_oh,
                                        inj_file_req_oh,
                                        // The crucial bit: hand the
                                        // already-handshaked stream to
                                        // download_parts_from_source so it
                                        // takes the adoption branch instead
                                        // of dialing the LowID peer back.
                                        Some(stream),
                                        inj_missing_parts,
                                        Some(src_drop_tx),
                                        &sem,
                                    ) => res,
                                    _ = cancel_with_grace(&cancel_ctrl) => Err(anyhow::anyhow!("cancelled by user")),
                                };
                                freq_avail.release().await;
                                note_session_end(&inj_outcomes, &fail_ip, fail_port, &result);
                                if let Err(e) = &result {
                                    note_disk_full(&inj_disk_full, e);
                                    let err_str = e.to_string();
                                    if super::transfer::should_emit_source_failed(&err_str) {
                                        warn!("Pre-established source {} ({}) failed: {e:#}", src_idx, fail_ip);
                                        let _ = fail_etx.send(DownloadEvent::SourceDetail {
                                            transfer_id: fail_tid,
                                            ip: fail_ip,
                                            port: fail_port,
                                            status: "failed".to_string(),
                                            queue_rank: None,
                                            speed: 0,
                                            transferred: 0,
                                            client_software: String::new(),
                                            peer_name: String::new(),
                                            failure_kind: Some(super::transfer::classify_error(&err_str)),
                                            available_parts: None,
                                            total_parts: None,
                                            country_code: None,
                                        }).await;
                                    }
                                }
                                (src_idx, parts, result)
                            });
                            source_aborts.track(&handle);
                            injected_abort_handles.push(handle.abort_handle());
                            pending_futs.push(handle);
                        } else {
                            // Established channel closed — drop our
                            // handle to it so future select iterations
                            // skip the recv branch entirely (via the
                            // `std::future::pending` sentinel).
                            new_established_rx = None;
                        }
                    }
                }
            }
            // Drain remaining handles. Always abort first so pause/cancel
            // teardown cannot leave orphan writers on the .part file (N1).
            for ah in &abort_handles {
                ah.abort();
            }
            for ah in &injected_abort_handles {
                ah.abort();
            }
            while let Some(joined) = pending_futs.next().await {
                match joined {
                    Ok((src_idx, parts, Ok(_))) => {
                        tracing::debug!(
                            "source task {src_idx} completed during drain for parts {:?}",
                            parts
                        );
                    }
                    Ok((src_idx, parts, Err(e))) => {
                        tracing::debug!(
                            "source task {src_idx} for parts {:?} ended with error during drain: {e}",
                            parts
                        );
                    }
                    Err(e) if e.is_cancelled() => {
                        tracing::debug!("source task cancelled during drain: {e}");
                    }
                    Err(e) => {
                        tracing::warn!("source task join failed during drain: {e}");
                    }
                }
            }

            // Hand the still-open injection channel back to the outer
            // scope so the retry-rounds loop below can keep accepting
            // fresh sources during cooldown sleeps.
            if injection_channel_open {
                post_phase_new_source_rx = new_source_rx;
            }
            // Hand the established-stream channel back to the outer scope too so
            // the retry-rounds loop can keep adopting inbound KAD/server
            // callbacks (it's `None` here only if the channel already closed).
            post_phase_new_established_rx = new_established_rx;
        } else {
            // Settled, not merely byte-complete: a source whose part just
            // failed MD4 still leaves no gap while its AICH round-trip is in
            // flight, and aborting it there throws away a ~180 KiB repair in
            // favour of a failed whole-file verification. Falling through to
            // the `else` branch simply awaits it instead.
            let all_parts_done = {
                let t = tracker.read().await;
                t.all_complete_and_settled()
            };
            if all_parts_done {
                for handle in handles {
                    handle.abort();
                    let _ = handle.await;
                }
            } else {
                for handle in handles {
                    if let Ok((_src_idx, _parts, result)) = handle.await {
                        if result.is_err() {
                            // Parts from failed sources remain incomplete in tracker
                        }
                    }
                }
            }
        }

        // Drop our copy of progress_tx so the aggregator can finish once all
        // initial and injected source tasks are done.
        drop(progress_tx);

        aggregator.await?;
        if disk_full_hit(&disk_full) {
            return Err(disk_full_error());
        }

        // Emit final source counts after all tasks complete
        let _ = event_tx
            .send(DownloadEvent::SourcesUpdate {
                transfer_id: self.transfer_id.clone(),
                total: total_sources.load(Ordering::Relaxed),
                active: active_count.load(Ordering::Relaxed),
                queued: queued_count.load(Ordering::Relaxed),
            })
            .await;

        // Retry incomplete parts (from failed sources or hash mismatches).
        //
        // Two backoff knobs prevent the previously-observed retry storm
        // where a single dead source (failing instantly at hello_wait)
        // would burn through all 3 retry rounds in ~1.3 seconds and get
        // us soft-banned by the remote eMule client for re-asking faster
        // than `FILEREASKTIME`:
        //   * `RETRY_ROUND_MIN_INTERVAL_SECS`: minimum wall-clock gap
        //     between consecutive retry rounds. If a round drains in
        //     less than this (because every source rejected us
        //     immediately), we sleep the remainder before the next round.
        //   * `SOURCE_RETRY_COOLDOWN_SECS`: minimum gap between two
        //     dial attempts to the same `(ip, port)`. Skips a source
        //     that we (or the initial spawn loop) just tried, regardless
        //     of which round we're in.
        // Rounds where every candidate source is on cooldown DO NOT
        // consume the retry budget — we sleep until the soonest cooldown
        // expires and re-evaluate. This keeps the retry budget available
        // for genuinely fresh attempts.
        const RETRY_ROUND_MIN_INTERVAL_SECS: u64 = 30;
        // Per-source redial cooldown. Raised from the historical 60 s to
        // match eMule's `FILEREASKTIME` (29 min, `DownloadClient.cpp:1889`
        // case DS_ONQUEUE). The 60 s value caused Ember to churn any
        // peer that kicked us from its queue — reconnecting at 60 s
        // intervals looks like bot behaviour and makes modern eMule
        // peers ignore us (some anti-leecher mods even ban on reconnect
        // rate). With `FILEREASKTIME` we redial at the same cadence
        // eMule does, giving the peer a chance to retain our queue slot
        // by user_hash across the reconnect — same mechanism that lets
        // eMule climb to queue rank 1 over hours/days rather than
        // restarting at the bottom every 60 s like we did.
        //
        // Fast-failing paths that never reached queue state (TCP connect
        // failure, hello timeout) keep a shorter cooldown via
        // `HELLO_FAIL_COOLDOWN_SECS` — see the cooldown-lookup logic
        // below. That shorter floor is eMule's `MIN_REQUESTTIME` (~10 min),
        // not 60 s: uploaders ban a user hash that re-asks faster, and
        // the 60 s loop is exactly what turned two reachable HighIDs
        // into instant RSTs. We only want the 29 min patience for peers
        // that actually queued us.
        const SOURCE_RETRY_COOLDOWN_SECS: u64 = super::dead_sources::FILEREASKTIME_SECS as u64;
        let retry_round_min_interval =
            std::time::Duration::from_secs(RETRY_ROUND_MIN_INTERVAL_SECS);

        let max_retry_rounds = self.ed2k_limits.multisource_retry_rounds;
        let mut source_dial_history: HashMap<(String, u16), (std::time::Instant, CooldownKind)> =
            HashMap::new();
        {
            let now = std::time::Instant::now();
            // Only peers a task ran for were dialled. One left with no part
            // (every part it has already at `MAX_SOURCES_PER_PART`) was never
            // asked anything, and would otherwise sit out a full
            // `MIN_REQUESTTIME` it never earned.
            let dialled_initial = self
                .sources
                .iter()
                .zip(&initial_dialled)
                .filter_map(|(s, &dialled)| dialled.then_some(s));
            for s in dialled_initial.chain(injected_sources.iter()) {
                source_dial_history.insert(
                    (s.peer_ip.clone(), s.peer_port),
                    (now, CooldownKind::Unknown),
                );
            }
        }
        let mut last_round_end: Option<std::time::Instant> = None;
        let mut retry_round: u32 = 0;

        // Inbound KAD/server callback streams that arrive during retry rounds
        // are adopted as detached tasks against the shared tracker/part file
        // (exactly like the active-phase established arm). They report progress
        // through this dedicated aggregator because the phase-1 `progress_tx`
        // aggregator was already awaited above and is closed by now.
        let mut adopted_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let mut pending_established: Vec<EstablishedSource> = Vec::new();
        // Sources handed over while a round's sources run, to be dialled the
        // same way: a round can last as long as its steadiest source, and kept
        // for the next one they went unasked for hours.
        let mut pending_dials: Vec<DownloadSource> = Vec::new();
        // Sources handed over between rounds, until the next round's
        // assignment shows which of them it dials.
        let mut awaiting_round: Vec<DownloadSource> = Vec::new();
        let (adopt_progress_tx, adopt_progress_rx) = mpsc::channel::<(usize, i64)>(256);
        let adopt_agg = tokio::spawn(forward_progress(
            adopt_progress_rx,
            tracker.clone(),
            progress_gate.clone(),
            event_tx.clone(),
            self.transfer_id.clone(),
            self.file_size,
        ));

        // Adopts every stream in `pending_established`: at the top of each retry
        // round, and as soon as one arrives while a round's sources run. Dials
        // every source in `pending_dials` likewise.
        macro_rules! adopt_pending_callbacks {
            ($round:expr) => {
                let arrivals: Vec<(DownloadSource, Option<EstablishedStream>)> =
                    std::mem::take(&mut pending_established)
                        .into_iter()
                        .map(|es| (es.source, Some(es.stream)))
                        .chain(std::mem::take(&mut pending_dials).into_iter().map(|source| (source, None)))
                        .collect();
                for (source, stream) in arrivals {
                    // Assign a part exactly like the active-phase arm: pick the
                    // best needed part this peer can serve. If none is assignable
                    // (everything already complete / in-progress in endgame) the
                    // live stream is dropped — only one task can read a socket.
                    let parts = {
                        match select_part_for_new_source(
                            &chunk_selector,
                            &tracker,
                            &source.available_parts,
                            self.control.is_preview_priority(),
                        )
                        .await
                        {
                            Some(p) => vec![p],
                            None => Vec::new(),
                        }
                    };
                    if parts.is_empty() {
                        debug!(
                            "Arrived source {}:{} has no assignable parts; letting it go",
                            source.peer_ip, source.peer_port,
                        );
                        let _ = event_tx
                            .send(DownloadEvent::SourceDetail {
                                transfer_id: self.transfer_id.clone(),
                                ip: source.peer_ip.clone(),
                                port: source.peer_port,
                                status: "parts_busy".to_string(),
                                queue_rank: None,
                                speed: 0,
                                transferred: 0,
                                client_software: String::new(),
                                peer_name: String::new(),
                                failure_kind: None,
                                available_parts: None,
                                total_parts: None,
                                country_code: None,
                            })
                            .await;
                        drop(stream);
                        continue;
                    }

                    let src_idx = next_src_idx;
                    next_src_idx += 1;
                    let new_total = commit_known_source(
                        &mut known_sources,
                        &total_sources,
                        &source.peer_ip,
                        source.peer_port,
                    );
                    let _ = event_tx
                        .send(DownloadEvent::SourcesUpdate {
                            transfer_id: self.transfer_id.clone(),
                            total: new_total,
                            active: active_count.load(Ordering::Relaxed),
                            queued: queued_count.load(Ordering::Relaxed),
                        })
                        .await;
                    // Spelled as `add_source` rather than open-coded, so that
                    // grepping the add/remove pair finds it. The matching
                    // `remove_source` is at the bottom of the task spawned below.
                    chunk_selector
                        .write()
                        .await
                        .add_source(&source.available_parts);
                    if stream.is_none() {
                        let key = (source.peer_ip.clone(), source.peer_port);
                        let kind = source_dial_history.get(&key).map_or(CooldownKind::Unknown, |e| e.1);
                        source_outcomes
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .not_asked
                            .remove(&key);
                        source_dial_history.insert(key, (std::time::Instant::now(), kind));
                    }
                    info!(
                        "Retry round {}: {} {}:{} (idx {src_idx})",
                        $round,
                        if stream.is_some() { "adopting inbound callback stream" } else { "dialling handed-over source" },
                        source.peer_ip,
                        source.peer_port,
                    );

                    let src = source.clone();
                    let trk = tracker.clone();
                    let pp = part_path.clone();
                    let fh = self.file_hash;
                    let fs = self.file_size;
                    let uh = self.user_hash;
                    let nn = self.nickname.read().await.clone();
                    let tp = self.tcp_port;
                    let up = self.udp_port;
                    let bw = self.bandwidth_limiter.clone();
                    let a_progress_tx = adopt_progress_tx.clone();
                    let ph = part_hashes.clone();
                    let aich_m = shared_aich_master.clone();
                    let sa = active_count.clone();
                    let sq = queued_count.clone();
                    let sm = self.source_manager.clone();
                    let cm = self.credit_manager.clone();
                    let cmt = self.comment_manager.clone();
                    let cs = chunk_selector.clone();
                    let avail = source.available_parts.clone();
                    let etx = event_tx.clone();
                    let tid = self.transfer_id.clone();
                    let bi = self.shared_buddy_info.clone();
                    let ctrl = self.control.clone();
                    let sem = conn_budget.clone();
                    let fail_etx = event_tx.clone();
                    let fail_tid = self.transfer_id.clone();
                    let fail_ip = source.peer_ip.clone();
                    let fail_port = source.peer_port;
                    let obf_enabled = self.obfuscation_enabled;
                    let hello_server = self.server_addr;
                    let a_ember_hash = self.ember_hash;
                    let a_ember_pubkey = self.ed25519_public_key;
                    let a_ember_secret = self.ed25519_secret_key;
                    let a_nick = self.nickname.read().await.clone();
                    let a_qw = queue_wait_secs;
                    let a_shared_out = shared_part_file.clone();
                    let a_epx = self.ember_payload.clone();
                    let a_epx_gen = self.ember_payload_generation.clone();
                    let a_aich_p = self.aich_pending.clone();
                    let a_ipf = self.ip_filter.clone();
                    let a_ban = self.banned_ips.clone();
                    let a_ext = self.external_ip;
                    let a_geo = self.geoip.clone();
                    let a_fh = self.friend_hashes.clone();
                    let a_sx_oh = self.sx_overhead.clone();
                    let a_epx_oh = self.epx_overhead.clone();
                    let a_file_req_oh = self.file_req_overhead.clone();
                    let a_missing_parts = peers_missing_parts.clone();
                    let a_disk_full = disk_full.clone();
                    let a_outcomes = source_outcomes.clone();
                    let src_drop_tx = drop_tx.clone();
                    let handle = tokio::spawn(async move {
                        // Paired with the `add_source` at the adoption site above,
                        // before this task was spawned.
                        let freq_avail =
                            WireAvailabilityGuard::counted(&cs, avail.clone(), &src_drop_tx);
                        let cancel_ctrl = ctrl.clone();
                        let result = tokio::select! {
                            res = download_parts_from_source(
                                src_idx, &src, &parts, trk, &pp, &fh, fs, &uh, &nn,
                                tp, up, bw, a_progress_tx, ph, aich_m, sa, sq, sm, cm,
                                cmt, Some(cs.clone()), avail, Some(etx), tid, bi, ctrl,
                                obf_enabled, hello_server, a_qw,
                                Some(a_shared_out), a_epx, a_epx_gen,
                                a_aich_p,
                                a_ipf, a_ban, a_ext,
                                a_geo, a_fh,
                                a_ember_hash,
                                a_ember_pubkey,
                                a_ember_secret,
                                a_nick,
                                a_sx_oh,
                                a_epx_oh,
                                a_file_req_oh,
                                stream,
                                a_missing_parts,
                                Some(src_drop_tx),
                                &sem,
                            ) => res,
                            _ = cancel_with_grace(&cancel_ctrl) => Err(anyhow::anyhow!("cancelled by user")),
                        };
                        freq_avail.release().await;
                        note_session_end(&a_outcomes, &fail_ip, fail_port, &result);
                        if let Err(e) = &result {
                            note_disk_full(&a_disk_full, e);
                            let err_str = e.to_string();
                            if super::transfer::should_emit_source_failed(&err_str) {
                                warn!(
                                    "Adopted or handed-over source {} ({}) failed: {e:#}",
                                    src_idx, fail_ip
                                );
                                let _ = fail_etx
                                    .send(DownloadEvent::SourceDetail {
                                        transfer_id: fail_tid,
                                        ip: fail_ip,
                                        port: fail_port,
                                        status: "failed".to_string(),
                                        queue_rank: None,
                                        speed: 0,
                                        transferred: 0,
                                        client_software: String::new(),
                                        peer_name: String::new(),
                                        failure_kind: Some(super::transfer::classify_error(&err_str)),
                                        available_parts: None,
                                        total_parts: None,
                                        country_code: None,
                                    })
                                    .await;
                            }
                        }
                    });
                    source_aborts.track(&handle);
                    adopted_handles.retain(|h| !h.is_finished());
                    adopted_handles.push(handle);
                }
            };
        }

        // Rounds are over once the budget is spent or nothing is left for
        // them to do. A peer that arrives during the waits that follow is
        // dialled there, beside whatever they wait for.
        let mut rounds_over = false;
        loop {
            if rounds_over || retry_round >= max_retry_rounds {
                // Mirrors outlast the peers' retry rounds: a file only a
                // mirror has is still downloading here. Waited for only while
                // one is fetching, not while all of them rest out a backoff,
                // and with the peers' channels still read: a callback stream
                // is adopted and a source handed over is dialled as in the
                // rounds, new or not. Neither ends the wait: a round of its
                // own would come only after every stream and dial already
                // going, which can be hours.
                loop {
                    if web_working.load(Ordering::Relaxed) == 0
                        || web_handles.iter().all(|h| h.is_finished())
                        || disk_full_hit(&disk_full)
                        || tracker.read().await.all_complete_and_settled()
                    {
                        break;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
                        new_est = async {
                            match post_phase_new_established_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            match new_est {
                                Some(es) => {
                                    pending_established.push(es);
                                    adopt_pending_callbacks!(retry_round);
                                }
                                None => post_phase_new_established_rx = None,
                            }
                        }
                        new_src = async {
                            match post_phase_new_source_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            match new_src {
                                Some(source) => {
                                    pending_dials.extend(
                                        take_handed_over(
                                            source,
                                            &mut injected_sources,
                                            &source_dial_history,
                                            &source_outcomes,
                                            &self.file_hash,
                                            &event_tx,
                                            &self.transfer_id,
                                        )
                                        .await,
                                    );
                                    adopt_pending_callbacks!(retry_round);
                                }
                                None => post_phase_new_source_rx = None,
                            }
                        }
                    }
                }

                // Let any in-flight adopted callback downloads finish (they
                // may be actively transferring), still adopting callback
                // streams and taking new peers while they do.
                adopt_pending_callbacks!(retry_round);
                loop {
                    let mut arrived = false;
                    tokio::select! {
                        // See the initial-phase abort above, and the retry round's wait.
                        _ = wait_for_sources_unless_settled(&tracker, &adopted_handles) => break,
                        // The others may be waiting in queues, with nothing to
                        // write that would tell them.
                        _ = wait_for_disk_full(&disk_full) => {
                            for h in &adopted_handles {
                                h.abort();
                            }
                            break;
                        }
                        new_est = async {
                            match post_phase_new_established_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            match new_est {
                                Some(es) => {
                                    pending_established.push(es);
                                    arrived = true;
                                }
                                None => post_phase_new_established_rx = None,
                            }
                        }
                        new_src = async {
                            match post_phase_new_source_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            match new_src {
                                Some(source) => {
                                    pending_dials.extend(
                                        take_handed_over(
                                            source,
                                            &mut injected_sources,
                                            &source_dial_history,
                                            &source_outcomes,
                                            &self.file_hash,
                                            &event_tx,
                                            &self.transfer_id,
                                        )
                                        .await,
                                    );
                                    arrived = true;
                                }
                                None => post_phase_new_source_rx = None,
                            }
                        }
                    }
                    if arrived {
                        adopt_pending_callbacks!(retry_round);
                    }
                }
                break;
            }
            if disk_full_hit(&disk_full) {
                for handle in adopted_handles.drain(..) {
                    handle.abort();
                    let _ = handle.await;
                }
                drop(adopt_progress_tx);
                let _ = adopt_agg.await;
                return Err(disk_full_error());
            }
            if let Err(e) = check_control(&self.control).await {
                for handle in adopted_handles.drain(..) {
                    let _ = handle.await;
                }
                drop(adopt_progress_tx);
                let _ = adopt_agg.await;
                return Err(e);
            }

            let incomplete: Vec<usize> = {
                let t = tracker.read().await;
                (0..t.part_count)
                    .filter(|&i| !t.is_part_complete(i))
                    .collect()
            };
            if incomplete.is_empty() {
                rounds_over = true;
                continue;
            }

            // Inter-round backoff: never start a retry round less than
            // `retry_round_min_interval` after the previous one ended.
            // Without this, a peer that fails at hello in 200 ms gets
            // re-dialled three times in under a second.
            if let Some(end) = last_round_end {
                let elapsed = end.elapsed();
                if elapsed < retry_round_min_interval {
                    let wait = retry_round_min_interval - elapsed;
                    info!(
                        "Retry round {}/{}: previous round ended {:.1}s ago, sleeping {:.1}s before next attempt",
                        retry_round + 1,
                        max_retry_rounds,
                        elapsed.as_secs_f64(),
                        wait.as_secs_f64(),
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        _ = wait_for_rounds_moot(&tracker, &disk_full) => {}
                        _ = self.control.wait_cancelled() => {
                            for handle in adopted_handles.drain(..) {
                                let _ = handle.await;
                            }
                            drop(adopt_progress_tx);
                            let _ = adopt_agg.await;
                            anyhow::bail!("cancelled by user");
                        }
                    }
                    // Back through the checks above: the file may be complete,
                    // the disk full or the download paused by now.
                    continue;
                }
            }

            // Drain any sources that arrived via the injection channel
            // while we were running the previous retry round (or
            // sleeping a cooldown). This is the retry-phase counterpart
            // to the active-phase select! arm at line 1270; without it,
            // KAD/server discovery results that land between rounds
            // would only take effect on the next download attempt.
            if let Some(rx) = post_phase_new_source_rx.as_mut() {
                loop {
                    match rx.try_recv() {
                        Ok(source) => {
                            info!(
                                "Retry round {}: accepting injected source {}:{} from KAD/server discovery",
                                retry_round + 1,
                                source.peer_ip,
                                source.peer_port
                            );
                            awaiting_round.push(source.clone());
                            remember_injected_source(&mut injected_sources, source);
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            post_phase_new_source_rx = None;
                            break;
                        }
                    }
                }
            }

            // Drain + adopt any inbound callback streams (from cooldown-sleep
            // wakeups buffered into `pending_established`, plus anything sitting
            // in the channel right now). Each live stream is handed straight to
            // `download_parts_from_source` with `Some(stream)` so it adopts the
            // already-handshaked connection instead of dialing the firewalled
            // peer back (which can never succeed). This is the retry-phase
            // counterpart to the active-phase established-stream select arm.
            if let Some(rx) = post_phase_new_established_rx.as_mut() {
                loop {
                    match rx.try_recv() {
                        Ok(es) => pending_established.push(es),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            post_phase_new_established_rx = None;
                            break;
                        }
                    }
                }
            }
            adopt_pending_callbacks!(retry_round + 1);

            // Deduplicate on the dial key. `injected_sources` is appended to
            // on every re-injection with no existing-entry check, so over a
            // long download one peer accumulated several rows and appeared as
            // several independent candidate indices. The cooldown filter is
            // keyed on `(ip, port)` and evaluated once per round, and
            // `source_dial_history` is only stamped *after* assignment, so
            // every copy passed and each could be handed a different part and
            // spawned concurrently — several simultaneous TCP connections to
            // the same peer, which is exactly the pattern the surrounding
            // cooldown and dial pacing exist to avoid and which anti-leecher
            // mods penalise. `claim_live_peer` only catches it after connect,
            // Hello and EmuleInfo have already completed.
            let all_sources: Vec<DownloadSource> = {
                let mut seen: std::collections::HashSet<(String, u16)> =
                    std::collections::HashSet::new();
                self.sources
                    .iter()
                    .chain(injected_sources.iter())
                    .filter(|s| seen.insert((s.peer_ip.clone(), s.peer_port)))
                    .cloned()
                    .collect()
            };

            // Apply the cooldowns source tasks earned since the last round
            // (queued us, or had nothing we need). Doing this at round
            // boundary avoids holding the mutex while we work. A peer this
            // worker never dialed itself (an adopted callback) is timed from
            // now.
            let no_file: HashSet<(String, u16)> = {
                // Recover the inner state if the mutex was poisoned by a panic
                // in a worker task — the contained data is still consistent
                // (only inserts happen under this lock) and dropping the whole
                // download over an unrelated panic would be worse than
                // continuing. The other lock sites likewise tolerate it.
                let mut outcomes = source_outcomes
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let now = std::time::Instant::now();
                for (key, kind) in outcomes.cooldowns.drain() {
                    source_dial_history
                        .entry(key)
                        .and_modify(|entry| entry.1 = kind)
                        .or_insert((now, kind));
                }
                for (key, again_at) in outcomes.not_asked.drain() {
                    let Some(entry) = source_dial_history.get_mut(&key) else {
                        continue;
                    };
                    // The stamp whose cooldown ends then. A clock that does not
                    // reach that far back keeps the dial's own.
                    if let Some(at) = again_at.checked_sub(entry.1.cooldown()) {
                        entry.0 = at;
                    }
                }
                const MAX_DIAL_HISTORY: usize = 8_192;
                if source_dial_history.len() > MAX_DIAL_HISTORY {
                    source_dial_history.retain(|_, (at, kind)| {
                        now.saturating_duration_since(*at) < kind.cooldown()
                    });
                    if source_dial_history.len() > MAX_DIAL_HISTORY {
                        let drop_n = (source_dial_history.len() / 4).max(1);
                        let mut oldest: Vec<_> = source_dial_history
                            .iter()
                            .map(|(k, (at, _))| (*at, k.clone()))
                            .collect();
                        oldest.sort_unstable_by_key(|(at, _)| *at);
                        for (_, k) in oldest.into_iter().take(drop_n) {
                            source_dial_history.remove(&k);
                        }
                    }
                }
                outcomes.no_file.clone()
            };

            // Build the cooldown-eligible candidate list once; re-used
            // by every part assignment below. `source_dial_history`
            // now carries the cooldown kind (queued vs. unknown/failed),
            // so a peer that kicked us from its queue gets the long
            // 29 min cooldown and a peer that simply refused a TCP
            // connection gets the hello-fail cooldown (`MIN_REQUESTTIME`).
            let now = std::time::Instant::now();
            // Our last `OP_STARTUPLOADREQ` may predate this download's own
            // history (a pause, a restart, another transfer path), so the
            // process-wide record gates dials alongside `source_dial_history`.
            let file_hash = self.file_hash;
            let reask_wait = |s: &DownloadSource| -> std::time::Duration {
                // Its last dial is still going, as one made between rounds can
                // be; assigned again it would only use up the round.
                let dialling = LivePeerId::Dialling(s.peer_ip.clone(), s.peer_port);
                if is_live_peer(&self.transfer_id, &dialling) {
                    return std::time::Duration::from_secs(60);
                }
                peer_hold_off(s, &file_hash)
            };
            // Read once per round: the cooldown-sleep below must see the same
            // waits that ruled sources out here. A wait that ran out between
            // two reads left nobody eligible yet nothing to sleep for, and the
            // zero-wait guard then ended the retry phase with budget left.
            let reask_waits: Vec<std::time::Duration> =
                all_sources.iter().map(reask_wait).collect();
            let eligible: Vec<bool> = all_sources
                .iter()
                .zip(&reask_waits)
                .map(|(s, reask)| {
                    let key = (s.peer_ip.clone(), s.peer_port);
                    let cooled = match source_dial_history.get(&key) {
                        Some((t, kind)) => now.duration_since(*t) >= kind.cooldown(),
                        None => true,
                    };
                    cooled && reask.is_zero() && !no_file.contains(&key)
                })
                .collect();

            let mut retry_assignments: Vec<Vec<usize>> = vec![Vec::new(); all_sources.len()];
            let mut next_source_cursor = 0usize;
            // Sort by ascending rarity so the rarest parts get assigned first
            let mut sorted_incomplete = incomplete.clone();
            {
                let cs = chunk_selector.read().await;
                sorted_incomplete
                    .sort_by_key(|&p| cs.part_frequency.get(p).copied().unwrap_or(u16::MAX));
            }
            for &part_idx in &sorted_incomplete {
                // Split candidates into three priority tiers:
                //   1. `known_has`: peer's OP_FILESTATUS explicitly
                //      confirmed they hold `part_idx`.
                //   2. `unknown`: peer's bitmap is empty (we haven't
                //      done a handshake yet); they might have it.
                //   3. (implicit) skipped: peer has a bitmap that
                //      marks `part_idx` as missing, OR the shared
                //      `peers_missing_parts` registry recorded a
                //      prior drop-after-accept on this part.
                //
                // Fix A / Fix B: prefer `known_has` over `unknown`,
                // and never include a peer we've observed dropping on
                // this exact part. The old code collapsed `known_has`
                // and `unknown` into one list, which meant a peer
                // that had just FINed us mid-session would be
                // re-picked on the next retry round for the same
                // doomed part.
                let mut known_has = Vec::new();
                let mut unknown = Vec::new();
                for (src_idx, source) in all_sources.iter().enumerate() {
                    if !eligible[src_idx] {
                        continue;
                    }
                    if peer_confirmed_missing_part(
                        &peers_missing_parts,
                        &source.peer_ip,
                        source.peer_port,
                        part_idx,
                    ) {
                        continue;
                    }
                    if source.available_parts.is_empty() {
                        unknown.push(src_idx);
                    } else if source
                        .available_parts
                        .get(part_idx)
                        .copied()
                        .unwrap_or(false)
                    {
                        known_has.push(src_idx);
                    }
                }
                let candidates = if !known_has.is_empty() {
                    known_has
                } else {
                    unknown
                };
                if candidates.is_empty() {
                    continue;
                }
                let chosen = candidates[next_source_cursor % candidates.len()];
                next_source_cursor = next_source_cursor.wrapping_add(1);
                retry_assignments[chosen].push(part_idx);
            }
            // The rest of those handed over since the last assignment: still
            // cooling down, or with more sources than parts to go round.
            for source in std::mem::take(&mut awaiting_round) {
                let assigned = all_sources.iter().zip(&retry_assignments).any(|(s, parts)| {
                    !parts.is_empty() && s.peer_ip == source.peer_ip && s.peer_port == source.peer_port
                });
                if !assigned {
                    release_handed_over(&event_tx, &self.transfer_id, &source_outcomes, &source).await;
                }
            }

            // If the cooldown filter left us with nothing to dial, sleep
            // until the soonest cooldown expires and re-evaluate WITHOUT
            // consuming a retry round. (The retry budget exists to bound
            // genuine retry attempts, not to be spent waiting on
            // cooldowns.)
            let assigned_count: usize = retry_assignments.iter().map(|v| v.len()).sum();
            if assigned_count == 0 {
                // Find the soonest cooldown expiry among sources that
                // actually have at least one needed part AND haven't
                // already demonstrated they can't serve any of them.
                // Fix B: a peer that FINed us on every remaining part
                // is effectively dead for this transfer — don't block
                // the retry budget waiting on its cooldown to expire.
                let mut next_eligible: Option<std::time::Duration> = None;
                for (src_idx, source) in all_sources.iter().enumerate() {
                    if no_file.contains(&(source.peer_ip.clone(), source.peer_port)) {
                        continue;
                    }
                    let has_useful_part = sorted_incomplete.iter().any(|&p| {
                        if peer_confirmed_missing_part(
                            &peers_missing_parts,
                            &source.peer_ip,
                            source.peer_port,
                            p,
                        ) {
                            return false;
                        }
                        source.available_parts.is_empty()
                            || source.available_parts.get(p).copied().unwrap_or(false)
                    });
                    if !has_useful_part {
                        continue;
                    }
                    let key = (source.peer_ip.clone(), source.peer_port);
                    let remaining = match source_dial_history.get(&key) {
                        Some((t, kind)) => kind
                            .cooldown()
                            .checked_sub(now.duration_since(*t))
                            .unwrap_or_default(),
                        None => std::time::Duration::ZERO,
                    }
                    .max(reask_waits[src_idx]);
                    next_eligible = Some(match next_eligible {
                        Some(cur) => cur.min(remaining),
                        None => remaining,
                    });
                }
                match next_eligible {
                    None => {
                        // No source has any of the parts we still need —
                        // retry rounds can't help. Fall out of the loop
                        // and let the outer logic re-queue the transfer.
                        info!("Retry round budget unused: no source advertises any of the {} remaining parts", sorted_incomplete.len());
                        rounds_over = true;
                        continue;
                    }
                    Some(d) if d.is_zero() => {
                        // Shouldn't happen given assigned_count == 0,
                        // but defend against an infinite tight loop.
                        warn!("Retry assignment empty despite eligible sources — bailing to avoid loop");
                        rounds_over = true;
                        continue;
                    }
                    Some(wait) => {
                        // Cap each individual sleep slice at
                        // `COOLDOWN_WAKE_INTERVAL` so we re-evaluate
                        // candidates periodically — the visible source
                        // set can grow between rounds via KAD or server
                        // discovery, and a 29-minute single sleep would
                        // hide newly-discovered sources from the
                        // dispatcher until it elapsed. Within that slice
                        // we also wake immediately on any source arriving
                        // via the injection channel, so a fresh
                        // discovery doesn't have to wait out the next
                        // 60-second wake either.
                        const COOLDOWN_WAKE_INTERVAL: std::time::Duration =
                            std::time::Duration::from_secs(60);
                        let slice = wait.min(COOLDOWN_WAKE_INTERVAL);
                        info!(
                            "Retry round {}/{}: all candidate sources on cooldown ({:.1}s remaining), sleeping {:.1}s before re-evaluating",
                            retry_round + 1,
                            max_retry_rounds,
                            wait.as_secs_f64(),
                            slice.as_secs_f64(),
                        );
                        // Wake early on EITHER a freshly-discovered source
                        // (metadata) OR an inbound callback stream — the latter
                        // is the firewalled-peer connect-back we requested at
                        // the start of retry rounds and must adopt promptly
                        // (buffering it long risks the peer timing the socket
                        // out). The `std::future::pending` sentinels keep each
                        // arm inert when its channel is already closed.
                        tokio::select! {
                            biased;
                            _ = self.control.wait_cancelled() => {
                                for handle in adopted_handles.drain(..) {
                                    let _ = handle.await;
                                }
                                drop(adopt_progress_tx);
                                let _ = adopt_agg.await;
                                anyhow::bail!("cancelled by user");
                            }
                            _ = tokio::time::sleep(slice) => {}
                            _ = wait_for_rounds_moot(&tracker, &disk_full) => {}
                            new_src = async {
                                match post_phase_new_source_rx.as_mut() {
                                    Some(rx) => rx.recv().await,
                                    None => std::future::pending().await,
                                }
                            } => {
                                match new_src {
                                    Some(source) => {
                                        info!(
                                            "Cooldown sleep on round {}/{} woken early by injected source {}:{}",
                                            retry_round + 1,
                                            max_retry_rounds,
                                            source.peer_ip,
                                            source.peer_port,
                                        );
                                        awaiting_round.push(source.clone());
                                        remember_injected_source(&mut injected_sources, source);
                                    }
                                    None => {
                                        post_phase_new_source_rx = None;
                                    }
                                }
                            }
                            new_est = async {
                                match post_phase_new_established_rx.as_mut() {
                                    Some(rx) => rx.recv().await,
                                    None => std::future::pending().await,
                                }
                            } => {
                                match new_est {
                                    Some(es) => {
                                        info!(
                                            "Cooldown sleep on round {}/{} woken early by inbound callback stream {}:{}",
                                            retry_round + 1,
                                            max_retry_rounds,
                                            es.source.peer_ip,
                                            es.source.peer_port,
                                        );
                                        // Adopted at the top of the next
                                        // iteration's established drain.
                                        pending_established.push(es);
                                    }
                                    None => {
                                        post_phase_new_established_rx = None;
                                    }
                                }
                            }
                        }
                        // Loop back without incrementing retry_round so
                        // a cooldown-only round doesn't burn the budget.
                        continue;
                    }
                }
            }

            retry_round += 1;
            debug!(
                "Retry round {}/{}: {} incomplete parts, dialing {} source(s)",
                retry_round,
                max_retry_rounds,
                incomplete.len(),
                retry_assignments.iter().filter(|v| !v.is_empty()).count(),
            );

            // Record dial timestamps for every source we're about to
            // retry, so subsequent rounds (or a new round triggered by
            // the cooldown sleep above) skip them until the cooldown
            // window expires. Preserve the existing `CooldownKind` for
            // peers we've seen before — a peer that queued us once and
            // dropped will get re-dialed NOW, but if it queues again
            // then drops again we still want the long 29 min cooldown
            // next round. `CooldownKind::Queued` flips on via the
            // `peers_that_queued` drain at the top of the round loop
            // whenever a retry task calls `emit_source!("queued", …)`.
            for (src_idx, parts) in retry_assignments.iter().enumerate() {
                if parts.is_empty() {
                    continue;
                }
                let s = &all_sources[src_idx];
                let key = (s.peer_ip.clone(), s.peer_port);
                let prior_kind = source_dial_history
                    .get(&key)
                    .map(|e| e.1)
                    .unwrap_or(CooldownKind::Unknown);
                source_dial_history.insert(key, (now, prior_kind));
            }

            let (retry_tx, retry_rx) = mpsc::channel::<(usize, i64)>(256);
            let retry_agg = tokio::spawn(forward_progress(
                retry_rx,
                tracker.clone(),
                progress_gate.clone(),
                event_tx.clone(),
                self.transfer_id.clone(),
                self.file_size,
            ));

            let mut retry_handles = Vec::new();
            for (source_idx, parts) in retry_assignments.into_iter().enumerate() {
                if parts.is_empty() {
                    continue;
                }
                let source = all_sources[source_idx].clone();
                let src_idx = next_src_idx;
                next_src_idx += 1;
                let tracker = tracker.clone();
                let part_path = part_path.clone();
                let file_hash = self.file_hash;
                let file_size = self.file_size;
                let user_hash = self.user_hash;
                let nickname = self.nickname.read().await.clone();
                let tcp_port = self.tcp_port;
                let udp_port = self.udp_port;
                let bw = self.bandwidth_limiter.clone();
                let retry_tx = retry_tx.clone();
                let ph = part_hashes.clone();
                let aich_m = shared_aich_master.clone();
                let ra = active_count.clone();
                let rq = queued_count.clone();
                let rsm = self.source_manager.clone();
                let rcm = self.credit_manager.clone();
                let rcmt = self.comment_manager.clone();

                let rcs = chunk_selector.clone();
                // Second handle on the selector: `rcs` is moved into
                // `download_parts_from_source`, and this round has to restore
                // the source's frequency contribution around that call.
                let rcs_freq = chunk_selector.clone();
                let ravail = source.available_parts.clone();
                let retx = event_tx.clone();
                let rtid = self.transfer_id.clone();
                let rbi = self.shared_buddy_info.clone();
                let rctrl = self.control.clone();
                let robf = self.obfuscation_enabled;
                let rserver = self.server_addr;
                let r_ember_hash = self.ember_hash;
                let r_ember_pubkey = self.ed25519_public_key;
                let r_ember_secret = self.ed25519_secret_key;
                let r_nick = self.nickname.read().await.clone();
                let rfail_etx = event_tx.clone();
                let rfail_tid = self.transfer_id.clone();
                let rfail_ip = source.peer_ip.clone();
                let rfail_port = source.peer_port;
                let r_qw = queue_wait_secs;
                let r_shared_out = shared_part_file.clone();
                let r_epx = self.ember_payload.clone();
                let r_epx_gen = self.ember_payload_generation.clone();
                let r_aich_p = self.aich_pending.clone();
                let r_ipf = self.ip_filter.clone();
                let r_ban = self.banned_ips.clone();
                let r_ext = self.external_ip;
                let r_geo = self.geoip.clone();
                let r_fh = self.friend_hashes.clone();
                let r_sx_oh = self.sx_overhead.clone();
                let r_epx_oh = self.epx_overhead.clone();
                let r_file_req_oh = self.file_req_overhead.clone();
                let r_sem = conn_budget.clone();
                // The outer loop drains this at the top of the next round
                // and promotes the peer's cooldown — see `CooldownKind`.
                let r_outcomes = source_outcomes.clone();
                let r_missing_parts = peers_missing_parts.clone();
                let r_src_ip = source.peer_ip.clone();
                let r_src_port = source.peer_port;
                let r_disk_full = disk_full.clone();
                let src_drop_tx = drop_tx.clone();
                let handle = tokio::spawn(async move {
                    // Restore this source's frequency contribution for the
                    // duration of the re-dial. `update_frequencies` counted it
                    // once at construction and the source's previous task
                    // removed it on exit, so without this the retry rounds run
                    // against a table that only ever drains — by the second
                    // round `total_sources` is 0, every part lands in the
                    // "very rare" zone, and both rarest-first and the endgame
                    // availability tie-break stop discriminating.
                    if !ravail.is_empty() {
                        rcs_freq.write().await.add_source(&ravail);
                    }
                    let freq_avail =
                        WireAvailabilityGuard::counted(&rcs_freq, ravail.clone(), &src_drop_tx);
                    let cancel_ctrl = rctrl.clone();
                    let result = tokio::select! {
                        res = download_parts_from_source(
                            src_idx, &source, &parts, tracker, &part_path,
                            &file_hash, file_size, &user_hash, &nickname,
                            tcp_port, udp_port, bw, retry_tx, ph, aich_m,
                            ra, rq, rsm, rcm, rcmt, Some(rcs), ravail,
                            Some(retx), rtid, rbi, rctrl, robf, rserver, r_qw,
                            Some(r_shared_out), r_epx, r_epx_gen,
                            r_aich_p,
                            r_ipf, r_ban, r_ext,
                            r_geo, r_fh,
                            r_ember_hash,
                            r_ember_pubkey,
                            r_ember_secret,
                            r_nick,
                            r_sx_oh,
                            r_epx_oh,
                            r_file_req_oh,
                            // Retry round always re-dials; the original
                            // pre-established stream (if any) was consumed
                            // by the initial attempt and is no longer
                            // alive by the time we retry.
                            None,
                            r_missing_parts,
                            Some(src_drop_tx),
                            &r_sem,
                        ) => res,
                        _ = cancel_with_grace(&cancel_ctrl) => Err(anyhow::anyhow!("cancelled by user")),
                    };
                    freq_avail.release().await;
                    // Queue-phase endings (peer kicked us from its upload
                    // queue, TCP dropped while queued, queue full, queue
                    // timeout) cool the peer for 29 min instead of the
                    // hello-fail floor, and no-needed-parts for twice that.
                    // Without this the retry loop hammered the peer after
                    // every queue-state failure, which (a) looked like bot
                    // behaviour to anti-leecher mods and (b) used up the
                    // small `max_retry_rounds` budget in under 5 minutes,
                    // causing downloads to abandon queued peers the user
                    // would have eventually climbed to rank 1 with.
                    note_session_end(&r_outcomes, &r_src_ip, r_src_port, &result);
                    if let Err(e) = result {
                        let err_str = e.to_string();
                        note_disk_full(&r_disk_full, &e);
                        let is_queue_related = super::transfer::is_queue_state_error(&err_str);
                        // Un-suppress queue_detached logs at info
                        // level — historically suppressed to avoid log
                        // spam, but the resulting silent task exit
                        // made these connections invisible in the
                        // diagnostics and masked that we were losing
                        // queue position every time. Other queue-state
                        // errors (full / timeout / NNP) were already
                        // warn-logged above but with `warn!`, which
                        // overstates them — they're normal protocol
                        // states, not failures.
                        if super::transfer::is_queue_detached_error(&err_str) {
                            info!(
                                "Retry source {} ({}): TCP dropped while queued — will re-dial after {}s cooldown",
                                src_idx, r_src_ip, SOURCE_RETRY_COOLDOWN_SECS,
                            );
                        } else if super::transfer::is_user_cancel_error(&err_str) {
                            // User Stop/Cancel/Pause — clean teardown, not a
                            // source failure; skip the penalty-bearing event.
                            info!("Retry source {} ({}): stopped by user", src_idx, r_src_ip);
                        } else if is_queue_related {
                            info!(
                                "Retry source {} ({}): on queue ({err_str}) — will re-dial after {}s cooldown",
                                src_idx, r_src_ip, SOURCE_RETRY_COOLDOWN_SECS,
                            );
                        } else {
                            let _ = rfail_etx
                                .send(DownloadEvent::SourceDetail {
                                    transfer_id: rfail_tid,
                                    ip: rfail_ip,
                                    port: rfail_port,
                                    status: "failed".to_string(),
                                    queue_rank: None,
                                    speed: 0,
                                    transferred: 0,
                                    client_software: String::new(),
                                    peer_name: String::new(),
                                    failure_kind: Some(super::transfer::classify_error(&err_str)),
                                    available_parts: None,
                                    total_parts: None,
                                    country_code: None,
                                })
                                .await;
                            warn!("Retry source {} failed: {e:#}", src_idx);
                        }
                    }
                });
                source_aborts.track(&handle);
                retry_handles.push(handle);
            }

            drop(retry_tx);
            // See the initial-phase abort above: a part still claimed by a
            // source is one that source may yet repair.
            //
            // Callback streams are adopted as they arrive, not at the next
            // round boundary. The firewalled peer connects back while this
            // round's sources are still running, and eMule closes a socket it
            // hears nothing on after `CONNECTION_TIMEOUT` (40 s); buffered
            // here, the stream was dead by the time anything read it.
            loop {
                tokio::select! {
                    _ = wait_for_sources_unless_settled(&tracker, &retry_handles) => break,
                    _ = wait_for_disk_full(&disk_full) => {
                        for h in &retry_handles {
                            h.abort();
                        }
                        break;
                    }
                    new_est = async {
                        match post_phase_new_established_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match new_est {
                            Some(es) => {
                                pending_established.push(es);
                                adopt_pending_callbacks!(retry_round);
                            }
                            None => post_phase_new_established_rx = None,
                        }
                    }
                    new_src = async {
                        match post_phase_new_source_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match new_src {
                            Some(source) => {
                                pending_dials.extend(
                                    take_handed_over(
                                        source,
                                        &mut injected_sources,
                                        &source_dial_history,
                                        &source_outcomes,
                                        &self.file_hash,
                                        &event_tx,
                                        &self.transfer_id,
                                    )
                                    .await,
                                );
                                adopt_pending_callbacks!(retry_round);
                            }
                            None => post_phase_new_source_rx = None,
                        }
                    }
                }
            }
            for h in retry_handles {
                let _ = h.await;
            }
            retry_agg.await?;
            if disk_full_hit(&disk_full) {
                for handle in adopted_handles.drain(..) {
                    handle.abort();
                    let _ = handle.await;
                }
                drop(adopt_progress_tx);
                let _ = adopt_agg.await;
                return Err(disk_full_error());
            }
            // Stamp the round-end so the inter-round backoff at the
            // top of the next iteration can decide whether to sleep.
            last_round_end = Some(std::time::Instant::now());
        }

        // The dispatcher does not end by itself while the download runs.
        // Stopped before the sweep and the final verification, which must not
        // race a writer.
        for h in &web_handles {
            h.abort();
        }
        for h in web_handles.drain(..) {
            let _ = h.await;
        }
        let _ = web_agg.await;
        drop(adopt_progress_tx);
        for h in adopted_handles.drain(..) {
            let _ = h.await;
        }
        let _ = adopt_agg.await;
        if disk_full_hit(&disk_full) {
            return Err(disk_full_error());
        }

        // eMule-style: remaining incomplete parts are handled through normal
        // retry rounds above. Endgame: tighter request pipelining and (when ≤3
        // parts remain) chunk selection biases toward higher availability.

        // Awaited so its writer clone is gone before the `.part` is closed.
        rehash_sweep.abort();
        let _ = rehash_sweep.await;

        // Check if all parts are complete
        let all_done = {
            let t = tracker.read().await;
            t.all_complete()
        };

        if all_done {
            // Checked before the whole-file read: a folder error from the move
            // after it re-queues the download, and every restart read the file
            // again only to fail the same way.
            let download_root = self.download_folders.read().current.clone();
            tokio::task::spawn_blocking(move || {
                super::transfer::prepare_completed_dir(&download_root)
            })
            .await
            .map_err(|e| anyhow::anyhow!("download folder task failed: {e}"))??;
            let retry_delay =
                final_verify_retry_delay(prior_inconclusive_final_verifies(&self.transfer_id));
            if !retry_delay.is_zero() {
                info!(
                    "Waiting {}s before re-verifying {} after an unreadable attempt",
                    retry_delay.as_secs(),
                    self.file_name
                );
                tokio::select! {
                    _ = tokio::time::sleep(retry_delay) => {}
                    _ = self.control.wait_cancelled() => {
                        if let Some(ref registry) = self.tracker_registry {
                            unregister_own_tracker(registry, &self.transfer_id, &tracker);
                        }
                        anyhow::bail!("cancelled by user");
                    }
                }
            }
            let _ = event_tx
                .send(DownloadEvent::Verifying {
                    transfer_id: self.transfer_id.clone(),
                })
                .await;

            // Durability: the per-file writer is shared (Arc) across every
            // source and is only fsynced when its last clone drops, so flush
            // it now — before we verify and rename — so an OS/power crash
            // between the rename and that drop can't leave a "Completed" file
            // with unflushed tail blocks. Mirrors the single-source fsync in
            // transfer.rs.
            shared_part_file
                .sync_data()
                .await
                .context("pre-finalize fsync failed")?;
            // Close our writer handle before the hard-link/copy and the `.part`
            // delete further down: on Windows a handle that is still open is
            // exactly what leaves an orphaned `.part` behind (see
            // `remove_completed_part_best_effort`). Mirrors the single-source
            // `drop(output)` in transfer.rs.
            drop(shared_part_file);

            // Always re-read the `.part` file before finalizing. eMule's
            // completion path trusts verified parts, but our process can be
            // killed between metadata and data writes, and external tools can
            // touch Temp files. A hash-of-known-part-hashes cannot detect that
            // the bytes currently on disk diverged from the verified state.
            let expected = hex::encode(self.file_hash);
            let verify_path = part_path.clone();
            let verify_root = part_root.clone();
            let expected_aich = self.expected_aich_master;
            let ember_expected = self.ember_file_hash;
            let mut ember_pin_failed = false;
            let mut could_not_verify = false;
            // `handle.abort()` cannot interrupt `spawn_blocking`, so a Stop or
            // Pause during "Verifying" would otherwise leave a thread reading a
            // multi-GB file for minutes. `TransferControl` does not expose its
            // inner atomic, so mirror it onto a flag the hashers poll between
            // reads (same shape as the archive-recovery job). Every pause path
            // cancels as well, so watching cancellation alone covers both.
            let verify_cancel = Arc::new(AtomicBool::new(self.control.is_cancelled()));
            let cancel_watch = super::transfer::AbortOnDrop({
                let flag = verify_cancel.clone();
                let control = self.control.clone();
                tokio::spawn(async move {
                    control.wait_cancelled().await;
                    flag.store(true, Ordering::Release);
                })
            });
            let job_cancel = verify_cancel.clone();
            let expected_ed2k = expected.clone();
            let verified_result = match tokio::task::spawn_blocking(move || {
                let allowed = vec![verify_root.to_string_lossy().into_owned()];
                // Tell the library scheduler this drive is in use; it rations
                // reads per physical device and cannot see this one otherwise.
                // Advisory only — the user is waiting on this file.
                let _drive_busy = crate::sharing::disk::note_external_read(&verify_path);
                let (_, mut file) = crate::security::filesystem::open_existing_approved(
                    &verify_path,
                    &allowed,
                    false,
                )?;
                let identity = crate::security::filesystem::opened_file_identity(&file)?;
                // One pass for all three, as the single-source path does. Read
                // one at a time, this walked a finished multi-gigabyte download
                // from end to end once per digest.
                let digests = super::hash::hash_open_file_digests_cancellable(
                    &mut file,
                    super::hash::WantedDigests {
                        aich: expected_aich.is_some(),
                        ember: ember_expected != [0u8; 32],
                    },
                    job_cancel.as_ref(),
                )?;
                if ember_pin_refuted(&digests, &expected_ed2k, expected_aich, ember_expected) {
                    anyhow::bail!(
                        "ember blake3 mismatch: expected={} got={}",
                        hex::encode(ember_expected),
                        hex::encode(digests.ember.unwrap_or_default())
                    );
                }
                Ok::<_, anyhow::Error>((digests.ed2k, identity, digests.aich, digests.part_hashes))
            })
            .await
            {
                Ok(Ok((actual, identity, actual_aich, part_hashes))) if actual == expected => {
                    info!(
                        "Multi-source download complete and verified from disk: {}",
                        self.file_name
                    );
                    Some((identity, actual_aich, part_hashes))
                }
                Ok(Ok((actual, _, _, _))) => {
                    warn!(
                        "Multi-source download hash mismatch for {}: expected={}, got={}",
                        self.file_name, expected, actual
                    );
                    None
                }
                Ok(Err(e)) => {
                    let msg = e.to_string();
                    if super::transfer::is_ember_blake3_mismatch(&msg) {
                        ember_pin_failed = true;
                        warn!(
                            "Ember BLAKE3 pin failed for {}: {msg} — not retrying parts",
                            self.file_name
                        );
                    } else {
                        could_not_verify = true;
                        warn!(
                            "Could not read {} for final verification: {e} — keeping progress",
                            self.file_name
                        );
                    }
                    None
                }
                Err(e) => {
                    could_not_verify = true;
                    warn!(
                        "Hash verification task failed for {}: {e} — keeping progress",
                        self.file_name
                    );
                    None
                }
            };
            drop(cancel_watch);

            // A Stop aborts the verification read part-way through the file.
            // That is not evidence of corruption, so leave the gap list and the
            // `.part` alone instead of falling into the failure path below,
            // which re-opens parts for re-download.
            if verified_result.is_none() && self.control.is_cancelled() {
                if let Some(ref registry) = self.tracker_registry {
                    unregister_own_tracker(registry, &self.transfer_id, &tracker);
                }
                anyhow::bail!("cancelled by user");
            }

            if ember_pin_failed {
                clear_inconclusive_final_verifies(&self.transfer_id);
                let _ = event_tx
                    .send(DownloadEvent::Failed {
                        transfer_id: self.transfer_id.clone(),
                        error: super::transfer::EMBER_BLAKE3_MISMATCH_MSG.to_string(),
                        failure_kind: super::transfer::SourceFailureKind::Permanent,
                        generation: Some(self.control.generation()),
                    })
                    .await;
            } else if let Some((verified_identity, actual_aich, verified_part_hashes)) =
                verified_result
            {
                clear_inconclusive_final_verifies(&self.transfer_id);
                if let Some(expected_aich) = self.expected_aich_master {
                    let computed = actual_aich.ok_or_else(|| {
                        anyhow::anyhow!("AICH verification did not produce a root")
                    })?;
                    if computed != expected_aich {
                        anyhow::bail!(
                            "Expected AICH hash mismatch: expected {}, got {}",
                            hex::encode(expected_aich),
                            hex::encode(computed)
                        );
                    }
                }
                // Verification passed — safe to move file and clean up resume state.
                // Mark every part verified (covers < PARTSIZE single-part
                // files that never set per-part flags, and acts as a
                // belt-and-braces reset for multi-part files).
                let safe_name = {
                    let mut t = tracker.write().await;
                    t.mark_file_hash_verified();
                    super::transfer::seal_control_rename(&self.control, &mut t);
                    crate::sharing::name_tag::completed_download_name(
                        &super::transfer::completed_download_name(t.file_name(), &self.file_name),
                    )
                };
                // A Pause, Stop or Cancel that arrived after verification: the
                // verified `.part` stays where it is and the next run completes
                // it, rather than moving a file the user has just stopped.
                // Decided under the control's gate, so one arriving from here
                // on is refused rather than racing the move.
                if !self.control.begin_finishing() {
                    if let Some(ref registry) = self.tracker_registry {
                        unregister_own_tracker(registry, &self.transfer_id, &tracker);
                    }
                    anyhow::bail!("cancelled by user");
                }
                let pp = part_path.clone();
                let pp_root = part_root.clone();
                let download_root = self.download_folders.read().current.clone();
                let met_roots = allowed_roots.clone();
                let finish_tracker = tracker.clone();
                let finish_part_hashes = part_hashes.clone();
                let finish_tx = event_tx.clone();
                let finish_id = self.transfer_id.clone();
                let finish_id_for_move = self.transfer_id.clone();
                let finish_control = self.control.clone();
                let finish_generation = Some(self.control.generation());
                // A fetch for the feeds code finishes where it asked, in the
                // app data folder, never in `Downloads`.
                let internal_dest = crate::sharing::feed_files::internal_fetch_dest(&self.transfer_id);
                let _ = event_tx
                    .send(DownloadEvent::Completing {
                        transfer_id: self.transfer_id.clone(),
                        generation: finish_generation,
                    })
                    .await;
                // Spawned, not awaited in place: Pause and Stop abort this
                // worker, and `abort` cannot stop the blocking move. Dropped at
                // its await, the move still finished but nothing after it ran:
                // no `Completed`, so the row stayed Paused or Stopped with its
                // `.part` gone, and Resume downloaded the whole file again.
                // A failed move is reported from in here for the same reason,
                // and only from in here.
                let finish = tokio::spawn(async move {
                    let moved = tokio::task::spawn_blocking(move || match internal_dest {
                        Some(dest) => {
                            let dest_root = dest
                                .parent()
                                .map(std::path::Path::to_path_buf)
                                .ok_or_else(|| anyhow::anyhow!("internal fetch has no folder"))?;
                            std::fs::create_dir_all(&dest_root)?;
                            super::transfer::move_part_between_roots_approved(
                                &pp,
                                &pp_root,
                                &dest,
                                &dest_root,
                                &verified_identity,
                            )
                        }
                        // The category it has now, not when it started, as
                        // with the download folder above.
                        None => super::transfer::move_part_to_its_folder(
                            &finish_id_for_move,
                            &pp,
                            &pp_root,
                            &download_root,
                            &safe_name,
                            &verified_identity,
                        ),
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("spawn_blocking: {e}"))
                    .and_then(|moved| moved);
                    let actual_final = match moved {
                        Ok(path) => path,
                        Err(e) => {
                            // Nothing is moving any more, so the row can be
                            // stopped or removed again: a full disk leaves it
                            // waiting under this same control.
                            finish_control.finishing_failed();
                            let error = e.to_string();
                            let _ = finish_tx
                                .send(DownloadEvent::Failed {
                                    transfer_id: finish_id,
                                    failure_kind: super::transfer::classify_error(&error),
                                    error,
                                    generation: finish_generation,
                                })
                                .await;
                            return FinishOutcome::MoveFailedReported(e);
                        }
                    };
                    finish_tracker.read().await.delete_met(&met_roots);
                    // `part_hashes` was fetched from a source via
                    // OP_HASHSETREQUEST(2) and cryptographically verified
                    // against `self.file_hash` by `verify_hashset` before being
                    // stored (see the hashset-wait stage above) — reuse it here
                    // instead of making the completion handler re-read this
                    // whole file from disk just to recompute the same values
                    // for `known.met`.
                    //
                    // No peer supplied one for some downloads, and the verification
                    // that just ran computed the very same values as a by-product of
                    // the pass it had to make anyway. Handing those over is what
                    // stops the completion handler reading the whole file a second
                    // time purely to learn what we already know.
                    let peer_part_hashes = finish_part_hashes.read().await.clone();
                    let verified_part_hashes = if peer_part_hashes.is_empty() {
                        verified_part_hashes
                    } else {
                        peer_part_hashes
                    };
                    let _ = finish_tx
                        .send(DownloadEvent::Completed {
                            transfer_id: finish_id,
                            final_path: Some(actual_final.to_string_lossy().into_owned()),
                            part_hashes: verified_part_hashes,
                            // Reaching this branch means `verified_result` was
                            // `Some`, which only happens after the Ember BLAKE3
                            // check above passed (or there was none to run).
                            ember_verified: ember_expected != [0u8; 32],
                            generation: finish_generation,
                        })
                        .await;
                    FinishOutcome::Completed
                });
                match finish
                    .await
                    .map_err(|e| anyhow::anyhow!("completion task: {e}"))?
                {
                    FinishOutcome::Completed => {}
                    FinishOutcome::MoveFailedReported(e) => {
                        warn!("Could not move {} into place: {e:#}", self.file_name);
                    }
                }
            } else {
                let expected_part_hashes = part_hashes.read().await.clone();
                let recovery = if could_not_verify {
                    FinalVerifyRecovery::Reverify
                } else {
                    diagnose_final_hash_mismatch(
                        part_path.clone(),
                        self.file_hash,
                        self.file_size,
                        expected_part_hashes.clone(),
                    )
                    .await
                };
                let inconclusive = recovery == FinalVerifyRecovery::Reverify;
                let recovery = settle_final_verify_recovery(
                    &self.transfer_id,
                    recovery,
                    part_path.clone(),
                    self.file_size,
                    expected_part_hashes,
                )
                .await;
                match recovery {
                    FinalVerifyRecovery::Reopen(parts_to_reopen) => {
                        // With no part hashes nothing checked a mirror's parts
                        // on the way in, so a bad file cannot be traced to a
                        // source — and a mirror serving bad bytes would serve
                        // them again on every retry, forever. Its mirrors are
                        // the likeliest cause and the only ones that would
                        // repeat it, so they sit out the rest of the session;
                        // peers, checked part by part once a hashset arrives,
                        // carry on.
                        if part_hashes.read().await.is_empty() {
                            for url in super::web_sources::urls(&self.file_hash) {
                                warn!(
                                    "Retiring web source {url} for {}: the file failed verification with nothing to tell which source sent the bad data",
                                    self.file_name
                                );
                                super::web_sources::note_failure(&self.file_hash, &url, true);
                            }
                        }
                        let (corrected_bytes, corrected_wire, snap) = {
                            let mut t = tracker.write().await;
                            for &i in &parts_to_reopen {
                                if i < t.part_count {
                                    t.mark_incomplete(i);
                                }
                            }
                            warn!(
                                "Final hash failed for {} — re-opened {}/{} part(s) for retry",
                                self.file_name,
                                parts_to_reopen.len(),
                                t.part_count
                            );
                            (t.completed_bytes(), t.transferred(), t.snapshot_for_save())
                        };
                        // Awaited save here: this is a terminal failure path and
                        // we want the .part.met on disk to reflect the reset
                        // before signaling the failure (so a quick restart picks
                        // up the corrected gap list).
                        super::part_tracker::save_snapshot_async(snap).await;
                        let _ = event_tx
                            .send(DownloadEvent::Progress {
                                transfer_id: self.transfer_id.clone(),
                                downloaded: corrected_bytes.min(self.file_size),
                                // The re-open dropped Completed back by the failed
                                // part(s); Transferred keeps every byte those parts
                                // cost, which is the point of having both numbers.
                                transferred: Some(corrected_wire),
                                total: self.file_size,
                            })
                            .await;
                        // A re-open after read errors is still our drive's
                        // fault, not a source's, and must read that way.
                        let error = if inconclusive {
                            super::transfer::FINAL_VERIFY_INCONCLUSIVE_MSG
                        } else {
                            "Final hash verification failed — .part preserved for retry"
                        };
                        let _ = event_tx
                            .send(DownloadEvent::Failed {
                                transfer_id: self.transfer_id.clone(),
                                error: error.to_string(),
                                // Transient: parts were reopened and .part.met saved;
                                // the network loop re-queues Searching so recovery
                                // continues.
                                failure_kind: super::transfer::SourceFailureKind::Transient,
                                generation: Some(self.control.generation()),
                            })
                            .await;
                    }
                    FinalVerifyRecovery::Unreadable => {
                        warn!(
                            "{} still cannot be read after {FINAL_VERIFY_INCONCLUSIVE_LIMIT} \
                             verification attempts and a part-by-part re-read — giving up",
                            self.file_name
                        );
                        let _ = event_tx
                            .send(DownloadEvent::Failed {
                                transfer_id: self.transfer_id.clone(),
                                error: super::transfer::LOCAL_READ_FAILED_MSG.to_string(),
                                failure_kind: super::transfer::SourceFailureKind::Transient,
                                generation: Some(self.control.generation()),
                            })
                            .await;
                    }
                    FinalVerifyRecovery::Reverify => {
                        warn!(
                            "Final verification of {} was inconclusive — gap list kept, will re-verify",
                            self.file_name
                        );
                        // Transient re-queues the download with its gap list
                        // intact, so the next attempt re-runs this verification
                        // rather than downloading anything again.
                        let _ = event_tx
                            .send(DownloadEvent::Failed {
                                transfer_id: self.transfer_id.clone(),
                                error: super::transfer::FINAL_VERIFY_INCONCLUSIVE_MSG.to_string(),
                                failure_kind: super::transfer::SourceFailureKind::Transient,
                                generation: Some(self.control.generation()),
                            })
                            .await;
                    }
                }
            }
        } else {
            let remaining = {
                let t = tracker.read().await;
                t.part_count - t.completed_count()
            };
            let snap = {
                let t = tracker.read().await;
                t.snapshot_for_save()
            };
            super::part_tracker::save_snapshot_async(snap).await;
            let _ = event_tx
                .send(DownloadEvent::Failed {
                    transfer_id: self.transfer_id.clone(),
                    error: format!("{remaining} parts still incomplete after retries"),
                    failure_kind: super::transfer::SourceFailureKind::Transient,
                    generation: Some(self.control.generation()),
                })
                .await;
        }

        if let Some(ref registry) = self.tracker_registry {
            unregister_own_tracker(registry, &self.transfer_id, &tracker);
        }
        // Done with this file: no peer's queue place for it is worth keeping
        // our other downloads away from that peer.
        if all_done {
            peer_sessions::release_file_claims(&self.file_hash);
        }

        drop(source_aborts);
        drop(drop_tx);

        Ok(())
    }
}

/// How the task moving a verified download into place ended, when it ran to
/// the end.
enum FinishOutcome {
    Completed,
    /// The move failed and the task has already sent the `Failed` for it.
    MoveFailedReported(anyhow::Error),
}

async fn install_verified_part_hashes(
    shared_part_hashes: &Arc<RwLock<Vec<[u8; 16]>>>,
    tracker: &Arc<RwLock<PartTracker>>,
    hashes: Vec<[u8; 16]>,
) {
    let file_size = tracker.read().await.file_size;
    let hashes = super::transfer::per_part_hashes(hashes, file_size);
    let installed = {
        let mut shared = shared_part_hashes.write().await;
        if shared.is_empty() {
            *shared = hashes;
        }
        shared.clone()
    };
    let mut tracker = tracker.write().await;
    if tracker.part_hashes().is_empty() {
        tracker.set_part_hashes(installed);
    }
}

/// Worker indices for web sources start here, clear of every peer index (a
/// download never has a million peers), so their claims and log lines can
/// never be mistaken for a peer's.
const WEB_WORKER_INDEX_BASE: usize = 1_000_000;

/// The worker index of a feed's publisher stream, below every web worker's
/// and above any peer's.
const FEED_WORKER_INDEX: usize = WEB_WORKER_INDEX_BASE - 1;

/// How often a transfer runs [`rehash_unverified_parts`].
const UNVERIFIED_PART_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Parts that hold every byte but no verified bit, whose MD4 is known, and that
/// no source is working on.
fn unverified_complete_parts(tracker: &PartTracker, part_hashes: &[[u8; 16]]) -> Vec<usize> {
    let in_progress = tracker.in_progress_flags();
    (0..tracker.part_count.min(part_hashes.len()))
        .filter(|&p| {
            tracker.is_part_complete(p)
                && !tracker.is_part_verified(p)
                && !in_progress.get(p).copied().unwrap_or(false)
        })
        .collect()
}

/// Hash every part [`unverified_complete_parts`] names, one at a time: a match
/// marks it verified, a mismatch reopens it.
///
/// A worker hashes a part once, when its receive loop closes the last gap, and
/// nothing revisits a part that came out of that unverified — no hashset yet,
/// a read or fsync error, a connection lost during AICH recovery — or that a
/// resumed `.part.met` carried no verified bit for. Such a part cannot be
/// uploaded, and bad bytes in it surfaced only as a failed whole-file
/// verification and a re-download of every part it could not name.
///
/// `skip` collects parts whose read or fsync failed, so a failing disk region
/// is not re-read on every sweep.
async fn rehash_unverified_parts(
    tracker: &Arc<RwLock<PartTracker>>,
    part_hashes: &Arc<RwLock<Vec<[u8; 16]>>>,
    output: &super::write_coordinator::PartFileWriter,
    guard: &mut InProgressGuard,
    skip: &mut HashSet<usize>,
    file_hash: &[u8; 16],
    event_tx: &mpsc::Sender<DownloadEvent>,
) {
    let hashes = part_hashes.read().await.clone();
    loop {
        let picked = {
            let mut t = tracker.write().await;
            let next = unverified_complete_parts(&t, &hashes)
                .into_iter()
                .find(|p| !skip.contains(p));
            next.map(|p| {
                guard.claim_locked(p, &mut t);
                (p, t.part_range(p), t.part_content_generation(p))
            })
        };
        let Some((part_idx, range, hashed_generation)) = picked else {
            return;
        };
        let checked = hash_claimed_part(
            tracker,
            &hashes,
            output,
            guard,
            part_idx,
            range,
            hashed_generation,
            file_hash,
            event_tx,
        )
        .await;
        if checked == ClaimedPartCheck::Unreadable {
            skip.insert(part_idx);
        }
    }
}

/// How [`hash_claimed_part`] found a part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimedPartCheck {
    Verified,
    /// MD4 mismatch: the part was reopened.
    Corrupt,
    /// The read or fsync failed; the part is left as it was.
    Unreadable,
    /// Rewritten while it was hashed, so the verdict was not applied.
    Superseded,
}

/// Hash a complete part `guard` holds the claim on against `hashes`, apply the
/// verdict, and release the claim. Holding the claim throughout keeps the
/// sweep and every other worker off the part until the verdict is in, so the
/// source that filled it is the one the verdict is about.
#[allow(clippy::too_many_arguments)]
async fn hash_claimed_part(
    tracker: &Arc<RwLock<PartTracker>>,
    hashes: &[[u8; 16]],
    output: &super::write_coordinator::PartFileWriter,
    guard: &mut InProgressGuard,
    part_idx: usize,
    (ps, pe): (u64, u64),
    hashed_generation: u64,
    file_hash: &[u8; 16],
    event_tx: &mpsc::Sender<DownloadEvent>,
) -> ClaimedPartCheck {
    let checked = match output.hash_part_md4(ps, (pe - ps) as usize).await {
        Ok((_, actual)) if hashes.get(part_idx) == Some(&actual) => {
            // Durability before persisting the verified bit, as for a
            // part a worker verifies.
            output.sync_data().await.map(|()| true)
        }
        Ok(_) => Ok(false),
        Err(e) => Err(e),
    };
    let verified = match checked {
        Ok(verified) => verified,
        Err(e) => {
            debug!("Re-hash of unverified part {part_idx} failed: {e}");
            let mut t = tracker.write().await;
            guard.release_locked(part_idx, &mut t);
            return ClaimedPartCheck::Unreadable;
        }
    };
    let corrupted_event = if verified {
        None
    } else {
        reserve_download_events(Some(event_tx), 1).await
    };
    let snap = {
        let mut t = tracker.write().await;
        let superseded = t.part_verdict_superseded(part_idx, hashed_generation);
        if !superseded {
            if verified {
                t.set_part_verified(part_idx);
            } else {
                t.mark_incomplete(part_idx);
                send_reserved_download_events(
                    corrupted_event,
                    std::iter::once(DownloadEvent::PartCorrupted {
                        file_hash: *file_hash,
                        part_start: ps,
                        part_end: pe,
                        sender_user_hash: None,
                    }),
                );
            }
        }
        guard.release_locked(part_idx, &mut t);
        (!superseded).then(|| t.snapshot_for_save())
    };
    let Some(snap) = snap else {
        return ClaimedPartCheck::Superseded;
    };
    save_snapshot_now(snap, "re-hashed part").await;
    if verified {
        info!("Re-hashed part {part_idx}: verified");
        let _ = event_tx
            .send(DownloadEvent::PartVerified {
                file_hash: *file_hash,
                part_start: ps,
                part_end: pe,
                sender_user_hash: None,
            })
            .await;
        ClaimedPartCheck::Verified
    } else {
        warn!("Re-hashed part {part_idx}: MD4 mismatch, reopening it");
        ClaimedPartCheck::Corrupt
    }
}

/// Room on the event channel for `n` events, taken before the tracker lock so
/// [`send_reserved_download_events`] can queue them under it without awaiting.
async fn reserve_download_events(
    event_tx: Option<&mpsc::Sender<DownloadEvent>>,
    n: usize,
) -> Option<mpsc::PermitIterator<'_, DownloadEvent>> {
    match event_tx {
        Some(tx) if n > 0 => tx.reserve_many(n).await.ok(),
        _ => None,
    }
}

/// Queue a corruption verdict while still holding the tracker lock that
/// reopened its ranges. Once the lock drops another source can refill them,
/// and its `DataReceived` reaching the blackbox first would make it the
/// recorded sender of the bytes being judged — and the one blamed for them.
fn send_reserved_download_events(
    permits: Option<mpsc::PermitIterator<'_, DownloadEvent>>,
    events: impl IntoIterator<Item = DownloadEvent>,
) {
    if let Some(permits) = permits {
        for (permit, event) in permits.zip(events) {
            permit.send(event);
        }
    }
}

const PROGRESS_EMIT_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);
/// How often a running download asks its rarity table whether the swarm holds
/// every part, so Last Seen Complete keeps moving while a complete source
/// stays with us rather than standing at the moment it answered.
const SEEN_COMPLETE_RECHECK: std::time::Duration = std::time::Duration::from_secs(60);
/// Below the interval so aggregators whose ticks drift apart still get the
/// slot at about one emit per interval between them.
const PROGRESS_MIN_GAP: std::time::Duration = std::time::Duration::from_millis(150);

/// What one download's progress aggregators last emitted, shared because
/// several run at once (a phase's, the web sources', the adopted callbacks').
/// Each tick sees the same wire-counter movement, so without it one change
/// went out once per aggregator, and a tracker read taken before another
/// aggregator's later one could be sent after it and step the UI backwards.
/// Holding the lock from the tracker read through the send keeps the events
/// in the order the tracker was read.
struct ProgressGate {
    wire: Arc<AtomicU64>,
    last: tokio::sync::Mutex<EmittedProgress>,
}

struct EmittedProgress {
    downloaded: u64,
    wire: u64,
    at: Option<tokio::time::Instant>,
}

impl ProgressGate {
    fn new(wire: Arc<AtomicU64>) -> Arc<Self> {
        Arc::new(Self {
            wire,
            last: tokio::sync::Mutex::new(EmittedProgress {
                downloaded: 0,
                wire: 0,
                at: None,
            }),
        })
    }

    /// Send the tracker's progress if `pending` or the wire counter moved,
    /// and it differs from the last one sent. `false` means another
    /// aggregator sent one too recently: keep `pending` for the next tick.
    /// `flush` (an aggregator closing) ignores that limit.
    async fn emit(
        &self,
        tracker: &RwLock<PartTracker>,
        event_tx: &mpsc::Sender<DownloadEvent>,
        transfer_id: &str,
        file_size: u64,
        pending: bool,
        flush: bool,
    ) -> bool {
        let mut last = self.last.lock().await;
        if !pending && !flush && self.wire.load(Ordering::Relaxed) == last.wire {
            return true;
        }
        if !flush && last.at.is_some_and(|at| at.elapsed() < PROGRESS_MIN_GAP) {
            return false;
        }
        let (downloaded, wire_total) = {
            let t = tracker.read().await;
            (t.progress_bytes().min(file_size), t.transferred())
        };
        if downloaded != last.downloaded || wire_total != last.wire {
            let _ = event_tx
                .send(DownloadEvent::Progress {
                    transfer_id: transfer_id.to_string(),
                    downloaded,
                    transferred: Some(wire_total),
                    total: file_size,
                })
                .await;
            *last = EmittedProgress {
                downloaded,
                wire: wire_total,
                at: Some(tokio::time::Instant::now()),
            };
        }
        true
    }
}

/// Turn one phase's progress signals into `Progress` events through `gate`
/// until every sender is gone. Wire bytes move with no signal — a peer
/// sending only duplicates writes nothing — so the tick also emits when the
/// tracker's transferred counter changed, or the download would show
/// Stalled while bytes are still arriving.
async fn forward_progress(
    mut signals: mpsc::Receiver<(usize, i64)>,
    tracker: Arc<RwLock<PartTracker>>,
    gate: Arc<ProgressGate>,
    event_tx: mpsc::Sender<DownloadEvent>,
    transfer_id: String,
    file_size: u64,
) {
    let mut interval = tokio::time::interval(PROGRESS_EMIT_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    let mut pending = false;
    loop {
        tokio::select! {
            sig = signals.recv() => match sig {
                Some(_) => pending = true,
                None => break,
            },
            _ = interval.tick() => {
                if gate.emit(&tracker, &event_tx, &transfer_id, file_size, pending, false).await {
                    pending = false;
                }
            }
        }
    }
    gate.emit(&tracker, &event_tx, &transfer_id, file_size, pending, true)
        .await;
}

/// Transfer-scoped AICH master pin shared by every per-source download task.
#[derive(Clone)]
struct SharedAichPin {
    master: Arc<RwLock<Option<[u8; 20]>>>,
    expected: Option<[u8; 20]>,
    votes: Arc<RwLock<super::transfer::AichVotes>>,
}

impl SharedAichPin {
    fn new(trusted: Option<[u8; 20]>, expected: Option<[u8; 20]>) -> Self {
        Self {
            master: Arc::new(RwLock::new(trusted)),
            expected,
            votes: Arc::default(),
        }
    }
}

/// How long a source of a download that some friend may refuse over plain
/// eD2K has, after the handshake, to name its Ember identity before it is
/// asked for the file. An Ember uploader sends `OP_EMBER_HELLO` as its first
/// packet, so this only runs out on a peer that is not Ember at all.
const EMBER_IDENTITY_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// The friend, among the Ember identities a source is known by, that refuses
/// this download's file over plain eD2K — see
/// [`crate::network::friend_transfer::friend_refuses_plain_ed2k`]. It is also
/// the friend the source is then routed to, so the two cannot disagree.
async fn friend_refusing_plain_ed2k(
    identities: &[Option<[u8; 16]>],
    friend_hashes: &Option<Arc<RwLock<std::collections::HashSet<[u8; 16]>>>>,
    file_hash: &[u8; 16],
    control: &TransferControl,
) -> Option<[u8; 16]> {
    let friends = friend_hashes.as_ref()?.read().await;
    identities.iter().flatten().copied().find(|&peer| {
        crate::network::friend_transfer::friend_refuses_plain_ed2k(
            Some(peer),
            &friends,
            file_hash,
            control.is_friends_only(),
        )
    })
}

/// The Ember identity `clients.met` binds to `user_hash`, if any.
async fn stored_ember_identity(
    credit_mgr: &Option<Arc<RwLock<CreditManager>>>,
    user_hash: Option<[u8; 16]>,
) -> Option<[u8; 16]> {
    let (Some(cm), Some(uh)) = (credit_mgr, user_hash) else {
        return None;
    };
    cm.read().await.find_ember_by_user_hash(&uh)
}

/// Hand a source [`friend_refusing_plain_ed2k`] named to the network task, to
/// be asked for by friend transfer instead.
async fn report_friend_transfer_only(
    event_tx: &Option<mpsc::Sender<DownloadEvent>>,
    transfer_id: &str,
    ip: &str,
    port: u16,
    friend: [u8; 16],
) {
    if let Some(etx) = event_tx {
        let _ = etx
            .send(DownloadEvent::FriendTransferOnly {
                transfer_id: transfer_id.to_string(),
                ip: ip.to_string(),
                port,
                friend,
            })
            .await;
    }
}

async fn download_parts_from_source(
    _src_idx: usize,
    source: &DownloadSource,
    parts: &[usize],
    tracker: Arc<RwLock<PartTracker>>,
    part_path: &std::path::Path,
    file_hash: &[u8; 16],
    file_size: u64,
    user_hash: &[u8; 16],
    nickname: &str,
    tcp_port: u16,
    udp_port: u16,
    bw: Arc<BandwidthLimiter>,
    progress_tx: mpsc::Sender<(usize, i64)>,
    shared_part_hashes: Arc<RwLock<Vec<[u8; 16]>>>,
    shared_aich_master: SharedAichPin,
    active_count: Arc<AtomicU32>,
    queued_count: Arc<AtomicU32>,
    source_mgr: Option<Arc<RwLock<SourceManager>>>,
    credit_mgr: Option<Arc<RwLock<CreditManager>>>,
    comment_mgr: Option<Arc<RwLock<CommentManager>>>,
    chunk_sel: Option<Arc<RwLock<ChunkSelector>>>,
    source_available: Vec<bool>,
    event_tx: Option<mpsc::Sender<DownloadEvent>>,
    transfer_id: String,
    buddy_info: Option<super::upload::SharedBuddyInfo>,
    control: Arc<TransferControl>,
    obfuscation_enabled: bool,
    server_addr: Option<SocketAddr>,
    queue_wait_secs: u64,
    shared_output: Option<super::write_coordinator::PartFileWriter>,
    ember_payload: crate::network::ember::SharedEmberPayload,
    ember_payload_generation: crate::network::ember::EmberPayloadGeneration,
    aich_pending: Option<super::transfer::SharedAichPending>,
    sx_ip_filter: Option<crate::network::kad::ip_filter::SharedIpFilter>,
    sx_banned_ips: Option<super::upload::SharedBannedIps>,
    sx_external_ip: Option<std::net::Ipv4Addr>,
    geoip: crate::geoip::GeoIpReader,
    friend_hashes: Option<Arc<RwLock<std::collections::HashSet<[u8; 16]>>>>,
    ember_hash: [u8; 16],
    // Our Ed25519 public key, advertised alongside `ember_hash` in
    // every `OP_EMBER_HELLO` / `OP_EMBER_HELLOANSWER` we emit on this
    // per-source download loop so the uploader can BLAKE3-bind our
    // identity (`verify_ember_hash_binding`).
    ed25519_public_key: [u8; 32],
    // Our Ed25519 secret key, for answering the peer's key-link challenge
    // (`super::key_link`).
    ed25519_secret_key: [u8; 32],
    our_nickname: String,
    sx_overhead: crate::storage::statistics::SharedSxOverheadCounters,
    epx_overhead: crate::storage::statistics::SharedSxOverheadCounters,
    file_req_overhead: crate::storage::statistics::SharedFileReqOverheadCounters,
    // `pre_established`: if `Some`, skip TCP connect + obfuscation +
    // Hello + EmuleInfo because the upload listener already did all
    // of that for an inbound KAD/server callback. We adopt the
    // supplied stream and peer user-hash, default
    // `peer_secure_ident_level` to 3 (every client that reaches us
    // via callback is a modern eMule that advertises SecIdent v3 in
    // MISCOPTIONS1), and jump straight into the proactive SecIdent
    // kick-off + pre-file-control loop. This is the fix for the
    // wasted-callback bug where we were re-dialling LowID peers
    // that, by definition, can't accept inbound TCP — the new
    // outbound always failed at hello_wait. `None` preserves the
    // historical connect+handshake path used by all non-callback
    // sources (initial sources, KAD/server-discovered sources, etc.).
    pre_established: Option<EstablishedStream>,
    // `peers_missing_parts`: transfer-scoped shared registry of parts
    // we've already observed a given peer drop us on. Consulted by
    // the post-handshake filter (to replace a pre-assigned part that
    // the peer has already failed on) and by the receive-loop error
    // path (to record a fresh failure). See `SharedPeerMissingParts`.
    peers_missing_parts: SharedPeerMissingParts,
    drop_tx: Option<DropReleaseTx>,
    conn_budget: &SourceConnBudget,
) -> anyhow::Result<SessionEnd> {
    use super::messages::*;

    let addr: SocketAddr = format!("{}:{}", source.peer_ip, source.peer_port).parse()?;
    let src_ip = addr.ip().to_string();
    let src_port = addr.port();
    let mut src_transferred: u64 = 0;
    // D12: bytes received from this peer since the last successful MD4
    // verification, grouped by (pending). We defer calling
    // `cm.add_downloaded(...)` until the part these bytes contributed to
    // actually verifies; on a Mismatch the bytes are dropped so the peer
    // gets no credit for corrupt data. Legit bytes contributed to a
    // multi-source part completion will be counted when any one peer's
    // task observes the Verified outcome.
    // Credit accrual is **per-part**. Without pipelining a single
    // counter sufficed (a session only has one part outstanding at a
    // time), but cross-part request pipelining can leave bytes for
    // part N+1 in flight while part N is being verified. If we lump
    // them, a part-N hash failure would also drop part-N+1's
    // legitimate bytes from the credit ledger. Keyed by part_idx;
    // entries are taken on `Verified` and dropped on `Mismatch`.
    let mut per_part_credit: HashMap<usize, u64> = HashMap::new();
    // Failed disk writes by packet start, for this connection. The bad-block
    // streak resets on any other write that lands, so on its own it would
    // let one unwritable range be asked for again forever.
    let mut range_write_failures: HashMap<u64, u32> = HashMap::new();
    let mut early_upload_accept = false;
    let mut pending_secident_challenge: Option<u32> = None;
    // Parks an incoming OP_SECIDENTSTATE when the peer's RSA public key
    // hasn't arrived yet. Our signature response is over
    // `peer_pub_key || challenge` (eMule `CreateSignature`), which we
    // cannot construct without that key. Once the peer's OP_PUBLICKEY
    // shows up, the handler below replays the parked `(challenge, state)`
    // through `respond_to_secident_challenge`. Matches the deferred-sign
    // path in BaseClient.cpp:1907+ and is what lets the chicken-and-egg
    // "neither side has the other's key yet" case complete without
    // deadlock.
    let mut pending_peer_challenge: Option<(u32, u8)> = None;
    let mut epx_packets_received: u8 = 0;

    let is_sx_rejected = |ip: &Ipv4Addr, port: u16| -> bool {
        if let Some(ext_ip) = sx_external_ip {
            if *ip == ext_ip && port == tcp_port {
                return true;
            }
        }
        if let Some(ref filter) = sx_ip_filter {
            // Recover the guard if the lock is poisoned (a writer panicked)
            // instead of skipping the check — silently bypassing the IP filter
            // would let a banned/filtered peer through (fail-open security hole).
            let snap = filter.read().unwrap_or_else(|e| e.into_inner());
            if snap.is_blocked(*ip) {
                return true;
            }
        }
        if let Some(ref banned) = sx_banned_ips {
            let set = banned.read().unwrap_or_else(|e| e.into_inner());
            if set.contains(ip) {
                return true;
            }
        }
        false
    };

    let mut src_client_software = String::new();
    let mut src_peer_name = String::new();
    let mut src_available_parts: Option<u32> = None;
    let mut src_total_parts: Option<u32> = None;
    let src_country_code: Option<String> = crate::geoip::lookup_country(&geoip, addr.ip());
    let mut ip_guard = match drop_tx.clone() {
        Some(tx) => InProgressGuard::with_release_tx(tracker.clone(), _src_idx, tx),
        None => InProgressGuard::new(tracker.clone(), _src_idx),
    };

    macro_rules! emit_source {
        // `$speed` is the rate to show against this source, and it must be 0 for
        // every status except `transferring`. The row keeps whatever is sent here
        // until the next event, so passing the last measured rate alongside a
        // status that has stopped moving bytes leaves "Done" or "Queued" sitting
        // next to a live-looking figure indefinitely.
        ($status:expr, $qr:expr, $speed:expr) => {
            if let Some(ref etx) = event_tx {
                let _ = etx
                    .send(DownloadEvent::SourceDetail {
                        transfer_id: transfer_id.clone(),
                        ip: src_ip.clone(),
                        port: src_port,
                        status: $status.to_string(),
                        queue_rank: $qr,
                        speed: $speed,
                        transferred: src_transferred,
                        client_software: src_client_software.clone(),
                        peer_name: src_peer_name.clone(),
                        failure_kind: None,
                        available_parts: src_available_parts,
                        total_parts: src_total_parts,
                        country_code: src_country_code.clone(),
                    })
                    .await;
            }
        };
    }

    // Defer the "connecting" SourceDetail until we actually commit to this
    // route. Predial skip (peer already live via callback) must not leave a
    // Connecting row until the 120s watchdog.
    check_control(&control).await?;

    type DynRead = Box<dyn tokio::io::AsyncRead + Unpin + Send>;
    type DynWrite = Box<dyn tokio::io::AsyncWrite + Unpin + Send>;

    let our_client_id = hello_client_id();
    // SecIdent signatures a peer makes over us cover this, not our Hello ID.
    let our_public_ip = sx_external_ip
        .map(|ip| u32::from_le_bytes(ip.octets()))
        .unwrap_or(0);

    // Variables produced by either the connect+handshake path below
    // or the pre-established adoption path. Single-assignment from
    // each branch; the rest of the function uses these uniformly.
    // Pre-declaring them here (instead of inside the connect path)
    // is what lets the new "use this stream" shortcut populate the
    // same variables without duplicating every downstream `let`.
    let connection_is_obfuscated: bool;
    let mut reader: DynRead;
    let mut writer: DynWrite;
    let peer_user_hash: [u8; 16];
    let mut hello_caps: PeerCapabilities;
    let mut peer_supports_large_files: bool;
    let mut peer_supports_multipacket: bool;
    let mut peer_supports_ext_multipacket: bool;
    let mut peer_supports_file_ident: bool;
    let mut peer_extended_requests_ver: u8;
    let mut peer_supports_source_ex2: bool;
    let mut peer_source_exchange_ver: u8;
    let mut peer_secure_ident_level: u8;
    let mut peer_supports_aich: bool;
    let mut peer_ember_hash: Option<[u8; 16]>;
    let mut deferred_packet: Option<(u8, u8, Vec<u8>)> = None;
    // Held for the whole outbound source lifetime; dropped on return (or on
    // a Path B detach) to release the machine-wide connection slot. Stays
    // `None` for adopted inbound streams, which open no outbound connection.
    let mut _global_conn_permit: Option<GlobalConnPermit> = None;
    // This download's share of source connections. A stream that is already
    // open takes one only if one is free: it is a connection either way, and
    // waiting behind dials parked on the machine-wide cap would leave the
    // peer that connected to us hanging until it gave up.
    let mut _source_permit: Option<tokio::sync::SemaphorePermit<'_>> = None;
    let mut peer_session: Option<peer_sessions::PeerSession> = None;
    let mut _dialling: Option<LivePeerGuard> = None;
    let friend_connect_back = pre_established.as_ref().and_then(|es| es.friend_connect_back);

    if let Some(es) = pre_established {
        _source_permit = conn_budget.sem.try_acquire().ok();
        emit_source!("connecting", None, 0u64);
        if let std::net::IpAddr::V4(v4) = addr.ip() {
            peer_session = Some(peer_sessions::register(
                Some(es.peer_user_hash),
                v4,
                es.peer_caps.tcp_port,
            ));
        }
        // Pre-established (KAD/server callback) path: the upload-side
        // listener already did TCP + (maybe obfuscation) + Hello +
        // (maybe EmuleInfo) for this peer, so we adopt the supplied
        // stream and identity directly. Default capabilities to a
        // modest-but-correct set (SecIdent v3 because every modern
        // eMule advertises that in MISCOPTIONS1; everything else
        // conservatively false). Any EmuleInfo that arrives mid-flow
        // will overwrite these via the existing match arms below in
        // the file-status-wait phase. This is the bug fix for the
        // wasted callback: previously, a LowID peer that connected
        // back to us via callback would just have its metadata
        // injected into `new_source_rx`, triggering a fresh outbound
        // connect that always failed because LowID peers can't accept
        // inbound TCP.
        info!(
            "Source {} ({}) adopting pre-established callback stream (obf={})",
            _src_idx, addr, es.emule_info_done,
        );
        if let Some(sm) = &source_mgr {
            if let std::net::IpAddr::V4(v4) = addr.ip() {
                let mut sm = sm.write().await;
                // Adopted inbound stream: addr.port() is the peer's ephemeral
                // outbound port. Keep it for identity lookups only; register
                // the Hello listening port as dialable when the peer is HighID.
                sm.register_inbound_callback_ports(
                    *file_hash,
                    v4,
                    addr.port(),
                    es.peer_caps.tcp_port,
                    es.peer_user_hash,
                    0,
                    es.peer_caps.is_high_id(),
                    // `on_kad_callback_conn` registered this peer with the
                    // route's origin before handing the stream over.
                    None,
                );
            }
        }
        connection_is_obfuscated = es.emule_info_done;
        reader = es.reader;
        writer = es.writer;
        peer_user_hash = es.peer_user_hash;
        // Adopt the capabilities the upload listener parsed from the peer's
        // Hello (and EmuleInfo, for obfuscated callbacks). This is what eMule
        // does after ProcessHelloPacket on an incoming connection: it formats
        // the file request from the *peer's* advertised capabilities, not from
        // an assumed baseline. The previous code hardcoded everything to a
        // minimal set with `extended_requests_ver = 0` and `secure_ident = 3`.
        // That combination is exactly what stranded every adopted callback:
        //   - ext_ver=0 made us omit the OP_REQUESTFILENAME part-status block,
        //     but the HelloAnswer we already sent advertises a modern version,
        //     so the peer's `ProcessExtendedInfo` short-read on the missing
        //     block, threw, and FIN'd us (`stage:file_status_wait round 0
        //     unexpected end of file`).
        //   - secure_ident=3 made us volunteer a SecIdent challenge to peers
        //     that never negotiated one.
        // Using the real parsed caps fixes the wire-format mismatch and only
        // engages SecIdent when the peer actually advertised it.
        let caps = es.peer_caps;
        peer_supports_large_files = caps.supports_large_files;
        peer_supports_multipacket = caps.supports_multi_packet;
        peer_supports_ext_multipacket = caps.ext_multi_packet;
        peer_supports_file_ident = caps.supports_file_ident;
        peer_extended_requests_ver = caps.extended_requests_ver;
        peer_supports_source_ex2 = caps.supports_source_ex2;
        peer_source_exchange_ver = caps.source_exchange_ver.max(1);
        peer_secure_ident_level = caps.secure_ident_level;
        peer_supports_aich = caps.supports_aich;
        peer_ember_hash = caps.ember_hash;
        src_client_software = client_software_from_caps(&caps);
        if !caps.peer_name.is_empty() {
            src_peer_name = caps.peer_name.clone();
        }
        hello_caps = caps;
    } else {
        // The task already dialling this address reports for the row; any other
        // skip below gives the row back, in case it was handed to us.
        let dial_id = LivePeerId::Dialling(source.peer_ip.clone(), source.peer_port);
        if is_live_peer(&transfer_id, &dial_id) {
            debug!("Source {} ({}) skip dial: already being dialled", _src_idx, addr);
            return Ok(SessionEnd::Finished);
        }
        // Skip dialing a peer we already hold a live connection to by another
        // route, before spending a global connection slot or a dial-pacing
        // token on it. The clearest win: a LowID source adopted via a
        // KAD/server callback (a separate injected task) whose stale direct
        // list entry would otherwise be re-dialed on every retry round and
        // always time out, since LowID peers can't accept inbound TCP. Keyed on
        // the peer's user hash when the source metadata carries one, else its
        // IP; the live connection itself claims the authoritative hash below.
        let predial_id = live_peer_id(&source.peer_user_hash.unwrap_or([0u8; 16]), &source.peer_ip);
        if is_live_peer(&transfer_id, &predial_id) {
            debug!(
                "Source {} ({}) skip dial: already connected to this peer via another route",
                _src_idx, addr,
            );
            emit_source!("parts_busy", None, 0u64);
            return Ok(SessionEnd::Finished);
        }
        // Same admissibility gate as SX registration / network inject:
        // never dial a filtered, banned, or self address that slipped into
        // the source list before filters were applied (or via an older
        // seed path).
        if let std::net::IpAddr::V4(v4) = addr.ip() {
            if is_sx_rejected(&v4, addr.port()) {
                debug!(
                    "Source {} ({}) skip dial: filtered, banned, or self",
                    _src_idx, addr,
                );
                // Not offered again while it stays so: the network loop asks
                // the same of an address before it hands one over.
                emit_source!("parts_busy", None, 0u64);
                return Ok(SessionEnd::Finished);
            }
        } else {
            debug!("Source {} ({}) skip dial: non-IPv4 address", _src_idx, addr,);
            return Ok(SessionEnd::Finished);
        }
        if addr.port() == 0 {
            debug!("Source {} ({}) skip dial: port 0", _src_idx, addr,);
            return Ok(SessionEnd::Finished);
        }
        let std::net::IpAddr::V4(dial_v4) = addr.ip() else {
            return Ok(SessionEnd::Finished);
        };
        if let Some(other) = peer_sessions::queued_for_other_file(
            source.peer_user_hash,
            dial_v4,
            &[addr.port()],
            file_hash,
        ) {
            debug!(
                "Source {} ({}) skip dial: queued at this peer for {} (A4AF)",
                _src_idx,
                addr,
                hex::encode(other),
            );
            emit_source!("parts_busy", None, 0u64);
            return Ok(SessionEnd::NotAsked);
        }
        let stored_ember = stored_ember_identity(&credit_mgr, source.peer_user_hash).await;
        if let Some(friend) =
            friend_refusing_plain_ed2k(&[stored_ember], &friend_hashes, file_hash, &control).await
        {
            debug!(
                "Source {} ({}) skip dial: friend {} serves this file only by friend transfer",
                _src_idx,
                addr,
                hex::encode(friend),
            );
            report_friend_transfer_only(&event_tx, &transfer_id, &src_ip, src_port, friend).await;
            return Ok(SessionEnd::Finished);
        }
        // Every dial ends in `OP_STARTUPLOADREQ`, and one inside eMule's
        // `MIN_REQUESTTIME` of the last is a strike toward a ban however we
        // got here: a restarted or resumed download, another retry path, or a
        // re-found source. The peer keeps our queue slot meanwhile.
        if let Some(wait) = peer_sessions::upload_request_wait(
            source.peer_user_hash,
            dial_v4,
            &[addr.port()],
            file_hash,
        ) {
            debug!(
                "Source {} ({}) skip dial: asked for this file too recently ({}s to go)",
                _src_idx,
                addr,
                wait.as_secs(),
            );
            emit_source!("parts_busy", None, 0u64);
            return Ok(SessionEnd::Finished);
        }
        // eMule gives each peer one socket. Dialing while another session
        // with it is open, from another download or its own connection to our
        // upload side, makes it close that one.
        if peer_sessions::is_busy(source.peer_user_hash, dial_v4, addr.port()) {
            debug!(
                "Source {} ({}) skip dial: a connection with this peer is already open",
                _src_idx, addr,
            );
            emit_source!("parts_busy", None, 0u64);
            return Ok(SessionEnd::NotAsked);
        }
        if !claim_live_peer(&transfer_id, dial_id.clone()) {
            debug!("Source {} ({}) skip dial: already being dialled", _src_idx, addr);
            return Ok(SessionEnd::Finished);
        }
        _dialling = Some(LivePeerGuard { transfer_id: transfer_id.clone(), id: dial_id });
        emit_source!("connecting", None, 0u64);
        // Global connection cap + dial pacing apply to outbound dials only:
        // a machine-wide slot (eMule's `maxconnections`) once the "New
        // Connections / 5s" window has room, then spacing so a burst of source
        // starts can't storm the network. This download's share comes first;
        // see `share_then_slot`.
        let (share, slot) =
            share_then_slot(conn_budget, &control, acquire_dial_slot(&control)).await?;
        _source_permit = Some(share);
        _global_conn_permit = slot;
        space_outbound_dial().await;
        // Either wait can be long enough for the address to have been banned or
        // filtered, or for another path to have asked this peer for the file.
        if is_sx_rejected(&dial_v4, addr.port()) {
            debug!("Source {} ({}) skip dial: filtered or banned while we waited to dial", _src_idx, addr);
            emit_source!("not_asked", None, 0u64);
            return Ok(SessionEnd::NotAsked);
        }
        if peer_sessions::upload_request_wait(
            source.peer_user_hash,
            dial_v4,
            &[addr.port()],
            file_hash,
        )
        .is_some()
        {
            debug!(
                "Source {} ({}) skip dial: asked already while we waited to dial",
                _src_idx, addr,
            );
            // Clears the Connecting row without counting against the peer.
            emit_source!("duplicate", None, 0u64);
            return Ok(SessionEnd::Finished);
        }
        // Reserved only now: holding it through the slot wait would turn away
        // our own upload side's push-grant to this peer meanwhile.
        let Some(session) = peer_sessions::try_reserve(source.peer_user_hash, dial_v4, addr.port())
        else {
            debug!(
                "Source {} ({}) skip dial: the peer connected to us while we waited to dial",
                _src_idx, addr,
            );
            emit_source!("not_asked", None, 0u64);
            return Ok(SessionEnd::NotAsked);
        };
        peer_session = Some(session);

        // Build the Hello payload once; it's identical across attempts.
        // (Include buddy tags if we have a buddy.)
        let buddy = match &buddy_info {
            Some(bi) => bi.read().await.clone(),
            None => None,
        };
        let server_ip = server_addr
            .and_then(|addr| match addr.ip() {
                std::net::IpAddr::V4(v4) => Some(u32::from_le_bytes(v4.octets())),
                _ => None,
            })
            .unwrap_or(0);
        let server_port = server_addr.map(|addr| addr.port()).unwrap_or(0);
        let hello_options = HelloOptions {
            udp_port,
            kad_port: udp_port,
            supports_crypt_layer: obfuscation_enabled,
            requests_crypt_layer: obfuscation_enabled,
            requires_crypt_layer: false,
            supports_direct_udp_callback:
                crate::network::kad::firewall::advertised_direct_udp_callback(),
            supports_captcha: false,
            server_ip,
            server_port,
            kad_version: 0x09,
        };
        let hello_payload = build_hello_with_buddy_opts(
            user_hash,
            our_client_id,
            peer_sessions::advertised_tcp_port_or(tcp_port),
            nickname,
            buddy,
            &hello_options,
        );

        // eMule BaseClient.cpp: enable encryption up-front when the peer
        // requests (bit 1) or requires (bit 2) it. Merely supporting (bit 0)
        // is not enough for the first attempt — but if a *cleartext* Hello is
        // reset/dropped by a crypt-capable peer (bit 0 set) and we know its
        // user hash (required to derive the RC4 key), eMule re-tries the same
        // peer with obfuscation. We mirror that with one bounded retry: many
        // modern clients silently RST plain handshakes (`os error 10054`).
        // eMule tracks client identity by IP across files (`clientlist`), so a
        // user hash learned for this peer on another file (KAD answer-ID, source
        // exchange, or a prior handshake) lets us obfuscate even when the server
        // omitted the 0x80 hash for this source. Fall back to that cache.
        let mut peer_hash_opt = source.peer_user_hash;
        let mut peer_opts = source.peer_connect_options.unwrap_or(0);
        if peer_hash_opt.is_none() || peer_opts == 0 {
            if let (Some(sm), std::net::IpAddr::V4(v4)) = (source_mgr.as_ref(), addr.ip()) {
                let sm = sm.read().await;
                if peer_hash_opt.is_none() {
                    peer_hash_opt = sm.get_user_hash_by_addr(v4, addr.port());
                }
                if peer_opts == 0 {
                    peer_opts = sm.get_connect_options_by_addr(v4, addr.port()).unwrap_or(0);
                }
            }
        }

        // eMule Connect() (BaseClient.cpp:1481): obfuscate up-front when we know
        // the peer's hash, the peer advertises crypt support (bit 0x01), and we
        // have crypt enabled (our prefs request/prefer it, satisfying
        // `RequestsCryptLayer() || IsCryptLayerPreferred()`). Require/request
        // bits imply support via eMule's hello masking. Crypt-*required* peers
        // RST a plaintext hello (`os error 10054`), so obfuscating here is what
        // unblocks the common server-HighID-source case.
        let prefer_obf = peer_hash_opt.is_some() && obfuscation_enabled && (peer_opts & 0x07) != 0;
        if peer_hash_opt.is_none() && (peer_opts & 0x07) != 0 {
            info!(
                "Source {} ({}) advertises crypt (opts=0x{:02X}) but no user hash known — connecting plaintext; crypt-required peers will reset us (10054)",
                _src_idx, addr, peer_opts
            );
        } else if prefer_obf {
            info!(
                "Source {} ({}) will connect obfuscated up-front (opts=0x{:02X}, hash known)",
                _src_idx, addr, peer_opts
            );
        }

        let mut attempt: u8 = 0;
        let mut force_obf = false;
        let mut force_plain = false;
        let mut obf_retry_used = false;
        let mut plain_retry_used = false;
        let (conn_is_obf, r0, w0, hello_ans_data) = loop {
            let stream = match tokio::time::timeout(
                std::time::Duration::from_secs(PEER_CONNECT_TIMEOUT_SECS),
                crate::net_bind::tcp_connect(addr),
            )
            .await
            {
                Ok(Ok(s)) => {
                    tune_peer_stream(&s);
                    s
                }
                Ok(Err(e)) => return Err(anyhow::anyhow!("stage:tcp_connect_timeout {e}")),
                Err(_) => return Err(anyhow::anyhow!("stage:tcp_connect_timeout timeout")),
            };

            // Register this source with the source manager (idempotent).
            // No origin: we are dialling a peer we already decided to dial, so
            // whichever network produced it has already said so.
            if let Some(sm) = &source_mgr {
                if let std::net::IpAddr::V4(v4) = addr.ip() {
                    let mut sm = sm.write().await;
                    sm.register_source(*file_hash, v4, addr.port(), None);
                }
            }

            let mut conn_is_obf = false;
            // Obfuscation needs the peer hash, so the hash and the policy are
            // one condition rather than a policy check followed by an unwrap.
            let obfuscate_with =
                peer_hash_opt.filter(|_| (prefer_obf || force_obf) && !force_plain);
            let (mut rr, mut ww): (DynRead, DynWrite) = if let Some(peer_hash) = obfuscate_with {
                debug!(
                    "Source {} attempting obfuscated handshake (attempt {})",
                    _src_idx, attempt
                );
                let (raw_r, raw_w) = stream.into_split();
                let mut buf_r = tokio::io::BufReader::new(raw_r);
                let mut buf_w = tokio::io::BufWriter::new(raw_w);
                match tcp_obfuscation::negotiate_outgoing(&mut buf_r, &mut buf_w, &peer_hash).await
                {
                    Ok((recv_key, send_key)) => {
                        conn_is_obf = true;
                        (
                            Box::new(tokio::io::BufReader::new(Rc4Reader::new(buf_r, recv_key))),
                            Box::new(tokio::io::BufWriter::new(Rc4Writer::new(buf_w, send_key))),
                        )
                    }
                    Err(e) => {
                        if peer_opts & 0x04 != 0 {
                            return Err(anyhow::anyhow!(
                                "stage:tcp_obfuscation peer requires crypt and obfuscation failed: {e}"
                            ));
                        }
                        // Already the cross-direction retry of a plain dial:
                        // going plain again would be a third connection.
                        if attempt > 0 {
                            return Err(anyhow::anyhow!(
                                "stage:tcp_obfuscation obfuscation retry failed: {e}"
                            ));
                        }
                        debug!(
                            "Outgoing obfuscation failed for source {}: {e}; reconnecting plain",
                            _src_idx
                        );
                        // This redial is the one cross-direction retry the
                        // Hello paths below allow. Uncounted, a reset plain
                        // Hello retried the obfuscation that had just failed
                        // and then plain once more: four dials, not two.
                        obf_retry_used = true;
                        attempt = attempt.saturating_add(1);
                        let plain_stream = match tokio::time::timeout(
                            std::time::Duration::from_secs(PEER_CONNECT_TIMEOUT_SECS),
                            crate::net_bind::tcp_connect(addr),
                        )
                        .await
                        {
                            Ok(Ok(s)) => {
                                tune_peer_stream(&s);
                                s
                            }
                            Ok(Err(err)) => {
                                return Err(anyhow::anyhow!("stage:tcp_connect_timeout {err}"))
                            }
                            Err(_) => {
                                return Err(anyhow::anyhow!("stage:tcp_connect_timeout timeout"))
                            }
                        };
                        let (r, w) = plain_stream.into_split();
                        (
                            Box::new(tokio::io::BufReader::new(r)),
                            Box::new(tokio::io::BufWriter::new(w)),
                        )
                    }
                }
            } else {
                let (raw_r, raw_w) = stream.into_split();
                (
                    Box::new(tokio::io::BufReader::new(raw_r)),
                    Box::new(tokio::io::BufWriter::new(raw_w)),
                )
            };

            // A cleartext Hello dropped by a crypt-capable peer is the signal
            // to retry obfuscated; an obfuscated Hello dropped by a peer whose
            // stored crypt options have gone stale (and that doesn't *require*
            // crypt, bit 0x04) is the signal to retry plain. eMule re-derives
            // encryption from stored options on each connect and drops on
            // mismatch; we mirror that by trying each direction at most once so
            // a stale `sources.met` crypt flag can't strand an otherwise
            // reachable HighID source on `os error 10054`.
            // `attempt == 0` caps the whole sequence at two connections total:
            // one initial dial + at most one cross-direction retry. Without it
            // an obf-first source could go obf→plain→obf (three attempts), and
            // with the trimmed handshake/connect timeouts that third attempt is
            // pure wasted latency on a slot other live sources are waiting for.
            let retry_obf_eligible = obfuscation_enabled
                && !conn_is_obf
                && !obf_retry_used
                && attempt == 0
                && peer_hash_opt.is_some()
                && (peer_opts & 0x07) != 0;
            let retry_plain_eligible =
                conn_is_obf && !plain_retry_used && attempt == 0 && (peer_opts & 0x04) == 0;

            if let Err(e) =
                write_packet_async_ms(&mut *ww, OP_EDONKEYHEADER, OP_HELLO, &hello_payload).await
            {
                let e = anyhow::Error::new(e).context("stage:hello_wait");
                if retry_obf_eligible && is_connection_reset(&e) {
                    debug!(
                        "Source {}: plain Hello send reset; retrying with obfuscation",
                        _src_idx
                    );
                    obf_retry_used = true;
                    force_obf = true;
                    force_plain = false;
                    attempt = attempt.saturating_add(1);
                    continue;
                }
                if retry_plain_eligible && is_connection_reset(&e) {
                    debug!(
                        "Source {}: obfuscated Hello send reset; retrying plain",
                        _src_idx
                    );
                    plain_retry_used = true;
                    force_plain = true;
                    force_obf = false;
                    attempt = attempt.saturating_add(1);
                    continue;
                }
                return Err(e);
            }

            match read_packet_timeout_ms(&mut *rr)
                .await
                .context("stage:hello_wait")
            {
                Ok((h_proto, h_opcode, data)) => {
                    if h_proto != OP_EDONKEYHEADER || h_opcode != OP_HELLOANSWER {
                        anyhow::bail!("source {}: expected HelloAnswer, got proto=0x{h_proto:02X} op=0x{h_opcode:02X}", _src_idx);
                    }
                    break (conn_is_obf, rr, ww, data);
                }
                Err(e) => {
                    if retry_obf_eligible && is_connection_reset(&e) {
                        debug!(
                            "Source {}: plain Hello reset at hello_wait; retrying with obfuscation",
                            _src_idx
                        );
                        obf_retry_used = true;
                        force_obf = true;
                        force_plain = false;
                        attempt = attempt.saturating_add(1);
                        continue;
                    }
                    if retry_plain_eligible && is_connection_reset(&e) {
                        debug!(
                            "Source {}: obfuscated Hello reset at hello_wait; retrying plain",
                            _src_idx
                        );
                        plain_retry_used = true;
                        force_plain = true;
                        force_obf = false;
                        attempt = attempt.saturating_add(1);
                        continue;
                    }
                    return Err(e);
                }
            }
        };
        connection_is_obfuscated = conn_is_obf;
        reader = r0;
        writer = w0;
        let (puh, hcaps) = parse_hello_answer(&hello_ans_data)
            .map_err(|e| {
                tracing::debug!("Source {}: failed to parse HelloAnswer: {e}", _src_idx);
                e
            })
            .unwrap_or_else(|_| {
                let mut peer_user_hash = [0u8; 16];
                if hello_ans_data.len() >= 16 {
                    peer_user_hash.copy_from_slice(&hello_ans_data[..16]);
                }
                (peer_user_hash, PeerCapabilities::default())
            });
        peer_user_hash = puh;
        hello_caps = hcaps;
        src_client_software = client_software_from_caps(&hello_caps);
        src_peer_name = hello_caps.peer_name.clone();
        peer_supports_large_files = hello_caps.supports_large_files;
        peer_supports_multipacket = hello_caps.supports_multi_packet;
        peer_supports_ext_multipacket = hello_caps.ext_multi_packet;
        peer_supports_file_ident = hello_caps.supports_file_ident;
        peer_extended_requests_ver = hello_caps.extended_requests_ver;
        peer_supports_source_ex2 = hello_caps.supports_source_ex2;
        peer_source_exchange_ver = hello_caps.source_exchange_ver;
        peer_secure_ident_level = hello_caps.secure_ident_level;
        peer_supports_aich = hello_caps.supports_aich;
        peer_ember_hash = hello_caps.ember_hash;

        let mule_info_reply = if dialer_needs_mule_info(&peer_user_hash, &hello_caps) {
            let emule_payload =
                build_emule_info(udp_port, obfuscation_enabled, Some(&ember_hash), None);
            write_packet_async_ms(&mut *writer, OP_EMULEPROT, OP_EMULEINFO, &emule_payload)
                .await?;
            Some(
                read_packet_timeout_ms(&mut *reader)
                    .await
                    .context("stage:emule_info_wait"),
            )
        } else {
            None
        };
        match mule_info_reply {
            None => {}
            Some(Ok((proto, opcode, payload))) => {
                if proto == OP_EMULEPROT && (opcode == OP_EMULEINFOANSWER || opcode == OP_EMULEINFO)
                {
                    merge_caps(&mut hello_caps, parse_emule_info(&payload));
                    peer_supports_multipacket = hello_caps.supports_multi_packet;
                    peer_supports_ext_multipacket = hello_caps.ext_multi_packet;
                    peer_supports_file_ident = hello_caps.supports_file_ident;
                    peer_extended_requests_ver = hello_caps.extended_requests_ver;
                    peer_supports_source_ex2 = hello_caps.supports_source_ex2;
                    peer_source_exchange_ver = hello_caps.source_exchange_ver;
                    peer_secure_ident_level = hello_caps.secure_ident_level;
                    peer_supports_large_files = hello_caps.supports_large_files;
                    peer_supports_aich = hello_caps.supports_aich;
                    peer_ember_hash = hello_caps.ember_hash;
                    src_client_software = client_software_from_caps(&hello_caps);
                    if !hello_caps.peer_name.is_empty() {
                        src_peer_name = hello_caps.peer_name.clone();
                    }
                    if opcode == OP_EMULEINFO {
                        let emule_answer = build_emule_info(
                            udp_port,
                            obfuscation_enabled,
                            Some(&ember_hash),
                            None,
                        );
                        let _ = write_packet_async_ms(
                            &mut *writer,
                            OP_EMULEPROT,
                            OP_EMULEINFOANSWER,
                            &emule_answer,
                        )
                        .await;
                        debug!(
                            "Received peer OP_EMULEINFO from source {}, replied",
                            _src_idx
                        );
                    } else {
                        debug!("Got EmuleInfoAnswer from source {}", _src_idx);
                    }
                    pending_secident_challenge = super::transfer::maybe_send_secident_challenge(
                        &mut *writer,
                        credit_mgr.as_ref(),
                        peer_user_hash,
                        addr,
                        peer_secure_ident_level,
                    )
                    .await?;
                } else {
                    deferred_packet = Some((proto, opcode, payload));
                }
            }
            Some(Err(e)) if is_packet_stream_desynced(&e) => return Err(e),
            Some(Err(e)) => {
                debug!("EmuleInfo exchange failed for source {}: {e}", _src_idx);
            }
        }
        // Remember the peer's user hash and ports once the handshake has
        // told us them. eMule keeps client identity in its `clientlist` so it
        // can obfuscate later connections to the same peer, and we reuse the
        // hash across files via `get_user_hash_by_addr`.
        if peer_user_hash != [0u8; 16] {
            if let (Some(sm), std::net::IpAddr::V4(v4)) = (&source_mgr, addr.ip()) {
                sm.write().await.register_observed_peer_ports(
                    *file_hash,
                    v4,
                    addr.port(),
                    hello_caps.tcp_port,
                    hello_caps.udp_port,
                    peer_user_hash,
                    hello_caps.is_high_id(),
                );
            }
        }
    }

    // Now that the handshake has converged (dialed or adopted) we know the
    // peer's authoritative user hash. Claim it BEFORE registering a browse
    // `Tap` via `PeerConnection::new` so a duplicate connection never wakes a
    // browse `Waiter` onto a socket that immediately drops.
    let live_id = live_peer_id(&peer_user_hash, &source.peer_ip);
    if !claim_live_peer(&transfer_id, live_id.clone()) {
        debug!(
            "Source {} ({}) dropping duplicate connection: peer already live via another source",
            _src_idx, addr,
        );
        // Clear the Connecting SourceDetail without a fail_count penalty —
        // another live route owns this peer.
        emit_source!("duplicate", None, 0u64);
        return Ok(SessionEnd::Finished);
    }
    let _live_guard = LivePeerGuard {
        transfer_id: transfer_id.clone(),
        id: live_id,
    };

    if let Some(session) = &peer_session {
        session.identify(peer_user_hash);
        if hello_caps.is_ember {
            session.mark_ember();
        }
    }
    let mut peer_conn = PeerConnection::new(
        reader,
        writer,
        addr,
        peer_user_hash,
        hello_caps.clone(),
        peer_session,
    );
    let reader = &mut peer_conn.reader;
    let writer = &mut peer_conn.writer;

    // Proactive SecIdent kick-off for paths that didn't already fire one.
    // Covers the modern-eMule fast path where the peer's HelloAnswer
    // carries CT_EMULE_VERSION — they treat `m_byInfopacketsReceived ==
    // IP_BOTH` as soon as Hello is processed (BaseClient.cpp:659-664)
    // and send OP_SECIDENTSTATE directly, so our first post-Hello
    // read arrives on a non-EmuleInfo opcode and we take the
    // `deferred_packet = Some(..)` branch above without challenging.
    // Without this call the peer sits waiting for our OP_SECIDENTSTATE
    // (it only ships OP_PUBLICKEY in response to ours, per
    // ListenSocket.cpp:1138), our deferred incoming SECIDENTSTATE
    // never gets replayed, and both sides settle at IS_NOTAVAILABLE —
    // downloads keep working but no credit-verified identity is ever
    // established for this peer. `maybe_send_secident_challenge` is a
    // no-op when the peer didn't advertise SecIdent or we have no
    // local keypair.
    if pending_secident_challenge.is_none() {
        pending_secident_challenge = super::transfer::maybe_send_secident_challenge(
            &mut *writer,
            credit_mgr.as_ref(),
            peer_user_hash,
            addr,
            peer_secure_ident_level,
        )
        .await?;
    }

    // Tracks whether we've already shipped our `OP_EMBER_HELLO` /
    // `OP_EMBER_HELLOANSWER` to this peer so the post-loop kick-off below
    // and the in-loop "peer beat us to it" branch don't double-send. See
    // the longer comment at the kick-off site for the full rationale.
    let mut sent_ember_hello = false;
    // Session-scoped Ember identity-binding flag. Set when the peer
    // advertises an Ed25519 pubkey whose BLAKE3 prefix matches their
    // claimed `ember_hash` (`verify_ember_hash_binding`) — a cheap offline
    // check that proves nothing about possession of the key, so it gates
    // EPX and the mesh but never friend privileges or `verified`.
    let mut ember_hash_binding_verified = false;
    // The Ember hash this session's binding check passed for, and whether
    // SecIdent verified this session: together they keep the binding for the
    // Known Ember Peers tab without an address to tie them (see
    // `CreditManager::note_session_bound_ember`).
    let mut session_bound_ember: Option<[u8; 16]> = None;
    let mut secident_verified_here = false;
    // Our key-link challenge to this peer, the ones we answer, and the Ember
    // key whose proof verified (`super::key_link`). With SecIdent that proof
    // ties the user hash to the identity for Ember-stream credit
    // (`CreditManager::note_session_proven_ember`).
    let mut key_link = super::key_link::KeyLinkSession::default();
    // Guards `EmberPeerDiscovered`: a peer fed into the mesh after the
    // pre-file-control loop isn't fed again when its HELLO repeats during
    // the file-status wait.
    let mut mesh_discovered_emitted = false;
    // FIFO of unrelated packets read off the stream while waiting for an AICH
    // recovery answer (`wait_for_aich_recovery_answer_ms`). The queue wait and
    // the transfer loop drain it before reading fresh packets, so they see
    // those packets in their original arrival order.
    let mut read_ahead: std::collections::VecDeque<(u8, u8, Vec<u8>)> =
        std::collections::VecDeque::new();

    // Challenge the peer to prove its Ember key (`super::key_link`), once,
    // when its HELLO has named one.
    macro_rules! send_key_link_challenge {
        () => {
            if peer_ember_hash.is_some() && peer_user_hash != [0u8; 16] {
                if let Some(challenge) = key_link.challenge_payload(hello_caps.is_ember) {
                    let _ = write_packet_async_ms(&mut *writer, OP_EMULEPROT, OP_EMBER_EXT, &challenge)
                        .await;
                }
            }
        };
    }
    // A key-link frame, from whichever read loop it lands in: answer the
    // peer's challenge, or take its proof of ours. The proof is checked
    // against the proven SecIdent key on record for the peer's user hash;
    // without one yet it waits for `note_session_ember_links`. Without a
    // credit ledger there is neither our SecIdent key nor a link to make.
    macro_rules! on_key_link_frame {
        ($sub_type:expr, $body:expr) => {
            if let Some(cm) = &credit_mgr {
                let our_key = ed25519_dalek::SigningKey::from_bytes(&ed25519_secret_key);
                let step = {
                    let ledger = cm.read().await;
                    let peer = super::key_link::KeyLinkPeer {
                        is_ember: hello_caps.is_ember,
                        advertised_ember_hash: peer_ember_hash.as_ref(),
                        user_hash: &peer_user_hash,
                        proven_secident_key: ledger.proven_public_key(&peer_user_hash),
                    };
                    let us = super::key_link::KeyLinkUs {
                        user_hash,
                        key: &our_key,
                        credits: &ledger,
                    };
                    key_link.on_frame($sub_type, $body, peer, us)
                };
                match step {
                    super::key_link::KeyLinkStep::Reply(proof) => {
                        let _ =
                            write_packet_async_ms(&mut *writer, OP_EMULEPROT, OP_EMBER_EXT, &proof)
                                .await;
                    }
                    super::key_link::KeyLinkStep::Proven(signer) => {
                        super::key_link::link_proven_key(cm, peer_user_hash, &signer, addr).await;
                    }
                    super::key_link::KeyLinkStep::AwaitingSecIdent => {
                        debug!("Key link: proof from source {} waits for SecIdent", _src_idx);
                    }
                    super::key_link::KeyLinkStep::Ignored => {}
                }
            }
        };
    }

    // Handle pre-file-control packets which may arrive before file requests
    // (SecIdent, EmuleInfo, Ember HELLO, key-link frames), at most 12.
    //
    // Timeout strategy: the first iteration waits a short 500 ms — most
    // peers either have SecIdent / EmuleInfo follow-ups already in the
    // TCP receive buffer (zero-RTT) or won't send any pre-file-request
    // traffic at all (modern eMule: HelloAnswer flips
    // `m_byInfopacketsReceived` to IP_BOTH via the embedded eMule tags,
    // so the peer's `InfoPacketsReceived()` fires its SecIdent state
    // packet within a few milliseconds, then goes idle waiting for our
    // file request). Once we've actually drained a packet we extend the
    // window to 3 s for the next read, since in-flight SecIdent /
    // PublicKey / Signature sequences typically arrive back-to-back and
    // we don't want to break the loop mid-handshake. This shaves ~3 s
    // off every adopted KAD-callback source (previously sat in this
    // loop until the full 3 s timeout fired before sending
    // OP_REQUESTFILENAME) while keeping the original "drain everything"
    // semantics intact for the slower / chattier peers.
    let mut read_timeout_ms: u64 = 500;
    // A source of a download some friend may refuse over plain eD2K must name
    // its Ember identity before the file request, or the check below would
    // run blind and the request go out to a friend it is charged against.
    let ember_identity_deadline = {
        let possible = match (&friend_hashes, friend_connect_back, peer_ember_hash) {
            (Some(fh), None, None) => {
                crate::network::friend_transfer::friend_transfer_only_possible(
                    &*fh.read().await,
                    file_hash,
                    control.is_friends_only(),
                )
            }
            _ => false,
        };
        possible.then(|| std::time::Instant::now() + EMBER_IDENTITY_WAIT)
    };
    for _ in 0..12 {
        let (proto, opcode, payload) = if let Some(pkt) = deferred_packet.take() {
            pkt
        } else {
            match read_packet_within_ms(
                &mut *reader,
                std::time::Duration::from_millis(read_timeout_ms),
                std::time::Duration::from_secs(HANDSHAKE_READ_TIMEOUT_SECS),
            )
            .await
            {
                Ok(Some(pkt)) => {
                    read_timeout_ms = 3000;
                    pkt
                }
                Err(e) if e.get_ref().is_some_and(|i| i.is::<PacketStreamDesynced>()) => {
                    return Err(anyhow::Error::from(e).context("stage:emule_info_wait"));
                }
                Ok(None) => match ember_identity_deadline
                    .filter(|_| peer_ember_hash.is_none())
                    .and_then(|d| d.checked_duration_since(std::time::Instant::now()))
                {
                    Some(left) if !left.is_zero() => {
                        read_timeout_ms = left.as_millis().max(1) as u64;
                        continue;
                    }
                    _ => break,
                },
                _ => break,
            }
        };

        match (proto, opcode) {
            (OP_EMULEPROT, OP_SECIDENTSTATE) if payload.len() >= 5 => {
                let state = payload[0];
                let challenge =
                    u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
                // When the peer's state is IS_KEYANDSIGNEEDED (2) we have to
                // sign a message that includes THEIR public key, which only
                // arrives on OP_PUBLICKEY. If we haven't received their key
                // yet, park the challenge and replay from the OP_PUBLICKEY
                // handler below. Otherwise respond immediately. Without
                // this, `respond_to_secident_challenge` silently drops the
                // OP_SIGNATURE (sig len = 0) when `record.public_key` is
                // empty, the peer never gets our signature, and the
                // handshake never completes. A state-1 challenge needs their
                // key just the same (BaseClient.cpp:1851-1852).
                let missing_peer_key = if let Some(cm) = &credit_mgr {
                    let cm = cm.read().await;
                    !cm.has_public_key(&peer_user_hash)
                } else {
                    true
                };
                if missing_peer_key {
                    pending_peer_challenge = Some(
                        super::transfer::park_secident_challenge(
                            &mut *writer,
                            credit_mgr.as_ref(),
                            state,
                            challenge,
                            addr,
                        )
                        .await?,
                    );
                    debug!(
                        "Deferred SecIdent challenge from source {} — awaiting their public key",
                        _src_idx
                    );
                } else {
                    super::transfer::respond_to_secident_challenge(
                        &mut *writer,
                        credit_mgr.as_ref(),
                        state,
                        challenge,
                        addr,
                        peer_user_hash,
                        peer_secure_ident_level,
                        our_client_id,
                    )
                    .await?;
                    debug!("Responded to SecIdent challenge from source {}", _src_idx);
                }
            }
            (OP_EMULEPROT, OP_PUBLICKEY) => {
                if let Some(key) = public_key_from_packet(&payload) {
                    if let Some(cm) = &credit_mgr {
                        let mut cm = cm.write().await;
                        if !cm.set_public_key(peer_user_hash, key.to_vec()) {
                            debug!("Ignoring OP_PUBLICKEY from {addr}: {}", refused_key_reason(&peer_user_hash));
                        }
                    }
                    // Replay a challenge we parked earlier because we
                    // didn't yet have the peer's key — now we can sign
                    // it and the peer finally gets our OP_SIGNATURE.
                    if let Some((challenge, state)) = pending_peer_challenge.take() {
                        super::transfer::respond_to_secident_challenge(
                            &mut *writer,
                            credit_mgr.as_ref(),
                            state,
                            challenge,
                            addr,
                            peer_user_hash,
                            peer_secure_ident_level,
                            our_client_id,
                        )
                        .await?;
                        debug!(
                            "Replayed deferred SecIdent response to source {} after receiving their public key",
                            _src_idx
                        );
                    }
                    if pending_secident_challenge.is_none() {
                        pending_secident_challenge =
                            super::transfer::maybe_send_secident_challenge(
                                &mut *writer,
                                credit_mgr.as_ref(),
                                peer_user_hash,
                                addr,
                                peer_secure_ident_level,
                            )
                            .await?;
                    }
                }
            }
            (OP_EMULEPROT, OP_SIGNATURE) if payload.len() >= 2 => {
                if super::transfer::handle_secident_signature(
                    credit_mgr.as_ref(),
                    peer_user_hash,
                    &mut pending_secident_challenge,
                    addr,
                    peer_secure_ident_level,
                    &payload,
                    our_public_ip,
                )
                .await
                {
                    secident_verified_here = true;
                    if let Some(cm) = &credit_mgr {
                        note_session_ember_links(
                            cm,
                            peer_user_hash,
                            user_hash,
                            session_bound_ember,
                            &mut key_link,
                            addr,
                        )
                        .await;
                    }
                }
            }
            (OP_EMULEPROT, OP_EMULEINFOANSWER) | (OP_EMULEPROT, OP_EMULEINFO) => {
                merge_caps(&mut hello_caps, parse_emule_info(&payload));
                let peer_udp = hello_caps.udp_port;
                peer_supports_large_files = hello_caps.supports_large_files;
                peer_supports_multipacket = hello_caps.supports_multi_packet;
                peer_supports_ext_multipacket = hello_caps.ext_multi_packet;
                peer_supports_file_ident = hello_caps.supports_file_ident;
                peer_extended_requests_ver = hello_caps.extended_requests_ver;
                peer_supports_source_ex2 = hello_caps.supports_source_ex2;
                peer_source_exchange_ver = hello_caps.source_exchange_ver;
                peer_secure_ident_level = hello_caps.secure_ident_level;
                peer_supports_aich = hello_caps.supports_aich;
                peer_ember_hash = hello_caps.ember_hash;
                src_client_software = client_software_from_caps(&hello_caps);
                if !hello_caps.peer_name.is_empty() {
                    src_peer_name = hello_caps.peer_name.clone();
                }
                if peer_udp > 0 {
                    if let Some(sm) = &source_mgr {
                        let mut sm = sm.write().await;
                        if let std::net::IpAddr::V4(v4) = addr.ip() {
                            sm.register_observed_peer_ports(
                                *file_hash,
                                v4,
                                addr.port(),
                                hello_caps.tcp_port,
                                peer_udp,
                                peer_user_hash,
                                hello_caps.is_high_id(),
                            );
                        }
                    }
                }
                if opcode == OP_EMULEINFO {
                    let emule_answer =
                        build_emule_info(udp_port, obfuscation_enabled, Some(&ember_hash), None);
                    let _ = write_packet_async_ms(
                        &mut *writer,
                        OP_EMULEPROT,
                        OP_EMULEINFOANSWER,
                        &emule_answer,
                    )
                    .await;
                    debug!(
                        "Received delayed peer OP_EMULEINFO from source {}, replied",
                        _src_idx
                    );
                } else {
                    debug!("Got delayed EmuleInfoAnswer from source {}", _src_idx);
                }
            }
            (OP_EDONKEYHEADER, OP_ACCEPTUPLOADREQ) => {
                early_upload_accept = true;
                debug!("Received early AcceptUploadReq from source {}", _src_idx);
            }
            // EPX is Ember-only; gate on HELLO + hash↔pubkey binding.
            // Friend privileges still require secure_v2.
            (OP_EMULEPROT, OP_EMBER_SOURCEEXCHANGE)
                if hello_caps.is_ember
                    && ember_hash_binding_verified
                    && epx_packets_received
                        < crate::network::ember::MAX_EPX_PACKETS_PER_CONNECTION =>
            {
                epx_overhead.record_download((6 + payload.len()) as u64);
                epx_packets_received += 1;
                info!(
                    "Received early EPX from source {} during pre-file-control ({} bytes)",
                    _src_idx,
                    payload.len()
                );
                match crate::network::ember::parse_exchange_payload(&payload) {
                    Ok(result)
                        if !result.files.is_empty()
                            || !result.peers.is_empty()
                            || !result.relay_attestations.is_empty() =>
                    {
                        let (epx_entries, aich_roots) =
                            super::transfer::epx_result_to_entries(&result);
                        let relay_attestations = result.relay_attestations.clone();
                        let epx_peers = result
                            .peers
                            .into_iter()
                            .map(|p| (p.ip, p.tcp_port))
                            .collect();
                        if let Some(ref etx) = event_tx {
                            let _ = etx
                                .send(DownloadEvent::EmberSources {
                                    transfer_id: transfer_id.clone(),
                                    entries: epx_entries,
                                    aich_roots,
                                    ember_peers: epx_peers,
                                    relay_attestations,
                                    from_ember_hash: peer_ember_hash,
                                })
                                .await;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => debug!("Failed to parse early EPX from source {}: {e}", _src_idx),
                }
            }
            (OP_EMULEPROT, OP_EMBER_FRIEND_REQ) if hello_caps.is_ember => {
                if let (Some(eh), Some(ref etx)) = (peer_ember_hash, &event_tx) {
                    let nick = crate::security::normalize_inbound_friend_nickname(&payload);
                    // `verified` only on a friend's connect-back, the one
                    // download stream that rides a secure-v2 session: Noise IK
                    // proved the friend's key there, and the identity lock
                    // keeps a HELLO from naming anyone else. Nothing on a
                    // plain eD2K session proves the key. The pubkey ↔ hash
                    // binding doesn't — a peer can replay a victim's public
                    // (pubkey, ember_hash) pair — so it is only logged.
                    let verified = friend_connect_back == Some(eh);
                    debug!(
                        "Received early friend request from source {} (nickname_chars={}, verified={verified}, binding={ember_hash_binding_verified})",
                        _src_idx,
                        nick.chars().count(),
                    );
                    let _ = etx
                        .send(DownloadEvent::EmberFriendRequest {
                            ember_hash: eh,
                            pubkey: hello_caps.ember_pubkey,
                            nickname: nick,
                            peer_ip: addr.ip().to_string(),
                            peer_port: super::advertised_listen_port(
                                hello_caps.tcp_port,
                                addr.port(),
                            ),
                            verified,
                        })
                        .await;
                }
            }
            // Authoritative Ember peer detection. Replaces the old in-band
            // signals (MISCOPTIONS2 bit 20 + ET_MOD_VERSION starting with
            // "Ember") that we removed to keep our public handshake
            // byte-identical to vanilla eMule. A peer that emits a parseable
            // `OP_EMBER_HELLO`/`OP_EMBER_HELLOANSWER` payload is, by
            // construction, an Ember client — vanilla eMule never sends
            // either opcode (the constants are in our private 0xF8/0xF9
            // range). When we see `OP_EMBER_HELLO` (peer beat us to it) we
            // also send our `OP_EMBER_HELLOANSWER` back so the peer learns
            // our identity in the same round trip.
            (OP_EMULEPROT, OP_EMBER_HELLO) | (OP_EMULEPROT, OP_EMBER_HELLOANSWER) => {
                if let Some(ident) = parse_ember_hello(&payload) {
                    hello_caps.is_ember = true;
                    if let Some(session) = &peer_conn.session {
                        session.mark_ember();
                    }
                    // Identity lock, as on the upload side: the first claimed
                    // hash and pubkey stick for the life of the socket, so a
                    // session bound to one key can't be re-keyed to another
                    // while `ember_hash_binding_verified` stays set.
                    let identity_changed = super::upload::ember_hello_identity_changed(
                        hello_caps.ember_hash,
                        hello_caps.ember_pubkey,
                        ident.ember_hash,
                        ident.ed25519_pubkey,
                    );
                    if identity_changed {
                        tracing::warn!(
                            "Ember identity-swap rejected from source {} at {}: ignoring re-keyed OP_EMBER_HELLO",
                            _src_idx, addr,
                        );
                    }
                    if !ident.mod_version.is_empty() {
                        hello_caps.mod_version = ident.mod_version.clone();
                    }
                    if !ident.nickname.is_empty() {
                        hello_caps.peer_name = ident.nickname.clone();
                        src_peer_name = ident.nickname.clone();
                    }
                    if ident.ember_hash != [0u8; 16] && !identity_changed {
                        hello_caps.ember_hash = Some(ident.ember_hash);
                        peer_ember_hash = Some(ident.ember_hash);
                    }
                    if let Some(pk) = ident.ed25519_pubkey {
                        if !identity_changed {
                            hello_caps.ember_pubkey = Some(pk);
                        }
                    }
                    if !identity_changed {
                        hello_caps.ember_features = ident.features;
                    }
                    src_client_software = client_software_from_caps(&hello_caps);
                    debug!(
                        "Source {} identified as Ember via OP_EMBER_HELLO (mod='{}', nick='{}')",
                        _src_idx, ident.mod_version, ident.nickname
                    );
                    if opcode == OP_EMBER_HELLO && !sent_ember_hello {
                        // Advertise our pubkey so the peer can verify
                        // the BLAKE3 identity binding on us; see upload.rs
                        // for the matching rationale on the inbound side.
                        let payload = build_ember_hello(
                            &ember_hash,
                            &our_nickname,
                            Some(&ed25519_public_key),
                        );
                        let _ = write_packet_async_ms(
                            &mut *writer,
                            OP_EMULEPROT,
                            OP_EMBER_HELLOANSWER,
                            &payload,
                        )
                        .await;
                        sent_ember_hello = true;
                    }

                    // Offline identity-binding check — cheap, and enough to
                    // reject hash-only spoofers before EPX and the mesh
                    // trust the claim.
                    if !ember_hash_binding_verified {
                        if let (Some(ref peer_pk), Some(ref peer_eh)) =
                            (hello_caps.ember_pubkey, hello_caps.ember_hash)
                        {
                            if crate::network::ember::crypto::verify_ember_hash_binding(
                                peer_pk, peer_eh,
                            ) {
                                ember_hash_binding_verified = true;
                                session_bound_ember = Some(*peer_eh);
                                info!("Ember binding: source {} at {} pubkey BLAKE3-binds to advertised hash", _src_idx, addr);
                                if peer_user_hash != [0u8; 16] {
                                    if let Some(cm) = &credit_mgr {
                                        let mut cm = cm.write().await;
                                        cm.note_bound_ember_hash(
                                            peer_user_hash,
                                            *peer_eh,
                                            CreditManager::ident_ip_of(addr),
                                        );
                                        if secident_verified_here {
                                            cm.note_session_bound_ember(peer_user_hash, *peer_eh);
                                        }
                                    }
                                }
                            } else {
                                tracing::warn!(
                                    "Ember binding: source {} at {} advertised pubkey does not BLAKE3-bind to ember_hash={} (possible spoof)",
                                    _src_idx, addr, hex::encode(peer_eh)
                                );
                            }
                        }
                    }
                }
            }
            (OP_EMULEPROT, OP_EMBER_EXT)
                if super::key_link::key_link_frame(proto, opcode, &payload).is_some() =>
            {
                if let Some((sub_type, body)) = super::key_link::key_link_frame(proto, opcode, &payload) {
                    on_key_link_frame!(sub_type, body);
                }
            }
            _ => {
                deferred_packet = Some((proto, opcode, payload));
                break;
            }
        }
    }

    // `OP_EMBER_HELLO` is sent below, once the file request is on the wire.
    // Shipping it here spliced an unknown OP_EMULEPROT opcode between
    // EmuleInfo and RequestFilename — the one window where our handshake
    // stopped being byte-identical to vanilla eMule. Peers that already sent
    // us their Ember-Hello during the pre-file-control loop above are
    // identified already (`sent_ember_hello`).

    // Ember Peer Exchange: share sources after HELLO hash↔pubkey binding.
    // Snapshot the generation we sent so the periodic-resend loop below
    // can correctly detect rebuilds during file-status-wait / queue-wait.
    info!(
        "Source {}: is_ember={}, mod_version='{}', ember_hash={}, binding={}",
        _src_idx,
        hello_caps.is_ember,
        hello_caps.mod_version,
        peer_ember_hash
            .map(hex::encode)
            .unwrap_or_else(|| "none".to_string()),
        ember_hash_binding_verified
    );
    let mut initial_epx_sent_generation: Option<u64> = None;
    if hello_caps.is_ember && ember_hash_binding_verified {
        let sent_gen = ember_payload_generation.load(std::sync::atomic::Ordering::Relaxed);
        let epx_data = ember_payload.read().await.clone();
        if !epx_data.is_empty() {
            info!(
                "Sending EPX to verified Ember source {} ({} bytes, gen {})",
                _src_idx,
                epx_data.len(),
                sent_gen
            );
            let _ = write_packet_async_ms(
                &mut *writer,
                OP_EMULEPROT,
                OP_EMBER_SOURCEEXCHANGE,
                &epx_data,
            )
            .await;
            epx_overhead.record_upload((6 + epx_data.len()) as u64);
            initial_epx_sent_generation = Some(sent_gen);
        } else {
            info!(
                "EPX payload empty, skipping EPX send to source {}",
                _src_idx
            );
        }
    }
    // Feed the peer-discovery mesh once Ember HELLO binding verifies.
    if hello_caps.is_ember && ember_hash_binding_verified && !mesh_discovered_emitted {
        if let std::net::IpAddr::V4(v4) = addr.ip() {
            let peer_tcp = addr.port();
            if peer_tcp > 0 && !crate::security::is_bogus_v4(v4) {
                if let Some(ref etx) = event_tx {
                    let _ = etx
                        .send(DownloadEvent::EmberPeerDiscovered {
                            ip: v4,
                            tcp_port: peer_tcp,
                            udp_port: hello_caps.udp_port,
                        })
                        .await;
                    mesh_discovered_emitted = true;
                }
            }
        }
    }

    // The pre-dial check knows only identities `clients.met` had bound for
    // the listed source; the handshake names the rest, adopted callback
    // streams included. Nothing is charged until a file request, so stopping
    // here still costs the friend nothing. Only a friend's connect-back is
    // left alone: it is the friend transfer itself.
    if friend_connect_back.is_none() {
        let stored_ember = stored_ember_identity(&credit_mgr, Some(peer_user_hash)).await;
        if let Some(friend) = friend_refusing_plain_ed2k(
            &[peer_ember_hash, stored_ember],
            &friend_hashes,
            file_hash,
            &control,
        )
        .await
        {
            info!(
                "Source {} ({}): friend {} serves this file only by friend transfer; \
                 not asking over plain eD2K",
                _src_idx,
                addr,
                hex::encode(friend),
            );
            report_friend_transfer_only(&event_tx, &transfer_id, &src_ip, src_port, friend).await;
            return Ok(SessionEnd::Finished);
        }
    }

    // One file per peer at a time (eMule A4AF): asking it for this one while
    // another of our downloads holds a place at it would move that place.
    // Ember peers keep parallel connections apart, as for the one-socket rule.
    let ask_ports = [addr.port(), source.peer_port, hello_caps.tcp_port];
    if !hello_caps.is_ember {
        if let std::net::IpAddr::V4(v4) = addr.ip() {
            if let Some(other) = peer_sessions::queued_for_other_file(
                Some(peer_user_hash),
                v4,
                &ask_ports,
                file_hash,
            ) {
                debug!(
                    "Source {} ({}) not asking for this file: queued at this peer for {} (A4AF)",
                    _src_idx,
                    addr,
                    hex::encode(other),
                );
                // Not `parts_busy`, which is for a source not dialled: this
                // one was, so its row reads as connecting and would stay so.
                // Neither it nor this worker dials again within a minute, nor
                // after that while the other download holds its place.
                emit_source!("not_asked", None, 0u64);
                return Ok(SessionEnd::NotAsked);
            }
        }
    }

    // File request in eMule order:
    // 1) OP_REQUESTFILENAME
    // 2) OP_SETREQFILEID (only needed for multipart files)
    let part_count = ed2k_part_count_for_size(file_size);
    let wire_part_count = ed2k_wire_part_count(file_size);
    let single_part = part_count <= 1;
    let completed_bitmap = if peer_extended_requests_ver > 0 {
        let bitmap_len = (wire_part_count + 7) / 8;
        let mut bitmap = vec![0u8; bitmap_len];
        // A feed's download is private: it says it holds nothing, so the
        // uploader does not pass us on as a source of it.
        if !crate::sharing::feed_downloads::is_private(&transfer_id) {
            let t = tracker.read().await;
            // Advertise only parts we will actually serve (complete AND
            // MD4-verified). Using bare `completed_parts()` here advertised
            // unverified parts that the serve gate then rejected, freezing the
            // peer's download on a part it kept re-requesting.
            let completed = t.serveable_parts();
            for (i, &done) in completed.iter().enumerate() {
                if done {
                    bitmap[i / 8] |= 1 << (i % 8);
                }
            }
        }
        bitmap
    } else {
        Vec::new()
    };
    let complete_sources = match &chunk_sel {
        Some(cs) => complete_source_count(&*cs.read().await),
        None => 0,
    };
    let file_req = build_file_request(file_hash);
    let mut req_file_name_payload = file_req.clone();
    if peer_extended_requests_ver > 0 {
        req_file_name_payload.extend_from_slice(&(wire_part_count as u16).to_le_bytes());
        req_file_name_payload.extend_from_slice(&completed_bitmap);
        if peer_extended_requests_ver > 1 {
            req_file_name_payload.extend_from_slice(&complete_sources.to_le_bytes());
        }
    }
    let sx_allowed = if let Some(sm) = &source_mgr {
        let sm = sm.read().await;
        if let Ok(v4) = source.peer_ip.parse::<Ipv4Addr>() {
            sm.can_request_sources_for(file_hash, v4, source.peer_port)
        } else {
            true
        }
    } else {
        true
    };

    let by_multipacket =
        peer_supports_file_ident || peer_supports_ext_multipacket || peer_supports_multipacket;
    // Whether the request moves our place in the peer's queue to this file, as
    // Ember has it: any multipacket does, and `OP_SETREQFILEID`.
    let request_moves_place = by_multipacket || !single_part;
    if by_multipacket {
        // eMule-style multipacket file request.
        let mut mp = Vec::with_capacity(64 + req_file_name_payload.len());
        if peer_supports_file_ident {
            FileIdentifier {
                md4_hash: *file_hash,
                file_size: Some(file_size),
                aich_hash: None,
            }
            .write_identifier(&mut mp);
        } else if peer_supports_ext_multipacket {
            mp.extend_from_slice(file_hash);
            mp.extend_from_slice(&file_size.to_le_bytes()); // EXT: file size
        } else {
            mp.extend_from_slice(file_hash);
        }
        mp.push(OP_REQUESTFILENAME);
        if peer_extended_requests_ver > 0 {
            mp.extend_from_slice(&(wire_part_count as u16).to_le_bytes());
            mp.extend_from_slice(&completed_bitmap);
            if peer_extended_requests_ver > 1 {
                mp.extend_from_slice(&complete_sources.to_le_bytes());
            }
        }
        if !single_part {
            mp.push(OP_SETREQFILEID);
        }
        // eMule asks only peers that support SX2 or SX1 v2+
        // (DownloadClient.cpp:228-229).
        if sx_allowed && (peer_supports_source_ex2 || peer_source_exchange_ver > 1) {
            if peer_supports_source_ex2 {
                mp.push(OP_REQUESTSOURCES2);
                mp.push(SOURCEEXCHANGE2_VERSION);
                mp.extend_from_slice(&0u16.to_le_bytes());
            } else {
                mp.push(OP_REQUESTSOURCES);
            }
        }
        if peer_supports_aich && !peer_supports_file_ident {
            mp.push(OP_AICHFILEHASHREQ);
        }
        let mp_opcode = if peer_supports_file_ident {
            OP_MULTIPACKET_EXT2
        } else if peer_supports_ext_multipacket {
            OP_MULTIPACKET_EXT
        } else {
            OP_MULTIPACKET
        };
        write_packet_async_ms(&mut *writer, OP_EMULEPROT, mp_opcode, &mp).await?;
        if sx_allowed {
            if let Some(sm) = &source_mgr {
                let mut sm = sm.write().await;
                if let Ok(v4) = source.peer_ip.parse::<Ipv4Addr>() {
                    sm.mark_sx_sent(file_hash, v4, source.peer_port);
                }
            }
        }
    } else {
        write_packet_async_ms(
            &mut *writer,
            OP_EDONKEYHEADER,
            OP_REQUESTFILENAME,
            &req_file_name_payload,
        )
        .await?;
        if !single_part {
            write_packet_async_ms(&mut *writer, OP_EDONKEYHEADER, OP_SETREQFILEID, &file_req)
                .await?;
        }
    }
    // An ask, for the source manager's books: what keeps a row we wait on
    // from expiring, and what tells a contacted source from one never tried
    // when the list is trimmed.
    if let (Some(sm), Ok(v4)) = (&source_mgr, source.peer_ip.parse::<Ipv4Addr>()) {
        sm.write().await.mark_asked(file_hash, v4, source.peer_port);
    }

    // Identify Ember only once the vanilla file request is on the wire.
    // eMule's sequence is Hello → EmuleInfo → RequestFilename / MultiPacket;
    // an unknown opcode spliced into the middle of that is how anti-leech
    // mods fingerprint non-eMule clients and drop us before FileStatus.
    // Vanilla eMule ignores 0xF8 (`ListenSocket.cpp` ProcessExtPacket
    // default branch logs and returns).
    //
    // It cannot move any later than this: the peer's `OP_EMBER_HELLOANSWER`
    // is only handled by the pre-file-control loop above and the
    // file-status-wait loop below. Sending after FileStatus leaves the answer
    // to land in the bounded hashset-wait loop, which has no arm for it — the
    // peer is then never identified as Ember (no EPX, no friend detection).
    // Only to peers that speak the eMule extended protocol: anything else has
    // no handler for an `OP_EMULEPROT` packet, and every Ember peer does.
    if !sent_ember_hello && hello_caps.ext_protocol {
        let payload = build_ember_hello(&ember_hash, &our_nickname, Some(&ed25519_public_key));
        if write_packet_async_ms(&mut *writer, OP_EMULEPROT, OP_EMBER_HELLO, &payload)
            .await
            .is_ok()
        {
            sent_ember_hello = true;
        }
    }
    // A peer whose HELLO came before the file request is challenged now, so
    // the vanilla request sequence still goes first; one whose HELLO comes
    // later, from the file-status wait below.
    send_key_link_challenge!();

    // Read responses (consume the deferred packet first)
    let mut got_status = single_part;
    let mut got_filename = false;
    let mut peer_file_status: Option<Vec<bool>> = None;
    // Set when a multi-part `OP_FILESTATUS` arrived with `part_count == 0` —
    // eMule's complete-source sentinel. Kept apart from `peer_file_status`
    // because the two answers are used for different decisions: this one
    // counts toward rarity, and only the bitmap decides what we ask for.
    let mut claimed_complete_multipart = false;
    let mut last_fswait_pkt: Option<(u8, u8, usize)> = None;
    for fswait_round in 0..12u32 {
        let (proto, opcode, _payload) = if let Some(pkt) = deferred_packet.take() {
            pkt
        } else {
            match read_packet_timeout_ms(&mut *reader).await {
                Ok(pkt) => pkt,
                // A peer that answered with its filename or an early accept
                // and then sends no status is what the filename-only
                // fallback below is for, and it is the timeout, not twelve
                // packets, that ends such a wait. Only an idle timeout: the
                // stream is still framed then, as it is not after a stall
                // mid-packet.
                Err(e)
                    if e.kind() == std::io::ErrorKind::TimedOut
                        && !e.get_ref().is_some_and(|i| i.is::<PacketStreamDesynced>())
                        && (got_filename || early_upload_accept) =>
                {
                    break;
                }
                Err(e) => {
                    return Err(anyhow::Error::from(e).context(format!(
                        "stage:file_status_wait (round {fswait_round}, got_filename={got_filename}, early_accept={early_upload_accept})"
                    )));
                }
            }
        };
        last_fswait_pkt = Some((proto, opcode, _payload.len()));
        if proto == OP_EDONKEYHEADER && opcode == OP_FILEREQANSNOFIL {
            anyhow::bail!("peer does not have the file");
        }
        // The answer to the OP_REQUESTSOURCES2 in our OP_MULTIPACKET, which an
        // eMule sends on its own ahead of the multipacket answer.
        if is_source_answer(proto, opcode, &_payload) {
            sx_overhead.record_download((6 + _payload.len()) as u64);
            take_source_answer(
                opcode,
                &_payload,
                peer_source_exchange_ver,
                file_hash,
                &transfer_id,
                source_mgr.as_ref(),
                event_tx.as_ref(),
                &is_sx_rejected,
                _src_idx,
            )
            .await;
            continue;
        }
        // OP_QUEUEFULL shares 0x93 with OP_MULTIPACKETANSWER. Empty payload
        // is QueueFull (eMule UploadClient); a real multipacket answer is
        // at least a 16-byte hash. Treating empty 0x93 as a failed
        // FileStatus wait made HighID sources look dead instead of queued.
        if proto == OP_EMULEPROT && opcode == OP_QUEUEFULL && _payload.is_empty() {
            emit_source!("queue_full", None, 0u64);
            anyhow::bail!("peer queue is full");
        }
        if proto == OP_EDONKEYHEADER && opcode == OP_ACCEPTUPLOADREQ {
            early_upload_accept = true;
            debug!(
                "Received early AcceptUploadReq during file-status wait from source {}",
                _src_idx
            );
            continue;
        }
        if proto == OP_EMULEPROT && (opcode == OP_EMULEINFOANSWER || opcode == OP_EMULEINFO) {
            merge_caps(&mut hello_caps, parse_emule_info(&_payload));
            let peer_udp = hello_caps.udp_port;
            peer_supports_large_files = hello_caps.supports_large_files;
            peer_supports_file_ident = hello_caps.supports_file_ident;
            peer_supports_source_ex2 = hello_caps.supports_source_ex2;
            peer_source_exchange_ver = hello_caps.source_exchange_ver;
            peer_secure_ident_level = hello_caps.secure_ident_level;
            peer_supports_aich = hello_caps.supports_aich;
            peer_ember_hash = hello_caps.ember_hash;
            src_client_software = client_software_from_caps(&hello_caps);
            if !hello_caps.peer_name.is_empty() {
                src_peer_name = hello_caps.peer_name.clone();
            }
            if peer_udp > 0 {
                if let Some(sm) = &source_mgr {
                    let mut sm = sm.write().await;
                    if let std::net::IpAddr::V4(v4) = addr.ip() {
                        sm.register_observed_peer_ports(
                            *file_hash,
                            v4,
                            addr.port(),
                            hello_caps.tcp_port,
                            peer_udp,
                            peer_user_hash,
                            hello_caps.is_high_id(),
                        );
                    }
                }
            }
            if opcode == OP_EMULEINFO {
                let emule_answer =
                    build_emule_info(udp_port, obfuscation_enabled, Some(&ember_hash), None);
                let _ = write_packet_async_ms(
                    &mut *writer,
                    OP_EMULEPROT,
                    OP_EMULEINFOANSWER,
                    &emule_answer,
                )
                .await;
                debug!(
                    "Received peer OP_EMULEINFO from source {} during file-status wait, replied",
                    _src_idx
                );
            } else {
                debug!(
                    "Ignoring delayed EmuleInfoAnswer from source {} during file-status wait",
                    _src_idx
                );
            }
            continue;
        }
        if proto == OP_EMULEPROT && opcode == OP_PUBLICKEY {
            // A key bound once cannot be replaced, so a misframed packet
            // taken whole would lock this user hash out of its real key.
            let Some(key) = public_key_from_packet(&_payload) else {
                debug!("Ignoring malformed OP_PUBLICKEY from {addr} during file-status wait");
                continue;
            };
            if let Some(cm) = &credit_mgr {
                let mut cm = cm.write().await;
                if !cm.set_public_key(peer_user_hash, key.to_vec()) {
                    debug!("Ignoring OP_PUBLICKEY from {addr}: {}", refused_key_reason(&peer_user_hash));
                }
            }
            // Replay any parked challenge now that we have the peer's key
            // (same deferred-sign path as the pre-file-control handler
            // above — see that block's comment for the full rationale).
            if let Some((challenge, state)) = pending_peer_challenge.take() {
                super::transfer::respond_to_secident_challenge(
                    &mut *writer,
                    credit_mgr.as_ref(),
                    state,
                    challenge,
                    addr,
                    peer_user_hash,
                    peer_secure_ident_level,
                    our_client_id,
                )
                .await?;
                debug!(
                    "Replayed deferred SecIdent response to source {} during file-status wait",
                    _src_idx
                );
            }
            if pending_secident_challenge.is_none() {
                pending_secident_challenge = super::transfer::maybe_send_secident_challenge(
                    &mut *writer,
                    credit_mgr.as_ref(),
                    peer_user_hash,
                    addr,
                    peer_secure_ident_level,
                )
                .await?;
            }
            continue;
        }
        if proto == OP_EMULEPROT && opcode == OP_SECIDENTSTATE && _payload.len() >= 5 {
            let state = _payload[0];
            let challenge =
                u32::from_le_bytes([_payload[1], _payload[2], _payload[3], _payload[4]]);
            let missing_peer_key = if let Some(cm) = &credit_mgr {
                let cm = cm.read().await;
                !cm.has_public_key(&peer_user_hash)
            } else {
                true
            };
            if missing_peer_key {
                pending_peer_challenge = Some(
                    super::transfer::park_secident_challenge(
                        &mut *writer,
                        credit_mgr.as_ref(),
                        state,
                        challenge,
                        addr,
                    )
                    .await?,
                );
            } else {
                super::transfer::respond_to_secident_challenge(
                    &mut *writer,
                    credit_mgr.as_ref(),
                    state,
                    challenge,
                    addr,
                    peer_user_hash,
                    peer_secure_ident_level,
                    our_client_id,
                )
                .await?;
            }
            continue;
        }
        if proto == OP_EMULEPROT && opcode == OP_SIGNATURE && _payload.len() >= 2 {
            if super::transfer::handle_secident_signature(
                credit_mgr.as_ref(),
                peer_user_hash,
                &mut pending_secident_challenge,
                addr,
                peer_secure_ident_level,
                &_payload,
                our_public_ip,
            )
            .await
            {
                secident_verified_here = true;
                if let Some(cm) = &credit_mgr {
                    note_session_ember_links(
                        cm,
                        peer_user_hash,
                        user_hash,
                        session_bound_ember,
                        &mut key_link,
                        addr,
                    )
                    .await;
                }
            }
            continue;
        }
        if proto == OP_EMULEPROT && opcode == OP_FILEDESC && _payload.len() >= 5 {
            let rating = _payload[0];
            let clen = (u32::from_le_bytes([_payload[1], _payload[2], _payload[3], _payload[4]])
                as usize)
                .min(MAX_PEER_COMMENT_LEN);
            if clen
                .checked_add(5)
                .is_some_and(|need| _payload.len() >= need)
            {
                let comment = String::from_utf8_lossy(&_payload[5..5 + clen]).to_string();
                if let Some(cm) = &comment_mgr {
                    let mut cm = cm.write().await;
                    cm.add_peer_comment(
                        &hex::encode(file_hash),
                        addr.to_string(),
                        rating,
                        comment.clone(),
                        0,
                    );
                }
                debug!("Peer comment from source {} during file-status: rating={rating}, comment='{comment}'", _src_idx);
            }
            continue;
        }
        if let Some((sub_type, body)) = super::key_link::key_link_frame(proto, opcode, &_payload) {
            on_key_link_frame!(sub_type, body);
            continue;
        }
        // Ember-only; gated on HELLO + hash↔pubkey binding.
        if proto == OP_EMULEPROT
            && opcode == OP_EMBER_SOURCEEXCHANGE
            && hello_caps.is_ember
            && ember_hash_binding_verified
            && epx_packets_received < crate::network::ember::MAX_EPX_PACKETS_PER_CONNECTION
        {
            epx_overhead.record_download((6 + _payload.len()) as u64);
            epx_packets_received += 1;
            info!(
                "Received EPX from source {} during file-status-wait ({} bytes)",
                _src_idx,
                _payload.len()
            );
            match crate::network::ember::parse_exchange_payload(&_payload) {
                Ok(result)
                    if !result.files.is_empty()
                        || !result.peers.is_empty()
                        || !result.relay_attestations.is_empty() =>
                {
                    let (epx_entries, aich_roots) = super::transfer::epx_result_to_entries(&result);
                    let relay_attestations = result.relay_attestations.clone();
                    let epx_peers = result
                        .peers
                        .into_iter()
                        .map(|p| (p.ip, p.tcp_port))
                        .collect();
                    if let Some(ref etx) = event_tx {
                        let _ = etx
                            .send(DownloadEvent::EmberSources {
                                transfer_id: transfer_id.clone(),
                                entries: epx_entries,
                                aich_roots,
                                ember_peers: epx_peers,
                                relay_attestations,
                                from_ember_hash: peer_ember_hash,
                            })
                            .await;
                    }
                }
                Ok(_) => {}
                Err(e) => debug!(
                    "Failed to parse EPX from source {} during file-status-wait: {e}",
                    _src_idx
                ),
            }
            continue;
        }
        if hello_caps.is_ember && proto == OP_EMULEPROT && opcode == OP_EMBER_FRIEND_REQ {
            if let (Some(eh), Some(ref etx)) = (peer_ember_hash, &event_tx) {
                let nick = crate::security::normalize_inbound_friend_nickname(&_payload);
                // As at the early-friend-request site.
                let verified = friend_connect_back == Some(eh);
                debug!(
                    "Received friend request from source {} during file-status-wait (nickname_chars={}, verified={verified}, binding={ember_hash_binding_verified})",
                    _src_idx,
                    nick.chars().count(),
                );
                let _ = etx
                    .send(DownloadEvent::EmberFriendRequest {
                        ember_hash: eh,
                        pubkey: hello_caps.ember_pubkey,
                        nickname: nick,
                        peer_ip: addr.ip().to_string(),
                        peer_port: super::advertised_listen_port(hello_caps.tcp_port, addr.port()),
                        verified,
                    })
                    .await;
            }
            continue;
        }
        // Ember peer identification (post-handshake). Mirror of the same
        // arm in the pre-file-control loop above — a peer might delay
        // their `OP_EMBER_HELLOANSWER` past the 3-iteration pre-loop, in
        // which case it lands here. Either way we set is_ember + cache
        // identity so the EPX / friend-system / broker code paths that
        // gate on `hello_caps.is_ember` start working immediately.
        if proto == OP_EMULEPROT && (opcode == OP_EMBER_HELLO || opcode == OP_EMBER_HELLOANSWER) {
            if let Some(ident) = parse_ember_hello(&_payload) {
                hello_caps.is_ember = true;
                if let Some(session) = &peer_conn.session {
                    session.mark_ember();
                }
                let identity_changed = super::upload::ember_hello_identity_changed(
                    hello_caps.ember_hash,
                    hello_caps.ember_pubkey,
                    ident.ember_hash,
                    ident.ed25519_pubkey,
                );
                if identity_changed {
                    tracing::warn!(
                        "Ember identity-swap rejected from source {} at {} (file-status-wait): ignoring re-keyed OP_EMBER_HELLO",
                        _src_idx, addr,
                    );
                }
                if !ident.mod_version.is_empty() {
                    hello_caps.mod_version = ident.mod_version.clone();
                }
                if !ident.nickname.is_empty() {
                    hello_caps.peer_name = ident.nickname.clone();
                    src_peer_name = ident.nickname.clone();
                }
                if ident.ember_hash != [0u8; 16] && !identity_changed {
                    hello_caps.ember_hash = Some(ident.ember_hash);
                    peer_ember_hash = Some(ident.ember_hash);
                }
                if let Some(pk) = ident.ed25519_pubkey {
                    if !identity_changed {
                        hello_caps.ember_pubkey = Some(pk);
                    }
                }
                if !identity_changed {
                    hello_caps.ember_features = ident.features;
                }
                src_client_software = client_software_from_caps(&hello_caps);
                debug!("Source {} identified as Ember via OP_EMBER_HELLO during file-status-wait (mod='{}', nick='{}')",
                    _src_idx, ident.mod_version, ident.nickname);
                if opcode == OP_EMBER_HELLO && !sent_ember_hello {
                    // Same rationale as the other two Ember-hello sites
                    // in this file: always advertise our pubkey so the
                    // peer can verify our identity binding.
                    let payload =
                        build_ember_hello(&ember_hash, &our_nickname, Some(&ed25519_public_key));
                    let _ = write_packet_async_ms(
                        &mut *writer,
                        OP_EMULEPROT,
                        OP_EMBER_HELLOANSWER,
                        &payload,
                    )
                    .await;
                    sent_ember_hello = true;
                }
                send_key_link_challenge!();

                // Binding check (mirrors the pre-control site).
                if !ember_hash_binding_verified {
                    if let (Some(ref peer_pk), Some(ref peer_eh)) =
                        (hello_caps.ember_pubkey, hello_caps.ember_hash)
                    {
                        if crate::network::ember::crypto::verify_ember_hash_binding(
                            peer_pk, peer_eh,
                        ) {
                            ember_hash_binding_verified = true;
                            session_bound_ember = Some(*peer_eh);
                            info!("Ember binding: source {} at {} pubkey BLAKE3-binds (file-status-wait)", _src_idx, addr);
                            if peer_user_hash != [0u8; 16] {
                                if let Some(cm) = &credit_mgr {
                                    let mut cm = cm.write().await;
                                    cm.note_bound_ember_hash(
                                        peer_user_hash,
                                        *peer_eh,
                                        CreditManager::ident_ip_of(addr),
                                    );
                                    if secident_verified_here {
                                        cm.note_session_bound_ember(peer_user_hash, *peer_eh);
                                    }
                                }
                            }
                            if hello_caps.is_ember && !mesh_discovered_emitted {
                                if let std::net::IpAddr::V4(v4) = addr.ip() {
                                    let peer_tcp = addr.port();
                                    if peer_tcp > 0 && !crate::security::is_bogus_v4(v4) {
                                        if let Some(ref etx) = event_tx {
                                            let _ = etx
                                                .send(DownloadEvent::EmberPeerDiscovered {
                                                    ip: v4,
                                                    tcp_port: peer_tcp,
                                                    udp_port: hello_caps.udp_port,
                                                })
                                                .await;
                                            mesh_discovered_emitted = true;
                                        }
                                    }
                                }
                            }
                            if hello_caps.is_ember && initial_epx_sent_generation.is_none() {
                                let sent_gen = ember_payload_generation
                                    .load(std::sync::atomic::Ordering::Relaxed);
                                let epx_data = ember_payload.read().await.clone();
                                if !epx_data.is_empty() {
                                    info!(
                                        "Sending EPX to newly bound Ember source {} ({} bytes, gen {})",
                                        _src_idx,
                                        epx_data.len(),
                                        sent_gen
                                    );
                                    if write_packet_async_ms(
                                        &mut *writer,
                                        OP_EMULEPROT,
                                        OP_EMBER_SOURCEEXCHANGE,
                                        &epx_data,
                                    )
                                    .await
                                    .is_ok()
                                    {
                                        epx_overhead.record_upload((6 + epx_data.len()) as u64);
                                        initial_epx_sent_generation = Some(sent_gen);
                                    }
                                } else {
                                    initial_epx_sent_generation = Some(sent_gen);
                                }
                            }
                        } else {
                            tracing::warn!(
                                "Ember binding: source {} at {} advertised pubkey does not BLAKE3-bind to ember_hash={} (file-status-wait, possible spoof)",
                                _src_idx, addr, hex::encode(peer_eh)
                            );
                        }
                    }
                }
            }
            continue;
        }
        if proto == OP_EDONKEYHEADER && opcode == OP_REQFILENAMEANSWER {
            got_filename = true;
            // For single-part files, `got_status` is initialised to `true`
            // because the eMule protocol does NOT send `OP_FILESTATUS` for
            // sub-PARTSIZE files: we deliberately omit `OP_SETREQFILEID`
            // from our multipacket request (line ~2876), and eMule's
            // ProcessMultiPacket / standalone OP_SETREQFILEID handlers
            // both treat `GetPartCount() <= 1` as a no-op (see
            // `ListenSocket.cpp:374-376`). Without this early break the
            // wait loop kept reading after receiving the only packet the
            // peer was ever going to send for the file-control phase,
            // never reaching the `OP_STARTUPLOADREQ` send below; eMule
            // eventually closed the idle session and we surfaced as
            // `stage:file_status_wait (round 1, got_filename=true)
            // unexpected end of file` — exactly the symptom the user hit
            // on every single-part download in the latest session.
            if got_status {
                break;
            }
            continue;
        }
        if proto == OP_EDONKEYHEADER && opcode == OP_FILESTATUS {
            if let Ok((status_hash, parts_vec)) = parse_file_status(&_payload) {
                if status_hash != *file_hash {
                    debug!("Source {} OP_FILESTATUS hash mismatch, ignoring", _src_idx);
                    continue;
                }
                if parts_vec.is_empty() {
                    // eMule's OP_FILESTATUS protocol: `part_count == 0`
                    // (empty bitmap) is the "I have the complete file"
                    // sentinel. We trust it for single-part files,
                    // where it's the only reasonable thing to send.
                    //
                    // Fix D: for multi-part files, peers that send
                    // `part_count == 0` have proven unreliable in the
                    // wild — some aMule builds send it for a partial
                    // cache of the same ed2k hash and then drop us
                    // when we ask for byte ranges beyond what they
                    // actually hold. Don't populate `peer_file_status`
                    // in that case; leaving availability as `None`
                    // falls through to the existing
                    // "filename-only handshake fallback" path, and
                    // combined with Fix A (initial part-0 assignment
                    // for unknown peers) and Fix B (skip peers that
                    // drop us on a specific part) the worst case is
                    // one wasted handshake per bad peer instead of
                    // the retry-loop churn we were seeing before.
                    if part_count <= 1 {
                        debug!(
                            "Source {} file status: part_count=0 → peer has complete single-part file",
                            _src_idx
                        );
                        peer_file_status = Some(vec![true; part_count]);
                    } else {
                        // Distrusted for *selection*, still counted for
                        // *rarity*. Withholding it from both is what made this
                        // a scheduling bug rather than a cautious guess:
                        // `part_count == 0` is what stock eMule sends for every
                        // completed file it shares, of any size
                        // (`ListenSocket.cpp:387-390`, `WriteUInt16(0)` when the
                        // file is not a part file), so on a healthy popular
                        // swarm most sources arrive this way. Leaving
                        // `peer_file_status` as `None` also skipped the
                        // `part_frequency` / `total_sources` contribution below,
                        // so seeders — the peers that hold *every* part and
                        // should raise the frequency of all of them — added
                        // nothing at all. `total_sources` then sat near zero,
                        // the zone limit collapsed to its `max(.., 3)` floor,
                        // every part scored in the "very rare" band, and
                        // rarest-first stopped discriminating between parts for
                        // the rest of the download. That is the same drift
                        // `chunk_selection`'s own doc warns about for unpaired
                        // removes, arrived at from the other direction.
                        claimed_complete_multipart = true;
                        debug!(
                            "Source {} file status: part_count=0 for multi-part file ({} parts) — counting for rarity, leaving per-part availability unknown",
                            _src_idx, part_count
                        );
                    }
                } else {
                    debug!(
                        "Source {} file status: {}/{} parts available",
                        _src_idx,
                        parts_vec.iter().filter(|&&p| p).count(),
                        parts_vec.len()
                    );
                    let mut padded = parts_vec;
                    // Pad short bitmaps up to `part_count`; truncate ones
                    // longer than the file actually has (a peer can send
                    // an arbitrarily long bitmap) so `src_available_parts`
                    // /`src_total_parts` below can't report more parts than
                    // the file has, even though `ChunkSelector` itself
                    // already bounds-checks and ignores the extra bits.
                    padded.resize(part_count, false);
                    peer_file_status = Some(padded);
                }
            }
            got_status = true;
            break;
        }
        if proto == OP_EMULEPROT
            && (opcode == OP_MULTIPACKETANSWER || opcode == OP_MULTIPACKETANSWER_EXT2)
        {
            if let Ok(mp) = parse_multipacket_answer(&_payload, opcode) {
                let local_ident = FileIdentifier {
                    md4_hash: *file_hash,
                    file_size: Some(file_size),
                    aich_hash: None,
                };
                if mp.file_hash != *file_hash
                    || mp
                        .file_identifier
                        .as_ref()
                        .map(|id| !local_ident.compare_relaxed(id))
                        .unwrap_or(false)
                {
                    continue;
                }
                if mp.no_file {
                    anyhow::bail!("peer does not have the file");
                }
                // Harvest the AICH root we actually asked for.
                // `OP_AICHFILEHASHREQ` goes out in our MultiPacket whenever the
                // peer supports AICH but not file identifiers, and
                // `parse_multipacket_answer` decodes the `OP_AICHFILEHASHANS`
                // reply — but both download paths read only file_status /
                // file_name / no_file, so the root was dropped on the floor. For
                // exactly the peers we ask, that left the master unset unless
                // HashSet2, EPX or an explicit link pin supplied one, and
                // block-level AICH recovery is gated on having a master: a
                // part-hash mismatch then re-fetched the whole 9.28 MiB part
                // instead of the ~180 KiB the recovery data covers.
                //
                // Uses the same voting rule as the HashSet2 root, so a single
                // unverified source still cannot pin one.
                //
                // A peer that supports file identifiers is never sent
                // `OP_AICHFILEHASHREQ`: it puts the root in the EXT2 answer's
                // identifier instead, which every modern eMule does, so that
                // is read too. Left there, those peers cast no vote once the
                // hashset was in hand, and the master was rarely pinned.
                let advertised_root = mp
                    .aich_hash
                    .or_else(|| mp.file_identifier.as_ref().and_then(|id| id.aich_hash));
                if let Some(root) = advertised_root {
                    let mut am = shared_aich_master.master.write().await;
                    let mut votes = shared_aich_master.votes.write().await;
                    super::transfer::consider_hashset2_aich_pin(
                        &mut am,
                        shared_aich_master.expected,
                        Some(&mut votes),
                        &source.peer_ip,
                        root,
                    );
                }
                if mp.file_name.is_some() {
                    got_filename = true;
                }
                if let Some(parts_vec) = mp.file_status {
                    if parts_vec.is_empty() {
                        // Fix D: mirror the `OP_FILESTATUS` handling
                        // above — `part_count == 0` inside a
                        // multipacket answer means "complete file"
                        // and we only trust it for single-part files.
                        // See the standalone `OP_FILESTATUS` branch
                        // for the full rationale.
                        if part_count <= 1 {
                            debug!(
                                "Source {} multipacket file status: part_count=0 → peer has complete single-part file",
                                _src_idx
                            );
                            peer_file_status = Some(vec![true; part_count]);
                        } else {
                            // Counted for rarity as the standalone branch
                            // does. Every modern eMule and aMule answers
                            // through here, so without it no complete
                            // source reached `total_sources`.
                            claimed_complete_multipart = true;
                            debug!(
                                "Source {} multipacket file status: part_count=0 for multi-part file ({} parts) — counting for rarity, leaving per-part availability unknown",
                                _src_idx, part_count
                            );
                        }
                    } else {
                        debug!(
                            "Source {} multipacket file status: {}/{} parts available",
                            _src_idx,
                            parts_vec.iter().filter(|&&p| p).count(),
                            parts_vec.len()
                        );
                        let mut padded = parts_vec;
                        // See the standalone OP_FILESTATUS branch above:
                        // pad short bitmaps, truncate long ones.
                        padded.resize(part_count, false);
                        peer_file_status = Some(padded);
                    }
                    got_status = true;
                    break;
                }
                // Single-part-file path: the multipacket answer carries
                // OP_REQFILENAMEANSWER but no OP_FILESTATUS, because we
                // never asked for one (`OP_SETREQFILEID` is omitted from
                // our request when `single_part == true`). `got_status`
                // was already initialised to `single_part`, so once we
                // also have `got_filename` the wait phase is complete —
                // break instead of looping back to read a packet that
                // will never come (peer is now waiting for our
                // `OP_STARTUPLOADREQ` and will close the idle session
                // 30-90 s later, surfacing as the spurious
                // `unexpected end of file` we saw in the wild).
                if got_status && got_filename {
                    break;
                }
            }
        }
    }
    if !got_status && (got_filename || early_upload_accept) {
        debug!(
            "Source {} proceeding without FileStatus (filename-only handshake fallback)",
            _src_idx
        );
        got_status = true;
    }
    if !got_status {
        match last_fswait_pkt {
            Some((proto, opcode, len)) => anyhow::bail!(
                "stage:file_status_wait never received FileStatus (last packet proto=0x{proto:02X} op=0x{opcode:02X} len={len})"
            ),
            None => anyhow::bail!("stage:file_status_wait never received FileStatus"),
        }
    }

    // Track whether this source had pre-populated availability before we
    // learn the wire status — used later to avoid double-counting in ChunkSelector.
    let had_preexisting_availability = !source_available.is_empty();

    // Update source availability with the actual file status from the peer.
    // Without this, server-sourced peers (who have empty available_parts) are
    // assumed to have ALL parts, causing us to request parts they don't have.
    let source_available = if let Some(ref pfs) = peer_file_status {
        pfs.clone()
    } else {
        source_available
    };

    if let Some(ref pfs) = peer_file_status {
        src_available_parts = Some(pfs.iter().filter(|&&p| p).count() as u32);
        src_total_parts = Some(pfs.len() as u32);
    } else if single_part {
        src_available_parts = Some(1);
        src_total_parts = Some(1);
    }
    // else: `got_status` was set without a usable bitmap — either the
    // distrusted `part_count == 0` sentinel on a multi-part file (Fix D
    // above) or the filename-only handshake fallback. Neither confirms
    // the peer actually has every part, so leave availability as
    // unknown (`None`) instead of implying 100% in source-detail UI.
    debug!(
        "Source {} ({}) parts resolved: available={:?} total={:?}",
        _src_idx, addr, src_available_parts, src_total_parts
    );
    // For the part map only, so a source claiming the whole file is taken at
    // its word, as it is for rarity below.
    let reported_parts = match &peer_file_status {
        Some(parts) => Some(parts.clone()),
        None if claimed_complete_multipart || single_part => Some(vec![true; part_count]),
        None => None,
    };
    if let (Some(parts), Some(etx)) = (reported_parts, &event_tx) {
        let _ = etx
            .send(DownloadEvent::SourceParts {
                transfer_id: transfer_id.clone(),
                file_hash: *file_hash,
                ip: src_ip.clone(),
                port: src_port,
                parts,
            })
            .await;
    }

    // Filter pre-assigned parts to only those the peer actually has.
    //
    // Fix B: also drop any part that the transfer-scoped
    // `peers_missing_parts` registry says this peer has already FINed
    // us on. Without that check we would happily re-send
    // `OP_REQUESTPARTS` for the same part that got the peer to drop
    // the session last time, and watch the same `early eof` roll in
    // again 600 ms later — burning a retry-round slot and the
    // handshake cost for nothing.
    let peer_known_missing = |p: usize| -> bool {
        peer_confirmed_missing_part(&peers_missing_parts, &source.peer_ip, source.peer_port, p)
    };
    let mut filtered_parts: Vec<usize> = parts
        .iter()
        .copied()
        .filter(|&p| {
            !peer_known_missing(p)
                && (source_available.is_empty()
                    || source_available.get(p).copied().unwrap_or(false))
        })
        .collect();

    if filtered_parts.is_empty() {
        if let Some(cs) = &chunk_sel {
            let cs = cs.read().await;
            let t = tracker.read().await;
            let completed = t.completed_parts().to_vec();
            let in_prog = t.in_progress_flags();
            let remaining = t.remaining_count();
            let pc = t.part_count;
            let gap_bytes = t.part_gap_bytes_vec();
            drop(t);
            if remaining > 0 {
                // Fix B: mask out any part the peer has already FINed
                // us on so the dynamic selector doesn't hand it the
                // same broken assignment it just lost on.
                let mut avail = if source_available.is_empty() {
                    vec![true; pc]
                } else {
                    source_available.clone()
                };
                for (p, has_part) in avail.iter_mut().enumerate() {
                    if peer_known_missing(p) {
                        *has_part = false;
                    }
                }
                let pp = control.is_preview_priority();
                let prefer_higher = remaining <= 3 && pc > 1;
                let active: Vec<usize> = in_prog
                    .iter()
                    .enumerate()
                    .filter(|(_, &ip)| ip)
                    .map(|(i, _)| i)
                    .collect();
                let mut chosen = cs.select_part(
                    &completed,
                    &in_prog,
                    &avail,
                    &active,
                    &gap_bytes,
                    pp,
                    prefer_higher,
                );
                // Relaxed retry, as `select_part_for_new_source` and the
                // pre-pipeline path do. Without it this reported
                // `no_needed_parts` — "peer has no parts we need" — about a peer
                // that demonstrably holds a part we need, purely because another
                // source had claimed it, and every other source holding only that
                // part was turned away with a status saying it was useless. On a
                // file whose peers all hold the same part that left the download
                // at 0% with a drawer full of "No needed parts".
                if chosen.is_none() {
                    let free = vec![false; pc];
                    chosen = cs.select_part(
                        &completed,
                        &free,
                        &avail,
                        &active,
                        &gap_bytes,
                        pp,
                        prefer_higher,
                    );
                }
                // Not claimed here: the claim is taken where pre-assigned parts
                // take theirs, once the peer has granted a slot. Claimed now, it
                // was held through a queue wait of up to `queue_wait_secs`, and
                // `all_complete_and_settled()` stayed false that long after the
                // other sources had finished the file.
                if let Some(p) = chosen {
                    debug!(
                        "Source {} pre-assigned parts unavailable, dynamically selected part {}",
                        _src_idx, p
                    );
                    filtered_parts.push(p);
                }
            }
        }
        if filtered_parts.is_empty() {
            // Genuinely nothing here: either the file is complete or every part
            // the peer advertised is one we already hold.
            emit_source!("no_needed_parts", None, 0u64);
            anyhow::bail!("peer has no parts we need");
        }
    }

    let parts = filtered_parts;

    // Update the ChunkSelector with the learned availability.
    // Skip if this source already had pre-populated available_parts (counted
    // in the initial update_frequencies call) to avoid double-counting.
    // Sources counted here are decremented when the task exits (see below).
    // Held for the rest of the function so the contribution is undone however
    // this source ends, not only on the clean return at the bottom.
    let _wire_avail_guard: Option<WireAvailabilityGuard> = if !had_preexisting_availability {
        // A peer that answered `part_count == 0` on a multi-part file told us
        // it holds everything. We decline to act on that when choosing which
        // part to ask it for — see the `claimed_complete_multipart` comment —
        // but it is still evidence about how rare each part is in the swarm,
        // and rarity is the one judgement that gets worse the fewer sources it
        // can see. Synthesised rather than assigned to `peer_file_status` so
        // the two decisions stay separate, and handed to the guard so it is
        // undone by the same path as any other contribution.
        let rarity_avail = match &peer_file_status {
            Some(pfs) => Some(pfs.clone()),
            None if claimed_complete_multipart => Some(vec![true; part_count]),
            None => None,
        };
        match (rarity_avail, &chunk_sel) {
            (Some(pfs), Some(cs)) => {
                let seen_complete = {
                    let mut cs = cs.write().await;
                    for (i, &has) in pfs.iter().enumerate() {
                        if i < cs.part_frequency.len() && has {
                            cs.part_frequency[i] = cs.part_frequency[i].saturating_add(1);
                        }
                    }
                    cs.total_sources = cs.total_sources.saturating_add(1);
                    complete_source_count(&cs) > 0
                };
                // Here as well as on the aggregator's minute: a seeder that
                // answers and then refuses us is gone before that comes round.
                if seen_complete {
                    if let Some(ref etx) = event_tx {
                        let _ = etx
                            .send(DownloadEvent::SeenComplete {
                                transfer_id: transfer_id.clone(),
                            })
                            .await;
                    }
                }
                Some(WireAvailabilityGuard {
                    chunk_sel: Some(cs.clone()),
                    avail: Some(pfs),
                    drop_tx: drop_tx.clone(),
                })
            }
            _ => None,
        }
    } else {
        None
    };

    // Request part hashset if not already populated, from one source at a
    // time. Held until it is answered here or in a later loop, the wait for
    // it times out, or this session ends.
    let mut hashset_request: Option<HashsetRequest> = None;
    // Whether this peer still owes an answer to that request. Outlives the
    // claim above, which a timed-out wait gives up while a late answer is
    // still welcome; an answer nobody asked for is not read.
    let mut hashset_answer_due = false;
    {
        let existing = shared_part_hashes.read().await;
        // A file of one part has its file hash as that part's MD4. eMule never
        // asks for a hashset then (it needs one only past one part hash).
        let hashset_from_file_hash = existing.is_empty()
            && part_count == 1
            && super::transfer::verify_hashset(file_hash, &[*file_hash], file_size);
        if hashset_from_file_hash {
            drop(existing);
            install_verified_part_hashes(&shared_part_hashes, &tracker, vec![*file_hash]).await;
        } else if existing.is_empty() {
            drop(existing);
            hashset_request = HashsetRequest::try_begin(*file_hash);
            if hashset_request.is_none() {
                debug!(
                    "Source {} not asking for the hashset: another source already is",
                    _src_idx
                );
            }
        }
        if hashset_request.is_some() {
            if peer_supports_file_ident {
                let hashset_req2 = build_hashset_request2(file_hash, file_size, None, true, false);
                write_packet_async_ms(
                    &mut *writer,
                    OP_EMULEPROT,
                    OP_HASHSETREQUEST2,
                    &hashset_req2,
                )
                .await?;
                file_req_overhead.record_upload((6 + hashset_req2.len()) as u64);
            } else {
                let hashset_req = build_hashset_request(file_hash);
                write_packet_async_ms(&mut *writer, OP_EDONKEYHEADER, OP_HASHSETREQ, &hashset_req)
                    .await?;
                file_req_overhead.record_upload((6 + hashset_req.len()) as u64);
            }
            hashset_answer_due = true;
            // Read up to 5 packets waiting for the hashset answer.
            // The peer may interleave SecIdent or other control packets.
            for _hs_attempt in 0..5u32 {
                match read_packet_timeout_ms(&mut *reader)
                    .await
                    .context("stage:hashset_wait")
                {
                    Ok((proto, opcode, payload))
                        if (proto == OP_EDONKEYHEADER && opcode == OP_HASHSETANSWER)
                            || (proto == OP_EMULEPROT && opcode == OP_HASHSETANSWER2) =>
                    {
                        take_hashset_answer(
                            proto,
                            opcode,
                            &payload,
                            file_hash,
                            file_size,
                            &shared_part_hashes,
                            &tracker,
                            &shared_aich_master,
                            &source.peer_ip,
                            &file_req_overhead,
                            _src_idx,
                        )
                        .await;
                        hashset_answer_due = false;
                        drop(hashset_request.take());
                        break;
                    }
                    Ok((proto, opcode, payload))
                        if proto == OP_EDONKEYHEADER && opcode == OP_ACCEPTUPLOADREQ =>
                    {
                        file_req_overhead.record_download((6 + payload.len()) as u64);
                        early_upload_accept = true;
                        debug!("Source {} received AcceptUploadReq while waiting for hashset — stopping hashset wait", _src_idx);
                        break;
                    }
                    Ok((proto, opcode, payload)) if is_source_answer(proto, opcode, &payload) => {
                        sx_overhead.record_download((6 + payload.len()) as u64);
                        take_source_answer(
                            opcode,
                            &payload,
                            peer_source_exchange_ver,
                            file_hash,
                            &transfer_id,
                            source_mgr.as_ref(),
                            event_tx.as_ref(),
                            &is_sx_rejected,
                            _src_idx,
                        )
                        .await;
                    }
                    Ok((proto, opcode, payload))
                        if super::key_link::key_link_frame(proto, opcode, &payload).is_some() =>
                    {
                        if let Some((sub_type, body)) =
                            super::key_link::key_link_frame(proto, opcode, &payload)
                        {
                            on_key_link_frame!(sub_type, body);
                        }
                    }
                    Ok((proto, opcode, _)) => {
                        debug!("Source {} waiting for hashset, got proto=0x{proto:02X} op=0x{opcode:02X} — skipping", _src_idx);
                    }
                    Err(e) if is_packet_stream_desynced(&e) => return Err(e),
                    // Only silence says the peer does not support it. A closed
                    // or reset connection is the peer leaving: carrying on, the
                    // next write went into the half-closed socket, the source
                    // showed as queued, and its exit counted as a warm queue
                    // detach that cooled it instead of a failure.
                    Err(e)
                        if !e.root_cause().downcast_ref::<std::io::Error>().is_some_and(
                            |io| io.kind() == std::io::ErrorKind::TimedOut,
                        ) =>
                    {
                        return Err(e);
                    }
                    Err(_) => {
                        debug!(
                            "No hashset answer from source {} (peer may not support it)",
                            _src_idx
                        );
                        drop(hashset_request.take());
                        break;
                    }
                }
            }
        }
    }

    // Request source exchange, throttled to eMule's SOURCECLIENTREASKS (40 min per source)
    let sx_allowed = if let Some(sm) = &source_mgr {
        let sm = sm.read().await;
        if let Ok(v4) = source.peer_ip.parse::<Ipv4Addr>() {
            sm.can_request_sources_for(file_hash, v4, source.peer_port)
        } else {
            true
        }
    } else {
        true
    };
    // eMule asks only peers that support SX2 or SX1 v2+
    // (DownloadClient.cpp:228-229).
    if sx_allowed && (peer_supports_source_ex2 || peer_source_exchange_ver > 1) {
        let sx_write_ok = if peer_supports_source_ex2 {
            let mut sx2_req = Vec::with_capacity(19);
            sx2_req.push(SOURCEEXCHANGE2_VERSION);
            sx2_req.extend_from_slice(&0u16.to_le_bytes());
            sx2_req.extend_from_slice(file_hash);
            let ok =
                write_packet_async_ms(&mut *writer, OP_EMULEPROT, OP_REQUESTSOURCES2, &sx2_req)
                    .await
                    .is_ok();
            if ok {
                sx_overhead.record_upload((6 + sx2_req.len()) as u64);
            }
            ok
        } else {
            let sx_req = build_file_request(file_hash);
            let ok = write_packet_async_ms(&mut *writer, OP_EMULEPROT, OP_REQUESTSOURCES, &sx_req)
                .await
                .is_ok();
            if ok {
                sx_overhead.record_upload((6 + sx_req.len()) as u64);
            }
            ok
        };
        // Only start the 40-minute SOURCECLIENTREASKS cooldown when the
        // packet actually left the socket (mirrors transfer.rs).
        if sx_write_ok {
            if let Some(sm) = &source_mgr {
                let mut sm = sm.write().await;
                if let Ok(v4) = source.peer_ip.parse::<Ipv4Addr>() {
                    sm.mark_sx_sent(file_hash, v4, source.peer_port);
                }
            }
        }
    }

    // AICH recovery an earlier source could not give, asked of this one
    // before it queues us (eMule `CPartFile::RequestAICHRecovery`): one part
    // per connection, held by the peer, whose MD4 failed here.
    if let (true, Some(pending), Some(output), std::net::IpAddr::V4(peer_v4)) = (
        peer_supports_aich,
        aich_pending.as_ref(),
        shared_output.as_ref(),
        addr.ip(),
    ) {
        let master = *shared_aich_master.master.read().await;
        let pending = pending.read().map(|map| (*map).clone()).unwrap_or_default();
        let part = match master {
            Some(_) if !pending.is_empty() => {
                let t = tracker.read().await;
                aich_retry_parts(
                    &pending,
                    file_hash,
                    peer_v4,
                    |p| {
                        claimed_complete_multipart
                            || peer_file_status
                                .as_ref()
                                .is_some_and(|status| status.get(p).copied().unwrap_or(false))
                    },
                    |p| t.is_part_verified(p),
                )
                .first()
                .copied()
            }
            _ => None,
        };
        if let (Some(part), Some(master)) = (part, master) {
            let mut aich_req = Vec::with_capacity(38);
            aich_req.extend_from_slice(file_hash);
            aich_req.extend_from_slice(&(part as u16).to_le_bytes());
            aich_req.extend_from_slice(&master);
            write_packet_async_ms(&mut *writer, OP_EMULEPROT, OP_AICHREQUEST, &aich_req).await?;
            debug!("Source {_src_idx} ({addr}): asking for AICH recovery of part {part}");
            let answer = wait_for_aich_recovery_answer_ms(
                &mut *reader,
                file_hash,
                part,
                master,
                &mut read_ahead,
            )
            .await;
            let (failed, desynced) = match answer {
                AichAnswerOutcome::Recovered(data) => {
                    match apply_aich_recovery_to_disk(&tracker, output, part, master, data, file_size)
                        .await
                    {
                        Ok(AichRecoveryApplied::Applied {
                            bad_blocks,
                            recovered,
                        }) => {
                            info!(
                                "AICH recovery of part {part} from source {_src_idx}: {recovered} bytes kept, {bad_blocks} bad 180KiB block(s) to re-fetch"
                            );
                            let _ = progress_tx.try_send((_src_idx, recovered as i64));
                            (false, false)
                        }
                        Ok(AichRecoveryApplied::BadData) => (true, false),
                        Ok(AichRecoveryApplied::Superseded) => (false, false),
                        Err(e) => {
                            warn!("{e:#}");
                            (false, false)
                        }
                    }
                }
                AichAnswerOutcome::NotAvailable => (true, false),
                AichAnswerOutcome::StreamDesynced => (true, true),
            };
            if let (true, Some(etx)) = (failed, event_tx.as_ref()) {
                let _ = etx
                    .send(DownloadEvent::AichRecoveryFailed {
                        file_hash: *file_hash,
                        part_index: part as u32,
                        failed_ip: peer_v4,
                    })
                    .await;
            }
            if desynced {
                return Err(anyhow::Error::from(packet_stream_desynced_error())
                    .context("stage:aich_wait no AICH recovery answer"));
            }
        }
    }

    // The place this download takes at the peer, which keeps our other
    // downloads from asking it for their files meanwhile (see the A4AF check
    // above). Queued until a slot is granted.
    let a4af_claim = match (hello_caps.is_ember, addr.ip()) {
        (false, std::net::IpAddr::V4(v4)) => Some(peer_sessions::claim_file(
            Some(peer_user_hash),
            v4,
            &ask_ports,
            *file_hash,
        )),
        _ => None,
    };
    let set_queued_at_peer = |queued: bool| {
        if let Some(claim) = &a4af_claim {
            claim.set_queued(queued);
        }
    };
    let note_file_asked = || {
        if let std::net::IpAddr::V4(v4) = addr.ip() {
            peer_sessions::note_file_asked(Some(peer_user_hash), v4, &ask_ports, *file_hash);
        }
    };

    struct CountGuard {
        counter: Arc<AtomicU32>,
        armed: bool,
    }
    impl Drop for CountGuard {
        fn drop(&mut self) {
            if self.armed {
                self.counter.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    let mut queued_guard = CountGuard {
        counter: queued_count.clone(),
        armed: false,
    };
    let mut _active_guard = CountGuard {
        counter: active_count.clone(),
        armed: false,
    };

    if early_upload_accept {
        note_file_asked();
        set_queued_at_peer(false);
        active_count.fetch_add(1, Ordering::Relaxed);
        _active_guard.armed = true;
        // Slot granted but no block has arrived yet — show "stalled", not
        // "transferring", so the UI never claims data is flowing when it isn't.
        // Flips to "transferring" the instant the first byte lands (see the
        // `got_any_data` gate in the receive loop).
        emit_source!("stalled", None, 0u64);
    } else {
        // `ask_ports` is every port the peer is known by, so the record
        // matches however we reach it next time: dialed, its Hello, or its
        // source row.
        let ask_wait = match addr.ip() {
            std::net::IpAddr::V4(v4) => peer_sessions::upload_request_wait(
                Some(peer_user_hash),
                v4,
                &ask_ports,
                file_hash,
            ),
            _ => None,
        };
        if let Some(wait) = ask_wait {
            // We are already on its queue from that ask; another would only
            // count toward eMule's `BADCLIENTBAN`. Wait for the grant instead.
            debug!(
                "Source {} ({}) not re-sending StartUploadReq ({}s left of MIN_REQUESTTIME)",
                _src_idx,
                addr,
                wait.as_secs(),
            );
            if request_moves_place {
                note_file_asked();
            }
        } else {
            let upload_req = build_file_request(file_hash);
            write_packet_async_ms(
                &mut *writer,
                OP_EDONKEYHEADER,
                OP_STARTUPLOADREQ,
                &upload_req,
            )
            .await?;
            file_req_overhead.record_upload((6 + upload_req.len()) as u64);
            if let std::net::IpAddr::V4(v4) = addr.ip() {
                peer_sessions::note_upload_request(
                    Some(peer_user_hash),
                    v4,
                    &ask_ports,
                    *file_hash,
                );
            }
        }

        queued_count.fetch_add(1, Ordering::Relaxed);
        queued_guard.armed = true;
        peer_conn.held.set_awaiting_grant(true);

        // Wait for the uploader to grant a slot. Don't re-request; eMule
        // uploaders push OP_ACCEPTUPLOADREQ when a slot opens.
        let queue_start = std::time::Instant::now();
        emit_source!("queued", None, 0u64);
        // Path B (eMule queued-source model): we don't need to hold the TCP
        // connection open just to keep a remote queue slot — eMule keeps the
        // slot alive via UDP reask and lets the uploader reconnect (sending
        // OP_ACCEPTUPLOADREQ) when our turn comes. So under connection
        // pressure (this download's held-connection budget is exhausted) we
        // DETACH a deep-queued OUTBOUND source: close the socket and free the
        // permit for a source we haven't reached yet, leaving this one as
        // OnQueue. The `stage:queue_detached` classification (used here and
        // for a peer-initiated drop) cools the source for FILEREASKTIME, keeps
        // it in `per_file_sources`, and the persistent reask loop maintains
        // the slot (UDP) + re-dials it later; the inbound path lets the
        // uploader push-grant earlier. We keep holding NEAR-FRONT positions
        // (rank <= threshold) so an imminent slot is granted instantly, and we
        // only detach genuine outbound HighID sources (`_global_conn_permit`
        // is `Some`) — never adopted LowID callbacks, which we can't re-dial.
        const QUEUE_DETACH_GRACE_SECS: u64 = 20;
        const QUEUE_DETACH_RANK_THRESHOLD: u32 = 30;
        let mut last_rank: Option<u32> = None;
        loop {
            check_control(&control).await?;
            if tracker.read().await.all_complete() {
                debug!(
                    "Source {} ({}) leaving the queue at rank {:?}: the file completed while it waited",
                    _src_idx, addr, last_rank
                );
                peer_conn.held.set_awaiting_grant(false);
                set_queued_at_peer(false);
                write_packet_async_ms(&mut *writer, OP_EDONKEYHEADER, OP_END_OF_DOWNLOAD, file_hash)
                    .await
                    .ok();
                emit_source!("no_needed_parts", None, 0u64);
                return Ok(SessionEnd::Finished);
            }
            let elapsed = queue_start.elapsed().as_secs();
            if elapsed > queue_wait_secs {
                // Not a failure. eMule holds a queued source at DS_ONQUEUE
                // indefinitely: it drops the TCP session, keeps the slot alive
                // with UDP `OP_REASKFILEPING`, and waits for the uploader to
                // push `OP_ACCEPTUPLOADREQ` when our turn comes. Emitting
                // `failed` here painted a red row for a peer that had simply
                // not reached us yet and applied a reputation penalty that
                // eventually evicted the very sources eMule would still be
                // queued on. Exit the same way as the pressure-detach below:
                // keep the last `queued` row and its rank, cool the peer for
                // FILEREASKTIME, and let the reask / push-grant path re-dial.
                debug!(
                    "Source {} ({}) queue wait exceeded {}s at rank {:?} — keeping slot warm via reask",
                    _src_idx, addr, queue_wait_secs, last_rank
                );
                note_queue_detach();
                anyhow::bail!(
                    "stage:queue_detached queue wait exceeded {queue_wait_secs}s (rank {last_rank:?})"
                );
            }
            if _global_conn_permit.is_some()
                && elapsed >= QUEUE_DETACH_GRACE_SECS
                && (active_count.load(Ordering::Relaxed) + queued_count.load(Ordering::Relaxed))
                    >= per_download_conn_cap() as u32
                && last_rank.is_some_and(|r| r > QUEUE_DETACH_RANK_THRESHOLD)
            {
                debug!(
                    "Source {} ({}) detaching under connection pressure at queue rank {:?} — keeping slot warm via reask",
                    _src_idx, addr, last_rank
                );
                note_queue_detach();
                anyhow::bail!(
                    "stage:queue_detached detached under connection pressure (rank {last_rank:?})"
                );
            }
            // Packets the AICH wait above parked come first. Then poll on a
            // short tick so the pressure/detach check and the overall
            // queue-wait timeout are both evaluated while we wait. A tick
            // expiry with no packet is NORMAL while queued (it is NOT the
            // timeout — that is the `elapsed > queue_wait_secs` check above).
            let (proto, opcode, payload) = if let Some(pkt) = read_ahead.pop_front() {
                pkt
            } else {
                let poll_secs = queue_wait_secs.saturating_sub(elapsed).clamp(1, 5);
                match read_packet_within_ms(
                    &mut *reader,
                    std::time::Duration::from_secs(poll_secs),
                    std::time::Duration::from_secs(HANDSHAKE_READ_TIMEOUT_SECS),
                )
                .await
                {
                    Ok(Some(p)) => p,
                    Ok(None) => continue,
                    Err(e) => {
                        anyhow::bail!("stage:queue_detached connection lost while queued: {e}");
                    }
                }
            };
            if proto == OP_EDONKEYHEADER && opcode == OP_ACCEPTUPLOADREQ {
                file_req_overhead.record_download((6 + payload.len()) as u64);
                queued_guard.armed = false;
                queued_count.fetch_sub(1, Ordering::Relaxed);
                active_count.fetch_add(1, Ordering::Relaxed);
                _active_guard.armed = true;
                peer_conn.held.set_awaiting_grant(false);
                set_queued_at_peer(false);
                info!(
                    "Source {} ({}) accepted upload request — entering transfer (obfuscated={})",
                    _src_idx, addr, connection_is_obfuscated
                );
                // Don't claim "transferring" yet: the peer granted a slot but
                // hasn't sent a byte. Some uploaders (overloaded / anti-leech)
                // accept then send nothing and FIN. Show "stalled" until the
                // first block actually arrives (`got_any_data` gate below).
                emit_source!("stalled", None, 0u64);
                break;
            }
            if proto == OP_EMULEPROT && opcode == OP_QUEUEFULL && payload.is_empty() {
                file_req_overhead.record_download(6u64);
                emit_source!("queue_full", None, 0u64);
                // Not queued after all, so no grant will come on this socket.
                peer_conn.held.set_awaiting_grant(false);
                set_queued_at_peer(false);
                anyhow::bail!("peer queue is full");
            }
            if proto == OP_EDONKEYHEADER && opcode == OP_OUTOFPARTREQS {
                // A queue state, not a parts state. eMule answers this opcode with
                // `SetDownloadState(DS_ONQUEUE, "The remote client decided to
                // stop/complete the transfer")` (`ListenSocket.cpp:588`): the peer
                // has rotated us off its slot, and we are back in its queue.
                // Reporting `no_needed_parts` here told the user the peer held
                // nothing they needed, which is a different thing entirely and one
                // that reads as permanent.
                emit_source!("queued", last_rank, 0u64);
                anyhow::bail!("peer has no free upload slots (OutOfPartReqs)");
            }
            // Our turn came for a file the peer no longer has, as when its
            // download of it was cancelled while we waited.
            if proto == OP_EDONKEYHEADER && opcode == OP_FILEREQANSNOFIL && payload.get(..16) == Some(&file_hash[..]) {
                peer_conn.held.set_awaiting_grant(false);
                set_queued_at_peer(false);
                anyhow::bail!("peer does not have the file any more (FileNotFound while queued)");
            }
            if is_hashset_answer(proto, opcode) {
                if std::mem::take(&mut hashset_answer_due) {
                    take_hashset_answer(
                        proto,
                        opcode,
                        &payload,
                        file_hash,
                        file_size,
                        &shared_part_hashes,
                        &tracker,
                        &shared_aich_master,
                        &source.peer_ip,
                        &file_req_overhead,
                        _src_idx,
                    )
                    .await;
                    drop(hashset_request.take());
                } else {
                    file_req_overhead.record_download((6 + payload.len()) as u64);
                    debug!("Ignoring a hashset source {_src_idx} was not asked for");
                }
                continue;
            }
            if is_source_answer(proto, opcode, &payload) {
                // A standalone OP_REQUESTSOURCES2 is usually answered while we
                // wait in the peer's queue.
                sx_overhead.record_download((6 + payload.len()) as u64);
                take_source_answer(
                    opcode,
                    &payload,
                    peer_source_exchange_ver,
                    file_hash,
                    &transfer_id,
                    source_mgr.as_ref(),
                    event_tx.as_ref(),
                    &is_sx_rejected,
                    _src_idx,
                )
                .await;
            } else if proto == OP_EMULEPROT && opcode == OP_QUEUERANKING && payload.len() >= 2 {
                file_req_overhead.record_download((6 + payload.len()) as u64);
                let rank = u16::from_le_bytes([payload[0], payload[1]]);
                last_rank = Some(rank as u32);
                emit_source!("queued", Some(rank as u32), 0u64);
            } else if proto == OP_EDONKEYHEADER && opcode == OP_QUEUERANK && payload.len() >= 4 {
                file_req_overhead.record_download((6 + payload.len()) as u64);
                let rank = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                last_rank = Some(rank);
                emit_source!("queued", Some(rank), 0u64);
            } else if proto == OP_EMULEPROT && opcode == OP_FILEDESC && payload.len() >= 5 {
                let rating = payload[0];
                let clen = (u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]])
                    as usize)
                    .min(MAX_PEER_COMMENT_LEN);
                if clen
                    .checked_add(5)
                    .is_some_and(|need| payload.len() >= need)
                {
                    let comment = String::from_utf8_lossy(&payload[5..5 + clen]).to_string();
                    if let Some(cm) = &comment_mgr {
                        let mut cm = cm.write().await;
                        cm.add_peer_comment(
                            &hex::encode(file_hash),
                            addr.to_string(),
                            rating,
                            comment.clone(),
                            0,
                        );
                    }
                    debug!("Peer comment from source {} while queued: rating={rating}, comment='{comment}'", _src_idx);
                }
            } else if let Some((sub_type, body)) =
                super::key_link::key_link_frame(proto, opcode, &payload)
            {
                on_key_link_frame!(sub_type, body);
            } else {
                info!("Source {} ({}) queue wait: unhandled packet proto=0x{:02X} op=0x{:02X} ({} bytes)",
                    _src_idx, addr, proto, opcode, payload.len());
            }
        }
    }

    let output = if let Some(shared) = shared_output {
        shared
    } else {
        let allowed = part_path
            .parent()
            .and_then(|temp| temp.parent())
            .map(|root| vec![root.to_string_lossy().into_owned()])
            .unwrap_or_default();
        super::write_coordinator::PartFileWriter::open(
            part_path.to_path_buf(),
            allowed,
            Some(control.discarding_flag()),
        )
        .await
        .map_err(|e| anyhow::anyhow!("open part file: {e}"))?
    };

    let mut peer_out_of_parts = false;
    let mut measured_speed: u64 = 0;
    let mut speed_start = std::time::Instant::now();
    let mut speed_bytes: u64 = 0;
    // Has this peer ever sent us a byte on this connection? Status display only.
    // The per-part `got_any_data` below resets at every part boundary, and
    // driving the source row off that made it flash Stalled for two seconds at
    // the start of each new part even though the peer had been sending all
    // along. Deliberately separate from the per-part flag rather than replacing
    // it: the part-local answer is what the read-timeout and re-assert policy
    // must key off, because "this peer has sent nothing *for the part we just
    // asked for*" is the condition those branches were written to recover from.
    let mut conn_got_any_data = false;

    // Build dynamic part queue: start with pre-assigned parts, add more dynamically
    let mut part_queue: Vec<usize> = parts.to_vec();
    let mut queue_idx = 0;
    // Parts this session took back after they reopened (see the per-part
    // loop's exit), each at most once, so a part another source is still
    // filling cannot turn the session into a loop.
    let mut requeued_reopened: HashSet<usize> = HashSet::new();
    // Parts whose whole-part MD4 failed on this source's data. Never asked of
    // it again this session.
    let mut mismatched_here: HashSet<usize> = HashSet::new();
    // Count of consecutive `is_part_complete → continue` skips that
    // extended the queue from the chunk selector. Bounded so a peer
    // whose parts all happen to race to completion with other sources
    // can't get us stuck looping between "skip complete" and "extend"
    // — after this many skip-then-extend cycles without actually
    // transferring anything, we conclude the source has nothing useful
    // to do and exit the per-part loop cleanly. 8 is comfortably more
    // than any realistic race but well under anything that would burn
    // noticeable CPU.
    const MAX_CONSECUTIVE_STALE_SKIPS: usize = 8;
    let mut consecutive_stale_skips: usize = 0;
    let mut last_periodic_save = std::time::Instant::now();
    const PERIODIC_SAVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

    #[derive(Clone, Copy)]
    enum PartHashOutcome {
        Verified,
        Mismatch,
        AichNarrowed,
        Unverified,
        /// The part changed or was verified by another source while this one
        /// hashed it, so this source's verdict describes bytes that are gone.
        Superseded,
    }

    // Cross-part request pipelining.
    //
    // When the LAST OP_REQUESTPARTS batch of part N has been sent,
    // we eagerly pre-pick part N+1 and ship its FIRST batch on the
    // same TCP session. The peer's send queue then never drains
    // while we verify part N — which removes the round-trip stall
    // that otherwise shows up as a "speed → 0" gap and a wasted
    // Hello/SecIdent reconnect handshake.
    //
    // Wire-protocol compatibility: OP_REQUESTPARTS payloads are just
    // byte ranges of the file (the peer has no notion of "parts").
    // Block placement on receipt is purely offset-driven
    // (`output.write(start, …)` and `tracker.fill_range(start, end)`),
    // so cross-part interleave is harmless. The peer also doesn't
    // distinguish between requests for different parts — it just
    // services them in order.
    let mut pipelined_next: Option<PipelinedNext> = None;
    let mut pending_compressed = CompressedPartAccumulator::default();
    let mut recent_requests = RecentRequests::default();
    // Taken once, outside the receive loop: the wire-byte counter is incremented
    // on every packet and must not cost a tracker lock each time.
    let wire_bytes_counter = tracker.read().await.transferred_counter();
    // Set when we abandon a read that may have consumed part of a packet,
    // which leaves the stream unparseable for the rest of the connection.
    // The part in hand is still verified (that only touches disk), but the
    // AICH repair has to be skipped because it writes a request and reads
    // the answer, and no further part may be requested on this connection.
    let mut stream_maybe_desynced = false;
    // The in-session re-queue after `OP_OUTOFPARTREQS` ran out with us still
    // on the peer's queue.
    let mut ended_on_queue = false;

    // Outer "session" loop wraps the per-part loop so we can re-enter
    // it after the peer rotates us out via `OP_OUTOFPARTREQS` (their
    // SESSIONMAXTRANS = ~9.30 MiB cap). On a successful in-session
    // re-queue we recompute `part_queue` from the current tracker
    // state and `continue 'session_loop` — saving the
    // Hello/SecIdent/obfuscation reconnect cost on every part-rotation
    // cycle from the same peer.
    'session_loop: loop {
        while queue_idx < part_queue.len() {
            check_control(&control).await?;
            if stream_maybe_desynced {
                if tracker.read().await.all_complete() {
                    break;
                }
                let _ = write_packet_async_ms(
                    &mut *writer,
                    OP_EDONKEYHEADER,
                    OP_CANCELTRANSFER,
                    &[],
                )
                .await;
                return Err(anyhow::Error::from(packet_stream_desynced_error()).context(
                    "stage:data_wait connection unusable after an abandoned read; reconnecting for the reopened parts",
                ));
            }
            let part_idx = part_queue[queue_idx];
            queue_idx += 1;
            if peer_out_of_parts {
                break;
            }

            // Race-check: another source may have completed this part
            // while we were on the previous one. Cheap read-lock check.
            //
            // Note that this branch is also hit when an *injected* source
            // (late-arriving from KAD/server source discovery) connects
            // after the only part originally assigned to it has already
            // been completed by an earlier-dialing peer. Without the
            // dynamic-extend below, the source would exit the per-part
            // loop immediately with `src_transferred=0`, wasting the
            // whole TCP + Hello + EmuleInfo + SecIdent + obfuscation
            // handshake round-trip. The extend pulls a fresh in-progress
            // part from the chunk selector so the source gets real work
            // to do on the session we already paid to open.
            {
                let t = tracker.read().await;
                if t.is_part_complete(part_idx) {
                    // Drop any stale pipelined state for this part (we'd
                    // pipelined it but no longer need to) and move on.
                    if pipelined_next.as_ref().map(|p| p.part_idx) == Some(part_idx) {
                        pipelined_next = None;
                    }
                    drop(t);
                    // The part may be claimed already — by the pipeline, a
                    // previous stale-skip extend, or a reopened requeue — and
                    // nothing further down releases a part this loop skips.
                    {
                        let mut t = tracker.write().await;
                        ip_guard.release_locked(part_idx, &mut t);
                    }

                    // Dynamic-extend attempt. Mirrors the end-of-iteration
                    // block further down, but fires when the current part
                    // was already complete before we could start work on
                    // it — without it, sources with a stale initial queue
                    // (typical for KAD-injected late arrivals) never reach
                    // the end-of-iteration extend point. Capped by
                    // `MAX_CONSECUTIVE_STALE_SKIPS` to prevent a live-lock
                    // if `select_part` keeps handing us parts that race
                    // to completion before we can claim them.
                    if queue_idx >= part_queue.len()
                        && consecutive_stale_skips < MAX_CONSECUTIVE_STALE_SKIPS
                    {
                        if let Some(next) = next_session_part(
                            &chunk_sel,
                            &tracker,
                            &source_available,
                            &control,
                            &part_queue,
                            &mismatched_here,
                        )
                        .await
                        {
                            part_queue.push(next);
                            ip_guard.claim(next).await;
                            consecutive_stale_skips += 1;
                            info!(
                                "DIAG: source {} ({}) stale-queue extend: part {} was already complete, pulled fresh part {} (skip-cycle {}/{})",
                                _src_idx, addr, part_idx, next,
                                consecutive_stale_skips, MAX_CONSECUTIVE_STALE_SKIPS,
                            );
                        }
                    }
                    continue;
                }
            }

            // About to do real work on this part — any prior stale-skip
            // streak is over; reset the counter so a later skip streak on
            // this source gets its own fresh budget.
            consecutive_stale_skips = 0;

            let mut aich_recovery_data: Option<([u8; 20], Vec<u8>)> = None;

            // eMule's `blockCount` for this source's current speed, decided
            // before the blocks are cut so the packet shape can honour it.
            let (remaining, gap_rem) = {
                let t = tracker.read().await;
                (t.remaining_count(), t.remaining_gap_bytes())
            };
            let max_outstanding_blocks =
                outstanding_blocks_for_speed_ms(measured_speed, remaining, gap_rem);
            // A request packet carries at most 3 blocks (the wire format has
            // exactly 3 offset slots), but it must not carry more than the whole
            // budget either — that is the trickle case eMule's comment is about.
            let blocks_per_packet = max_outstanding_blocks.min(MAX_BLOCKS_PER_REQUEST);
            let max_outstanding = max_outstanding_blocks.div_ceil(blocks_per_packet);

            // Either resume from a pre-pipelined state (the previous
            // iteration's send-ahead already shipped the first batch
            // for this part) or compute fresh.
            let pipelined_for_this = pipelined_next.take().filter(|p| p.part_idx == part_idx);
            let resumed = pipelined_for_this.is_some();
            let (all_blocks, mut batches, mut sent_idx, needs_i64, mut outstanding_ranges) =
                if let Some(p) = pipelined_for_this {
                    (
                        p.all_blocks,
                        p.batches,
                        p.sent_idx,
                        p.needs_i64,
                        p.outstanding_ranges,
                    )
                } else {
                    let (all_blocks, _ps, _pe) =
                        compute_part_blocks_ms(&tracker, part_idx, _src_idx).await;
                    let batches: Vec<Vec<(u64, u64)>> = all_blocks
                        .chunks(blocks_per_packet)
                        .map(|c| c.to_vec())
                        .collect();
                    let needs_large_offsets =
                        all_blocks.iter().any(|&(_, end)| end > u32::MAX as u64);
                    (all_blocks, batches, 0, needs_large_offsets, Vec::new())
                };

            // Checked for both paths, not just the freshly computed one.
            //
            // Gating `needs_i64` on the peer's capability alone sent the
            // 32-bit request anyway, and `build_request_parts` clamps with
            // `min(u32::MAX)` behind a `debug_assert` that does nothing in
            // release — so both ends of a past-4 GiB range collapsed to
            // 0xFFFFFFFF and the peer was asked for zero bytes. It sends
            // nothing, we burn the whole initial-data budget plus the
            // re-assert rounds holding a file slot and a global connection
            // permit, and the source stays in the pool to be re-dialled after
            // its cooldown. Refuse it up front: it genuinely cannot serve
            // this range.
            //
            // The resumed path is covered here because it arrives carrying a
            // `needs_i64` computed elsewhere, and trusting that flag is what
            // let the cross-part pipeline hand this worker a target the peer
            // cannot address.
            if all_blocks.iter().any(|&(_, end)| end > u32::MAX as u64)
                && !peer_supports_large_files
            {
                anyhow::bail!(
                    "source does not support large files but part {part_idx} lies past 4 GiB"
                );
            }

            // Claim the part (idempotent per source — the pipelined state
            // already claimed it, and another source may hold its own claim
            // for MAX_SOURCES_PER_PART-style piling on).
            ip_guard.claim(part_idx).await;

            if all_blocks.is_empty() {
                debug!(
                    "Source {} part {} has no gaps — skipping",
                    _src_idx, part_idx
                );
            } else if resumed {
                info!(
                "Source {} ({}) resuming pipelined part {}: {} batches sent ahead, {} more queued",
                _src_idx, addr, part_idx, sent_idx, batches.len() - sent_idx,
            );
            } else {
                info!(
                    "Source {} ({}) requesting part {}: {} blocks, {} batches, {} bytes (i64={})",
                    _src_idx,
                    addr,
                    part_idx,
                    all_blocks.len(),
                    batches.len(),
                    all_blocks.iter().map(|(s, e)| e - s).sum::<u64>(),
                    needs_i64
                );
            }

            // Send initial batches up to max_outstanding. When `resumed=true`
            // some batches have already been sent via the previous
            // iteration's pipeline; `sent_idx` reflects that, so we pick up
            // exactly where the pipeline left off without re-sending or
            // missing any batch.
            //
            // Match eMule behaviour: only use OP_REQUESTPARTS_I64 when an
            // offset actually exceeds 32-bit range.  Many peers on the
            // network (eMule mods) do not implement the I64 handler and
            // silently drop the request, causing "accepted but no data"
            // timeouts.
            // Bounded on blocks actually in flight, not on how far the index
            // has walked — the same bound both refill loops below use. Keyed
            // on `sent_idx`, a batch dropped here as already-filled still
            // consumed a pipeline slot, so a part whose first `max_outstanding`
            // batches had all been landed by another worker left this loop
            // having sent nothing at all. Nothing recovers from that: the stall
            // tick only refills when a request has expired, and there are none.
            while sent_idx < batches.len() && outstanding_ranges.len() < max_outstanding_blocks {
                let batch = next_request_batch(&tracker, &mut batches, sent_idx, _src_idx).await;
                if batch.is_empty() {
                    sent_idx += 1;
                    continue;
                }
                let first_send = sent_idx == 0 && !resumed;
                let (req_payload, req_proto, req_op) = if needs_i64 {
                    (
                        build_request_parts_i64(file_hash, &batch),
                        OP_EMULEPROT,
                        OP_REQUESTPARTS_I64,
                    )
                } else {
                    (
                        build_request_parts(file_hash, &batch),
                        OP_EDONKEYHEADER,
                        OP_REQUESTPARTS,
                    )
                };
                if first_send {
                    info!("Source {} ({}) sending OP_REQUESTPARTS: proto=0x{:02X} op=0x{:02X} len={} payload_hex={}",
                    _src_idx, addr, req_proto, req_op, req_payload.len(), hex::encode(&req_payload));
                }
                write_packet_async_ms(&mut *writer, req_proto, req_op, &req_payload).await?;
                push_outstanding_batch(&mut outstanding_ranges, &batch);
                recent_requests.record(&batch);
                sent_idx += 1;
            }
            // Republished at each send or expiry rather than on every receipt:
            // other workers read it before each request they send
            // (`next_request_batch`), and a snapshot that still lists a block
            // just received only defers that block for them, while this keeps
            // the tracker write lock off the receive path.
            ip_guard
                .publish_in_flight(&outstanding_ranges, pipelined_next.as_ref())
                .await;

            let mut blocks_received_in_current_req: usize = 0;
            let mut completed_reqs: usize = 0;
            // Sticky "no next part to pipeline" flag for the current part.
            //
            // The cross-part pipeline trigger below fires every time a
            // request-batch's worth of blocks arrives AND `sent_idx` has
            // reached `batches.len()` (all batches for this part are in
            // flight) AND nothing is pipelined yet. On the *last* queued
            // part (or whenever `pre_pipeline_next_part_ms` returns None
            // because every other part is in-progress on another source
            // / already complete), the trigger has no work to do — but it
            // re-fires every ~50-200 ms for the entire tail of the part
            // (10+ s near end-of-download), spamming `info!` and
            // re-acquiring the tracker / chunk-selector / control locks
            // for nothing. See terminals/31.txt: ~600 lines/s of
            // "no eligible next part found" diag during the final part.
            //
            // Once we determine "no next part is available right now",
            // there's no event inside this per-part loop that would make
            // a new part appear (peers don't push new queue entries; the
            // queue is owned by the outer caller). Setting this flag the
            // first time the search comes back empty turns the trigger
            // into a no-op for the remainder of this part. The flag is
            // declared in the same scope as `completed_reqs` so it
            // resets to `false` for every new part the source picks up.
            let mut pipeline_giveup_for_part: bool = false;
            let mut consecutive_bad_blocks: u32 = 0;
            const MAX_CONSECUTIVE_BAD_BLOCKS: u32 = 5;
            const MAX_RANGE_WRITE_FAILURES: u32 = 3;
            let mut data_loop_start = std::time::Instant::now();
            // When the last data block of this part's requests arrived; the
            // receive deadline runs from it once there has been one.
            let mut last_data_at = std::time::Instant::now();
            // Starts true: the first read always gets its grace.
            let mut last_packet_was_data = true;
            // When a peer grants the upload slot but then sends no data, eMule
            // keeps the connection and re-issues its block requests
            // (SendBlockRequests) rather than abandoning the slot — the uploader
            // has often re-queued us internally and will start sending shortly.
            // We mirror that: re-assert the outstanding part request up to
            // `MAX_NO_DATA_REASSERTS` times, extending patience toward the
            // configured queue-wait budget, before finally disconnecting.
            let mut no_data_reasserts: u32 = 0;
            const MAX_NO_DATA_REASSERTS: u32 = 5;
            // Per-part, and it has to stay that way: it selects the read
            // timeout, decides re-assert versus disconnect, and classifies a
            // FIN as "peer dropped on this part". A fresh `OP_REQUESTPARTS` at
            // a part boundary can be dropped or race the uploader's own slot
            // rotation exactly as the first one can, so the part that has just
            // been asked for is the thing those branches need to know about.
            // `conn_got_any_data` carries the connection-wide answer for the
            // status badge.
            let mut got_any_data = false;
            let mut last_epx_resend = std::time::Instant::now();
            // Use the generation we sent at handshake time as the resend
            // baseline so any rebuild that happened during file-status / queue
            // wait gets re-sent on the first periodic check. Falls back to
            // current generation when we never sent an initial EPX (peer is
            // not Ember, or our payload was empty at the time).
            let mut last_epx_generation = initial_epx_sent_generation.unwrap_or_else(|| {
                ember_payload_generation.load(std::sync::atomic::Ordering::Relaxed)
            });
            const EPX_RESEND_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

            // Receive loop. Exits when:
            //   * `peer_out_of_parts` was signalled by the remote, OR
            //   * the byte-level gap tracker reports `part_idx` complete
            //     (which is the authoritative signal for "we have every
            //     byte of this part on disk", regardless of whether the
            //     bytes came from this source's blocks for `part_idx` or
            //     from another source piling on for the same part, or
            //     from this source's pipelined blocks for part N+1
            //     overlapping nothing in part N), OR
            //   * the whole file became complete while this worker was
            //     blocked on read. The `is_part_complete` check at the
            //     top of the loop only runs between packets; another
            //     source can close the last gap during a 100s wait, and
            //     the in-progress claim we still hold then keeps
            //     `all_complete_and_settled()` false, so the parent
            //     never enters Verifying. The stall tick / hard timeout
            //     interrupt that wait only when the *file* is complete,
            //     because dropping an in-flight read desynchronises the
            //     socket — safe here because this connection is not
            //     reused for another part.
            //
            // Was: `while total_received < total_sent_bytes` — broken under
            // pipelining because pipelined N+1 bytes also arrive on this
            // socket and would push `total_received` past
            // `total_sent_bytes` (which only counts current-part bytes),
            // exiting before the current part actually finishes.
            let mut bytes_received_this_part: u64 = 0;
            let mut chunks_received_this_part: u32 = 0;
            let mut bytes_received_for_other_parts: u64 = 0;
            let receive_loop_started = std::time::Instant::now();
            // DIAG: snapshot the gap state for this part at entry so we can
            // tell whether is_part_complete tripping mid-loop is "the only
            // remaining gap got filled" vs "something is wrong with the
            // tracker".
            let part_entry_gap_bytes: u64 = {
                let t = tracker.read().await;
                let (ps, pe) = t.part_range(part_idx);
                t.gap_list()
                    .iter()
                    .map(|&(gs, ge)| {
                        let s = gs.max(ps);
                        let e = ge.min(pe);
                        e.saturating_sub(s)
                    })
                    .sum()
            };
            info!(
            "DIAG: source {} ({}) entering receive loop for part {} (resumed={}, sent_idx={}/{}, max_outstanding={}, gap_bytes_in_part={}, all_blocks_bytes={})",
            _src_idx, addr, part_idx, resumed, sent_idx, batches.len(),
            max_outstanding, part_entry_gap_bytes,
            all_blocks.iter().map(|(s, e)| e - s).sum::<u64>(),
        );
            // Initialised here so the post-loop diagnostic always has a
            // value even on the (rare) paths where the loop exits via `?`
            // before any explicit `break` runs.
            let mut exit_reason: &'static str = "loop_returned_err";
            loop {
                check_control(&control).await?;
                if peer_out_of_parts {
                    exit_reason = "peer_out_of_parts";
                    break;
                }
                {
                    let t = tracker.read().await;
                    if t.is_part_complete(part_idx) {
                        exit_reason = "is_part_complete";
                        break;
                    }
                }

                if idle_source_rotation_due(
                    got_any_data,
                    _global_conn_permit.is_some(),
                    last_data_at.elapsed(),
                    false,
                ) && source_connections_contended(&active_count)
                {
                    note_slow_rotate();
                    debug!(
                        "Source {} ({}) rotating out: no data for {}s under connection pressure — freeing slot for a fresh candidate",
                        _src_idx, addr, last_data_at.elapsed().as_secs()
                    );
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(400),
                        write_packet_async_ms(&mut *writer, OP_EDONKEYHEADER, OP_CANCELTRANSFER, &[]),
                    )
                    .await;
                    anyhow::bail!(
                        "stage:data_wait idle source rotated: no data for {}s under connection pressure",
                        last_data_at.elapsed().as_secs()
                    );
                }

                // Periodic EPX re-send: if payload has been rebuilt and 5min elapsed
                if hello_caps.is_ember
                    && ember_hash_binding_verified
                    && last_epx_resend.elapsed() >= EPX_RESEND_INTERVAL
                {
                    let current_gen =
                        ember_payload_generation.load(std::sync::atomic::Ordering::Relaxed);
                    if current_gen != last_epx_generation {
                        let epx_data = ember_payload.read().await.clone();
                        if !epx_data.is_empty() {
                            debug!(
                                "Re-sending EPX to multi-source peer {} (gen {}->{}, {} bytes)",
                                _src_idx,
                                last_epx_generation,
                                current_gen,
                                epx_data.len()
                            );
                            // Only advance the generation marker on a successful
                            // write so a failed send is retried next interval
                            // (mirrors upload.rs).
                            if write_packet_async_ms(
                                &mut *writer,
                                OP_EMULEPROT,
                                OP_EMBER_SOURCEEXCHANGE,
                                &epx_data,
                            )
                            .await
                            .is_ok()
                            {
                                last_epx_generation = current_gen;
                                epx_overhead.record_upload((6 + epx_data.len()) as u64);
                            }
                        } else {
                            last_epx_generation = current_gen;
                        }
                    }
                    last_epx_resend = std::time::Instant::now();
                }

                // A shorter budget until the first data packet, so a peer that
                // accepts but never sends is not waited on for 100s.
                let read_timeout = if got_any_data {
                    DOWNLOAD_TIMEOUT
                } else {
                    INITIAL_DATA_TIMEOUT
                };

                // Wait for the next packet with two distinct deadlines:
                //   - a short **stall-check tick** (every 2s) that emits a
                //     fresh `transferring` `SourceDetail` event carrying
                //     the current (likely falling-to-zero) measured
                //     speed, so the UI reflects a silent peer in seconds
                //     rather than 100s;
                //   - the existing **hard deadline** (`read_timeout`) that
                //     bails on a truly dead peer.
                //
                // The read future is pinned so stall-check ticks don't
                // drop it — any bytes already consumed by an in-flight
                // `read_exact` remain accumulated. Only the hard timeout
                // or the branch consuming the read's `Ready` result
                // drops the future, matching the previous
                // `tokio::time::timeout` semantics for those paths.
                //
                // Previously the worker was blocked in a single 100s
                // `tokio::time::timeout` with no intermediate UI
                // updates, so a source that stopped sending mid-transfer
                // kept displaying its last measured speed (e.g.
                // 172.3 KB/s) in the detail panel until the full
                // timeout fired — leaving the user staring at a row
                // that looked healthy while the transfer-level health
                // indicator had already flipped red at the 60s
                // ACTIVE_STALLED threshold.
                let mut hard_deadline = tokio::time::Instant::from_std(receive_deadline(
                    got_any_data,
                    last_data_at,
                    data_loop_start,
                    std::time::Instant::now(),
                ));
                let packet_started = AtomicBool::new(false);
                // When the stall tick first saw a packet under way. One that
                // has begun gets `DOWNLOADTIMEOUT` from then to finish:
                // abandoned part-way, it would cost the connection.
                let mut packet_seen_at: Option<tokio::time::Instant> = None;
                let read_result: Result<anyhow::Result<(u8, u8, Vec<u8>)>, ()> = if let Some(
                    packet,
                ) =
                    read_ahead.pop_front()
                {
                    Ok(Ok(packet))
                } else if receive_time_is_up(
                    last_packet_was_data,
                    data_deadline(got_any_data, last_data_at, data_loop_start),
                    std::time::Instant::now(),
                ) {
                    // Handled as silence is. Checked before the read, which
                    // would win over a passed deadline with anything buffered.
                    Err(())
                } else {
                    let mut read_fut = std::pin::pin!(read_packet_marking_start_ms(
                        &mut *reader,
                        &packet_started
                    ));
                    let mut stall_check = tokio::time::interval(std::time::Duration::from_secs(2));
                    stall_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    // Consume the immediate first tick so the first real
                    // stall-check fires 2s after we start waiting, not
                    // instantly (which would spam an emit on every
                    // packet).
                    stall_check.tick().await;

                    loop {
                        tokio::select! {
                            biased;
                            // User Stop/Cancel (or a network disconnect) landed
                            // while we're actively downloading from this source.
                            // Mirror eMule's CPartFile::PauseFile, which sends
                            // OP_CANCELTRANSFER to every DS_DOWNLOADING peer so the
                            // uploader frees our slot immediately rather than
                            // waiting to notice the dropped TCP socket. Best-effort
                            // + time-boxed so a wedged socket can't delay the stop,
                            // then bail (the outer task `select!` grace window lets
                            // this finish before it would force-drop the future).
                            // Fires on Pause too: eMule's PauseFile notifies every
                            // DS_DOWNLOADING source, so a paused active transfer
                            // also frees the uploader's slot (the transfer's source
                            // knowledge is kept by `PauseDownload` for fast resume).
                            _ = control.wait_cancel_or_pause() => {
                                let _ = tokio::time::timeout(
                                    std::time::Duration::from_millis(400),
                                    write_packet_async_ms(
                                        &mut *writer, OP_EDONKEYHEADER, OP_CANCELTRANSFER, &[],
                                    ),
                                ).await;
                                anyhow::bail!("cancelled by user");
                            }
                            // `read_packet_async_ms` returns `Result<_, io::Error>`;
                            // hoist into `anyhow::Error` here so the outer
                            // match arms stay aligned with the error-kind
                            // classification that the rest of the receive
                            // loop uses.
                            res = &mut read_fut => break Ok(res.map_err(anyhow::Error::from)),
                            _ = tokio::time::sleep_until(hard_deadline) => {
                                if packet_started.load(Ordering::Relaxed) {
                                    let started = *packet_seen_at
                                        .get_or_insert_with(tokio::time::Instant::now);
                                    if started + DOWNLOAD_TIMEOUT > hard_deadline {
                                        hard_deadline = started + DOWNLOAD_TIMEOUT;
                                        continue;
                                    }
                                }
                                break Err(());
                            }
                            _ = stall_check.tick() => {
                                // Another source may have closed the
                                // last gap while we were blocked here.
                                // See the receive-loop comment above.
                                {
                                    let t = tracker.read().await;
                                    if t.all_complete() {
                                        break Err(());
                                    }
                                }
                                let packet_in_progress = packet_started.load(Ordering::Relaxed);
                                if packet_in_progress {
                                    packet_seen_at.get_or_insert_with(tokio::time::Instant::now);
                                }
                                // Checked here too: a peer that has gone
                                // quiet never gets back to the loop head.
                                if idle_source_rotation_due(
                                    got_any_data,
                                    _global_conn_permit.is_some(),
                                    last_data_at.elapsed(),
                                    packet_in_progress,
                                ) && source_connections_contended(&active_count)
                                {
                                    note_slow_rotate();
                                    debug!(
                                        "Source {} ({}) rotating out: no data for {}s under connection pressure — freeing slot for a fresh candidate",
                                        _src_idx, addr, last_data_at.elapsed().as_secs()
                                    );
                                    let _ = tokio::time::timeout(
                                        std::time::Duration::from_millis(400),
                                        write_packet_async_ms(
                                            &mut *writer, OP_EDONKEYHEADER, OP_CANCELTRANSFER, &[],
                                        ),
                                    )
                                    .await;
                                    anyhow::bail!(
                                        "stage:data_wait idle source rotated: no data for {}s under connection pressure",
                                        last_data_at.elapsed().as_secs()
                                    );
                                }
                                // Emit a fresh `transferring` update
                                // with recalculated speed (which will
                                // trend toward 0 as the byte window
                                // ages out). The same logic that runs
                                // after packet processing below — just
                                // triggered on a timer so the UI gets
                                // updates during silence.
                                let elapsed = speed_start.elapsed();
                                if elapsed.as_millis() >= 2000 {
                                    measured_speed =
                                        (speed_bytes as u128 * 1000
                                            / elapsed.as_millis().max(1))
                                            as u64;
                                    speed_bytes = 0;
                                    speed_start = std::time::Instant::now();
                                    emit_source!(
                                        if conn_got_any_data {
                                            "transferring"
                                        } else {
                                            "stalled"
                                        },
                                        None,
                                        measured_speed
                                    );
                                }
                                // What went quiet is asked for again, and
                                // nothing new: a peer silent on its requests
                                // must not be handed more of them. Only when
                                // other sources landed every expired block is
                                // the next one asked for, so the window does
                                // not run dry.
                                let expired = take_expired_ranges(&mut outstanding_ranges);
                                if let Some(pending) = pipelined_next.as_mut() {
                                    let expired_next =
                                        take_expired_ranges(&mut pending.outstanding_ranges);
                                    requeue_expired_blocks(
                                        &mut pending.batches,
                                        pending.sent_idx,
                                        &expired_next,
                                        blocks_per_packet,
                                    );
                                }
                                if !expired.is_empty() {
                                    let resend_until = sent_idx
                                        + requeue_expired_blocks(
                                            &mut batches,
                                            sent_idx,
                                            &expired,
                                            blocks_per_packet,
                                        );
                                    let mut sent_any = false;
                                    while sent_idx < batches.len()
                                        && (sent_idx < resend_until
                                            || (!sent_any && outstanding_ranges.is_empty()))
                                        && outstanding_ranges.len() < max_outstanding_blocks
                                    {
                                        let batch = next_request_batch(
                                            &tracker,
                                            &mut batches,
                                            sent_idx,
                                            _src_idx,
                                        )
                                        .await;
                                        sent_idx += 1;
                                        if batch.is_empty() {
                                            continue;
                                        }
                                        if write_part_request_batch(
                                            &mut *writer,
                                            file_hash,
                                            &batch,
                                            needs_i64,
                                        )
                                        .await
                                        .is_err()
                                        {
                                            anyhow::bail!(
                                                "connection lost while refilling expired request"
                                            );
                                        }
                                        push_outstanding_batch(
                                            &mut outstanding_ranges,
                                            &batch,
                                        );
                                        recent_requests.record(&batch);
                                        sent_any = true;
                                    }
                                    // What expired is no longer in flight,
                                    // whether or not anything replaced it.
                                    ip_guard
                                        .publish_in_flight(
                                            &outstanding_ranges,
                                            pipelined_next.as_ref(),
                                        )
                                        .await;
                                    if !sent_any
                                        && outstanding_ranges.is_empty()
                                        && sent_idx >= batches.len()
                                        && !packet_started.load(Ordering::Relaxed)
                                    {
                                        break Err(());
                                    }
                                }
                                continue;
                            }
                        }
                    }
                };

                let (proto, opcode, payload) = match read_result {
                    Ok(Ok(pkt)) => {
                        if !got_any_data {
                            debug!("Source {} ({}) data loop received packet BEFORE first data: proto=0x{:02X} op=0x{:02X} ({} bytes)",
                            _src_idx, addr, pkt.0, pkt.1, pkt.2.len());
                        }
                        last_packet_was_data = is_file_data(pkt.0, pkt.1);
                        pkt
                    }
                    Ok(Err(e)) => {
                        // Fix C: classify the FIN so the log (and, below,
                        // the shared `peers_missing_parts` registry) can
                        // tell the difference between:
                        //   * peer granted our upload slot, then dropped
                        //     the TCP connection with zero bytes of part
                        //     data ever received — a strong signal it
                        //     doesn't actually hold the byte range we
                        //     asked for (Pattern A in the triage), and
                        //   * peer was mid-stream and then dropped — a
                        //     weaker signal that's often just a transient
                        //     TCP/NAT problem.
                        // Both used to bubble up as an indistinguishable
                        // `early eof` / `unexpected end of file`.
                        let classification = if !got_any_data
                            && chunks_received_this_part == 0
                            && bytes_received_this_part == 0
                        {
                            "peer_dropped_after_accept"
                        } else if got_any_data {
                            "peer_truncated_transfer"
                        } else {
                            "read_error"
                        };
                        info!(
                        "DIAG: source {} ({}) read_packet_async error during part {}: {e:#} (kind={}, chunks_for_part={}, bytes_for_part={}, sent_idx={}/{})",
                        _src_idx, addr, part_idx, classification,
                        chunks_received_this_part, bytes_received_this_part,
                        sent_idx, batches.len(),
                    );
                        if classification == "peer_dropped_after_accept" {
                            // Fix B: record this peer as confirmed-missing
                            // for the part we were just requesting so
                            // subsequent retry rounds (and the
                            // post-handshake filter on the next dial) skip
                            // the part for this peer. The part_queue tail
                            // past `queue_idx` was NOT requested over the
                            // wire yet — we only queued it locally — so
                            // don't mark those as missing; only the part
                            // the peer actively dropped on is known bad.
                            record_peer_missing_parts(
                                &peers_missing_parts,
                                &source.peer_ip,
                                source.peer_port,
                                part_count,
                                part_idx,
                                &[],
                            );
                            debug!(
                            "Source {} ({}) accepted upload for part {} then FINed with zero bytes — marking this peer as missing part {} for this transfer",
                            _src_idx, addr, part_idx, part_idx,
                        );
                            // Tag the error so `classify_error` can surface
                            // it distinctly in the UI and so the log grep
                            // is easy.
                            return Err(e.context(
                            "stage:peer_dropped_after_accept peer FINed after OP_REQUESTPARTS with 0 bytes received",
                        ));
                        }
                        return Err(e);
                    }
                    Err(()) => {
                        let file_complete = tracker.read().await.all_complete();
                        let mid_packet = packet_started.load(Ordering::Relaxed);
                        if mid_packet && !file_complete {
                            let _ = write_packet_async_ms(
                                &mut *writer,
                                OP_EDONKEYHEADER,
                                OP_CANCELTRANSFER,
                                &[],
                            )
                            .await;
                            return Err(anyhow::Error::from(packet_stream_desynced_error())
                                .context(format!(
                                    "stage:data_wait download timeout: stalled mid-packet for {}s",
                                    read_timeout.as_secs()
                                )));
                        }
                        match read_timeout_action(
                            file_complete,
                            outstanding_ranges.is_empty(),
                            sent_idx >= batches.len(),
                            got_any_data,
                            no_data_reasserts,
                            MAX_NO_DATA_REASSERTS,
                            receive_loop_started.elapsed().as_secs() < queue_wait_secs,
                            !all_blocks.is_empty(),
                        ) {
                            ReadTimeoutAction::FileComplete => {
                                // If the read we just abandoned had begun a
                                // packet, the stream can no longer be framed.
                                stream_maybe_desynced |= mid_packet;
                                exit_reason = "all_complete";
                                break;
                            }
                            ReadTimeoutAction::RequestsDrained => {
                                exit_reason = "outstanding_drained";
                                break;
                            }
                            ReadTimeoutAction::Reassert => {
                                no_data_reasserts += 1;
                                debug!(
                                "Source {} ({}) accepted upload but sent no data in {}s — re-asserting part {} request (attempt {}/{}), staying connected like eMule",
                                _src_idx, addr, INITIAL_DATA_TIMEOUT.as_secs(), part_idx,
                                no_data_reasserts, MAX_NO_DATA_REASSERTS,
                            );
                                emit_source!("queued", None, 0u64);
                                // Re-send the part requests we already had
                                // outstanding for this part (indices 0..sent_idx),
                                // minus anything another worker has landed in the
                                // meantime — this source has sent us nothing yet,
                                // so its whole window can be stale by now and
                                // re-asserting it verbatim would buy duplicates.
                                for batch in &batches[..sent_idx] {
                                    let batch = drop_filled_blocks(&tracker, batch).await;
                                    if batch.is_empty() {
                                        continue;
                                    }
                                    let (req_payload, req_proto, req_op) = if needs_i64 {
                                        (
                                            build_request_parts_i64(file_hash, &batch),
                                            OP_EMULEPROT,
                                            OP_REQUESTPARTS_I64,
                                        )
                                    } else {
                                        (
                                            build_request_parts(file_hash, &batch),
                                            OP_EDONKEYHEADER,
                                            OP_REQUESTPARTS,
                                        )
                                    };
                                    if write_packet_async_ms(
                                        &mut *writer,
                                        req_proto,
                                        req_op,
                                        &req_payload,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        anyhow::bail!("stage:data_wait connection lost while re-asserting request");
                                    }
                                    // In flight again from now, whether or not
                                    // the first request had already expired.
                                    outstanding_ranges
                                        .retain(|r| !batch.contains(&(r.start, r.end)));
                                    push_outstanding_batch(&mut outstanding_ranges, &batch);
                                    recent_requests.record(&batch);
                                }
                                ip_guard
                                    .publish_in_flight(&outstanding_ranges, pipelined_next.as_ref())
                                    .await;
                                data_loop_start = std::time::Instant::now();
                                continue;
                            }
                            ReadTimeoutAction::GiveUpNoData => {
                                let _ = write_packet_async_ms(
                                    &mut *writer,
                                    OP_EDONKEYHEADER,
                                    OP_CANCELTRANSFER,
                                    &[],
                                )
                                .await;
                                debug!("Source {} ({}) accepted transfer but sent no data after {} re-assert(s) — disconnecting",
                                _src_idx, addr, no_data_reasserts);
                                anyhow::bail!(
                                    "peer accepted transfer but sent no data after {} re-assert(s)",
                                    no_data_reasserts
                                );
                            }
                            ReadTimeoutAction::GiveUpStalled => {
                                let _ = write_packet_async_ms(
                                    &mut *writer,
                                    OP_EDONKEYHEADER,
                                    OP_CANCELTRANSFER,
                                    &[],
                                )
                                .await;
                                anyhow::bail!(
                                    "stage:data_wait download timeout: no data for {}s",
                                    super::dead_sources::DOWNLOADTIMEOUT_SECS
                                );
                            }
                        }
                    }
                };

                match (proto, opcode) {
                    (OP_EMULEPROT, OP_SENDINGPART_I64) | (OP_EDONKEYHEADER, OP_SENDINGPART) => {
                        let (hash, start, end, data) = if opcode == OP_SENDINGPART_I64 {
                            parse_sending_part_i64(&payload)?
                        } else {
                            // Accept a 32-bit frame whatever the file size: the
                            // sender picks the opcode from the *block's* end
                            // offset, not from the file size (eMule's
                            // CreateStandardPackets keys on `endpos >
                            // _UI32_MAX`), so every block inside the first
                            // 4 GiB of a >4 GiB file legitimately arrives as a
                            // plain OP_SENDINGPART — exactly what our own
                            // per-block `needs_i64` asked for. The 32-bit
                            // parser widens u32 to u64, so nothing wraps, and a
                            // mis-addressed block is still caught by the range
                            // validation below, the gap trimming, and
                            // ultimately the per-part MD4.
                            parse_sending_part_32(&payload)?
                        };
                        if hash != *file_hash {
                            anyhow::bail!(
                                "source {} sent SENDINGPART for wrong file: expected={} got={}",
                                _src_idx,
                                hex::encode(file_hash),
                                hex::encode(hash)
                            );
                        }

                        if start >= end || end > file_size || data.len() != (end - start) as usize {
                            consecutive_bad_blocks += 1;
                            tracing::debug!("Invalid block offsets from source {_src_idx}: start={start}, end={end}, data={} (bad streak: {consecutive_bad_blocks})", data.len());
                            if consecutive_bad_blocks >= MAX_CONSECUTIVE_BAD_BLOCKS {
                                if let (Some(etx), std::net::IpAddr::V4(v4)) =
                                    (event_tx.as_ref(), addr.ip())
                                {
                                    let _ = etx
                                        .send(DownloadEvent::ProtocolViolation {
                                            sender_ip: v4,
                                            sender_user_hash: Some(peer_user_hash),
                                        })
                                        .await;
                                }
                                anyhow::bail!("source {_src_idx} sent {consecutive_bad_blocks} consecutive invalid blocks, disconnecting");
                            }
                            continue;
                        }
                        let piece_len = end - start;
                        let requested_ranges = outstanding_ranges
                            .iter()
                            .map(|r| (r.start, r.end))
                            .chain(batches.iter().take(sent_idx).flatten().copied())
                            .chain(pipelined_next.iter().flat_map(|pending| {
                                pending
                                    .outstanding_ranges
                                    .iter()
                                    .map(|r| (r.start, r.end))
                                    .chain(
                                        pending
                                            .batches
                                            .iter()
                                            .take(pending.sent_idx)
                                            .flatten()
                                            .copied(),
                                    )
                            }))
                            .chain(recent_requests.iter());
                        let accepted_end = requested_block_end(start, end, requested_ranges);
                        let Some(end) = accepted_end else {
                            // An answer to a request this peer was given long
                            // ago, served late: stale, not misbehaviour.
                            if recent_requests.was_requested(start) {
                                tracing::debug!(
                                    "Discarding block at {start} from source {_src_idx}: requested earlier, no longer outstanding"
                                );
                                continue;
                            }
                            consecutive_bad_blocks += 1;
                            tracing::debug!(
                            "source {_src_idx} sent a block we never requested: start={start} ({piece_len} bytes, bad streak: {consecutive_bad_blocks})"
                        );
                            if consecutive_bad_blocks >= MAX_CONSECUTIVE_BAD_BLOCKS {
                                if let (Some(etx), std::net::IpAddr::V4(v4)) =
                                    (event_tx.as_ref(), addr.ip())
                                {
                                    let _ = etx
                                        .send(DownloadEvent::ProtocolViolation {
                                            sender_ip: v4,
                                            sender_user_hash: Some(peer_user_hash),
                                        })
                                        .await;
                                }
                                anyhow::bail!("source {_src_idx} sent {consecutive_bad_blocks} consecutive invalid blocks, disconnecting");
                            }
                            continue;
                        };
                        let data = &data[..(end - start) as usize];
                        consecutive_bad_blocks = 0;
                        last_data_at = std::time::Instant::now();
                        if !bw.acquire_download(piece_len).await {
                            anyhow::bail!("bandwidth limiter stopped");
                        }
                        // Counted per packet, before anything decides whether these
                        // bytes were still needed — eMule adds
                        // `uTransferredFileDataSize` on the way into
                        // `WriteToBuffer` (`DownloadClient.cpp:1035`,
                        // `PartFile.cpp:3957`). Duplicates and re-fetches after a
                        // failed part hash therefore count, which is why the figure
                        // can exceed the file size. This is the Transferred column;
                        // the gap map behind it is the Completed column.
                        //
                        // Lock-free: this fires on every packet, and the tracker's
                        // write lock serialises every reader including the network
                        // event loop.
                        wire_bytes_counter
                            .fetch_add(piece_len, std::sync::atomic::Ordering::Relaxed);

                        // D21: never overwrite bytes we already have. With several
                        // sources in flight (and cross-part pipelining), source B
                        // can deliver a block covering a range source A already
                        // wrote — and possibly already MD4-verified. `fill_range`
                        // leaves `part_verified` set when a write adds no new bytes,
                        // so re-writing that range would silently replace
                        // verified-good data on disk (which the upload path then
                        // serves as safe). Only write/record bytes that overlap a
                        // gap; duplicate bytes still flow through the request-
                        // pipeline bookkeeping below so a duplicate of a range's
                        // last packet can still complete that outstanding request.
                        // D21: write ONLY the gap sub-ranges of this block, never the
                        // whole block. With several sources in flight (and cross-part
                        // pipelining) a block can overlap bytes we already wrote — and
                        // a malformed/hostile block can even span into an adjacent part
                        // that is already complete and MD4-verified. Writing the whole
                        // block would clobber that verified-good data on disk (which the
                        // upload path then serves as "safe"), with corruption only caught
                        // at the final whole-file hash. Trimming the write to actual gaps
                        // preserves verified bytes; `fill_range` below stays idempotent.
                        // The gap sub-ranges are RESERVED under the tracker
                        // guard, written with no tracker lock held, then
                        // committed under the guard again. Reserving is what
                        // still stops another source filling the same gap
                        // between our snapshot and the write (which would let
                        // us overwrite its bytes and claim duplicate credit) —
                        // see `WriteReservation` for why the guard can no
                        // longer span the write itself.
                        let gap_write = write_gap_subranges_ms(
                            &tracker,
                            &output,
                            start,
                            data,
                            _src_idx,
                            "",
                            drop_tx.as_ref(),
                        )
                        .await;
                        if let Some(ref e) = gap_write.disk_full {
                            anyhow::bail!("stage:insufficient_disk disk write failed: {e}");
                        }
                        let GapWriteOutcome {
                            written_subranges,
                            newly_written,
                            write_ok,
                            ..
                        } = gap_write;
                        if newly_written > 0 {
                            // Account this transition exactly once, including
                            // successful subranges before a later write failure.
                            let block_part = (start / PARTSIZE) as usize;
                            let credit = per_part_credit.entry(block_part).or_insert(0);
                            *credit = credit.saturating_add(newly_written);
                            let _ = progress_tx.try_send((_src_idx, newly_written as i64));
                        }
                        if !written_subranges.is_empty() {
                            if let (Some(ref etx), std::net::IpAddr::V4(v4)) =
                                (&event_tx, addr.ip())
                            {
                                for &(gs, ge) in &written_subranges {
                                    let _ = etx
                                        .send(DownloadEvent::DataReceived {
                                            file_hash: *file_hash,
                                            start: gs,
                                            end: ge,
                                            sender_ip: v4,
                                        })
                                        .await;
                                }
                            }
                        }
                        if !write_ok {
                            consecutive_bad_blocks += 1;
                            if consecutive_bad_blocks >= MAX_CONSECUTIVE_BAD_BLOCKS {
                                anyhow::bail!(
                                    "source {_src_idx} had {consecutive_bad_blocks} consecutive disk write failures, disconnecting"
                                );
                            }
                            let failures = range_write_failures.entry(start).or_insert(0);
                            *failures += 1;
                            if *failures >= MAX_RANGE_WRITE_FAILURES {
                                anyhow::bail!(
                                    "source {_src_idx}: disk write at {start} failed {failures} times, disconnecting"
                                );
                            }
                            requeue_unwritten_range(
                                &mut batches,
                                pipelined_next.as_mut(),
                                part_idx,
                                (start, end),
                            );
                        } else if !written_subranges.is_empty() {
                            // The PartFileWriter serializes the writes for us —
                            // each `await` is an mpsc round-trip, not a global
                            // file lock acquisition.
                            consecutive_bad_blocks = 0;
                            range_write_failures.remove(&start);
                        } else {
                            tracing::trace!(
                            "source {_src_idx}: duplicate block at start={start} ({piece_len} bytes) — range already present, not rewriting"
                        );
                        }

                        if !got_any_data {
                            info!(
                                "Source {} ({}) first data received for part {} ({} bytes)",
                                _src_idx, addr, part_idx, piece_len
                            );
                            got_any_data = true;
                            conn_got_any_data = true;
                            // First real byte: now it's genuinely transferring.
                            // Flip the status immediately (the periodic speed emit
                            // below only fires every 2s, too laggy for the badge).
                            emit_source!("transferring", None, measured_speed);
                        }
                        // Only bytes that landed count as this source's
                        // contribution: the sources list is read as "what did
                        // this peer actually give me", and a peer re-sending
                        // ranges we already hold could otherwise show an
                        // arbitrarily large figure while writing nothing.
                        // `speed_bytes` stays on wire bytes — duplicates really
                        // did consume bandwidth, which is what a rate means.
                        src_transferred += newly_written;
                        if let Some(pending) = pipelined_next.as_mut() {
                            touch_pipelined_behind(
                                &outstanding_ranges,
                                start,
                                &mut pending.outstanding_ranges,
                            );
                        }
                        if take_completed_outstanding_range(&mut outstanding_ranges, start, end) {
                            blocks_received_in_current_req += 1;
                        } else if let Some(pending) = pipelined_next.as_mut() {
                            let _ = take_completed_outstanding_range(
                                &mut pending.outstanding_ranges,
                                start,
                                end,
                            );
                        }
                        speed_bytes += piece_len;
                        // Attribute this wire response by absolute offset for
                        // current-vs-pipelined-part receive bookkeeping. Credit
                        // was already added exactly once from `newly_written`.
                        let block_part = (start / PARTSIZE) as usize;
                        if block_part == part_idx {
                            bytes_received_this_part += piece_len;
                            chunks_received_this_part += 1;
                        } else {
                            bytes_received_for_other_parts += piece_len;
                        }
                    }
                    (OP_EMULEPROT, OP_COMPRESSEDPART_I64) | (OP_EMULEPROT, OP_COMPRESSEDPART) => {
                        let (hash, start, compressed_total_size, compressed) =
                            if opcode == OP_COMPRESSEDPART_I64 {
                                parse_compressed_part_i64(&payload)?
                            } else {
                                // Mirror the OP_SENDINGPART branch: accept 32-bit
                                // frames for files of any size. eMule picks the
                                // width from the requested block's end offset
                                // (CreatePackedPackets keys on `uEndOffset >
                                // UINT32_MAX`), so blocks below 4 GiB in a larger
                                // file arrive as plain OP_COMPRESSEDPART. Nothing
                                // truncates on our side — the 32-bit parser widens
                                // u32 to u64 — and `pending_compressed.append`
                                // only accepts a start that matches a block we
                                // actually requested.
                                parse_compressed_part_32(&payload)?
                            };
                        if hash != *file_hash {
                            anyhow::bail!(
                                "source {} sent COMPRESSEDPART for wrong file: expected={} got={}",
                                _src_idx,
                                hex::encode(file_hash),
                                hex::encode(hash)
                            );
                        }
                        // The *compressed* length, and counted here at the packet
                        // rather than below at the write: eMule passes the same
                        // `uTransferredFileDataSize` for packed and unpacked blocks
                        // (`DownloadClient.cpp:1035`, `:1066`) — hence its note that
                        // the counter "includes compressed packets" — and it counts
                        // every packet, whereas Ember reaches the write only once
                        // enough has inflated to be worth one.
                        wire_bytes_counter.fetch_add(
                            compressed.len() as u64,
                            std::sync::atomic::Ordering::Relaxed,
                        );

                        let requested_end = outstanding_ranges
                            .iter()
                            .find_map(|r| (r.start == start).then_some(r.end))
                            .or_else(|| {
                                pipelined_next.as_ref().and_then(|pending| {
                                    pending
                                        .outstanding_ranges
                                        .iter()
                                        .find_map(|r| (r.start == start).then_some(r.end))
                                })
                            })
                            .or_else(|| {
                                batches.iter().take(sent_idx).flatten().find_map(
                                    |(requested_start, requested_end)| {
                                        (*requested_start == start).then_some(*requested_end)
                                    },
                                )
                            })
                            .or_else(|| {
                                (resumed
                                    && all_blocks.first().is_some_and(|(requested_start, _)| {
                                        *requested_start == start
                                    }))
                                .then(|| all_blocks[0].1)
                            })
                            .or_else(|| {
                                pipelined_next.as_ref().and_then(|pending| {
                                    pending.all_blocks.first().and_then(
                                        |(requested_start, requested_end)| {
                                            (*requested_start == start).then_some(*requested_end)
                                        },
                                    )
                                })
                            });
                        // A block for an earlier request is stale, not
                        // misbehaviour: `batches` and the accumulator are both
                        // per-part, so a block we legitimately asked for arrives
                        // unmatched whenever another source closed the last gap
                        // in this part first, or the pipelined target completed
                        // elsewhere and we moved on. Treating it as fatal
                        // propagated out of the worker and dropped a healthy peer
                        // into its reask cooldown for the rest of the session.
                        // Discard it and let the gap be re-requested.
                        if requested_end.is_none() && recent_requests.was_requested(start) {
                            tracing::debug!(
                                "Discarding compressed block at {start} from source {_src_idx}: no outstanding request (part advanced)"
                            );
                            continue;
                        }
                        // Held to the same rule as the uncompressed branch: a
                        // block we never asked this peer for is not written.
                        let Some(requested_end) = requested_end else {
                            consecutive_bad_blocks += 1;
                            tracing::debug!(
                                "Discarding compressed block at {start} from source {_src_idx}: never requested (bad streak: {consecutive_bad_blocks})"
                            );
                            if consecutive_bad_blocks >= MAX_CONSECUTIVE_BAD_BLOCKS {
                                if let (Some(etx), std::net::IpAddr::V4(v4)) =
                                    (event_tx.as_ref(), addr.ip())
                                {
                                    let _ = etx
                                        .send(DownloadEvent::ProtocolViolation {
                                            sender_ip: v4,
                                            sender_user_hash: Some(peer_user_hash),
                                        })
                                        .await;
                                }
                                anyhow::bail!("source {_src_idx} sent {consecutive_bad_blocks} consecutive invalid blocks, disconnecting");
                            }
                            continue;
                        };
                        // Limited and timed by the bytes that crossed the wire,
                        // as eMule's rate is, not by what they inflate to.
                        let packed_len = compressed.len() as u64;
                        if !bw.acquire_download(packed_len).await {
                            anyhow::bail!("bandwidth limiter stopped");
                        }
                        speed_bytes += packed_len;
                        let fragment = match pending_compressed.append(
                            start,
                            Some(requested_end),
                            compressed_total_size,
                            compressed,
                        ) {
                            Ok(fragment) => fragment,
                            // Costs the block, not the source: see
                            // `CompressedPartAccumulator::append`.
                            Err(e) => {
                                consecutive_bad_blocks += 1;
                                tracing::debug!("Dropping compressed block at {start} from source {_src_idx}: {e} (bad streak: {consecutive_bad_blocks})");
                                if consecutive_bad_blocks >= MAX_CONSECUTIVE_BAD_BLOCKS {
                                    anyhow::bail!("source {_src_idx} sent {consecutive_bad_blocks} consecutive undecodable compressed blocks, disconnecting");
                                }
                                continue;
                            }
                        };
                        // Data, whether or not it has inflated to anything
                        // worth writing yet: a packed block arrives as several
                        // packets and is written only once enough of it has.
                        last_data_at = std::time::Instant::now();
                        if !got_any_data {
                            info!("Source {} ({}) first compressed data received for part {} ({} bytes)", _src_idx, addr, part_idx, packed_len);
                            got_any_data = true;
                            conn_got_any_data = true;
                            emit_source!("transferring", None, measured_speed);
                        }
                        let Some(fragment) = fragment else {
                            refresh_outstanding_range(&mut outstanding_ranges, start);
                            if let Some(pending) = pipelined_next.as_mut() {
                                touch_pipelined_behind(
                                    &outstanding_ranges,
                                    start,
                                    &mut pending.outstanding_ranges,
                                );
                                refresh_outstanding_range(&mut pending.outstanding_ranges, start);
                            }
                            continue;
                        };
                        refresh_outstanding_range(&mut outstanding_ranges, start);
                        if let Some(pending) = pipelined_next.as_mut() {
                            touch_pipelined_behind(
                                &outstanding_ranges,
                                start,
                                &mut pending.outstanding_ranges,
                            );
                            refresh_outstanding_range(&mut pending.outstanding_ranges, start);
                        }

                        // Where this packet's inflated bytes belong, which is the
                        // block start only for the first packet. Everything below
                        // works from the fragment, not the block: the request range
                        // is completed by whichever fragment ends on
                        // `requested_end`, so partial blocks leave it outstanding
                        // and simply get re-requested.
                        let decompressed = fragment.data;
                        let start = fragment.offset;
                        let piece_len = decompressed.len() as u64;
                        if start.saturating_add(piece_len) > file_size {
                            consecutive_bad_blocks += 1;
                            tracing::debug!("Compressed block exceeds file size from source {_src_idx} (bad streak: {consecutive_bad_blocks})");
                            if consecutive_bad_blocks >= MAX_CONSECUTIVE_BAD_BLOCKS {
                                if let (Some(etx), std::net::IpAddr::V4(v4)) =
                                    (event_tx.as_ref(), addr.ip())
                                {
                                    let _ = etx
                                        .send(DownloadEvent::ProtocolViolation {
                                            sender_ip: v4,
                                            sender_user_hash: Some(peer_user_hash),
                                        })
                                        .await;
                                }
                                anyhow::bail!("source {_src_idx} sent {consecutive_bad_blocks} consecutive invalid blocks, disconnecting");
                            }
                            continue;
                        }
                        consecutive_bad_blocks = 0;

                        // D21 (compressed): mirror the uncompressed gap guard above.
                        // Write ONLY the gap sub-ranges of the decompressed block,
                        // never the whole block — a duplicate/overlapping (or
                        // cross-part) compressed block must not clobber bytes we
                        // already have, including verified bytes of an adjacent part
                        // (which the upload path would then serve as "safe").
                        // Reserve → write unlocked → commit, exactly as the
                        // uncompressed path. Both paths must go through the
                        // reservation set or one could still write over
                        // sub-ranges the other has reserved and is writing.
                        let gap_write = write_gap_subranges_ms(
                            &tracker,
                            &output,
                            start,
                            &decompressed,
                            _src_idx,
                            "compressed ",
                            drop_tx.as_ref(),
                        )
                        .await;
                        if let Some(ref e) = gap_write.disk_full {
                            anyhow::bail!(
                                "stage:insufficient_disk compressed disk write failed: {e}"
                            );
                        }
                        let GapWriteOutcome {
                            written_subranges,
                            newly_written,
                            write_ok,
                            ..
                        } = gap_write;
                        if newly_written > 0 {
                            let block_part = (start / PARTSIZE) as usize;
                            let credit = per_part_credit.entry(block_part).or_insert(0);
                            *credit = credit.saturating_add(newly_written);
                            let _ = progress_tx.try_send((_src_idx, newly_written as i64));
                        }
                        if !written_subranges.is_empty() {
                            if let (Some(ref etx), std::net::IpAddr::V4(v4)) =
                                (&event_tx, addr.ip())
                            {
                                for &(gs, ge) in &written_subranges {
                                    let _ = etx
                                        .send(DownloadEvent::DataReceived {
                                            file_hash: *file_hash,
                                            start: gs,
                                            end: ge,
                                            sender_ip: v4,
                                        })
                                        .await;
                                }
                            }
                        }
                        if !write_ok {
                            consecutive_bad_blocks += 1;
                            if consecutive_bad_blocks >= MAX_CONSECUTIVE_BAD_BLOCKS {
                                anyhow::bail!(
                                    "source {_src_idx} had {consecutive_bad_blocks} consecutive compressed disk write failures, disconnecting"
                                );
                            }
                            let failures = range_write_failures.entry(start).or_insert(0);
                            *failures += 1;
                            if *failures >= MAX_RANGE_WRITE_FAILURES {
                                anyhow::bail!(
                                    "source {_src_idx}: compressed disk write at {start} failed {failures} times, disconnecting"
                                );
                            }
                            requeue_unwritten_range(
                                &mut batches,
                                pipelined_next.as_mut(),
                                part_idx,
                                (start, start + piece_len),
                            );
                        } else if !written_subranges.is_empty() {
                            consecutive_bad_blocks = 0;
                            range_write_failures.remove(&start);
                        } else {
                            tracing::trace!(
                            "source {_src_idx}: duplicate compressed block at start={start} ({piece_len} bytes) — range already present, not rewriting"
                        );
                        }

                        // Contribution, not wire bytes — see the uncompressed
                        // path above.
                        src_transferred += newly_written;
                        if take_completed_outstanding_range(
                            &mut outstanding_ranges,
                            start,
                            start + piece_len,
                        ) {
                            blocks_received_in_current_req += 1;
                        } else if let Some(pending) = pipelined_next.as_mut() {
                            let _ = take_completed_outstanding_range(
                                &mut pending.outstanding_ranges,
                                start,
                                start + piece_len,
                            );
                        }
                        // Receive bookkeeping only; gap-byte credit was added
                        // above from the tracker transition.
                        let block_part = (start / PARTSIZE) as usize;
                        if block_part == part_idx {
                            bytes_received_this_part += piece_len;
                            chunks_received_this_part += 1;
                        } else {
                            bytes_received_for_other_parts += piece_len;
                        }
                    }
                    (OP_EMULEPROT, OP_AICHANSWER)
                        if (38..=38 + crate::network::ed2k::aich::MAX_AICH_RECOVERY_BYTES)
                            .contains(&payload.len()) =>
                    {
                        let mut ans_hash = [0u8; 16];
                        ans_hash.copy_from_slice(&payload[..16]);
                        let ans_part = u16::from_le_bytes([payload[16], payload[17]]) as usize;
                        let mut root_hash = [0u8; 20];
                        root_hash.copy_from_slice(&payload[18..38]);
                        let recovery_data = &payload[38..];
                        if ans_hash == *file_hash && ans_part == part_idx {
                            let aich_master_hash = *shared_aich_master.master.read().await;
                            let master_ok = aich_master_hash == Some(root_hash);
                            if master_ok {
                                aich_recovery_data = Some((root_hash, recovery_data.to_vec()));
                            } else {
                                debug!(
                                    "Ignoring AICH answer: root {} != trusted master {:?}",
                                    hex::encode(root_hash),
                                    aich_master_hash.map(hex::encode)
                                );
                            }
                        }
                    }
                    (OP_EDONKEYHEADER, OP_OUTOFPARTREQS) => {
                        info!(
                        "DIAG: source {} ({}) sent OP_OUTOFPARTREQS during part {} (sent_idx={}/{}, received_chunks={}, received_bytes={}, pipelined={:?}) — peer's request queue is full, ending session",
                        _src_idx, addr, part_idx, sent_idx, batches.len(),
                        chunks_received_this_part, bytes_received_this_part,
                        pipelined_next.as_ref().map(|p| p.part_idx),
                    );
                        peer_out_of_parts = true;
                        set_queued_at_peer(true);
                        break;
                    }
                    // Peer revoked our upload slot mid-transfer (queue recalculation).
                    // OP_QUEUEFULL (0x93) shares its opcode with OP_MULTIPACKETANSWER;
                    // QueueFull always has an empty payload.
                    (OP_EMULEPROT, OP_QUEUEFULL) if payload.is_empty() => {
                        file_req_overhead.record_download(6u64);
                        emit_source!("queue_full", None, 0u64);
                        anyhow::bail!("peer revoked upload slot (QueueFull during transfer)");
                    }
                    (OP_EMULEPROT, OP_QUEUERANKING) if payload.len() >= 2 => {
                        file_req_overhead.record_download((6 + payload.len()) as u64);
                        let rank = u16::from_le_bytes([payload[0], payload[1]]);
                        emit_source!("queued", Some(rank as u32), 0u64);
                        set_queued_at_peer(true);
                        anyhow::bail!("peer put us back in queue at rank {} during transfer", rank);
                    }
                    (OP_EDONKEYHEADER, OP_QUEUERANK) if payload.len() >= 4 => {
                        let rank =
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        emit_source!("queued", Some(rank), 0u64);
                        set_queued_at_peer(true);
                        anyhow::bail!("peer put us back in queue at rank {} during transfer", rank);
                    }
                    (OP_EDONKEYHEADER, OP_HASHSETANSWER) | (OP_EMULEPROT, OP_HASHSETANSWER2) => {
                        if std::mem::take(&mut hashset_answer_due) {
                            take_hashset_answer(
                                proto,
                                opcode,
                                &payload,
                                file_hash,
                                file_size,
                                &shared_part_hashes,
                                &tracker,
                                &shared_aich_master,
                                &source.peer_ip,
                                &file_req_overhead,
                                _src_idx,
                            )
                            .await;
                            drop(hashset_request.take());
                        } else {
                            file_req_overhead.record_download((6 + payload.len()) as u64);
                            debug!("Ignoring a hashset source {_src_idx} was not asked for");
                        }
                    }
                    (OP_EDONKEYHEADER, OP_FILEREQANSNOFIL) => {
                        anyhow::bail!("peer does not have the file any more (FileNotFound during transfer)");
                    }
                    // Source exchange response: register discovered sources and
                    // notify the network loop so they can be injected into the
                    // active download immediately.
                    (OP_EMULEPROT, OP_ANSWERSOURCES) if payload.len() >= 18 => {
                        sx_overhead.record_download((6 + payload.len()) as u64);
                        take_source_answer(opcode, &payload, peer_source_exchange_ver, file_hash, &transfer_id, source_mgr.as_ref(), event_tx.as_ref(), &is_sx_rejected, _src_idx).await;
                    }
                    (OP_EMULEPROT, OP_ANSWERSOURCES2) if payload.len() >= 19 => {
                        sx_overhead.record_download((6 + payload.len()) as u64);
                        take_source_answer(opcode, &payload, peer_source_exchange_ver, file_hash, &transfer_id, source_mgr.as_ref(), event_tx.as_ref(), &is_sx_rejected, _src_idx).await;
                    }
                    // EPX is Ember-only; gate on HELLO + hash↔pubkey binding.
                    // Friend privileges still require secure_v2.
                    (OP_EMULEPROT, OP_EMBER_SOURCEEXCHANGE)
                        if hello_caps.is_ember && ember_hash_binding_verified =>
                    {
                        epx_overhead.record_download((6 + payload.len()) as u64);
                        if epx_packets_received
                            >= crate::network::ember::MAX_EPX_PACKETS_PER_CONNECTION
                        {
                            debug!(
                                "Ignoring excess EPX packet from multi-source peer {}",
                                _src_idx
                            );
                        } else {
                            epx_packets_received += 1;
                            match crate::network::ember::parse_exchange_payload(&payload) {
                                Ok(result)
                                    if !result.files.is_empty()
                                        || !result.peers.is_empty()
                                        || !result.relay_attestations.is_empty() =>
                                {
                                    info!("Received Ember Peer Exchange from multi-source peer {} ({} files, {} peers, {} relay attestations)", _src_idx, result.files.len(), result.peers.len(), result.relay_attestations.len());
                                    let (epx_entries, aich_roots) =
                                        super::transfer::epx_result_to_entries(&result);
                                    let relay_attestations = result.relay_attestations.clone();
                                    let ember_peers = result
                                        .peers
                                        .into_iter()
                                        .map(|p| (p.ip, p.tcp_port))
                                        .collect();
                                    if let Some(ref etx) = event_tx {
                                        let _ = etx
                                            .send(DownloadEvent::EmberSources {
                                                transfer_id: transfer_id.clone(),
                                                entries: epx_entries,
                                                aich_roots,
                                                ember_peers,
                                                relay_attestations,
                                                from_ember_hash: peer_ember_hash,
                                            })
                                            .await;
                                    }
                                }
                                Ok(_) => {}
                                Err(e) => debug!(
                                    "Failed to parse Ember exchange from peer {}: {e}",
                                    _src_idx
                                ),
                            }
                        }
                    }
                    (OP_EMULEPROT, OP_EMBER_FRIEND_REQ) if hello_caps.is_ember => {
                        if let (Some(eh), Some(ref etx)) = (peer_ember_hash, &event_tx) {
                            let nick = crate::security::normalize_inbound_friend_nickname(&payload);
                            // As at the early-friend-request site.
                            let verified = friend_connect_back == Some(eh);
                            debug!(
                                "Received runtime friend request from source {} (nickname_chars={}, verified={verified}, binding={ember_hash_binding_verified})",
                                _src_idx,
                                nick.chars().count(),
                            );
                            let _ = etx
                                .send(DownloadEvent::EmberFriendRequest {
                                    ember_hash: eh,
                                    pubkey: hello_caps.ember_pubkey,
                                    nickname: nick,
                                    peer_ip: addr.ip().to_string(),
                                    peer_port: super::advertised_listen_port(
                                        hello_caps.tcp_port,
                                        addr.port(),
                                    ),
                                    verified,
                                })
                                .await;
                        }
                    }
                    (OP_EMULEPROT, OP_FILEDESC) if payload.len() >= 5 => {
                        let rating = payload[0];
                        let comment_len =
                            (u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]])
                                as usize)
                                .min(MAX_PEER_COMMENT_LEN);
                        if comment_len
                            .checked_add(5)
                            .is_some_and(|need| payload.len() >= need)
                        {
                            let comment =
                                String::from_utf8_lossy(&payload[5..5 + comment_len]).to_string();
                            if let Some(cm) = &comment_mgr {
                                let mut cm = cm.write().await;
                                cm.add_peer_comment(
                                    &hex::encode(file_hash),
                                    addr.to_string(),
                                    rating,
                                    comment.clone(),
                                    0,
                                );
                            }
                            debug!(
                                "Peer comment from source {}: rating={rating}, comment='{comment}'",
                                _src_idx
                            );
                        }
                    }
                    // OP_REASKACK arriving mid-transfer is normal benign
                    // chatter: peers send it ~100-300 ms after we re-queue
                    // via OP_STARTUPLOADREQ (in-session re-queue path) and
                    // some clients also send periodic queue-rank pings even
                    // while we're actively downloading. Silently drop —
                    // logging it as "unexpected" misled us into thinking
                    // the in-session re-queue had a bug.
                    (OP_EDONKEYHEADER, OP_REASKACK) => {}
                    (OP_EMULEPROT, OP_EMBER_EXT)
                        if super::key_link::key_link_frame(proto, opcode, &payload).is_some() =>
                    {
                        if let Some((sub_type, body)) =
                            super::key_link::key_link_frame(proto, opcode, &payload)
                        {
                            on_key_link_frame!(sub_type, body);
                        }
                    }
                    _ => {
                        info!("During data transfer, unexpected packet proto=0x{:02X} op=0x{:02X} ({} bytes) from source {} ({})",
                        proto, opcode, payload.len(), _src_idx, addr);
                    }
                }

                // Pipeline refill when a request's worth of requested ranges
                // completes. Ranges the peer skipped are asked for again first.
                let expired = take_expired_ranges(&mut outstanding_ranges);
                requeue_expired_blocks(&mut batches, sent_idx, &expired, blocks_per_packet);
                if let Some(pending) = pipelined_next.as_mut() {
                    let expired_next = take_expired_ranges(&mut pending.outstanding_ranges);
                    requeue_expired_blocks(
                        &mut pending.batches,
                        pending.sent_idx,
                        &expired_next,
                        blocks_per_packet,
                    );
                }
                // A batch that went out empty (everything in it landed or was
                // held back) is owed no blocks, so it must not swallow the
                // count of the next one.
                while completed_reqs < sent_idx && batches[completed_reqs].is_empty() {
                    completed_reqs += 1;
                }
                let blocks_in_batch = if completed_reqs < batches.len() {
                    batches[completed_reqs].len()
                } else {
                    blocks_per_packet
                };
                if blocks_received_in_current_req >= blocks_in_batch {
                    blocks_received_in_current_req = 0;
                    completed_reqs += 1;
                    if sent_idx < batches.len()
                        && sent_idx.saturating_sub(completed_reqs) < max_outstanding
                        && outstanding_ranges.len() <= 2 * max_outstanding_blocks
                    {
                        // Trimmed like the other refills: in the endgame
                        // another worker may have landed these blocks since
                        // the list was cut. Past any that empty that way, so
                        // the refill this completion earned is not spent on
                        // nothing.
                        let mut batch = Vec::new();
                        while batch.is_empty() && sent_idx < batches.len() {
                            batch =
                                next_request_batch(&tracker, &mut batches, sent_idx, _src_idx)
                                    .await;
                            sent_idx += 1;
                        }
                        if !batch.is_empty() {
                            write_part_request_batch(&mut *writer, file_hash, &batch, needs_i64)
                                .await?;
                            push_outstanding_batch(&mut outstanding_ranges, &batch);
                            recent_requests.record(&batch);
                            ip_guard
                                .publish_in_flight(&outstanding_ranges, pipelined_next.as_ref())
                                .await;
                        }
                    } else if sent_idx >= batches.len()
                        && pipelined_next.is_none()
                        && !batches.is_empty()
                        && !pipeline_giveup_for_part
                    {
                        // CROSS-PART PIPELINE: every batch for the current
                        // part has been sent, but we're still receiving
                        // bytes. Pre-pick the next part and ship its first
                        // OP_REQUESTPARTS so the peer's send queue stays
                        // saturated through the part-N → part-(N+1)
                        // hand-off (no round-trip stall, no Hello/SecIdent
                        // reconnect).
                        //
                        // Gated on `!pipeline_giveup_for_part`: once we've
                        // already discovered there's no next part to
                        // pipeline (tail of the last queued part, all
                        // other parts in-progress on other sources, or
                        // download nearly complete), don't keep retrying
                        // on every batch completion. See declaration of
                        // `pipeline_giveup_for_part` for the full
                        // rationale.
                        //
                        // CRITICAL: pipeline the part the next iteration
                        // will actually pick — i.e. the next entry already
                        // in `part_queue`. Previously the pipelining asked
                        // chunk_selector for the "best" part, which can
                        // diverge from the queued order (especially in
                        // retry rounds where the queue holds 5-10
                        // pre-assigned parts). When that happened, the
                        // resume-state filter `pipelined_next.take().filter(
                        // |p| p.part_idx == part_idx)` discarded the
                        // pipelined state, the peer was still processing
                        // our pipelined OP_REQUESTPARTS for the wrong
                        // part, AND we sent fresh requests for the
                        // actually-next part — total in-flight requests
                        // exceeded SESSIONMAXTRANS (~9.4 MiB) and they
                        // sent OP_OUTOFPARTREQS, which is ordinary slot
                        // rotation rather than a queue-depth limit.
                        //
                        // Only fall back to chunk_selector when the queue
                        // is exhausted (initial single-part assignment
                        // case); in that path the new part also gets
                        // appended to `part_queue` so the resume picks it
                        // up. Either way, the pipelined `part_idx` is
                        // guaranteed to match the next iteration's
                        // `part_idx`.
                        let next_queued_part: Option<usize> = part_queue.get(queue_idx).copied();
                        let pipeline_target: Option<usize> = match next_queued_part {
                            Some(qp) => {
                                // Skip if it's already complete (race with
                                // another source); the next iteration's
                                // `is_part_complete` check would have
                                // skipped it anyway.
                                let still_needed = {
                                    let t = tracker.read().await;
                                    !t.is_part_complete(qp)
                                };
                                if still_needed {
                                    Some(qp)
                                } else {
                                    None
                                }
                            }
                            None => {
                                // Queue exhausted — extend it via the
                                // chunk_selector pick, same logic as the
                                // post-iteration dynamic-extend. The new
                                // part is appended to part_queue so the
                                // next iteration picks it up; the
                                // pipelined state will then match.
                                match pre_pipeline_next_part_ms(
                                    &chunk_sel,
                                    &tracker,
                                    &source_available,
                                    &control,
                                    &part_queue,
                                    peer_supports_large_files,
                                    _src_idx,
                                )
                                .await
                                {
                                    Some(part_idx) => {
                                        if !part_queue.contains(&part_idx) {
                                            part_queue.push(part_idx);
                                        }
                                        Some(part_idx)
                                    }
                                    None => None,
                                }
                            }
                        };

                        if let Some(target_part_idx) = pipeline_target {
                            let (target_blocks, _ps, _pe) =
                                compute_part_blocks_ms(&tracker, target_part_idx, _src_idx).await;
                            if target_blocks.is_empty() {
                                info!(
                                "DIAG: source {} ({}) cross-part pipeline target part {} has no remaining gaps — skipping",
                                _src_idx, addr, target_part_idx,
                            );
                            } else if !peer_supports_large_files
                                && target_blocks.iter().any(|&(_, end)| end > u32::MAX as u64)
                            {
                                // `pre_pipeline_next_part_ms` applies this
                                // filter, but the already-queued branch above
                                // only asks whether the part is still needed —
                                // so a part past 4 GiB could be pipelined to a
                                // peer that cannot address it. Skipping keeps
                                // the source on the parts it can actually
                                // serve, rather than pipelining a request it
                                // will answer with nothing.
                                info!(
                                "DIAG: source {} ({}) cannot address part {} past 4 GiB — not pipelining",
                                _src_idx, addr, target_part_idx,
                            );
                            } else {
                                let target_batches: Vec<Vec<(u64, u64)>> = target_blocks
                                    .chunks(blocks_per_packet)
                                    .map(|c| c.to_vec())
                                    .collect();
                                let target_needs_i64 = peer_supports_large_files
                                    && target_blocks.iter().any(|&(_, end)| end > u32::MAX as u64);

                                // Send only the FIRST block of the first
                                // batch (~180 KiB), not the whole 3-block
                                // batch. Just enough to mask the
                                // round-trip latency for the part-N →
                                // part-(N+1) hand-off without burning
                                // multiple slots in the peer's request
                                // queue. Remaining batches of the target
                                // are sent by the next iteration's
                                // normal max_outstanding loop.
                                let mut first_batch = target_batches[0].clone();
                                first_batch.truncate(1);
                                let pipelined_bytes: u64 =
                                    first_batch.iter().map(|(s, e)| e - s).sum();
                                let (req_payload, req_proto, req_op) = if target_needs_i64 {
                                    (
                                        build_request_parts_i64(file_hash, &first_batch),
                                        OP_EMULEPROT,
                                        OP_REQUESTPARTS_I64,
                                    )
                                } else {
                                    (
                                        build_request_parts(file_hash, &first_batch),
                                        OP_EDONKEYHEADER,
                                        OP_REQUESTPARTS,
                                    )
                                };
                                if let Err(e) = write_packet_async_ms(
                                    &mut *writer,
                                    req_proto,
                                    req_op,
                                    &req_payload,
                                )
                                .await
                                {
                                    info!(
                                    "DIAG: source {} ({}) cross-part pipeline send for part {} failed: {e:#} — falling back to non-pipelined hand-off",
                                    _src_idx, addr, target_part_idx,
                                );
                                } else {
                                    info!(
                                    "DIAG: source {} ({}) cross-part pipeline: pre-sent first block of part {} ({} bytes, {} blocks) while still receiving part {} (queue_idx_next={}, queue_len={})",
                                    _src_idx, addr, target_part_idx, pipelined_bytes,
                                    first_batch.len(), part_idx,
                                    queue_idx, part_queue.len(),
                                );
                                    ip_guard.claim(target_part_idx).await;
                                    recent_requests.record(&first_batch);
                                    // The pipelined state must reflect
                                    // exactly what bytes the peer will
                                    // send us next. We pipelined ONE
                                    // block; the resume path needs to
                                    // send the remainder. If batches[0]
                                    // had only 1 block, advance sent_idx
                                    // to 1; otherwise replace batches[0]
                                    // with the un-pipelined tail so the
                                    // resume "send batches[sent_idx..]"
                                    // loop covers it.
                                    let mut resume_batches = target_batches;
                                    let resume_sent_idx = if resume_batches[0].len() <= 1 {
                                        1
                                    } else {
                                        resume_batches[0] = resume_batches[0][1..].to_vec();
                                        0
                                    };
                                    pipelined_next = Some(PipelinedNext {
                                        part_idx: target_part_idx,
                                        all_blocks: target_blocks,
                                        batches: resume_batches,
                                        sent_idx: resume_sent_idx,
                                        needs_i64: target_needs_i64,
                                        outstanding_ranges: first_batch
                                            .iter()
                                            .copied()
                                            .map(|(s, e)| OutstandingRange::new(s, e))
                                            .collect(),
                                    });
                                    ip_guard
                                        .publish_in_flight(
                                            &outstanding_ranges,
                                            pipelined_next.as_ref(),
                                        )
                                        .await;
                                }
                            }
                        } else {
                            // Downgraded from info! to debug! and gated
                            // by the giveup flag below: in the prior
                            // build this fired ~30-50 Hz per source for
                            // the entire 10+ s tail of the last part of
                            // a download (terminals/31.txt). Useful as
                            // a once-per-part breadcrumb but never as
                            // a steady-state log line.
                            debug!(
                            "DIAG: source {} ({}) cross-part pipeline trigger fired for part {} (sent_idx={}/{}) but no eligible next part found (queue_idx={}, queue_len={}); marking pipeline as given up for this part",
                            _src_idx, addr, part_idx, sent_idx, batches.len(),
                            queue_idx, part_queue.len(),
                        );
                            // Suppress further trigger work for the rest
                            // of this part — there's no event in this
                            // per-part loop that would make a new part
                            // appear in `part_queue`.
                            pipeline_giveup_for_part = true;
                        }
                    }
                }

                // Also with nothing in flight. The count above assumes each
                // batch comes back whole, and a lost, expired or short
                // compressed block never does: the count stays short for
                // good, nothing refills, and after `DOWNLOADTIMEOUT_SECS` the
                // source is dropped with its slot.
                let drained = outstanding_ranges.is_empty() && sent_idx < batches.len();
                if drained {
                    blocks_received_in_current_req = 0;
                    completed_reqs = sent_idx;
                }
                if !expired.is_empty() || drained {
                    let mut sent_any = false;
                    while sent_idx < batches.len()
                        && outstanding_ranges.len() < max_outstanding_blocks
                    {
                        let batch =
                            next_request_batch(&tracker, &mut batches, sent_idx, _src_idx).await;
                        sent_idx += 1;
                        if batch.is_empty() {
                            continue;
                        }
                        write_part_request_batch(&mut *writer, file_hash, &batch, needs_i64)
                            .await?;
                        push_outstanding_batch(&mut outstanding_ranges, &batch);
                        recent_requests.record(&batch);
                        sent_any = true;
                    }
                    if sent_any || !expired.is_empty() {
                        ip_guard
                            .publish_in_flight(&outstanding_ranges, pipelined_next.as_ref())
                            .await;
                    }
                }

                let elapsed = speed_start.elapsed();
                if elapsed.as_millis() >= 2000 {
                    measured_speed =
                        (speed_bytes as u128 * 1000 / elapsed.as_millis().max(1)) as u64;
                    speed_bytes = 0;
                    speed_start = std::time::Instant::now();
                    emit_source!(
                        if conn_got_any_data {
                            "transferring"
                        } else {
                            "stalled"
                        },
                        None,
                        measured_speed
                    );
                }

                if last_periodic_save.elapsed() >= PERIODIC_SAVE_INTERVAL {
                    // CRITICAL: take the snapshot under the lock, then drop the
                    // lock BEFORE the disk write. Previously this held
                    // `tracker.read().await` across `atomic_write+fsync` —
                    // which blocked every writer trying to call `fill_range`
                    // for the duration of the fsync.
                    let snap = {
                        let t = tracker.read().await;
                        t.periodic_snapshot_for_save(PERIODIC_SAVE_INTERVAL)
                    };
                    // Synced after the snapshot, so every write the gap list
                    // counts was queued ahead of the fsync: a crash must not
                    // leave `.part.met` claiming bytes that never reached disk.
                    if let Some(snap) = snap {
                        match output.sync_data().await {
                            Ok(()) => super::part_tracker::save_snapshot_async(snap).await,
                            Err(e) => warn!(
                                "fsync before the periodic .part.met save failed (source {_src_idx}): {e}"
                            ),
                        }
                    }
                    last_periodic_save = std::time::Instant::now();
                }
            }

            // DIAG: log every receive-loop exit with the reason and the
            // counters so we can correlate "peer disappears after 1 chunk"
            // with the underlying cause (gap-list says complete, peer
            // signalled out_of_parts, etc.).
            let part_remaining_after: u64 = {
                let t = tracker.read().await;
                let (ps, pe) = t.part_range(part_idx);
                t.gap_list()
                    .iter()
                    .map(|&(gs, ge)| {
                        let s = gs.max(ps);
                        let e = ge.min(pe);
                        e.saturating_sub(s)
                    })
                    .sum()
            };
            info!(
            "DIAG: source {} ({}) receive-loop exit for part {}: reason={}, elapsed={:.2}s, chunks_for_part={}, bytes_for_part={}, bytes_for_other_parts={}, gap_bytes_in_part_at_entry={}, gap_bytes_in_part_after={}, sent_idx={}/{}, completed_reqs={}, peer_out={}, pipelined_now={:?}",
            _src_idx, addr, part_idx, exit_reason,
            receive_loop_started.elapsed().as_secs_f64(),
            chunks_received_this_part, bytes_received_this_part,
            bytes_received_for_other_parts,
            part_entry_gap_bytes, part_remaining_after,
            sent_idx, batches.len(), completed_reqs,
            peer_out_of_parts,
            pipelined_next.as_ref().map(|p| p.part_idx),
        );

            // Drop reassembly state for blocks this part will never finish.
            // Leaving a part mid-block is the ordinary exit — `is_part_complete`
            // fires whenever another source closes the last gap — and the
            // accumulator is session-scoped here (it has to be, for cross-part
            // pipelining), so abandoned fragments were invisible to every later
            // part and simply accumulated. At sixteen of them `append` starts
            // erroring, which propagates out and drops a peer that is actively
            // transferring; it then reconnects with a fresh accumulator and does
            // it again.
            //
            // Only `pipelined_next`'s ranges are still live here: the next
            // iteration rebinds `outstanding_ranges` from the pipeline rather
            // than carrying this part's leftovers forward, so keeping this
            // part's entries alive would retain exactly the fragments this is
            // meant to drop and defer the cleanup by a whole part — long enough
            // to still trip the sixteen-block ceiling.
            {
                let still_outstanding: std::collections::HashSet<u64> = pipelined_next
                    .iter()
                    .flat_map(|p| p.outstanding_ranges.iter().map(|range| range.start))
                    .collect();
                pending_compressed.retain_outstanding(|start| still_outstanding.contains(&start));
            }

            if peer_out_of_parts {
                let snap = {
                    let mut t = tracker.write().await;
                    ip_guard.release_locked(part_idx, &mut t);
                    t.snapshot_for_save()
                };
                spawn_save_snapshot(snap).await;
                continue;
            }

            // Guard against duplicate/overlapping blocks that satisfied the
            // byte budget without actually closing all gaps in this part.
            {
                let t = tracker.read().await;
                let (ps, pe) = t.part_range(part_idx);
                let part_has_gaps = t.gap_list().iter().any(|&(gs, ge)| gs < pe && ge > ps);
                if part_has_gaps {
                    debug!(
                    "Source {} part {} byte budget met but gaps remain — peer likely sent duplicate blocks, marking for retry",
                    _src_idx, part_idx
                );
                    drop(t);
                    let snap = {
                        let mut t = tracker.write().await;
                        ip_guard.release_locked(part_idx, &mut t);
                        t.snapshot_for_save()
                    };
                    save_snapshot_now(snap, "mismatched part").await;
                    continue;
                }
            }

            // Verify part hash before marking complete
            let mut hashed_generation: u64 = 0;
            let mut aich_wait_desynced = false;
            let part_hash_outcome = {
                // Copied out under a short read, so the guard drops here.
                //
                // It used to be held for the whole of this block, which spans
                // the MD4 read (a 300 s budget) and the AICH round-trip (8 s).
                // tokio's `RwLock` is write-preferring, so one source parked
                // in that wait blocked a second source's
                // `install_verified_part_hashes` write — and every other
                // source's hashset read then queued behind that writer for the
                // duration. Not a deadlock (nothing takes `tracker` before
                // this lock), but a self-inflicted multi-second stall of the
                // hashset stage across every source worker.
                let expected_part_hash = {
                    let ph = shared_part_hashes.read().await;
                    ph.get(part_idx).copied()
                };
                if let Some(expected_hash) = expected_part_hash {
                    let t = tracker.read().await;
                    let (ps, pe) = t.part_range(part_idx);
                    let part_len = (pe - ps) as usize;
                    hashed_generation = t.part_content_generation(part_idx);
                    drop(t);

                    // Read + MD4 in one writer-thread round-trip: the hash
                    // never runs on an async worker, and there's no second
                    // file-lock acquisition (the writer thread serializes us
                    // anyway).
                    let (part_data, actual_hash) = output
                        .hash_part_md4(ps, part_len)
                        .await
                        .map_err(|e| anyhow::anyhow!("part hash read at {ps}: {e}"))?;

                    if actual_hash != expected_hash {
                        let part_data = std::sync::Arc::new(part_data);
                        let (aich_root, aich_leaves) =
                            super::aich::part_aich_summary_blocking(part_data.clone())
                                .await
                                .unwrap_or(([0u8; 20], 0));
                        warn!(
                        "Multi-source part {} hash mismatch from source {}! expected={} got={}, part_aich_root={}, {} AICH leaves",
                        part_idx,
                        _src_idx,
                        hex::encode(expected_hash),
                        hex::encode(actual_hash),
                        hex::encode(aich_root),
                        aich_leaves,
                    );

                        let mut recovery_bytes: Option<Vec<u8>> =
                            aich_recovery_data.as_ref().map(|(_, d)| d.clone());
                        // Recovery was actually tried: data was in hand, or
                        // this peer answered our request. Only then is a part
                        // left whole a failed recovery; one never asked for
                        // (no AICH support, this peer already tried, the
                        // write failed) used to be counted too, and three
                        // such counts switched AICH off for the part, so a
                        // single bad block cost the whole part.
                        let mut aich_attempted = recovery_bytes.is_some();
                        let master_opt = *shared_aich_master.master.read().await;
                        if let Some(master_hash) = master_opt {
                            if recovery_bytes.is_none()
                                && peer_supports_aich
                                && !stream_maybe_desynced
                            {
                                let aich_should_try = if let std::net::IpAddr::V4(v4) = addr.ip() {
                                    if let Some(ref pending) = aich_pending {
                                        if let Ok(map) = pending.read() {
                                            match map.get(&(*file_hash, part_idx as u32)) {
                                                Some((failed_ips, retry_count)) => {
                                                    !failed_ips.contains(&v4) && *retry_count < 3
                                                }
                                                None => true,
                                            }
                                        } else {
                                            true
                                        }
                                    } else {
                                        true
                                    }
                                } else {
                                    true
                                };

                                if aich_should_try {
                                    let mut aich_req = Vec::with_capacity(38);
                                    aich_req.extend_from_slice(file_hash);
                                    aich_req.extend_from_slice(&(part_idx as u16).to_le_bytes());
                                    aich_req.extend_from_slice(&master_hash);
                                    if let Err(e) = write_packet_async_ms(
                                        &mut *writer,
                                        OP_EMULEPROT,
                                        OP_AICHREQUEST,
                                        &aich_req,
                                    )
                                    .await
                                    {
                                        debug!("Failed to send OP_AICHREQUEST: {e}");
                                    } else {
                                        debug!("Sent OP_AICHREQUEST for part {part_idx}, waiting for answer");
                                        match wait_for_aich_recovery_answer_ms(
                                            &mut *reader,
                                            file_hash,
                                            part_idx,
                                            master_hash,
                                            &mut read_ahead,
                                        )
                                        .await
                                        {
                                            AichAnswerOutcome::Recovered(data) => {
                                                aich_attempted = true;
                                                recovery_bytes = Some(data);
                                            }
                                            AichAnswerOutcome::NotAvailable => {
                                                aich_attempted = true;
                                            }
                                            // The reader may be parked
                                            // mid-packet, so anything we read
                                            // next would be payload bytes
                                            // parsed as a header. End the
                                            // source instead of corrupting the
                                            // rest of the session with it —
                                            // but only after the mismatch
                                            // below has reopened the part.
                                            // Bailing here left a part whose
                                            // MD4 had just failed gapless and
                                            // unverified, so no source would
                                            // fetch it again.
                                            AichAnswerOutcome::StreamDesynced => {
                                                stream_maybe_desynced = true;
                                                aich_wait_desynced = true;
                                            }
                                        }
                                    }
                                } else {
                                    debug!("Skipping OP_AICHREQUEST for part {part_idx}: source already tried or retries exhausted");
                                }
                            }

                            let mut narrowed = false;
                            let mut superseded = false;
                            if let Some(rec) = recovery_bytes.take() {
                                if let Some(corrupt) =
                                    super::aich::corrupt_blocks_from_aich_recovery_blocking(
                                        master_hash,
                                        rec,
                                        part_idx,
                                        part_data.clone(),
                                        part_len,
                                        file_size,
                                    )
                                    .await
                                {
                                    if !corrupt.is_empty() {
                                        let bad_ranges: Vec<(u64, u64)> = corrupt
                                            .iter()
                                            .map(|&bi| {
                                                let gs = ps
                                                    + bi as u64
                                                        * super::aich::AICH_BLOCK_SIZE as u64;
                                                let ge = (gs
                                                    + super::aich::AICH_BLOCK_SIZE as u64)
                                                    .min(ps + part_len as u64);
                                                (gs, ge)
                                            })
                                            .collect();
                                        let invalidated: u64 =
                                            bad_ranges.iter().map(|&(gs, ge)| ge - gs).sum();
                                        // Blame the blocks before they are re-fetched,
                                        // which hands their ranges to the next sender.
                                        // eMule reports them here too (`CorruptedData`).
                                        // Unreported, a source corrupting one block
                                        // was asked for it again without end and never
                                        // banned. No sender hash: this connection
                                        // finished the part but need not have sent
                                        // the bad block, so only the blackbox's
                                        // per-address attribution applies.
                                        let corrupted_events = reserve_download_events(
                                            event_tx.as_ref(),
                                            bad_ranges.len(),
                                        )
                                        .await;
                                        let snap = {
                                            let mut t = tracker.write().await;
                                            if t.part_verdict_superseded(part_idx, hashed_generation) {
                                                superseded = true;
                                                None
                                            } else {
                                                for &(gs, ge) in &bad_ranges {
                                                    t.invalidate_range(gs, ge);
                                                }
                                                send_reserved_download_events(
                                                    corrupted_events,
                                                    bad_ranges.iter().map(|&(gs, ge)| {
                                                        DownloadEvent::PartCorrupted {
                                                            file_hash: *file_hash,
                                                            part_start: gs,
                                                            part_end: ge,
                                                            sender_user_hash: None,
                                                        }
                                                    }),
                                                );
                                                Some(t.snapshot_for_save())
                                            }
                                        };
                                        if let Some(snap) = snap {
                                            save_snapshot_now(snap, "AICH narrowed").await;
                                            let _ = progress_tx
                                                .send((_src_idx, -(invalidated as i64)))
                                                .await;
                                            info!(
                                            "AICH narrowed part {} to {} bad 180KiB block(s), ~{} bytes to re-fetch",
                                            part_idx,
                                            corrupt.len(),
                                            invalidated
                                        );
                                            narrowed = true;
                                        }
                                    }
                                }
                            }

                            if superseded {
                                PartHashOutcome::Superseded
                            } else if narrowed {
                                PartHashOutcome::AichNarrowed
                            } else {
                                // A wait we abandoned mid-packet says nothing
                                // about what this peer can recover.
                                if let (true, false, std::net::IpAddr::V4(v4)) =
                                    (aich_attempted, aich_wait_desynced, addr.ip())
                                {
                                    if let Some(ref etx) = event_tx {
                                        let _ = etx
                                            .send(DownloadEvent::AichRecoveryFailed {
                                                file_hash: *file_hash,
                                                part_index: part_idx as u32,
                                                failed_ip: v4,
                                            })
                                            .await;
                                    }
                                }
                                // D15: subtract only the bytes for THIS part,
                                // not the whole session total. Subtracting
                                // total_received over-rewinds progress and
                                // breaks stall detection.
                                let _ = progress_tx.try_send((_src_idx, -(part_len as i64)));
                                PartHashOutcome::Mismatch
                            }
                        } else {
                            let _ = progress_tx.try_send((_src_idx, -(part_len as i64)));
                            PartHashOutcome::Mismatch
                        }
                    } else {
                        debug!(
                            "Multi-source part {} hash verified OK (source {})",
                            part_idx, _src_idx
                        );
                        PartHashOutcome::Verified
                    }
                } else {
                    PartHashOutcome::Unverified
                }
            };

            match part_hash_outcome {
                PartHashOutcome::AichNarrowed => {
                    let snap = {
                        let mut t = tracker.write().await;
                        ip_guard.release_locked(part_idx, &mut t);
                        t.snapshot_for_save()
                    };
                    save_snapshot_now(snap, "AICH narrowed completion").await;
                    // The pending bucket includes bytes from the AICH-invalidated
                    // blocks. Drop the whole part conservatively so those bytes
                    // cannot be credited if the retained ranges plus a later
                    // re-fetch eventually verify.
                    per_part_credit.remove(&part_idx);
                    continue;
                }
                PartHashOutcome::Verified => {
                    // Durability before persisting verified bits: otherwise a
                    // crash can leave .part.met claiming verified while .part
                    // data is still only in the page cache, and uploads would
                    // serve that range (T5).
                    if let Err(e) = output.sync_data().await {
                        warn!(
                            "pre-verification fsync failed for part {part_idx} (source {_src_idx}): {e}"
                        );
                        let snap = {
                            let mut t = tracker.write().await;
                            ip_guard.release_locked(part_idx, &mut t);
                            t.snapshot_for_save()
                        };
                        save_snapshot_now(snap, "fsync failed before verify persist").await;
                        per_part_credit.remove(&part_idx);
                        continue;
                    }
                    // Re-check under the lock that the bytes this MD4 was taken
                    // over are still the bytes on disk.
                    //
                    // Several sources verify the same part by design, and the
                    // hash above was computed with no lock held, across an fsync
                    // and — on the mismatch path — an 8s AICH wait. In that
                    // window another source can find corruption and reopen a
                    // gap, or take the `Mismatch` arm and `mark_incomplete` the
                    // whole part. `mark_complete` is an unconditional
                    // `fill_range`, so committing regardless erased that repair
                    // and then flagged the part verified over bytes nobody had
                    // hashed in their current state.
                    //
                    // That does not stay local: the flag is persisted
                    // immediately, survives restart, and is what
                    // `is_range_safe_to_serve` gates on — so the unchecked bytes
                    // are advertised and uploaded to peers as MD4-verified.
                    //
                    // Note the part is gap-free by the precondition above, so in
                    // the ordinary case this check passes and `mark_complete`
                    // was always a no-op. It only ever *did* anything in exactly
                    // the case where it must not.
                    let committed = {
                        let mut t = tracker.write().await;
                        let (ps, pe) = t.part_range(part_idx);
                        let reopened = t.gap_list().iter().any(|&(gs, ge)| gs < pe && ge > ps)
                            || t.part_content_generation(part_idx) != hashed_generation;
                        if reopened {
                            ip_guard.release_locked(part_idx, &mut t);
                            None
                        } else {
                            // Several sources hash a shared part; only the one
                            // that flips the flag reports it.
                            let newly_verified = !t.is_part_verified(part_idx);
                            t.mark_complete(part_idx);
                            // Flip the persistent verified flag so the upload
                            // path can serve this range (is_range_safe_to_serve).
                            t.set_part_verified(part_idx);
                            ip_guard.release_locked(part_idx, &mut t);
                            Some((ps, pe, t.snapshot_for_save(), newly_verified))
                        }
                    };
                    let Some((ps, pe, snap, newly_verified)) = committed else {
                        warn!(
                            "Multi-source part {part_idx} was repaired by another source while \
                             this one verified it; re-hashing instead of marking it verified"
                        );
                        per_part_credit.remove(&part_idx);
                        continue;
                    };
                    save_snapshot_now(snap, "verified part").await;
                    // D12: flush accumulated bytes to the credit ledger now
                    // that this peer's contribution went into a verified part.
                    // Per-part bucket: only credit bytes that landed in
                    // THIS verified part. With cross-part pipelining the
                    // pending map may also hold bytes for part N+1 that
                    // are still in flight; those stay until N+1 verifies.
                    if let Some(verified_bytes) = per_part_credit.remove(&part_idx) {
                        if verified_bytes > 0 {
                            if let Some(cm) = &credit_mgr {
                                let mut cm = cm.write().await;
                                cm.add_downloaded(
                                    peer_user_hash,
                                    CreditManager::ident_ip_of(addr),
                                    verified_bytes,
                                );
                                // Name the row these bytes just created.
                                //
                                // The download side learns the peer's Hello
                                // name and client software across seven
                                // different connect paths (plain, obfuscated,
                                // callback, Ember-Hello, …), all of which have
                                // converged into `src_peer_name` /
                                // `src_client_software` by the time bytes
                                // verify. Recording it here rather than at
                                // each of those sites covers them all, under
                                // a lock this path already holds — and it
                                // names exactly the peers that end up with a
                                // durable ledger row, since `downloaded > 0`
                                // is what keeps a record past the
                                // `clients.met` filter.
                                //
                                // Without this, a peer we only ever download
                                // from stayed a bare 32-character hash in
                                // Known eD2K Peers: the upload handler was
                                // the only thing recording identity, and it
                                // never sees a peer that does not ask us for
                                // anything.
                                cm.note_client_identity(
                                    peer_user_hash,
                                    Some(addr.ip()),
                                    &src_peer_name,
                                    &src_client_software,
                                );
                            }
                        }
                    }
                    if let (true, Some(etx)) = (newly_verified, event_tx.as_ref()) {
                        let _ = etx
                            .send(DownloadEvent::PartVerified {
                                file_hash: *file_hash,
                                part_start: ps,
                                part_end: pe,
                                sender_user_hash: Some(peer_user_hash),
                            })
                            .await;
                    }
                }
                PartHashOutcome::Superseded => {
                    {
                        let mut t = tracker.write().await;
                        ip_guard.release_locked(part_idx, &mut t);
                    }
                    per_part_credit.remove(&part_idx);
                    info!(
                        "Multi-source part {part_idx}: another source changed or verified it \
                         while source {_src_idx} was hashing; discarding this source's verdict"
                    );
                    continue;
                }
                PartHashOutcome::Mismatch => {
                    // D12: drop the per-part credit bucket for THIS part —
                    // the peer sent data that didn't verify, so no credit
                    // accrues for this part. With cross-part pipelining
                    // we leave other parts' buckets intact (they verify
                    // independently).
                    let credited = per_part_credit.remove(&part_idx).unwrap_or(0);
                    let corrupted_event = reserve_download_events(event_tx.as_ref(), 1).await;
                    let (snap, superseded) = {
                        let mut t = tracker.write().await;
                        let (ps, pe) = t.part_range(part_idx);
                        // D15: the inner verification block has already sent a
                        // progress correction for this part (using part_len);
                        // don't double-subtract here.
                        let superseded = t.part_verdict_superseded(part_idx, hashed_generation);
                        if !superseded {
                            t.mark_incomplete(part_idx);
                            send_reserved_download_events(
                                corrupted_event,
                                std::iter::once(DownloadEvent::PartCorrupted {
                                    file_hash: *file_hash,
                                    part_start: ps,
                                    part_end: pe,
                                    sender_user_hash: corrupt_part_sender(
                                        credited,
                                        pe - ps,
                                        peer_user_hash,
                                    ),
                                }),
                            );
                        }
                        ip_guard.release_locked(part_idx, &mut t);
                        (t.snapshot_for_save(), superseded)
                    };
                    spawn_save_snapshot(snap).await;
                    let _ = progress_tx.try_send((_src_idx, 0i64));
                    if superseded {
                        info!(
                            "Multi-source part {part_idx}: another source changed or verified it \
                             while source {_src_idx} was hashing; not blaming this source"
                        );
                    } else {
                        mismatched_here.insert(part_idx);
                    }
                }
                PartHashOutcome::Unverified => {
                    let snap = {
                        let mut t = tracker.write().await;
                        ip_guard.release_locked(part_idx, &mut t);
                        t.snapshot_for_save()
                    };
                    spawn_save_snapshot(snap).await;
                }
            }
            if aich_wait_desynced {
                anyhow::bail!("AICH recovery wait left the stream desynchronized");
            }

            // Dynamically select the next part if we have a shared chunk selector.
            //
            // CRITICAL: keep the TCP session alive across multiple parts. If
            // we can't find a fresh part this loop iteration the source
            // disconnects and we have to redo the full Hello/SecIdent
            // handshake (and the peer's `FILEREASKTIME` may force us to
            // wait minutes before they accept us again — visibly: "DONE,
            // speed → 0, reconnect, next part").
            //
            // Two-stage selection:
            //   1. Strict: pick a part that NO source is currently
            //      downloading (rarest-first, anti-herding). This is the
            //      preferred outcome.
            //   2. Fallback: if every remaining incomplete part is already
            //      in_progress on some other source, pile onto one of them.
            //      This is `MAX_SOURCES_PER_PART`-style behaviour matching
            //      the initial-assignment phase (which already allows up to
            //      5 sources per part). The byte-level gap tracker stops
            //      duplicate writes — source B will request only the still-
            //      empty ranges of part X via `tracker.gap_list()`, so the
            //      wasted-bandwidth cost is bounded to the blocks in flight
            //      at the exact moment of the request.
            //
            // Parts already in the queue are passed over: picking one of them
            // added nothing, and the session ended with the peer still
            // holding parts we need.
            if chunk_sel.is_some() {
                if tracker.read().await.remaining_count() == 0 {
                    break;
                }
                let next_part = next_session_part(
                    &chunk_sel,
                    &tracker,
                    &source_available,
                    &control,
                    &part_queue,
                    &mismatched_here,
                )
                .await;
                if let Some(next) = next_part {
                    part_queue.push(next);
                    // Add THIS source's claim on top of whatever another
                    // source already holds. Claims are refcounted, so the
                    // first of the two to tear down decrements to a
                    // still-nonzero count and the part correctly stays
                    // "in progress" for the one still transferring.
                    ip_guard.claim(next).await;
                } else {
                    // No remaining part is reachable from this source
                    // (the peer's `available_parts` doesn't intersect the
                    // not-yet-complete set). Genuinely nothing left to do
                    // here — let the loop fall through to the natural
                    // `OP_END_OF_DOWNLOAD` exit.
                    let (cur_remaining, cur_in_progress_count, cur_avail_intersect) = {
                        let t = tracker.read().await;
                        let r = t.remaining_count();
                        let ip_count = t.in_progress_part_count();
                        let intersect = if source_available.is_empty() {
                            r
                        } else {
                            (0..t.part_count)
                                .filter(|&i| {
                                    !t.is_part_complete(i)
                                        && source_available.get(i).copied().unwrap_or(false)
                                })
                                .count()
                        };
                        (r, ip_count, intersect)
                    };
                    info!(
                    "DIAG: source {} ({}) dynamic-extend found NO next part after part {}: remaining={}, in_progress_globally={}, peer-available-intersect-incomplete={}, source_available_len={}, queue=[{}], pipelined={:?}",
                    _src_idx, addr, part_idx,
                    cur_remaining, cur_in_progress_count, cur_avail_intersect,
                    source_available.len(),
                    part_queue.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","),
                    pipelined_next.as_ref().map(|p| p.part_idx),
                );
                }
            }
        }
        // DIAG: per-part loop exited (queue exhausted or peer_out_of_parts).
        // This used to be a silent path — the function returned Ok(()) with
        // nothing in the log to explain why the source disconnected.
        info!(
        "DIAG: source {} ({}) per-part loop exit: queue_idx={}/{}, peer_out_of_parts={}, src_transferred={}, queue=[{}], pipelined={:?}",
        _src_idx, addr,
        queue_idx, part_queue.len(), peer_out_of_parts,
        src_transferred,
        part_queue.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","),
        pipelined_next.as_ref().map(|p| p.part_idx),
    );

        // A part this session already worked can reopen behind it: AICH
        // narrowing gives back its bad blocks, another source's MD4 failure
        // reopens it, or a dropped request leaves a gap. Those paths move on
        // without putting it back, so a source that could fill the gap ended
        // with `OP_END_OF_DOWNLOAD` and had to queue again for its slot. Each
        // part comes back once per session, and never one whose MD4 failed on
        // this source's own data.
        if !peer_out_of_parts
            && !stream_maybe_desynced
            && queue_idx >= part_queue.len()
            && pipelined_next.is_none()
        {
            let reopened: Vec<usize> = {
                let t = tracker.read().await;
                let mut seen: HashSet<usize> = HashSet::new();
                part_queue
                    .iter()
                    .copied()
                    .filter(|&p| seen.insert(p))
                    .filter(|p| !requeued_reopened.contains(p) && !mismatched_here.contains(p))
                    .filter(|&p| p < t.part_count && !t.is_part_complete(p))
                    .filter(|&p| {
                        source_available.is_empty()
                            || source_available.get(p).copied().unwrap_or(false)
                    })
                    .collect()
            };
            if !reopened.is_empty() {
                info!(
                    "DIAG: source {} ({}) taking back reopened part(s) [{}] instead of ending the session",
                    _src_idx,
                    addr,
                    reopened.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","),
                );
                for p in reopened {
                    requeued_reopened.insert(p);
                    part_queue.push(p);
                    ip_guard.claim(p).await;
                }
                continue 'session_loop;
            }
            // Whichever way the per-part loop ended, a peer that still holds
            // a part we need is given it rather than `OP_END_OF_DOWNLOAD`.
            // Each pass adds a part the queue does not hold yet, so this ends.
            if let Some(next) = next_session_part(
                &chunk_sel,
                &tracker,
                &source_available,
                &control,
                &part_queue,
                &mismatched_here,
            )
            .await
            {
                info!(
                    "DIAG: source {} ({}) queue ran out; taking part {} it still holds instead of ending the session",
                    _src_idx, addr, next,
                );
                part_queue.push(next);
                ip_guard.claim(next).await;
                continue 'session_loop;
            }
        }

        // In-session re-queue: only attempt when the per-part loop exited
        // because the peer hit their SESSIONMAXTRANS cap (sent
        // OP_OUTOFPARTREQS). For any other exit reason the queue is
        // genuinely exhausted (no more parts this peer can serve) and
        // re-queueing would just stall.
        if !peer_out_of_parts || stream_maybe_desynced {
            break 'session_loop;
        }
        // Verify there's still work for this peer to do before we burn
        // ~90s of TCP+IO waiting in their queue. If every remaining part
        // is either complete or unavailable on this peer, exit cleanly.
        let work_remaining = {
            let t = tracker.read().await;
            if t.all_complete() {
                false
            } else if source_available.is_empty() {
                t.remaining_count() > 0
            } else {
                (0..t.part_count).any(|i| {
                    !t.is_part_complete(i) && source_available.get(i).copied().unwrap_or(false)
                })
            }
        };
        if !work_remaining {
            info!(
            "DIAG: source {} ({}) OUTOFPARTREQS but no remaining parts available from this peer — closing cleanly",
            _src_idx, addr,
        );
            break 'session_loop;
        }
        // Cap re-queue wait at the configured slot wait but never less
        // than 60s (eMule's queue rotation interval is typically 30-120s
        // depending on peer load and our queue position).
        let requeue_timeout_secs = queue_wait_secs.clamp(60, 180);
        info!(
        "DIAG: source {} ({}) attempting in-session re-queue after OUTOFPARTREQS (timeout={}s, src_transferred={})",
        _src_idx, addr, requeue_timeout_secs, src_transferred,
    );
        // Briefly transition to "queued" status while we wait. The
        // active/queued counts mirror the UI state; without this the
        // user would see the source as "active" while it sits idle in
        // the peer's queue.
        if _active_guard.armed {
            _active_guard.armed = false;
            active_count.fetch_sub(1, Ordering::Relaxed);
        }
        queued_count.fetch_add(1, Ordering::Relaxed);
        queued_guard.armed = true;
        // Zero for the same reason the counters were just moved: reporting the
        // last measured rate here put a live-looking speed on a row the lines
        // above went out of their way to stop presenting as active.
        emit_source!("queued", None, 0u64);
        peer_conn.held.set_awaiting_grant(true);

        // Release every claim the outgoing queue still holds before waiting in
        // the peer's queue. Claims are taken for parts pushed onto
        // `part_queue` ahead of time — the stale-skip extend, the cross-part
        // pipeline target, the post-verify dynamic extend — but every release
        // site only ever releases the *current* `part_idx`, so a queued-ahead
        // claim is released only when the loop reaches that entry. Held
        // through the wait, they kept `all_complete_and_settled()` false for
        // up to `requeue_timeout_secs` after other sources finished the file,
        // and replacing the queue wholesale on promotion meant they stayed in
        // `ip_guard.active` until the task exited — and eMule's
        // `SESSIONMAXTRANS` makes this rotation fire about once per part.
        //
        // The cost was not just memory: `in_progress_flags()` then reports
        // parts nobody is pulling, so the strict pass of `select_part` rejects
        // them and the engine falls through to the relaxed fallback —
        // defeating the very anti-herding mechanism the claims exist for.
        //
        // `queue_idx` is incremented before the `peer_out_of_parts` break, so
        // the entry that break consumed without processing is at
        // `queue_idx - 1`. Starting one earlier covers it; on the paths where
        // that part *was* processed the extra release is a no-op, because
        // `release_locked` only acts while this guard still holds the claim.
        {
            let mut t = tracker.write().await;
            for &stale in part_queue.iter().skip(queue_idx.saturating_sub(1)) {
                ip_guard.release_locked(stale, &mut t);
            }
            if let Some(pending) = pipelined_next.as_ref() {
                ip_guard.release_locked(pending.part_idx, &mut t);
            }
        }

        let requeue_outcome =
            try_in_session_requeue(&mut *reader, file_hash, requeue_timeout_secs, &control, &tracker).await;

        match requeue_outcome {
            InSessionRequeueResult::Promoted => {
                peer_conn.held.set_awaiting_grant(false);
                set_queued_at_peer(false);
                // Peer gave us a fresh slot on the same TCP connection.
                // Reset per-session state and re-enter the per-part
                // loop.  pipelined_next / per_part_credit stay because
                // any in-flight bytes still belong to this peer's
                // credit ledger; queue_idx and pipelined_next are reset
                // so we don't try to consume stale state from the
                // previous session.
                queued_guard.armed = false;
                queued_count.fetch_sub(1, Ordering::Relaxed);
                active_count.fetch_add(1, Ordering::Relaxed);
                _active_guard.armed = true;
                emit_source!("transferring", None, measured_speed);
                info!(
                "DIAG: source {} ({}) re-promoted in-session after OUTOFPARTREQS — saved Hello/SecIdent reconnect, resuming downloads",
                _src_idx, addr,
            );
                peer_out_of_parts = false;
                queue_idx = 0;
                pipelined_next = None;
                // Reset the speed-measurement window so the post-rotation
                // throughput emits a fresh `transferring` rate instead of
                // averaging in the dead time we spent waiting for the
                // queue.
                speed_start = std::time::Instant::now();
                speed_bytes = 0;
                // Recompute a fresh seed for part_queue. The cross-part
                // pipeline + post-iteration dynamic-extend will grow it
                // from there.
                part_queue = seed_fresh_part_queue_after_requeue(
                    &chunk_sel,
                    &tracker,
                    &source_available,
                    &control,
                )
                .await;
                if part_queue.is_empty() {
                    info!(
                    "DIAG: source {} ({}) re-promoted but no part this peer can serve remains — closing cleanly",
                    _src_idx, addr,
                );
                    break 'session_loop;
                }
                info!(
                "DIAG: source {} ({}) re-promoted; seeded fresh queue=[{}] (cross-part pipeline + dynamic extend will grow it)",
                _src_idx, addr,
                part_queue.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","),
            );
                continue 'session_loop;
            }
            InSessionRequeueResult::Timeout(reason) => {
                info!(
                    "DIAG: source {} ({}) in-session re-queue timed out: {} — closing TCP",
                    _src_idx, addr, reason,
                );
                ended_on_queue = true;
                break 'session_loop;
            }
            InSessionRequeueResult::FileComplete => {
                info!(
                    "DIAG: source {} ({}) file completed during in-session re-queue — closing TCP",
                    _src_idx, addr,
                );
                set_queued_at_peer(false);
                break 'session_loop;
            }
            InSessionRequeueResult::NoFile => {
                info!(
                    "DIAG: source {} ({}) no longer has the file (FileNotFound while queued)",
                    _src_idx, addr,
                );
                set_queued_at_peer(false);
                if queued_guard.armed {
                    queued_guard.armed = false;
                    queued_count.fetch_sub(1, Ordering::Relaxed);
                }
                // Worded as the transfer loop's, which `classify_error`
                // files as the peer no longer having the file.
                anyhow::bail!("peer does not have the file any more (FileNotFound while queued)");
            }
            InSessionRequeueResult::Disconnected(reason) => {
                info!(
                    "DIAG: source {} ({}) in-session re-queue lost TCP: {} — exiting",
                    _src_idx, addr, reason,
                );
                // No point in OP_END_OF_DOWNLOAD — the socket is gone.
                // Decrement queued counter (active was already reset).
                if queued_guard.armed {
                    queued_guard.armed = false;
                    queued_count.fetch_sub(1, Ordering::Relaxed);
                }
                // The uploader still holds us on its queue (it re-queued us
                // when it sent OP_OUTOFPARTREQS), so this is a queue state,
                // not a source failure.
                anyhow::bail!(
                    "stage:queue_detached connection lost while queued after OutOfPartReqs: {reason}"
                );
            }
        }
    } // end 'session_loop

    // Signal the uploader that we're done. eMule counts a payload without the
    // file hash as a failed file request (ListenSocket.cpp OP_END_OF_DOWNLOAD
    // -> CheckFailedFileIdReqs).
    write_packet_async_ms(&mut *writer, OP_EDONKEYHEADER, OP_END_OF_DOWNLOAD, file_hash)
        .await
        .ok();

    // Four different endings reach here and they are not the same event: the
    // source delivered the parts it was given, or its queue was exhausted with
    // nothing it could serve, or the peer ran out of part requests and had
    // nothing left for us, or the in-session re-queue timed out waiting for a
    // slot. All four reported "completed", which the UI renders as "Done" — so a
    // peer that had handed over nothing at all, and a peer whose wait for a slot
    // simply expired, both read as having finished their work.
    //
    // That is also why it survived a restart and looked like remembered state:
    // nothing is persisted, so on every launch these sources reconnected, found
    // nothing to serve, and reported "Done" again within seconds.
    //
    // `src_transferred` is what this source actually contributed, so it settles
    // which ending this was without any new bookkeeping.
    //
    // What the ending means for asking the peer again is set apart: still on
    // its queue, holding nothing we need, or neither.
    let session_end = if ended_on_queue {
        SessionEnd::Queued
    } else {
        set_queued_at_peer(false);
        let t = tracker.read().await;
        let peer_has_needed = (0..t.part_count).any(|p| {
            !t.is_part_complete(p)
                && !mismatched_here.contains(&p)
                && (source_available.is_empty()
                    || source_available.get(p).copied().unwrap_or(false))
        });
        if t.all_complete() || peer_has_needed {
            SessionEnd::Finished
        } else {
            SessionEnd::NoNeededParts
        }
    };
    if session_end == SessionEnd::Queued {
        emit_source!("queued", None, 0u64);
    } else if src_transferred > 0 {
        emit_source!("completed", None, 0u64);
    } else {
        emit_source!("no_needed_parts", None, 0u64);
    }

    // Wire-learned availability is released by `_wire_avail_guard` on the way
    // out, whichever exit this source takes. Sources with pre-existing
    // availability are decremented by the spawning closure instead.

    info!(
        "DIAG: source {} ({}) download_parts_from_source returning {:?}: src_transferred={}, per_part_credit_remaining={:?}",
        _src_idx, addr, session_end, src_transferred, per_part_credit,
    );

    Ok(session_end)
}

/// Releases a source's wire-learned availability contribution when the source
/// task ends, by any route.
///
/// The matching `remove_source` used to sit at the bottom of
/// `download_parts_from_source`, reachable only on the clean `Ok(())` return.
/// Every ordinary ending — peer queue full, upload-slot timeout, queue
/// detach, connection lost while queued, any `?` in the transfer loop —
/// skipped it, so `part_frequency` and `total_sources` grew monotonically.
/// `select_part` scores parts as `zone * 1000 + active_bonus +
/// completion_score + freq`, so once the leaked frequencies exceeded a few
/// hundred they swamped the 50-point active bonus and the 0-100 completion
/// score: the download stopped preferring nearly-finished parts, kept opening
/// new ones, and few ever verified — which also keeps partial-file sharing
/// near zero, since only verified parts are advertised.
struct WireAvailabilityGuard {
    chunk_sel: Option<Arc<RwLock<ChunkSelector>>>,
    avail: Option<Vec<bool>>,
    drop_tx: Option<DropReleaseTx>,
}

impl WireAvailabilityGuard {
    /// Hold the bitmap a source task's spawner counted into `chunk_sel`, so a
    /// task that panics or is aborted still uncounts it.
    fn counted(
        chunk_sel: &Arc<RwLock<ChunkSelector>>,
        avail: Vec<bool>,
        drop_tx: &DropReleaseTx,
    ) -> Self {
        Self {
            chunk_sel: (!avail.is_empty()).then(|| chunk_sel.clone()),
            avail: Some(avail),
            drop_tx: Some(drop_tx.clone()),
        }
    }

    /// Uncount now, before whatever the task does next.
    async fn release(mut self) {
        if let (Some(chunk_sel), Some(avail)) = (self.chunk_sel.take(), self.avail.take()) {
            chunk_sel.write().await.remove_source(&avail);
        }
    }
}

impl Drop for WireAvailabilityGuard {
    fn drop(&mut self) {
        let (Some(chunk_sel), Some(avail)) = (self.chunk_sel.take(), self.avail.take()) else {
            return;
        };
        if let Some(tx) = self.drop_tx.take() {
            if tx.send(DropReleaseOp::Frequency(avail.clone())).is_ok() {
                return;
            }
        }
        release_chunk_frequency(chunk_sel, avail);
    }
}

/// Remember a freshly discovered source unless the list already holds one for
/// the same endpoint.
///
/// Deduping on the way in, not only when a round rebuilds `all_sources`: the
/// same peer is re-announced by KAD, the ed2k server and peer exchange over and
/// over during a long download, and every arrival used to append another row.
/// The round's `HashSet` pass then hid the duplicates from the download while
/// the vector — and the per-round scan over it — kept growing with the session.
///
/// Bounded as well as deduped. Nothing removed an entry, so every distinct peer
/// KAD, the server, source exchange or EPX ever surfaced for this file stayed
/// until the download ended — and two costs compounded: the dedupe below is a
/// linear scan, so `n` injections cost O(n²) comparisons over a session, and
/// every retry round rebuilds `all_sources` by cloning the whole list, each
/// entry carrying its own `String` and availability vector.
///
/// Dropping the oldest entry at the cap is safe: an evicted peer is simply a
/// peer this round will not dial, and any of the four discovery channels that
/// still knows about it will re-announce it.
/// Record a committed source and return the distinct-source total (`yy`).
///
/// See `known_sources` in `run_inner` for why the Sources column's denominator
/// has to be a set of endpoints rather than a running count of commits.
fn commit_known_source(
    known: &mut HashSet<(String, u16)>,
    total: &AtomicU32,
    ip: &str,
    port: u16,
) -> u32 {
    const MAX_KNOWN_SOURCES: usize = 8_192;
    if known.len() < MAX_KNOWN_SOURCES {
        known.insert((ip.to_string(), port));
    }
    let distinct = known.len() as u32;
    total.store(distinct, Ordering::Relaxed);
    distinct
}

fn remember_injected_source(injected: &mut Vec<DownloadSource>, source: DownloadSource) -> bool {
    if injected
        .iter()
        .any(|s| s.peer_ip == source.peer_ip && s.peer_port == source.peer_port)
    {
        return false;
    }
    if injected.len() >= MAX_INJECTED_SOURCES {
        injected.remove(0);
    }
    injected.push(source);
    true
}

/// Pick the next part to pre-pipeline for this source, applying the
/// same two-stage selection (strict, then relaxed) as the post-part
/// dynamic-extend path. Returns `None` when there's nothing useful to
/// pipeline (every remaining part either falls outside the peer's
/// availability map, is already pipelined / queued for this source,
/// or has no gaps left).
async fn pre_pipeline_next_part_ms(
    chunk_sel: &Option<Arc<RwLock<ChunkSelector>>>,
    tracker: &Arc<RwLock<PartTracker>>,
    source_available: &[bool],
    control: &Arc<TransferControl>,
    part_queue: &[usize],
    peer_supports_large_files: bool,
    // This source's worker index, so the block list is ordered around what the
    // *other* workers have in flight rather than around itself.
    worker: usize,
) -> Option<usize> {
    let cs = chunk_sel.as_ref()?.read().await;

    let (completed, in_prog, remaining, part_count, gap_bytes) = {
        let t = tracker.read().await;
        (
            t.completed_parts().to_vec(),
            t.in_progress_flags(),
            t.remaining_count(),
            t.part_count,
            t.part_gap_bytes_vec(),
        )
    };
    if remaining == 0 {
        return None;
    }
    let avail = if source_available.is_empty() {
        vec![true; part_count]
    } else {
        source_available.to_vec()
    };
    let pp = control.is_preview_priority();
    let prefer_higher = remaining <= 3 && part_count > 1;
    let active: Vec<usize> = in_prog
        .iter()
        .enumerate()
        .filter(|(_, &ip)| ip)
        .map(|(i, _)| i)
        .collect();

    // Strict: pick a part nobody is currently downloading.
    let mut next_part = cs.select_part(
        &completed,
        &in_prog,
        &avail,
        &active,
        &gap_bytes,
        pp,
        prefer_higher,
    );
    // Relaxed fallback (matches the post-verify dynamic-extend logic):
    // every remaining incomplete part is already in_progress on some
    // source — pile on, with the active-bonus naturally preferring
    // already-active parts.
    if next_part.is_none() {
        let no_in_progress = vec![false; part_count];
        next_part = cs.select_part(
            &completed,
            &no_in_progress,
            &avail,
            &active,
            &gap_bytes,
            pp,
            prefer_higher,
        );
    }
    let next_part = next_part?;

    // Don't double-pipeline a part already in this source's queue.
    if part_queue.contains(&next_part) {
        return None;
    }

    let (all_blocks, _ps, _pe) = compute_part_blocks_ms(tracker, next_part, worker).await;
    if all_blocks.is_empty() {
        // Race: another source filled the part between select_part and
        // now. Caller can re-try on the next iteration.
        return None;
    }
    let needs_large_offsets = all_blocks.iter().any(|&(_, end)| end > u32::MAX as u64);
    if needs_large_offsets && !peer_supports_large_files {
        // Don't pre-pipeline a part this peer cannot address. The 32-bit
        // builder would clamp the range to a zero-length request; the main
        // request path refuses such a source outright for the same reason.
        return None;
    }
    Some(next_part)
}

/// Mark the parts a session must not be handed again as done, so the chunk
/// selector passes over them: those already in its queue, and those whose MD4
/// failed on this peer's data.
fn mask_session_parts(
    completed: &mut [bool],
    part_queue: &[usize],
    mismatched_here: &HashSet<usize>,
) {
    for &part in part_queue.iter().chain(mismatched_here) {
        if let Some(done) = completed.get_mut(part) {
            *done = true;
        }
    }
}

/// The next part for a session whose queue ran out, so that a peer still
/// holding a part we need is not sent `OP_END_OF_DOWNLOAD`: strict selection,
/// then piling onto a part another source is on. `None` when the peer holds
/// nothing we need that this session has not already had.
async fn next_session_part(
    chunk_sel: &Option<Arc<RwLock<ChunkSelector>>>,
    tracker: &Arc<RwLock<PartTracker>>,
    source_available: &[bool],
    control: &TransferControl,
    part_queue: &[usize],
    mismatched_here: &HashSet<usize>,
) -> Option<usize> {
    let cs = chunk_sel.as_ref()?.read().await;
    let (mut completed, in_prog, remaining, part_count, gap_bytes) = {
        let t = tracker.read().await;
        (
            t.completed_parts().to_vec(),
            t.in_progress_flags(),
            t.remaining_count(),
            t.part_count,
            t.part_gap_bytes_vec(),
        )
    };
    if remaining == 0 {
        return None;
    }
    mask_session_parts(&mut completed, part_queue, mismatched_here);
    let avail = if source_available.is_empty() {
        vec![true; part_count]
    } else {
        source_available.to_vec()
    };
    let pp = control.is_preview_priority();
    let prefer_higher = remaining <= 3 && part_count > 1;
    let active: Vec<usize> = in_prog
        .iter()
        .enumerate()
        .filter(|(_, &ip)| ip)
        .map(|(i, _)| i)
        .collect();
    cs.select_part(&completed, &in_prog, &avail, &active, &gap_bytes, pp, prefer_higher)
        .or_else(|| {
            let no_in_progress = vec![false; part_count];
            cs.select_part(
                &completed,
                &no_in_progress,
                &avail,
                &active,
                &gap_bytes,
                pp,
                prefer_higher,
            )
        })
}

/// Take the ranges of `outstanding` whose silence budget ran out.
fn take_expired_ranges(outstanding: &mut Vec<OutstandingRange>) -> Vec<(u64, u64)> {
    let before: Vec<(u64, u64)> = outstanding.iter().map(|r| (r.start, r.end)).collect();
    if expire_outstanding_ranges(outstanding) == 0 {
        return Vec::new();
    }
    before
        .into_iter()
        .filter(|&(s, e)| !outstanding.iter().any(|r| r.start == s && r.end == e))
        .collect()
}

/// Put `expired` blocks back at `sent_idx`, ahead of every block not yet
/// asked for, so they are asked for again first. Returns how many batches
/// that added.
fn requeue_expired_blocks(
    batches: &mut Vec<Vec<(u64, u64)>>,
    sent_idx: usize,
    expired: &[(u64, u64)],
    blocks_per_packet: usize,
) -> usize {
    let at = sent_idx.min(batches.len());
    let chunks: Vec<Vec<(u64, u64)>> = expired
        .chunks(blocks_per_packet.max(1))
        .map(<[(u64, u64)]>::to_vec)
        .collect();
    let added = chunks.len();
    batches.splice(at..at, chunks);
    added
}

/// eMule's `m_nCompleteSourcesCount`, which the extended file request carries:
/// how many sources hold the whole file, taken as the source count of the
/// least-held part (`CPartFile::UpdatePartsInfo`).
fn complete_source_count(cs: &ChunkSelector) -> u16 {
    cs.part_frequency.iter().copied().min().unwrap_or(0)
}

/// Pick the part to assign a freshly arrived source, or `None` when it holds
/// nothing we still need.
///
/// Two passes, matching the dynamic-extend and pre-pipeline paths: strict first,
/// so sources spread across distinct parts whenever that is possible, then
/// relaxed, treating every part as free.
///
/// The relaxed pass is what keeps a download from deadlocking at 0%. A part claim
/// is taken just after the handshake — before the queue wait — so a source parked
/// at a queue rank holds one for as long as it sits there. With a strict pass
/// alone, a swarm whose peers all hold the same part (the ordinary shape early in
/// a download, and exactly the shape of a 5-part file whose sources each have one
/// part) went nowhere: the first source claimed the part and queued, every other
/// source found nothing assignable, and each was deferred about a minute at a
/// time indefinitely while the file sat at zero.
///
/// eMule applies no such exclusion at all. It reserves blocks only when a client
/// actually asks for data, so a queued client never holds a part against anyone.
/// Piling on is also cheap now that in-flight ranges are published — two sources
/// on one part order their requests around each other instead of duplicating.
async fn select_part_for_new_source(
    chunk_selector: &Arc<RwLock<ChunkSelector>>,
    tracker: &Arc<RwLock<PartTracker>>,
    source_available: &[bool],
    preview_priority: bool,
) -> Option<usize> {
    let cs = chunk_selector.read().await;
    let t = tracker.read().await;
    let completed = t.completed_parts().to_vec();
    let in_prog = t.in_progress_flags();
    let endgame_prefer = t.remaining_count() <= 3 && t.part_count > 1;
    let gap_bytes = t.part_gap_bytes_vec();
    let avail = if source_available.is_empty() {
        vec![true; t.part_count]
    } else {
        source_available.to_vec()
    };
    let active: Vec<usize> = in_prog
        .iter()
        .enumerate()
        .filter(|(_, &ip)| ip)
        .map(|(i, _)| i)
        .collect();
    let strict = cs.select_part(
        &completed,
        &in_prog,
        &avail,
        &active,
        &gap_bytes,
        preview_priority,
        endgame_prefer,
    );
    if strict.is_some() {
        return strict;
    }
    let free = vec![false; t.part_count];
    cs.select_part(
        &completed,
        &free,
        &avail,
        &active,
        &gap_bytes,
        preview_priority,
        endgame_prefer,
    )
}

/// Compute the gap-aware OP_REQUESTPARTS block list for `part_idx`.
/// Returns (`all_blocks`, `part_start`, `part_end`). Splits each
/// in-part gap into EMBLOCKSIZE chunks (eMule's request granularity).
/// Used by both the cold path at the top of the per-part loop and the
/// pipeline send-ahead.
///
/// Blocks another worker already has in flight are sorted to the back rather
/// than dropped, which is how this avoids duplicate requests without giving up
/// the endgame pile-on. See [`PartTracker::requested_by_others`].
async fn compute_part_blocks_ms(
    tracker: &Arc<RwLock<PartTracker>>,
    part_idx: usize,
    worker: usize,
) -> (Vec<(u64, u64)>, u64, u64) {
    use super::messages::EMBLOCKSIZE;
    let t = tracker.read().await;
    let (part_start, part_end) = t.part_range(part_idx);
    let mut all_blocks: Vec<(u64, u64)> = t
        .gap_list()
        .iter()
        .filter_map(|&(gs, ge)| {
            let start = gs.max(part_start);
            let end = ge.min(part_end);
            (start < end).then_some((start, end))
        })
        .flat_map(|(start, end)| {
            let mut blocks = Vec::new();
            let mut cursor = start;
            while cursor < end {
                let chunk_end = (cursor + EMBLOCKSIZE).min(end);
                blocks.push((cursor, chunk_end));
                cursor = chunk_end;
            }
            blocks
        })
        .collect();

    let busy = t.requested_by_others(worker);
    if !busy.is_empty() {
        // Stable partition, so blocks keep their ascending order within each
        // group and a part is still filled front-to-back.
        all_blocks
            .sort_by_key(|&(bs, be)| u8::from(busy.iter().any(|&(rs, re)| rs < be && re > bs)));
    }
    (all_blocks, part_start, part_end)
}

/// eMule's `blockCount`: how many blocks may be *pending* (requested and not
/// yet received) on one source at a time.
///
/// This is a block budget, not a packet budget. eMule sets `blockCount` from the
/// observed rate, tops its pending list up to that many entries, and then packs
/// at most 3 of them into each `OP_REQUESTPARTS` (`DownloadClient.cpp:804-810`,
/// `:837`). The distinction only shows up in the two slow tiers, and that is
/// exactly where it matters — the comment above eMule's tier ladder
/// (`DownloadClient.cpp:795-803`) explains why the budget drops to 1 or 2:
///
/// > For example, getting 360 KB (2 blocks) at 9 KB/s rate takes 40 seconds.
/// > An uploader with 100 Mbit/s connection delivers the data in a fraction of a
/// > second while downloader would be receiving the data long after. Should it be
/// > longer than 40 s, uploader will disconnect on time out.
///
/// Ember used to divide this by 3 to get a packet count and then always fill
/// each packet with 3 blocks, so a budget of 1 still asked for 3 — 540 KB, over
/// two minutes of data on a 4 KB/s trickle slot. The eMule on the other end hit
/// its send timeout and dropped us, and because we were slow we landed on a
/// trickle slot again next time, so the slowest peers were the ones that could
/// never finish. Every tier at or above 3 is a multiple of 3, so those are
/// unaffected either way.
fn outstanding_blocks_for_speed_ms(
    speed: u64,
    remaining_parts: usize,
    remaining_gap_bytes: u64,
) -> usize {
    use super::messages::PARTSIZE;
    // eMule block counts per speed tier (DownloadClient.cpp:804-810),
    // extended with higher tiers for modern broadband connections.
    //
    // Cold-start treatment: the measurement window updates every 2 seconds
    // (see `speed_start.elapsed().as_millis() >= 2000` in the download
    // loop), so at `speed == 0` we'd otherwise sit at the lowest-tier
    // pipeline depth for the entire first window. On a high-bandwidth
    // peer that's a multi-second underutilisation: at 10 MB/s, 1 packet
    // (540 KiB of blocks) fills ~50 ms, after which the peer's upload
    // pipeline stalls waiting for our refill. Treat the unknown-speed
    // case as if we were already in the mid 75 KiB/s tier — 6 blocks
    // outstanding, which rounds to 2 OP_REQUESTPARTS packets. Still
    // compatible with stock eMule: `AddReqBlock` (UploadClient.cpp:320+)
    // has no hard queue cap, and their `StartCreateNextBlockPackage`
    // BIGBUFFER limit of 900 KiB naturally absorbs up to 5 blocks before
    // back-pressuring disk reads.
    // The endgame branch used to run its own ladder, and that ladder was not
    // monotonic: 0.6-1.2 KB/s got 2 blocks while 1.2-4 KB/s got 1, so a source
    // that *sped up* had its pipeline halved and delivered in stutters. It also
    // sent `speed == 0` — the cold start the comment above is entirely about —
    // down the `< 600` arm to a single block, contradicting that reasoning for
    // every file of four parts or fewer, which is permanently in this branch.
    //
    // There is no eMule counterpart to any of it. eMule's ladder
    // (`DownloadClient.cpp:804-810`) is monotonic and has no endgame variant at
    // all; what limits the endgame here is the `min` clamp further down, which
    // already says so. So this branch now only adds the sub-eMule tiers that
    // exist to keep a trickle slot inside its uploader's send timeout, and then
    // falls through to the shared ladder.
    //
    // The cold start is deliberately *not* optimistic on a small file. This
    // budget is computed once per part (see the call site) and never revised
    // inside the receive loop, so on a file of four parts or fewer the guess
    // made at `speed == 0` is the depth for effectively the whole transfer —
    // there is no second part to re-measure on. Handing a trickle uploader six
    // blocks, or even the clamped three, is 540 KiB outstanding, which at
    // 4 KB/s is over two minutes of data and puts us back past the send timeout
    // that the sub-eMule tiers exist to keep us inside. Two blocks is 360 KiB,
    // inside that timeout even on the slowest slot, and costs a fast peer only a
    // slightly shorter sliding window — the window refills as blocks land, so a
    // smaller one means more round trips, not a stalled pipe. A file with more
    // parts keeps the optimistic default, because its next part corrects it.
    let mut blocks = if remaining_parts <= 4 && speed < 4 * 1024 {
        if speed > 0 && speed < 1200 {
            1
        } else {
            2
        }
    } else if speed == 0 {
        6
    } else if speed < 4 * 1024 {
        1
    } else if speed < 9 * 1024 {
        2
    } else if speed < 75 * 1024 {
        3
    } else if speed < 150 * 1024 {
        6
    } else if speed < 300 * 1024 {
        9
    } else if speed < 1024 * 1024 {
        12
    } else {
        15
    };
    if remaining_parts <= 2 || remaining_gap_bytes <= PARTSIZE {
        blocks = blocks.min(3);
    } else if remaining_parts <= 4 || remaining_gap_bytes <= PARTSIZE.saturating_mul(3) {
        blocks = blocks.min(6);
    }
    // And never ask for more blocks than there is gap left to put them in.
    // The clamps above are in whole parts, which is far too coarse at the very
    // end: a thousand bytes outstanding still reads as "<= 2 parts" and bought
    // three blocks, 540 KiB of request for 1 KiB of need. It went unnoticed
    // because the speed ladder happened to return 1 for the slowest tier, so
    // the tail of a small download was held down by the *speed* branch rather
    // than by how little was left — which is also why making that branch
    // monotonic surfaced it.
    let gap_blocks = remaining_gap_bytes.div_ceil(super::messages::EMBLOCKSIZE);
    blocks = blocks.min(gap_blocks.max(1) as usize);
    blocks.max(1)
}

fn parse_sending_part_32(payload: &[u8]) -> std::io::Result<([u8; 16], u64, u64, &[u8])> {
    if payload.len() < 24 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "sending part 32 too short",
        ));
    }
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&payload[..16]);
    let start = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]) as u64;
    let end = u32::from_le_bytes([payload[20], payload[21], payload[22], payload[23]]) as u64;
    // Enforce the declared (end - start) matches the actual trailing data,
    // same as `parse_sending_part_i64` — today's call sites happen to
    // re-check this themselves, but a parser that silently hands back
    // whatever bytes follow the header (regardless of what the peer
    // *claimed* the block size was) is one missed call-site check away
    // from a length-confusion bug on attacker-controlled data.
    let expected_len = end.checked_sub(start).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "part end before start")
    })?;
    let expected_len = usize::try_from(expected_len).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("sending part length too large: {expected_len}"),
        )
    })?;
    let data_len = payload.len() - 24;
    if data_len != expected_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("sending part length mismatch: expected {expected_len}, got {data_len}"),
        ));
    }
    Ok((hash, start, end, &payload[24..]))
}

fn is_hashset_answer(proto: u8, opcode: u8) -> bool {
    use super::messages::{OP_EDONKEYHEADER, OP_EMULEPROT, OP_HASHSETANSWER, OP_HASHSETANSWER2};
    matches!(
        (proto, opcode),
        (OP_EDONKEYHEADER, OP_HASHSETANSWER) | (OP_EMULEPROT, OP_HASHSETANSWER2)
    )
}

/// Install an `OP_HASHSETANSWER` / `OP_HASHSETANSWER2` for this file once it
/// verifies, from whichever loop it arrives in: a peer may answer after it
/// has granted or queued us. `false` when the packet is not a hashset answer.
#[allow(clippy::too_many_arguments)]
async fn take_hashset_answer(
    proto: u8,
    opcode: u8,
    payload: &[u8],
    file_hash: &[u8; 16],
    file_size: u64,
    shared_part_hashes: &Arc<RwLock<Vec<[u8; 16]>>>,
    tracker: &Arc<RwLock<PartTracker>>,
    shared_aich_master: &SharedAichPin,
    peer_ip: &str,
    file_req_overhead: &crate::storage::statistics::SharedFileReqOverheadCounters,
    src_idx: usize,
) -> bool {
    use super::messages::*;
    if proto == OP_EDONKEYHEADER && opcode == OP_HASHSETANSWER {
        file_req_overhead.record_download((6 + payload.len()) as u64);
        if let Ok((_h, hashes)) = parse_hashset_answer(payload) {
            debug!(
                "Got hashset with {} part hashes from source {}",
                hashes.len(),
                src_idx
            );
            if super::transfer::verify_hashset(file_hash, &hashes, file_size) {
                install_verified_part_hashes(shared_part_hashes, tracker, hashes).await;
            } else {
                warn!("Hashset from source {src_idx} failed verification, discarding");
            }
        }
        return true;
    }
    if !(proto == OP_EMULEPROT && opcode == OP_HASHSETANSWER2) {
        return false;
    }
    file_req_overhead.record_download((6 + payload.len()) as u64);
    let Ok(resp) = parse_hashset_answer2(payload) else {
        return true;
    };
    let local_ident = FileIdentifier {
        md4_hash: *file_hash,
        file_size: Some(file_size),
        aich_hash: None,
    };
    if !local_ident.compare_relaxed(&resp.identifier) {
        return true;
    }
    // Pin the AICH master hash ONLY after the accompanying MD4 hashset
    // verifies against the file's ed2k hash. This prevents a first-wins peer
    // from pinning a bogus master that is never tied to a verified file
    // identity (see audit D2). If MD4 hashes are missing or bad, we defer AICH
    // pinning until a trustworthy source arrives or the EPX-time check
    // accepts it.
    let md4_ok = resp
        .md4_hashes
        .as_ref()
        .is_some_and(|h| super::transfer::verify_hashset(file_hash, h, file_size));
    if md4_ok {
        if let Some(hashes) = resp.md4_hashes {
            install_verified_part_hashes(shared_part_hashes, tracker, hashes).await;
        }
        if let Some(root) = resp.aich_master_hash {
            {
                let mut am = shared_aich_master.master.write().await;
                let mut votes = shared_aich_master.votes.write().await;
                super::transfer::consider_hashset2_aich_pin(
                    &mut am,
                    shared_aich_master.expected,
                    Some(&mut votes),
                    peer_ip,
                    root,
                );
            }
            if let Some(part_hashes) = resp.aich_part_hashes.as_ref() {
                debug!(
                    "Source {} provided HashSet2 AICH data: master={}, parts={}",
                    src_idx,
                    hex::encode(root),
                    part_hashes.len()
                );
            }
        }
    } else if resp.aich_master_hash.is_some() {
        warn!(
            "HashSet2 from source {src_idx} had an AICH master but the MD4 hashset failed or was absent — deferring AICH pin"
        );
    }
    true
}

/// How long one source's unanswered hashset request keeps the others from
/// asking.
const HASHSET_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

type HashsetRequests = HashMap<[u8; 16], (u64, std::time::Instant)>;

fn hashset_requests() -> std::sync::MutexGuard<'static, HashsetRequests> {
    static REQUESTS: std::sync::OnceLock<std::sync::Mutex<HashsetRequests>> =
        std::sync::OnceLock::new();
    REQUESTS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// A source's outstanding hashset request for one file. Only one source asks
/// at a time, as eMule's `CPartFile::hashsetneeded` hand-off does; the next
/// may ask once this one is answered, fails, or times out.
struct HashsetRequest {
    file_hash: [u8; 16],
    token: u64,
}

impl HashsetRequest {
    fn try_begin(file_hash: [u8; 16]) -> Option<Self> {
        Self::try_begin_at(&mut hashset_requests(), file_hash, std::time::Instant::now())
    }

    fn try_begin_at(
        requests: &mut HashsetRequests,
        file_hash: [u8; 16],
        now: std::time::Instant,
    ) -> Option<Self> {
        static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);
        if requests
            .get(&file_hash)
            .is_some_and(|&(_, at)| now.saturating_duration_since(at) < HASHSET_REQUEST_TIMEOUT)
        {
            return None;
        }
        let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        requests.insert(file_hash, (token, now));
        Some(Self { file_hash, token })
    }
}

impl Drop for HashsetRequest {
    fn drop(&mut self) {
        let mut requests = hashset_requests();
        if requests
            .get(&self.file_hash)
            .is_some_and(|&(token, _)| token == self.token)
        {
            requests.remove(&self.file_hash);
        }
    }
}

/// Parts this peer can be asked to recover by AICH after an earlier source
/// could not (eMule `CPartFile::RequestAICHRecovery`): a pending retry with
/// fewer than three tries, never tried from `peer_ip`, a part the peer holds
/// and that has not verified here since.
fn aich_retry_parts(
    pending: &HashMap<([u8; 16], u32), (Vec<Ipv4Addr>, u32)>,
    file_hash: &[u8; 16],
    peer_ip: Ipv4Addr,
    peer_has: impl Fn(usize) -> bool,
    verified: impl Fn(usize) -> bool,
) -> Vec<usize> {
    let mut parts: Vec<usize> = pending
        .iter()
        .filter(|((fh, _), (failed_ips, retries))| {
            fh == file_hash && *retries < 3 && !failed_ips.contains(&peer_ip)
        })
        .map(|((_, part), _)| *part as usize)
        .filter(|&part| peer_has(part) && !verified(part))
        .collect();
    parts.sort_unstable();
    parts
}

/// What applying AICH recovery data to a part on disk came to.
#[derive(Debug, PartialEq, Eq)]
enum AichRecoveryApplied {
    /// Good blocks are marked present again, bad ones reopened.
    Applied { bad_blocks: usize, recovered: u64 },
    /// The data did not verify against the trusted master.
    BadData,
    /// The part changed or verified while it was read; nothing was applied.
    Superseded,
}

/// Check `part_idx` as it is on disk against AICH recovery data (eMule
/// `CPartFile::AICHRecoveryDataAvailable`). The part's gap list may say it is
/// missing, after its MD4 failed, while its bytes are still there: each
/// 180 KiB block that matches the trusted tree is marked present again — only
/// where no other source is writing it — and each that does not is reopened.
async fn apply_aich_recovery_to_disk(
    tracker: &Arc<RwLock<PartTracker>>,
    output: &super::write_coordinator::PartFileWriter,
    part_idx: usize,
    master: [u8; 20],
    recovery: Vec<u8>,
    file_size: u64,
) -> anyhow::Result<AichRecoveryApplied> {
    let (ps, pe, generation) = {
        let t = tracker.read().await;
        if t.is_part_verified(part_idx) {
            return Ok(AichRecoveryApplied::Superseded);
        }
        let (ps, pe) = t.part_range(part_idx);
        (ps, pe, t.part_content_generation(part_idx))
    };
    let part_len = (pe - ps) as usize;
    let (data, _) = output
        .hash_part_md4(ps, part_len)
        .await
        .map_err(|e| anyhow::anyhow!("AICH recovery read of part {part_idx}: {e}"))?;
    let Some(corrupt) = super::aich::corrupt_blocks_from_aich_recovery_blocking(
        master,
        recovery,
        part_idx,
        Arc::new(data),
        part_len,
        file_size,
    )
    .await
    else {
        return Ok(AichRecoveryApplied::BadData);
    };
    let block = super::aich::AICH_BLOCK_SIZE as u64;
    let (snap, recovered) = {
        let mut t = tracker.write().await;
        if t.part_verdict_superseded(part_idx, generation) {
            return Ok(AichRecoveryApplied::Superseded);
        }
        let mut recovered = 0u64;
        for (bi, gs) in (ps..pe).step_by(block as usize).enumerate() {
            let ge = (gs + block).min(pe);
            if corrupt.contains(&bi) {
                t.invalidate_range(gs, ge);
            } else {
                for (s, e) in t.reserve_write_subranges(gs, ge) {
                    recovered += t.commit_write_reservation(s, e);
                }
            }
        }
        (t.snapshot_for_save(), recovered)
    };
    save_snapshot_now(snap, "AICH recovery retry").await;
    Ok(AichRecoveryApplied::Applied {
        bad_blocks: corrupt.len(),
        recovered,
    })
}

/// Outcome of waiting for an `OP_AICHANSWER`.
enum AichAnswerOutcome {
    /// Recovery data for the requested part.
    Recovered(Vec<u8>),
    /// The peer answered, but not with usable recovery data. The stream is
    /// still positioned on a packet boundary.
    NotAvailable,
    /// A read was abandoned part-way through a packet, so the next read would
    /// start mid-payload. The caller must drop the connection.
    StreamDesynced,
}

/// Wait for `OP_AICHANSWER` matching file, part, and trusted AICH master hash (up to ~8s).
///
/// `read_packet_async_ms` consumes the stream incrementally — one protocol
/// byte, four length bytes, an opcode, then the payload in 64 KiB steps — so a
/// dropped read future leaves the reader mid-packet with no way to resynchronize.
/// This used to slice the wait into 2-second `timeout`s around a *fresh* read
/// future each time, which meant that whenever the peer was still streaming the
/// pipelined block sent just before verification began (the normal case), the
/// timer fired mid-payload and the following read parsed file bytes as a packet
/// header. AICH block-level recovery therefore usually failed and the connection
/// then died with a spurious "invalid packet length". The main receive loop
/// already pins its read future across stall ticks for exactly this reason.
///
/// One deadline now covers the whole wait, and if it fires the caller is told
/// the stream is unusable rather than being left to read garbage from it.
///
/// Because that outcome costs the connection, a peer that answers *negatively*
/// has to be recognised as an answer. Most peers hold no recovery data for a
/// given part, so buffering their reply and waiting out the deadline turned the
/// common case into a dropped source after an 8-second stall.
async fn wait_for_aich_recovery_answer_ms<R: AsyncReadExt + Unpin + ?Sized>(
    reader: &mut R,
    file_hash: &[u8; 16],
    part_idx: usize,
    expected_master: [u8; 20],
    deferred_packets: &mut std::collections::VecDeque<(u8, u8, Vec<u8>)>,
) -> AichAnswerOutcome {
    use super::messages::{OP_AICHANSWER, OP_EMULEPROT};

    const MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(8);

    let scan = async {
        loop {
            let (proto, opcode, payload) = match read_packet_async_ms(reader).await {
                Ok(packet) => packet,
                // A read error already means the connection is finished; the
                // caller drops it either way.
                Err(_) => return AichAnswerOutcome::StreamDesynced,
            };
            if proto == OP_EMULEPROT && opcode == OP_AICHANSWER {
                if (38..=38 + crate::network::ed2k::aich::MAX_AICH_RECOVERY_BYTES)
                    .contains(&payload.len())
                {
                    let mut ans_hash = [0u8; 16];
                    ans_hash.copy_from_slice(&payload[..16]);
                    let ans_part = u16::from_le_bytes([payload[16], payload[17]]) as usize;
                    let mut root = [0u8; 20];
                    root.copy_from_slice(&payload[18..38]);
                    if ans_hash == *file_hash && ans_part == part_idx {
                        if root == expected_master {
                            return AichAnswerOutcome::Recovered(payload[38..].to_vec());
                        }
                        // Our request, answered with a root we do not trust.
                        // Nothing further is coming, and the stream is still
                        // on a packet boundary, so stop here.
                        return AichAnswerOutcome::NotAvailable;
                    }
                } else {
                    // eMule answers "I have no recovery data for that part"
                    // with a frame too short to carry a hash block. Treating
                    // that as just another packet to buffer meant the peer —
                    // having already replied — went quiet, the deadline fired,
                    // and the caller dropped a source that had done nothing
                    // wrong. Only one AICH request is outstanding per
                    // connection, so any answer here is the answer to it.
                    return AichAnswerOutcome::NotAvailable;
                }
            }
            // Bound the buffer by bytes as well as by count. A count alone let a
            // peer queue 64 whole packets, and a packed frame is capped at 2 MiB
            // on the wire but may inflate to 10 MiB — roughly 640 MiB resident per
            // connection, multiplied across source slots, on a path the sender
            // reaches by failing a part's MD4. Both limits leave the stream on a
            // packet boundary, so giving up on the answer is safe either way.
            //
            // The packet just read is buffered before giving up, never
            // dropped: it is usually a requested data block, and losing it
            // leaves that range outstanding for the rest of the session. That
            // overshoots the byte cap by at most one packet.
            const MAX_DEFERRED_PACKETS: usize = 64;
            const MAX_DEFERRED_BYTES: usize = 4 * 1024 * 1024;
            deferred_packets.push_back((proto, opcode, payload));
            let deferred_bytes: usize = deferred_packets
                .iter()
                .map(|(_, _, buffered)| buffered.len())
                .sum();
            if deferred_packets.len() >= MAX_DEFERRED_PACKETS
                || deferred_bytes >= MAX_DEFERRED_BYTES
            {
                return AichAnswerOutcome::NotAvailable;
            }
        }
    };

    match tokio::time::timeout(MAX_WAIT, scan).await {
        Ok(outcome) => outcome,
        Err(_) => {
            debug!(
                "AICH recovery wait for part {part_idx} timed out mid-stream; dropping the source"
            );
            AichAnswerOutcome::StreamDesynced
        }
    }
}

/// Read a single packet during the handshake/setup phase, bounded by
/// [`HANDSHAKE_READ_TIMEOUT_SECS`] of silence. All call sites are pre-transfer
/// (hello / emule-info / file-status / hashset); the in-transfer no-data check
/// uses the longer `DOWNLOADTIMEOUT_SECS` separately.
///
/// A timeout while no packet has begun is a plain `TimedOut` and leaves the
/// stream on a packet boundary; a stall part-way through a packet is reported
/// as [`PacketStreamDesynced`] (see [`read_packet_within_ms`]).
async fn read_packet_timeout_ms<R: AsyncReadExt + Unpin + ?Sized>(
    reader: &mut R,
) -> std::io::Result<(u8, u8, Vec<u8>)> {
    let bound = std::time::Duration::from_secs(HANDSHAKE_READ_TIMEOUT_SECS);
    read_packet_within_ms(reader, bound, bound)
        .await?
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timed out"))
}

/// Wait up to `start_within` for a packet to begin, then up to `finish_within`
/// for the rest of it.
///
/// Only the protocol byte races the idle deadline: a one-byte read consumes
/// that byte or nothing, so `Ok(None)` leaves the stream on a packet boundary.
/// Once a packet has begun, abandoning it would strand the reader mid-frame,
/// so that expiry is an error carrying [`PacketStreamDesynced`].
pub(super) async fn read_packet_within_ms<R: AsyncReadExt + Unpin + ?Sized>(
    reader: &mut R,
    start_within: std::time::Duration,
    finish_within: std::time::Duration,
) -> std::io::Result<Option<(u8, u8, Vec<u8>)>> {
    let protocol = match tokio::time::timeout(start_within, reader.read_u8()).await {
        Ok(result) => result?,
        Err(_) => return Ok(None),
    };
    match tokio::time::timeout(finish_within, read_packet_body_ms(reader, protocol)).await {
        Ok(result) => result.map(Some),
        Err(_) => Err(packet_stream_desynced_error()),
    }
}

async fn read_packet_async_ms<R: AsyncReadExt + Unpin + ?Sized>(
    reader: &mut R,
) -> std::io::Result<(u8, u8, Vec<u8>)> {
    let protocol = reader.read_u8().await?;
    read_packet_body_ms(reader, protocol).await
}

/// [`read_packet_async_ms`] that sets `started` once the first byte is
/// consumed, so a caller dropping the future can tell whether the stream is
/// still framed.
async fn read_packet_marking_start_ms<R: AsyncReadExt + Unpin + ?Sized>(
    reader: &mut R,
    started: &AtomicBool,
) -> std::io::Result<(u8, u8, Vec<u8>)> {
    let protocol = reader.read_u8().await?;
    started.store(true, Ordering::Relaxed);
    read_packet_body_ms(reader, protocol).await
}

/// The rest of a packet once its protocol byte has been read.
async fn read_packet_body_ms<R: AsyncReadExt + Unpin + ?Sized>(
    reader: &mut R,
    protocol: u8,
) -> std::io::Result<(u8, u8, Vec<u8>)> {
    const OP_PACKEDPROT: u8 = 0xD4;
    let length = reader.read_u32_le().await.map_err(desynced_io_error)? as usize;
    if length == 0 || length > MAX_WIRE_PACKET_LEN {
        return Err(desynced_io_error(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid packet length",
        )));
    }
    let opcode = reader.read_u8().await.map_err(desynced_io_error)?;
    let payload_len = length - 1;
    // Grow the buffer on the heap with bytes that actually arrive rather than
    // trusting the declared length up front. A peer that announces a large
    // packet but then stalls can otherwise pin a full allocation up to the
    // wire cap per connection. We grow in bounded steps directly into the Vec
    // instead
    // of via a large stack array: this read is awaited deep inside the
    // multi-source download future, and a 64 KiB stack buffer there bloats
    // that (already huge) future's poll frame enough to overflow the worker
    // stack in debug builds.
    let mut payload = Vec::new();
    let mut remaining = payload_len;
    const READ_STEP: usize = 65536;
    while remaining > 0 {
        let want = remaining.min(READ_STEP);
        let start = payload.len();
        payload.resize(start + want, 0);
        reader
            .read_exact(&mut payload[start..start + want])
            .await
            .map_err(desynced_io_error)?;
        remaining -= want;
    }
    if protocol == OP_PACKEDPROT {
        use std::io::Read;
        let mut decoder = ZlibDecoder::new(&payload[..]);
        let mut unpacked = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = decoder.read(&mut buf).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("packed decode failed: {e}"),
                )
            })?;
            if n == 0 {
                break;
            }
            unpacked.extend_from_slice(&buf[..n]);
            if unpacked.len() > 10 * 1024 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "packed packet decompressed size exceeds limit",
                ));
            }
        }
        return Ok((super::messages::OP_EMULEPROT, opcode, unpacked));
    }
    Ok((protocol, opcode, payload))
}

pub(super) async fn write_packet_async_ms<W: AsyncWriteExt + Unpin + ?Sized>(
    writer: &mut W,
    protocol: u8,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let pkt_len = u32::try_from(1 + payload.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "packet payload too large")
    })?;
    writer.write_u8(protocol).await?;
    writer.write_u32_le(pkt_len).await?;
    writer.write_u8(opcode).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Perform the eMule client-side Hello handshake on an already-connected,
/// already-encrypted stream, returning the peer's user hash and the
/// capabilities parsed from its HelloAnswer.
///
/// This is the greeting half of a normal outbound dial (see the dial branch
/// of `try_source`), reused for Ember broker streams (QUIC hole-punch / relay)
/// that WE initiate. On those streams the remote upload listener is waiting to
/// RECEIVE our Hello before it will answer, so the stream must be greeted
/// before it is adopted by the download worker; otherwise both sides stall and
/// our side falls back to default (ext_ver=0) capabilities — the documented
/// "stranded callback" failure.
///
/// Plain only: the Ember QUIC/Noise transport already encrypts the byte
/// stream, so layering eMule RC4 obfuscation on top is pointless, and we skip
/// the obfuscation-retry dance entirely. EmuleInfo is likewise not exchanged
/// here — Ember peers are modern eMule clients whose HelloAnswer carries the
/// eMule version tags, so the download path's `peer_is_new_emule` fast path
/// skips EmuleInfo regardless (callers pass `emule_info_done: false`).
pub async fn perform_outbound_hello(
    reader: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    writer: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
    user_hash: &[u8; 16],
    our_client_id: u32,
    tcp_port: u16,
    udp_port: u16,
    nickname: &str,
) -> anyhow::Result<([u8; 16], super::messages::PeerCapabilities)> {
    use super::messages::*;
    let mut hello_options = HelloOptions::default_for_udp_port(udp_port);
    hello_options.supports_crypt_layer = false;
    hello_options.requests_crypt_layer = false;
    hello_options.requires_crypt_layer = false;
    let hello_payload = build_hello_with_buddy_opts(
        user_hash,
        our_client_id,
        peer_sessions::advertised_tcp_port_or(tcp_port),
        nickname,
        None,
        &hello_options,
    );

    write_packet_async_ms(writer, OP_EDONKEYHEADER, OP_HELLO, &hello_payload)
        .await
        .map_err(|e| anyhow::anyhow!("stage:ember_hello_send {e}"))?;

    let (proto, opcode, data) = read_packet_timeout_ms(reader)
        .await
        .context("stage:ember_hello_wait")?;
    if proto != OP_EDONKEYHEADER || opcode != OP_HELLOANSWER {
        anyhow::bail!(
            "ember hello: expected HelloAnswer, got proto=0x{proto:02X} op=0x{opcode:02X}"
        );
    }

    let (peer_user_hash, caps) = parse_hello_answer(&data)?;
    Ok((peer_user_hash, caps))
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::messages::PARTSIZE;

    /// A plain callback stream arrives with nothing but the Hello's user hash,
    /// so the friend it belongs to is found through `clients.met`, and the
    /// friend found is the one the source is routed to.
    #[tokio::test]
    async fn a_source_is_refused_for_and_routed_to_the_friend_its_identities_name() {
        let friend = [0xD1u8; 16];
        let stranger = [0xD2u8; 16];
        let friend_user_hash = [0xD3u8; 16];
        let file = [0xD4u8; 16];
        let friends: Option<Arc<RwLock<HashSet<[u8; 16]>>>> =
            Some(Arc::new(RwLock::new([friend].into_iter().collect())));
        let mut cm = CreditManager::new();
        cm.set_ember_hash(friend_user_hash, friend);
        let cm = Some(Arc::new(RwLock::new(cm)));
        let control = TransferControl::new();

        let stored = stored_ember_identity(&cm, Some(friend_user_hash)).await;
        assert_eq!(stored, Some(friend));
        assert_eq!(
            friend_refusing_plain_ed2k(&[None, stored], &friends, &file, &control).await,
            None,
            "a public file is asked for over plain eD2K"
        );
        control.mark_friends_only();
        assert_eq!(
            friend_refusing_plain_ed2k(&[None, stored], &friends, &file, &control).await,
            Some(friend),
            "an adopted callback with no Ember Hello yet is still recognised"
        );
        assert_eq!(
            friend_refusing_plain_ed2k(&[Some(stranger), stored], &friends, &file, &control)
                .await,
            Some(friend),
            "a non-friend identity does not hide the friend one"
        );
        assert_eq!(
            friend_refusing_plain_ed2k(&[Some(stranger), None], &friends, &file, &control).await,
            None
        );
        assert_eq!(stored_ember_identity(&cm, Some([0xD5u8; 16])).await, None);
    }

    /// The listener's share of the shared budget has to be real capacity and
    /// has to leave downloads a usable majority. It is the thing standing
    /// between "one pool" and downloads crowding out every peer that wants to
    /// queue with us — which is the failure the single pool would otherwise
    /// reintroduce.
    #[test]
    fn the_listener_reserve_is_a_minority_of_the_budget_above_the_degenerate_range() {
        // From 4 up. `a_single_connection_budget_still_leaves_downloads_a_slot`
        // covers 0..=3, where there is nothing to divide.
        for max in [4usize, 20, 100, 500, 2000] {
            let reserve = listener_reserve(max);
            assert!(reserve > 0, "max={max} must hold something back");
            assert!(
                reserve < max,
                "max={max} must leave downloads somewhere to go"
            );
            assert!(
                max - reserve > reserve,
                "max={max}: downloads should still get the larger share"
            );
        }
    }

    /// Degenerate limits must not underflow or deadlock the download path.
    #[test]
    fn a_single_connection_budget_still_leaves_downloads_a_slot() {
        assert_eq!(listener_reserve(1), 0);
        assert_eq!(listener_reserve(0), 0);
    }

    /// One download may use the whole download side of the budget; several
    /// split it evenly, and none drops under the old flat 50.
    #[test]
    fn each_download_gets_an_even_share_of_the_download_side_never_under_fifty() {
        assert_eq!(per_download_share(500, 1), 375, "500 less the listener's 125");
        assert_eq!(per_download_share(500, 0), 375, "no other download running");
        assert_eq!(per_download_share(500, 5), 75);
        assert_eq!(per_download_share(500, 10), MIN_SOURCES_PER_DOWNLOAD);
        assert_eq!(per_download_share(2000, 1), 1500);
        assert_eq!(per_download_share(100, 1), 75);
        assert_eq!(per_download_share(60, 1), MIN_SOURCES_PER_DOWNLOAD, "45 is under the floor");
        assert_eq!(per_download_share(1, 1), MIN_SOURCES_PER_DOWNLOAD);
    }

    /// A share that grows is granted at once; one that shrinks takes back free
    /// permits now and permits in use only once they are returned.
    #[test]
    fn a_source_budget_grows_at_once_and_shrinks_as_connections_end() {
        let budget = SourceConnBudget::new(2);
        budget.resize(4);
        let held: Vec<_> = (0..4).map(|_| budget.sem.try_acquire().unwrap()).collect();
        assert!(budget.is_full());

        budget.resize(1);
        assert_eq!(budget.sem.available_permits(), 0, "nothing free to take back yet");
        drop(held);
        assert_eq!(budget.sem.available_permits(), 4, "returned permits wait for the next resize");
        budget.resize(1);
        assert_eq!(budget.sem.available_permits(), 1);

        budget.resize(3);
        assert_eq!(budget.sem.available_permits(), 3);
    }

    /// A dial waiting for its file's share must not have asked for a
    /// machine-wide slot yet, and gets one once the share is free.
    #[tokio::test]
    async fn a_dial_asks_for_a_connection_slot_only_once_it_has_its_files_share() {
        // More than any share, so the resize a waiter does never grows it.
        const ALL: u32 = 100_000;
        let budget = SourceConnBudget::new(ALL as usize);
        let held = budget.sem.acquire_many(ALL).await.unwrap();
        let control = TransferControl::new();
        let asked = AtomicBool::new(false);
        let dial = share_then_slot(&budget, &control, async {
            asked.store(true, Ordering::Relaxed);
            7
        });
        tokio::pin!(dial);
        let early = tokio::time::timeout(std::time::Duration::from_millis(50), &mut dial).await;
        assert!(early.is_err(), "no share is free");
        assert!(!asked.load(Ordering::Relaxed), "and no slot was asked for meanwhile");

        drop(held);
        let (_share, slot) = tokio::time::timeout(std::time::Duration::from_secs(5), dial)
            .await
            .expect("a freed share lets the dial through")
            .unwrap();
        assert_eq!(slot, 7);
    }

    /// A pause that lands while a dial waits for its slot gives the share back.
    #[tokio::test]
    async fn a_dial_stopped_while_waiting_for_a_slot_returns_its_share() {
        let budget = SourceConnBudget::new(per_download_conn_cap());
        let control = TransferControl::new();
        let stopped = share_then_slot(&budget, &control, async { control.pause() }).await;
        assert!(stopped.is_err());
        drop(stopped);
        assert_eq!(budget.sem.available_permits(), *budget.size.lock().unwrap());
    }

    /// A source handed over while others are at work is dialled, whether or not
    /// the run has met it, or given back: never kept without a word.
    #[tokio::test]
    async fn a_source_handed_over_is_dialled_or_given_back() {
        let source = DownloadSource {
            peer_ip: "203.0.113.90".to_string(),
            peer_port: 4662,
            available_parts: Vec::new(),
            peer_user_hash: None,
            peer_connect_options: None,
        };
        let key = (source.peer_ip.clone(), source.peer_port);
        let file = [0x90; 16];
        let outcomes: SharedSourceOutcomes = Default::default();
        let mut history = HashMap::new();
        let mut injected = Vec::new();
        let (tx, mut rx) = mpsc::channel(4);

        let taken =
            take_handed_over(source.clone(), &mut injected, &history, &outcomes, &file, &tx, "t").await;
        assert!(taken.is_some(), "a peer never dialled");
        assert!(rx.try_recv().is_err(), "its dial reports for it");

        history.insert(key.clone(), (std::time::Instant::now(), CooldownKind::Unknown));
        let taken =
            take_handed_over(source.clone(), &mut injected, &history, &outcomes, &file, &tx, "t").await;
        assert!(taken.is_none(), "dialled just now");
        assert!(matches!(
            rx.try_recv(),
            Ok(DownloadEvent::SourceDetail { ip, port: 4662, status, .. })
                if ip == "203.0.113.90" && status == "parts_busy"
        ));
        assert_eq!(injected.len(), 1, "remembered once for the rounds");

        outcomes.lock().unwrap().no_file.insert(key);
        let taken = take_handed_over(source, &mut injected, &history, &outcomes, &file, &tx, "t").await;
        assert!(taken.is_none());
        assert!(rx.try_recv().is_err(), "one without the file is not asked for again");
    }

    /// A file completed between rounds, or a full disk, ends the sleep before
    /// the next one.
    #[tokio::test]
    async fn a_sleep_between_rounds_ends_when_there_is_nothing_left_to_do() {
        let path = std::env::temp_dir().join(format!("ember-rounds-moot-{}.part", std::process::id()));
        let tracker = Arc::new(RwLock::new(PartTracker::new(1000, &path)));
        let full = AtomicBool::new(false);
        let short = std::time::Duration::from_millis(50);
        assert!(tokio::time::timeout(short, wait_for_rounds_moot(&tracker, &full)).await.is_err());
        full.store(true, Ordering::Relaxed);
        assert!(tokio::time::timeout(short, wait_for_rounds_moot(&tracker, &full)).await.is_ok());
        assert!(tokio::time::timeout(short, wait_for_disk_full(&full)).await.is_ok());
        full.store(false, Ordering::Relaxed);
        tracker.write().await.mark_complete(0);
        assert!(tokio::time::timeout(short, wait_for_rounds_moot(&tracker, &full)).await.is_ok());
    }

    /// A source handed over in the middle of a round is dialled then, not when
    /// the round's steadiest source is done, but no sooner than a round would.
    #[test]
    fn a_source_handed_over_mid_round_is_dialled_once_its_cooldown_is_over() {
        let source = DownloadSource {
            peer_ip: "203.0.113.88".to_string(),
            peer_port: 4662,
            available_parts: Vec::new(),
            peer_user_hash: None,
            peer_connect_options: None,
        };
        let file = [0x88; 16];
        let key = (source.peer_ip.clone(), source.peer_port);
        let outcomes: SharedSourceOutcomes = Default::default();
        let mut history = HashMap::new();
        assert!(may_dial_on_arrival(&history, &outcomes, &source, &file), "never dialled");

        history.insert(key.clone(), (std::time::Instant::now(), CooldownKind::Unknown));
        assert!(!may_dial_on_arrival(&history, &outcomes, &source, &file), "dialled just now");

        let ago = |kind: CooldownKind| std::time::Instant::now().checked_sub(kind.cooldown());
        let (Some(unknown), Some(queued)) = (ago(CooldownKind::Unknown), ago(CooldownKind::Queued)) else {
            return;
        };
        history.insert(key.clone(), (unknown, CooldownKind::Unknown));
        assert!(may_dial_on_arrival(&history, &outcomes, &source, &file));
        outcomes.lock().unwrap().cooldowns.insert(key.clone(), CooldownKind::Queued);
        assert!(!may_dial_on_arrival(&history, &outcomes, &source, &file), "it queued us since");
        history.insert(key.clone(), (queued, CooldownKind::Unknown));
        assert!(may_dial_on_arrival(&history, &outcomes, &source, &file));

        // A dial that asked nothing gives its cooldown back, but for a minute.
        history.insert(key.clone(), (std::time::Instant::now(), CooldownKind::Queued));
        note_session_end(&outcomes, &source.peer_ip, source.peer_port, &Ok(SessionEnd::NotAsked));
        assert!(!may_dial_on_arrival(&history, &outcomes, &source, &file), "not at once");
        outcomes.lock().unwrap().not_asked.insert(key.clone(), std::time::Instant::now());
        assert!(may_dial_on_arrival(&history, &outcomes, &source, &file));
        note_session_end(&outcomes, &source.peer_ip, source.peer_port, &Ok(SessionEnd::Queued));
        assert!(!may_dial_on_arrival(&history, &outcomes, &source, &file), "asked since");

        outcomes.lock().unwrap().no_file.insert(key);
        assert!(!may_dial_on_arrival(&history, &outcomes, &source, &file), "it lacks the file");
    }

    /// A round that picked such a peer skipped it undialled, was spent, and
    /// started its cooldown all the same.
    #[test]
    fn a_round_passes_over_a_peer_that_is_busy_or_holds_our_other_download() {
        let source = DownloadSource {
            peer_ip: "203.0.113.91".to_string(),
            peer_port: 4662,
            available_parts: Vec::new(),
            peer_user_hash: None,
            peer_connect_options: None,
        };
        let ip = Ipv4Addr::new(203, 0, 113, 91);
        let (file, other) = ([0x91; 16], [0x92; 16]);
        assert!(peer_hold_off(&source, &file).is_zero());

        let session = peer_sessions::register(None, ip, 4662);
        assert_eq!(peer_hold_off(&source, &file), NOT_ASKED_REDIAL);
        drop(session);
        let claim = peer_sessions::claim_file(None, ip, &[4662], other);
        assert_eq!(peer_hold_off(&source, &file), NOT_ASKED_REDIAL);
        assert!(peer_hold_off(&source, &other).is_zero(), "its own place is no reason");

        // Our last ask still counts for more.
        peer_sessions::note_upload_request(None, ip, &[4662], file);
        assert!(peer_hold_off(&source, &file) > std::time::Duration::from_secs(600));
        drop(claim);
        peer_sessions::release_file_claims(&other);
        assert!(peer_hold_off(&source, &file) > std::time::Duration::from_secs(600));
    }

    /// Two tasks for one address, the first still waiting for a slot: the
    /// second must see it and leave.
    #[test]
    fn an_address_being_dialled_is_not_dialled_twice() {
        let tid = "dialling-once-test";
        let id = || LivePeerId::Dialling("203.0.113.89".to_string(), 4662);
        assert!(claim_live_peer(tid, id()));
        let guard = LivePeerGuard { transfer_id: tid.to_string(), id: id() };
        assert!(!claim_live_peer(tid, id()));
        assert!(!has_live_session(tid, None, Ipv4Addr::new(203, 0, 113, 89)), "not a session yet");
        drop(guard);
        assert!(claim_live_peer(tid, id()), "free again once the first has ended");
        release_live_peer(tid, &id());
    }

    #[test]
    fn a_live_session_is_found_by_hash_or_address() {
        let tid = "has-live-session-test";
        let ip = Ipv4Addr::new(203, 0, 113, 77);
        assert!(!has_live_session(tid, Some([9; 16]), ip));
        assert!(claim_live_peer(tid, LivePeerId::Hash([9; 16])));
        assert!(has_live_session(tid, Some([9; 16]), ip));
        assert!(!has_live_session(tid, None, ip));
        assert!(claim_live_peer(tid, LivePeerId::Ip(ip.to_string())));
        assert!(has_live_session(tid, None, ip));
        assert!(has_live_session(tid, Some([8; 16]), ip), "met before it named itself");
        release_live_peer(tid, &LivePeerId::Hash([9; 16]));
        release_live_peer(tid, &LivePeerId::Ip(ip.to_string()));
    }

    /// `yy` in the Sources column is the size of the source list, so committing
    /// a peer that is already in it must not raise the total. Re-committing is
    /// routine — a `parts_busy` source is re-offered about a minute later, an
    /// inbound callback can be adopted after an earlier session, and every
    /// retry round re-dials known sources — and while this was a `fetch_add`
    /// each of those walked the number upwards for the life of the download.
    #[test]
    fn recommitting_a_known_source_does_not_inflate_the_total() {
        let total = AtomicU32::new(0);
        let mut known: HashSet<(String, u16)> = HashSet::new();

        assert_eq!(commit_known_source(&mut known, &total, "10.0.0.1", 4662), 1);
        assert_eq!(commit_known_source(&mut known, &total, "10.0.0.2", 4662), 2);
        // The same endpoint again, as a re-injection or adopted callback does.
        assert_eq!(commit_known_source(&mut known, &total, "10.0.0.1", 4662), 2);
        assert_eq!(commit_known_source(&mut known, &total, "10.0.0.2", 4662), 2);
        // A different port is a different peer, as it is everywhere else here.
        assert_eq!(commit_known_source(&mut known, &total, "10.0.0.1", 4663), 3);
        assert_eq!(total.load(Ordering::Relaxed), 3);
    }

    fn test_tracker(name: &str, file_size: u64) -> (Arc<RwLock<PartTracker>>, PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "ember-ms-{}-{}-{name}.part",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let tracker = Arc::new(RwLock::new(PartTracker::new(file_size, &path)));
        (tracker, path)
    }

    /// M5: two sources may legitimately claim the same part (the endgame
    /// fallback re-selects with every part treated as free). The claim used to
    /// be a plain bool, so when source B's peer dropped, B's guard cleared the
    /// flag while A was still transferring — `select_part` then handed part 1
    /// to a third source, duplicating wire bytes and burning a connection
    /// slot. Claims are now refcounted and each guard contributes exactly one.
    #[tokio::test]
    async fn one_sources_teardown_does_not_free_a_part_another_is_still_pulling() {
        let (tracker, path) = test_tracker("claim-refcount", PARTSIZE * 2);
        {
            let mut a = InProgressGuard::new(tracker.clone(), 0);
            let mut b = InProgressGuard::new(tracker.clone(), 1);
            a.claim(1).await;
            // The pipelined / stale-skip paths re-claim the part they are
            // already on; a second increment here would outlive the guard.
            a.claim(1).await;
            b.claim(1).await;
            assert!(tracker.read().await.is_in_progress(1));

            drop(b);
            assert!(
                tracker.read().await.is_in_progress(1),
                "part must stay in progress while source A is still pulling it"
            );
        }
        let t = tracker.read().await;
        assert!(!t.is_in_progress(1), "both guards gone, part is free again");
        assert_eq!(t.in_progress_part_count(), 0);
        drop(t);

        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    /// Two workers sharing a part must not ask for the same blocks, which is
    /// what eMule's file-wide `requestedblocks_list` prevents. Ember's part
    /// claims cannot: the endgame fallback deliberately puts a second worker on
    /// a part already in flight, and both then cut from the same gap list.
    #[tokio::test]
    async fn a_second_worker_on_one_part_starts_where_the_first_left_off() {
        use crate::network::ed2k::messages::EMBLOCKSIZE;
        let (tracker, path) = test_tracker("req-dedup", PARTSIZE);

        // Worker 0 has the first three blocks of part 0 in flight.
        let held: Vec<(u64, u64)> = (0..3)
            .map(|i| (i * EMBLOCKSIZE, (i + 1) * EMBLOCKSIZE))
            .collect();
        tracker
            .write()
            .await
            .publish_in_flight_requests(0, held.clone());

        let (blocks, _, _) = compute_part_blocks_ms(&tracker, 0, 1).await;
        assert!(
            blocks.len() > held.len(),
            "part 0 has more blocks than this"
        );
        for (i, held_range) in held.iter().enumerate() {
            assert_ne!(
                blocks[i], *held_range,
                "worker 1's block {i} duplicates what worker 0 already requested"
            );
        }
        // The held blocks are still reachable, just last — nothing is dropped.
        for held_range in &held {
            assert!(blocks.contains(held_range));
        }
        // And worker 0 still sees its own ranges first: the exclusion is only
        // ever against *other* workers.
        let (own, _, _) = compute_part_blocks_ms(&tracker, 0, 0).await;
        assert_eq!(own[0], held[0]);

        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    /// Ordering the cut is not enough on its own: the batch list is built once
    /// on part entry and then streamed out for the whole part, so a worker
    /// sharing the part walks into ranges the other one landed in the meantime
    /// and asks for them anyway. The peer pays to send them and the write path
    /// throws them away. eMule never gets here because it pulls one block at a
    /// time from the live gap list (`PartFile.cpp:1775`).
    #[tokio::test]
    async fn a_batch_drops_blocks_another_worker_landed_after_it_was_cut() {
        use crate::network::ed2k::messages::EMBLOCKSIZE;
        let (tracker, path) = test_tracker("stale-batch", EMBLOCKSIZE * 3);
        let batch: Vec<(u64, u64)> = (0..3)
            .map(|i| (i * EMBLOCKSIZE, (i + 1) * EMBLOCKSIZE))
            .collect();

        assert_eq!(
            drop_filled_blocks(&tracker, &batch).await,
            batch,
            "nothing is on disk yet, so every block is still worth asking for"
        );

        tracker
            .write()
            .await
            .fill_range(EMBLOCKSIZE, EMBLOCKSIZE * 2);
        assert_eq!(
            drop_filled_blocks(&tracker, &batch).await,
            vec![batch[0], batch[2]],
            "the block another worker landed must not go out again"
        );

        // A block only partly on disk still carries a real gap, so it stays:
        // dropping it is what would strand bytes.
        tracker.write().await.fill_range(0, EMBLOCKSIZE / 2);
        assert_eq!(
            drop_filled_blocks(&tracker, &batch).await,
            vec![batch[0], batch[2]],
        );

        tracker.write().await.fill_range(0, EMBLOCKSIZE * 3);
        assert!(
            drop_filled_blocks(&tracker, &batch).await.is_empty(),
            "a fully-landed batch empties, and the caller skips the send rather \
             than asking the peer for no range at all"
        );

        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    /// Two workers that start one part together cut nearly the same list, so
    /// what keeps them apart is the check at each send: a block the other has
    /// in flight waits at the back while there is anything fresh to ask for,
    /// and is asked for once nothing else is left.
    #[tokio::test]
    async fn a_send_holds_back_blocks_another_worker_has_in_flight() {
        use crate::network::ed2k::messages::EMBLOCKSIZE;
        let (tracker, path) = test_tracker("held-batch", EMBLOCKSIZE * 6);
        let block = |i: u64| (i * EMBLOCKSIZE, (i + 1) * EMBLOCKSIZE);
        // Worker 1's list, cut before worker 0 asked for anything.
        let mut batches = vec![
            vec![block(0), block(1), block(2)],
            vec![block(3), block(4), block(5)],
        ];
        tracker
            .write()
            .await
            .publish_in_flight_requests(0, vec![block(1), block(2), block(3)]);

        assert_eq!(next_request_batch(&tracker, &mut batches, 0, 1).await, vec![block(0)]);
        assert_eq!(batches[0], vec![block(0)], "the record holds what went out");
        assert_eq!(batches.len(), 3);
        assert_eq!(batches[2], vec![block(1), block(2)], "held back, not dropped");

        assert_eq!(
            next_request_batch(&tracker, &mut batches, 1, 1).await,
            vec![block(4), block(5)]
        );
        assert_eq!(batches[3], vec![block(3)]);

        // Nothing fresh is left: what worker 0 still has in flight goes out.
        tracker.write().await.fill_range(EMBLOCKSIZE, EMBLOCKSIZE * 2);
        assert_eq!(
            next_request_batch(&tracker, &mut batches, 2, 1).await,
            vec![block(2)],
            "the endgame pile-on, minus what landed meanwhile"
        );
        assert_eq!(next_request_batch(&tracker, &mut batches, 3, 1).await, vec![block(3)]);
        assert_eq!(batches.len(), 4, "nothing more was deferred");

        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    /// A packet whose write failed leaves its gap open while the request it
    /// answered is retired, so it has to go back on the list for this pass.
    #[tokio::test]
    async fn a_range_whose_write_failed_is_asked_for_again() {
        use crate::network::ed2k::messages::EMBLOCKSIZE;
        let (tracker, path) = test_tracker("write-failed", PARTSIZE * 2);
        let mut batches = vec![vec![(0, EMBLOCKSIZE)]];
        let mut pipelined = PipelinedNext {
            part_idx: 1,
            all_blocks: vec![(PARTSIZE, PARTSIZE + EMBLOCKSIZE)],
            batches: vec![vec![(PARTSIZE, PARTSIZE + EMBLOCKSIZE)]],
            sent_idx: 1,
            needs_i64: false,
            outstanding_ranges: Vec::new(),
        };

        requeue_unwritten_range(&mut batches, Some(&mut pipelined), 0, (10_240, 20_480));
        assert_eq!(batches, vec![vec![(0, EMBLOCKSIZE)], vec![(10_240, 20_480)]]);
        assert_eq!(next_request_batch(&tracker, &mut batches, 1, 1).await, vec![(10_240, 20_480)]);

        requeue_unwritten_range(
            &mut batches,
            Some(&mut pipelined),
            0,
            (PARTSIZE, PARTSIZE + 10_240),
        );
        assert_eq!(batches.len(), 2, "a pipelined part's range goes on its own list");
        assert_eq!(pipelined.batches.last(), Some(&vec![(PARTSIZE, PARTSIZE + 10_240)]));

        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    /// A bound key is never replaced, so a misframed OP_PUBLICKEY must not be
    /// taken as one; eMule drops it too.
    #[test]
    fn only_an_emule_framed_public_key_is_taken() {
        let key = [0x30u8; 76];
        let mut packet = vec![key.len() as u8];
        packet.extend_from_slice(&key);
        assert_eq!(public_key_from_packet(&packet), Some(&key[..]));

        let mut trailing = packet.clone();
        trailing.push(0);
        assert_eq!(public_key_from_packet(&trailing), None, "length byte disagrees");
        assert_eq!(public_key_from_packet(&key), None, "no length byte at all");
        assert_eq!(public_key_from_packet(&[3, 1, 2, 3]), None, "shorter than eMule takes");
        assert_eq!(public_key_from_packet(&[]), None);
    }

    #[test]
    fn only_emule_framed_source_answers_are_taken() {
        use crate::network::ed2k::messages::{
            OP_ANSWERSOURCES, OP_ANSWERSOURCES2, OP_EDONKEYHEADER, OP_EMULEPROT, OP_HASHSETANSWER,
        };
        assert!(is_source_answer(OP_EMULEPROT, OP_ANSWERSOURCES, &[0; 18]));
        assert!(!is_source_answer(OP_EMULEPROT, OP_ANSWERSOURCES, &[0; 17]));
        assert!(is_source_answer(OP_EMULEPROT, OP_ANSWERSOURCES2, &[0; 19]));
        assert!(!is_source_answer(OP_EMULEPROT, OP_ANSWERSOURCES2, &[0; 18]));
        assert!(!is_source_answer(OP_EDONKEYHEADER, OP_ANSWERSOURCES, &[0; 64]));
        assert!(!is_source_answer(OP_EMULEPROT, OP_HASHSETANSWER, &[0; 64]));
    }

    /// The answers taken while waiting for file status, the hashset or a queue
    /// slot register their sources like those taken in the data loop.
    #[tokio::test]
    async fn source_answers_register_sources_for_this_file_only() {
        use crate::network::ed2k::messages::{OP_ANSWERSOURCES, OP_ANSWERSOURCES2};
        let file_hash = [0x11u8; 16];
        let sx1_ip = Ipv4Addr::new(81, 2, 3, 4);
        let sx2_ip = Ipv4Addr::new(81, 2, 3, 5);

        // SX1, version 1 (12-byte entries): the ID is the address byte-swapped.
        let mut sx1 = file_hash.to_vec();
        sx1.extend_from_slice(&1u16.to_le_bytes());
        sx1.extend_from_slice(&sx1_ip.octets());
        sx1.extend_from_slice(&4662u16.to_le_bytes());
        sx1.extend_from_slice(&[0; 6]);

        // SX2, version 4 (29-byte entries): the ID is the address as is.
        let sx2_for = |hash: [u8; 16]| {
            let mut p = vec![4u8];
            p.extend_from_slice(&hash);
            p.extend_from_slice(&1u16.to_le_bytes());
            p.extend_from_slice(&u32::from(sx2_ip).to_le_bytes());
            p.extend_from_slice(&4672u16.to_le_bytes());
            p.extend_from_slice(&[0; 6]);
            p.extend_from_slice(&[0x22; 16]);
            p.push(0);
            p
        };

        let sm = Arc::new(RwLock::new(SourceManager::new()));
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let take = |opcode: u8, payload: Vec<u8>| {
            let sm = sm.clone();
            let event_tx = event_tx.clone();
            async move {
                take_source_answer(
                    opcode,
                    &payload,
                    4,
                    &file_hash,
                    "t",
                    Some(&sm),
                    Some(&event_tx),
                    &|_, _| false,
                    0,
                )
                .await;
            }
        };

        take(OP_ANSWERSOURCES, sx1).await;
        take(OP_ANSWERSOURCES2, sx2_for(file_hash)).await;
        take(OP_ANSWERSOURCES2, sx2_for([0x99; 16])).await;

        let mut announced = Vec::new();
        while let Ok(event) = event_rx.try_recv() {
            match event {
                DownloadEvent::SourceExchange { file_hash: h, sources, .. } => {
                    assert_eq!(h, file_hash);
                    announced.extend(sources.iter().map(|s| (s.ip, s.tcp_port)));
                }
                other => panic!("unexpected event {other:?}"),
            }
        }
        assert_eq!(announced, vec![(sx1_ip, 4662), (sx2_ip, 4672)], "the wrong-file answer is ignored");

        let mut registered = sm.read().await.get_sources(&file_hash);
        registered.sort();
        assert_eq!(registered, vec![(sx1_ip, 4662), (sx2_ip, 4672)]);
        assert!(sm.read().await.get_sources(&[0x99; 16]).is_empty());
    }

    /// Duplicates move the wire counter and nothing else, so no worker
    /// signals; the tick has to notice the counter by itself.
    #[tokio::test]
    async fn wire_bytes_alone_are_reported_as_progress() {
        let (tracker, path) = test_tracker("wire-only-progress", PARTSIZE);
        let (signal_tx, signal_rx) = mpsc::channel(4);
        let (event_tx, mut event_rx) = mpsc::channel(4);
        let wire = tracker.read().await.transferred_counter();
        let aggregator = tokio::spawn(forward_progress(
            signal_rx,
            tracker.clone(),
            ProgressGate::new(wire.clone()),
            event_tx,
            "t".to_string(),
            PARTSIZE,
        ));
        // Let it take its starting point before anything moves.
        tokio::time::sleep(PROGRESS_EMIT_INTERVAL / 4).await;

        wire.fetch_add(10_240, Ordering::Relaxed);
        let event = tokio::time::timeout(PROGRESS_EMIT_INTERVAL * 10, event_rx.recv())
            .await
            .expect("a Progress event for wire bytes alone");
        assert!(matches!(
            event,
            Some(DownloadEvent::Progress { downloaded: 0, transferred: Some(10_240), .. })
        ));

        drop(signal_tx);
        aggregator.await.unwrap();
        assert!(event_rx.try_recv().is_err(), "nothing changed, so nothing more to say");
        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    /// Every live aggregator sees the same wire counter; one change is one
    /// event, not one per aggregator.
    #[tokio::test]
    async fn two_aggregators_report_one_wire_change_once() {
        let (tracker, path) = test_tracker("wire-shared-progress", PARTSIZE);
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let wire = tracker.read().await.transferred_counter();
        let gate = ProgressGate::new(wire.clone());
        let mut senders = Vec::new();
        let mut aggregators = Vec::new();
        for _ in 0..2 {
            let (signal_tx, signal_rx) = mpsc::channel(4);
            senders.push(signal_tx);
            aggregators.push(tokio::spawn(forward_progress(
                signal_rx,
                tracker.clone(),
                gate.clone(),
                event_tx.clone(),
                "t".to_string(),
                PARTSIZE,
            )));
            // Ticks out of phase, as a later phase's aggregator would be.
            tokio::time::sleep(PROGRESS_EMIT_INTERVAL / 2).await;
        }

        wire.fetch_add(10_240, Ordering::Relaxed);
        let event = tokio::time::timeout(PROGRESS_EMIT_INTERVAL * 10, event_rx.recv())
            .await
            .expect("a Progress event for the wire change");
        assert!(matches!(
            event,
            Some(DownloadEvent::Progress { transferred: Some(10_240), .. })
        ));
        tokio::time::sleep(PROGRESS_EMIT_INTERVAL * 3).await;
        assert!(event_rx.try_recv().is_err(), "the other aggregator stays quiet");

        drop(senders);
        for aggregator in aggregators {
            aggregator.await.unwrap();
        }
        assert!(event_rx.try_recv().is_err(), "closing has nothing new to flush");
        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    /// The reordering must never make a block unrequestable, or a download
    /// stalls short of complete. When duplicate work is all that is left, it is
    /// still offered — the endgame pile-on `in_progress_claims` documents.
    #[tokio::test]
    async fn every_block_stays_requestable_when_another_worker_holds_them_all() {
        use crate::network::ed2k::messages::EMBLOCKSIZE;
        let (tracker, path) = test_tracker("req-dedup-endgame", EMBLOCKSIZE * 2);

        let all: Vec<(u64, u64)> = vec![(0, EMBLOCKSIZE), (EMBLOCKSIZE, EMBLOCKSIZE * 2)];
        tracker
            .write()
            .await
            .publish_in_flight_requests(0, all.clone());

        let (blocks, _, _) = compute_part_blocks_ms(&tracker, 0, 1).await;
        assert_eq!(
            blocks, all,
            "with nothing fresh left, a piling-on worker still gets every block"
        );

        // A worker that died without withdrawing its ranges must not keep
        // steering anyone: its guard clears them on every exit path.
        tracker.write().await.clear_in_flight_requests(0);
        let (after, _, _) = compute_part_blocks_ms(&tracker, 0, 1).await;
        assert_eq!(after, all);

        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    #[tokio::test]
    async fn drop_release_channel_frees_in_progress_claim() {
        let (tracker, path) = test_tracker("drop-channel", PARTSIZE);
        let cs = Arc::new(RwLock::new(ChunkSelector::new(1)));
        let tx = spawn_drop_release_worker(tracker.clone(), cs);
        {
            let mut g = InProgressGuard::with_release_tx(tracker.clone(), 0, tx.clone());
            g.claim(0).await;
            assert!(tracker.read().await.is_in_progress(0));
            drop(g);
        }
        let start = std::time::Instant::now();
        while tracker.read().await.is_in_progress(0)
            && start.elapsed() < std::time::Duration::from_secs(1)
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            !tracker.read().await.is_in_progress(0),
            "drop channel must release the claim"
        );
        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    #[tokio::test]
    async fn drop_release_closed_channel_falls_back_to_lock() {
        let (tracker, path) = test_tracker("drop-closed", PARTSIZE);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        drop(rx);
        {
            let mut g = InProgressGuard::with_release_tx(tracker.clone(), 0, tx);
            g.claim(0).await;
            assert!(tracker.read().await.is_in_progress(0));
            drop(g);
        }
        assert!(
            !tracker.read().await.is_in_progress(0),
            "closed drop channel must still release via the lock fallback"
        );
        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    #[tokio::test]
    async fn write_reservation_closed_channel_falls_back_to_lock() {
        let (tracker, path) = test_tracker("wr-closed", 1000);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        drop(rx);
        {
            let reservation =
                WriteReservation::acquire_with_release(&tracker, 0, 400, Some(tx)).await;
            assert_eq!(reservation.ranges(), &[(0, 400)]);
            assert_eq!(tracker.read().await.write_reservation_count(), 1);
        }
        assert_eq!(
            tracker.read().await.write_reservation_count(),
            0,
            "closed drop channel must still hand the reservation back"
        );
        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    #[test]
    fn unregister_own_tracker_leaves_replacement() {
        let (old, path1) = test_tracker("reg-old", PARTSIZE);
        let (new, path2) = test_tracker("reg-new", PARTSIZE);
        let registry: SharedTrackerRegistry = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        registry.lock().insert("tid".into(), old.clone());
        registry.lock().insert("tid".into(), new.clone());
        unregister_own_tracker(&registry, "tid", &old);
        {
            let reg = registry.lock();
            let got = reg.get("tid").expect("replacement must remain");
            assert!(Arc::ptr_eq(got, &new));
        }
        unregister_own_tracker(&registry, "tid", &new);
        assert!(registry.lock().get("tid").is_none());
        let _ = std::fs::remove_file(path1.with_extension("part.met"));
        let _ = std::fs::remove_file(path2.with_extension("part.met"));
    }

    #[tokio::test]
    async fn wire_avail_closed_channel_falls_back_to_lock() {
        let cs = Arc::new(RwLock::new(ChunkSelector::new(1)));
        {
            let mut sel = cs.write().await;
            sel.part_frequency[0] = 1;
            sel.total_sources = 1;
        }
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        drop(rx);
        drop(WireAvailabilityGuard {
            chunk_sel: Some(cs.clone()),
            avail: Some(vec![true]),
            drop_tx: Some(tx),
        });
        let sel = cs.read().await;
        assert_eq!(sel.total_sources, 0);
        assert_eq!(sel.part_frequency[0], 0);
    }

    #[tokio::test]
    async fn source_abort_set_aborts_children_on_drop() {
        let flag = Arc::new(AtomicBool::new(false));
        let set = SourceAbortSet::new();
        let flag2 = flag.clone();
        let h = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            flag2.store(true, Ordering::Relaxed);
        });
        set.track(&h);
        drop(set);
        let joined = h.await;
        assert!(joined.is_err(), "child must be aborted");
        assert!(!flag.load(Ordering::Relaxed));
    }

    /// H1b: a reservation that is never committed — an early `?`, a `bail!`, or
    /// the whole future being dropped on cancellation — must hand its range
    /// back. A leaked reservation is a gap no worker is ever allowed to fill
    /// again, which would permanently wedge that byte range.
    #[tokio::test]
    async fn a_dropped_reservation_hands_its_range_back_unwritten() {
        let (tracker, path) = test_tracker("reserve-drop", 1000);
        {
            let reservation = WriteReservation::acquire(&tracker, 0, 400).await;
            assert_eq!(reservation.ranges(), &[(0, 400)]);
            assert_eq!(tracker.read().await.write_reservation_count(), 1);
        }
        {
            let t = tracker.read().await;
            assert_eq!(t.write_reservation_count(), 0);
            assert_eq!(
                t.gap_list(),
                &[(0, 1000)],
                "nothing was written, so nothing may be marked present"
            );
        }
        assert_eq!(
            tracker.write().await.reserve_write_subranges(0, 400),
            vec![(0, 400)],
            "the released range must be reservable again"
        );

        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    /// The reservation set is what replaces holding the tracker guard across
    /// the disk write: two workers must never be handed the same bytes.
    #[tokio::test]
    async fn two_workers_cannot_reserve_the_same_subrange() {
        let (tracker, path) = test_tracker("reserve-exclusive", 1000);
        let first = WriteReservation::acquire(&tracker, 0, 400).await;
        assert_eq!(first.ranges(), &[(0, 400)]);

        let second = WriteReservation::acquire(&tracker, 200, 600).await;
        assert_eq!(
            second.ranges(),
            &[(400, 600)],
            "only the bytes outside the first reservation are writable"
        );

        let third = WriteReservation::acquire(&tracker, 100, 300).await;
        assert!(
            third.ranges().is_empty(),
            "a block fully inside another worker's reservation is a duplicate"
        );

        drop(third);
        drop(second);
        drop(first);
        assert_eq!(tracker.read().await.write_reservation_count(), 0);

        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    /// Error semantics of the two-phase write: the sub-ranges that reached
    /// disk are committed to the gap map even when a later one fails, so
    /// written bytes are never left untracked, and the rest go back.
    #[tokio::test]
    async fn a_partial_write_commits_the_prefix_and_releases_the_rest() {
        let (tracker, path) = test_tracker("reserve-partial", 1000);
        // Two gaps, so one received block yields two sub-ranges.
        tracker.write().await.fill_range(400, 500);

        let mut reservation = WriteReservation::acquire(&tracker, 0, 1000).await;
        assert_eq!(reservation.ranges(), &[(0, 400), (500, 1000)]);

        // The first sub-range reached disk; the second write failed.
        assert_eq!(reservation.finish(1).await, 400);

        let t = tracker.read().await;
        assert_eq!(
            t.gap_list(),
            &[(500, 1000)],
            "only the sub-range that reached disk is marked present"
        );
        assert_eq!(
            t.write_reservation_count(),
            0,
            "the failed sub-range must be handed back, not leaked"
        );
        drop(t);

        let _ = std::fs::remove_file(path.with_extension("part.met"));
    }

    fn build_sending_part_32(hash: [u8; 16], start: u32, end: u32, data: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(24 + data.len());
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(&start.to_le_bytes());
        buf.extend_from_slice(&end.to_le_bytes());
        buf.extend_from_slice(data);
        buf
    }

    #[test]
    fn parse_sending_part_32_accepts_matching_length() {
        let hash = [0x11; 16];
        let data = vec![0xABu8; 100];
        let payload = build_sending_part_32(hash, 1000, 1100, &data);
        let (h, start, end, out) = parse_sending_part_32(&payload).unwrap();
        assert_eq!(h, hash);
        assert_eq!(start, 1000);
        assert_eq!(end, 1100);
        assert_eq!(out, &data[..]);
    }

    #[test]
    fn parse_sending_part_32_rejects_length_mismatch() {
        let hash = [0x22; 16];
        let short_data = vec![0xCDu8; 50];
        let payload = build_sending_part_32(hash, 1000, 1100, &short_data);
        assert!(
            parse_sending_part_32(&payload).is_err(),
            "declared block length must match the actual trailing data"
        );
    }

    #[test]
    fn parse_sending_part_32_rejects_end_before_start() {
        let hash = [0x33; 16];
        let payload = build_sending_part_32(hash, 2000, 1000, &[]);
        assert!(parse_sending_part_32(&payload).is_err());
    }

    /// A 32-bit OP_SENDINGPART is legal for a file of ANY size: the sender
    /// picks the opcode from the block's end offset, not the file size, so
    /// every block inside the first 4 GiB of a >4 GiB file arrives 32-bit.
    /// Refusing those made files over 4 GiB undownloadable — the first data
    /// packet from every source tore the connection down.
    #[test]
    fn parse_sending_part_32_addresses_a_file_over_4gib() {
        const FILE_SIZE: u64 = 8 * 1024 * 1024 * 1024;
        let hash = [0x44; 16];
        // Highest-addressed block eMule still frames with the 32-bit opcode.
        let end = u32::MAX;
        let start = end - 180;
        let data = vec![0x5Au8; 180];
        let payload = build_sending_part_32(hash, start, end, &data);
        let (h, s, e, out) = parse_sending_part_32(&payload).unwrap();
        assert_eq!(h, hash);
        assert_eq!(s, start as u64, "32-bit start must widen, not wrap");
        assert_eq!(e, end as u64, "32-bit end must widen, not wrap");
        assert_eq!(out, &data[..]);
        // ...and the receive loop's structural validation must accept it.
        assert!(s < e && e <= FILE_SIZE && out.len() == (e - s) as usize);
    }

    /// A transfer whose only known peer is parked awaiting a connect-back
    /// starts with zero dialable sources on purpose. Bailing on that killed the
    /// worker before it could poll `new_established_rx`, so the Ember
    /// `CALLBACK_REQ` / LowID broker stream had nowhere to land and the
    /// transfer flapped Active → "no sources available" → Searching forever.
    #[test]
    fn a_worker_that_can_still_be_injected_into_must_not_bail() {
        // No sources, but the callback path can still hand us a live stream.
        assert!(
            !no_source_can_ever_arrive(true, true, true),
            "a parked-source transfer must start and wait for its callback"
        );
        assert!(
            !no_source_can_ever_arrive(true, false, true),
            "an established-stream channel alone is reason enough to wait"
        );
        assert!(
            !no_source_can_ever_arrive(true, true, false),
            "so is a metadata-injection channel"
        );
        // Nothing can ever arrive: this is the only real dead end.
        assert!(no_source_can_ever_arrive(true, false, false));
        // And a worker that already has sources never bails regardless.
        assert!(!no_source_can_ever_arrive(false, false, false));
    }

    #[test]
    fn injection_wait_breaks_when_channel_is_closed() {
        assert_eq!(
            injection_wait_action(true, false, false, false),
            InjectionWaitAction::Break,
        );
    }

    #[test]
    fn injection_wait_starts_deadline_once_sources_finish() {
        assert_eq!(
            injection_wait_action(true, true, false, false),
            InjectionWaitAction::StartDeadline,
        );
        assert_eq!(
            injection_wait_action(true, true, true, false),
            InjectionWaitAction::Continue,
        );
        assert_eq!(
            injection_wait_action(true, true, true, true),
            InjectionWaitAction::Break,
        );
    }

    /// The file finishing while this worker sat in its read outranks every
    /// other exit. The part claim it still holds is the one thing keeping
    /// `all_complete_and_settled` false, so until it lets go the parent never
    /// emits Verifying and the row sits at 100% still calling itself active —
    /// for up to `DOWNLOADTIMEOUT_SECS`, since nothing else here would fire.
    #[test]
    fn a_finished_file_ends_the_read_wait_whatever_else_is_true() {
        // Mid-transfer, requests outstanding, patience to spare: still done.
        assert_eq!(
            read_timeout_action(true, false, false, true, 0, 5, true, true),
            ReadTimeoutAction::FileComplete,
        );
        // And for a source that never got its first byte.
        assert_eq!(
            read_timeout_action(true, false, false, false, 0, 5, true, true),
            ReadTimeoutAction::FileComplete,
        );
    }

    /// eMule keeps a peer that took the slot but hasn't started, and re-states
    /// the request instead of dropping it. That patience is bounded three ways.
    #[test]
    fn a_peer_that_never_started_is_re_asserted_until_its_budget_is_spent() {
        assert_eq!(
            read_timeout_action(false, false, false, false, 0, 5, true, true),
            ReadTimeoutAction::Reassert,
        );
        assert_eq!(
            read_timeout_action(false, false, false, false, 5, 5, true, true),
            ReadTimeoutAction::GiveUpNoData,
            "re-assert cap reached",
        );
        assert_eq!(
            read_timeout_action(false, false, false, false, 0, 5, false, true),
            ReadTimeoutAction::GiveUpNoData,
            "past the queue-wait budget",
        );
        assert_eq!(
            read_timeout_action(false, false, false, false, 0, 5, true, false),
            ReadTimeoutAction::GiveUpNoData,
            "nothing left to re-assert",
        );
    }

    /// A peer that delivered and then went quiet is a stall, not a slow start:
    /// re-asserting it would hold a slot open on a dead connection.
    #[test]
    fn a_peer_that_went_silent_mid_transfer_is_never_re_asserted() {
        assert_eq!(
            read_timeout_action(false, false, false, true, 0, 5, true, true),
            ReadTimeoutAction::GiveUpStalled,
        );
    }

    /// Having drained every request after data arrived is an ordinary exit,
    /// not a failure, so it must be reached before the stall arm marks the
    /// source bad.
    #[test]
    fn a_worker_with_nothing_left_in_flight_exits_cleanly() {
        assert_eq!(
            read_timeout_action(false, true, true, true, 0, 5, true, true),
            ReadTimeoutAction::RequestsDrained,
        );
        // Outstanding empty but batches left (or the reverse) is not drained:
        // there is still work this source can be asked to do.
        assert_eq!(
            read_timeout_action(false, true, false, true, 0, 5, true, true),
            ReadTimeoutAction::GiveUpStalled,
        );
        assert_eq!(
            read_timeout_action(false, false, true, false, 0, 5, true, true),
            ReadTimeoutAction::Reassert,
        );
    }

    /// A worker that only verified a part, or wrote some of it, is not named
    /// as the sender of its corruption; one that wrote every byte is.
    #[test]
    fn a_corrupt_part_names_its_verifier_only_when_it_sent_the_whole_part() {
        let peer = [7u8; 16];
        assert_eq!(corrupt_part_sender(0, PARTSIZE, peer), None);
        assert_eq!(corrupt_part_sender(PARTSIZE - 1, PARTSIZE, peer), None);
        assert_eq!(corrupt_part_sender(PARTSIZE, PARTSIZE, peer), Some(peer));
    }

    /// Every batch went out up front and the 30 s request timeout emptied the
    /// window before the first byte: a slot-granting peer slow to start, not a
    /// finished worker. It is re-asserted like any other, and given up only
    /// once that budget is spent.
    #[test]
    fn a_window_drained_before_the_first_byte_is_re_asserted_not_ended() {
        assert_eq!(
            read_timeout_action(false, true, true, false, 0, 5, true, true),
            ReadTimeoutAction::Reassert,
        );
        assert_eq!(
            read_timeout_action(false, true, true, false, 5, 5, true, true),
            ReadTimeoutAction::GiveUpNoData,
        );
    }

    /// Cold-start (speed == 0) must keep enough blocks pending to fill more
    /// than one request packet when there's enough gap material in the file.
    /// Regressing this to a single packet would recreate the multi-second
    /// cold-pipe-stall on high-bandwidth peers.
    #[test]
    fn outstanding_requests_cold_start_uses_mid_tier_pipeline() {
        // Normal file: plenty of remaining parts, plenty of gap bytes.
        let blocks = outstanding_blocks_for_speed_ms(
            0,
            100,                // remaining_parts > 4
            1024 * 1024 * 1024, // plenty of gap to pull from
        );
        assert!(
            blocks > MAX_BLOCKS_PER_REQUEST,
            "cold-start budget should span more than one packet, got {blocks}",
        );
    }

    /// ...but small-file / endgame cases (remaining_parts <= 4) must stay
    /// conservative. The budget is chosen once per part and never revised, so on
    /// a file this small the unknown-speed guess is the depth for the whole
    /// transfer — if it leaks the optimistic default in here, a trickle uploader
    /// is handed minutes of outstanding data and drops us on its send timeout.
    ///
    /// Asserted with a gap large enough that the trailing gap clamp is not what
    /// produces the answer. That clamp is why the previous version of this test
    /// passed while the branch it names was in fact leaking: it asked for
    /// `(0, 2, 1024)`, and 1024 bytes of gap floors any budget to a single block
    /// no matter what the ladder said.
    #[test]
    fn outstanding_requests_cold_start_respects_small_file_clamp() {
        for &remaining_parts in &[1usize, 2, 3, 4] {
            let blocks = outstanding_blocks_for_speed_ms(0, remaining_parts, u64::from(u32::MAX));
            assert!(
                blocks <= 2,
                "cold start on a {remaining_parts}-part file must stay inside a \
                 trickle uploader's send timeout, got {blocks}",
            );
        }
        // A file with more parts still gets the optimistic default, because its
        // next part re-measures and corrects it.
        assert!(
            outstanding_blocks_for_speed_ms(0, 100, u64::from(u32::MAX)) > MAX_BLOCKS_PER_REQUEST,
        );
        // The gap clamp still has the final say when there is almost nothing left.
        assert_eq!(outstanding_blocks_for_speed_ms(0, 2, 1024), 1);
    }

    /// Going faster must never shrink the pipeline. The endgame branch used to
    /// run its own ladder in which 1.2-4 KB/s got fewer blocks than
    /// 0.6-1.2 KB/s, so a source that picked up speed had its request depth
    /// halved and delivered in stutters. eMule's ladder
    /// (`DownloadClient.cpp:804-810`) is monotonic and has no endgame variant;
    /// what limits the endgame here is the clamp, not the speed tiers.
    #[test]
    fn a_faster_source_is_never_given_a_shallower_pipeline() {
        for &remaining_parts in &[1usize, 2, 3, 4, 8, 100] {
            // Enough gap that the endgame clamps are not what is under test.
            let gap = u64::from(u32::MAX);
            let mut previous = 0usize;
            for speed in [
                0u64, 1, 599, 600, 1_199, 1_200, 4_095, 4_096, 9_215, 9_216, 76_799, 76_800,
                153_599, 153_600, 307_200, 1_048_576, 4_194_304,
            ] {
                // The documented cold-start case is deliberately optimistic and
                // is not part of the ordering.
                if speed == 0 {
                    continue;
                }
                let blocks = outstanding_blocks_for_speed_ms(speed, remaining_parts, gap);
                assert!(
                    blocks >= previous,
                    "{remaining_parts} parts left: {speed} B/s got {blocks} blocks, \
                     fewer than the slower tier's {previous}",
                );
                previous = blocks;
            }
        }
    }

    /// The budget is a *block* count, and on a trickle slot it has to actually
    /// hold the packet down to that many blocks.
    ///
    /// eMule drops to 1 or 2 blocks below 9 KB/s specifically so a fast uploader
    /// does not time out waiting for a slow downloader to drain the data
    /// (`DownloadClient.cpp:795-806`). Ember previously turned the budget into a
    /// packet count and then filled every packet with 3 blocks, so the slowest
    /// peers asked for 540 KB — the exact thing the tier exists to prevent.
    #[test]
    fn trickle_tiers_request_fewer_than_three_blocks_per_packet() {
        let plenty = 1024 * 1024 * 1024;

        // Below 4 KB/s: one block, one block per packet.
        let blocks = outstanding_blocks_for_speed_ms(2 * 1024, 100, plenty);
        assert_eq!(blocks, 1);
        assert_eq!(blocks.min(MAX_BLOCKS_PER_REQUEST), 1);
        assert_eq!(blocks.div_ceil(blocks.min(MAX_BLOCKS_PER_REQUEST)), 1);

        // 4..9 KB/s: two blocks in a single packet, not three.
        let blocks = outstanding_blocks_for_speed_ms(6 * 1024, 100, plenty);
        assert_eq!(blocks, 2);
        assert_eq!(blocks.min(MAX_BLOCKS_PER_REQUEST), 2);
        assert_eq!(blocks.div_ceil(blocks.min(MAX_BLOCKS_PER_REQUEST)), 1);
    }

    /// Every tier at or above 3 is a multiple of 3, so switching the budget from
    /// packets to blocks must leave the fast tiers byte-for-byte identical. This
    /// is what bounds the blast radius of that change to the trickle tiers.
    #[test]
    fn fast_tiers_keep_their_previous_packet_geometry() {
        let plenty = 1024 * 1024 * 1024;
        for speed in [
            20 * 1024,
            100 * 1024,
            200 * 1024,
            500 * 1024,
            4 * 1024 * 1024,
        ] {
            let blocks = outstanding_blocks_for_speed_ms(speed, 100, plenty);
            assert_eq!(
                blocks % MAX_BLOCKS_PER_REQUEST,
                0,
                "tier at {speed} B/s should be a whole number of full packets, got {blocks}",
            );
            let per_packet = blocks.min(MAX_BLOCKS_PER_REQUEST);
            assert_eq!(per_packet, MAX_BLOCKS_PER_REQUEST);
            // The old packet count was `((blocks + 2) / 3).max(1)`.
            assert_eq!(blocks.div_ceil(per_packet), ((blocks + 2) / 3).max(1));
        }
    }
}

/// Hard cap on the number of file entries surfaced from a browse
/// response. L9: the upstream packet limit is 5 MB so a malicious
/// peer could pack ~5000 entries with very long names (tens of KB
/// each) and stress the non-virtualised browse table in the UI.
/// 1000 entries is a generous ceiling for honest peers (eMule
/// shared-files lists rarely exceed a few hundred) while keeping
/// the rendered DOM under control. Names are truncated to 256
/// bytes — UTF-8 boundary preserved by `String::from_utf8_lossy` —
/// so a single oversized name can't wedge the layout either.
const MAX_BROWSE_ENTRIES: usize = 1000;
const MAX_BROWSE_NAME_BYTES: usize = 256;
/// Ember browse-response v1 marker. Legacy payloads omit this and carry
/// no AICH roots; v1 appends an optional per-entry AICH flag + 20 bytes.
pub(crate) const BROWSE_RESPONSE_V1_MAGIC: &[u8; 4] = b"EBR1";

pub(crate) fn browse_request_supports_v1(payload: &[u8]) -> bool {
    payload == BROWSE_RESPONSE_V1_MAGIC
}

/// A filtered browse request, from 1.8.0: `EBR2 || name_len(u16 LE) || name
/// filter (UTF-8) || constraint block`, answered in the v1 format with the
/// filter applied before the caps. Sent only to a friend that advertised
/// `EMBER_FEATURE_FILTERED_BROWSE`: to anyone else it is not exactly `EBR1`,
/// and an unpatched answerer would reply in the format before v1.
pub(crate) const BROWSE_REQUEST_V2_MAGIC: &[u8; 4] = b"EBR2";
/// Longest name filter sent or read, in bytes.
pub(crate) const MAX_BROWSE_FILTER_TEXT: usize = 256;

/// What a filtered browse asks for. The name filter is the browse's own; the
/// rest is the DHT walk's constraint block, so both read `Video` alike.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BrowseFilter {
    /// Matched case-insensitively against the name, or against the hash when
    /// it is eight hex digits or more, as the dialog's own filter box matches.
    pub(crate) text: String,
    pub(crate) constraints: crate::network::ember::dht::messages::ValueConstraints,
}

impl BrowseFilter {
    pub(crate) fn is_empty(&self) -> bool {
        self.text.trim().is_empty() && self.constraints.is_empty()
    }

    /// Whether a shared file with `name`, `size` and ed2k `hash_hex` passes.
    /// Size and type as `record_matches_constraints` judges a DHT record.
    pub(crate) fn admits(&self, name: &str, size: u64, hash_hex: &str) -> bool {
        let c = &self.constraints;
        if c.min_size.is_some_and(|min| size < min) || c.max_size.is_some_and(|max| max > 0 && size > max) {
            return false;
        }
        let extension = name.rsplit_once('.').map(|(_, e)| e).unwrap_or_default();
        if c.file_type.as_ref().is_some_and(|want| crate::search::index::infer_file_type(extension) != *want) {
            return false;
        }
        if c.file_extension.as_ref().is_some_and(|want| !extension.eq_ignore_ascii_case(want)) {
            return false;
        }
        let text = self.text.trim().to_lowercase();
        // The hash only for text that can be part of one: a short word such as
        // `face` is in some hashes by chance, and those hits used up the room
        // in the answer before the names that match.
        let could_be_hash = text.len() >= 8 && text.bytes().all(|b| b.is_ascii_hexdigit());
        text.is_empty()
            || name.to_lowercase().contains(&text)
            || (could_be_hash && hash_hex.to_lowercase().contains(&text))
    }
}

pub(crate) fn encode_browse_request_v2(filter: &BrowseFilter) -> Vec<u8> {
    let mut text = filter.text.trim();
    while text.len() > MAX_BROWSE_FILTER_TEXT {
        let mut cut = MAX_BROWSE_FILTER_TEXT;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text = &text[..cut];
    }
    let mut out = Vec::with_capacity(4 + 2 + text.len() + 32);
    out.extend_from_slice(BROWSE_REQUEST_V2_MAGIC);
    out.extend_from_slice(&(text.len() as u16).to_le_bytes());
    out.extend_from_slice(text.as_bytes());
    out.extend_from_slice(&crate::network::ember::dht::messages::encode_constraint_block(&filter.constraints));
    out
}

/// The filter of an `EBR2` request; `None` for anything else, `EBR1`
/// included. Compared on its own marker exactly, never as a prefix of
/// another's, so the next request kind cannot be misread as this one.
pub(crate) fn browse_request_filter(payload: &[u8]) -> Option<BrowseFilter> {
    let rest = payload.strip_prefix(BROWSE_REQUEST_V2_MAGIC.as_slice())?;
    let len = u16::from_le_bytes([*rest.first()?, *rest.get(1)?]) as usize;
    if len > MAX_BROWSE_FILTER_TEXT {
        return None;
    }
    let text = std::str::from_utf8(rest.get(2..2 + len)?).ok()?.to_string();
    let constraints = crate::network::ember::dht::messages::decode_constraint_block(&rest[2 + len..]);
    Some(BrowseFilter { text, constraints })
}

/// One browse listing row: `(ed2k_hash_hex, size, name, optional_aich_hex, optional_ember_hex)`.
pub(crate) type BrowseEntry = (String, u64, String, Option<String>, Option<String>);

/// Encode a friend-browse answer. When `aich` is a valid 40-char hex root it
/// is included; otherwise the flag is zero — never invent a pin.
///
/// Ember BLAKE3 digests ride a trailer after the v1 body (32 bytes per entry,
/// zeros when unknown). Pre-1.5.5 parsers stop after `count` v1 rows and
/// ignore the rest, so this stays compatible with EBR1.
pub(crate) fn encode_browse_response_v1<'a, I>(entries: I) -> Vec<u8>
where
    I: IntoIterator<
        Item = (
            &'a [u8; 16],
            u64,
            &'a [u8],
            Option<&'a [u8; 20]>,
            Option<&'a [u8; 32]>,
        ),
    >,
{
    let mut out = Vec::new();
    out.extend_from_slice(BROWSE_RESPONSE_V1_MAGIC);
    let count_offset = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());
    let mut count = 0u32;
    let mut ember_trailer = Vec::new();
    for (hash, size, name, aich, ember) in entries {
        if count as usize >= MAX_BROWSE_ENTRIES {
            break;
        }
        out.extend_from_slice(hash);
        out.extend_from_slice(&size.to_le_bytes());
        let name_len = name.len().min(MAX_BROWSE_NAME_BYTES).min(u16::MAX as usize) as u16;
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&name[..name_len as usize]);
        match aich {
            Some(root) => {
                out.push(1);
                out.extend_from_slice(root);
            }
            None => out.push(0),
        }
        ember_trailer.extend_from_slice(&ember.copied().unwrap_or([0u8; 32]));
        count += 1;
    }
    out[count_offset..count_offset + 4].copy_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&ember_trailer);
    out
}

/// Exact legacy count-first response. It intentionally has no marker or AICH
/// flag, so pre-EBR1 clients consume the same bytes they always did.
pub(crate) fn encode_browse_response_legacy<'a, I>(entries: I) -> Vec<u8>
where
    I: IntoIterator<Item = (&'a [u8; 16], u64, &'a [u8])>,
{
    let mut out = Vec::new();
    let count_offset = out.len();
    out.extend_from_slice(&0u32.to_le_bytes());
    let mut count = 0u32;
    for (hash, size, name) in entries {
        if count as usize >= MAX_BROWSE_ENTRIES {
            break;
        }
        out.extend_from_slice(hash);
        out.extend_from_slice(&size.to_le_bytes());
        let name_len = name.len().min(u16::MAX as usize) as u16;
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&name[..name_len as usize]);
        count += 1;
    }
    out[count_offset..count_offset + 4].copy_from_slice(&count.to_le_bytes());
    out
}

/// Marks the details section of a browse answer, from 1.8.0: after the Ember
/// digests, and only to a friend that announced
/// `EMBER_FEATURE_BROWSE_DETAILS`. Then, for each entry in order,
/// `folder_len(u16 LE) || folder || duration(u32 LE) || bitrate(u32 LE) ||
/// codec_len(u8) || codec`, a 0 for an unknown number.
pub(crate) const BROWSE_DETAILS_MAGIC: &[u8; 4] = b"EBD1";
pub(crate) const MAX_BROWSE_FOLDER_BYTES: usize = 256;
const MAX_BROWSE_CODEC_BYTES: usize = 32;

/// What a browse answer says of a file besides its name, from 1.8.0.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BrowseDetail {
    /// The folder it is in: the shared folder's name, then the folders below
    /// it, `/`-separated. Empty when the friend does not show folders.
    pub folder: String,
    /// Playback length in seconds.
    pub duration: Option<u32>,
    /// In kbps.
    pub bitrate: Option<u32>,
    pub codec: Option<String>,
}

/// The longest prefix of `text` within `max` bytes that ends on a character.
fn cut_to(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// A browse answer's details section, one record per entry the answer it
/// follows carries, in its order.
pub(crate) fn encode_browse_details<'a>(details: impl IntoIterator<Item = &'a BrowseDetail>) -> Vec<u8> {
    let mut out = BROWSE_DETAILS_MAGIC.to_vec();
    for detail in details.into_iter().take(MAX_BROWSE_ENTRIES) {
        let folder = cut_to(&detail.folder, MAX_BROWSE_FOLDER_BYTES);
        out.extend_from_slice(&(folder.len() as u16).to_le_bytes());
        out.extend_from_slice(folder.as_bytes());
        out.extend_from_slice(&detail.duration.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&detail.bitrate.unwrap_or(0).to_le_bytes());
        let codec = cut_to(detail.codec.as_deref().unwrap_or(""), MAX_BROWSE_CODEC_BYTES);
        out.push(codec.len() as u8);
        out.extend_from_slice(codec.as_bytes());
    }
    out
}

/// `count` records of a details section after its marker, or none if they do
/// not all read: details out of step with the entries are worse than none.
fn parse_browse_details(data: &[u8], count: usize) -> Vec<BrowseDetail> {
    let mut details = Vec::with_capacity(count);
    let mut pos = 0;
    let take = |pos: &mut usize, len: usize| -> Option<&[u8]> {
        let bytes = data.get(*pos..pos.checked_add(len)?)?;
        *pos += len;
        Some(bytes)
    };
    let number = |bytes: &[u8]| Some(u32::from_le_bytes(bytes.try_into().ok()?)).filter(|n| *n > 0);
    for _ in 0..count {
        let Some(detail) = (|| {
            let folder_len = usize::from(u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?));
            if folder_len > MAX_BROWSE_FOLDER_BYTES {
                return None;
            }
            let folder = std::str::from_utf8(take(&mut pos, folder_len)?).ok()?.to_string();
            let duration = number(take(&mut pos, 4)?);
            let bitrate = number(take(&mut pos, 4)?);
            let codec_len = usize::from(take(&mut pos, 1)?[0]);
            if codec_len > MAX_BROWSE_CODEC_BYTES {
                return None;
            }
            let codec = std::str::from_utf8(take(&mut pos, codec_len)?).ok()?;
            Some(BrowseDetail {
                folder,
                duration,
                bitrate,
                codec: (!codec.is_empty()).then(|| codec.to_string()),
            })
        })() else {
            return Vec::new();
        };
        details.push(detail);
    }
    details
}

#[cfg(test)]
pub(crate) fn parse_browse_response(data: &[u8]) -> Vec<BrowseEntry> {
    parse_browse_response_with_details(data).0
}

/// [`parse_browse_response`], with the details section's records when the
/// answer carries one (empty when not).
pub(crate) fn parse_browse_response_with_details(data: &[u8]) -> (Vec<BrowseEntry>, Vec<BrowseDetail>) {
    if data.starts_with(BROWSE_RESPONSE_V1_MAGIC) {
        return parse_browse_response_v1(&data[BROWSE_RESPONSE_V1_MAGIC.len()..]);
    }
    (parse_browse_response_legacy(data), Vec::new())
}

fn parse_browse_response_legacy(data: &[u8]) -> Vec<BrowseEntry> {
    let mut entries = Vec::new();
    if data.len() < 4 {
        return entries;
    }
    let count = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let mut pos = 4;
    for _ in 0..count.min(MAX_BROWSE_ENTRIES) {
        if pos + 16 + 8 + 2 > data.len() {
            break;
        }
        let hash = hex::encode(&data[pos..pos + 16]);
        pos += 16;
        let size = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap_or([0; 8]));
        pos += 8;
        let name_len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + name_len > data.len() {
            break;
        }
        let name_byte_end = name_len.min(MAX_BROWSE_NAME_BYTES);
        let name = String::from_utf8_lossy(&data[pos..pos + name_byte_end]).to_string();
        pos += name_len;
        entries.push((hash, size, name, None, None));
    }
    entries
}

fn parse_browse_response_v1(data: &[u8]) -> (Vec<BrowseEntry>, Vec<BrowseDetail>) {
    let mut entries = Vec::new();
    if data.len() < 4 {
        return (entries, Vec::new());
    }
    let count = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let mut pos = 4;
    for _ in 0..count.min(MAX_BROWSE_ENTRIES) {
        if pos + 16 + 8 + 2 > data.len() {
            break;
        }
        let hash = hex::encode(&data[pos..pos + 16]);
        pos += 16;
        let size = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap_or([0; 8]));
        pos += 8;
        let name_len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + name_len > data.len() {
            break;
        }
        let name_byte_end = name_len.min(MAX_BROWSE_NAME_BYTES);
        let name = String::from_utf8_lossy(&data[pos..pos + name_byte_end]).to_string();
        pos += name_len;
        if pos >= data.len() {
            break;
        }
        let aich_flag = data[pos];
        pos += 1;
        let aich = if aich_flag == 1 {
            if pos + 20 > data.len() {
                break;
            }
            let hex = hex::encode(&data[pos..pos + 20]);
            pos += 20;
            Some(hex)
        } else {
            None
        };
        entries.push((hash, size, name, aich, None));
    }
    let declared = count.min(MAX_BROWSE_ENTRIES);
    let digests_end = pos + declared * 32;
    let details_at = data
        .get(digests_end..)
        .and_then(|rest| rest.strip_prefix(BROWSE_DETAILS_MAGIC.as_slice()));
    if entries.len() != declared || !(digests_end == data.len() || details_at.is_some()) {
        return (entries, Vec::new());
    }
    for (i, entry) in entries.iter_mut().enumerate() {
        let start = pos + i * 32;
        let digest = &data[start..start + 32];
        if digest.iter().any(|&b| b != 0) {
            entry.4 = Some(hex::encode(digest));
        }
    }
    let details = details_at.map(|rest| parse_browse_details(rest, declared)).unwrap_or_default();
    (entries, details)
}

#[cfg(test)]
mod browse_response_tests {
    use super::*;

    #[test]
    fn browse_v1_round_trips_optional_aich() {
        let hash = [0x11u8; 16];
        let aich = [0xABu8; 20];
        let ember = [0xCDu8; 32];
        let encoded = encode_browse_response_v1([
            (
                &hash,
                42u64,
                b"song.mp3".as_slice(),
                Some(&aich),
                Some(&ember),
            ),
            (&hash, 7u64, b"readme.txt".as_slice(), None, None),
        ]);
        assert!(encoded.starts_with(BROWSE_RESPONSE_V1_MAGIC));
        let parsed = parse_browse_response(&encoded);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, hex::encode(hash));
        assert_eq!(parsed[0].1, 42);
        assert_eq!(parsed[0].2, "song.mp3");
        assert_eq!(parsed[0].3.as_deref(), Some(hex::encode(aich).as_str()));
        assert_eq!(parsed[0].4.as_deref(), Some(hex::encode(ember).as_str()));
        assert_eq!(parsed[1].3, None);
        assert_eq!(parsed[1].4, None);
    }

    /// The details section follows the digests and is read only whole; an
    /// answer without one is byte for byte what an older friend reads.
    #[test]
    fn browse_details_follow_the_digests_and_are_read_only_whole() {
        let (a, b) = ([0x11u8; 16], [0x22u8; 16]);
        let ember = [0xCDu8; 32];
        let rows = || {
            encode_browse_response_v1([
                (&a, 42u64, b"song.mp3".as_slice(), None, Some(&ember)),
                (&b, 7u64, b"readme.txt".as_slice(), None, None),
            ])
        };
        let details = [
            BrowseDetail {
                folder: "Music/Rock".into(),
                duration: Some(212),
                bitrate: Some(320),
                codec: Some("mp3".into()),
            },
            BrowseDetail::default(),
        ];
        let plain = rows();
        assert_eq!(parse_browse_response_with_details(&plain).1, Vec::new());

        let mut answer = rows();
        answer.extend(encode_browse_details(&details));
        assert!(answer.starts_with(&plain), "the details only follow");
        let (entries, got) = parse_browse_response_with_details(&answer);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].4.as_deref(), Some(hex::encode(ember).as_str()), "the digests still read");
        assert_eq!(got, details);

        let mut cut = answer.clone();
        cut.pop();
        let (entries, got) = parse_browse_response_with_details(&cut);
        assert_eq!(entries[0].4.as_deref(), Some(hex::encode(ember).as_str()));
        assert!(got.is_empty(), "a record cut short leaves none");

        let mut long = rows();
        long.extend(encode_browse_details(&[BrowseDetail {
            folder: "é".repeat(200),
            codec: Some("x".repeat(40)),
            ..BrowseDetail::default()
        }]));
        let got = parse_browse_response_with_details(&long).1;
        assert!(got.is_empty(), "one record for two entries is out of step");
        let one = encode_browse_response_v1([(&a, 1u64, b"a".as_slice(), None, None)]);
        let mut capped = one.clone();
        capped.extend(encode_browse_details(&[BrowseDetail {
            folder: "é".repeat(200),
            codec: Some("x".repeat(40)),
            ..BrowseDetail::default()
        }]));
        let got = parse_browse_response_with_details(&capped).1;
        assert_eq!(got[0].folder.len(), MAX_BROWSE_FOLDER_BYTES, "cut on a character within the cap");
        assert_eq!(got[0].codec.as_deref().map(str::len), Some(MAX_BROWSE_CODEC_BYTES));
    }

    #[test]
    fn browse_v1_without_ember_trailer_still_parses() {
        let hash = [0x11u8; 16];
        let aich = [0xABu8; 20];
        let encoded = encode_browse_response_v1([(
            &hash,
            42u64,
            b"song.mp3".as_slice(),
            Some(&aich),
            Some(&[0xCDu8; 32]),
        )]);
        let trailer = 32;
        let without_trailer = &encoded[..encoded.len() - trailer];
        let parsed = parse_browse_response(without_trailer);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].3.as_deref(), Some(hex::encode(aich).as_str()));
        assert_eq!(parsed[0].4, None);
    }

    #[test]
    fn browse_legacy_parser_leaves_aich_absent() {
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&1u32.to_le_bytes());
        legacy.extend_from_slice(&[0x22; 16]);
        legacy.extend_from_slice(&9u64.to_le_bytes());
        let name = b"old.bin";
        legacy.extend_from_slice(&(name.len() as u16).to_le_bytes());
        legacy.extend_from_slice(name);
        let parsed = parse_browse_response(&legacy);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].2, "old.bin");
        assert_eq!(parsed[0].3, None);
    }

    #[test]
    fn old_request_gets_exact_count_first_response() {
        let hash = [0x22u8; 16];
        let encoded = encode_browse_response_legacy([(&hash, 9u64, b"old.bin".as_slice())]);
        assert_eq!(&encoded[..4], &1u32.to_le_bytes());
        assert!(!encoded.starts_with(BROWSE_RESPONSE_V1_MAGIC));
        assert_eq!(parse_browse_response(&encoded)[0].2, "old.bin");
        assert!(!browse_request_supports_v1(&[]));
    }

    /// A filtered request reads back as its filter, is never taken for `EBR1`
    /// (nor `EBR1` for it), and filters as the DHT constraint block does.
    #[test]
    fn a_filtered_browse_request_round_trips_and_is_its_own_kind() {
        use crate::network::ember::dht::messages::ValueConstraints;
        let filter = BrowseFilter {
            text: "Holiday".into(),
            constraints: ValueConstraints {
                min_size: Some(1_000),
                file_type: Some("Video".into()),
                ..ValueConstraints::default()
            },
        };
        let payload = encode_browse_request_v2(&filter);
        assert_eq!(browse_request_filter(&payload), Some(filter.clone()));
        assert!(!browse_request_supports_v1(&payload), "an older answerer reads this as not EBR1");
        assert_eq!(browse_request_filter(BROWSE_RESPONSE_V1_MAGIC), None);
        assert_eq!(browse_request_filter(b"EBR2"), None, "too short to hold a name length");
        let no_constraints = encode_browse_request_v2(&BrowseFilter { text: "x".into(), ..BrowseFilter::default() });
        assert_eq!(no_constraints, b"EBR2\x01\x00x", "an empty block writes nothing");

        assert!(filter.admits("Holiday 2025.mkv", 5_000, "ab"));
        assert!(filter.admits("my HOLIDAY.MP4", 5_000, "ab"), "case-insensitive, extension too");
        assert!(!filter.admits("Holiday.mp3", 5_000, "ab"), "not video");
        assert!(!filter.admits("Holiday.mkv", 999, "ab"), "too small");
        assert!(!filter.admits("Work.mkv", 5_000, "ab"));
        let by_hash = BrowseFilter { text: "ABCD1234".into(), ..BrowseFilter::default() };
        assert!(by_hash.admits("anything", 1, "00abcd123400"));
        let short = BrowseFilter { text: "face".into(), ..BrowseFilter::default() };
        assert!(!short.admits("anything", 1, "00face00"), "a word, not a hash");
        assert!(short.admits("Face Off.mkv", 1, "00"));

        let long = BrowseFilter { text: "é".repeat(200), ..BrowseFilter::default() };
        let read = browse_request_filter(&encode_browse_request_v2(&long)).unwrap();
        assert!(read.text.len() <= MAX_BROWSE_FILTER_TEXT && long.text.starts_with(&read.text));
    }

    #[test]
    fn new_request_marker_is_explicit_and_legacy_response_still_parses() {
        assert!(browse_request_supports_v1(BROWSE_RESPONSE_V1_MAGIC));
        let hash = [0x33u8; 16];
        let legacy = encode_browse_response_legacy([(&hash, 10u64, b"old-peer.bin".as_slice())]);
        let parsed = parse_browse_response(&legacy);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].3, None);
    }
}

#[cfg(test)]
mod new_connection_window_tests {
    use super::*;

    #[test]
    fn outbound_dials_wait_once_the_window_is_full() {
        let mut window = None;
        let t0 = std::time::Instant::now();
        for _ in 0..3 {
            assert_eq!(admit_new_connection(&mut window, 3, t0, true), None);
        }
        let wait = admit_new_connection(&mut window, 3, t0 + std::time::Duration::from_secs(2), true);
        assert_eq!(wait, Some(std::time::Duration::from_secs(3)));
        // A new window opens after five seconds.
        assert_eq!(admit_new_connection(&mut window, 3, t0 + NEW_CONN_WINDOW, true), None);
    }

    /// eMule counts accepts but never refuses them for rate: the peer has
    /// already crossed the router. Refusing them is what could keep peers
    /// from joining the upload queue under load.
    #[test]
    fn inbound_connections_are_counted_but_never_refused() {
        let mut window = None;
        let t0 = std::time::Instant::now();
        for _ in 0..10 {
            assert_eq!(admit_new_connection(&mut window, 3, t0, false), None);
        }
        // They still fill the window our own dials wait on.
        assert!(admit_new_connection(&mut window, 3, t0, true).is_some());
    }

    #[test]
    fn a_zero_budget_turns_the_limit_off() {
        let mut window = None;
        let t0 = std::time::Instant::now();
        for _ in 0..100 {
            assert_eq!(admit_new_connection(&mut window, 0, t0, true), None);
        }
    }

    /// A dial checks for room before it takes a connection slot, and the
    /// check must not use up the room it is asking about.
    #[test]
    fn looking_at_the_window_takes_no_place_in_it() {
        let mut window = None;
        let t0 = std::time::Instant::now();
        assert_eq!(new_connection_window_wait(&window, 2, t0), None);
        assert_eq!(admit_new_connection(&mut window, 2, t0, false), None);
        assert_eq!(new_connection_window_wait(&window, 2, t0), None);
        assert_eq!(window.map(|(_, count)| count), Some(1), "peeking counted nothing");
        assert_eq!(admit_new_connection(&mut window, 2, t0, false), None);
        let wait = new_connection_window_wait(&window, 2, t0 + std::time::Duration::from_secs(1));
        assert_eq!(wait, Some(std::time::Duration::from_secs(4)));
        assert_eq!(new_connection_window_wait(&window, 2, t0 + NEW_CONN_WINDOW), None);
        assert_eq!(new_connection_window_wait(&window, 0, t0), None, "no limit, no wait");
    }
}

#[cfg(test)]
mod session_policy_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn only_data_moves_the_receive_deadline() {
        let start = Instant::now();
        let data_at = start + Duration::from_secs(30);
        let now = start + Duration::from_secs(40);
        assert_eq!(
            receive_deadline(false, data_at, start, now),
            start + INITIAL_DATA_TIMEOUT
        );
        assert_eq!(
            receive_deadline(true, data_at, start, now),
            data_at + DOWNLOAD_TIMEOUT,
            "from the last block, not from now"
        );
        let late = start + Duration::from_secs(500);
        assert_eq!(
            receive_deadline(true, data_at, start, late),
            late + Duration::from_secs(1),
            "never in the past"
        );
    }

    #[test]
    fn packets_that_are_not_data_earn_no_time_past_the_deadline() {
        let start = Instant::now();
        let data_at = start + Duration::from_secs(30);
        let deadline = data_deadline(true, data_at, start);
        assert_eq!(deadline, data_at + DOWNLOAD_TIMEOUT);
        assert_eq!(data_deadline(false, data_at, start), start + INITIAL_DATA_TIMEOUT);

        let before = deadline - Duration::from_secs(1);
        assert!(!receive_time_is_up(false, deadline, before), "time left");
        assert!(receive_time_is_up(false, deadline, deadline));
        assert!(!receive_time_is_up(true, deadline, deadline), "more data may be buffered");
    }

    #[test]
    fn only_part_packets_count_as_file_data() {
        use crate::network::ed2k::messages::*;
        assert!(is_file_data(OP_EDONKEYHEADER, OP_SENDINGPART));
        assert!(is_file_data(OP_EMULEPROT, OP_SENDINGPART_I64));
        assert!(is_file_data(OP_EMULEPROT, OP_COMPRESSEDPART));
        assert!(is_file_data(OP_EMULEPROT, OP_COMPRESSEDPART_I64));
        assert!(!is_file_data(OP_EMULEPROT, OP_SENDINGPART), "the protocol byte counts");
        assert!(!is_file_data(OP_EMULEPROT, OP_FILEDESC));
        assert!(!is_file_data(OP_EMULEPROT, OP_HASHSETANSWER2));
    }

    #[test]
    fn a_slow_source_still_delivering_keeps_its_slot() {
        let idle = TRICKLE_SLOW_WINDOW;
        assert!(idle_source_rotation_due(true, true, idle, false));
        assert!(!idle_source_rotation_due(true, true, idle - Duration::from_secs(1), false));
        assert!(!idle_source_rotation_due(true, true, idle, true), "a packet under way");
        assert!(!idle_source_rotation_due(false, true, idle, false), "never sent anything");
        assert!(!idle_source_rotation_due(true, false, idle, false), "adopted stream");
    }

    #[test]
    fn session_endings_set_the_cooldown_emule_would() {
        let end = |r: anyhow::Result<SessionEnd>| cooldown_for_session_end(&r);
        assert_eq!(end(Ok(SessionEnd::Finished)), None);
        assert_eq!(end(Ok(SessionEnd::NotAsked)), None);
        assert_eq!(end(Ok(SessionEnd::Queued)), Some(CooldownKind::Queued));
        assert_eq!(end(Ok(SessionEnd::NoNeededParts)), Some(CooldownKind::NoNeededParts));
        assert_eq!(
            end(Err(anyhow::anyhow!("peer has no parts we need"))),
            Some(CooldownKind::NoNeededParts),
            "not counted as queued"
        );
        assert_eq!(
            end(Err(anyhow::anyhow!("stage:queue_detached queue wait exceeded 60s"))),
            Some(CooldownKind::Queued)
        );
        assert_eq!(end(Err(anyhow::anyhow!("stage:hello_wait reset"))), None);
        assert_eq!(
            CooldownKind::NoNeededParts.cooldown(),
            2 * CooldownKind::Queued.cooldown()
        );
        assert!(CooldownKind::Unknown.cooldown() < CooldownKind::Queued.cooldown());
    }

    #[test]
    fn a_peer_without_the_file_is_remembered() {
        let outcomes: SharedSourceOutcomes = Arc::default();
        note_session_end(
            &outcomes,
            "203.0.113.9",
            4662,
            &Err(anyhow::anyhow!("peer does not have the file")),
        );
        note_session_end(&outcomes, "203.0.113.10", 4662, &Ok(SessionEnd::Queued));
        assert!(peer_lacks_file(&outcomes, "203.0.113.9", 4662));
        assert!(!peer_lacks_file(&outcomes, "203.0.113.10", 4662));
        let o = outcomes.lock().unwrap();
        assert_eq!(
            o.cooldowns.get(&("203.0.113.10".to_string(), 4662)),
            Some(&CooldownKind::Queued)
        );
        assert!(!o.cooldowns.contains_key(&("203.0.113.9".to_string(), 4662)));
    }

    #[test]
    fn a_re_asked_range_does_not_push_another_out() {
        let mut recent = RecentRequests::default();
        let block = |i: u64| (i * 100, i * 100 + 100);
        recent.record(&[block(0)]);
        for _ in 0..MAX_RECENT_REQUESTS {
            recent.record(&[block(1)]);
        }
        assert_eq!(recent.iter().count(), 2);
        assert!(recent.iter().any(|r| r == block(0)));

        for i in 2..(MAX_RECENT_REQUESTS as u64 + 2) {
            recent.record(&[block(i)]);
        }
        assert!(!recent.iter().any(|r| r == block(0)), "the window still slides");
        assert!(recent.was_requested(block(0).0 + 50), "but it was asked for");
        assert!(!recent.was_requested(1_000_000), "never asked");
        recent.record(&[(2_000_000, 2_000_100), (2_000_200, 2_000_300)]);
        assert!(!recent.was_requested(2_000_150), "between two asks");
        assert!(recent.was_requested(2_000_000));
    }

    #[test]
    fn expired_blocks_go_back_ahead_of_new_ones() {
        let mut batches = vec![vec![(0, 10)], vec![(10, 20)], vec![(20, 30)], vec![(30, 40)]];
        let added = requeue_expired_blocks(&mut batches, 2, &[(0, 10), (10, 20), (5, 6)], 2);
        assert_eq!(added, 2);
        assert_eq!(
            batches,
            vec![
                vec![(0, 10)],
                vec![(10, 20)],
                vec![(0, 10), (10, 20)],
                vec![(5, 6)],
                vec![(20, 30)],
                vec![(30, 40)],
            ]
        );
        assert_eq!(requeue_expired_blocks(&mut batches, 99, &[], 3), 0);
        let mut outstanding = vec![OutstandingRange::new(0, 10)];
        assert!(take_expired_ranges(&mut outstanding).is_empty(), "not due yet");
        assert_eq!(outstanding.len(), 1);
    }

    #[test]
    fn a_session_is_not_handed_a_part_it_already_had() {
        let mut completed = vec![false, true, false, false, false];
        let mismatched: HashSet<usize> = [3].into_iter().collect();
        mask_session_parts(&mut completed, &[0, 9], &mismatched);
        assert_eq!(completed, vec![true, true, false, true, false]);
    }

    #[test]
    fn aich_retries_go_to_a_peer_that_has_the_part_and_has_not_failed_it() {
        let file = [0x11u8; 16];
        let peer = Ipv4Addr::new(203, 0, 113, 20);
        let other = Ipv4Addr::new(203, 0, 113, 21);
        let pending: HashMap<([u8; 16], u32), (Vec<Ipv4Addr>, u32)> = [
            ((file, 1), (vec![other], 1)),
            ((file, 2), (vec![peer], 1)),
            ((file, 3), (vec![other], 3)),
            ((file, 4), (vec![], 0)),
            ((file, 5), (vec![], 0)),
            (([0x22; 16], 6), (vec![], 0)),
        ]
        .into_iter()
        .collect();
        let parts = aich_retry_parts(&pending, &file, peer, |p| p != 5, |p| p == 4);
        assert_eq!(parts, vec![1], "2 failed here, 3 out of tries, 4 verified, 5 not held");
    }

    #[test]
    fn one_source_at_a_time_asks_for_the_hashset() {
        let mut requests = HashsetRequests::new();
        let file = [0x33u8; 16];
        let t0 = Instant::now();
        let first = HashsetRequest::try_begin_at(&mut requests, file, t0).expect("first");
        assert!(HashsetRequest::try_begin_at(&mut requests, file, t0).is_none());
        assert!(HashsetRequest::try_begin_at(&mut requests, [0x34; 16], t0).is_some());
        let stale = t0 + HASHSET_REQUEST_TIMEOUT;
        let second = HashsetRequest::try_begin_at(&mut requests, file, stale).expect("timed out");
        assert_ne!(first.token, second.token);

        let real = HashsetRequest::try_begin([0x35; 16]).expect("free");
        assert!(HashsetRequest::try_begin([0x35; 16]).is_none());
        drop(real);
        assert!(HashsetRequest::try_begin([0x35; 16]).is_some());
    }

    #[test]
    fn complete_sources_are_the_least_held_parts_count() {
        let mut cs = ChunkSelector::new(3);
        assert_eq!(complete_source_count(&cs), 0);
        cs.part_frequency = vec![4, 2, 7];
        assert_eq!(complete_source_count(&cs), 2);
    }
}

#[cfg(test)]
// Held across the writer open for the same reason as in `write_coordinator`'s
// tests: the approved-root registry is process-wide.
#[allow(clippy::await_holding_lock)]
mod unverified_part_sweep_tests {
    use super::*;
    use crate::network::ed2k::hash::PARTSIZE;
    use crate::network::ed2k::write_coordinator::PartFileWriter;

    fn temp_base(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "ember-rehash-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    struct SweepResult {
        complete: bool,
        verified: bool,
        event: Option<DownloadEvent>,
    }

    /// Runs one sweep over a single-part file holding `data` whose part hash
    /// is `expected`, with `claimed` simulating a worker still on the part.
    async fn sweep_once(tag: &str, data: &[u8], expected: [u8; 16], claimed: bool) -> SweepResult {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let base = temp_base(tag);
        let root = base.join("root");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let root_s = root.to_string_lossy().into_owned();
        crate::security::filesystem::initialize_approved_roots(
            &data_dir,
            std::slice::from_ref(&root_s),
        )
        .unwrap();
        let path = root.join("file.part");
        std::fs::write(&path, data).unwrap();
        let output = PartFileWriter::open(path.clone(), vec![root_s], None)
            .await
            .unwrap();

        let tracker = Arc::new(RwLock::new(PartTracker::new(data.len() as u64, &path)));
        tracker.write().await.fill_range(0, data.len() as u64);
        let mut worker = InProgressGuard::new(tracker.clone(), 0);
        if claimed {
            worker.claim(0).await;
        }
        let hashes = Arc::new(RwLock::new(vec![expected]));
        let mut guard = InProgressGuard::new(tracker.clone(), usize::MAX);
        let (tx, mut rx) = mpsc::channel(4);
        rehash_unverified_parts(
            &tracker,
            &hashes,
            &output,
            &mut guard,
            &mut HashSet::new(),
            &[0x42; 16],
            &tx,
        )
        .await;
        drop(output);
        drop(guard);
        drop(worker);

        let event = rx.try_recv().ok();
        let live = tracker.read().await;
        assert_eq!(live.in_progress_part_count(), 0, "the sweep must release its claim");
        let result = SweepResult {
            complete: live.is_part_complete(0),
            verified: live.is_part_verified(0),
            event,
        };
        drop(live);
        if result.event.is_some() {
            let saved = PartTracker::new(data.len() as u64, &path);
            assert_eq!(saved.is_part_complete(0), result.complete, "the verdict must be saved");
        }
        let _ = std::fs::remove_dir_all(base);
        result
    }

    #[test]
    fn only_gapless_unverified_unclaimed_parts_with_a_known_hash_are_swept() {
        let path = temp_base("predicate").with_extension("part");
        let mut t = PartTracker::new(PARTSIZE * 4, &path);
        t.fill_range(0, PARTSIZE * 3);
        t.set_part_verified(0);
        t.claim_in_progress(1);
        let hashes = vec![[0u8; 16]; 4];
        assert_eq!(unverified_complete_parts(&t, &hashes), vec![2]);
        assert!(
            unverified_complete_parts(&t, &hashes[..2]).is_empty(),
            "a part without a known hash cannot be checked"
        );
        t.release_in_progress(1);
        assert_eq!(unverified_complete_parts(&t, &hashes), vec![1, 2]);
    }

    #[tokio::test]
    async fn a_gapless_part_whose_hash_matches_is_marked_verified() {
        let data = vec![0x5Au8; 4096];
        let expected: [u8; 16] = Md4::digest(&data).into();
        let swept = sweep_once("match", &data, expected, false).await;
        assert!(swept.complete && swept.verified);
        assert!(matches!(
            swept.event,
            Some(DownloadEvent::PartVerified { part_start: 0, part_end: 4096, sender_user_hash: None, .. })
        ));
    }

    #[tokio::test]
    async fn a_gapless_part_whose_hash_differs_is_reopened() {
        let data = vec![0x5Au8; 4096];
        let swept = sweep_once("mismatch", &data, [0x11; 16], false).await;
        assert!(!swept.complete, "the bad bytes must be fetched again");
        assert!(!swept.verified);
        assert!(matches!(
            swept.event,
            Some(DownloadEvent::PartCorrupted { part_start: 0, part_end: 4096, sender_user_hash: None, .. })
        ));
    }

    #[tokio::test]
    async fn a_part_a_worker_still_claims_is_left_to_that_worker() {
        let data = vec![0x5Au8; 4096];
        let swept = sweep_once("claimed", &data, [0x11; 16], true).await;
        assert!(swept.complete && !swept.verified);
        assert!(swept.event.is_none());
    }

    /// The blackbox judges a corrupt range by who it has on record for it, so
    /// a source refilling the reopened range must not get its `DataReceived`
    /// in ahead of the verdict and be named the sender of the bad bytes.
    #[tokio::test]
    async fn a_refill_of_a_reopened_part_is_reported_after_its_verdict() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let base = temp_base("refill-race");
        let root = base.join("root");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let root_s = root.to_string_lossy().into_owned();
        crate::security::filesystem::initialize_approved_roots(
            &data_dir,
            std::slice::from_ref(&root_s),
        )
        .unwrap();
        let path = root.join("file.part");
        let data = vec![0x5Au8; 4096];
        std::fs::write(&path, &data).unwrap();
        let output = PartFileWriter::open(path.clone(), vec![root_s], None)
            .await
            .unwrap();
        let tracker = Arc::new(RwLock::new(PartTracker::new(data.len() as u64, &path)));
        tracker.write().await.fill_range(0, data.len() as u64);
        let hashes = Arc::new(RwLock::new(vec![[0x11; 16]]));
        let mut guard = InProgressGuard::new(tracker.clone(), usize::MAX);
        let (tx, mut rx) = mpsc::channel(4);

        let rival = {
            let tracker = tracker.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                while tracker.read().await.is_part_complete(0) {
                    tokio::task::yield_now().await;
                }
                let _ = tx
                    .send(DownloadEvent::DataReceived {
                        file_hash: [0x42; 16],
                        start: 0,
                        end: 4096,
                        sender_ip: Ipv4Addr::new(10, 0, 0, 2),
                    })
                    .await;
            })
        };
        rehash_unverified_parts(
            &tracker,
            &hashes,
            &output,
            &mut guard,
            &mut HashSet::new(),
            &[0x42; 16],
            &tx,
        )
        .await;
        rival.await.unwrap();
        drop(output);
        drop(guard);

        assert!(matches!(rx.try_recv(), Ok(DownloadEvent::PartCorrupted { .. })));
        assert!(matches!(rx.try_recv(), Ok(DownloadEvent::DataReceived { .. })));
        let _ = std::fs::remove_dir_all(base);
    }

    /// A part whose MD4 failed is reopened whole while its bytes stay on
    /// disk. Recovery data from another peer gives back the blocks that
    /// match the trusted tree, except one another source is writing, and
    /// leaves the bad one to be fetched again.
    #[tokio::test]
    async fn an_aich_retry_keeps_the_good_blocks_already_on_disk() {
        use crate::network::ed2k::aich::{AICHRecoveryHashSet, AICH_BLOCK_SIZE};
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let base = temp_base("aich-retry");
        let root = base.join("root");
        let data_dir = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let root_s = root.to_string_lossy().into_owned();
        crate::security::filesystem::initialize_approved_roots(
            &data_dir,
            std::slice::from_ref(&root_s),
        )
        .unwrap();
        let block = AICH_BLOCK_SIZE as u64;
        let good: Vec<u8> = (0..AICH_BLOCK_SIZE * 3).map(|i| (i % 251) as u8).collect();
        let size = good.len() as u64;
        let trusted = AICHRecoveryHashSet::build_from_data(&good);
        let mut on_disk = good.clone();
        on_disk[AICH_BLOCK_SIZE + 7] ^= 0xFF;
        let path = root.join("file.part");
        std::fs::write(&path, &on_disk).unwrap();
        let output = PartFileWriter::open(path.clone(), vec![root_s], None)
            .await
            .unwrap();
        let tracker = Arc::new(RwLock::new(PartTracker::new(size, &path)));
        let rival = tracker.write().await.reserve_write_subranges(2 * block, size);
        assert_eq!(rival, vec![(2 * block, size)]);

        let recovery = trusted.create_part_recovery_data(0, PARTSIZE as usize);
        let applied = apply_aich_recovery_to_disk(
            &tracker,
            &output,
            0,
            trusted.root_hash,
            recovery,
            size,
        )
        .await
        .unwrap();
        assert_eq!(
            applied,
            AichRecoveryApplied::Applied {
                bad_blocks: 1,
                recovered: block
            }
        );
        {
            let t = tracker.read().await;
            assert!(t.fillable_subranges(0, block).is_empty(), "good block kept");
            assert_eq!(t.fillable_subranges(block, 2 * block), vec![(block, 2 * block)]);
            assert_eq!(
                t.fillable_subranges(2 * block, size),
                vec![(2 * block, size)],
                "left to the source writing it"
            );
        }

        let unrelated = AICHRecoveryHashSet::build_from_data(&vec![0u8; AICH_BLOCK_SIZE * 3]);
        let applied = apply_aich_recovery_to_disk(
            &tracker,
            &output,
            0,
            trusted.root_hash,
            unrelated.create_part_recovery_data(0, PARTSIZE as usize),
            size,
        )
        .await
        .unwrap();
        assert_eq!(applied, AichRecoveryApplied::BadData);
        drop(output);
        let _ = std::fs::remove_dir_all(base);
    }
}

#[cfg(test)]
mod final_verify_recovery_tests {
    use super::*;
    use crate::network::ed2k::hash::{ed2k_hash_bytes, PARTSIZE};

    #[test]
    fn a_failed_re_read_keeps_every_part() {
        assert_eq!(final_verify_recovery(None, true, 5), FinalVerifyRecovery::Reverify);
        assert_eq!(final_verify_recovery(None, false, 5), FinalVerifyRecovery::Reverify);
    }

    #[test]
    fn diagnosed_parts_are_the_only_ones_reopened() {
        assert_eq!(
            final_verify_recovery(Some(vec![1, 3]), true, 5),
            FinalVerifyRecovery::Reopen(vec![1, 3])
        );
    }

    #[test]
    fn no_bad_part_against_a_trusted_hashset_is_not_a_mismatch() {
        assert_eq!(final_verify_recovery(Some(Vec::new()), true, 5), FinalVerifyRecovery::Reverify);
    }

    #[test]
    fn no_bad_part_against_an_untrusted_hashset_reopens_everything() {
        assert_eq!(
            final_verify_recovery(Some(Vec::new()), false, 3),
            FinalVerifyRecovery::Reopen(vec![0, 1, 2])
        );
    }

    /// An Ember mismatch is reported only for a file every other check
    /// accepts, so the event loop may finish it on those once a remote pin is
    /// dropped; a file failing its ed2k hash or AICH pin is reported as that.
    #[test]
    fn an_ember_mismatch_means_every_other_check_passed() {
        let digests = |ed2k: &str, aich: Option<[u8; 20]>, ember: [u8; 32]| crate::network::ed2k::hash::FileDigests {
            ed2k: ed2k.to_string(),
            part_hashes: Vec::new(),
            aich,
            ember: Some(ember),
        };
        let (pin, other) = ([0xAA; 32], [0xBB; 32]);
        let aich = Some([0x11; 20]);

        assert!(ember_pin_refuted(&digests("ab", None, other), "ab", None, pin));
        assert!(ember_pin_refuted(&digests("ab", aich, other), "ab", aich, pin));
        assert!(!ember_pin_refuted(&digests("ab", aich, pin), "ab", aich, pin), "the pin matched");
        assert!(!ember_pin_refuted(&digests("cd", None, other), "ab", None, pin), "the bytes are wrong");
        assert!(
            !ember_pin_refuted(&digests("ab", Some([0x22; 20]), other), "ab", aich, pin),
            "an AICH miss is the AICH pin's failure"
        );
        let unpinned = crate::network::ed2k::hash::FileDigests { ember: None, ..digests("ab", None, other) };
        assert!(!ember_pin_refuted(&unpinned, "ab", None, [0u8; 32]), "nothing was pinned");
    }

    struct TwoPartFile {
        dir: std::path::PathBuf,
        path: std::path::PathBuf,
        file_hash: [u8; 16],
        part_hashes: Vec<[u8; 16]>,
        size: u64,
    }

    impl TwoPartFile {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "ember-final-verify-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("f.part");
            let data: Vec<u8> = (0..PARTSIZE as usize + 500).map(|i| (i % 251) as u8).collect();
            std::fs::write(&path, &data).unwrap();
            let mut file_hash = [0u8; 16];
            file_hash.copy_from_slice(&hex::decode(ed2k_hash_bytes(&data)).unwrap());
            let split = PARTSIZE as usize;
            let part_hashes = vec![
                Md4::digest(&data[..split]).into(),
                Md4::digest(&data[split..]).into(),
            ];
            Self { dir, path, file_hash, part_hashes, size: data.len() as u64 }
        }
    }

    impl Drop for TwoPartFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn intact_parts_under_a_verified_hashset_are_reverified_not_reopened() {
        let f = TwoPartFile::new("intact");
        let got = diagnose_final_hash_mismatch(
            f.path.clone(),
            f.file_hash,
            f.size,
            f.part_hashes.clone(),
        )
        .await;
        assert_eq!(got, FinalVerifyRecovery::Reverify);
    }

    #[tokio::test]
    async fn a_corrupt_part_is_the_only_one_reopened() {
        let f = TwoPartFile::new("corrupt");
        let mut bytes = std::fs::read(&f.path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&f.path, &bytes).unwrap();
        let got = diagnose_final_hash_mismatch(
            f.path.clone(),
            f.file_hash,
            f.size,
            f.part_hashes.clone(),
        )
        .await;
        assert_eq!(got, FinalVerifyRecovery::Reopen(vec![1]));
    }

    #[tokio::test]
    async fn an_unreadable_part_file_keeps_progress() {
        let f = TwoPartFile::new("missing");
        let missing = f.dir.join("gone.part");
        let got =
            diagnose_final_hash_mismatch(missing, f.file_hash, f.size, f.part_hashes.clone())
                .await;
        assert_eq!(got, FinalVerifyRecovery::Reverify);
    }

    #[test]
    fn re_verification_waits_grow_and_stop_at_the_fallback() {
        let secs = |prior| final_verify_retry_delay(prior).as_secs();
        assert_eq!(secs(0), 0, "the first attempt never waits");
        assert_eq!(secs(1), FINAL_VERIFY_RETRY_BASE_SECS);
        assert_eq!(secs(2), FINAL_VERIFY_RETRY_BASE_SECS * 2);
        assert_eq!(
            secs(FINAL_VERIFY_INCONCLUSIVE_LIMIT),
            0,
            "past the limit the fallback re-opened parts; this attempt follows a download"
        );
    }

    #[test]
    fn the_fallback_reopens_what_it_found_or_gives_up() {
        assert_eq!(
            tolerant_final_verify_recovery(Some(vec![2])),
            FinalVerifyRecovery::Reopen(vec![2])
        );
        assert_eq!(tolerant_final_verify_recovery(Some(Vec::new())), FinalVerifyRecovery::Unreadable);
        assert_eq!(tolerant_final_verify_recovery(None), FinalVerifyRecovery::Unreadable);
    }

    #[test]
    fn the_tolerant_re_read_names_only_bad_parts() {
        let f = TwoPartFile::new("tolerant");
        assert_eq!(
            unreadable_or_corrupt_parts_on_disk(&f.path, f.size, &f.part_hashes).unwrap(),
            Vec::<usize>::new()
        );
        assert_eq!(
            unreadable_or_corrupt_parts_on_disk(&f.path, f.size, &[]).unwrap(),
            Vec::<usize>::new(),
            "readable parts with nothing to compare against are kept"
        );
        let mut bytes = std::fs::read(&f.path).unwrap();
        bytes[0] ^= 0xFF;
        std::fs::write(&f.path, &bytes).unwrap();
        assert_eq!(
            unreadable_or_corrupt_parts_on_disk(&f.path, f.size, &f.part_hashes).unwrap(),
            vec![0]
        );
        assert_eq!(
            unreadable_or_corrupt_parts_on_disk(&f.path, f.size + 1, &f.part_hashes).unwrap(),
            vec![0, 1],
            "a size that disagrees re-opens everything"
        );
        assert!(unreadable_or_corrupt_parts_on_disk(&f.dir.join("gone"), f.size, &[]).is_err());
    }

    #[tokio::test]
    async fn inconclusive_runs_escalate_then_give_up_on_a_file_that_reads_fine() {
        let f = TwoPartFile::new("escalate");
        let id = "final-verify-escalation-test";
        clear_inconclusive_final_verifies(id);
        for run in 1..FINAL_VERIFY_INCONCLUSIVE_LIMIT {
            let got = settle_final_verify_recovery(
                id,
                FinalVerifyRecovery::Reverify,
                f.path.clone(),
                f.size,
                f.part_hashes.clone(),
            )
            .await;
            assert_eq!(got, FinalVerifyRecovery::Reverify);
            assert_eq!(prior_inconclusive_final_verifies(id), run);
        }
        let got = settle_final_verify_recovery(
            id,
            FinalVerifyRecovery::Reverify,
            f.path.clone(),
            f.size,
            f.part_hashes.clone(),
        )
        .await;
        assert_eq!(got, FinalVerifyRecovery::Unreadable, "nothing to re-download");
        assert_eq!(prior_inconclusive_final_verifies(id), 0, "a later resume starts afresh");
    }

    #[tokio::test]
    async fn the_fallback_reopens_bad_parts_and_keeps_counting() {
        let f = TwoPartFile::new("fallback");
        let mut bytes = std::fs::read(&f.path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        std::fs::write(&f.path, &bytes).unwrap();
        let id = "final-verify-fallback-test";
        clear_inconclusive_final_verifies(id);
        let mut got = FinalVerifyRecovery::Reverify;
        for _ in 0..FINAL_VERIFY_INCONCLUSIVE_LIMIT {
            got = settle_final_verify_recovery(
                id,
                FinalVerifyRecovery::Reverify,
                f.path.clone(),
                f.size,
                f.part_hashes.clone(),
            )
            .await;
        }
        assert_eq!(got, FinalVerifyRecovery::Reopen(vec![1]));
        assert_eq!(prior_inconclusive_final_verifies(id), FINAL_VERIFY_INCONCLUSIVE_LIMIT);

        // A digest that was actually computed ends the run.
        let got = settle_final_verify_recovery(
            id,
            FinalVerifyRecovery::Reopen(vec![0]),
            f.path.clone(),
            f.size,
            f.part_hashes.clone(),
        )
        .await;
        assert_eq!(got, FinalVerifyRecovery::Reopen(vec![0]));
        assert_eq!(prior_inconclusive_final_verifies(id), 0);
    }

    #[tokio::test]
    async fn without_a_hashset_every_part_is_reopened() {
        let f = TwoPartFile::new("nohashset");
        let got = diagnose_final_hash_mismatch(f.path.clone(), f.file_hash, f.size, Vec::new())
            .await;
        assert_eq!(got, FinalVerifyRecovery::Reopen(vec![0, 1]));
    }
}

#[cfg(test)]
mod requested_block_tests {
    use super::super::hash::PARTSIZE;
    use super::*;

    const BLOCK: u64 = 180 * 1024;

    #[test]
    fn a_packet_inside_a_requested_block_is_accepted_whole() {
        let requested = [(0, BLOCK)];
        assert_eq!(requested_block_end(10_240, 20_480, requested), Some(20_480));
    }

    #[test]
    fn a_tiny_requested_tail_is_accepted() {
        // The gap planner re-requests the 5-byte tail an interrupted packed
        // block left behind; the uploader answers with exactly those bytes.
        let requested = [(1_000, 1_005)];
        assert_eq!(requested_block_end(1_000, 1_005, requested), Some(1_005));
    }

    #[test]
    fn a_block_nobody_asked_for_is_rejected_whatever_its_size() {
        let requested = [(0, BLOCK)];
        assert_eq!(requested_block_end(PARTSIZE, PARTSIZE + BLOCK, requested), None);
        assert_eq!(requested_block_end(PARTSIZE, PARTSIZE + 1, requested), None);
        assert_eq!(requested_block_end(500, 10_740, std::iter::empty()), None);
    }

    #[test]
    fn a_block_starting_just_before_a_request_is_rejected() {
        let requested = [(BLOCK, 2 * BLOCK)];
        assert_eq!(requested_block_end(BLOCK - 1, BLOCK + 10_240, requested), None);
    }

    #[test]
    fn a_block_running_past_its_request_is_clipped_to_it() {
        let requested = [(0, BLOCK), (3 * BLOCK, 4 * BLOCK)];
        assert_eq!(requested_block_end(BLOCK - 100, BLOCK + 10_000, requested), Some(BLOCK));
    }

    #[test]
    fn adjacent_requests_are_one_range() {
        let requested = [(BLOCK, 2 * BLOCK), (0, BLOCK), (2 * BLOCK, 3 * BLOCK)];
        assert_eq!(
            requested_block_end(BLOCK - 100, BLOCK + 100, requested),
            Some(BLOCK + 100)
        );
        assert_eq!(
            requested_block_end(100, 4 * BLOCK, requested),
            Some(3 * BLOCK),
            "clipped at the end of the merged run"
        );
    }

    #[test]
    fn a_later_run_does_not_stand_in_for_the_one_holding_the_start() {
        let requested = [(0, BLOCK), (5 * BLOCK, 6 * BLOCK)];
        assert_eq!(requested_block_end(100, 200, requested), Some(200));
        assert_eq!(requested_block_end(5 * BLOCK, 5 * BLOCK + 10, requested), Some(5 * BLOCK + 10));
        assert_eq!(requested_block_end(2 * BLOCK, 2 * BLOCK + 10, requested), None);
    }

    #[test]
    fn empty_requests_accept_nothing() {
        assert_eq!(requested_block_end(100, 200, [(100, 100)]), None);
    }

    #[test]
    fn recent_requests_keep_only_the_newest_ranges() {
        let mut recent = RecentRequests::default();
        let batch: Vec<(u64, u64)> = (0..MAX_RECENT_REQUESTS as u64 + 2)
            .map(|i| (i * BLOCK, (i + 1) * BLOCK))
            .collect();
        recent.record(&batch);
        assert_eq!(recent.iter().count(), MAX_RECENT_REQUESTS);
        assert!(!recent.iter().any(|(s, _)| s == 0), "the oldest range was dropped");
        assert!(recent.iter().any(|r| r == (2 * BLOCK, 3 * BLOCK)));
    }

    #[test]
    fn an_answer_to_an_expired_request_is_accepted_from_the_recent_list() {
        let mut recent = RecentRequests::default();
        recent.record(&[(PARTSIZE, PARTSIZE + BLOCK)]);
        let outstanding = [(2 * PARTSIZE, 2 * PARTSIZE + BLOCK)];
        assert_eq!(
            requested_block_end(
                PARTSIZE,
                PARTSIZE + 10_240,
                outstanding.into_iter().chain(recent.iter())
            ),
            Some(PARTSIZE + 10_240)
        );
    }

    #[test]
    fn a_range_asked_again_is_kept_once_as_the_newest() {
        let mut recent = RecentRequests::default();
        recent.record(&[(0, BLOCK)]);
        recent.record(&[(0, 100)]);
        recent.record(&[(0, BLOCK)]);
        let kept: Vec<(u64, u64)> = recent.iter().collect();
        assert_eq!(kept, vec![(0, 100), (0, BLOCK)]);
    }
}

#[cfg(test)]
mod packet_framing_tests {
    use super::*;
    use std::time::Duration;

    fn frame(protocol: u8, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![protocol];
        out.extend_from_slice(&(1 + payload.len() as u32).to_le_bytes());
        out.push(opcode);
        out.extend_from_slice(payload);
        out
    }

    /// Rotated out with `OP_OUTOFPARTREQS`, then told the uploader no longer
    /// has the file, as one whose download of it was cancelled says: the wait
    /// ends there and the source is dropped, rather than waiting out its
    /// timeout. A not-found naming another file is not about ours.
    #[tokio::test]
    async fn a_requeue_wait_ends_when_the_uploader_no_longer_has_the_file() {
        use crate::network::ed2k::messages::{OP_EDONKEYHEADER, OP_FILEREQANSNOFIL};
        let file = [0x42; 16];
        let path = std::env::temp_dir().join(format!("ember-ms-requeue-nofile-{}.part", std::process::id()));
        let tracker = Arc::new(RwLock::new(PartTracker::new(crate::network::ed2k::hash::PARTSIZE * 2, &path)));
        let control = TransferControl::new();

        let other_file = frame(OP_EDONKEYHEADER, OP_FILEREQANSNOFIL, &[0x43; 16]);
        let mut reader = std::io::Cursor::new(other_file.clone());
        let outcome = try_in_session_requeue(&mut reader, &file, 30, &control, &tracker).await;
        assert!(matches!(outcome, InSessionRequeueResult::Disconnected(_)), "read past it to the end");

        let mut stream = other_file;
        stream.extend(frame(OP_EDONKEYHEADER, OP_FILEREQANSNOFIL, &file));
        let mut reader = std::io::Cursor::new(stream);
        let outcome = try_in_session_requeue(&mut reader, &file, 30, &control, &tracker).await;
        assert!(matches!(outcome, InSessionRequeueResult::NoFile));
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn aich_wait_keeps_the_packet_that_fills_the_deferred_buffer() {
        let mut stream = Vec::new();
        for i in 0..70u8 {
            stream.extend(frame(0xE3, 0x46, &[i; 8]));
        }
        let mut reader = std::io::Cursor::new(stream);
        let mut deferred = std::collections::VecDeque::new();
        let outcome =
            wait_for_aich_recovery_answer_ms(&mut reader, &[0; 16], 0, [0; 20], &mut deferred)
                .await;
        assert!(matches!(outcome, AichAnswerOutcome::NotAvailable));
        assert_eq!(deferred.len(), 64);
        assert_eq!(deferred.back().map(|p| p.2.clone()), Some(vec![63u8; 8]));
        let next = read_packet_async_ms(&mut reader).await.unwrap();
        assert_eq!(next.2, vec![64u8; 8], "nothing was read and discarded");
    }

    #[tokio::test]
    async fn aich_wait_keeps_the_packet_that_crosses_the_byte_cap() {
        let big = vec![0x5A; 1_500_000];
        let mut stream = Vec::new();
        for _ in 0..4 {
            stream.extend(frame(0xE3, 0x46, &big));
        }
        let mut reader = std::io::Cursor::new(stream);
        let mut deferred = std::collections::VecDeque::new();
        let outcome =
            wait_for_aich_recovery_answer_ms(&mut reader, &[0; 16], 0, [0; 20], &mut deferred)
                .await;
        assert!(matches!(outcome, AichAnswerOutcome::NotAvailable));
        assert_eq!(deferred.len(), 3, "the third block is buffered, not dropped");
        let next = read_packet_async_ms(&mut reader).await.unwrap();
        assert_eq!(next.2.len(), big.len());
    }

    #[tokio::test]
    async fn a_packet_split_across_the_idle_tick_is_read_whole() {
        let (mut peer, mut reader) = tokio::io::duplex(4096);
        let payload = vec![0xAB; 600];
        let first = frame(0xE3, 0x46, &payload);
        let second = frame(0xC5, 0x60, &[1, 2]);
        let writer = tokio::spawn(async move {
            peer.write_all(&first[..8]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
            peer.write_all(&first[8..]).await.unwrap();
            peer.write_all(&second).await.unwrap();
            peer
        });

        let got = read_packet_within_ms(
            &mut reader,
            Duration::from_millis(40),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(got, Some((0xE3, 0x46, payload)));
        let next = read_packet_within_ms(
            &mut reader,
            Duration::from_millis(40),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(next, Some((0xC5, 0x60, vec![1, 2])));
        drop(writer.await.unwrap());
    }

    #[tokio::test]
    async fn an_idle_tick_consumes_nothing() {
        let (mut peer, mut reader) = tokio::io::duplex(4096);
        let idle = read_packet_within_ms(
            &mut reader,
            Duration::from_millis(20),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(idle, None);

        peer.write_all(&frame(0xE3, 0x54, &[7; 12])).await.unwrap();
        let got = read_packet_within_ms(
            &mut reader,
            Duration::from_millis(500),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(got, Some((0xE3, 0x54, vec![7; 12])));
    }

    #[tokio::test]
    async fn a_stall_mid_packet_is_reported_as_desync() {
        let (mut peer, mut reader) = tokio::io::duplex(4096);
        peer.write_all(&frame(0xE3, 0x46, &[0; 64])[..10]).await.unwrap();
        let err = read_packet_within_ms(
            &mut reader,
            Duration::from_millis(500),
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        let err = anyhow::Error::from(err).context("stage:hashset_wait");
        assert!(is_packet_stream_desynced(&err));
        drop(peer);
    }

    #[tokio::test]
    async fn an_invalid_length_after_the_header_is_a_desync() {
        let (mut peer, mut reader) = tokio::io::duplex(64);
        peer.write_all(&[0xE3, 0, 0, 0, 0, 0x46]).await.unwrap();
        let err = read_packet_within_ms(&mut reader, Duration::from_secs(1), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(is_packet_stream_desynced(
            &anyhow::Error::from(err).context("stage:emule_info_wait")
        ));

        let (mut peer, mut reader) = tokio::io::duplex(64);
        peer.write_all(&[0xE3, 0xFF, 0xFF, 0xFF, 0x7F]).await.unwrap();
        let err = read_packet_async_ms(&mut reader).await.unwrap_err();
        assert!(is_packet_stream_desynced(&anyhow::Error::from(err)));
    }

    #[tokio::test]
    async fn eof_mid_packet_is_a_desync_that_keeps_its_kind() {
        let (mut peer, mut reader) = tokio::io::duplex(64);
        peer.write_all(&frame(0xE3, 0x46, &[0; 32])[..9]).await.unwrap();
        drop(peer);
        let err = read_packet_async_ms(&mut reader).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        let err = anyhow::Error::from(err);
        assert!(is_packet_stream_desynced(&err));
        assert!(is_connection_reset(&err));
    }

    #[tokio::test]
    async fn eof_on_a_packet_boundary_is_not_a_desync() {
        let (peer, mut reader) = tokio::io::duplex(64);
        drop(peer);
        let err = read_packet_async_ms(&mut reader).await.unwrap_err();
        assert!(!is_packet_stream_desynced(&anyhow::Error::from(err)));
    }

    #[tokio::test]
    async fn a_bad_packed_payload_leaves_the_stream_framed() {
        let (mut peer, mut reader) = tokio::io::duplex(4096);
        peer.write_all(&frame(0xD4, 0x40, &[0xDE, 0xAD, 0xBE, 0xEF]))
            .await
            .unwrap();
        peer.write_all(&frame(0xE3, 0x54, &[9])).await.unwrap();
        let err = read_packet_async_ms(&mut reader).await.unwrap_err();
        assert!(!is_packet_stream_desynced(&anyhow::Error::from(err)));
        assert_eq!(
            read_packet_async_ms(&mut reader).await.unwrap(),
            (0xE3, 0x54, vec![9])
        );
    }

    #[test]
    fn only_the_desync_marker_classifies_as_desync() {
        let idle = std::io::Error::new(std::io::ErrorKind::TimedOut, "read timed out");
        assert!(!is_packet_stream_desynced(
            &anyhow::Error::from(idle).context("stage:emule_info_wait")
        ));
        assert!(is_packet_stream_desynced(&anyhow::Error::from(
            packet_stream_desynced_error()
        )));
    }

    #[tokio::test]
    async fn marking_read_flags_a_packet_only_once_it_has_begun() {
        let (mut peer, mut reader) = tokio::io::duplex(4096);
        let started = AtomicBool::new(false);
        {
            let read = read_packet_marking_start_ms(&mut reader, &started);
            assert!(tokio::time::timeout(Duration::from_millis(20), read)
                .await
                .is_err());
        }
        assert!(!started.load(Ordering::Relaxed));

        peer.write_all(&frame(0xE3, 0x46, &[0; 32])[..3]).await.unwrap();
        {
            let read = read_packet_marking_start_ms(&mut reader, &started);
            assert!(tokio::time::timeout(Duration::from_millis(50), read)
                .await
                .is_err());
        }
        assert!(started.load(Ordering::Relaxed));
    }
}
