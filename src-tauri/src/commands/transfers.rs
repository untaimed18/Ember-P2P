use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::host::{Emitter, Manager};

use crate::app_state::AppState;
use crate::commands::errors::{await_reply, bounded_send, coded, coded_ctx, CMD_REPLY_TIMEOUT};
use crate::network::ed2k::transfer::TransferFailureCode;
use crate::network::NetworkCommand;
use crate::sharing::manager::TransferControl;
use crate::storage::database::Database;
use crate::types::*;

/// One safety budget shared by every download admission path.
pub(crate) const MAX_PENDING_DOWNLOADS: usize = 10_000;
pub(crate) const MAX_PENDING_REMAINING_BYTES: u64 = 64 * 1024 * 1024 * 1024 * 1024;

fn budget_allows(current_count: usize, current_remaining: u64, additions: &[u64]) -> bool {
    current_count.saturating_add(additions.len()) <= MAX_PENDING_DOWNLOADS
        && current_remaining
            .saturating_add(additions.iter().copied().fold(0u64, u64::saturating_add))
            <= MAX_PENDING_REMAINING_BYTES
}

pub(crate) fn pending_download_usage(
    manager: &crate::sharing::manager::TransferManager,
) -> (usize, u64) {
    manager
        .active
        .values()
        .chain(manager.queue.iter())
        .filter(|transfer| transfer.direction == TransferDirection::Download)
        .fold((0usize, 0u64), |(count, bytes), transfer| {
            // `completed_size` only. `transferred` is now cumulative wire bytes and
            // can exceed the file size after a re-fetch, so folding it in with
            // `max` would report a download as further along than it is and shrink
            // the disk space this budget is reserving for it.
            let completed = transfer.completed_size;
            (
                count.saturating_add(1),
                bytes.saturating_add(transfer.total_size.saturating_sub(completed)),
            )
        })
}

pub(crate) fn ensure_pending_download_budget(
    manager: &crate::sharing::manager::TransferManager,
    additions: &[u64],
) -> Result<(), String> {
    let (count, remaining) = pending_download_usage(manager);
    if budget_allows(count, remaining, additions) {
        return Ok(());
    }
    Err(coded_ctx(
        "transfers_pending_budget_exceeded",
        "Pending download safety budget exceeded",
        format!(
            "max {MAX_PENDING_DOWNLOADS} rows and {MAX_PENDING_REMAINING_BYTES} aggregate remaining bytes"
        ),
    ))
}

async fn db_blocking<F>(f: F)
where
    F: FnOnce() + Send + 'static,
{
    if let Err(e) = tokio::task::spawn_blocking(f).await {
        tracing::warn!("DB task failed: {e}");
    }
}

fn parse_peer_ip(peer_id: &str) -> String {
    if let Ok(addr) = peer_id.parse::<std::net::SocketAddr>() {
        return addr.ip().to_string();
    }
    peer_id
        .rsplit_once(':')
        .map(|(ip, _)| ip.to_string())
        .unwrap_or_default()
}

fn parse_peer_port(peer_id: &str) -> u16 {
    if let Ok(addr) = peer_id.parse::<std::net::SocketAddr>() {
        return addr.port();
    }
    peer_id
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse().ok())
        .unwrap_or(0)
}

pub(crate) fn transfer_status_key(status: &TransferStatus) -> &'static str {
    match status {
        TransferStatus::Searching => "searching",
        TransferStatus::Queued => "queued",
        TransferStatus::Active => "active",
        TransferStatus::Paused => "paused",
        TransferStatus::Stopped => "stopped",
        TransferStatus::Verifying => "verifying",
        TransferStatus::Completing => "completing",
        TransferStatus::Completed => "completed",
        TransferStatus::Failed => "failed",
        TransferStatus::Hashing => "hashing",
        TransferStatus::Insufficient => "insufficient",
        TransferStatus::NoneNeeded => "noneneeded",
    }
}

/// Emit a `transfer-status` event so the UI reflects a status change
/// immediately, mirroring eMule's synchronous `NotifyStatusChange()` +
/// `UpdateDisplayedInfo()`. Without it the row only updates on the next ~3 s
/// poll, and (before the frontend merge fix) a resumed download could stay
/// visually stuck on Paused/Stopped. Also reused by the network loop to
/// announce queued→active/searching promotions in real time.
pub(crate) fn emit_transfer_status(
    app: &crate::host::AppHandle,
    transfer_id: &str,
    status: &TransferStatus,
) {
    let _ = app.emit(
        "transfer-status",
        serde_json::json!({
            "id": transfer_id,
            "status": transfer_status_key(status),
        }),
    );
}

/// One `transfer-status-batch` event for a batch command instead of a
/// `transfer-status` per row. Carries the same `{id, status}` items.
pub(crate) fn emit_transfer_statuses(app: &crate::host::AppHandle, statuses: &[(String, TransferStatus)]) {
    if statuses.is_empty() {
        return;
    }
    let items: Vec<serde_json::Value> = statuses
        .iter()
        .map(|(id, status)| {
            serde_json::json!({
                "id": id,
                "status": transfer_status_key(status),
            })
        })
        .collect();
    let _ = app.emit(
        "transfer-status-batch",
        serde_json::json!({ "items": items }),
    );
}

/// Persist a transfer before exposing it to the network worker or UI.
///
/// A transfer without a durable row is unsafe to start: after a restart the
/// orphan sweep cannot distinguish its partial files from abandoned ones.
pub(crate) async fn persist_transfer(state: &AppState, transfer: &Transfer) -> Result<(), String> {
    let db = state.db.clone();
    let short_id = transfer_id_short(&transfer.id).to_string();
    let transfer = transfer.clone();
    tokio::task::spawn_blocking(move || db.save_transfer(&transfer))
        .await
        .map_err(|e| {
            tracing::warn!("Transfer persist task failed for {short_id}: {e}");
            format!("Transfer persistence task failed: {e}")
        })?
        .map_err(|e| {
            tracing::warn!("Failed to persist transfer {short_id}: {e}");
            format!("Failed to persist transfer: {e}")
        })
}

fn transfer_id_short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// The eD2K download transport is IPv4-only. Normalize IPv4-mapped IPv6
/// literals for callers that serialize socket addresses generically, but fail
/// before admission for a pure IPv6 source rather than enqueueing an
/// undialable transfer.
fn normalize_primary_peer_ip(peer_ip: String) -> Result<String, String> {
    if peer_ip.is_empty() {
        return Ok(peer_ip);
    }
    match peer_ip
        .parse::<std::net::IpAddr>()
        .map_err(|_| coded("transfers_invalid_peer_ip", "Invalid peer IP"))?
    {
        std::net::IpAddr::V4(ip) => Ok(ip.to_string()),
        std::net::IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(|mapped| mapped.to_string())
            .ok_or_else(|| {
                coded(
                    "transfers_invalid_peer_ip",
                    "IPv6 primary sources are not supported",
                )
            }),
    }
}

/// Remove a transfer that was admitted in memory but could not be made
/// durable. No network work has started for this transfer yet, so cancelling
/// it is safe; any newly eligible queued downloads are promoted immediately.
async fn rollback_unpersisted_transfer(state: &AppState, transfer_id: &str) {
    let promoted = {
        let mut manager = state.transfer_manager.write().await;
        manager.remove(transfer_id)
    };
    if !promoted.is_empty() {
        start_promoted_downloads(state, &promoted).await;
    }
}

fn verify_recovery_ranges(
    part_path: &std::path::Path,
    file_size: u64,
    allowed_roots: &[String],
    expected_file_hash: [u8; 16],
    transfer_control: Option<&TransferControl>,
    cancellation: &std::sync::atomic::AtomicBool,
) -> anyhow::Result<Vec<(u64, u64)>> {
    use md4::{Digest, Md4};
    use std::io::{Read, Seek};

    let is_cancelled = || {
        cancellation.load(std::sync::atomic::Ordering::Acquire)
            || transfer_control.is_some_and(TransferControl::is_cancelled)
    };
    if is_cancelled() {
        anyhow::bail!("archive recovery cancelled");
    }

    // A `.part.met` is not authenticated, and `PartTracker::new` deliberately
    // adopts whatever ed2k hash the sidecar carries — which meant this function
    // took both the part hashes and the verified bitmap from the same
    // unvalidated file it was supposed to be checking, and `expected_file_hash`
    // only mattered on the single-part branch below. A stale, hand-moved or
    // tampered sidecar could therefore have `.part` content "verified" against
    // its own hashes, and archive recovery would extract from ranges never tied
    // to the file the user asked for.
    //
    // `new_with_identity` refuses a sidecar whose hash disagrees with the
    // caller's file (and takes it at construction time, because a later
    // `set_file_hash` would hide the mismatch), and `verify_hashset` binds the
    // hashset itself back to that hash — so a forged hashset carrying the right
    // file hash cannot pass either. With no trustworthy hashset we fall through
    // to the single-part branch, which demands a full file-level ed2k match.
    let tracker = crate::network::ed2k::part_tracker::PartTracker::new_with_identity(
        file_size,
        part_path,
        expected_file_hash,
    );
    let flags = tracker.verified_parts();
    let hashes: &[[u8; 16]] = if crate::network::ed2k::transfer::verify_hashset(
        &expected_file_hash,
        tracker.part_hashes(),
        file_size,
    ) {
        tracker.part_hashes()
    } else {
        &[]
    };
    // Pin the .part through the approved Temp parent so a symlink swap after
    // verify_existing_path cannot redirect recovery reads.
    let (_, mut file) =
        crate::security::filesystem::open_existing_approved(part_path, allowed_roots, false)?;
    let mut ranges = Vec::new();
    for (index, verified) in flags.into_iter().enumerate() {
        if is_cancelled() {
            anyhow::bail!("archive recovery cancelled");
        }
        if !verified {
            continue;
        }
        let start = index as u64 * crate::network::ed2k::hash::PARTSIZE;
        let end = (start + crate::network::ed2k::hash::PARTSIZE).min(file_size);
        let Some(expected) = hashes.get(index) else {
            // A single-part transfer can have no hashset. Only accept its
            // range after a complete file-level ED2K verification.
            if index == 0
                && end == file_size
                && crate::network::ed2k::hash::ed2k_hash_open_file(&mut file)?
                    == hex::encode(expected_file_hash)
            {
                ranges.push((start, end));
            }
            continue;
        };
        file.seek(std::io::SeekFrom::Start(start))?;
        let mut take = (&mut file).take(end - start);
        let mut hasher = Md4::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            if is_cancelled() {
                anyhow::bail!("archive recovery cancelled");
            }
            let read = take.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        let actual: [u8; 16] = hasher.finalize().into();
        if &actual == expected {
            ranges.push((start, end));
        }
    }
    Ok(ranges)
}

/// Persist a status the user just asked for, ordered against the network task's
/// own writes.
///
/// This has to go through `TransferStatusWriteClock` rather than straight to
/// SQLite. The network task issues fire-and-forget status writes onto the
/// blocking pool; a clock only orders writes that take a sequence number from
/// it, so an unsequenced write here could be overtaken by an older queued one
/// and lose. Restore reads the persisted string and only declines to auto-start
/// `Paused`/`Stopped`, so losing that race meant a download the user explicitly
/// paused resumed by itself on the next launch — or a resumed one came back
/// Failed.
async fn persist_transfer_status(state: &AppState, transfer_id: &str, status: &TransferStatus) {
    let db = state.db.clone();
    let tid = transfer_id.to_string();
    let status = transfer_status_key(status).to_string();
    let clock = Arc::clone(crate::network::transfer_status_write_clock());
    let seq = clock.next_seq();
    if let Err(e) = tokio::task::spawn_blocking(move || {
        crate::network::apply_transfer_status_write(&clock, &db, &tid, &status, seq)
    })
    .await
    {
        tracing::warn!("Transfer status persist task panicked: {e}");
    }
}

/// Persist many statuses on **one** blocking thread.
///
/// The "all" commands used to `join_all` one `spawn_blocking` per row with no
/// cap — and unlike the `*_batch` commands they never call `check_batch_size`,
/// so the set is bounded only by `MAX_PENDING_DOWNLOADS` (10,000). Every task
/// then serialized on the single `Mutex<Connection>` anyway, so the concurrency
/// bought nothing but contention: past a few hundred rows it saturated tokio's
/// default blocking pool (no `max_blocking_threads` is configured, and the
/// stack size is 8 MiB) and starved every other consumer of it — MD4 part
/// hashing, `.part.met` saves, approved-path file opens — until it drained,
/// while the IPC call itself did not return.
///
/// Sequence numbers are taken up front so the relative order of these writes is
/// fixed before any of them runs, and the rows that survive the per-id stale
/// check commit in one transaction rather than one fsync each.
async fn persist_transfer_statuses(state: &AppState, statuses: Vec<(String, String)>) {
    if statuses.is_empty() {
        return;
    }
    let db = state.db.clone();
    let clock = Arc::clone(crate::network::transfer_status_write_clock());
    let sequenced: Vec<(String, String, u64)> = statuses
        .into_iter()
        .map(|(id, status)| {
            let seq = clock.next_seq();
            (id, status, seq)
        })
        .collect();
    if let Err(e) = tokio::task::spawn_blocking(move || {
        clock.apply_status_writes(&db, &sequenced);
    })
    .await
    {
        tracing::warn!("Transfer status batch persist task panicked: {e}");
    }
}

/// The ids among `ids` with no source discovery running before a resume: a
/// queued row Stop, Pause or a full disk ended, or an active row with no
/// worker that the resume may park in the queue when the cap is full (see
/// `TransferManager::resume`). Pause counts: it cancels the control its
/// pending download holds, and the source-retry tick then drops that entry.
fn rows_needing_discovery(
    manager: &crate::sharing::manager::TransferManager,
    ids: &[String],
) -> Vec<String> {
    ids.iter()
        .filter(|id| {
            manager.queue.iter().any(|t| {
                &t.id == *id
                    && matches!(
                        t.status,
                        TransferStatus::Stopped | TransferStatus::Paused | TransferStatus::Insufficient
                    )
            }) || manager.active.get(id.as_str()).is_some_and(|t| {
                matches!(t.status, TransferStatus::Paused | TransferStatus::Insufficient)
            })
        })
        .cloned()
        .collect()
}

/// Source discovery for rows a resume left waiting in the queue, as a newly
/// queued download gets: without it they read Searching or Queued and searched
/// for nothing until a slot freed, then started from a cold source list.
/// Rows the resume promoted or restarted are skipped; they get a worker.
async fn start_queued_discovery(state: &AppState, candidates: &[String]) {
    for id in candidates {
        let (transfer, control) = {
            let mut manager = state.transfer_manager.write().await;
            let Some(transfer) = manager
                .queue
                .iter()
                .find(|t| {
                    &t.id == id
                        && matches!(t.status, TransferStatus::Searching | TransferStatus::Queued)
                })
                .cloned()
            else {
                continue;
            };
            let control = match manager.get_control(id) {
                Some(control) => control,
                None => {
                    let control = TransferControl::new();
                    manager.register_control(id, control.clone());
                    control
                }
            };
            (transfer, control)
        };
        if let Err(e) = bounded_send(
            &state.network_tx,
            NetworkCommand::StartDownload {
                file_hash: transfer.file_hash.clone(),
                file_name: transfer.file_name.clone(),
                file_size: transfer.total_size,
                peer_ip: parse_peer_ip(&transfer.peer_id),
                peer_port: parse_peer_port(&transfer.peer_id),
                extra_sources: Vec::new(),
                ember_file_hash: transfer.ember_file_hash.clone().unwrap_or_default(),
                expected_aich: transfer.expected_aich.clone(),
                transfer_id: transfer.id.clone(),
                control,
                friend_ember_hash: None,
                discovery_only: true,
            },
        )
        .await
        {
            tracing::warn!("Failed to restart source discovery for queued {}: {e}", transfer.id);
        }
    }
}

pub(crate) async fn start_promoted_downloads(state: &AppState, promoted: &[Transfer]) {
    for transfer in promoted {
        let control = {
            let mut manager = state.transfer_manager.write().await;
            // Re-read under the lock. A batch collects every row its earlier
            // items promoted, including ones a later item then cancels or
            // stops, and a single cancel can land between a promotion and this
            // call. Started anyway, such a row ran a hidden worker outside the
            // concurrency cap, and with no source `StartDownload` saved the
            // cancelled row back to the database.
            let startable = manager.active.get(&transfer.id).is_some_and(|t| {
                matches!(
                    t.status,
                    TransferStatus::Searching
                        | TransferStatus::Queued
                        | TransferStatus::Active
                        | TransferStatus::Hashing
                )
            });
            if !startable {
                continue;
            }
            // Cancel any control already registered for this transfer before
            // replacing it. A previous worker generation's per-source tasks are
            // detached `tokio::spawn`s that hold a clone of that old control and
            // only stop when it is cancelled — aborting the worker handle does
            // NOT abort them. Without this, a pause→resume (or any respawn)
            // overwrote the registered control with a fresh one and left the old
            // children transferring on an orphaned control, so a later Stop (or
            // disconnect) could never reach them and the download never stopped.
            if let Some(old) = manager.get_control(&transfer.id) {
                old.cancel();
            }
            let control = TransferControl::new();
            manager.register_control(&transfer.id, control.clone());
            control
        };
        if let Err(e) = bounded_send(
            &state.network_tx,
            NetworkCommand::StartDownload {
                file_hash: transfer.file_hash.clone(),
                file_name: transfer.file_name.clone(),
                file_size: transfer.total_size,
                peer_ip: parse_peer_ip(&transfer.peer_id),
                peer_port: parse_peer_port(&transfer.peer_id),
                // Extras were registered into SourceManager at enqueue via
                // discovery_only StartDownload; the network handler reloads
                // them from SM when workers start.
                extra_sources: Vec::new(),
                ember_file_hash: transfer.ember_file_hash.clone().unwrap_or_default(),
                expected_aich: transfer.expected_aich.clone(),
                transfer_id: transfer.id.clone(),
                control,
                friend_ember_hash: None,
                discovery_only: false,
            },
        )
        .await
        {
            tracing::warn!("Failed to start promoted download {}: {e}", transfer.id);
            fail_unstarted_download(None, state, &transfer.id).await;
        }
    }
}

/// A download whose start never reached the network task, failed as any
/// failure is: saved, so the next launch does not bring back its old state,
/// the page told when there is a window to tell, and offered Resume while
/// its `.part` is there to continue from.
async fn fail_unstarted_download(app: Option<&crate::host::AppHandle>, state: &AppState, transfer_id: &str) {
    let failed = {
        let mut manager = state.transfer_manager.write().await;
        let _ = manager.fail(
            transfer_id,
            TransferFailureCode::NetworkChannelUnavailable,
            Some("permanent".to_string()),
            None,
        );
        manager.get_transfer(transfer_id).cloned()
    };
    let Some(failed) = failed else {
        return;
    };
    if let Err(e) = persist_transfer(state, &failed).await {
        tracing::error!(
            "Failed to persist network-start failure for transfer {}: {e}",
            transfer_id_short(transfer_id)
        );
    }
    if let Some(app) = app {
        let _ = app.emit("transfer-failed", &failed);
    }
    let roots = state.config.read().await.settings.download_roots();
    let present = check_failed_partial(roots, transfer_id.to_string()).await;
    state
        .transfer_manager
        .write()
        .await
        .note_failed_partial(transfer_id, present == Some(true));
}

/// The link a Failed download is revived by when it is added again, carrying
/// what a new download of it would have started with.
struct ReviveLink {
    peer_ip: String,
    peer_port: u16,
    extra_sources: Vec<(String, u16)>,
    friend_ember_hash: Option<[u8; 16]>,
    add_paused: bool,
    /// Known by now to be a file a friend keeps to theirs, whatever was known
    /// when the download began.
    friends_only: bool,
}

/// Queue a Failed download again from the `.part` it kept, as a Resume does a
/// stopped one: out of the finished list, into a free slot or the queue, the
/// status saved, and a worker or source discovery started. The UI is sent the
/// row on `transfer-started`, the one event that takes a row out of Failed.
/// `None` when `transfer_id` is not a Failed download Resume may continue
/// (any more).
async fn revive_failed_download(
    app: &crate::host::AppHandle,
    state: &AppState,
    transfer_id: &str,
    link: Option<ReviveLink>,
) -> Result<Option<Transfer>, String> {
    let paused = link.as_ref().is_some_and(|link| link.add_paused);
    let friends_only = link.as_ref().is_some_and(|link| link.friends_only);
    if friends_only {
        // Saved first, so a quit in between cannot bring it back public.
        let (db, id) = (state.db.clone(), transfer_id.to_string());
        tokio::task::spawn_blocking(move || db.mark_transfer_friends_only(&id))
            .await
            .map_err(|e| coded_ctx("transfers_start_download_failed", "Failed to save download before starting it", e))?
            .map_err(|e| coded_ctx("transfers_start_download_failed", "Failed to save download before starting it", e))?;
    }
    let revived = {
        let mut manager = state.transfer_manager.write().await;
        if !manager.is_failed_resumable(transfer_id) {
            return Ok(None);
        }
        if friends_only {
            // Also when it cannot start just now: a later Resume says nothing
            // of it.
            manager.mark_friends_only(transfer_id);
        }
        let Some(remaining) = manager
            .get_transfer(transfer_id)
            .map(|t| t.total_size.saturating_sub(t.completed_size))
        else {
            return Ok(None);
        };
        ensure_pending_download_budget(&manager, &[remaining])?;
        manager.revive_failed(transfer_id, paused).and_then(|active_now| {
            if friends_only {
                manager.mark_friends_only(transfer_id);
            }
            Some((
                manager.get_transfer(transfer_id)?.clone(),
                active_now,
                manager.get_control(transfer_id)?,
            ))
        })
    };
    let Some((row, active_now, control)) = revived else {
        return Ok(None);
    };
    tracing::info!(
        "Resuming failed download {} from its kept progress",
        transfer_id_short(transfer_id)
    );
    persist_transfer_status(state, transfer_id, &row.status).await;
    if !crate::sharing::feed_downloads::is_feed_download(transfer_id) {
        let _ = app.emit("transfer-started", &row);
    }
    let Some(link) = link else {
        if active_now {
            start_promoted_downloads(state, std::slice::from_ref(&row)).await;
        } else {
            start_queued_discovery(state, std::slice::from_ref(&row.id)).await;
        }
        return Ok(Some(row));
    };
    if let Err(e) = bounded_send(
        &state.network_tx,
        NetworkCommand::StartDownload {
            file_hash: row.file_hash.clone(),
            file_name: row.file_name.clone(),
            file_size: row.total_size,
            peer_ip: link.peer_ip,
            peer_port: link.peer_port,
            extra_sources: link.extra_sources,
            ember_file_hash: row.ember_file_hash.clone().unwrap_or_default(),
            expected_aich: row.expected_aich.clone(),
            transfer_id: row.id.clone(),
            control,
            friend_ember_hash: link.friend_ember_hash,
            discovery_only: !active_now || paused,
        },
    )
    .await
    {
        tracing::warn!("Failed to start revived download {}: {e}", row.id);
        fail_unstarted_download(Some(app), state, &row.id).await;
    }
    Ok(Some(row))
}

/// Resume the failed download of `file_hash` whose progress is kept, as adding
/// its link again does, for a collection's entry. Not one pinned to another
/// AICH root than the entry names, or of another size. Whether there was one and
/// it goes on; `None` when the disk did not say in time whether its progress is
/// there. The caller holds the download admission.
pub(super) async fn revive_failed_for_entry(
    app: &crate::host::AppHandle,
    state: &AppState,
    file_hash: &str,
    file_size: u64,
    expected_aich: Option<&str>,
    add_paused: bool,
) -> Option<bool> {
    let failed_id = {
        let manager = state.transfer_manager.read().await;
        if manager.has_pending_for_hash(file_hash) {
            return Some(false);
        }
        manager.resumable_failed_id_for_hash(file_hash).filter(|id| {
            // A feed's download is private and stays the feed's.
            !crate::sharing::feed_downloads::is_feed_download(id)
                && manager.is_failed_resumable(id)
                && manager.get_transfer(id).is_some_and(|row| {
                    row.total_size == file_size
                        && expected_aich.is_none_or(|pin| row.expected_aich.as_deref() == Some(pin))
                })
        })
    };
    let Some(failed_id) = failed_id else {
        return Some(false);
    };
    let roots = state.config.read().await.settings.download_roots();
    if !check_failed_partial(roots, failed_id.clone()).await? {
        return Some(false);
    }
    let link = ReviveLink {
        peer_ip: String::new(),
        peer_port: 0,
        extra_sources: Vec::new(),
        friend_ember_hash: None,
        add_paused,
        // As for a new download of it.
        friends_only: known_friends_only(state, file_hash).await,
    };
    Some(match revive_failed_download(app, state, &failed_id, Some(link)).await {
        Ok(revived) => revived.is_some(),
        Err(error) => {
            tracing::warn!("Could not resume failed download {}: {error}", transfer_id_short(&failed_id));
            false
        }
    })
}

/// [`revive_failed_download`] for a Resume of `transfer_id`, once its `.part`
/// is known to be there still: a row without one has nothing to resume, and
/// starting it would download the file again from nothing under the old row.
/// `Ok(false)` when `transfer_id` is no Failed download, for the ordinary
/// resume to handle.
async fn resume_failed_download(
    app: &crate::host::AppHandle,
    state: &AppState,
    transfer_id: &str,
) -> Result<bool, String> {
    let (failed, resumable) = {
        let manager = state.transfer_manager.read().await;
        let failed = manager.get_transfer(transfer_id).is_some_and(|t| {
            t.status == TransferStatus::Failed && t.direction == TransferDirection::Download
        });
        (failed, manager.is_failed_resumable(transfer_id))
    };
    if !failed {
        return Ok(false);
    }
    if !resumable {
        return Err(coded(
            "transfers_failed_not_resumable",
            "This download can't be resumed: its progress can't be trusted to finish it. Cancel it and add its link again.",
        ));
    }
    let roots = state.config.read().await.settings.download_roots();
    match check_failed_partial(roots, transfer_id.to_string()).await {
        Some(true) => {}
        Some(false) => {
            state
                .transfer_manager
                .write()
                .await
                .note_failed_partial(transfer_id, false);
            return Err(coded(
                "transfers_failed_partial_missing",
                "This download's progress is no longer on disk, so it can't be resumed. Add its link again to start it over.",
            ));
        }
        None => {
            return Err(coded(
                "transfers_failed_partial_unreachable",
                "The folder that holds this download's progress can't be reached. Connect it, then try again.",
            ));
        }
    }
    revive_failed_download(app, state, transfer_id, None).await?;
    Ok(true)
}

/// Try to delete a file, retrying with a delay if it fails (e.g. because
/// the download task still holds the handle on Windows).
async fn delete_with_retry(
    path: &Path,
    allowed_roots: &[String],
    expected: &crate::security::filesystem::ObjectIdentity,
    max_attempts: u32,
    delay_ms: u64,
) {
    for attempt in 0..max_attempts {
        let delete_path = path.to_path_buf();
        let display_path = delete_path.clone();
        let allowed = allowed_roots.to_vec();
        let expected = expected.clone();
        let result = tokio::task::spawn_blocking(move || {
            crate::security::filesystem::remove_approved_file_if_identity(
                &delete_path,
                &allowed,
                &expected,
            )
        })
        .await;
        match result {
            Ok(Ok(())) => {
                tracing::debug!("Deleted {}", display_path.display());
                return;
            }
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::warn!("Delete task failed for {}: {e}", display_path.display());
                return;
            }
            Ok(Err(e)) if attempt + 1 < max_attempts => {
                tracing::debug!(
                    "Delete {} attempt {}/{} failed ({}), retrying...",
                    display_path.display(),
                    attempt + 1,
                    max_attempts,
                    e
                );
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            Ok(Err(e)) => {
                tracing::warn!(
                    "Failed to delete {} after {} attempts: {}",
                    display_path.display(),
                    max_attempts,
                    e
                );
            }
        }
    }
}

fn pin_cleanup_target(
    path: &Path,
    allowed_roots: &[String],
) -> std::io::Result<
    Option<(
        std::path::PathBuf,
        crate::security::filesystem::ObjectIdentity,
    )>,
> {
    match crate::security::filesystem::open_existing_approved(path, allowed_roots, false) {
        Ok((verified, file)) => Ok(Some((
            verified,
            crate::security::filesystem::opened_file_identity(&file)?,
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

async fn cleanup_one_partial(
    path: &Path,
    allowed_roots: &[String],
    max_attempts: u32,
    delay_ms: u64,
) {
    for attempt in 0..max_attempts {
        let pinned = tokio::task::spawn_blocking({
            let (path, allowed_roots) = (path.to_path_buf(), allowed_roots.to_vec());
            move || pin_cleanup_target(&path, &allowed_roots)
        })
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e.to_string())));
        match pinned {
            Ok(None) => return,
            Ok(Some((pinned, identity))) => {
                delete_with_retry(&pinned, allowed_roots, &identity, max_attempts, delay_ms).await;
                return;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) if attempt + 1 < max_attempts => {
                tracing::debug!(
                    "Pin {} attempt {}/{} failed ({}), retrying...",
                    path.display(),
                    attempt + 1,
                    max_attempts,
                    error
                );
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            Err(error) => {
                tracing::warn!(
                    "Refusing to delete unverified path {} after {max_attempts} attempts: {error}",
                    path.display()
                );
            }
        }
    }
}

/// How long Cancel and Remove wait on one download folder. A download held
/// for a drive that is not connected must still be cancellable, and an
/// offline share can hold every call into it for tens of seconds.
const PARTIAL_CLEANUP_FOLDER_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// Delete a download's `.part` and `.part.met` from whichever download folder
/// holds them; `download_roots` is every one that may (see
/// `AppSettings::download_roots`). The folders are cleaned in parallel, each
/// for at most [`PARTIAL_CLEANUP_FOLDER_BUDGET`]. Where a folder that may hold
/// them cannot be reached or does not answer in time, they are removed once
/// it can be (`storage::deferred_removals`), and the folder stays a download
/// folder until then.
pub(crate) async fn cleanup_partial_files(db: &Arc<Database>, download_roots: &[String], transfer_id: &str) {
    if uuid::Uuid::parse_str(transfer_id).is_err() {
        tracing::warn!("cleanup_partial_files: invalid transfer_id, skipping");
        return;
    }
    let left = futures::future::join_all(download_roots.iter().map(|root| async move {
        let temp_dir = std::path::PathBuf::from(root).join("Temp");
        let part_path = temp_dir.join(format!("{transfer_id}.part"));
        let met_path = temp_dir.join(format!("{transfer_id}.part.met"));
        crate::network::ed2k::part_tracker::suppress_met_saves(&met_path);
        let allowed = vec![root.clone()];
        let cleanup = async {
            let folder = std::path::PathBuf::from(root);
            let reachable = tokio::task::spawn_blocking(move || {
                crate::storage::part_folders::folder_reachable(&folder)
            })
            .await
            .unwrap_or(false);
            if reachable {
                tokio::join!(
                    cleanup_one_partial(&part_path, &allowed, 6, 500),
                    cleanup_one_partial(&met_path, &allowed, 6, 500),
                );
            }
            reachable
        };
        let cleaned = tokio::time::timeout(PARTIAL_CLEANUP_FOLDER_BUDGET, cleanup)
            .await
            .unwrap_or(false);
        if cleaned
            || !crate::storage::part_folders::may_hold_parts(transfer_id, Path::new(root))
        {
            return Vec::new();
        }
        tracing::warn!("Removing {transfer_id}'s part files from {root} once it answers");
        [part_path, met_path]
            .map(|path| (path.to_string_lossy().into_owned(), root.clone()))
            .to_vec()
    }))
    .await;
    let left: Vec<(String, String)> = left.into_iter().flatten().collect();
    if !left.is_empty() {
        let db = db.clone();
        db_blocking(move || crate::storage::deferred_removals::record(&db, &left)).await;
    }
}

/// Downloads cleaned at once within one folder. Each can spend seconds
/// retrying a file that is still held open, so one at a time a long batch
/// ran past the folder's budget on a folder that did answer.
const PARTIAL_CLEANUP_CONCURRENCY: usize = 8;

/// Run each download's cleanup, [`PARTIAL_CLEANUP_CONCURRENCY`] at a time,
/// until `deadline`. Returns the ids whose cleanup did not finish.
async fn clean_ids_until<Fut>(
    cleanups: Vec<(&str, Fut)>,
    deadline: tokio::time::Instant,
) -> Vec<&str>
where
    Fut: std::future::Future<Output = ()>,
{
    use futures::StreamExt;
    async fn cleaned<Fut: std::future::Future<Output = ()>>(id: &str, cleaning: Fut) -> &str {
        cleaning.await;
        id
    }
    let ids: Vec<&str> = cleanups.iter().map(|(id, _)| *id).collect();
    let mut queue = cleanups.into_iter();
    let mut running = futures::stream::FuturesUnordered::new();
    let mut done = std::collections::HashSet::new();
    let run = async {
        loop {
            while running.len() < PARTIAL_CLEANUP_CONCURRENCY {
                let Some((id, cleaning)) = queue.next() else {
                    break;
                };
                running.push(cleaned(id, cleaning));
            }
            let Some(id) = running.next().await else {
                break;
            };
            done.insert(id);
        }
    };
    let _ = tokio::time::timeout_at(deadline, run).await;
    ids.into_iter().filter(|id| !done.contains(id)).collect()
}

/// [`cleanup_partial_files`] for many downloads at once: each folder is asked
/// whether it can be reached once, and cleaned for all of them within one
/// [`PARTIAL_CLEANUP_FOLDER_BUDGET`]. Only the downloads a folder did not get
/// through in time are left for when it answers.
async fn cleanup_partial_files_many(
    db: &Arc<Database>,
    download_roots: &[String],
    transfer_ids: &[String],
) {
    let ids: Vec<&str> = transfer_ids
        .iter()
        .map(String::as_str)
        .filter(|id| uuid::Uuid::parse_str(id).is_ok())
        .collect();
    if ids.is_empty() {
        return;
    }
    let ids = &ids;
    let left = futures::future::join_all(download_roots.iter().map(|root| async move {
        let temp_dir = std::path::PathBuf::from(root).join("Temp");
        let paths = |id: &str| {
            [
                temp_dir.join(format!("{id}.part")),
                temp_dir.join(format!("{id}.part.met")),
            ]
        };
        for id in ids {
            crate::network::ed2k::part_tracker::suppress_met_saves(&paths(id)[1]);
        }
        let allowed = vec![root.clone()];
        let deadline = tokio::time::Instant::now() + PARTIAL_CLEANUP_FOLDER_BUDGET;
        let folder = std::path::PathBuf::from(root);
        let reachable = tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || {
                crate::storage::part_folders::folder_reachable(&folder)
            }),
        )
        .await
        .is_ok_and(|reached| reached.unwrap_or(false));
        let unfinished = if reachable {
            let allowed = &allowed;
            let mut cleanups = Vec::with_capacity(ids.len());
            for &id in ids.iter() {
                let [part_path, met_path] = paths(id);
                cleanups.push((id, async move {
                    tokio::join!(
                        cleanup_one_partial(&part_path, allowed, 6, 500),
                        cleanup_one_partial(&met_path, allowed, 6, 500),
                    );
                }));
            }
            clean_ids_until(cleanups, deadline).await
        } else {
            ids.clone()
        };
        unfinished
            .into_iter()
            .filter(|id| crate::storage::part_folders::may_hold_parts(id, Path::new(root)))
            .flat_map(|id| {
                tracing::warn!("Removing {id}'s part files from {root} once it answers");
                paths(id).map(|path| (path.to_string_lossy().into_owned(), root.clone()))
            })
            .collect::<Vec<_>>()
    }))
    .await;
    let left: Vec<(String, String)> = left.into_iter().flatten().collect();
    if !left.is_empty() {
        let db = db.clone();
        db_blocking(move || crate::storage::deferred_removals::record(&db, &left)).await;
    }
}

fn spawn_deferred_partial_cleanup(
    db: Arc<Database>,
    download_roots: Vec<String>,
    transfer_id: String,
) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        cleanup_partial_files(&db, &download_roots, &transfer_id).await;
    });
}

/// How long the check for a failed download's `.part` may take. A drive that
/// does not answer by then is taken not to hold it.
pub(crate) const FAILED_PARTIAL_CHECK_BUDGET: std::time::Duration =
    std::time::Duration::from_secs(10);

/// Whether a failed download's `.part` is on disk, in the folder its part
/// files were last in, or in any of `download_roots` when there is none.
/// `None` when that cannot be known: a folder that may hold it cannot be
/// reached. Blocking.
pub(crate) fn failed_partial_on_disk(
    download_roots: &[String],
    transfer_id: &str,
) -> Option<bool> {
    if uuid::Uuid::parse_str(transfer_id).is_err() {
        return Some(false);
    }
    let folders: Vec<PathBuf> = match crate::storage::part_folders::located_folder(transfer_id) {
        Some(folder) => vec![folder],
        None => download_roots.iter().map(PathBuf::from).collect(),
    };
    let mut unknown = false;
    for folder in folders {
        if !crate::storage::part_folders::folder_reachable(&folder) {
            unknown = true;
            continue;
        }
        let part = folder.join("Temp").join(format!("{transfer_id}.part"));
        match std::fs::symlink_metadata(&part) {
            Ok(meta) if meta.is_file() => return Some(true),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => unknown = true,
        }
    }
    (!unknown).then_some(false)
}

/// [`failed_partial_on_disk`] off the async runtime, within
/// [`FAILED_PARTIAL_CHECK_BUDGET`].
pub(crate) async fn check_failed_partial(
    download_roots: Vec<String>,
    transfer_id: String,
) -> Option<bool> {
    let check =
        tokio::task::spawn_blocking(move || failed_partial_on_disk(&download_roots, &transfer_id));
    match tokio::time::timeout(FAILED_PARTIAL_CHECK_BUDGET, check).await {
        Ok(Ok(found)) => found,
        _ => None,
    }
}

/// Relocate a failed download's `.part` into `Downloads/` so "Remove from List"
/// keeps the bytes instead of deleting Temp/{uuid}.part. Named `*.part` so it
/// is not mistaken for a completed file. `Ok` once the row may go: the bytes
/// were relocated, there are none in any folder that can be looked at, or
/// the folder its part files were last in — the current one when there is
/// none — cannot be reached. That last is `Ok(true)`: the part files are to
/// be left as they are, never deleted, since nothing can be moved off a drive
/// that is not there. Refusing then left a failed row on a drive that is gone
/// for good impossible to remove, since a failed row offers nothing else.
/// `Err`, the coded error to show, leaves everything as it was, with the
/// download listed: the move failed.
async fn preserve_failed_partial(
    folders: &crate::storage::part_folders::DownloadFolders,
    transfer_id: &str,
    file_name: &str,
) -> Result<bool, String> {
    use crate::storage::part_folders::PartLocation;
    if uuid::Uuid::parse_str(transfer_id).is_err() {
        return Ok(false);
    }
    let not_moved = || {
        coded(
            "transfers_preserve_partial_failed",
            "The download's progress could not be moved into the Downloads folder",
        )
    };
    let located = {
        let folders = folders.clone();
        let id = transfer_id.to_string();
        tokio::task::spawn_blocking(move || folders.locate_own_part(&id)).await
    };
    let part_root = match located {
        Ok(PartLocation::Found(root)) => root,
        Ok(PartLocation::Absent { unreachable }) if unreachable.is_empty() => return Ok(false),
        Ok(PartLocation::Absent { unreachable }) => {
            tracing::warn!(
                "Removing failed download {transfer_id} from the list; its bytes stay in {}, \
                 which cannot be reached",
                unreachable[0].display()
            );
            return Ok(true);
        }
        Err(error) => {
            tracing::warn!("preserve_failed_partial: folder lookup failed: {error}");
            return Err(not_moved());
        }
    };
    let part_path = part_root.join("Temp").join(format!("{transfer_id}.part"));
    let allowed = vec![part_root.to_string_lossy().into_owned()];
    // Off the runtime: a download folder on a stalled share can hold the open
    // for as long as the system waits for it.
    let pinned = tokio::task::spawn_blocking(move || pin_cleanup_target(&part_path, &allowed))
        .await
        .unwrap_or_else(|error| Err(std::io::Error::other(error.to_string())));
    let pinned = match pinned {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!("preserve_failed_partial: refusing unverified part path: {error}");
            return Err(not_moved());
        }
    };
    let Some((verified, identity)) = pinned else {
        return Ok(false);
    };
    let safe = crate::security::sanitize_filename(file_name);
    let dest_name = if safe
        .rsplit('.')
        .next()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("part"))
    {
        safe
    } else {
        format!("{safe}.part")
    };
    let finished = folders.finished();
    match tokio::task::spawn_blocking(move || {
        // The folder chosen for finished files can be away when this one is
        // not: beside its `.part` then, or the row could not go until it is
        // back.
        let finished = if finished.is_direct() && !crate::storage::part_folders::folder_reachable(&finished.dir) {
            crate::storage::part_folders::FinishedIn::under(&part_root)
        } else {
            finished
        };
        crate::network::ed2k::transfer::move_part_to_downloads(
            &verified,
            &part_root,
            &finished,
            &dest_name,
            &identity,
        )
    })
    .await
    {
        Ok(Ok(path)) => {
            tracing::info!("Preserved failed download partial as {}", path.display());
            Ok(false)
        }
        Ok(Err(error)) => {
            tracing::warn!("Failed to preserve partial for {transfer_id}, keeping it: {error}");
            Err(not_moved())
        }
        Err(error) => {
            tracing::warn!("Preserve-partial task failed for {transfer_id}, keeping it: {error}");
            Err(not_moved())
        }
    }
}

/// Walk `<download_folder>/Temp/` and remove any `.part` / `.part.met`
/// files whose `<uuid>` prefix doesn't match a transfer ID the
/// `transfer_manager` knows about. Idempotent and safe to call at
/// process startup once the DB-backed resume logic has populated the
/// manager — workers that own a known `.part` are skipped because
/// their UUID is in `known_ids`.
///
/// Catches:
///   * orphans left over from a previous crash where the cleanup path
///     didn't run,
///   * orphans from a `cleanup_partial_files` attempt that failed
///     because the upload server briefly held the .part open on Windows,
///   * orphans from a cross-device `move_part_to_final` whose source
///     remove step failed after the copy already succeeded, and
///   * .part files left behind by users who wiped or replaced their
///     transfers DB without also clearing the Temp folder.
///
/// Files whose basename isn't a valid UUID are ignored — only Ember-
/// created part files use UUID basenames, so user-managed files in the
/// same folder are never touched.
///
/// Runs in the background, so a slow or offline download folder holds up
/// nothing. `known_ids` is a snapshot taken at `cutoff`, and a download the
/// loop accepts afterwards is not in it: the part files of every download
/// and room transfer this run has opened or located
/// (`part_folders::known_this_run`) are never removed, whatever their dates,
/// and neither is a file modified at or after `cutoff`. Whatever that
/// leaves, the next startup sweeps.
///
/// `download_roots` is every download folder a `.part` may be in
/// (`AppSettings::download_roots`). An earlier one is forgotten at startup
/// only once it holds none of these orphans, so sweeping it here is what
/// lets it go — and what stops a finished file's `.part` whose removal failed
/// after a copy from staying behind in it for good. The folders are swept in
/// parallel, each for at most [`ORPHAN_SWEEP_FOLDER_BUDGET`].
///
/// With [`OrphanDisposal::SetAside`] a download's part files are moved into
/// one `Temp/orphaned-<timestamp>/` folder per download folder instead of
/// being removed; room transfers' are removed either way.
///
/// Returns whether every folder was swept to the end: not when one could not
/// be reached or read, was given up on, or held an orphan that could be
/// neither removed nor set aside, nor when the database could not say which
/// downloads own their part files, which sweeps nothing.
pub async fn sweep_orphan_part_files(
    download_roots: &[String],
    known_ids: &std::collections::HashSet<String>,
    db: &Database,
    cutoff: std::time::SystemTime,
    disposal: OrphanDisposal,
) -> bool {
    // Read once, up front, instead of querying per file. This runs inline on
    // the network task's startup gate, so a Temp directory full of stale
    // partials used to mean thousands of blocking queries before the loop
    // could accept its first connection. On failure nothing is swept:
    // `known_ids` lacks the downloads left out of the list (`queue_overflow`
    // rows past the pending limit), whose partials only this set protects.
    // The next startup sweeps instead.
    let owns_partial = match db.incomplete_downloads_owning_partials() {
        Ok(set) => set,
        Err(e) => {
            tracing::warn!("Orphan sweep: skipped, the downloads owning part files are unreadable ({e})");
            return false;
        }
    };
    let owns_partial = &owns_partial;
    let set_aside_in = match disposal {
        OrphanDisposal::Delete => None,
        OrphanDisposal::SetAside { since } => Some(format!(
            "orphaned-{}",
            local_time(since)
                .unwrap_or_else(chrono::Local::now)
                .format("%Y%m%d-%H%M%S")
        )),
    };
    let set_aside_in = set_aside_in.as_deref();
    let swept = futures::future::join_all(download_roots.iter().map(|download_folder| async move {
        let sweep = sweep_orphan_part_files_in(
            download_folder,
            known_ids,
            owns_partial,
            cutoff,
            set_aside_in,
        );
        match tokio::time::timeout(ORPHAN_SWEEP_FOLDER_BUDGET, sweep).await {
            Ok(complete) => complete,
            Err(_) => {
                tracing::warn!("Orphan sweep: gave up on {download_folder}, which is not answering");
                false
            }
        }
    }))
    .await;
    swept.into_iter().all(|complete| complete)
}

/// What the startup sweep does with a download's part files that nothing
/// claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrphanDisposal {
    Delete,
    /// `ember.db` was replaced, by corruption recovery or a restore, so a
    /// download it does not list may still be one the user wants: only the
    /// database that knew about it is gone.
    ///
    /// `since` is when, in Unix seconds. Every sweep until one finishes moves
    /// into the same `orphaned-<since>` folder, so a `.part` and its
    /// `.part.met` set aside on different launches still end up together.
    SetAside { since: i64 },
}

/// In the data folder, holding when `ember.db` was replaced, from just before
/// it is until a sweep has set aside every orphan in every download folder. A
/// folder that was offline or given up on then is still swept that way once
/// it is back, instead of having its orphans removed by a later, ordinary
/// launch.
const SET_ASIDE_ORPHANS_MARKER: &str = "set-aside-orphans";

/// How long after `ember.db` was replaced orphans are still set aside. A part
/// file that can never be moved, or a download folder that never comes back,
/// would otherwise stop every later launch from removing any orphan at all.
const SET_ASIDE_ORPHANS_MAX_SECS: i64 = 14 * 24 * 60 * 60;

fn local_time(unix_secs: i64) -> Option<chrono::DateTime<chrono::Local>> {
    chrono::DateTime::from_timestamp(unix_secs, 0).map(|time| time.with_timezone(&chrono::Local))
}

impl OrphanDisposal {
    /// Record that `ember.db` in `data_dir` is about to be replaced. Called
    /// before it is, so a launch that ends between the two still leaves the
    /// next one setting orphans aside. Blocking.
    pub fn record_database_replacement(data_dir: &Path) -> std::io::Result<()> {
        let now = chrono::Utc::now().timestamp();
        crate::security::atomic_write(
            &data_dir.join(SET_ASIDE_ORPHANS_MARKER),
            format!("{now}\n").as_bytes(),
            false,
        )
    }

    /// When the marker says `ember.db` was replaced, if there is one. Blocking.
    fn recorded_replacement(data_dir: &Path, now: i64) -> Option<i64> {
        let marker = data_dir.join(SET_ASIDE_ORPHANS_MARKER);
        let modified = || {
            std::fs::metadata(&marker)
                .and_then(|metadata| metadata.modified())
                .ok()
                .map(|time| chrono::DateTime::<chrono::Utc>::from(time).timestamp())
                .unwrap_or(now)
        };
        match std::fs::read(&marker) {
            Ok(raw) => Some(
                std::str::from_utf8(&raw)
                    .ok()
                    .and_then(|text| text.trim().parse().ok())
                    // Written empty before the time was recorded.
                    .unwrap_or_else(modified),
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                tracing::warn!("Could not read {}: {error}", marker.display());
                Some(modified())
            }
        }
    }

    /// How this launch's sweep treats orphans. `db_replaced` is whether this
    /// launch replaced `ember.db`, which sets them aside even if the marker
    /// could not be written. Blocking.
    pub fn at_startup(data_dir: &Path, db_replaced: bool) -> Self {
        let now = chrono::Utc::now().timestamp();
        let recorded = Self::recorded_replacement(data_dir, now);
        if db_replaced {
            return Self::SetAside {
                since: recorded.unwrap_or(now),
            };
        }
        let Some(since) = recorded else {
            return Self::Delete;
        };
        let format = |secs: i64| {
            local_time(secs).map_or_else(
                || secs.to_string(),
                |time| time.format("%Y-%m-%d %H:%M").to_string(),
            )
        };
        if now.saturating_sub(since) <= SET_ASIDE_ORPHANS_MAX_SECS {
            tracing::warn!(
                "ember.db was replaced on {} and no sweep since has reached every part file it \
                 does not list, so they are set aside again instead of removed, until {}",
                format(since),
                format(since.saturating_add(SET_ASIDE_ORPHANS_MAX_SECS))
            );
            Self::SetAside { since }
        } else {
            tracing::warn!(
                "ember.db was replaced on {}, more than {} days ago, and no sweep since has \
                 reached every part file it does not list; removing them again from now on",
                format(since),
                SET_ASIDE_ORPHANS_MAX_SECS / 86_400
            );
            Self::set_aside_finished(data_dir);
            Self::Delete
        }
    }

    /// Record that a [`Self::SetAside`] sweep reached every orphan. Blocking.
    pub fn set_aside_finished(data_dir: &Path) {
        let marker = data_dir.join(SET_ASIDE_ORPHANS_MARKER);
        match std::fs::remove_file(&marker) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => tracing::warn!("Could not remove {}: {error}", marker.display()),
        }
    }
}

/// An offline network share can hold every call into it for tens of seconds.
const ORPHAN_SWEEP_FOLDER_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);

/// Move `path`, a part file in `<download_folder>/Temp`, into
/// `<download_folder>/Temp/<folder>/` under its own name, by a rename that
/// never replaces a file already there. Blocking.
fn set_aside_orphan(
    path: &Path,
    download_folder: &Path,
    folder: &str,
) -> anyhow::Result<std::path::PathBuf> {
    let allowed = vec![download_folder.to_string_lossy().into_owned()];
    let Some((verified, identity)) = pin_cleanup_target(path, &allowed)? else {
        anyhow::bail!("{} is gone", path.display());
    };
    let name = verified
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", verified.display()))?
        .to_owned();
    let aside = crate::security::filesystem::prepare_approved_subdir(
        &download_folder.join("Temp"),
        folder,
        &allowed,
    )?;
    Ok(crate::security::filesystem::move_approved_no_replace(
        &verified,
        &aside.join(name),
        &allowed,
        &identity,
    )?)
}

async fn sweep_orphan_part_files_in(
    download_folder: &str,
    known_ids: &std::collections::HashSet<String>,
    owns_partial: &std::collections::HashSet<String>,
    cutoff: std::time::SystemTime,
    set_aside_in: Option<&str>,
) -> bool {
    let temp_dir = std::path::PathBuf::from(download_folder).join("Temp");
    if !tokio::fs::metadata(&temp_dir).await.is_ok_and(|m| m.is_dir()) {
        // No `Temp` holds no orphans; a folder that is not there may.
        return tokio::fs::metadata(download_folder).await.is_ok();
    }
    let mut entries = match tokio::fs::read_dir(&temp_dir).await {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!("Orphan sweep: failed to read {}: {e}", temp_dir.display());
            return false;
        }
    };
    let mut swept_part: u32 = 0;
    let mut swept_met: u32 = 0;
    let mut set_aside: u32 = 0;
    let mut skipped_known: u32 = 0;
    let mut failed: u32 = 0;
    loop {
        let entry = match entries.next_entry().await {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            Err(e) => {
                failed += 1;
                tracing::warn!("Orphan sweep: stopped reading {}: {e}", temp_dir.display());
                break;
            }
        };
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        // Match `<uuid>.part.met` first (longer suffix) so we don't
        // accidentally treat the `.met` file as a `.part` whose UUID
        // ends in `.met`.
        let (uuid_str, is_met) = if let Some(stem) = name.strip_suffix(".part.met") {
            (stem, true)
        } else if let Some(stem) = name.strip_suffix(".part") {
            (stem, false)
        } else {
            continue;
        };
        // A room transfer lives only in memory, so at startup every one of its
        // part files belongs to a transfer that ended with the last run —
        // except those `known_ids` names, accepted since this run began.
        let room_xfer = !is_met && name.starts_with("ember-xfer-");
        if !room_xfer && uuid::Uuid::parse_str(uuid_str).is_err() {
            // Not an Ember-managed file; leave it alone.
            continue;
        }
        // Whatever its dates say: a network share's clock can make a file
        // this run just created look older than the snapshot.
        if known_ids.contains(uuid_str)
            || owns_partial.contains(uuid_str)
            || crate::storage::part_folders::known_this_run(uuid_str)
        {
            skipped_known += 1;
            continue;
        }
        let older = entry
            .metadata()
            .await
            .and_then(|metadata| metadata.modified())
            .is_ok_and(|modified| modified < cutoff);
        if !older {
            skipped_known += 1;
            continue;
        }
        if let Some(folder) = set_aside_in.filter(|_| !room_xfer) {
            let moved = tokio::task::spawn_blocking({
                let (path, root, folder) =
                    (path.clone(), std::path::PathBuf::from(download_folder), folder.to_string());
                move || set_aside_orphan(&path, &root, &folder)
            })
            .await;
            match moved {
                Ok(Ok(aside)) => {
                    set_aside += 1;
                    tracing::warn!(
                        "Orphan sweep: the database was replaced, so {} is kept as {}",
                        path.display(),
                        aside.display()
                    );
                }
                Ok(Err(error)) => {
                    failed += 1;
                    tracing::warn!(
                        "Orphan sweep: could not set aside {}, leaving it: {error:#}",
                        path.display()
                    );
                }
                Err(error) => {
                    failed += 1;
                    tracing::warn!(
                        "Orphan sweep set-aside task failed for {}: {error}",
                        path.display()
                    );
                }
            }
            continue;
        }
        let allowed = vec![download_folder.to_string()];
        let deletion = tokio::task::spawn_blocking({
            let path = path.clone();
            let allowed = allowed.clone();
            move || crate::security::filesystem::remove_approved_file(&path, &allowed)
        })
        .await;
        match deletion {
            Ok(Ok(())) => {
                if is_met {
                    swept_met += 1;
                } else {
                    swept_part += 1;
                }
                tracing::info!("Orphan sweep: removed {}", path.display());
            }
            Ok(Err(error)) => {
                failed += 1;
                tracing::warn!(
                    "Orphan sweep: refusing changed/unapproved path {}: {error}",
                    path.display()
                );
            }
            Err(error) => {
                failed += 1;
                tracing::warn!(
                    "Orphan sweep delete task failed for {}: {error}",
                    path.display()
                );
            }
        }
    }
    if swept_part > 0 || swept_met > 0 || set_aside > 0 || failed > 0 {
        tracing::info!(
            "Orphan sweep finished: removed {swept_part} .part and {swept_met} .part.met file(s) and set aside {set_aside} from {} ({skipped_known} skipped — still in use, {failed} failed)",
            temp_dir.display()
        );
    }
    failed == 0
}

/// Give the download of `file_hash` the `s=` mirrors its link named: kept for
/// this session (`web_sources::register`, which validates and caps them) and
/// saved, so it keeps them across restarts and re-queues.
async fn attach_link_web_sources(state: &AppState, file_hash: &str, urls: Vec<String>) {
    if urls.is_empty() {
        return;
    }
    let Some(hash) = hex::decode(file_hash)
        .ok()
        .and_then(|b| <[u8; 16]>::try_from(b).ok())
    else {
        return;
    };
    let registered = crate::network::ed2k::web_sources::register_replacing_retired(
        hash,
        urls.into_iter()
            .take(crate::network::ed2k::web_sources::MAX_WEB_SOURCES_PER_FILE * 2),
    );
    if registered.added.is_empty() && registered.revived.is_empty() {
        return;
    }
    tracing::info!(
        "Download of {file_hash} has {} web source(s) from its link, {} tried again",
        registered.added.len(),
        registered.revived.len()
    );
    save_web_sources(state, file_hash, registered.added, registered.replaced).await;
}

/// Save web sources just registered for `file_hash`, so the download keeps
/// them across restarts and re-queues, and forget the retired ones they
/// replaced, so a restart does not bring those back in their place.
async fn save_web_sources(state: &AppState, file_hash: &str, added: Vec<String>, replaced: Vec<String>) {
    let db = state.db.clone();
    let fh = file_hash.to_string();
    db_blocking(move || {
        for url in &replaced {
            if let Err(e) = db.delete_transfer_web_source(&fh, url) {
                tracing::warn!("Failed to forget a retired web source of {fh}: {e}");
            }
        }
        if let Err(e) = db.add_transfer_web_sources(&fh, &added) {
            tracing::warn!("Failed to save the web sources of {fh}: {e}");
        }
    })
    .await;
}

/// Lines the Add web mirror dialog may send at once: past the per-file cap
/// already, with room for a few the cap would refuse to be reported as such.
const MAX_WEB_SOURCE_LINES: usize = 20;

/// What adding web mirrors by hand did, for the dialog to say.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AddedWebSources {
    /// Mirrors now in use: new ones, and ones given up on after failures and
    /// asked for again.
    pub added: u32,
    /// Mirrors it already had in use, or had retired for sending bad data.
    pub already: u32,
    /// Valid mirrors left out because the download has as many as it keeps.
    pub over_limit: u32,
    /// Lines that can never be a mirror (not http or https, carrying a
    /// password, naming this computer or the local network), whole: the
    /// dialog puts them back for the user to correct.
    pub refused: Vec<String>,
}

/// Add web mirrors to a download still in progress, the same way pasting its
/// link again with `s=` mirrors does: validated, capped per file, used at once
/// and kept across restarts. The main window's alone: it has Ember fetch
/// addresses from the internet, and the chat window imports the module its
/// wrapper is in, so the denied list cannot name it.
#[ember_macros::command]
pub async fn add_transfer_web_sources(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
    urls: Vec<String>,
) -> Result<AddedWebSources, String> {
    use crate::network::ed2k::web_sources;
    crate::commands::chat_window::require_main_window(&window)?;
    // The dialog sends no blank lines, so the count is checked before any is
    // looked at.
    if urls.len() > MAX_WEB_SOURCE_LINES {
        return Err(coded(
            "transfers_too_many_web_sources",
            "Enter at most 20 web mirrors at once",
        ));
    }
    if !web_sources::enabled() {
        return Err(coded(
            "transfers_web_sources_off",
            "Web sources are turned off in Settings > Transfers",
        ));
    }
    let file_hash = {
        let manager = state.transfer_manager.read().await;
        let Some(transfer) = manager.get_transfer(&transfer_id) else {
            return Err(coded("transfers_transfer_not_found", "Transfer not found"));
        };
        // A part is never fetched again once the file is being checked,
        // moved or done, so a mirror added then would only sit in the table.
        if transfer.direction != TransferDirection::Download
            || matches!(
                transfer.status,
                TransferStatus::Verifying
                    | TransferStatus::Completing
                    | TransferStatus::Hashing
                    | TransferStatus::Completed
                    | TransferStatus::Failed
            )
        {
            return Err(coded(
                "transfers_cannot_add_web_sources",
                "Web mirrors can only be added to a download that is still in progress",
            ));
        }
        transfer.file_hash.clone()
    };
    let Some(hash) = hex::decode(&file_hash).ok().and_then(|b| <[u8; 16]>::try_from(b).ok()) else {
        return Err(coded(
            "transfers_cannot_add_web_sources",
            "Web mirrors can only be added to a download that is still in progress",
        ));
    };

    let (result, registered) = register_web_source_lines(hash, &urls);
    if result.added > 0 {
        tracing::info!(
            "Download of {file_hash} has {} web source(s) added by hand, {} tried again",
            registered.added.len(),
            registered.revived.len()
        );
        save_web_sources(&state, &file_hash, registered.added, registered.replaced).await;
    }
    Ok(result)
}

/// Register the dialog's lines as web sources of `hash` and count what each
/// line came to.
fn register_web_source_lines(
    hash: [u8; 16],
    lines: &[String],
) -> (AddedWebSources, crate::network::ed2k::web_sources::Registered) {
    use crate::network::ed2k::web_sources;
    let mut result = AddedWebSources::default();
    let mut valid: Vec<String> = Vec::new();
    for line in lines.iter().map(|line| line.trim()).filter(|line| !line.is_empty()) {
        match web_sources::normalize_web_source_url(line) {
            None => result.refused.push(line.to_string()),
            Some(url) if valid.contains(&url) => result.already += 1,
            Some(url) => valid.push(url),
        }
    }
    let registered = web_sources::register_replacing_retired(hash, valid);
    // One given up on and asked for again is in use again: added, to the user.
    result.added = (registered.added.len() + registered.revived.len()) as u32;
    result.already += registered.already as u32;
    result.over_limit = registered.over_limit as u32;
    (result, registered)
}

#[ember_macros::command]
pub async fn start_download(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    file_hash: String,
    file_name: String,
    file_size: u64,
    peer_ip: String,
    peer_port: u16,
    // `extra_sources`: additional candidate sources known up-front,
    // e.g. the rest of `result.source_addresses` from a search hit
    // beyond the primary peer the frontend already passes as
    // `peer_ip`/`peer_port`. Each entry is an "ip:port" string.
    // Optional and capped server-side; a missing/empty list is
    // treated as "no extras" and the network task does its own
    // discovery (KAD + server queries) as usual. We cap the parsed
    // result here at 64 to avoid pushing pathological lists across
    // the IPC boundary; the network task applies its own stricter
    // cap (`MAX_SEED_EXTRA_SOURCES = 49`) after IP-filter / ban /
    // dedup validation.
    extra_sources: Option<Vec<String>>,
    // Optional Ember content BLAKE3 hex from search results / library.
    ember_file_hash: Option<String>,
    expected_aich: Option<String>,
    // Set when this download was started from a friend's browse listing.
    // 32-char hex Ember hash. Lets the network task register the primary
    // seed into `SourceManager` *with identity* immediately instead of
    // waiting for a Hello handshake to bind it — see the field doc on
    // `NetworkCommand::StartDownload::friend_ember_hash`.
    friend_ember_hash: Option<String>,
    // The `s=` HTTP/HTTPS mirrors of the ed2k link this came from. Validated
    // and capped by `web_sources::register`; anything unusable is dropped.
    web_sources: Option<Vec<String>>,
    // Started from a search result: the file is on the public network, whatever
    // a friend who has it too keeps to their friends.
    found_publicly: Option<bool>,
) -> Result<StartDownloadResponse, String> {
    start_download_to(
        app,
        state,
        file_hash,
        file_name,
        file_size,
        peer_ip,
        peer_port,
        extra_sources,
        ember_file_hash,
        expected_aich,
        friend_ember_hash,
        web_sources,
        None,
        found_publicly.unwrap_or(false),
    )
    .await
}

/// Whether a download of `file_hash` that names no friend is of a file known
/// to be friends-only: a friend of ours marked it so, or it was when it was
/// downloaded before. Not one we share with everyone.
pub(super) async fn known_friends_only(state: &AppState, file_hash: &str) -> bool {
    let Some(hash) = hex::decode(file_hash.trim()).ok().and_then(|b| <[u8; 16]>::try_from(b).ok()) else {
        return false;
    };
    let known = crate::network::any_friend_marked_friends_only(&hash) || {
        let (db, hash_hex) = (state.db.clone(), hex::encode(hash));
        // Not known is taken as restricted: a public file kept to friends can
        // be shared again, and the other way round cannot be taken back.
        tokio::task::spawn_blocking(move || db.download_was_friends_only(&hash_hex))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(true)
    };
    known && !shared_with_everyone(state, &hash).await
}

async fn shared_with_everyone(state: &AppState, hash: &[u8; 16]) -> bool {
    let index = state.local_index.read().await;
    index.get_by_hash(&hex::encode(hash)).is_some_and(|file| !file.friends_only)
}

/// Mark `transfer_id` as a download from a feed finishing in `folder`: in
/// the database first, so the download is never saved without it.
async fn mark_feed_download(state: &AppState, transfer_id: &str, folder: &str) -> Result<(), String> {
    let (db, id, dir) = (state.db.clone(), transfer_id.to_string(), folder.to_string());
    tokio::task::spawn_blocking(move || db.set_transfer_feed_folder(&id, &dir))
        .await
        .map_err(|e| coded_ctx("transfers_start_download_failed", "Failed to save download before starting it", e))?
        .map_err(|e| coded_ctx("transfers_start_download_failed", "Failed to save download before starting it", e))?;
    crate::sharing::feed_downloads::note(transfer_id, folder);
    Ok(())
}

/// Undo [`mark_feed_download`] for a download that did not start after all.
async fn unmark_feed_download(state: &AppState, transfer_id: &str) {
    crate::sharing::feed_downloads::forget(transfer_id);
    let (db, id) = (state.db.clone(), transfer_id.to_string());
    let _ = tokio::task::spawn_blocking(move || db.clear_transfer_feed_folder(&id)).await;
}

/// A download from a feed: the folder in `Feeds` it finishes in, and the
/// feed's publisher, who is asked for it before anyone else.
pub(crate) struct FeedStart {
    pub folder: String,
    /// Who publishes the feed, and a friend publisher's last address.
    pub publisher: crate::network::feed_direct::Publisher,
}

/// Hold a feed's download for its publisher before the network hears of it.
fn hold_for_publisher(feed: Option<&FeedStart>, transfer_id: &str, file_hash: &str, file_size: u64) {
    let mut hash = [0u8; 16];
    if let Some(feed) = feed.filter(|_| hex::decode_to_slice(file_hash, &mut hash).is_ok()) {
        crate::network::feed_direct::begin(transfer_id, hash, file_size, feed.publisher);
    }
}

/// The peer a download is started from: the one given, or the first of the
/// others when there is none. The network task reads the others only beside a
/// first one, so the sources an eD2K link names were dropped without a word.
fn first_peer_of(peer_ip: String, peer_port: u16, extras: &[(String, u16)]) -> (String, u16) {
    if peer_port == 0 || crate::security::names_no_peer_address(&peer_ip) {
        if let Some((ip, port)) = extras.first() {
            return (ip.clone(), *port);
        }
    }
    (peer_ip, peer_port)
}

/// [`start_download`], for a download from a feed when `feed` says which.
/// Such a download is private (see `sharing::feed_downloads`), marked before
/// its row is saved or the network hears of it, kept off the Transfers page,
/// and held for its publisher (see `network::feed_direct`). One already in
/// the list is left as it is: the user's own.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_download_to(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    file_hash: String,
    file_name: String,
    file_size: u64,
    peer_ip: String,
    peer_port: u16,
    extra_sources: Option<Vec<String>>,
    ember_file_hash: Option<String>,
    expected_aich: Option<String>,
    friend_ember_hash: Option<String>,
    web_sources: Option<Vec<String>>,
    feed: Option<FeedStart>,
    found_publicly: bool,
) -> Result<StartDownloadResponse, String> {
    let feed_folder = feed.as_ref().map(|feed| feed.folder.clone());
    let _download_admission = state.download_admission.lock().await;
    let file_name = crate::security::sanitize_filename(&file_name);

    if file_hash.len() != 32 || hex::decode(&file_hash).is_err() {
        return Err(coded("transfers_invalid_file_hash", "Invalid file hash"));
    }
    // Rows, the duplicate check and source-exchange matching all compare the
    // lowercase hex `hex::encode` writes.
    let file_hash = file_hash.to_ascii_lowercase();
    // Best-effort: a malformed value here shouldn't fail the whole download
    // (it only affects up-front identity-seeding, not correctness), so we
    // log and fall back to `None` instead of rejecting the request.
    let friend_ember_hash = friend_ember_hash.filter(|h| !h.is_empty()).and_then(|h| {
        let bytes = hex::decode(&h).ok()?;
        if bytes.len() != 16 {
            tracing::warn!("start_download: ignoring malformed friend_ember_hash");
            return None;
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes);
        Some(arr)
    });
    let expected_aich = crate::security::parse_expected_aich(expected_aich.as_deref())
        .map_err(|message| coded("transfers_invalid_expected_aich", message))?;
    let ember_file_hash = crate::security::parse_ember_file_hash(ember_file_hash.as_deref())
        .map_err(|message| coded("transfers_invalid_ember_file_hash", message))?;

    let peer_ip = normalize_primary_peer_ip(peer_ip)?;

    // Parse + cheap-validate extra sources at the IPC boundary. Anything
    // that doesn't parse as `ip:port` with a non-zero IPv4/IPv6 host and
    // a non-zero port is dropped silently — the search-result feed
    // sometimes carries "0.0.0.0:0" placeholders for LowID rows we can't
    // dial directly. Full security validation (IP filter, banned IPs,
    // dedup against primary, special-use addresses) runs in the network
    // task where the live state is available.
    const MAX_EXTRA_SOURCES_IPC: usize = 64;
    let parsed_extras: Vec<(String, u16)> = extra_sources
        .unwrap_or_default()
        .into_iter()
        .take(MAX_EXTRA_SOURCES_IPC)
        .filter_map(|addr| {
            let addr = addr.trim();
            if addr.is_empty() {
                return None;
            }
            let (ip_part, port_part) = addr.rsplit_once(':')?;
            let port: u16 = port_part.parse().ok()?;
            if port == 0 {
                return None;
            }
            // Strip IPv6 brackets if present so the network task's
            // `Ipv4Addr::parse` path matches. IPv6 sources aren't
            // supported on the eD2K download path; drop them now.
            let ip_str = ip_part
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            ip_str.parse::<std::net::Ipv4Addr>().ok()?;
            Some((ip_str, port))
        })
        .collect();
    let (peer_ip, peer_port) = first_peer_of(peer_ip, peer_port, &parsed_extras);

    // Zero-byte ed2k files are valid (hash must be empty-file MD4 on the network stack).

    // D16: reject oversized files up front instead of enqueueing them and
    // failing later at network-start with a confusing "exceeds maximum"
    // error. The ceiling is the one the download worker enforces: Max file
    // size, which settings keep within 1-593 GiB, so there is always a cap.
    {
        let config = state.config.read().await;
        let cap_bytes = config.settings.ed2k_download_limits().max_download_bytes;
        if file_size > cap_bytes {
            let gib = |bytes: u64| (bytes as f64) / (1024.0 * 1024.0 * 1024.0);
            return Err(coded("transfers_file_size_exceeds_max", format!(
                "File size {:.2} GiB exceeds your maximum of {:.0} GiB — raise Max file size in Settings › Transfers to download this file.",
                gib(file_size),
                gib(cap_bytes)
            )));
        }
    }

    // Attached once the download is known to stand (below): to the one already
    // in the list, so pasting a link with mirrors again gives it the mirrors,
    // or to this one once it is saved. An add that is refused leaves none.
    let web_sources = web_sources.unwrap_or_default();

    let transfer_id = uuid::Uuid::new_v4().to_string();

    let has_source = !crate::security::names_no_peer_address(&peer_ip) && peer_port > 0;

    let add_paused = {
        let config = state.config.read().await;
        config.settings.add_downloads_paused
    };
    let control = TransferControl::new();
    if add_paused {
        control.pause();
    }

    // Decided here, before the row is saved, rather than only once the
    // network task gets `StartDownload`: a quit in between would bring the
    // download back public, and a publish tick could advertise it meanwhile.
    // The network task still applies its fuller check (known.met included)
    // and can only add the restriction, never lift it.
    //
    // One that names no friend is checked too. A friend's friends-only file
    // cancelled and started again from Download History, or from its link, was
    // taken for a public one, and advertised. One found by a search is public,
    // and a feed's file is as public as its feed, and kept private by its own
    // rules.
    let hash = hex::decode(file_hash.trim()).ok().and_then(|b| <[u8; 16]>::try_from(b).ok());
    let from_restricting_friend = match (friend_ember_hash, hash) {
        (_, None) => false,
        // Theirs to say: another friend may keep the same file to theirs.
        (Some(friend), Some(hash)) => {
            crate::network::friend_marked_friends_only(friend, &hash)
                && !shared_with_everyone(&state, &hash).await
        }
        _ if feed.is_some() || found_publicly => false,
        _ => known_friends_only(&state, &file_hash).await,
    };
    // Said for good: a friend asked for it later, as one more source, does not
    // make it a private one.
    let is_public = found_publicly && feed.is_none() && friend_ember_hash.is_none();

    let transfer = Transfer {
        id: transfer_id.clone(),
        file_name: file_name.clone(),
        file_hash: file_hash.clone(),
        peer_id: if has_source {
            format!("{peer_ip}:{peer_port}")
        } else {
            String::new()
        },
        peer_name: String::new(),
        direction: TransferDirection::Download,
        status: if add_paused {
            TransferStatus::Paused
        } else if has_source {
            TransferStatus::Queued
        } else {
            TransferStatus::Searching
        },
        progress: 0.0,
        speed: 0,
        total_size: file_size,
        transferred: 0,
        completed_size: 0,
        started_at: chrono::Utc::now().timestamp(),
        failure_reason: None,
        failure_code: None,
        failure_kind: None,
        failure_stage: None,
        priority: "auto".to_string(),
        sources: if has_source { 1 } else { 0 },
        active_sources: 0,
        queued_sources: 0,
        queue_rank: None,
        last_seen_complete: None,
        last_received: None,
        health: crate::types::TransferHealth::Healthy,
        health_reason: None,
        health_code: None,
        stalled_since: None,
        category: String::new(),
        wait_time: 0,
        upload_time: 0,
        a4af_sources: 0,
        max_sources: 0,
        preview_priority: false,
        preview_ready: false,
        ember_sources: 0,
        client_software: String::new(),
        country_code: None,
        user_hash: None,
        ember_hash: None,
        expected_aich: expected_aich.clone(),
        ember_file_hash: ember_file_hash.clone(),
        completed_path: None,
        up_part_status: None,
        up_part_count: None,
        up_part_fill: None,
        up_peer_part_status: None,
        ember_verified: false,
        friends_only: from_restricting_friend,
        browsable: None,
        friend_hash: None,
    };

    // A Failed download of this file whose progress is kept is resumed rather
    // than started over beside it under a new id. Not one pinned to another
    // AICH root or Ember digest than this link names: the link's pin is the
    // one asked for, and that row's final check would still use its own.
    // Which failed rows may be resumed at all is the manager's to say.
    let failed_id = {
        let manager = state.transfer_manager.read().await;
        if manager.has_pending_for_hash(&file_hash) {
            None
        } else {
            manager.resumable_failed_id_for_hash(&file_hash).filter(|id| {
                manager.is_failed_resumable(id)
                    && manager.get_transfer(id).is_some_and(|row| {
                        expected_aich
                            .as_deref()
                            .is_none_or(|pin| row.expected_aich.as_deref() == Some(pin))
                            && ember_file_hash
                                .as_deref()
                                .is_none_or(|pin| row.ember_file_hash.as_deref() == Some(pin))
                    })
            })
        }
    };
    if let Some(failed_id) = failed_id {
        let roots = state.config.read().await.settings.download_roots();
        match check_failed_partial(roots, failed_id.clone()).await {
            Some(true) => {
                attach_link_web_sources(&state, &file_hash, web_sources.clone()).await;
                let link = ReviveLink {
                    peer_ip: peer_ip.clone(),
                    peer_port,
                    extra_sources: parsed_extras.clone(),
                    friend_ember_hash,
                    add_paused,
                    friends_only: from_restricting_friend,
                };
                let was_feed_download = crate::sharing::feed_downloads::is_feed_download(&failed_id);
                if let Some(folder) = &feed_folder {
                    mark_feed_download(&state, &failed_id, folder).await?;
                }
                hold_for_publisher(feed.as_ref(), &failed_id, &file_hash, file_size);
                let revived = revive_failed_download(&app, &state, &failed_id, Some(link)).await;
                if !matches!(revived, Ok(Some(_))) {
                    crate::network::feed_direct::forget(&failed_id);
                }
                if let Ok(Some(_)) = revived {
                    if is_public {
                        note_found_publicly(&state, &failed_id).await;
                    }
                    // A feed's download, asked for outside the feed: said to
                    // be there, as Transfers does not show it.
                    let in_feed = feed_folder.is_none() && was_feed_download;
                    return Ok(StartDownloadResponse {
                        transfer_id: failed_id,
                        already_queued: in_feed,
                        in_feed,
                        paused: add_paused && !in_feed,
                    });
                }
                // Not revived: the user's own download stays as it was.
                if feed_folder.is_some() && !was_feed_download {
                    unmark_feed_download(&state, &failed_id).await;
                }
                revived?;
            }
            Some(false) => state
                .transfer_manager
                .write()
                .await
                .note_failed_partial(&failed_id, false),
            None => {}
        }
    }

    if let Some(folder) = &feed_folder {
        mark_feed_download(&state, &transfer_id, folder).await?;
    }
    let queued: Result<(bool, Option<String>), String> = {
        let mut manager = state.transfer_manager.write().await;
        if let Some(existing_id) = manager.pending_transfer_id_for_hash(&file_hash) {
            let pinned = |pin: Option<&str>, of: fn(&Transfer) -> Option<&str>| {
                pin.is_none_or(|expected| manager.get_transfer(&existing_id).and_then(of) == Some(expected))
            };
            if !pinned(expected_aich.as_deref(), |transfer| transfer.expected_aich.as_deref()) {
                Err(coded(
                    "transfers_existing_download_aich_mismatch",
                    "This file is already queued without the same trusted AICH pin; cancel it and add the AICH link again",
                ))
            } else if !pinned(ember_file_hash.as_deref(), |transfer| transfer.ember_file_hash.as_deref()) {
                Err(coded(
                    "transfers_existing_download_ember_mismatch",
                    "This file is already queued without the same Ember digest; cancel it and add the eh= link again",
                ))
            } else {
                Ok((false, Some(existing_id)))
            }
        } else {
            ensure_pending_download_budget(&manager, &[file_size]).map(|()| {
                let active_now = manager.enqueue(transfer.clone());
                manager.register_control(&transfer_id, control.clone());
                (active_now, None)
            })
        }
    };
    // Not this download after all: no mark is left behind.
    if feed_folder.is_some() && !matches!(queued, Ok((_, None))) {
        unmark_feed_download(&state, &transfer_id).await;
    }
    let (active_now, existing_id) = queued?;
    if let Some(existing_id) = existing_id {
        attach_link_web_sources(&state, &file_hash, web_sources).await;
        // Found by a search now, unless it is one kept to friends already.
        let private = state.transfer_manager.read().await.get_transfer(&existing_id).is_some_and(|t| t.friends_only);
        if is_public && !private {
            note_found_publicly(&state, &existing_id).await;
        }
        // Accepting a friend's offer of it, or picking it in their files, makes
        // them a source of the one there is.
        if let Some(friend) = friend_ember_hash.filter(|_| feed.is_none()) {
            let addr = peer_ip.parse().ok().filter(|_| has_source).map(|ip| (ip, peer_port));
            let _ = state.network_tx.try_send(NetworkCommand::FriendHasDownload {
                transfer_id: existing_id.clone(),
                file_hash: file_hash.clone(),
                friend,
                addr,
            });
        }
        let in_feed = crate::sharing::feed_downloads::is_feed_download(&existing_id);
        // The people a link names are sources of the one there is. Not of one
        // kept among friends, or a feed's: strangers are not to hear of those.
        let public = !in_feed
            && feed.is_none()
            && state
                .transfer_manager
                .read()
                .await
                .get_transfer(&existing_id)
                .is_some_and(|transfer| !transfer.friends_only);
        let mut addrs = parsed_extras;
        let first = (peer_ip, peer_port);
        if has_source && !addrs.contains(&first) {
            addrs.insert(0, first);
        }
        if public && friend_ember_hash.is_none() && !addrs.is_empty() {
            let _ = state.network_tx.try_send(NetworkCommand::MoreDownloadSources {
                transfer_id: existing_id.clone(),
                file_hash: file_hash.clone(),
                addrs,
            });
        }
        return Ok(StartDownloadResponse {
            transfer_id: existing_id,
            already_queued: true,
            in_feed,
            paused: false,
        });
    }

    let persisted_transfer = {
        let manager = state.transfer_manager.read().await;
        manager
            .get_transfer(&transfer_id)
            .cloned()
            .unwrap_or_else(|| transfer.clone())
    };
    if let Err(error) = persist_transfer(&state, &persisted_transfer).await {
        rollback_unpersisted_transfer(&state, &transfer_id).await;
        return Err(coded_ctx(
            "transfers_start_download_failed",
            "Failed to save download before starting it",
            error,
        ));
    }
    // Before the network task is told, so the download's first run has them.
    attach_link_web_sources(&state, &file_hash, web_sources).await;
    if is_public {
        note_found_publicly(&state, &transfer_id).await;
    }

    if feed.is_none() {
        let _ = app.emit("transfer-started", &persisted_transfer);
    }

    // Always hand the download to the network task: active starts run
    // MultiSource workers; queued / add-paused use discovery_only so
    // KAD + TCP + UDP source asking still runs (matching restore).
    let discovery_only = !active_now || add_paused;
    hold_for_publisher(feed.as_ref(), &transfer_id, &file_hash, file_size);

    if let Err(e) = bounded_send(
        &state.network_tx,
        NetworkCommand::StartDownload {
            file_hash,
            file_name,
            file_size,
            peer_ip,
            peer_port,
            extra_sources: parsed_extras,
            ember_file_hash: ember_file_hash.clone().unwrap_or_default(),
            expected_aich,
            transfer_id: transfer_id.clone(),
            control,
            discovery_only,
            friend_ember_hash,
        },
    )
    .await
    {
        crate::network::feed_direct::forget(&transfer_id);
        // The network channel is gone, so this transfer will never start.
        // It was already enqueued as active and occupies a download slot;
        // roll it back to Failed so it doesn't pin that slot forever and
        // block promotion of queued downloads.
        {
            let mut manager = state.transfer_manager.write().await;
            let _ = manager.fail(
                &transfer_id,
                TransferFailureCode::NetworkChannelUnavailable,
                Some("permanent".to_string()),
                None,
            );
        }
        if let Some(failed) = {
            let manager = state.transfer_manager.read().await;
            manager.get_transfer(&transfer_id).cloned()
        } {
            if let Err(persist_error) = persist_transfer(&state, &failed).await {
                tracing::error!(
                    "Failed to persist network-start failure for transfer {}: {persist_error}",
                    transfer_id_short(&transfer_id)
                );
            }
            let _ = app.emit("transfer-failed", &failed);
        }
        return Err(coded_ctx(
            "transfers_start_download_failed",
            "Failed to start download",
            e,
        ));
    }

    Ok(StartDownloadResponse {
        transfer_id,
        already_queued: false,
        in_feed: false,
        paused: add_paused,
    })
}

/// Consume the startup overflow count once so the app shell can present a
/// user-visible migration notice without repeating it on every route change.
#[ember_macros::command]
pub async fn take_pending_download_overflow_notice(
    state: crate::host::State<'_, AppState>,
) -> Result<usize, String> {
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.acknowledge_pending_download_overflow())
        .await
        .map_err(|error| {
            coded_ctx(
                "transfers_overflow_notice_task_failed",
                "Failed to read queue migration notice",
                error,
            )
        })?
        .map_err(|error| {
            coded_ctx(
                "transfers_overflow_notice_failed",
                "Failed to read queue migration notice",
                error,
            )
        })
}

/// Upper bound on how many transfer IDs a single batch command will act on.
/// The UI can only ever select what's on screen, so this is generous; it
/// exists purely to stop a buggy or hostile caller from handing us an
/// unbounded list that would tie up the transfer manager lock in a long loop.
const MAX_BATCH_TRANSFER_IDS: usize = 500;
const MAX_BATCH_TRANSFER_ID_BYTES: usize = 256 * 1024;

fn check_batch_size(transfer_ids: &[String]) -> Result<(), String> {
    if transfer_ids.len() > MAX_BATCH_TRANSFER_IDS {
        return Err(coded_ctx(
            "transfers_batch_too_large",
            "Too many transfers in a single request",
            transfer_ids.len(),
        ));
    }
    let mut total = 0usize;
    for id in transfer_ids {
        if id.len() > 128 {
            return Err(coded_ctx(
                "transfers_invalid_transfer_id",
                "Transfer id is too long",
                id.len(),
            ));
        }
        total = total.saturating_add(id.len());
        if total > MAX_BATCH_TRANSFER_ID_BYTES {
            return Err(coded_ctx(
                "transfers_batch_bytes_too_large",
                "Transfer id batch is too large",
                total,
            ));
        }
    }
    Ok(())
}

/// How long a held pause keeps its slots before queued downloads may have
/// them: well past the Undo toast, which can be held open by hovering it.
const HELD_PAUSE_RELEASE: std::time::Duration = std::time::Duration::from_secs(120);

/// `hold` pauses without giving the freed download slots to queued rows: the
/// pause before a cancel the user can still undo, so Undo finds its slot free
/// and the download running again rather than queued behind one started in
/// its place. The cancel promotes once it goes through.
#[ember_macros::command]
pub async fn pause_transfers_batch(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    transfer_ids: Vec<String>,
    hold: Option<bool>,
) -> Result<(), String> {
    check_batch_size(&transfer_ids)?;
    let transfer_ids = without_completing(&state, transfer_ids).await;
    let (paused, promoted, transfer_ids) = {
        let mut manager = state.transfer_manager.write().await;
        // One whose verified file has begun moving into place is left to
        // complete: see `TransferControl::begin_finishing`.
        let transfer_ids: Vec<String> = transfer_ids
            .into_iter()
            .filter(|transfer_id| {
                manager.get_control(transfer_id).is_none_or(|control| {
                    control.stop_unless_finishing(|control| {
                        control.pause();
                        // Cancel too, exactly as the single-transfer pause
                        // does: pause alone leaves detached per-source tasks
                        // running on this control, and leaves a verification
                        // pass reading the whole file to the end. Safe because
                        // a resume routes through `start_promoted_downloads`,
                        // which cancels whatever is registered and installs a
                        // fresh control.
                        control.cancel();
                    })
                })
            })
            .collect();
        if hold.unwrap_or(false) {
            // Should neither the cancel nor the Undo ever come (the page
            // reloaded under its toast), the slots are not left empty for
            // good. After an Undo they are taken again, and this finds none.
            let app = app.clone();
            crate::host::async_runtime::spawn(async move {
                tokio::time::sleep(HELD_PAUSE_RELEASE).await;
                let Some(state) = app.try_state::<AppState>() else {
                    return;
                };
                let promoted = state.transfer_manager.write().await.promote_available();
                start_promoted_downloads(&state, &promoted).await;
            });
            (manager.pause_many(&transfer_ids), Vec::new(), transfer_ids)
        } else {
            let (paused, promoted) = manager.pause_and_promote_many(&transfer_ids);
            (paused, promoted, transfer_ids)
        }
    };
    let statuses: Vec<(String, TransferStatus)> = paused
        .iter()
        .map(|id| (id.clone(), TransferStatus::Paused))
        .collect();
    emit_transfer_statuses(&app, &statuses);
    persist_transfer_statuses(
        &state,
        paused
            .into_iter()
            .map(|id| (id, transfer_status_key(&TransferStatus::Paused).to_string()))
            .collect(),
    )
    .await;
    let mut send_error = None;
    for transfer_id in &transfer_ids {
        // `bounded_send`, like the single-row sibling. A raw `send().await` on
        // a full channel with a wedged consumer never returns, so selecting
        // many rows and clicking Pause left the UI spinning with no error
        // where one row would have surfaced `network_timeout` after ten
        // seconds.
        //
        // Stop at the first failure rather than discarding it and carrying on.
        // Every send costs the full `CMD_SEND_TIMEOUT` against a wedged task,
        // so a full batch of `MAX_BATCH_TRANSFER_IDS` spent well over an hour
        // timing out one row at a time and then reported success.
        if let Err(e) = bounded_send(
            &state.network_tx,
            NetworkCommand::PauseDownload {
                transfer_id: transfer_id.clone(),
            },
        )
        .await
        {
            send_error = Some(e);
            break;
        }
    }
    start_promoted_downloads(&state, &promoted).await;
    match send_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Keep on record that a download was found by a search, so that it stays
/// public whatever friends who have the file keep to theirs.
async fn note_found_publicly(state: &AppState, transfer_id: &str) {
    crate::network::note_found_publicly([transfer_id.to_string()]);
    let (db, id) = (state.db.clone(), transfer_id.to_string());
    db_blocking(move || {
        if let Err(e) = db.note_download_found_publicly(&id) {
            tracing::warn!("Could not save that download {id} was found by a search: {e}");
        }
    })
    .await;
}

/// Of `ids`, the stopped downloads that may be finished already, with why
/// Resume must not start them: Ember found neither part files nor the finished
/// file at startup, while a folder for finished files could not be reached.
/// Started over, one would download the whole file again. Those whose finished
/// file is in none of the folders, all of them there now, are left out, and
/// free to start over.
async fn may_be_finished(state: &AppState, ids: &[String]) -> Vec<(String, String)> {
    let code = crate::network::ed2k::transfer::TransferFailureCode::FinishedFolderOffline.as_code();
    let rows: Vec<(String, String, u64)> = {
        let manager = state.transfer_manager.read().await;
        ids.iter()
            .filter_map(|id| manager.get_transfer(id))
            .filter(|t| {
                matches!(t.status, TransferStatus::Stopped | TransferStatus::Paused)
                    && t.failure_code.as_deref() == Some(code)
            })
            .map(|t| (t.id.clone(), t.file_name.clone(), t.total_size))
            .collect()
    };
    if rows.is_empty() {
        return Vec::new();
    }
    let folders = state.config.read().await.settings.download_folders();
    let all: Vec<String> = rows.iter().map(|(id, ..)| id.clone()).collect();
    // A share that does not answer is away too, and must not hold up a Resume
    // of every other download.
    let look = tokio::task::spawn_blocking(move || look_for_finished(&folders, rows));
    let looked = tokio::time::timeout(FAILED_PARTIAL_CHECK_BUDGET, look).await.ok().and_then(Result::ok);
    let held = looked.unwrap_or_else(|| all.iter().map(|id| (id.clone(), finished_folder_away())).collect());
    let mut manager = state.transfer_manager.write().await;
    for id in all.iter().filter(|id| !held.iter().any(|(held, _)| held == *id)) {
        manager.set_failure_context(id, None, None, None);
    }
    held
}

fn finished_folder_away() -> String {
    coded(
        "transfers_finished_folder_away",
        "This download may already be finished in the folder for finished files, which cannot be reached. Connect its drive, then restart Ember. If the drive is gone, cancel the download and add it again.",
    )
}

/// The blocking half of [`may_be_finished`], for rows of id, file name and size.
fn look_for_finished(
    folders: &crate::storage::part_folders::DownloadFolders,
    rows: Vec<(String, String, u64)>,
) -> Vec<(String, String)> {
    // Any folder ever chosen for finished files may have it, so one of those
    // that is gone for good holds this up for good too: the text says how to
    // give the download up. The `Downloads` of an earlier download folder is
    // looked in as well, though not waited for.
    let places = folders.finished_places();
    let away = folders
        .current_finished_places()
        .iter()
        .any(|place| place.is_direct() && !crate::storage::part_folders::folder_reachable(&place.dir));
    rows.into_iter()
        .filter_map(|(id, name, size)| {
            if away {
                return Some((id, finished_folder_away()));
            }
            let name = crate::security::sanitize_filename(&name);
            let subdir = crate::storage::category_folders::completion_subdir(&id);
            let found = places.iter().any(|place| {
                let filed = subdir.iter().fold(place.dir.clone(), |dir, part| dir.join(part));
                [filed, place.dir.clone()]
                    .iter()
                    .flat_map(|dir| crate::network::ed2k::transfer::published_names(dir, &name))
                    .any(|path| std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() == size))
            });
            found.then(|| {
                let why = coded(
                    "transfers_finished_needs_restart",
                    "A file of this name and size is in the folder for finished files. Restart Ember, and it checks whether this download is finished.",
                );
                (id, why)
            })
        })
        .collect()
}

/// Of `ids`, those held for a folder that cannot be reached
/// (`part_folders::start_over_if_held`), now set to start over in the
/// folder new downloads start in, which is recorded as theirs: resuming one is how
/// the user lets go of progress on a drive that is not coming back.
async fn start_held_over(state: &AppState, ids: &[String]) -> Vec<String> {
    let folders = state.config.read().await.settings.download_folders();
    // Only a row still waiting for its drive is let go of. One paused or
    // stopped since it was held is being resumed, not abandoned: Pause All
    // then Resume All must not throw away progress on a drive that is only
    // unplugged, so it goes back to waiting and is held again if need be.
    let waiting: Vec<String> = {
        let manager = state.transfer_manager.read().await;
        ids.iter()
            .filter(|id| {
                !manager.queue.iter().any(|t| {
                    &t.id == *id && matches!(t.status, TransferStatus::Stopped | TransferStatus::Paused)
                }) && !manager.active.get(id.as_str()).is_some_and(|t| {
                    matches!(t.status, TransferStatus::Paused | TransferStatus::Stopped)
                })
            })
            .cloned()
            .collect()
    };
    let restarted: Vec<String> = waiting
        .iter()
        .filter(|id| {
            crate::storage::part_folders::start_over_if_held(id, folders.part_root())
        })
        .cloned()
        .collect();
    if !restarted.is_empty() {
        tracing::info!(
            "Starting {} held download(s) over in the current download folder",
            restarted.len()
        );
        {
            // Otherwise the row keeps saying the drive is not connected, and
            // keeps offering a Resume that no longer does anything, until a
            // source connects.
            let mut manager = state.transfer_manager.write().await;
            for id in &restarted {
                manager.set_failure_context(id, None, None, None);
            }
        }
        let starts_in = folders.part_root().to_string_lossy().into_owned();
        let records: Vec<(String, String)> =
            restarted.iter().map(|id| (id.clone(), starts_in.clone())).collect();
        let db = state.db.clone();
        db_blocking(move || {
            if let Err(e) = db.record_part_folders(&records) {
                tracing::warn!("Could not record where restarted downloads are: {e}");
            }
        })
        .await;
    }
    restarted
}

#[ember_macros::command]
pub async fn resume_transfers_batch(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    transfer_ids: Vec<String>,
) -> Result<(), String> {
    check_batch_size(&transfer_ids)?;
    let failed_ids: Vec<String> = {
        let manager = state.transfer_manager.read().await;
        transfer_ids
            .iter()
            .filter(|id| {
                manager.get_transfer(id).is_some_and(|t| {
                    t.status == TransferStatus::Failed
                        && t.direction == TransferDirection::Download
                })
            })
            .cloned()
            .collect()
    };
    // Each is checked for its `.part` and revived on its own; the first that
    // could not be is reported once the rest of the batch has gone through.
    let mut failed_resume_error = None;
    for id in &failed_ids {
        if let Err(e) = resume_failed_download(&app, &state, id).await {
            failed_resume_error.get_or_insert(e);
        }
    }
    let finished = may_be_finished(&state, &transfer_ids).await;
    let transfer_ids: Vec<String> = transfer_ids
        .into_iter()
        .filter(|id| !failed_ids.contains(id) && !finished.iter().any(|(held, _)| held == id))
        .collect();
    if let Some((_, why)) = finished.into_iter().next() {
        failed_resume_error.get_or_insert(why);
    }
    let held_over = start_held_over(&state, &transfer_ids).await;
    let (outcome, rediscover) = {
        let mut manager = state.transfer_manager.write().await;
        let rediscover = rows_needing_discovery(&manager, &transfer_ids);
        (manager.resume_many(&transfer_ids, true), rediscover)
    };
    emit_transfer_statuses(&app, &outcome.statuses);
    persist_transfer_statuses(
        &state,
        outcome
            .statuses
            .iter()
            .map(|(id, status)| (id.clone(), transfer_status_key(status).to_string()))
            .collect(),
    )
    .await;
    let mut to_start: Vec<Transfer> = outcome.promoted;
    {
        let manager = state.transfer_manager.read().await;
        // `restart_ids` holds `active` rows resumed from `Insufficient` as
        // well as `Paused`, as in `resume_transfer` and `resume_all_transfers`.
        // `resume` clears that state in place and returns no promotions (the
        // row never left `active`), so without it `start_promoted_downloads`
        // is never called and no `PendingDownload` is re-inserted —
        // `mark_download_insufficient` dropped it. The row then reads
        // `Searching`, which `active_download_count` *does* count, so the cap
        // is oversubscribed and the transfer never dials again: the retry
        // timer only walks `pending_downloads`.
        for id in outcome.restart_ids {
            if let Some(t) = manager.get_transfer(&id) {
                to_start.push(t.clone());
            }
        }
        for id in held_over {
            if to_start.iter().all(|t| t.id != id) {
                if let Some(t) = manager.get_transfer(&id) {
                    to_start.push(t.clone());
                }
            }
        }
    }
    start_promoted_downloads(&state, &to_start).await;
    start_queued_discovery(&state, &rediscover).await;
    match failed_resume_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[ember_macros::command]
pub async fn stop_transfers_batch(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    transfer_ids: Vec<String>,
) -> Result<(), String> {
    check_batch_size(&transfer_ids)?;
    let transfer_ids = without_completing(&state, transfer_ids).await;
    let mut promoted_by_id: HashMap<String, Transfer> = HashMap::new();
    let mut stopped_statuses = Vec::new();
    let mut send_error = None;
    for transfer_id in transfer_ids {
        let (stopped, promoted) = {
            let mut manager = state.transfer_manager.write().await;
            // Left to complete once its verified file is moving into place.
            if manager
                .get_control(&transfer_id)
                .is_some_and(|control| !control.stop_unless_finishing(|control| control.cancel()))
            {
                continue;
            }
            (manager.is_pending(&transfer_id), manager.stop(&transfer_id))
        };
        for p in promoted {
            promoted_by_id.entry(p.id.clone()).or_insert(p);
        }
        // See `stop_transfer`.
        if stopped {
            persist_transfer_status(&state, &transfer_id, &TransferStatus::Stopped).await;
            stopped_statuses.push((transfer_id.clone(), TransferStatus::Stopped));
        }
        // Bounded, and the first failure ends the batch — see the note in
        // `pause_transfers_batch` for why carrying on is worse than stopping.
        if let Err(e) = bounded_send(
            &state.network_tx,
            NetworkCommand::CancelDownload {
                transfer_id: transfer_id.clone(),
                cleanup_ack: None,
            },
        )
        .await
        {
            send_error = Some(e);
            break;
        }
    }
    emit_transfer_statuses(&app, &stopped_statuses);
    let promoted: Vec<Transfer> = promoted_by_id.into_values().collect();
    start_promoted_downloads(&state, &promoted).await;
    match send_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Whether `transfer_id`'s finished file is being moved into place. That move
/// runs on a task of its own that no pause, stop or cancel reaches: aborting
/// the worker only stops waiting on it. A resume would then verify and move
/// the file a second time beside it, and a cancel would delete the `.part`
/// the move is still copying from while the copy is published regardless. So
/// a row in that state is left to finish, which it does by itself.
async fn is_completing(state: &AppState, transfer_id: &str) -> bool {
    state
        .transfer_manager
        .read()
        .await
        .get_transfer(transfer_id)
        .is_some_and(|t| t.status == TransferStatus::Completing)
}

/// `transfer_ids` without those [`is_completing`].
async fn without_completing(state: &AppState, transfer_ids: Vec<String>) -> Vec<String> {
    let manager = state.transfer_manager.read().await;
    transfer_ids
        .into_iter()
        .filter(|id| {
            !manager
                .get_transfer(id)
                .is_some_and(|t| t.status == TransferStatus::Completing)
        })
        .collect()
}

/// Cancel's network teardown for `transfer_id`, sent once the network queue
/// has room, for a batch that could not send it within the bound. The row is
/// already gone from the manager; without this its worker, searches and
/// published source entry outlived it for the session.
fn send_cancel_teardown_later(
    network_tx: &tokio::sync::mpsc::Sender<NetworkCommand>,
    transfer_id: &str,
) {
    let network_tx = network_tx.clone();
    let transfer_id = transfer_id.to_string();
    tokio::spawn(async move {
        // The deleting form: Some ack, whether or not anyone waits on it.
        let (ack_tx, _) = tokio::sync::oneshot::channel();
        if network_tx
            .send(NetworkCommand::CancelDownload {
                transfer_id: transfer_id.clone(),
                cleanup_ack: Some(ack_tx),
            })
            .await
            .is_err()
        {
            tracing::warn!("Cancel of {transfer_id} never reached the network task");
        }
    });
}

#[ember_macros::command]
pub async fn cancel_transfers_batch(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    transfer_ids: Vec<String>,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    check_batch_size(&transfer_ids)?;
    let transfer_ids = without_completing(&state, transfer_ids).await;
    let mut promoted_by_id: HashMap<String, Transfer> = HashMap::new();
    let mut pending_acks = Vec::with_capacity(transfer_ids.len());
    let mut cancelled_ids = Vec::with_capacity(transfer_ids.len());
    let mut history_rows: Vec<(String, String, u64, &str)> =
        Vec::with_capacity(transfer_ids.len());
    let mut teardown_failures = 0usize;
    let mut network_unresponsive = false;
    for transfer_id in transfer_ids {
        let (promoted, cancelled_info) = {
            let mut manager = state.transfer_manager.write().await;
            let info = manager
                .get_transfer(&transfer_id)
                .map(|t| (t.file_hash.clone(), t.file_name.clone(), t.total_size));
            // Discard, not cancel: this path deletes the `.part`, so the
            // writer should drop its handle without fsyncing it first. Not
            // once the verified file is moving into place: the move would
            // land a file with no row, from a `.part` deleted under it.
            if manager
                .get_control(&transfer_id)
                .is_some_and(|control| !control.stop_unless_finishing(|control| control.discard()))
            {
                continue;
            }
            (manager.cancel(&transfer_id), info)
        };
        if let Some((file_hash, file_name, file_size)) = cancelled_info {
            // Collected rather than written here: one transaction for the whole
            // batch below, instead of one fsync per cancelled transfer.
            history_rows.push((file_hash, file_name, file_size, "cancelled"));
        }
        for p in promoted {
            promoted_by_id.entry(p.id.clone()).or_insert(p);
        }
        cancelled_ids.push(transfer_id.clone());

        if network_unresponsive {
            send_cancel_teardown_later(&state.network_tx, &transfer_id);
            teardown_failures += 1;
            continue;
        }
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        match bounded_send(
            &state.network_tx,
            NetworkCommand::CancelDownload {
                transfer_id: transfer_id.clone(),
                cleanup_ack: Some(ack_tx),
            },
        )
        .await
        {
            Ok(()) => pending_acks.push((transfer_id.clone(), ack_rx)),
            Err(e) => {
                tracing::warn!(
                    "cancel_transfers_batch: network task unavailable for {transfer_id}; proceeding with best-effort cleanup ({e})"
                );
                // One wait out per batch: the rest go straight to the
                // background instead of each waiting out the bound again.
                network_unresponsive = true;
                send_cancel_teardown_later(&state.network_tx, &transfer_id);
                teardown_failures += 1;
            }
        }
    }

    // Wait for teardown acks concurrently under one wall-clock deadline, then
    // always remove DB rows. Retaining rows on ack timeout caused cancelled
    // downloads to resurrect on the next launch.
    let results = futures::future::join_all(pending_acks.into_iter().map(
        |(transfer_id, ack_rx)| async move {
            (
                transfer_id,
                tokio::time::timeout(CMD_REPLY_TIMEOUT, ack_rx).await,
            )
        },
    ))
    .await;
    for (transfer_id, result) in results {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                teardown_failures += 1;
                tracing::warn!(
                    "cancel_transfers_batch: cleanup ack channel closed for {transfer_id}; proceeding with best-effort cleanup"
                );
            }
            Err(_) => {
                teardown_failures += 1;
                tracing::warn!(
                    "cancel_transfers_batch: cleanup ack timed out for {transfer_id}; proceeding with best-effort cleanup"
                );
            }
        }
    }

    let dl_roots = state.config.read().await.settings.download_roots();
    // Both writes go out as one transaction each, before the file cleanup: the
    // rows are what stop a cancelled download resurrecting on the next launch,
    // and per-row writes interleaved with per-row disk deletes held the shared
    // connection mutex across the whole loop.
    {
        let db = state.db.clone();
        let rows = history_rows;
        let ids = cancelled_ids.clone();
        db_blocking(move || {
            if let Err(e) = db.record_download_history_batch(&rows) {
                tracing::warn!("Failed to record cancelled download history: {e}");
            }
            if let Err(e) = db.remove_transfers(&ids) {
                tracing::warn!("Failed to remove cancelled transfers from database: {e}");
            }
        })
        .await;
    }
    cleanup_partial_files_many(&state.db, &dl_roots, &cancelled_ids).await;
    {
        let db = state.db.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            cleanup_partial_files_many(&db, &dl_roots, &cancelled_ids).await;
        });
    }
    let promoted: Vec<Transfer> = promoted_by_id.into_values().collect();
    start_promoted_downloads(&state, &promoted).await;
    if teardown_failures > 0 {
        tracing::warn!(
            "cancel_transfers_batch: {teardown_failures} teardown ack failure(s); DB rows still removed to prevent resurrect-on-restart"
        );
    }
    Ok(())
}

#[ember_macros::command]
pub async fn pause_transfer(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
) -> Result<(), String> {
    if is_completing(&state, &transfer_id).await {
        return Ok(());
    }
    let (status, promoted) = {
        let mut manager = state.transfer_manager.write().await;
        // Left to complete once its verified file is moving into place.
        if manager.get_control(&transfer_id).is_some_and(|control| {
            !control.stop_unless_finishing(|control| {
                control.pause();
                // Also cancel so detached per-source tasks exit (pause alone
                // used to leave orphans until hard abort). Resume replaces the
                // control.
                control.cancel();
            })
        }) {
            return Ok(());
        }
        let promoted = manager.pause_and_promote(&transfer_id);
        let status = manager.get_transfer(&transfer_id).map(|t| t.status.clone());
        (status, promoted)
    };
    if let Some(status) = &status {
        persist_transfer_status(&state, &transfer_id, status).await;
        // eMule updates the row synchronously on pause (CPartFile::PauseFile ->
        // NotifyStatusChange). Emit the new status now so the UI flips to
        // Paused immediately instead of waiting up to one ~3 s poll cycle. The
        // frontend zeroes the row's speed on a paused/stopped status event.
        emit_transfer_status(&app, &transfer_id, status);
    }
    // The control above is already paused *and* cancelled, so the worker and
    // its detached per-source tasks stop cooperatively; this command is the
    // hard-abort backstop. Dropping its error silently hid the one condition
    // worth seeing here — a network task that cannot accept commands at all.
    if let Err(e) = bounded_send(
        &state.network_tx,
        NetworkCommand::PauseDownload {
            transfer_id: transfer_id.clone(),
        },
    )
    .await
    {
        tracing::warn!(
            "pause_transfer: could not reach the network task for {transfer_id}; the transfer is paused locally but its worker was not hard-aborted ({e})"
        );
    }
    start_promoted_downloads(&state, &promoted).await;
    Ok(())
}

/// eMule "Stop": removes from active download without deleting files.
/// Different from Pause - a stopped file won't automatically resume.
#[ember_macros::command]
pub async fn stop_transfer(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
) -> Result<(), String> {
    if is_completing(&state, &transfer_id).await {
        return Ok(());
    }
    let (stopped, promoted) = {
        let mut manager = state.transfer_manager.write().await;
        // Left to complete once its verified file is moving into place.
        if manager
            .get_control(&transfer_id)
            .is_some_and(|control| !control.stop_unless_finishing(|control| control.cancel()))
        {
            return Ok(());
        }
        (manager.is_pending(&transfer_id), manager.stop(&transfer_id))
    };
    // Only a row Stop acted on. One that completed (or failed) first is left
    // as it is: writing "stopped" over "completed" brought a finished download
    // back at the next launch, to fetch the whole file again as "name (1)".
    // Decided under the manager lock `complete()` also takes, so the two
    // cannot both believe they ended the row.
    if stopped {
        persist_transfer_status(&state, &transfer_id, &TransferStatus::Stopped).await;
        // Reflect the Stop in the UI immediately (eMule CPartFile::StopFile
        // updates synchronously); otherwise the row lingers as Active until
        // the next poll.
        emit_transfer_status(&app, &transfer_id, &TransferStatus::Stopped);
    }
    // As in `pause_transfer`: the control is already cancelled, so this is the
    // hard-abort backstop and its failure is worth a line rather than nothing.
    if let Err(e) = bounded_send(
        &state.network_tx,
        NetworkCommand::CancelDownload {
            transfer_id: transfer_id.clone(),
            cleanup_ack: None,
        },
    )
    .await
    {
        tracing::warn!(
            "stop_transfer: could not reach the network task for {transfer_id}; the transfer is stopped locally but its worker was not hard-aborted ({e})"
        );
    }
    start_promoted_downloads(&state, &promoted).await;
    Ok(())
}

/// Where a finished download is, for the recorded-file check: a feed's in its
/// feed folder in `Feeds`, any other in `Downloads` or a category folder in
/// it.
struct FinishedPlace {
    /// The folder of a download folder it is in, as
    /// `verify_recorded_file_nested` takes it.
    folder: &'static str,
    /// How many folders below `folder` it may be.
    depth: usize,
    /// Where it is when completion did not record its path: in the current
    /// download folder, under its own name. Never in a folder chosen for
    /// finished files, where that name may be a file of the user's own.
    default_path: PathBuf,
}

impl FinishedPlace {
    fn of(transfer: &Transfer, current: &std::path::Path) -> Self {
        let name = crate::security::sanitize_filename(&transfer.file_name);
        match crate::sharing::feed_downloads::folder_of(&transfer.id) {
            Some(folder) => Self {
                folder: crate::sharing::feed_downloads::FEEDS_DIR,
                depth: 1,
                default_path: crate::sharing::feed_downloads::folder_dir(current, &folder).join(name),
            },
            None => Self {
                folder: "Downloads",
                depth: crate::storage::category_folders::MAX_DEPTH,
                default_path: current.join("Downloads").join(name),
            },
        }
    }
}

/// A finished download's file, found and checked as [`open_file`] does:
/// where completion recorded it, or under its name where it would have
/// finished. Blocking.
pub(crate) fn verified_finished_file(
    transfer: &Transfer,
    folders: &crate::storage::part_folders::DownloadFolders,
) -> std::io::Result<PathBuf> {
    let place = FinishedPlace::of(transfer, &folders.current);
    let path = match transfer.completed_path.as_deref() {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => place.default_path,
    };
    crate::security::filesystem::verify_recorded_file_nested(&path, &folders.file_roots(), place.folder, place.depth)
}

/// Completed file in `Downloads/`, or in-progress `.part` in `Temp/`.
/// Always prefers the final file in Downloads/ over the .part in Temp/ so
/// that a stale in-memory status never misdirects the user.
fn resolve_transfer_reveal_path(
    transfer: &Transfer,
    folders: &crate::storage::part_folders::DownloadFolders,
) -> Result<PathBuf, String> {
    if transfer.direction != TransferDirection::Download {
        return Err(coded("transfers_not_a_download", "Not a download"));
    }
    let place = FinishedPlace::of(transfer, &folders.current);
    let (finished_in, depth) = (place.folder, place.depth);
    // Prefer the exact destination recorded at completion (handles the
    // dedup-suffix case); otherwise reconstruct from the file name.
    let final_path = match transfer.completed_path.as_deref() {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => place.default_path,
    };
    let part_path = folders.part_path_for(&transfer.id);

    let verified = if final_path.is_file() {
        crate::security::filesystem::verify_recorded_file_nested(
            &final_path,
            &folders.file_roots(),
            finished_in,
            depth,
        )
    } else if part_path.is_file() {
        crate::security::filesystem::verify_existing_path(&part_path, &folders.roots())
    } else {
        return Err(coded("transfers_file_not_found", "File not found on disk"));
    };

    verified.map_err(|e| {
        coded_ctx(
            "transfers_invalid_path",
            "Invalid or changed download path",
            e,
        )
    })
}

#[ember_macros::command(desktop)]
pub async fn open_transfer_file_location(
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
) -> Result<(), String> {
    let (transfer, dl_folders) = {
        let (mgr, cfg) = tokio::join!(state.transfer_manager.read(), state.config.read(),);
        (
            mgr.get_transfer(&transfer_id).cloned(),
            cfg.settings.download_folders(),
        )
    };
    let transfer =
        transfer.ok_or_else(|| coded("transfers_transfer_not_found", "Transfer not found"))?;
    // `resolve_transfer_reveal_path` performs several `canonicalize()`/`is_file()`
    // syscalls; run path resolution AND the reveal together on the blocking pool
    // so a slow path (network/cloud/AV-locked) can't stall the async runtime and
    // freeze unrelated IPC commands.
    tokio::task::spawn_blocking(move || {
        let path = resolve_transfer_reveal_path(&transfer, &dl_folders)?;
        crate::security::filesystem::reveal_in_file_manager(&path)
            .map_err(|e| coded_ctx("transfers_open_explorer_failed", "Failed to reveal file", e))
    })
    .await
    .map_err(|e| coded_ctx("transfers_reveal_task_failed", "Reveal task failed", e))??;
    Ok(())
}

/// Open the Downloads directory itself in the user's file manager.
///
/// Distinct from [`open_transfer_file_location`], which reveals one file: this
/// is the pane-level action, so it has no transfer to resolve from and has to
/// work when the list is empty — which is exactly when someone reaches for it.
///
/// The directory is created if it is missing. A profile that has never finished
/// a download has no `Downloads/` yet, because it is created when the first file
/// lands there, and refusing to open a folder we are about to create ourselves
/// would be a confusing answer to a reasonable request. One the user chose for
/// finished files is not: missing, its drive is, and it is theirs to make.
#[ember_macros::command(desktop)]
pub async fn open_downloads_folder(state: crate::host::State<'_, AppState>) -> Result<(), String> {
    let finished = {
        let cfg = state.config.read().await;
        cfg.settings.download_folders().finished()
    };
    // Same blocking-pool treatment as the reveal path: creating and launching a
    // directory that lives on a network or cloud-synced volume can block for
    // seconds, and stalling the async runtime freezes unrelated IPC.
    tokio::task::spawn_blocking(move || {
        let dir = finished.dir.clone();
        let ready = if finished.is_direct() {
            std::fs::metadata(&dir).map(|_| ())
        } else {
            std::fs::create_dir_all(&dir)
        };
        ready.map_err(|e| {
            coded_ctx(
                "transfers_downloads_folder_unavailable",
                "Could not open the Downloads folder",
                e,
            )
        })?;
        // Resolve through the sandbox like every other path the shell is handed
        // (`open_file`, `open_transfer_file_location`). Without it this was the
        // one reveal that followed the raw config string, so a download root
        // retargeted by a junction — the case `verify_root` exists to revoke —
        // would be opened anyway.
        let dir = crate::security::filesystem::verify_existing_path(&dir, &[finished.root_text()])
            .map_err(|e| {
                coded_ctx(
                    "transfers_invalid_path",
                    "Invalid or changed download path",
                    e,
                )
            })?;
        crate::security::filesystem::open_with_default_app(&dir).map_err(|e| {
            coded_ctx(
                "transfers_open_explorer_failed",
                "Failed to open the Downloads folder",
                e,
            )
        })
    })
    .await
    .map_err(|e| coded_ctx("transfers_reveal_task_failed", "Reveal task failed", e))??;
    Ok(())
}

#[ember_macros::command(desktop)]
pub async fn open_file(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let (transfer, dl_folders) = {
        let (mgr, cfg) = tokio::join!(state.transfer_manager.read(), state.config.read(),);
        (
            mgr.get_transfer(&transfer_id).cloned(),
            cfg.settings.download_folders(),
        )
    };
    let transfer =
        transfer.ok_or_else(|| coded("transfers_transfer_not_found", "Transfer not found"))?;
    let place = FinishedPlace::of(&transfer, &dl_folders.current);
    // Prefer the exact path recorded at completion time. Falling back to
    // `Downloads/<name>` is only correct when no dedup suffix was applied;
    // the canonical-containment check below still confines either choice to
    // a Downloads directory (a feed's `Feeds`).
    let file_path = match transfer.completed_path.as_deref() {
        Some(p) if !p.is_empty() => std::path::PathBuf::from(p),
        _ => place.default_path.clone(),
    };
    tokio::task::spawn_blocking(move || {
        if !file_path.exists() {
            return Err(coded(
                "transfers_download_not_finished",
                "Download has not finished yet",
            ));
        }
        // A category's folder inside Downloads is where Ember wrote it too.
        let canonical = crate::security::filesystem::verify_recorded_file_nested(
            &file_path,
            &dl_folders.file_roots(),
            place.folder,
            place.depth,
        )
        .map_err(|e| {
            coded_ctx(
                "transfers_invalid_path",
                "Invalid or changed download path",
                e,
            )
        })?;
        if crate::security::filesystem::passive_type_agrees(&transfer.file_name, &canonical) {
            crate::security::filesystem::open_with_default_app(&canonical)
                .map_err(|e| coded_ctx("transfers_open_file_failed", "Failed to open file", e))
        } else {
            crate::security::filesystem::reveal_in_file_manager(&canonical).map_err(|e| {
                coded_ctx(
                    "transfers_reveal_unsafe_file_failed",
                    "This file type was revealed instead of opened",
                    e,
                )
            })
        }
    })
    .await
    .map_err(|e| coded_ctx("transfers_open_task_failed", "Open task failed", e))??;
    Ok(())
}

#[ember_macros::command]
pub async fn resume_transfer(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
) -> Result<(), String> {
    // `resume` refuses this too; said here so the click is not silently lost.
    if state
        .transfer_manager
        .read()
        .await
        .is_restore_verification_running(&transfer_id)
    {
        return Err(coded(
            "transfers_still_verifying",
            "This download is still being checked after restart. Resume it when the check finishes.",
        ));
    }
    if resume_failed_download(&app, &state, &transfer_id).await? {
        return Ok(());
    }
    if let Some((_, why)) = may_be_finished(&state, std::slice::from_ref(&transfer_id)).await.into_iter().next() {
        return Err(why);
    }
    let held_over = !start_held_over(&state, std::slice::from_ref(&transfer_id))
        .await
        .is_empty();
    let (was_active_resumable, promoted, rediscover) = {
        let mut manager = state.transfer_manager.write().await;
        let rediscover = rows_needing_discovery(&manager, std::slice::from_ref(&transfer_id));
        // An active row in Paused *or* Insufficient won't be returned by
        // `resume()` as "promoted" (it never left the active map), so the
        // caller must restart its worker explicitly. Stopped rows live in the
        // queue, not active, and are handled by the promoted path below.
        let was_active_resumable = manager
            .active
            .get(&transfer_id)
            .map(|t| {
                matches!(
                    t.status,
                    TransferStatus::Paused | TransferStatus::Insufficient
                )
            })
            .unwrap_or(false);
        // Only for a row Resume can act on. A finished or unknown id kept a
        // control nothing ever removed, and `get_all` then read that row's
        // `preview_ready` from it.
        let resumable_row = manager.active.contains_key(&transfer_id)
            || manager.queue.iter().any(|t| t.id == transfer_id);
        if resumable_row && manager.get_control(&transfer_id).is_none() {
            manager.register_control(&transfer_id, TransferControl::new());
        }
        let promoted = manager.resume(&transfer_id);
        (was_active_resumable, promoted, rediscover)
    };
    let status = {
        let manager = state.transfer_manager.read().await;
        manager.get_transfer(&transfer_id).map(|t| t.status.clone())
    };
    if let Some(status) = &status {
        persist_transfer_status(&state, &transfer_id, status).await;
        // Flip the row out of Paused/Stopped immediately (eMule
        // CPartFile::ResumeFile -> NotifyStatusChange). The worker promotes the
        // row to Active later via its SourcesUpdate event once a source is
        // actually transferring; this just gets it off the stale state now.
        emit_transfer_status(&app, &transfer_id, status);
    }
    if (was_active_resumable || held_over) && promoted.is_empty() {
        let transfer = {
            let manager = state.transfer_manager.read().await;
            manager.get_transfer(&transfer_id).cloned()
        };
        if let Some(t) = transfer {
            start_promoted_downloads(&state, &[t]).await;
        }
    } else {
        start_promoted_downloads(&state, &promoted).await;
    }
    start_queued_discovery(&state, &rediscover).await;
    Ok(())
}

/// What [`delete_finished_downloads`] did.
#[derive(serde::Serialize)]
pub struct FinishedDeleteReport {
    /// Downloads taken off the list: their file deleted, or already gone.
    removed: Vec<String>,
    /// One coded error per download whose file was kept, and whose row stays.
    failed: Vec<String>,
}

/// Cancel finished downloads: delete each one's file — to the Recycle Bin, or
/// outright when the user chose that in Settings — and take it off the list. A
/// file the Library holds goes through the Library's own delete, so it also
/// leaves the index and every network it was published on.
///
/// Only the file the download wrote is touched: the recorded path must still
/// resolve inside a `Downloads` folder, hold the download's size, and, where
/// the Library has hashed it, its hash. A file already gone just takes the row
/// with it. When the user keeps a file the Recycle Bin would not take, the
/// rest are left alone too, as the Library's bulk delete does.
#[ember_macros::command]
pub async fn delete_finished_downloads(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    transfer_ids: Vec<String>,
) -> Result<FinishedDeleteReport, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    check_batch_size(&transfer_ids)?;
    let (rows, dl_folders, permanently) = {
        let (mgr, cfg) = tokio::join!(state.transfer_manager.read(), state.config.read());
        let rows: Vec<Option<Transfer>> = transfer_ids
            .iter()
            .map(|id| mgr.get_transfer(id).cloned())
            .collect();
        (rows, cfg.settings.download_folders(), cfg.settings.delete_permanently)
    };
    let roots = dl_folders.file_roots();
    let mut report = FinishedDeleteReport { removed: Vec::new(), failed: Vec::new() };
    for (transfer_id, row) in transfer_ids.into_iter().zip(rows) {
        let Some(transfer) = row else {
            report.failed.push(coded_ctx("transfers_transfer_not_found", "Transfer not found", &transfer_id));
            continue;
        };
        if transfer.direction != TransferDirection::Download || transfer.status != TransferStatus::Completed {
            report.failed.push(coded_ctx(
                "transfers_delete_not_finished",
                "Only a finished download's file can be deleted",
                &transfer.file_name,
            ));
            continue;
        }
        let place = FinishedPlace::of(&transfer, &dl_folders.current);
        let recorded = match transfer.completed_path.as_deref() {
            Some(p) if !p.is_empty() => PathBuf::from(p),
            _ => place.default_path.clone(),
        };
        let resolved = tokio::task::spawn_blocking({
            let recorded = recorded.clone();
            let roots = roots.clone();
            let expected_size = transfer.total_size;
            move || -> Result<Option<(PathBuf, crate::security::filesystem::ObjectIdentity)>, String> {
                if std::fs::symlink_metadata(&recorded).is_err() {
                    return Ok(None);
                }
                let canonical = crate::security::filesystem::verify_recorded_file_nested(
                    &recorded,
                    &roots,
                    place.folder,
                    place.depth,
                )
                .map_err(|e| coded_ctx("transfers_invalid_path", "Invalid or changed download path", e))?;
                let (_, opened) =
                    crate::security::filesystem::open_existing_approved(&canonical, &roots, false)
                        .map_err(|e| coded_ctx("transfers_invalid_path", "Invalid or changed download path", e))?;
                let size = opened
                    .metadata()
                    .map_err(|e| coded_ctx("transfers_invalid_path", "Invalid or changed download path", e))?
                    .len();
                if size != expected_size {
                    return Err(coded("transfers_delete_file_changed", "The file there is no longer this download"));
                }
                let identity = crate::security::filesystem::opened_file_identity(&opened)
                    .map_err(|e| coded_ctx("transfers_invalid_path", "Invalid or changed download path", e))?;
                Ok(Some((canonical, identity)))
            }
        })
        .await
        .map_err(|e| coded_ctx("transfers_delete_task_failed", "Delete task failed", e))?;

        let deleted = match resolved {
            Err(e) => Err(e),
            Ok(None) => Ok(()),
            Ok(Some((canonical, identity))) => {
                let canonical_str = canonical.to_string_lossy().into_owned();
                let indexed = match crate::commands::sharing::indexed_library_entry(&state, &canonical_str).await {
                    Some(entry) => Some(entry),
                    None => {
                        crate::commands::sharing::indexed_library_entry(&state, &recorded.to_string_lossy()).await
                    }
                };
                match indexed {
                    Some((_, hash)) if !hash.is_empty() && !hash.eq_ignore_ascii_case(&transfer.file_hash) => {
                        Err(coded("transfers_delete_file_changed", "The file there is no longer this download"))
                    }
                    Some((indexed_path, _)) => {
                        crate::commands::sharing::delete_indexed_library_file(&app, &state, &indexed_path)
                            .await
                            .map(|_| ())
                    }
                    None => {
                        crate::commands::sharing::recycle_library_file(&app, &canonical, &roots, &identity, permanently)
                            .await
                    }
                }
            }
        };
        match deleted {
            Ok(()) => {
                if let Err(e) = discard_transfer(&state, transfer_id.clone(), true).await {
                    tracing::warn!("The file of {transfer_id} was deleted but its row could not be removed: {e}");
                }
                report.removed.push(transfer_id);
            }
            Err(e) => {
                // "Keep file" at the delete-permanently question: the rest are
                // very likely in the same place, so stop rather than ask again.
                let declined = crate::commands::sharing::delete_was_declined(&e);
                report.failed.push(e);
                if declined {
                    break;
                }
            }
        }
    }
    tracing::info!(
        "Deleted the files of {} finished download(s){}",
        report.removed.len(),
        if report.failed.is_empty() { String::new() } else { format!(", {} kept", report.failed.len()) }
    );
    Ok(report)
}

#[ember_macros::command]
pub async fn remove_transfer(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    discard_transfer(&state, transfer_id, true).await
}

/// [`remove_transfer`], with `keep_failed` saying whether a failed
/// download's bytes are moved into Downloads first or deleted with the rest:
/// a feed's are private, and its Cancel says what arrived is deleted.
pub(crate) async fn discard_transfer(state: &AppState, transfer_id: String, keep_failed: bool) -> Result<(), String> {
    let snapshot = {
        let manager = state.transfer_manager.read().await;
        manager.get_transfer(&transfer_id).cloned()
    };
    if snapshot.as_ref().is_some_and(|t| t.status == TransferStatus::Completing) {
        return Ok(());
    }
    let dl_folders = state.config.read().await.settings.download_folders();
    // A failed download's bytes are kept: moved into Downloads before
    // anything else, since the cancel below deletes its `.part.met`. Until
    // they are safe the row, the `.part` and the `.part.met` stay as they
    // are, and the user is told why.
    let mut leave_files = false;
    if let Some(failed) = snapshot.filter(|t| {
        keep_failed && t.status == TransferStatus::Failed && t.direction == TransferDirection::Download
    }) {
        leave_files = preserve_failed_partial(&dl_folders, &transfer_id, &failed.file_name).await?;
    }
    let promoted = {
        let mut manager = state.transfer_manager.write().await;
        // Remove-from-List deletes the Temp `.part`/`.part.met` too (a
        // failed download's bytes were relocated above), unless they are on
        // a drive that is not there and are to be left alone. Not once the
        // verified file is moving into place: it is left to complete.
        let stopped = manager.get_control(&transfer_id).is_none_or(|control| {
            control.stop_unless_finishing(|control| {
                if leave_files {
                    control.cancel();
                } else {
                    control.discard();
                }
            })
        });
        if !stopped {
            return Ok(());
        }
        manager.remove(&transfer_id)
    };

    if leave_files {
        // The non-deleting teardown, as Stop sends: nothing on that drive is
        // removed or queued for removal when it comes back.
        if let Err(e) = bounded_send(
            &state.network_tx,
            NetworkCommand::CancelDownload {
                transfer_id: transfer_id.clone(),
                cleanup_ack: None,
            },
        )
        .await
        {
            tracing::warn!("remove_transfer: network task unavailable for {transfer_id}: {e}");
        }
        let db = state.db.clone();
        let tid = transfer_id.clone();
        db_blocking(move || {
            if let Err(e) = db.remove_transfer(&tid) {
                tracing::warn!("Failed to remove transfer {tid} from database: {e}");
            }
        })
        .await;
        start_promoted_downloads(state, &promoted).await;
        return Ok(());
    }

    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    let send_result = bounded_send(
        &state.network_tx,
        NetworkCommand::CancelDownload {
            transfer_id: transfer_id.clone(),
            cleanup_ack: Some(ack_tx),
        },
    )
    .await;
    // Wait for the network task to confirm it released the file before we
    // delete the partials (best-effort on timeout/closed channel, but log the
    // race window — deleting while the task may still hold a handle is exactly
    // what this ack exists to avoid). An undelivered command is reported as
    // itself rather than as a closed ack channel: the ack sender went out with
    // the undelivered command, so awaiting it would only mint a misleading
    // "channel closed" line.
    if let Err(e) = send_result {
        tracing::warn!(
            "remove_transfer: network task unavailable for {transfer_id}; proceeding with best-effort cleanup ({e})"
        );
    } else {
        match tokio::time::timeout(CMD_REPLY_TIMEOUT, ack_rx).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => tracing::warn!(
                "Remove cleanup ack channel closed without ack for {transfer_id}; proceeding with best-effort cleanup"
            ),
            Err(_) => tracing::warn!(
                "Timed out waiting for remove cleanup ack for {transfer_id}; proceeding with best-effort cleanup"
            ),
        }
    }
    let db = state.db.clone();
    let tid = transfer_id.clone();
    let dl_roots = dl_folders.roots();
    tokio::join!(cleanup_partial_files(&state.db, &dl_roots, &transfer_id), async {
        db_blocking(move || {
            if let Err(e) = db.remove_transfer(&tid) {
                tracing::warn!("Failed to remove transfer {tid} from database: {e}");
            }
        })
        .await;
    },);
    spawn_deferred_partial_cleanup(state.db.clone(), dl_roots, transfer_id.clone());
    start_promoted_downloads(state, &promoted).await;
    Ok(())
}

#[ember_macros::command]
pub async fn get_transfers(state: crate::host::State<'_, AppState>) -> Result<Vec<Transfer>, String> {
    let manager = state.transfer_manager.read().await;
    // A fetch for the feeds code is not one of the user's downloads, and a
    // feed's files are shown on the Feeds page instead.
    Ok(manager
        .get_all()
        .into_iter()
        .filter(|t| {
            !crate::sharing::feed_files::is_internal_fetch(&t.id)
                && !crate::sharing::feed_downloads::is_feed_download(&t.id)
        })
        .collect())
}

/// What changed since the caller's last answer, for the Transfers poll: only
/// rows whose payload differs, the ids that left, and the revision to pass
/// next time. `since: 0` (or a revision from another run) returns every row.
#[ember_macros::command]
pub async fn get_transfers_since(
    state: crate::host::State<'_, AppState>,
    epoch: Option<u64>,
    since: u64,
) -> Result<crate::sharing::manager::TransferDelta, String> {
    let manager = state.transfer_manager.read().await;
    Ok(manager.get_transfers_since(epoch, since))
}

/// Chunk map and part counters for one download, for the "File Details"
/// window. Read on demand rather than carried on every transfers poll, because
/// a per-part bitmap on every tick would be paid for by every user who never
/// opens the window.
#[ember_macros::command]
pub async fn get_download_file_details(
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
) -> Result<crate::types::DownloadFileDetails, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetDownloadFileDetails { transfer_id, tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "transfers_file_details_failed",
        "Failed to read file details",
    )
    .await
}

/// Snapshot of peers currently waiting in our upload queue. Backs the
/// "Queued" tab in the transfers/uploads pane. Each row already carries
/// resolved file name + credit info so the frontend doesn't need any
/// follow-up commands per row.
#[ember_macros::command]
pub async fn get_upload_queue(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<UploadQueueClient>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetUploadQueueSnapshot { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "transfers_upload_queue_failed",
        "Failed to get upload queue",
    )
    .await
}

/// Snapshot of every persisted SecIdent credit record. Backs the
/// "Known Clients" tab — this is the lifetime view of every peer
/// we've ever traded credit with, sorted by most-recently-seen.
#[ember_macros::command]
pub async fn get_known_clients(
    state: crate::host::State<'_, AppState>,
) -> Result<crate::types::KnownClientsSnapshot, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetKnownClientsSnapshot { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "transfers_known_clients_failed",
        "Failed to get known clients",
    )
    .await
}

/// Row counts for the two known-peer tabs.
///
/// The tab labels carry these, so they are polled on whichever tab is showing;
/// `get_known_clients` is far too expensive to run for two integers. See
/// `NetworkCommand::GetKnownClientCounts`.
#[ember_macros::command]
pub async fn get_known_client_counts(
    state: crate::host::State<'_, AppState>,
) -> Result<crate::types::KnownClientCounts, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetKnownClientCounts { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "transfers_known_client_counts_failed",
        "Failed to get known client counts",
    )
    .await
}

#[ember_macros::command]
pub async fn set_transfer_priority(
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
    priority: String,
) -> Result<(), String> {
    let valid = ["verylow", "low", "normal", "high", "release", "auto"];
    if !valid.contains(&priority.as_str()) {
        return Err(coded_ctx(
            "transfers_invalid_priority",
            format!("Invalid priority: {priority}. Must be one of: {valid:?}"),
            priority,
        ));
    }
    let db = state.db.clone();
    let tid = transfer_id.clone();
    let prio = priority.clone();
    tokio::task::spawn_blocking(move || db.update_transfer_priority(&tid, &prio))
        .await
        .map_err(|e| {
            coded_ctx(
                "transfers_priority_task_failed",
                "Priority update failed",
                e,
            )
        })?
        .map_err(|e| {
            coded_ctx(
                "transfers_priority_persist_failed",
                "Priority update failed",
                e,
            )
        })?;
    {
        let mut manager = state.transfer_manager.write().await;
        manager.set_priority(&transfer_id, &priority);
    }
    if let Err(e) = bounded_send(
        &state.network_tx,
        NetworkCommand::SetPendingPriority {
            transfer_id: transfer_id.clone(),
            priority,
        },
    )
    .await
    {
        tracing::warn!(
            "Priority of {} saved, but its pending source search keeps the old one until it restarts: {e}",
            transfer_id_short(&transfer_id)
        );
    }
    Ok(())
}

/// The downloads waiting in the download queue, front first. A paused row
/// that was running is not among them: it keeps its place among the running.
#[ember_macros::command]
pub async fn get_download_queue_ids(state: crate::host::State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(state
        .transfer_manager
        .read()
        .await
        .queue
        .iter()
        .filter(|t| t.direction == crate::types::TransferDirection::Download)
        .map(|t| t.id.clone())
        .collect())
}

/// Move queued downloads to the front or the back of the download queue.
/// Returns how many were waiting there to be moved.
#[ember_macros::command]
pub async fn move_transfers_in_queue(
    state: crate::host::State<'_, AppState>,
    transfer_ids: Vec<String>,
    to_front: bool,
) -> Result<u32, String> {
    check_batch_size(&transfer_ids)?;
    let moved = state
        .transfer_manager
        .write()
        .await
        .move_queued(&transfer_ids, to_front);
    if moved > 0 {
        persist_download_order(&state).await;
    }
    Ok(u32::try_from(moved).unwrap_or(u32::MAX))
}

/// Save the order downloads resume in: those running first, oldest first,
/// then the queue as it stands. Without it a restart reloads by `started_at`,
/// undoing every "move to front" or "to back". Saved on a move and again at
/// shutdown, when the queue has had a session to change.
pub(crate) async fn persist_download_order(state: &AppState) {
    let order: Vec<String> = {
        let manager = state.transfer_manager.read().await;
        // Until last session's downloads are back in the manager (the network
        // may still be waiting for its interface), its list is not the order:
        // saving it would clear the order every row has.
        if !manager.restored {
            return;
        }
        let mut running: Vec<&Transfer> = manager
            .active
            .values()
            .filter(|t| t.direction == TransferDirection::Download)
            .collect();
        running.sort_by(|a, b| a.started_at.cmp(&b.started_at).then_with(|| a.id.cmp(&b.id)));
        running
            .into_iter()
            .chain(manager.queue.iter().filter(|t| t.direction == TransferDirection::Download))
            .map(|t| t.id.clone())
            .collect()
    };
    let db = state.db.clone();
    db_blocking(move || {
        if let Err(e) = db.set_download_queue_order(&order) {
            tracing::warn!("Could not save the download queue order: {e}");
        }
    })
    .await;
}

/// What changing downloads' category did. A finished download's file moves to
/// the new category's folder; one still downloading lands there when it
/// finishes.
#[derive(serde::Serialize, Default)]
pub struct CategoryChanges {
    /// The downloads whose category was changed, in the order asked.
    changed: Vec<String>,
    /// Why the rest were not, when saving the category failed; the change
    /// stops there.
    error: Option<String>,
    /// Finished downloads whose file was moved.
    moved: u32,
    /// The folder below Downloads they all went to, `/`-separated, when it is
    /// one: below the category's own when they came from a collection.
    moved_into: Option<String>,
    /// One coded error per finished download whose file stayed where it was.
    /// Its category is changed regardless.
    move_failed: Vec<String>,
    /// Coded errors about the moves as a whole rather than any one download:
    /// the partly shared folders' lists could not follow the files that
    /// moved, which then leave the Library at its next reload.
    move_warnings: Vec<String>,
}

/// A finished download to file under its new category.
struct FinishedToMove {
    id: String,
    from: String,
    file_name: String,
    file_hash: String,
    size: u64,
    /// The hash of the Library row at `from`, if one is there.
    indexed_hash: Option<String>,
    /// Its collection's folders, kept below the new category's.
    collection: Vec<String>,
}

/// Change the category of downloads, in one call for a whole selection: each
/// finished one has its file moved, and the Library and known.met follow the
/// moves once at the end rather than once per file. `move_finished: false`
/// relabels finished downloads and leaves their files, as removing a category
/// does.
#[ember_macros::command]
pub async fn set_transfers_category(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    transfer_ids: Vec<String>,
    category: String,
    move_finished: Option<bool>,
) -> Result<CategoryChanges, String> {
    check_batch_size(&transfer_ids)?;
    if category.len() > 256 {
        return Err(coded(
            "transfers_category_too_long",
            "Category name too long (max 256 bytes)",
        ));
    }
    let db = state.db.clone();
    let ids = transfer_ids.clone();
    let cat = category.clone();
    let (saved, error) = tokio::task::spawn_blocking(move || {
        let mut saved = Vec::new();
        for id in ids {
            if let Err(e) = db.update_transfer_category(&id, &cat) {
                return (
                    saved,
                    Some(coded_ctx("transfers_category_persist_failed", "Category update failed", e)),
                );
            }
            saved.push(id);
        }
        (saved, None)
    })
    .await
    .map_err(|e| coded_ctx("transfers_category_task_failed", "Category update failed", e))?;

    let mut finished = Vec::new();
    let mut filed = Vec::new();
    {
        let mut manager = state.transfer_manager.write().await;
        for id in &saved {
            manager.set_category(id, &category);
            let Some(t) = manager.get_transfer(id).filter(|t| {
                t.direction == TransferDirection::Download
                    && t.status == crate::types::TransferStatus::Completed
            }) else {
                continue;
            };
            // The Library shows a finished file's category, moved or not.
            filed.push((t.file_hash.clone(), category.clone()));
            // A feed's file stays in its feed folder: a category folder is in
            // `Downloads`, which may be shared.
            if !move_finished.unwrap_or(true) || crate::sharing::feed_downloads::is_feed_download(id) {
                continue;
            }
            let Some(from) = t.completed_path.clone().filter(|p| !p.is_empty()) else {
                continue;
            };
            finished.push(FinishedToMove {
                id: id.clone(),
                from,
                file_name: t.file_name.clone(),
                file_hash: t.file_hash.clone(),
                size: t.total_size,
                indexed_hash: None,
                collection: crate::storage::category_folders::collection_subdir(id),
            });
        }
    }
    save_file_categories(&state, filed).await;
    let mut changes = CategoryChanges { changed: saved, error, ..Default::default() };
    if finished.is_empty() {
        return Ok(changes);
    }
    {
        let index = state.local_index.read().await;
        for item in &mut finished {
            item.indexed_hash = index
                .get_by_path(&item.from)
                .map(|row| row.hash.clone())
                .filter(|hash| !hash.is_empty());
        }
    }

    // From the saved settings rather than the folders the network loop holds:
    // those follow a settings change only once the loop reaches it, and a
    // category made with its folder and assigned straight after is the
    // common case, not a race to lose.
    let (finished_in, subdir) = {
        let config = state.config.read().await;
        let subdir = config
            .settings
            .download_category_folders
            .get(&category)
            .map(|folder| crate::storage::category_folders::folder_segments(folder))
            .unwrap_or_default();
        (config.settings.download_folders().finished_places(), subdir)
    };
    let outcome = tokio::task::spawn_blocking(move || {
        finished
            .into_iter()
            .map(|item| {
                let place: Vec<String> = subdir
                    .iter()
                    .chain(&item.collection)
                    .take(crate::storage::category_folders::MAX_DEPTH)
                    .cloned()
                    .collect();
                let result = move_if_still_the_download(&item, &finished_in, &place);
                (item, place, result)
            })
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|e| coded_ctx("transfers_category_task_failed", "Category update failed", e))?;

    let mut moves = Vec::new();
    let mut places = std::collections::BTreeSet::new();
    {
        let mut manager = state.transfer_manager.write().await;
        for (item, place, result) in outcome {
            match result {
                Ok(Some(to)) => {
                    places.insert(place.join("/"));
                    manager.set_completed_path(&item.id, to.to_string_lossy().into_owned());
                    tracing::info!("Moved finished download {} to {}", item.id, to.display());
                    moves.push(crate::commands::sharing::FileMove {
                        from: item.from,
                        to,
                        hash: item.file_hash,
                    });
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(
                        "Could not move finished download {} into its category's folder: {e}",
                        item.id
                    );
                    changes.move_failed.push(e);
                }
            }
        }
    }
    changes.moved = u32::try_from(moves.len()).unwrap_or(u32::MAX);
    if places.len() == 1 {
        changes.moved_into = places.pop_first();
    }
    changes
        .move_warnings
        .extend(crate::commands::sharing::relocate_library_files(&app, &state, &moves).await);
    Ok(changes)
}

/// Move a finished download's file to `subdir`, after checking that the file
/// at its recorded place is still the one it downloaded: by the Library's hash
/// for it when there is one, by size otherwise. Something else written there
/// since — the user moved the download away and another of the same name
/// finished — must not be filed under this download's category. Blocking.
fn move_if_still_the_download(
    item: &FinishedToMove,
    finished_in: &[crate::storage::part_folders::FinishedIn],
    subdir: &[String],
) -> Result<Option<std::path::PathBuf>, String> {
    let not_this_file = || {
        coded_ctx(
            "transfers_category_not_the_download",
            "The file at the download's place is no longer the one it downloaded",
            &item.file_name,
        )
    };
    match &item.indexed_hash {
        Some(hash) if !hash.eq_ignore_ascii_case(&item.file_hash) => return Err(not_this_file()),
        Some(_) => {}
        None => match std::fs::metadata(&item.from) {
            Ok(meta) if meta.len() == item.size => {}
            Ok(_) => return Err(not_this_file()),
            Err(e) => {
                return Err(coded_ctx(
                    "transfers_category_move_failed",
                    "The file could not be moved to the category's folder",
                    format!("{}: {e}", item.file_name),
                ))
            }
        },
    }
    crate::network::ed2k::transfer::move_finished_download(
        std::path::Path::new(&item.from),
        finished_in,
        subdir,
        &item.file_name,
    )
    .map_err(|e| {
        coded_ctx(
            "transfers_category_move_failed",
            "The file could not be moved to the category's folder",
            format!("{}: {e:#}", item.file_name),
        )
    })
}

/// Library files the Library moved into `category`'s folder: a finished
/// download in the transfer list that wrote one of them takes the category and
/// the file's new place, so the two pages agree on both. Matched on the hash
/// as well as the path, as [`relocate_library_files`] is. Best effort.
///
/// A file that stayed where it was is passed with `to` equal to `from`: its
/// download takes the category all the same. Returns how many downloads did.
///
/// [`relocate_library_files`]: crate::commands::sharing::relocate_library_files
pub(crate) async fn follow_moved_finished_downloads(
    state: &AppState,
    moves: &[crate::commands::sharing::FileMove],
    category: &str,
) -> usize {
    let moved: HashMap<String, (&str, String)> = moves
        .iter()
        .map(|mv| {
            (
                crate::search::index::normalize_path_key(&mv.from),
                (mv.hash.as_str(), mv.to.to_string_lossy().into_owned()),
            )
        })
        .collect();
    let followed: Vec<String> = {
        let mut manager = state.transfer_manager.write().await;
        let hits: Vec<(String, String, bool)> = manager
            .completed
            .iter()
            .filter(|t| t.direction == TransferDirection::Download)
            .filter_map(|t| {
                let recorded = t.completed_path.as_deref()?;
                let (hash, to) = moved.get(&crate::search::index::normalize_path_key(recorded))?;
                t.file_hash
                    .eq_ignore_ascii_case(hash)
                    .then(|| (t.id.clone(), to.clone(), t.category != category))
            })
            .collect();
        for (id, to, _) in &hits {
            manager.set_category(id, category);
            manager.set_completed_path(id, to.clone());
        }
        // Only the downloads whose category this actually changed.
        hits.into_iter().filter(|(_, _, changed)| *changed).map(|(id, _, _)| id).collect()
    };
    let count = followed.len();
    for id in followed {
        let db = state.db.clone();
        let cat = category.to_string();
        let persisted = tokio::task::spawn_blocking(move || db.update_transfer_category(&id, &cat)).await;
        if !matches!(persisted, Ok(Ok(_))) {
            tracing::warn!("Could not save the category of a finished download moved from the Library");
        }
    }
    count
}

/// File finished files under their categories for the Library, by hash; an
/// empty category forgets one. Best effort.
pub(crate) async fn save_file_categories(state: &AppState, filed: Vec<(String, String)>) {
    if filed.is_empty() {
        return;
    }
    let db = state.db.clone();
    let saved = tokio::task::spawn_blocking(move || db.set_file_categories(&filed)).await;
    if !matches!(saved, Ok(Ok(()))) {
        tracing::warn!("Could not save the categories of finished files");
    }
}

/// A Library file was renamed: a finished download in the transfer list that
/// wrote it takes the new name and path, so the two pages agree. Matched on the
/// hash as well as the path, as [`follow_moved_finished_downloads`] is. Best
/// effort.
pub(crate) async fn follow_renamed_finished_download(
    state: &AppState,
    renamed: &crate::commands::sharing::FileMove,
) {
    let Some(name) = renamed.to.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return;
    };
    let to = renamed.to.to_string_lossy().into_owned();
    let from_key = crate::search::index::normalize_path_key(&renamed.from);
    let followed: Vec<String> = {
        let mut manager = state.transfer_manager.write().await;
        let ids: Vec<String> = manager
            .completed
            .iter()
            .filter(|t| t.direction == TransferDirection::Download)
            .filter(|t| {
                t.completed_path
                    .as_deref()
                    .is_some_and(|p| crate::search::index::normalize_path_key(p) == from_key)
                    && t.file_hash.eq_ignore_ascii_case(&renamed.hash)
            })
            .map(|t| t.id.clone())
            .collect();
        for id in &ids {
            manager.follow_renamed_file(id, &name, to.clone());
        }
        ids
    };
    for id in followed {
        let db = state.db.clone();
        let name = name.clone();
        let persisted = tokio::task::spawn_blocking(move || db.update_transfer_file_name(&id, &name)).await;
        if !matches!(persisted, Ok(Ok(_))) {
            tracing::warn!("Could not save the new name of a finished download renamed in the Library");
        }
    }
}

#[ember_macros::command]
pub async fn rename_transfer(
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
    file_name: String,
) -> Result<String, String> {
    let trimmed = file_name.trim();
    if trimmed.is_empty() {
        return Err(coded(
            "transfers_invalid_file_name",
            "Enter a valid file name",
        ));
    }
    let sanitized = crate::security::sanitize_filename(trimmed);
    if sanitized.is_empty() || (sanitized == "unnamed_file" && trimmed != "unnamed_file") {
        return Err(coded(
            "transfers_invalid_file_name",
            "Enter a valid file name",
        ));
    }

    let previous = {
        let manager = state.transfer_manager.read().await;
        let Some(transfer) = manager.get_transfer(&transfer_id) else {
            return Err(coded("transfers_transfer_not_found", "Transfer not found"));
        };
        // Refused once the file is being hashed or moved as well as after it
        // has finished: the completion path has already read the name it will
        // move under, so a rename accepted inside that window would leave the
        // row and the file on disk disagreeing.
        if transfer.direction != TransferDirection::Download
            || matches!(
                transfer.status,
                TransferStatus::Verifying
                    | TransferStatus::Completing
                    | TransferStatus::Hashing
                    | TransferStatus::Completed
            )
        {
            return Err(coded(
                "transfers_cannot_rename",
                "This download cannot be renamed",
            ));
        }
        transfer.file_name.clone()
    };

    // Persisted first, because a failure here has to leave every copy of the
    // name untouched — the rename simply did not happen.
    let db = state.db.clone();
    let tid = transfer_id.clone();
    let name = sanitized.clone();
    tokio::task::spawn_blocking(move || db.update_transfer_file_name(&tid, &name))
        .await
        .map_err(|e| coded_ctx("transfers_rename_task_failed", "Rename failed", e))?
        .map_err(|e| coded_ctx("transfers_rename_persist_failed", "Rename failed", e))?;

    // The network task sets the control flag that completion reads, so the
    // rename reaches the file on disk only once the hand-over has actually
    // happened. Setting it here would let a rename we then reported as failed
    // still name the finished file.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handed_over = match state.network_tx.try_send(NetworkCommand::RenameDownload {
        transfer_id: transfer_id.clone(),
        file_name: sanitized.clone(),
        tx,
    }) {
        Ok(()) => match await_reply(rx, "transfers_rename_failed", "Failed to rename download").await {
            // Completion read the name after the status check above.
            Ok(false) => Err(coded("transfers_cannot_rename", "This download cannot be renamed")),
            other => other.map(|_| ()),
        },
        Err(e) => Err(coded_ctx("network_busy", "Network busy", e)),
    };
    if let Err(error) = handed_over {
        restore_transfer_file_name(&state, &transfer_id, &previous).await;
        return Err(error);
    }

    let refused = {
        let mut manager = state.transfer_manager.write().await;
        if manager.set_file_name(&transfer_id, &sanitized) {
            None
        } else {
            // Finished or removed between the check above and here. The row
            // keeps the name it has, so the persisted copy has to go back to
            // it or the next restart shows a name nothing else agrees with.
            Some(
                manager
                    .get_transfer(&transfer_id)
                    .map(|transfer| transfer.file_name.clone()),
            )
        }
    };
    if let Some(current) = refused {
        let still_listed = current.is_some();
        restore_transfer_file_name(&state, &transfer_id, &current.unwrap_or(previous)).await;
        return Err(if still_listed {
            coded("transfers_cannot_rename", "This download cannot be renamed")
        } else {
            coded("transfers_transfer_not_found", "Transfer not found")
        });
    }

    Ok(sanitized)
}

/// Put the persisted name back when a rename could not be handed to the
/// network task or the row refused it. Best effort: the command already
/// reports the rename as failed, so a failure here costs only that the
/// persisted name disagrees with the row until the next rename or restart.
async fn restore_transfer_file_name(state: &AppState, transfer_id: &str, previous: &str) {
    let db = state.db.clone();
    let tid = transfer_id.to_string();
    let name = previous.to_string();
    let restored = tokio::task::spawn_blocking(move || db.update_transfer_file_name(&tid, &name))
        .await
        .map_err(|e| e.to_string())
        .and_then(|result| result.map_err(|e| e.to_string()));
    if let Err(error) = restored {
        tracing::warn!(
            "Rename of transfer {} did not take and its persisted name was not rolled back: {error}",
            transfer_id_short(transfer_id)
        );
    }
}

#[ember_macros::command]
pub async fn set_preview_priority(
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
    enabled: bool,
) -> Result<(), String> {
    let known = {
        let mut manager = state.transfer_manager.write().await;
        manager.set_preview_priority(&transfer_id, enabled);
        manager.get_transfer(&transfer_id).is_some()
    };
    if known {
        let db = state.db.clone();
        let tid = transfer_id.clone();
        let saved = tokio::task::spawn_blocking(move || db.update_transfer_preview_priority(&tid, enabled))
            .await
            .map_err(|e| e.to_string())
            .and_then(|result| result.map_err(|e| e.to_string()));
        if let Err(error) = saved {
            tracing::warn!(
                "Failed to persist preview-priority change for transfer {}: {error}",
                transfer_id_short(&transfer_id)
            );
        }
    }
    Ok(())
}

/// Pause every active download.
///
/// L7 note: this operation is eventually-consistent, not atomic. It takes
/// a write lock on the transfer manager to capture the set of active IDs,
/// then fans out individual `NetworkCommand::PauseDownload` messages. If
/// the user resumes a transfer concurrently, the resume and the broadcast
/// pause may interleave; last command wins per transfer. Callers should
/// debounce in the UI rather than expect a transactional guarantee.
pub async fn pause_all_transfers(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
) -> Result<(), String> {
    let (paused, pause_ids) = {
        let mut manager = state.transfer_manager.write().await;
        // A row moving its finished file into place is left to finish; see
        // `is_completing`.
        let active_ids: Vec<String> = manager
            .active
            .iter()
            .filter(|(_, t)| {
                t.direction == TransferDirection::Download && t.status != TransferStatus::Completing
            })
            .map(|(id, _)| id.clone())
            .collect();
        // Those whose verified file is moving into place are left to complete.
        let active_ids: Vec<String> = active_ids
            .into_iter()
            .filter(|id| {
                manager.get_control(id).is_none_or(|control| {
                    control.stop_unless_finishing(|control| {
                        control.pause();
                        control.cancel();
                    })
                })
            })
            .collect();
        let queued_ids = manager.queue.iter().filter(|t| {
            t.direction == TransferDirection::Download
                && t.status != TransferStatus::Paused
                && t.status != TransferStatus::Stopped
        });
        let pause_ids: Vec<String> = active_ids
            .iter()
            .cloned()
            .chain(queued_ids.map(|t| t.id.clone()))
            .collect();
        let paused = manager.pause_many(&pause_ids);
        (paused, pause_ids)
    };
    // Immediate UI feedback for every paused row (see pause_transfer).
    let statuses: Vec<(String, TransferStatus)> = paused
        .iter()
        .map(|id| (id.clone(), TransferStatus::Paused))
        .collect();
    emit_transfer_statuses(&app, &statuses);
    persist_transfer_statuses(
        &state,
        paused
            .into_iter()
            .map(|id| (id, transfer_status_key(&TransferStatus::Paused).to_string()))
            .collect(),
    )
    .await;
    // Last: with a full channel each send can wait up to `CMD_SEND_TIMEOUT`,
    // and the UI and the database already reflect the pause.
    for id in &pause_ids {
        let _ = bounded_send(
            &state.network_tx,
            NetworkCommand::PauseDownload {
                transfer_id: id.clone(),
            },
        )
        .await;
    }
    Ok(())
}

/// Resume every paused / stopped download. See pause_all_transfers for the
/// same eventual-consistency caveat.
pub async fn resume_all_transfers(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
) -> Result<(), String> {
    let stopped: Vec<String> = {
        let manager = state.transfer_manager.read().await;
        let waiting = |t: &&Transfer| matches!(t.status, TransferStatus::Stopped | TransferStatus::Paused);
        manager.queue.iter().filter(waiting).map(|t| t.id.clone()).collect()
    };
    // Each goes on saying on its row why it waits.
    let finished: std::collections::HashSet<String> =
        may_be_finished(&state, &stopped).await.into_iter().map(|(id, _)| id).collect();
    let (outcome, rediscover) = {
        let mut manager = state.transfer_manager.write().await;
        // Every active row goes through `resume`, not only paused ones, so
        // each live control is resumed as before.
        let queued_ids = manager.queue.iter().filter(|t| {
            matches!(
                t.status,
                TransferStatus::Paused | TransferStatus::Stopped | TransferStatus::Insufficient
            )
        });
        let resume_ids: Vec<String> = manager
            .active
            .keys()
            .cloned()
            .chain(queued_ids.map(|t| t.id.clone()))
            .filter(|id| !finished.contains(id))
            .collect();
        let rediscover = rows_needing_discovery(&manager, &resume_ids);
        (manager.resume_many(&resume_ids, false), rediscover)
    };
    let resumed: Vec<(String, TransferStatus)> = outcome
        .statuses
        .into_iter()
        .filter(|(_, status)| {
            matches!(
                status,
                TransferStatus::Searching | TransferStatus::Queued | TransferStatus::Active
            )
        })
        .collect();
    // Immediate UI feedback: flip every resumed row off Paused/Stopped now
    // (see resume_transfer) rather than waiting for the next poll.
    emit_transfer_statuses(&app, &resumed);
    persist_transfer_statuses(
        &state,
        resumed
            .into_iter()
            .map(|(id, status)| (id, transfer_status_key(&status).to_string()))
            .collect(),
    )
    .await;
    let mut to_start = outcome.promoted;
    {
        let manager = state.transfer_manager.read().await;
        for id in outcome.restart_ids {
            if let Some(t) = manager.get_transfer(&id) {
                to_start.push(t.clone());
            }
        }
    }
    start_promoted_downloads(&state, &to_start).await;
    start_queued_discovery(&state, &rediscover).await;
    Ok(())
}

#[ember_macros::command]
pub async fn get_transfer_sources(
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
) -> Result<Vec<crate::types::SourceInfo>, String> {
    let manager = state.transfer_manager.read().await;
    Ok(manager.get_source_details(&transfer_id))
}

/// Clear completed rows: every one, or only those in `transfer_ids`. A listed
/// row that is not completed (any more) is left alone.
#[ember_macros::command]
pub async fn clear_completed(
    state: crate::host::State<'_, AppState>,
    transfer_ids: Option<Vec<String>>,
) -> Result<u32, String> {
    let only = match transfer_ids {
        Some(ids) => {
            check_batch_size(&ids)?;
            Some(ids.into_iter().collect::<std::collections::HashSet<String>>())
        }
        None => None,
    };
    // L1: completed rows have no live network state (their upload/download
    // tasks already returned), so there's nothing for CancelDownload to
    // clean up. Just drop from the manager's completed bucket and delete
    // the on-disk .part file below. This avoids a pointless round-trip
    // through the network command channel for every completed row.
    let mut manager = state.transfer_manager.write().await;
    let mut ids: Vec<String> = Vec::new();
    manager.completed.retain(|t| {
        if t.status == TransferStatus::Completed && only.as_ref().is_none_or(|only| only.contains(&t.id)) {
            ids.push(t.id.clone());
            false
        } else {
            true
        }
    });
    if !ids.is_empty() {
        manager.completed_changed();
    }
    let count = u32::try_from(ids.len()).unwrap_or(u32::MAX);
    // What `TransferManager::remove` forgets with a row: its collection
    // folder, kept past completion on purpose, and its feed folder.
    for id in &ids {
        crate::storage::category_folders::forget(id);
        crate::sharing::feed_downloads::forget(id);
    }
    drop(manager);

    let dl_roots = state.config.read().await.settings.download_roots();

    // One transaction for every row, then the disk cleanup. The per-row loop
    // this replaces had no batch-size cap of its own, so clearing a long
    // completed list issued that many transactions — and that many fsyncs —
    // back to back on the connection mutex the network task also waits on.
    {
        let db = state.db.clone();
        let ids = ids.clone();
        db_blocking(move || {
            if let Err(e) = db.remove_transfers(&ids) {
                tracing::warn!("Failed to clear completed transfers from database: {e}");
            }
        })
        .await;
    }
    // Off the command, and each folder looked at once for the whole list
    // under one budget: a finished download seldom left part files, and one
    // folder at a time per row, a share that does not answer held the list
    // for minutes and a blocking thread for every row.
    let db = state.db.clone();
    crate::host::async_runtime::spawn(async move {
        cleanup_partial_files_many(&db, &dl_roots, &ids).await;
    });
    Ok(count)
}

/// The `.part` archive recovery reads, and the `Temp` folder it writes in,
/// both resolved inside `download_folder`. Blocking.
fn recovery_paths(download_folder: &str, transfer_id: &str) -> Result<(PathBuf, PathBuf), String> {
    use crate::security::filesystem::{ensure_not_reparse, verify_existing_path};
    let allowed = &[download_folder.to_string()];
    let temp = Path::new(download_folder).join("Temp");
    let part = temp.join(format!("{transfer_id}.part"));
    if !part.exists() {
        return Err(coded(
            "transfers_part_file_not_found",
            "Part file not found — download may not have started",
        ));
    }
    let part = verify_existing_path(&part, allowed)
        .map_err(|e| coded_ctx("transfers_part_path_invalid", "Invalid or changed part path", e))?;
    let temp = verify_existing_path(&temp, allowed)
        .map_err(|e| coded_ctx("transfers_temp_path_invalid", "Invalid or changed temp folder", e))?;
    ensure_not_reparse(&temp)
        .map_err(|e| coded_ctx("transfers_temp_path_reparse", "Unsafe temp folder", e))?;
    Ok((part, temp))
}

#[ember_macros::command]
pub async fn recover_archive(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
) -> Result<String, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    static RECOVERY_CONCURRENCY: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    let permit = RECOVERY_CONCURRENCY
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(1)))
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| {
            coded(
                "transfers_recovery_unavailable",
                "Archive recovery unavailable",
            )
        })?;

    let (transfer_info, dl_folders, control) = {
        let (mgr, cfg) = tokio::join!(state.transfer_manager.read(), state.config.read(),);
        let t = mgr
            .get_transfer(&transfer_id)
            .map(|t| (t.file_name.clone(), t.total_size, t.id.clone()));
        (
            t,
            cfg.settings.download_folders(),
            mgr.get_control(&transfer_id),
        )
    };
    let (file_name, file_size, transfer_id_clone) =
        transfer_info.ok_or_else(|| coded("transfers_transfer_not_found", "Transfer not found"))?;

    if !crate::network::ed2k::archive_recovery::is_recoverable_archive(&file_name) {
        return Err(coded(
            "transfers_not_supported_archive",
            "File is not a supported archive format (ZIP, RAR, ACE)",
        ));
    }

    let dl_folder = {
        let id = transfer_id_clone.clone();
        tokio::task::spawn_blocking(move || dl_folders.part_folder_for(&id))
            .await
            .map_err(|e| coded_ctx("transfers_recovery_unavailable", "Archive recovery unavailable", e))?
            .to_string_lossy()
            .into_owned()
    };
    // Off the runtime, as every other look at the download folder is.
    let (canonical_part, canonical_temp) = tokio::task::spawn_blocking({
        let dl_folder = dl_folder.clone();
        move || recovery_paths(&dl_folder, &transfer_id_clone)
    })
    .await
    .map_err(|e| coded_ctx("transfers_recovery_unavailable", "Archive recovery unavailable", e))??;

    let expected_file_hash = {
        let bytes = hex::decode(
            state
                .transfer_manager
                .read()
                .await
                .get_transfer(&transfer_id)
                .map(|transfer| transfer.file_hash.clone())
                .unwrap_or_default(),
        )
        .map_err(|_| coded("transfers_invalid_file_hash", "Invalid transfer hash"))?;
        if bytes.len() != 16 {
            return Err(coded(
                "transfers_invalid_file_hash",
                "Invalid transfer hash",
            ));
        }
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&bytes);
        hash
    };
    let fname = file_name.clone();
    let allowed_for_recovery = vec![dl_folder.clone()];
    let verification_allowed = allowed_for_recovery.clone();
    let recovery_control = control.clone();
    let recovery_cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancellation_for_worker = recovery_cancel.clone();
    enum ArchiveRecoveryJobError {
        PartVerification(anyhow::Error),
        NoVerifiedParts,
        Recovery(anyhow::Error),
    }
    let mut recovery = tokio::task::spawn_blocking(move || {
        // The semaphore belongs to the worker itself, not this IPC future.
        // If the caller is dropped/cancelled, the JoinHandle detaches but the
        // blocking job still retains exclusive recovery ownership until it
        // actually exits.
        let _permit = permit;
        let verified_ranges = verify_recovery_ranges(
            &canonical_part,
            file_size,
            &verification_allowed,
            expected_file_hash,
            recovery_control.as_deref(),
            cancellation_for_worker.as_ref(),
        )
        .map_err(ArchiveRecoveryJobError::PartVerification)?;
        if verified_ranges.is_empty() {
            return Err(ArchiveRecoveryJobError::NoVerifiedParts);
        }
        crate::network::ed2k::archive_recovery::recover_archive(
            &canonical_part,
            &fname,
            &verified_ranges,
            &canonical_temp,
            &allowed_for_recovery,
            recovery_control.as_deref(),
            cancellation_for_worker.as_ref(),
        )
        .map_err(ArchiveRecoveryJobError::Recovery)
    });
    // This ceiling used to wrap `recover_archive` alone, so 130s sat just above
    // its 120s internal budget. Verification now runs inside the same blocking
    // job and MD4-hashes every verified part before recovery's clock even
    // starts, so on a multi-gigabyte archive the old constant expired during
    // verification and recovery became unreachable for exactly the large
    // partials it exists to salvage. Give verification its own allowance,
    // derived from the file size at a deliberately pessimistic floor throughput.
    const VERIFY_FLOOR_BYTES_PER_SEC: u64 = 20 * 1024 * 1024;
    let verify_allowance =
        std::time::Duration::from_secs((file_size / VERIFY_FLOOR_BYTES_PER_SEC).clamp(30, 15 * 60));
    let job_timeout = verify_allowance
        + crate::network::ed2k::archive_recovery::RECOVERY_WALL_TIME
        + std::time::Duration::from_secs(10);
    let recovery_result = match tokio::time::timeout(job_timeout, &mut recovery).await {
        Ok(result) => result,
        Err(_) => {
            // `spawn_blocking` cannot be aborted. Cancel the recovery-local
            // flag and retain the semaphore permit in a reaper task until
            // the worker exits, so a second recovery never overlaps this
            // one and the live download control remains untouched.
            recovery_cancel.store(true, std::sync::atomic::Ordering::Release);
            tokio::spawn(async move {
                if let Err(error) = recovery.await {
                    tracing::warn!(
                        "Timed-out archive recovery task failed while draining: {error}"
                    );
                }
            });
            return Err(coded(
                "transfers_recovery_timed_out",
                "Archive recovery timed out",
            ));
        }
    };
    let result = recovery_result
        .map_err(|e| coded_ctx("transfers_recovery_task_failed", "Recovery task failed", e))?;
    let result = match result {
        Ok(result) => result,
        Err(ArchiveRecoveryJobError::PartVerification(error)) => {
            return Err(coded_ctx(
                "transfers_part_verify_failed",
                "Part verification failed",
                error,
            ));
        }
        Err(ArchiveRecoveryJobError::NoVerifiedParts) => {
            return Err(coded(
                "transfers_no_parts_for_recovery",
                "No completed parts available for recovery",
            ));
        }
        Err(ArchiveRecoveryJobError::Recovery(error)) => {
            return Err(coded_ctx(
                "transfers_recovery_failed",
                "Recovery failed",
                error,
            ));
        }
    };

    Ok(result.to_string_lossy().to_string())
}

#[cfg(test)]
// `await_holding_lock` fires on `test_registry_lock`, held across the awaits on
// purpose: it serialises tests that swap the process-global approved-root
// registry, and the window it has to cover is exactly the asynchronous cleanup
// under test. Dropping it sooner would reintroduce the race it exists to
// prevent. These are `#[tokio::test]`s on the current-thread runtime, so there
// is no executor thread for the guard to strand.
#[allow(clippy::await_holding_lock)]
mod ipc_lifecycle_tests {
    use super::*;

    /// A link names people and no first peer, and the network task takes the
    /// others only beside one.
    #[test]
    fn a_download_without_a_peer_starts_from_the_first_of_the_others() {
        let others = vec![("8.8.8.8".to_string(), 4662), ("9.9.9.9".to_string(), 5000)];
        let first = |ip: &str, port| first_peer_of(ip.to_string(), port, &others);
        assert_eq!(first("", 0), others[0]);
        assert_eq!(first("0.0.0.0", 4662), others[0]);
        assert_eq!(first("1.1.1.1", 4662), ("1.1.1.1".to_string(), 4662));
        assert_eq!(first_peer_of(String::new(), 0, &[]), (String::new(), 0));
    }

    #[test]
    fn one_budget_rejects_n_plus_one_for_every_admission_source() {
        assert!(budget_allows(MAX_PENDING_DOWNLOADS - 1, 0, &[1],));
        // A direct request racing a collection/deep-link batch is serialized;
        // whichever owns the final slot wins and the combined N+1 transaction
        // is rejected by this shared predicate.
        assert!(!budget_allows(MAX_PENDING_DOWNLOADS - 1, 0, &[1, 1],));
    }

    #[test]
    fn aggregate_remaining_bytes_are_saturating_and_bounded() {
        assert!(budget_allows(0, MAX_PENDING_REMAINING_BYTES - 1, &[1],));
        assert!(!budget_allows(0, MAX_PENDING_REMAINING_BYTES - 1, &[2],));
        assert!(!budget_allows(0, u64::MAX, &[u64::MAX]));
    }

    #[test]
    fn primary_source_rejects_pure_ipv6_before_admission() {
        let error = normalize_primary_peer_ip("2001:db8::1".to_string())
            .expect_err("pure IPv6 eD2K sources are unsupported");
        assert!(error.contains("IPv6 primary sources are not supported"));
        assert_eq!(
            normalize_primary_peer_ip("::ffff:203.0.113.7".to_string()).unwrap(),
            "203.0.113.7"
        );
    }

    fn approved_download_folder(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "ember-cleanup-{}-{}-{name}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = base.join("downloads");
        let data = base.join("data");
        std::fs::create_dir_all(root.join("Temp")).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let root_s = root.to_string_lossy().into_owned();
        crate::security::filesystem::initialize_approved_roots(
            &data,
            std::slice::from_ref(&root_s),
        )
        .unwrap();
        (root, base)
    }

    fn test_db(base: &std::path::Path) -> Arc<Database> {
        std::fs::create_dir_all(base.join("data")).unwrap();
        Arc::new(Database::open_at(&base.join("data").join("ember.db")).unwrap())
    }

    #[test]
    fn recovery_paths_stay_in_the_approved_download_folder() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (root, base) = approved_download_folder("recovery-paths");
        let root_s = root.to_string_lossy().into_owned();
        let id = uuid::Uuid::new_v4().to_string();
        let missing = recovery_paths(&root_s, &id).unwrap_err();
        assert!(missing.contains("transfers_part_file_not_found"), "{missing}");

        let part = root.join("Temp").join(format!("{id}.part"));
        std::fs::write(&part, b"PK").unwrap();
        let (found, temp) = recovery_paths(&root_s, &id).unwrap();
        assert_eq!(found, part.canonicalize().unwrap());
        assert_eq!(temp, root.join("Temp").canonicalize().unwrap());

        let elsewhere = base.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("Temp")).unwrap();
        std::fs::write(elsewhere.join("Temp").join(format!("{id}.part")), b"PK").unwrap();
        assert!(recovery_paths(&elsewhere.to_string_lossy(), &id).is_err(), "never approved");
        let _ = std::fs::remove_dir_all(base);
    }

    #[tokio::test]
    async fn cancel_cleanup_deletes_part_and_part_met() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (root, base) = approved_download_folder("both");
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let temp = root.join("Temp");
        let part = temp.join(format!("{transfer_id}.part"));
        let met = temp.join(format!("{transfer_id}.part.met"));
        std::fs::write(&part, b"partial-bytes").unwrap();
        std::fs::write(&met, b"met").unwrap();

        let db = test_db(&base);
        super::cleanup_partial_files(&db, &[root.to_string_lossy().into_owned()], &transfer_id)
            .await;

        assert!(!part.exists(), ".part must be deleted on cancel cleanup");
        assert!(!met.exists(), ".part.met must be deleted on cancel cleanup");
        let _ = std::fs::remove_dir_all(base);
    }

    /// An earlier download folder still holding a download, and the current
    /// one, both approved.
    fn approved_old_and_new_folders(
        name: &str,
    ) -> (crate::storage::part_folders::DownloadFolders, std::path::PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "ember-moved-{}-{}-{name}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let old = base.join("old");
        let new = base.join("new");
        let data = base.join("data");
        for dir in [old.join("Temp"), new.join("Temp"), data.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let folders = crate::storage::part_folders::DownloadFolders::new(
            &new.to_string_lossy(),
            &[old.to_string_lossy().into_owned()],
        );
        crate::security::filesystem::initialize_approved_roots(&data, &folders.roots()).unwrap();
        (folders, base)
    }

    #[tokio::test]
    async fn cancel_cleanup_reaches_a_part_left_in_an_earlier_download_folder() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("cancel");
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let part = folders.previous[0]
            .join("Temp")
            .join(format!("{transfer_id}.part"));
        std::fs::write(&part, b"partial-bytes").unwrap();
        std::fs::write(part.with_extension("part.met"), b"met").unwrap();

        let db = test_db(&base);
        super::cleanup_partial_files(&db, &folders.roots(), &transfer_id).await;

        assert!(!part.exists());
        assert!(!part.with_extension("part.met").exists());
        let _ = std::fs::remove_dir_all(base);
    }

    /// Clear Completed cleans every listed download from each folder in one
    /// pass, leaving other downloads' part files alone.
    #[tokio::test]
    async fn clearing_many_finished_rows_cleans_each_folder_once_for_all() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("clear");
        let (a, b, kept) = (
            uuid::Uuid::new_v4().to_string(),
            uuid::Uuid::new_v4().to_string(),
            uuid::Uuid::new_v4().to_string(),
        );
        let in_old = |id: &str| folders.previous[0].join("Temp").join(format!("{id}.part"));
        let in_new = |id: &str| folders.current.join("Temp").join(format!("{id}.part.met"));
        for path in [in_old(&a), in_new(&b), in_old(&kept)] {
            std::fs::write(path, b"x").unwrap();
        }

        let db = test_db(&base);
        let ids = [a.clone(), b.clone(), "not-a-uuid".to_string()];
        super::cleanup_partial_files_many(&db, &folders.roots(), &ids).await;

        assert!(!in_old(&a).exists());
        assert!(!in_new(&b).exists());
        assert!(in_old(&kept).exists(), "a download not cleared keeps its part files");
        let _ = std::fs::remove_dir_all(base);
    }

    /// One download whose files stay held does not keep the rest of the batch
    /// from being cleaned, and only what was not cleaned is left for later.
    #[tokio::test]
    async fn a_batch_cleanup_leaves_only_the_unfinished_for_later() {
        let ids: Vec<String> = (0..PARTIAL_CLEANUP_CONCURRENCY * 2).map(|i| format!("id{i}")).collect();
        let cleanups: Vec<_> = ids
            .iter()
            .map(|id| {
                let held = if id == "id0" { 60_000 } else { 50 };
                (id.as_str(), async move {
                    tokio::time::sleep(std::time::Duration::from_millis(held)).await;
                })
            })
            .collect();
        let started = std::time::Instant::now();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(400);
        let unfinished = clean_ids_until(cleanups, deadline).await;
        assert_eq!(unfinished, ["id0"]);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    /// The Add web mirror dialog's counts, and its refused lines handed back
    /// whole so a corrected one is the address the user typed.
    #[test]
    fn adding_web_mirrors_counts_each_line_and_echoes_refused_ones_whole() {
        use crate::network::ed2k::web_sources::MAX_WEB_SOURCES_PER_FILE;
        let hash: [u8; 16] = *uuid::Uuid::new_v4().as_bytes();
        let long_refused = format!("ftp://mirror.example/{}", "a".repeat(400));
        let mut lines: Vec<String> = (0..MAX_WEB_SOURCES_PER_FILE + 2)
            .map(|i| format!("https://m{i}.example/file"))
            .collect();
        lines.push("  https://m0.example/file#again  ".to_string());
        lines.push("   ".to_string());
        lines.push(long_refused.clone());
        lines.push("http://user:pass@m9.example/file".to_string());

        let (result, registered) = register_web_source_lines(hash, &lines);
        assert_eq!(result.added as usize, MAX_WEB_SOURCES_PER_FILE);
        assert_eq!(registered.added.len(), MAX_WEB_SOURCES_PER_FILE);
        assert_eq!(result.already, 1, "the same mirror twice in one paste");
        assert_eq!(result.over_limit, 2);
        assert_eq!(result.refused, [long_refused, "http://user:pass@m9.example/file".to_string()]);

        let (again, _) = register_web_source_lines(hash, &lines[..1]);
        assert_eq!((again.added, again.already), (0, 1), "a mirror already in use");
        crate::network::ed2k::web_sources::forget(&hash);
    }

    /// Resume is offered on a failed row only while its `.part` is there, in
    /// whichever download folder holds it.
    #[test]
    fn a_failed_partial_is_found_in_any_download_folder() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("failed-partial");
        let roots = folders.roots();
        let (old, gone) = (
            uuid::Uuid::new_v4().to_string(),
            uuid::Uuid::new_v4().to_string(),
        );
        let old_part = folders.previous[0].join("Temp").join(format!("{old}.part"));
        std::fs::write(old_part, b"x").unwrap();
        let gone_met = folders.current.join("Temp").join(format!("{gone}.part.met"));
        std::fs::write(gone_met, b"x").unwrap();

        assert_eq!(failed_partial_on_disk(&roots, &old), Some(true));
        assert_eq!(
            failed_partial_on_disk(&roots, &gone),
            Some(false),
            "a `.part.met` alone has no bytes to resume"
        );
        assert_eq!(failed_partial_on_disk(&roots, "not-a-uuid"), Some(false));
        let _ = std::fs::remove_dir_all(base);
    }

    /// A finished download whose `.part` could not be removed after its
    /// cross-volume copy (an upload held it open) leaves a full-size orphan in
    /// the earlier folder, which startup only forgets once it holds none.
    #[tokio::test]
    async fn the_startup_sweep_removes_orphans_from_earlier_download_folders_too() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("sweep");
        let db = crate::storage::database::Database::open_at(&base.join("data").join("ember.db"))
            .unwrap();
        let old_temp = folders.previous[0].join("Temp");
        let new_temp = folders.current.join("Temp");
        let (orphan, live) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let orphans = [
            old_temp.join(format!("{orphan}.part")),
            old_temp.join(format!("{orphan}.part.met")),
            new_temp.join(format!("{orphan}.part")),
        ];
        for file in &orphans {
            std::fs::write(file, b"finished bytes").unwrap();
        }
        let owned = old_temp.join(format!("{live}.part"));
        std::fs::write(&owned, b"unfinished").unwrap();
        let known: std::collections::HashSet<String> = [live.to_string()].into();

        super::sweep_orphan_part_files(
            &folders.roots(),
            &known,
            &db,
            std::time::UNIX_EPOCH,
            super::OrphanDisposal::Delete,
        )
        .await;
        for file in &orphans {
            assert!(
                file.exists(),
                "written since the snapshot, so possibly a download accepted after it: {}",
                file.display()
            );
        }

        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        super::sweep_orphan_part_files(
            &folders.roots(),
            &known,
            &db,
            later,
            super::OrphanDisposal::Delete,
        )
        .await;
        for file in &orphans {
            assert!(!file.exists(), "{}", file.display());
        }
        assert!(owned.exists(), "a download still in the list keeps its part");
        drop(db);
        let _ = std::fs::remove_dir_all(base);
    }

    #[tokio::test]
    async fn a_failed_partial_left_in_an_earlier_folder_is_kept_in_the_current_downloads() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("preserve");
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let part = folders.previous[0]
            .join("Temp")
            .join(format!("{transfer_id}.part"));
        std::fs::write(&part, b"partial-bytes").unwrap();

        super::preserve_failed_partial(&folders, &transfer_id, "movie.mkv")
            .await
            .unwrap();

        let kept = folders.current.join("Downloads").join("movie.mkv.part");
        assert_eq!(std::fs::read(&kept).unwrap(), b"partial-bytes");
        assert!(!part.exists());
        let _ = std::fs::remove_dir_all(base);
    }

    fn error_code(error: &str) -> String {
        serde_json::from_str::<serde_json::Value>(error).unwrap()["code"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// Remove from List deletes a failed download's part files only once its
    /// bytes are safe in Downloads; otherwise nothing is touched — not the
    /// `.part`, not the `.part.met` resuming needs — and the UI is told why.
    #[tokio::test]
    async fn a_failed_partial_that_cannot_be_preserved_is_kept() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("unpreservable");
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let part = folders.previous[0]
            .join("Temp")
            .join(format!("{transfer_id}.part"));
        std::fs::write(&part, b"partial-bytes").unwrap();
        std::fs::write(part.with_extension("part.met"), b"met").unwrap();
        std::fs::write(folders.current.join("Downloads"), b"a file where the folder goes").unwrap();

        let error = super::preserve_failed_partial(&folders, &transfer_id, "movie.mkv")
            .await
            .unwrap_err();
        assert_eq!(error_code(&error), "transfers_preserve_partial_failed");
        assert_eq!(std::fs::read(&part).unwrap(), b"partial-bytes");
        assert_eq!(std::fs::read(part.with_extension("part.met")).unwrap(), b"met");

        let held = uuid::Uuid::new_v4().to_string();
        let volume = base.join("unplugged");
        let offline = volume.join("ember");
        let with_offline = crate::storage::part_folders::DownloadFolders::new(
            &folders.current.to_string_lossy(),
            &[offline.to_string_lossy().into_owned()],
        );
        crate::storage::part_folders::note_located(&held, &offline);
        crate::storage::part_folders::simulate_unplugged(&volume, true);
        let preserved = super::preserve_failed_partial(&with_offline, &held, "movie.mkv").await;
        let unrelated = uuid::Uuid::new_v4().to_string();
        let not_there =
            super::preserve_failed_partial(&with_offline, &unrelated, "movie.mkv").await;
        crate::storage::part_folders::simulate_unplugged(&volume, false);
        assert_eq!(
            preserved,
            Ok(true),
            "its bytes are on a drive that is not there: the row may go, the files stay untouched"
        );
        assert_eq!(
            not_there,
            Ok(false),
            "a drive this download was never on leaves nothing to keep"
        );
        let _ = std::fs::remove_dir_all(base);
    }

    /// Regression, one download folder: Remove from List on a failed
    /// download keeps its bytes as before; with the folder unreachable it is
    /// refused with a reason instead of silently doing nothing.
    #[tokio::test]
    async fn remove_from_list_on_a_failed_download_with_one_folder() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (root, base) = approved_download_folder("single-preserve");
        let folders =
            crate::storage::part_folders::DownloadFolders::new(&root.to_string_lossy(), &[]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let part = root.join("Temp").join(format!("{transfer_id}.part"));
        std::fs::write(&part, b"partial-bytes").unwrap();
        std::fs::write(part.with_extension("part.met"), b"met").unwrap();

        super::preserve_failed_partial(&folders, &transfer_id, "song.mp3")
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(root.join("Downloads").join("song.mp3.part")).unwrap(),
            b"partial-bytes"
        );
        assert!(!part.exists());
        super::preserve_failed_partial(&folders, &uuid::Uuid::new_v4().to_string(), "x")
            .await
            .unwrap();

        let unplugged = uuid::Uuid::new_v4().to_string();
        crate::storage::part_folders::simulate_unplugged(&root, true);
        let unreachable = super::preserve_failed_partial(&folders, &unplugged, "song.mp3").await;
        crate::storage::part_folders::simulate_unplugged(&root, false);
        assert_eq!(unreachable, Ok(true), "an unplugged download folder no longer blocks removal");
        let _ = std::fs::remove_dir_all(base);
    }

    /// With the folder for finished files on a drive that is away, a failed
    /// download is kept beside its `.part` and its row can go.
    #[tokio::test]
    async fn a_failed_partial_is_kept_beside_its_part_while_the_finished_folder_is_away() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (root, base) = approved_download_folder("finished-away");
        let finished = base.join("finished-drive");
        let folders = crate::storage::part_folders::DownloadFolders {
            completed: Some(finished.clone()),
            ..crate::storage::part_folders::DownloadFolders::new(&root.to_string_lossy(), &[])
        };
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let part = root.join("Temp").join(format!("{transfer_id}.part"));
        std::fs::write(&part, b"partial-bytes").unwrap();

        crate::storage::part_folders::simulate_unplugged(&finished, true);
        let kept = super::preserve_failed_partial(&folders, &transfer_id, "song.mp3").await;
        crate::storage::part_folders::simulate_unplugged(&finished, false);
        assert!(kept.is_ok(), "{kept:?}");
        assert_eq!(std::fs::read(root.join("Downloads").join("song.mp3.part")).unwrap(), b"partial-bytes");
        assert!(!part.exists());
        let _ = std::fs::remove_dir_all(base);
    }

    /// Cancelling a download held for an unplugged drive removes its part
    /// files once the drive is back, and keeps the folder known till then.
    #[tokio::test]
    async fn cancelling_a_held_download_cleans_its_drive_once_it_is_back() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-held-cancel-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let (current, volume) = (base.join("current"), base.join("unplugged"));
        let held_in = volume.join("ember");
        for dir in [current.join("Temp"), held_in.join("Temp"), base.join("data")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let folders = crate::storage::part_folders::DownloadFolders::new(
            &current.to_string_lossy(),
            &[held_in.to_string_lossy().into_owned()],
        );
        crate::security::filesystem::initialize_approved_roots(&base.join("data"), &folders.roots())
            .unwrap();
        let db = test_db(&base);
        let held = uuid::Uuid::new_v4().to_string();
        let elsewhere = uuid::Uuid::new_v4().to_string();
        let part = held_in.join("Temp").join(format!("{held}.part"));
        std::fs::write(&part, b"progress").unwrap();
        crate::storage::part_folders::note_located(&held, &held_in);

        crate::storage::part_folders::simulate_unplugged(&volume, true);
        super::cleanup_partial_files(&db, &folders.roots(), &held).await;
        super::cleanup_partial_files(&db, &folders.roots(), &elsewhere).await;
        crate::storage::part_folders::simulate_unplugged(&volume, false);
        assert!(part.exists(), "nothing could be removed from a drive that is not there");
        let deferred = db.deferred_file_removals().unwrap();
        assert_eq!(deferred.len(), 2, "{deferred:?}");
        assert!(
            deferred.iter().all(|(path, _)| path.contains(&held)),
            "only a download that may be on the drive leaves anything to do"
        );

        crate::storage::deferred_removals::retry(&db, &folders);
        assert!(!part.exists(), "removed once the drive is back");
        assert!(db.deferred_file_removals().unwrap().is_empty());
        drop(db);
        let _ = std::fs::remove_dir_all(base);
    }

    /// A share's clock can date a file this run just wrote before the
    /// snapshot; the sweep goes by what this run knows, not by dates.
    #[tokio::test]
    async fn the_startup_sweep_never_removes_a_part_this_run_knows() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("known");
        let db = test_db(&base);
        let started_after_snapshot = uuid::Uuid::new_v4().to_string();
        crate::storage::part_folders::note_located(&started_after_snapshot, &folders.current);
        let part = folders
            .current
            .join("Temp")
            .join(format!("{started_after_snapshot}.part"));
        std::fs::write(&part, b"fresh").unwrap();
        let room = format!("ember-xfer-{}", "ab".repeat(16));
        crate::storage::part_folders::note_part_owner(&room);
        let room_part = folders.current.join("Temp").join(format!("{room}.part"));
        std::fs::write(&room_part, b"fresh").unwrap();

        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        super::sweep_orphan_part_files(
            &folders.roots(),
            &Default::default(),
            &db,
            later,
            super::OrphanDisposal::Delete,
        )
        .await;
        assert!(part.exists());
        assert!(room_part.exists());
        drop(db);
        let _ = std::fs::remove_dir_all(base);
    }

    /// One row that will not read is a download whose part file the sweep
    /// cannot tell from an orphan, so it removes nothing at all.
    #[tokio::test]
    async fn the_startup_sweep_removes_nothing_when_the_downloads_are_unreadable() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("unreadable-rows");
        let db = test_db(&base);
        rusqlite::Connection::open(base.join("data").join("ember.db"))
            .unwrap()
            .execute(
                "INSERT INTO transfers (
                    id, file_name, file_hash, peer_id, peer_name, direction, status,
                    progress, speed, total_size, transferred, started_at, priority, category
                 ) VALUES (x'FF', 'a.bin', ?1, '', '', 'download', 'paused', 0, 0, 10, 0, 1, 'normal', '')",
                [&"11".repeat(16)],
            )
            .unwrap();
        assert!(db.incomplete_downloads_owning_partials().is_err());

        let part = folders
            .current
            .join("Temp")
            .join(format!("{}.part", uuid::Uuid::new_v4()));
        std::fs::write(&part, b"progress").unwrap();
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        for disposal in [
            super::OrphanDisposal::Delete,
            super::OrphanDisposal::SetAside { since: chrono::Utc::now().timestamp() },
        ] {
            let complete = super::sweep_orphan_part_files(
                &folders.roots(),
                &Default::default(),
                &db,
                later,
                disposal,
            )
            .await;
            assert!(!complete);
            assert!(part.exists());
        }
        drop(db);
        let _ = std::fs::remove_dir_all(base);
    }

    /// The set-aside folders a sweep made in `temp`.
    fn set_aside_folders(temp: &Path) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(temp)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_dir()
                    && path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with("orphaned-"))
            })
            .collect()
    }

    /// A replaced database lists none of the downloads still in progress, so
    /// their part files are moved aside, not deleted, and an ordinary sweep
    /// afterwards leaves them there.
    #[tokio::test]
    async fn after_the_database_was_replaced_the_startup_sweep_sets_orphans_aside() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("set-aside");
        let db = test_db(&base);
        let new_temp = folders.current.join("Temp");
        let old_temp = folders.previous[0].join("Temp");
        let (unlisted, listed) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let unlisted_files = [
            new_temp.join(format!("{unlisted}.part")),
            new_temp.join(format!("{unlisted}.part.met")),
            old_temp.join(format!("{unlisted}.part")),
        ];
        for file in &unlisted_files {
            std::fs::write(file, b"progress").unwrap();
        }
        let owned = new_temp.join(format!("{listed}.part"));
        std::fs::write(&owned, b"unfinished").unwrap();
        let room_part = new_temp.join(format!("ember-xfer-{}.part", "cd".repeat(16)));
        std::fs::write(&room_part, b"room").unwrap();
        let known: std::collections::HashSet<String> = [listed.to_string()].into();

        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        let complete = super::sweep_orphan_part_files(
            &folders.roots(),
            &known,
            &db,
            later,
            super::OrphanDisposal::SetAside {
                since: chrono::Utc::now().timestamp(),
            },
        )
        .await;

        assert!(complete);
        for file in &unlisted_files {
            assert!(!file.exists(), "{}", file.display());
            let temp = file.parent().unwrap();
            let aside = set_aside_folders(temp);
            assert_eq!(aside.len(), 1, "{aside:?}");
            let kept = aside[0].join(file.file_name().unwrap());
            assert_eq!(std::fs::read(&kept).unwrap(), b"progress", "{}", kept.display());
        }
        assert!(owned.exists(), "a download still in the list keeps its part where it is");
        assert!(!room_part.exists(), "a room transfer never outlives the run that started it");

        super::sweep_orphan_part_files(
            &folders.roots(),
            &known,
            &db,
            later,
            super::OrphanDisposal::Delete,
        )
        .await;
        let aside = set_aside_folders(&new_temp);
        assert!(aside[0].join(format!("{unlisted}.part")).exists());
        assert!(aside[0].join(format!("{unlisted}.part.met")).exists());
        drop(db);
        let _ = std::fs::remove_dir_all(base);
    }

    /// Each launch of one replacement sets aside into the same folder, so a
    /// `.part.met` that could only be moved later joins its `.part`, and what
    /// is already there is never replaced.
    #[tokio::test]
    async fn a_later_sweep_sets_aside_beside_what_an_earlier_one_moved_without_replacing_it() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("set-aside-later");
        let db = test_db(&base);
        let temp = folders.current.join("Temp");
        let orphan = uuid::Uuid::new_v4();
        let (part, met) = (
            temp.join(format!("{orphan}.part")),
            temp.join(format!("{orphan}.part.met")),
        );
        std::fs::write(&part, b"progress").unwrap();
        let disposal = super::OrphanDisposal::SetAside {
            since: chrono::Utc::now().timestamp() - 3600,
        };
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        let (roots, known) = (folders.roots(), std::collections::HashSet::new());
        let sweep = || super::sweep_orphan_part_files(&roots, &known, &db, later, disposal);

        assert!(sweep().await);
        std::fs::write(&met, b"metadata").unwrap();
        assert!(sweep().await);
        let aside = set_aside_folders(&temp);
        assert_eq!(aside.len(), 1, "{aside:?}");
        let (kept_part, kept_met) = (
            aside[0].join(format!("{orphan}.part")),
            aside[0].join(format!("{orphan}.part.met")),
        );
        assert_eq!(std::fs::read(&kept_part).unwrap(), b"progress");
        assert_eq!(std::fs::read(&kept_met).unwrap(), b"metadata");

        std::fs::write(&part, b"another").unwrap();
        assert!(!sweep().await, "a name already set aside is not replaced");
        assert_eq!(std::fs::read(&part).unwrap(), b"another");
        assert_eq!(std::fs::read(&kept_part).unwrap(), b"progress");
        drop(db);
        let _ = std::fs::remove_dir_all(base);
    }

    /// Orphans are set aside from the moment the database is about to be
    /// replaced until a sweep has reached every download folder, so one that
    /// was not there then is not swept by deletion when it comes back.
    #[tokio::test]
    async fn orphans_are_set_aside_until_a_sweep_reaches_every_download_folder() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("set-aside-marker");
        let data = base.join("data");
        let db = test_db(&base);
        use super::OrphanDisposal;
        let set_aside =
            |disposal: OrphanDisposal| matches!(disposal, OrphanDisposal::SetAside { .. });

        assert_eq!(OrphanDisposal::at_startup(&data, false), OrphanDisposal::Delete);
        assert!(
            set_aside(OrphanDisposal::at_startup(&data, true)),
            "a launch that replaced the database sets aside even without the marker"
        );
        assert_eq!(OrphanDisposal::at_startup(&data, false), OrphanDisposal::Delete);
        OrphanDisposal::record_database_replacement(&data).unwrap();
        let disposal = OrphanDisposal::at_startup(&data, false);
        assert!(set_aside(disposal), "a launch that ended after the replacement still counts");
        assert_eq!(OrphanDisposal::at_startup(&data, true), disposal);

        let mut roots = folders.roots();
        roots.push(base.join("unplugged").to_string_lossy().into_owned());
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        let complete =
            super::sweep_orphan_part_files(&roots, &Default::default(), &db, later, disposal).await;
        assert!(!complete, "a download folder that is not there was not swept");
        assert!(set_aside(OrphanDisposal::at_startup(&data, false)));
        let complete = super::sweep_orphan_part_files(
            &folders.roots(),
            &Default::default(),
            &db,
            later,
            disposal,
        )
        .await;
        assert!(complete);

        OrphanDisposal::set_aside_finished(&data);
        assert_eq!(OrphanDisposal::at_startup(&data, false), OrphanDisposal::Delete);
        drop(db);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn orphans_are_removed_again_once_the_replacement_is_two_weeks_old() {
        let data = std::env::temp_dir().join(format!(
            "ember-set-aside-bound-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&data).unwrap();
        use super::OrphanDisposal;
        let marker = data.join(super::SET_ASIDE_ORPHANS_MARKER);
        let now = chrono::Utc::now().timestamp();

        let recent = now - 13 * 24 * 60 * 60;
        std::fs::write(&marker, format!("{recent}\n")).unwrap();
        assert_eq!(
            OrphanDisposal::at_startup(&data, false),
            OrphanDisposal::SetAside { since: recent }
        );

        std::fs::write(&marker, format!("{}\n", now - 15 * 24 * 60 * 60)).unwrap();
        assert_eq!(OrphanDisposal::at_startup(&data, false), OrphanDisposal::Delete);
        assert!(!marker.exists(), "the marker is dropped with the bound");

        std::fs::write(&marker, b"").unwrap();
        assert!(
            matches!(
                OrphanDisposal::at_startup(&data, false),
                OrphanDisposal::SetAside { since } if since >= now - 60
            ),
            "an empty marker from an earlier build counts from when it was written"
        );
        let _ = std::fs::remove_dir_all(data);
    }

    #[test]
    fn reveal_finds_a_download_still_in_an_earlier_folder() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (folders, base) = approved_old_and_new_folders("reveal");
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let part = folders.previous[0]
            .join("Temp")
            .join(format!("{transfer_id}.part"));
        std::fs::write(&part, b"partial-bytes").unwrap();
        let transfer: Transfer = serde_json::from_value(serde_json::json!({
            "id": transfer_id,
            "file_name": "movie.mkv",
            "file_hash": hex::encode([0x5A; 16]),
            "peer_id": "",
            "peer_name": "",
            "direction": "download",
            "status": "paused",
            "progress": 0.0,
            "speed": 0,
            "total_size": 13,
            "transferred": 0,
            "started_at": 0,
        }))
        .unwrap();

        let revealed = super::resolve_transfer_reveal_path(&transfer, &folders).unwrap();
        assert_eq!(revealed, part.canonicalize().unwrap());
        let _ = std::fs::remove_dir_all(base);
    }

    /// Changing the download folder drops the old one from the approved roots
    /// once no part file is left in it, but what finished there is still the
    /// user's download and Open / Show in folder must still reach it.
    #[test]
    fn reveal_finds_a_finished_download_in_a_folder_that_is_no_longer_approved() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (root, base) = approved_download_folder("replaced-folder");
        let finished = base.join("old").join("Downloads").join("movie (1).mkv");
        std::fs::create_dir_all(finished.parent().unwrap()).unwrap();
        std::fs::write(&finished, b"finished-bytes").unwrap();
        let mut transfer: Transfer = serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "file_name": "movie.mkv",
            "file_hash": hex::encode([0x5B; 16]),
            "peer_id": "",
            "peer_name": "",
            "direction": "download",
            "status": "completed",
            "progress": 100.0,
            "speed": 0,
            "total_size": 14,
            "transferred": 14,
            "started_at": 0,
        }))
        .unwrap();
        transfer.completed_path = Some(finished.to_string_lossy().into_owned());
        let folders =
            crate::storage::part_folders::DownloadFolders::new(&root.to_string_lossy(), &[]);

        let revealed = super::resolve_transfer_reveal_path(&transfer, &folders).unwrap();
        assert_eq!(revealed, finished.canonicalize().unwrap());
        let _ = std::fs::remove_dir_all(base);
    }

    /// Outside the approved roots only the landing folder Ember wrote into
    /// vouches for a recorded path, so anything not directly inside a folder of
    /// that name stays refused.
    #[test]
    fn a_recorded_file_outside_the_roots_must_sit_directly_in_its_landing_folder() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (root, base) = approved_download_folder("landing");
        let roots = [root.to_string_lossy().into_owned()];
        let old = base.join("old");
        let direct = old.join("Chat Files").join("photo.jpg");
        let nested = old.join("Chat Files").join("sub").join("photo.jpg");
        let elsewhere = old.join("Documents").join("photo.jpg");
        for file in [&direct, &nested, &elsewhere] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, b"jpeg").unwrap();
        }
        let verify = |path: &std::path::Path, landing: &str| {
            crate::security::filesystem::verify_recorded_file(path, &roots, landing)
        };

        assert_eq!(
            verify(&direct, "Chat Files").unwrap(),
            direct.canonicalize().unwrap()
        );
        assert!(verify(&direct, "Downloads").is_err());
        assert!(verify(&nested, "Chat Files").is_err());
        assert!(verify(&elsewhere, "Chat Files").is_err());
        let climbed_out = old.join("Chat Files").join("..").join("Documents").join("photo.jpg");
        assert!(verify(&climbed_out, "Chat Files").is_err());
        assert!(verify(&old.join("Chat Files").join("missing.jpg"), "Chat Files").is_err());
        let _ = std::fs::remove_dir_all(base);
    }

    /// A download filed under a category finishes in a folder inside
    /// Downloads, and must still open once its download folder is an old one —
    /// but no deeper than a category folder can be, and never by climbing out.
    #[test]
    fn a_recorded_download_may_sit_in_a_category_folder_inside_downloads() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (root, base) = approved_download_folder("category-landing");
        let roots = [root.to_string_lossy().into_owned()];
        let downloads = base.join("old").join("Downloads");
        let filed = downloads.join("Video").join("TV Series").join("episode.mkv");
        let too_deep = (0..=crate::storage::category_folders::MAX_DEPTH)
            .fold(downloads.clone(), |dir, level| dir.join(format!("l{level}")))
            .join("episode.mkv");
        let beside = base.join("old").join("Documents").join("episode.mkv");
        for file in [&filed, &too_deep, &beside] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, b"mkv").unwrap();
        }
        let max = crate::storage::category_folders::MAX_DEPTH;
        let verify = |path: &std::path::Path| {
            crate::security::filesystem::verify_recorded_file_nested(path, &roots, "Downloads", max)
        };

        assert_eq!(verify(&filed).unwrap(), filed.canonicalize().unwrap());
        assert!(verify(&too_deep).is_err(), "deeper than a category and collection folder can be");
        assert!(verify(&beside).is_err());
        let climbed_out = downloads.join("Video").join("..").join("..").join("Documents").join("episode.mkv");
        assert!(verify(&climbed_out).is_err());
        assert!(
            crate::security::filesystem::verify_recorded_file(&filed, &roots, "Downloads").is_err(),
            "the plain check still wants the file directly in Downloads"
        );
        let _ = std::fs::remove_dir_all(base);
    }

    #[tokio::test]
    async fn cancel_cleanup_deletes_part_met_when_part_is_already_gone() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let (root, base) = approved_download_folder("met-only");
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let met = root.join("Temp").join(format!("{transfer_id}.part.met"));
        std::fs::write(&met, b"met").unwrap();

        let db = test_db(&base);
        super::cleanup_partial_files(&db, &[root.to_string_lossy().into_owned()], &transfer_id)
            .await;

        assert!(!met.exists(), ".part.met must still be deleted if .part is missing");
        let _ = std::fs::remove_dir_all(base);
    }

    /// Resume looks for the finished file of a download that may have finished
    /// onto a drive that was away, and starts over only one that is nowhere.
    #[test]
    fn a_download_that_may_be_finished_is_not_started_over() {
        let base = std::env::temp_dir().join(format!("ember-may-be-finished-{}", uuid::Uuid::new_v4()));
        let finished = base.join("Finished");
        std::fs::create_dir_all(&finished).unwrap();
        std::fs::create_dir_all(base.join("dl")).unwrap();
        std::fs::write(finished.join("film (1).mkv"), b"four").unwrap();
        std::fs::write(finished.join("other.mkv"), b"another size").unwrap();
        let folders = |completed: std::path::PathBuf| crate::storage::part_folders::DownloadFolders {
            current: base.join("dl"),
            previous: Vec::new(),
            temp: None,
            completed: Some(completed),
            previous_completed: Vec::new(),
        };
        let rows = || ["film", "other", "gone"].map(|id| (id.to_string(), format!("{id}.mkv"), 4)).to_vec();
        let held = |folders| {
            let held = super::look_for_finished(&folders, rows());
            held.into_iter().map(|(id, why)| (id, why.contains("needs_restart"))).collect::<Vec<_>>()
        };
        assert_eq!(held(folders(finished.clone())), [("film".to_string(), true)]);
        #[cfg(windows)]
        {
            let unplugged = ('A'..='Z')
                .rev()
                .map(|letter| std::path::PathBuf::from(format!(r"{letter}:\Finished")))
                .find(|folder| folder.parent().is_some_and(|root| !root.exists()))
                .expect("a drive letter not in use");
            let all = ["film", "other", "gone"].map(|id| (id.to_string(), false));
            assert_eq!(held(folders(unplugged)), all, "none, while it cannot be told");
        }
        let _ = std::fs::remove_dir_all(base);
    }

    /// Pausing a queued download ends its pending source discovery, so a
    /// resume that leaves it queued has to start that again.
    #[test]
    fn a_paused_queued_download_needs_discovery_on_resume() {
        let row = |id: &str, status: &str| -> Transfer {
            serde_json::from_value(serde_json::json!({
                "id": id,
                "file_name": "movie.bin",
                "file_hash": "00".repeat(16),
                "peer_id": "",
                "peer_name": "",
                "direction": "download",
                "status": status,
                "progress": 0.0,
                "speed": 0,
                "total_size": 100,
                "transferred": 0,
                "started_at": 0,
            }))
            .unwrap()
        };
        let mut manager = crate::sharing::manager::TransferManager::new(1);
        manager.queue.push_back(row("paused", "paused"));
        manager.queue.push_back(row("waiting", "queued"));
        let ids = vec!["paused".to_string(), "waiting".to_string()];
        assert_eq!(rows_needing_discovery(&manager, &ids), vec!["paused".to_string()]);
    }
}
