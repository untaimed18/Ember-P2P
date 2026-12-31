//! Download worker events as the loop receives them: part-file and completion
//! bookkeeping, sources from source exchange and Ember peer exchange, friend
//! and Ember messages carried on download sessions, part verification and
//! corruption tracking, then `handle_download_event` behind `catch_unwind`.

use super::*;

/// Tell the UI, at most once per this many seconds, that downloads are being
/// refused by the download folder. Every waiting download hits the same wall on
/// each retry, and one notice says everything the next hundred would.
const DOWNLOAD_FOLDER_NOTICE_INTERVAL_SECS: i64 = 300;

fn emit_download_folder_unavailable(app_handle: &crate::host::AppHandle) {
    static LAST_NOTICE: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    // Never near the zero above, so the first notice is not held back.
    let now = crate::network::monotonic_secs();
    let last = LAST_NOTICE.load(std::sync::atomic::Ordering::Relaxed);
    if now.saturating_sub(last) < DOWNLOAD_FOLDER_NOTICE_INTERVAL_SECS
        || LAST_NOTICE
            .compare_exchange(last, now, std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    let _ = app_handle.emit("download-folder-unavailable", ());
}

/// Per transfer: re-queues in a row without gaining bytes, and the completed
/// size at the last one.
///
/// `PendingDownload::search_count` cannot carry this across a restart: every
/// start path removes the pending entry, so each failure re-queued at count 1.
fn requeue_history() -> &'static std::sync::Mutex<HashMap<String, (u32, u64)>> {
    static HISTORY: std::sync::OnceLock<std::sync::Mutex<HashMap<String, (u32, u64)>>> =
        std::sync::OnceLock::new();
    HISTORY.get_or_init(Default::default)
}

/// Search count for a re-queue. It grows while failures arrive without
/// progress, which backs off `pending_download_retry_interval`; bytes gained
/// since the last re-queue restart it, so a download that was working keeps
/// the quick first retry it always had.
fn next_requeue_search_count(
    prev_pending: Option<u32>,
    last: Option<(u32, u64)>,
    completed_now: u64,
) -> u32 {
    let carried = match last {
        Some((count, completed_then)) if completed_now <= completed_then => count,
        _ => 0,
    };
    carried.max(prev_pending.unwrap_or(0)).saturating_add(1)
}

/// `last_search_at` for a re-queued download. The first re-queue after
/// progress retries at once, as before; later ones wait out the interval
/// their count earned instead of retrying on the next tick.
fn requeue_last_search_at(
    search_count: u32,
    now: std::time::Instant,
) -> Option<std::time::Instant> {
    (search_count > 1).then_some(now)
}

fn note_requeue(transfer_id: &str, prev_pending: Option<u32>, completed_now: u64) -> u32 {
    let Ok(mut history) = requeue_history().lock() else {
        return prev_pending.unwrap_or(0).saturating_add(1);
    };
    let count =
        next_requeue_search_count(prev_pending, history.get(transfer_id).copied(), completed_now);
    history.insert(transfer_id.to_string(), (count, completed_now));
    count
}

/// The source a [`DownloadEvent::FriendTransferOnly`] names, `None` for any
/// other event. `Some(None)` is one whose address is not a dotted quad, which
/// is consumed all the same.
fn friend_transfer_only_source(
    event: &DownloadEvent,
) -> Option<Option<(&str, Ipv4Addr, u16, [u8; 16])>> {
    let DownloadEvent::FriendTransferOnly { transfer_id, ip, port, friend } = event else {
        return None;
    };
    Some(
        ip.parse::<Ipv4Addr>()
            .ok()
            .map(|v4| (transfer_id.as_str(), v4, *port, *friend)),
    )
}

fn forget_requeue_history(transfer_id: &str) {
    if let Ok(mut history) = requeue_history().lock() {
        history.remove(transfer_id);
    }
}

/// Block a failed source for this file only.
///
/// Every `Permanent` source failure is about the file: the peer answered
/// `OP_FILEREQANSNOFIL`, or what it holds failed a hash check. eMule files
/// those on the part file's own dead list (`CPartFile::m_DeadSourceList`) and
/// keeps the global list for peers it could not reach at all, so the same
/// peer is still asked for every other file it shares.
fn record_source_failure(
    dead_sources: &mut ed2k::dead_sources::DeadSourceList,
    file_hash: [u8; 16],
    ip: Ipv4Addr,
    port: u16,
    permanent: bool,
) {
    if permanent {
        dead_sources.add_dead_source_for_file(file_hash, u32::from(ip), port);
    } else {
        dead_sources.add_transient_dead_source_for_file(file_hash, u32::from(ip), port);
    }
}

/// Judge the web mirrors that wrote into `[part_start, part_end)`, which failed
/// verification. Whether a peer wrote there too comes from `blackbox`, so this
/// runs before the blackbox marks the range corrupt and stops naming them.
fn charge_web_sources(
    blackbox: &ed2k::corruption_blackbox::CorruptionBlackBox,
    file_hash: &[u8; 16],
    part_start: u64,
    part_end: u64,
) -> ed2k::web_sources::CorruptVerdict {
    let peers_wrote = !blackbox
        .corrupted_part_contributors(file_hash, part_start, part_end)
        .is_empty();
    ed2k::web_sources::note_corrupt_range(file_hash, part_start, part_end, peers_wrote)
}

/// The source to ask for `part_index`'s AICH recovery data after another
/// could not give it. eMule asks one that has the part
/// (`CPartFile::RequestAICHRecovery`), so one that reported it complete comes
/// first, then one whose parts are not known yet; never one that reported it
/// missing, one in `failed_ips`, or one not waiting to be asked.
fn aich_recovery_candidate<'a>(
    pfs: &'a ed2k::sources::PerFileSourceList,
    part_index: u32,
    failed_ips: &[Ipv4Addr],
) -> Option<&'a ed2k::sources::DownloadSourceEntry> {
    let askable = pfs.sources.iter().filter(|s| {
        !failed_ips.contains(&s.ip)
            && !s.is_called_back()
            && matches!(
                s.state,
                ed2k::sources::DownloadSourceState::OnQueue { .. }
                    | ed2k::sources::DownloadSourceState::New
            )
    });
    let mut unknown = None;
    for source in askable {
        match source.available_parts.get(part_index as usize) {
            Some(&true) => return Some(source),
            None if source.available_parts.is_empty() => {
                unknown.get_or_insert(source);
            }
            _ => {}
        }
    }
    unknown
}

/// Failed moves of a verified download into `Downloads` before it is left
/// Failed instead of re-queued.
const COMPLETION_MOVE_ATTEMPTS: u32 = 2;

fn completion_move_failures() -> &'static std::sync::Mutex<HashMap<String, u32>> {
    static FAILURES: std::sync::OnceLock<std::sync::Mutex<HashMap<String, u32>>> =
        std::sync::OnceLock::new();
    FAILURES.get_or_init(Default::default)
}

fn note_completion_move_failure(transfer_id: &str) -> u32 {
    let Ok(mut failures) = completion_move_failures().lock() else {
        return COMPLETION_MOVE_ATTEMPTS;
    };
    let count = failures.entry(transfer_id.to_string()).or_insert(0);
    *count = count.saturating_add(1);
    *count
}

fn forget_completion_move_failures(transfer_id: &str) {
    if let Ok(mut failures) = completion_move_failures().lock() {
        failures.remove(transfer_id);
    }
}

/// Drop per-transfer retry/move failure history when a download is cancelled
/// or deleted so cancelled IDs do not accumulate in process-wide statics.
pub(in crate::network) fn forget_download_retry_state(transfer_id: &str) {
    forget_requeue_history(transfer_id);
    forget_completion_move_failures(transfer_id);
}

/// Drop the Ember digest a download failed its completion check on when only
/// remote say-so stood behind it, and return whether it did: the download is
/// then re-queued to finish on its ed2k hash and any AICH pin, which that check
/// saw match before it reported the digest (`ember_pin_refuted`).
///
/// A DHT plurality, and the digest on a search row a click pins, are claims
/// planted records can choose, and enforcing one failed a download whose every
/// other check had passed. A digest hashed here stays enforced, as does one a
/// feed's download was given: its publisher signed it into the list. The
/// download's own copy goes with the pin, or its next start pins it again, and
/// the digest is remembered as refuted so the next walk does not either.
fn drop_refuted_remote_ember_pin(
    pins: &mut HashMap<[u8; 16], EmberDigestPin>,
    mgr: &mut TransferManager,
    transfer_id: &str,
    from_feed: bool,
) -> bool {
    if from_feed {
        return false;
    }
    let Some(transfer) = mgr
        .active
        .get_mut(transfer_id)
        .or_else(|| mgr.queue.iter_mut().find(|t| t.id == transfer_id))
    else {
        return false;
    };
    let Some(file_hash) = parse_ed2k_hash16(&transfer.file_hash) else {
        return false;
    };
    let pin = pins.get(&file_hash).copied();
    if pin.is_some_and(|pin| pin.provenance == EmberDigestProvenance::Local) {
        return false;
    }
    pins.remove(&file_hash);
    let own = parse_ember_file_hash(transfer.ember_file_hash.as_deref().unwrap_or_default());
    let refuted = pin.map_or(own, |pin| pin.digest);
    if refuted != [0u8; 32] {
        note_refuted_ember_digest(file_hash, refuted);
        if own == refuted {
            transfer.ember_file_hash = None;
        }
    }
    true
}

/// Scope of a finished download's known.met record. An existing record is the
/// user's own decision about this content and wins either way: re-downloading
/// something they restricted must not republish it, and a friend's restriction
/// must not take back something they already share openly. Only new content
/// inherits the friend's restriction (still shared, but only with friends).
/// How a download in `category` is shared when it finishes: whether at all,
/// and whether only with mutual friends.
fn completed_download_sharing(settings: &AppSettings, category: &str) -> (bool, bool) {
    let choice = settings.download_category_sharing.get(category).map(String::as_str);
    (
        settings.share_completed_downloads && choice != Some(crate::types::CATEGORY_SHARING_OFF),
        choice == Some(crate::types::CATEGORY_SHARING_FRIENDS),
    )
}

/// Our own record says public only while we still share the file from somewhere
/// (`shared_elsewhere`): records outlive the files, and one of a copy deleted
/// long ago made a friend's restricted file public. One that says restricted
/// always stands.
fn completed_download_friends_only(
    from_restricting_friend: bool,
    existing_record: Option<bool>,
    shared_elsewhere: bool,
) -> bool {
    match existing_record {
        Some(false) if shared_elsewhere => false,
        Some(true) => true,
        _ => from_restricting_friend,
    }
}

/// Whether the folder finished downloads go to can be reached now. One that does
/// not answer at once, as on a network drive that is down, cannot: the event
/// loop waits for this.
async fn finished_folder_there(settings: &AppSettings) -> bool {
    let folder = settings.download_folders().finished().dir;
    let look = tokio::task::spawn_blocking(move || crate::storage::part_folders::folder_reachable(&folder));
    match tokio::time::timeout(std::time::Duration::from_secs(2), look).await {
        Ok(there) => there.unwrap_or(true),
        Err(_) => false,
    }
}

/// Whether the Library offers a file of eD2K hash `hash` to everyone.
async fn index_offers(local_index: &RwLock<LocalIndex>, hash: &str) -> bool {
    local_index.read().await.get_by_hash(hash).is_some_and(FileInfo::is_public_listable)
}

/// Give a restored download whose finished copy was not its file back the
/// paused, stopped or insufficient `status` it had, where a normal restore
/// puts such a row, unless the user changed it while the copy was checked.
/// `true` when it was.
fn restore_status_after_copy_check(
    mgr: &mut TransferManager,
    transfer_id: &str,
    status: TransferStatus,
) -> bool {
    let checking = mgr
        .active
        .get(transfer_id)
        .is_some_and(|row| row.status == TransferStatus::Verifying);
    let Some(mut row) = checking.then(|| mgr.active.remove(transfer_id)).flatten() else {
        return false;
    };
    row.status = status;
    row.speed = 0;
    mgr.enqueue(row);
    true
}

/// Whether a user-cancel failure cannot be the registered worker's. A worker
/// reports that cancel only once its own control is cancelled, so one arriving
/// while the registered control is live came from a worker that control
/// replaced, and the senders and handle it would tear down are the new one's.
fn cancel_failure_is_superseded(error: &str, registered: Option<&TransferControl>) -> bool {
    ed2k::transfer::is_user_cancel_error(error) && registered.is_some_and(|c| !c.is_cancelled())
}

/// Whether a `Failed` was sent by a worker whose control has since been
/// replaced, so the senders, handle and row it would act on are a newer
/// worker's. Such an event still ends the restore verification it reports. One
/// sent by no worker, or arriving with no control registered, is handled as it
/// always was.
///
/// Never a `Completed`. It is sent only once the file is in Downloads, by a
/// finish task Pause and Stop cannot abort, so a Resume during a slow move
/// starts a worker that finds no `.part` and begins the file again. Dropping
/// the result left that worker re-downloading a file already finished;
/// handling it completes the row, and `complete` cancels the newer worker.
fn drop_superseded_terminal_event(event: &DownloadEvent, mgr: &mut TransferManager) -> bool {
    let DownloadEvent::Failed { transfer_id, generation, .. } = event else {
        return false;
    };
    let generation = *generation;
    let superseded = generation
        .zip(mgr.get_control(transfer_id))
        .is_some_and(|(sender, registered)| sender != registered.generation());
    if superseded {
        mgr.finish_restore_verification(transfer_id, generation, true);
        // The replaced worker's move was what held the row in Completing, and
        // the newer worker reports its own progress from here.
        if mgr
            .active
            .get(transfer_id)
            .is_some_and(|row| row.status == TransferStatus::Completing)
        {
            mgr.update_status(transfer_id, TransferStatus::Searching);
        }
        debug!("Ignoring {transfer_id}'s result from a worker that has since been replaced");
    }
    superseded
}

/// Mark `transfer_id` Completing for a [`DownloadEvent::Completing`]. Not a
/// row the user settled first, nor for a worker since replaced: that worker's
/// `Failed`, should its move fail, is dropped as superseded, and nothing would
/// take the row out of Completing again. `true` when it was marked.
fn mark_completing(mgr: &mut TransferManager, transfer_id: &str, generation: Option<u64>) -> bool {
    let superseded = generation
        .zip(mgr.get_control(transfer_id))
        .is_some_and(|(sender, registered)| sender != registered.generation());
    let markable = mgr.active.get(transfer_id).is_some_and(|row| {
        !matches!(
            row.status,
            TransferStatus::Paused
                | TransferStatus::Stopped
                | TransferStatus::Insufficient
                | TransferStatus::Completing
                | TransferStatus::Completed
                | TransferStatus::Failed
        )
    });
    if superseded || !markable {
        return false;
    }
    mgr.update_status(transfer_id, TransferStatus::Completing);
    true
}

#[allow(clippy::too_many_arguments)]
pub(in crate::network) async fn on_download_event(
    event: DownloadEvent,
    udp_socket: &Arc<UdpSocket>,
    state: &mut NetworkState,
    local_index: &Arc<RwLock<LocalIndex>>,
    fresh_part_hashes: &Arc<RwLock<HashMap<[u8; 16], Vec<[u8; 16]>>>>,
    settings: &AppSettings,
    dl_event_tx: &mpsc::Sender<DownloadEvent>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    credit_manager: &Arc<RwLock<CreditManager>>,
    stats_manager: &mut StatsManager,
    known_files: &mut KnownFileList,
    server_udp: &ServerUdpSocket,
    firewall_probe_ips: &upload_server::FirewallProbeSet,
    shared_banned_ips: &upload_server::SharedBannedIps,
    shared_banned_hashes: &upload_server::SharedBannedHashes,
    shared_friends_only_hashes: &upload_server::SharedFriendsOnlyHashes,
    shared_server_addr: &Arc<RwLock<Option<SocketAddr>>>,
    shared_ember_payload: &ember::SharedEmberPayload,
    ember_payload_generation: &ember::EmberPayloadGeneration,
    geoip: &crate::geoip::GeoIpReader,
    friend_hashes: &crate::app_state::SharedFriendHashes,
    mutual_friend_hashes: &crate::app_state::SharedFriendHashes,
    ember_hash: [u8; 16],
    ul_event_tx: &mpsc::Sender<UploadEvent>,
    ed25519_pubkey: [u8; 32],
    ed25519_secret_key: [u8; 32],
    a4af_shared: &Arc<RwLock<A4AFManager>>,
    aich_set_tx: &mpsc::Sender<ed2k::aich::AICHRecoveryHashSet>,
    db_progress_batch: &mut DbProgressBatch,
    completed_digest_result_tx: &mpsc::UnboundedSender<CompletedDigests>,
    part_hashset_result_tx: &mpsc::UnboundedSender<([u8; 16], Vec<[u8; 16]>)>,
    pending_kad_callbacks: &upload_server::PendingKadCallbacks,
    shared_files: &Arc<RwLock<Vec<FileInfo>>>,
    spam_filter: &Arc<RwLock<crate::search::spam::SpamFilter>>,
    transfer_status_writes: &Arc<TransferStatusWriteClock>,
    upload_queue_handle: &ed2k::upload::UploadQueueRef,
) {
    if let DownloadEvent::PartFileReady { ref transfer_id, ref file_hash, file_size, ref file_name } = event {
        info!("Part file ready for {} ({}) — queuing server offer and publishing to KAD",
            transfer_id, hex::encode(file_hash));
        let from_restricting_friend = {
            let mgr = transfer_manager.read().await;
            mgr.get_transfer(transfer_id).is_some_and(|t| t.friends_only)
        };
        // A feed's list being fetched is never advertised as the user's
        // (see `sharing::feed_files`).
        let restricted = from_restricting_friend
            || crate::sharing::feed_files::is_internal_fetch(transfer_id)
            || crate::sharing::feed_downloads::is_private(transfer_id)
            || {
            let index = local_index.read().await;
            !known_files.is_authoritative()
                || hash16_is_friends_only(file_hash, &index, known_files)
        };
        if !restricted {
        // Flag the shared list dirty rather than offering at once: eMule
        // batches new files into the next `SendListToServer`, at most one per
        // ED2KREPUBLISHTIME (`SharedFileList.cpp:653-663`, `:1226-1233`).
        // The drain skips hashes this session has already offered, since
        // re-sending one is the republish Lugdunum penalises.
        if state.server_connected && !state.offered_ed2k_hashes.contains(file_hash) {
            state.request_offer_files = true;
        }
        let kad_hash = md4_bytes_to_kad_id(file_hash);
        let ext = std::path::Path::new(file_name.as_str())
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default();
        state.publish_manager.add_file(PublishableFile {
            file_hash: kad_hash,
            file_size,
            file_name: file_name.clone(),
            file_type: crate::search::index::infer_file_type(&ext),
            keyword_publishable: false,
            last_source_publish: known_files
                .find_by_hash(file_hash)
                .map(|r| r.last_publish_src as i64)
                .unwrap_or(0),
        });
        }
    }
    if matches!(event, DownloadEvent::Failed { .. })
        && drop_superseded_terminal_event(&event, &mut *transfer_manager.write().await)
    {
        return;
    }
    if let DownloadEvent::Completing { ref transfer_id, generation } = event {
        if mark_completing(&mut *transfer_manager.write().await, transfer_id, generation) {
            spawn_transfer_status_write(
                transfer_status_writes,
                db.clone(),
                transfer_id.clone(),
                "completing",
            );
            crate::commands::transfers::emit_transfer_status(
                app_handle,
                transfer_id,
                &TransferStatus::Completing,
            );
        }
        return;
    }
    let mut completed_worker = None;
    if let DownloadEvent::Completed {
        ref transfer_id,
        ref final_path,
        part_hashes: ref event_part_hashes,
        generation,
        ..
    } = event
    {
        transfer_manager
            .write()
            .await
            .finish_restore_verification(transfer_id, generation, false);
        {
            let mgr_snap = transfer_manager.read().await;
            if let Some(t) = mgr_snap.get_transfer(transfer_id) {
                info!(
                    "Download COMPLETED: {} \"{}\" ({}, {:.1} MB)",
                    transfer_id, t.file_name, t.file_hash,
                    t.total_size as f64 / (1024.0 * 1024.0)
                );
            } else {
                info!("Download COMPLETED: {}", transfer_id);
            }
        }
        state.active_source_senders.remove(transfer_id);
        state.active_established_senders.remove(transfer_id);
        state.active_source_overflow.remove(transfer_id);
        state.active_kad_search_state.remove(transfer_id);
        state.per_file_sources.remove(transfer_id);
        completed_worker = state.download_handles.remove(transfer_id);
        forget_requeue_history(transfer_id);
        forget_completion_move_failures(transfer_id);
        {
            let mgr_snap = transfer_manager.read().await;
            if let Some(t) = mgr_snap.get_transfer(transfer_id) {
                if let Ok(fh_bytes) = hex::decode(&t.file_hash) {
                    if fh_bytes.len() == 16 {
                        let mut fh = [0u8; 16];
                        fh.copy_from_slice(&fh_bytes);
                        if let Ok(mut map) = state.aich_recovery_pending.write() {
                            map.retain(|(h, _), _| *h != fh);
                        }
                    }
                }
            }
        }
        let stale_sids: Vec<SearchId> = state.download_source_searches.iter()
            .filter(|(_, (tid, _))| tid == transfer_id)
            .map(|(sid, _)| *sid)
            .collect();
        for sid in &stale_sids {
            state.download_source_searches.remove(sid);
            if let Some(removed) = state.search_manager.remove(sid) {
                state.routing_table.release_contacts_in_use(&removed.in_use_ids);
            }
        }
        // Snapshot only the fields we need, then release the
        // `transfer_manager` read lock immediately. The rest of
        // this handler runs several `.await`s (source_manager
        // read, local_index write/read, shared_files write). Holding the
        // read lock across them previously stalled the whole
        // network `select!` loop and blocked download workers that
        // need `transfer_manager.write()`.
        // A fetch for the feeds code is not the user's file: it goes in no
        // index, known.met, KAD or server list (see `sharing::feed_files`).
        let completed_snapshot = if crate::sharing::feed_files::is_internal_fetch(transfer_id) {
            None
        } else {
            let mgr = transfer_manager.read().await;
            mgr.get_transfer(transfer_id).map(|t| (
                t.peer_id.clone(),
                t.file_hash.clone(),
                t.file_name.clone(),
                t.total_size,
                t.transferred,
                t.friends_only,
                t.category.clone(),
            ))
        };
        if let Some((peer_id, file_hash, file_name, file_size, _transferred, from_restricting_friend, category)) =
            completed_snapshot
        {
            if let Some((ip_str, port_str)) = peer_id.split_once(':') {
                if let (Ok(ip), Ok(port)) = (ip_str.parse::<Ipv4Addr>(), port_str.parse::<u16>()) {
                    state.dead_sources.remove(0, u32::from(ip), port);
                }
            }
            // Clear all per-file dead source entries for this completed file
            if let Ok(fh_bytes) = hex::decode(&file_hash) {
                if fh_bytes.len() == 16 {
                    let mut fh = [0u8; 16];
                    fh.copy_from_slice(&fh_bytes);
                    let sm = source_manager.read().await;
                    for (ip, port) in sm.get_sources(&fh) {
                        state.dead_sources.remove_for_file(&fh, u32::from(ip), port);
                    }
                }
            }
            let sanitized_name = crate::security::sanitize_filename(&file_name);
            let default_completed_path =
                settings.download_folders().finished().dir.join(&sanitized_name);
            // The transfer owns final-name claiming and may choose a
            // deduplicated path. Using a reconstructed default path
            // here creates a second transient LocalIndex row when the
            // file watcher observes the actual path.
            let completed_path = final_path
                .as_deref()
                .filter(|path| !path.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| default_completed_path.clone());
            let completed_name = completed_path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .filter(|name| !name.is_empty())
                .unwrap_or(sanitized_name);
            // The feed it is from finds it by this name after a restart, which
            // is not the item's when another file had that one.
            if let Some(folder) = crate::sharing::feed_downloads::folder_of(transfer_id) {
                let (db, hash, name) = (db.clone(), file_hash.clone(), completed_name.clone());
                let saved = tokio::task::spawn_blocking(move || db.feed_note_saved(&folder, &hash, &name)).await;
                if !matches!(saved, Ok(Ok(()))) {
                    warn!("Could not record where feed download {transfer_id} was saved");
                }
            }
            let now = chrono::Utc::now().timestamp();
            // The file's own modification time, read as discovery reads it.
            // `Completed` arrives after a full-file verification and the move,
            // so the clock is ahead of the file by however long those took;
            // recorded as `now`, neither the path lookup nor the name fallback
            // matched it, and every completed download in a shared folder was
            // read again in full at the next scan.
            let completed_mtime = {
                let path = completed_path.clone();
                tokio::task::spawn_blocking(move || {
                    std::fs::symlink_metadata(&path)
                        .ok()
                        .and_then(|meta| meta.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                })
                .await
                .ok()
                .flatten()
                .unwrap_or(now)
            };

            // A feed's download is private, unless its feed shares its files:
            // it goes in no index, known.met, KAD or server list (see
            // `sharing::feed_downloads`).
            let private = crate::sharing::feed_downloads::is_private(transfer_id);
            if private {
                info!("Completed download {transfer_id} is from a feed: kept private, out of the library");
            }
            if let Some(hash_bytes) = hex::decode(&file_hash).ok().filter(|_| !private) {
                if hash_bytes.len() == 16 {
                    let mut fh = [0u8; 16];
                    fh.copy_from_slice(&hash_bytes);
                    use crate::storage::known_files::KnownFileRecord;
                    let existing = known_files.find_by_hash(&fh).cloned();
                    // Only for content still held elsewhere in the live Library:
                    // how the user shares a file they currently have, from
                    // wherever it is, stands, and a category must not take back
                    // or narrow it by hash. A deleted historical `known.met`
                    // record must not bypass the category's sharing rule when
                    // the file is re-downloaded later.
                    // The second: from somewhere we share it, too.
                    let (held_elsewhere, shared_elsewhere) = {
                        let completed_key = crate::search::index::normalize_path_key(
                            &completed_path.to_string_lossy(),
                        );
                        let stale_default_key = (!default_completed_path.exists()).then(|| {
                            crate::search::index::normalize_path_key(
                                &default_completed_path.to_string_lossy(),
                            )
                        });
                        let index = local_index.read().await;
                        let (mut other, mut shared) = (false, false);
                        for p in index
                            .paths_for_hash(&file_hash)
                            .into_iter()
                            .chain(index.paths_for_hash(&file_hash.to_ascii_uppercase()))
                        {
                            let key = crate::search::index::normalize_path_key(&p);
                            if key != completed_key
                                && stale_default_key.as_deref() != Some(key.as_str())
                            {
                                other = true;
                                shared |= index.get_by_path(&p).is_some_and(|row| row.shared);
                            }
                        }
                        (other, shared)
                    };
                    let (share_completed, category_friends_only) = if !held_elsewhere {
                        completed_download_sharing(settings, &category)
                    } else {
                        (true, false)
                    };
                    let friends_only = category_friends_only
                        || completed_download_friends_only(
                            from_restricting_friend,
                            existing.as_ref().map(|record| record.friends_only),
                            shared_elsewhere,
                        );
                    // The folder it landed in may be one the user unshared, or
                    // shares only in part: the next scan would take it off the
                    // network again.
                    let listed_there = match app_handle.try_state::<crate::app_state::AppState>() {
                        Some(app) => {
                            let config = app.config.read().await;
                            crate::sharing::indexer::AllowlistOffers::with_withheld(
                                &config.settings.pending_folder_allowlists,
                                &config.settings.withheld_folder_files,
                            )
                            .offers(&completed_path.to_string_lossy())
                        }
                        None => true,
                    };
                    // How content we hold elsewhere is shared is decided there.
                    let folder_offers = listed_there || held_elsewhere;
                    if !listed_there {
                        // Off the loop: a settings save holds the lock this
                        // takes while it waits for the loop.
                        tokio::spawn(crate::commands::sharing::withhold_finished_download(
                            app_handle.clone(),
                            completed_path.to_string_lossy().into_owned(),
                        ));
                    }
                    // Recorded in the share intent before the file is indexed
                    // or published, as the user's own choice: a scan finding
                    // the file afterwards, or a catalog lost later, must not
                    // offer what the settings kept back. A friend's restriction
                    // as well, which known.met alone lost when it could not be
                    // saved. Off the loop: these are fsync'd writes.
                    if !share_completed || !folder_offers || friends_only {
                        let recorded = tokio::task::spawn_blocking(move || {
                            use crate::storage::share_intent::UnshareOrigin;
                            if !share_completed || !folder_offers {
                                let origin =
                                    if share_completed { UnshareOrigin::Allowlist } else { UnshareOrigin::User };
                                crate::storage::share_intent::set_explicit_batch_from(&[(fh, false)], origin)?;
                            }
                            if friends_only {
                                crate::storage::share_intent::set_friends_only_batch(&[(fh, true)])?;
                            }
                            Ok::<_, std::io::Error>(())
                        })
                        .await;
                        if !matches!(recorded, Ok(Ok(()))) {
                            warn!("Could not record how finished download {transfer_id} is shared; known.met still holds it");
                        }
                    }
                    let completed_shared = share_completed
                        && folder_offers
                        && crate::storage::share_intent::effective_shared(
                            &fh,
                            existing
                                .as_ref()
                                .filter(|_| held_elsewhere)
                                .map(|record| record.is_shared)
                                .unwrap_or(true),
                        );
                    // What the completion arrived without, recomputed
                    // below in one read of the finished file.
                    let mut recompute_parts = false;
                    // Prefer the hashset already verified during
                    // the transfer, then a valid cached set, before
                    // re-reading the completed file.
                    // known.met holds eMule's form, `MD4("")` included for an
                    // exact multiple of PARTSIZE; the worker's may be one per part.
                    let part_hashes = if !event_part_hashes.is_empty() {
                        ed2k::hash::ed2k_known_met_hashset(event_part_hashes, file_size)
                    } else if existing.as_ref().is_some_and(|record| {
                        record.part_hashes.len()
                            == ed2k::hash::ed2k_known_met_part_hash_count(file_size)
                    }) {
                        existing
                            .as_ref()
                            .map(|record| record.part_hashes.clone())
                            .unwrap_or_default()
                    } else {
                        // Callback and single-source downloads, and
                        // restore re-verification, arrive without one.
                        recompute_parts = file_size >= ed2k::hash::PARTSIZE;
                        Vec::new()
                    };
                    let record = KnownFileRecord {
                        file_hash: fh,
                        part_hashes,
                        file_name: completed_name.clone(),
                        file_size,
                        file_path: completed_path.to_string_lossy().to_string(),
                        aich_hash: existing
                            .as_ref()
                            .map(|record| record.aich_hash.clone())
                            .unwrap_or_default(),
                        ember_file_hash: {
                            // Prefer a digest verified/learned this
                            // session, then any prior known.met value,
                            // then compute BLAKE3 of the completed
                            // file so deep-link / paste downloads
                            // still get content integrity for share.
                            let ember_hex = state
                                .ember_content_hashes
                                .get(&fh)
                                .map(|pin| pin.digest)
                                .filter(|d| *d != [0u8; 32])
                                .map(hex::encode)
                                .or_else(|| {
                                    existing.as_ref().and_then(|record| {
                                        if record.ember_file_hash.is_empty() {
                                            None
                                        } else {
                                            Some(record.ember_file_hash.clone())
                                        }
                                    })
                                })
                                .unwrap_or_default();
                            // Empty on every plain eD2K completion: only
                            // an Ember DHT hit or a prior known.met
                            // record fills it, and the read below does.
                            ember_hex
                        },
                        modified_at: completed_mtime,
                        // The dropped `_transferred` field on the
                        // completed-download snapshot is this
                        // transfer's *downloaded* byte count, not
                        // anything uploaded. Seeding
                        // all_time_transferred with it (as this code
                        // used to) credited every freshly-downloaded,
                        // auto-shared file with a full-file-size
                        // "upload" the moment it finished
                        // downloading, even with zero real uploads —
                        // inflating the Library's Top Uploads panel
                        // for every completed download. Only ever
                        // preserve a pre-existing record's real
                        // upload total (e.g. re-downloading
                        // previously-shared content); a genuinely new
                        // hash starts at 0 and accumulates only
                        // through real upload events (see
                        // `add_all_time_transferred`).
                        all_time_transferred: existing
                            .as_ref()
                            .map(|record| record.all_time_transferred)
                            .unwrap_or(0),
                        all_time_requested: existing
                            .as_ref()
                            .map(|record| record.all_time_requested)
                            .unwrap_or(0),
                        all_time_accepted: existing
                            .as_ref()
                            .map(|record| record.all_time_accepted)
                            .unwrap_or(0),
                        upload_priority: existing
                            .as_ref()
                            .map(|record| record.upload_priority)
                            .unwrap_or_else(|| {
                                crate::storage::known_files::priority_str_to_u8(
                                    "normal",
                                )
                            }),
                        last_publish_src: existing
                            .as_ref()
                            .map(|record| record.last_publish_src)
                            .unwrap_or(0),
                        last_shared: existing
                            .as_ref()
                            .map(|record| record.last_shared)
                            .unwrap_or(0),
                        is_shared: completed_shared,
                        friends_only,
                        complete_sources: existing
                            .as_ref()
                            .map(|record| record.complete_sources)
                            .unwrap_or(0),
                        last_ember_source_publish: existing
                            .as_ref()
                            .map(|record| record.last_ember_source_publish)
                            .unwrap_or(0),
                        last_ember_keyword_publish: existing
                            .as_ref()
                            .map(|record| record.last_ember_keyword_publish)
                            .unwrap_or(0),
                        media: existing.as_ref().and_then(|r| r.media.clone()),
                        media_scanned: existing
                            .as_ref()
                            .is_some_and(|r| r.media_scanned),
                    };
                    // The AICH root is missing on nearly every download:
                    // only a prior known.met record supplies one. One read
                    // computes it with whatever else is missing, off the
                    // loop, and the results are folded in when they land.
                    // Awaiting a sequential end-to-end read of a multi-GB
                    // file here suspended the whole `select!` — no UDP
                    // receive, no timers, no command handling.
                    let want = ed2k::hash::WantedDigests {
                        aich: record.aich_hash.is_empty(),
                        ember: record.ember_file_hash.is_empty(),
                    };
                    // The full AICH set (for serving AICH recovery) is built in
                    // the same task, after this pass, and recorded only when
                    // its root matches one tied to this download's ed2k hash:
                    // the root the pass computed alongside a matching ed2k
                    // hash, or else the one known.met already holds.
                    let recorded_aich = hex::decode(&record.aich_hash)
                        .ok()
                        .and_then(|root| <[u8; 20]>::try_from(root.as_slice()).ok());
                    let check_ed2k =
                        recompute_parts || want.aich || want.ember || recorded_aich.is_none();
                    let hash_path = completed_path.clone();
                    let hashset_tx = part_hashset_result_tx.clone();
                    let digest_tx = completed_digest_result_tx.clone();
                    let aich_data_dir = state.data_dir.clone();
                    let aich_tx = aich_set_tx.clone();
                    tokio::task::spawn_blocking(move || {
                        // Another whole-file read the library scheduler
                        // would otherwise not see. It rations reads per
                        // physical drive, and this one lands on the same
                        // spindle a scan may be working through.
                        let _drive_busy = crate::sharing::disk::note_external_read(&hash_path);
                        let mut file = match std::fs::File::open(&hash_path) {
                            Ok(file) => file,
                            Err(e) => {
                                debug!("Could not hash completed {}: {e}", hash_path.display());
                                return;
                            }
                        };
                        let mut trusted_aich = recorded_aich;
                        if check_ed2k {
                            static NEVER_CANCELLED: std::sync::atomic::AtomicBool =
                                std::sync::atomic::AtomicBool::new(false);
                            let pass = ed2k::hash::WantedDigests { aich: true, ..want };
                            let digests = match ed2k::hash::hash_open_file_digests_cancellable(
                                &mut file,
                                pass,
                                &NEVER_CANCELLED,
                            ) {
                                Ok(digests) => digests,
                                Err(e) => {
                                    debug!("Could not hash completed {}: {e}", hash_path.display());
                                    return;
                                }
                            };
                            // Bytes that are no longer the download's (edited
                            // or replaced since it finished) say nothing about
                            // the file this record describes.
                            if !digests.ed2k.eq_ignore_ascii_case(&hex::encode(fh)) {
                                debug!("Completed {} no longer matches its ed2k hash", hash_path.display());
                                return;
                            }
                            if recompute_parts && !digests.part_hashes.is_empty() {
                                let _ = hashset_tx.send((fh, digests.part_hashes));
                            }
                            let new_aich = digests.aich.filter(|_| want.aich);
                            if new_aich.is_some() || digests.ember.is_some() {
                                let _ = digest_tx.send(CompletedDigests {
                                    file_hash: fh,
                                    aich: new_aich,
                                    ember: digests.ember,
                                });
                            }
                            trusted_aich = digests.aich;
                        }
                        match ed2k::aich::AICHRecoveryHashSet::build_from_open_file(&mut file) {
                            Ok(hs) if Some(hs.root_hash) == trusted_aich => {
                                let aich_hex = hex::encode(hs.root_hash);
                                let cache_path = aich_data_dir.join("aich_cache.dat");
                                if let Err(error) =
                                    persist_aich_cache_entry(&cache_path, fh, hs.root_hash)
                                {
                                    tracing::warn!(
                                        "Failed to persist AICH cache entry: {error}"
                                    );
                                }
                                tracing::info!("Computed AICH root for completed download: {aich_hex}");
                                if let Err(e) = aich_tx.try_send(hs) {
                                    tracing::warn!("AICH hash-set queue full/closed, hash set not stored: {e}");
                                }
                            }
                            Ok(hs) => {
                                tracing::warn!(
                                    "AICH root {} of completed {} does not match the one its ed2k check vouched for; not recording its AICH set",
                                    hex::encode(hs.root_hash),
                                    hash_path.display()
                                );
                            }
                            Err(e) => {
                                tracing::warn!("Failed to compute AICH for completed download: {e}");
                            }
                        }
                    });
                    // The record is for every copy of the content, the row for
                    // this one: another may be shared while its folder is not.
                    let row_shared = completed_shared && listed_there;
                    let completed_friends_only = record.friends_only;
                    known_files.add_or_update(record.clone());
                    // What went out while it was downloading. Added to the
                    // record as it is now: a scan may have made one first, and
                    // the update above leaves that one's totals alone.
                    let early = crate::storage::early_uploads::take(&fh);
                    known_files.add_all_time_transferred(&fh, early.bytes);
                    known_files.bump_share_interest(&fh, early.requests, early.accepted);
                    let (all_requested, all_accepted, all_transferred) =
                        known_files.find_by_hash(&fh).map_or((0, 0, 0), |kept| {
                            (kept.all_time_requested, kept.all_time_accepted, kept.all_time_transferred)
                        });
                    // Kept back by the settings: saved soon as a restriction
                    // is, so a crash before the periodic save cannot leave a
                    // file with no record and no denial, which the next scan
                    // would share.
                    if !completed_shared {
                        // The denial recorded above, for the upload listener.
                        sync_shared_friends_only_hashes(shared_friends_only_hashes, known_files);
                        state.known_met_save_soon = true;
                    }
                    if completed_friends_only {
                        sync_shared_friends_only_hashes(shared_friends_only_hashes, known_files);
                        // Saved now, as `SetFilesFriendsOnly` does, rather than
                        // by the 120s writer: until then nothing else holds the
                        // restriction, and a crash in between had the file,
                        // already in a shared folder, rehashed as public and
                        // published on the next start.
                        //
                        // Started by the loop right after this event, through
                        // the periodic writer's own path, or the moment a save
                        // already running reports back. Waiting for the lock
                        // here stalled every network event behind that save.
                        state.known_met_save_soon = true;
                    }

                    // Auto-share completed download (eMule: CPartFile::PerformFileCompleteEnd)
                    let ext = completed_path.extension()
                        .map(|e| e.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let folder = completed_path.parent()
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let shared_file = FileInfo {
                        id: file_hash.clone(),
                        name: completed_name,
                        path: completed_path.to_string_lossy().to_string(),
                        size: file_size,
                        hash: file_hash,
                        aich_hash: record.aich_hash.clone(),
                        ember_file_hash: record.ember_file_hash.clone(),
                        extension: ext,
                        modified_at: completed_mtime,
                        priority: existing
                            .as_ref()
                            .map(|record| {
                                crate::storage::known_files::priority_u8_to_str(
                                    record.upload_priority,
                                )
                                .to_string()
                            })
                            .unwrap_or_else(|| "normal".to_string()),
                        requests: 0,
                        accepted: 0,
                        bytes_transferred: 0,
                        alltime_requests: all_requested,
                        alltime_accepted: all_accepted,
                        alltime_transferred: all_transferred,
                        complete_sources: existing
                            .as_ref()
                            .map(|record| record.complete_sources)
                            .unwrap_or(0),
                        folder,
                        shared: row_shared,
                        friends_only: completed_friends_only,
                        shared_kad: false,
                        shared_ed2k: false,
                        shared_ember: false,
                    };
                    // In a synced folder it is left out like the rest of it
                    // until the user has said (`sharing::cloud`): not listed,
                    // nor offered, and there once they share those.
                    let synced = {
                        let path = shared_file.path.clone();
                        let shared = settings.shared_folders.clone();
                        let finished = settings.download_folders().finished().dir;
                        tokio::task::spawn_blocking(move || {
                            let mut roots = shared.clone();
                            roots.push(finished.to_string_lossy().into_owned());
                            let held = !crate::sharing::cloud::held_among(vec![path.clone()], &roots).is_empty();
                            // For the Library to ask about, before a scan has
                            // counted it.
                            let root = shared.iter().find(|root| crate::security::path_within_dir(&path, root));
                            if let Some(root) = root.filter(|_| held && crate::sharing::cloud::asking()) {
                                crate::sharing::cloud::note_left_out(root, 1, true);
                            }
                            held
                        })
                        .await
                        .unwrap_or(false)
                    };
                    let shared_file = if synced {
                        FileInfo { shared: false, ..shared_file }
                    } else {
                        let mut index = local_index.write().await;
                        // Clean up the old reconstructed-default row
                        // only when it is an on-disk orphan carrying
                        // this exact completed hash/size. A pending
                        // or merely same-named row is not proof that
                        // it represents this physical completion.
                        if default_completed_path != completed_path
                            && !default_completed_path.exists()
                        {
                            let default_path =
                                default_completed_path.to_string_lossy().to_string();
                            let is_proven_orphan = index
                                .get_by_path(&default_path)
                                .is_some_and(|file| {
                                    file.hash.eq_ignore_ascii_case(&shared_file.hash)
                                        && file.size == shared_file.size
                                });
                            if is_proven_orphan {
                                index.remove_file_by_path(&default_path);
                            }
                        }
                        // Always upsert. LocalIndex preserves
                        // runtime/shared flags from an existing
                        // same-path (including pending) row.
                        index.add_file(shared_file.clone());
                        // `add_file` keeps a pre-existing row's flag, and a
                        // row the watcher found first reads public. Only this
                        // path is ours to restrict; other copies of the hash
                        // keep their own scope.
                        if let Some(mut row) = index
                            .get_by_path(&shared_file.path)
                            .filter(|row| {
                                (completed_friends_only && !row.friends_only) || (!row_shared && row.shared)
                            })
                            .cloned()
                        {
                            row.friends_only |= completed_friends_only;
                            row.shared &= row_shared;
                            index.remove_file_by_path(&shared_file.path);
                            index.add_file(row);
                        }
                        // The same for a download the settings keep unshared.
                        if !completed_shared {
                            index.set_shared_by_paths(std::slice::from_ref(&shared_file.path), false);
                        }
                        index
                            .get_by_path(&shared_file.path)
                            .cloned()
                            .unwrap_or(shared_file)
                    };
                    {
                        let (mut snap, ticket) = {
                            let index = local_index.read().await;
                            (index.all_files().to_vec(), crate::commands::sharing::file_snapshot_ticket())
                        };
                        let kad_connected =
                            state.stats.status == NetworkStatus::Connected;
                        let kad_published =
                            state.publish_manager.source_published_md4_hashes();
                        apply_publish_badges(
                            &mut snap,
                            kad_connected,
                            state.server_connected,
                            settings.ember_native_enabled
                                && state.ember_dht.routing().verified_len() > 0,
                            &kad_published,
                            &state.offered_ed2k_hashes,
                            &state.ember_published_sources,
                        );
                        let _ = crate::commands::sharing::store_file_snapshot(shared_files, snap, ticket).await;
                    }

                    // A running download is advertised as a partial source on
                    // KAD, Ember and the server whatever its category. Kept
                    // back from the open network now it is done, those go, as
                    // they do for any file unshared or restricted to friends.
                    // So do those of a type that is never shared.
                    let never_shared = crate::sharing::never_shared::is_never_shared(&shared_file.name);
                    // Its parts were public, once known.met was read, so who
                    // asks for it is not guessing.
                    if (never_shared || synced)
                        && completed_shared
                        && !completed_friends_only
                        && known_files.is_authoritative()
                        && !known_files.is_denied(&fh)
                    {
                        crate::sharing::never_shared::note_stopped([fh]);
                    }
                    // And of one left out here, unless another copy is offered.
                    if !completed_shared
                        || completed_friends_only
                        || never_shared
                        || (synced && !index_offers(local_index, &shared_file.hash).await)
                    {
                        let kad_id = md4_bytes_to_kad_id(&fh);
                        state.publish_manager.remove_file(&kad_id);
                        state.source_publish_acks.remove(&kad_id);
                        crate::network::ember_publishing::retract_ember_publish(
                            state,
                            known_files,
                            &HashSet::from([fh]),
                        );
                        source_manager.write().await.remove_file(&fh);
                        state.ember_payload_dirty = true;
                        state.offered_ed2k_hashes.remove(&fh);
                        if state.server_connected {
                            state.request_offer_files = true;
                        }
                    }

                    if kad_may_advertise_complete(
                        &shared_file,
                        known_files,
                        &{
                            let index = local_index.read().await;
                            collect_friends_only_hashes(&index, known_files)
                        },
                    ) {
                        // Publish to KAD
                        state.publish_manager.add_file(PublishableFile {
                            file_hash: md4_bytes_to_kad_id(&hash_bytes[..16]),
                            file_name: shared_file.name.clone(),
                            file_size: shared_file.size,
                            file_type: crate::search::index::infer_file_type(&shared_file.extension),
                            keyword_publishable: true,
                            last_source_publish: {
                                let mut raw = [0u8; 16];
                                raw.copy_from_slice(&hash_bytes[..16]);
                                known_files
                                    .find_by_hash(&raw)
                                    .map(|r| r.last_publish_src as i64)
                                    .unwrap_or(0)
                            },
                        });

                        // Offer to eD2K server through the batched drain, like
                        // any other new shared file. A hash already offered as
                        // a partial is republished only to a server with
                        // SRV_TCPFLG_COMPRESSION, whose index records complete
                        // vs. partial (eMule `RepublishFile`,
                        // `SharedFileList.cpp:667-674`, called from
                        // `PartFile.cpp:3015-3016`); to any other server the
                        // earlier offer already says everything it can hold.
                        if state.server_connected {
                            let server_compresses = state.server_connection.as_ref().is_some_and(|c| {
                                c.session.server_flags & ed2k::server::SRV_TCPFLG_COMPRESSION != 0
                            });
                            if server_compresses {
                                state.offered_ed2k_hashes.remove(&fh);
                            }
                            state.request_offer_files = true;
                        }
                    }

                    let _ = app_handle.emit("shared-files-changed", serde_json::json!({
                        "phase": "download-complete",
                        "count": 1,
                    }));
                    info!(
                        "Indexed completed download: {} (shared={})",
                        shared_file.hash, shared_file.is_offered()
                    );
                }
            }
        }
    }
    if let DownloadEvent::Failed { ref transfer_id, ref error, ref failure_kind, generation } = event {
        let superseded = {
            let mut mgr = transfer_manager.write().await;
            let restore_check = mgr.finish_restore_verification(transfer_id, generation, true);
            !restore_check
                && cancel_failure_is_superseded(error, mgr.get_control(transfer_id).as_deref())
        };
        if superseded {
            debug!("Ignoring {transfer_id}'s cancel from a worker that has since been replaced");
            return;
        }
        state.active_source_senders.remove(transfer_id);
        state.active_established_senders.remove(transfer_id);
        state.active_source_overflow.remove(transfer_id);
        // `active_kad_search_state` stays: it is the file's KAD search clock,
        // and a re-queue below must not reset it to "search now".
        state.download_handles.remove(transfer_id);
        if let Some(pfs) = state.per_file_sources.get_mut(transfer_id) {
            pfs.reset_active_states();
        }

        // Cancel stale KAD source searches so they don't waste
        // bandwidth while the download is re-queued.
        let stale_sids: Vec<SearchId> = state.download_source_searches.iter()
            .filter(|(_, (tid, _))| tid == transfer_id)
            .map(|(sid, _)| *sid)
            .collect();
        for sid in &stale_sids {
            state.download_source_searches.remove(sid);
            if let Some(removed) = state.search_manager.remove(sid) {
                state.routing_table.release_contacts_in_use(&removed.in_use_ids);
            }
        }
        let failure_stage = ed2k::transfer::infer_stage_from_error(error).to_string();
        let failure_kind_name = ed2k::transfer::failure_kind_name(failure_kind);
        let failure_code = ed2k::transfer::classify_failure(error, failure_kind);
        let failure_summary = failure_code.message();
        // Our own folder refused the write; no peer was involved, so none is
        // blamed or penalized. The row still re-queues below and recovers by
        // itself once the folder is fixed, which is what eMule does too.
        // An earlier download folder that is offline holds the download back
        // the same way, until the drive with its progress is connected again;
        // the row says so, and the download folder itself is fine.
        let is_folder_error = matches!(
            failure_code,
            ed2k::transfer::TransferFailureCode::DownloadFolderUnavailable
                | ed2k::transfer::TransferFailureCode::DownloadFolderBusy
                | ed2k::transfer::TransferFailureCode::PartFolderOffline
        );
        if is_folder_error {
            warn!("Download {transfer_id} cannot use its download folder: {error}");
        }
        if failure_code == ed2k::transfer::TransferFailureCode::DownloadFolderUnavailable {
            emit_download_folder_unavailable(app_handle);
        }
        // The finished `.part` could not be read back, or moved once
        // verified. Also local: no source is blamed, the same as a folder
        // error.
        let is_local_read_error = matches!(
            failure_code,
            ed2k::transfer::TransferFailureCode::FinalVerifyInconclusive
                | ed2k::transfer::TransferFailureCode::LocalReadFailed
                | ed2k::transfer::TransferFailureCode::CompletionMoveFailed
        );
        let copy_check = super::resume_downloads::take_copy_check(transfer_id);
        let blames_source = !is_folder_error && !is_local_read_error && copy_check.is_none();

        // Prefer is_user_cancel_error for source-failure classification;
        // also honour an already-cancelled control (cancel race).
        // `settled_by_user` covers the rest of the same story: Pause
        // and Stop cancel the control, which tears the part writer
        // down under any in-flight write and surfaces here as a
        // source failure. The row is already Paused/Stopped by the
        // IPC command, so labelling its source as failed is noise
        // about a teardown the user asked for. The status guards
        // further down already keep the *transfer* out of Failed;
        // this keeps the label off the row too.
        let (is_user_cancel, peer_id_str, settled_by_user) = {
            let mgr = transfer_manager.read().await;
            let t = mgr.get_transfer(transfer_id);
            (
                ed2k::transfer::is_user_cancel_error(error)
                    || mgr.is_control_cancelled(transfer_id),
                t.map(|t| t.peer_id.clone()).unwrap_or_default(),
                t.is_some_and(|t| matches!(
                    t.status,
                    TransferStatus::Paused
                        | TransferStatus::Stopped
                        | TransferStatus::Insufficient
                        | TransferStatus::Completed
                )),
            )
        };

        if !is_user_cancel && !settled_by_user && blames_source {
            let _ = app_handle.emit("transfer:source-failed", serde_json::json!({
                "transfer_id": transfer_id,
                "source": peer_id_str,
                "stage": &failure_stage,
                "kind": &failure_kind_name,
                "reason": failure_summary,
                "reason_code": failure_code.as_code(),
            }));
        }

        // No source is marked dead here. A worker's own failure is not one
        // source's: `peer_id` is only the address the download started with,
        // and the failure may be another peer's or the whole file's. Each
        // source's failures arrive as SourceDetail events with its address.

        // A restored download whose finished copy was not its file resumes
        // as it was left, and one the user had paused or stopped, or that
        // was waiting for disk space, stays so.
        if let Some(
            status @ (TransferStatus::Paused
            | TransferStatus::Stopped
            | TransferStatus::Insufficient),
        ) = copy_check
        {
            let restored = restore_status_after_copy_check(
                &mut *transfer_manager.write().await,
                transfer_id,
                status.clone(),
            );
            if restored {
                let key = crate::commands::transfers::transfer_status_key(&status);
                spawn_transfer_status_write(
                    transfer_status_writes,
                    db.clone(),
                    transfer_id.clone(),
                    key,
                );
                crate::commands::transfers::emit_transfer_status(app_handle, transfer_id, &status);
            }
            info!("Restored download {transfer_id} keeps its {status:?} state: {error}");
            return;
        }

        // eMule-style: downloads never auto-fail. Re-queue for source
        // retry unless the user explicitly cancelled — or the local
        // disk is full (Insufficient), which is transfer-level —
        // or the Ember BLAKE3 pin missed. That last one is also
        // transfer-level: the ed2k parts already matched, so
        // searching more sources cannot change the digest. A remote
        // pin that missed is dropped instead, and the download
        // re-queued to finish without it
        // (`drop_refuted_remote_ember_pin`).
        // `is_user_cancel` was resolved above, before the
        // `transfer:source-failed` emit it also gates.
        let is_disk_full = *failure_kind == SourceFailureKind::InsufficientDisk
            || ed2k::transfer::is_disk_full_error(error);
        let is_ember_pin_fail = ed2k::transfer::is_ember_blake3_mismatch(error)
            || failure_code
                == ed2k::transfer::TransferFailureCode::EmberContentHashMismatch;
        let is_aich_pin_fail = ed2k::transfer::is_expected_aich_mismatch(error)
            || failure_code == ed2k::transfer::TransferFailureCode::AichHashMismatch;
        let remote_pin_dropped = is_ember_pin_fail
            && !is_aich_pin_fail
            && !is_user_cancel
            && drop_refuted_remote_ember_pin(
                &mut state.ember_content_hashes,
                &mut *transfer_manager.write().await,
                transfer_id,
                crate::sharing::feed_downloads::is_feed_download(transfer_id)
                    || crate::sharing::feed_files::is_internal_fetch(transfer_id),
            );
        if remote_pin_dropped {
            warn!("Dropped the remote Ember digest {transfer_id} failed on; re-queuing it to finish on its ed2k hash");
            let cleared = transfer_manager
                .read()
                .await
                .get_transfer(transfer_id)
                .is_some_and(|t| t.ember_file_hash.is_none());
            if cleared {
                // Awaited: left to run detached, the clear could land after a
                // later save of this transfer and wipe a digest pinned since.
                let (db, id) = (db.clone(), transfer_id.clone());
                let result = tokio::task::spawn_blocking(move || db.clear_transfer_ember_file_hash(&id))
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|r| r);
                if let Err(e) = result {
                    warn!("Could not forget the refuted Ember digest of {transfer_id}: {e}");
                }
            }
        }
        if (is_ember_pin_fail || is_aich_pin_fail) && !is_user_cancel && !remote_pin_dropped {
            state.pending_downloads.remove(transfer_id);
            // A remote-derived digest that fails the content check is
            // worse than no digest at all: every later start for this
            // hash re-reads it from the map, so the file can never
            // complete however many honest sources turn up, and the
            // ed2k/AICH hashes that *did* match count for nothing.
            // Drop it so a better-corroborated walk — or an explicit
            // click — can pin again. A digest computed from local
            // bytes stays: that one is evidence the downloaded bytes
            // are wrong, not evidence the pin is.
            if is_ember_pin_fail {
                let file_hash = {
                    let mgr = transfer_manager.read().await;
                    mgr.get_transfer(transfer_id)
                        .and_then(|t| hex::decode(&t.file_hash).ok())
                        .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
                };
                if let Some(fh) = file_hash {
                    let remote_pin = state
                        .ember_content_hashes
                        .get(&fh)
                        .is_some_and(|pin| {
                            pin.provenance != EmberDigestProvenance::Local
                        });
                    if remote_pin {
                        state.ember_content_hashes.remove(&fh);
                        warn!(
                            "Cleared unverifiable Ember digest pin for {} after a content mismatch",
                            hex::encode(fh)
                        );
                    }
                }
            }
            info!(
                "{} pin failed for {transfer_id} — not re-queuing",
                if is_ember_pin_fail { "Ember BLAKE3" } else { "AICH" }
            );
        } else if failure_code == ed2k::transfer::TransferFailureCode::LocalReadFailed
            && !is_user_cancel
        {
            // The worker already retried and re-read part by part; another
            // attempt would read the same drive. Falls through to Failed so
            // the row says why, and a manual resume starts the count afresh.
            state.pending_downloads.remove(transfer_id);
            forget_requeue_history(transfer_id);
            warn!("Download {transfer_id} cannot be read back from disk — not re-queuing");
        } else if failure_code == ed2k::transfer::TransferFailureCode::CompletionMoveFailed
            && !is_user_cancel
            // A drive that went away in the middle is waited for, and says
            // nothing of the next move. A feed's file goes to a folder of its
            // own, whatever became of that one.
            && (crate::sharing::feed_downloads::is_feed_download(transfer_id)
                || crate::sharing::feed_files::is_internal_fetch(transfer_id)
                || finished_folder_there(settings).await)
            && note_completion_move_failure(transfer_id) >= COMPLETION_MOVE_ATTEMPTS
        {
            // Each attempt re-reads the whole file to verify it first, and the
            // same move failed again. Falls through to Failed with the `.part`
            // kept, like the read failure above.
            state.pending_downloads.remove(transfer_id);
            forget_requeue_history(transfer_id);
            forget_completion_move_failures(transfer_id);
            warn!(
                "Download {transfer_id} could not be moved into Downloads again — not re-queuing"
            );
        } else if is_disk_full && !is_user_cancel {
            let file_name = {
                let mgr = transfer_manager.read().await;
                mgr.get_transfer(transfer_id)
                    .map(|t| t.file_name.clone())
                    .unwrap_or_default()
            };
            state.pending_downloads.remove(transfer_id);
            let freed_slots = mark_download_insufficient(
                transfer_manager,
                db,
                app_handle,
                transfer_id,
                &file_name,
                transfer_status_writes,
            )
            .await;
            // Start any downloads promoted into the freed concurrent
            // slots before continuing (T2).
            for t in freed_slots {
                crate::commands::transfers::emit_transfer_status(
                    app_handle,
                    &t.id,
                    &t.status,
                );
                let control =
                    reregister_transfer_control(transfer_manager, &t.id).await;
                handle_command(
                    udp_socket,
                    NetworkCommand::StartDownload {
                        file_hash: t.file_hash.clone(),
                        file_name: t.file_name.clone(),
                        file_size: t.total_size,
                        peer_ip: t
                            .peer_id
                            .split(':')
                            .next()
                            .unwrap_or("")
                            .to_string(),
                        peer_port: t
                            .peer_id
                            .split(':')
                            .nth(1)
                            .and_then(|p| p.parse().ok())
                            .unwrap_or(0),
                        extra_sources: Vec::new(),
                        ember_file_hash: t.ember_file_hash.clone().unwrap_or_default(),
                        expected_aich: t.expected_aich.clone(),
                        transfer_id: t.id.clone(),
                        control,
                        discovery_only: false,
                        friend_ember_hash: None,
                    },
                    state,
                    local_index,
                    fresh_part_hashes,
                    settings,
                    dl_event_tx,
                    bandwidth_limiter,
                    db,
                    app_handle,
                    transfer_manager,
                    source_manager,
                    credit_manager,
                    stats_manager,
                    known_files,
                    server_udp,
                    firewall_probe_ips,
                    shared_banned_ips,
                    shared_banned_hashes,
                    shared_friends_only_hashes,
                    shared_server_addr,
                    shared_ember_payload,
                    ember_payload_generation,
                    geoip,
                    friend_hashes,
                    mutual_friend_hashes,
                    ember_hash,
                    ul_event_tx,
                    ed25519_pubkey,
                    ed25519_secret_key,
                    upload_queue_handle,
                    transfer_status_writes,
                )
                .await;
            }
            // Must not fall through to handle_download_event →
            // fail()/transfer-failed, which would overwrite the
            // resumable Insufficient state as Failed.
            return;
        } else {
        // Re-queue all non-cancel failures (including final-hash
        // mismatch after part reopen) so recovery can continue.
        if !is_user_cancel {
            let transfer_info = {
                let mgr = transfer_manager.read().await;
                mgr.get_transfer(transfer_id).cloned()
            };
            if let Some(t) = transfer_info {
                // Pause/Stop/Insufficient must not be undone by a
                // late Failed requeue (T1/T3).
                //
                // `Completed`/`Failed` belong here for the reason the
                // `Failed` arm of `handle_download_event` documents: a
                // worker that raced completion must not persist a
                // failure for a download whose bytes verified. That
                // guard cannot help us — this block ends in `continue`,
                // so it is never reached. Without these two states a
                // late duplicate `Failed` wrote `failure_reason` and a
                // "Retrying after …" health onto the terminal row
                // (`get_transfer_mut` searches `completed` too),
                // re-registered a control `complete()` had removed,
                // re-inserted a pending entry that can never start, and
                // queued a `"searching"` status write whose sequence is
                // NEWER than the completion write — so the DB row
                // regressed from `completed` and the finished file was
                // re-downloaded on the next launch.
                if matches!(
                    t.status,
                    TransferStatus::Paused
                        | TransferStatus::Stopped
                        | TransferStatus::Insufficient
                        | TransferStatus::Completed
                        | TransferStatus::Failed
                ) {
                    return;
                }
                let control = TransferControl::new();
                let health_update = {
                    let mut mgr = transfer_manager.write().await;
                    // Re-check under write lock — status can flip
                    // between the read above and here.
                    let blocked = mgr.get_transfer(transfer_id).is_some_and(|row| {
                        matches!(
                            row.status,
                            TransferStatus::Paused
                                | TransferStatus::Stopped
                                | TransferStatus::Insufficient
                                | TransferStatus::Completed
                                | TransferStatus::Failed
                        )
                    });
                    if blocked {
                        None
                    } else {
                        if let Some(active_t) = mgr.active.get_mut(transfer_id) {
                            active_t.status = TransferStatus::Searching;
                            active_t.speed = 0;
                        }
                        // A finished copy that is not the file says nothing
                        // about the download, which goes on as it was left.
                        let update = if copy_check.is_some() {
                            mgr.clear_retry_context(transfer_id)
                        } else {
                            mgr.set_failure_context(
                                transfer_id,
                                Some(failure_code),
                                Some(failure_kind_name.clone()),
                                Some(failure_stage.clone()),
                            );
                            mgr.set_retrying_after(transfer_id, failure_code)
                        };
                        mgr.register_control(transfer_id, control.clone());
                        let status = mgr
                            .get_transfer(transfer_id)
                            .map(|row| row.status.clone())
                            .unwrap_or(TransferStatus::Searching);
                        Some((update, status))
                    }
                };
                let Some((health_update, requeued_status)) = health_update else {
                    return;
                };
                {
                    if let Some(update) = health_update.as_ref() {
                        emit_transfer_health(app_handle, update);
                    }
                }
                let prev_search_count = state.pending_downloads
                    .get(transfer_id)
                    .map(|pd| pd.search_count);
                let search_count = note_requeue(transfer_id, prev_search_count, t.completed_size);
                insert_pending_download_bounded(&mut state.pending_downloads, transfer_id.clone(), PendingDownload {
                    transfer_id: transfer_id.clone(),
                    file_hash: t.file_hash.clone(),
                    file_name: t.file_name.clone(),
                    file_size: t.total_size,
                    expected_aich: t.expected_aich.clone(),
                    control,
                    search_count,
                    last_search_at: requeue_last_search_at(search_count, std::time::Instant::now()),
                    priority: priority_str_to_u32(&t.priority),
                });
                if copy_check.is_some() {
                    info!("Restored download {transfer_id} resumes as it was left: {error}");
                    spawn_transfer_status_write(
                        transfer_status_writes,
                        db.clone(),
                        transfer_id.clone(),
                        crate::commands::transfers::transfer_status_key(&requeued_status),
                    );
                    crate::commands::transfers::emit_transfer_status(
                        app_handle,
                        transfer_id,
                        &requeued_status,
                    );
                    return;
                }
                info!("Re-queued failed download {} for source retry: {}", transfer_id, error);
                spawn_transfer_status_write(
                    transfer_status_writes,
                    db.clone(),
                    transfer_id.clone(),
                    "searching",
                );

                let _ = app_handle.emit("transfer-status", serde_json::json!({
                    "id": transfer_id,
                    "status": "searching",
                    "failure_reason": failure_summary,
                    "failure_code": failure_code.as_code(),
                    "failure_kind": failure_kind_name,
                    "failure_stage": failure_stage,
                    "health": "degraded",
                    "health_reason": TransferHealthCode::retrying_after(failure_code),
                    "health_code": TransferHealthCode::RetryingAfter.as_code(),
                }));
                return;
            }
        }
        if is_user_cancel {
            // cancel_transfers_batch / CancelDownload already removed the
            // row and recorded history as "cancelled". Falling
            // through would emit transfer-failed and paint the
            // download bar red for a moment before the UI drops it.
            forget_requeue_history(transfer_id);
            return;
        }
        } // end else (!is_disk_full)
    }
    // Inject source-exchange-discovered sources into the active download
    if let DownloadEvent::SourceExchange { ref transfer_id, ref file_hash, ref sources } = event {
        let matching_ids = {
            let mgr = transfer_manager.read().await;
            let hash_hex = hex::encode(file_hash);
            matching_active_transfer_ids_for_hash(state, &mgr, &hash_hex)
        };
        let mut injected = 0usize;
        for sx in sources {
            if state.dead_sources.is_dead_source_for_file(file_hash, u32::from(sx.ip), sx.tcp_port) {
                continue;
            }
            let uh = if sx.user_hash != [0u8; 16] { Some(sx.user_hash) } else { None };
            let co = if sx.crypt_options != 0 { Some(sx.crypt_options) } else { None };
            let ds = ed2k::multi_source::DownloadSource {
                peer_ip: sx.ip.to_string(),
                peer_port: sx.tcp_port,
                available_parts: Vec::new(),
                peer_user_hash: uh,
                peer_connect_options: co,
            };
            let stats = inject_source_on_word(
                state,
                *file_hash,
                &matching_ids,
                &ds,
                0,
                SourceWord::Unvouched,
            );
            injected += stats.injected;
        }
        if injected > 0 {
            info!(
                "Source Exchange: injected {} sources into active download {}",
                injected, transfer_id
            );
        }
    }
    // Inject Ember Peer Exchange sources into matching active downloads
    if let DownloadEvent::EmberSources { ref transfer_id, ref entries, ref relay_attestations, from_ember_hash, from_ip } = event {
        // The same predicate the DHT source path uses, so one source is not
        // brokered when gossiped and asked to call back when found by search.
        let we_are_unreachable = ember_tcp_firewalled(state);
        if check_and_record_epx_rate(&mut state.ember_epx_rate, from_ip) {
            handle_epx_sources(state, transfer_manager, source_manager, entries, relay_attestations, from_ember_hash, &format!("download {transfer_id}"), ember::ingest::SourceTeller::Peer, we_are_unreachable, &HashMap::new()).await;
        } else {
            debug!("Ignoring EPX from {from_ip}: too many lists lately");
        }
    }

    if let DownloadEvent::EmberPeerDiscovered { ip, tcp_port, udp_port } = event {
        // A live eD2K session is an introduction. Do not apply
        // `block_private_ips` here — that would hide a LAN 1.5.x
        // neighbour from Ember DHT even though TCP already accepted it.
        note_connected_ember_peer(
            udp_socket,
            state,
            settings.ember_native_enabled,
            ip,
            tcp_port,
            udp_port,
        )
        .await;
    }

    if let DownloadEvent::EmberFriendRequest {
        ember_hash,
        pubkey,
        nickname,
        peer_ip,
        peer_port,
        verified,
    } = event
    {
        // File-transfer sockets (the downloader's side of an
        // upload) are how Add Friend on the uploads pane
        // delivers `OP_EMBER_FRIEND_REQ` when the peer is
        // firewalled and FindFriendAndConnect cannot dial
        // back. `verified` is true only on a friend's connect-back
        // for a friend transfer, which rides a secure-v2 session; a
        // plain eD2K socket never proves the peer's key, so there
        // strangers queue with the unverified badge, and a
        // reciprocal accept from someone we already added is
        // ignored rather than auto-confirmed.
        process_inbound_friend_request(
            db,
            app_handle,
            &mut state.online_friends,
            mutual_friend_hashes,
            ember_hash,
            pubkey,
            &nickname,
            &peer_ip,
            peer_port,
            verified,
        )
        .await;
        return;
    }

    if let DownloadEvent::SourceParts { transfer_id, file_hash, ip, port, parts } = event {
        // Only while the download runs: one that has ended took its list with
        // it, and a late report must not bring that back.
        if let (true, Ok(v4)) = (state.active_source_senders.contains_key(&transfer_id), ip.parse::<Ipv4Addr>()) {
            let max_sources = state.max_sources_per_file;
            state
                .per_file_sources
                .entry(transfer_id)
                .or_insert_with(|| ed2k::sources::PerFileSourceList::new(file_hash, max_sources))
                .note_reported_parts(v4, port, parts);
        }
        return;
    }

    // Kept clear of the `"failed"` handling below on purpose: nothing was
    // asked of the friend, so no fail count, dead-source entry or reputation
    // event may follow.
    if let Some(source) = friend_transfer_only_source(&event) {
        if let Some((transfer_id, v4, port, friend)) = source {
            route_friend_transfer_only_source(
                state,
                db,
                local_index,
                known_files,
                transfer_manager,
                friend_hashes,
                pending_kad_callbacks,
                app_handle,
                transfer_id,
                v4,
                port,
                friend,
            )
            .await;
        }
        return;
    }

    // eMule-style: only mark per-source connections dead for
    // permanent failures (FNF, hash mismatch).  Transient TCP
    // errors are expected in P2P and should not block the source.
    if let DownloadEvent::SourceDetail { ref transfer_id, ref ip, port, ref status, ref queue_rank, ref failure_kind, ref client_software, .. } = event {
        // Update persistent per-file source state. Not for a web source: its
        // address is a mirror's host, which as a dotted quad would otherwise
        // be taken for a peer on port 80 or 443.
        let peer_v4 = (!ed2k::web_sources::is_web_source_label(client_software))
            .then(|| ip.parse::<Ipv4Addr>().ok())
            .flatten();
        if let Some(v4) = peer_v4 {
            if let Some(pfs) = state.per_file_sources.get_mut(transfer_id) {
                let shared = pfs.share_rank(v4, port);
                match status.as_str() {
                    // `v4` at this call site always comes from an active
                    // per-source connection worker (see `DownloadEvent::
                    // SourceDetail`'s emitters), which by construction
                    // requires a real, dialable IP — never the identity-only
                    // `UNSPECIFIED` placeholder rows KAD/server LowID
                    // publishes create — so `None` here can't collide with
                    // an unrelated peer's row (see `PerFileSourceList::
                    // resolve_idx`).
                    "connecting" => pfs.set_connecting(v4, port, None),
                    "queued" => pfs.set_on_queue(v4, port, *queue_rank, None),
                    "queue_full" => pfs.set_on_queue(v4, port, None, None),
                    // Slot granted, waiting on the first block —
                    // eMule is already DS_DOWNLOADING here.
                    "stalled" | "transferring" => pfs.set_downloading(v4, port, None),
                    "completed" => pfs.set_transfer_ended(v4, port, None),
                    "failed" => {
                        pfs.forget_reported_parts(v4, port);
                        if state.banned_ips.contains(&v4) {
                            pfs.set_banned(v4, port, None);
                        } else {
                            let penalty = match failure_kind {
                                Some(SourceFailureKind::Transient) => 1,
                                Some(SourceFailureKind::DownloadTimeout) => 2,
                                Some(SourceFailureKind::Permanent) => 4,
                                // Disk-full is transfer-level, not a peer fault —
                                // don't punish the source.
                                Some(SourceFailureKind::InsufficientDisk) => 0,
                                None => 1,
                            };
                            // It lacks the file, so we wait for it there no more.
                            if matches!(failure_kind, Some(SourceFailureKind::Permanent)) {
                                ed2k::peer_sessions::release_queued_file(None, v4, &[port], &pfs.file_hash);
                            }
                            pfs.set_failed_with_penalty(v4, port, penalty, None);
                        }
                    }
                    "no_needed_parts" => pfs.set_none_needed_parts(v4, port, None),
                    "parts_busy" => pfs.set_parts_busy(v4, port, None),
                    "duplicate" => pfs.clear_duplicate_route(v4, port, None),
                    "not_asked" => pfs.set_not_asked(v4, port, None),
                    "too_many_conns" => pfs.set_too_many_conns(v4, port, None),
                    _ => {}
                }
                // What we tell other Ember users depends on how a source does.
                if pfs.share_rank(v4, port) != shared {
                    state.ember_payload_dirty = true;
                }
            }
        }

        // Soft defer only — do not push a Failed row into the UI.
        if status == "parts_busy" {
            return;
        }

        if status == "failed" {
            let failure_kind_name = match failure_kind {
                Some(SourceFailureKind::Permanent) => "permanent",
                Some(SourceFailureKind::DownloadTimeout) => "timeout",
                Some(SourceFailureKind::InsufficientDisk) => "insufficient_disk",
                Some(SourceFailureKind::Transient) | None => "transient",
            };
            let _ = app_handle.emit("transfer:source-failed", serde_json::json!({
                "transfer_id": transfer_id,
                "source": format!("{}:{}", ip, port),
                "kind": failure_kind_name,
            }));
            // Before writing this source off, check whether it is
            // the friend this download came from. A friend behind
            // NAT can't be dialed but can dial us, and asking them
            // over their friend session needs no eD2K server, no
            // KAD buddy, and no HighID on either side — so a friend
            // transfer no longer depends on ID status the way the
            // callback paths below do.
            let friend_escalated = if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                maybe_escalate_to_friend_transfer(
                    state,
                    db,
                    local_index,
                    known_files,
                    transfer_manager,
                    credit_manager,
                    friend_hashes,
                    pending_kad_callbacks,
                    app_handle,
                    transfer_id,
                    v4,
                    port,
                )
                .await
            } else {
                false
            };
            if let (false, Ok(v4)) = (friend_escalated, ip.parse::<Ipv4Addr>()) {
                let is_permanent = matches!(failure_kind, Some(SourceFailureKind::Permanent));
                let file_hash = transfer_manager
                    .read()
                    .await
                    .get_transfer(transfer_id)
                    .and_then(|t| parse_ed2k_hash16(&t.file_hash));
                if let Some(fh) = file_hash {
                    record_source_failure(&mut state.dead_sources, fh, v4, port, is_permanent);
                    if is_permanent {
                        retire_dead_source_from_registry(source_manager, &fh, v4, port)
                            .await;
                        debug!("Marked source {}:{} as dead for {} (permanent failure)", ip, port, hex::encode(fh));
                    }
                }
            }
            // Escalated to a friend connect-back: the source is
            // parked, not failed. Stop the event here — same soft
            // defer as `parts_busy` above — so `handle_download_event`
            // can't overwrite the `FriendConnect` row with `Failed`
            // and emit a trailing `"failed"` that makes the drawer
            // drop the row. Skipping the reputation block below is
            // deliberate: we are not treating this as the friend's
            // fault.
            if friend_escalated {
                return;
            }
        }
        // Reputation: record handshake success; only score real
        // download timeouts as Timeout (not our disk-full, permanent
        // "no file", or other non-timeout failures).
        if status == "transferring" {
            if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                let sm = source_manager.read().await;
                let maybe_uh = sm.find_user_hash_by_addr(v4, port);
                drop(sm);
                if let Some(uh) = maybe_uh {
                    let (node_banned, ip_banned) =
                        state.reputation.record_event_with_ip(
                            &uh,
                            v4,
                            ember::reputation::ReputationEvent::SuccessfulHandshake,
                        );
                    if node_banned || ip_banned {
                        apply_reputation_ban_ips(
                            state,
                            shared_banned_ips,
                            std::iter::once(v4),
                            &uh,
                        );
                    }
                }
            }
        } else if status == "failed"
            && matches!(failure_kind, Some(SourceFailureKind::DownloadTimeout))
        {
            if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                let sm = source_manager.read().await;
                let maybe_uh = sm.find_user_hash_by_addr(v4, port);
                drop(sm);
                if let Some(uh) = maybe_uh {
                    let (node_banned, ip_banned) =
                        state.reputation.record_event_with_ip(
                            &uh,
                            v4,
                            ember::reputation::ReputationEvent::Timeout,
                        );
                    if node_banned || ip_banned {
                        apply_reputation_ban_ips(
                            state,
                            shared_banned_ips,
                            std::iter::once(v4),
                            &uh,
                        );
                    }
                }
            }
        }
    }
    if let DownloadEvent::DataReceived { ref file_hash, start, end, sender_ip, .. } = event {
        state.corruption_blackbox.record_data(*file_hash, start, end, sender_ip);
    }
    if let DownloadEvent::PartVerified { ref file_hash, part_start, part_end, ref sender_user_hash, .. } = event {
        state.corruption_blackbox.verified_part(file_hash, part_start, part_end);
        // A part that verified needs no recovery, and one that fails later
        // starts its AICH retries afresh.
        if let (Ok(part_index), Ok(mut map)) = (
            u32::try_from(part_start / ed2k::hash::PARTSIZE),
            state.aich_recovery_pending.write(),
        ) {
            map.remove(&(*file_hash, part_index));
        }
        ed2k::web_sources::note_verified_range(file_hash, part_start, part_end);
        if let Some(ref uh) = sender_user_hash {
            state.reputation.record_event(uh, ember::reputation::ReputationEvent::SuccessfulChunk);
        }
    }
    if let DownloadEvent::PartCorrupted { ref file_hash, part_start, part_end, ref sender_user_hash, .. } = event {
        // Web mirrors are not in the corruption blackbox, which tracks peers
        // by address. One retired for this is dropped from the download for
        // good.
        let ed2k::web_sources::CorruptVerdict { retired, suspected } =
            charge_web_sources(&state.corruption_blackbox, file_hash, part_start, part_end);
        for (url, times) in suspected {
            debug!("Web source {url} shared a part that failed verification ({times} so far); not charged");
        }
        if !retired.is_empty() {
            let db_web = db.clone();
            let fh = hex::encode(file_hash);
            tokio::task::spawn_blocking(move || {
                for url in retired {
                    warn!("Web source {url} retired: parts it wrote failed verification");
                    if let Err(e) = db_web.delete_transfer_web_source(&fh, &url) {
                        debug!("Could not forget a retired web source of {fh}: {e}");
                    }
                }
            });
        }
        // Snapshot who contributed still-unverified bytes to this
        // exact part range BEFORE `corrupted_part` marks them
        // corrupt (marking doesn't change which IP owns a block,
        // so ordering isn't strictly required, but doing it first
        // keeps the "who could plausibly be blamed" question
        // independent of the mutation below).
        let contributors = state
            .corruption_blackbox
            .corrupted_part_contributors(file_hash, part_start, part_end);
        let fully_attributed = state
            .corruption_blackbox
            .part_fully_attributed(file_hash, part_start, part_end);
        let ban_list = state.corruption_blackbox.corrupted_part(file_hash, part_start, part_end);
        for ip in ban_list {
            // Sustained corruption is a deterministic, serious
            // signal — persist it so the ban survives a restart and
            // the periodic banned_ips cap reset.
            let reason = format!("corruption blackbox (high corruption ratio for file {})", hex::encode(file_hash));
            apply_persistent_ip_ban(
                &mut state.banned_ips,
                shared_banned_ips,
                db,
                ip,
                &reason,
                AUTO_BAN_TTL_CONTENT_SECS,
            );
        }
        // `sender_user_hash` is whichever peer's connection
        // happened to deliver the bytes that completed this part
        // and triggered verification — in a multi-source
        // download that is NOT necessarily the peer whose bytes
        // were actually bad. Only apply the per-connection
        // reputation strike when that peer was the sole
        // contributor of unverified data in this part; the
        // byte-ratio ban above (which is genuinely per-IP
        // attributed) already covers the ambiguous multi-source
        // case without punishing an innocent connection. With no
        // contributor on record, or bytes in the part nobody here is
        // on record for (a resumed `.part`), the finisher is no more
        // likely to be at fault than anyone else.
        if contributors.len() == 1 && fully_attributed {
            if let Some(ref uh) = sender_user_hash {
                let contributor_ip = contributors.iter().next().copied();
                let (node_banned, ip_banned) = if let Some(ip) = contributor_ip {
                    state.reputation.record_event_with_ip(
                        uh,
                        ip,
                        ember::reputation::ReputationEvent::CorruptData,
                    )
                } else {
                    (
                        state.reputation.record_event(
                            uh,
                            ember::reputation::ReputationEvent::CorruptData,
                        ),
                        false,
                    )
                };
                if node_banned || ip_banned {
                    // Only the address that sent the bytes. Other addresses
                    // filed under this user hash came from source records and
                    // exchanges that anyone can forge; the identity itself is
                    // refused by hash from now on.
                    apply_reputation_ban_ips(state, shared_banned_ips, contributor_ip, uh);
                }
            }
        }
    }
    if let DownloadEvent::ProtocolViolation { sender_ip, ref sender_user_hash } = event {
        // Reputation-scored, not a deterministic abuse ban: a
        // single violation just nudges the score down, and only a
        // repeat offender crosses the ban threshold. We therefore
        // don't DB-persist here — reputation lifetime (and its
        // per-user-hash enforcement) is governed by reputation.json,
        // mirroring the other reputation-driven IP bans.
        if let Some(ref uh) = sender_user_hash {
            let (node_banned, ip_banned) =
                state.reputation.record_event_with_ip(
                    uh,
                    sender_ip,
                    ember::reputation::ReputationEvent::ProtocolViolation,
                );
            if node_banned || ip_banned {
                // The offending address only; see the CorruptData arm.
                apply_reputation_ban_ips(state, shared_banned_ips, [sender_ip], uh);
            }
        } else {
            // No user hash to score against — fall back to a
            // durable IP ban so the offender cannot reconnect
            // for the auto-ban TTL (and so over-cap rebuilds
            // do not silently drop the entry).
            apply_persistent_ip_ban(
                &mut state.banned_ips,
                shared_banned_ips,
                db,
                sender_ip,
                "protocol violation (no user hash)",
                AUTO_BAN_TTL_CONTENT_SECS,
            );
        }
    }
    if let DownloadEvent::AichRecoveryFailed { ref file_hash, part_index, failed_ip, .. } = event {
        let noted = state.aich_recovery_pending.write().ok().map(|mut map| {
            let entry = map.entry((*file_hash, part_index)).or_insert_with(|| (Vec::new(), 0));
            if !entry.0.contains(&failed_ip) {
                entry.0.push(failed_ip);
            }
            entry.1 += 1;
            (entry.1, entry.0.clone())
        });
        if let Some((retry_count, failed_ips)) = noted {
            if retry_count < 3 {
                let hash_hex = hex::encode(file_hash);
                let candidate = state
                    .per_file_sources
                    .values()
                    .find(|pfs| pfs.file_hash == *file_hash)
                    .and_then(|pfs| aich_recovery_candidate(pfs, part_index, &failed_ips))
                    .map(|src| {
                        (
                            ed2k::multi_source::DownloadSource {
                                peer_ip: src.ip.to_string(),
                                peer_port: src.tcp_port,
                                available_parts: src.available_parts.clone(),
                                peer_user_hash: src.source_user_hash,
                                peer_connect_options: None,
                            },
                            src.udp_port,
                        )
                    });
                if let Some((src, udp_port)) = candidate {
                    debug!(
                        "AICH retry {retry_count}/3 for file {} part {part_index}: next candidate {}:{}",
                        hash_hex, src.peer_ip, src.peer_port
                    );
                    // Handed to the worker to connect to. The pending entry
                    // is what names the part to ask it to recover, and the
                    // addresses already tried.
                    let matching_ids = {
                        let mgr = transfer_manager.read().await;
                        matching_active_transfer_ids_for_hash(state, &mgr, &hash_hex)
                    };
                    inject_source_on_word(
                        state,
                        *file_hash,
                        &matching_ids,
                        &src,
                        udp_port,
                        SourceWord::Unvouched,
                    );
                } else {
                    debug!(
                        "AICH retry {retry_count}/3 for file {} part {part_index}: no eligible source yet, will try when one connects",
                        hash_hex
                    );
                }
            } else {
                debug!(
                    "AICH retries exhausted (3/3) for file {} part {part_index}",
                    hex::encode(file_hash)
                );
            }
        }
    }
    if let DownloadEvent::Completed { ref transfer_id, .. } | DownloadEvent::Failed { ref transfer_id, .. } = event {
        let mgr = transfer_manager.read().await;
        if let Some(t) = mgr.get_transfer(transfer_id) {
            if let Ok(fh_bytes) = hex::decode(&t.file_hash) {
                if fh_bytes.len() == 16 {
                    let mut fh = [0u8; 16];
                    fh.copy_from_slice(&fh_bytes);
                    // A failure re-queues with the `.part` and its bytes kept,
                    // so who sent them is still the evidence a later corrupt
                    // part is judged on. Cancel and Remove clear it too.
                    if matches!(event, DownloadEvent::Completed { .. }) {
                        state.corruption_blackbox.remove_file(&fh);
                    }
                    if let Ok(mut map) = state.aich_recovery_pending.write() {
                        map.retain(|(file_hash, _), _| *file_hash != fh);
                    }
                }
            }
        }
        drop(mgr);
    }
    let completed_file_hash = if let DownloadEvent::Completed { ref transfer_id, .. } = event {
        let mgr = transfer_manager.read().await;
        mgr.get_transfer(transfer_id).map(|t| t.file_hash.clone())
    } else {
        None
    };
    let mut promoted = Vec::new();
    // Isolate per-event panics so one malformed/unexpected download
    // event can't unwind the whole network loop (→ outer catch →
    // shutdown). Mirrors the handle_command_inner/handle_udp_packet_inner
    // catch_unwind pattern.
    if let Err(p) = std::panic::AssertUnwindSafe(handle_download_event(event, app_handle, transfer_manager, source_manager, db, &mut promoted, stats_manager, settings.remove_finished_downloads, a4af_shared, credit_manager, mutual_friend_hashes, &settings.download_roots(), db_progress_batch, &mut state.callback_row_pending_since, transfer_status_writes, completed_worker)).catch_unwind().await {
        error!("handle_download_event panicked, dropping event: {}", describe_panic(&*p));
    }

    if let Some(ref file_hash) = completed_file_hash {
        let mut sf = spam_filter.write().await;
        sf.auto_mark_not_spam(file_hash);
        drop(sf);
        // Its mirrors have nothing left to give this download. Those the file
        // proved stay with it, for a copied link to carry.
        let proven = parse_ed2k_hash16(file_hash).map_or_else(Vec::new, |hash| {
            let proven = ed2k::web_sources::proven(&hash);
            ed2k::web_sources::forget(&hash);
            proven
        });
        let db_web = db.clone();
        let fh = file_hash.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(e) = db_web.keep_library_web_mirrors(&fh, &proven) {
                debug!("Could not keep the mirrors {fh} proved: {e}");
            }
            if let Err(e) = db_web.delete_transfer_web_sources(&fh) {
                debug!("Could not forget the web sources of {fh}: {e}");
            }
        });
    }
    for t in promoted {
        // The transfer just moved from the queue into the active set
        // with a fresh waiting status (Searching/Queued). Announce it
        // now so the row leaves "Queued" in real time instead of
        // waiting for the next reconciling poll.
        crate::commands::transfers::emit_transfer_status(
            app_handle,
            &t.id,
            &t.status,
        );
        let control = reregister_transfer_control(transfer_manager, &t.id).await;
        let (resume_peer_ip, resume_peer_port) = split_peer_id(&t.peer_id);
        handle_command(
            udp_socket,
            NetworkCommand::StartDownload {
                file_hash: t.file_hash.clone(),
                file_name: t.file_name.clone(),
                file_size: t.total_size,
                peer_ip: resume_peer_ip,
                peer_port: resume_peer_port,
                extra_sources: Vec::new(),
                ember_file_hash: t.ember_file_hash.clone().unwrap_or_default(),
                expected_aich: t.expected_aich.clone(),
                transfer_id: t.id.clone(),
                control,
                discovery_only: false,
                friend_ember_hash: None,
            },
            state,
            local_index,
            fresh_part_hashes,
            settings,
            dl_event_tx,
            bandwidth_limiter,
            db,
            app_handle,
            transfer_manager,
            source_manager,
            credit_manager,
            stats_manager,
            known_files,
            server_udp,
            firewall_probe_ips,
            shared_banned_ips,
            shared_banned_hashes,
            shared_friends_only_hashes,
            shared_server_addr,
            shared_ember_payload,
            ember_payload_generation,
            geoip,
            friend_hashes,
            mutual_friend_hashes,
            ember_hash,
            ul_event_tx,
            ed25519_pubkey,
            ed25519_secret_key,
            upload_queue_handle,
            transfer_status_writes,
        ).await;
    }

    // Do not auto-resume user-paused downloads when a transfer
    // completes — Pausing is an explicit user action. Concurrent
    // slot refill for queued (not paused) work is handled elsewhere.
}

#[cfg(test)]
mod friends_only_completion_tests {
    use super::*;

    #[test]
    fn new_copy_of_a_friends_restricted_file_completes_friends_only() {
        assert!(completed_download_friends_only(true, None, false));
    }

    #[test]
    fn a_record_of_a_file_we_no_longer_have_does_not_lift_a_friends_restriction() {
        assert!(completed_download_friends_only(true, Some(false), false));
    }

    #[test]
    fn a_friends_restriction_does_not_override_our_public_record() {
        assert!(!completed_download_friends_only(true, Some(false), true));
    }

    #[test]
    fn prior_restriction_is_kept_and_public_stays_public() {
        for held in [true, false] {
            assert!(completed_download_friends_only(false, Some(true), held));
            assert!(completed_download_friends_only(true, Some(true), held));
            assert!(!completed_download_friends_only(false, Some(false), held));
            assert!(!completed_download_friends_only(false, None, held));
        }
    }

    #[test]
    fn a_finished_download_is_shared_as_the_settings_and_its_category_say() {
        let mut settings = AppSettings::default();
        settings.download_category_sharing.insert("Private".into(), "off".into());
        settings.download_category_sharing.insert("Family".into(), "friends".into());
        assert_eq!(completed_download_sharing(&settings, ""), (true, false));
        assert_eq!(completed_download_sharing(&settings, "Video"), (true, false));
        assert_eq!(completed_download_sharing(&settings, "Family"), (true, true));
        assert_eq!(completed_download_sharing(&settings, "Private"), (false, false));

        settings.share_completed_downloads = false;
        assert_eq!(completed_download_sharing(&settings, "Video"), (false, false));
        assert!(!completed_download_sharing(&settings, "Family").0, "the switch keeps every category back");
    }
}

#[cfg(test)]
mod superseded_failure_tests {
    use super::*;

    #[test]
    fn cancel_while_the_registered_control_is_live_is_a_replaced_workers() {
        let replacement = TransferControl::new();
        assert!(cancel_failure_is_superseded("cancelled by user", Some(&replacement)));
    }

    #[test]
    fn cancel_of_the_registered_control_or_with_none_registered_is_handled() {
        let cancelled = TransferControl::new();
        cancelled.cancel();
        assert!(!cancel_failure_is_superseded("cancelled by user", Some(&cancelled)));
        assert!(!cancel_failure_is_superseded("cancelled by user", None));
    }

    #[test]
    fn other_failures_are_never_taken_for_a_replaced_workers() {
        let live = TransferControl::new();
        assert!(!cancel_failure_is_superseded("connection reset by peer", Some(&live)));
    }

    fn completed(id: &str, generation: Option<u64>) -> DownloadEvent {
        DownloadEvent::Completed {
            transfer_id: id.to_string(),
            final_path: None,
            part_hashes: Vec::new(),
            ember_verified: false,
            generation,
        }
    }

    fn failed(id: &str, generation: Option<u64>) -> DownloadEvent {
        DownloadEvent::Failed {
            transfer_id: id.to_string(),
            error: "connection reset by peer".to_string(),
            failure_kind: ed2k::transfer::SourceFailureKind::Transient,
            generation,
        }
    }

    #[test]
    fn results_from_a_worker_replaced_by_resume_are_dropped() {
        let mut mgr = TransferManager::new(2);
        let paused = TransferControl::new();
        mgr.register_control("dl", paused.clone());
        mgr.register_control("dl", TransferControl::new());

        let old = Some(paused.generation());
        assert!(drop_superseded_terminal_event(&failed("dl", old), &mut mgr));
        assert!(
            !drop_superseded_terminal_event(&completed("dl", old), &mut mgr),
            "a Completed means the file is already in Downloads, whoever sent it"
        );
    }

    #[test]
    fn results_from_the_registered_worker_are_handled() {
        let mut mgr = TransferManager::new(2);
        let worker = TransferControl::new();
        mgr.register_control("dl", worker.clone());

        let current = Some(worker.generation());
        assert!(!drop_superseded_terminal_event(&failed("dl", current), &mut mgr));
        assert!(!drop_superseded_terminal_event(&completed("dl", current), &mut mgr));
    }

    #[test]
    fn results_from_no_worker_or_with_no_control_registered_are_handled() {
        let mut mgr = TransferManager::new(2);
        let gone = Some(TransferControl::new().generation());
        assert!(!drop_superseded_terminal_event(&failed("dl", gone), &mut mgr));
        assert!(!drop_superseded_terminal_event(&completed("dl", gone), &mut mgr));

        mgr.register_control("dl", TransferControl::new());
        assert!(!drop_superseded_terminal_event(&failed("dl", None), &mut mgr));
        assert!(!drop_superseded_terminal_event(&completed("dl", None), &mut mgr));
    }

    #[test]
    fn a_dropped_result_ends_only_its_own_restore_verification() {
        let mut mgr = TransferManager::new(2);
        let check = TransferControl::new();
        mgr.begin_restore_verification("dl", &check);
        mgr.register_control("dl", check.clone());
        mgr.register_control("dl", TransferControl::new());

        let other = Some(TransferControl::new().generation());
        assert!(drop_superseded_terminal_event(&failed("dl", other), &mut mgr));
        assert!(mgr.is_restore_verification_running("dl"));
        assert!(drop_superseded_terminal_event(&failed("dl", Some(check.generation())), &mut mgr));
        assert!(!mgr.is_restore_verification_running("dl"));
    }
}

#[cfg(test)]
mod completing_tests {
    use super::*;

    fn verifying(id: &str) -> Transfer {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "file_name": "movie.bin",
            "file_hash": "00".repeat(16),
            "peer_id": "",
            "peer_name": "",
            "direction": "download",
            "status": "verifying",
            "progress": 100.0,
            "speed": 0,
            "total_size": 100,
            "transferred": 100,
            "started_at": 0,
        }))
        .unwrap()
    }

    #[test]
    fn the_registered_workers_move_marks_the_row_completing() {
        let mut mgr = TransferManager::new(2);
        mgr.active.insert("dl".into(), verifying("dl"));
        let worker = TransferControl::new();
        mgr.register_control("dl", worker.clone());

        assert!(mark_completing(&mut mgr, "dl", Some(worker.generation())));
        assert_eq!(mgr.get_transfer("dl").unwrap().status, TransferStatus::Completing);
        assert!(!mark_completing(&mut mgr, "dl", Some(worker.generation())), "once");
    }

    #[test]
    fn a_settled_row_or_a_replaced_workers_move_is_not_marked() {
        let mut mgr = TransferManager::new(2);
        let mut paused = verifying("paused");
        paused.status = TransferStatus::Paused;
        mgr.active.insert("paused".into(), paused);
        assert!(!mark_completing(&mut mgr, "paused", None));
        assert_eq!(mgr.get_transfer("paused").unwrap().status, TransferStatus::Paused);

        mgr.active.insert("dl".into(), verifying("dl"));
        let old = TransferControl::new();
        mgr.register_control("dl", old.clone());
        mgr.register_control("dl", TransferControl::new());
        assert!(!mark_completing(&mut mgr, "dl", Some(old.generation())));
        assert_eq!(mgr.get_transfer("dl").unwrap().status, TransferStatus::Verifying);

        assert!(!mark_completing(&mut mgr, "gone", None));
    }

    #[test]
    fn a_replaced_workers_failed_move_does_not_leave_the_row_completing() {
        let mut mgr = TransferManager::new(2);
        mgr.active.insert("dl".into(), verifying("dl"));
        let old = TransferControl::new();
        mgr.register_control("dl", old.clone());
        assert!(mark_completing(&mut mgr, "dl", Some(old.generation())));
        mgr.register_control("dl", TransferControl::new());

        let failed = DownloadEvent::Failed {
            transfer_id: "dl".into(),
            error: "move failed".into(),
            failure_kind: ed2k::transfer::SourceFailureKind::Transient,
            generation: Some(old.generation()),
        };
        assert!(drop_superseded_terminal_event(&failed, &mut mgr));
        assert_eq!(mgr.get_transfer("dl").unwrap().status, TransferStatus::Searching);
    }

    #[test]
    fn aich_recovery_is_asked_of_a_source_that_has_the_part() {
        let mut pfs = ed2k::sources::PerFileSourceList::new([0x11; 16], 50);
        let (failed, missing, unknown, has) = (
            Ipv4Addr::new(203, 0, 113, 1),
            Ipv4Addr::new(203, 0, 113, 2),
            Ipv4Addr::new(203, 0, 113, 3),
            Ipv4Addr::new(203, 0, 113, 4),
        );
        for ip in [failed, missing, unknown, has] {
            assert!(pfs.add_source_full(ip, 4662, 0));
        }
        for source in pfs.sources.iter_mut() {
            source.available_parts = if source.ip == missing {
                vec![true, false]
            } else if source.ip == unknown {
                Vec::new()
            } else {
                vec![true, true]
            };
        }

        let pick = |pfs: &ed2k::sources::PerFileSourceList, failed_ips: &[Ipv4Addr]| {
            aich_recovery_candidate(pfs, 1, failed_ips).map(|s| s.ip)
        };
        assert_eq!(pick(&pfs, &[failed]), Some(has));
        assert_eq!(pick(&pfs, &[failed, has]), Some(unknown), "parts not known yet");
        assert_eq!(pick(&pfs, &[failed, has, unknown]), None, "never one missing the part");
    }
}

#[cfg(test)]
mod requeue_tests {
    use super::*;

    #[test]
    fn failures_without_progress_back_off_across_restarts() {
        let first = next_requeue_search_count(None, None, 500);
        assert_eq!(first, 1);
        let second = next_requeue_search_count(None, Some((first, 500)), 500);
        let third = next_requeue_search_count(None, Some((second, 500)), 500);
        assert_eq!((second, third), (2, 3));
        let now = std::time::Instant::now();
        assert_eq!(requeue_last_search_at(first, now), None, "first retry is immediate");
        assert_eq!(requeue_last_search_at(third, now), Some(now), "later ones wait");
    }

    #[test]
    fn progress_since_the_last_requeue_restarts_the_count() {
        assert_eq!(next_requeue_search_count(None, Some((7, 500)), 900), 1);
        // Re-opened parts lower the completed size; that is not progress.
        assert_eq!(next_requeue_search_count(None, Some((7, 500)), 200), 8);
    }

    #[test]
    fn a_surviving_pending_count_is_never_lowered() {
        assert_eq!(next_requeue_search_count(Some(12), Some((2, 500)), 500), 13);
        assert_eq!(next_requeue_search_count(Some(4), None, 0), 5);
    }

    #[test]
    fn history_is_per_transfer_and_forgettable() {
        let id = "requeue-tests-history";
        forget_requeue_history(id);
        assert_eq!(note_requeue(id, None, 10), 1);
        assert_eq!(note_requeue(id, None, 10), 2);
        forget_requeue_history(id);
        assert_eq!(note_requeue(id, None, 10), 1);
        forget_requeue_history(id);
    }

    /// A move into `Downloads` that fails again after a full re-verification
    /// will keep failing; the second one leaves the download Failed.
    #[test]
    fn a_repeated_completion_move_failure_stops_the_retries() {
        let id = "requeue-tests-completion-move";
        forget_completion_move_failures(id);
        assert!(note_completion_move_failure(id) < COMPLETION_MOVE_ATTEMPTS);
        assert!(note_completion_move_failure(id) >= COMPLETION_MOVE_ATTEMPTS);
        forget_completion_move_failures(id);
        assert!(
            note_completion_move_failure(id) < COMPLETION_MOVE_ATTEMPTS,
            "a resume after the download was left Failed starts afresh"
        );
        forget_completion_move_failures(id);
        assert_eq!(
            ed2k::transfer::classify_failure(
                "stage:completion_move: Access is denied. (os error 5)",
                &ed2k::transfer::SourceFailureKind::Permanent,
            ),
            ed2k::transfer::TransferFailureCode::CompletionMoveFailed
        );
    }

    fn checking(id: &str) -> Transfer {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "file_name": "movie.bin",
            "file_hash": "00".repeat(16),
            "peer_id": "203.0.113.7:4662",
            "peer_name": "",
            "direction": "download",
            "status": "verifying",
            "progress": 0.0,
            "speed": 0,
            "total_size": 100,
            "transferred": 0,
            "started_at": 0,
        }))
        .unwrap()
    }

    /// A paused download whose leftover finished copy fails its check stays
    /// paused, as a normal restore leaves it, instead of starting to download.
    #[test]
    fn a_paused_download_whose_copy_fails_its_check_stays_paused() {
        let mut mgr = TransferManager::new(3);
        mgr.active.insert("paused".into(), checking("paused"));
        assert!(restore_status_after_copy_check(&mut mgr, "paused", TransferStatus::Paused));
        let row = mgr.get_transfer("paused").unwrap();
        assert_eq!(row.status, TransferStatus::Paused);
        assert!(!mgr.active.contains_key("paused"), "queued like any restored paused row");

        let mut resumed = checking("resumed");
        resumed.status = TransferStatus::Searching;
        mgr.active.insert("resumed".into(), resumed);
        assert!(
            !restore_status_after_copy_check(&mut mgr, "resumed", TransferStatus::Stopped),
            "a row the user changed while it was checked is left as they set it"
        );
        assert_eq!(mgr.get_transfer("resumed").unwrap().status, TransferStatus::Searching);
        assert!(!restore_status_after_copy_check(&mut mgr, "gone", TransferStatus::Paused));

        mgr.active.insert("no-space".into(), checking("no-space"));
        assert!(restore_status_after_copy_check(&mut mgr, "no-space", TransferStatus::Insufficient));
        assert_eq!(
            mgr.active.get("no-space").map(|t| &t.status),
            Some(&TransferStatus::Insufficient),
            "back in `active` waiting for disk space, not searching"
        );
    }

    /// A copy check that fails on a row that was running leaves no failure or
    /// "retrying after" health on it: the copy was never the download's.
    #[test]
    fn a_running_download_whose_copy_fails_its_check_carries_no_failure() {
        let mut mgr = TransferManager::new(3);
        mgr.active.insert("running".into(), checking("running"));
        mgr.set_failure_context(
            "running",
            Some(ed2k::transfer::TransferFailureCode::HashMismatch),
            None,
            None,
        );
        let update = mgr.clear_retry_context("running").expect("something was cleared");
        assert!(update.failure_code.is_none() && update.health_reason.is_none());
        let row = mgr.get_transfer("running").unwrap();
        assert!(row.failure_code.is_none() && row.failure_reason.is_none());
        assert_eq!(row.health, crate::types::TransferHealth::Healthy);
        assert!(mgr.clear_retry_context("running").is_none(), "nothing left to clear");
    }

    /// A download that failed only on an Ember digest from the DHT or a clicked
    /// row drops it, its own copy included, so its next start finishes on the
    /// ed2k hash. A digest hashed here, or a feed's, is still enforced.
    #[test]
    fn a_refuted_remote_ember_pin_is_dropped_and_a_local_or_feed_one_kept() {
        let file = [0xD1; 16];
        let (clicked, planted) = ([0xAA; 32], [0xEE; 32]);
        let pinned = |digest: [u8; 32], provenance: EmberDigestProvenance| {
            HashMap::from([(file, EmberDigestPin { digest, provenance })])
        };
        let row_for = |id: &str| Transfer {
            file_hash: hex::encode(file),
            ..checking(id)
        };
        let mut mgr = TransferManager::new(3);
        let mut row = row_for("clicked");
        row.ember_file_hash = Some(hex::encode(clicked));
        mgr.active.insert("clicked".into(), row);

        let mut pins = pinned(clicked, EmberDigestProvenance::UserSelected);
        assert!(!drop_refuted_remote_ember_pin(&mut pins, &mut mgr, "clicked", true), "a feed's");
        assert!(pins.contains_key(&file));
        assert!(mgr.get_transfer("clicked").unwrap().ember_file_hash.is_some());

        let mut pins = pinned(clicked, EmberDigestProvenance::Local);
        assert!(!drop_refuted_remote_ember_pin(&mut pins, &mut mgr, "clicked", false), "hashed here");
        assert!(pins.contains_key(&file));

        let mut pins = pinned(clicked, EmberDigestProvenance::UserSelected);
        assert!(drop_refuted_remote_ember_pin(&mut pins, &mut mgr, "clicked", false));
        assert!(pins.is_empty());
        assert_eq!(mgr.get_transfer("clicked").unwrap().ember_file_hash, None, "or a restart pins it again");

        mgr.active.insert("searched".into(), row_for("searched"));
        let mut pins = pinned(planted, EmberDigestProvenance::Corroborated(2));
        assert!(drop_refuted_remote_ember_pin(&mut pins, &mut mgr, "searched", false));
        assert!(pins.is_empty());

        // The records behind it are still out there; the next walk's plurality
        // does not pin it again, though another digest or a click may.
        seed_ember_content_hash(&mut pins, file, planted, EmberDigestProvenance::Corroborated(5));
        assert!(pins.is_empty(), "a refuted digest is not corroborated again");
        seed_ember_content_hash(&mut pins, file, [0x77; 32], EmberDigestProvenance::Corroborated(2));
        assert_eq!(pins[&file].digest, [0x77; 32]);
        seed_ember_content_hash(&mut pins, file, planted, EmberDigestProvenance::UserSelected);
        assert_eq!(pins[&file].digest, planted, "a click is the user's to make");

        assert!(!drop_refuted_remote_ember_pin(&mut HashMap::new(), &mut mgr, "gone", false));
    }

    /// A peer without one file is still asked for the others it shares.
    #[test]
    fn a_permanent_source_failure_blocks_only_that_file() {
        let mut dead = ed2k::dead_sources::DeadSourceList::new();
        let peer = Ipv4Addr::new(203, 0, 113, 7);
        let (missing, other) = ([1u8; 16], [2u8; 16]);
        record_source_failure(&mut dead, missing, peer, 4662, true);
        assert!(dead.is_dead_source_for_file(&missing, u32::from(peer), 4662));
        assert!(!dead.is_dead_source_for_file(&other, u32::from(peer), 4662));
        assert!(!dead.is_dead_source(0, u32::from(peer), 4662));

        record_source_failure(&mut dead, other, peer, 4662, false);
        assert!(dead.is_dead_source_for_file(&other, u32::from(peer), 4662));
        assert!(!dead.is_dead_source(0, u32::from(peer), 4662));
    }
}

#[cfg(test)]
mod friend_transfer_only_tests {
    use super::*;

    const FRIEND: [u8; 16] = [0xAA; 16];
    const PEER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

    fn friend_transfer_only(ip: &str) -> DownloadEvent {
        DownloadEvent::FriendTransferOnly {
            transfer_id: "dl".to_string(),
            ip: ip.to_string(),
            port: 4662,
            friend: FRIEND,
        }
    }

    #[test]
    fn the_event_names_the_source_to_route() {
        assert_eq!(
            friend_transfer_only_source(&friend_transfer_only("203.0.113.7")),
            Some(Some(("dl", PEER, 4662, FRIEND)))
        );
    }

    /// Claimed even when nothing can be routed, so it can never fall through
    /// to the `"failed"` handling and its fail count or dead-source entry.
    #[test]
    fn an_unroutable_address_is_still_claimed() {
        for ip in ["", "not-an-ip", "2001:db8::7", "203.0.113.7:4662"] {
            assert_eq!(friend_transfer_only_source(&friend_transfer_only(ip)), Some(None), "{ip:?}");
        }
    }

    #[test]
    fn other_events_are_left_to_the_rest_of_the_handler() {
        let failed = DownloadEvent::Failed {
            transfer_id: "dl".to_string(),
            error: "connection reset by peer".to_string(),
            failure_kind: ed2k::transfer::SourceFailureKind::Transient,
            generation: None,
        };
        assert_eq!(friend_transfer_only_source(&failed), None);
    }

    /// The source is parked whatever the friend's answer, and its fail count
    /// stands; only an answer of "already asking" leaves it waiting on the
    /// friend.
    #[test]
    fn a_routed_source_is_parked_without_any_failure() {
        for (outcome, unreachable) in [
            (FriendXferRequestOutcome::Sent, false),
            (FriendXferRequestOutcome::Outstanding, false),
            (
                FriendXferRequestOutcome::NoTransport(NoTransportReason::SymmetricNat),
                true,
            ),
            (FriendXferRequestOutcome::Refused, true),
        ] {
            let mut pfs = ed2k::sources::PerFileSourceList::new([1; 16], 100);
            pfs.add_source_full(PEER, 4662, 0);
            pfs.set_failed_with_penalty(PEER, 4662, 2, None);
            let mut waiting = HashMap::new();

            let event = friend_transfer_only("203.0.113.7");
            let Some(Some((tid, ip, port, friend))) = friend_transfer_only_source(&event) else {
                panic!("the event is routed");
            };
            let parked_unreachable =
                friend_transfer_only_parking(&mut waiting, outcome, friend, tid);
            park_in_source_list(&mut pfs, ip, port, parked_unreachable);

            assert_eq!(parked_unreachable, unreachable, "{outcome:?}");
            let source = &pfs.sources[0];
            assert_eq!(source.fail_count, 2, "{outcome:?}");
            let parked_as_expected = if unreachable {
                matches!(source.state, ed2k::sources::DownloadSourceState::Unreachable)
            } else {
                matches!(source.state, ed2k::sources::DownloadSourceState::FriendConnect)
            };
            assert!(parked_as_expected, "{outcome:?}: {:?}", source.state);
            assert_eq!(
                waiting.contains_key(&FRIEND),
                outcome == FriendXferRequestOutcome::Outstanding,
                "{outcome:?}"
            );
        }
    }
}

#[cfg(test)]
mod web_source_blame_tests {
    use super::*;
    use ed2k::corruption_blackbox::CorruptionBlackBox;
    use ed2k::web_sources;

    const PART: u64 = 9_728_000;

    /// A peer on record for a tenth of a part a mirror wrote the rest of: the
    /// part failing whole, again and again, never retires the mirror.
    #[test]
    fn a_peer_writing_into_a_mirrors_part_keeps_the_mirror_from_being_charged() {
        let hash = [0xE1; 16];
        web_sources::clear_for_tests(&hash);
        let mirror = "https://mirror.example/f".to_string();
        web_sources::register(hash, [mirror.clone()]);
        let mut blackbox = CorruptionBlackBox::new();
        for _ in 0..web_sources::MAX_BAD_PARTS + 1 {
            blackbox.record_data(hash, 0, PART / 10, Ipv4Addr::new(203, 0, 113, 7));
            web_sources::note_written(&hash, &mirror, &[(PART / 10, PART)]);
            let verdict = charge_web_sources(&blackbox, &hash, 0, PART);
            assert!(verdict.retired.is_empty());
            assert_eq!(verdict.suspected.len(), 1);
            let _ = blackbox.corrupted_part(&hash, 0, PART);
        }
        assert_eq!(web_sources::bad_parts(&hash, &mirror), 0);
        assert!(!web_sources::is_retired(&hash, &mirror));
        web_sources::forget(&hash);
    }

    /// With no peer on record, the mirror that wrote most of the part is the
    /// one charged, and retired at the limit.
    #[test]
    fn a_mirror_alone_in_a_failed_part_is_charged() {
        let hash = [0xE2; 16];
        web_sources::clear_for_tests(&hash);
        let mirror = "https://mirror.example/f".to_string();
        web_sources::register(hash, [mirror.clone()]);
        let blackbox = CorruptionBlackBox::new();
        web_sources::note_written(&hash, &mirror, &[(PART / 10, PART)]);
        assert_eq!(charge_web_sources(&blackbox, &hash, 0, PART), Default::default());
        web_sources::note_written(&hash, &mirror, &[(PART / 10, PART)]);
        assert_eq!(charge_web_sources(&blackbox, &hash, 0, PART).retired, vec![mirror.clone()]);
        web_sources::forget(&hash);
    }
}
