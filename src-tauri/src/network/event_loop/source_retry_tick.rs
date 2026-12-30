//! The source retry tick: refreshes the inbound reconnect index, expires
//! KAD-callback placeholders, asks the server, KAD and UDP for more sources,
//! and holds back downloads short of disk space.

use super::*;

/// Whether `interval` has passed since `at`, as seen by a tick taken at `now`.
///
/// The search intervals are whole multiples of this 5 s tick, and the tick's
/// own jitter can land a stamp a few milliseconds short of one, which an exact
/// comparison would put off to the next tick. The whole wall-clock seconds
/// these stamps used to be rounded that gap away; a second of slack does the
/// same, and no more, for a stamp taken between ticks.
fn tick_due(at: std::time::Instant, now: std::time::Instant, interval: std::time::Duration) -> bool {
    const TICK_SLACK: std::time::Duration = std::time::Duration::from_secs(1);
    now.saturating_duration_since(at) + TICK_SLACK >= interval
}

/// The downloads due a source lookup on the Ember DHT, each once: those asked
/// about least first, then those waiting longest. In the order the maps give
/// them, the early rows of a very long list came due again before the last had
/// had a turn.
fn ember_lookups_due(
    candidates: impl Iterator<Item = (String, String)>,
    asked: &HashMap<String, (std::time::Instant, u32)>,
    wants_more: impl Fn(&[u8; 16]) -> bool,
    now: std::time::Instant,
) -> Vec<(String, [u8; 16])> {
    let mut seen = HashSet::new();
    let mut due: Vec<(String, [u8; 16])> = candidates
        .filter(|(tid, _)| seen.insert(tid.clone()))
        .filter(|(tid, _)| {
            asked
                .get(tid)
                .is_none_or(|&(at, count)| tick_due(at, now, ember_source_search_interval(count)))
        })
        .filter_map(|(tid, hash)| Some((tid, parse_ed2k_hash16(&hash)?)))
        .filter(|(_, hash)| wants_more(hash))
        .collect();
    due.sort_by_key(|(tid, _)| asked.get(tid).map_or((0, None), |&(at, count)| (count, Some(at))));
    due
}

/// Look sources up on the Ember DHT, for running downloads and for those still
/// waiting for their first source. It needs neither KAD nor an eD2K server, so
/// it runs ahead of the gate on them; behind it, a download on Ember alone was
/// never looked up again. What it finds is injected by `handle_epx_sources`.
async fn sweep_ember_sources(
    udp_socket: &Arc<UdpSocket>,
    state: &mut NetworkState,
    settings: &AppSettings,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    tick_now: std::time::Instant,
) {
    const MAX_EMBER_SOURCE_SEARCHES_PER_TICK: usize = 5;
    // A peer that has answered, not only saved contacts: this runs seconds after
    // launch, and lookups nobody can answer would use up the quick ones.
    if !settings.ember_native_enabled || ember_publishable_peer_count(state) == 0 {
        return;
    }
    // Drop the clocks of downloads that are gone, so the map can't grow without
    // bound across a long session.
    let (active, pending) = (&state.active_source_senders, &state.pending_downloads);
    state
        .ember_source_search_state
        .retain(|tid, _| active.contains_key(tid) || pending.contains_key(tid));

    let due = {
        let mgr = transfer_manager.read().await;
        let sm = source_manager.read().await;
        let running = state
            .active_source_senders
            .keys()
            .filter_map(|tid| mgr.get_transfer(tid).map(|t| (tid.clone(), t.file_hash.clone())));
        // Not a paused one: resuming it asks at once.
        let waiting = state
            .pending_downloads
            .iter()
            .filter(|(_, pd)| !pd.control.is_paused() && !pd.control.is_cancelled())
            .map(|(tid, pd)| (tid.clone(), pd.file_hash.clone()));
        ember_lookups_due(
            running.chain(waiting),
            &state.ember_source_search_state,
            |hash| sm.wants_more_sources(hash),
            tick_now,
        )
    };

    for (tid, hash) in due.into_iter().take(MAX_EMBER_SOURCE_SEARCHES_PER_TICK) {
        // Refused only for want of a free slot, which the rest would be too.
        if !start_ember_source_search(udp_socket, state, &tid, hash).await {
            break;
        }
        state
            .ember_source_search_state
            .entry(tid)
            .and_modify(|e| *e = (tick_now, e.1 + 1))
            .or_insert((tick_now, 1));
    }
}

/// Whether a peer called back now could not be asked for `file_hash`.
pub(super) fn callback_would_be_wasted(
    transfer_id: &str,
    user_hash: Option<[u8; 16]>,
    ip: Ipv4Addr,
    port: u16,
    file_hash: &[u8; 16],
) -> bool {
    use ed2k::peer_sessions::{is_busy, queued_for_other_file, upload_request_wait};
    is_busy(user_hash, ip, port)
        || ed2k::multi_source::has_live_session(transfer_id, user_hash, ip)
        || upload_request_wait(user_hash, ip, &[port], file_hash).is_some()
        || queued_for_other_file(user_hash, ip, &[port], file_hash).is_some()
}

/// List every source of `pfs` that may connect to us to grant a slot.
fn index_queued_sources(index: &mut upload_server::ReconnectIndex, pfs: &ed2k::sources::PerFileSourceList) {
    for src in pfs.sources.iter().filter(|src| src.holds_queue_place()) {
        index
            .entry(src.ip)
            .or_default()
            .push((pfs.file_hash, upload_server::reconnect_user_hash(src.source_user_hash)));
    }
}

/// Count a running search on its file's clock when whoever started it did not.
/// The opening ask for a sourceless download and the post-bootstrap burst only
/// count theirs on `PendingDownload::search_count`, which paces the other legs;
/// unadopted, the search after theirs would follow it by one tick.
fn adopt_running_kad_source_searches(
    clocks: &mut HashMap<String, (std::time::Instant, u32)>,
    searches: &HashMap<SearchId, (String, [u8; 16])>,
    now: std::time::Instant,
) {
    for (tid, _) in searches.values() {
        clocks
            .entry(tid.clone())
            .and_modify(|e| {
                if e.1 == 0 {
                    *e = (now, 1);
                }
            })
            .or_insert((now, 1));
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::network) async fn on_source_retry_tick(
    udp_socket: &Arc<UdpSocket>,
    state: &mut NetworkState,
    settings: &AppSettings,
    dl_event_tx: &mpsc::Sender<DownloadEvent>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    credit_manager: &Arc<RwLock<CreditManager>>,
    stats_manager: &mut StatsManager,
    shared_banned_ips: &upload_server::SharedBannedIps,
    shared_ember_payload: &ember::SharedEmberPayload,
    ember_payload_generation: &ember::EmberPayloadGeneration,
    geoip: &crate::geoip::GeoIpReader,
    friend_hashes: &crate::app_state::SharedFriendHashes,
    ember_hash: [u8; 16],
    ed25519_pubkey: [u8; 32],
    ed25519_secret_key: [u8; 32],
    a4af_shared: &Arc<RwLock<A4AFManager>>,
    pending_kad_callbacks: &upload_server::PendingKadCallbacks,
    pending_lowid_callback_queue: &mut VecDeque<([u8; 16], u32)>,
    transfer_status_writes: &Arc<TransferStatusWriteClock>,
    local_index: &Arc<RwLock<LocalIndex>>,
    known_files: &mut KnownFileList,
) {
    // One reading for every check and stamp in this tick, so the next tick
    // measures from the same point in the period.
    let tick_now = std::time::Instant::now();
    let kad_available = kad_ready_for_sources(state);
    let server_connected = state.server_connected;

    // Path B: refresh the inbound reconnect index from the current
    // queued source set of live downloads, so an uploader that
    // connects back to grant a slot (HighID push-grant) is
    // recognised on the upload path and its stream diverted into
    // the waiting download. Rebuilt wholesale each tick (~5s) so
    // stale entries self-heal. See `upload_server::ReconnectIndex`.
    {
        let mut idx_map = upload_server::ReconnectIndex::new();
        for (tid, pfs) in &state.per_file_sources {
            let is_live = state.pending_downloads.contains_key(tid)
                || state.active_source_senders.contains_key(tid);
            if !is_live {
                continue;
            }
            index_queued_sources(&mut idx_map, pfs);
        }
        if let Ok(mut guard) = upload_server::reconnect_index().write() {
            *guard = idx_map;
        }
    }

    refresh_ember_source_counts(state, transfer_manager, source_manager).await;

    for (transfer_id, released, still_held) in release_held_sources(state, source_manager).await {
        debug!(
            "Released {released} held source(s) to {transfer_id} now they are due a reask, {still_held} still held"
        );
    }

    // Expire stale KAD-callback placeholder rows. A placeholder
    // sits in `Connecting` state until either (a) the LowID
    // peer calls back and the `SourceDetail` handler removes
    // it, or (b) this timeout fires because the peer's buddy
    // never relayed our CallbackReq (most common outcome —
    // buddies only relay callbacks for peers currently
    // connected to them, which is a small fraction).
    // Without this sweep the UI accumulates "forever-
    // Connecting" rows and the user rightly wonders why
    // nothing ever transitions. The next KAD source search
    // for this transfer will re-insert the row if the peer is
    // still in results.
    {
        let expired_keys: Vec<(String, String, u16)> = state
            .callback_row_pending_since
            .iter()
            .filter(|(_, &since)| {
                since.elapsed().as_secs() >= KAD_CALLBACK_PLACEHOLDER_TIMEOUT_SECS as u64
            })
            .map(|(k, _)| k.clone())
            .collect();
        if !expired_keys.is_empty() {
            let removed_rows: Vec<(String, String, u16)> = {
                let mut mgr = transfer_manager.write().await;
                let mut out = Vec::new();
                for (tid, ip, port) in &expired_keys {
                    if mgr.remove_placeholder_row(tid, ip, *port) {
                        out.push((tid.clone(), ip.clone(), *port));
                    }
                }
                out
            };
            for (tid, ip, port) in &removed_rows {
                let _ = app_handle.emit(
                    "transfer-source-detail",
                    serde_json::json!({
                        "transfer_id": tid,
                        "ip": ip,
                        "port": port,
                        "status": "failed",
                        "queue_rank": null,
                        "speed": 0,
                        "transferred": 0,
                        "client_software": "",
                        "peer_name": "",
                        "available_parts": null,
                        "total_parts": null,
                        "country_code": null,
                    }),
                );
            }
            // Drop timestamp entries for all expired keys —
            // whether we actually removed a row (placeholder
            // was still there) or the row had already
            // transitioned to a real peer state in the
            // interval between our snapshot and the write
            // lock. In both cases the timestamp no longer
            // tracks a live placeholder.
            for key in &expired_keys {
                state.callback_row_pending_since.remove(key);
            }
        }
    }

    // A firewalled peer due a reask cannot be dialled for it. Nothing it is
    // asked to do reaches us while we are firewalled ourselves.
    if !state.firewalled {
        for (tid, pfs) in &mut state.per_file_sources {
            if state.pending_downloads.contains_key(tid) || state.active_source_senders.contains_key(tid) {
                pfs.recall_firewalled(|hash, ip| ed2k::multi_source::has_live_session(tid, hash, ip));
            }
        }
    }

    // eMule-style: re-send KAD CallbackReq on the short callback
    // cadence (KAD_CALLBACK_REASK_SECS) for sources still in
    // WaitCallbackKad state that haven't connected back yet.
    if kad_available {
        struct KadCallbackReaskJob {
            transfer_id: String,
            file_hash: [u8; 16],
            src_ip: Ipv4Addr,
            src_port: u16,
            buddy_ip: Ipv4Addr,
            buddy_port: u16,
            buddy_hash: KadId,
            user_hash: Option<[u8; 16]>,
            /// Chooses which candidate buddy port this try uses; see
            /// `kad_callback_buddy_port`.
            attempt: u32,
        }
        let mut reask_jobs: Vec<KadCallbackReaskJob> = Vec::new();
        for (tid, pfs) in &state.per_file_sources {
            let is_live = state.pending_downloads.contains_key(tid)
                || state.active_source_senders.contains_key(tid);
            if !is_live {
                continue;
            }
            for src in &pfs.sources {
                if !src.kad_callback_reask_due()
                    || is_callback_refused(state, src.ip, src.source_user_hash.as_ref())
                {
                    continue;
                }
                // Nothing to call it back for yet: it is connected, asked
                // lately, or has us queued for another download, which its
                // answer would be turned away for. A browse asks something else.
                if !src.browse_callback_requested
                    && callback_would_be_wasted(tid, src.source_user_hash, src.ip, src.tcp_port, &pfs.file_hash)
                {
                    continue;
                }
                let (Some(buddy_ip), Some(buddy_port), Some(buddy_hash)) = (
                    src.callback_buddy_ip,
                    src.callback_buddy_port,
                    src.callback_buddy_hash,
                ) else {
                    continue;
                };
                reask_jobs.push(KadCallbackReaskJob {
                    transfer_id: tid.clone(),
                    file_hash: pfs.file_hash,
                    src_ip: src.ip,
                    src_port: src.tcp_port,
                    buddy_ip,
                    buddy_port,
                    buddy_hash: KadId(buddy_hash),
                    user_hash: src.source_user_hash,
                    attempt: src.callback_reasks_sent,
                });
            }
        }
        for job in reask_jobs {
            if send_kad_callback_req(
                udp_socket,
                state,
                job.buddy_ip,
                job.buddy_port,
                job.buddy_hash,
                job.file_hash,
                job.attempt,
            ).await {
                if let Some(pfs) = state.per_file_sources.get_mut(&job.transfer_id) {
                    pfs.mark_callback_requested(job.src_ip, job.src_port, job.user_hash);
                }
                register_or_refresh_pending_kad_callback(
                    pending_kad_callbacks,
                    job.src_ip,
                    job.src_port,
                    job.file_hash,
                    job.user_hash,
                    // Only KAD answers carry a KAD buddy.
                    crate::types::SourceOrigin::Kad,
                ).await;
                let ip_s = upload_server::kad_callback_display_key(job.src_ip, job.user_hash);
                state.callback_row_pending_since.insert(
                    (job.transfer_id.clone(), ip_s, job.src_port),
                    std::time::Instant::now(),
                );
                info!(
                    "Re-sent KAD CallbackReq to buddy {} for source {}:{} file {}",
                    job.buddy_hash,
                    job.src_ip,
                    job.src_port,
                    hex::encode(job.file_hash),
                );
            }
        }
    }

    // Peers asked to call back themselves, with no buddy to go through. Not
    // while we are firewalled: they could not reach us.
    if network_ready_for_sources(state) && !ember_tcp_firewalled_or_presumed(state) {
        let mut due = Vec::new();
        for (tid, pfs) in &state.per_file_sources {
            if !state.pending_downloads.contains_key(tid) && !state.active_source_senders.contains_key(tid) {
                continue;
            }
            for src in pfs.sources.iter().filter(|src| src.direct_callback_reask_due()) {
                if let (Some(direct), false) = (
                    src.callback_direct,
                    callback_would_be_wasted(tid, src.source_user_hash, src.ip, src.tcp_port, &pfs.file_hash),
                ) {
                    due.push((tid.clone(), pfs.file_hash, src.ip, src.tcp_port, src.source_user_hash, direct));
                }
            }
        }
        for (tid, file_hash, ip, port, user_hash, direct) in due {
            if !is_source_admissible(state, ip, port, user_hash.as_ref())
                || !send_direct_callback_req(udp_socket, state, ip, direct, user_hash).await
            {
                continue;
            }
            if let Some(pfs) = state.per_file_sources.get_mut(&tid) {
                pfs.mark_callback_requested(ip, port, user_hash);
            }
            register_or_refresh_pending_kad_callback(
                pending_kad_callbacks,
                ip,
                port,
                file_hash,
                user_hash,
                // Only KAD answers name such a peer.
                crate::types::SourceOrigin::Kad,
            )
            .await;
            state.callback_row_pending_since.insert(
                (tid, upload_server::kad_callback_display_key(ip, user_hash), port),
                std::time::Instant::now(),
            );
        }
    }

    // Ember CALLBACK_REQ reask: independent of KAD. Same short
    // cadence as KAD so a lost Noise frame is retried promptly.
    {
        struct EmberCallbackReaskJob {
            transfer_id: String,
            file_hash: [u8; 16],
            src_ip: Ipv4Addr,
            src_port: u16,
            buddy_ip: Ipv4Addr,
            buddy_port: u16,
            buddy_noise: [u8; 32],
            buddy_node_id: [u8; 16],
            publisher_id: [u8; 16],
            callback_token: [u8; 16],
            user_hash: Option<[u8; 16]>,
        }
        let mut reask_jobs: Vec<EmberCallbackReaskJob> = Vec::new();
        let reask_now_ts = chrono::Utc::now().timestamp();
        for (tid, pfs) in &state.per_file_sources {
            let is_live = state.pending_downloads.contains_key(tid)
                || state.active_source_senders.contains_key(tid);
            if !is_live {
                continue;
            }
            for src in &pfs.sources {
                if !src.ember_callback_reask_due(reask_now_ts)
                    || is_callback_refused(state, src.ip, src.source_user_hash.as_ref())
                {
                    continue;
                }
                if !src.browse_callback_requested
                    && callback_would_be_wasted(tid, src.source_user_hash, src.ip, src.tcp_port, &pfs.file_hash)
                {
                    continue;
                }
                let (Some(buddy_ip), Some(buddy_port), Some(buddy_noise), Some(buddy_node_id), Some(publisher_id), Some(callback_token)) = (
                    src.callback_buddy_ip,
                    src.callback_buddy_port,
                    src.callback_ember_buddy_noise,
                    src.callback_ember_buddy_id,
                    src.callback_ember_publisher,
                    src.callback_ember_token,
                ) else {
                    continue;
                };
                // Re-check the endpoint on every reask, not just at
                // ingest. The stored address is a firewalled
                // publisher's claim, and a contact can go stale or
                // change address between reasks — the initial dial's
                // corroboration does not carry forward. One the table
                // has let go of since is looked up again, and the
                // next reask after it answers goes out.
                let buddy = ember::dht::EmberNodeId(buddy_node_id);
                let buddy_addr = SocketAddr::new(IpAddr::V4(buddy_ip), buddy_port);
                if !state.ember_dht.heard_from_at(&buddy, buddy_addr, &buddy_noise) {
                    if !state.ember_dht.routing().definitely_blocked(&buddy_addr) {
                        state
                            .ember_buddy_lookups
                            .want(buddy, pfs.file_hash, None, std::time::Instant::now());
                    }
                    continue;
                }
                state.ember_buddy_lookups.note_heard(&buddy);
                reask_jobs.push(EmberCallbackReaskJob {
                    transfer_id: tid.clone(),
                    file_hash: pfs.file_hash,
                    src_ip: src.ip,
                    src_port: src.tcp_port,
                    buddy_ip,
                    buddy_port,
                    buddy_noise,
                    buddy_node_id,
                    publisher_id,
                    callback_token,
                    user_hash: src.source_user_hash,
                });
            }
        }
        if !reask_jobs.is_empty() {
            let crypt_options = if settings.obfuscation_enabled {
                0x03
            } else {
                0
            };
            let searcher_tcp = advertised_tcp_port(state);
            let searcher_uh = state.user_hash;
            for job in reask_jobs {
                if send_ember_callback_req(
                    udp_socket,
                    state,
                    job.buddy_ip,
                    job.buddy_port,
                    job.buddy_noise,
                    job.buddy_node_id,
                    ember::dht::EmberNodeId(job.publisher_id),
                    job.file_hash,
                    searcher_tcp,
                    crypt_options,
                    searcher_uh,
                    job.callback_token,
                )
                .await
                {
                    if let Some(pfs) = state.per_file_sources.get_mut(&job.transfer_id)
                    {
                        pfs.mark_callback_requested(
                            job.src_ip,
                            job.src_port,
                            job.user_hash,
                        );
                    }
                    register_or_refresh_pending_kad_callback(
                        pending_kad_callbacks,
                        job.src_ip,
                        job.src_port,
                        job.file_hash,
                        job.user_hash,
                        // Only Ember DHT answers carry an Ember buddy.
                        crate::types::SourceOrigin::Ember,
                    )
                    .await;
                    let ip_s = upload_server::kad_callback_display_key(
                        job.src_ip,
                        job.user_hash,
                    );
                    state.callback_row_pending_since.insert(
                        (job.transfer_id.clone(), ip_s, job.src_port),
                        std::time::Instant::now(),
                    );
                }
            }
        }
    }

    // A source search evicted for another search was cut short, so the wait
    // its start put on the file is taken back.
    let evicted_targets = state.search_manager.take_evicted_source_targets();
    if !evicted_targets.is_empty() {
        let undo: Vec<String> = {
            let mgr = transfer_manager.read().await;
            state
                .active_kad_search_state
                .keys()
                .filter(|tid| !state.download_source_searches.values().any(|(t, _)| t == *tid))
                .filter(|tid| {
                    state
                        .pending_downloads
                        .get(*tid)
                        .map(|pd| pd.file_hash.as_str())
                        .or_else(|| mgr.get_transfer(tid).map(|t| t.file_hash.as_str()))
                        .and_then(parse_ed2k_hash16)
                        .is_some_and(|fh| evicted_targets.contains(&md4_bytes_to_kad_id(&fh)))
                })
                .cloned()
                .collect()
        };
        for tid in &undo {
            undo_kad_source_search(&mut state.active_kad_search_state, tid, tick_now);
        }
    }

    // Sources whose attempts keep failing are dropped and blocked, as eMule
    // removes a source it cannot connect to; left listed, they counted as
    // known sources until discovery stopped looking for more.
    {
        let mut retired: Vec<([u8; 16], Ipv4Addr, u16)> = Vec::new();
        for pfs in state.per_file_sources.values_mut() {
            for (ip, port, firewalled) in pfs.retire_failing_sources() {
                state
                    .dead_sources
                    .add_dead_source(0, u32::from(ip), port, firewalled);
                retired.push((pfs.file_hash, ip, port));
            }
        }
        if !retired.is_empty() {
            state.ember_payload_dirty = true;
            let mut sm = source_manager.write().await;
            for (fh, ip, port) in &retired {
                sm.remove_source(fh, ip, *port);
            }
            debug!("Retired {} repeatedly failing source(s)", retired.len());
        }
    }

    // A `LowToLowIp` park is only right while we cannot be called back
    // either. Once we can, the parked peers get their callback or dial again.
    if !ember_tcp_firewalled_or_presumed(state) {
        let mut released = 0usize;
        for pfs in state.per_file_sources.values_mut() {
            released += pfs.release_low_to_low_parks();
        }
        if released > 0 {
            info!("Reachable again: released {released} LowID-to-LowID source(s) for retry");
        }
    }

    // Always process cancellations even when offline.
    {
        let to_cancel: Vec<String> = state.pending_downloads.iter()
            .filter(|(_, pd)| pd.control.is_cancelled())
            .map(|(tid, _)| tid.clone())
            .collect();
        for tid in &to_cancel {
            // Resume/promote cancels the old control and registers a
            // fresh one before StartDownload replaces pending. If a
            // live non-cancelled control already exists, this pending
            // entry is stale — drop it without failing the transfer.
            let live_control_active = {
                let mgr = transfer_manager.read().await;
                mgr.get_control(tid)
                    .is_some_and(|c| !c.is_cancelled())
            };
            if live_control_active {
                if let Some(_pending) = state.pending_downloads.remove(tid) {
                    let stale_sids: Vec<SearchId> = state
                        .download_source_searches
                        .iter()
                        .filter(|(_, (t, _))| t == tid)
                        .map(|(sid, _)| *sid)
                        .collect();
                    for sid in &stale_sids {
                        state.download_source_searches.remove(sid);
                        if let Some(removed) = state.search_manager.remove(sid) {
                            state
                                .routing_table
                                .release_contacts_in_use(&removed.in_use_ids);
                        }
                    }
                }
                continue;
            }
            // Stop/Pause/Insufficient already cancelled the control
            // and removed it from the manager, and a finished or
            // finishing transfer cancels its control on the way out.
            // Prefer those statuses over rewriting the row as Failed
            // ("Cancelled").
            let skip_fail = {
                let mgr = transfer_manager.read().await;
                mgr.get_transfer(tid)
                    .map(|t| {
                        matches!(
                            t.status,
                            TransferStatus::Stopped
                                | TransferStatus::Paused
                                | TransferStatus::Insufficient
                                | TransferStatus::Verifying
                                | TransferStatus::Completing
                                | TransferStatus::Completed
                                | TransferStatus::Failed
                        )
                    })
                    .unwrap_or(false)
            };
            if let Some(_pending) = state.pending_downloads.remove(tid) {
                let stale_sids: Vec<SearchId> = state.download_source_searches.iter()
                    .filter(|(_, (t, _))| t == tid)
                    .map(|(sid, _)| *sid)
                    .collect();
                for sid in &stale_sids {
                    state.download_source_searches.remove(sid);
                    if let Some(removed) = state.search_manager.remove(sid) {
                        state.routing_table.release_contacts_in_use(&removed.in_use_ids);
                    }
                }

                if skip_fail {
                    continue;
                }

                {
                    let mut mgr = transfer_manager.write().await;
                    mgr.update_status(tid, TransferStatus::Failed);
                    mgr.fail(
                        tid,
                        ed2k::transfer::TransferFailureCode::Cancelled,
                        Some("transient".to_string()),
                        Some("cancelled".to_string()),
                    );
                }
                // Offload the DB write so a WAL commit can't stall the
                // event loop, and never hold `transfer_manager` across it.
                spawn_transfer_status_write(
                    transfer_status_writes,
                    db.clone(),
                    tid.clone(),
                    "failed",
                );
                let _ = app_handle.emit("transfer-status", serde_json::json!({
                    "id": tid,
                    "status": "failed",
                    "error": ed2k::transfer::TransferFailureCode::Cancelled.message(),
                    "failure_code": ed2k::transfer::TransferFailureCode::Cancelled.as_code(),
                }));
            }
        }
    }

    // A pending download whose link named a mirror can start on that alone,
    // and a mirror needs neither KAD nor a server — so this runs ahead of the
    // network gate below. A newly added link or one restored at launch starts
    // within a tick, and one whose mirror is resting after a failure starts
    // again once the rest is over. A download already running is left alone.
    // A feed's download with its publisher's stream registered starts the
    // same way.
    {
        let web_candidates: Vec<String> = state
            .pending_downloads
            .iter()
            .filter(|(_, pd)| !pd.control.is_cancelled() && !pd.control.is_paused())
            .filter(|(tid, _)| {
                !state
                    .download_handles
                    .get(*tid)
                    .is_some_and(|h| !h.is_finished())
            })
            .filter(|(tid, pd)| {
                parse_ed2k_hash16(&pd.file_hash).is_some_and(|h| ed2k::web_sources::has_ready(&h))
                    || crate::network::feed_direct::stream_ready(tid)
            })
            .map(|(tid, _)| tid.clone())
            .collect();
        let startable: Vec<String> = if web_candidates.is_empty() {
            Vec::new()
        } else {
            let mgr = transfer_manager.read().await;
            web_candidates
                .into_iter()
                .filter(|tid| may_start_download_worker(&mgr, tid))
                .collect()
        };
        for tid in startable {
            let _ = try_start_pending_download_from_known_sources(
                state,
                &tid,
                transfer_manager,
                source_manager,
                credit_manager,
                bandwidth_limiter,
                dl_event_tx,
                app_handle,
                settings,
                shared_ember_payload,
                ember_payload_generation,
                shared_banned_ips,
                geoip,
                friend_hashes,
                ember_hash,
                ed25519_pubkey,
                ed25519_secret_key,
                &stats_manager.sx_counters,
                &stats_manager.epx_counters,
            )
            .await;
        }
    }

    sweep_ember_sources(udp_socket, state, settings, transfer_manager, source_manager, tick_now).await;

    state.waits_for_disk_room.clear();
    let network_ready = network_ready_for_sources(state);

    adopt_running_kad_source_searches(
        &mut state.active_kad_search_state,
        &state.download_source_searches,
        tick_now,
    );
    // The clocks outlive a re-queue on purpose; drop only those whose transfer
    // has left the list.
    {
        let mgr = transfer_manager.read().await;
        let queued: HashSet<&str> = mgr.queue.iter().map(|t| t.id.as_str()).collect();
        state
            .active_kad_search_state
            .retain(|tid, _| mgr.active.contains_key(tid) || queued.contains(tid.as_str()));
    }

    let mut to_retry: Vec<(String, u32)> = Vec::new();
    // Retried for discovery either way; only these may get a worker below.
    let mut may_start: HashSet<String> = HashSet::new();
    let mut insufficient_downloads: Vec<(String, String)> = Vec::new();

    let is_retry_candidate =
        |pd: &PendingDownload| !pd.control.is_cancelled() && !pd.control.is_paused();
    // One cached reading per download folder serves the whole tick,
    // including the start paths below.
    let current_folder = settings.download_folders().part_root().to_path_buf();
    let folders = {
        let mgr = transfer_manager.read().await;
        PartVolumes::folders_of(
            &current_folder,
            mgr.active
                .keys()
                .chain(state.pending_downloads.keys())
                .map(String::as_str),
        )
    };
    DiskSpaceMonitor::global().resolve_volumes(folders).await;
    let mut part_volumes = PartVolumes::new(DiskSpaceMonitor::global(), current_folder)
        .waiting_for_current(!settings.temp_folder.is_empty());
    {
        let mgr = transfer_manager.read().await;
        part_volumes.promise_running(&mgr, &state.pending_downloads);
        for (tid, pd) in &state.pending_downloads {
            if !is_retry_candidate(pd) {
                continue;
            }
            // Bytes on disk only. This used to take
            // `transferred.max(completed_size)`, which was harmless
            // while the two were equal but now overstates progress —
            // `transferred` counts re-fetched bytes and can exceed the
            // file size, so the space still needed would come out too
            // small and let a download start that cannot fit.
            let completed = mgr.get_transfer(tid)
                .map(|t| t.completed_size)
                .unwrap_or(0);
            let needed = part_volumes.needed(tid, pd.file_size, completed);
            match part_volumes.room(tid, needed) {
                DiskRoom::Fits => {}
                DiskRoom::Promised => {
                    debug!("{} ({}) waits for disk space running downloads still need", tid, pd.file_name);
                    state.waits_for_disk_room.insert(tid.clone());
                }
                // Held, not marked, until a network is up: a drive that is only
                // slow to appear after a start must not turn every download on
                // it into one to resume by hand.
                DiskRoom::Full if !network_ready => {
                    state.waits_for_disk_room.insert(tid.clone());
                }
                DiskRoom::Full => {
                    debug!("Skipping source retry for {} ({}): insufficient disk space", tid, pd.file_name);
                    insufficient_downloads.push((tid.clone(), pd.file_name.clone()));
                    continue;
                }
            }
            let retry_interval = std::time::Duration::from_secs(
                pending_download_retry_interval(pd.search_count).max(0) as u64,
            );
            if pd.last_search_at.is_none_or(|at| tick_due(at, tick_now, retry_interval)) {
                to_retry.push((tid.clone(), pd.priority));
                if !state.waits_for_disk_room.contains(tid) && may_start_download_worker(&mgr, tid) {
                    may_start.insert(tid.clone());
                }
            }
        }
    }
    for (tid, file_name) in insufficient_downloads {
        state.pending_downloads.remove(&tid);
        let freed = mark_download_insufficient(
            transfer_manager,
            db,
            app_handle,
            &tid,
            &file_name,
            transfer_status_writes,
        )
        .await;
        for t in freed {
            crate::commands::transfers::emit_transfer_status(
                app_handle,
                &t.id,
                &t.status,
            );
            let control = reregister_transfer_control(transfer_manager, &t.id).await;
            insert_pending_download_bounded(&mut state.pending_downloads,
                t.id.clone(),
                PendingDownload {
                    transfer_id: t.id.clone(),
                    file_hash: t.file_hash.clone(),
                    file_name: t.file_name.clone(),
                    file_size: t.total_size,
                    expected_aich: t.expected_aich.clone(),
                    control,
                    search_count: 0,
                    last_search_at: None,
                    priority: priority_str_to_u32(&t.priority),
                },
            );
            // One that does not fit stays pending, for the next tick to hold.
            let needed = part_volumes.needed(&t.id, t.total_size, t.completed_size);
            if !part_volumes.suffices(&t.id, needed) {
                state.waits_for_disk_room.insert(t.id.clone());
                continue;
            }
            let started = try_start_pending_download_from_known_sources(
                state,
                &t.id,
                transfer_manager,
                source_manager,
                credit_manager,
                bandwidth_limiter,
                dl_event_tx,
                app_handle,
                settings,
                shared_ember_payload,
                ember_payload_generation,
                shared_banned_ips,
                geoip,
                friend_hashes,
                ember_hash,
                ed25519_pubkey,
                ed25519_secret_key,
                &stats_manager.sx_counters,
                &stats_manager.epx_counters,
            )
            .await;
            if started {
                part_volumes.promise(&t.id, needed);
            }
        }
    }

    // Complete but for the move: held while the folder for finished files was
    // away, and tried again here at the pace of a retry, with or without a
    // source or a network. None waits for one it no longer needs.
    let complete: Vec<String> = {
        let mgr = transfer_manager.read().await;
        may_start.iter().filter(|tid| every_byte_is_here(&mgr, tid)).cloned().collect()
    };
    for tid in complete {
        may_start.remove(&tid);
        let _ = try_start_pending_download_from_known_sources(
            state,
            &tid,
            transfer_manager,
            source_manager,
            credit_manager,
            bandwidth_limiter,
            dl_event_tx,
            app_handle,
            settings,
            shared_ember_payload,
            ember_payload_generation,
            shared_banned_ips,
            geoip,
            friend_hashes,
            ember_hash,
            ed25519_pubkey,
            ed25519_secret_key,
            &stats_manager.sx_counters,
            &stats_manager.epx_counters,
        )
        .await;
    }

    // Skip source searches and warm-start dials until KAD is Connected or an
    // eD2k server session exists. `Connecting` (nodes.dat bootstrap) must not
    // count — otherwise restored downloads dial cached HighIDs and fire
    // FindSource/UDP before either network is usable. Below the check for disk
    // space, as a source from the Ember DHT starts a download without them.
    if !network_ready {
        transfer_manager.write().await.forget_idle_downloads();
        return;
    }

    // Sources a server named are not counted on a queued row as KAD's are.
    let unsourced = transfer_manager.read().await.queued_without_sources();
    if !unsourced.is_empty() {
        let found: Vec<(String, u32)> = {
            let sm = source_manager.read().await;
            unsourced
                .into_iter()
                .filter_map(|(id, hash)| {
                    let count = sm.source_count(&parse_ed2k_hash16(&hash)?);
                    (count > 0).then(|| (id, u32::try_from(count).unwrap_or(u32::MAX)))
                })
                .collect()
        };
        if !found.is_empty() {
            let mut mgr = transfer_manager.write().await;
            for (id, count) in &found {
                mgr.update_source_total(id, *count);
            }
        }
    }

    // Queued downloads take over the slots of those that receive nothing.
    let promoted = transfer_manager.write().await.note_idle_downloads(tick_now);
    for t in promoted {
        crate::commands::transfers::emit_transfer_status(app_handle, &t.id, &t.status);
        // Queued ones are pending already, for discovery, with a search under
        // way that is worth keeping. Only under the control the row has now,
        // though, or Pause and Stop would not reach the worker.
        let registered = transfer_manager.read().await.get_control(&t.id);
        let held = state.pending_downloads.get(&t.id).is_some_and(|pd| {
            !pd.control.is_cancelled()
                && !pd.control.is_paused()
                && registered.is_some_and(|control| Arc::ptr_eq(&control, &pd.control))
        });
        if !held {
            let control = reregister_transfer_control(transfer_manager, &t.id).await;
            insert_pending_download_bounded(&mut state.pending_downloads,
                t.id.clone(),
                PendingDownload {
                    transfer_id: t.id.clone(),
                    file_hash: t.file_hash.clone(),
                    file_name: t.file_name.clone(),
                    file_size: t.total_size,
                    expected_aich: t.expected_aich.clone(),
                    control,
                    search_count: 0,
                    last_search_at: None,
                    priority: priority_str_to_u32(&t.priority),
                },
            );
        }
        // One that does not fit stays pending, for the next tick to hold.
        let needed = part_volumes.needed(&t.id, t.total_size, t.completed_size);
        if !part_volumes.suffices(&t.id, needed) {
            state.waits_for_disk_room.insert(t.id.clone());
            continue;
        }
        let started = try_start_pending_download_from_known_sources(
            state,
            &t.id,
            transfer_manager,
            source_manager,
            credit_manager,
            bandwidth_limiter,
            dl_event_tx,
            app_handle,
            settings,
            shared_ember_payload,
            ember_payload_generation,
            shared_banned_ips,
            geoip,
            friend_hashes,
            ember_hash,
            ed25519_pubkey,
            ed25519_secret_key,
            &stats_manager.sx_counters,
            &stats_manager.epx_counters,
        )
        .await;
        info!("Download {} takes a slot no other download was using (started: {started})", t.id);
        if started {
            part_volumes.promise(&t.id, needed);
        }
    }

    // High-priority downloads get processed first
    to_retry.sort_by_key(|entry| std::cmp::Reverse(entry.1));

    // eMule-style: check persistent per-file source lists for sources
    // whose reask timer has expired. These are sources we already know
    // about from previous connection attempts -- much cheaper than a
    // new KAD search. Capture `live` and `ready_origins` in this single pass
    // (canonical lock order: `source_manager` before `a4af_shared`) so the
    // launch loop below does not re-run the sort/filter pass a second time.
    let mut started_from_persistent: Vec<String> = Vec::new();
    let mut persistent_ready: std::collections::HashMap<
        String,
        (
            Vec<(String, u16)>,
            std::collections::HashMap<(String, u16), crate::types::SourceOrigin>,
        ),
    > = std::collections::HashMap::new();
    {
        let sm_guard = source_manager.read().await;
        let a4af_snap = a4af_shared.read().await;
        for (tid, _) in &to_retry {
            if let Some(pfs) = state.per_file_sources.get_mut(tid) {
                pfs.purge_dead_sources();
                if !may_start.contains(tid) {
                    continue;
                }
                let ready = pfs.sources_ready_for_reask_with_reputation(
                    |ip, port| {
                        sm_guard
                            .find_user_hash_by_addr(ip, port)
                            .is_some_and(|uh| {
                                state.reputation.is_banned(&uh) || upload_server::udp_hash_is_banned(&uh)
                            })
                    },
                    |ip, port| {
                        sm_guard
                            .find_user_hash_by_addr(ip, port)
                            .map_or(0, |uh| state.reputation.score(&uh))
                    },
                );
                let file_hash = pfs.file_hash;
                let live: Vec<(String, u16)> = ready
                    .into_iter()
                    .filter_map(|(ip, port)| sm_guard.remap_dial_target(&file_hash, ip, port))
                    .filter(|(ip, port)| {
                        !state.dead_sources.is_dead_source_for_file(
                            &file_hash,
                            u32::from(*ip),
                            *port,
                        )
                    })
                    .filter(|(ip, port)| {
                        let addr = SocketAddr::new((*ip).into(), *port);
                        !a4af_snap.is_swap_candidate(addr, &file_hash)
                    })
                    .map(|(ip, port)| (ip.to_string(), port))
                    .collect();
                if !live.is_empty() {
                    let ready_origins: std::collections::HashMap<
                        (String, u16),
                        crate::types::SourceOrigin,
                    > = live
                        .iter()
                        .filter_map(|(ip, port)| {
                            let v4 = ip.parse::<Ipv4Addr>().ok()?;
                            let origin = sm_guard.get_source_origin(&file_hash, v4, *port)?;
                            Some(((ip.clone(), *port), origin))
                        })
                        .collect();
                    debug!(
                        "Persistent source list has {} sources ready for reask for {}",
                        live.len(),
                        tid
                    );
                    started_from_persistent.push(tid.clone());
                    persistent_ready.insert(tid.clone(), (live, ready_origins));
                }
            }
        }
    }
    let persistent_set: HashSet<&String> = started_from_persistent.iter().collect();

    // First pass: check if SourceManager has accumulated sources for
    // any pending download (from server TCP/UDP responses). If so, start
    // the download immediately instead of waiting for a new Kad search.
    let mut started_from_sm: Vec<String> = Vec::new();
    {
        let sm = source_manager.read().await;
        for (tid, _) in &to_retry {
            if persistent_set.contains(tid) || !may_start.contains(tid) { continue; }
            if let Some(pd) = state.pending_downloads.get(tid) {
                if let Ok(hash_bytes) = hex::decode(&pd.file_hash) {
                    if hash_bytes.len() == 16 {
                        let mut fh = [0u8; 16];
                        fh.copy_from_slice(&hash_bytes);
                        let sm_sources = sm.get_sources(&fh);
                        let live_sources: Vec<(String, u16)> = sm_sources.into_iter()
                            .filter(|(ip, port)| !state.dead_sources.is_dead_source_for_file(&fh, u32::from(*ip), *port))
                            .map(|(ip, port)| (ip.to_string(), port))
                            .collect();
                        if !live_sources.is_empty() {
                            started_from_sm.push(tid.clone());
                        }
                    }
                }
            }
        }
    }
    // Handle downloads from persistent source list
    for tid in &started_from_persistent {
        if let Some(pending) = state.pending_downloads.remove(tid) {
            let hash_bytes = match hex::decode(&pending.file_hash) {
                Ok(b) if b.len() == 16 => {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(&b);
                    arr
                }
                _ => {
                    insert_pending_download_bounded(&mut state.pending_downloads, tid.clone(), pending);
                    continue;
                }
            };
            let (ready_sources, ready_origins) =
                persistent_ready.remove(tid).unwrap_or_default();
            if ready_sources.is_empty() {
                insert_pending_download_bounded(&mut state.pending_downloads, tid.clone(), pending);
                continue;
            }
            let completed = {
                let mgr = transfer_manager.read().await;
                mgr.get_transfer(tid)
                    .map(|t| t.completed_size)
                    .unwrap_or(0)
            };
            let needed = part_volumes.needed(tid, pending.file_size, completed);
            let room = part_volumes.room(tid, needed);
            if room == DiskRoom::Promised {
                // Another started this tick took the room.
                state.waits_for_disk_room.insert(tid.clone());
                insert_pending_download_bounded(&mut state.pending_downloads, tid.clone(), pending);
                continue;
            }
            if room == DiskRoom::Full {
                warn!("Skipping download {} ({}): insufficient disk space", tid, pending.file_name);
                let freed = mark_download_insufficient(
                    transfer_manager,
                    db,
                    app_handle,
                    tid,
                    &pending.file_name,
                    transfer_status_writes,
                )
                .await;
                for t in freed {
                    crate::commands::transfers::emit_transfer_status(
                        app_handle,
                        &t.id,
                        &t.status,
                    );
                    let control =
                        reregister_transfer_control(transfer_manager, &t.id).await;
                    insert_pending_download_bounded(&mut state.pending_downloads,
                        t.id.clone(),
                        PendingDownload {
                            transfer_id: t.id.clone(),
                            file_hash: t.file_hash.clone(),
                            file_name: t.file_name.clone(),
                            file_size: t.total_size,
                        expected_aich: t.expected_aich.clone(),
                            control,
                            search_count: 0,
                            last_search_at: None,
                            priority: priority_str_to_u32(&t.priority),
                        },
                    );
                }
                continue;
            }
            part_volumes.promise(tid, needed);
            let source_count = ready_sources.len() as u32;
            {
                // Canonical lock order: transfer_manager before
                // source_manager. Every other nested hold in the
                // network loop acquires the transfer lock first;
                // this site is kept consistent so the two locks can
                // never be taken in opposing orders (deadlock-safe).
                let mut mgr = transfer_manager.write().await;
                mgr.update_status(tid, TransferStatus::Active);
                mgr.update_sources(tid, source_count, 0, 0);
                for (ip_s, port) in &ready_sources {
                    let cc = ip_s.parse::<std::net::IpAddr>().ok()
                        .and_then(|ip| crate::geoip::lookup_country(geoip, ip));
                    mgr.update_source_detail(
                        tid,
                        crate::types::SourceInfo {
                            ip: ip_s.clone(),
                            port: *port,
                            status: crate::types::SourceStatus::Connecting,
                            queue_rank: None,
                            speed: 0,
                            transferred: 0,
                            client_software: String::new(),
                            peer_name: String::new(),
                            available_parts: None,
                            total_parts: None,
                            country_code: cc,
                            user_hash: None,
                            origin: ready_origins.get(&(ip_s.clone(), *port)).copied(),
                            placeholder: false,
                            browsable: None,
                            friend_hash: None,
                        },
                    );
                }
            }
            let _ = app_handle.emit("transfer-status", serde_json::json!({
                "id": tid,
                "status": "active",
                "sources": source_count,
                "active_sources": 0,
                "queued_sources": 0,
            }));
            info!("Reasking {} persistent sources for download {}", source_count, tid);
            let download_sources: Vec<DownloadSource> = {
                let sm = source_manager.read().await;
                ready_sources.iter()
                    .map(|(ip, port)| {
                        let uh = ip.parse::<Ipv4Addr>().ok()
                            .and_then(|v4| sm.get_user_hash(&hash_bytes, v4, *port));
                        let co = ip.parse::<Ipv4Addr>().ok()
                            .and_then(|v4| sm.get_connect_options(&hash_bytes, v4, *port));
                        DownloadSource {
                            peer_ip: ip.clone(),
                            peer_port: *port,
                            available_parts: vec![],
                            peer_user_hash: uh,
                            peer_connect_options: co,
                        }
                    })
                    .collect()
            };
            let (new_source_tx, new_source_rx) = mpsc::channel::<DownloadSource>(64);
            let (new_established_tx, new_established_rx) =
                mpsc::channel::<ed2k::multi_source::EstablishedSource>(ESTABLISHED_SOURCE_CHANNEL_CAP);
            state.active_source_senders.insert(tid.clone(), new_source_tx);
            state.active_established_senders.insert(tid.clone(), new_established_tx);
            let expected_aich_master =
                expected_aich_bytes(pending.expected_aich.as_deref());
            let ms_download = MultiSourceDownload {
                transfer_id: pending.transfer_id,
                file_hash: hash_bytes,
                file_name: pending.file_name,
                file_size: pending.file_size,
                sources: download_sources,
                download_folders: state.download_folders.clone(),
                user_hash: state.user_hash,
                nickname: state.shared_nickname.clone(),
                tcp_port: advertised_tcp_port(state),
                udp_port: advertised_udp_port(state),
                bandwidth_limiter: bandwidth_limiter.clone(),
                control: pending.control,
                source_manager: Some(source_manager.clone()),
                comment_manager: Some(state.comment_manager.clone()),
                credit_manager: Some(credit_manager.clone()),
                shared_buddy_info: Some(state.shared_buddy_info.clone()),
                obfuscation_enabled: state.obfuscation_enabled,
                server_addr: state.server_addr,
                new_source_rx: Some(new_source_rx),
                new_established_rx: Some(new_established_rx),
            ed2k_limits: settings.ed2k_download_limits(),
            ember_hash,
            ed25519_public_key: ed25519_pubkey,
            ed25519_secret_key,
            friend_hashes: Some(friend_hashes.clone()),
                ember_payload: shared_ember_payload.clone(),
                ember_payload_generation: ember_payload_generation.clone(),
                ip_filter: Some(state.shared_ip_filter.clone()),
                banned_ips: Some(shared_banned_ips.clone()),
                external_ip: state.external_ip,
                aich_pending: Some(state.aich_recovery_pending.clone()),
                trusted_aich_master: expected_aich_master
                    .or_else(|| state.aich_root_map.get(&hash_bytes).copied()),
                expected_aich_master,
                ember_file_hash: state.ember_content_hashes.get(&hash_bytes).map(|pin| pin.digest).unwrap_or([0u8; 32]),
                geoip: geoip.clone(),
                tracker_registry: Some(state.tracker_registry.clone()),
                sx_overhead: stats_manager.sx_counters.clone(),
                epx_overhead: stats_manager.epx_counters.clone(),
            };
            let tx = dl_event_tx.clone();
            let dl_tid = ms_download.transfer_id.clone();
            let dl_tid2 = dl_tid.clone();
            let tx2 = tx.clone();
            if let Some(old_handle) = state.download_handles.remove(&dl_tid2) {
                old_handle.abort();
            }
            let generation = Some(ms_download.control.generation());
            let handle = tokio::spawn(async move {
                if let Err(e) = ms_download.run(tx).await {
                    error!("Persistent source download failed: {e}");
                    let kind = classify_error(&e.to_string());
                    let _ = tx2.send(DownloadEvent::Failed { transfer_id: dl_tid, error: e.to_string(), failure_kind: kind, generation }).await;
                }
            });
            state.download_handles.insert(dl_tid2, handle);
        }
    }

    for tid in &started_from_sm {
        if persistent_set.contains(tid) { continue; }
        if let Some(pending) = state.pending_downloads.remove(tid) {
            let hash_bytes = match hex::decode(&pending.file_hash) {
                Ok(b) if b.len() == 16 => {
                    let mut arr = [0u8; 16];
                    arr.copy_from_slice(&b);
                    arr
                }
                _ => {
                    insert_pending_download_bounded(&mut state.pending_downloads, tid.clone(), pending);
                    continue;
                }
            };
            // Origins are read in the same guard as the addresses:
            // the rows below are written under the transfer lock,
            // and the canonical order forbids taking the source
            // lock underneath it. This is the persistent pool, so
            // each source keeps whichever network found it.
            let (sm_sources, sm_origins) = {
                let sm = source_manager.read().await;
                let sources = sm.get_sources(&hash_bytes);
                let origins: std::collections::HashMap<(String, u16), crate::types::SourceOrigin> =
                    sources
                        .iter()
                        .filter_map(|(ip, port)| {
                            let origin = sm.get_source_origin(&hash_bytes, *ip, *port)?;
                            Some(((ip.to_string(), *port), origin))
                        })
                        .collect();
                (sources, origins)
            };
            let live_sources: Vec<(String, u16)> = sm_sources.into_iter()
                .filter(|(ip, port)| {
                    !state.dead_sources.is_dead_source_for_file(&hash_bytes, u32::from(*ip), *port)
                        && is_source_admissible(state, *ip, *port, None)
                })
                .map(|(ip, port)| (ip.to_string(), port))
                .collect();
            if live_sources.is_empty() {
                insert_pending_download_bounded(&mut state.pending_downloads, tid.clone(), pending);
                continue;
            }
            let completed = {
                let mgr = transfer_manager.read().await;
                mgr.get_transfer(tid)
                    .map(|t| t.completed_size)
                    .unwrap_or(0)
            };
            let needed = part_volumes.needed(tid, pending.file_size, completed);
            let room = part_volumes.room(tid, needed);
            if room == DiskRoom::Promised {
                // Another started this tick took the room.
                state.waits_for_disk_room.insert(tid.clone());
                insert_pending_download_bounded(&mut state.pending_downloads, tid.clone(), pending);
                continue;
            }
            if room == DiskRoom::Full {
                warn!("Skipping download {} ({}): insufficient disk space", tid, pending.file_name);
                let freed = mark_download_insufficient(
                    transfer_manager,
                    db,
                    app_handle,
                    tid,
                    &pending.file_name,
                    transfer_status_writes,
                )
                .await;
                for t in freed {
                    crate::commands::transfers::emit_transfer_status(
                        app_handle,
                        &t.id,
                        &t.status,
                    );
                    let control =
                        reregister_transfer_control(transfer_manager, &t.id).await;
                    insert_pending_download_bounded(&mut state.pending_downloads,
                        t.id.clone(),
                        PendingDownload {
                            transfer_id: t.id.clone(),
                            file_hash: t.file_hash.clone(),
                            file_name: t.file_name.clone(),
                            file_size: t.total_size,
                        expected_aich: t.expected_aich.clone(),
                            control,
                            search_count: 0,
                            last_search_at: None,
                            priority: priority_str_to_u32(&t.priority),
                        },
                    );
                }
                continue;
            }
            part_volumes.promise(tid, needed);
            let source_count = live_sources.len() as u32;
            {
                let mut mgr = transfer_manager.write().await;
                mgr.update_status(tid, TransferStatus::Active);
                mgr.update_sources(tid, source_count, 0, 0);
                for (ip_s, port) in &live_sources {
                    let cc = ip_s.parse::<std::net::IpAddr>().ok()
                        .and_then(|ip| crate::geoip::lookup_country(geoip, ip));
                    mgr.update_source_detail(
                        tid,
                        crate::types::SourceInfo {
                            ip: ip_s.clone(),
                            port: *port,
                            status: crate::types::SourceStatus::Connecting,
                            queue_rank: None,
                            speed: 0,
                            transferred: 0,
                            client_software: String::new(),
                            peer_name: String::new(),
                            available_parts: None,
                            total_parts: None,
                            country_code: cc,
                            user_hash: None,
                            origin: sm_origins.get(&(ip_s.clone(), *port)).copied(),
                            placeholder: false,
                            browsable: None,
                            friend_hash: None,
                        },
                    );
                }
            }
            let _ = app_handle.emit("transfer-status", serde_json::json!({
                "id": tid,
                "status": "active",
                "sources": source_count,
                "active_sources": 0,
                "queued_sources": 0,
            }));
            info!("Starting download {} from {} accumulated sources", tid, source_count);
            {
                let pfs = state.per_file_sources
                    .entry(tid.clone())
                    .or_insert_with(|| ed2k::sources::PerFileSourceList::new(hash_bytes, state.max_sources_per_file));
                let udp_sources = {
                    let sm = source_manager.read().await;
                    sm.get_udp_sources(&hash_bytes)
                };
                for (ip_s, port) in &live_sources {
                    if let Ok(v4) = ip_s.parse::<Ipv4Addr>() {
                        let udp_port = udp_sources
                            .iter()
                            .find(|(ip, tcp_port, _)| ip == &v4 && tcp_port == port)
                            .map(|(_, _, udp)| *udp)
                            .unwrap_or(0);
                        if pfs.add_source_full(v4, *port, udp_port) {
                            state.ember_payload_dirty = true;
                        }
                    }
                }
            }
            {
                let mut sm = source_manager.write().await;
                for (ip, port) in &live_sources {
                    if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                        sm.register_source_if_absent(hash_bytes, v4, *port);
                    }
                }
            }
            let download_sources: Vec<DownloadSource> = {
                let sm = source_manager.read().await;
                live_sources.iter()
                    .map(|(ip, port)| {
                        let uh = ip.parse::<Ipv4Addr>().ok()
                            .and_then(|v4| sm.get_user_hash(&hash_bytes, v4, *port));
                        let co = ip.parse::<Ipv4Addr>().ok()
                            .and_then(|v4| sm.get_connect_options(&hash_bytes, v4, *port));
                        DownloadSource {
                            peer_ip: ip.clone(),
                            peer_port: *port,
                            available_parts: Vec::new(),
                            peer_user_hash: uh,
                            peer_connect_options: co,
                        }
                    })
                    .collect()
            };
            let (src_inject_tx, src_inject_rx) = mpsc::channel::<DownloadSource>(32);
            let (est_inject_tx, est_inject_rx) =
                mpsc::channel::<ed2k::multi_source::EstablishedSource>(ESTABLISHED_SOURCE_CHANNEL_CAP);
            let expected_aich_master =
                expected_aich_bytes(pending.expected_aich.as_deref());
            let ms_download = MultiSourceDownload {
                transfer_id: pending.transfer_id,
                file_hash: hash_bytes,
                file_name: pending.file_name,
                file_size: pending.file_size,
                sources: download_sources,
                download_folders: state.download_folders.clone(),
                user_hash: state.user_hash,
                nickname: state.shared_nickname.clone(),
                tcp_port: advertised_tcp_port(state),
                udp_port: advertised_udp_port(state),
                bandwidth_limiter: bandwidth_limiter.clone(),
                control: pending.control,
                source_manager: Some(source_manager.clone()),
                comment_manager: Some(state.comment_manager.clone()),
                credit_manager: Some(credit_manager.clone()),
                shared_buddy_info: Some(state.shared_buddy_info.clone()),
                obfuscation_enabled: state.obfuscation_enabled,
                server_addr: state.server_addr,
                new_source_rx: Some(src_inject_rx),
                new_established_rx: Some(est_inject_rx),
            ed2k_limits: settings.ed2k_download_limits(),
            ember_hash,
            ed25519_public_key: ed25519_pubkey,
            ed25519_secret_key,
            friend_hashes: Some(friend_hashes.clone()),
                ember_payload: shared_ember_payload.clone(),
                ember_payload_generation: ember_payload_generation.clone(),
                ip_filter: Some(state.shared_ip_filter.clone()),
                banned_ips: Some(shared_banned_ips.clone()),
                external_ip: state.external_ip,
                aich_pending: Some(state.aich_recovery_pending.clone()),
                trusted_aich_master: expected_aich_master
                    .or_else(|| state.aich_root_map.get(&hash_bytes).copied()),
                expected_aich_master,
                ember_file_hash: state.ember_content_hashes.get(&hash_bytes).map(|pin| pin.digest).unwrap_or([0u8; 32]),
                geoip: geoip.clone(),
                tracker_registry: Some(state.tracker_registry.clone()),
                sx_overhead: stats_manager.sx_counters.clone(),
                epx_overhead: stats_manager.epx_counters.clone(),
            };
            let dl_tid = ms_download.transfer_id.clone();
            let dl_tid2 = dl_tid.clone();
            state.active_source_senders.insert(dl_tid.clone(), src_inject_tx);
            state.active_established_senders.insert(dl_tid.clone(), est_inject_tx);
            let tx = dl_event_tx.clone();
            let tx2 = tx.clone();
            if let Some(old_handle) = state.download_handles.remove(&dl_tid2) {
                old_handle.abort();
            }
            let generation = Some(ms_download.control.generation());
            let handle = tokio::spawn(async move {
                if let Err(e) = ms_download.run(tx).await {
                    error!("Multi-source download failed: {e}");
                    let kind = classify_error(&e.to_string());
                    let _ = tx2.send(DownloadEvent::Failed { transfer_id: dl_tid, error: e.to_string(), failure_kind: kind, generation }).await;
                }
            });
            state.download_handles.insert(dl_tid2, handle);
        }
    }

    // Warm-started downloads (resumed this tick from persisted /
    // SourceManager sources) were just removed from
    // `pending_downloads`, so they skip the aggressive *initial*
    // discovery burst that the pending-retry loop below performs
    // (immediate KAD source search + server OP_GETSOURCES). Without
    // this, a resumed download is stuck with only its stale on-disk
    // source set: it never surfaces fresh server sources or new KAD
    // callback sources, and only crawls along on the slow active
    // cadence. eMule always (re)asks the server and KAD for a
    // file's sources when the download starts, regardless of any
    // cached sources — replicate that one-shot kick here.
    {
        let mut warm_started: Vec<String> = started_from_persistent.clone();
        let mut warm_seen: HashSet<String> = warm_started.iter().cloned().collect();
        for tid in &started_from_sm {
            if warm_seen.insert(tid.clone()) {
                warm_started.push(tid.clone());
            }
        }
        if !warm_started.is_empty() {
            let targets: Vec<(String, [u8; 16], u64)> = {
                let mgr = transfer_manager.read().await;
                warm_started
                    .iter()
                    .filter_map(|tid| {
                        let t = mgr.get_transfer(tid)?;
                        let raw = hex::decode(&t.file_hash).ok()?;
                        if raw.len() != 16 {
                            return None;
                        }
                        let mut fh = [0u8; 16];
                        fh.copy_from_slice(&raw[..16]);
                        Some((tid.clone(), fh, t.total_size))
                    })
                    .collect()
            };
            for (tid, fh, file_size) in &targets {
                // KAD source search, if the file's clock allows one: the first
                // start of a download searches at once, a restart after a
                // re-queue waits out the interval its last search earned.
                if kad_available && kad_source_search_may_start(state, tid, tick_now) {
                    let kad_hash = md4_bytes_to_kad_id(fh);
                    let closest = state
                        .routing_table
                        .find_closest_prefer_verified(&kad_hash, SEARCH_INITIAL_CONTACTS);
                    if !closest.is_empty() {
                        let sid = start_kad_search(
                            state,
                            app_handle,
                            kad_hash,
                            SearchType::FindSource { file_size: *file_size },
                            closest,
                        );
                        if sid != SearchId(0) {
                            state
                                .download_source_searches
                                .insert(sid, (tid.clone(), *fh));
                            note_kad_source_search(state, tid, tick_now);
                            debug!(
                                "Warm-start: kicked off initial KAD source search for resumed download {}",
                                tid
                            );
                        }
                    }
                }
                // Immediate UDP OP_GETSOURCES to known servers.
                let packets = build_all_getsources_packets(state, fh, *file_size);
                if !packets.is_empty() {
                    let room = MAX_UDP_SOURCE_QUEUE
                        .saturating_sub(state.udp_source_queue.len());
                    state.udp_source_queue.extend(packets.into_iter().take(room));
                }
            }
            // TCP OP_GETSOURCES over the connected server — but only
            // once the connection has settled past its post-login
            // welcome (see `SERVER_SOURCE_SETTLE_SECS`). Before then
            // the periodic source timer (fast-forwarded on connect)
            // sends the initial batch; this on-demand kick would just
            // add to a premature, flood-prone burst.
            let pace_now = tick_now;
            let tcp_targets: Vec<&(String, [u8; 16], u64)> = targets
                .iter()
                .filter(|(_, fh, _)| {
                    server_tcp_srcreq_file_due(&state.server_tcp_srcreq_file_at, fh, pace_now)
                })
                .take(SERVER_TCP_SRCREQ_MAX_PER_FRAME)
                .collect();
            if !state.low_id
                && state.server_connection.is_some()
                && !tcp_targets.is_empty()
                && server_tcp_srcreq_frame_open(state, pace_now)
            {
                // Bounded to one frame, and it stops at the first
                // refusal: resuming a session can warm-start
                // thousands of rows (`MAX_PENDING_DOWNLOADS` is
                // 10,000), and once the writer queue is full or the
                // session broken the rest would be refused too. The
                // periodic sweep carries whatever this tick does not
                // reach, which costs nothing but a few seconds of
                // discovery latency.
                close_server_tcp_srcreq_frame(state, pace_now);
                for (tid, fh, file_size) in tcp_targets {
                    match send_server_get_sources(state, fh, *file_size, pace_now) {
                        Ok(bytes) => {
                            if bytes > 0 {
                                stats_manager.add_overhead(
                                    crate::storage::statistics::OverheadCategory::SourceExchange,
                                    crate::storage::statistics::OverheadDirection::Upload,
                                    bytes,
                                );
                                info!(
                                    "Warm-start: sent OP_GETSOURCES to server for resumed download {} ({})",
                                    tid,
                                    hex::encode(fh),
                                );
                            }
                        }
                        Err(e) => {
                            warn!(
                                "Warm-start OP_GETSOURCES for {tid} not queued: {e} — abandoning the rest of this batch"
                            );
                            break;
                        }
                    }
                }
            }
        }
    }

    let started: HashSet<&String> = started_from_sm.iter().chain(&started_from_persistent).collect();
    let mut to_retry: Vec<String> = to_retry.into_iter()
        .filter(|(tid, _)| !started.contains(tid))
        .map(|(tid, _)| tid)
        .collect();

    // UDP reask pass: for sources with known UDP ports, send enhanced
    // OP_REASKFILEPING with part status bitmap + complete source count
    // (eMule udp_ver > 3 format).
    {
        // Plan every UDP reask packet while holding the SourceManager
        // lock (no `.await` in this scope), then drop the lock and do
        // the actual `send_to` calls. Holding `source_manager.write()`
        // across UDP `.await`s previously stalled the whole network
        // task (and download workers that share the lock) whenever the
        // socket applied backpressure or the source list was large.
        let mut to_send: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        let mut reask_ids = to_retry.clone();
        let mut reask_seen: HashSet<String> = reask_ids.iter().cloned().collect();
        for tid in state.active_source_senders.keys() {
            if reask_seen.insert(tid.clone()) {
                reask_ids.push(tid.clone());
            }
        }
        let mut reask_targets: HashMap<String, ([u8; 16], u64)> = HashMap::new();
        for tid in &reask_ids {
            if let Some(pd) = state.pending_downloads.get(tid) {
                if let Ok(b) = hex::decode(&pd.file_hash) {
                    if b.len() == 16 {
                        let mut fh = [0u8; 16];
                        fh.copy_from_slice(&b);
                        reask_targets.insert(tid.clone(), (fh, pd.file_size));
                        continue;
                    }
                }
            }
        }
        {
            let mgr = transfer_manager.read().await;
            for tid in &reask_ids {
                if reask_targets.contains_key(tid) {
                    continue;
                }
                if let Some(t) = mgr.get_transfer(tid) {
                    if let Ok(b) = hex::decode(&t.file_hash) {
                        if b.len() == 16 {
                            let mut fh = [0u8; 16];
                            fh.copy_from_slice(&b);
                            reask_targets.insert(tid.clone(), (fh, t.total_size));
                        }
                    }
                }
            }
        }
        // Building the bitmap reads the part file, so only for a download that
        // has a source due this tick; one that falls due meanwhile is caught
        // on the next.
        reask_ids.retain(|tid| {
            state
                .per_file_sources
                .get(tid)
                .is_some_and(|pfs| pfs.sources.iter().any(|s| s.needs_udp_reask()))
        });
        let mut reask_bitmaps: HashMap<String, Vec<bool>> = HashMap::new();
        for tid in &reask_ids {
            if let Some(parts) = udp_reask_serveable_parts(state, tid).await {
                reask_bitmaps.insert(tid.clone(), parts);
            }
        }
        let mut sm = source_manager.write().await;
        for tid in &reask_ids {
            let Some((fh, file_size)) = reask_targets.get(tid).copied() else {
                continue;
            };

            let complete_sources = state.per_file_sources
                .get(tid)
                .map(|pfs| pfs.complete_source_count())
                .unwrap_or(0);

            let Some(reask_payload) = ed2k::messages::build_reask_file_ping(
                &fh,
                file_size,
                complete_sources,
                reask_bitmaps.get(tid).map(Vec::as_slice),
            ) else {
                warn!(
                    "Skipping UDP reask for {tid}: file exceeds standard ED2K wire part-count limit"
                );
                continue;
            };

            // The per-file source list is what decides who is due: it knows
            // each source's queue state, as eMule's `CPartFile::Process` does
            // when it calls `UDPReaskForDownload`. The SourceManager once ran
            // a pass of its own on a separate clock, which could ping the same
            // peer twice inside one FILEREASKTIME. Each reask is still
            // recorded there, since that keeps the rows we wait on alive.
            //
            // Deliberately NOT gated on the source-exchange cooldown. eMule
            // drives `OP_REASKFILEPING` purely off the reask timer and the
            // source's queue state; `OP_REQUESTSOURCES` piggybacks on a *TCP*
            // reask when its own interval allows, but never suppresses the
            // UDP ping. Gating on it meant a source we had never
            // source-exchanged with (every row loaded from `sources.met`) was
            // never reasked, and for the rest the ping stopped once the
            // 40-minute SX window lapsed — dropping exactly the deep queue
            // positions of an active download's detached sources.
            //
            // Pairs pinged this tick, so a row and its remapped dial target
            // are not both sent one.
            let mut sent_this_tick: HashSet<(Ipv4Addr, u16)> = HashSet::new();
            if let Some(pfs) = state.per_file_sources.get_mut(tid) {
                let udp_due = pfs.sources_needing_udp_reask();
                let mut pfs_sent = 0usize;
                for (orig_ip, orig_tcp, orig_udp) in &udp_due {
                    // Skip inbound session-only TCP ports — their
                    // UDP pairing (if any) was attached to an
                    // ephemeral connection, not a dialable peer.
                    let Some((ip, tcp_port)) =
                        sm.remap_dial_target(&pfs.file_hash, *orig_ip, *orig_tcp)
                    else {
                        // Still clear the due timer on the
                        // ephemeral row so we don't spin every
                        // 5s trying to reask an undialable port.
                        pfs.mark_udp_reask_sent(*orig_ip, *orig_tcp);
                        continue;
                    };
                    let udp_port = sm
                        .get_udp_sources(&pfs.file_hash)
                        .into_iter()
                        .find(|(uip, utcp, _)| *uip == ip && *utcp == tcp_port)
                        .map(|(_, _, u)| u)
                        .unwrap_or(*orig_udp);
                    if udp_port == 0 {
                        pfs.mark_udp_reask_sent(*orig_ip, *orig_tcp);
                        continue;
                    }
                    // Rows from server answers, source exchange and A4AF
                    // start without a UDP port; keeping the one found here
                    // lets the ack find its row and spares the next lookup.
                    pfs.learn_udp_port(ip, tcp_port, udp_port);
                    // eMule's `UDPReaskForDownload` skips a client it has a
                    // connected socket to; that session does the asking.
                    // Left due, so it is pinged once the session is over.
                    let user_hash = sm
                        .get_user_hash(&pfs.file_hash, ip, tcp_port)
                        .or_else(|| pfs.source_user_hash_at(ip, tcp_port));
                    if ed2k::peer_sessions::is_busy(user_hash, ip, tcp_port) {
                        continue;
                    }
                    if sent_this_tick.contains(&(ip, tcp_port)) {
                        // Already pinged this tick through another row.
                        pfs.mark_udp_reask_sent(*orig_ip, *orig_tcp);
                        continue;
                    }
                    if state.dead_sources.is_dead_source_for_file(&pfs.file_hash, u32::from(ip), tcp_port) {
                        pfs.mark_udp_reask_sent(*orig_ip, *orig_tcp);
                        continue;
                    }
                    let now_ts = std::time::Instant::now();
                    if crate::network::state::udp_reask_awaits_other_file(
                        &state.pending_udp_reasks,
                        (ip, udp_port),
                        &pfs.file_hash,
                        now_ts,
                    ) {
                        continue;
                    }
                    // Not gated on the source-exchange cooldown — see
                    // the note above this pass.
                    //
                    // A firewalled source hears no datagram of ours, so its
                    // buddy passes the reask on (`UDPReaskForDownload`,
                    // DownloadClient.cpp:1610-1634). The source answers us
                    // itself, hence only while we can be reached, and the
                    // answer is awaited from its own address below.
                    let buddy = pfs
                        .kad_reask_buddy(*orig_ip, *orig_tcp)
                        .filter(|(buddy_ip, _, _)| {
                            !state.firewalled
                                && !crate::security::is_special_use_v4(*buddy_ip)
                                && !state.ip_filter.is_blocked_readonly(*buddy_ip)
                                && !state.banned_ips.contains(buddy_ip)
                        });
                    if buddy.is_none() && pfs.is_called_back_at(*orig_ip, *orig_tcp) {
                        // It would not hear us. `recall_firewalled` has it
                        // called back once the reask is overdue.
                        pfs.mark_udp_reask_sent(*orig_ip, *orig_tcp);
                        continue;
                    }
                    let (addr, pkt) = match buddy {
                        Some((buddy_ip, buddy_port, buddy_id)) => (
                            SocketAddr::new(buddy_ip.into(), buddy_port),
                            ed2k::messages::build_reask_callback_udp(
                                &kad_id_to_md4_bytes(&KadId(buddy_id)),
                                &reask_payload,
                            ),
                        ),
                        None => {
                            let mut pkt = vec![OP_EMULEPROT, ed2k::messages::OP_REASKFILEPING];
                            pkt.extend_from_slice(&reask_payload);
                            (SocketAddr::new(ip.into(), udp_port), pkt)
                        }
                    };
                    // Bump last_udp_reask so this entry isn't "due" again
                    // until the next full FILEREASKTIME window — without
                    // this the 5s timer pings the same peer every tick
                    // forever. Marked optimistically under the lock; the
                    // send happens after the lock is released below.
                    pfs.mark_udp_reask_sent(*orig_ip, *orig_tcp);
                    if (ip, tcp_port) != (*orig_ip, *orig_tcp) {
                        pfs.mark_udp_reask_sent(ip, tcp_port);
                    }
                    sm.mark_asked(&pfs.file_hash, ip, tcp_port);
                    state.pending_udp_reasks.insert(
                        (ip, udp_port),
                        crate::network::state::PendingUdpReask {
                            file_hash: pfs.file_hash,
                            sent_at: now_ts,
                            relayed: buddy.is_some(),
                        },
                    );
                    to_send.push((addr, pkt));
                    sent_this_tick.insert((ip, tcp_port));
                    pfs_sent += 1;
                }
                if pfs_sent > 0 {
                    debug!("Sent UDP reask to {} persistent sources for {}", pfs_sent, tid);
                }
            }
        }
        // Release the SourceManager lock BEFORE doing any network I/O.
        drop(sm);
        for (addr, pkt) in &to_send {
            let _ = send_peer_udp(udp_socket, pkt, *addr).await;
        }
    }

    // After the UDP pass, so a source just reasked that way is left to answer.
    let redialed =
        redial_due_active_sources(state, transfer_manager, source_manager, a4af_shared, tick_now).await;
    if redialed > 0 {
        debug!("Handed {redialed} source(s) due a reask back to running downloads");
    }

    // Second pass: for remaining pending downloads, start new Kad + server searches.
    // Limit KAD searches per tick to avoid overwhelming the routing table when
    // many downloads are queued (eMule staggers source searches).
    const MAX_KAD_SEARCHES_PER_TICK: usize = 8;
    let mut kad_searches_started = 0usize;
    // Rotate the list so different downloads get the limited KAD search
    // slots each tick instead of the same ones always winning.
    if to_retry.len() > MAX_KAD_SEARCHES_PER_TICK {
        let rotate_by = state.kad_source_search_cursor % to_retry.len();
        to_retry.rotate_left(rotate_by);
    }
    let to_retry_len = to_retry.len();
    for tid in to_retry {
        let (hash_bytes, file_size) = {
            let Some(pd) = state.pending_downloads.get_mut(&tid) else { continue; };
            if pd.control.is_cancelled() {
                continue;
            }
            let hash_bytes = match hex::decode(&pd.file_hash) {
                Ok(b) if b.len() == 16 => b,
                _ => continue,
            };
            (hash_bytes, pd.file_size)
        };

        let mut did_search = false;
        let mut fh = [0u8; 16];
        fh.copy_from_slice(&hash_bytes);

        if kad_available
            && kad_searches_started < MAX_KAD_SEARCHES_PER_TICK
            && kad_source_search_may_start(state, &tid, tick_now)
        {
            let kad_hash = md4_bytes_to_kad_id(&hash_bytes);
            let closest = state.routing_table.find_closest_prefer_verified(&kad_hash, SEARCH_INITIAL_CONTACTS);
            if !closest.is_empty() {
                let sid = start_kad_search(
                    state,
                    app_handle,
                    kad_hash,
                    SearchType::FindSource { file_size },
                    closest,
                );
                if sid != SearchId(0) {
                    state.download_source_searches.insert(sid, (tid.clone(), fh));
                    note_kad_source_search(state, &tid, tick_now);
                    kad_searches_started += 1;
                    did_search = true;
                } else {
                    warn!(
                        "FindSource retry for {} deferred: active search cap reached",
                        tid
                    );
                }
            } else {
                debug!("Routing table empty for retry of {tid}, continuing with server-only source refresh");
            }
        }
        let wants_sources = {
            let sm = source_manager.read().await;
            sm.wants_more_sources(&fh)
        };
        if wants_sources {
            let packets = build_all_getsources_packets(
                state,
                &fh,
                file_size,
            );
            if !packets.is_empty() {
                let room = MAX_UDP_SOURCE_QUEUE.saturating_sub(state.udp_source_queue.len());
                let to_queue: Vec<_> = packets.into_iter().take(room).collect();
                if !to_queue.is_empty() { did_search = true; }
                state.udp_source_queue.extend(to_queue);
            }
        }

        if !state.low_id && state.server_connected && state.server_connection.is_some() {
            let current_server = state.server_addr.and_then(|addr| {
                match addr.ip() {
                    std::net::IpAddr::V4(v4) => {
                        Some((u32::from_le_bytes(v4.octets()), addr.port()))
                    }
                    _ => None,
                }
            });
            if let Some((srv_ip, srv_port)) = current_server {
                let mut fh = [0u8; 16];
                fh.copy_from_slice(&hash_bytes);
                let needing_callback = {
                    let sm = source_manager.read().await;
                    sm.get_lowid_sources_needing_callback(
                        &fh,
                        srv_ip,
                        srv_port,
                        ed2k::dead_sources::FILEREASKTIME_SECS,
                    )
                };
                if !needing_callback.is_empty() {
                    // Hand the batch to the rate-limited drain rather
                    // than writing it here. The source list is uncapped
                    // and every `request_callback` is a TCP write bounded
                    // only by SERVER_WRITE_TIMEOUT_SECS, so a slow or
                    // stalled server held this arm — and with it the whole
                    // single-task event loop: KAD UDP, every timer,
                    // transfer events and IPC — for that long per source
                    // in the batch. The drain sends at most
                    // MAX_LOWID_CALLBACKS_PER_TURN per loop turn, stops at
                    // the first failure, and owns the `mark_callback_sent`
                    // bookkeeping for the ones it actually got out, so
                    // nothing is marked sent here.
                    let queued = queue_lowid_callbacks(
                        pending_lowid_callback_queue,
                        needing_callback.iter().map(|cid| (fh, *cid)),
                    );
                    if queued > 0 {
                        did_search = true;
                        debug!("Queued {queued} LowID callback requests for pending download");
                    }
                }
            }
        }

        if did_search {
            if let Some(pd) = state.pending_downloads.get_mut(&tid) {
                pd.search_count += 1;
                pd.last_search_at = Some(tick_now);
            }
        }

        let search_count = state.pending_downloads.get(&tid).map(|pd| pd.search_count).unwrap_or(0);
        info!(
            "Retrying source search for {} (attempt {})",
            tid, search_count
        );
    }
    if to_retry_len > MAX_KAD_SEARCHES_PER_TICK {
        state.kad_source_search_cursor = state.kad_source_search_cursor.wrapping_add(MAX_KAD_SEARCHES_PER_TICK);
    }

    // Active-download LowID callback flush: SX / KAD Type-2 peers
    // are registered without waiting for FoundSources. Without this,
    // busy files (source_count ≥ max_sources_for_udp) never request
    // OP_CALLBACKREQUEST for those LowIDs.
    if !state.low_id && state.server_connected && state.server_connection.is_some() {
        let current_server = state.server_addr.and_then(|addr| match addr.ip() {
            std::net::IpAddr::V4(v4) => {
                Some((u32::from_le_bytes(v4.octets()), addr.port()))
            }
            _ => None,
        });
        if let Some((srv_ip, srv_port)) = current_server {
            let active_hashes: Vec<[u8; 16]> = {
                let mgr = transfer_manager.read().await;
                let startable_pending = state
                    .pending_downloads
                    .iter()
                    .filter(|(tid, pd)| {
                        !pd.control.is_paused()
                            && !pd.control.is_cancelled()
                            && may_start_download_worker(&mgr, tid)
                    })
                    .map(|(tid, _)| tid);
                state
                    .active_source_senders
                    .keys()
                    .chain(startable_pending)
                    .filter_map(|tid| {
                        mgr.get_transfer(tid).and_then(|t| {
                            let raw = hex::decode(&t.file_hash).ok()?;
                            if raw.len() == 16 {
                                let mut fh = [0u8; 16];
                                fh.copy_from_slice(&raw);
                                Some(fh)
                            } else {
                                None
                            }
                        })
                    })
                    .collect()
            };
            let mut to_queue: Vec<([u8; 16], u32)> = Vec::new();
            {
                let sm = source_manager.read().await;
                for fh in &active_hashes {
                    for cid in sm.get_lowid_sources_needing_callback(
                        fh,
                        srv_ip,
                        srv_port,
                        ed2k::dead_sources::FILEREASKTIME_SECS,
                    ) {
                        to_queue.push((*fh, cid));
                    }
                }
            }
            if !to_queue.is_empty() {
                let n = queue_lowid_callbacks(
                    pending_lowid_callback_queue,
                    to_queue,
                );
                if n > 0 {
                    debug!(
                        "Queued {n} LowID callbacks for active downloads via {srv_ip}:{srv_port}"
                    );
                }
            }
        }
    }

    // eMule: every downloading file periodically searches KAD for
    // additional sources, not just files waiting for their first
    // source.  Use remaining budget from MAX_KAD_SEARCHES_PER_TICK.
    let mut active_kad_started = 0usize;
    if kad_available && kad_searches_started < MAX_KAD_SEARCHES_PER_TICK {
        let mut active_needing_kad: Vec<(String, [u8; 16], u64)> = Vec::new();
        {
            let mgr = transfer_manager.read().await;
            let sm = source_manager.read().await;
            for tid in state.active_source_senders.keys() {
                if state.pending_downloads.contains_key(tid) { continue; }
                if !kad_source_search_may_start(state, tid, tick_now) { continue; }
                if let Some(transfer) = mgr.get_transfer(tid) {
                    if let Ok(raw) = hex::decode(&transfer.file_hash) {
                        if raw.len() == 16 {
                            let mut fh = [0u8; 16];
                            fh.copy_from_slice(&raw[..16]);
                            if !sm.wants_more_sources(&fh) { continue; }
                            active_needing_kad.push((tid.clone(), fh, transfer.total_size));
                        }
                    }
                }
            }
        }
        for (tid, fh, file_size) in active_needing_kad {
            if kad_searches_started >= MAX_KAD_SEARCHES_PER_TICK { break; }
            let kad_hash = md4_bytes_to_kad_id(&fh);
            let closest = state.routing_table.find_closest_prefer_verified(&kad_hash, SEARCH_INITIAL_CONTACTS);
            if !closest.is_empty() {
                let sid = start_kad_search(
                    state,
                    app_handle,
                    kad_hash,
                    SearchType::FindSource { file_size },
                    closest,
                );
                if sid != SearchId(0) {
                    state.download_source_searches.insert(sid, (tid.clone(), fh));
                    kad_searches_started += 1;
                    active_kad_started += 1;
                    let count = note_kad_source_search(state, &tid, tick_now);
                    debug!("Started KAD source search for active download {} (attempt {})", tid, count);
                } else {
                    warn!(
                        "Active FindSource for {} deferred: active search cap reached",
                        tid
                    );
                }
            }
        }
    }

    // Starved-download server re-ask. For ACTIVE downloads with zero
    // throughput — the initial source set is dead (all HighID sources
    // reset, all KAD callbacks unanswered) — the connected server is
    // re-asked for that file's sources as soon as the rules allow,
    // instead of waiting for its turn in the 4-minute sweep. This is
    // the path that surfaces the LowID server sources eMule reaches via
    // OP_CALLBACKREQUEST. It spends a frame of the shared budget, and
    // each file is still held to eMule's 15-minute SERVERREASKTIME
    // floor (`SERVER_TCP_SRCREQ_FILE_REASK_SECS`); the
    // STARVED_SERVER_REASK_SECS clock only orders which starved files
    // ride a frame, since the floor is the longer of the two.
    let pace_now = tick_now;
    if state.server_connection.is_some() && server_tcp_srcreq_frame_open(state, pace_now) {
        let starved_floor = std::time::Duration::from_secs(STARVED_SERVER_REASK_SECS as u64);
        let starved: Vec<(String, [u8; 16], u64)> = {
            let mgr = transfer_manager.read().await;
            let mut out = Vec::new();
            for tid in state.active_source_senders.keys() {
                // Pending downloads are already re-asked aggressively
                // by the loop above; only handle started transfers.
                if state.pending_downloads.contains_key(tid) { continue; }
                if state
                    .starved_server_reask_at
                    .get(tid)
                    .is_some_and(|last| pace_now.saturating_duration_since(*last) < starved_floor)
                {
                    continue;
                }
                if let Some(transfer) = mgr.get_transfer(tid) {
                    // Starved == no bytes currently flowing.
                    if transfer.speed > 0 { continue; }
                    if let Ok(raw) = hex::decode(&transfer.file_hash) {
                        if raw.len() == 16 {
                            let mut fh = [0u8; 16];
                            fh.copy_from_slice(&raw[..16]);
                            if !server_tcp_srcreq_file_due(&state.server_tcp_srcreq_file_at, &fh, pace_now) {
                                continue;
                            }
                            out.push((tid.clone(), fh, transfer.total_size));
                        }
                    }
                }
                if out.len() >= SERVER_TCP_SRCREQ_MAX_PER_FRAME { break; }
            }
            out
        };
        if !starved.is_empty() {
            close_server_tcp_srcreq_frame(state, pace_now);
            for (tid, fh, file_size) in &starved {
                // Stop at the first refusal: the writer queue is full or
                // the session is broken, and the rest would fare the same.
                // Only a file that was asked starts its starved clock.
                match send_server_get_sources(state, fh, *file_size, pace_now) {
                    Ok(bytes) => {
                        if bytes > 0 {
                            state.starved_server_reask_at.insert(tid.clone(), pace_now);
                            stats_manager.add_overhead(
                                crate::storage::statistics::OverheadCategory::SourceExchange,
                                crate::storage::statistics::OverheadDirection::Upload,
                                bytes,
                            );
                            info!(
                                "Starved re-ask: sent OP_GETSOURCES to server for active download {} ({})",
                                tid,
                                hex::encode(fh),
                            );
                        }
                    }
                    Err(e) => {
                        warn!(
                            "Starved re-ask OP_GETSOURCES for {tid} not queued: {e} — abandoning the rest of this batch"
                        );
                        break;
                    }
                }
            }
            // Bound the cooldown map: drop entries for downloads no
            // longer active so a long session can't accumulate them.
            if state.starved_server_reask_at.len() > 256 {
                let active: std::collections::HashSet<String> =
                    state.active_source_senders.keys().cloned().collect();
                state.starved_server_reask_at.retain(|k, _| active.contains(k));
            }
        }
    }

    {
        let total_pending = state.pending_downloads.len();
        let active_downloads = state.download_handles.len();
        if total_pending > 0 || kad_searches_started > 0 {
            info!(
                "Source retry tick: {} pending, {} active, {} started(persistent={}, sm={}), {} KAD searches ({}+{} active), server={}",
                total_pending, active_downloads,
                started_from_persistent.len() + started_from_sm.len(),
                started_from_persistent.len(), started_from_sm.len(),
                kad_searches_started, kad_searches_started - active_kad_started, active_kad_started,
                if server_connected { "yes" } else { "no" }
            );
        }
    }

    // Auto-priority adjustment (eMule: CPartFile::UpdateAutoDownPriority)
    {
        let mgr = transfer_manager.read().await;
        let auto_tids: Vec<(String, [u8; 16])> = state.pending_downloads.iter()
            .filter_map(|(tid, pd)| {
                let t = mgr.active.get(tid)?;
                if t.priority != "auto" { return None; }
                let raw = hex::decode(&pd.file_hash).ok()?;
                if raw.len() < 16 { return None; }
                let mut fh = [0u8; 16];
                fh.copy_from_slice(&raw[..16]);
                Some((tid.clone(), fh))
            })
            .collect();
        drop(mgr);
        if !auto_tids.is_empty() {
            let sm = source_manager.read().await;
            for (tid, fh) in &auto_tids {
                let src_count = sm.source_count(fh);
                let effective = if src_count > 100 { "low" } else if src_count > 20 { "normal" } else { "high" };
                let effective_u32 = priority_str_to_u32(effective);
                if let Some(pd) = state.pending_downloads.get_mut(tid) {
                    pd.priority = effective_u32;
                }
                debug!("Auto-priority for {tid}: {src_count} sources -> {effective} ({})", effective_u32);
            }
        }
    }

    if state.friends_asked_at.is_none_or(|at| at.elapsed() >= crate::network::friend_transfer::FRIENDS_ASKED_EVERY) {
        state.friends_asked_at = Some(std::time::Instant::now());
        crate::network::friend_transfer::ask_friends_for_downloads(
            state,
            db,
            transfer_manager,
            credit_manager,
            local_index,
            known_files,
            pending_kad_callbacks,
        )
        .await;
    }

    // The 60s friend-xfer gate is only useful if expiry runs at or
    // below 60s; evaluating it only on cleanup_timer's 300s tick
    // left a second file free to arm another FriendEmber callback.
    {
        let now = std::time::Instant::now();
        let timed_out: Vec<(([u8; 16], [u8; 16]), String)> = state
            .friend_xfer_attempts
            .iter()
            .filter(|(_, attempt)| {
                now.saturating_duration_since(attempt.sent_at).as_secs()
                    >= FRIEND_XFER_ATTEMPT_TIMEOUT_SECS
            })
            .map(|(key, attempt)| (*key, attempt.transfer_id.clone()))
            .collect();
        for (key, transfer_id) in timed_out {
            // Whether or not a source waits on it: left in place, it took the
            // friend's next connection, whatever that was for, and with it what
            // they wrote to us on it.
            let ends_now = match state.friend_xfer_attempts.get_mut(&key).filter(|attempt| attempt.ended.is_none()) {
                Some(attempt) => {
                    attempt.ended = Some(crate::network::friend_transfer::FriendXferEnd::TimedOut);
                    true
                }
                None => false,
            };
            if ends_now {
                drop_pending_friend_callback(pending_kad_callbacks, key.0, key.1).await;
            }
            // Once: later on, what the download has parked waits on another.
            if ends_now && state
                .per_file_sources
                .get(&transfer_id)
                .is_some_and(|pfs| !pfs.friend_connect_sources(now).is_empty())
            {
                state.friend_xfer_stats.timed_out =
                    state.friend_xfer_stats.timed_out.saturating_add(1);
                info!(
                    "Friend {} never connected back for {}; releasing source",
                    hex::encode(key.0),
                    hex::encode(key.1)
                );
                release_friend_connect_sources(
                    state,
                    transfer_manager,
                    app_handle,
                    &transfer_id,
                )
                .await;
            }
            // Timed-out records stay in the map below the attempt ceiling, so
            // this runs every sweep: only once nothing to this friend is still
            // in flight are the downloads waiting behind it released.
            if !friend_has_live_request(&state.friend_xfer_attempts, key.0, now) {
                release_sources_waiting_on_friend(state, transfer_manager, app_handle, key.0)
                    .await;
            }
            // Past the retry ceiling the entry is useless: drop it
            // so a much later attempt (after the friend has been
            // offline and come back) starts from a clean slate
            // instead of being permanently refused.
            if state
                .friend_xfer_attempts
                .get(&key)
                .is_some_and(|a| a.attempts >= FRIEND_XFER_MAX_ATTEMPTS)
                && now
                    .saturating_duration_since(
                        state.friend_xfer_attempts[&key].sent_at,
                    )
                    .as_secs()
                    >= (FRIEND_XFER_COOLDOWN_SECS * 4).max(state.friend_xfer_attempts[&key].wait_secs())
            {
                state.friend_xfer_attempts.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        adopt_running_kad_source_searches, ed2k, ember_lookups_due, index_queued_sources, tick_due, upload_server,
        SearchId,
    };
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    /// A search another path started counts on its file's clock, so the
    /// retry sweep does not start a second one as soon as it ends.
    #[test]
    fn a_running_search_nobody_counted_is_adopted() {
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(30);
        let mut clocks: HashMap<String, (Instant, u32)> = HashMap::new();
        clocks.insert("counted".into(), (t0, 3));
        clocks.insert("unreached".into(), (t0, 0));
        let searches: HashMap<SearchId, (String, [u8; 16])> = [
            (SearchId(1), ("counted".to_string(), [1; 16])),
            (SearchId(2), ("unreached".to_string(), [2; 16])),
            (SearchId(3), ("opening".to_string(), [3; 16])),
        ]
        .into_iter()
        .collect();

        adopt_running_kad_source_searches(&mut clocks, &searches, later);

        assert_eq!(clocks["counted"], (t0, 3), "a counted search is left alone");
        assert_eq!(clocks["unreached"], (later, 1));
        assert_eq!(clocks["opening"], (later, 1));
    }

    /// An uploader connecting back to grant a slot finds its download whether
    /// our own reask is waiting, handed to the worker or being dialled, and
    /// not once the dial has shown otherwise.
    #[test]
    fn an_uploader_calling_back_is_recognised_while_we_reask_it() {
        let ip = Ipv4Addr::new(203, 0, 113, 9);
        let (file, user) = ([0x5A; 16], [0x5B; 16]);
        let mut pfs = ed2k::sources::PerFileSourceList::new(file, 400);
        assert!(pfs.add_source_with_identity(ip, 4662, 4672, Some(user)));
        let matched = |pfs: &ed2k::sources::PerFileSourceList| {
            let mut index = upload_server::ReconnectIndex::new();
            index_queued_sources(&mut index, pfs);
            index.get(&ip).and_then(|entries| {
                assert_eq!(entries.len(), 1, "listed once");
                upload_server::path_b_files(entries, user).first().copied()
            })
        };
        assert_eq!(matched(&pfs), None, "never queued");
        pfs.set_on_queue(ip, 4662, Some(3), None);
        assert_eq!(matched(&pfs), Some(file));
        pfs.claim_for_inject(ip, 4662);
        assert_eq!(matched(&pfs), Some(file), "handed over");
        pfs.set_connecting(ip, 4662, None);
        assert_eq!(matched(&pfs), Some(file), "being dialled");
        pfs.set_failed_with_penalty(ip, 4662, 1, None);
        assert_eq!(matched(&pfs), None);
    }

    /// Each download is looked up once a sweep, when its own clock says so and
    /// it has use for more sources.
    #[test]
    fn only_downloads_due_an_ember_lookup_get_one() {
        let t0 = Instant::now();
        let of = |id: &str, byte: u8| (id.to_string(), hex::encode([byte; 16]));
        let asked = HashMap::from([("asked".to_string(), (t0, 1))]);
        let candidates = || {
            [
                of("new", 1),
                of("asked", 2),
                of("new", 1),
                ("bad".to_string(), "not a hash".to_string()),
                of("full", 9),
            ]
            .into_iter()
        };
        let due = |after| {
            let due = ember_lookups_due(candidates(), &asked, |hash| hash[0] != 9, t0 + Duration::from_secs(after));
            due.into_iter().map(|(id, _)| id).collect::<Vec<_>>()
        };
        assert_eq!(due(20), ["new"]);
        assert_eq!(due(30), ["new", "asked"]);
    }

    /// However long the list, those asked about least and longest ago go first.
    #[test]
    fn ember_lookups_take_turns() {
        let t0 = Instant::now();
        let of = |id: &str| (id.to_string(), hex::encode([1u8; 16]));
        let asked = HashMap::from([
            ("often".to_string(), (t0, 3)),
            ("late".to_string(), (t0 + Duration::from_secs(10), 1)),
            ("early".to_string(), (t0, 1)),
        ]);
        let candidates = ["often", "late", "early", "new"].map(of).into_iter();
        let due = ember_lookups_due(candidates, &asked, |_| true, t0 + Duration::from_secs(4 * 3600));
        assert_eq!(due.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), ["new", "early", "late", "often"]);
    }

    #[test]
    fn a_tick_a_few_milliseconds_early_still_counts_as_due() {
        let t0 = Instant::now();
        let five = Duration::from_secs(5);
        // The next 5 s tick, landing slightly early.
        assert!(tick_due(t0, t0 + Duration::from_millis(4_990), five));
        assert!(tick_due(t0, t0 + five, five));
        // A stamp taken mid-period is not let through a whole tick early.
        assert!(!tick_due(t0, t0 + Duration::from_secs(3), five));
        assert!(tick_due(t0, t0, Duration::ZERO), "no interval is always due");
    }
}
