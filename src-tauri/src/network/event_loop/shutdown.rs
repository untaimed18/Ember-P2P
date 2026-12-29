//! The shutdown sequence once the event loop has ended: finishing transfer
//! verifications, stopping downloads, and saving every piece of persistent
//! state within the shutdown deadline.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(in crate::network) async fn save_on_shutdown(
    udp_socket: &Arc<UdpSocket>,
    state: &mut NetworkState,
    local_index: &Arc<RwLock<LocalIndex>>,
    settings: &AppSettings,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    credit_manager: &Arc<RwLock<CreditManager>>,
    stats_manager: &mut StatsManager,
    known_files: &mut KnownFileList,
    ember_hash: [u8; 16],
    ed25519_secret_key: [u8; 32],
    aich_set_rx: &mut mpsc::Receiver<ed2k::aich::AICHRecoveryHashSet>,
    cache_write_handle: &mut Option<tokio::task::JoinHandle<()>>,
    credit_flush_handle: &mut Option<tokio::task::JoinHandle<()>>,
    credit_save_ownership: &Arc<tokio::sync::Mutex<()>>,
    known2_save_in_flight: &mut bool,
    known_met_save_in_flight: bool,
    known_met_save_result_rx: &mut mpsc::UnboundedReceiver<KnownMetSaveResult>,
    periodic_save_result_rx: &mut mpsc::UnboundedReceiver<PeriodicSaveResult>,
    reputation_save_in_flight: &mut bool,
    shutdown_deadline: tokio::time::Instant,
    stats_save_in_flight: &mut bool,
    upnp_enabled: bool,
    upnp_mappings: &mut upnp::UpnpMappings,
    upnp_maintain_handle: &mut Option<tokio::task::JoinHandle<()>>,
    upnp_maintain_result_rx: &mut mpsc::UnboundedReceiver<UpnpMaintainResult>,
    xfer_finish_rx: &mut mpsc::UnboundedReceiver<XferFinishResult>,
    upload_queue: &ed2k::upload::UploadQueueRef,
) {
    // Tell our rooms we are closing, while the sessions that carry it are up:
    // first of all, since the drain below may take seconds. A second at most,
    // whatever the number of rooms, and kept from the saves in every way it
    // could fail: this also runs after a panic in the loop, over a state that
    // panic may have left half done.
    let sign_off_deadline =
        shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(1));
    let sign_off = std::panic::AssertUnwindSafe(sign_off_channels(udp_socket, state, db, settings));
    match tokio::time::timeout_at(sign_off_deadline, sign_off.catch_unwind()).await {
        Ok(Ok(())) => {}
        Ok(Err(panic)) => error!("Signing off from rooms panicked: {}", describe_panic(&*panic)),
        Err(_) => debug!("Ran out of time signing off from rooms"),
    }

    // Apply any transfer verification the blocking pool is still working on,
    // before anything below tears down the paths its completion frame needs.
    // `finish_xfer_recv` renames the file into place on that pool, so the
    // download itself survives a quit either way — what is lost by exiting
    // early is the `XFER_DONE` frame, and the sender has no other way to learn
    // the transfer succeeded: it answers block requests and then waits, so its
    // own stall timer reports a file we actually received as failed.
    //
    // Runs before the QUIC endpoint closes because `send_xfer_frame` falls
    // back to the relay for a peer we have no direct path to. Bounded, and
    // deliberately tighter than the save phases below: this is a courtesy to
    // the sender, and a 100 MB hash on a spinning disk is not worth delaying
    // the writes that protect our own state.
    let xfer_drain_deadline =
        shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(3));
    while state.xfer_finish_in_flight > 0 {
        match tokio::time::timeout_at(xfer_drain_deadline, xfer_finish_rx.recv()).await {
            Ok(Some(finished)) => {
                apply_xfer_finish(udp_socket, state, db, app_handle, credit_manager, finished).await;
            }
            // Only `state` holds a sender, so this cannot happen while the
            // loop owns it — treat it as "nothing more is coming" regardless.
            Ok(None) => break,
            Err(_) => {
                warn!(
                    "{} Ember transfer verification(s) still hashing 3s into shutdown; \
                     the file is already saved but the sender will time it out",
                    state.xfer_finish_in_flight
                );
                break;
            }
        }
    }

    // Abort pending server connection if any
    if let Some(handle) = state.pending_server_connect.take() {
        handle.abort();
    }
    if let Some(handle) = state.pending_outgoing_buddy.take() {
        handle.abort();
    }

    // Close the QUIC endpoint so `run_quic_accept_loop` sees `accept() == None`
    // and exits, instead of lingering as a detached task (and refusing inbound
    // relay handshakes) until the process dies. This also tears down in-flight
    // relay connections gracefully.
    if let Some(endpoint) = state
        .connection_broker
        .as_ref()
        .and_then(|broker| broker.quic_endpoint())
    {
        endpoint.close(0u32.into(), b"shutting down");
        // Briefly, so peers get the CONNECTION_CLOSE instead of waiting out
        // an idle timeout. This does not release the socket: the driver lives
        // until every `Endpoint` handle is dropped.
        let _ = tokio::time::timeout_at(
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(1)),
            endpoint.wait_idle(),
        )
        .await;
    }

    if let Some(handle) = cache_write_handle.take() {
        match tokio::time::timeout_at(
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(2)),
            handle,
        )
        .await
        {
            Ok(Ok(())) => debug!("Cache refresh task finished before shutdown"),
            Ok(Err(_)) => debug!("Cache refresh task cancelled during shutdown"),
            Err(_) => warn!("Cache refresh task did not finish before shutdown"),
        }
    }

    {
        let mgr = transfer_manager.read().await;
        for tid in state.download_handles.keys() {
            if let Some(control) = mgr.get_control(tid) {
                control.cancel();
            }
        }
    }
    tokio::time::sleep_until(shutdown_phase_deadline(
        shutdown_deadline,
        std::time::Duration::from_millis(300),
    ))
    .await;

    // Cancel and await all active download tasks. Abort every task first, then
    // await them *concurrently* under one global deadline. Awaiting each task's
    // 5s timeout sequentially made total shutdown time scale with the number of
    // active downloads, which could overrun the bounded window the UI thread
    // waits on (SHUTDOWN_WAIT in lib.rs) and let the process exit mid-save.
    let download_handles: Vec<_> = state.download_handles.drain().collect();
    for (_, handle) in &download_handles {
        handle.abort();
    }
    if !download_handles.is_empty() {
        let await_all = futures::future::join_all(download_handles.into_iter().map(
            |(tid, handle)| async move {
                match handle.await {
                    Ok(()) => debug!("Download task {tid} shut down cleanly"),
                    Err(_) => debug!("Download task {tid} cancelled/aborted"),
                }
            },
        ));
        if tokio::time::timeout_at(
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5)),
            await_all,
        )
        .await
        .is_err()
        {
            warn!("Some download tasks did not finish within the shutdown abort window");
        }
    }

    // Persist .part.met for any downloads that were in progress when aborted.
    //
    // Snapshot the registry's Arc handles, then release the registry lock
    // BEFORE awaiting each tracker's read lock. The previous non-blocking
    // `try_read()` silently skipped (and lost the resume metadata for) any
    // tracker whose worker hadn't fully released its write lock yet — the
    // download tasks are aborted just above, but an abort that landed mid
    // write-guard could still be releasing it. A short bounded `read().await`
    // waits for that hand-off instead of dropping the save, while the timeout
    // still guarantees shutdown can't hang on a genuinely stuck tracker.
    let trackers: Vec<_> = state
        .tracker_registry
        .lock()
        .iter()
        .map(|(tid, t)| (tid.clone(), t.clone()))
        .collect();
    if !trackers.is_empty() {
        let count = trackers.len();
        // Save every .part.met *concurrently* under one global deadline. Done
        // sequentially, each tracker's internal 2s+5s timeouts summed across
        // many active downloads could exceed the UI's shutdown wait and cut a
        // save off mid-write, losing resume metadata. `save_part_tracker_snapshot`
        // is self-bounded; the outer timeout is a backstop against a stall.
        let saves =
            futures::future::join_all(trackers.into_iter().map(|(tid, tracker)| async move {
                save_part_tracker_snapshot(tracker, &tid, "shutdown").await;
            }));
        if tokio::time::timeout_at(
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(8)),
            saves,
        )
        .await
        .is_err()
        {
            warn!("Timed out saving some .part.met file(s) within the shutdown window");
        }
        info!("Saved {count} download tracker(s) on shutdown");
    }
    state.active_source_senders.clear();
    // Lockstep — every download is dead at shutdown, both sender
    // maps must be cleared together (see field doc).
    state.active_established_senders.clear();
    state.active_source_overflow.clear();
    state.held_sources.clear();
    state.active_kad_search_state.clear();

    // Save all state on shutdown
    info!("Shutting down network");
    // Final Path B tally so even a short test run (under the 60 s periodic
    // cadence) always captures the queued-source-model counters.
    if let Some((in_use, max, acquires, contended)) = ed2k::multi_source::global_conn_stats() {
        let (detaches, diversions, rotations) = ed2k::multi_source::pathb_event_counts();
        info!(
            "Path B final stats: dl-conns {in_use}/{max} in use at shutdown, {acquires} acquires \
             ({contended} contended), {detaches} detaches, {diversions} push-grant diversions, \
             {rotations} slow-source rotations",
        );
    }
    // The upload waiting queue, so the peers queued here keep their place
    // across a restart (`ed2k::upload_queue_store`). Taken now, while the
    // sessions that hold rows are still up, and written after the saves that
    // matter more. Bounded like every phase here: the listener may still hold
    // the lock, and a queue that cannot be saved in time costs the waiters
    // their place, not the user their data.
    let queue_lock_deadline =
        shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(2));
    let live_entries = match tokio::time::timeout_at(queue_lock_deadline, upload_queue.lock()).await {
        Ok(queue) => Some(queue.clone()),
        Err(_) => {
            warn!("The upload queue stayed locked into shutdown; saving only waiters still held from the last session");
            None
        }
    };
    // Last session's waiters, if this one ended before they could rejoin.
    let queue_entries = match (live_entries, state.restored_upload_queue.take()) {
        (Some(mut live), Some(pending)) => {
            ed2k::upload_queue_store::fold_for_save(&mut live, pending);
            live
        }
        (Some(live), None) => live,
        (None, Some(pending)) => pending.into_entries(),
        (None, None) => Vec::new(),
    };

    let contacts = state.routing_table.export_bootstrap_contacts(200);
    let nodes_path = state.data_dir.join("nodes.dat");
    let nodes_phase_deadline =
        shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5));
    match tokio::time::timeout_at(
        nodes_phase_deadline,
        state.nodes_save_lock.clone().lock_owned(),
    )
    .await
    {
        Ok(ownership) => {
            let writer = tokio::task::spawn_blocking(move || {
                let _ownership = ownership;
                bootstrap::save_nodes_dat(&nodes_path, &contacts)
            });
            // Its own budget once the lock is held: waiting out a slow
            // periodic writer must not leave the final write a fraction of one.
            let write_deadline =
                shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5));
            match tokio::time::timeout_at(write_deadline, writer).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(e))) => error!("Failed to save nodes.dat: {e}"),
                Ok(Err(e)) => error!("nodes.dat shutdown writer failed: {e}"),
                Err(_) => warn!(
                    "Stopped waiting for the nodes.dat shutdown writer at its phase deadline; \
                     the save may not complete"
                ),
            }
        }
        Err(_) => {
            warn!("Final nodes.dat save skipped: serialized periodic writer still owns the file")
        }
    }

    // Persist the remembered peer set (slice 7) so the next session can rejoin
    // the DHT immediately.
    //
    // The only place an address is ever forgotten, and only ever for want of
    // room. A session long enough to have pinged the peers it offered the table
    // sinks each silent one in the ranking; the trim then keeps the best
    // `EMBER_PERSIST_MAX_CONTACTS` of them, proven addresses ahead of gossip. A peer that is merely offline
    // tonight is still here tomorrow — which matters most on a small overlay,
    // where the addresses of a handful of peers who happen to be asleep are the
    // only way back in. Charging misses per save instead would turn a session
    // into five minutes and put the old ratchet back.
    let live = ember_persistable_contacts(state);
    state.ember_bootstrap_cache.observe(live.iter());
    let now_secs = chrono::Utc::now().timestamp();
    let sunk = state.ember_bootstrap_cache.charge_silent_session(now_secs);
    let local_id = state.ember_dht.local_id();
    let dropped = state
        .ember_bootstrap_cache
        .trim_to(&local_id, EMBER_PERSIST_MAX_CONTACTS);
    let ember_contacts = state
        .ember_bootstrap_cache
        .snapshot(&local_id, EMBER_PERSIST_MAX_CONTACTS);
    info!(
        "Ember bootstrap cache: remembering {} peer(s) ({sunk} silent this session, \
         {dropped} dropped for room)",
        ember_contacts.len(),
    );
    if !ember_contacts.is_empty() {
        let ember_nodes_path = state.data_dir.join("nodes_ember.dat");
        // Wait out a periodic save that is still in flight, bounded by the shared
        // shutdown budget, and skip the write if it will not let go — exactly as
        // the nodes.dat path above does. Writing anyway would race that task on
        // the same file: whichever rename landed last would win, so the older
        // periodic snapshot could bury this newer one.
        //
        // The write itself goes to the blocking pool under a deadline of its
        // own: `save_nodes` fsyncs the file and its directory, and inline on
        // the runtime nothing would bound that stall.
        let phase_deadline =
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(2));
        match tokio::time::timeout_at(
            phase_deadline,
            state.ember_nodes_save_lock.clone().lock_owned(),
        )
        .await
        {
            Ok(ownership) => {
                let nodes_file_state = state.ember_nodes_file;
                let writer = tokio::task::spawn_blocking(move || {
                    let _ownership = ownership;
                    ember::dht::bootstrap::save_nodes(
                        &ember_nodes_path,
                        &ember_contacts,
                        nodes_file_state,
                    )
                });
                // Its own budget once the lock is held, as for nodes.dat: this
                // is the only save that records which peers went silent, and
                // waiting out a periodic writer must not leave it a sliver.
                let write_deadline =
                    shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(2));
                match tokio::time::timeout_at(write_deadline, writer).await {
                    Ok(Ok(Ok(()))) => {}
                    Ok(Ok(Err(e))) => error!("Failed to save nodes_ember.dat on shutdown: {e}"),
                    Ok(Err(e)) => error!("nodes_ember.dat shutdown writer failed: {e}"),
                    Err(_) => warn!(
                        "Stopped waiting for the nodes_ember.dat shutdown writer at its phase \
                         deadline; the save may not complete"
                    ),
                }
            }
            Err(_) => {
                warn!(
                    "Skipping the nodes_ember.dat shutdown save: a periodic save still holds the \
                     lock, and its snapshot is the one on disk"
                );
            }
        }
    }

    if state.ember_verified_highwater_dirty
        || state.ember_verified_highwater.alltime > 0
        || state.ember_verified_highwater.daily > 0
    {
        // Behind a maintenance-tick write still in flight, so this newer
        // snapshot is the one that lands; off the runtime and bounded, like
        // the saves around it.
        let phase_deadline =
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(2));
        match tokio::time::timeout_at(
            phase_deadline,
            state.ember_highwater_save_lock.clone().lock_owned(),
        )
        .await
        {
            Ok(ownership) => {
                let path = ember_highwater_path(&state.data_dir);
                let hw = state.ember_verified_highwater.clone();
                let writer = tokio::task::spawn_blocking(move || {
                    let _ownership = ownership;
                    save_ember_verified_highwater(&path, &hw);
                });
                if tokio::time::timeout_at(phase_deadline, writer).await.is_err() {
                    warn!(
                        "Stopped waiting for the Ember high-water shutdown writer at its phase \
                         deadline; the save may not complete"
                    );
                }
            }
            Err(_) => warn!(
                "Skipping the Ember high-water shutdown save: a periodic save still holds the lock"
            ),
        }
    }
    if state.ember_source_address_dirty {
        let phase_deadline =
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(2));
        match tokio::time::timeout_at(
            phase_deadline,
            state.ember_source_address_save_lock.clone().lock_owned(),
        )
        .await
        {
            Ok(ownership) => {
                let path = ember_source_address_path(&state.data_dir);
                let address = state.ember_source_address;
                let writer = tokio::task::spawn_blocking(move || {
                    let _ownership = ownership;
                    save_ember_source_address(&path, &address);
                });
                if tokio::time::timeout_at(phase_deadline, writer).await.is_err() {
                    warn!(
                        "Stopped waiting for the Ember source-address shutdown writer at its \
                         phase deadline; the save may not complete"
                    );
                }
            }
            Err(_) => warn!(
                "Skipping the Ember source-address shutdown save: a periodic save still holds \
                 the lock"
            ),
        }
    }

    // Drain any in-flight periodic statistics save before the final write.
    // The 60s timer spawns a detached `spawn_blocking` with an older snapshot
    // of `save_pairs()`. Landing after the final save cannot roll
    // totals back — `save_statistics` keeps the larger of the stored and
    // written value of every cumulative counter — so a writer that outlives
    // this join is no reason to skip the final save.
    if *stats_save_in_flight {
        let deadline =
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5));
        while *stats_save_in_flight {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                warn!(
                    "Periodic statistics save still in flight 5s into shutdown; \
                     proceeding with the final save anyway"
                );
                break;
            }
            match tokio::time::timeout(remaining, periodic_save_result_rx.recv()).await {
                Ok(Some(result)) => match result.job {
                    PeriodicSaveJob::Stats => {
                        *stats_save_in_flight = false;
                        if let Err(e) = result.result {
                            error!("Periodic statistics save (drained at shutdown) failed: {e}");
                        }
                    }
                    // Sibling periodic jobs may finish while we wait for Stats;
                    // update their flags too so the authoritative shutdown
                    // writers below know those stale snapshots are joined.
                    other => {
                        match other {
                            PeriodicSaveJob::Reputation => *reputation_save_in_flight = false,
                            // Known2 belongs here too: consuming its completion
                            // while leaving the flag set left the join below
                            // waiting on a message already taken, which burns its
                            // wait and can push the later sources.met/server.met
                            // saves past the global deadline.
                            PeriodicSaveJob::Known2 => *known2_save_in_flight = false,
                            PeriodicSaveJob::Nodes => {}
                            PeriodicSaveJob::Stats => unreachable!(),
                        }
                        if let Err(e) = result.result {
                            let name = match other {
                                PeriodicSaveJob::Reputation => "reputation.json",
                                PeriodicSaveJob::Known2 => "known2_64.met",
                                PeriodicSaveJob::Nodes => "nodes.dat",
                                PeriodicSaveJob::Stats => unreachable!(),
                            };
                            error!("Periodic {name} save (drained at shutdown) failed: {e}");
                        }
                    }
                },
                Ok(None) => break,
                Err(_) => {
                    warn!(
                        "Periodic statistics save still in flight 5s into shutdown; \
                         proceeding with the final save anyway"
                    );
                    break;
                }
            }
        }
    }

    // What moved since the last tick, which was up to a couple of seconds of
    // full speed.
    stats_manager.read_counters(&state.bandwidth_limiter);
    let pairs = stats_manager.save_pairs(db);
    if pairs.is_empty() {
        error!("The saved statistics could not be read, so this session's are not added to them");
    }
    let to_save = pairs.len();
    let stats_db = db.clone();
    let writer = tokio::task::spawn_blocking(move || stats_db.save_statistics(&pairs));
    match tokio::time::timeout_at(
        shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5)),
        writer,
    )
    .await
    {
        Ok(Ok(Ok(()))) if to_save == 0 => {}
        Ok(Ok(Ok(()))) => info!("Statistics saved on shutdown"),
        Ok(Ok(Err(e))) => error!("Failed to save statistics on shutdown: {e}"),
        Ok(Err(e)) => error!("Statistics shutdown writer failed: {e}"),
        Err(_) => warn!(
            "Stopped waiting for the statistics shutdown writer at its phase deadline; \
             the save may not complete"
        ),
    }

    // Drain any in-flight periodic known.met background save before doing
    // this shutdown's own authoritative save below. `known_met_save_timer`
    // (every 120s) spawns each save via a detached `tokio::spawn` holding
    // its own up-to-120s-old clone of `known_files` — breaking out of the
    // event loop on `Shutdown` does not wait for it. Left alone, that
    // background task's `atomic_write`/rename can land *after* the
    // checkpoint+save below and silently revert it to the stale snapshot,
    // reintroducing the exact "AICH rehash restarts from scratch" bug this
    // checkpoint exists to fix — intermittently, only when a save happened
    // to be in flight at quit time. Bounded so a genuinely stuck save can't
    // hang shutdown.
    if known_met_save_in_flight {
        match tokio::time::timeout_at(
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5)),
            known_met_save_result_rx.recv(),
        )
        .await
        {
            Ok(Some(result)) => {
                settle_known_met_save(state, known_files, result, shutdown_deadline).await;
            }
            Ok(None) => {}
            Err(_) => {
                warn!(
                    "Periodic known.met save still in flight 5s into shutdown; \
                     proceeding with the final save anyway"
                );
            }
        }
    }

    // Final digest checkpoint before the shutdown save: fold any freshly
    // recomputed AICH roots and Ember BLAKE3 digests from the live index into
    // known.met so a hash pass interrupted by this shutdown (either one-time
    // migration re-hash) resumes next launch instead of restarting. This
    // mirrors the digest arms of the SharedFilesChanged reconcile, minus the
    // publish-set rebuild that's pointless during shutdown, and preserves
    // every other field.
    {
        let idx = local_index.read().await;
        let mut any_updated = false;
        for f in idx.all_files() {
            if f.hash.is_empty() || (f.aich_hash.is_empty() && f.ember_file_hash.is_empty()) {
                continue;
            }
            if let Ok(hb) = hex::decode(&f.hash) {
                if hb.len() == 16 {
                    let mut fh = [0u8; 16];
                    fh.copy_from_slice(&hb);
                    if let Some(record) = known_files.find_by_hash_mut(&fh) {
                        if !f.aich_hash.is_empty() && record.aich_hash != f.aich_hash {
                            record.aich_hash = f.aich_hash.clone();
                            any_updated = true;
                        }
                        if !f.ember_file_hash.is_empty()
                            && record.ember_file_hash != f.ember_file_hash
                        {
                            record.ember_file_hash = f.ember_file_hash.clone();
                            any_updated = true;
                        }
                    }
                }
            }
        }
        if any_updated {
            known_files.mark_dirty();
        }
    }

    let known_path = state.data_dir.join("known.met");
    sync_ember_publish_to_known(
        &state.ember_source_publish_unix,
        &state.ember_keyword_publish_unix,
        known_files,
    );
    let known_met_phase_deadline =
        shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5));
    match tokio::time::timeout_at(
        known_met_phase_deadline,
        state.known_met_save_lock.clone().lock_owned(),
    )
    .await
    {
        Ok(ownership) => {
            // Holding the lock, a save the drain above gave up on has finished.
            if let Ok(result) = known_met_save_result_rx.try_recv() {
                settle_known_met_save(state, known_files, result, shutdown_deadline).await;
            }
            // Commands that arrived too late for a save of their own go with
            // this one.
            let plan = state.catalog_commits.begin_save(known_files);
            let generation = known_files.dirty_generation();
            let mut snapshot = known_files.snapshot();
            let writer = tokio::task::spawn_blocking(move || {
                let _ownership = ownership;
                plan.prepare(&mut snapshot);
                // The commands are saved once known.met is, whatever became of
                // its companion known_paths.dat.
                snapshot.save_reporting(&known_path)
            });
            let write_deadline =
                shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5));
            match tokio::time::timeout_at(write_deadline, writer).await {
                Ok(joined) => {
                    let result = joined
                        .map_err(|e| anyhow::anyhow!("known.met shutdown writer failed: {e}"))
                        .and_then(|result| result);
                    let result = KnownMetSaveResult { generation, result };
                    settle_known_met_save(state, known_files, result, shutdown_deadline).await;
                }
                Err(_) => warn!(
                    "Stopped waiting for the known.met shutdown writer at its phase deadline; \
                     the save may not complete"
                ),
            }
        }
        Err(_) => warn!(
            "Final known.met save skipped: serialized periodic writer still owns the file; refusing a racing overwrite"
        ),
    }
    state.catalog_commits.abandon();
    let early_dir = state.data_dir.clone();
    let early_save =
        tokio::task::spawn_blocking(move || crate::storage::early_uploads::save(&early_dir));
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), early_save).await;
    // Drain remaining AICH sets into the append queue, bounded as the
    // periodic timer bounds it.
    let mut shutdown_dropped = 0usize;
    while let Ok(hs) = aich_set_rx.try_recv() {
        if state.pending_known2_sets.len() >= MAX_AICH_HASH_SETS {
            shutdown_dropped = shutdown_dropped.saturating_add(1);
            continue;
        }
        state.pending_known2_sets.push(hs);
    }
    if shutdown_dropped > 0 {
        warn!(
            "Shutdown drain hit AICH cap {}; dropped {} new set(s)",
            MAX_AICH_HASH_SETS, shutdown_dropped,
        );
    }
    if !state.pending_known2_sets.is_empty() {
        // Wait out a periodic writer still in flight. Every sibling shutdown
        // save drains its in-flight flag or takes its lock; this one did
        // neither, so a 120-second periodic save that happened to be running
        // could rename its older snapshot over the one written here. The
        // writes are atomic, so the file could not be corrupted — but the
        // shutdown snapshot is strictly newer (it drains `aich_set_rx` just
        // above), and losing it discards the AICH recovery sets computed
        // since that save began.
        if *known2_save_in_flight {
            // Charged to the shared shutdown budget like every sibling phase. A
            // bare 5s of wall clock was not deducted from any phase but still
            // advanced the clock, so it could silently consume the headroom the
            // reputation / sources.met / server.met saves below depend on.
            let known2_join_deadline =
                shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5));
            while *known2_save_in_flight && tokio::time::Instant::now() < known2_join_deadline {
                match tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    periodic_save_result_rx.recv(),
                )
                .await
                {
                    Ok(Some(result)) => {
                        // One shared channel carries every periodic save, so clear
                        // whichever flag this result belongs to. Dropping a
                        // sibling's completion left its own join below waiting on a
                        // message already consumed here, burning that phase's slice
                        // of the *shared* shutdown budget and reporting it as a
                        // deadline exhaustion — which can then push the later
                        // sources.met / server.met saves past the global deadline.
                        match result.job {
                            PeriodicSaveJob::Known2 => *known2_save_in_flight = false,
                            PeriodicSaveJob::Reputation => *reputation_save_in_flight = false,
                            PeriodicSaveJob::Nodes | PeriodicSaveJob::Stats => {}
                        }
                        if let Err(error) = result.result {
                            error!("Periodic shutdown writer failed before final save: {error}");
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {}
                }
            }
            if *known2_save_in_flight {
                warn!(
                    "Periodic known2_64.met save still in flight 5s into shutdown; \
                     writing the final snapshot anyway"
                );
            }
        }
        // The periodic append that may just have finished covered a prefix of
        // this queue; appending the whole of it again is harmless, since the
        // store skips masters it already holds.
        let hash_sets = std::mem::take(&mut state.pending_known2_sets);
        if tokio::time::Instant::now() >= shutdown_deadline {
            error!(
                "Shutdown deadline exhausted before known2_64.met save; shutdown result is explicitly truncated"
            );
        } else {
            let writer =
                tokio::task::spawn_blocking(move || ed2k::aich::append_known2_sets(&hash_sets));
            match tokio::time::timeout_at(shutdown_deadline, writer).await {
                Ok(Ok(Ok(added))) => info!(
                    "Appended {added} AICH hash sets to known2_64.met"
                ),
                Ok(Ok(Err(e))) => error!("Failed to save known2_64.met on shutdown: {e}"),
                Ok(Err(e)) => error!("known2_64.met shutdown writer failed: {e}"),
                Err(_) => error!(
                    "Shutdown deadline exhausted joining known2_64.met writer; shutdown result is explicitly truncated"
                ),
            }
        }
    }
    if let Some(mut handle) = credit_flush_handle.take() {
        if tokio::time::timeout_at(
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5)),
            &mut handle,
        )
        .await
        .is_err()
        {
            warn!(
                "Periodic credit flush still running at shutdown; aborting its async owner and retrying the final flush through serialized save ownership"
            );
            handle.abort();
            let _ = handle.await;
        }
    }
    match tokio::time::timeout_at(
        shutdown_phase_deadline(
            shutdown_deadline,
            std::time::Duration::from_secs(8),
        ),
        flush_credit_state(
            credit_manager,
            db,
            &state.data_dir,
            true,
            credit_save_ownership,
        ),
    )
    .await
    {
        Ok(()) => info!("Credit state saved on shutdown"),
        Err(_) => warn!(
            "Final credit flush could not acquire/finish serialized save ownership within shutdown timeout"
        ),
    }

    // Bans and unbans still queued for the database. The process exits soon
    // after this sequence, and the ban writer's thread with it.
    match tokio::time::timeout_at(
        shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5)),
        run_ban_write(|| ()),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => error!("Ban writer failed during shutdown: {e}"),
        Err(_) => warn!(
            "Stopped waiting for queued ban writes at their phase deadline; the latest may not be on disk"
        ),
    }

    // Reputation carries active automatic bans. Join any stale periodic
    // writer before the final authoritative snapshot so it cannot rename an
    // older ban set over the shutdown save.
    if !join_periodic_reputation_writer(
        periodic_save_result_rx,
        reputation_save_in_flight,
        shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5)),
    )
    .await
    {
        warn!(
            "Periodic reputation/ban save still in flight 5s into shutdown; writing the final \
             snapshot now and again once that writer lands"
        );
    }

    let rep_path = state.data_dir.join("reputation.json");
    // Kept while a periodic writer that outlived its join is still running: it
    // renames an older ban set over whatever is on disk when it finishes, so the
    // final snapshot is written again after it, at the end of the sequence.
    let mut reputation_rewrite = None;
    if tokio::time::Instant::now() >= shutdown_deadline {
        error!(
            "Shutdown deadline exhausted before reputation/ban save; shutdown result is explicitly truncated"
        );
    } else if let Some(snapshot) =
        write_reputation_snapshot(state.reputation.clone(), rep_path.clone(), shutdown_deadline)
            .await
    {
        if *reputation_save_in_flight {
            reputation_rewrite = Some(snapshot);
        }
    }

    // Persist the source cache (peer user hashes + crypt options) so the next
    // session can obfuscate connections to the same crypt-required peers
    // immediately, mirroring eMule's persisted source identities.
    if tokio::time::Instant::now() < shutdown_deadline {
        let sources_met = state.data_dir.join("sources.met");
        let source_snapshot = source_manager.read().await.clone();
        let writer =
            tokio::task::spawn_blocking(move || source_snapshot.save_to_disk(&sources_met));
        match tokio::time::timeout_at(shutdown_deadline, writer).await {
            Ok(Ok(Ok(count))) => {
                info!("Saved {count} cached sources (with user hashes) to sources.met")
            }
            Ok(Ok(Err(error))) => error!("Failed to save sources.met on shutdown: {error}"),
            Ok(Err(error)) => error!("sources.met shutdown writer failed: {error}"),
            Err(_) => error!(
                "Shutdown deadline exhausted joining sources.met writer; shutdown result is explicitly truncated"
            ),
        }
    } else {
        error!(
            "Shutdown deadline exhausted before sources.met; shutdown result is explicitly truncated"
        );
    }

    let server_met_path = state.data_dir.join("server.met");
    if tokio::time::Instant::now() < shutdown_deadline {
        match state.server_list.to_server_met_bytes() {
            Ok(bytes) => {
                let generation = state.server_met_save_generation.clone();
                let save_lock = state.server_met_save_lock.clone();
                let gen = generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                let writer = tokio::task::spawn_blocking(move || {
                    let _guard = match save_lock.lock() {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    if generation.load(std::sync::atomic::Ordering::Relaxed) != gen {
                        return Ok(());
                    }
                    ed2k::server_list::ServerList::write_server_met_bytes(&server_met_path, &bytes)
                });
                match tokio::time::timeout_at(shutdown_deadline, writer).await {
                    Ok(Ok(Ok(()))) => info!("server.met writer joined on shutdown"),
                    Ok(Ok(Err(error))) => {
                        error!("Failed to save server.met on shutdown: {error}")
                    }
                    Ok(Err(error)) => error!("server.met shutdown writer failed: {error}"),
                    Err(_) => error!(
                        "Shutdown deadline exhausted while joining server.met writer; shutdown result is explicitly truncated"
                    ),
                }
            }
            Err(error) => error!("Failed to serialize server.met on shutdown: {error}"),
        }
    } else {
        error!(
            "Shutdown deadline exhausted before server.met; shutdown result is explicitly truncated"
        );
    }

    if !queue_entries.is_empty() && tokio::time::Instant::now() >= shutdown_deadline {
        warn!("Shutdown deadline exhausted before the upload queue save");
    } else if !queue_entries.is_empty() {
        let dir = state.data_dir.clone();
        let writer = tokio::task::spawn_blocking(move || {
            ed2k::upload_queue_store::save(&dir, &queue_entries)
        });
        let queue_phase_deadline =
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(2));
        match tokio::time::timeout_at(queue_phase_deadline, writer).await {
            Ok(Ok(Ok(count))) => info!("Saved {count} upload queue waiter(s) on shutdown"),
            Ok(Ok(Err(e))) => error!("Failed to save the upload queue on shutdown: {e}"),
            Ok(Err(e)) => error!("Upload queue shutdown writer failed: {e}"),
            Err(_) => warn!("Upload queue save did not finish within its shutdown phase"),
        }
    }

    // Persist the record store so the next session starts holding what this one
    // held. Shutdown only, deliberately: the store can be several megabytes and
    // writing that every few minutes is the disk hitch the peer-list save was
    // changed to avoid. An abnormal exit falls back to replication refilling the
    // store, which is what happened on every exit before this.
    //
    // Last, and in a phase of its own: it is the one save here that
    // replication can replace, and it used to run first with the whole
    // remaining deadline, so a slow disk spent the time the ban save needed and
    // a restart silently lifted automatic bans.
    let ember_records = state
        .ember_dht
        .persistable_records(EMBER_PERSIST_MAX_RECORDS);
    let store_ember_path = state.data_dir.join("store_ember.dat");
    let ember_store_loaded = state.ember_store_loaded;
    if tokio::time::Instant::now() >= shutdown_deadline {
        error!(
            "Shutdown deadline exhausted before store_ember.dat save; shutdown result is explicitly truncated"
        );
    } else {
        let writer = tokio::task::spawn_blocking(move || {
            ember::dht::bootstrap::save_store(
                &store_ember_path,
                &ember_records,
                ember_store_loaded,
            )
        });
        let store_deadline =
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(3));
        match tokio::time::timeout_at(store_deadline, writer).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => error!("Failed to save store_ember.dat on shutdown: {e}"),
            Ok(Err(e)) => error!("store_ember.dat shutdown writer failed: {e}"),
            Err(_) => error!(
                "store_ember.dat writer still running at the end of its shutdown phase; the next session refills the store by replication"
            ),
        }
    }

    if let Some(snapshot) = reputation_rewrite {
        if join_periodic_reputation_writer(
            periodic_save_result_rx,
            reputation_save_in_flight,
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(2)),
        )
        .await
        {
            write_reputation_snapshot(snapshot, rep_path, shutdown_deadline).await;
        } else {
            error!(
                "Periodic reputation/ban writer never finished during shutdown; its older ban set \
                 may replace the shutdown save"
            );
        }
    }

    // Unregister from the rendezvous server LAST and with a short bound.
    // This is a best-effort courtesy call to a remote host that may be slow
    // or unreachable; running it before the local saves above (with the
    // client's full 10s request timeout) could exhaust the app's ~12s
    // shutdown budget and cut off nodes.dat / known.met / credit / reputation
    // persistence. All local state is already on disk by this point, so a slow
    // unregister can no longer cost us durability. It shares nothing with the
    // router teardown, so the two wait at once.
    let rendezvous_registered = state.rendezvous_registered;
    let unregister = async {
        if !rendezvous_registered {
            return;
        }
        match tokio::time::timeout_at(
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(3)),
            rendezvous::unregister(&settings.rendezvous_url, &ember_hash, &ed25519_secret_key),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => debug!("Failed to unregister from rendezvous server: {e}"),
            Err(_) => debug!("Rendezvous unregister timed out on shutdown; skipping"),
        }
    };
    let upnp_teardown = async {
        if !upnp_enabled {
            return;
        }
        // A setup or maintenance pass works on a copy of the mappings, and
        // what it maps is only ours to remove once its result is adopted. Let
        // a pass in flight finish, briefly, rather than quit beside a forward
        // it is still adding.
        if let Some(mut handle) = upnp_maintain_handle.take() {
            let wait = shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5));
            if tokio::time::timeout_at(wait, &mut handle).await.is_err() {
                handle.abort();
            }
        }
        let mut superseded = Vec::new();
        while let Ok(result) = upnp_maintain_result_rx.try_recv() {
            if result.revision == upnp_mappings.revision() {
                upnp_mappings.adopt(result.mappings);
            } else {
                superseded.push(result.mappings);
            }
        }
        // Best-effort removal; don't let an unresponsive gateway stall app
        // shutdown on TCP connect timeouts. Timed leases expire on their own
        // within the hour, and permanent-lease mappings (the error-725
        // fallback) are reclaimed by the next session's conflict handling.
        let _ = tokio::time::timeout_at(
            shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(5)),
            async {
                upnp_mappings.teardown().await;
                for mut mappings in superseded {
                    mappings.teardown().await;
                }
            },
        )
        .await;
    };
    tokio::join!(unregister, upnp_teardown);
}

/// [`finish_known_met_save`], bounded: undoing the share intents of a failed
/// save writes to the disk that just failed. Out of time, the commands are
/// settled without the share intent, so that the final save carries no lift
/// its caller is told has failed. The intents may then still say shared or
/// public, but the next launch takes the restriction from known.met.
async fn settle_known_met_save(
    state: &mut NetworkState,
    known_files: &mut KnownFileList,
    result: KnownMetSaveResult,
    shutdown_deadline: tokio::time::Instant,
) {
    let deadline = shutdown_phase_deadline(shutdown_deadline, std::time::Duration::from_secs(2));
    let landed = result.result.as_ref().ok().copied();
    let settle = finish_known_met_save(&mut state.catalog_commits, known_files, result);
    if tokio::time::timeout_at(deadline, settle).await.is_ok() {
        return;
    }
    warn!("Stopped waiting for the share intent while settling a known.met save");
    match landed {
        Some(written) => {
            state.catalog_commits.settle_saved(known_files, written, &HashSet::new());
        }
        None => state
            .catalog_commits
            .fail_in_flight(known_files, "Ember closed before the change was saved"),
    }
}

/// Wait until the periodic reputation writer has reported, or `deadline`.
/// Returns whether it is no longer in flight.
async fn join_periodic_reputation_writer(
    periodic_save_result_rx: &mut mpsc::UnboundedReceiver<PeriodicSaveResult>,
    reputation_save_in_flight: &mut bool,
    deadline: tokio::time::Instant,
) -> bool {
    while *reputation_save_in_flight {
        match tokio::time::timeout_at(deadline, periodic_save_result_rx.recv()).await {
            Ok(Some(result)) => {
                match result.job {
                    PeriodicSaveJob::Reputation => *reputation_save_in_flight = false,
                    PeriodicSaveJob::Known2 | PeriodicSaveJob::Nodes | PeriodicSaveJob::Stats => {}
                }
                if let Err(error) = result.result {
                    error!("Periodic shutdown writer failed before final save: {error}");
                }
            }
            // Only the loop's own periodic tasks hold senders; with all of them
            // gone nothing is left to land.
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
    true
}

/// Write the reputation/ban snapshot off the runtime, bounded by `deadline`.
/// Hands the snapshot back when the writer finished in time.
async fn write_reputation_snapshot(
    snapshot: ember::reputation::ReputationManager,
    path: std::path::PathBuf,
    deadline: tokio::time::Instant,
) -> Option<ember::reputation::ReputationManager> {
    let tracked = snapshot.tracked_count();
    let writer = tokio::task::spawn_blocking(move || {
        let result = snapshot.save(&path);
        (snapshot, result)
    });
    match tokio::time::timeout_at(deadline, writer).await {
        Ok(Ok((snapshot, Ok(())))) => {
            info!("Reputation data saved on shutdown ({tracked} peers tracked)");
            Some(snapshot)
        }
        Ok(Ok((snapshot, Err(error)))) => {
            error!("Failed to save reputation.json on shutdown: {error}");
            Some(snapshot)
        }
        Ok(Err(error)) => {
            error!("Reputation shutdown writer failed: {error}");
            None
        }
        Err(_) => {
            error!(
                "Shutdown deadline exhausted joining reputation/ban writer; shutdown result is explicitly truncated"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn periodic_result(job: PeriodicSaveJob) -> PeriodicSaveResult {
        PeriodicSaveResult { job, result: Ok(()) }
    }

    #[tokio::test]
    async fn reputation_join_skips_sibling_results_until_its_own_lands() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        tx.send(periodic_result(PeriodicSaveJob::Stats)).unwrap();
        tx.send(periodic_result(PeriodicSaveJob::Reputation)).unwrap();
        let mut in_flight = true;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);

        assert!(join_periodic_reputation_writer(&mut rx, &mut in_flight, deadline).await);
        assert!(!in_flight);
    }

    #[tokio::test]
    async fn reputation_join_reports_a_writer_still_running_at_the_deadline() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        tx.send(periodic_result(PeriodicSaveJob::Nodes)).unwrap();
        let mut in_flight = true;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(50);

        assert!(!join_periodic_reputation_writer(&mut rx, &mut in_flight, deadline).await);
        assert!(in_flight);
        drop(tx);
    }

    #[tokio::test]
    async fn reputation_rewrite_replaces_an_older_snapshot_written_after_the_final_save() {
        let dir = std::env::temp_dir().join(format!(
            "ember-shutdown-reputation-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("reputation.json");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);

        let older = ember::reputation::ReputationManager::new();
        let mut newer = older.clone();
        newer.record_event(&[9u8; 16], ember::reputation::ReputationEvent::ProtocolViolation);

        let snapshot = write_reputation_snapshot(newer, path.clone(), deadline)
            .await
            .expect("final save finishes");
        older.save(&path).unwrap();
        write_reputation_snapshot(snapshot, path.clone(), deadline)
            .await
            .expect("rewrite finishes");

        let on_disk = ember::reputation::ReputationManager::load_checked(&path).unwrap();
        assert_eq!(on_disk.tracked_count(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
