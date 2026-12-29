//! The 1 s statistics tick: records transfer rates, keeps the Statistics cache
//! in step, and applies work that finished off the loop (download digests,
//! enforced-ban rebuilds, part hashsets, channel neighbor lookups and relay
//! events).

use super::*;

#[allow(clippy::too_many_arguments)]
pub(in crate::network) async fn on_stats_tick(
    udp_socket: &Arc<UdpSocket>,
    state: &mut NetworkState,
    local_index: &Arc<RwLock<LocalIndex>>,
    settings: &AppSettings,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    stats_manager: &mut StatsManager,
    known_files: &mut KnownFileList,
    shared_banned_ips: &upload_server::SharedBannedIps,
    ember_hash: [u8; 16],
    ed25519_pubkey: [u8; 32],
    ed25519_secret_key: [u8; 32],
    banned_ips_sync_in_flight: &mut bool,
    banned_ips_sync_rx: &mut mpsc::UnboundedReceiver<Option<BannedIpsSyncInputs>>,
    channel_neighbor_lookup_rx: &mut mpsc::UnboundedReceiver<ChannelNeighborLookupResult>,
    channel_neighbor_lookup_tx: &mpsc::UnboundedSender<ChannelNeighborLookupResult>,
    channel_relay_event_rx: &mut mpsc::UnboundedReceiver<ChannelRelayEvent>,
    channel_relay_event_tx: &mpsc::UnboundedSender<ChannelRelayEvent>,
    completed_digest_result_rx: &mut mpsc::UnboundedReceiver<CompletedDigests>,
    part_hashset_result_rx: &mut mpsc::UnboundedReceiver<([u8; 16], Vec<[u8; 16]>)>,
    shared_ip_filter: &kad::ip_filter::SharedIpFilter,
    shared_transfer_stats: &Arc<RwLock<TransferStats>>,
) {
    // Fold in any completed-download AICH roots and BLAKE3 digests
    // finished on the blocking pool since the last tick: the digest so
    // the file can be published to the Ember DHT and verified on later
    // transfers, the root so it is offered as recovery data (and shows
    // as AICH in the Library). Drained here rather than in its own
    // `select!` arm because this loop is already at tokio's 64-branch
    // ceiling.
    while let Ok(CompletedDigests { file_hash, aich, ember }) = completed_digest_result_rx.try_recv() {
        if let Some(digest) = ember {
            // Hashed from the completed bytes on this disk, so it
            // outranks any DHT claim about the same file.
            seed_ember_content_hash(
                &mut state.ember_content_hashes,
                file_hash,
                digest,
                EmberDigestProvenance::Local,
            );
        }
        let ember_hex = ember.map(hex::encode).unwrap_or_default();
        let aich_hex = aich.map(hex::encode).unwrap_or_default();
        if let Some(record) = known_files.find_by_hash_mut(&file_hash) {
            let mut dirty = false;
            if !ember_hex.is_empty() && record.ember_file_hash != ember_hex {
                record.ember_file_hash = ember_hex.clone();
                dirty = true;
            }
            if !aich_hex.is_empty() && record.aich_hash != aich_hex {
                record.aich_hash = aich_hex.clone();
                dirty = true;
            }
            if dirty {
                known_files.mark_dirty();
            }
        }
        let hash_hex = hex::encode(file_hash);
        let changed = {
            let mut index = local_index.write().await;
            index.set_top_up_digests_by_hash(&hash_hex, &ember_hex, &aich_hex)
        };
        if changed {
            debug!("Digests for {hash_hex} computed after completion");
        }
    }
    // Apply any enforced-ban rebuild whose DB reads finished on the
    // blocking pool. A failed read arrives as `None` and keeps the
    // current set (fail-closed) rather than wiping bans.
    while let Ok(inputs) = banned_ips_sync_rx.try_recv() {
        *banned_ips_sync_in_flight = false;
        if let Some((peers, auto_bans)) = inputs {
            let before = state.banned_ips.len();
            apply_enforced_banned_ips(state, shared_banned_ips, peers, auto_bans);
            if state.banned_ips.len() > MAX_BANNED_IPS {
                warn!(
                    "banned_ips still over cap after sync ({} → {}); durable sources exceed MAX_BANNED_IPS",
                    before,
                    state.banned_ips.len()
                );
            }
        }
    }
    // Same deal for ed2k part hashsets recomputed after a
    // completion that arrived without one: the record is written
    // immediately with an empty hashset and patched here, so
    // `known.met` gains the parts needed to serve the file without
    // the completion path having blocked on the read.
    while let Ok((hashset_hash, part_hashes)) = part_hashset_result_rx.try_recv() {
        if let Some(record) = known_files.find_by_hash_mut(&hashset_hash) {
            if record.part_hashes != part_hashes {
                record.part_hashes = part_hashes;
                known_files.mark_dirty();
                debug!(
                    "ed2k hashset for {} computed after completion",
                    hex::encode(hashset_hash)
                );
            }
        }
    }
    while let Ok(lookup) = channel_neighbor_lookup_rx.try_recv() {
        apply_channel_neighbor_lookup(
            udp_socket,
            state,
            lookup,
            settings,
            ember_hash,
            ed25519_pubkey,
            ed25519_secret_key,
            channel_relay_event_tx,
        )
        .await;
    }
    while let Ok(event) = channel_relay_event_rx.try_recv() {
        apply_channel_relay_event(
            udp_socket,
            state,
            db,
            app_handle,
            event,
        )
        .await;
    }
    if settings.ember_native_enabled {
        maybe_dial_channel_neighbors(
            udp_socket,
            state,
            db,
            settings,
            ember_hash,
            ed25519_pubkey,
            ed25519_secret_key,
            channel_neighbor_lookup_tx,
        )
        .await;
        // Driven from the one-second tick rather than the minute
        // one it used to share with DHT maintenance. Its own
        // per-room gates decide when a walk actually happens, and
        // on the slow tick the shorter of those gates could not
        // mean anything: a room we are alone in asks every twenty
        // seconds, which a sixty-second caller rounds up to sixty
        // whatever the constant says.
        maybe_refresh_channel_members(udp_socket, state, db, settings).await;
        // On the same tick and for the same reason: the beat is
        // tens of seconds, which a minute-granularity caller cannot
        // express. Its own per-room gate decides when one is due.
        maybe_beat_channel_presence(udp_socket, state, db, settings).await;
        // Ahead of the emit, so a member heard from during this
        // tick is reported on this tick rather than the next.
        flush_channel_member_touches(state, db);
        emit_channel_presence_deltas(state, app_handle);
        maybe_sync_channel_history(udp_socket, state, db, settings).await;
        channel_gossip::finish_mod_resends(udp_socket, state, db).await;
        drain_channel_origin_retry(udp_socket, state, db).await;
        // After the drain, so a verdict reached on this tick is
        // reported on this tick rather than the next.
        flush_channel_delivery_notes(state, db, app_handle).await;
    }
    stats_manager.session_down_counter.store(bandwidth_limiter.total_downloaded(), std::sync::atomic::Ordering::Relaxed);
    // File data of our own: what was relayed for friends has its own line, and
    // protocol traffic is overhead.
    stats_manager.session_up_counter.store(bandwidth_limiter.uploaded_data(), std::sync::atomic::Ordering::Relaxed);
    stats_manager.stats.session_relayed = bandwidth_limiter.relayed();
    // Fold the lock-free byte counters into their
    // Statistics-page categories. Without this drain, those
    // rows only show traffic recorded directly on the
    // network loop (server UDP, source requests).
    stats_manager.drain_sx_counters();
    stats_manager.record_rate();
    // Keep the Statistics IPC cache in lock-step with the 1s rate
    // tick. This is its only writer: a snapshot written anywhere
    // after an await can land behind a newer one from here and move
    // the rate graph backwards.
    {
        let snap = stats_manager.get_stats();
        *shared_transfer_stats.write().await = snap;
    }
    state.ip_filter.collect_shared_hits(shared_ip_filter);
    for (transfer_id, injected, remaining) in drain_active_source_overflow(state) {
        debug!(
            "Drained {} overflow source(s) for active download {}, {} remaining queued",
            injected,
            transfer_id,
            remaining
        );
    }
    let (health_updates, speed_resets) = {
        let mut mgr = transfer_manager.write().await;
        mgr.refresh_health(chrono::Utc::now().timestamp())
    };
    for update in &health_updates {
        emit_transfer_health(app_handle, update);
    }
    for sr in &speed_resets {
        let _ = app_handle.emit(
            "transfer-speed-decay",
            serde_json::json!({
                "id": sr.id,
                "speed": 0,
            }),
        );
    }
}
