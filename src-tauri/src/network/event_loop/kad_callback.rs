//! Adopting a connection a LowID peer made in answer to our KAD callback
//! request, and running the download over it.

use super::*;
use upload_server::SlotGrant;

/// The download that takes a connection which could be for `first` or, failing
/// that, any of `others`: the first that `can_take` it. It stays with `first`
/// when none can.
///
/// Another file asked for over it takes over our place in the peer's queue. So
/// it goes to no other when the peer was not seen to grant the slot, nor when
/// one of them is being `received` from the peer. Where a grant was not looked
/// for, nor when one is `connected` to it and so may still be in line: a granter
/// dials only where it has no connection left, noticed by us or not.
fn adopting_file(
    first: [u8; 16],
    others: &[[u8; 16]],
    slot_grant: SlotGrant,
    received: impl Fn(&[u8; 16]) -> bool,
    connected: impl Fn(&[u8; 16]) -> bool,
    can_take: impl Fn(&[u8; 16]) -> bool,
) -> [u8; 16] {
    let mut files = std::iter::once(&first).chain(others);
    let served = |file| received(file) || (slot_grant != SlotGrant::Seen && connected(file));
    if others.is_empty() || slot_grant == SlotGrant::NotSeen || files.clone().any(served) {
        return first;
    }
    files.find(|file| can_take(file)).copied().unwrap_or(first)
}

/// Whether the download of `file` could use a connection from this peer now: it
/// runs or may start, is not finishing, and has no connection to the peer yet,
/// next to which this one would be dropped.
fn download_can_take(
    state: &NetworkState,
    mgr: &TransferManager,
    file: &[u8; 16],
    user_hash: Option<[u8; 16]>,
    ip: Ipv4Addr,
) -> bool {
    let hash_hex = hex::encode(file);
    if let Some((tid, pending)) = state.pending_downloads.iter().find(|(_, pd)| pd.file_hash == hash_hex) {
        return !state.waits_for_disk_room.contains(tid) && pending_download_may_run(mgr, pending);
    }
    matching_active_transfer_ids_for_hash(state, mgr, &hash_hex).iter().any(|tid| {
        state.active_established_senders.get(tid).is_some_and(|tx| !tx.is_closed())
            && mgr.get_transfer(tid).is_some_and(|t| {
                !matches!(
                    t.status,
                    TransferStatus::Paused
                        | TransferStatus::Stopped
                        | TransferStatus::Verifying
                        | TransferStatus::Completing
                        | TransferStatus::Completed
                        | TransferStatus::Failed
                        | TransferStatus::Insufficient
                )
            })
            && !ed2k::multi_source::has_live_session(tid, user_hash, ip)
    })
}

#[allow(clippy::too_many_arguments)]
pub(in crate::network) async fn on_kad_callback_conn(
    cb_conn: Option<upload_server::KadCallbackParts>,
    state: &mut NetworkState,
    settings: &AppSettings,
    dl_event_tx: &mpsc::Sender<DownloadEvent>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    app_handle: &crate::host::AppHandle,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    credit_manager: &Arc<RwLock<CreditManager>>,
    stats_manager: &StatsManager,
    shared_banned_ips: &upload_server::SharedBannedIps,
    shared_ember_payload: &ember::SharedEmberPayload,
    ember_payload_generation: &ember::EmberPayloadGeneration,
    geoip: &crate::geoip::GeoIpReader,
    friend_hashes: &crate::app_state::SharedFriendHashes,
    ember_hash: [u8; 16],
    ed25519_pubkey: [u8; 32],
    ed25519_secret_key: [u8; 32],
) {
    let Some(mut parts) = cb_conn else {
        return;
    };
    if !parts.other_files.is_empty() {
        let user_hash = Some(parts.peer_user_hash).filter(|h| *h != [0u8; 16]);
        let ip = parts.peer_ip;
        let mgr = transfer_manager.read().await;
        let taker = adopting_file(
            parts.file_hash,
            &parts.other_files,
            parts.slot_grant,
            |file| {
                state
                    .per_file_sources
                    .values()
                    .any(|pfs| pfs.file_hash == *file && pfs.is_downloading_from(user_hash, ip))
            },
            |file| {
                matching_active_transfer_ids_for_hash(state, &mgr, &hex::encode(file))
                    .iter()
                    .any(|tid| ed2k::multi_source::has_live_session(tid, user_hash, ip))
            },
            |file| download_can_take(state, &mgr, file, user_hash, ip),
        );
        if taker != parts.file_hash {
            debug!(
                "Connection from {ip}:{} goes to {}: the download of {} cannot take it",
                parts.peer_port,
                hex::encode(taker),
                hex::encode(parts.file_hash),
            );
            parts.file_hash = taker;
        }
    }
    let hash_hex = hex::encode(parts.file_hash);

    // Extract Copy / clonable fields up front so we can keep them after the
    // stream itself is moved into the EstablishedSource.
    let cb_peer_ip = parts.peer_ip;
    let cb_peer_port = parts.peer_port;
    let cb_peer_hello_port = parts.peer_hello_port;
    let cb_peer_user_hash = parts.peer_user_hash;
    let cb_file_hash = parts.file_hash;
    let cb_emule_info_done = parts.emule_info_done;
    let cb_peer_caps = parts.peer_caps.clone();
    let cb_friend_ember_hash = parts.friend_ember_hash;

    // Apply the same reputation gate that
    // `inject_source_into_active_transfers` uses for metadata-only injection.
    // Without this, a peer banned by user-hash reputation could bypass the ban
    // via a LowID callback — the metadata path checked, the established-stream
    // fast path didn't. All-zero hash means "unknown identity" and is exempt
    // from reputation checks (treated as "no identity to ban yet"); only
    // verified hashes carry reputation entries. Returning drops
    // `parts.reader` / `parts.writer`, which closes the TCP socket.
    if cb_peer_user_hash != [0u8; 16] && state.reputation.is_banned(&cb_peer_user_hash) {
        debug!(
            "Dropping LowID callback from {cb_peer_ip}:{cb_peer_port} for {hash_hex}: peer is reputation-banned",
        );
        return;
    }

    // The download we asked the callback for has its answer, whatever becomes of
    // the connection in the one it is for.
    if let Some(asked) = parts.called_back_for {
        for pfs in state.per_file_sources.values_mut().filter(|pfs| pfs.file_hash == asked) {
            pfs.note_called_back_for_another(
                cb_peer_user_hash,
                cb_peer_ip,
                cb_peer_port,
                cb_peer_caps.udp_port,
                !cb_peer_caps.is_high_id(),
            );
        }
    }

    // A download with no worker yet gets one the way any other source starts
    // it, so pause, offline and Max concurrent downloads all hold, and the
    // stream is then adopted below like a connect-back into a running worker.
    // A single-source worker of its own would leave every other source of the
    // file out until it ended. When the download may not start, its row stays
    // pending and the connection is closed.
    let pending_tid = state
        .pending_downloads
        .iter()
        .find(|(_, pd)| pd.file_hash == hash_hex)
        .map(|(tid, _)| tid.clone());
    if let Some(tid) = pending_tid {
        let started = start_pending_download_for_callback(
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
            &stats_manager.file_req_counters,
            &stats_manager.epx_counters,
        )
        .await;
        if !started {
            debug!(
                "LowID callback from {cb_peer_ip}:{cb_peer_port} for {tid}: download may not start now; checking browse waiters",
            );
            ed2k::source_browse::serve_callback_for_waiter(
                parts.reader,
                parts.writer,
                std::net::SocketAddr::new(std::net::IpAddr::V4(cb_peer_ip), cb_peer_port),
                cb_peer_user_hash,
                &cb_peer_caps,
            );
            return;
        }
    }

    // The LowID peer connected *back* to us (server-relay or KAD callback).
    // Hand the live, post-handshake stream to the running multi-source worker
    // so it adopts the connection rather than dialing the LowID peer's NAT'd
    // address — which can't accept inbound TCP and would always fail at
    // `stage:hello_wait: forcibly closed`. Falls back to the legacy metadata
    // injection only if the established channel can't accept the stream (no
    // matching active download, channel full, channel closed), mirroring the
    // pre-fix behaviour as a last resort.
    let server_info = state.server_addr.and_then(|sa| {
        if let std::net::IpAddr::V4(v4) = sa.ip() {
            Some((u32::from_le_bytes(v4.octets()), sa.port()))
        } else {
            None
        }
    });
    {
        let mut sm = source_manager.write().await;
        if let (true, Some((srv_ip, srv_port))) = (parts.answers_server_callback, server_info) {
            // Link this callback to the LowID row we already
            // track (matched by the peer's *listening* port
            // from its Hello, not this connection's ephemeral
            // port) so the peer isn't counted twice. It stays
            // a LowID row — reconnects still go via a fresh
            // server callback.
            sm.link_lowid_callback_identity(
                srv_ip,
                srv_port,
                cb_peer_hello_port,
                cb_peer_user_hash,
            );
        }
        // Ephemeral inbound port = live-session only.
        // HighID Path-B also registers the Hello listening
        // port as the reconnectable dial address.
        sm.register_inbound_callback_ports(
            cb_file_hash,
            cb_peer_ip,
            cb_peer_port,
            cb_peer_hello_port,
            cb_peer_user_hash,
            0,
            cb_peer_caps.is_high_id(),
            parts.origin,
        );
    }
    let matching_tids = {
        let mgr = transfer_manager.read().await;
        matching_active_transfer_ids_for_hash(state, &mgr, &hash_hex)
    };
    let uh = if cb_peer_user_hash != [0u8; 16] { Some(cb_peer_user_hash) } else { None };
    // Adopted streams must keep the ephemeral connection
    // port in `DownloadSource` — that is the live TCP
    // remote port the worker keys UI/PFS rows on. Metadata
    // fallback inject (no live stream) exists only for a
    // HighID peer's Hello listening port: a LowID peer's
    // inbound port is ephemeral, and a dialable row for it
    // would only ever fail. It stays known through its
    // callback rows and is reached by the next callback.
    let download_source = DownloadSource {
        peer_ip: cb_peer_ip.to_string(),
        peer_port: cb_peer_port,
        available_parts: Vec::new(),
        peer_user_hash: uh,
        peer_connect_options: None,
    };
    let inject_source = (cb_peer_caps.is_high_id() && cb_peer_hello_port > 0).then(|| {
        DownloadSource {
            peer_ip: cb_peer_ip.to_string(),
            peer_port: cb_peer_hello_port,
            available_parts: Vec::new(),
            peer_user_hash: uh,
            peer_connect_options: None,
        }
    });

    // Try to hand off the live stream to the first
    // matching active download. A single inbound
    // TCP connection can only be adopted by one
    // downloader, so we pick the first matching
    // active transfer; if no established sender
    // takes it, the stream is dropped and we fall
    // back to the legacy metadata path so the
    // peer at least appears as a known source for
    // retry rounds.
    let mut stream_dispatched = false;
    let cb_firewalled = !cb_peer_caps.is_high_id();
    let cb_udp_port = cb_peer_caps.udp_port;
    let mut pending_stream = Some(ed2k::multi_source::EstablishedStream {
        reader: parts.reader,
        writer: parts.writer,
        peer_user_hash: cb_peer_user_hash,
        emule_info_done: cb_emule_info_done,
        peer_caps: cb_peer_caps,
        friend_connect_back: cb_friend_ember_hash,
    });
    let mut closed_senders: Vec<String> = Vec::new();
    // The download that took the stream, however it took it.
    let mut adopted_by: Option<String> = None;
    // Read before the hand-over, after which it could be this very connection.
    let mut cb_session_live = false;
    for tid in &matching_tids {
        let stream = match pending_stream.take() {
            Some(s) => s,
            None => break,
        };
        cb_session_live = ed2k::multi_source::has_live_session(tid, uh, cb_peer_ip);
        let est_source = ed2k::multi_source::EstablishedSource {
            source: download_source.clone(),
            stream,
        };
        match state.active_established_senders.get(tid) {
            Some(tx) => match tx.try_send(est_source) {
                Ok(()) => {
                    info!(
                        "Adopted LowID callback stream from {cb_peer_ip}:{cb_peer_port} into active download {tid} for {hash_hex}",
                    );
                    stream_dispatched = true;
                    adopted_by = Some(tid.clone());
                    break;
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(es)) => {
                    match tokio::time::timeout(
                        std::time::Duration::from_millis(250),
                        tx.reserve(),
                    )
                    .await
                    {
                        Ok(Ok(permit)) => {
                            permit.send(es);
                            info!(
                                "Adopted LowID callback stream from {cb_peer_ip}:{cb_peer_port} into active download {tid} after bounded wait for {hash_hex}",
                            );
                            stream_dispatched = true;
                            adopted_by = Some(tid.clone());
                            break;
                        }
                        Ok(Err(_closed)) => {
                            debug!(
                                "Established-stream channel closed for {tid} while waiting; trying next match",
                            );
                            closed_senders.push(tid.clone());
                            pending_stream = Some(es.stream);
                        }
                        Err(_) => {
                            warn!(
                                "Established-stream channel full for {tid}; preserving callback stream for another match",
                            );
                            pending_stream = Some(es.stream);
                        }
                    }
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(es)) => {
                    debug!(
                        "Established-stream channel closed for {tid}; trying next match",
                    );
                    // Sender is stale; mark for
                    // cleanup and try the next
                    // matching download.
                    closed_senders.push(tid.clone());
                    pending_stream = Some(es.stream);
                }
            },
            None => {
                debug!(
                    "No established-stream channel for {tid}; trying next match",
                );
                pending_stream = Some(est_source.stream);
            }
        }
    }
    // Reap any closed senders we encountered. A
    // `Closed` on the established channel means the
    // multi-source worker is gone, so the paired
    // metadata sender is also dead — keep both maps
    // in lockstep (see field doc on
    // `active_established_senders`).
    for tid in &closed_senders {
        state.active_established_senders.remove(tid);
        state.active_source_senders.remove(tid);
    }
    // If no active download adopted the stream (e.g., paused/completed after
    // hurrying a callback, or channel full/closed), still give a waiting
    // source browse a chance to use the callback connection before dropping.
    if let Some(stream) = pending_stream {
        ed2k::source_browse::serve_callback_for_waiter(
            stream.reader,
            stream.writer,
            std::net::SocketAddr::new(std::net::IpAddr::V4(cb_peer_ip), cb_peer_port),
            stream.peer_user_hash,
            &stream.peer_caps,
        );
    }

    // Clean up the placeholder row for this peer on the transfer that took
    // the stream, however it took it. The placeholder was keyed by the
    // listed listening port while the real stream lands on the peer's
    // ephemeral outgoing port; removing the placeholder keeps a single row
    // per peer in the UI.
    //
    // We emit `transfer-source-detail` with `status=failed` to match the
    // frontend's existing remove-on-terminal-status protocol (see
    // `transfers/+page.svelte`'s `transfer-source-detail` handler — rows
    // with `status='failed'` are filtered out of the expanded list rather
    // than kept as failed entries, so this does NOT inflate the "N failed
    // sources hidden" counter).
    if let Some(tid) = adopted_by {
        // Before the worker's first report on the connection is read.
        if let Some(pfs) = state.per_file_sources.get_mut(&tid) {
            pfs.note_called_back(
                cb_peer_user_hash,
                cb_peer_ip,
                cb_peer_port,
                cb_udp_port,
                cb_firewalled,
                cb_session_live,
            );
        }
        let peer_ip_str = cb_peer_ip.to_string();
        let uh_key = (cb_peer_user_hash != [0u8; 16]).then(|| {
            upload_server::kad_callback_display_key(Ipv4Addr::UNSPECIFIED, Some(cb_peer_user_hash))
        });
        let removed = {
            let mut mgr = transfer_manager.write().await;
            let mut removed = mgr.remove_callback_placeholders_for_ip(&tid, &peer_ip_str);
            if let Some(key) = uh_key {
                removed.extend(mgr.remove_callback_placeholders_for_ip(&tid, &key));
            }
            removed
        };
        for (ip, port) in removed {
            state.callback_row_pending_since.remove(&(tid.clone(), ip.clone(), port));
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
    }

    // Only a stream that came from the friend diversion
    // retires a friend request. A genuine server/KAD LowID
    // callback can be adopted for the very same download
    // while a friend connect-back is still outstanding, and
    // treating that as the friend's answer would release the
    // wait (and the retry budget) early.
    if let (true, Some(friend_eh)) = (stream_dispatched, cb_friend_ember_hash) {
        state.friend_xfer_stats.connected =
            state.friend_xfer_stats.connected.saturating_add(1);
        // The parked row is keyed by the friend's
        // *listening* port while this stream lives on their
        // ephemeral one, so nothing else clears it; left
        // alone it would show as a phantom "waiting" source
        // until the attempt-timeout sweep. Releasing it to
        // `Failed` also restores it as a re-dialable (and
        // re-escalatable) source should this stream die.
        // Kept, as having worked: the next is not asked for at once.
        if let Some(attempt) = state.friend_xfer_attempts.get_mut(&(friend_eh, cb_file_hash)) {
            attempt.ended = Some(crate::network::friend_transfer::FriendXferEnd::Connected);
            attempt.sent_at = std::time::Instant::now();
            attempt.attempts = 0;
        }
        for tid in matching_tids.clone() {
            release_friend_connect_sources(
                state,
                transfer_manager,
                app_handle,
                &tid,
            )
            .await;
        }
        release_sources_waiting_on_friend(state, transfer_manager, app_handle, friend_eh).await;
    }

    if !stream_dispatched {
        // Last-resort: metadata injection at the HighID peer's
        // listening port, so a later round can dial it.
        if let Some(inject_source) = inject_source {
            let stats = inject_source_into_active_transfers(
                state,
                cb_file_hash,
                &matching_tids,
                &inject_source,
                0,
            );
            if stats.injected > 0 {
                info!(
                    "Injected callback peer {}:{} (metadata-only fallback) into {} active download(s) for {}",
                    inject_source.peer_ip, inject_source.peer_port, stats.injected, hash_hex,
                );
            } else {
                debug!("No active download accepts callback peer for {hash_hex}");
            }
        } else {
            debug!(
                "Callback stream from LowID peer {cb_peer_ip}:{cb_peer_port} for {hash_hex} was not adopted; not listing its ephemeral port as a source",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 16] = [1; 16];
    const B: [u8; 16] = [2; 16];
    const C: [u8; 16] = [3; 16];
    fn no(_: &[u8; 16]) -> bool {
        false
    }

    /// Our old connection to an uploader may be gone without our noticing. The
    /// turn it then connects to grant was dropped beside it.
    #[test]
    fn a_granted_turn_is_not_lost_to_a_connection_that_is_gone() {
        for (gone, other) in [(A, B), (B, A)] {
            let choose = |slot_grant| {
                adopting_file(A, &[B], slot_grant, no, |f| *f == gone, |f| *f != gone)
            };
            assert_eq!(choose(SlotGrant::Seen), other);
            assert_eq!(choose(SlotGrant::NotSeen), A);
            assert_eq!(choose(SlotGrant::Unknown), A, "it may be alive, and in line");
        }
    }

    /// A peer that connects for something else, to download from us say, leaves
    /// the download in line there its place, able to run just now or not.
    #[test]
    fn a_place_moves_only_for_a_turn_that_would_be_lost() {
        let choose = |slot_grant, can_take: fn(&[u8; 16]) -> bool| {
            adopting_file(A, &[B, C], slot_grant, no, no, can_take)
        };
        assert_eq!(choose(SlotGrant::NotSeen, |f| *f != A), A);
        for slot_grant in [SlotGrant::Seen, SlotGrant::Unknown] {
            assert_eq!(choose(slot_grant, |_| true), A, "the one chosen, if it can");
            assert_eq!(choose(slot_grant, |f| *f != A), B);
            assert_eq!(choose(slot_grant, |f| *f == C), C);
            assert_eq!(choose(slot_grant, no), A, "none can: as before");
            assert_eq!(adopting_file(A, &[], slot_grant, no, no, |f| *f != A), A, "only this one will do");
            for busy in [A, B, C] {
                let got = adopting_file(A, &[B, C], slot_grant, |f| *f == busy, no, |f| *f != A);
                assert_eq!(got, A, "a transfer under way is not cut into");
            }
        }
        for in_line in [A, B, C] {
            let got = adopting_file(A, &[B, C], SlotGrant::Unknown, no, |f| *f == in_line, |f| *f != A);
            assert_eq!(got, A, "nor is a place in line taken over");
        }
    }
}
