//! The Ember refresh tick: prunes stale peers and Noise keys every tick, and
//! when the advertised Ember payload is dirty rebuilds the exchange payload
//! (AICH roots, relay attestation, known peers).

use super::*;

#[allow(clippy::too_many_arguments)]
pub(in crate::network) async fn on_ember_refresh_tick(
    state: &mut NetworkState,
    local_index: &Arc<RwLock<LocalIndex>>,
    settings: &AppSettings,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    known_files: &KnownFileList,
    shared_ember_payload: &ember::SharedEmberPayload,
    ember_payload_generation: &ember::EmberPayloadGeneration,
    ed25519_pubkey: [u8; 32],
    ed25519_secret_key: [u8; 32],
) {
    // Ahead of the dirty check: these caches age on the clock, and a node that
    // only seeds or only searches never dirties the payload.
    prune_ember_peer_caches(state, transfer_manager, local_index);
    if !state.ember_payload_dirty {
        return;
    }
    // Also look up AICH roots from local shared file index
    {
        let index = local_index.read().await;
        let mgr = transfer_manager.read().await;
        for transfer in mgr.active.values().chain(mgr.queue.iter()) {
            if let Ok(ed2k_bytes) = hex::decode(&transfer.file_hash) {
                if ed2k_bytes.len() == 16 {
                    let mut fh = [0u8; 16];
                    fh.copy_from_slice(&ed2k_bytes);
                    if !state.aich_root_map.contains_key(&fh)
                        && state.aich_root_map.len() < MAX_AICH_ROOT_MAP_SOFT_CAP
                    {
                        if let Some(fi) = index.get_by_hash(&transfer.file_hash) {
                            if !fi.aich_hash.is_empty() {
                                if let Ok(ab) = hex::decode(&fi.aich_hash) {
                                    if ab.len() == 20 {
                                        let mut ah = [0u8; 20];
                                        ah.copy_from_slice(&ab);
                                        state.aich_root_map.insert(fh, ah);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let local_relay_attestation = sign_local_relay_attestation(
        state,
        settings,
        &ed25519_secret_key,
        ed25519_pubkey,
    );

    let entries = {
        let restricted = {
            let idx = local_index.read().await;
            collect_friends_only_hashes(&idx, known_files)
        };
        let mgr = transfer_manager.read().await;
        let sm = source_manager.read().await;
        let mut file_entries = Vec::new();

        // Finished downloads have left both lists, and their sources with them.
        for transfer in mgr.active.values().chain(mgr.queue.iter()) {
            if transfer.direction != TransferDirection::Download
                || matches!(transfer.status, TransferStatus::Completed | TransferStatus::Failed)
                || !transfer_may_advertise_partial(known_files, &restricted, transfer)
            {
                continue;
            }
            let Some(file_hash) = parse_ed2k_hash16(&transfer.file_hash) else {
                continue;
            };
            let sources = state.per_file_sources.get(&transfer.id).map_or_else(Vec::new, |pfs| {
                pfs.sources_to_share()
                    .into_iter()
                    .filter(|s| {
                        // After a restart only the registry still knows that
                        // another user told us of a source.
                        let untried_word = matches!(
                            s.state,
                            ed2k::sources::DownloadSourceState::New
                                | ed2k::sources::DownloadSourceState::Connecting
                                | ed2k::sources::DownloadSourceState::TooManyConns
                        ) && sm.get_source_origin(&file_hash, s.ip, s.tcp_port)
                            == Some(crate::types::SourceOrigin::Exchange);
                        !untried_word && !sm.is_session_only_port(&file_hash, s.ip, s.tcp_port)
                    })
                    .take(ember::MAX_EPX_SOURCES_PER_FILE)
                    .map(|s| {
                        let crypt = sm.get_connect_options(&file_hash, s.ip, s.tcp_port);
                        let flags = if crypt.is_some_and(|co| co & 0x07 != 0) {
                            ember::SOURCE_FLAG_OBFUSCATION
                        } else {
                            0
                        };
                        ember::EmberSource { ip: s.ip, tcp_port: s.tcp_port, udp_port: s.udp_port, flags }
                    })
                    .collect()
            });
            file_entries.push(ember::EmberFileEntry {
                file_hash,
                file_size: transfer.total_size,
                aich_root: state.aich_root_map.get(&file_hash).copied(),
                sources,
            });
        }

        file_entries
    };

    // Build peer discovery list from previously-discovered peers
    // (we don't have IP:port for session keys — they're ember
    // hashes — so the EPX peer section is sourced entirely from
    // the timestamped `known_ember_peers` map). Prefer most
    // recently-seen peers so the wire payload reflects current
    // mesh activity rather than whatever the HashMap iteration
    // order happens to surface.
    let ember_peers: Vec<ember::EmberPeer> = {
        let mut candidates: Vec<((Ipv4Addr, u16), std::time::Instant)> = state
            .known_ember_peers
            .iter()
            .filter(|((ip, _), _)| !state.ip_filter.is_blocked_readonly(*ip))
            .map(|((ip, port), ts)| ((*ip, *port), *ts))
            .collect();
        candidates.sort_by_key(|c| std::cmp::Reverse(c.1));
        candidates
            .into_iter()
            .take(ember::MAX_EPX_PEERS)
            .map(|((ip, port), _)| ember::EmberPeer { ip, tcp_port: port })
            .collect()
    };

    let relay_attestations = local_relay_attestation
        .as_ref()
        .map(|a| vec![a.clone()])
        .unwrap_or_default();
    if let Some(attestation) = local_relay_attestation.as_ref() {
        let hash = ember::relay_attestation_hash(attestation);
        state
            .relay_manager
            .lock()
            .await
            .set_current_attestation_hash(hash, attestation.expires_at_unix);
    }

    *shared_ember_payload.write().await =
        Arc::new(ember::exchange::EmberShare::new(entries, ember_peers, relay_attestations));
    ember_payload_generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    state.ember_payload_dirty = false;
}

fn prune_ember_peer_caches(
    state: &mut NetworkState,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    local_index: &Arc<RwLock<LocalIndex>>,
) {
    // Drop entries older than `KNOWN_EMBER_PEER_TTL` so we never
    // advertise a peer we haven't heard from in a day. Cheap O(N)
    // sweep — N is hard-capped at MAX_KNOWN_EMBER_PEERS = 500. The
    // sibling Noise-key cache uses the same TTL so prune it on the
    // same cadence.
    let pruned_before = state.known_ember_peers.len();
    prune_stale_ember_peers(&mut state.known_ember_peers);
    prune_stale_ember_noise_keys(&mut state.ember_noise_keys);
    prune_stale_ember_peers(&mut state.ember_keyless_peers);
    state.ember_observed_votes.expire();
    // Keep a session contact while it is still talking to us, not
    // merely while one of the two sibling caches remembers it.
    // Those are refreshed by `note_connected_ember_peer` on an eD2K
    // introduction, so keyed on them a session that stays up longer
    // than the TTL without reconnecting would lose its pin — and
    // `ember_session_introduced` then refuses to re-learn it from
    // the signed frames the peer is still sending, which silently
    // drops the LAN publisher this pin exists to reach.
    // `sender_contact` stamps `last_seen` on every signed frame, so
    // an active peer renews its own entry.
    let session_contact_cutoff = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        .saturating_sub(KNOWN_EMBER_PEER_TTL.as_secs())
        as i64;
    state
        .ember_session_dht_contacts
        .retain(|(ip, port), contact| {
            contact.last_seen > session_contact_cutoff
                || state.ember_keyless_peers.contains_key(&(*ip, *port))
                || state.known_ember_peers.has_host(*ip)
        });
    // The bridge's "already attempted" set has no TTL of its own;
    // bound it to the two caches it mirrors. Once a peer ages out
    // of both (and is later re-learned) we want to be able to
    // bridge-ping it again, and this also stops the set growing
    // without limit over a long session. Both caches must be
    // consulted — retaining against the Noise keys alone would
    // evict every Noise_XX peer immediately and re-ping it on the
    // very next tick.
    state.ember_kad_bridge_attempted.retain(|key, _| {
        state.ember_noise_keys.contains_key(key)
            || state.ember_keyless_peers.contains_key(key)
    });
    prune_ember_content_hashes(state, transfer_manager, local_index);
    let pruned_after = state.known_ember_peers.len();
    if pruned_after != pruned_before {
        state.stats.ember_peers = pruned_after as u32;
        // The advertised peer list is built from this map.
        state.ember_payload_dirty = true;
        tracing::debug!(
            "Pruned {} stale Ember peer(s) (now {})",
            pruned_before - pruned_after,
            pruned_after
        );
    }
}
