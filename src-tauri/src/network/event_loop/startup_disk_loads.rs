//! Applying the disk loads deferred out of startup once they finish: the IP
//! filter, known.met, and the AICH hash sets and root map, merged with anything
//! the session changed while they were loading.

use super::*;

/// Tell the user the file catalog could not be read this session.
///
/// Until it is, Ember publishes nothing to KAD, eD2K servers or the Ember DHT
/// and uploads only to friends, so that a friends-only file cannot be offered
/// as public. That held every session until the file was repaired by hand,
/// with a log line as the only sign. Latched for the frontend to take, and the
/// event delayed like the config and database notices.
fn notify_catalog_unreadable(app_handle: &crate::host::AppHandle) {
    crate::commands::settings::raise_known_met_notice(false);
    let app_handle = app_handle.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let _ = app_handle.emit("known-met-unreadable", ());
    });
}

/// The catalog being tried again after the load at startup failed, where the
/// startup scan could read it: its rows carry every restriction, so only the
/// network's own copy is missing. Set at most once a launch.
static LATE_CATALOG: std::sync::Mutex<Option<tokio::task::JoinHandle<Option<KnownFileList>>>> =
    std::sync::Mutex::new(None);

/// How often, and how many times, it is tried before the user is told.
const LATE_CATALOG_EVERY: std::time::Duration = std::time::Duration::from_secs(5);
const LATE_CATALOG_TRIES: u32 = 12;

/// Read the catalog once whatever holds it lets go. `None` when it still did
/// not after `tries`, or the trouble is not one that passes.
async fn load_catalog_late(
    known_path: std::path::PathBuf,
    every: std::time::Duration,
    tries: u32,
) -> Option<KnownFileList> {
    for _ in 0..tries {
        tokio::time::sleep(every).await;
        let known_path = known_path.clone();
        match tokio::task::spawn_blocking(move || KnownFileList::load_checked(&known_path)).await {
            Ok(Ok(known)) => return known.was_read_in_full().then_some(known),
            Ok(Err(e)) if e.is::<crate::storage::known_files::CatalogUnreadable>() => {
                debug!("Still no catalog: {e}");
            }
            _ => return None,
        }
    }
    None
}

/// Take in a catalog read only after `why`, and offer what waited for it.
#[allow(clippy::too_many_arguments)]
async fn adopt_late_catalog(
    state: &mut NetworkState,
    local_index: &Arc<RwLock<LocalIndex>>,
    app_handle: &crate::host::AppHandle,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    known_files: &mut KnownFileList,
    shared_friends_only_hashes: &upload_server::SharedFriendsOnlyHashes,
    loaded: KnownFileList,
    why: &str,
) {
    known_files.absorb_missing_from(loaded);
    if !known_files.is_authoritative() {
        notify_catalog_unreadable(app_handle);
    }
    sync_shared_friends_only_hashes(shared_friends_only_hashes, known_files);
    upload_server::publish_known_records(&state.known_records_shared, known_files);
    or_index_friends_only_from_known(local_index, known_files).await;
    let shared_n = publish_kad_completes_from_index(state, local_index, known_files).await;
    let partial_n =
        publish_kad_partials_from_transfers(state, transfer_manager, local_index, known_files).await;
    if shared_n + partial_n as usize > 0 {
        state.first_publish_done = true;
    }
    state.request_offer_files = true;
    hydrate_ember_publish_schedule(
        known_files,
        state.ember_source_address.since,
        &mut state.ember_source_publish_at,
        &mut state.ember_source_publish_unix,
        &mut state.ember_keyword_publish_at,
        &mut state.ember_keyword_publish_unix,
        &mut state.ember_published_sources,
    );
    info!(
        "Recovered known.met after {why}: {shared_n} public shares + {partial_n} partial \
         downloads registered"
    );
}

/// If this session lost the catalog (damaged and set aside, or gone after it
/// had been seen), sharing now fails closed: nothing is offered unless the
/// user shared it themselves, which otherwise looked like a Library emptied
/// for no reason. Asked after the delay: the share-intent store that decides
/// it is initialized in the background and may not have yet.
fn notify_catalog_reset_if_lost(app_handle: &crate::host::AppHandle) {
    let app_handle = app_handle.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        if crate::storage::share_intent::fail_closed_this_session() {
            crate::commands::settings::raise_known_met_notice(true);
            let _ = app_handle.emit("known-met-unreadable", ());
        }
    });
}

/// Whether the startup load leaves the filter fit to let anyone through. With
/// the filter off at startup it read no file, so its own readiness says
/// nothing, and the live filter's stands: turned on since, that is closed
/// until the installed list has been read. Ask before switching `loaded` on.
fn deferred_filter_ready(loaded: &IpFilter, live: &IpFilter) -> bool {
    if loaded.is_enabled() {
        loaded.ranges_ready()
    } else {
        live.ranges_ready()
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::network) async fn apply_deferred_disk_loads(
    state: &mut NetworkState,
    local_index: &Arc<RwLock<LocalIndex>>,
    settings: &AppSettings,
    app_handle: &crate::host::AppHandle,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    known_files: &mut KnownFileList,
    shared_friends_only_hashes: &upload_server::SharedFriendsOnlyHashes,
    shared_server_addr: &Arc<RwLock<Option<SocketAddr>>>,
    deferred_disk_loads: &mut Option<tokio::task::JoinHandle<DeferredDiskLoads>>,
    known_met_ready: &mut bool,
) {
    let late = {
        let mut slot = LATE_CATALOG.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.as_ref().is_some_and(|handle| handle.is_finished()) {
            slot.take()
        } else {
            None
        }
    };
    if let Some(handle) = late {
        match handle.await.ok().flatten() {
            Some(loaded) => {
                adopt_late_catalog(
                    state,
                    local_index,
                    app_handle,
                    transfer_manager,
                    known_files,
                    shared_friends_only_hashes,
                    loaded,
                    "another program let go of it",
                )
                .await;
            }
            None => {
                error!("known.met still cannot be read; nothing is shared publicly this session");
                notify_catalog_unreadable(app_handle);
            }
        }
    }
    if let Some(handle) = deferred_disk_loads.as_mut() {
        if handle.is_finished() {
            match deferred_disk_loads.take().unwrap().await {
                Ok(loads) => {
                    // Preserve enable/private flags and any ranges the
                    // user added while the deferred load was in flight.
                    // If ReloadIpFilter (or a manual add that loaded the
                    // file) already replaced the live list, do not write
                    // the stale startup snapshot back over it.
                    //
                    // Nor while such a load is still running: with the filter
                    // off at startup this one read no file, and putting its
                    // empty list in force would open a filter turned on since.
                    if state.ip_filter.has_loaded_ranges() || state.ip_filter_loads.is_busy() {
                        info!(
                            "Deferred IP filter load skipped: live filter already loaded or loading"
                        );
                    } else {
                        let live_enabled = state.ip_filter.is_enabled();
                        let live_block_private = state.ip_filter.blocks_private();
                        let mut loaded = loads.ip_filter;
                        // Capture before set_enabled(true), which clears ranges_ready.
                        let deferred_load_ready = deferred_filter_ready(&loaded, &state.ip_filter);
                        loaded.merge_ranges_from(&state.ip_filter);
                        loaded.set_enabled(live_enabled);
                        loaded.set_block_private(live_block_private);
                        if live_enabled {
                            if deferred_load_ready {
                                loaded.mark_ranges_ready();
                            } else {
                                warn!(
                                    "Deferred IP filter load failed; leaving fail-closed until a successful reload"
                                );
                            }
                        }
                        state.ip_filter = loaded;
                        state
                            .ip_filter
                            .update_shared_snapshot(&state.shared_ip_filter);
                        state.routing_table.evict_filtered_contacts();
                        // As `on_ip_filter_loaded` says of every later load.
                        let _ = app_handle.emit(
                            "ipfilter-loaded",
                            serde_json::json!({ "ok": state.ip_filter.ranges_ready() }),
                        );
                    }
                    known_files.absorb_missing_from(loads.known_files);
                    sync_shared_friends_only_hashes(shared_friends_only_hashes, known_files);
                    upload_server::publish_known_records(&state.known_records_shared, known_files);
                    or_index_friends_only_from_known(local_index, known_files).await;
                    *known_met_ready = true;
                    if known_files.is_authoritative() {
                        notify_catalog_reset_if_lost(app_handle);
                    } else if crate::storage::known_files::unread_at_startup() {
                        // The scan went without it too, which reading it now
                        // would not mend.
                        notify_catalog_unreadable(app_handle);
                    } else {
                        warn!("known.met could not be read for the network; trying again for a minute");
                        let late = tokio::spawn(load_catalog_late(
                            state.data_dir.join("known.met"),
                            LATE_CATALOG_EVERY,
                            LATE_CATALOG_TRIES,
                        ));
                        *LATE_CATALOG.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(late);
                    }
                    // Startup scan often finishes (and no-ops AnnounceFiles)
                    // against the placeholder catalog a few hundred ms
                    // before this absorb. KAD auto-connect is off, so
                    // `first_publish_done` is still false here — gating
                    // the backfill on it left the publish manager empty
                    // for the rest of the session. Always register now;
                    // friends-only hashes stay out inside the helpers.
                    let shared_n = publish_kad_completes_from_index(
                        state,
                        local_index,
                        known_files,
                    )
                    .await;
                    let partial_n = publish_kad_partials_from_transfers(
                        state,
                        transfer_manager,
                        local_index,
                        known_files,
                    )
                    .await;
                    if shared_n + partial_n as usize > 0 {
                        info!(
                            "Backfilled {shared_n} public shares + {partial_n} partial downloads into KAD publish after known.met load"
                        );
                        // The library is registered, so the KAD-connect
                        // promotion does not need to sweep it again — that
                        // second pass re-derives every keyword, and on the
                        // UDP promotion path it runs inside packet
                        // handling. Left false when nothing registered
                        // (index still scanning) so that path retries.
                        state.first_publish_done = true;
                    }
                    state.request_offer_files = true;
                    hydrate_ember_publish_schedule(
                        known_files,
                        state.ember_source_address.since,
                        &mut state.ember_source_publish_at,
                        &mut state.ember_source_publish_unix,
                        &mut state.ember_keyword_publish_at,
                        &mut state.ember_keyword_publish_unix,
                        &mut state.ember_published_sources,
                    );
                    if let Some(store) = loads.known2 {
                        *ed2k::aich::known2_store().write() = Some(store);
                    }
                    for (k, v) in loads.aich_root_map {
                        if state.aich_root_map.len() >= MAX_AICH_ROOT_MAP_SOFT_CAP {
                            break;
                        }
                        state.aich_root_map.entry(k).or_insert(v);
                    }
                    if settings.filter_servers_by_ip {
                        apply_server_ip_filter(
                            state,
                            shared_server_addr,
                            app_handle,
                            true,
                        )
                        .await;
                    }
                }
                Err(e) => {
                    warn!("Deferred disk load task panicked: {e}");
                    *known_met_ready = true;
                    // Absorbing the catalog is the *only* thing that makes
                    // it authoritative, and authoritative is what un-gates
                    // every advertise and serve path: `kad_may_advertise_*`
                    // and `set_friends_only_snapshot_ready`. Leaving it
                    // unset because an unrelated part of that task (the IP
                    // filter, the AICH sets) panicked would silently turn
                    // off KAD and Ember publishing, `OP_OFFERFILES`, and
                    // every upload to a non-friend for the whole session,
                    // with this one log line as the only signal. The
                    // deferred handle is already taken and never retried,
                    // so recover the catalog on its own here.
                    let known_path = state.data_dir.join("known.met");
                    match tokio::task::spawn_blocking(move || {
                        KnownFileList::load_checked(&known_path)
                    })
                    .await
                    {
                        Ok(Ok(loaded)) => {
                            adopt_late_catalog(
                                state,
                                local_index,
                                app_handle,
                                transfer_manager,
                                known_files,
                                shared_friends_only_hashes,
                                loaded,
                                "the deferred load panicked",
                            )
                            .await;
                        }
                        Ok(Err(load_err)) => {
                            error!(
                                "known.met could not be read after the deferred load panicked \
                                 ({load_err}); sharing and publishing stay disabled for this \
                                 session to avoid advertising a friends-only file"
                            );
                            notify_catalog_unreadable(app_handle);
                        }
                        Err(join_err) => {
                            error!(
                                "known.met recovery task panicked as well ({join_err}); \
                                 sharing and publishing stay disabled for this session"
                            );
                            notify_catalog_unreadable(app_handle);
                        }
                    }
                    // A failed deferred read must not turn an enabled
                    // filter into an intentional empty one. Keep the
                    // peer paths fail-closed until a successful reload.
                    if state.ip_filter.is_enabled() {
                        state.ip_filter.mark_ranges_not_ready();
                        state
                            .ip_filter
                            .update_shared_snapshot(&state.shared_ip_filter);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tried again while it is held, and given up on when it stays so.
    #[tokio::test]
    async fn a_catalog_held_at_startup_is_read_once_it_is_let_go() {
        let dir = std::env::temp_dir().join(format!(
            "ember-late-catalog-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        // A folder in its place stands in for a file another program holds.
        let known_path = dir.join("known.met");
        std::fs::create_dir_all(&known_path).unwrap();
        let every = std::time::Duration::from_millis(1);
        assert!(load_catalog_late(known_path.clone(), every, 1).await.is_none());

        let late = tokio::spawn(load_catalog_late(known_path.clone(), every, 60));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        std::fs::remove_dir(&known_path).unwrap();
        assert!(late.await.unwrap().is_some_and(|known| known.was_read_in_full()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_filter_turned_on_during_startup_stays_closed_when_its_list_cannot_be_read() {
        // Off at startup, so the deferred load read nothing.
        let unread = IpFilter::new(false, false);
        assert!(unread.ranges_ready());

        // Turned on since; the load that followed failed.
        let mut live = IpFilter::new(false, false);
        live.set_enabled(true);
        assert!(!deferred_filter_ready(&unread, &live));
        // Turned on with no list installed, which is not a failure.
        live.mark_ranges_ready();
        assert!(deferred_filter_ready(&unread, &live));

        // On at startup, the load answers for itself.
        let mut read = IpFilter::new(true, false);
        assert!(!deferred_filter_ready(&read, &live));
        read.mark_ranges_ready();
        assert!(deferred_filter_ready(&read, &IpFilter::new(true, false)));
    }
}
