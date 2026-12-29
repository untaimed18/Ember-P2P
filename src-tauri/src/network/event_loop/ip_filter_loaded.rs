//! Putting an IP filter list in force once it has been read and parsed off
//! the event loop.

use super::*;

/// What the blocking pool hands back through the one arm the loop has left
/// for it.
pub(in crate::network) enum DiskResult {
    KnownMetSaved(KnownMetSaveResult),
    IpFilterLoaded(IpFilterLoaded),
}

/// The next of either kind. Cancel-safe, as both receives are.
pub(in crate::network) async fn next_disk_result(
    known_met_saved: &mut mpsc::UnboundedReceiver<KnownMetSaveResult>,
    ip_filter_loaded: &mut mpsc::UnboundedReceiver<IpFilterLoaded>,
) -> DiskResult {
    tokio::select! {
        Some(result) = known_met_saved.recv() => DiskResult::KnownMetSaved(result),
        Some(loaded) = ip_filter_loaded.recv() => DiskResult::IpFilterLoaded(loaded),
        // The loop holds a sender of each, so this is not reached.
        else => std::future::pending().await,
    }
}

/// Swap in the list a load brought, or keep the one in force if it failed,
/// then start the next load waiting. Whoever asked for this one is answered
/// after the swap.
pub(in crate::network) async fn on_ip_filter_loaded(
    loaded: IpFilterLoaded,
    state: &mut NetworkState,
    settings: &AppSettings,
    app_handle: &crate::host::AppHandle,
    shared_server_addr: &Arc<RwLock<Option<SocketAddr>>>,
) {
    let Some(request) = state.ip_filter_loads.finish_running() else {
        return;
    };
    if loaded.outcome.is_ok() {
        state.ip_filter_loads.installed_failed_at = None;
    } else if request.kind == LoadKind::Installed {
        state.ip_filter_loads.installed_failed_at = Some(std::time::Instant::now());
    }
    let (result, mut replayed) = match loaded.outcome {
        Ok(fresh) => {
            // The hits the new list takes over, up to now.
            state.ip_filter.collect_shared_hits(&state.shared_ip_filter);
            let (old, replayed) =
                state
                    .ip_filter_loads
                    .install(&mut state.ip_filter, fresh, &request.kind);
            // Half a million descriptions take a while to free.
            tokio::task::spawn_blocking(move || drop(old));
            info!("IP filter list in force: {} ranges", state.ip_filter.range_count());
            (Ok(()), Some(replayed))
        }
        Err(error) => {
            warn!("IP filter not loaded: {error}");
            // An import that failed says nothing about the installed list,
            // which an enabled filter that has read none is still blocking
            // everyone for want of.
            if request.kind != LoadKind::Installed {
                load_ipfilter_on_enable(state).await;
            }
            if state.ip_filter.has_loaded_ranges() && !state.ip_filter_loads.is_busy() {
                for edit in state.ip_filter_loads.keep_what_was_under() {
                    record_range_edit(&state.data_dir, edit);
                }
            }
            (Err(error), None)
        }
    };
    // Removals wait for a list to look in, or until none is coming.
    if replayed.is_none()
        && state.ip_filter_loads.awaits_remove()
        && (state.ip_filter.has_loaded_ranges() || !state.ip_filter_loads.is_busy())
    {
        replayed = Some(state.ip_filter_loads.replay(&mut state.ip_filter));
    }
    let mut answers = Vec::new();
    if let Some(replayed) = replayed {
        for edit in replayed.record {
            record_range_edit(&state.data_dir, edit);
        }
        answers = replayed.answers;
        state
            .ip_filter
            .update_shared_snapshot(&state.shared_ip_filter);
        state.routing_table.evict_filtered_contacts();
        apply_server_ip_filter(
            state,
            shared_server_addr,
            app_handle,
            settings.filter_servers_by_ip,
        )
        .await;
    }
    // Edits made meanwhile were not saved, not to land the old list over the
    // new one.
    if let Some(generation) = state.ip_filter_loads.save_due(result.is_ok(), loaded.generation) {
        let path = state.data_dir.join("ipfilter.dat");
        spawn_save_ipfilter_dat_if_current(&state.ip_filter, path, generation);
    }
    start_next_ipfilter_load(state);
    // For a page that is showing the list, however long this took.
    let _ = app_handle.emit("ipfilter-loaded", serde_json::json!({ "ok": result.is_ok() }));
    request.answer(result);
    for (tx, removed) in answers {
        let _ = tx.send(removed);
    }
}
