//! Applying network settings at runtime, disabling Ember, and the
//! anti-leech pattern list.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;
use crate::commands::errors::{coded, coded_ctx};

pub(super) fn antileech_file_path(state: &NetworkState) -> std::path::PathBuf {
    state
        .data_dir
        .join(crate::security::antileech::DEFAULT_FILE_NAME)
}

pub(super) fn antileech_snapshot(state: &NetworkState) -> crate::types::AntiLeechSnapshot {
    let f = state.antileech.read();
    crate::types::AntiLeechSnapshot {
        enabled: f.enabled(),
        patterns: f.patterns().to_vec(),
        file_path: antileech_file_path(state).to_string_lossy().to_string(),
        pattern_count: f.pattern_count() as u32,
    }
}

fn antileech_not_saved(e: std::io::Error) -> String {
    coded_ctx("security_antileech_save_failed", "Failed to save the anti-leech patterns", e)
}

pub(super) fn antileech_set_patterns(
    state: &NetworkState,
    patterns: Vec<String>,
) -> Result<crate::types::AntiLeechReplaceResult, String> {
    let explicitly_empty = patterns.iter().all(|pattern| {
        let pattern = pattern.trim();
        pattern.is_empty() || pattern.starts_with('#')
    });
    // What the user chose, not whether the list being replaced could run.
    let requested = state.antileech.read().requested();
    let (replacement, errors) =
        crate::security::antileech::AntiLeechFilter::from_patterns(patterns, requested);
    if !explicitly_empty && replacement.pattern_count() == 0 {
        return Err(coded(
            "security_antileech_all_invalid",
            "Every anti-leech pattern was invalid; the current filter was preserved",
        ));
    }
    replacement
        .save_to_file(&antileech_file_path(state))
        .map_err(antileech_not_saved)?;
    *state.antileech.write() = replacement;
    Ok(crate::types::AntiLeechReplaceResult {
        snapshot: antileech_snapshot(state),
        compile_errors: errors
            .into_iter()
            .map(|(p, e)| (p, e.to_string()))
            .collect(),
    })
}

pub(super) fn antileech_set_enabled(state: &NetworkState, enabled: bool) -> Result<(), String> {
    let mut f = state.antileech.write();
    f.set_enabled(enabled)
}

pub(super) fn antileech_reset_defaults(
    state: &NetworkState,
) -> Result<crate::types::AntiLeechSnapshot, String> {
    let requested = state.antileech.read().requested();
    let defaults = crate::security::antileech::AntiLeechFilter::with_defaults(requested);
    // Saved first: in force but not saved, they would be gone at the next start.
    defaults
        .save_to_file(&antileech_file_path(state))
        .map_err(antileech_not_saved)?;
    *state.antileech.write() = defaults;
    Ok(antileech_snapshot(state))
}

pub(super) fn apply_network_settings(
    state: &mut NetworkState,
    settings: &mut AppSettings,
    mut new_settings: AppSettings,
    _app_handle: &crate::host::AppHandle,
) -> bool {
    let stun_was_enabled = state.stun_keepalive_enabled;
    state.stun_keepalive_enabled = new_settings.stun_keepalive_enabled;
    if !new_settings.stun_keepalive_enabled {
        reset_stun_keepalive_session(state);
    } else if !stun_was_enabled {
        // User turned STUN back on: clear auto-suspend so it can try again.
        // Do not clear on unrelated settings saves while already enabled.
        reset_stun_keepalive_session(state);
    }
    state.xfer_offer_policy = crate::types::channel_file_offers_in_force(&new_settings.channel_file_offers);
    super::room_dm::set_dm_policy(
        crate::types::room_dm_policy_in_force(&new_settings.room_dm_policy),
        new_settings.ignored_members.as_deref(),
    );
    super::room_dm::set_collects_room_mail(new_settings.chat_mailbox_enabled);
    state.obfuscation_enabled = new_settings.obfuscation_enabled;
    state.obfuscation_enabled_shared.store(
        new_settings.obfuscation_enabled,
        std::sync::atomic::Ordering::Relaxed,
    );
    *state.download_folders.write() = new_settings.download_folders();
    crate::sharing::feed_downloads::set_roots(&new_settings.download_roots());
    crate::sharing::room_library::set_download_roots(&new_settings.download_roots());
    crate::storage::category_folders::set_folders(&new_settings.download_category_folders);
    crate::sharing::name_tag::set_tag_completed_downloads(new_settings.tag_completed_downloads);
    state.filter_incoming_shared.store(
        new_settings.filter_incoming_connections,
        std::sync::atomic::Ordering::Relaxed,
    );
    state.share_browsing_shared.store(
        new_settings.allow_shared_files_browse,
        std::sync::atomic::Ordering::Relaxed,
    );
    // Same value, second consumer: the Hello builder has no settings handle,
    // and until it was told, bit 2 of CT_EMULE_MISCOPTIONS1 was hardcoded to
    // "no view shared files" — so enabling the setting never reached the wire
    // and eMule peers never offered "View Files", let alone asked.
    ed2k::messages::set_share_browsing_allowed(new_settings.allow_shared_files_browse);
    state.uss_enabled_flag.store(
        new_settings.uss_enabled,
        std::sync::atomic::Ordering::Relaxed,
    );
    state.upload_max_slots.store(
        new_settings.max_concurrent_uploads as usize,
        std::sync::atomic::Ordering::Relaxed,
    );
    ed2k::multi_source::set_new_connections_per_five(
        new_settings.max_connections_per_five_secs as usize,
    );
    ed2k::multi_source::set_global_conn_limit(new_settings.max_connections as usize);
    ed2k::web_sources::set_enabled(new_settings.web_sources_enabled);
    crate::sharing::manager::set_global_preview_priority(new_settings.preview_priority_all);
    state.max_sources_per_file = ed2k::sources::max_sources_per_file(new_settings.max_sources_per_file);
    for pfs in state.per_file_sources.values_mut() {
        pfs.set_max_sources(state.max_sources_per_file);
    }
    if !new_settings.uss_enabled {
        if let Some((addr, _)) = state.uss_host.take() {
            state.uss_prev_host = Some(addr);
        }
        state.pending_uss_pings.clear();
        state.uss_missed_pongs = 0;
    }
    let mut needs_ipfilter_load = false;
    if state.ip_filter.is_enabled() != new_settings.ip_filter_enabled {
        state.ip_filter.set_enabled(new_settings.ip_filter_enabled);
        let mut load_ready = true;
        if new_settings.ip_filter_enabled && !state.ip_filter.has_loaded_ranges() {
            let default_path = state.data_dir.join("ipfilter.dat");
            if !ipfilter_dat_is_absent(&default_path) {
                // Realistic lists take 150ms–2s; parse on the blocking pool.
                needs_ipfilter_load = true;
                load_ready = false;
            }
        }
        // Clear fail-closed only after a successful load or intentional empty/absent.
        if new_settings.ip_filter_enabled && load_ready {
            state.ip_filter.mark_ranges_ready();
        }
        state
            .ip_filter
            .update_shared_snapshot(&state.shared_ip_filter);
        if new_settings.ip_filter_enabled {
            state.routing_table.evict_filtered_contacts();
        }
    }
    if state.ip_filter.blocks_private() != new_settings.block_private_ips {
        state
            .ip_filter
            .set_block_private(new_settings.block_private_ips);
        state
            .ip_filter
            .update_shared_snapshot(&state.shared_ip_filter);
        // Keep KAD contact admission in sync with the live setting and
        // drop any contacts that the newly-enabled private block rejects.
        state
            .routing_table
            .set_block_private_ips(new_settings.block_private_ips);
        // Ember shares the private-IP preference (though not the range
        // filter): both stacks dial peers from the same socket, so a contact
        // the user has blocked must be refused by whichever table would
        // otherwise hand it to us.
        purge_ember_ip_blocked_peers(state);
        state
            .ember_dht
            .set_block_private_ips(new_settings.block_private_ips);
    }
    // Overlay is always on; ignore any payload that tries to disable it.
    new_settings.ember_native_enabled = true;
    info!(
        "Network settings updated: obfuscation={}, uss={}, nickname={}, max_uploads={}, ip_filter={}, block_private={}, ember_native={}",
        new_settings.obfuscation_enabled,
        new_settings.uss_enabled,
        new_settings.nickname,
        new_settings.max_concurrent_uploads,
        new_settings.ip_filter_enabled,
        new_settings.block_private_ips,
        new_settings.ember_native_enabled,
    );
    *settings = new_settings;
    needs_ipfilter_load
}

/// Applies an `UpdateSettings` command to the loop-owned `settings` and to
/// everything that caches a setting. The command drain and the `cmd_rx` arm
/// both route it here, since `handle_command` cannot reach `settings`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_settings_update(
    udp_socket: &Arc<UdpSocket>,
    state: &mut NetworkState,
    settings: &mut AppSettings,
    new_settings: AppSettings,
    db: &Arc<Database>,
    identity: &Arc<crate::storage::identity::NodeIdentity>,
    app_handle: &crate::host::AppHandle,
    shared_nickname: &Arc<tokio::sync::RwLock<String>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    shared_server_addr: &Arc<RwLock<Option<SocketAddr>>>,
) {
    let old_channel_username = settings.channel_username.clone();
    let old_channel_language = settings.channel_languages();
    let old_nickname = settings.nickname.clone();
    let old_shown_status = effective_friend_status(state, settings);
    let old_friend_status = settings.friend_status;
    let old_auto_away_minutes = settings.auto_away_minutes;
    let session_friends: Vec<[u8; 16]> = state.ember_sessions.read().await.keys().copied().collect();
    let collected_before: Vec<bool> = session_friends
        .iter()
        .map(|friend| collects_chat_mail_from(settings, friend))
        .collect();
    let chat_was_off: Vec<[u8; 16]> =
        session_friends.iter().copied().filter(|friend| !settings.chat_allowed_with(friend)).collect();
    let old_chat_choices = (settings.friend_chat_disabled, settings.friend_overrides.clone());
    if apply_network_settings(state, settings, new_settings, app_handle) {
        load_ipfilter_on_enable(state).await;
    }
    // Friends online now hear the change at once, rather than leaving us mail
    // we no longer collect until their next session.
    for (friend, before) in session_friends.into_iter().zip(collected_before) {
        if collects_chat_mail_from(settings, &friend) != before {
            on_friend_session_for_mailbox(state, settings, friend).await;
        }
    }
    // What was queued while chat was off goes now, not with the next message or
    // session: over the session, or to the mailbox of those who are away.
    for friend in chat_was_off.into_iter().filter(|friend| settings.chat_allowed_with(friend)) {
        schedule_chat_flush(state, friend, std::time::Duration::ZERO);
        flush_chat_signals(db, &state.ember_sessions, &identity.ed25519_secret_key, friend).await;
        chat_attach::send_queued(state, db, app_handle, settings, friend).await;
    }
    if (settings.friend_chat_disabled, &settings.friend_overrides) != (old_chat_choices.0, &old_chat_choices.1) {
        start_chat_mailbox_round(
            state,
            db,
            app_handle,
            settings,
            identity.ed25519_secret_key,
            identity.ed25519_public_key,
            true,
        );
    }
    publish_presence_under_new_username(
        udp_socket,
        state,
        db,
        app_handle,
        settings,
        identity,
        &old_channel_username,
        old_channel_language,
    )
    .await;
    state
        .relay_manager
        .lock()
        .await
        .set_policy(settings.relay_for_peers, settings.max_relay_sessions);
    if !settings.relay_for_peers {
        // That forgot what we had offered. Turned on again, friends have to be
        // offered anew, or they would go on presenting what we now refuse.
        state.friend_relay_offer_sent.clear();
    }
    {
        // The eD2K transfer tasks' copy, so the eMule-facing form.
        let mut nick = shared_nickname.write().await;
        *nick = settings.ed2k_nickname();
    }
    if settings.nickname != old_nickname {
        announce_nickname_to_friends(state, &settings.nickname).await;
    }
    // Read idle time afresh first: choosing Online is itself input, and the
    // last reading may still say Away, which would go out ahead of Online.
    if settings.friend_status != old_friend_status
        || settings.auto_away_minutes != old_auto_away_minutes
    {
        refresh_idle_away(state, settings, app_handle);
    }
    if effective_friend_status(state, settings) != old_shown_status {
        announce_friend_status(state, settings, &identity.ed25519_secret_key).await;
    }
    source_manager
        .write()
        .await
        .set_max_per_file(settings.max_sources_per_file);
    apply_server_ip_filter(state, shared_server_addr, app_handle, settings.filter_servers_by_ip).await;
}

/// Tell every friend connected now what we are called, so their card changes
/// without waiting for the next session. The friend request is the frame a
/// session already opens with to say this, and each side reads it at any
/// point in a session; a friend's own label for us is theirs to keep.
fn nickname_frame(nickname: &str) -> Vec<u8> {
    let mut frame = Vec::with_capacity(6 + nickname.len());
    frame.push(OP_EMULEPROT);
    frame.extend_from_slice(&((1 + nickname.len()) as u32).to_le_bytes());
    frame.push(ed2k::messages::OP_EMBER_FRIEND_REQ);
    frame.extend_from_slice(nickname.as_bytes());
    frame
}

/// Tell one friend whose session our dial just opened what we are called now.
///
/// A dial copies the nickname as it starts, and with its lookup and NAT
/// fallback can take a minute or more to connect; a rename meanwhile reached
/// every session but this one, which was not up yet, so the friend request it
/// opened with carried the old name. Sent again here, the friend's side takes
/// an unchanged name as no change.
pub(in crate::network) async fn announce_nickname_to_friend(
    state: &NetworkState,
    friend: &[u8; 16],
    nickname: &str,
) {
    if nickname.is_empty() {
        return;
    }
    if let Some(session) = state.ember_sessions.read().await.get(friend) {
        let _ = session.tx.try_send(nickname_frame(nickname));
    }
}

async fn announce_nickname_to_friends(state: &NetworkState, nickname: &str) {
    let frame = nickname_frame(nickname);
    let sessions = state.ember_sessions.read().await;
    let mut told = 0usize;
    for session in sessions.values().filter(|h| h.is_fresh()) {
        if session.tx.try_send(frame.clone()).is_ok() {
            told += 1;
        }
    }
    if told > 0 {
        info!("Told {told} connected friend(s) our new nickname");
    }
}
