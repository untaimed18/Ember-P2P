use std::io::{Cursor, Read};
use std::net::Ipv4Addr;
use std::path::PathBuf;

use tokio::sync::oneshot;
use tracing::{info, warn};
use zip::ZipArchive;

use crate::app_state::AppState;
use crate::commands::errors::{await_reply, bounded_send, coded, coded_ctx, CMD_REPLY_TIMEOUT};
use crate::commands::ip_filter_list;
use crate::network::kad::ip_filter::{
    count_valid_entries, implausible_list, list_shape, IpFilterStats, MAX_IPFILTER_FILE_BYTES, MAX_STATS_PAGE,
};
use crate::network::NetworkCommand;
#[cfg(feature = "desktop")]
use tauri_plugin_dialog::DialogExt;

const CMD_TIMEOUT: std::time::Duration = CMD_REPLY_TIMEOUT;
pub(super) const DEFAULT_IPFILTER_ARCHIVE_URL: &str = "https://upd.emule-security.org/ipfilter.zip";
pub(super) const MAX_RESPONSE_BYTES: usize = MAX_IPFILTER_FILE_BYTES;

#[ember_macros::command]
pub fn get_security_policy_state(
    state: crate::host::State<'_, AppState>,
) -> Result<crate::security::policy::SecurityPolicyStatus, String> {
    Ok(state.security_policy.status())
}

/// Explicitly acknowledge a recovered/reset security-policy store. The
/// acknowledgement is made durable before the network startup gate opens.
#[ember_macros::command]
pub async fn acknowledge_security_policy_reset(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
) -> Result<(), String> {
    let db = state.db.clone();
    let gate = state.security_policy.clone();
    tokio::task::spawn_blocking(move || {
        // Ban rows are cleared only when the gate scope includes them;
        // reputation-only acknowledgements never invoke this closure.
        gate.acknowledge_reset_if_required(|| {
            db.reset_security_policy()
                .map_err(|error| std::io::Error::other(error.to_string()))
        })
    })
    .await
    .map_err(|error| {
        coded_ctx(
            "security_policy_reset_task_failed",
            "Policy reset failed",
            error,
        )
    })?
    .map_err(|error| coded_ctx("security_policy_reset_failed", "Policy reset failed", error))?;
    let _ = crate::host::Emitter::emit(&app, "security-policy-ready", ());
    Ok(())
}

/// Make a new Secure Identification key, for one that cannot be read and has no
/// backup to come back from. The old file is kept. Used from the next start.
#[ember_macros::command]
pub async fn replace_unreadable_identity_key(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
) -> Result<(), String> {
    let (tx, rx) = oneshot::channel();
    bounded_send(&state.network_tx, NetworkCommand::GetNetworkStatsSnapshot { tx }).await?;
    let stats = await_reply(rx, "peers_failed_get_network_stats", "Failed to get network stats").await?;
    if stats.secident_status != "broken" {
        return Err(coded("security_key_not_broken", "The identification key is in use"));
    }
    let data_dir = crate::storage::paths::resolve_data_dir_with_app(&app);
    tokio::task::spawn_blocking(move || {
        use crate::network::ed2k::credits::CreditManager;
        let status_of_key = || {
            let mut keys = CreditManager::new();
            keys.load_or_create_keypair(&data_dir);
            keys.secident_status()
        };
        // It may only have been busy when Ember started.
        if status_of_key() == "available" {
            return Err(coded(
                "security_key_readable_again",
                "The key can be read again; restart Ember to use it",
            ));
        }
        let failed = |e: std::io::Error| coded_ctx("security_key_replace_failed", "Could not create a new key", e);
        let kept = CreditManager::set_key_aside(&data_dir).map_err(failed)?;
        if status_of_key() != "available" {
            for (from, to) in &kept {
                let _ = std::fs::rename(to, from);
            }
            return Err(failed(std::io::Error::other("the new key could not be saved")));
        }
        warn!("Made a new Secure Identification key; the unreadable one is kept beside it");
        Ok(())
    })
    .await
    .map_err(|e| coded_ctx("security_task_failed", "Task failed", e))?
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFilterApplyOutcome {
    Applied,
    Deferred,
    Failed,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpFilterApplyResult {
    pub outcome: IpFilterApplyOutcome,
    pub entry_count: usize,
}

fn ipfilter_outcome_from_ack(ack: Option<Result<(), String>>) -> IpFilterApplyOutcome {
    match ack {
        Some(Ok(())) => IpFilterApplyOutcome::Applied,
        Some(Err(_)) => IpFilterApplyOutcome::Failed,
        None => IpFilterApplyOutcome::Deferred,
    }
}

pub(crate) async fn persist_ip_filter_enabled(
    state: &crate::host::State<'_, AppState>,
) -> Result<crate::types::AppSettings, String> {
    let _settings_save_guard = state.settings_save_lock.lock().await;
    let (previous_settings, new_settings, save_data) = {
        let config = state.config.read().await;
        let previous_settings = config.settings.clone();
        let mut new_settings = previous_settings.clone();
        new_settings.ip_filter_enabled = true;
        new_settings.settings_revision = config.settings.settings_revision.saturating_add(1);
        let data = config
            .prepare_save_settings(&new_settings)
            .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?;
        (previous_settings, new_settings, data)
    };
    tokio::task::spawn_blocking(move || {
        crate::storage::config::AppConfig::write_to_disk(&save_data.0, &save_data.1, &save_data.2)
    })
    .await
    .map_err(|e| coded_ctx("security_save_task_failed", "Save task failed", e))?
    .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?;
    state.config.write().await.settings = new_settings;
    Ok(previous_settings)
}

async fn restore_settings_after_send_failure(
    state: &crate::host::State<'_, AppState>,
    previous_settings: crate::types::AppSettings,
) -> Result<(), String> {
    let save_data = {
        let config = state.config.read().await;
        config
            .prepare_save_settings(&previous_settings)
            .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?
    };
    tokio::task::spawn_blocking(move || {
        crate::storage::config::AppConfig::write_to_disk(&save_data.0, &save_data.1, &save_data.2)
    })
    .await
    .map_err(|e| coded_ctx("security_save_task_failed", "Save task failed", e))?
    .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?;
    state.config.write().await.settings = previous_settings;
    Ok(())
}

/// Reload the installed list into the running filter. `enable` also switches
/// the filter on, as an install the user asked for does; an automatic update
/// leaves the switch as the user set it.
pub(super) async fn apply_ipfilter_reload(
    state: &crate::host::State<'_, AppState>,
    path: PathBuf,
    enable: bool,
) -> IpFilterApplyOutcome {
    let (tx, rx) = oneshot::channel();
    let ack = match bounded_send(&state.network_tx, NetworkCommand::ReloadIpFilter { path, tx: Some(tx) }).await {
        Ok(()) => tokio::time::timeout(CMD_TIMEOUT, rx).await.ok().and_then(Result::ok),
        Err(_) => None,
    };
    match &ack {
        Some(Ok(())) => {}
        Some(Err(error)) => warn!("IP filter reload failed: {error}"),
        None => warn!("IP filter reload not confirmed in time"),
    }
    let outcome = ipfilter_outcome_from_ack(ack);
    if !enable {
        return outcome;
    }
    // However the reload went: the switch is saved as on, and a filter that
    // was off would otherwise stay off until the next start. Unless the user
    // has switched it off since.
    let _settings_save_guard = state.settings_save_lock.lock().await;
    if !state.config.read().await.settings.ip_filter_enabled {
        return outcome;
    }
    match bounded_send(&state.network_tx, NetworkCommand::SetIpFilterEnabled { enabled: true }).await {
        Err(error) if outcome == IpFilterApplyOutcome::Applied => {
            warn!("IP filter reloaded, but enabling it live was deferred: {error}");
            IpFilterApplyOutcome::Deferred
        }
        _ => outcome,
    }
}

pub(crate) fn extract_ipfilter_from_zip(zip_bytes: &[u8]) -> Result<Vec<u8>, String> {
    extract_ipfilter_from_zip_with_limit(zip_bytes, MAX_RESPONSE_BYTES)
}

fn extract_ipfilter_from_zip_with_limit(
    zip_bytes: &[u8],
    max_extracted_bytes: usize,
) -> Result<Vec<u8>, String> {
    let cursor = Cursor::new(zip_bytes);
    let mut archive = ZipArchive::new(cursor).map_err(|e| {
        coded_ctx(
            "security_failed_to_open_ipfilter_zip",
            "Failed to open ipfilter.zip",
            e,
        )
    })?;

    // Ranked first by whether this build can decode the entry, so a
    // best-named one in another method gives way to the next that is Stored
    // or Deflate.
    let mut best_candidate: Option<(usize, (bool, i32))> = None;
    for idx in 0..archive.len() {
        let entry = archive.by_index_raw(idx).map_err(|e| {
            coded_ctx(
                "security_failed_to_inspect_archive_entry",
                "Failed to inspect archive entry",
                format!("#{idx}: {e}"),
            )
        })?;
        if !entry.is_file() {
            continue;
        }
        let name = entry
            .name()
            .map_err(|e| {
                coded_ctx(
                    "security_failed_to_inspect_archive_entry",
                    "Failed to inspect archive entry",
                    format!("#{idx}: {e}"),
                )
            })?
            .to_ascii_lowercase();
        let score = if name.ends_with("ipfilter.dat") {
            100
        } else if name.ends_with("ipfilter.p2p") {
            95
        } else if name.contains("ipfilter")
            && (name.ends_with(".dat") || name.ends_with(".txt") || name.ends_with(".p2p"))
        {
            90
        } else if name.ends_with(".dat") {
            50
        } else if name.ends_with(".txt") {
            45
        } else if name.ends_with(".p2p") {
            40
        } else {
            continue;
        };
        let decodable = matches!(
            entry.compression(),
            zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
        );
        let score = (decodable, score);

        if best_candidate
            .map(|(_, best_score)| score > best_score)
            .unwrap_or(true)
        {
            best_candidate = Some((idx, score));
        }
    }

    let selected_idx = best_candidate.map(|(idx, _)| idx).ok_or_else(|| {
        coded(
            "security_archive_no_usable_ipfilter",
            "Archive does not contain a usable ipfilter.dat/.dat/.txt/.p2p file",
        )
    })?;

    let entry = archive.by_index(selected_idx).map_err(|e| {
        coded_ctx(
            "security_failed_to_read_selected_archive_entry",
            "Failed to read selected archive entry",
            e,
        )
    })?;
    // Reject early on the declared size, but never *trust* it: `entry.size()`
    // is central-directory metadata an attacker fully controls, and the
    // deflate reader decompresses until the compressed stream ends rather
    // than stopping at the declared length. So cap the *actual* decompressed
    // stream with `take` — a zip bomb that understates its size can't grow
    // the buffer past the limit and exhaust memory.
    if entry.size() > max_extracted_bytes as u64 {
        return Err(coded(
            "security_extracted_ipfilter_too_large",
            "Extracted ipfilter.dat is too large",
        ));
    }

    let cap = max_extracted_bytes as u64;
    let mut extracted = Vec::new();
    entry
        .take(cap + 1)
        .read_to_end(&mut extracted)
        .map_err(|e| {
            coded_ctx(
                "security_failed_to_extract_ipfilter",
                "Failed to extract ipfilter.dat",
                e,
            )
        })?;
    if extracted.len() as u64 > cap {
        return Err(coded(
            "security_extracted_ipfilter_too_large",
            "Extracted ipfilter.dat is too large",
        ));
    }
    Ok(extracted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn the_question_before_a_list_is_whole_in_every_language() {
        for question in &LIST_QUESTIONS {
            assert!(question.replaces.contains("{count}"), "{}", question.locale);
            assert!(std::ptr::eq(list_question(question.locale), question));
        }
        assert_eq!(list_question("xx").locale, "en");
        assert_eq!([7, 1_000, 789_229].map(|n| grouped(n, ",")), ["7", "1,000", "789,229"]);
    }

    #[test]
    fn structured_ipfilter_outcome_requires_confirmed_reload() {
        assert_eq!(
            ipfilter_outcome_from_ack(Some(Ok(()))),
            IpFilterApplyOutcome::Applied
        );
        assert_eq!(
            ipfilter_outcome_from_ack(Some(Err("load failed".into()))),
            IpFilterApplyOutcome::Failed
        );
        assert_eq!(
            ipfilter_outcome_from_ack(None),
            IpFilterApplyOutcome::Deferred
        );
    }

    #[test]
    fn compressed_ipfilter_cap_applies_to_actual_extracted_bytes() {
        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        archive
            .start_file("ipfilter.dat", zip::write::SimpleFileOptions::default())
            .unwrap();
        archive.write_all(&vec![b'A'; 1025]).unwrap();
        let bytes = archive.finish().unwrap().into_inner();

        let error = extract_ipfilter_from_zip_with_limit(&bytes, 1024)
            .expect_err("decompressed output over cap must fail");
        assert!(error.contains("security_extracted_ipfilter_too_large"));
    }

    /// A Stored archive whose `zstd` entries are relabelled as method 93.
    fn zip_with_zstd_entries(entries: &[(&str, bool)]) -> Vec<u8> {
        const ZSTD: u16 = 93;
        let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, _) in entries {
            archive.start_file(*name, stored).unwrap();
            archive.write_all(b"1.2.3.0 - 1.2.3.255 , 0 , x\n").unwrap();
        }
        let mut bytes = archive.finish().unwrap().into_inner();
        // (signature, method offset, name-length offset, name offset)
        for (magic, method_at, len_at, name_at) in
            [(b"PK\x03\x04", 8, 26, 30), (b"PK\x01\x02", 10, 28, 46)]
        {
            let starts: Vec<usize> = (0..bytes.len() - 4)
                .filter(|&i| &bytes[i..i + 4] == magic)
                .collect();
            for start in starts {
                let len = u16::from_le_bytes([bytes[start + len_at], bytes[start + len_at + 1]]);
                let name = &bytes[start + name_at..start + name_at + len as usize];
                if entries.iter().any(|(n, zstd)| *zstd && n.as_bytes() == name) {
                    bytes[start + method_at..start + method_at + 2]
                        .copy_from_slice(&ZSTD.to_le_bytes());
                }
            }
        }
        bytes
    }

    #[test]
    fn non_deflate_ipfilter_entries_are_never_decoded() {
        let bytes = zip_with_zstd_entries(&[("readme.txt", true), ("ipfilter.dat", false)]);
        let extracted = extract_ipfilter_from_zip_with_limit(&bytes, 1024)
            .expect("an unsupported entry that is not picked is only inspected");
        assert_eq!(extracted, b"1.2.3.0 - 1.2.3.255 , 0 , x\n");

        let bytes = zip_with_zstd_entries(&[("ipfilter.dat", true)]);
        let error = extract_ipfilter_from_zip_with_limit(&bytes, 1024)
            .expect_err("only Deflate and Stored entries are decoded");
        assert!(error.contains("security_failed_to_read_selected_archive_entry"));
    }

    #[test]
    fn a_best_named_entry_this_build_cannot_decode_gives_way_to_the_next() {
        let bytes = zip_with_zstd_entries(&[("ipfilter.dat", true), ("guarding.p2p", false)]);
        let extracted = extract_ipfilter_from_zip_with_limit(&bytes, 1024)
            .expect("the Stored candidate is read instead");
        assert_eq!(extracted, b"1.2.3.0 - 1.2.3.255 , 0 , x\n");
    }
}

#[ember_macros::command]
pub async fn get_ip_filter_stats(
    state: crate::host::State<'_, AppState>,
    query: Option<String>,
    sort: Option<String>,
    sort_asc: Option<bool>,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<IpFilterStats, String> {
    let (tx, rx) = oneshot::channel();
    let query = query.unwrap_or_default();
    let sort = sort.unwrap_or_else(|| "hits".to_string());
    let sort_asc = sort_asc.unwrap_or(false);
    let offset = offset.unwrap_or(0);
    let limit = limit.unwrap_or(MAX_STATS_PAGE).clamp(1, MAX_STATS_PAGE);

    state
        .network_tx
        .try_send(NetworkCommand::GetIpFilterStats {
            query,
            sort,
            sort_asc,
            offset,
            limit,
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;

    tokio::time::timeout(CMD_TIMEOUT, rx)
        .await
        .map_err(|_| {
            coded(
                "security_network_not_responding",
                "Network not responding (timeout)",
            )
        })?
        .map_err(|e| {
            coded_ctx(
                "security_failed_to_receive_ip_filter_stats",
                "Failed to receive IP filter stats",
                e,
            )
        })
}

#[ember_macros::command]
pub async fn add_ip_filter_range(
    state: crate::host::State<'_, AppState>,
    start_ip: String,
    end_ip: String,
    description: String,
) -> Result<(), String> {
    let start: Ipv4Addr = start_ip
        .parse()
        .map_err(|_| coded("security_invalid_start_ip", "Invalid start IP address"))?;
    let end: Ipv4Addr = end_ip
        .parse()
        .map_err(|_| coded("security_invalid_end_ip", "Invalid end IP address"))?;
    if u32::from(start) > u32::from(end) {
        return Err(coded(
            "security_start_ip_must_be_less_than_end",
            "Start IP must be less than or equal to end IP",
        ));
    }
    // Bound the persisted description so a runaway caller can't grow the
    // ip-filter config unboundedly.
    if description.len() > 256 {
        return Err(coded(
            "security_description_too_long",
            "Description too long (max 256 bytes)",
        ));
    }

    bounded_send(
        &state.network_tx,
        NetworkCommand::AddIpRange {
            start_ip,
            end_ip,
            description,
        },
    )
    .await?;

    Ok(())
}

#[ember_macros::command]
pub async fn remove_ip_filter_range(
    state: crate::host::State<'_, AppState>,
    start_ip: String,
    end_ip: String,
) -> Result<(), String> {
    let start: Ipv4Addr = start_ip
        .parse()
        .map_err(|_| coded("security_invalid_start_ip", "Invalid start IP address"))?;
    let end: Ipv4Addr = end_ip
        .parse()
        .map_err(|_| coded("security_invalid_end_ip", "Invalid end IP address"))?;
    // Mirror add_ip_filter_range's ordering check: an inverted range can
    // never match an entry added through the add path (which rejects
    // start > end), so without this check here the remove silently no-ops
    // and the caller gets no feedback that the range they typed could never
    // have existed.
    if u32::from(start) > u32::from(end) {
        return Err(coded(
            "security_start_ip_must_be_less_than_end",
            "Start IP must be less than or equal to end IP",
        ));
    }

    let (tx, rx) = oneshot::channel();
    bounded_send(
        &state.network_tx,
        NetworkCommand::RemoveIpRange {
            start_ip,
            end_ip,
            tx,
        },
    )
    .await?;

    let removed = await_reply(
        rx,
        "security_failed_to_remove_range",
        "Failed to remove range",
    )
    .await?;
    if !removed {
        return Err(coded(
            "security_range_not_found",
            "No matching IP filter range found to remove",
        ));
    }

    Ok(())
}

/// One of the user's own changes to the list.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpFilterEdit {
    pub start_ip: String,
    pub end_ip: String,
    pub description: String,
}

#[derive(serde::Serialize)]
pub struct IpFilterEditList {
    pub added: Vec<IpFilterEdit>,
    pub removed: Vec<IpFilterEdit>,
}

/// The ranges the user added and removed by hand, which every new list gets.
#[ember_macros::command]
pub async fn get_ip_filter_edits(app: crate::host::AppHandle) -> Result<IpFilterEditList, String> {
    let data_dir = crate::storage::paths::resolve_data_dir_with_app(&app);
    let edits = tokio::task::spawn_blocking(move || crate::network::range_edits_now(&data_dir))
        .await
        .map_err(|e| coded_ctx("security_task_failed", "Task failed", e))?;
    let listed = |ranges: Vec<crate::storage::ipfilter_edits::EditedRange>| {
        ranges
            .into_iter()
            .map(|range| IpFilterEdit {
                start_ip: Ipv4Addr::from(range.start).to_string(),
                end_ip: Ipv4Addr::from(range.end).to_string(),
                description: range.description,
            })
            .collect()
    };
    Ok(IpFilterEditList { added: listed(edits.added), removed: listed(edits.removed) })
}

/// Undo one of the changes [`get_ip_filter_edits`] lists: put back a range the
/// user removed, or take back one they added.
#[ember_macros::command]
pub async fn undo_ip_filter_edit(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    start_ip: String,
    end_ip: String,
    removed: bool,
) -> Result<(), String> {
    let start: Ipv4Addr = start_ip
        .parse()
        .map_err(|_| coded("security_invalid_start_ip", "Invalid start IP address"))?;
    let end: Ipv4Addr = end_ip
        .parse()
        .map_err(|_| coded("security_invalid_end_ip", "Invalid end IP address"))?;
    let (start, end) = (u32::from(start), u32::from(end));
    // A list being read, as the first one is for this if the filter is off,
    // is in within seconds.
    const TRIES: usize = 20;
    for _ in 0..TRIES {
        if try_undo_ip_filter_edit(&app, &state, start, end, removed).await? {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    Err(coded("security_list_loading", "The IP filter list is still being read"))
}

/// False when a list is being read, and nothing was done.
async fn try_undo_ip_filter_edit(
    app: &crate::host::AppHandle,
    state: &AppState,
    start: u32,
    end: u32,
    removed: bool,
) -> Result<bool, String> {
    let data_dir = crate::storage::paths::resolve_data_dir_with_app(app);
    let mut rest = tokio::task::spawn_blocking(move || crate::network::range_edits_now(&data_dir))
        .await
        .map_err(|e| coded_ctx("security_task_failed", "Task failed", e))?;
    // Only a change that is on record, so this cannot be used to add or remove
    // any range at all.
    let known = if removed { &rest.removed } else { &rest.added };
    let Some(edit) = known.iter().find(|range| range.start == start && range.end == end).cloned() else {
        return Err(coded("security_range_not_found", "No matching IP filter range found to remove"));
    };
    let edit = if removed {
        rest.record_restore(start, end);
        crate::network::RangeEdit::Restore { start, end, description: edit.description }
    } else {
        rest.record_take_back(start, end);
        let under = edit.took.into_iter().map(|range| (range.start, range.end, range.description)).collect();
        crate::network::RangeEdit::TakeBack { start, end, under }
    };
    let (tx, rx) = oneshot::channel();
    bounded_send(&state.network_tx, NetworkCommand::UndoIpRangeEdit { edit, rest, tx }).await?;
    await_reply(rx, "security_failed_to_remove_range", "Failed to change the range").await
}

#[ember_macros::command]
pub async fn set_ip_filter_enabled(
    state: crate::host::State<'_, AppState>,
    enabled: bool,
) -> Result<(), String> {
    let _settings_save_guard = state.settings_save_lock.lock().await;
    // Persist *before* applying the runtime change (reversed from the
    // original order). `SetIpFilterEnabled` is a fire-and-forget bool flip
    // with no ack, so there's no way to roll the network task's live state
    // back if the disk write fails after the fact — the old order left the
    // running filter and `AppState.config.settings` both diverged from disk
    // (and from each other) until restart. Persisting first means a save
    // failure bails out before touching runtime state at all, so nothing
    // ever diverges; a channel-send failure after a successful save just
    // means the already-correct persisted value takes effect on next start.
    let (previous_settings, new_settings, save_data) = {
        let config = state.config.read().await;
        let previous_settings = config.settings.clone();
        let mut new_settings = previous_settings.clone();
        new_settings.ip_filter_enabled = enabled;
        new_settings.settings_revision = config.settings.settings_revision.saturating_add(1);
        let data = config
            .prepare_save_settings(&new_settings)
            .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?;
        (previous_settings, new_settings, data)
    };
    tokio::task::spawn_blocking(move || {
        crate::storage::config::AppConfig::write_to_disk(&save_data.0, &save_data.1, &save_data.2)
    })
    .await
    .map_err(|e| coded_ctx("security_save_task_failed", "Save task failed", e))?
    .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?;

    if let Err(error) = bounded_send(
        &state.network_tx,
        NetworkCommand::SetIpFilterEnabled { enabled },
    )
    .await
    {
        restore_settings_after_send_failure(&state, previous_settings).await?;
        return Err(error);
    }

    {
        let mut config = state.config.write().await;
        config.settings = new_settings;
    }

    Ok(())
}

/// Where the installed IP filter came from and when, for the Security page.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpFilterUpdateInfo {
    /// The Auto-update switch.
    pub auto_update: bool,
    /// The installed list is the bundled default, which is the only one the
    /// automatic updates replace.
    pub from_default: bool,
    /// Unix seconds the installed list was written; 0 when unknown.
    pub updated_at: i64,
    /// Unix seconds of the last automatic update that failed, if none has
    /// worked since; else 0.
    pub failed_at: i64,
    /// It failed because the list it got cannot be right.
    pub refused: bool,
}

#[ember_macros::command]
pub async fn get_ip_filter_update_info(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
) -> Result<IpFilterUpdateInfo, String> {
    let auto_update = state.config.read().await.settings.ip_filter_auto_update;
    let data_dir = crate::storage::paths::resolve_data_dir_with_app(&app);
    let record = tokio::task::spawn_blocking(move || crate::ipfilter_update::read_record(&data_dir))
        .await
        .map_err(|e| coded_ctx("security_save_task_failed", "Save task failed", e))?;
    Ok(IpFilterUpdateInfo {
        auto_update,
        from_default: record.from_default,
        updated_at: record.updated_at,
        failed_at: record.failed_at,
        refused: record.refused,
    })
}

/// The Security page's Auto-update switch. Turning it on checks at once, so a
/// list already a day old is updated now rather than at the next poll.
#[ember_macros::command]
pub async fn set_ip_filter_auto_update(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    enabled: bool,
) -> Result<(), String> {
    {
        let _settings_save_guard = state.settings_save_lock.lock().await;
        let (new_settings, save_data) = {
            let config = state.config.read().await;
            let mut new_settings = config.settings.clone();
            new_settings.ip_filter_auto_update = enabled;
            new_settings.settings_revision = config.settings.settings_revision.saturating_add(1);
            let data = config
                .prepare_save_settings(&new_settings)
                .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?;
            (new_settings, data)
        };
        tokio::task::spawn_blocking(move || {
            crate::storage::config::AppConfig::write_to_disk(&save_data.0, &save_data.1, &save_data.2)
        })
        .await
        .map_err(|e| coded_ctx("security_save_task_failed", "Save task failed", e))?
        .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?;
        state.config.write().await.settings = new_settings;
    }
    if enabled {
        crate::host::async_runtime::spawn(async move {
            crate::ipfilter_update::maybe_update(&app).await;
        });
    }
    Ok(())
}

#[ember_macros::command]
pub async fn set_block_private_ips(
    state: crate::host::State<'_, AppState>,
    block_private: bool,
) -> Result<(), String> {
    let _settings_save_guard = state.settings_save_lock.lock().await;
    // Persist before applying the runtime change — see set_ip_filter_enabled
    // for why this order avoids a config/runtime divergence window on save
    // failure.
    let (previous_settings, new_settings, save_data) = {
        let config = state.config.read().await;
        let previous_settings = config.settings.clone();
        let mut new_settings = previous_settings.clone();
        new_settings.block_private_ips = block_private;
        new_settings.settings_revision = config.settings.settings_revision.saturating_add(1);
        let data = config
            .prepare_save_settings(&new_settings)
            .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?;
        (previous_settings, new_settings, data)
    };
    tokio::task::spawn_blocking(move || {
        crate::storage::config::AppConfig::write_to_disk(&save_data.0, &save_data.1, &save_data.2)
    })
    .await
    .map_err(|e| coded_ctx("security_save_task_failed", "Save task failed", e))?
    .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?;

    if let Err(error) = bounded_send(
        &state.network_tx,
        NetworkCommand::SetBlockPrivateIps { block_private },
    )
    .await
    {
        restore_settings_after_send_failure(&state, previous_settings).await?;
        return Err(error);
    }

    {
        let mut config = state.config.write().await;
        config.settings = new_settings;
    }

    Ok(())
}

#[ember_macros::command]
pub async fn download_and_load_ipfilter(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
) -> Result<IpFilterApplyResult, String> {
    let (text, entry_count) = ip_filter_list::fetch_default_list(ip_filter_list::DOWNLOAD_LIMIT).await?;
    ip_filter_list::install(&app, &state, text, entry_count, true).await
}

/// Refuse a default list that cannot be right, `data` as downloaded, keeping
/// the one installed (see [`implausible_list`]). `unattended` compares it with
/// that one as well.
pub(crate) async fn check_default_list(
    data: Vec<u8>,
    data_dir: PathBuf,
    unattended: bool,
) -> Result<Vec<u8>, String> {
    tokio::task::spawn_blocking(move || {
        let installed = if unattended {
            match std::fs::read(data_dir.join("ipfilter.dat")) {
                Ok(bytes) => Some(list_shape(&bytes)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                // There is one, and it cannot be compared with just now.
                Err(e) => {
                    return Err(coded_ctx(
                        "security_failed_to_read_file",
                        "Failed to read the installed IP filter",
                        e,
                    ))
                }
            }
        } else {
            None
        };
        let new = list_shape(&data);
        if implausible_list(new, installed) {
            warn!("Refusing the downloaded IP filter: {new:?}, installed {installed:?}");
            return Err(coded(
                "security_ipfilter_implausible",
                "The downloaded list looks wrong — keeping the existing filter",
            ));
        }
        Ok(data)
    })
    .await
    .map_err(|e| coded_ctx("security_validation_task_failed", "Validation task failed", e))?
}

/// Refuse a converted `.p2b` too large to load back, with an error that says
/// so (`write_ipfilter_dat_superseding` refuses it either way). A record is 8
/// bytes plus a NUL-terminated name, but each range expands to a ~50-byte text
/// line, so an input within the limit can convert to several times over it.
pub(super) fn check_converted_ipfilter_size(canonical: &[u8]) -> Result<(), String> {
    if canonical.len() > MAX_IPFILTER_FILE_BYTES {
        return Err(coded_ctx(
            "security_ipfilter_too_large",
            "The converted filter is too large to store — keeping the existing filter",
            MAX_IPFILTER_FILE_BYTES / (1024 * 1024),
        ));
    }
    Ok(())
}

/// Ask the user, natively, before a list from a renderer-supplied URL
/// replaces the installed IP filter.
///
/// The IP filter is the one file where "replaced wholesale" means "protection
/// removed": a list that parses to nothing uninstalls it, and a list that
/// parses to a handful of ranges can carve out exactly the peer whoever wrote
/// it wants reachable. `fetch_pinned_get` keeps this command out of private
/// address space, but it has nothing to say about an attacker-hosted list on
/// an entirely ordinary public host, so the URL itself needs an authorization
/// a compromised webview cannot produce.
///
/// That is about a list that looks like protection and is not. Such a webview
/// can still switch the filter off (`set_ip_filter_enabled`) or unban someone
/// without a question, which the Security page then shows.
///
/// The installed entry count is read first and shown, because "this replaces
/// the 245000 blocked ranges you have now" is the fact that makes an
/// unexpected prompt legible — a bare "allow this URL?" is a prompt people
/// dismiss by clicking through.
///
/// Returns false for a dismissed or closed dialog, so the working filter
/// survives anything short of an explicit yes.
async fn confirm_ipfilter_override(app: &crate::host::AppHandle, url: &str, locale: &str) -> bool {
    let filter_path = crate::storage::paths::resolve_data_dir_with_app(app).join("ipfilter.dat");
    let shown_url = crate::commands::settings::elide_for_dialog(url);
    // Best effort. An unreadable or absent ipfilter.dat means there is no
    // working filter to lose, and saying so is more useful than hiding the
    // line: it tells the user this prompt is not about a replacement.
    let installed = tokio::task::spawn_blocking(move || {
        std::fs::read(&filter_path)
            .ok()
            .map(|bytes| count_valid_entries(&bytes, "dat"))
            .filter(|count| *count > 0)
    })
    .await
    .ok()
    .flatten();
    let question = list_question(locale);
    let standing = match installed {
        Some(count) => question.replaces.replace("{count}", &grouped(count, question.separator)),
        None => question.none_installed.to_string(),
    };
    let prompt = format!("{}\n\n{shown_url}\n\n{standing}\n\n{}", question.from, question.after);
    crate::host::confirm(
        app,
        crate::host::Confirm::new(question.title, prompt, question.download, question.cancel),
    )
    .await
}

/// `count` in groups of three digits.
fn grouped(count: usize, separator: &str) -> String {
    let digits = count.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push_str(separator);
        }
        out.push(digit);
    }
    out
}

/// The question [`confirm_ipfilter_override`] asks, in one language.
struct ListQuestion {
    locale: &'static str,
    title: &'static str,
    from: &'static str,
    /// With `{count}`.
    replaces: &'static str,
    none_installed: &'static str,
    after: &'static str,
    download: &'static str,
    cancel: &'static str,
    separator: &'static str,
}

/// In `locale`, or in English for one not listed. Kept here: a page that could
/// word the question could word it as anything.
fn list_question(locale: &str) -> &'static ListQuestion {
    LIST_QUESTIONS
        .iter()
        .find(|question| question.locale.eq_ignore_ascii_case(locale))
        .unwrap_or(&LIST_QUESTIONS[0])
}

/// English first.
static LIST_QUESTIONS: [ListQuestion; 10] = [
    ListQuestion {
        locale: "en",
        title: "Replace your IP filter?",
        from: "Ember will download an IP filter from:",
        replaces: "It replaces the list you have now, which has {count} blocked ranges.",
        none_installed: "No list is installed at the moment.",
        after: "The filter is then switched on. Automatic updates pause, because they only replace the default list.\n\nContinue only if you asked for this and trust the address: the list decides whom Ember connects to.",
        download: "Download",
        cancel: "Cancel",
        separator: ",",
    },
    ListQuestion {
        locale: "de",
        title: "Ihren IP-Filter ersetzen?",
        from: "Ember lädt einen IP-Filter herunter von:",
        replaces: "Er ersetzt Ihre jetzige Liste, die {count} blockierte Bereiche enthält.",
        none_installed: "Derzeit ist keine Liste installiert.",
        after: "Der Filter wird danach eingeschaltet. Automatische Aktualisierungen pausieren, weil sie nur die Standardliste ersetzen.\n\nFahren Sie nur fort, wenn Sie das veranlasst haben und der Adresse vertrauen: Die Liste bestimmt, mit wem Ember sich verbindet.",
        download: "Herunterladen",
        cancel: "Abbrechen",
        separator: ".",
    },
    ListQuestion {
        locale: "es",
        title: "¿Reemplazar tu filtro IP?",
        from: "Ember descargará un filtro IP de:",
        replaces: "Reemplaza la lista que tienes ahora, que contiene {count} rangos bloqueados.",
        none_installed: "Ahora mismo no hay ninguna lista instalada.",
        after: "Después se activa el filtro. Las actualizaciones automáticas se pausan, porque solo reemplazan la lista predeterminada.\n\nContinúa solo si lo has pedido tú y confías en la dirección: la lista decide con quién se conecta Ember.",
        download: "Descargar",
        cancel: "Cancelar",
        separator: ".",
    },
    ListQuestion {
        locale: "fr",
        title: "Remplacer votre filtre IP ?",
        from: "Ember va télécharger un filtre IP depuis :",
        replaces: "Il remplace votre liste actuelle, qui compte {count} plages bloquées.",
        none_installed: "Aucune liste n'est installée pour le moment.",
        after: "Le filtre est ensuite activé. Les mises à jour automatiques sont suspendues, car elles ne remplacent que la liste par défaut.\n\nNe continuez que si vous l'avez demandé et faites confiance à l'adresse : la liste décide à qui Ember se connecte.",
        download: "Télécharger",
        cancel: "Annuler",
        separator: "\u{202f}",
    },
    ListQuestion {
        locale: "it",
        title: "Sostituire il tuo filtro IP?",
        from: "Ember scaricherà un filtro IP da:",
        replaces: "Sostituisce l'elenco che hai ora, che contiene {count} intervalli bloccati.",
        none_installed: "Al momento non è installato alcun elenco.",
        after: "Il filtro viene poi attivato. Gli aggiornamenti automatici vengono sospesi, perché sostituiscono solo l'elenco predefinito.\n\nContinua solo se l'hai chiesto tu e ti fidi dell'indirizzo: l'elenco decide a chi si connette Ember.",
        download: "Scarica",
        cancel: "Annulla",
        separator: ".",
    },
    ListQuestion {
        locale: "pl",
        title: "Zastąpić twój filtr IP?",
        from: "Ember pobierze filtr IP z adresu:",
        replaces: "Zastąpi on obecną listę (zablokowane zakresy: {count}).",
        none_installed: "Obecnie nie ma zainstalowanej listy.",
        after: "Filtr zostanie potem włączony. Automatyczne aktualizacje zostaną wstrzymane, bo zastępują tylko listę domyślną.\n\nKontynuuj tylko, jeśli to twoja decyzja i ufasz temu adresowi: lista decyduje, z kim Ember się łączy.",
        download: "Pobierz",
        cancel: "Anuluj",
        separator: "\u{a0}",
    },
    ListQuestion {
        locale: "pt-BR",
        title: "Substituir seu filtro de IP?",
        from: "O Ember vai baixar um filtro de IP de:",
        replaces: "Ele substitui a lista que você tem agora, que contém {count} faixas bloqueadas.",
        none_installed: "Nenhuma lista está instalada no momento.",
        after: "Depois disso, o filtro é ativado. As atualizações automáticas ficam pausadas, porque só substituem a lista padrão.\n\nContinue apenas se você pediu isso e confia no endereço: a lista decide com quem o Ember se conecta.",
        download: "Baixar",
        cancel: "Cancelar",
        separator: ".",
    },
    ListQuestion {
        locale: "ru",
        title: "Заменить ваш IP-фильтр?",
        from: "Ember скачает IP-фильтр с адреса:",
        replaces: "Он заменит нынешний список (заблокированных диапазонов: {count}).",
        none_installed: "Сейчас список не установлен.",
        after: "После этого фильтр будет включён. Автоматические обновления приостановятся, так как заменяют только список по умолчанию.\n\nПродолжайте, только если вы сами это запросили и доверяете адресу: список определяет, к кому подключается Ember.",
        download: "Скачать",
        cancel: "Отмена",
        separator: "\u{a0}",
    },
    ListQuestion {
        locale: "zh-CN",
        title: "替换你的 IP 过滤器？",
        from: "Ember 将从以下地址下载 IP 过滤器：",
        replaces: "它会替换你现有的列表（{count} 个已屏蔽范围）。",
        none_installed: "目前没有安装列表。",
        after: "随后会启用过滤器。自动更新会暂停，因为它只替换默认列表。\n\n仅当这是你自己的操作且信任该地址时才继续：列表决定 Ember 会连接谁。",
        download: "下载",
        cancel: "取消",
        separator: ",",
    },
    ListQuestion {
        locale: "zh-TW",
        title: "取代你的 IP 過濾器？",
        from: "Ember 將從以下位址下載 IP 過濾器：",
        replaces: "它會取代你現有的列表（{count} 個已封鎖範圍）。",
        none_installed: "目前沒有安裝列表。",
        after: "隨後會啟用過濾器。自動更新會暫停，因為它只取代預設列表。\n\n僅當這是你自己的操作且信任該位址時才繼續：列表決定 Ember 會連線到誰。",
        download: "下載",
        cancel: "取消",
        separator: ",",
    },
];

/// Download and load an ipfilter from a user-supplied URL.
///
/// Distinct from `download_and_load_ipfilter`, which fetches from a
/// hard-coded default URL, and from `pick_and_import_ipfilter_file`, which
/// reads a locally picked file. This is the only IPC path that accepts a
/// user-provided URL — useful for corporate / third-party ipfilter
/// distributions that aren't covered by the bundled default.
///
/// The URL is validated via `security::validate_fetch_url` (DNS
/// resolved, public/private IP filtered, host pinned) before we
/// dial, and the response is capped at 128 MiB. That stops the command being
/// used to reach the local network; it does not make the *list* trustworthy,
/// which is what `confirm_ipfilter_override` is for.
#[ember_macros::command]
pub async fn update_ipfilter_from_url(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    url: String,
    // Of the question asked below, whose words are ours.
    locale: Option<String>,
) -> Result<IpFilterApplyResult, String> {
    info!("Updating IP filter from a user-supplied URL");

    // The shipped default is the same constant `download_and_load_ipfilter`
    // pulls from its own button, so routing it through here must not be more
    // onerous than pressing that. Everything else is an override, and the
    // request alone is not consent: a compromised renderer can call this with
    // any HTTPS URL it likes. The comparison is byte-exact on purpose — a
    // percent-escaped, case-shifted or trailing-slash spelling of the default
    // prompts rather than being waved through as "close enough".
    let locale = locale.unwrap_or_default();
    if url != DEFAULT_IPFILTER_ARCHIVE_URL && !confirm_ipfilter_override(&app, &url, &locale).await {
        warn!("Declining IP filter update: the native confirmation was not accepted");
        return Err(coded(
            "security_ipfilter_update_declined",
            "IP filter update cancelled",
        ));
    }

    // The default URL typed in counts as the default list.
    let from_default = url == DEFAULT_IPFILTER_ARCHIVE_URL;
    let raw = ip_filter_list::fetch(&url, ip_filter_list::DOWNLOAD_LIMIT).await?;
    let (text, entry_count) = ip_filter_list::decode(raw, url).await?;
    ip_filter_list::install(&app, &state, text, entry_count, from_default).await
}

/// Native picker path for the IP filter, mirroring `pick_and_load_collection`.
///
/// Selecting a file in the OS dialog *is* the user's authorization. A path
/// arriving from the renderer is not, and the previous `import_ipfilter_file`
/// command accepted one: a compromised webview could name any readable
/// `.dat`/`.txt`/`.gz`/`.zip`/`.p2p`/`.p2b` outside Ember's approved roots and
/// learn from the returned entry count whether it parsed as IP ranges. The
/// dialog runs here in the core, so no path crosses IPC inbound.
///
/// `Ok(None)` means the user dismissed the picker.
#[ember_macros::command(desktop)]
pub async fn pick_and_import_ipfilter_file(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    title: Option<String>,
    filter: Option<String>,
) -> Result<Option<IpFilterApplyResult>, String> {
    let dialog_title = super::picker_title(title, "Choose an IP filter file");
    let filter_name = super::picker_title(filter, "IP filter files");
    let picker = app.clone();
    let selected = tokio::task::spawn_blocking(move || {
        picker
            .dialog()
            .file()
            .set_title(dialog_title)
            .add_filter(filter_name, &["dat", "txt", "gz", "zip", "p2p", "p2b"])
            .blocking_pick_file()
            .map(|file| {
                file.into_path()
                    .map_err(|e| coded_ctx("security_invalid_path", "Invalid path", e))
            })
    })
    .await
    .map_err(|e| coded_ctx("security_task_failed", "Task failed", e))?;
    let Some(path) = selected.transpose()? else {
        return Ok(None);
    };
    import_ipfilter_from(app, state, path).await.map(Some)
}

/// emberd: import an IP filter sent from the browser's computer.
#[ember_macros::command(server)]
pub async fn import_ipfilter_upload(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    upload: String,
) -> Result<IpFilterApplyResult, String> {
    let path = crate::server::uploads::uploaded(&upload)?;
    import_ipfilter_from(app, state, path).await
}

/// The import itself, of a file already chosen: by the native picker on the
/// desktop, by the browser's own on emberd.
async fn import_ipfilter_from(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    path: std::path::PathBuf,
) -> Result<IpFilterApplyResult, String> {
    let (text, entry_count) = tokio::task::spawn_blocking(move || ip_filter_list::read_file(&path))
        .await
        .map_err(|e| coded_ctx("security_task_failed", "Task failed", e))??;
    // Theirs: the automatic updates leave it alone until the default list is
    // installed again.
    ip_filter_list::install(&app, &state, text, entry_count, false).await
}

// ----- Anti-leech client filter commands -----------------------------
//
// The filter logic and persistence live in `crate::security::antileech`.
// These commands form the thin Tauri layer over a NetworkCommand round
// trip so the network task remains the single owner of the runtime
// state and the on-disk file. Going through `network_tx` (rather than
// holding the filter `Arc` directly on `AppState`) keeps reload /
// pattern-edit operations serialised against everything else the
// network task is doing — no risk of a half-applied pattern set being
// observed by an in-flight upload handshake.

/// Snapshot the current pattern list for the Settings UI.
#[ember_macros::command]
pub async fn get_antileech_patterns(
    state: crate::host::State<'_, AppState>,
) -> Result<crate::types::AntiLeechSnapshot, String> {
    let (tx, rx) = oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetAntiLeechSnapshot { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "security_failed_to_read_antileech",
        "Failed to read anti-leech filter",
    )
    .await
}

/// Replace the entire pattern list, persist to disk, and recompile.
/// Returns any per-pattern compile errors so the UI can show which
/// rows were rejected (the rest still take effect — partial-success
/// is intentional so a single typo doesn't wipe the whole list).
#[ember_macros::command]
pub async fn set_antileech_patterns(
    state: crate::host::State<'_, AppState>,
    patterns: Vec<String>,
) -> Result<crate::types::AntiLeechReplaceResult, String> {
    // What is past the filter's limits it would leave out: refused whole
    // instead, so nothing the user typed is lost.
    use crate::security::antileech::{MAX_PATTERNS, MAX_PATTERN_LEN};
    let patterns: Vec<String> = patterns
        .into_iter()
        .filter(|p| !p.trim().is_empty() && !p.trim().starts_with('#'))
        .collect();
    if patterns.len() > MAX_PATTERNS {
        return Err(coded(
            "security_too_many_patterns",
            format!("Too many anti-leech patterns (max {MAX_PATTERNS})"),
        ));
    }
    if patterns.iter().any(|p| p.trim().len() > MAX_PATTERN_LEN) {
        return Err(coded(
            "security_pattern_too_long",
            format!("Anti-leech pattern too long (max {MAX_PATTERN_LEN} bytes)"),
        ));
    }
    let (tx, rx) = oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::SetAntiLeechPatterns { patterns, tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "security_failed_to_update_antileech",
        "Failed to update anti-leech filter",
    )
    .await?
}

/// Toggle the filter on or off without touching the pattern list.
/// Persists the new state to AppSettings + the on-disk config so the
/// choice survives restarts.
#[ember_macros::command]
pub async fn set_antileech_enabled(
    state: crate::host::State<'_, AppState>,
    enabled: bool,
) -> Result<(), String> {
    let _settings_save_guard = state.settings_save_lock.lock().await;
    // Persist the toggle before applying the runtime change. Unlike the older
    // one-way IP-filter command, this command has an ack, so we can avoid
    // returning an error after the live filter has already changed.
    let was_enabled = state.config.read().await.settings.antileech_enabled;
    let (new_settings, old_save_data, new_save_data) = {
        let cfg = state.config.read().await;
        let old_settings = cfg.settings.clone();
        let mut new_settings = cfg.settings.clone();
        new_settings.antileech_enabled = enabled;
        new_settings.settings_revision = cfg.settings.settings_revision.saturating_add(1);
        let old_data = cfg
            .prepare_save_settings(&old_settings)
            .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?;
        let new_data = cfg
            .prepare_save_settings(&new_settings)
            .map_err(|e| coded_ctx("security_failed_to_save_config", "Failed to save config", e))?;
        (new_settings, old_data, new_data)
    };
    tokio::task::spawn_blocking(move || {
        crate::storage::config::AppConfig::write_to_disk(
            &new_save_data.0,
            &new_save_data.1,
            &new_save_data.2,
        )
    })
    .await
    .map_err(|e| {
        coded_ctx(
            "security_config_save_task_failed",
            "Config save task failed",
            e,
        )
    })?
    .map_err(|e| {
        coded_ctx(
            "security_failed_to_write_config",
            "Failed to write config",
            e,
        )
    })?;

    let (tx, rx) = oneshot::channel();
    let switched = match bounded_send(&state.network_tx, NetworkCommand::SetAntiLeechEnabled { enabled, tx }).await {
        Ok(()) => {
            let answer = await_reply(
                rx,
                "security_failed_to_toggle_antileech",
                "Failed to toggle anti-leech filter",
            )
            .await;
            if answer.is_err() {
                // No answer, so it may be switched yet: ask for it back.
                let (tx, _) = oneshot::channel();
                let back = NetworkCommand::SetAntiLeechEnabled { enabled: was_enabled, tx };
                let _ = bounded_send(&state.network_tx, back).await;
            }
            answer.and_then(|result| result)
        }
        Err(e) => Err(e),
    };
    if let Err(e) = switched {
        let _ = tokio::task::spawn_blocking(move || {
            crate::storage::config::AppConfig::write_to_disk(
                &old_save_data.0,
                &old_save_data.1,
                &old_save_data.2,
            )
        })
        .await;
        return Err(e);
    }

    {
        let mut cfg = state.config.write().await;
        cfg.settings = new_settings;
    }
    Ok(())
}

/// Reset the pattern list to the built-in defaults — the small,
/// well-vetted set of "always block" leech mods. Useful as a recovery
/// path if the user edits the file manually and breaks something.
#[ember_macros::command]
pub async fn reset_antileech_to_defaults(
    state: crate::host::State<'_, AppState>,
) -> Result<crate::types::AntiLeechSnapshot, String> {
    let (tx, rx) = oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::ResetAntiLeechToDefaults { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "security_failed_to_reset_antileech",
        "Failed to reset anti-leech filter",
    )
    .await?
}
