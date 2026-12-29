use std::io::{Cursor, Read};
use std::net::Ipv4Addr;
use std::path::PathBuf;

use tokio::sync::oneshot;
use tracing::{info, warn};
use zip::ZipArchive;

use crate::app_state::AppState;
use crate::commands::errors::{await_reply, bounded_send, coded, coded_ctx, CMD_REPLY_TIMEOUT};
use crate::network::kad::ip_filter::{
    canonicalize_p2b_to_dat, count_valid_entries, implausible_list, list_shape, sniff_ipfilter_ext, IpFilter,
    IpFilterStats, MAX_IPFILTER_FILE_BYTES, MAX_STATS_PAGE,
};
use crate::network::NetworkCommand;
#[cfg(feature = "desktop")]
use tauri_plugin_dialog::DialogExt;

const CMD_TIMEOUT: std::time::Duration = CMD_REPLY_TIMEOUT;
const DEFAULT_IPFILTER_ARCHIVE_URL: &str = "https://upd.emule-security.org/ipfilter.zip";
const MAX_RESPONSE_BYTES: usize = MAX_IPFILTER_FILE_BYTES;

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

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFilterApplyOutcome {
    Applied,
    Deferred,
    Failed,
}

#[derive(serde::Serialize)]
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
async fn apply_ipfilter_reload(
    state: &crate::host::State<'_, AppState>,
    path: PathBuf,
    enable: bool,
) -> IpFilterApplyOutcome {
    let (tx, rx) = oneshot::channel();
    if let Err(error) = state
        .network_tx
        .try_send(NetworkCommand::ReloadIpFilter { path, tx: Some(tx) })
    {
        warn!("IP filter reload was not queued: {error}");
        return IpFilterApplyOutcome::Deferred;
    }

    let ack = match tokio::time::timeout(CMD_TIMEOUT, rx).await {
        Ok(Ok(ack)) => ack,
        Ok(Err(_)) | Err(_) => {
            warn!("IP filter reload outcome was not confirmed before timeout");
            return ipfilter_outcome_from_ack(None);
        }
    };
    match ipfilter_outcome_from_ack(Some(ack)) {
        IpFilterApplyOutcome::Applied if !enable => IpFilterApplyOutcome::Applied,
        IpFilterApplyOutcome::Applied => {
            // The settings write above made this sticky; this queue send is
            // intentionally best-effort because a saturated network task can
            // still apply the enabled flag on restart.
            if let Err(error) = bounded_send(
                &state.network_tx,
                NetworkCommand::SetIpFilterEnabled { enabled: true },
            )
            .await
            {
                warn!("IP filter reloaded, but enabling it live was deferred: {error}");
                IpFilterApplyOutcome::Deferred
            } else {
                IpFilterApplyOutcome::Applied
            }
        }
        IpFilterApplyOutcome::Failed => {
            warn!("IP filter reload failed");
            IpFilterApplyOutcome::Failed
        }
        IpFilterApplyOutcome::Deferred => unreachable!("ack is always present"),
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
    install_default_ipfilter(&app, &state, true).await
}

/// Download the bundled default list and install it. `enable` switches the
/// filter on as well, which an install the user asked for does and an
/// automatic update (`ipfilter_update`) does not.
pub(crate) async fn install_default_ipfilter(
    app: &crate::host::AppHandle,
    state: &crate::host::State<'_, AppState>,
    enable: bool,
) -> Result<IpFilterApplyResult, String> {
    info!("Downloading ipfilter.zip from {DEFAULT_IPFILTER_ARCHIVE_URL}");

    let response = crate::security::fetch_pinned_get(DEFAULT_IPFILTER_ARCHIVE_URL)
        .await
        .map_err(|e| coded_ctx("security_http_request_failed", "HTTP request failed", e))?
        .error_for_status()
        .map_err(|e| coded_ctx("security_http_error", "HTTP error", e))?;
    if let Some(cl) = response.content_length() {
        if cl > MAX_RESPONSE_BYTES as u64 {
            return Err(coded(
                "security_response_too_large_content_length",
                "Response too large (Content-Length exceeds limit)",
            ));
        }
    }
    let bytes = {
        use futures::StreamExt;
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| {
                coded_ctx(
                    "security_failed_to_read_response",
                    "Failed to read response",
                    e,
                )
            })?;
            body.extend_from_slice(&chunk);
            if body.len() > MAX_RESPONSE_BYTES {
                return Err(coded("security_response_too_large", "Response too large"));
            }
        }
        body
    };

    let extracted = tokio::task::spawn_blocking(move || extract_ipfilter_from_zip(&bytes))
        .await
        .map_err(|e| {
            coded_ctx(
                "security_extraction_task_failed",
                "Extraction task failed",
                e,
            )
        })??;

    // Validate *before* anything on disk or in memory is touched. Without
    // this, a dead mirror serving an HTML error page (still a 200, so
    // `error_for_status` doesn't catch it) or a truncated/corrupted archive
    // would sail through straight to `atomic_write` + `ReloadIpFilter`,
    // which faithfully replaces the working filter with an empty one —
    // silently wiping out the user's protection while this command still
    // reports success. Counting real entries first means a bad response
    // can never overwrite a working ipfilter.dat.
    let (extracted, entry_count) = tokio::task::spawn_blocking(move || {
        let entry_count = count_valid_entries(&extracted, "dat");
        (extracted, entry_count)
    })
    .await
    .map_err(|e| {
        coded_ctx(
            "security_validation_task_failed",
            "Validation task failed",
            e,
        )
    })?;
    if entry_count == 0 {
        return Err(coded(
            "security_ipfilter_no_valid_entries",
            "Downloaded file does not contain any valid IP filter entries — keeping the existing filter",
        ));
    }

    let data_dir = crate::storage::paths::resolve_data_dir_with_app(app);
    tokio::fs::create_dir_all(&data_dir).await.map_err(|e| {
        coded_ctx(
            "security_failed_to_create_data_dir",
            "Failed to create data dir",
            e,
        )
    })?;
    let extracted = check_default_list(extracted, data_dir.clone(), !enable).await?;

    let filter_path = data_dir.join("ipfilter.dat");
    // Atomic, so a crash mid-save can't leave a partial ipfilter.dat that
    // would silently disable filtering on next start, and gated, so a manual
    // range edit still queued on the network task can't land the old list
    // over this one. Mirrors `commands/settings.rs::download_ipfilter`.
    {
        let path = filter_path.clone();
        tokio::task::spawn_blocking(move || {
            if enable {
                crate::network::write_ipfilter_dat_superseding(&path, &extracted)
            } else {
                crate::network::write_ipfilter_dat_updating(&path, &extracted)
            }
        })
            .await
            .map_err(|e| coded_ctx("security_save_task_failed", "Save task failed", e))?
            .map_err(|e| {
                coded_ctx(
                    "security_failed_to_write_ipfilter",
                    "Failed to write ipfilter.dat",
                    e,
                )
            })?;
    }
    note_ipfilter_installed(&data_dir, true).await;

    if enable {
        persist_ip_filter_enabled(state).await?;
    }
    let outcome = apply_ipfilter_reload(state, filter_path, enable).await;
    info!("Downloaded ipfilter.dat with {entry_count} entries ({outcome:?})");
    Ok(IpFilterApplyResult {
        outcome,
        entry_count,
    })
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
fn check_converted_ipfilter_size(canonical: &[u8]) -> Result<(), String> {
    if canonical.len() > MAX_IPFILTER_FILE_BYTES {
        return Err(coded_ctx(
            "security_ipfilter_too_large",
            "The converted filter is too large to store — keeping the existing filter",
            MAX_IPFILTER_FILE_BYTES / (1024 * 1024),
        ));
    }
    Ok(())
}

/// Record where the list just installed came from, for the automatic updates:
/// they only ever replace a list that came from the default URL.
pub(crate) async fn note_ipfilter_installed(data_dir: &std::path::Path, from_default: bool) {
    let dir = data_dir.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || {
        crate::ipfilter_update::note_installed(&dir, from_default)
    })
    .await;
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
/// The installed entry count is read first and shown, because "this replaces
/// the 245000 blocked ranges you have now" is the fact that makes an
/// unexpected prompt legible — a bare "allow this URL?" is a prompt people
/// dismiss by clicking through.
///
/// Returns false for a dismissed or closed dialog, so the working filter
/// survives anything short of an explicit yes.
async fn confirm_ipfilter_override(app: &crate::host::AppHandle, url: &str) -> bool {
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
    let standing = match installed {
        Some(count) => format!("This replaces the {count} blocked ranges you have now."),
        None => "You have no working IP filter installed at the moment.".to_string(),
    };
    crate::host::confirm(
        app,
        crate::host::Confirm::new(
            "Replace your IP filter?",
            format!(
                "Ember will download an IP filter from:\n\n{shown_url}\n\n{standing}\n\nContinue only if you asked for this update. A list that is empty, or that quietly omits the ranges you rely on, removes the protection you have."
            ),
            "Download and replace",
            "Cancel",
        ),
    )
    .await
}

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
) -> Result<IpFilterApplyResult, String> {
    info!("Updating IP filter from a user-supplied URL");

    // The shipped default is the same constant `download_and_load_ipfilter`
    // pulls from its own button, so routing it through here must not be more
    // onerous than pressing that. Everything else is an override, and the
    // request alone is not consent: a compromised renderer can call this with
    // any HTTPS URL it likes. The comparison is byte-exact on purpose — a
    // percent-escaped, case-shifted or trailing-slash spelling of the default
    // prompts rather than being waved through as "close enough".
    if url != DEFAULT_IPFILTER_ARCHIVE_URL && !confirm_ipfilter_override(&app, &url).await {
        warn!("Declining IP filter update: the native confirmation was not accepted");
        return Err(coded(
            "security_ipfilter_update_declined",
            "IP filter update cancelled",
        ));
    }

    let response = crate::security::fetch_pinned_get(&url)
        .await
        .map_err(|e| coded_ctx("security_http_request_failed", "HTTP request failed", e))?
        .error_for_status()
        .map_err(|e| coded_ctx("security_http_error", "HTTP error", e))?;
    if let Some(cl) = response.content_length() {
        if cl > MAX_RESPONSE_BYTES as u64 {
            return Err(coded(
                "security_response_too_large_content_length",
                "Response too large (Content-Length exceeds limit)",
            ));
        }
    }
    let bytes = {
        use futures::StreamExt;
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| {
                coded_ctx(
                    "security_failed_to_read_response",
                    "Failed to read response",
                    e,
                )
            })?;
            body.extend_from_slice(&chunk);
            if body.len() > MAX_RESPONSE_BYTES {
                return Err(coded("security_response_too_large", "Response too large"));
            }
        }
        body
    };

    let is_zip = bytes.len() >= 4
        && bytes[0] == 0x50
        && bytes[1] == 0x4B
        && bytes[2] == 0x03
        && bytes[3] == 0x04;
    let filter_bytes = if is_zip {
        info!("Detected zip archive, extracting ipfilter…");
        let zb = bytes;
        tokio::task::spawn_blocking(move || extract_ipfilter_from_zip(&zb))
            .await
            .map_err(|e| {
                coded_ctx(
                    "security_extraction_task_failed",
                    "Extraction task failed",
                    e,
                )
            })??
    } else {
        bytes
    };

    // Sniff P2B magic / URL suffix. Always counting as "dat" dropped
    // PeerGuardian binary downloads (zero text entries) and writing a
    // raw `.p2b` over `ipfilter.dat` would be lost on the next launch.
    let source = url.clone();
    let (filter_bytes, entry_count) = tokio::task::spawn_blocking(move || {
        let ext = sniff_ipfilter_ext(&filter_bytes, &source);
        let entry_count = count_valid_entries(&filter_bytes, ext);
        if entry_count == 0 {
            return Ok((filter_bytes, 0usize));
        }
        let filter_bytes = if ext == "p2b" {
            let canonical = canonicalize_p2b_to_dat(&filter_bytes).ok_or_else(|| {
                coded(
                    "security_ipfilter_no_valid_entries",
                    "Downloaded file does not contain any valid IP filter entries — keeping the existing filter",
                )
            })?;
            check_converted_ipfilter_size(&canonical)?;
            canonical
        } else {
            filter_bytes
        };
        Ok::<_, String>((filter_bytes, entry_count))
    })
    .await
    .map_err(|e| {
        coded_ctx(
            "security_validation_task_failed",
            "Validation task failed",
            e,
        )
    })??;
    // Counted before anything on disk or in memory is touched, so a response
    // that is not an IP filter can never be what replaces one. A dead mirror
    // serving an HTML error page still answers 200, and a truncated transfer
    // still writes cleanly — `atomic_write` plus `ReloadIpFilter` would
    // faithfully install either as an empty filter and report success, which
    // is indistinguishable from an attacker asking for the filter to be
    // switched off. Refusing here means the worst a bad payload achieves is
    // an error message over an untouched filter.
    if entry_count == 0 {
        return Err(coded(
            "security_ipfilter_no_valid_entries",
            "Downloaded file does not contain any valid IP filter entries — keeping the existing filter",
        ));
    }

    let data_dir = crate::storage::paths::resolve_data_dir_with_app(&app);
    tokio::fs::create_dir_all(&data_dir).await.map_err(|e| {
        coded_ctx(
            "security_failed_to_create_data_dir",
            "Failed to create data dir",
            e,
        )
    })?;
    // The default list is held to the same whichever way it is asked for.
    let filter_bytes = if url == DEFAULT_IPFILTER_ARCHIVE_URL {
        check_default_list(filter_bytes, data_dir.clone(), false).await?
    } else {
        filter_bytes
    };

    let filter_path = data_dir.join("ipfilter.dat");
    // Atomic and gated, as in `download_and_load_ipfilter`.
    {
        let path = filter_path.clone();
        tokio::task::spawn_blocking(move || {
            crate::network::write_ipfilter_dat_superseding(&path, &filter_bytes)
        })
            .await
            .map_err(|e| coded_ctx("security_save_task_failed", "Save task failed", e))?
            .map_err(|e| {
                coded_ctx(
                    "security_failed_to_write_ipfilter",
                    "Failed to write ipfilter.dat",
                    e,
                )
            })?;
    }
    // The default URL typed in counts as the default list.
    note_ipfilter_installed(&data_dir, url == DEFAULT_IPFILTER_ARCHIVE_URL).await;

    persist_ip_filter_enabled(&state).await?;
    let outcome = apply_ipfilter_reload(&state, filter_path, true).await;
    info!(
        "Downloaded IP filter from custom URL (zip={is_zip}, entries={entry_count}, outcome={outcome:?})"
    );
    Ok(IpFilterApplyResult {
        outcome,
        entry_count,
    })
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
    import_ipfilter_at_path(app, state, path).await.map(Some)
}

/// The shared import body. Deliberately not a `#[tauri::command]`: the picker
/// above owns authorization, and the extension/system-directory checks below
/// are a sanity pass on what the dialog returned, not a substitute for it.
#[cfg(feature = "desktop")]
async fn import_ipfilter_at_path(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    file_path: std::path::PathBuf,
) -> Result<IpFilterApplyResult, String> {
    let path = tokio::task::spawn_blocking(move || {
        let path = file_path;
        if !path.exists() {
            return Err(coded("security_file_does_not_exist", "File does not exist"));
        }
        let canonical = path
            .canonicalize()
            .map_err(|e| coded_ctx("security_invalid_path", "Invalid path", e))?;
        let blocked_segments: &[&str] = &[
            "windows",
            "program files",
            "program files (x86)",
            "programdata",
            ".ssh",
            ".gnupg",
            "etc",
            "usr",
            "bin",
            "sbin",
            "var",
            "root",
        ];
        for component in canonical.components() {
            if let std::path::Component::Normal(seg) = component {
                let seg_lower = seg.to_string_lossy().to_lowercase();
                if blocked_segments.contains(&seg_lower.as_str()) {
                    return Err(coded_ctx(
                        "security_cannot_import_system_dir",
                        "Cannot import from system directory",
                        canonical.display(),
                    ));
                }
            }
        }
        let extension = canonical
            .extension()
            .and_then(|extension| extension.to_str())
            .map(|extension| extension.to_ascii_lowercase());
        if !matches!(
            extension.as_deref(),
            Some("dat" | "txt" | "gz" | "zip" | "p2p" | "p2b")
        ) {
            return Err(coded(
                "security_invalid_ipfilter_file_type",
                "IP filter file must be a .dat, .txt, .gz, .zip, .p2p, or .p2b file",
            ));
        }
        Ok(canonical)
    })
    .await
    .map_err(|e| coded_ctx("security_task_failed", "Task failed", e))??;
    import_ipfilter_from(app, state, path).await
}

/// emberd: import an IP filter sent from the browser's computer. The upload
/// stays where it is until the next start, as a reload the network defers
/// still reads it from there.
#[ember_macros::command(server)]
pub async fn import_ipfilter_upload(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    upload: String,
) -> Result<IpFilterApplyResult, String> {
    let path = crate::server::uploads::uploaded(&upload)?;
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.to_ascii_lowercase());
    if !matches!(
        extension.as_deref(),
        Some("dat" | "txt" | "gz" | "zip" | "p2p" | "p2b")
    ) {
        return Err(coded(
            "security_invalid_ipfilter_file_type",
            "IP filter file must be a .dat, .txt, .gz, .zip, .p2p, or .p2b file",
        ));
    }
    import_ipfilter_from(app, state, path).await
}

/// The import itself, of a file already chosen: by the native picker on the
/// desktop, by the browser's own on emberd.
async fn import_ipfilter_from(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    path: std::path::PathBuf,
) -> Result<IpFilterApplyResult, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .unwrap_or_default();

    let (load_path, entry_count) = if ext == "gz" || ext == "zip" {
        let data_dir = crate::storage::paths::resolve_data_dir_with_app(&app);
        tokio::fs::create_dir_all(&data_dir).await.map_err(|e| {
            coded_ctx(
                "security_failed_to_create_data_dir",
                "Failed to create data dir",
                e,
            )
        })?;
        let dest = data_dir.join("ipfilter.dat");

        let src = path.clone();
        tokio::task::spawn_blocking(move || {
            let raw = std::fs::read(&src)
                .map_err(|e| coded_ctx("security_failed_to_read_file", "Failed to read file", e))?;
            let decompressed = if ext == "gz" {
                // Bound the decompressed output to MAX_RESPONSE_BYTES to
                // prevent a "zip bomb" — a small .gz that expands into
                // many GB. Without this cap a crafted file could exhaust
                // memory. We `take(MAX + 1)` and check against the cap so
                // we can distinguish "exactly the limit" from "overflowed".
                use flate2::read::GzDecoder;
                let decoder = GzDecoder::new(std::io::Cursor::new(&raw));
                let mut limited = decoder.take(MAX_RESPONSE_BYTES as u64 + 1);
                let mut out = Vec::new();
                limited.read_to_end(&mut out).map_err(|e| {
                    coded_ctx(
                        "security_failed_to_decompress_gz",
                        "Failed to decompress .gz file",
                        e,
                    )
                })?;
                if out.len() > MAX_RESPONSE_BYTES {
                    return Err(coded_ctx(
                        "security_decompressed_gz_too_large",
                        "Decompressed .gz file is too large",
                        format!(
                            "over {} MiB — refusing to load",
                            MAX_RESPONSE_BYTES / (1024 * 1024)
                        ),
                    ));
                }
                out
            } else {
                extract_ipfilter_from_zip(&raw)?
            };
            drop(raw);
            // Validate before this is ever written to ipfilter.dat — see
            // `download_and_load_ipfilter` for why a bad payload must never
            // reach `atomic_write` (which would otherwise faithfully
            // replace a working filter with an empty one).
            let entry_count = count_valid_entries(&decompressed, "dat");
            if entry_count == 0 {
                return Err(coded(
                    "security_ipfilter_no_valid_entries",
                    "Selected file does not contain any valid IP filter entries — keeping the existing filter",
                ));
            }
            // Atomic and gated, as in `download_and_load_ipfilter`. Already
            // inside spawn_blocking, so the blocking writer is fine here.
            crate::network::write_ipfilter_dat_superseding(&dest, &decompressed).map_err(|e| {
                coded_ctx(
                    "security_failed_to_write_ipfilter",
                    "Failed to write ipfilter.dat",
                    e,
                )
            })?;
            Ok::<(std::path::PathBuf, usize), String>((dest, entry_count))
        })
        .await
        .map_err(|e| coded_ctx("security_task_failed", "Task failed", e))??
    } else if ext == "p2b" {
        // The runtime loader dispatches by extension, but its durable startup
        // path is always `ipfilter.dat`. Convert binary PeerGuardian data here
        // so a deferred live reload still leaves restart-safe text on disk.
        let metadata = tokio::fs::metadata(&path).await.map_err(|e| {
            coded_ctx(
                "security_failed_to_stat_file",
                "Failed to read file metadata",
                e,
            )
        })?;
        if metadata.len() > MAX_RESPONSE_BYTES as u64 {
            return Err(coded_ctx(
                "security_ipfilter_file_too_large",
                "IP filter file is too large",
                format!(
                    "{} bytes exceeds the {} MiB limit",
                    metadata.len(),
                    MAX_RESPONSE_BYTES / (1024 * 1024)
                ),
            ));
        }
        let data_dir = crate::storage::paths::resolve_data_dir_with_app(&app);
        tokio::fs::create_dir_all(&data_dir).await.map_err(|e| {
            coded_ctx(
                "security_failed_to_create_data_dir",
                "Failed to create data dir",
                e,
            )
        })?;
        let dest = data_dir.join("ipfilter.dat");
        let src = path.clone();
        tokio::task::spawn_blocking(move || {
            let mut filter = IpFilter::new(true, false);
            let entry_count = match filter.load_from_file(&src) {
                Some(n @ 1..) => n,
                Some(0) => {
                    return Err(coded(
                        "security_ipfilter_no_valid_entries",
                        "Selected file does not contain any valid IP filter entries — keeping the existing filter",
                    ));
                }
                None => {
                    return Err(coded(
                        "security_ipfilter_no_valid_entries",
                        "Selected file does not contain any valid IP filter entries — keeping the existing filter",
                    ));
                }
            };
            let canonical = filter.canonical_dat_bytes();
            drop(filter);
            check_converted_ipfilter_size(&canonical)?;
            crate::network::write_ipfilter_dat_superseding(&dest, &canonical).map_err(|e| {
                coded_ctx(
                    "security_failed_to_write_ipfilter",
                    "Failed to write ipfilter.dat",
                    e,
                )
            })?;
            Ok::<(std::path::PathBuf, usize), String>((dest, entry_count))
        })
        .await
        .map_err(|e| coded_ctx("security_task_failed", "Task failed", e))??
    } else {
        // Unlike the .gz/.zip branch above (which decompresses into a
        // bounded buffer) and every other ipfilter-loading path in this
        // file (URL download, zip-from-URL), a plain .dat/.txt/.p2p local
        // file was passed straight through to `ReloadIpFilter` with no
        // size check at all — a user picking (or a compromised frontend
        // supplying) an arbitrarily large file would have it copied
        // wholesale into ipfilter.dat by the network-loop handler.
        // Enforce the same MAX_RESPONSE_BYTES cap here for consistency.
        let metadata = tokio::fs::metadata(&path).await.map_err(|e| {
            coded_ctx(
                "security_failed_to_stat_file",
                "Failed to read file metadata",
                e,
            )
        })?;
        if metadata.len() > MAX_RESPONSE_BYTES as u64 {
            return Err(coded_ctx(
                "security_ipfilter_file_too_large",
                "IP filter file is too large",
                format!(
                    "{} bytes exceeds the {} MiB limit",
                    metadata.len(),
                    MAX_RESPONSE_BYTES / (1024 * 1024)
                ),
            ));
        }
        // Validate before handing off to `ReloadIpFilter` — a file the user
        // picked by mistake (wrong content, empty, corrupted) must not be
        // allowed to clear the working filter. Bounded by the size check
        // above.
        let raw = tokio::fs::read(&path)
            .await
            .map_err(|e| coded_ctx("security_failed_to_read_file", "Failed to read file", e))?;
        let entry_count = tokio::task::spawn_blocking(move || count_valid_entries(&raw, &ext))
            .await
            .map_err(|e| {
                coded_ctx(
                    "security_validation_task_failed",
                    "Validation task failed",
                    e,
                )
            })?;
        if entry_count == 0 {
            return Err(coded(
                "security_ipfilter_no_valid_entries",
                "Selected file does not contain any valid IP filter entries — keeping the existing filter",
            ));
        }
        (path, entry_count)
    };
    persist_ip_filter_enabled(&state).await?;
    let outcome = apply_ipfilter_reload(&state, load_path, true).await;
    // A list the user picked is theirs: the automatic updates leave it alone
    // until the default list is installed again.
    if !matches!(outcome, IpFilterApplyOutcome::Failed) {
        note_ipfilter_installed(&crate::storage::paths::resolve_data_dir_with_app(&app), false).await;
    }
    info!("Imported IP filter with {entry_count} entries ({outcome:?})");
    Ok(IpFilterApplyResult {
        outcome,
        entry_count,
    })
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
    // Bound the pattern set so a runaway caller can't push an unbounded list
    // (each pattern is compiled and held in memory by the network task).
    if patterns.len() > 10_000 {
        return Err(coded(
            "security_too_many_patterns",
            "Too many anti-leech patterns (max 10000)",
        ));
    }
    if patterns.iter().any(|p| p.len() > 1024) {
        return Err(coded(
            "security_pattern_too_long",
            "Anti-leech pattern too long (max 1024 bytes)",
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
    if let Err(e) = state
        .network_tx
        .try_send(NetworkCommand::SetAntiLeechEnabled { enabled, tx })
    {
        let _ = tokio::task::spawn_blocking(move || {
            crate::storage::config::AppConfig::write_to_disk(
                &old_save_data.0,
                &old_save_data.1,
                &old_save_data.2,
            )
        })
        .await;
        return Err(coded_ctx("network_busy", "Network busy", e));
    }

    if let Err(e) = await_reply(
        rx,
        "security_failed_to_toggle_antileech",
        "Failed to toggle anti-leech filter",
    )
    .await?
    {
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
