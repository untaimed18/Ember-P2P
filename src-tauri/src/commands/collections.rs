use crate::app_state::AppState;
use crate::commands::errors::{bounded_send, coded, coded_ctx};
use crate::network::ed2k::collection::{Collection, CollectionFile};
use crate::network::ed2k::transfer::TransferFailureCode;
use crate::types::{Transfer, TransferDirection, TransferStatus};
use crate::host::Emitter;
#[cfg(feature = "desktop")]
use tauri_plugin_dialog::DialogExt;

const MAX_COLLECTION_FIELD_LEN: usize = 1024;
const MAX_COLLECTION_ENTRY_NAME_LEN: usize = 1024;

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionDownloadResult {
    pub queued_count: usize,
    pub skipped_count: usize,
    pub oversize_count: usize,
    pub failed_count: usize,
    /// Left alone because the Library has them.
    pub in_library_count: usize,
    /// The ones queued were added paused, as the setting asks.
    pub paused: bool,
}

/// Native picker path for Library. Selecting a file is an explicit user
/// authorization, so use the same bounded parser as OS file-association opens.
#[ember_macros::command(desktop)]
pub async fn pick_and_load_collection(app: crate::host::AppHandle) -> Result<Option<Collection>, String> {
    let selected = tokio::task::spawn_blocking(move || {
        app.dialog()
            .file()
            .add_filter("eMule Collection", &["emulecollection", "txt"])
            .blocking_pick_file()
            .map(|file| {
                file.into_path().map_err(|e| {
                    coded_ctx("collections_invalid_path", "Invalid collection path", e)
                })
            })
            .transpose()
    })
    .await
    .map_err(|e| coded_ctx("collections_dialog_task_failed", "Open dialog failed", e))??;
    let Some(selected) = selected else {
        return Ok(None);
    };
    crate::commands::deeplink::open_collection_file(selected.to_string_lossy().into_owned())
        .await
        .map(Some)
}

/// emberd: open a collection sent from the browser's computer.
#[ember_macros::command(server)]
pub async fn load_collection_upload(upload: String) -> Result<Collection, String> {
    let path = crate::server::uploads::uploaded(&upload)?;
    let loaded = crate::commands::deeplink::open_collection_file(path.to_string_lossy().into_owned()).await;
    crate::server::uploads::discard(&upload);
    loaded
}

/// emberd: a collection made from the Library, left for the browser to save
/// (`server::saved`), where the desktop app writes it to a path the user picks.
#[ember_macros::command(server)]
pub async fn create_collection_for_download(
    name: String,
    author: String,
    files: Vec<CollectionFile>,
    binary: bool,
) -> Result<String, String> {
    let collection = checked_collection(name, author, files)?;
    let file_name = format!(
        "{}.{}",
        crate::security::sanitize_filename(&collection.name),
        if binary { "emulecollection" } else { "txt" }
    );
    let bytes = tokio::task::spawn_blocking(move || collection_bytes(&collection, binary))
        .await
        .map_err(|e| coded_ctx("collections_save_task_failed", "Save task failed", e))??;
    Ok(crate::server::saved::offer(crate::server::saved::Content::Bytes(bytes), &file_name))
}

/// A collection's bytes in the chosen format.
fn collection_bytes(collection: &Collection, binary: bool) -> Result<Vec<u8>, String> {
    if binary {
        collection
            .to_binary_bytes()
            .map_err(|e| coded_ctx("collections_save_failed", "Failed to save", e))
    } else {
        Ok(collection.to_text_bytes().into_bytes())
    }
}

/// A collection of `files`, held to the limits its readers enforce.
fn checked_collection(name: String, author: String, files: Vec<CollectionFile>) -> Result<Collection, String> {
    if name.len() > MAX_COLLECTION_FIELD_LEN {
        return Err(coded_ctx(
            "collections_name_too_long",
            format!("Collection name exceeds {MAX_COLLECTION_FIELD_LEN} bytes"),
            MAX_COLLECTION_FIELD_LEN,
        ));
    }
    if author.len() > MAX_COLLECTION_FIELD_LEN {
        return Err(coded_ctx(
            "collections_author_too_long",
            format!("Collection author exceeds {MAX_COLLECTION_FIELD_LEN} bytes"),
            MAX_COLLECTION_FIELD_LEN,
        ));
    }
    // Mirror the cap on the binary loader (100k entries) and the
    // download-batch cap (200 entries) — the IPC create path was
    // unbounded, so a frontend bug or malicious bundle could push a
    // multi-million-entry vector. 100k is generous; the on-disk binary
    // loader will enforce the same cap on read-back.
    const MAX_COLLECTION_FILES: usize = 100_000;
    if files.len() > MAX_COLLECTION_FILES {
        return Err(coded_ctx(
            "collections_too_large",
            format!("Collection too large (max {MAX_COLLECTION_FILES} files)"),
            MAX_COLLECTION_FILES,
        ));
    }
    for file in &files {
        if file.name.trim().is_empty() {
            return Err(coded(
                "collections_empty_file_name",
                "Collection entries must have non-empty names",
            ));
        }
        if file.name.len() > MAX_COLLECTION_ENTRY_NAME_LEN {
            return Err(coded_ctx(
                "collections_file_name_too_long",
                format!("Collection entry name exceeds {MAX_COLLECTION_ENTRY_NAME_LEN} bytes"),
                MAX_COLLECTION_ENTRY_NAME_LEN,
            ));
        }
        if file.hash.len() != 32 || !file.hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(coded(
                "collections_invalid_file_hash",
                "Collection entries must use 32-character ED2K file hashes",
            ));
        }
        if !file.aich_hash.is_empty()
            && (file.aich_hash.len() != 40
                || !file.aich_hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(coded(
                "collections_invalid_aich_hash",
                "Collection AICH hashes must be 40-character hexadecimal SHA-1 roots",
            ));
        }
        if !file.ember_file_hash.is_empty()
            && crate::security::parse_ember_file_hash(Some(&file.ember_file_hash))
                .ok()
                .flatten()
                .is_none()
        {
            return Err(coded(
                "collections_invalid_ember_file_hash",
                "Collection Ember hashes must be 64-character hexadecimal BLAKE3 digests",
            ));
        }
    }
    Ok(Collection { name, author, files })
}

async fn create_collection_internal(
    name: String,
    author: String,
    files: Vec<CollectionFile>,
    output_path: String,
    binary: bool,
) -> Result<String, String> {
    let collection = checked_collection(name, author, files)?;
    let name = collection.name.clone();
    let path = std::path::PathBuf::from(&output_path);
    // Reject traversal on the *requested* path: `canonicalize` resolves `..`
    // away, so the same test on its output can never fire.
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(coded(
            "collections_output_path_no_parent_dir",
            "Output path must not contain '..' components",
        ));
    }

    // `canonicalize` hits the filesystem and can block (network drives, AV,
    // cloud-backed paths). This command is async, so run it on the blocking
    // pool instead of stalling the Tokio worker (and with it unrelated IPC).
    let canonical = {
        let path = path.clone();
        tokio::task::spawn_blocking(move || {
            path.canonicalize().or_else(|_| {
                if let Some(parent) = path.parent() {
                    parent
                        .canonicalize()
                        .map(|p| p.join(path.file_name().unwrap_or_default()))
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "invalid path",
                    ))
                }
            })
        })
        .await
        .map_err(|e| coded_ctx("collections_canonicalize_task", "Path resolution failed", e))?
        .map_err(|e| coded_ctx("collections_invalid_output_path", "Invalid output path", e))?
    };

    let ext = canonical
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase());
    if !matches!(ext.as_deref(), Some("emulecollection") | Some("txt")) {
        return Err(coded(
            "collections_output_invalid_extension",
            "Output file must have .emulecollection or .txt extension",
        ));
    }
    let write_path = canonical.clone();
    tokio::task::spawn_blocking(move || {
        let bytes = collection_bytes(&collection, binary)?;
        // The user picked the destination themselves, so no approved root
        // applies; keep the crash-safe atomic write.
        crate::security::atomic_write(&write_path, &bytes, false)
            .map_err(|e| coded_ctx("collections_save_failed", "Failed to save", e))?;
        Ok::<_, String>(())
    })
    .await
    .map_err(|e| coded_ctx("collections_save_task_failed", "Save task failed", e))??;
    Ok(format!(
        "Created collection '{name}' at {}",
        canonical.display()
    ))
}

/// Native save-dialog path for Library exports. Picking the destination in the
/// OS dialog *is* the user's authorization, so no shared/download-root policy
/// applies — mirrors `pick_and_load_collection`. Restricting it here only broke
/// exports to the desktop or documents folder.
#[ember_macros::command(desktop)]
pub async fn create_collection_with_dialog(
    app: crate::host::AppHandle,
    name: String,
    author: String,
    files: Vec<CollectionFile>,
    binary: bool,
) -> Result<Option<String>, String> {
    let extension = if binary { "emulecollection" } else { "txt" };
    let filter_name = if binary {
        "eMule Collection"
    } else {
        "ED2K Links"
    };
    let safe_name = crate::security::sanitize_filename(&name);
    let default_name = format!("{safe_name}.{extension}");
    let selected = tokio::task::spawn_blocking(move || {
        app.dialog()
            .file()
            .add_filter(filter_name, &[extension])
            .set_file_name(default_name)
            .blocking_save_file()
            .map(|file| {
                file.into_path().map_err(|e| {
                    coded_ctx("collections_invalid_output_path", "Invalid output path", e)
                })
            })
            .transpose()
    })
    .await
    .map_err(|e| coded_ctx("collections_dialog_task_failed", "Save dialog failed", e))??;
    let Some(selected) = selected else {
        return Ok(None);
    };
    create_collection_internal(name, author, files, selected.to_string_lossy().into_owned(), binary)
        .await
        .map(Some)
}

/// Whether the Library has a file with this ed2k hash that is really there. A
/// row outlives a file that went missing, or whose drive is unplugged, and
/// either is a reason to download it.
async fn library_has_copy(state: &AppState, hash: &str) -> bool {
    let copies: Vec<String> = {
        let index = state.local_index.read().await;
        index.files_with_hash(&hash.to_ascii_lowercase()).map(|file| file.path.clone()).collect()
    };
    for path in copies {
        if !crate::sharing::offline::is_offline(&path)
            && tokio::fs::try_exists(&path).await.unwrap_or(false)
        {
            return true;
        }
    }
    false
}

/// Queue a collection's files for download.
///
/// `collection_name`, when given, keeps the collection's folders: each file
/// finishes in a folder named after the collection, inside its category's
/// folder, and in the entry's own folders below that (`My Show/Season 1`).
/// Absent, every file finishes where any download does, as before. The folders
/// are cleaned before use (`category_folders::collection_segments`), so a
/// collection cannot name a place outside the download folder.
#[ember_macros::command]
pub async fn download_collection_files(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    files: Vec<CollectionFile>,
    collection_name: Option<String>,
) -> Result<CollectionDownloadResult, String> {
    if files.len() > 200 {
        return Err(coded(
            "collections_too_many_files",
            "Collection too large (max 200 files)",
        ));
    }
    // Before the lock: this asks the disk, and a network share that is down
    // would hold up every other download.
    let mut in_library = std::collections::HashSet::new();
    for file in &files {
        if library_has_copy(&state, &file.hash).await {
            in_library.insert(file.hash.clone());
        }
    }
    let _download_admission = state.download_admission.lock().await;
    // Mirror `start_download` (D16): reject collection entries that
    // exceed the user's `max_download_file_size_gib` cap up front, so
    // the batch path enforces the same policy as the single-file path.
    // `validate_settings` rejects `0`, so under normal flow the cap is
    // always active; the `> 0` guard is defense for hand-edited configs
    // that bypass validation.
    let (add_paused, max_dl_bytes) = {
        let config = state.config.read().await;
        let cap_gib = config.settings.max_download_file_size_gib;
        let cap_bytes = if cap_gib > 0 {
            (cap_gib as u64).saturating_mul(1024 * 1024 * 1024)
        } else {
            0
        };
        (config.settings.add_downloads_paused, cap_bytes)
    };
    let mut queued_count = 0usize;
    let mut skipped_count = 0usize;
    let mut oversize_count = 0usize;
    let mut failed_count = 0usize;
    let mut in_library_count = 0usize;
    let mut disk_answers = true;
    for file in files {
        // Deliberately no `file.size == 0` rejection: a zero-byte ed2k file is
        // a legitimate entry and `start_download` takes it, so dropping it here
        // made a collection containing one download incompletely while telling
        // the user nothing. `multi_source::run_inner` owns the policy for the
        // size either way — it completes a zero-byte transfer locally when the
        // hash is the empty-file MD4 and fails it with a named reason when it is
        // not, which is also the honest outcome for a binary collection entry
        // whose `FT_FILESIZE` tag was missing (the parser leaves those at 0 and
        // cannot tell them apart from a real empty file).
        if file.hash.is_empty()
            || file.name.trim().is_empty()
            || file.name.len() > MAX_COLLECTION_ENTRY_NAME_LEN
        {
            skipped_count += 1;
            tracing::debug!("Skipping collection entry: invalid name or hash");
            continue;
        }
        if file.hash.len() != 32 || hex::decode(&file.hash).is_err() {
            skipped_count += 1;
            tracing::debug!("Skipping collection entry '{}': invalid hash", file.name);
            continue;
        }
        if !file.aich_hash.is_empty()
            && (file.aich_hash.len() != 40
                || !file.aich_hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            skipped_count += 1;
            tracing::debug!("Skipping collection entry '{}': invalid AICH", file.name);
            continue;
        }
        // Before the size cap: a file that is here needs no download.
        if in_library.contains(&file.hash) {
            in_library_count += 1;
            continue;
        }
        if max_dl_bytes > 0 && file.size > max_dl_bytes {
            oversize_count += 1;
            tracing::debug!(
                "Skipping collection entry '{}': size {} exceeds configured cap {}",
                file.name,
                file.size,
                max_dl_bytes
            );
            continue;
        }
        let safe_name = crate::security::sanitize_filename(&file.name);
        let folder_segments = collection_name
            .as_deref()
            .map(|name| crate::storage::category_folders::collection_segments(name, &file.folder))
            .unwrap_or_default();
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let control = crate::sharing::manager::TransferControl::new();
        if add_paused {
            control.pause();
        }

        let expected_aich = match crate::security::parse_expected_aich(
            (!file.aich_hash.is_empty()).then_some(file.aich_hash.as_str()),
        ) {
            Ok(value) => value,
            Err(_) => {
                failed_count += 1;
                tracing::warn!(
                    "Skipping collection entry '{}': malformed AICH pin",
                    file.name
                );
                continue;
            }
        };

        // One that failed goes on from what it has, where it was going to. Asked
        // no further once the disk kept us waiting for the answer: each time
        // holds up every other download.
        if disk_answers {
            let asked = std::time::Instant::now();
            let revived = super::transfers::revive_failed_for_entry(
                &app,
                &state,
                &file.hash.to_ascii_lowercase(),
                file.size,
                expected_aich.as_deref(),
                add_paused,
            )
            .await;
            disk_answers =
                revived.is_some() || asked.elapsed() < super::transfers::FAILED_PARTIAL_CHECK_BUDGET;
            if revived == Some(true) {
                queued_count += 1;
                continue;
            }
        }

        // As a link's would be: a collection says nothing of who may have it.
        let friends_only = super::transfers::known_friends_only(&state, &file.hash).await;

        let transfer = Transfer {
            id: transfer_id.clone(),
            file_name: safe_name.clone(),
            file_hash: file.hash.clone(),
            peer_id: String::new(),
            peer_name: String::new(),
            direction: TransferDirection::Download,
            status: if add_paused {
                TransferStatus::Paused
            } else {
                TransferStatus::Searching
            },
            progress: 0.0,
            speed: 0,
            total_size: file.size,
            transferred: 0,
            completed_size: 0,
            started_at: chrono::Utc::now().timestamp(),
            failure_reason: None,
            failure_code: None,
            failure_kind: None,
            failure_stage: None,
            priority: "auto".to_string(),
            sources: 0,
            active_sources: 0,
            queued_sources: 0,
            queue_rank: None,
            last_seen_complete: None,
            last_received: None,
            health: crate::types::TransferHealth::Healthy,
            health_reason: None,
            health_code: None,
            stalled_since: None,
            category: String::new(),
            wait_time: 0,
            upload_time: 0,
            a4af_sources: 0,
            max_sources: 0,
            preview_priority: false,
            preview_ready: false,
            ember_sources: 0,
            client_software: String::new(),
            country_code: None,
            user_hash: None,
            ember_hash: None,
            expected_aich: expected_aich.clone(),
            // A collection's `eh=` digest is as untrusted as a pasted link's
            // and gets the same treatment (see `DeepLinkPreview::ember`): it
            // is never pinned. A wrong pin is only caught once the whole file
            // has downloaded and matched its ed2k hash, and then fails it for
            // good.
            ember_file_hash: None,
            completed_path: None,
            up_part_status: None,
            up_part_count: None,
            up_part_fill: None,
            up_peer_part_status: None,
            ember_verified: false,
            friends_only,
            browsable: None,
            friend_hash: None,
        };

        let (active_now, persisted_transfer) = {
            let mut mgr = state.transfer_manager.write().await;
            if let Some(existing_id) = mgr.pending_transfer_id_for_hash(&file.hash) {
                let existing = mgr.get_transfer(&existing_id);
                let existing_pin = existing.and_then(|transfer| transfer.expected_aich.clone());
                // A pin disagreeing with the queued transfer is a refusal: the
                // row already downloading is not the file being asked for.
                if expected_aich.is_some() && existing_pin != expected_aich {
                    failed_count += 1;
                } else {
                    skipped_count += 1;
                }
                continue;
            }
            if let Err(error) = super::transfers::ensure_pending_download_budget(&mgr, &[file.size])
            {
                tracing::warn!(
                    "Collection admission stopped at the aggregate pending-download budget: {error}"
                );
                failed_count += 1;
                continue;
            }
            // Before the download can start, let alone finish: completion
            // reads its folder from the route.
            if !folder_segments.is_empty() {
                crate::storage::category_folders::note_collection_folder(
                    &transfer_id,
                    folder_segments.clone(),
                );
            }
            let active_now = mgr.enqueue(transfer.clone());
            mgr.register_control(&transfer_id, control.clone());
            let persisted = mgr.get_transfer(&transfer_id).cloned().unwrap_or(transfer);
            (active_now, persisted)
        };
        if !folder_segments.is_empty() {
            // Beside the download's own row, so a restart finishes it in the
            // same folder. A failure costs only that: it finishes in its
            // category's folder after a restart instead.
            let (db, id, folder) = (state.db.clone(), transfer_id.clone(), folder_segments.join("/"));
            match tokio::task::spawn_blocking(move || db.set_transfer_collection_folder(&id, &folder)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!("Could not save the collection folder of {transfer_id}: {error}"),
                Err(error) => tracing::warn!("Could not save the collection folder of {transfer_id}: {error}"),
            }
        }
        if let Err(error) = super::transfers::persist_transfer(&state, &persisted_transfer).await {
            // The transfer has not reached the network worker yet. Remove the
            // transient manager entry so startup can never mistake a future
            // partial file for an orphan after a failed database write.
            let promoted = {
                let mut mgr = state.transfer_manager.write().await;
                mgr.remove(&transfer_id)
            };
            if !promoted.is_empty() {
                super::transfers::start_promoted_downloads(&state, &promoted).await;
            }
            tracing::warn!(
                "Skipping collection entry '{}': could not persist transfer before start: {error}",
                file.name
            );
            failed_count += 1;
            continue;
        }
        let _ = app.emit("transfer-started", &persisted_transfer);

        if active_now && !add_paused {
            if let Err(e) = bounded_send(
                &state.network_tx,
                crate::network::NetworkCommand::StartDownload {
                    file_hash: file.hash.clone(),
                    file_name: safe_name.clone(),
                    file_size: file.size,
                    peer_ip: String::new(),
                    peer_port: 0,
                    // Collection entries don't carry per-file source
                    // addresses; the network task handles full source
                    // discovery for each.
                    extra_sources: Vec::new(),
                    ember_file_hash: String::new(),
                    expected_aich: expected_aich.clone(),
                    transfer_id: transfer_id.clone(),
                    control: control.clone(),
                    friend_ember_hash: None,
                    discovery_only: false,
                },
            )
            .await
            {
                tracing::warn!(
                    "Failed to send StartDownload for collection entry '{}': {e}",
                    file.name
                );
                // Roll the just-enqueued (now active) transfer back to Failed
                // so it doesn't pin a download slot forever once the network
                // channel is gone. Persist + emit so the DB row and UI match
                // the in-memory state (mirrors `start_download`'s rollback).
                {
                    let mut mgr = state.transfer_manager.write().await;
                    let _ = mgr.fail(
                        &transfer_id,
                        TransferFailureCode::NetworkChannelUnavailable,
                        Some("permanent".to_string()),
                        None,
                    );
                }
                if let Some(failed) = {
                    let mgr = state.transfer_manager.read().await;
                    mgr.get_transfer(&transfer_id).cloned()
                } {
                    if let Err(persist_error) =
                        super::transfers::persist_transfer(&state, &failed).await
                    {
                        tracing::error!(
                            "Failed to persist collection network-start failure for {}: {persist_error}",
                            transfer_id
                        );
                    }
                    let _ = app.emit("transfer-failed", &failed);
                }
                failed_count += 1;
            } else {
                queued_count += 1;
            }
        } else {
            // Queued / add-paused: still run KAD+TCP+UDP discovery so sources
            // are ready when the download is promoted or resumed.
            if let Err(e) = bounded_send(
                &state.network_tx,
                crate::network::NetworkCommand::StartDownload {
                    file_hash: file.hash,
                    file_name: safe_name,
                    file_size: file.size,
                    peer_ip: String::new(),
                    peer_port: 0,
                    extra_sources: Vec::new(),
                    ember_file_hash: String::new(),
                    expected_aich: expected_aich.clone(),
                    transfer_id: transfer_id.clone(),
                    control,
                    discovery_only: true,
                    friend_ember_hash: None,
                },
            )
            .await
            {
                tracing::warn!(
                    "Failed to send discovery-only StartDownload for collection entry '{}': {e}",
                    file.name
                );
                {
                    let mut mgr = state.transfer_manager.write().await;
                    let _ = mgr.fail(
                        &transfer_id,
                        TransferFailureCode::NetworkChannelUnavailable,
                        Some("permanent".to_string()),
                        None,
                    );
                }
                if let Some(failed) = {
                    let mgr = state.transfer_manager.read().await;
                    mgr.get_transfer(&transfer_id).cloned()
                } {
                    if let Err(persist_error) =
                        super::transfers::persist_transfer(&state, &failed).await
                    {
                        tracing::error!(
                            "Failed to persist collection discovery-start failure for {}: {persist_error}",
                            transfer_id
                        );
                    }
                    let _ = app.emit("transfer-failed", &failed);
                }
                failed_count += 1;
            } else {
                queued_count += 1;
            }
        }
    }
    if skipped_count > 0 {
        tracing::warn!("Collection download: skipped {skipped_count} invalid entries");
    }
    if oversize_count > 0 {
        tracing::warn!(
            "Collection download: skipped {oversize_count} entries that exceed max_download_file_size_gib"
        );
    }
    Ok(CollectionDownloadResult {
        queued_count,
        skipped_count,
        oversize_count,
        failed_count,
        in_library_count,
        paused: add_paused && queued_count > 0,
    })
}
