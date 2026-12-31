use crate::host::{Emitter, Manager};
#[cfg(feature = "desktop")]
use tauri_plugin_dialog::DialogExt;
use tracing::{info, warn};

use crate::app_state::{AppState, LaunchSettings};
use crate::commands::errors::{coded, coded_ctx};
use crate::network::kad::bootstrap;
use crate::commands::security::IpFilterApplyOutcome;
use crate::network::NetworkCommand;
use crate::types::AppSettings;

const NODES_DAT_URL: &str = "https://upd.emule-security.org/nodes.dat";

#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsUpdateOutcome {
    Applied,
    RestartRequired,
    Deferred,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSettingsResult {
    pub outcome: SettingsUpdateOutcome,
    pub settings: AppSettings,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveApplyOutcome {
    Applied,
    Deferred,
    Failed,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodesDatDownloadResult {
    pub outcome: LiveApplyOutcome,
    pub parsed_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied_count: Option<usize>,
    pub byte_count: usize,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpFilterDownloadResult {
    pub outcome: LiveApplyOutcome,
    pub entry_count: usize,
    pub byte_count: usize,
}

pub(crate) fn persist_with_root_transaction(
    registry: std::sync::Arc<crate::security::filesystem::ApprovedRootRegistry>,
    configured_roots: &[String],
    explicit_additions: &[String],
    reapprovals: &[String],
    persist_settings: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut update = registry
        .prepare_update(configured_roots, explicit_additions, reapprovals)
        .map_err(|error| anyhow::anyhow!("prepare approved roots: {error}"))?;
    update
        .commit()
        .map_err(|error| anyhow::anyhow!("commit approved roots: {error}"))?;
    if let Err(save_error) = persist_settings() {
        if let Err(rollback_error) = update.rollback() {
            return Err(anyhow::anyhow!(
                "settings persistence failed: {save_error}; approved-root rollback also failed: {rollback_error}"
            ));
        }
        return Err(save_error);
    }
    if let Err(error) = update.finish() {
        tracing::warn!(
            "Settings and approved roots committed, but transaction journal cleanup was deferred: {error}"
        );
    }
    Ok(())
}

/// Fields persisted inside `AppSettings` but owned exclusively by backend
/// workflows. The frontend still receives them in `get_settings` so existing
/// setup/settings forms can round-trip one object, but `update_settings`
/// always restores these values from the authoritative in-memory config.
const BACKEND_OWNED_SETTINGS_FIELDS: &[&str] = &[
    // Written one friend at a time by `set_friend_overrides`. The Settings page
    // holds a copy from whenever it opened, and saving that back would undo a
    // change made since from the friend's card.
    "friend_overrides",
    // Written by `set_friend_status` from the Friends page, for the same
    // reason: a Settings page opened earlier would put the old one back.
    "friend_status",
    // Written by `set_ignored_members` from wherever a member is ignored.
    "ignored_members",
    // Written by `set_notice_muted` from the notice itself.
    "muted_notices",
    "shared_folders",
    "ember_releases_folder",
    "feed_share_folders",
    "previous_download_folders",
    "previous_completed_folders",
    "default_shared_folder_seeded",
    "folder_priorities",
    "pending_share_states",
    "pending_file_priorities",
    "pending_friends_only",
    "pending_folder_allowlists",
    "withheld_folder_files",
    "unopened_shares",
    "shared_folder_scan_cursors",
    // Historical one-shot marker; the overlay is now always on, but the
    // renderer still must not clear it (it would re-run the migration).
    "ember_default_on_migrated",
    "ember_native_enabled",
    // One-shot marker: cleared, a 10 chosen since would be raised again.
    "max_downloads_default_raised",
    // One-shot marker, written by `answer_silent_update_offer`: a Settings page
    // opened before the answer would otherwise ask again.
    "silent_update_offered",
    // No Settings control binds this: the field exists in `AppSettings` for
    // `config.json` only, so every renderer payload carrying it is an echo of
    // what `get_settings` handed out. Owning it here is what stops a
    // compromised webview from repointing friend registration — which POSTs
    // our public key, public IP and listening port to `/register` (see
    // `network::rendezvous`) — at a host of its choosing. Noise still prevents
    // impersonation, so the loss would be identity plus address disclosure and
    // a friend lookup that silently stops working, which is exactly the kind
    // of change no renderer needs to make.
    "rendezvous_url",
    // `config.json` only, like the URL above: the escape hatch back to a
    // separate QUIC socket is an operator's call, not the renderer's.
    "quic_shares_udp_port",
];

fn merge_renderer_settings(
    mut renderer: serde_json::Value,
    authoritative: &AppSettings,
) -> Result<AppSettings, String> {
    let renderer_object = renderer.as_object_mut().ok_or_else(|| {
        coded(
            "settings_invalid_update",
            "Settings update must be a JSON object",
        )
    })?;
    let authoritative_value = serde_json::to_value(authoritative).map_err(|error| {
        coded_ctx(
            "settings_serialize_failed",
            "Failed to prepare settings update",
            error,
        )
    })?;
    let authoritative_object = authoritative_value.as_object().ok_or_else(|| {
        coded(
            "settings_serialize_failed",
            "Failed to prepare settings update",
        )
    })?;
    for field in BACKEND_OWNED_SETTINGS_FIELDS {
        if let Some(value) = authoritative_object.get(*field) {
            renderer_object.insert((*field).to_string(), value.clone());
        } else {
            renderer_object.remove(*field);
        }
    }
    let mut merged: AppSettings = serde_json::from_value(renderer).map_err(|error| {
        coded_ctx(
            "settings_invalid_update",
            "Settings update is invalid",
            error,
        )
    })?;
    // The webview is never sent the keys this build does not know, so any it
    // names are its own invention, and the ones on disk come from memory.
    merged.extra = authoritative.extra.clone();
    Ok(merged)
}

/// Download roots the OS picker handed us this session.
///
/// Changing the download folder grants the sandbox a new root and redirects
/// every future download and `.part` file, so — exactly as with shared folders
/// — the path has to come from a native picker rather than from whatever string
/// the renderer submits. Session-scoped and tiny: a user picks a download
/// folder once, if ever.
fn picked_download_roots() -> &'static std::sync::Mutex<Vec<Vec<String>>> {
    static PICKED: std::sync::OnceLock<std::sync::Mutex<Vec<Vec<String>>>> =
        std::sync::OnceLock::new();
    PICKED.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Remembered in the same normalized form the change check below compares in,
/// so a path can never be authorized and then fail to match itself.
///
/// Also called by the eMule import for the incoming folder it read from an
/// eMule folder the user picked, which is the same provenance one step removed.
pub(crate) fn remember_picked_download_root(path: &std::path::Path) {
    const MAX_REMEMBERED: usize = 16;
    let key = normalized_path_components(path);
    let mut picked = picked_download_roots()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if picked.contains(&key) {
        return;
    }
    if picked.len() >= MAX_REMEMBERED {
        picked.remove(0);
    }
    picked.push(key);
}

/// Prove a newly chosen download folder can hold a download before it is saved.
///
/// Creates the two subfolders every download needs and writes, syncs and removes
/// a probe file in `Temp`, which is where a `.part` goes. The folder picker
/// happily returns a folder the user cannot write (root-owned, read-only
/// mount), and nothing else checks until a download starts, where the failure
/// used to surface only as a retry loop with no mention of the folder.
pub(crate) fn probe_download_folder_writable(folder: &std::path::Path) -> std::io::Result<()> {
    for sub in ["Temp", "Downloads"] {
        std::fs::create_dir_all(folder.join(sub))?;
    }
    probe_writable(&folder.join("Temp"))
}

/// Write, sync and remove a probe file in `dir`. Named so that no walk of a
/// shared folder ever lists it. Blocking.
fn probe_writable(dir: &std::path::Path) -> std::io::Result<()> {
    use std::io::Write;
    let probe = dir.join(format!(".ember-write-probe-{:016x}.tmp", rand::random::<u64>()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .and_then(|mut file| {
            file.write_all(b"ember")?;
            file.sync_all()
        });
    let removed = std::fs::remove_file(&probe);
    written?;
    removed
}

fn download_root_was_picked(path: &std::path::Path) -> bool {
    let key = normalized_path_components(path);
    picked_download_roots()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&key)
}

/// Media players the OS picker handed us this session.
///
/// The same provenance rule as the download folder, for a stronger reason:
/// that one names a directory Ember will write to, this one names a program
/// Ember will *execute*. A renderer that could set it freely could run any
/// binary on the machine with our environment, which is the whole reason the
/// path has to come from a dialog the renderer can neither draw nor dismiss.
fn picked_preview_players() -> &'static std::sync::Mutex<Vec<Vec<String>>> {
    static PICKED: std::sync::OnceLock<std::sync::Mutex<Vec<Vec<String>>>> =
        std::sync::OnceLock::new();
    PICKED.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

fn remember_picked_preview_player(path: &std::path::Path) {
    const MAX_REMEMBERED: usize = 8;
    let key = normalized_path_components(path);
    let mut picked = picked_preview_players()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if picked.contains(&key) {
        return;
    }
    if picked.len() >= MAX_REMEMBERED {
        picked.remove(0);
    }
    picked.push(key);
}

fn preview_player_was_picked(path: &std::path::Path) -> bool {
    let key = normalized_path_components(path);
    picked_preview_players()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&key)
}

/// Decide whether an incoming `reapprove_download_root` flag may be honored.
///
/// Re-approval re-captures the identity of whatever object currently sits at
/// the configured download path. That is the only way back for a root revoked
/// because the user genuinely moved or reconnected the folder, and it is also
/// exactly what an attacker wants after swapping a junction or a removable
/// drive in underneath it. The flag itself arrives over IPC from a renderer
/// that could set it on any save, so the flag cannot be the authorization —
/// provenance is. Either this session's own picker produced that exact path,
/// or the user answers a dialog the renderer can neither draw nor dismiss.
///
/// Fails closed: a dismissed dialog, a closed window, or a panicked dialog
/// thread all leave the root revoked, which keeps downloads failing rather
/// than granting the sandbox to an unverified object.
async fn download_root_reapproval_authorized(
    app: &crate::host::AppHandle,
    registry: std::sync::Arc<crate::security::filesystem::ApprovedRootRegistry>,
    download_folder: &str,
) -> bool {
    if download_folder.is_empty() {
        return false;
    }
    // On emberd only a folder the operator allows: a restored backup can put
    // any path here.
    if !crate::commands::share_browser::operator_allows(std::path::Path::new(download_folder)) {
        warn!("Ignoring reapprove_download_root: the download folder is outside what emberd's config allows");
        return false;
    }
    // Picking the folder in the OS dialog *is* the user's authorization, and
    // it is the flow the Settings page steers people through, so the common
    // recovery never sees a second prompt.
    if download_root_was_picked(std::path::Path::new(download_folder)) {
        return true;
    }
    let folder = download_folder.to_string();
    let prompt = format!(
        "Ember no longer recognises the folder at:\n\n{}\n\nRe-approve it only if you moved this folder or reconnected the drive yourself. If something else was put at this path, re-approving gives Ember's downloads access to whatever is there now. If you keep it blocked, downloads can't be saved until you choose a download folder in Settings → Transfers.",
        elide_for_dialog(download_folder)
    );
    // An absent root keeps its record (`build_next` retains it on `NotFound`)
    // and a root whose identity still matches needs no grant, so neither is
    // worth a prompt. That is the ordinary case: almost every save that
    // carries the flag finds the root intact.
    let pending = tokio::task::spawn_blocking(move || {
        let path = std::path::Path::new(&folder);
        std::fs::symlink_metadata(path).is_ok() && registry.verify_root(path).is_err()
    })
    .await;
    match pending {
        // Withholding the grant rather than deferring to the persistence
        // closure's own repeat of the same test: if the path changes between
        // the two, "nothing was pending" would otherwise become a silent
        // re-approval of whatever appeared in between.
        Ok(false) => false,
        Ok(true) => {
            let approved = crate::host::confirm(
                app,
                crate::host::Confirm::new("Re-approve download folder?", prompt, "Re-approve", "Keep blocked"),
            )
            .await;
            if !approved {
                warn!(
                    "Ignoring reapprove_download_root: the download folder was not chosen with the native picker this session and the re-approval prompt was declined"
                );
            }
            approved
        }
        Err(error) => {
            warn!("Ignoring reapprove_download_root: confirmation task failed: {error}");
            false
        }
    }
}

/// Shorten a string for a native dialog body.
///
/// Dialog text is not scrollable on every platform, so a pathological value —
/// a 2048-byte URL, a deeply nested path — can push the buttons off screen or
/// bury the part the user is supposed to read. Keeps the head, where the
/// scheme and host or the drive and first folders live.
///
/// Shared with the IP-filter override prompt in `commands::security`, so the
/// two security confirmations cannot be made unreadable by different means.
pub(crate) fn elide_for_dialog(value: &str) -> String {
    const MAX_DIALOG_CHARS: usize = 180;
    if value.chars().count() <= MAX_DIALOG_CHARS {
        return value.to_string();
    }
    let head: String = value.chars().take(MAX_DIALOG_CHARS).collect();
    format!("{head}…")
}

/// Open a trusted native directory picker for the download folder.
///
/// Mirrors `pick_shared_folder`: the renderer never gets to name the path that
/// will be authorized. The selection is returned only so the Settings form and
/// the setup wizard can display it before the user saves.
#[ember_macros::command(desktop)]
pub async fn pick_download_folder(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    title: Option<String>,
) -> Result<Option<String>, String> {
    let dialog_title = super::picker_title(title, "Choose where downloads are saved");
    if window.label() != "main" {
        return Err(coded(
            "settings_download_folder_picker_failed",
            "The download folder can only be chosen from the main window",
        ));
    }
    let picker_app = app.clone();
    let selected = tokio::task::spawn_blocking(move || {
        picker_app
            .dialog()
            .file()
            .set_title(dialog_title)
            .blocking_pick_folder()
            .map(|folder| {
                folder.into_path().map_err(|error| {
                    coded_ctx(
                        "settings_download_folder_picker_failed",
                        "Invalid selected folder",
                        error,
                    )
                })
            })
            .transpose()
    })
    .await
    .map_err(|error| {
        coded_ctx(
            "settings_download_folder_picker_failed",
            "Folder picker failed",
            error,
        )
    })??;

    let Some(path) = selected else {
        return Ok(None);
    };
    remember_picked_download_root(&path);
    Ok(Some(path.to_string_lossy().into_owned()))
}

/// Open a trusted native file picker for the external media player.
///
/// Answers the half of the Preview report that the AppImage fix did not: there
/// was no way to say which player to use, only the system's handler for the
/// file type.
///
/// Mirrors [`pick_download_folder`] — the renderer never names the path that
/// gets authorized, and the selection is returned only so the Settings form
/// can show it before the user saves. Restricted to the main window for the
/// same reason.
#[ember_macros::command(desktop)]
pub async fn pick_preview_player(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    title: Option<String>,
    filter: Option<String>,
) -> Result<Option<String>, String> {
    let dialog_title = super::picker_title(title, "Choose a media player for Preview");
    #[cfg(target_os = "windows")]
    let filter_name = super::picker_title(filter, "Programs");
    #[cfg(not(target_os = "windows"))]
    let _ = filter;
    if window.label() != "main" {
        return Err(coded(
            "settings_preview_player_picker_failed",
            "The media player can only be chosen from the main window",
        ));
    }
    let picker_app = app.clone();
    let selected = tokio::task::spawn_blocking(move || {
        let dialog = picker_app
            .dialog()
            .file()
            .set_title(dialog_title);
        // Filtered on Windows only. There an executable *is* its extension, so
        // the filter is a real help; on Linux the thing to pick has no
        // extension at all (`/usr/bin/mpv`) and a filter would hide every valid
        // answer.
        //
        // Note the check below requires a regular file, so a macOS `.app`
        // bundle is refused rather than accepted. That is deliberate while
        // macOS is not a bundle target: `launch_with_player` spawns the path
        // directly, and a bundle needs `open -a`. Supporting bundles means
        // teaching both ends, not just loosening this guard.
        #[cfg(target_os = "windows")]
        let dialog = dialog.add_filter(filter_name, &["exe", "com", "bat", "cmd"]);
        dialog
            .blocking_pick_file()
            .map(|file| {
                file.into_path().map_err(|error| {
                    coded_ctx(
                        "settings_preview_player_picker_failed",
                        "Invalid selected player",
                        error,
                    )
                })
            })
            .transpose()
    })
    .await
    .map_err(|error| {
        coded_ctx(
            "settings_preview_player_picker_failed",
            "Player picker failed",
            error,
        )
    })??;

    let Some(path) = selected else {
        return Ok(None);
    };
    // Preview refuses to start a player from a network location, so accepting
    // one here would only produce a setting that is silently ignored. The
    // lexical check runs first so a UNC path is refused without being opened.
    let not_local = || {
        coded(
            "settings_preview_player_not_local",
            "Choose a media player installed on this device, not on a network location",
        )
    };
    if !crate::network::ed2k::preview::player_path_is_local(&path) {
        return Err(not_local());
    }
    // A directory would spawn nothing; catching it here means the Settings
    // form never shows a path that Preview would then quietly ignore.
    if !path.is_file() {
        return Err(coded(
            "settings_preview_player_not_a_file",
            "That is not a program",
        ));
    }
    // The launch's own validator: a local-looking path that links onto a
    // share, or cannot be resolved, is ignored by Preview.
    if !crate::network::ed2k::preview::player_is_usable(&path) {
        return Err(not_local());
    }
    remember_picked_preview_player(&path);
    Ok(Some(path.to_string_lossy().into_owned()))
}

pub(crate) fn normalized_path_components(path: &std::path::Path) -> Vec<String> {
    use std::path::{Component, Prefix};
    path.components()
        .map(|component| {
            // `canonicalize` spells a drive `\\?\C:` and a share
            // `\\?\UNC\host\share`, where a picker or a typed path says `C:`
            // and `\\host\share`: one folder either way.
            let value = match component {
                Component::Prefix(prefix) => match prefix.kind() {
                    Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => format!("{}:", drive as char),
                    Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                        format!(r"\\{}\{}", server.to_string_lossy(), share.to_string_lossy())
                    }
                    _ => component.as_os_str().to_string_lossy().into_owned(),
                },
                _ => component.as_os_str().to_string_lossy().into_owned(),
            };
            if cfg!(target_os = "windows") {
                value.to_ascii_lowercase()
            } else {
                value
            }
        })
        .collect()
}

pub(crate) fn shared_paths_overlap(a: &std::path::Path, b: &std::path::Path) -> bool {
    let a = normalized_path_components(a);
    let b = normalized_path_components(b);
    a == b || (a.len() < b.len() && b.starts_with(&a)) || (b.len() < a.len() && a.starts_with(&b))
}

/// Take `folder`, already off the shared folders, aside for when it may be
/// shared again ([`AppSettings::unopened_shares`]), with a copy of the lists
/// that say which of its files are. The lists themselves stay: a folder around
/// it or in it can be shared all the same, and they keep out of that one what
/// they kept out of this.
#[cfg_attr(not(feature = "server"), allow(dead_code))]
pub(crate) fn set_share_aside(settings: &mut AppSettings, folder: String) {
    let key = crate::search::index::normalize_path_key(&folder);
    let inside = |lists: &std::collections::HashMap<String, Vec<String>>| {
        lists
            .iter()
            .filter(|(listed, _)| crate::commands::sharing::path_key_covers(&key, listed))
            .map(|(listed, files)| (listed.clone(), files.clone()))
            .collect()
    };
    let aside = crate::types::UnopenedShare {
        allowlists: inside(&settings.pending_folder_allowlists),
        withheld: inside(&settings.withheld_folder_files),
        folder,
    };
    settings.unopened_shares.retain(|share| crate::search::index::normalize_path_key(&share.folder) != key);
    settings.unopened_shares.push(aside);
}

/// Share again those of [`AppSettings::unopened_shares`] that `allowed` lets,
/// as they were shared. Whether there were any.
pub(crate) fn take_shares_back(settings: &mut AppSettings, allowed: impl Fn(&str) -> bool) -> bool {
    let (back, still): (Vec<_>, Vec<_>) =
        std::mem::take(&mut settings.unopened_shares).into_iter().partition(|share| allowed(&share.folder));
    settings.unopened_shares = still;
    if back.is_empty() {
        return false;
    }
    for share in back {
        // Lists still there, or made since, say it as it is now.
        for (folder, list) in share.allowlists {
            settings.pending_folder_allowlists.entry(folder).or_insert(list);
        }
        for (folder, list) in share.withheld {
            settings.withheld_folder_files.entry(folder).or_insert(list);
        }
        if !settings.shared_folders.contains(&share.folder) {
            settings.shared_folders.push(share.folder);
        }
    }
    settings.shared_folders = dedupe_overlapping_shared_folders(std::mem::take(&mut settings.shared_folders)).0;
    true
}

/// Drop exact duplicates and nested children, preferring the shorter (parent)
/// path. Used on config load so an older build that allowed overlapping
/// `shared_folders` does not wipe the whole config on upgrade validation.
///
/// Returns `(deduped, changed)` where `changed` is true when any entry was
/// removed or replaced relative to the input order/contents.
pub(crate) fn dedupe_overlapping_shared_folders(folders: Vec<String>) -> (Vec<String>, bool) {
    let original = folders.clone();
    let mut kept: Vec<String> = Vec::with_capacity(folders.len());
    for folder in folders {
        let path = std::path::Path::new(&folder);
        let comps = normalized_path_components(path);
        let mut skip = false;
        kept.retain(|existing| {
            let existing_path = std::path::Path::new(existing);
            if !shared_paths_overlap(existing_path, path) {
                return true;
            }
            let existing_comps = normalized_path_components(existing_path);
            if existing_comps == comps {
                // Exact duplicate: keep the earlier entry.
                skip = true;
                true
            } else if existing_comps.len() < comps.len() {
                // Existing is a parent of the new path: drop the child.
                skip = true;
                true
            } else {
                // New path is a parent of an existing child: prefer the parent.
                false
            }
        });
        if !skip {
            kept.push(folder);
        }
    }
    let changed = kept != original;
    (kept, changed)
}

/// The shared folders as stored, less any listed twice in two spellings.
///
/// Each keeps the string it was approved under and is never resolved here. A
/// save used to store what each folder resolved to, so one that had been
/// replaced by a junction or symlink was read as "the old folder removed, its
/// target added": the target was approved without anyone being asked, and the
/// limits on a partial share went with the old name. Left as it is, such a
/// folder fails its identity check and waits for the user to re-approve it.
fn without_repeated_folders(folders: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    folders
        .into_iter()
        .filter(|folder| seen.insert(normalized_path_components(std::path::Path::new(folder))))
        .collect()
}

/// Where a shared folder led when it was approved, or its own path when it has
/// no approval. From memory: a folder swapped since is not followed, and a
/// network share is not contacted.
fn approved_form(folder: &str) -> std::path::PathBuf {
    crate::security::filesystem::approved_roots()
        .ok()
        .and_then(|registry| registry.recorded_canonical(folder))
        .map_or_else(|| std::path::PathBuf::from(folder), std::path::PathBuf::from)
}

/// Whether the shared folder `shared` is `resolved`, holds it or sits inside
/// it, by its own spelling or by the folder it was approved as: one listed
/// through a link, a mapped drive or a short name is still that folder.
pub(crate) fn shared_folder_overlaps(shared: &str, resolved: &std::path::Path) -> bool {
    shared_paths_overlap(std::path::Path::new(shared), resolved)
        || shared_paths_overlap(&approved_form(shared), resolved)
}

/// Whether the shared folder `shared` was approved as `resolved`, however it
/// is spelled.
pub(crate) fn shared_folder_is(shared: &str, resolved: &std::path::Path) -> bool {
    normalized_path_components(&approved_form(shared)) == normalized_path_components(resolved)
}

/// The shared folders a save may approve without asking: only the release
/// folder, which Ember makes itself inside the download folder. Every other
/// shared folder is added, and approved, by the sharing commands.
fn approved_by_save(settings: &AppSettings, added_shared_folders: &[String]) -> Vec<String> {
    added_shared_folders
        .iter()
        .filter(|folder| is_release_share_folder(settings, folder))
        .cloned()
        .collect()
}

/// Whether two folder settings name different folders.
fn folder_changed(new: &str, old: &str) -> bool {
    normalized_path_components(std::path::Path::new(new)) != normalized_path_components(std::path::Path::new(old))
}

/// Check the folders chosen for finished and for unfinished files where they or
/// the download folder changed from `old`, and make one that is the default
/// place the default. Blocking: it resolves the folders.
fn settle_own_folders(settings: &mut AppSettings, old: &AppSettings) -> Result<(), String> {
    use std::path::{Path, PathBuf};
    let base_changed = folder_changed(&settings.download_folder, &old.download_folder);
    let completed_changed = folder_changed(&settings.completed_folder, &old.completed_folder);
    let temp_changed = folder_changed(&settings.temp_folder, &old.temp_folder);
    if !base_changed && !completed_changed && !temp_changed {
        return Ok(());
    }
    let real = |path: &Path| {
        normalized_path_components(&path.canonicalize().unwrap_or_else(|_| path.to_path_buf()))
    };
    let base = PathBuf::from(&settings.download_folder);
    if !settings.temp_folder.is_empty() {
        let temp = PathBuf::from(&settings.temp_folder);
        if real(&temp) == real(&base) {
            settings.temp_folder.clear();
        } else if temp_changed {
            // Refused as a system folder otherwise, which says nothing to
            // someone who made one of that name for just this.
            if temp.file_name().is_some_and(|name| name.eq_ignore_ascii_case("Temp")) {
                return Err(coded(
                    "settings_temp_folder_named_temp",
                    "Ember makes its own Temp folder inside the one you choose. Choose the folder that holds it",
                ));
            }
            check_chosen_folder(&settings.temp_folder)?;
        }
    }
    if settings.completed_folder.is_empty() {
        return Ok(());
    }
    let completed = PathBuf::from(&settings.completed_folder);
    let place = real(&completed);
    if place == real(&base.join("Downloads")) {
        settings.completed_folder.clear();
        return Ok(());
    }
    if place == real(&base) {
        return Err(coded(
            "settings_finished_folder_is_download_folder",
            "Finished files need a folder other than the download folder itself",
        ));
    }
    // What is in these is kept out of the Library, or swept, or private.
    let kept_apart = settings.download_roots().into_iter().any(|root| {
        [
            "Temp",
            crate::sharing::feed_downloads::FEEDS_DIR,
            crate::network::chat_attach::CHAT_FILES_DIR,
            crate::network::ember::xfer::CHANNEL_FILES_DIR,
            crate::release_share::FOLDER_NAME,
        ]
        .iter()
        .any(|name| place.starts_with(&real(&Path::new(&root).join(name))))
    });
    if kept_apart {
        return Err(coded(
            "settings_finished_folder_private",
            "Ember keeps other files in that folder. Choose another one for finished files",
        ));
    }
    if completed_changed {
        check_chosen_folder(&settings.completed_folder)?;
    }
    Ok(())
}

/// The download folder's own checks, for a folder just chosen for finished or
/// for unfinished files. Blocking.
fn check_chosen_folder(folder: &str) -> Result<(), String> {
    validate_download_folder(folder)?;
    if crate::sharing::room_library::overlaps_download_folder(std::path::Path::new(folder)) {
        return Err(coded(
            "settings_download_folder_room_library",
            "That folder is in a room library, or is inside or around one, so the room could see \
             what is downloaded",
        ));
    }
    Ok(())
}

/// The shared folders that wait to be approved again and that this save would
/// approve with a folder for downloads: one just chosen, or approved again, by
/// `reapprove`. Approvals are kept by path, so the share would be offered with
/// nobody asked. Each with whether it is the one for finished files, which is
/// the only one worth asking about. Blocking.
fn waiting_shares_to_be_approved(
    settings: &AppSettings,
    old: &AppSettings,
    reapprove: &[String],
    approved: &dyn Fn(&str) -> bool,
) -> Vec<(String, bool)> {
    let approving: Vec<(std::path::PathBuf, bool)> = [
        (&settings.download_folder, &old.download_folder, false),
        (&settings.completed_folder, &old.completed_folder, true),
        (&settings.temp_folder, &old.temp_folder, false),
    ]
    .into_iter()
    .filter(|(new, old, _)| !new.is_empty() && (folder_changed(new, old) || reapprove.contains(new)))
    .map(|(new, _, finished)| (std::path::PathBuf::from(new), finished))
    .collect();
    settings
        .shared_folders
        .iter()
        .filter_map(|shared| {
            let same: Vec<bool> = approving
                .iter()
                .filter(|(folder, _)| {
                    !folder_changed(shared, &folder.to_string_lossy())
                        || folder.canonicalize().is_ok_and(|real| shared_folder_is(shared, &real))
                })
                .map(|(_, finished)| *finished)
                .collect();
            // One that is not there cannot be approved, and keeps its record.
            (!same.is_empty() && std::fs::symlink_metadata(shared).is_ok() && !approved(shared))
                .then(|| (shared.clone(), same.contains(&true)))
        })
        .collect()
}

/// Keep `shared` on the list with nothing in it offered, whatever its own list
/// and those of folders in it said. What they named stays in the Library, as
/// not shared.
fn withhold_share(settings: &mut AppSettings, shared: &str) {
    let mut named: Vec<String> = Vec::new();
    for lists in [&mut settings.pending_folder_allowlists, &mut settings.withheld_folder_files] {
        lists.retain(|listed, entries| {
            let inside = crate::security::path_within_dir(listed, shared);
            if inside {
                named.append(entries);
            }
            !inside
        });
    }
    named.sort();
    named.dedup();
    let key = crate::search::index::normalize_path_key(shared);
    if !named.is_empty() {
        settings.withheld_folder_files.insert(key.clone(), named);
    }
    settings.pending_folder_allowlists.insert(key, Vec::new());
}

/// What sharing the finished downloads of a changed download folder takes.
#[derive(Debug, PartialEq, Eq)]
struct DownloadsShare {
    /// The new folder for finished files, canonical.
    folder: String,
    /// It is offered whole. Otherwise it is listed with nothing offered, so
    /// finished downloads stay in the Library as files not shared.
    offered: bool,
    /// It was there already, so what is in it, or saved there by something
    /// else, may be the user's own.
    existed: bool,
    /// It lies in a shared folder already, or around one, or cannot be shared,
    /// and is not listed. Only what is not offered has to come along.
    covered: bool,
    /// The folders that would stop being shared, files there already included:
    /// `covered`, and there on disk.
    takes_off: Vec<String>,
    /// Shared folders inside it, which go on being offered where it is not.
    /// `normalize_path_key` forms.
    shares_inside: Vec<String>,
    /// Folders in it that are not offered, as `normalize_path_key` forms: the
    /// ones the user unshared in the old one, a category's for example.
    unshared: Vec<String>,
    /// The share this one takes the place of: the old `Downloads`, empty.
    replaces: Option<String>,
    /// Shared folders inside a folder chosen for finished files, as listed,
    /// which it takes in: shared folders may not overlap. Each goes on being
    /// offered as it was, by its own list or by this one's.
    absorbs: Vec<String>,
    /// Those of them that wait to be approved again, and are not offered.
    lapsed: Vec<String>,
}

/// The share of finished downloads that is to follow a changed folder for them,
/// with what the user unshared in it. `None` when the folder did not change,
/// when the old one was in no shared folder, and when the new one cannot be in
/// one, or is and nothing was unshared. Creates nothing. Blocking.
///
/// Ember shares that folder itself on a new install, and says so where the
/// download folder is chosen. Left on the old one, finished downloads were in
/// the Library until a restart and then in no shared folder. `approved` says
/// whether a shared folder's approval holds.
fn downloads_share_to_follow(
    settings: &AppSettings,
    old: &AppSettings,
    approved: &dyn Fn(&str) -> bool,
) -> Option<DownloadsShare> {
    use std::path::{Path, PathBuf};
    let (finished, finished_before) = (settings.download_folders().finished(), old.download_folders().finished());
    let changed = !settings.download_folder.is_empty()
        && !old.download_folder.is_empty()
        && normalized_path_components(&finished.dir) != normalized_path_components(&finished_before.dir);
    if !changed {
        return None;
    }
    let finished_before_direct = finished_before.is_direct();
    let before = finished_before.dir;
    let before_parts = normalized_path_components(&before);
    let was_listed = settings.shared_folders.iter().any(|shared| {
        [PathBuf::from(shared), approved_form(shared)]
            .iter()
            .any(|folder| before_parts.starts_with(&normalized_path_components(folder)))
    });
    let completed = finished.dir.clone();
    if !was_listed {
        return None;
    }
    let resolved = finished.root.canonicalize().and_then(|root| {
        if finished.is_direct() {
            // Picked by name, so where it leads is what was picked. Asked
            // about even when empty: it is the user's, for more than Ember.
            std::fs::read_dir(&root)?;
            return Ok((root, true));
        }
        match std::fs::symlink_metadata(&completed) {
            // The save makes it, before it approves it.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok((root.join("Downloads"), false)),
            Err(error) => Err(error),
            // The save approves this folder without asking for it by name, so
            // it has to be the one inside, not wherever a link of its name leads.
            Ok(_) => {
                let folder = completed.canonicalize()?;
                if folder.parent() == Some(root.as_path()) {
                    Ok((folder, true))
                } else {
                    Err(std::io::Error::other("it is a link to another folder"))
                }
            }
        }
    });
    let (folder, existed) = match resolved {
        Ok(resolved) => resolved,
        Err(error) => {
            warn!("Finished downloads in {} are not shared: {error}", completed.display());
            return None;
        }
    };
    // Back from a folder the user chose, not offered, to one inside it: shared,
    // or not, as it was all along. Offered, what was unshared in it since has
    // to come along, as below.
    let was_offered = settings.share_completed_downloads
        && crate::sharing::indexer::AllowlistOffers::new(&settings.pending_folder_allowlists)
            .offers_folder(&before.to_string_lossy());
    if finished_before_direct
        && !was_offered
        && normalized_path_components(&folder)
            .starts_with(&normalized_path_components(&before.canonicalize().unwrap_or_else(|_| before.clone())))
    {
        return None;
    }
    let data_dir = crate::storage::paths::resolve_data_dir();
    let data_dir = data_dir.canonicalize().unwrap_or(data_dir);
    let overlapping: Vec<&String> = settings
        .shared_folders
        .iter()
        .filter(|shared| shared_folder_overlaps(shared, &completed) || shared_folder_overlaps(shared, &folder))
        .collect();
    // The usual case for a chosen folder: the system's Downloads, with Ember's
    // own folder and what is shared of it inside. One waiting to be approved
    // again is taken in with nothing offered, as that approves it.
    let folder_parts = normalized_path_components(&folder);
    let absorbs: Vec<String> = if finished.is_direct()
        && overlapping.iter().all(|shared| {
            let real = normalized_path_components(&approved_form(shared));
            real.len() > folder_parts.len() && real.starts_with(&folder_parts)
        }) {
        overlapping.iter().map(|shared| shared.to_string()).collect()
    } else {
        Vec::new()
    };
    let lapsed: Vec<String> = absorbs.iter().filter(|shared| !approved(shared)).cloned().collect();
    let covered = !overlapping.is_empty() && absorbs.is_empty();
    // In no shared folder and not to be one. A download that lands there is
    // offered all the same until the next start, so what was unshared still has
    // to come along.
    let refused = !covered
        && (settings.shared_folders.len() - absorbs.len() >= MAX_SHARED_FOLDERS
            || shared_paths_overlap(&folder, &data_dir)
            || crate::sharing::path_has_sensitive_component(&folder)
            || crate::sharing::room_library::overlaps_download_folder(&folder));
    if refused {
        warn!("Finished downloads in {} are not shared: that folder cannot be", folder.display());
    }
    use crate::search::index::normalize_path_key;
    let lists = &settings.pending_folder_allowlists;
    // The old folder in every spelling a list can have it in: its own, and that
    // of a share listed through a link or a mapped drive.
    let old_spellings: Vec<PathBuf> = std::iter::once(before.clone())
        .chain(before.canonicalize().ok())
        .chain(settings.shared_folders.iter().filter_map(|shared| {
            let real = normalized_path_components(&approved_form(shared));
            let below = before_parts.strip_prefix(real.as_slice())?;
            Some(below.iter().fold(PathBuf::from(shared), |path, part| path.join(part)))
        }))
        .collect();
    let offers = crate::sharing::indexer::AllowlistOffers::new(lists);
    let mut offered = settings.share_completed_downloads
        && old_spellings.iter().all(|path| offers.offers_folder(&path.to_string_lossy()));
    let new_key = normalize_path_key(&folder.to_string_lossy());
    let old_keys: Vec<String> =
        old_spellings.iter().map(|path| normalize_path_key(&path.to_string_lossy())).collect();
    let mut unshared: Vec<String> = lists
        .keys()
        // One in the new place already, inside the one left, stands as it is.
        .filter(|listed| !(finished_before_direct && crate::security::path_within_dir(listed, &new_key)))
        .filter_map(|listed| old_keys.iter().find_map(|old| listed.strip_prefix(old.as_str())))
        .filter(|below| below.starts_with(std::path::MAIN_SEPARATOR))
        .map(|below| format!("{new_key}{below}"))
        .collect();
    unshared.sort();
    unshared.dedup();
    let mut takes_off = Vec::new();
    if covered || refused {
        // Only what is offered at the new place now has to be restricted. A
        // list of its own where the one around it already withholds would hide
        // finished downloads from the scan, which reads the shared folder's.
        let now = crate::sharing::indexer::AllowlistOffers::new(lists);
        let offers_in = |key: &str| now.offers(&format!("{key}{}x", std::path::MAIN_SEPARATOR));
        unshared.retain(|key| offered && offers_in(key));
        offered |= !offers_in(&new_key);
        if offered && unshared.is_empty() {
            return None;
        }
        takes_off = if refused {
            Vec::new()
        } else if !offered {
            existed.then(|| folder.to_string_lossy().into_owned()).into_iter().collect()
        } else {
            unshared.iter().filter(|key| Path::new(key).is_dir()).cloned().collect()
        };
    }
    // Not the folder itself: on its own list it would be offered whole.
    let shares_inside = settings
        .shared_folders
        .iter()
        .map(|shared| normalize_path_key(shared))
        .filter(|key| {
            !shared_folder_paths_equal(key, &new_key) && crate::security::path_within_dir(key, &new_key)
        })
        .collect();
    // Not with something unshared in it, which goes with its listing while a
    // download can still finish there. Nor where the old folder lies inside the
    // new one: the next start puts a download folder that is the system's own
    // back to `Ember` inside it.
    let before_is_empty = offered
        && unshared.is_empty()
        && !before_parts.starts_with(&normalized_path_components(&finished.root))
        && match std::fs::read_dir(&before) {
            Ok(mut entries) => entries.next().is_none(),
            Err(error) => error.kind() == std::io::ErrorKind::NotFound && Path::new(&old.download_folder).is_dir(),
        }
        // A folder the user chose is theirs to take off the list, and the
        // download folder's own `Downloads` is where finished files go again
        // once the choice is taken back.
        && !finished_before_direct
        && !finished.is_direct();
    let replaces = settings
        .shared_folders
        .iter()
        .find(|shared| before_is_empty && normalized_path_components(Path::new(shared)) == before_parts)
        .cloned();
    let folder = folder.to_string_lossy().into_owned();
    let covered = covered || refused;
    Some(DownloadsShare {
        folder,
        offered,
        existed,
        covered,
        takes_off,
        shares_inside,
        unshared,
        replaces,
        absorbs,
        lapsed,
    })
}

impl DownloadsShare {
    /// What to ask first: files that were there already would become shared, or
    /// stop being so.
    fn question(&self) -> Option<SaveQuestion> {
        if self.covered {
            (!self.takes_off.is_empty()).then(|| SaveQuestion::KeepDownloadsShared(self.takes_off.clone()))
        } else {
            (self.offered && self.existed).then(|| SaveQuestion::ShareDownloads(self.folder.clone()))
        }
    }

    /// The share as that was answered. `None` to leave everything as it is.
    fn answered(self, yes: bool) -> Option<Self> {
        match self.covered {
            true => (!yes).then_some(self),
            false => Some(Self { offered: yes, ..self }),
        }
    }

    fn apply(&self, settings: &mut AppSettings) {
        if !self.covered {
            if let Some(empty) = &self.replaces {
                settings.shared_folders.retain(|folder| folder != empty);
            }
            settings.shared_folders.retain(|folder| !self.absorbs.contains(folder));
            settings.shared_folders.push(self.folder.clone());
        }
        // An empty list offers nothing of its folder; one the user unshares in
        // the Library gets the same.
        if !self.offered {
            let key = crate::search::index::normalize_path_key(&self.folder);
            settings.pending_folder_allowlists.insert(key, self.shares_inside.clone());
        }
        // Under an empty list they are covered, and one of their own would hide
        // what is saved there from the scan, which reads the folder's alone.
        for folder in self.unshared.iter().filter(|_| self.offered) {
            settings.pending_folder_allowlists.insert(folder.clone(), Vec::new());
        }
        for shared in self.lapsed.iter().filter(|_| !self.covered) {
            withhold_share(settings, shared);
        }
    }
}

/// The folder finished downloads go to, and the key of its list, when it has
/// a list of its own that does not offer the folder: from when sharing finished
/// downloads was off or declined, or unshared in the Library. Blocking.
fn downloads_listed_unshared(settings: &AppSettings) -> Option<(String, String)> {
    let completed = settings.download_folders().finished().dir;
    let resolved = completed.canonicalize().unwrap_or_else(|_| completed.clone());
    let lists = &settings.pending_folder_allowlists;
    let key = [&resolved, &completed]
        .into_iter()
        .map(|path| crate::search::index::normalize_path_key(&path.to_string_lossy()))
        .find(|key| lists.contains_key(key))?;
    let folder = resolved.to_string_lossy().into_owned();
    (!crate::sharing::indexer::AllowlistOffers::new(lists).offers_folder(&key)).then_some((folder, key))
}

/// The folder finished downloads go to, when it is not shared though Ember
/// shared it at first: the download folder was changed before a save took the
/// share along. Someone who took it off the shared list, or unshared it, has done
/// so to the first one, so that being shared still is what tells the two apart.
/// Blocking.
pub(crate) fn unshared_downloads_folder(settings: &AppSettings) -> Option<String> {
    use std::path::Path;
    if cfg!(feature = "server") || !settings.share_completed_downloads || settings.download_folder.is_empty() {
        return None;
    }
    // A folder chosen for finished files took the share along or was asked
    // about when it was chosen.
    if !settings.completed_folder.is_empty() {
        return None;
    }
    let seeded = Path::new(&crate::types::default_download_folder()).join("Downloads");
    let completed = Path::new(&settings.download_folder).join("Downloads");
    let still_listed = settings
        .shared_folders
        .iter()
        .any(|shared| shared_folder_paths_equal(shared, &seeded.to_string_lossy()));
    let still_offered = crate::sharing::indexer::AllowlistOffers::new(&settings.pending_folder_allowlists)
        .offers_folder(&seeded.to_string_lossy());
    (still_listed
        && still_offered
        && !settings.shared_folders.iter().any(|shared| shared_folder_overlaps(shared, &completed))
        && completed.is_dir())
    .then(|| completed.to_string_lossy().into_owned())
}

/// What a save did to the release folder (`release_share`), for once it is
/// written: the folder it was, and where its files go now.
pub(crate) struct ReleaseFolderChange {
    from: std::path::PathBuf,
    /// `None` when both settings are off, or no download folder is left.
    to: Option<std::path::PathBuf>,
}

/// Keep the release folder (`release_share`) in the shared folders exactly
/// while one of its settings is on, inside the download folder: added when
/// one turns on, moved with the download folder, taken back when both are off.
///
/// Runs once a changed download folder has passed its provenance check, since
/// following it means creating the folder there. A folder already listed is
/// not touched on disk while it stays where it is, so a save goes through with
/// the download folder offline (an unplugged drive, a share that is down), and
/// one that cannot follow a move stays where it was until a later save can.
/// One an existing shared folder already contains is shared through that one
/// and is not listed again, since shared folders may not overlap.
pub(crate) async fn sync_release_share_folder(settings: &mut AppSettings) -> Result<Option<ReleaseFolderChange>, String> {
    use std::path::PathBuf;
    let listed = std::mem::take(&mut settings.ember_releases_folder);
    let wanted_at = crate::release_share::wanted(settings)
        .then(|| crate::release_share::folder_in(&settings.download_folder))
        .flatten();
    let desired = match wanted_at {
        None => None,
        Some(at) if !listed.is_empty() && shared_folder_paths_equal(&at.to_string_lossy(), &listed) => {
            Some(PathBuf::from(&listed))
        }
        Some(at) => {
            let download_folder = PathBuf::from(&settings.download_folder);
            let created = tokio::task::spawn_blocking(move || {
                let folder = crate::release_share::create(&at)?;
                // The save approves this folder without asking, so it has to
                // be the one Ember makes, not wherever a link of its name leads.
                let own = folder.parent() == Some(download_folder.canonicalize()?.as_path())
                    && folder
                        .file_name()
                        .is_some_and(|name| name.eq_ignore_ascii_case(crate::release_share::FOLDER_NAME));
                if own {
                    Ok(folder)
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("{} is a link to another folder", at.display()),
                    ))
                }
            })
            .await
            .map_err(|e| coded_ctx("settings_transaction_task_failed", "Save failed", e))?;
            match created {
                Ok(folder) => Some(folder),
                Err(error) if listed.is_empty() => {
                    return Err(coded_ctx(
                        "settings_release_folder_failed",
                        "Could not create the Ember releases folder",
                        error,
                    ));
                }
                Err(error) => {
                    tracing::warn!(
                        "Release sharing: the Ember releases folder could not follow the download folder ({error}); it stays at {listed}"
                    );
                    Some(PathBuf::from(&listed))
                }
            }
        }
    };
    let mut change = None;
    if !listed.is_empty()
        && !desired
            .as_ref()
            .is_some_and(|folder| shared_folder_paths_equal(&folder.to_string_lossy(), &listed))
    {
        settings.shared_folders.retain(|folder| !shared_folder_paths_equal(folder, &listed));
        change = Some(ReleaseFolderChange { from: PathBuf::from(&listed), to: desired.clone() });
    }
    if let Some(folder) = desired {
        let covered = settings
            .shared_folders
            .iter()
            .any(|shared| shared_folder_overlaps(shared, &folder));
        if !covered {
            // Canonical, as the sharing commands store every other folder.
            settings.shared_folders.push(folder.to_string_lossy().into_owned());
        } else if listed.is_empty() || change.is_some() {
            // Shared through the one around it, which can be shared in part,
            // as the system's Downloads with finished files in it often is.
            offer_in_listed_folder(settings, &folder);
        }
        settings.ember_releases_folder = crate::commands::share_browser::display_fs_path(&folder);
    }
    Ok(change)
}

/// Put `folder` on the list of the shared folder around it when that one is
/// shared in part and does not offer it.
pub(crate) fn offer_in_listed_folder(settings: &mut AppSettings, folder: &std::path::Path) {
    let folder = folder.to_string_lossy();
    let lists = &mut settings.pending_folder_allowlists;
    if crate::sharing::indexer::AllowlistOffers::new(lists).offers_folder(&folder) {
        return;
    }
    let around = lists
        .iter_mut()
        .filter(|(listed, _)| crate::security::path_within_dir(&folder, listed))
        .max_by_key(|(listed, _)| listed.len());
    if let Some((_, entries)) = around {
        entries.push(crate::search::index::normalize_path_key(&folder));
    }
}

/// Whether `path` is the release folder the settings keep shared, which only
/// the release-sharing settings may add or take away.
pub(crate) fn is_release_share_folder(settings: &AppSettings, path: &str) -> bool {
    !settings.ember_releases_folder.is_empty() && shared_folder_paths_equal(path, &settings.ember_releases_folder)
}

/// Whether `path` is a feed folder Ember shares for a feed whose files are
/// shared, which only that feed's switch may add or take away.
pub(crate) fn is_feed_share_folder(settings: &AppSettings, path: &str) -> bool {
    settings
        .feed_share_folders
        .iter()
        .any(|folder| shared_folder_paths_equal(path, folder))
}

fn shared_folder_paths_equal(a: &str, b: &str) -> bool {
    crate::search::index::normalize_path_key(a).trim_end_matches(['/', '\\'])
        == crate::search::index::normalize_path_key(b).trim_end_matches(['/', '\\'])
}

fn shared_folder_changes(
    old_folders: &[String],
    new_folders: &[String],
) -> (Vec<String>, Vec<String>) {
    let removed = old_folders
        .iter()
        .filter(|old| {
            !new_folders
                .iter()
                .any(|new| shared_folder_paths_equal(old, new))
        })
        .cloned()
        .collect();
    let added = new_folders
        .iter()
        .filter(|new| {
            !old_folders
                .iter()
                .any(|old| shared_folder_paths_equal(old, new))
        })
        .cloned()
        .collect();
    (removed, added)
}

fn prune_removed_shared_folder_state(
    settings: &mut AppSettings,
    removed_folders: &[String],
    active_folders: &[String],
) {
    if removed_folders.is_empty() {
        return;
    }
    let is_under_removed_root = |path: &str| {
        removed_folders.iter().any(|root| {
            crate::security::path_within_dir(path, root)
                && !active_folders
                    .iter()
                    .any(|active| crate::security::path_within_dir(path, active))
        })
    };

    settings
        .folder_priorities
        .retain(|folder, _| !is_under_removed_root(folder));
    settings
        .pending_share_states
        .retain(|path, _| !is_under_removed_root(path));
    settings
        .pending_file_priorities
        .retain(|path, _| !is_under_removed_root(path));
    settings
        .pending_friends_only
        .retain(|path| !is_under_removed_root(path));
    settings
        .pending_folder_allowlists
        .retain(|folder, _| !is_under_removed_root(folder));
    settings
        .withheld_folder_files
        .retain(|folder, _| !is_under_removed_root(folder));
    settings
        .shared_folder_scan_cursors
        .retain(|folder, _| !is_under_removed_root(folder));
}

#[ember_macros::command]
pub async fn get_settings(state: crate::host::State<'_, AppState>) -> Result<AppSettings, String> {
    let config = state.config.read().await;
    Ok(config.settings.clone())
}

#[ember_macros::command]
pub fn get_launch_settings(state: crate::host::State<'_, AppState>) -> LaunchSettings {
    state.launch_settings.clone()
}

/// This computer's network interfaces, for the one Settings keeps Ember on.
#[ember_macros::command]
pub async fn list_network_interfaces() -> Vec<crate::net_bind::NetworkInterface> {
    crate::host::async_runtime::spawn_blocking(crate::net_bind::list)
        .await
        .unwrap_or_default()
}

/// Whether the interface Ember is kept on is there, for the main window's
/// notice.
#[ember_macros::command]
pub fn get_network_binding() -> crate::net_bind::BindingStatus {
    crate::net_bind::status()
}

/// Upper bounds for IPC inputs. These exist to prevent a malicious/buggy
/// frontend from pushing multi-megabyte blobs through the Tauri bridge, which
/// would bloat `config.json`, block the async runtime on serialize, and
/// potentially exhaust memory. Values are deliberately generous vs. normal use.
const MAX_PATH_LEN: usize = 4 * 1024;
pub(crate) const MAX_SHARED_FOLDERS: usize = 512;
const MAX_URL_LEN: usize = 2 * 1024;
const MAX_FILENAME_CLEANUPS_LEN: usize = 16 * 1024;
use crate::bandwidth::MAX_CONFIGURED_SPEED_BPS;
use crate::network::ed2k::sources::MIN_SOURCES_PER_FILE;

/// Refuse another shared folder once there are as many as Ember takes.
pub(crate) fn room_for_shared_folder(settings: &AppSettings) -> Result<(), String> {
    if settings.shared_folders.len() < MAX_SHARED_FOLDERS {
        return Ok(());
    }
    Err(coded_ctx(
        "settings_too_many_shared_folders",
        format!("Too many shared folders (max {MAX_SHARED_FOLDERS})"),
        MAX_SHARED_FOLDERS,
    ))
}

/// Longest download category name, in characters; the menu and the filter chip
/// show it whole.
const DOWNLOAD_CATEGORY_MAX_CHARS: usize = 40;
const MAX_DOWNLOAD_CATEGORIES: usize = 32;
/// The category values the Transfers page ships with. A user category of the
/// same name would be one filter shown twice.
const BUILTIN_DOWNLOAD_CATEGORIES: [&str; 7] =
    ["None", "Audio", "Video", "Image", "Archive", "Document", "Program"];

/// The user's download categories, cleaned: invisible and control characters
/// dropped, whitespace collapsed, names cut to length, and empty, built-in and
/// case-insensitively repeated names removed, keeping the first of each.
fn normalize_download_categories(names: &[String]) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for name in names {
        let visible: String = name
            .chars()
            .filter(|c| !crate::security::is_invisible_or_bidi_control_pub(*c))
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let collapsed = visible.split_whitespace().collect::<Vec<_>>().join(" ");
        let cut: String = collapsed.chars().take(DOWNLOAD_CATEGORY_MAX_CHARS).collect();
        let cleaned = cut.trim_end();
        if cleaned.is_empty() {
            continue;
        }
        let folded = cleaned.to_lowercase();
        let taken = BUILTIN_DOWNLOAD_CATEGORIES.iter().any(|b| b.to_lowercase() == folded)
            || kept.iter().any(|k| k.to_lowercase() == folded);
        if taken {
            continue;
        }
        kept.push(cleaned.to_string());
        if kept.len() == MAX_DOWNLOAD_CATEGORIES {
            break;
        }
    }
    kept
}

/// The category folders kept: one per category that exists — a built-in other
/// than `None`, or one of `categories` — each folder cleaned by
/// `category_folders::normalize_folder`, and none whose folder cleans to
/// nothing. Removing a category therefore drops its folder with it.
fn normalize_download_category_folders(
    folders: &std::collections::BTreeMap<String, String>,
    categories: &[String],
) -> std::collections::BTreeMap<String, String> {
    folders
        .iter()
        .filter(|(category, _)| {
            (BUILTIN_DOWNLOAD_CATEGORIES.contains(&category.as_str()) && category.as_str() != "None")
                || categories.iter().any(|name| name == *category)
        })
        .filter_map(|(category, folder)| {
            crate::storage::category_folders::normalize_folder(folder)
                .map(|folder| (category.clone(), folder))
        })
        .collect()
}

/// The category sharing choices kept: one per category that exists, as for
/// the folders, and only the choices there are. Removing a category drops its
/// choice with it.
fn normalize_download_category_sharing(
    sharing: &std::collections::BTreeMap<String, String>,
    categories: &[String],
) -> std::collections::BTreeMap<String, String> {
    use crate::types::{CATEGORY_SHARING_FRIENDS, CATEGORY_SHARING_OFF};
    sharing
        .iter()
        .filter(|(category, _)| {
            (BUILTIN_DOWNLOAD_CATEGORIES.contains(&category.as_str()) && category.as_str() != "None")
                || categories.iter().any(|name| name == *category)
        })
        .filter(|(_, choice)| choice.as_str() == CATEGORY_SHARING_FRIENDS || choice.as_str() == CATEGORY_SHARING_OFF)
        .map(|(category, choice)| (category.clone(), choice.clone()))
        .collect()
}

fn clamp_assign<T: Ord + Copy>(value: &mut T, min: T, max: T) -> bool {
    let clamped = (*value).clamp(min, max);
    if clamped != *value {
        *value = clamped;
        true
    } else {
        false
    }
}

/// Clamp out-of-range numerics and reset invalid enum strings so a hand-edited
/// or downgraded `config.json` can load without wiping every setting. Returns
/// whether any field was changed. Call before [`validate_settings`] on load;
/// remaining failures (paths, nickname, etc.) still trigger backup+defaults.
pub(crate) fn soft_repair_settings(settings: &mut AppSettings) -> bool {
    use crate::network::kad::types::{DEFAULT_TCP_PORT, DEFAULT_UDP_PORT};

    let mut changed = false;

    let profile = settings.spam_filter_profile.trim().to_ascii_lowercase();
    if profile != "relaxed" && profile != "balanced" && profile != "aggressive" {
        settings.spam_filter_profile = "balanced".to_string();
        changed = true;
    } else if profile != settings.spam_filter_profile {
        settings.spam_filter_profile = profile;
        changed = true;
    }

    let close_behavior = settings.close_to_tray_behavior.trim().to_ascii_lowercase();
    if close_behavior != "ask" && close_behavior != "tray" && close_behavior != "exit" {
        settings.close_to_tray_behavior = "ask".to_string();
        changed = true;
    } else if close_behavior != settings.close_to_tray_behavior {
        settings.close_to_tray_behavior = close_behavior;
        changed = true;
    }

    let never_shared = crate::sharing::never_shared::repair(&settings.never_shared_extensions);
    if never_shared != settings.never_shared_extensions {
        settings.never_shared_extensions = never_shared;
        changed = true;
    }

    // A file-offer setting this build does not offer is kept: it may be a
    // later build's, and it acts as "nobody" until that build runs again.
    let offers = settings.channel_file_offers.trim().to_ascii_lowercase();
    if !crate::types::channel_file_offers_storable(&offers) {
        settings.channel_file_offers = crate::types::CHANNEL_FILE_OFFERS_EVERYONE.to_string();
        changed = true;
    } else if offers != settings.channel_file_offers {
        settings.channel_file_offers = offers;
        changed = true;
    }

    // A policy this build does not offer is kept: it may be a later build's,
    // and it acts as "ask" until that build runs again.
    let dm_policy = settings.room_dm_policy.trim().to_ascii_lowercase();
    if !crate::types::room_dm_policy_storable(&dm_policy) {
        settings.room_dm_policy = crate::types::ROOM_DM_POLICY_ASK.to_string();
        changed = true;
    } else if dm_policy != settings.room_dm_policy {
        settings.room_dm_policy = dm_policy;
        changed = true;
    }

    // Past the attachment size cap the ceiling means nothing, and a hand-edited
    // config with an absurd value should read as "accept everything a friend can
    // send", not overflow the byte arithmetic that compares against it.
    if settings.chat_attachment_auto_accept_mb > crate::types::CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB {
        settings.chat_attachment_auto_accept_mb = crate::types::CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB;
        changed = true;
    }

    let disappear = crate::types::normalize_chat_disappear_secs(settings.chat_disappear_secs);
    if disappear != settings.chat_disappear_secs {
        settings.chat_disappear_secs = disappear;
        changed = true;
    }

    // A hand-edited or damaged entry is repaired or dropped, not a reason to
    // reset every other setting.
    let overrides = normalize_friend_overrides(settings.friend_overrides.clone());
    if overrides != settings.friend_overrides {
        settings.friend_overrides = overrides;
        changed = true;
    }
    if let Some(members) = &settings.ignored_members {
        let cleaned = crate::commands::room_dm::clean_ignored_members(members.clone());
        if &cleaned != members {
            settings.ignored_members = Some(cleaned);
            changed = true;
        }
    }

    // A username stored under the older, looser rule (spaces, punctuation, up
    // to 32 bytes) is not a corrupt config — but `validate_settings` now
    // refuses it, and on load that answer means backup-and-reset of every
    // other setting. Repair it to the closest legal handle instead, and clear
    // it when nothing legal is left: empty is a valid state that makes the
    // Channels page ask for a new one.
    if !settings.channel_username.is_empty()
        && crate::commands::channels::sanitize_channel_username(&settings.channel_username).is_err()
    {
        let repaired: String = settings
            .channel_username
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(crate::commands::channels::CHANNEL_USERNAME_MAX)
            .collect();
        settings.channel_username =
            crate::commands::channels::sanitize_channel_username(&repaired).unwrap_or_default();
        changed = true;
    }

    if settings.tcp_port == 0 {
        settings.tcp_port = DEFAULT_TCP_PORT;
        changed = true;
    }
    if settings.udp_port == 0 {
        settings.udp_port = DEFAULT_UDP_PORT;
        changed = true;
    }

    changed |= clamp_assign(
        &mut settings.max_concurrent_downloads,
        1,
        crate::types::MAX_DOWNLOADS_CEILING,
    );
    // 0 is Auto.
    changed |= clamp_assign(&mut settings.max_concurrent_uploads, 0, 50);
    if settings.max_upload_speed > MAX_CONFIGURED_SPEED_BPS {
        settings.max_upload_speed = MAX_CONFIGURED_SPEED_BPS;
        changed = true;
    }
    if settings.max_download_speed > MAX_CONFIGURED_SPEED_BPS {
        settings.max_download_speed = MAX_CONFIGURED_SPEED_BPS;
        changed = true;
    }
    changed |= clamp_assign(&mut settings.alt_max_upload_speed, 0, MAX_CONFIGURED_SPEED_BPS);
    changed |= clamp_assign(&mut settings.alt_max_download_speed, 0, MAX_CONFIGURED_SPEED_BPS);
    changed |= clamp_assign(&mut settings.upload_quota_gb, 1, crate::types::MAX_UPLOAD_QUOTA_GB);
    changed |= clamp_assign(
        &mut settings.upload_quota_speed,
        crate::types::MIN_UPLOAD_QUOTA_SPEED,
        MAX_CONFIGURED_SPEED_BPS,
    );
    // Soft-disable USS when upload is unlimited (validate rejects that combo).
    if settings.uss_enabled && settings.max_upload_speed == 0 {
        settings.uss_enabled = false;
        changed = true;
    }
    changed |= clamp_assign(&mut settings.download_queue_wait_secs, 60, 14400);
    changed |= clamp_assign(&mut settings.max_sources_per_file, MIN_SOURCES_PER_FILE, 2000);
    changed |= clamp_assign(&mut settings.max_connections, 1, 2000);
    // 0 is meaningful here — it turns the burst gate off — so it is clamped
    // from above only.
    if settings.max_connections_per_five_secs > 500 {
        settings.max_connections_per_five_secs = 500;
        changed = true;
    }
    changed |= clamp_assign(&mut settings.multisource_retry_rounds, 1, 20);
    changed |= clamp_assign(&mut settings.max_download_file_size_gib, 1, 593);
    changed |= clamp_assign(&mut settings.search_timeout_secs, 30, 600);
    changed |= clamp_assign(&mut settings.low_disk_warning_mb, 0, 100 * 1024);

    // Friend session encryption is not a user-facing toggle; keep it on even
    // if an older config.json or hand edit turned it off.
    if !settings.friend_session_encryption {
        settings.friend_session_encryption = true;
        changed = true;
    }

    // Drop malformed schedule rules rather than letting `validate_settings`
    // refuse the file, which on load means backing up `config.json` and
    // resetting every other setting. One bad window is not worth a user's
    // whole configuration, and an inert rule was never throttling anything.
    changed |= crate::bandwidth::schedule::repair(&mut settings.bandwidth_schedule);

    let categories = normalize_download_categories(&settings.download_categories);
    if categories != settings.download_categories {
        settings.download_categories = categories;
        changed = true;
    }
    let category_folders = normalize_download_category_folders(
        &settings.download_category_folders,
        &settings.download_categories,
    );
    if category_folders != settings.download_category_folders {
        settings.download_category_folders = category_folders;
        changed = true;
    }
    let category_sharing = normalize_download_category_sharing(
        &settings.download_category_sharing,
        &settings.download_categories,
    );
    if category_sharing != settings.download_category_sharing {
        settings.download_category_sharing = category_sharing;
        changed = true;
    }

    // Drop shared folders that would fail validate (sensitive segments) or that
    // contain / are the Ember data directory. Older builds allowed some AppData
    // paths; rejecting them in validate alone would wipe the entire config.
    let data_dir = crate::storage::paths::resolve_data_dir();
    let data_canon = data_dir.canonicalize().unwrap_or(data_dir);
    let before_len = settings.shared_folders.len();
    settings.shared_folders.retain(|folder| {
        let path = std::path::Path::new(folder);
        let folder_canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        if folder_canon == data_canon
            || data_canon.starts_with(&folder_canon)
            || crate::security::path_matches_dir(
                &data_canon.to_string_lossy(),
                &folder_canon.to_string_lossy(),
            )
        {
            tracing::warn!(
                "Removing shared folder that covers Ember data directory on load: {folder}"
            );
            return false;
        }
        let canonical = path.canonicalize().ok();
        let scan_paths = std::iter::once(path.to_path_buf()).chain(canonical);
        for scan_path in scan_paths {
            if crate::sharing::path_has_sensitive_component(&scan_path) {
                tracing::warn!(
                    "Removing shared folder with sensitive path segment on load: {folder}"
                );
                return false;
            }
        }
        true
    });
    if settings.shared_folders.len() != before_len {
        changed = true;
    }

    changed |= repair_previous_download_folders(settings);
    changed |= repair_own_folders(settings);

    changed
}

fn is_filesystem_root(path: &std::path::Path) -> bool {
    path.has_root()
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::Normal(_)))
}

/// What the download folder may neither be nor resolve to: a filesystem root
/// or a system directory. The earlier download folders get the same check,
/// at startup, on what they resolve to.
pub(crate) fn resolved_download_folder_refused(path: &std::path::Path) -> bool {
    is_filesystem_root(path) || crate::sharing::path_has_sensitive_component(path)
}

/// Whether `folder` may be the download folder, as [`validate_settings`]
/// decides it. Also for callers that are about to choose one on the user's
/// behalf, such as an eMule import taking eMule's Incoming folder, so a folder
/// refused here is refused when it is chosen rather than at the next launch.
pub(crate) fn validate_download_folder(folder: &str) -> Result<(), String> {
    // Rejected rather than skipped. An empty value used to bypass the whole
    // path-safety block below, then compose the *relative* path `Downloads`
    // against the process CWD, while `lib.rs` skipped both `create_dir_all` and
    // the approved-root registration for it — leaving `open_or_create_approved`
    // with no root to admit and every download failing with nothing to point at.
    // The picker code is reused because an empty value means no folder has been
    // chosen, which is the same remedy.
    if folder.is_empty() {
        return Err(coded(
            "settings_download_folder_not_picked",
            "Choose the download folder with Browse before saving",
        ));
    }
    if folder.len() > MAX_PATH_LEN {
        return Err(coded_ctx(
            "settings_download_folder_too_long",
            format!("Download folder path exceeds {MAX_PATH_LEN} bytes"),
            MAX_PATH_LEN,
        ));
    }
    let path = std::path::Path::new(folder);
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(coded(
            "settings_download_folder_parent_dir",
            "Download folder must not contain '..' path components",
        ));
    }
    if is_filesystem_root(path)
        || path
            .canonicalize()
            .ok()
            .as_deref()
            .is_some_and(is_filesystem_root)
    {
        return Err(coded_ctx(
            "settings_download_folder_root",
            "Download folder must not be a filesystem root",
            folder,
        ));
    }
    // Scan the literal path AND (best-effort) its canonical form. A
    // junction/symlink can point a benign-looking folder at a blocked
    // system directory; canonicalizing resolves the reparse point so the
    // segment check can't be bypassed. A not-yet-created folder won't
    // canonicalize — fall back to the literal check in that case.
    let canonical = path.canonicalize().ok();
    let scan_paths = std::iter::once(path.to_path_buf()).chain(canonical);
    for scan_path in scan_paths {
        if crate::sharing::path_has_sensitive_component(&scan_path) {
            return Err(coded_ctx(
                "settings_download_folder_system_dir",
                "Cannot use system directory as download folder",
                folder,
            ));
        }
    }
    Ok(())
}

/// The download folder's checks that need only its text: set, within the
/// length limit, no `..`, and not refused as written.
fn download_folder_text_acceptable(folder: &str) -> bool {
    let path = std::path::Path::new(folder);
    !folder.is_empty()
        && folder.len() <= MAX_PATH_LEN
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        && !resolved_download_folder_refused(path)
}

/// Drop the earlier download folders whose text fails the download folder's
/// own checks, and keep the rest once each, newest first and at most
/// [`MAX_PREVIOUS_DOWNLOAD_FOLDERS`]. Each one is an approved root, and
/// startup approves all of them after a restore, so a crafted backup must not
/// be able to list a drive root or a system folder here. Dropped rather than
/// refused: one bad entry is not worth resetting every other setting. Kept as
/// written: the approved-root registry knows a root by that string, and a
/// resolved spelling would read as a different root. Touches no disk, as a
/// config load must not wait on an offline share: what each one resolves to
/// is checked at startup, within a time limit
/// (`storage::part_folders::forget_finished_previous_folders`).
///
/// [`MAX_PREVIOUS_DOWNLOAD_FOLDERS`]: crate::storage::part_folders::MAX_PREVIOUS_DOWNLOAD_FOLDERS
fn repair_previous_download_folders(settings: &mut AppSettings) -> bool {
    if settings.previous_download_folders.is_empty() {
        return false;
    }
    let mut taken = vec![normalized_path_components(std::path::Path::new(
        &settings.download_folder,
    ))];
    let mut kept: Vec<String> = Vec::new();
    for folder in &settings.previous_download_folders {
        if kept.len() == crate::storage::part_folders::MAX_PREVIOUS_DOWNLOAD_FOLDERS {
            tracing::warn!("Too many earlier download folders in config; keeping the newest");
            break;
        }
        if !download_folder_text_acceptable(folder) {
            tracing::warn!("Removing earlier download folder that cannot be a download folder on load: {folder}");
            continue;
        }
        let key = normalized_path_components(std::path::Path::new(folder));
        if taken.contains(&key) {
            continue;
        }
        taken.push(key);
        kept.push(folder.clone());
    }
    if kept == settings.previous_download_folders {
        return false;
    }
    settings.previous_download_folders = kept;
    true
}

/// Clear a folder for finished or unfinished files that could not have been
/// chosen, and the earlier ones like it: not worth resetting every setting
/// over, as [`validate_settings`] failing at a load does. By its text alone,
/// as [`repair_previous_download_folders`] judges the earlier ones.
fn repair_own_folders(settings: &mut AppSettings) -> bool {
    let mut changed = false;
    let base = settings.download_folder.clone();
    for folder in [&mut settings.completed_folder, &mut settings.temp_folder] {
        if !folder.is_empty() && (!download_folder_text_acceptable(folder) || !folder_changed(folder, &base)) {
            tracing::warn!("Clearing a folder for finished or unfinished files that cannot be one: {folder}");
            folder.clear();
            changed = true;
        }
    }
    let kept: Vec<String> = settings
        .previous_completed_folders
        .iter()
        .filter(|folder| download_folder_text_acceptable(folder))
        .take(crate::storage::part_folders::MAX_PREVIOUS_COMPLETED_FOLDERS)
        .cloned()
        .collect();
    if kept != settings.previous_completed_folders {
        settings.previous_completed_folders = kept;
        changed = true;
    }
    changed
}

/// The list of file types that are never shared as it is stored, from what was
/// typed, or which entry of it cannot be used.
fn never_shared_list(typed: &str) -> Result<String, String> {
    use crate::sharing::never_shared::{normalize, ListError, MAX_ENTRIES, MAX_ENTRY_CHARS};
    normalize(typed).map_err(|error| match error {
        ListError::NotAnExtension(entry) => coded_ctx(
            "settings_never_shared_invalid",
            "This is not a file extension",
            entry,
        ),
        ListError::TooLong(entry) => coded_ctx(
            "settings_never_shared_too_long",
            format!("A file extension is longer than {MAX_ENTRY_CHARS} characters"),
            entry,
        ),
        ListError::TooMany => coded_ctx(
            "settings_never_shared_too_many",
            format!("More than {MAX_ENTRIES} file extensions"),
            MAX_ENTRIES,
        ),
    })
}

/// Bring the network and the Library in line with a changed list of file types
/// that are never shared, `before` being the one until now. Every request is
/// already answered by the new list; this takes back what was published, and
/// offers again what a shorter list lets through.
fn follow_never_shared(app: &crate::host::AppHandle, before: String) {
    let app = app.clone();
    crate::host::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let stopped = crate::sharing::never_shared::no_longer_offered(
            state.local_index.read().await.all_files(),
            &before,
        );
        crate::commands::sharing::refresh_file_cache(&state.local_index, &state.cached_shared_files).await;
        let _ = app.emit("shared-files-changed", serde_json::json!({ "phase": "never-shared" }));
        info!("The file types never shared were changed; {} file(s) are no longer offered", stopped.len());
        // Sent with none too: a room library has files the Library does not.
        let mut owed = Some(stopped);
        // The network can be busy, or not started yet while a VPN is waited for.
        for _ in 0..60 {
            if state.bw_shutdown.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            if let Some(hashes) = owed.take() {
                let command = NetworkCommand::WithdrawNeverShared { hashes: hashes.clone() };
                if state.network_tx.send_timeout(command, std::time::Duration::from_secs(5)).await.is_err() {
                    owed = Some(hashes);
                }
            }
            if owed.is_none() && crate::commands::sharing::reconcile_shared_files(&state.network_tx).await.is_ok() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
        warn!("The network did not take up the changed list of file types; it goes by it from the next library change");
    });
}

pub(crate) fn validate_settings(settings: &AppSettings) -> Result<(), String> {
    if settings.spam_filter_profile != "relaxed"
        && settings.spam_filter_profile != "balanced"
        && settings.spam_filter_profile != "aggressive"
    {
        return Err(coded(
            "settings_spam_filter_profile_invalid",
            "Spam filter profile must be 'relaxed', 'balanced', or 'aggressive'",
        ));
    }
    // Accept the same three values the UI exposes; reject anything else
    // so a future migration / hand-edited config can't silently disable
    // the close-confirmation dialog by dropping a typo into config.json.
    if settings.close_to_tray_behavior != "ask"
        && settings.close_to_tray_behavior != "tray"
        && settings.close_to_tray_behavior != "exit"
    {
        return Err(coded(
            "settings_close_behavior_invalid",
            "Close behavior must be 'ask', 'tray', or 'exit'",
        ));
    }
    // Shape only, as for `room_dm_policy` below.
    if !crate::types::channel_file_offers_storable(&settings.channel_file_offers) {
        return Err(coded(
            "settings_channel_file_offers_invalid",
            "Channel file offers must be 'everyone', 'friends', or 'nobody'",
        ));
    }
    // Shape only: a policy this build does not offer is refused when it is
    // chosen (`refuse_unoffered_choices`), not when it is kept.
    if !crate::types::room_dm_policy_storable(&settings.room_dm_policy) {
        return Err(coded(
            "settings_room_dm_policy_invalid",
            "Private messages must be 'ask', 'anyone', or 'off'",
        ));
    }
    if settings.chat_attachment_auto_accept_mb > crate::types::CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB {
        return Err(coded_ctx(
            "settings_chat_attachment_auto_accept_invalid",
            "The automatic download limit is larger than any file a friend can send",
            crate::types::CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB,
        ));
    }
    if normalize_friend_overrides(settings.friend_overrides.clone()) != settings.friend_overrides {
        return Err(coded(
            "settings_friend_overrides_invalid",
            "A friend's settings could not be saved",
        ));
    }
    // Checked whether or not the timetable is switched on: the rules persist
    // either way, and reporting a malformed window only once the feature is
    // enabled would surface it long after the edit that caused it.
    crate::bandwidth::schedule::validate(&settings.bandwidth_schedule)?;
    if settings.download_folder.len() > MAX_PATH_LEN {
        return Err(coded_ctx(
            "settings_download_folder_too_long",
            format!("Download folder path exceeds {MAX_PATH_LEN} bytes"),
            MAX_PATH_LEN,
        ));
    }
    // Not their number: this decides on load too, and a config with too many
    // was set aside whole and replaced by defaults. What adds one checks it,
    // see [`room_for_shared_folder`].
    for folder in &settings.shared_folders {
        if folder.len() > MAX_PATH_LEN {
            return Err(coded_ctx(
                "settings_shared_folder_too_long",
                format!("Shared folder path exceeds {MAX_PATH_LEN} bytes"),
                MAX_PATH_LEN,
            ));
        }
    }
    // `folder_priorities` has no natural bound from the UI (unlike
    // `shared_folders`, which the sharing commands already cap), so a
    // hand-edited `config.json` could otherwise grow this map and its key
    // lengths unboundedly, slowing settings load/save. One for each shared
    // folder is always fine.
    if settings.folder_priorities.len() > MAX_SHARED_FOLDERS.max(settings.shared_folders.len()) {
        return Err(coded_ctx(
            "settings_too_many_folder_priorities",
            format!("Too many folder priorities (max {MAX_SHARED_FOLDERS})"),
            MAX_SHARED_FOLDERS,
        ));
    }
    for path in settings.folder_priorities.keys() {
        if path.len() > MAX_PATH_LEN {
            return Err(coded_ctx(
                "settings_folder_priority_path_too_long",
                format!("Folder priority path exceeds {MAX_PATH_LEN} bytes"),
                MAX_PATH_LEN,
            ));
        }
    }
    if settings.rendezvous_url.len() > MAX_URL_LEN {
        return Err(coded_ctx(
            "settings_rendezvous_url_too_long",
            format!("Rendezvous URL exceeds {MAX_URL_LEN} bytes"),
            MAX_URL_LEN,
        ));
    }
    // Both come from `list_network_interfaces`, which reports nothing longer
    // or stranger than this. Counted in characters: an adapter's name is
    // limited by characters, and one in CJK runs past 256 bytes well before.
    if [&settings.bind_interface, &settings.bind_interface_name]
        .iter()
        .any(|text| text.chars().count() > 256 || text.chars().any(char::is_control))
    {
        return Err(coded(
            "settings_bind_interface_invalid",
            "The network interface setting is not valid",
        ));
    }
    if settings.nodes_dat_path.len() > MAX_PATH_LEN {
        return Err(coded_ctx(
            "settings_nodes_dat_path_too_long",
            format!("nodes.dat path exceeds {MAX_PATH_LEN} bytes"),
            MAX_PATH_LEN,
        ));
    }
    if settings.server_list_path.len() > MAX_PATH_LEN {
        return Err(coded_ctx(
            "settings_server_list_path_too_long",
            format!("server.met path exceeds {MAX_PATH_LEN} bytes"),
            MAX_PATH_LEN,
        ));
    }
    if settings.filename_cleanups.len() > MAX_FILENAME_CLEANUPS_LEN {
        return Err(coded_ctx(
            "settings_filename_cleanups_too_long",
            format!("filename_cleanups exceeds {MAX_FILENAME_CLEANUPS_LEN} bytes"),
            MAX_FILENAME_CLEANUPS_LEN,
        ));
    }
    never_shared_list(&settings.never_shared_extensions)?;
    if settings.tcp_port == 0 {
        return Err(coded(
            "settings_tcp_port_invalid",
            "TCP port must be between 1 and 65535",
        ));
    }
    if settings.udp_port == 0 {
        return Err(coded(
            "settings_udp_port_invalid",
            "UDP port must be between 1 and 65535",
        ));
    }
    if !(1..=crate::types::MAX_DOWNLOADS_CEILING).contains(&settings.max_concurrent_downloads) {
        return Err(coded(
            "settings_max_concurrent_downloads_invalid",
            "Max concurrent downloads must be between 1 and 500",
        ));
    }
    if settings.max_concurrent_uploads > 50 {
        return Err(coded(
            "settings_max_concurrent_uploads_invalid",
            "Max concurrent uploads must be between 1 and 50",
        ));
    }
    if settings.max_upload_speed > MAX_CONFIGURED_SPEED_BPS {
        return Err(coded_ctx(
            "settings_max_upload_speed_invalid",
            format!("Max upload speed must be 0 or at most {MAX_CONFIGURED_SPEED_BPS} B/s"),
            MAX_CONFIGURED_SPEED_BPS,
        ));
    }
    // USS throttles under the configured upload cap; with unlimited upload
    // (0) there is no ceiling to sense against. Reject rather than silently
    // leaving uss_enabled true but inert — config load soft-fixes legacy
    // configs before this check runs.
    if settings.uss_enabled && settings.max_upload_speed == 0 {
        return Err(coded(
            "settings_uss_requires_upload_limit",
            "Upload Speed Sense requires an upload speed limit to be set",
        ));
    }
    if settings.max_download_speed > MAX_CONFIGURED_SPEED_BPS {
        return Err(coded_ctx(
            "settings_max_download_speed_invalid",
            format!("Max download speed must be 0 or at most {MAX_CONFIGURED_SPEED_BPS} B/s"),
            MAX_CONFIGURED_SPEED_BPS,
        ));
    }
    if settings.alt_max_upload_speed > MAX_CONFIGURED_SPEED_BPS {
        return Err(coded_ctx(
            "settings_max_upload_speed_invalid",
            format!(
                "Alternative upload speed must be 0 or at most {MAX_CONFIGURED_SPEED_BPS} B/s"
            ),
            MAX_CONFIGURED_SPEED_BPS,
        ));
    }
    if settings.alt_max_download_speed > MAX_CONFIGURED_SPEED_BPS {
        return Err(coded_ctx(
            "settings_max_download_speed_invalid",
            format!(
                "Alternative download speed must be 0 or at most {MAX_CONFIGURED_SPEED_BPS} B/s"
            ),
            MAX_CONFIGURED_SPEED_BPS,
        ));
    }
    if !(1..=crate::types::MAX_UPLOAD_QUOTA_GB).contains(&settings.upload_quota_gb) {
        return Err(coded(
            "settings_upload_quota_invalid",
            "The daily upload quota must be between 1 and 1000 GB",
        ));
    }
    if !(crate::types::MIN_UPLOAD_QUOTA_SPEED..=MAX_CONFIGURED_SPEED_BPS).contains(&settings.upload_quota_speed) {
        return Err(coded(
            "settings_upload_quota_speed_invalid",
            "The upload speed after the quota must be at least 1 KB/s",
        ));
    }
    if !(60..=14400).contains(&settings.download_queue_wait_secs) {
        return Err(coded(
            "settings_download_queue_wait_invalid",
            "Download queue wait must be between 60 and 14400 seconds",
        ));
    }
    if !(MIN_SOURCES_PER_FILE..=2000).contains(&settings.max_sources_per_file) {
        return Err(coded(
            "settings_max_sources_per_file_invalid",
            format!("Max sources per file must be between {MIN_SOURCES_PER_FILE} and 2000"),
        ));
    }
    if !(1..=2000).contains(&settings.max_connections) {
        return Err(coded(
            "settings_max_connections_invalid",
            "Max connections must be between 1 and 2000",
        ));
    }
    if settings.max_connections_per_five_secs > 500 {
        return Err(coded(
            "settings_max_connections_per_five_secs_invalid",
            "Max connections per 5 seconds must be between 0 and 500",
        ));
    }
    if !(1..=20).contains(&settings.multisource_retry_rounds) {
        return Err(coded(
            "settings_multisource_retry_rounds_invalid",
            "Multi-source retry rounds must be between 1 and 20",
        ));
    }
    if !(1..=593).contains(&settings.max_download_file_size_gib) {
        return Err(coded(
            "settings_max_download_file_size_invalid",
            "Max download file size must be between 1 and 593 GiB",
        ));
    }
    if !(30..=600).contains(&settings.search_timeout_secs) {
        return Err(coded(
            "settings_search_timeout_invalid",
            "Search timeout must be between 30 and 600 seconds",
        ));
    }
    if settings.nickname.trim().is_empty() {
        return Err(coded(
            "settings_nickname_empty",
            "Nickname must not be empty",
        ));
    }
    if settings.nickname.len() > 128 {
        return Err(coded(
            "settings_nickname_too_long",
            "Nickname must be 128 bytes or fewer",
        ));
    }
    if !settings.channel_username.is_empty() {
        crate::commands::channels::sanitize_channel_username(&settings.channel_username)?;
    }
    validate_download_folder(&settings.download_folder)?;
    if !settings.rendezvous_url.is_empty() {
        let url_lower = settings.rendezvous_url.to_ascii_lowercase();
        if !url_lower.starts_with("https://") {
            return Err(coded(
                "settings_rendezvous_url_not_https",
                "Rendezvous URL must use HTTPS",
            ));
        }
        let after_scheme = &settings.rendezvous_url["https://".len()..];
        if after_scheme.is_empty() || after_scheme.starts_with('/') {
            return Err(coded(
                "settings_rendezvous_url_no_host",
                "Rendezvous URL must have a valid host",
            ));
        }
        if after_scheme.contains('@') {
            return Err(coded(
                "settings_rendezvous_url_has_credentials",
                "Rendezvous URL must not contain credentials",
            ));
        }
    }
    for folder in &settings.shared_folders {
        let path = std::path::Path::new(folder);
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(coded_ctx(
                "settings_shared_folder_parent_dir",
                "Shared folder must not contain '..' path components",
                folder,
            ));
        }
        // A data drive's root is allowed: it only reaches the config through
        // `add_shared_folder_limited`, which asked first, or an eMule import
        // the user approved. The system and profile drives never are.
        let refused_root = |p: &std::path::Path| {
            crate::sharing::drive_root_share(p) == crate::sharing::DriveRootShare::Refused
        };
        if refused_root(path) || path.canonicalize().ok().as_deref().is_some_and(refused_root) {
            return Err(coded_ctx(
                "settings_shared_folder_root",
                "Cannot share the system drive or the drive holding your user profile",
                folder,
            ));
        }
        // Scan the literal path AND (best-effort) its canonical form. A
        // junction/symlink can point a benign-looking folder at a blocked
        // system directory; canonicalizing resolves the reparse point so the
        // segment check can't be bypassed (mirrors the download_folder branch
        // above and the canonicalize-first check in `add_shared_folder`). A
        // not-yet-created folder won't canonicalize — fall back to literal.
        let canonical = path.canonicalize().ok();
        let scan_paths = std::iter::once(path.to_path_buf()).chain(canonical.clone());
        for scan_path in scan_paths {
            if crate::sharing::path_has_sensitive_component(&scan_path) {
                return Err(coded_ctx(
                    "settings_shared_folder_system_dir",
                    "Cannot share system directory",
                    folder,
                ));
            }
        }
        // Refuse Ember's own data directory (or a parent that covers it).
        // Mirrors soft_repair / add_shared_folder so a settings save can't
        // reintroduce a folder that covers config, identity, known.met, …
        let data_dir = crate::storage::paths::resolve_data_dir();
        let data_canon = data_dir.canonicalize().unwrap_or(data_dir);
        let folder_canon = canonical.unwrap_or_else(|| path.to_path_buf());
        if folder_canon == data_canon
            || data_canon.starts_with(&folder_canon)
            || crate::security::path_matches_dir(
                &data_canon.to_string_lossy(),
                &folder_canon.to_string_lossy(),
            )
        {
            return Err(coded_ctx(
                "settings_cannot_share_data_dir",
                "Cannot share Ember data directory or a parent of it",
                folder,
            ));
        }
    }
    for (index, folder) in settings.shared_folders.iter().enumerate() {
        if let Some(other) = settings.shared_folders[index + 1..].iter().find(|other| {
            shared_paths_overlap(std::path::Path::new(folder), std::path::Path::new(other))
        }) {
            return Err(coded_ctx(
                "settings_shared_folder_overlap",
                "Shared folders must not overlap",
                format!("{folder} and {other}"),
            ));
        }
    }
    Ok(())
}

/// Choices this build does not offer, refused only when they change. One
/// already stored may be a later build's, kept as read so a downgrade does
/// not reset it, and re-saving the page around it must still work.
fn refuse_unoffered_choices(settings: &AppSettings, old_settings: &AppSettings) -> Result<(), String> {
    if settings.channel_file_offers != old_settings.channel_file_offers
        && !crate::types::channel_file_offers_valid(&settings.channel_file_offers)
    {
        return Err(coded(
            "settings_channel_file_offers_invalid",
            "Channel file offers must be 'everyone', 'friends', or 'nobody'",
        ));
    }
    if settings.room_dm_policy != old_settings.room_dm_policy
        && !crate::types::room_dm_policy_valid(&settings.room_dm_policy)
    {
        return Err(coded(
            "settings_room_dm_policy_invalid",
            "Private messages must be 'ask', 'anyone', or 'off'",
        ));
    }
    if settings.auto_away_minutes != old_settings.auto_away_minutes
        && crate::types::normalize_auto_away_minutes(settings.auto_away_minutes)
            != settings.auto_away_minutes
    {
        return Err(coded(
            "settings_auto_away_invalid",
            "Choose one of the offered idle times",
        ));
    }
    Ok(())
}

/// Best-effort undo of a registry claim whose settings save then failed, so
/// the registry and config.json go on naming the same handle. A claim is a
/// rename, so re-claiming the previous name is the undo; with no previous name
/// there is nothing to go back to and the stray claim is only logged.
async fn restore_previous_username_claim(state: &AppState, previous: &str) {
    if previous.is_empty() {
        warn!("Settings save failed after claiming a Channel username; the registry keeps the new claim");
        return;
    }
    match crate::commands::channels::claim_username_on_registry(state, previous).await {
        Ok(_) => info!("Settings save failed; restored the previous Channel username claim"),
        Err(error) => warn!(
            "Settings save failed after claiming a new Channel username, and restoring the \
             previous claim failed too: {error}"
        ),
    }
}

/// Trim the Channel languages being saved, keep a second only beside a
/// different first, and refuse a code that changed to one this build does not
/// list. Returns whether either changed.
///
/// Refused only when it changes. A code this build does not list may be a
/// later build's, kept as it was so a downgrade does not wipe the choice;
/// it publishes as no language until a build that knows it runs again.
fn settle_channel_languages(settings: &mut AppSettings, old_settings: &AppSettings) -> Result<bool, String> {
    settings.channel_language = settings.channel_language.trim().to_string();
    settings.channel_language_secondary = settings.channel_language_secondary.trim().to_string();
    if settings.channel_language.is_empty() || settings.channel_language_secondary == settings.channel_language {
        settings.channel_language_secondary.clear();
    }
    let primary_changed = settings.channel_language != old_settings.channel_language;
    let secondary_changed =
        settings.channel_language_secondary != old_settings.channel_language_secondary;
    if (primary_changed && !settings.channel_language.is_empty() && settings.channel_language_code().is_none())
        || (secondary_changed
            && !settings.channel_language_secondary.is_empty()
            && settings.channel_language_secondary_code().is_none())
    {
        return Err(coded(
            "channels_language_invalid",
            "That is not one of the languages a room can be marked with",
        ));
    }
    Ok(primary_changed || secondary_changed)
}

/// Something a save must ask the user before it can go through.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SaveQuestion {
    /// Web services this save would add.
    AddWebServices(Vec<crate::webservices::WebService>),
    DeletePermanently,
    /// The download folder, to approve whatever is at its path now.
    ReapproveDownloadFolder(String),
    /// The new download folder's `Downloads`, which was there already.
    ShareDownloads(String),
    /// Folders for finished downloads that are shared at the new place and were
    /// not at the old one.
    KeepDownloadsShared(Vec<String>),
}

/// What the user has answered for this save so far. An answer holds only for
/// exactly what was asked.
#[derive(Debug, Default)]
struct SaveAnswers(Vec<(SaveQuestion, bool)>);

impl SaveAnswers {
    fn to(&self, question: &SaveQuestion) -> Option<bool> {
        self.0.iter().find(|(asked, _)| asked == question).map(|(_, answer)| *answer)
    }
}

/// How far one pass over a save got.
enum SaveStep {
    Saved(Box<UpdateSettingsResult>),
    /// Nothing was saved: ask this, then start over.
    Ask(SaveQuestion),
}

async fn ask_before_saving(
    app: &crate::host::AppHandle,
    state: &AppState,
    question: &SaveQuestion,
    locale: &str,
) -> bool {
    match question {
        SaveQuestion::AddWebServices(added) => confirm_web_service_additions(app, added, locale).await,
        SaveQuestion::DeletePermanently => confirm_permanent_delete(app).await,
        SaveQuestion::ReapproveDownloadFolder(folder) => {
            download_root_reapproval_authorized(app, state.approved_roots.clone(), folder).await
        }
        SaveQuestion::ShareDownloads(folder) => confirm_downloads_share(app, folder).await,
        SaveQuestion::KeepDownloadsShared(folders) => confirm_downloads_kept_shared(app, folders).await,
    }
}

#[ember_macros::command]
pub async fn update_settings(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    settings: serde_json::Value,
    // Absent for every background/partial save; see the re-approval block below.
    reapprove_download_root: Option<bool>,
    // Picks the language of a question asked here, never its words.
    locale: Option<String>,
) -> Result<UpdateSettingsResult, String> {
    // Turns the IP filter, private-address blocking and anti-leech on and off
    // live, which the chat window is refused one by one.
    crate::commands::chat_window::require_main_window(&window)?;
    let reapprove_download_root = reapprove_download_root.unwrap_or(false);
    // Asked with the settings lock released: unsharing a file or removing a
    // folder takes the same lock, and waited for as long as a question stood
    // unanswered. Each pass takes the lock afresh and checks the revision
    // again, so a save overtaken while the user was reading is refused as
    // stale rather than written over the newer settings.
    let mut answers = SaveAnswers::default();
    loop {
        let step = save_settings_pass(
            app.clone(),
            state.clone(),
            settings.clone(),
            reapprove_download_root,
            &answers,
        )
        .await?;
        match step {
            SaveStep::Saved(result) => return Ok(*result),
            SaveStep::Ask(question) => {
                let answer =
                    ask_before_saving(&app, &state, &question, locale.as_deref().unwrap_or_default()).await;
                answers.0.push((question, answer));
            }
        }
    }
}

/// One pass over a save, from reading the current settings to applying the new
/// ones, all under the settings lock. Stops before writing anything when it
/// needs an answer `answers` does not have.
async fn save_settings_pass(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    settings: serde_json::Value,
    reapprove_download_root: bool,
    answers: &SaveAnswers,
) -> Result<SaveStep, String> {
    // Serialize the read/merge/write transaction before deserializing the
    // renderer payload. Internal cursor/pending maps can advance without
    // changing the visible settings revision, so reading them before this lock
    // could overwrite newer backend state with a stale renderer echo.
    let _settings_save_guard = state.settings_save_lock.lock().await;
    let old_settings = {
        let config = state.config.read().await;
        config.settings.clone()
    };
    let mut settings = merge_renderer_settings(settings, &old_settings)?;
    settings.spam_filter_profile = settings.spam_filter_profile.trim().to_ascii_lowercase();
    settings.close_to_tray_behavior = settings.close_to_tray_behavior.trim().to_ascii_lowercase();
    settings.channel_file_offers = settings.channel_file_offers.trim().to_ascii_lowercase();
    settings.room_dm_policy = settings.room_dm_policy.trim().to_ascii_lowercase();
    settings.chat_disappear_secs = crate::types::normalize_chat_disappear_secs(settings.chat_disappear_secs);
    settings.never_shared_extensions = never_shared_list(&settings.never_shared_extensions)?;
    // Web services are URL templates the user curates, so they are normalised
    // here rather than trusted: each is checked for a http/https scheme, a host
    // and no embedded credentials, duplicates by URL are dropped, and the list
    // is truncated. Rejected rows are discarded rather than failing the save —
    // the rest of the settings payload is unrelated, and the form reports what
    // it kept. The strict check that guards the shell still runs later, on the
    // substituted URL, because a template's `#hashid` is a URL fragment until
    // it is replaced.
    let (kept_services, rejected_services) =
        crate::webservices::sanitize_services(std::mem::take(&mut settings.web_services));
    for (name, reason) in &rejected_services {
        warn!("Dropping web service {name:?} from settings: {reason}");
    }
    settings.web_services = kept_services;
    settings.download_categories = normalize_download_categories(&settings.download_categories);
    settings.download_category_folders = normalize_download_category_folders(
        &settings.download_category_folders,
        &settings.download_categories,
    );
    settings.download_category_sharing = normalize_download_category_sharing(
        &settings.download_category_sharing,
        &settings.download_categories,
    );
    // Not exposed in Settings UI — always keep friend sessions encrypted.
    settings.friend_session_encryption = true;
    // Ember overlay is always on and has no switch, so a crafted or stale
    // payload cannot turn it off.
    settings.ember_native_enabled = true;
    // L20: strip bidi/zero-width/control formatters from the
    // local user's own nickname before it's stored or sent on the
    // wire (Hello/EmuleInfo/HelloAnswer all carry it). Without
    // this the local user could paste an override character and
    // every peer's friends list would render the spoofed string;
    // with this, the field is normalised at the boundary so wire
    // and storage are consistent. We avoid the
    // `sanitize_display_name` fallback to "Anonymous" so a user
    // whose entire nickname was invisible characters still trips
    // the empty-nickname check below — we'd rather reject than
    // silently rewrite their identity.
    settings.nickname = settings
        .nickname
        .chars()
        .filter(|c| {
            !c.is_control() && *c != '\0' && !crate::security::is_invisible_or_bidi_control_pub(*c)
        })
        .collect::<String>()
        .trim()
        .to_string();
    settings.channel_username = settings
        .channel_username
        .chars()
        .filter(|c| {
            !c.is_control() && *c != '\0' && !crate::security::is_invisible_or_bidi_control_pub(*c)
        })
        .collect::<String>()
        .trim()
        .to_string();
    settings.shared_folders = without_repeated_folders(std::mem::take(&mut settings.shared_folders));
    // Provenance before validation. `validate_settings` resolves the folder on
    // disk, and resolving `\\host\share` opens an SMB session that hands the
    // user's NTLM credentials to that host — so a changed folder the picker
    // did not produce is refused before anything touches it. The full check,
    // with the writability probe, still runs below.
    if !settings.download_folder.is_empty()
        && normalized_path_components(std::path::Path::new(&settings.download_folder))
            != normalized_path_components(std::path::Path::new(&old_settings.download_folder))
        && !download_root_was_picked(std::path::Path::new(&settings.download_folder))
    {
        return Err(coded(
            "settings_download_folder_not_picked",
            "Choose the download folder with Browse before saving",
        ));
    }
    for (new, old) in [
        (&settings.completed_folder, &old_settings.completed_folder),
        (&settings.temp_folder, &old_settings.temp_folder),
    ] {
        if !new.is_empty() && folder_changed(new, old) && !download_root_was_picked(std::path::Path::new(new)) {
            return Err(coded(
                "settings_download_folder_not_picked",
                "Choose the download folder with Browse before saving",
            ));
        }
    }
    // Before the release folder follows it there. Only a change: the walk of a
    // library leaves out downloads where the two already overlap, and refusing
    // every save until that is sorted out would help nobody.
    if !settings.download_folder.is_empty()
        && normalized_path_components(std::path::Path::new(&settings.download_folder))
            != normalized_path_components(std::path::Path::new(&old_settings.download_folder))
    {
        let folder = std::path::PathBuf::from(&settings.download_folder);
        let in_a_library =
            tokio::task::spawn_blocking(move || crate::sharing::room_library::overlaps_download_folder(&folder))
                .await
                .map_err(|e| coded_ctx("settings_validation_task_failed", "Validation failed", e))?;
        if in_a_library {
            return Err(coded(
                "settings_download_folder_room_library",
                "That folder is in a room library, or is inside or around one, so the room could see \
                 what is downloaded",
            ));
        }
    }
    settings = {
        let (mut settings, old) = (settings, old_settings.clone());
        tokio::task::spawn_blocking(move || settle_own_folders(&mut settings, &old).map(|()| settings))
            .await
            .map_err(|e| coded_ctx("settings_validation_task_failed", "Validation failed", e))??
    };
    let release_folder_change = sync_release_share_folder(&mut settings).await?;
    refuse_unoffered_choices(&settings, &old_settings)?;
    {
        let settings_for_validation = settings.clone();
        tokio::task::spawn_blocking(move || validate_settings(&settings_for_validation))
            .await
            .map_err(|e| coded_ctx("settings_validation_task_failed", "Validation failed", e))??;
    }

    // `rendezvous_url` is backend-owned, so `merge_renderer_settings` has
    // already restored the authoritative value and this comparison cannot fire
    // from IPC as things stand. It is the save-time gate that keeps the
    // guarantee if the field is ever made writable again, because the checks
    // in `validate_settings` only establish shape: an `https://` URL with a
    // host and no userinfo can still name loopback, RFC1918 space, or
    // `169.254.169.254`. `validate_fetch_url` resolves the host and rejects
    // every private answer, which is the same bar `network::rendezvous`
    // applies before it registers — so accepting anything weaker here would
    // only defer the refusal to a background task that has no way to report
    // it to the person who made the change.
    if settings.rendezvous_url != old_settings.rendezvous_url
        && !settings.rendezvous_url.is_empty()
    {
        crate::security::validate_fetch_url(&settings.rendezvous_url)
            .await
            .map_err(|error| {
                coded_ctx(
                    "security_url_validation_failed",
                    "Rendezvous URL validation failed",
                    error,
                )
            })?;
    }

    if settings.channel_username != old_settings.channel_username {
        if settings.channel_username.is_empty() {
            if !old_settings.channel_username.is_empty() {
                return Err(coded(
                    "channels_username_required",
                    "Choose a Channel username before creating or joining a room",
                ));
            }
        } else {
            // Shape only. The registry claim is a remote side effect, so it
            // waits until every local check below has passed.
            settings.channel_username =
                crate::commands::channels::sanitize_channel_username(&settings.channel_username)?;
        }
    }
    let username_changed = settings.channel_username != old_settings.channel_username
        && !settings.channel_username.is_empty();

    let language_changed = settle_channel_languages(&mut settings, &old_settings)?;

    if settings.settings_revision != old_settings.settings_revision {
        return Err(coded(
            "settings_stale_revision",
            "Settings changed in another window or command; reload and apply your changes again",
        ));
    }

    // Same provenance rule as for the download folder, for the media player,
    // and the same narrowness: only a *change* is gated, so the background
    // callers that persist through here with no user present re-save the
    // existing value untouched. Clearing it is exempt — an empty player is the
    // default, and refusing to let someone turn the feature off would be
    // perverse. Before the questions below: a save this refuses asks nothing.
    if settings.preview_player != old_settings.preview_player
        && !settings.preview_player.is_empty()
        && !preview_player_was_picked(std::path::Path::new(&settings.preview_player))
    {
        return Err(coded(
            "settings_preview_player_not_picked",
            "Choose the media player with Browse before saving",
        ));
    }

    // A web service is a destination this app hands to the browser, and unlike
    // `rendezvous_url` it cannot be backend-owned: curating the list is the
    // whole feature. So the renderer may propose one and the user approves it
    // natively, once, here — which is what lets `open_web_service` skip a
    // prompt of its own, and what stops a compromised webview from turning that
    // command into a confirm-free opener for a URL it wrote itself.
    //
    // Only additions ask. Removals and renames reach nothing new, and a save
    // that changes something else entirely must not raise a dialog about a list
    // it did not touch.
    //
    // Below the revision check, for the reason the re-approval prompt is: a save
    // that is going to be refused as stale must not collect consent first, since
    // the caller retries and the user would answer the same question twice.
    let added_web_services =
        crate::webservices::newly_added(&old_settings.web_services, &settings.web_services);
    let web_services_allowed = if added_web_services.is_empty() {
        true
    } else {
        let question = SaveQuestion::AddWebServices(added_web_services.clone());
        match answers.to(&question) {
            Some(answer) => answer,
            None => return Ok(SaveStep::Ask(question)),
        }
    };
    if !web_services_allowed {
        // Declining drops the new destinations and keeps the rest of the save,
        // rather than failing it: the payload carries every other setting on
        // the page, and this command answers with the settings it actually
        // persisted, so the list the user sees corrects itself.
        settings.web_services.retain(|candidate| {
            old_settings
                .web_services
                .iter()
                .any(|held| held.url == candidate.url)
        });
        info!(
            "{} web service(s) were not added: the native confirmation was declined",
            added_web_services.len()
        );
    }
    // Deleting for good instead of to the Recycle Bin is asked for natively,
    // for the same reason web services are: the Recycle Bin is what keeps a
    // compromised webview from wiping shared folders for good with a loop of
    // Delete calls, so the renderer must not be able to switch it off alone.
    // Declining keeps the bin and the rest of the save.
    if settings.delete_permanently && !old_settings.delete_permanently {
        match answers.to(&SaveQuestion::DeletePermanently) {
            Some(true) => {}
            Some(false) => {
                settings.delete_permanently = false;
                info!("Permanent delete was not turned on: the native confirmation was declined");
            }
            None => return Ok(SaveStep::Ask(SaveQuestion::DeletePermanently)),
        }
    }
    // A root revoked for an identity mismatch stays unusable until it is
    // re-approved, and the download folder has no other way back: re-picking
    // the same folder is not an addition, so it never reaches
    // `explicit_additions` and every download keeps failing.
    //
    // Deliberately narrow. Re-approval grants the sandbox to whatever object
    // now sits at the path, and `update_settings` is also reached from
    // background paths with no user present. The flag says the download folder
    // was picked in Settings, but it travels over IPC, so it is treated as a
    // request rather than as consent and `download_root_reapproval_authorized`
    // decides. It is also skipped unless something is actually there: a root
    // that is merely offline (unplugged drive, disconnected share) must keep
    // its record, which `build_next` retains on `NotFound`, rather than be
    // re-captured and lost.
    //
    // The folders chosen for finished and for unfinished files come back the
    // same way, each on its own answer. One that is intact asks nothing.
    let mut reapprove: Vec<String> = Vec::new();
    if reapprove_download_root {
        for folder in [&settings.download_folder, &settings.completed_folder, &settings.temp_folder] {
            if folder.is_empty() {
                continue;
            }
            let question = SaveQuestion::ReapproveDownloadFolder(folder.clone());
            match answers.to(&question) {
                Some(true) => reapprove.push(folder.clone()),
                Some(false) => {}
                None => return Ok(SaveStep::Ask(question)),
            }
        }
    }
    let waiting_shares = {
        let (new, old, registry) = (settings.clone(), old_settings.clone(), state.approved_roots.clone());
        let reapproved = reapprove.clone();
        tokio::task::spawn_blocking(move || {
            waiting_shares_to_be_approved(&new, &old, &reapproved, &|folder| {
                registry.verify_root(std::path::Path::new(folder)).is_ok()
            })
        })
        .await
        .map_err(|e| coded_ctx("settings_transaction_task_failed", "Save failed", e))?
    };
    for (shared, finished) in waiting_shares {
        let question = SaveQuestion::ShareDownloads(shared.clone());
        let agreed = match (finished, answers.to(&question)) {
            (false, _) => false,
            (true, Some(answer)) => answer,
            (true, None) => return Ok(SaveStep::Ask(question)),
        };
        if agreed {
            // All of it, as was asked, whatever its own list named.
            let key = crate::search::index::normalize_path_key(&shared);
            settings.pending_folder_allowlists.remove(&key);
            settings.withheld_folder_files.remove(&key);
            reapprove.push(shared);
        } else {
            withhold_share(&mut settings, &shared);
        }
    }
    let followed_downloads = {
        let (new, old, registry) = (settings.clone(), old_settings.clone(), state.approved_roots.clone());
        tokio::task::spawn_blocking(move || {
            downloads_share_to_follow(&new, &old, &|folder| {
                registry.verify_root(std::path::Path::new(folder)).is_ok()
            })
        })
            .await
            .map_err(|e| coded_ctx("settings_transaction_task_failed", "Save failed", e))?
    };
    // One Ember makes only ever holds what Ember puts there. One that was there
    // can be where a browser saves.
    let followed_downloads = match followed_downloads.as_ref().and_then(DownloadsShare::question) {
        Some(question) => match answers.to(&question) {
            Some(yes) => followed_downloads.and_then(|share| share.answered(yes)),
            None => return Ok(SaveStep::Ask(question)),
        },
        None => followed_downloads,
    };
    if let Some(share) = &followed_downloads {
        share.apply(&mut settings);
        info!(
            "Finished downloads go to {} now, {}",
            share.folder,
            if share.offered { "which is shared" } else { "which is not shared" }
        );
    }
    // Sharing them turned on, with their folder listed as offering nothing:
    // every one would go on being held back by it.
    let mut opened_downloads = None;
    if settings.share_completed_downloads && !old_settings.share_completed_downloads {
        let asked = settings.clone();
        let listed = tokio::task::spawn_blocking(move || downloads_listed_unshared(&asked))
            .await
            .map_err(|e| coded_ctx("settings_transaction_task_failed", "Save failed", e))?;
        if let Some((folder, key)) = listed {
            let question = SaveQuestion::ShareDownloads(folder.clone());
            match answers.to(&question) {
                Some(true) => {
                    settings.pending_folder_allowlists.remove(&key);
                    settings.withheld_folder_files.remove(&key);
                    opened_downloads = Some(folder);
                }
                Some(false) => {}
                None => return Ok(SaveStep::Ask(question)),
            }
        }
    }
    if settings.shared_folders.len() > MAX_SHARED_FOLDERS
        && settings.shared_folders.len() > old_settings.shared_folders.len()
    {
        room_for_shared_folder(&settings)?;
    }
    let (removed_shared_folders, added_shared_folders) =
        shared_folder_changes(&old_settings.shared_folders, &settings.shared_folders);
    // Per-folder defaults, pending file intents, and page cursors have no
    // meaning after their root is removed. Prune them in the same durable
    // settings transaction as the root update so they cannot be restored by a
    // later re-add of an unrelated path.
    let active_shared_folders = settings.shared_folders.clone();
    prune_removed_shared_folder_state(
        &mut settings,
        &removed_shared_folders,
        &active_shared_folders,
    );
    settings.settings_revision = old_settings.settings_revision.saturating_add(1);

    // `emberd` is started by its service manager, not by a sign-in, so the
    // setting keeps whatever it was rather than claim an entry that is not
    // there.
    #[cfg(not(feature = "desktop"))]
    {
        settings.launch_at_login = old_settings.launch_at_login;
    }
    // Before the write: a sign-in entry the OS refused must fail the save, not
    // leave a setting that claims otherwise. A write that fails after this
    // leaves the entry ahead of the file, which the next launch reconciles.
    #[cfg(feature = "desktop")]
    if settings.launch_at_login != old_settings.launch_at_login {
        let enable = settings.launch_at_login;
        let entry_app = app.clone();
        let failed = |e: String| {
            coded_ctx(
                "settings_launch_at_login_failed",
                "Could not change launch at sign-in",
                e,
            )
        };
        tokio::task::spawn_blocking(move || crate::login_launch::apply(&entry_app, enable))
            .await
            .map_err(|e| failed(e.to_string()))?
            .map_err(failed)?;
    }

    let download_folder_changed = !settings.download_folder.is_empty()
        && normalized_path_components(std::path::Path::new(&settings.download_folder))
            != normalized_path_components(std::path::Path::new(&old_settings.download_folder));
    // The folder before is in use until this save, so going back to it is allowed
    // later: Setup does when an import it changed the folder for is taken back.
    // Not one whose approval no longer holds, which takes the user to renew.
    let old_folder_is_sound = download_folder_changed && !old_settings.download_folder.is_empty() && {
        let registry = state.approved_roots.clone();
        let old = std::path::PathBuf::from(&old_settings.download_folder);
        tokio::task::spawn_blocking(move || registry.verify_root(&old).is_ok())
            .await
            .unwrap_or(false)
    };
    let completed_changed = folder_changed(&settings.completed_folder, &old_settings.completed_folder);
    let temp_changed = folder_changed(&settings.temp_folder, &old_settings.temp_folder);
    if completed_changed {
        settings.previous_completed_folders = crate::storage::part_folders::previous_completed_after_change(
            &old_settings.completed_folder,
            &old_settings.previous_completed_folders,
            &settings.completed_folder,
        );
    }
    if download_folder_changed || temp_changed {
        // Unfinished downloads stay where they are, so the folder they are in
        // has to stay listed, and approved, until they are done. So does one
        // holding a finished download the transfer list still shows, or its
        // Open, Reveal and Cancel would lose the folder under it.
        let old_folders = old_settings.download_folders();
        let new_current = settings.download_folder.clone();
        let finished_files: Vec<String> = {
            use crate::types::{TransferDirection, TransferStatus};
            let manager = state.transfer_manager.read().await;
            // One finishing now may be being copied there from another drive,
            // and a folder that lost its approval would keep the copy.
            let finishing = manager.active.values().any(|t| {
                t.direction == TransferDirection::Download
                    && matches!(t.status, TransferStatus::Verifying | TransferStatus::Completing)
            });
            manager
                .completed
                .iter()
                .filter(|t| {
                    t.direction == TransferDirection::Download && t.status == TransferStatus::Completed
                })
                .filter_map(|t| t.completed_path.clone())
                .chain(finishing.then(|| {
                    let finishing_in = std::path::Path::new(&old_settings.download_folder).join("Downloads");
                    finishing_in.join("finishing").to_string_lossy().into_owned()
                }))
                .collect()
        };
        settings.previous_download_folders = tokio::task::spawn_blocking(move || {
            crate::storage::part_folders::previous_after_settings_change(
                &old_folders,
                &new_current,
                &finished_files,
            )
        })
        .await
        .map_err(|e| coded_ctx("settings_transaction_task_failed", "Save failed", e))?;
    }

    let save_data = {
        let config = state.config.read().await;
        config.prepare_save_settings(&settings).map_err(|e| {
            coded_ctx(
                "settings_serialize_failed",
                "Failed to serialize settings",
                e,
            )
        })?
    };
    {
        let roots = settings.configured_roots();
        let mut explicit_additions = Vec::new();
        let mut release_additions = approved_by_save(&settings, &added_shared_folders);
        // Not one in a folder shared already: that one's approval stands, or is
        // for the user to renew.
        release_additions.extend(
            followed_downloads.iter().filter(|share| !share.covered).map(|share| share.folder.clone()),
        );
        if download_folder_changed {
            // Moving the download folder approves a new sandbox root and
            // redirects every future download, so the path must have come from
            // `pick_download_folder`, not from whatever the renderer submitted.
            // `shared_folders` is protected by being backend-owned outright;
            // this one has to stay writable because the form saves it with
            // everything else, so it is provenance that is checked instead.
            // Only a *change* is gated: an unchanged path re-saved by a
            // background caller with no user present never reaches this branch.
            if !download_root_was_picked(std::path::Path::new(&settings.download_folder)) {
                return Err(coded(
                    "settings_download_folder_not_picked",
                    "Choose the download folder with Browse before saving",
                ));
            }
            let folder = std::path::PathBuf::from(&settings.download_folder);
            tokio::task::spawn_blocking(move || probe_download_folder_writable(&folder))
                .await
                .map_err(|e| coded_ctx("settings_transaction_task_failed", "Save failed", e))?
                .map_err(|e| {
                    coded_ctx(
                        "settings_download_folder_not_writable",
                        "Ember cannot write to this download folder",
                        e,
                    )
                })?;
            explicit_additions.push(settings.download_folder.clone());
        }
        // Picked, as checked above, and now proven writable. The one for
        // finished files is never made: what was picked is there.
        for (changed, folder, sub) in [
            (completed_changed, &settings.completed_folder, None),
            (temp_changed, &settings.temp_folder, Some("Temp")),
        ] {
            if !changed || folder.is_empty() {
                continue;
            }
            let dir = std::path::PathBuf::from(folder);
            tokio::task::spawn_blocking(move || match sub {
                Some(sub) => {
                    let dir = dir.join(sub);
                    std::fs::create_dir_all(&dir)?;
                    probe_writable(&dir)
                }
                None => probe_writable(&dir),
            })
            .await
            .map_err(|e| coded_ctx("settings_transaction_task_failed", "Save failed", e))?
            .map_err(|e| {
                coded_ctx(
                    "settings_download_folder_not_writable",
                    "Ember cannot write to this download folder",
                    e,
                )
            })?;
            explicit_additions.push(folder.clone());
        }
        let registry = state.approved_roots.clone();
        // Last, immediately before the commit and still under
        // `settings_save_lock`: any refusal after the claim would leave the
        // registry and config.json naming different handles. The claim stores
        // the sanitized form already in `settings`, so `save_data` is accurate.
        if username_changed {
            crate::commands::channels::claim_username_on_registry(
                &state,
                &settings.channel_username,
            )
            .await?;
        }
        let (data, tmp, final_path) = save_data;
        let shared_folders = settings.shared_folders.clone();
        let registry_after = registry.clone();
        let persisted = tokio::task::spawn_blocking(move || {
            // One listed before and turned into a link since is not approved
            // as whatever it leads to now.
            explicit_additions.extend(release_additions.into_iter().filter(|folder| {
                match crate::security::filesystem::ensure_not_reparse(std::path::Path::new(folder)) {
                    Ok(_) => true,
                    Err(error) => error.kind() == std::io::ErrorKind::NotFound,
                }
            }));
            let reapprovals: Vec<String> = reapprove
                .into_iter()
                .filter(|folder| {
                    std::fs::symlink_metadata(folder).is_ok()
                        && registry.verify_root(std::path::Path::new(folder)).is_err()
                })
                .collect();
            if !reapprovals.is_empty() {
                tracing::info!("Re-approving download folder on an explicit settings save");
            }
            persist_with_root_transaction(
                registry,
                &roots,
                &explicit_additions,
                &reapprovals,
                || crate::storage::config::AppConfig::write_to_disk(&data, &tmp, &final_path),
            )?;
            anyhow::Ok(
                shared_folders
                    .iter()
                    .any(|folder| registry_after.is_replaced(std::path::Path::new(folder))),
            )
        })
        .await
        .map_err(|e| coded_ctx("settings_transaction_task_failed", "Save failed", e))
        .and_then(|result| result.map_err(|e| coded_ctx("settings_save_failed", "Save failed", e)));
        let share_replaced = match persisted {
            Ok(share_replaced) => share_replaced,
            Err(error) => {
                if username_changed {
                    restore_previous_username_claim(&state, &old_settings.channel_username).await;
                }
                return Err(error);
            }
        };
        // A shared folder with something else in its place is offered for
        // re-approval in the Library, which looks again on this event.
        if share_replaced {
            let _ = app.emit(
                "shared-files-changed",
                serde_json::json!({ "phase": "approval-lapsed" }),
            );
        }
    }
    {
        let mut config = state.config.write().await;
        config.settings = settings.clone();
    }

    if username_changed {
        crate::commands::channels::apply_channel_username_locally(
            &state,
            &settings.channel_username,
        )
        .await;
    }
    if language_changed {
        crate::commands::channels::apply_channel_language_locally(
            &app,
            &state,
            settings.channel_languages(),
        )
        .await;
    }
    // Turning search history off clears what it kept, as the Search bar does
    // its recent queries: the first-seen dates are a record of what was searched.
    if old_settings.save_search_history && !settings.save_search_history {
        let db = state.db.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || db.clear_search_first_seen())
            .await
            .unwrap_or_else(|e| Err(anyhow::anyhow!(e)))
        {
            tracing::warn!("Could not clear the search first-seen dates: {e}");
        }
    }

    // Keep the synchronous mirror used by the close-event handler in sync
    // with the canonical config so that a behavior change made here takes
    // effect on the very next title-bar X click without restarting.
    *state.close_behavior.write() = settings.close_to_tray_behavior.clone();
    state
        .minimize_to_tray
        .store(settings.minimize_to_tray, std::sync::atomic::Ordering::Release);

    // Through the schedule, not straight from the form. While a timetable
    // window is open the caps in force are the rule's, and applying the manual
    // numbers here would undo the schedule until the next background tick put
    // it back — a limit that visibly moves on its own a second after being
    // saved. Both paths resolve the same way, so they cannot disagree.
    //
    // Runs after the config write above, so the background tick cannot be
    // holding a read of the previous settings and then overwrite this target
    // with the stale one it resolved from them.
    crate::background::apply_effective_limits(&app, &state, &settings);

    // In force from here on, under the save lock and so in save order. What was
    // published is taken back below, once the lock is free.
    let cloud_changed = settings.share_cloud_files != old_settings.share_cloud_files;
    if cloud_changed {
        crate::sharing::cloud::set(settings.share_cloud_files);
        crate::sharing::room_library::forget_listings();
    }
    let never_shared_changed = settings.never_shared_extensions != old_settings.never_shared_extensions;
    if never_shared_changed {
        crate::sharing::never_shared::set(&settings.never_shared_extensions);
        crate::sharing::room_library::forget_listings();
    }
    crate::sharing::disk::set_hash_at_low_priority(settings.hash_low_priority);
    crate::release_share::configure(&settings);
    // emberd has no update check for sharing to start at, so it starts now.
    #[cfg(feature = "server")]
    if settings.seed_ember_releases && !old_settings.seed_ember_releases {
        let app = app.clone();
        crate::host::async_runtime::spawn(async move { crate::release_fetch::seed_newest_release(&app).await });
    }
    if old_folder_is_sound {
        remember_picked_download_root(std::path::Path::new(&old_settings.download_folder));
    }
    // The folders of feeds that share their files follow the download folder.
    // So do they a folder for finished files that is shared around them.
    if (settings.download_folder != old_settings.download_folder || completed_changed)
        && !crate::sharing::feed_downloads::sharing_folders().is_empty()
    {
        let app = app.clone();
        crate::host::async_runtime::spawn(async move {
            crate::sharing::feed_shares::reconcile(&app, &[]).await;
        });
    }
    // Awaited, under the save lock: a save turning sharing back on straight
    // after must not find this still deleting what it has just kept. Before
    // the shared-folder changes below, so a moved folder is scanned with its
    // files already in it.
    if let Some(ReleaseFolderChange { from, to }) = release_folder_change {
        let _ = tokio::task::spawn_blocking(move || match to {
            Some(to) => {
                let moved = crate::release_share::migrate(&from, &to);
                tracing::info!("Release sharing: {moved} file(s) moved with the download folder");
            }
            None => crate::release_share::clear(&from),
        })
        .await;
    } else if old_settings.seed_ember_releases
        && !settings.seed_ember_releases
        && !settings.ember_releases_folder.is_empty()
    {
        // Only the installer this install updated with is left to share.
        let folder = std::path::PathBuf::from(&settings.ember_releases_folder);
        let removed = tokio::task::spawn_blocking({
            let folder = folder.clone();
            move || crate::release_share::retain_installers(&folder, crate::release_share::own_installer_suffix())
        })
        .await
        .unwrap_or(0);
        if removed > 0 {
            if let Some(watcher) = state.shared_folder_watcher.clone() {
                watcher.queue_rescan_after(vec![folder], std::time::Duration::from_secs(2));
            }
        }
    }
    if settings.watch_shared_folders != old_settings.watch_shared_folders {
        if let Some(watcher) = state.shared_folder_watcher.clone() {
            let enabled = settings.watch_shared_folders;
            // Taken here, under the save lock and so in save order; adding or
            // dropping every OS watch can block on an offline share, so that
            // runs apart and follows whatever the setting is by then.
            if watcher.note_enabled(enabled) {
                tokio::task::spawn_blocking(move || watcher.apply_enabled());
            }
        }
    }

    // Apply the new concurrent-download cap and promote any queued downloads
    // that the higher cap now allows. Previously this only set the field, so
    // raising the limit left queued downloads waiting until some unrelated
    // event (a completion/failure) happened to trigger promotion.
    let promoted = {
        let mut manager = state.transfer_manager.write().await;
        manager.set_max_concurrent(settings.max_concurrent_downloads)
    };
    if !promoted.is_empty() {
        super::transfers::start_promoted_downloads(&state, &promoted).await;
    }

    // Queue the loop-owned runtime settings before releasing the transaction
    // lock, preserving commit order with a concurrent settings save. Root
    // reconciliation below may wait for a scan that persists cursors under
    // this same lock, so it must run only after the durable transaction ends.
    //
    // Waits briefly for room rather than giving up at once. By now the
    // approved-root set already names the new download folder and no longer
    // names the old one unless downloads are left in it, so a dropped update
    // left the loop starting every download in a folder it could no longer
    // write to until a restart. A full queue is a busy loop, not a dead one,
    // and a few seconds is normally enough.
    let runtime_update_deferred = match state
        .network_tx
        .send_timeout(
            NetworkCommand::UpdateSettings {
                settings: Box::new(settings.clone()),
            },
            std::time::Duration::from_secs(5),
        )
        .await
    {
        Ok(()) => false,
        Err(e) => {
            tracing::warn!(
                "Settings saved to disk, but live network update was dropped (channel full): {e}"
            );
            true
        }
    };
    drop(_settings_save_guard);

    // What may be shared now is for the next walk to list. What may not goes at
    // once: a walk can wait on another, or on hashing the user has stopped.
    if cloud_changed && settings.share_cloud_files == Some(true) {
        let shared = settings.shared_folders.iter().map(std::path::PathBuf::from).collect();
        crate::commands::sharing::queue_rescan(&app, shared);
    } else if cloud_changed && old_settings.share_cloud_files == Some(true) {
        crate::host::async_runtime::spawn(crate::commands::sharing::withdraw_cloud_files(app.clone()));
    }
    if never_shared_changed {
        crate::commands::feeds::note_never_shared_changed(&app, old_settings.never_shared_extensions.clone());
        follow_never_shared(&app, old_settings.never_shared_extensions.clone());
    }
    if let Some(folder) = opened_downloads {
        crate::commands::sharing::queue_rescan(&app, vec![std::path::PathBuf::from(folder)]);
    }
    if !removed_shared_folders.is_empty() || !added_shared_folders.is_empty() {
        // Revoke removed roots from the upload path immediately — the spawned
        // reconcile repeats this, but the guarantee must hold before this
        // command returns.
        {
            let active = state.config.read().await.settings.shared_folders.clone();
            *state.upload_shared_folders.write().await = active;
        }
        // Reconcile in the background: it queues behind `scan_coordination`,
        // which a first-run library hash pass can hold for hours. Blocking the
        // command here froze the Settings save UI for that whole time (and a
        // user retry then failed with `settings_stale_revision`). The task
        // re-reads current config under the lock, so a later save is safe.
        //
        // Registered as a background scan rather than detached: it can sit on
        // `scan_coordination` past the point where the user asks to exit, and
        // an untracked task there is one shutdown cannot join or abort — it
        // would wake when shutdown cancels the scan holding the lock and start
        // a reload behind the authoritative flush.
        let reconcile_app = app.clone();
        let handle = tokio::spawn(async move {
            let state = reconcile_app.state::<AppState>();
            crate::commands::sharing::reconcile_shared_folder_roots(
                &reconcile_app,
                &state,
                &removed_shared_folders,
                &added_shared_folders,
            )
            .await;
        });
        state.register_background_scan(handle).await;
    }

    if runtime_update_deferred {
        return Ok(SaveStep::Saved(Box::new(UpdateSettingsResult {
            outcome: SettingsUpdateOutcome::Deferred,
            settings,
        })));
    }

    // Compared with what this process started on, not with the previous save,
    // so changing a port and then changing it back needs no restart. The
    // network loop reads UPnP once, at startup, to decide whether to map
    // ports, renew the lease and tear the mapping down on exit: disabling it
    // mid-session would leave the mappings and their renewals running, and
    // enabling it would do nothing. Restarting is what honours the new value,
    // and it is also what removes the existing mapping, because shutdown tears
    // down on the value it started with.
    let outcome = if LaunchSettings::from_settings(&settings) != state.launch_settings {
        SettingsUpdateOutcome::RestartRequired
    } else {
        SettingsUpdateOutcome::Applied
    };
    Ok(SaveStep::Saved(Box::new(UpdateSettingsResult { outcome, settings })))
}

#[ember_macros::command]
pub async fn download_nodes_dat(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
) -> Result<NodesDatDownloadResult, String> {
    info!("Downloading nodes.dat from {NODES_DAT_URL}");

    const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;
    let response = crate::security::fetch_pinned_get(NODES_DAT_URL)
        .await
        .map_err(|e| coded_ctx("settings_http_request_failed", "HTTP request failed", e))?
        .error_for_status()
        .map_err(|e| coded_ctx("settings_http_error", "HTTP error", e))?;
    if let Some(cl) = response.content_length() {
        if cl > MAX_RESPONSE_BYTES as u64 {
            return Err(coded(
                "settings_response_too_large",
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
                    "settings_response_read_failed",
                    "Failed to read response body",
                    e,
                )
            })?;
            body.extend_from_slice(&chunk);
            if body.len() > MAX_RESPONSE_BYTES {
                return Err(coded("settings_response_too_large", "Response too large"));
            }
        }
        body
    };

    let data_dir = crate::storage::paths::resolve_data_dir_with_app(&app);
    tokio::fs::create_dir_all(&data_dir).await.map_err(|e| {
        coded_ctx(
            "settings_create_data_dir_failed",
            "Failed to create data dir",
            e,
        )
    })?;

    let nodes_path = data_dir.join("nodes.dat");
    // Parse-validate the buffer in-memory first so we never leave a half-written
    // temp file on disk and so the atomic_write path is also the last write.
    let validation_bytes = bytes.clone();
    let contacts = {
        let scratch = data_dir.join(format!(
            ".nodes.dat.validate.{}.{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let scratch_w = scratch.clone();
        tokio::fs::write(&scratch_w, &validation_bytes)
            .await
            .map_err(|e| {
                coded_ctx(
                    "settings_nodes_dat_scratch_write_failed",
                    "Failed to write nodes.dat scratch",
                    e,
                )
            })?;
        let scratch_r = scratch.clone();
        let parsed = tokio::task::spawn_blocking(move || bootstrap::load_nodes_dat(&scratch_r))
            .await
            .map_err(|e| {
                coded_ctx(
                    "settings_validation_task_failed",
                    "Validation task failed",
                    e,
                )
            })?;
        let _ = tokio::fs::remove_file(&scratch).await;
        match parsed {
            Ok(c) => c,
            Err(e) => {
                return Err(coded_ctx(
                    "settings_nodes_dat_corrupt",
                    "Downloaded file is corrupt",
                    e,
                ))
            }
        }
    };

    {
        let nodes_path_w = nodes_path.clone();
        let write_bytes = bytes.clone();
        tokio::task::spawn_blocking(move || {
            crate::security::atomic_write(&nodes_path_w, &write_bytes, false)
        })
        .await
        .map_err(|e| coded_ctx("settings_save_task_failed", "Save task failed", e))?
        .map_err(|e| {
            coded_ctx(
                "settings_finalize_nodes_dat_failed",
                "Failed to finalize nodes.dat",
                e,
            )
        })?;
    }

    let parsed_count = contacts.len();
    let byte_count = bytes.len();

    // Inject contacts into the running network. The file is already
    // safely on disk above, so a saturated channel here should not
    // surface as a failed save — bootstrap will pick the contacts up
    // on the next launch (or as soon as the network drains the queue
    // and we manually re-trigger). Mirrors the "saved but not applied
    // live" message style used by `update_settings`.
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let (outcome, applied_count) = match state
        .network_tx
        .try_send(NetworkCommand::BootstrapContacts { contacts, tx })
    {
        Ok(()) => match tokio::time::timeout(std::time::Duration::from_secs(5), &mut rx).await {
            Ok(Ok(count)) => (LiveApplyOutcome::Applied, Some(count)),
            Ok(Err(_)) => {
                tracing::warn!(
                    "nodes.dat was saved, but the network task did not confirm live contact injection"
                );
                (LiveApplyOutcome::Deferred, None)
            }
            Err(_) => {
                tracing::warn!("nodes.dat was saved, but live contact injection is still pending");
                let app = app.clone();
                crate::host::async_runtime::spawn(async move {
                    let Ok(applied_count) = rx.await else {
                        return;
                    };
                    let _ = app.emit(
                        "nodes-bootstrap-result",
                        serde_json::json!({
                            "outcome": "applied",
                            "parsed_count": parsed_count,
                            "applied_count": applied_count,
                            "byte_count": byte_count,
                        }),
                    );
                });
                (LiveApplyOutcome::Deferred, None)
            }
        },
        Err(e) => {
            tracing::warn!(
                "nodes.dat saved to disk, but live bootstrap injection was dropped (channel full): {e}"
            );
            (LiveApplyOutcome::Deferred, None)
        }
    };

    info!("Downloaded nodes.dat with {parsed_count} contacts ({byte_count} bytes)");
    Ok(NodesDatDownloadResult {
        outcome,
        parsed_count,
        applied_count,
        byte_count,
    })
}

#[ember_macros::command]
pub async fn download_ipfilter(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
) -> Result<IpFilterDownloadResult, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    // The wizard waits for this before it can finish, so not for long: with the
    // filter on, the daily update fetches a list that is not there yet.
    let limit = std::time::Duration::from_secs(120);
    let (text, entry_count) = crate::commands::ip_filter_list::fetch_default_list(limit).await?;
    let byte_count = text.len();
    let result =
        crate::commands::ip_filter_list::install(&app, &state, text, entry_count, true).await?;
    Ok(IpFilterDownloadResult {
        outcome: match result.outcome {
            IpFilterApplyOutcome::Applied => LiveApplyOutcome::Applied,
            IpFilterApplyOutcome::Deferred => LiveApplyOutcome::Deferred,
            IpFilterApplyOutcome::Failed => LiveApplyOutcome::Failed,
        },
        entry_count,
        byte_count,
    })
}

// ---------------------------------------------------------------------------
// Window lifecycle commands wired up to the close-to-tray UX.
//
// `hide_to_tray` is invoked from the close-confirmation dialog when the user
// picks "Minimize to Tray". `quit_app` is the explicit-exit path (dialog's
// "Exit Ember" button + the tray menu's Quit entry); we route through
// `app.exit(0)` so the existing `RunEvent::Exit` handler in `lib::run` drains
// the network/save pipeline before the process dies.
//
// `set_close_behavior` is a thin wrapper over `update_settings` for the case
// where the dialog flips the saved preference at the same moment as the
// close action — keeps the round trip on a tiny payload instead of pushing
// the entire AppSettings struct just to change a single string.
// ---------------------------------------------------------------------------

#[ember_macros::command(desktop)]
pub fn hide_to_tray(app: crate::host::AppHandle, window: crate::host::WebviewWindow) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    if !crate::tray::reachable() {
        // Hidden with no visible tray icon, the window could not be reached
        // again; minimized, it stays on the taskbar and in the window switcher.
        if let Some(window) = app.get_webview_window("main") {
            window.minimize().map_err(|e| {
                coded_ctx(
                    "settings_hide_window_failed",
                    "Failed to hide main window",
                    e,
                )
            })?;
        }
        return Ok(());
    }
    crate::commands::chat_window::set_chat_window_visible(&app, false);
    if let Some(window) = app.get_webview_window("main") {
        window.hide().map_err(|e| {
            coded_ctx(
                "settings_hide_window_failed",
                "Failed to hide main window",
                e,
            )
        })?;
    }
    Ok(())
}

#[ember_macros::command(desktop)]
pub fn quit_app(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    // Mark the close as user-confirmed so the `WindowEvent::CloseRequested`
    // hook in `lib::run` lets the destroy proceed even when the saved
    // behavior is "tray" or "ask". Exit is initiated via `app.exit(0)`,
    // which still triggers `RunEvent::Exit` and the network shutdown.
    state
        .quit_confirmed
        .store(true, std::sync::atomic::Ordering::Release);
    app.exit(0);
    Ok(())
}

/// Whether the main window holds a cancel or remove the user can still undo.
/// Nothing reaches the backend until its Undo toast expires, so an exit
/// started here first lets the window send it.
static PENDING_UNDO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set once an exit has asked the window to send what is pending.
static QUIT_FLUSH_STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub const QUIT_REQUESTED_EVENT: &str = "ember:quit-requested";
/// How long an exit waits for the window to send what is pending.
const PENDING_UNDO_FLUSH_WAIT: std::time::Duration = std::time::Duration::from_secs(4);

#[ember_macros::command]
pub fn set_pending_undo(window: crate::host::WebviewWindow, pending: bool) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    PENDING_UNDO.store(pending, std::sync::atomic::Ordering::Release);
    Ok(())
}

/// Exit Ember for a quit decided outside the window (the tray, "exit" as the
/// close behavior, "when downloads finish"). With an Undo pending, the window
/// is asked to commit it and exit through `quit_app`; it gets a few seconds
/// before Ember exits regardless.
pub fn exit_app(app: &crate::host::AppHandle) {
    let confirm_and_exit = |app: &crate::host::AppHandle| {
        if let Some(state) = app.try_state::<AppState>() {
            state
                .quit_confirmed
                .store(true, std::sync::atomic::Ordering::Release);
        }
        app.exit(0);
    };
    if !PENDING_UNDO.load(std::sync::atomic::Ordering::Acquire) {
        confirm_and_exit(app);
        return;
    }
    // A second request (the X clicked again while nothing seems to happen)
    // must not exit under the window's feet; the first one's fallback below
    // still bounds the wait.
    if QUIT_FLUSH_STARTED.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    if app.emit(QUIT_REQUESTED_EVENT, ()).is_err() {
        confirm_and_exit(app);
        return;
    }
    let app = app.clone();
    crate::host::async_runtime::spawn(async move {
        tokio::time::sleep(PENDING_UNDO_FLUSH_WAIT).await;
        // The window's `quit_app` got there first, and the shutdown is under
        // way; a second exit could cut a slow one short.
        let quitting = app
            .try_state::<AppState>()
            .is_some_and(|state| state.quit_confirmed.load(std::sync::atomic::Ordering::Acquire));
        if quitting {
            return;
        }
        tracing::warn!("The window did not finish its pending Undo actions in time; exiting");
        confirm_and_exit(&app);
    });
}

/// Whether an exit [`exit_app`] started is waiting on the window's pending
/// Undo actions. Any window can emit [`QUIT_REQUESTED_EVENT`], so the main
/// window asks this before committing them.
#[ember_macros::command(desktop)]
pub fn quit_flush_pending(window: crate::host::WebviewWindow) -> Result<bool, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let pending = QUIT_FLUSH_STARTED.load(std::sync::atomic::Ordering::Acquire);
    if !pending {
        tracing::warn!("Ignoring a quit request that no exit in progress asked for");
    }
    Ok(pending)
}

/// The window's answer to [`QUIT_REQUESTED_EVENT`]: its pending Undo actions
/// are sent, so finish the exit [`exit_app`] started.
///
/// Separate from `quit_app` because any window can emit that event, the
/// popped-out chat included, and the main window cannot tell who did. Only an
/// exit already under way is finished here; anything else is ignored.
#[ember_macros::command(desktop)]
pub fn finish_requested_quit(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    if !QUIT_FLUSH_STARTED.load(std::sync::atomic::Ordering::Acquire) {
        tracing::warn!("Ignoring a quit request that no exit in progress asked for");
        return Ok(());
    }
    state
        .quit_confirmed
        .store(true, std::sync::atomic::Ordering::Release);
    app.exit(0);
    Ok(())
}

/// Consume a close request that arrived before the frontend listener was
/// ready. `swap(false)` makes the handoff one-shot while allowing a later
/// native close to set the latch again.
#[ember_macros::command]
pub fn take_pending_close_request(state: crate::host::State<'_, AppState>) -> Result<bool, String> {
    Ok(state
        .pending_close_request
        .swap(false, std::sync::atomic::Ordering::AcqRel))
}

/// Consume the "we turned the Ember overlay on for you" notice, if startup
/// raised one. One-shot, like the close-request latch: the config migration
/// behind it has already been written and never runs again, so the notice has
/// exactly one chance to reach the user.
#[ember_macros::command]
pub fn take_pending_ember_default_on_notice(
    state: crate::host::State<'_, AppState>,
) -> Result<bool, String> {
    Ok(state
        .pending_ember_default_on_notice
        .swap(false, std::sync::atomic::Ordering::AcqRel))
}

/// Consume the "staged restore failed or is still pending" notice, if
/// startup raised one. One-shot latch, same reason as the Ember-default-on
/// notice: the condition is already on disk and an event fired before the
/// webview is listening would never be shown.
#[ember_macros::command]
pub fn take_pending_restore_failed_notice(
    state: crate::host::State<'_, AppState>,
) -> Result<bool, String> {
    Ok(state
        .pending_restore_failed_notice
        .swap(false, std::sync::atomic::Ordering::AcqRel))
}

/// Consume the "a staged restore was too old and was discarded" notice, if
/// startup raised one. One-shot for the same reason as the latch above.
#[ember_macros::command]
pub fn take_pending_restore_expired_notice(
    state: crate::host::State<'_, AppState>,
) -> Result<bool, String> {
    Ok(state
        .pending_restore_expired_notice
        .swap(false, std::sync::atomic::Ordering::AcqRel))
}

/// Consume the folder an applied restore put in place of a download folder on
/// a network share, if it did. One-shot like the latches above.
#[ember_macros::command]
pub fn take_pending_restore_download_folder_notice(
    state: crate::host::State<'_, AppState>,
) -> Result<Option<String>, String> {
    Ok(state.pending_restore_download_folder_notice.lock().take())
}

/// Consume the folder for finished files an applied restore left out, if it
/// did. One-shot like the latches above.
#[ember_macros::command]
pub fn take_pending_restore_completed_folder_notice(
    state: crate::host::State<'_, AppState>,
) -> Result<Option<String>, String> {
    Ok(state.pending_restore_completed_folder_notice.lock().take())
}

const KNOWN_MET_NOTICE_NONE: u8 = 0;
const KNOWN_MET_NOTICE_UNREADABLE: u8 = 1;
const KNOWN_MET_NOTICE_RESET: u8 = 2;
static PENDING_KNOWN_MET_NOTICE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(KNOWN_MET_NOTICE_NONE);

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct KnownMetNotice {
    /// The catalog was lost and sharing reset to fail-closed, rather than
    /// unreadable this session.
    pub reset: bool,
}

/// Latch the "known.met could not be read" notice for the frontend to take.
pub(crate) fn raise_known_met_notice(reset: bool) {
    let notice = if reset {
        KNOWN_MET_NOTICE_RESET
    } else {
        KNOWN_MET_NOTICE_UNREADABLE
    };
    PENDING_KNOWN_MET_NOTICE.store(notice, std::sync::atomic::Ordering::Release);
}

/// Consume the known.met notice, if the deferred catalog load raised one.
/// Its event is emitted once, seconds into the session, and a webview still
/// starting or reloading then would leave sharing failing closed unexplained.
#[ember_macros::command]
pub fn take_pending_known_met_notice() -> Result<Option<KnownMetNotice>, String> {
    let notice =
        PENDING_KNOWN_MET_NOTICE.swap(KNOWN_MET_NOTICE_NONE, std::sync::atomic::Ordering::AcqRel);
    Ok(match notice {
        KNOWN_MET_NOTICE_UNREADABLE => Some(KnownMetNotice { reset: false }),
        KNOWN_MET_NOTICE_RESET => Some(KnownMetNotice { reset: true }),
        _ => None,
    })
}

#[ember_macros::command(desktop)]
pub async fn set_close_behavior(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    behavior: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let normalized = behavior.trim().to_ascii_lowercase();
    if normalized != "ask" && normalized != "tray" && normalized != "exit" {
        return Err(coded(
            "settings_close_behavior_invalid",
            "Close behavior must be 'ask', 'tray', or 'exit'",
        ));
    }
    let _settings_save_guard = state.settings_save_lock.lock().await;
    let new_settings = persist_settings_change(&state, |settings| {
        settings.close_to_tray_behavior = normalized.clone();
    })
    .await?;
    *state.close_behavior.write() = normalized;
    // An open Settings page holds its own copy, and would otherwise save the
    // old choice back, or take picking it again for no change.
    if let Err(error) = app.emit(SETTINGS_CHANGED_EVENT, &new_settings) {
        tracing::debug!("Could not emit the settings change: {error}");
    }
    Ok(())
}

/// The once-only offer of silent updates to a profile from before they were
/// the default, answered: not made again, and a yes turns them on. A no
/// leaves them as they are, so it never turns off what the user turned on.
#[ember_macros::command(desktop)]
pub async fn answer_silent_update_offer(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    accept: bool,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let _settings_save_guard = state.settings_save_lock.lock().await;
    let new_settings = persist_settings_change(&state, |settings| {
        settings.silent_update_offered = true;
        settings.silent_update_enabled |= accept;
    })
    .await?;
    if let Err(error) = app.emit(SETTINGS_CHANGED_EVENT, &new_settings) {
        tracing::debug!("Could not emit the settings change: {error}");
    }
    Ok(())
}

/// Apply `change` to the settings, written to disk before it is kept in
/// memory (see `update_settings`), so a failed write leaves the two agreeing.
/// The caller holds `settings_save_lock`.
#[cfg(feature = "desktop")]
async fn persist_settings_change(
    state: &AppState,
    change: impl FnOnce(&mut AppSettings),
) -> Result<AppSettings, String> {
    let (new_settings, save_data) = {
        let config = state.config.read().await;
        let mut new_settings = config.settings.clone();
        change(&mut new_settings);
        new_settings.settings_revision = config.settings.settings_revision.saturating_add(1);
        let data = config.prepare_save_settings(&new_settings).map_err(|e| {
            coded_ctx(
                "settings_serialize_failed",
                "Failed to serialize settings",
                e,
            )
        })?;
        (new_settings, data)
    };
    let (data, tmp, final_path) = save_data;
    tokio::task::spawn_blocking(move || {
        crate::storage::config::AppConfig::write_to_disk(&data, &tmp, &final_path)
    })
    .await
    .map_err(|e| coded_ctx("settings_save_failed", "Save failed", e))?
    .map_err(|e| coded_ctx("settings_save_failed", "Save failed", e))?;
    state.config.write().await.settings = new_settings.clone();
    Ok(new_settings)
}

/// Per-friend overrides as this build keeps them: keys lowercased, entries
/// under a key that is not a friend hash dropped, each value normalized,
/// entries left with nothing to override dropped, and no more than
/// [`crate::types::MAX_FRIEND_OVERRIDES`].
pub(crate) fn normalize_friend_overrides(
    overrides: std::collections::BTreeMap<String, crate::types::FriendOverrides>,
) -> std::collections::BTreeMap<String, crate::types::FriendOverrides> {
    overrides
        .into_iter()
        .map(|(key, value)| (key.to_ascii_lowercase(), value))
        .filter(|(key, _)| crate::types::is_friend_override_key(key))
        .map(|(key, value)| (key, value.normalized()))
        .filter(|(_, value)| !value.is_empty())
        .take(crate::types::MAX_FRIEND_OVERRIDES)
        .collect()
}

/// Persist one change to the settings made outside the Settings page: under
/// the save lock, before the in-memory copy moves, then handed to the network
/// loop and announced to every open view. `change` returns false when there is
/// nothing to save.
pub(crate) async fn save_settings_change(
    app: &crate::host::AppHandle,
    state: &AppState,
    change: impl FnOnce(&mut AppSettings) -> Result<bool, String>,
) -> Result<AppSettings, String> {
    let _settings_save_guard = state.settings_save_lock.lock().await;
    let (new_settings, save_data) = {
        let config = state.config.read().await;
        let mut new_settings = config.settings.clone();
        if !change(&mut new_settings)? {
            return Ok(new_settings);
        }
        new_settings.settings_revision = config.settings.settings_revision.saturating_add(1);
        let data = config.prepare_save_settings(&new_settings).map_err(|e| {
            coded_ctx(
                "settings_serialize_failed",
                "Failed to serialize settings",
                e,
            )
        })?;
        (new_settings, data)
    };
    let (data, tmp, final_path) = save_data;
    tokio::task::spawn_blocking(move || {
        crate::storage::config::AppConfig::write_to_disk(&data, &tmp, &final_path)
    })
    .await
    .map_err(|e| coded_ctx("settings_transaction_task_failed", "Save failed", e))?
    .map_err(|e| coded_ctx("settings_save_failed", "Save failed", e))?;
    {
        let mut config = state.config.write().await;
        config.settings = new_settings.clone();
    }
    // Under the save lock, as `update_settings` does, so a concurrent save
    // cannot land in the loop ahead of this one.
    if let Err(e) = state
        .network_tx
        .send_timeout(
            NetworkCommand::UpdateSettings {
                settings: Box::new(new_settings.clone()),
            },
            std::time::Duration::from_secs(5),
        )
        .await
    {
        tracing::warn!("Settings were saved, but the live network update was dropped: {e}");
    }
    if let Err(error) = app.emit(SETTINGS_CHANGED_EVENT, &new_settings) {
        tracing::debug!("Could not emit the settings change: {error}");
    }
    Ok(new_settings)
}

/// Set one friend's exceptions to the friend settings, replacing what they
/// had. Every field left unset follows the global setting; all of them unset
/// removes the friend's entry.
#[ember_macros::command]
pub async fn set_friend_overrides(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    overrides: crate::types::FriendOverrides,
) -> Result<AppSettings, String> {
    // Opens browsing to a friend and lets their files land without a prompt.
    crate::commands::chat_window::require_main_window(&window)?;
    let key = user_hash_hex.trim().to_ascii_lowercase();
    let mut hash = [0u8; 16];
    if !crate::types::is_friend_override_key(&key) || hex::decode_to_slice(&key, &mut hash).is_err() {
        return Err(coded("peers_not_friend", "That is not one of your friends"));
    }
    if !state.friend_hashes.read().await.contains(&hash) {
        return Err(coded("peers_not_friend", "That is not one of your friends"));
    }
    let overrides = overrides.normalized();
    let saved = save_settings_change(&app, &state, move |settings| {
        let before = settings.friend_overrides.get(&key).cloned();
        if overrides.is_empty() {
            settings.friend_overrides.remove(&key);
        } else {
            if before.is_none()
                && settings.friend_overrides.len() >= crate::types::MAX_FRIEND_OVERRIDES
            {
                return Err(coded(
                    "settings_friend_overrides_invalid",
                    "A friend's settings could not be saved",
                ));
            }
            settings.friend_overrides.insert(key.clone(), overrides.clone());
        }
        Ok(settings.friend_overrides.get(&key) != before.as_ref())
    })
    .await?;
    // Removed while this was saving: its own clear may have run first.
    if !state.friend_hashes.read().await.contains(&hash) {
        clear_friend_overrides(&app, &state, &hash).await?;
        return Err(coded("peers_not_friend", "That is not one of your friends"));
    }
    Ok(saved)
}

/// Set the status friends see while we are online. Saved, so it is still
/// ours after a restart, and sent at once to every friend connected now.
#[ember_macros::command]
pub async fn set_friend_status(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    status: crate::types::FriendStatus,
) -> Result<AppSettings, String> {
    save_settings_change(&app, &state, move |settings| {
        let changed = settings.friend_status != status;
        settings.friend_status = status;
        Ok(changed)
    })
    .await
}

/// Stop showing one of the [`crate::types::MUTABLE_NOTICES`], or show it again.
#[ember_macros::command]
pub async fn set_notice_muted(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    notice: String,
    muted: bool,
) -> Result<AppSettings, String> {
    if !crate::types::MUTABLE_NOTICES.contains(&notice.as_str()) {
        return Err(coded("settings_notice_unknown", "That notice cannot be hidden"));
    }
    save_settings_change(&app, &state, move |settings| {
        let listed = settings.muted_notices.contains(&notice);
        if muted == listed {
            return Ok(false);
        }
        if muted {
            settings.muted_notices.push(notice);
        } else {
            settings.muted_notices.retain(|n| *n != notice);
        }
        Ok(true)
    })
    .await
}

/// Forget a removed friend's overrides, so adding them again starts from the
/// global settings rather than from choices made about the old friendship.
pub(crate) async fn clear_friend_overrides(
    app: &crate::host::AppHandle,
    state: &AppState,
    friend: &[u8; 16],
) -> Result<(), String> {
    let key = hex::encode(friend);
    save_settings_change(app, state, move |settings| Ok(settings.friend_overrides.remove(&key).is_some()))
        .await
        .map(|_| ())
}

/// The limits the tray and the status bar change without a trip to Settings.
/// A field left out keeps its saved value.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuickLimitsPatch {
    pub alt_speed_enabled: Option<bool>,
    pub max_upload_speed: Option<u64>,
    pub max_download_speed: Option<u64>,
    pub alt_max_upload_speed: Option<u64>,
    pub alt_max_download_speed: Option<u64>,
}

/// Carries the whole persisted [`AppSettings`] after a save made outside the
/// Settings page, so open views can fold it in.
pub const SETTINGS_CHANGED_EVENT: &str = "ember:settings-changed";

/// Write `patch` into `settings`, returning whether Upload Speed Sense had to
/// be turned off.
///
/// USS senses against the manual upload cap, so setting that cap to Unlimited
/// turns it off — the same as applying Unlimited in Settings does. Refusing
/// instead left the status bar's Unlimited button failing with an error
/// about a feature the popover does not show.
fn apply_quick_limits_patch(settings: &mut AppSettings, patch: &QuickLimitsPatch) -> bool {
    if let Some(on) = patch.alt_speed_enabled {
        settings.alt_speed_enabled = on;
    }
    if let Some(speed) = patch.max_upload_speed {
        settings.max_upload_speed = speed;
    }
    if let Some(speed) = patch.max_download_speed {
        settings.max_download_speed = speed;
    }
    if let Some(speed) = patch.alt_max_upload_speed {
        settings.alt_max_upload_speed = speed;
    }
    if let Some(speed) = patch.alt_max_download_speed {
        settings.alt_max_download_speed = speed;
    }
    let uss_off = settings.uss_enabled && settings.max_upload_speed == 0;
    if uss_off {
        settings.uss_enabled = false;
    }
    uss_off
}

/// Persist `patch`, put the resulting limits in force, and tell the frontend.
pub async fn apply_quick_limits(
    app: &crate::host::AppHandle,
    state: &AppState,
    patch: QuickLimitsPatch,
) -> Result<AppSettings, String> {
    let _settings_save_guard = state.settings_save_lock.lock().await;
    let (new_settings, save_data, uss_turned_off) = {
        let config = state.config.read().await;
        let mut new_settings = config.settings.clone();
        let uss_turned_off = apply_quick_limits_patch(&mut new_settings, &patch);
        validate_quick_limits(&new_settings)?;
        let limits = |s: &AppSettings| {
            (
                s.alt_speed_enabled,
                s.max_upload_speed,
                s.max_download_speed,
                s.alt_max_upload_speed,
                s.alt_max_download_speed,
                s.uss_enabled,
            )
        };
        if limits(&new_settings) == limits(&config.settings) {
            return Ok(new_settings);
        }
        new_settings.settings_revision = config.settings.settings_revision.saturating_add(1);
        let data = config.prepare_save_settings(&new_settings).map_err(|e| {
            coded_ctx(
                "settings_serialize_failed",
                "Failed to serialize settings",
                e,
            )
        })?;
        (new_settings, data, uss_turned_off)
    };
    let (data, tmp, final_path) = save_data;
    tokio::task::spawn_blocking(move || {
        crate::storage::config::AppConfig::write_to_disk(&data, &tmp, &final_path)
    })
    .await
    .map_err(|e| coded_ctx("settings_transaction_task_failed", "Save failed", e))?
    .map_err(|e| coded_ctx("settings_save_failed", "Save failed", e))?;
    {
        let mut config = state.config.write().await;
        config.settings = new_settings.clone();
    }
    // The limits need nothing from the network loop, but USS does: its
    // enabled flag and ping host live there, and only a settings update
    // reaches them. Sent under the save lock, as `update_settings` does, so a
    // concurrent save cannot land in the loop ahead of this one.
    if uss_turned_off {
        if let Err(e) = state
            .network_tx
            .send_timeout(
                NetworkCommand::UpdateSettings {
                    settings: Box::new(new_settings.clone()),
                },
                std::time::Duration::from_secs(5),
            )
            .await
        {
            tracing::warn!(
                "Upload Speed Sense was turned off on disk, but the live network update was dropped: {e}"
            );
        }
    }
    crate::background::apply_effective_limits(app, state, &new_settings);
    if let Err(error) = app.emit(SETTINGS_CHANGED_EVENT, &new_settings) {
        tracing::debug!("Could not emit the settings change: {error}");
    }
    Ok(new_settings)
}

/// The subset of [`validate_settings`] a [`QuickLimitsPatch`] can break.
fn validate_quick_limits(settings: &AppSettings) -> Result<(), String> {
    let uploads = [settings.max_upload_speed, settings.alt_max_upload_speed];
    if uploads.iter().any(|speed| *speed > MAX_CONFIGURED_SPEED_BPS) {
        return Err(coded_ctx(
            "settings_max_upload_speed_invalid",
            format!("Upload speed must be 0 or at most {MAX_CONFIGURED_SPEED_BPS} B/s"),
            MAX_CONFIGURED_SPEED_BPS,
        ));
    }
    let downloads = [settings.max_download_speed, settings.alt_max_download_speed];
    if downloads.iter().any(|speed| *speed > MAX_CONFIGURED_SPEED_BPS) {
        return Err(coded_ctx(
            "settings_max_download_speed_invalid",
            format!("Download speed must be 0 or at most {MAX_CONFIGURED_SPEED_BPS} B/s"),
            MAX_CONFIGURED_SPEED_BPS,
        ));
    }
    Ok(())
}

#[ember_macros::command]
pub async fn set_quick_limits(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    patch: QuickLimitsPatch,
) -> Result<AppSettings, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    apply_quick_limits(&app, &state, patch).await
}

/// Official Ember project website.
const EMBER_WEBSITE_URL: &str = "https://www.emberp2p.org/";

/// The source repository: code, releases and issues.
const EMBER_GITHUB_URL: &str = "https://github.com/untaimed18/Ember-P2P";

/// The official subreddit.
const EMBER_REDDIT_URL: &str = "https://www.reddit.com/r/EmberP2P/";

/// The user guide on the website.
const EMBER_GUIDE_URL: &str = "https://www.emberp2p.org/guide.html";

/// The project's own pages, by name. The frontend names one of these rather
/// than passing a URL: the addresses are hardcoded here so a compromised
/// renderer cannot point the browser at an arbitrary destination.
fn ember_link_url(target: &str) -> Option<&'static str> {
    match target {
        "website" => Some(EMBER_WEBSITE_URL),
        "github" => Some(EMBER_GITHUB_URL),
        "reddit" => Some(EMBER_REDDIT_URL),
        "guide" => Some(EMBER_GUIDE_URL),
        _ => None,
    }
}

/// `version`'s notes in the website's release history (`#release-1-8-0`), or
/// `None` for anything but a plain `major.minor.patch`: the version arrives
/// from the renderer, and only the digits may reach the address.
fn release_notes_url(version: &str) -> Option<String> {
    let parts: Vec<&str> = version.split('.').collect();
    let plain = parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.len() <= 5 && part.bytes().all(|byte| byte.is_ascii_digit()));
    plain.then(|| format!("{EMBER_WEBSITE_URL}#release-{}", parts.join("-")))
}

/// Open a release's notes on the website in the default browser.
#[ember_macros::command(desktop)]
pub async fn open_release_notes(version: String) -> Result<(), String> {
    let url = release_notes_url(&version)
        .ok_or_else(|| coded("settings_unknown_link", "Unknown link"))?;
    crate::security::filesystem::open_url_with_default_app(&url)
        .map_err(|e| coded_ctx("settings_open_link_failed", "Failed to open the link", e))
}

/// Open one of the project's pages (website, GitHub, Reddit) in the default
/// browser.
#[ember_macros::command(desktop)]
pub async fn open_ember_link(target: String) -> Result<(), String> {
    let url = ember_link_url(&target)
        .ok_or_else(|| coded("settings_unknown_link", "Unknown link"))?;
    crate::security::filesystem::open_url_with_default_app(url)
        .map_err(|e| coded_ctx("settings_open_link_failed", "Failed to open the link", e))
}

/// The project's Buy Me a Coffee page.
const EMBER_SUPPORT_URL: &str = "https://buymeacoffee.com/emberp2p";

/// Open the support page in the user's default browser. Hardcoded for the
/// same reason as [`open_ember_link`].
#[ember_macros::command(desktop)]
pub async fn open_support_page() -> Result<(), String> {
    crate::security::filesystem::open_url_with_default_app(EMBER_SUPPORT_URL).map_err(|e| {
        coded_ctx(
            "settings_open_support_failed",
            "Failed to open the support page",
            e,
        )
    })
}

/// The official site, for copying. Same constant [`open_ember_link`] opens
/// so the clipboard and the browser cannot drift.
#[ember_macros::command]
pub fn get_ember_website_url() -> String {
    EMBER_WEBSITE_URL.to_string()
}

/// Longest link this will hand to the browser. Well past any real URL, and
/// short enough that a wall of text pasted into a room is not one.
const EXTERNAL_URL_MAX: usize = 2048;

/// Explicit directional formatting and isolate characters (Unicode Cf).
const fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Validate a link that came from message text before anything opens it.
///
/// Every other opener in this file refuses to take a URL from the renderer at
/// all — the site is a constant and a share target is a name. This one has to,
/// because a link in a room is written by whoever is in the room, and that is
/// the least trusted string in the application. So the rule is an allowlist of
/// exactly two schemes rather than a denylist of bad ones: `opener::open`
/// hands anything else to the shell, and on Windows that includes `file:`,
/// `ms-msdt:` and every other registered protocol handler, which turns a chat
/// line into local code execution.
///
/// Beyond the scheme: a host has to be present (`http:///etc/passwd` parses
/// but names nobody), embedded credentials are refused because `https://
/// trusted.example@evil.test` reads as the trusted host to a human, and any
/// control character or whitespace is refused because those are what smuggle a
/// second argument or a newline past a shell.
fn validate_external_url(raw: &str) -> Result<String, String> {
    let invalid = || {
        coded(
            "settings_open_link_invalid",
            "That link cannot be opened safely",
        )
    };
    if raw.is_empty() || raw.len() > EXTERNAL_URL_MAX {
        return Err(invalid());
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid());
    }
    // Bidi controls are not `is_control` — they are category Cf, not Cc — and
    // they are the ones that matter here: an override inside a link reorders
    // how the host *reads* without changing where it points, so the user
    // confirms one domain and visits another.
    if raw.chars().any(is_bidi_control) {
        return Err(invalid());
    }
    let parsed = url::Url::parse(raw).map_err(|_| invalid())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(invalid());
    }
    if !parsed.has_host() || parsed.host_str().is_none_or(str::is_empty) {
        return Err(invalid());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid());
    }
    // Re-serialised rather than echoed back: what opens is then exactly what
    // the parser understood, not the original bytes around it.
    Ok(parsed.to_string())
}

/// How long to wait for a resolver before refusing the link.
///
/// A click should not hang. Matches the deadline `security::validate_fetch_url`
/// uses for the same reason.
const EXTERNAL_URL_DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Refuse a link whose host is — or resolves to — something other than a
/// public internet destination.
///
/// [`validate_external_url`] settles the shape; this settles the destination.
/// `opener::open` hands the URL to the user's default browser, which will
/// cheerfully fetch `http://127.0.0.1:8080/admin`, `http://192.168.1.1/` or
/// `http://169.254.169.254/latest/meta-data/` — a service bound to loopback, a
/// router's admin page, a cloud metadata endpoint — carrying whatever ambient
/// cookies and LAN position the user has. A link in a room is written by
/// whoever is in the room, so a literal address is the obvious attempt and a
/// domain whose A record points into private space is the quieter one; the
/// same policy the HTTP fetch path enforces has to apply here too.
///
/// Every resolved address is checked rather than the first, because a host
/// answering with one public and one loopback record would otherwise pass or
/// fail on whatever order the resolver happened to return.
///
/// This cannot pin DNS the way [`crate::security::build_pinned_client`] does
/// for our own fetches: the browser is a separate process and resolves the
/// name again itself, so a resolver under the attacker's control can answer
/// differently a moment later. That residual is why the confirmation in
/// [`open_external_url`] names the host — the resolution check removes the
/// destinations a user cannot be expected to judge, and the dialog covers the
/// judgement that is left.
async fn reject_non_public_external_host(validated: &str) -> Result<(), String> {
    let invalid = || {
        coded(
            "settings_open_link_invalid",
            "That link cannot be opened safely",
        )
    };
    // Re-parsed rather than threaded through: `validated` is already this
    // parser's own output, so this agrees with what will actually be opened.
    let parsed = url::Url::parse(validated).map_err(|_| invalid())?;
    let Some(host) = parsed.host() else {
        return Err(invalid());
    };
    let Some(port) = parsed.port_or_known_default() else {
        return Err(invalid());
    };
    match host {
        // `Url::host` yields the address already parsed, so a bracketed IPv6
        // literal or a shortened/zero-compressed form cannot arrive here as a
        // string that the range checks would fail to recognise.
        url::Host::Ipv4(v4) => {
            if crate::security::is_special_use_v4(v4) {
                return Err(invalid());
            }
        }
        url::Host::Ipv6(v6) => {
            if crate::security::is_private_ip(std::net::IpAddr::V6(v6)) {
                return Err(invalid());
            }
        }
        url::Host::Domain(domain) => {
            let lowered = domain.to_ascii_lowercase();
            // RFC 6761: `localhost` and every name under it are loopback by
            // definition. Browsers short-circuit them without consulting a
            // resolver, so the lookup below would never get the chance to
            // object.
            if lowered == "localhost" || lowered.ends_with(".localhost") {
                return Err(invalid());
            }
            // `spawn_blocking(ToSocketAddrs)` cannot be cancelled: a resolver
            // that accepts queries and never answers would strand one blocking
            // worker per clicked link. Tokio's lookup future is cancellable,
            // so the deadline actually releases the task.
            let addrs = tokio::time::timeout(
                EXTERNAL_URL_DNS_TIMEOUT,
                crate::net_bind::lookup_host((lowered.as_str(), port)),
            )
            .await
            .map_err(|_| invalid())?
            .map_err(|_| invalid())?
            .collect::<Vec<std::net::SocketAddr>>();
            // A name that resolves to nothing is not a destination we can
            // vouch for, and handing it over anyway just moves the lookup into
            // the browser where this check cannot see the answer.
            if addrs.is_empty() {
                return Err(invalid());
            }
            if addrs
                .iter()
                .any(|addr| crate::security::is_private_ip(addr.ip()))
            {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

/// Ask the user, natively, before handing a link to the browser.
///
/// The renderer already prompts, but a renderer under someone else's control
/// simply does not run its own prompt before calling this command, so the
/// answer that authorizes the open has to be collected somewhere the webview
/// cannot reach. The host is shown on a line of its own because it is the part
/// that decides where the click goes, and the part that link text is written
/// to disagree with.
///
/// Returns false for a dismissed or closed dialog, so anything other than an
/// explicit "open" leaves the browser untouched.
async fn confirm_external_url(app: &crate::host::AppHandle, validated: &str) -> bool {
    let host = url::Url::parse(validated)
        .ok()
        .and_then(|parsed| parsed.host_str().map(String::from))
        .unwrap_or_default();
    let prompt = format!(
        "{}\n\nThis will open {} in your browser.\n\nOpen it only if you recognise where it goes — the text of a link and its destination do not have to match.",
        elide_for_dialog(validated),
        elide_for_dialog(&host)
    );
    crate::host::confirm(
        app,
        crate::host::Confirm::new("Open this link?", prompt, "Open link", "Cancel").opening(validated),
    )
    .await
}

/// Hand a checked, consented-to link to the browser. emberd's web page
/// already opened it, as the confirmation's button was clicked.
#[cfg(feature = "desktop")]
fn hand_to_browser(url: &str) -> Result<(), String> {
    crate::security::filesystem::open_url_with_default_app(url)
        .map_err(|e| coded_ctx("settings_open_link_failed", "Failed to open the link", e))
}

#[cfg(not(feature = "desktop"))]
fn hand_to_browser(_url: &str) -> Result<(), String> {
    Ok(())
}

/// Ask, natively, before deleting files outright instead of to the Recycle
/// Bin; see the gate in `update_settings`. False for a dismissed or closed
/// dialog, so anything other than an explicit yes keeps the bin.
async fn confirm_permanent_delete(app: &crate::host::AppHandle) -> bool {
    use crate::commands::sharing::TRASH_NAME;
    let prompt = format!(
        "Files you delete from the Library, and finished downloads you cancel, will be deleted permanently instead of going to the {TRASH_NAME}.\n\nThey cannot be recovered afterwards."
    );
    crate::host::confirm(
        app,
        crate::host::Confirm::new("Delete files permanently?", prompt, "Delete permanently", format!("Keep using the {TRASH_NAME}")),
    )
    .await
}

/// Ask, natively, whether the `Downloads` of a newly chosen download folder is
/// shared, when there are files in it already: it can be the user's own.
pub(crate) async fn confirm_downloads_share(app: &crate::host::AppHandle, folder: &str) -> bool {
    let prompt = format!(
        "Finished downloads go to:\n\n{}\n\nIf you share this folder, everything in it is offered to other people, including files that are there already and ones added later. If you don't, new downloads are listed in your Library without being shared.",
        elide_for_dialog(folder)
    );
    crate::host::confirm(
        app,
        crate::host::Confirm::new("Share your finished downloads?", prompt, "Share the folder", "Don't share"),
    )
    .await
}

/// Ask, natively, whether folders the user shares go on being shared now that
/// finished downloads go there, which were not shared where they went before.
async fn confirm_downloads_kept_shared(app: &crate::host::AppHandle, folders: &[String]) -> bool {
    let list = folders.iter().map(|folder| elide_for_dialog(folder)).collect::<Vec<_>>().join("\n");
    let prompt = format!(
        "Finished downloads go here now:\n\n{list}\n\nThat is in a folder you share. In your old download folder, they were not shared.\n\nIf you keep sharing it, new downloads there are offered to other people. If you stop, nothing in it is shared any more, including files that are there already."
    );
    crate::host::confirm(
        app,
        crate::host::Confirm::new("Keep sharing your finished downloads?", prompt, "Keep sharing", "Stop sharing"),
    )
    .await
}

/// Ask, natively, before a site joins the web-services list.
///
/// The list decides where [`open_web_service`] may send the user, and that
/// command deliberately does not prompt: a diagnostic clicked several times
/// while triaging one download would teach people to dismiss the dialog that
/// matters. Consent has to sit somewhere, though, because `web_services` is not
/// backend-owned — a compromised webview can put a URL in an `update_settings`
/// payload — so it sits here, on the one event that introduces a destination.
///
/// Asking on the addition rather than on the open is also the more useful
/// question: "may this site learn which files you look up" is a property of the
/// site, asked once, rather than of the file, asked forever.
///
/// Returns false for a dismissed or closed dialog, so anything other than an
/// explicit "add" leaves the stored list alone.
async fn confirm_web_service_additions(
    app: &crate::host::AppHandle,
    added: &[crate::webservices::WebService],
    locale: &str,
) -> bool {
    let question = web_service_question(locale);
    let sites = added
        .iter()
        .map(|service| {
            format!(
                "{} — {}",
                elide_for_dialog(&service.name),
                elide_for_dialog(&crate::webservices::service_host(&service.url))
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let prompt = format!("{sites}\n\n{}", question.body);
    let title = if added.len() == 1 { question.one } else { question.several };
    crate::host::confirm(app, crate::host::Confirm::new(title, prompt, question.add, question.cancel)).await
}

/// The question [`confirm_web_service_additions`] asks, in one language.
struct WebServiceQuestion {
    locale: &'static str,
    one: &'static str,
    several: &'static str,
    body: &'static str,
    add: &'static str,
    cancel: &'static str,
}

/// In `locale`, or in English for one not listed. Kept here: a page that could
/// word the question could word it as anything.
fn web_service_question(locale: &str) -> &'static WebServiceQuestion {
    WEB_SERVICE_QUESTIONS
        .iter()
        .find(|question| question.locale.eq_ignore_ascii_case(locale))
        .unwrap_or(&WEB_SERVICE_QUESTIONS[0])
}

/// English first.
static WEB_SERVICE_QUESTIONS: [WebServiceQuestion; 10] = [
    WebServiceQuestion {
        locale: "en",
        one: "Add this web service?",
        several: "Add these web services?",
        body: "Opening a web service for a file tells that site which file you are looking for. Ember asks once, here, and not again each time you use it.\n\nAdd it only if you recognise the site.",
        add: "Add",
        cancel: "Cancel",
    },
    WebServiceQuestion {
        locale: "de",
        one: "Diesen Webdienst hinzufügen?",
        several: "Diese Webdienste hinzufügen?",
        body: "Wenn Sie einen Webdienst für eine Datei öffnen, erfährt diese Seite, nach welcher Datei Sie suchen. Ember fragt nur dieses eine Mal und nicht bei jeder Nutzung.\n\nFügen Sie nur Seiten hinzu, die Sie kennen.",
        add: "Hinzufügen",
        cancel: "Abbrechen",
    },
    WebServiceQuestion {
        locale: "es",
        one: "¿Añadir este servicio web?",
        several: "¿Añadir estos servicios web?",
        body: "Al abrir un servicio web para un archivo, ese sitio sabrá qué archivo buscas. Ember lo pregunta una sola vez, aquí, y no cada vez que lo uses.\n\nAñade solo sitios que conozcas.",
        add: "Añadir",
        cancel: "Cancelar",
    },
    WebServiceQuestion {
        locale: "fr",
        one: "Ajouter ce service web ?",
        several: "Ajouter ces services web ?",
        body: "Ouvrir un service web pour un fichier indique à ce site quel fichier vous cherchez. Ember le demande une seule fois, ici, et non à chaque utilisation.\n\nN'ajoutez que des sites que vous connaissez.",
        add: "Ajouter",
        cancel: "Annuler",
    },
    WebServiceQuestion {
        locale: "it",
        one: "Aggiungere questo servizio web?",
        several: "Aggiungere questi servizi web?",
        body: "Aprire un servizio web per un file comunica a quel sito quale file stai cercando. Ember lo chiede una sola volta, qui, e non a ogni utilizzo.\n\nAggiungi solo siti che conosci.",
        add: "Aggiungi",
        cancel: "Annulla",
    },
    WebServiceQuestion {
        locale: "pl",
        one: "Dodać ten serwis WWW?",
        several: "Dodać te serwisy WWW?",
        body: "Otwarcie serwisu WWW dla pliku informuje tę stronę, jakiego pliku szukasz. Ember pyta tylko raz, tutaj, a nie przy każdym użyciu.\n\nDodawaj tylko strony, które znasz.",
        add: "Dodaj",
        cancel: "Anuluj",
    },
    WebServiceQuestion {
        locale: "pt-BR",
        one: "Adicionar este serviço web?",
        several: "Adicionar estes serviços web?",
        body: "Abrir um serviço web para um arquivo informa ao site qual arquivo você procura. O Ember pergunta uma única vez, aqui, e não a cada uso.\n\nAdicione apenas sites que você conhece.",
        add: "Adicionar",
        cancel: "Cancelar",
    },
    WebServiceQuestion {
        locale: "ru",
        one: "Добавить этот веб-сервис?",
        several: "Добавить эти веб-сервисы?",
        body: "Открывая веб-сервис для файла, вы сообщаете этому сайту, какой файл ищете. Ember спрашивает об этом один раз, здесь, а не при каждом использовании.\n\nДобавляйте только те сайты, которые вы знаете.",
        add: "Добавить",
        cancel: "Отмена",
    },
    WebServiceQuestion {
        locale: "zh-CN",
        one: "添加此网络服务？",
        several: "添加这些网络服务？",
        body: "为文件打开网络服务会让该网站知道你在找哪个文件。Ember 只在此处询问一次，之后每次使用时不再询问。\n\n请只添加你认识的网站。",
        add: "添加",
        cancel: "取消",
    },
    WebServiceQuestion {
        locale: "zh-TW",
        one: "新增此網路服務？",
        several: "新增這些網路服務？",
        body: "為檔案開啟網路服務會讓該網站知道你在找哪個檔案。Ember 只在此處詢問一次，之後每次使用時不再詢問。\n\n請只新增你認識的網站。",
        add: "新增",
        cancel: "取消",
    },
];

/// Open a link found in a message, in the default browser.
///
/// Nothing about the request is trusted: the string is the least trusted one
/// in the application, and the confirmation the renderer shows is the
/// renderer's own and can simply be skipped. So the shape is checked
/// ([`validate_external_url`]), the destination is checked
/// ([`reject_non_public_external_host`]), and the consent is collected
/// natively ([`confirm_external_url`]) before anything is handed to the shell.
#[ember_macros::command]
pub async fn open_external_url(app: crate::host::AppHandle, url: String) -> Result<(), String> {
    let safe = validate_external_url(&url)?;
    reject_non_public_external_host(&safe).await?;
    if !confirm_external_url(&app, &safe).await {
        // Declining is not a failure. Every native dialog in this crate
        // reports a dismissal as "nothing happened" (`pick_download_folder`,
        // `pick_and_import_ipfilter_file` both return `Ok(None)`), and an
        // error toast after someone deliberately chose Cancel is noise.
        info!("External link was not opened: the native confirmation was declined");
        return Ok(());
    }
    hand_to_browser(&safe)
}

/// Open a configured web service for one file.
///
/// This is eMule's right-click → *Web services*: a curated site is asked about
/// a specific file, most usefully "how many complete sources has the network
/// seen", which is the question a download that will not finish raises.
///
/// The renderer names *which* service by index and supplies the file's facts;
/// the template itself is read from settings here, so the URL that gets opened
/// is one the user stored rather than one the webview composed.
///
/// **Substitution has to happen before validation, and that ordering is the
/// whole reason this command exists** rather than the renderer building a URL
/// and calling [`open_external_url`]. A template's placeholder is written
/// `#hashid`, and `#` starts a URL fragment — so `https://x.test/?hash=#hashid`
/// parses as a URL with an empty query and a fragment of `hashid`. Nothing
/// about the destination can be judged until the placeholders are gone.
///
/// Once they are, it is an ordinary external link and goes through two of the
/// three gates a link pasted into a room does: the shape
/// ([`validate_external_url`]) and the destination
/// ([`reject_non_public_external_host`]). The third — native consent — was
/// collected when the site joined the list ([`confirm_web_service_additions`]),
/// rather than here, because this is a diagnostic clicked several times while
/// triaging one download and a dialog on each use is a dialog people learn to
/// dismiss.
///
/// That trade only holds while the list is genuinely the user's, so the two
/// renderer-supplied halves are both bounded: the site comes from settings by
/// index, and `file_hash` has to *be* a hash. Without that second check a
/// compromised webview could still pick an approved site and use `#hashid` as a
/// query parameter of its own, which is a channel out of a renderer whose CSP
/// gives it none. `file_name` is peer-supplied text by design — it is the file's
/// name — and reaches the URL percent-encoded, inside the length
/// [`validate_external_url`] enforces.
#[ember_macros::command(desktop)]
pub async fn open_web_service(
    state: crate::host::State<'_, AppState>,
    service_index: usize,
    file_hash: String,
    file_name: String,
    file_size: u64,
) -> Result<(), String> {
    let safe = web_service_link(&state, service_index, &file_hash, &file_name, file_size).await?;
    crate::security::filesystem::open_url_with_default_app(&safe).map_err(|e| {
        coded_ctx(
            "settings_open_link_failed",
            "Failed to open the link",
            e,
        )
    })
}

/// The address [`open_web_service`] opens, checked.
async fn web_service_link(
    state: &AppState,
    service_index: usize,
    file_hash: &str,
    file_name: &str,
    file_size: u64,
) -> Result<String, String> {
    let file_hash = file_hash.trim();
    // Empty is ordinary: a file still being hashed, or a search hit that
    // arrived without one. Anything else has to be an eD2K hash.
    if !file_hash.is_empty()
        && (file_hash.len() != 32 || !file_hash.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(coded(
            "settings_web_service_bad_hash",
            "That file has no usable eD2K hash",
        ));
    }
    let template = {
        let config = state.config.read().await;
        config
            .settings
            .web_services
            .get(service_index)
            .map(|service| service.url.clone())
            .ok_or_else(|| {
                coded(
                    "settings_web_service_missing",
                    "That web service is no longer configured",
                )
            })?
    };
    let filled = crate::webservices::substitute_placeholders(
        &template,
        &crate::webservices::FileFacts {
            hash: file_hash,
            name: file_name.trim(),
            size: file_size,
        },
    )
    .ok_or_else(|| {
        coded(
            "settings_open_link_invalid",
            "That link cannot be opened safely",
        )
    })?;
    let safe = validate_external_url(&filled)?;
    reject_non_public_external_host(&safe).await?;
    Ok(safe)
}

/// emberd: the addresses the desktop app's link openers open, for the web
/// page to open in a tab of its own.
#[ember_macros::command(server)]
pub fn ember_link_address(target: String) -> Result<String, String> {
    ember_link_url(&target)
        .map(str::to_string)
        .ok_or_else(|| coded("settings_unknown_link", "Unknown link"))
}

#[ember_macros::command(server)]
pub fn release_notes_address(version: String) -> Result<String, String> {
    release_notes_url(&version).ok_or_else(|| coded("settings_unknown_link", "Unknown link"))
}

#[ember_macros::command(server)]
pub fn support_page_address() -> String {
    EMBER_SUPPORT_URL.to_string()
}

#[ember_macros::command(server)]
pub fn ember_share_address(target: String, text: String) -> Result<String, String> {
    ember_share_intent_url(&target, &text)
}

#[ember_macros::command(server)]
pub async fn web_service_address(
    state: crate::host::State<'_, AppState>,
    service_index: usize,
    file_hash: String,
    file_name: String,
    file_size: u64,
) -> Result<String, String> {
    web_service_link(&state, service_index, &file_hash, &file_name, file_size).await
}

/// Read an eMule `webservices.dat` the user picks, and return what it holds.
///
/// Deliberately returns the parsed entries instead of writing them: the
/// Settings form merges them into its list and saves through
/// [`update_settings`] like any other edit, so there is one persistence path
/// rather than two that can disagree.
///
/// The file is chosen in a native dialog *here* rather than accepted as a path
/// from the renderer, for the reason `pick_and_import_ipfilter_file` and
/// `pick_and_load_collection` both give: picking a file in the OS dialog is the
/// user's authorization, and a path arriving over IPC is not.
///
/// `Ok(None)` means the user dismissed the picker.
#[ember_macros::command(desktop)]
pub async fn pick_and_import_webservices_file(
    app: crate::host::AppHandle,
    title: Option<String>,
    filter: Option<String>,
) -> Result<Option<Vec<crate::webservices::WebService>>, String> {
    let dialog_title = super::picker_title(title, "Choose an eMule webservices.dat");
    let filter_name = super::picker_title(filter, "eMule web services");
    let picker = app.clone();
    let selected = tokio::task::spawn_blocking(move || {
        picker
            .dialog()
            .file()
            .set_title(dialog_title)
            .add_filter(filter_name, &["dat", "txt"])
            .blocking_pick_file()
            .map(|file| {
                file.into_path().map_err(|e| {
                    coded_ctx(
                        "settings_webservices_import_failed",
                        "Could not read that file",
                        e,
                    )
                })
            })
    })
    .await
    .map_err(|e| {
        coded_ctx(
            "settings_webservices_import_failed",
            "Could not read that file",
            e,
        )
    })?;
    let Some(path) = selected.transpose()? else {
        return Ok(None);
    };
    let services = read_webservices_file(path).await?;
    info!(
        "Imported {} web service(s) from a picked webservices.dat",
        services.len()
    );
    Ok(Some(services))
}

/// emberd: read a webservices.dat sent from the browser's computer.
#[ember_macros::command(server)]
pub async fn import_webservices_upload(upload: String) -> Result<Vec<crate::webservices::WebService>, String> {
    let path = crate::server::uploads::uploaded(&upload)?;
    let services = read_webservices_file(path).await;
    crate::server::uploads::discard(&upload);
    services
}

/// The services a webservices.dat lists, read off the async runtime.
async fn read_webservices_file(path: std::path::PathBuf) -> Result<Vec<crate::webservices::WebService>, String> {
    tokio::task::spawn_blocking(move || -> Result<Vec<_>, String> {
        let meta = std::fs::metadata(&path).map_err(|e| {
            coded_ctx(
                "settings_webservices_import_failed",
                "Could not read that file",
                e,
            )
        })?;
        // A real webservices.dat is a few lines of text. The cap is here
        // because the picker hands back whatever was selected, and reading an
        // arbitrarily large file to find at most a handful of entries is work
        // with no upside.
        if meta.len() > crate::webservices::MAX_WEBSERVICES_FILE_BYTES {
            return Err(coded(
                "settings_webservices_too_large",
                "That file is too large to be a webservices.dat",
            ));
        }
        let bytes = std::fs::read(&path).map_err(|e| {
            coded_ctx(
                "settings_webservices_import_failed",
                "Could not read that file",
                e,
            )
        })?;
        // Lossy on purpose: eMule wrote these in the local code page for years,
        // so a stray byte in a service *name* should cost that character rather
        // than the whole import. A mangled URL is refused by validation anyway.
        let text = String::from_utf8_lossy(&bytes);
        Ok(crate::webservices::parse_webservices_dat(&text))
    })
    .await
    .map_err(|e| {
        coded_ctx(
            "settings_webservices_import_failed",
            "Could not read that file",
            e,
        )
    })?
}

/// The example service offered in Settings, as `(name, url)`.
///
/// Read from the core rather than typed into the renderer so the string that
/// gets stored is the one that was reviewed, and so the offer and the validation
/// cannot drift apart.
#[ember_macros::command]
pub fn get_example_web_service() -> crate::webservices::WebService {
    crate::webservices::WebService {
        name: crate::webservices::EXAMPLE_SERVICE_NAME.to_string(),
        url: crate::webservices::EXAMPLE_SERVICE_URL.to_string(),
    }
}

/// Where `ember.log` and its rotated copies live.
///
/// Resolved here rather than taken from the renderer, so neither this nor
/// [`open_log_folder`] can be pointed somewhere else. Shown as text as well as
/// opened: a bug report needs the path even when the file manager will not
/// launch, and a tester on a locked-down machine can still get there by hand.
#[ember_macros::command]
pub fn get_log_folder_path() -> String {
    crate::storage::paths::resolve_data_dir()
        .join("logs")
        .to_string_lossy()
        .into_owned()
}

/// Reveal the log folder in the system file manager.
///
/// Logs are pseudonymised — IPs, paths, hashes and search text are replaced
/// with tokens — unless `EMBER_VERBOSE_DIAGNOSTICS` was set for the session,
/// which stays env-only precisely so this button cannot produce a file that is
/// unsafe to send anyone.
#[ember_macros::command(desktop)]
pub async fn open_log_folder() -> Result<(), String> {
    let dir = crate::storage::paths::resolve_data_dir().join("logs");
    // Created rather than reported missing: file logging makes this on startup,
    // but if that failed then an empty folder still answers "where do the logs
    // go" better than an error the user cannot act on.
    std::fs::create_dir_all(&dir).map_err(|e| {
        coded_ctx(
            "settings_open_logs_failed",
            "Failed to open the log folder",
            e,
        )
    })?;
    crate::security::filesystem::open_with_default_app(&dir).map_err(|e| {
        coded_ctx(
            "settings_open_logs_failed",
            "Failed to open the log folder",
            e,
        )
    })
}

/// Longest share caption the frontend may send. Tweet-sized; anything larger
/// is not a caption, it is a way to stuff a query string.
const EMBER_SHARE_TEXT_MAX: usize = 280;

fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Intent URL for a named share target. The site is always
/// [`EMBER_WEBSITE_URL`]; `target` is an allowlist, not a URL.
fn ember_share_intent_url(target: &str, text: &str) -> Result<String, String> {
    if text.len() > EMBER_SHARE_TEXT_MAX {
        return Err(coded(
            "settings_share_text_too_long",
            "Share text is too long",
        ));
    }
    if text.chars().any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t') {
        return Err(coded(
            "settings_share_text_invalid",
            "Share text contains invalid characters",
        ));
    }
    let url_q = percent_encode_query(EMBER_WEBSITE_URL);
    let text_q = percent_encode_query(text);
    let intent = match target {
        "x" => format!("https://x.com/intent/tweet?url={url_q}&text={text_q}"),
        "facebook" => format!("https://www.facebook.com/sharer/sharer.php?u={url_q}"),
        "reddit" => format!("https://www.reddit.com/submit?url={url_q}&title={text_q}"),
        "bluesky" => format!("https://bsky.app/intent/compose?text={text_q}%20{url_q}"),
        "linkedin" => format!("https://www.linkedin.com/sharing/share-offsite/?url={url_q}"),
        "telegram" => format!("https://t.me/share/url?url={url_q}&text={text_q}"),
        "whatsapp" => format!("https://api.whatsapp.com/send?text={text_q}%20{url_q}"),
        "email" => {
            let body_q = percent_encode_query(&format!("{text}\n\n{EMBER_WEBSITE_URL}"));
            format!("mailto:?subject={text_q}&body={body_q}")
        }
        _ => {
            return Err(coded(
                "settings_unknown_share_target",
                "Unknown share target",
            ))
        }
    };
    Ok(intent)
}

/// Open a share sheet for the official Ember website in the default browser
/// (or the mail client, for email).
///
/// `target` is a name (`x`, `facebook`, …), never a URL. The site itself is
/// the same hardcoded constant [`open_ember_link`] uses, so a compromised
/// renderer cannot point this at an arbitrary host.
#[ember_macros::command(desktop)]
pub async fn open_ember_share(target: String, text: String) -> Result<(), String> {
    let intent = ember_share_intent_url(&target, &text)?;
    crate::security::filesystem::open_url_with_default_app(&intent).map_err(|e| {
        coded_ctx(
            "settings_open_share_failed",
            "Failed to open the share link",
            e,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn friend_overrides_normalize_to_what_this_build_keeps() {
        use crate::types::{FriendOverrides, CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB, MAX_FRIEND_OVERRIDES};
        let chat_off = FriendOverrides {
            chat: Some(false),
            ..FriendOverrides::default()
        };
        let mut map = std::collections::BTreeMap::new();
        map.insert(hex::encode([1u8; 16]), chat_off.clone());
        map.insert(hex::encode([2u8; 16]), FriendOverrides::default());
        map.insert(hex::encode([0xABu8; 16]).to_ascii_uppercase(), chat_off.clone());
        map.insert("not a hash".to_string(), chat_off.clone());
        map.insert(
            hex::encode([4u8; 16]),
            FriendOverrides {
                auto_accept_mb: Some(u64::MAX),
                ..FriendOverrides::default()
            },
        );
        let normalized = normalize_friend_overrides(map);
        assert_eq!(normalized.len(), 3, "{normalized:?}");
        assert_eq!(normalized.get(&hex::encode([1u8; 16])), Some(&chat_off));
        assert_eq!(normalized.get(&hex::encode([0xABu8; 16])), Some(&chat_off), "lowercased, kept");
        assert_eq!(
            normalized[&hex::encode([4u8; 16])].auto_accept_mb,
            Some(CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB)
        );
        assert_eq!(normalize_friend_overrides(normalized.clone()), normalized);

        let many: std::collections::BTreeMap<_, _> = (0..MAX_FRIEND_OVERRIDES + 5)
            .map(|i| (format!("{i:032x}"), chat_off.clone()))
            .collect();
        assert_eq!(normalize_friend_overrides(many).len(), MAX_FRIEND_OVERRIDES);
    }

    #[test]
    fn known_met_notice_waits_for_the_frontend_and_is_taken_once() {
        raise_known_met_notice(false);
        assert_eq!(
            take_pending_known_met_notice().unwrap(),
            Some(KnownMetNotice { reset: false })
        );
        assert_eq!(take_pending_known_met_notice().unwrap(), None);
        raise_known_met_notice(true);
        assert_eq!(
            take_pending_known_met_notice().unwrap(),
            Some(KnownMetNotice { reset: true })
        );
        assert_eq!(take_pending_known_met_notice().unwrap(), None);
    }

    /// Removing one root must not prune state that belongs to a whole-drive
    /// share still in the list, and removing the drive share prunes its own.
    #[cfg(windows)]
    #[test]
    fn pruning_a_removed_root_respects_a_shared_drive_root() {
        let drive = r"\\?\D:\".to_string();
        let other = r"\\?\E:\Music".to_string();
        let on_drive = crate::search::index::normalize_path_key(r"D:\Films\a.mkv");
        let on_other = crate::search::index::normalize_path_key(r"E:\Music\b.mp3");
        let mut settings = AppSettings::default();
        settings.pending_share_states.insert(on_drive.clone(), false);
        settings.pending_share_states.insert(on_other.clone(), false);

        prune_removed_shared_folder_state(
            &mut settings,
            std::slice::from_ref(&other),
            std::slice::from_ref(&drive),
        );
        assert!(settings.pending_share_states.contains_key(&on_drive));
        assert!(!settings.pending_share_states.contains_key(&on_other));

        prune_removed_shared_folder_state(&mut settings, std::slice::from_ref(&drive), &[]);
        assert!(
            settings.pending_share_states.is_empty(),
            "unsharing the drive clears what was kept under it"
        );
    }

    /// A link in a room is written by whoever is in the room. `opener::open`
    /// hands whatever it is given to the shell, so the scheme check is the
    /// whole defence — on Windows a `file:` or `ms-msdt:` link would otherwise
    /// turn a chat line into local code execution.
    #[test]
    fn only_plain_web_links_from_message_text_are_openable() {
        assert_eq!(
            validate_external_url("https://example.com/a?b=c#d").unwrap(),
            "https://example.com/a?b=c#d"
        );
        assert!(validate_external_url("http://example.com").is_ok());

        for hostile in [
            "file:///C:/Windows/System32/calc.exe",
            "ms-msdt:/id PCWDiagnostic",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox",
            "smb://attacker.test/share",
            "ftp://example.com",
            // No host to speak of.
            "https://",
            // Reads as the trusted host right up to the `@`.
            "https://accounts.google.com@evil.test/",
            "https://user:pw@evil.test/",
            // Whitespace and control bytes are how a second argument or a
            // newline gets smuggled past a shell.
            "https://example.com/ two",
            "https://example.com/\nX",
            "https://example.com/\u{0}",
            // Reads as `https://gnp.example.com` with the override applied,
            // while pointing at `moc.elpmaxe.png`.
            "https://\u{202E}gnp.elpmaxe.moc\u{202C}/x",
            "https://example.com/\u{200F}",
            "",
        ] {
            assert!(
                validate_external_url(hostile).is_err(),
                "{hostile} must not be openable"
            );
        }

        let too_long = format!("https://example.com/{}", "a".repeat(EXTERNAL_URL_MAX));
        assert!(validate_external_url(&too_long).is_err());

        // Scheme comparison is on the parsed scheme, so case cannot dodge it.
        assert!(validate_external_url("HTTPS://example.com").is_ok());
        assert!(validate_external_url("FILE:///etc/passwd").is_err());

        // Three slashes is not an empty host. WHATWG skips the extra one for a
        // special scheme, so this is an ordinary request to a host called
        // `etc` rather than a path traversal — pinned so it does not get
        // "fixed" into the refusal list on the strength of how it reads.
        assert_eq!(
            validate_external_url("http:///etc/passwd").unwrap(),
            "http://etc/passwd"
        );
    }

    #[test]
    fn ember_share_intents_stay_on_allowlisted_hosts_and_the_official_site() {
        let text = "Ember P2P";
        let encoded_site = percent_encode_query(EMBER_WEBSITE_URL);

        let x = ember_share_intent_url("x", text).unwrap();
        assert!(x.starts_with("https://x.com/intent/tweet?"));
        assert!(x.contains(&encoded_site));

        let facebook = ember_share_intent_url("facebook", text).unwrap();
        assert!(facebook.starts_with("https://www.facebook.com/sharer/sharer.php?"));
        assert!(facebook.contains(&encoded_site));

        let reddit = ember_share_intent_url("reddit", text).unwrap();
        assert!(reddit.starts_with("https://www.reddit.com/submit?"));
        assert!(reddit.contains(&encoded_site));

        let bluesky = ember_share_intent_url("bluesky", text).unwrap();
        assert!(bluesky.starts_with("https://bsky.app/intent/compose?"));
        assert!(bluesky.contains(&encoded_site));

        let linkedin = ember_share_intent_url("linkedin", text).unwrap();
        assert!(linkedin.starts_with("https://www.linkedin.com/sharing/share-offsite/?"));
        assert!(linkedin.contains(&encoded_site));

        let telegram = ember_share_intent_url("telegram", text).unwrap();
        assert!(telegram.starts_with("https://t.me/share/url?"));
        assert!(telegram.contains(&encoded_site));

        let whatsapp = ember_share_intent_url("whatsapp", text).unwrap();
        assert!(whatsapp.starts_with("https://api.whatsapp.com/send?"));
        assert!(whatsapp.contains(&encoded_site));

        let email = ember_share_intent_url("email", text).unwrap();
        assert!(email.starts_with("mailto:?"));
        assert!(email.contains(&encoded_site));

        let encoded_text = percent_encode_query(text);
        assert!(x.contains(&encoded_text), "X caption must be encoded into the intent");
        assert!(reddit.contains(&encoded_text));
        assert!(bluesky.contains(&encoded_text));
        assert!(telegram.contains(&encoded_text));
        assert!(whatsapp.contains(&encoded_text));
        assert!(email.contains(&encoded_text));
    }

    #[test]
    fn ember_share_encodes_text_so_it_cannot_inject_query_params() {
        let hijack = "hi&url=https://evil.example/";
        let x = ember_share_intent_url("x", hijack).unwrap();
        assert!(
            !x.contains("&url=https://evil.example/"),
            "raw ampersands in caption must not add query parameters"
        );
        assert!(x.contains(&percent_encode_query(hijack)));
        assert!(x.contains(&percent_encode_query(EMBER_WEBSITE_URL)));
    }

    #[test]
    fn ember_share_rejects_unknown_targets_and_overlong_text() {
        assert!(ember_share_intent_url("https://evil.example/", "hi").is_err());
        assert!(ember_share_intent_url("javascript", "hi").is_err());
        assert!(ember_share_intent_url("X", "hi").is_err(), "allowlist is lowercase");
        let too_long = "n".repeat(EMBER_SHARE_TEXT_MAX + 1);
        assert!(ember_share_intent_url("x", &too_long).is_err());
        assert!(ember_share_intent_url("x", "ok\0no").is_err());
    }

    #[test]
    fn get_ember_website_url_is_the_hardcoded_site() {
        assert_eq!(get_ember_website_url(), EMBER_WEBSITE_URL);
        assert!(EMBER_WEBSITE_URL.starts_with("https://"));
    }

    #[test]
    fn ember_links_are_a_fixed_allowlist_of_https_pages() {
        for target in ["website", "github", "reddit", "guide"] {
            let url = ember_link_url(target).expect(target);
            assert!(url.starts_with("https://"), "{target}: {url}");
        }
        assert_eq!(ember_link_url("website"), Some(EMBER_WEBSITE_URL));
        assert_eq!(ember_link_url("GitHub"), None, "names are lowercase");
        assert_eq!(ember_link_url("https://evil.example/"), None);
    }

    /// Finished downloads stay shared when the download folder changes, if they
    /// were; files already in the new one are asked about first.
    #[test]
    fn the_share_of_finished_downloads_follows_the_download_folder() {
        let downloads_share_to_follow =
            |new: &AppSettings, old: &AppSettings| super::downloads_share_to_follow(new, old, &|_| true);
        // Not the temp folder: on Windows that is in AppData, which is never shared.
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!(
            "ember-downloads-share-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let text = |path: &std::path::Path| path.to_string_lossy().into_owned();
        let (first, second) = (base.join("first"), base.join("second"));
        std::fs::create_dir_all(first.join("Downloads")).unwrap();
        std::fs::create_dir_all(&second).unwrap();
        let old = AppSettings {
            download_folder: text(&first),
            shared_folders: vec![text(&first.join("Downloads"))],
            ..Default::default()
        };
        let new = AppSettings { download_folder: text(&second), ..old.clone() };
        assert_eq!(downloads_share_to_follow(&old, &old), None, "nothing changed");

        let share = downloads_share_to_follow(&new, &old).expect("follows");
        assert!(shared_folder_paths_equal(&share.folder, &text(&second.canonicalize().unwrap().join("Downloads"))));
        assert!(share.offered && !share.existed);
        assert_eq!(share.replaces, Some(text(&first.join("Downloads"))), "the old one is empty");
        assert!(!second.join("Downloads").exists(), "the save makes it");

        std::fs::write(first.join("Downloads").join("a.bin"), b"x").unwrap();
        std::fs::create_dir(second.join("Downloads")).unwrap();
        let share = downloads_share_to_follow(&new, &old).expect("follows");
        assert!(share.existed, "asked about, empty or not");
        assert_eq!(share.replaces, None, "its files stay shared");

        let not_listed = AppSettings { shared_folders: Vec::new(), ..new.clone() };
        assert_eq!(downloads_share_to_follow(&not_listed, &old), None, "taken off the list before");
        let off = AppSettings { share_completed_downloads: false, ..new.clone() };
        assert!(!downloads_share_to_follow(&off, &old).expect("listed").offered);

        // What was unshared in the old one is not offered in the new one: the
        // whole of it, under a folder shared around it too, or a category's.
        let offers = |settings: &AppSettings, path: &std::path::Path| {
            crate::sharing::indexer::AllowlistOffers::new(&settings.pending_folder_allowlists).offers(&text(path))
        };
        let key = |path: &std::path::Path| crate::search::index::normalize_path_key(&text(path));
        for shared in [first.join("Downloads"), first.clone()] {
            let mut unshared = AppSettings { shared_folders: vec![text(&shared)], ..new.clone() };
            unshared.pending_folder_allowlists.insert(key(&first.join("Downloads")), Vec::new());
            let share = downloads_share_to_follow(&unshared, &old).expect("listed");
            assert!(!share.offered && share.replaces.is_none());
            assert_eq!(downloads_listed_unshared(&unshared), None, "not the new one yet");
            share.apply(&mut unshared);
            assert!(!offers(&unshared, &second.join("Downloads").join("new.bin")));
            assert_eq!(downloads_listed_unshared(&unshared).map(|(folder, _)| folder), Some(share.folder.clone()));
        }
        // In a folder shared already, only the restriction comes along.
        let mut inside = new.clone();
        inside.shared_folders.push(text(&second));
        inside.pending_folder_allowlists.insert(key(&first.join("Downloads")), Vec::new());
        let share = downloads_share_to_follow(&inside, &old).expect("restricted");
        assert_eq!(
            share.question(),
            Some(SaveQuestion::KeepDownloadsShared(vec![share.folder.clone()])),
            "files there already would stop being shared"
        );
        let shares = inside.shared_folders.len();
        let share = share.answered(false).expect("stops");
        share.apply(&mut inside);
        assert_eq!(downloads_share_to_follow(&inside, &old), None, "not offered there now");
        assert_eq!(inside.shared_folders.len(), shares, "not listed twice");
        assert!(!offers(&inside, &second.join("Downloads").join("new.bin")));
        assert!(offers(&inside, &second.join("other.bin")));
        // A category's alone, asked about once there is such a folder there.
        let mut inside = new.clone();
        inside.shared_folders.push(text(&second));
        inside.pending_folder_allowlists.insert(key(&first.join("Downloads").join("Private")), Vec::new());
        let share = downloads_share_to_follow(&inside, &old).expect("restricted");
        assert!(share.offered && share.question().is_none());
        std::fs::create_dir(second.join("Downloads").join("Private")).unwrap();
        let share = downloads_share_to_follow(&inside, &old).expect("restricted");
        assert!(matches!(share.question(), Some(SaveQuestion::KeepDownloadsShared(folders)) if folders.len() == 1));
        assert_eq!(downloads_share_to_follow(&inside, &old).unwrap().answered(true), None, "left as it is");
        share.apply(&mut inside);
        assert!(!offers(&inside, &second.join("Downloads").join("Private").join("new.bin")));
        assert!(offers(&inside, &second.join("Downloads").join("new.bin")));
        // Listed itself, as after going back to an earlier download folder.
        let mut itself = new.clone();
        itself.shared_folders.push(text(&second.join("Downloads")));
        itself.pending_folder_allowlists.insert(key(&first.join("Downloads")), Vec::new());
        let share = downloads_share_to_follow(&itself, &old).expect("restricted");
        share.answered(false).expect("stops").apply(&mut itself);
        assert!(!offers(&itself, &second.join("Downloads").join("new.bin")));
        // Not to be listed, with as many shared folders as there can be.
        let mut full = new.clone();
        full.shared_folders.extend((1..MAX_SHARED_FOLDERS).map(|n| text(&base.join(format!("many-{n}")))));
        assert_eq!(downloads_share_to_follow(&full, &old), None, "nothing unshared to keep");
        full.pending_folder_allowlists.insert(key(&first.join("Downloads")), Vec::new());
        let share = downloads_share_to_follow(&full, &old).expect("restricted");
        assert_eq!(share.question(), None);
        share.apply(&mut full);
        assert_eq!(full.shared_folders.len(), MAX_SHARED_FOLDERS);
        assert!(!offers(&full, &second.join("Downloads").join("new.bin")));
        // Around a shared folder, that one goes on being offered.
        let mut around = new.clone();
        around.shared_folders.push(text(&second.join("Downloads").join("Music")));
        around.pending_folder_allowlists.insert(key(&first.join("Downloads")), Vec::new());
        downloads_share_to_follow(&around, &old).expect("restricted").apply(&mut around);
        assert!(!offers(&around, &second.join("Downloads").join("new.bin")));
        assert!(offers(&around, &second.join("Downloads").join("Music").join("a.mp3")));
        let mut category = new.clone();
        category.pending_folder_allowlists.insert(key(&first.join("Downloads").join("Private")), Vec::new());
        let share = downloads_share_to_follow(&category, &old).expect("follows");
        assert!(share.offered);
        share.apply(&mut category);
        assert!(offers(&category, &second.join("Downloads").join("new.bin")));
        assert!(!offers(&category, &second.join("Downloads").join("Private").join("new.bin")));
        // Declined, one empty list covers both.
        let mut declined = new.clone();
        declined.pending_folder_allowlists.insert(key(&first.join("Downloads").join("Private")), Vec::new());
        let lists_before = declined.pending_folder_allowlists.len();
        DownloadsShare { offered: false, ..share }.apply(&mut declined);
        assert_eq!(declined.pending_folder_allowlists.len(), lists_before + 1);
        assert!(!offers(&declined, &second.join("Downloads").join("Private").join("new.bin")));
        let mut covered = new.clone();
        covered.shared_folders.push(text(&second));
        assert_eq!(downloads_share_to_follow(&covered, &old), None, "shared already");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Folders for a test of the ones chosen for finished and unfinished
    /// files, not in the temp folder: on Windows that is in AppData, which is
    /// never shared.
    fn own_folders_base(name: &str) -> std::path::PathBuf {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!(
            "ember-own-folders-{name}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&base).unwrap();
        base.canonicalize().unwrap()
    }

    /// The system's Downloads is around Ember's own folder and what is shared
    /// of it, and full of files of the user's: none is offered without a yes,
    /// and what was shared before stays so whatever the answer.
    #[test]
    fn a_folder_chosen_for_finished_files_shares_nothing_unasked() {
        let base = own_folders_base("share");
        let text = |path: &std::path::Path| path.to_string_lossy().into_owned();
        let system = base.join("Downloads");
        let ember = system.join("Ember");
        let releases = ember.join("Ember releases");
        std::fs::create_dir_all(ember.join("Downloads")).unwrap();
        std::fs::create_dir_all(&releases).unwrap();
        std::fs::write(system.join("bank.pdf"), b"private").unwrap();
        let old = AppSettings {
            download_folder: text(&ember),
            shared_folders: vec![text(&ember.join("Downloads")), text(&releases)],
            ..Default::default()
        };
        let new = AppSettings { completed_folder: text(&system), ..old.clone() };
        let offers = |settings: &AppSettings, path: &std::path::Path| {
            crate::sharing::indexer::AllowlistOffers::new(&settings.pending_folder_allowlists).offers(&text(path))
        };

        let share = downloads_share_to_follow(&new, &old, &|_| true).expect("follows");
        assert_eq!(share.question(), Some(SaveQuestion::ShareDownloads(share.folder.clone())));
        assert_eq!(share.absorbs.len(), 2);
        let mut declined = new.clone();
        share.answered(false).unwrap().apply(&mut declined);
        assert_eq!(declined.shared_folders, [text(&system)], "shared folders never overlap");
        assert!(!offers(&declined, &system.join("bank.pdf")));
        assert!(!offers(&declined, &system.join("new.mkv")));
        assert!(offers(&declined, &ember.join("Downloads").join("old.mkv")));
        assert!(offers(&declined, &releases.join("ember.exe")));

        let share = downloads_share_to_follow(&new, &old, &|_| true).unwrap();
        let mut agreed = new.clone();
        share.answered(true).unwrap().apply(&mut agreed);
        assert_eq!(agreed.shared_folders, [text(&system)]);
        assert!(offers(&agreed, &system.join("new.mkv")));
        // Back to the default, which that share holds: nothing to do or ask,
        // but what was unshared in it since comes along.
        let back = AppSettings { completed_folder: String::new(), ..agreed.clone() };
        assert_eq!(downloads_share_to_follow(&back, &agreed, &|_| true), None);
        let key = |path: &std::path::Path| crate::search::index::normalize_path_key(&text(path));
        let mut private = agreed.clone();
        private.pending_folder_allowlists.insert(key(&system.join("Private")), Vec::new());
        let mut back = AppSettings { completed_folder: String::new(), ..private.clone() };
        downloads_share_to_follow(&back, &private, &|_| true).expect("restricted").apply(&mut back);
        assert!(!offers(&back, &ember.join("Downloads").join("Private").join("new.bin")));
        assert!(offers(&back, &ember.join("Downloads").join("new.bin")));
        let back = AppSettings { completed_folder: String::new(), ..declined.clone() };
        assert_eq!(downloads_share_to_follow(&back, &declined, &|_| true), None, "offered there as before");

        // One inside waits to be approved again, which being taken in does:
        // it is offered by neither answer, and holds nothing else up.
        for yes in [true, false] {
            let mut lapsed = new.clone();
            let share = downloads_share_to_follow(&new, &old, &|folder| folder != text(&releases)).unwrap();
            share.answered(yes).unwrap().apply(&mut lapsed);
            assert!(!offers(&lapsed, &releases.join("ember.exe")));
            assert!(offers(&lapsed, &ember.join("Downloads").join("old.mkv")));
            assert_eq!(offers(&lapsed, &system.join("new.mkv")), yes);
        }

        // Asked about when empty as well: what is put there later is offered.
        let empty = base.join("Empty");
        std::fs::create_dir_all(&empty).unwrap();
        let chosen = AppSettings { completed_folder: text(&empty), ..old.clone() };
        let share = downloads_share_to_follow(&chosen, &old, &|_| true).expect("follows");
        assert!(share.offered && share.question().is_some());
        assert_eq!(share.replaces, None, "the download folder's own stays on the list");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Choosing a folder approves it, which must not bring back a share of the
    /// same folder that waits in the Library.
    #[test]
    fn choosing_a_folder_does_not_revive_a_share_waiting_for_approval() {
        let base = own_folders_base("revive");
        let text = |path: &std::path::Path| path.to_string_lossy().into_owned();
        let films = base.join("films");
        std::fs::create_dir_all(&films).unwrap();
        let old = AppSettings {
            download_folder: text(&base.join("dl")),
            shared_folders: vec![text(&films), text(&base.join("music"))],
            ..Default::default()
        };
        let waiting = |new: &AppSettings, old: &AppSettings, reapprove: &[String], approved: bool| {
            waiting_shares_to_be_approved(new, old, reapprove, &|_| approved)
        };
        let finished = AppSettings { completed_folder: text(&films), ..old.clone() };
        assert_eq!(waiting(&finished, &old, &[], false), [(text(&films), true)], "asked about");
        assert!(waiting(&finished, &old, &[], true).is_empty(), "its approval stands");
        assert!(waiting(&finished, &finished, &[], false).is_empty(), "nothing is approved by this save");
        assert_eq!(
            waiting(&finished, &finished, &[text(&films)], false),
            [(text(&films), true)],
            "the same folder picked again, with something else in its place"
        );
        let unfinished = AppSettings { temp_folder: text(&films), ..old.clone() };
        assert_eq!(waiting(&unfinished, &old, &[], false), [(text(&films), false)], "kept back unasked");

        let away = AppSettings { completed_folder: text(&base.join("music")), ..old.clone() };
        assert!(waiting(&away, &old, &[], false).is_empty(), "one that is not there keeps its approval");

        let mut withheld = finished.clone();
        let key = crate::search::index::normalize_path_key(&text(&films.join("Private")));
        withheld.pending_folder_allowlists.insert(key.clone(), vec![key.clone()]);
        withhold_share(&mut withheld, &text(&films));
        let films_key = crate::search::index::normalize_path_key(&text(&films));
        assert_eq!(withheld.withheld_folder_files[&films_key], [key], "still in the Library, not shared");
        assert_eq!(withheld.shared_folders, old.shared_folders, "still on the list");
        let offers = crate::sharing::indexer::AllowlistOffers::new(&withheld.pending_folder_allowlists);
        assert!(!offers.offers(&text(&films.join("a.mkv"))));
        assert!(!offers.offers(&text(&films.join("Private").join("b.mkv"))));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn where_the_folders_for_finished_and_unfinished_files_may_be() {
        let base = own_folders_base("places");
        let text = |path: &std::path::Path| path.to_string_lossy().into_owned();
        let dl = base.join("around").join("dl");
        for folder in ["Downloads", "Temp", "Feeds", "Chat Files", "other"] {
            std::fs::create_dir_all(dl.join(folder)).unwrap();
        }
        std::fs::create_dir_all(base.join("Temp")).unwrap();
        let old = AppSettings { download_folder: text(&dl), ..Default::default() };
        let settled = |completed: &std::path::Path, temp: &std::path::Path| {
            let mut settings =
                AppSettings { completed_folder: text(completed), temp_folder: text(temp), ..old.clone() };
            settle_own_folders(&mut settings, &old).map(|()| (settings.completed_folder, settings.temp_folder))
        };
        let none = std::path::Path::new("");
        let (around, other) = (base.join("around"), dl.join("other"));
        assert_eq!(settled(&around, none), Ok((text(&around), String::new())), "around the download folder");
        assert_eq!(settled(&other, &other), Ok((text(&other), text(&other))), "one folder for both");
        assert_eq!(settled(none, &around), Ok((String::new(), text(&around))));
        assert_eq!(
            settled(&dl.join("Downloads"), &dl),
            Ok((String::new(), String::new())),
            "the default places are the default"
        );
        let refused = |completed: &std::path::Path, temp: &std::path::Path, code: &str| {
            let error = settled(completed, temp).expect_err(code);
            assert!(error.contains(code), "{error}");
        };
        refused(&dl, none, "settings_finished_folder_is_download_folder");
        for kept in ["Temp", "Feeds", "Chat Files"] {
            refused(&dl.join(kept), none, "settings_finished_folder_private");
        }
        refused(none, &base.join("Temp"), "settings_temp_folder_named_temp");

        // The download folder moved onto the one for finished files.
        let had = AppSettings { completed_folder: text(&other), ..old.clone() };
        let mut moved = AppSettings { download_folder: text(&other), ..had.clone() };
        assert!(settle_own_folders(&mut moved, &had).is_err());

        // At a load a folder that cannot be one is cleared, and nothing else.
        let mut loaded = AppSettings {
            completed_folder: text(&dl),
            temp_folder: "/parts/../up".into(),
            previous_completed_folders: vec![text(&around), String::new()],
            ..old.clone()
        };
        assert!(repair_own_folders(&mut loaded));
        assert!(loaded.completed_folder.is_empty() && loaded.temp_folder.is_empty());
        assert_eq!(loaded.previous_completed_folders, [text(&around)]);
        assert!(!repair_own_folders(&mut loaded));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// More shared folders than the limit once had the whole config set aside
    /// on load. Adding one past it is what is refused.
    #[test]
    fn too_many_shared_folders_refuse_another_and_not_the_settings() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let mut settings = AppSettings {
            shared_folders: (0..MAX_SHARED_FOLDERS + 5)
                .map(|n| base.join(format!("ember-many-{n}")).to_string_lossy().into_owned())
                .collect(),
            ..Default::default()
        };
        validate_settings(&settings).expect("a config that has them loads");
        assert!(room_for_shared_folder(&settings).is_err());
        settings.shared_folders.truncate(MAX_SHARED_FOLDERS - 1);
        assert!(room_for_shared_folder(&settings).is_ok());
    }

    /// The release folder is listed while a release-sharing setting is on,
    /// never alongside a shared folder that already holds it, left alone on
    /// disk while it stays put, moved with the download folder when it can
    /// follow, and taken back with its files to clear once both are off.
    #[tokio::test]
    async fn the_release_folder_is_shared_exactly_while_release_sharing_is_on() {
        use std::path::PathBuf;
        type Change = Option<(PathBuf, Option<PathBuf>)>;
        // The folders as `update_settings` hands them on: normalized first.
        async fn sync_release_share_folder(_old: &AppSettings, settings: &mut AppSettings) -> Result<Change, String> {
            settings.shared_folders = without_repeated_folders(std::mem::take(&mut settings.shared_folders));
            Ok(super::sync_release_share_folder(settings).await?.map(|change| (change.from, change.to)))
        }
        // As folders are stored: the temp directory can be spelled with short
        // names, as on GitHub's machines, which match nothing resolved.
        let temp = std::env::temp_dir().canonicalize().unwrap();
        let base = PathBuf::from(crate::commands::share_browser::display_fs_path(&temp)).join(format!(
            "ember-release-folder-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let downloads = base.join("dl");
        std::fs::create_dir_all(&downloads).unwrap();
        let release_dir = downloads.join(crate::release_share::FOLDER_NAME);
        let off = AppSettings {
            download_folder: downloads.to_string_lossy().into_owned(),
            shared_folders: Vec::new(),
            ..Default::default()
        };

        let mut on = AppSettings {
            share_ember_installer: true,
            ..off.clone()
        };
        assert_eq!(sync_release_share_folder(&off, &mut on).await.unwrap(), None);
        assert!(release_dir.is_dir(), "created");
        let listed = on.ember_releases_folder.clone();
        assert!(shared_folder_paths_equal(
            &listed,
            &crate::commands::share_browser::display_fs_path(&release_dir.canonicalize().unwrap())
        ));
        assert_eq!(on.shared_folders.len(), 1);
        assert!(shared_folder_paths_equal(&on.shared_folders[0], &listed));

        let mut again = AppSettings {
            seed_ember_releases: true,
            ..on.clone()
        };
        assert_eq!(sync_release_share_folder(&on, &mut again).await.unwrap(), None);
        assert_eq!(again.shared_folders, on.shared_folders, "listed once");
        let mut third = again.clone();
        sync_release_share_folder(&again, &mut third).await.unwrap();
        assert_eq!(third.shared_folders, on.shared_folders, "still once");

        // The download folder's drive unplugged: any save still goes through.
        std::fs::remove_dir(&release_dir).unwrap();
        let mut offline = again.clone();
        assert_eq!(sync_release_share_folder(&again, &mut offline).await.unwrap(), None);
        assert_eq!(offline.ember_releases_folder, listed);
        assert!(!release_dir.exists(), "nothing touched on disk while it stays put");
        std::fs::create_dir(&release_dir).unwrap();

        let mut turned_off = AppSettings {
            share_ember_installer: false,
            ..on.clone()
        };
        let clear = sync_release_share_folder(&on, &mut turned_off).await.unwrap();
        assert_eq!(clear, Some((PathBuf::from(&listed), None)));
        assert!(turned_off.shared_folders.is_empty());
        assert!(turned_off.ember_releases_folder.is_empty());

        let parent = downloads.canonicalize().unwrap().to_string_lossy().into_owned();
        let mut covered = AppSettings {
            seed_ember_releases: true,
            shared_folders: vec![parent.clone()],
            ..off.clone()
        };
        sync_release_share_folder(&off, &mut covered).await.unwrap();
        assert_eq!(covered.shared_folders, vec![parent.clone()], "shared through the folder that holds it");
        assert!(!covered.ember_releases_folder.is_empty());
        let mut uncovered = AppSettings {
            seed_ember_releases: false,
            ..covered.clone()
        };
        sync_release_share_folder(&covered, &mut uncovered).await.unwrap();
        assert_eq!(uncovered.shared_folders, vec![parent], "the user's own folder stays");

        // A download folder that is not there (unplugged, or not writable):
        // the release folder stays where it is rather than failing the save.
        let unreachable = base.join("unplugged");
        let mut stuck = AppSettings {
            download_folder: unreachable.to_string_lossy().into_owned(),
            ..on.clone()
        };
        assert_eq!(sync_release_share_folder(&on, &mut stuck).await.unwrap(), None);
        assert_eq!(stuck.ember_releases_folder, listed);
        assert!(!unreachable.exists(), "nothing made where the download folder is missing");

        let moved_to = base.join("elsewhere");
        std::fs::create_dir_all(&moved_to).unwrap();
        let mut moved = AppSettings {
            download_folder: moved_to.to_string_lossy().into_owned(),
            ..on.clone()
        };
        let change = sync_release_share_folder(&on, &mut moved).await.unwrap();
        let new_dir = moved_to.join(crate::release_share::FOLDER_NAME);
        assert!(new_dir.is_dir(), "followed in the same save");
        assert_eq!(change.as_ref().map(|(from, _)| from.clone()), Some(PathBuf::from(&listed)));
        let to = change.and_then(|(_, to)| to).expect("the files go to the new folder");
        assert!(shared_folder_paths_equal(&to.to_string_lossy(), &new_dir.canonicalize().unwrap().to_string_lossy()));
        assert!(shared_folder_paths_equal(&moved.ember_releases_folder, &to.to_string_lossy()));
        assert_eq!(moved.shared_folders.len(), 1);
        assert!(shared_folder_paths_equal(&moved.shared_folders[0], &moved.ember_releases_folder));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn release_notes_open_only_for_a_plain_version() {
        assert_eq!(
            release_notes_url("1.8.0").as_deref(),
            Some("https://www.emberp2p.org/#release-1-8-0")
        );
        assert_eq!(
            release_notes_url("10.20.300").as_deref(),
            Some("https://www.emberp2p.org/#release-10-20-300")
        );
        for bad in ["", "1.8", "1.8.0.1", "1.8.0-beta", "1.8.x", "1..0", "1.8.0/../x", "1.8.0#a", " 1.8.0", "123456.0.0"] {
            assert_eq!(release_notes_url(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn config_write_failure_restores_exact_approved_root_snapshot() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-transaction-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let data = base.join("data");
        let old_root = base.join("old");
        let new_root = base.join("new");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&old_root).unwrap();
        std::fs::create_dir_all(&new_root).unwrap();
        let old = old_root.to_string_lossy().into_owned();
        let new = new_root.to_string_lossy().into_owned();
        let registry = crate::security::filesystem::initialize_approved_roots(
            &data,
            std::slice::from_ref(&old),
        )
        .unwrap();
        let state_path = data.join("approved_roots.json");
        let before = std::fs::read(&state_path).unwrap();

        let error = persist_with_root_transaction(
            registry.clone(),
            std::slice::from_ref(&new),
            std::slice::from_ref(&new),
            &[],
            || anyhow::bail!("injected config write failure"),
        )
        .unwrap_err();

        assert!(error.to_string().contains("injected config write failure"));
        assert!(registry.verify_root(&old_root).is_ok());
        assert!(registry.verify_root(&new_root).is_err());
        assert_eq!(std::fs::read(&state_path).unwrap(), before);
        assert!(!data.join("approved_roots.transaction.json").exists());

        let mut interrupted = registry
            .prepare_update(std::slice::from_ref(&new), std::slice::from_ref(&new), &[])
            .unwrap();
        interrupted.commit().unwrap();
        drop(interrupted);
        assert!(data.join("approved_roots.transaction.json").exists());
        let recovered = crate::security::filesystem::initialize_approved_roots(
            &data,
            std::slice::from_ref(&old),
        )
        .unwrap();
        assert!(recovered.verify_root(&old_root).is_ok());
        assert!(recovered.verify_root(&new_root).is_err());
        assert!(!data.join("approved_roots.transaction.json").exists());
        let _ = std::fs::remove_dir_all(base);
    }

    /// `link` as a folder that leads to `target`: a junction on Windows, which
    /// needs no privilege, and a symlink elsewhere.
    fn link_folder(link: &std::path::Path, target: &std::path::Path) {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let made = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J", link.to_str().unwrap(), target.to_str().unwrap()])
                .creation_flags(0x08000000)
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    fn unlink_folder(link: &std::path::Path) {
        #[cfg(windows)]
        std::fs::remove_dir(link).unwrap();
        #[cfg(unix)]
        std::fs::remove_file(link).unwrap();
    }

    fn root_test_base(name: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!(
            "ember-{name}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(base.join("data")).unwrap();
        base
    }

    /// What `save_settings_pass` does with the shared folders: which it keeps,
    /// what it prunes, and what it approves.
    fn save_shared_folders(
        registry: &std::sync::Arc<crate::security::filesystem::ApprovedRootRegistry>,
        settings: &mut AppSettings,
    ) -> anyhow::Result<()> {
        let old = settings.shared_folders.clone();
        settings.shared_folders = without_repeated_folders(std::mem::take(&mut settings.shared_folders));
        let (removed, added) = shared_folder_changes(&old, &settings.shared_folders);
        let active = settings.shared_folders.clone();
        prune_removed_shared_folder_state(settings, &removed, &active);
        persist_with_root_transaction(
            registry.clone(),
            &settings.shared_folders,
            &approved_by_save(settings, &added),
            &[],
            || Ok(()),
        )
    }

    /// Moving a partly shared folder away and leaving a junction or symlink in
    /// its place must not let any later save share the folder it leads to: not
    /// approved, not listed, and the limits on the share still there, with the
    /// re-approval the Library offers as the way back.
    #[test]
    fn a_save_does_not_approve_what_a_shared_folder_was_replaced_with() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let base = root_test_base("replaced-share");
        let share = base.join("share");
        let private = base.join("private");
        std::fs::create_dir_all(&share).unwrap();
        std::fs::create_dir_all(&private).unwrap();
        let listed = share.canonicalize().unwrap().to_string_lossy().into_owned();
        let registry = crate::security::filesystem::initialize_approved_roots(
            &base.join("data"),
            std::slice::from_ref(&listed),
        )
        .unwrap();

        let key = crate::search::index::normalize_path_key(&listed);
        let offered = format!("{key}{}offered.bin", std::path::MAIN_SEPARATOR);
        let kept = format!("{key}{}kept.bin", std::path::MAIN_SEPARATOR);
        let mut settings = AppSettings {
            shared_folders: vec![listed.clone()],
            ..Default::default()
        };
        settings.pending_folder_allowlists.insert(key.clone(), vec![offered.clone()]);
        settings.withheld_folder_files.insert(key.clone(), vec![kept.clone()]);
        settings.pending_friends_only.insert(offered.clone());
        settings.pending_share_states.insert(kept.clone(), false);
        let before = settings.clone();

        std::fs::remove_dir(&share).unwrap();
        link_folder(&share, &private);
        save_shared_folders(&registry, &mut settings).expect("an unrelated save goes through");

        assert_eq!(settings.shared_folders, vec![listed.clone()], "the stored folder is not rewritten");
        assert_eq!(settings.pending_folder_allowlists, before.pending_folder_allowlists);
        assert_eq!(settings.withheld_folder_files, before.withheld_folder_files);
        assert_eq!(settings.pending_friends_only, before.pending_friends_only);
        assert_eq!(settings.pending_share_states, before.pending_share_states);
        assert!(registry.verify_root(&private).is_err(), "the link's target was never approved");
        assert!(!registry.is_recorded(&private.canonicalize().unwrap()));
        let in_place = std::path::Path::new(&listed);
        assert!(registry.verify_root(in_place).is_err(), "nor is the link in the folder's place");

        // Only asking for it does.
        registry
            .reapprove_roots(&settings.shared_folders, std::slice::from_ref(&listed))
            .unwrap();
        assert!(registry.verify_root(in_place).is_ok());

        unlink_folder(&share);
        let _ = std::fs::remove_dir_all(base);
    }

    /// The same folder in another spelling is the same share: a save keeps its
    /// string, its limits and its approval.
    #[test]
    fn a_save_keeps_a_share_however_it_is_spelled() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let base = root_test_base("respelled-share");
        let share = base.join("Share");
        std::fs::create_dir_all(&share).unwrap();
        let plain = share.to_string_lossy().into_owned();
        #[allow(unused_mut)]
        let mut spellings = vec![
            plain.clone(),
            format!("{plain}{}", std::path::MAIN_SEPARATOR),
            share.canonicalize().unwrap().to_string_lossy().into_owned(),
        ];
        #[cfg(windows)]
        spellings.extend([plain.to_uppercase(), plain.replace('\\', "/")]);
        for spelling in spellings {
            let data = base.join("data");
            let _ = std::fs::remove_dir_all(&data);
            std::fs::create_dir_all(&data).unwrap();
            let registry = crate::security::filesystem::initialize_approved_roots(
                &data,
                std::slice::from_ref(&spelling),
            )
            .unwrap();
            let key = crate::search::index::normalize_path_key(&plain);
            let mut settings = AppSettings {
                shared_folders: vec![spelling.clone()],
                ..Default::default()
            };
            settings.pending_folder_allowlists.insert(key.clone(), Vec::new());
            save_shared_folders(&registry, &mut settings).unwrap();
            assert_eq!(settings.shared_folders, vec![spelling.clone()]);
            assert!(settings.pending_folder_allowlists.contains_key(&key), "{spelling}");
            assert!(registry.verify_root(std::path::Path::new(&spelling)).is_ok(), "{spelling}");
        }

        // Listed twice, it stays listed once, with nothing pruned.
        let twice = without_repeated_folders(vec![plain.clone(), format!("{plain}{}", std::path::MAIN_SEPARATOR)]);
        assert_eq!(twice, vec![plain]);
        let _ = std::fs::remove_dir_all(base);
    }

    /// A folder approved through a link (or a mapped drive, or a short name)
    /// keeps working, and is known as the folder it leads to where shares must
    /// not overlap.
    #[test]
    fn a_share_approved_through_a_link_is_known_by_where_it_leads() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let base = root_test_base("linked-share");
        let real = base.join("real");
        let alias = base.join("alias");
        std::fs::create_dir_all(real.join("inner")).unwrap();
        link_folder(&alias, &real);
        let listed = alias.to_string_lossy().into_owned();
        let registry = crate::security::filesystem::initialize_approved_roots(
            &base.join("data"),
            std::slice::from_ref(&listed),
        )
        .unwrap();
        let mut settings = AppSettings {
            shared_folders: vec![listed.clone()],
            ..Default::default()
        };
        save_shared_folders(&registry, &mut settings).unwrap();
        assert_eq!(settings.shared_folders, vec![listed.clone()]);
        assert!(registry.verify_root(&alias).is_ok());

        let resolved = real.canonicalize().unwrap();
        assert!(shared_folder_is(&listed, &resolved));
        assert!(shared_folder_overlaps(&listed, &resolved.join("inner")));
        assert!(!shared_folder_overlaps(&listed, &base.canonicalize().unwrap().join("other")));

        unlink_folder(&alias);
        let _ = std::fs::remove_dir_all(base);
    }

    /// One share deleted and made again must not fail the save of everything
    /// else, nor take another share's approval with it.
    #[test]
    fn a_replaced_share_does_not_block_an_unrelated_save() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let base = root_test_base("unrelated-share");
        let gone = base.join("gone");
        let spare = base.join("spare");
        let good = base.join("good");
        for dir in [&gone, &spare, &good] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let folders: Vec<String> =
            [&gone, &good].iter().map(|dir| dir.to_string_lossy().into_owned()).collect();
        let registry =
            crate::security::filesystem::initialize_approved_roots(&base.join("data"), &folders).unwrap();
        // Another folder moved to its place: a different object for certain,
        // where a new one could be given the old one's number again.
        std::fs::remove_dir(&gone).unwrap();
        std::fs::rename(&spare, &gone).unwrap();

        let mut settings = AppSettings {
            shared_folders: folders.clone(),
            ..Default::default()
        };
        save_shared_folders(&registry, &mut settings).unwrap();
        assert_eq!(settings.shared_folders, folders, "still listed, for the user to re-approve");
        assert!(registry.verify_root(&gone).is_err(), "what is there now is not approved");
        assert!(registry.is_replaced(&gone), "so the Library is told to offer it");
        assert!(registry.is_recorded(&gone), "and the approved folder can still come back");
        assert!(registry.verify_root(&good).is_ok());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn a_save_approves_only_the_release_folder() {
        let settings = AppSettings {
            ember_releases_folder: "/dl/Ember releases".into(),
            ..Default::default()
        };
        let added = vec!["/dl/Ember releases".to_string(), "/home/me/private".to_string()];
        assert_eq!(approved_by_save(&settings, &added), vec!["/dl/Ember releases".to_string()]);
        assert!(approved_by_save(&AppSettings::default(), &added).is_empty());
    }

    /// An answer is good for exactly the question it was given to.
    #[test]
    fn an_answer_counts_only_for_what_was_asked() {
        let service = |url: &str| crate::webservices::WebService {
            name: "Lookup".into(),
            url: url.into(),
        };
        let asked = SaveQuestion::AddWebServices(vec![service("https://one.example/#hashid")]);
        let mut answers = SaveAnswers::default();
        assert_eq!(answers.to(&asked), None);
        answers.0.push((asked.clone(), true));
        assert_eq!(answers.to(&asked), Some(true));
        let other = SaveQuestion::AddWebServices(vec![service("https://two.example/#hashid")]);
        assert_eq!(answers.to(&other), None);
        assert_eq!(answers.to(&SaveQuestion::DeletePermanently), None);
        answers.0.push((SaveQuestion::ReapproveDownloadFolder("/dl".into()), true));
        assert_eq!(answers.to(&SaveQuestion::ReapproveDownloadFolder("/elsewhere".into())), None);
    }

    #[test]
    fn default_settings_pass_validation() {
        // Config load now re-validates persisted settings and resets to
        // defaults on failure. If the defaults themselves failed validation,
        // every launch would reset the config in a loop — assert they don't.
        if let Err(e) = validate_settings(&AppSettings::default()) {
            panic!("AppSettings::default() must satisfy validate_settings, got: {e}");
        }
    }

    /// A restored backup's config is loaded through soft repair, and startup
    /// approves every earlier download folder it lists, so each one gets the
    /// download folder's checks — and a bad one costs only itself.
    #[test]
    fn earlier_download_folders_in_a_loaded_config_are_checked_like_the_download_folder() {
        let (current, kept_a, kept_b, root, system) = if cfg!(windows) {
            (
                r"Q:\Ember Now",
                r"Q:\Ember Old\One",
                r"Q:\Ember Old\Two",
                r"Q:\",
                r"Q:\Windows\Ember",
            )
        } else {
            ("/srv/ember-now", "/srv/ember-old/one", "/srv/ember-old/two", "/", "/etc/ember")
        };
        let escaping = format!("{kept_a}{}..", std::path::MAIN_SEPARATOR);
        let respelled = if cfg!(windows) {
            r"q:\ember old\one\".to_string()
        } else {
            format!("{kept_a}/")
        };
        let mut settings = AppSettings {
            download_folder: current.into(),
            previous_download_folders: vec![
                kept_a.into(),
                root.into(),
                system.into(),
                escaping,
                "x".repeat(MAX_PATH_LEN + 1),
                respelled,
                current.into(),
                String::new(),
                kept_b.into(),
            ],
            ..AppSettings::default()
        };

        assert!(soft_repair_settings(&mut settings));
        assert_eq!(settings.previous_download_folders, [kept_a, kept_b]);
        assert!(validate_settings(&settings).is_ok());
        assert!(
            !soft_repair_settings(&mut settings),
            "a clean list is left alone"
        );
    }

    /// An earlier download folder is held to exactly the download folder's
    /// rules, no stricter: one that was a valid download folder — the home
    /// folder, holding Ember's data directory, included — stays valid once
    /// the user picks another.
    #[test]
    fn an_earlier_download_folder_is_valid_exactly_when_it_could_be_the_download_folder() {
        let home = directories::UserDirs::new()
            .map(|dirs| dirs.home_dir().to_string_lossy().into_owned())
            .unwrap_or_default();
        let candidates = if cfg!(windows) {
            vec![
                r"Q:\Ember Old".to_string(),
                r"Q:\".to_string(),
                r"Q:\Windows\Ember".to_string(),
                r"Q:\Ember Old\..\x".to_string(),
                "relative\\old".to_string(),
                "x".repeat(MAX_PATH_LEN + 1),
                String::new(),
                home,
            ]
        } else {
            vec![
                "/srv/ember-old".to_string(),
                "/".to_string(),
                "/etc/ember".to_string(),
                "/srv/ember-old/../x".to_string(),
                "relative/old".to_string(),
                "x".repeat(MAX_PATH_LEN + 1),
                String::new(),
                home,
            ]
        };
        let current = if cfg!(windows) { r"Q:\Ember Now" } else { "/srv/ember-now" };
        for candidate in candidates {
            let as_download_folder = AppSettings {
                download_folder: candidate.clone(),
                ..AppSettings::default()
            };
            let mut as_previous = AppSettings {
                download_folder: current.into(),
                previous_download_folders: vec![candidate.clone()],
                ..AppSettings::default()
            };
            soft_repair_settings(&mut as_previous);
            assert_eq!(
                validate_settings(&as_download_folder).is_ok(),
                as_previous.previous_download_folders == [candidate.clone()],
                "{candidate:?}"
            );
        }
    }

    #[test]
    fn a_loaded_config_keeps_at_most_the_newest_earlier_download_folders() {
        let max = crate::storage::part_folders::MAX_PREVIOUS_DOWNLOAD_FOLDERS;
        let folder = |i: usize| {
            if cfg!(windows) {
                format!(r"Q:\Ember Old\{i}")
            } else {
                format!("/srv/ember-old/{i}")
            }
        };
        let mut settings = AppSettings {
            previous_download_folders: (0..max + 5).map(folder).collect(),
            ..AppSettings::default()
        };
        assert!(soft_repair_settings(&mut settings));
        assert_eq!(
            settings.previous_download_folders,
            (0..max).map(folder).collect::<Vec<_>>()
        );
    }

    /// Tightening the Channel username to 2–12 alphanumerics made every
    /// handle stored under the old 32-byte rule fail `validate_settings` — and
    /// on load that answer backs up `config.json` and resets *every* setting.
    /// Soft repair has to salvage those instead.
    #[test]
    fn a_legacy_channel_username_is_repaired_not_treated_as_corrupt() {
        for (stored, expected) in [
            ("Ada Lovelace", "AdaLovelace"),
            ("ada_lovelace_the_first", "adalovelacet"),
            ("Ada!", "Ada"),
            ("!!", ""),
            ("日本語", ""),
        ] {
            let mut settings = AppSettings {
                channel_username: stored.to_string(),
                ..AppSettings::default()
            };
            assert!(
                soft_repair_settings(&mut settings),
                "{stored:?} needs repairing"
            );
            assert_eq!(settings.channel_username, expected, "repairing {stored:?}");
            validate_settings(&settings)
                .unwrap_or_else(|e| panic!("repaired {stored:?} must load: {e}"));
        }
    }

    /// A handle that already obeys the rule must survive untouched, or a save
    /// would silently rename the user in every room.
    #[test]
    fn a_valid_channel_username_is_left_alone() {
        let mut settings = AppSettings {
            channel_username: "Ada1".to_string(),
            ..AppSettings::default()
        };
        soft_repair_settings(&mut settings);
        assert_eq!(settings.channel_username, "Ada1");
    }

    /// A second Channel language is saved only beside a different first, and
    /// one this build does not list is refused only when it is newly chosen.
    #[test]
    fn a_second_channel_language_is_saved_only_beside_a_different_first() {
        let langs = |first: &str, second: &str| AppSettings {
            channel_language: first.to_string(),
            channel_language_secondary: second.to_string(),
            ..AppSettings::default()
        };
        let old = langs("", "");

        let mut alone = langs(" ", "de");
        assert_eq!(settle_channel_languages(&mut alone, &old), Ok(false));
        assert_eq!(alone.channel_language_secondary, "");

        let mut same = langs("de", " de ");
        assert_eq!(settle_channel_languages(&mut same, &old), Ok(true));
        assert_eq!((same.channel_language.as_str(), same.channel_language_secondary.as_str()), ("de", ""));

        let mut pair = langs("de", "fr");
        assert_eq!(settle_channel_languages(&mut pair, &old), Ok(true));
        assert_eq!(pair.channel_language_secondary, "fr");
        assert_eq!(pair.channel_languages().secondary, Some("fr"));

        let err = settle_channel_languages(&mut langs("de", "xx"), &old).unwrap_err();
        assert!(err.contains("channels_language_invalid"), "{err}");

        let later_build = langs("de", "xx");
        let mut kept = later_build.clone();
        assert_eq!(settle_channel_languages(&mut kept, &later_build), Ok(false));
        assert_eq!(kept.channel_language_secondary, "xx");
        assert_eq!(kept.channel_languages().secondary, None, "published as no language");
    }

    /// An empty download folder used to skip the path-safety block instead of
    /// failing it, then compose the relative path `Downloads` against the
    /// process CWD — never created, never registered as an approved root, so
    /// every download failed with nothing to point the user at.
    #[test]
    fn empty_download_folder_is_rejected_not_skipped() {
        let settings = AppSettings {
            download_folder: String::new(),
            ..AppSettings::default()
        };
        let err = validate_settings(&settings).expect_err("an empty download folder must fail");
        assert!(
            err.contains("settings_download_folder_not_picked"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn the_download_folder_probe_leaves_only_the_folders_downloads_need() {
        let base = std::env::temp_dir().join(format!("ember-probe-{:016x}", rand::random::<u64>()));
        let folder = base.join("Ember");
        std::fs::create_dir_all(&folder).unwrap();

        probe_download_folder_writable(&folder).expect("a writable folder passes");
        assert!(folder.join("Downloads").is_dir());
        let leftovers: Vec<_> = std::fs::read_dir(folder.join("Temp")).unwrap().collect();
        assert!(leftovers.is_empty(), "the probe file must be removed: {leftovers:?}");

        // A path that cannot be a folder at all: its parent is a file.
        let file = base.join("not-a-folder");
        std::fs::write(&file, b"x").unwrap();
        assert!(probe_download_folder_writable(&file.join("Ember")).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    /// The default has to be absolute, or `AppSettings::default()` composes
    /// `completed_dir` against whatever directory the process happens to be in.
    #[test]
    fn default_download_folder_is_absolute() {
        let settings = AppSettings::default();
        assert!(
            std::path::Path::new(&settings.download_folder).is_absolute(),
            "default download folder must be absolute, got {:?}",
            settings.download_folder
        );
        // `Default` derives the seeded shared folder from the same base, so an
        // empty base made this relative too.
        for folder in &settings.shared_folders {
            assert!(
                std::path::Path::new(folder).is_absolute(),
                "default shared folder must be absolute, got {folder:?}"
            );
        }
    }

    #[test]
    fn soft_repair_clamps_ranges_and_enums() {
        let mut settings = AppSettings {
            tcp_port: 0,
            max_concurrent_downloads: 999,
            spam_filter_profile: "nope".to_string(),
            uss_enabled: true,
            max_upload_speed: 0,
            ..AppSettings::default()
        };
        assert!(soft_repair_settings(&mut settings));
        assert_ne!(settings.tcp_port, 0);
        assert_eq!(settings.max_concurrent_downloads, crate::types::MAX_DOWNLOADS_CEILING);
        assert_eq!(settings.spam_filter_profile, "balanced");
        assert!(!settings.uss_enabled);
        assert!(validate_settings(&settings).is_ok());
    }

    #[test]
    fn soft_repair_forces_friend_session_encryption_on() {
        let mut settings = AppSettings {
            friend_session_encryption: false,
            ..AppSettings::default()
        };
        assert!(soft_repair_settings(&mut settings));
        assert!(settings.friend_session_encryption);
    }

    #[test]
    fn max_sources_per_file_below_the_floor_is_raised_on_load_and_refused_on_save() {
        let mut settings = AppSettings {
            max_sources_per_file: 20,
            ..AppSettings::default()
        };
        let err = validate_settings(&settings).expect_err("below the floor must fail");
        assert!(
            err.contains("settings_max_sources_per_file_invalid"),
            "unexpected error: {err}"
        );
        assert!(soft_repair_settings(&mut settings));
        assert_eq!(settings.max_sources_per_file, MIN_SOURCES_PER_FILE);
        assert!(validate_settings(&settings).is_ok());
    }

    #[test]
    fn download_categories_are_cleaned_on_load() {
        let long = "x".repeat(DOWNLOAD_CATEGORY_MAX_CHARS + 5);
        let mut settings = AppSettings {
            download_categories: vec![
                "  Linux   ISOs ".into(),
                "linux isos".into(),
                "video".into(),
                "\u{202E}Films\t".into(),
                "   ".into(),
                long,
            ],
            ..AppSettings::default()
        };
        assert!(soft_repair_settings(&mut settings));
        assert_eq!(
            settings.download_categories,
            vec![
                "Linux ISOs".to_string(),
                "Films".to_string(),
                "x".repeat(DOWNLOAD_CATEGORY_MAX_CHARS),
            ]
        );
        assert!(!soft_repair_settings(&mut settings), "a clean list is left alone");

        let many: Vec<String> = (0..MAX_DOWNLOAD_CATEGORIES + 3).map(|i| format!("Cat {i}")).collect();
        assert_eq!(normalize_download_categories(&many).len(), MAX_DOWNLOAD_CATEGORIES);
    }

    /// A folder belongs to a category that exists, built in or the user's,
    /// and is cleaned like a file name. Removing a category takes its folder.
    #[test]
    fn category_folders_follow_the_categories_and_are_cleaned() {
        let mut settings = AppSettings {
            download_categories: vec!["TV Series".into()],
            ..AppSettings::default()
        };
        for (category, folder) in [
            ("TV Series", " TV: Series "),
            ("Video", "Video/Films"),
            ("None", "Elsewhere"),
            ("Gone", "Gone"),
            ("Audio", " .. "),
        ] {
            settings
                .download_category_folders
                .insert(category.into(), folder.into());
        }
        assert!(soft_repair_settings(&mut settings));
        let kept: Vec<(&str, &str)> = settings
            .download_category_folders
            .iter()
            .map(|(c, f)| (c.as_str(), f.as_str()))
            .collect();
        assert_eq!(kept, vec![("TV Series", "TV_ Series"), ("Video", "Video/Films")]);
        assert!(!soft_repair_settings(&mut settings), "a clean map is left alone");

        settings.download_categories.clear();
        assert!(soft_repair_settings(&mut settings));
        assert_eq!(
            settings.download_category_folders.keys().collect::<Vec<_>>(),
            vec!["Video"],
            "the removed category's folder goes with it"
        );
    }

    /// A sharing choice belongs to a category that exists and is one of the
    /// choices there are.
    #[test]
    fn category_sharing_follows_the_categories_and_is_cleaned() {
        let mut settings = AppSettings {
            download_categories: vec!["TV Series".into()],
            ..AppSettings::default()
        };
        assert!(settings.share_completed_downloads, "shared by default, as eMule does");
        for (category, choice) in [
            ("TV Series", "friends"),
            ("Video", "off"),
            ("Audio", "everyone"),
            ("None", "off"),
            ("Gone", "off"),
        ] {
            settings.download_category_sharing.insert(category.into(), choice.into());
        }
        assert!(soft_repair_settings(&mut settings));
        let kept: Vec<(&str, &str)> = settings
            .download_category_sharing
            .iter()
            .map(|(c, s)| (c.as_str(), s.as_str()))
            .collect();
        assert_eq!(kept, vec![("TV Series", "friends"), ("Video", "off")]);
        assert!(!soft_repair_settings(&mut settings), "a clean map is left alone");

        settings.download_categories.clear();
        assert!(soft_repair_settings(&mut settings));
        assert_eq!(
            settings.download_category_sharing.keys().collect::<Vec<_>>(),
            vec!["Video"],
            "the removed category's choice goes with it"
        );
    }

    #[test]
    fn quick_unlimited_upload_turns_uss_off_instead_of_failing() {
        let mut settings = AppSettings {
            uss_enabled: true,
            max_upload_speed: 512 * 1024,
            ..AppSettings::default()
        };
        let patch = QuickLimitsPatch {
            max_upload_speed: Some(0),
            ..Default::default()
        };
        assert!(apply_quick_limits_patch(&mut settings, &patch));
        assert!(!settings.uss_enabled);
        assert!(validate_quick_limits(&settings).is_ok());
        assert!(validate_settings(&settings).is_ok());

        // A cap, or a patch that leaves the manual upload alone, keeps USS.
        let mut capped = AppSettings {
            uss_enabled: true,
            max_upload_speed: 512 * 1024,
            ..AppSettings::default()
        };
        let lower = QuickLimitsPatch {
            max_upload_speed: Some(64 * 1024),
            alt_speed_enabled: Some(true),
            alt_max_upload_speed: Some(0),
            ..Default::default()
        };
        assert!(!apply_quick_limits_patch(&mut capped, &lower));
        assert!(capped.uss_enabled);
    }

    #[test]
    fn uss_requires_nonzero_upload_limit() {
        let mut settings = AppSettings {
            uss_enabled: true,
            max_upload_speed: 0,
            ..AppSettings::default()
        };
        let err = validate_settings(&settings).expect_err("USS + unlimited must fail");
        assert!(
            err.contains("settings_uss_requires_upload_limit"),
            "unexpected error: {err}"
        );

        settings.max_upload_speed = 512 * 1024;
        assert!(validate_settings(&settings).is_ok());

        settings.uss_enabled = false;
        settings.max_upload_speed = 0;
        assert!(validate_settings(&settings).is_ok());
    }

    #[test]
    fn shared_folder_overlap_uses_component_boundaries() {
        assert!(shared_paths_overlap(
            std::path::Path::new("root/media"),
            std::path::Path::new("root/media/movies"),
        ));
        assert!(!shared_paths_overlap(
            std::path::Path::new("root/media"),
            std::path::Path::new("root/media-old"),
        ));
    }

    #[cfg(windows)]
    #[test]
    fn a_canonical_path_is_the_folder_it_names() {
        use std::path::Path;
        assert!(shared_paths_overlap(
            Path::new(r"\\?\C:\Users\a\Ember releases"),
            Path::new(r"c:\users\a\Ember releases"),
        ));
        assert_eq!(
            normalized_path_components(Path::new(r"\\?\UNC\nas\media\tv")),
            normalized_path_components(Path::new(r"\\NAS\Media\tv")),
        );
        assert!(!shared_paths_overlap(Path::new(r"\\?\C:\a"), Path::new(r"D:\a")));
        let (deduped, changed) = dedupe_overlapping_shared_folders(vec![
            r"\\?\C:\a\Downloads".into(),
            r"\\?\C:\a\Ember releases".into(),
            r"C:\a\Ember releases".into(),
        ]);
        assert!(changed, "a config saved with both spellings is repaired on load");
        assert_eq!(deduped, vec![r"\\?\C:\a\Downloads".to_string(), r"\\?\C:\a\Ember releases".to_string()]);
    }

    /// A share set aside comes back as it was, what was withheld in it still
    /// withheld, and only once it may.
    #[test]
    fn a_share_set_aside_comes_back_with_its_limits() {
        let key = crate::search::index::normalize_path_key;
        let root = if cfg!(windows) { r"C:\ember-aside" } else { "/ember-aside" };
        let at = |parts: &[&str]| {
            parts.iter().fold(std::path::PathBuf::from(root), |path, part| path.join(part)).to_string_lossy().into_owned()
        };
        let (films, other) = (at(&["Films"]), at(&["Films 2"]));
        let mut settings = AppSettings { shared_folders: vec![other.clone()], ..Default::default() };
        let part = |path: &str| (key(path), vec![key(&at(&["Films", "a.mkv"]))]);
        settings.pending_folder_allowlists =
            [part(&films), part(&at(&["Films", "Private"])), part(&other)].into_iter().collect();
        settings.withheld_folder_files = [part(&films)].into_iter().collect();
        let mut before = settings.clone();
        before.shared_folders.push(films.clone());

        set_share_aside(&mut settings, films.clone());
        assert_eq!(settings.shared_folders, std::slice::from_ref(&other));
        assert_eq!(settings.pending_folder_allowlists, before.pending_folder_allowlists, "for a folder around it");
        assert_eq!(settings.unopened_shares[0].allowlists.len(), 2, "its own and that of the folder in it");
        // Tidied away meanwhile, as lists of folders not shared can be.
        settings.pending_folder_allowlists.retain(|folder, _| *folder == key(&other));
        settings.withheld_folder_files.clear();
        let mut kept: AppSettings =
            serde_json::from_value(serde_json::to_value(&settings).unwrap()).expect("as config.json keeps it");
        assert!(!take_shares_back(&mut kept, |_| false));
        assert_eq!(kept.unopened_shares.len(), 1);
        assert!(take_shares_back(&mut kept, |folder| folder == films));
        assert!(kept.unopened_shares.is_empty());
        assert_eq!(kept.shared_folders, before.shared_folders);
        assert_eq!(kept.pending_folder_allowlists, before.pending_folder_allowlists);
        assert_eq!(kept.withheld_folder_files, before.withheld_folder_files);
    }

    #[test]
    fn dedupe_overlapping_shared_folders_prefers_parents() {
        let (deduped, changed) = dedupe_overlapping_shared_folders(vec![
            "root/media/movies".into(),
            "root/media".into(),
            "root/media".into(),
            "root/other".into(),
            "root/media/tv".into(),
        ]);
        assert!(changed);
        assert_eq!(
            deduped,
            vec!["root/media".to_string(), "root/other".to_string()]
        );

        let (same, unchanged) = dedupe_overlapping_shared_folders(vec!["a/b".into(), "c/d".into()]);
        assert!(!unchanged);
        assert_eq!(same, vec!["a/b".to_string(), "c/d".to_string()]);
    }

    #[test]
    fn shared_folder_settings_change_prunes_removed_root_state() {
        let old_folders = vec!["/library/removed".to_string(), "/library/kept".to_string()];
        let new_folders = vec!["/library/kept".to_string(), "/library/added".to_string()];
        let (removed, added) = shared_folder_changes(&old_folders, &new_folders);
        assert_eq!(removed, vec!["/library/removed"]);
        assert_eq!(added, vec!["/library/added"]);

        let mut settings = AppSettings::default();
        settings
            .folder_priorities
            .insert("/library/removed".to_string(), "high".to_string());
        settings.folder_priorities.insert(
            "/library/removed/stale-child".to_string(),
            "release".to_string(),
        );
        settings
            .folder_priorities
            .insert("/library/kept".to_string(), "low".to_string());
        settings
            .pending_share_states
            .insert("/library/removed/pending.bin".to_string(), false);
        settings
            .pending_share_states
            .insert("/library/kept/pending.bin".to_string(), true);
        settings.pending_file_priorities.insert(
            "/library/removed/pending.bin".to_string(),
            "release".to_string(),
        );
        settings
            .shared_folder_scan_cursors
            .insert("/library/removed".to_string(), "cursor".to_string());
        settings.shared_folder_scan_cursors.insert(
            "/library/removed/stale-child".to_string(),
            "cursor".to_string(),
        );

        prune_removed_shared_folder_state(&mut settings, &removed, &new_folders);

        assert_eq!(settings.folder_priorities.len(), 1);
        assert!(settings.folder_priorities.contains_key("/library/kept"));
        assert_eq!(settings.pending_share_states.len(), 1);
        assert!(settings
            .pending_share_states
            .contains_key("/library/kept/pending.bin"));
        assert!(settings.pending_file_priorities.is_empty());
        assert!(settings.shared_folder_scan_cursors.is_empty());
    }

    #[test]
    fn parent_to_child_root_change_preserves_child_scoped_state() {
        let old_folders = vec!["/library/parent".to_string()];
        let new_folders = vec!["/library/parent/child".to_string()];
        let (removed, added) = shared_folder_changes(&old_folders, &new_folders);
        assert_eq!(removed, old_folders);
        assert_eq!(added, new_folders);

        let mut settings = AppSettings::default();
        settings
            .folder_priorities
            .insert("/library/parent/child".to_string(), "release".to_string());
        settings
            .folder_priorities
            .insert("/library/parent/other".to_string(), "low".to_string());
        settings
            .pending_share_states
            .insert("/library/parent/child/pending.bin".to_string(), false);
        settings
            .pending_share_states
            .insert("/library/parent/other/pending.bin".to_string(), false);
        settings.pending_file_priorities.insert(
            "/library/parent/child/pending.bin".to_string(),
            "high".to_string(),
        );
        settings.shared_folder_scan_cursors.insert(
            "/library/parent/child".to_string(),
            "child-cursor".to_string(),
        );

        prune_removed_shared_folder_state(&mut settings, &removed, &new_folders);

        assert!(settings
            .folder_priorities
            .contains_key("/library/parent/child"));
        assert!(!settings
            .folder_priorities
            .contains_key("/library/parent/other"));
        assert!(settings
            .pending_share_states
            .contains_key("/library/parent/child/pending.bin"));
        assert!(!settings
            .pending_share_states
            .contains_key("/library/parent/other/pending.bin"));
        assert!(settings
            .pending_file_priorities
            .contains_key("/library/parent/child/pending.bin"));
        assert!(settings
            .shared_folder_scan_cursors
            .contains_key("/library/parent/child"));
    }

    #[test]
    fn renderer_settings_cannot_replace_backend_owned_fields() {
        let mut authoritative = AppSettings {
            shared_folders: vec!["/trusted/share".into()],
            default_shared_folder_seeded: true,
            previous_download_folders: vec!["/trusted/old-downloads".into()],
            ..AppSettings::default()
        };
        authoritative
            .folder_priorities
            .insert("/trusted/share".into(), "high".into());
        authoritative
            .pending_share_states
            .insert("/trusted/share/pending.bin".into(), false);
        authoritative
            .pending_file_priorities
            .insert("/trusted/share/pending.bin".into(), "release".into());
        authoritative.pending_folder_allowlists.insert(
            "/trusted/share".into(),
            vec!["/trusted/share/keep.bin".into()],
        );
        authoritative
            .shared_folder_scan_cursors
            .insert("/trusted/share".into(), "cursor-7".into());

        let mut renderer = serde_json::to_value(&authoritative).unwrap();
        let object = renderer.as_object_mut().unwrap();
        object.insert("nickname".into(), serde_json::json!("Allowed change"));
        object.insert(
            "shared_folders".into(),
            serde_json::json!(["/renderer/injected"]),
        );
        object.insert(
            "default_shared_folder_seeded".into(),
            serde_json::json!(false),
        );
        object.insert(
            "folder_priorities".into(),
            serde_json::json!({"/renderer/injected": "low"}),
        );
        object.insert(
            "pending_share_states".into(),
            serde_json::json!({"/renderer/injected/file": true}),
        );
        object.insert(
            "pending_file_priorities".into(),
            serde_json::json!({"/renderer/injected/file": "high"}),
        );
        object.insert(
            "pending_folder_allowlists".into(),
            serde_json::json!({"/renderer/injected": ["/renderer/injected/file"]}),
        );
        object.insert(
            "shared_folder_scan_cursors".into(),
            serde_json::json!({"/renderer/injected": "stolen"}),
        );
        object.insert(
            "previous_download_folders".into(),
            serde_json::json!(["/renderer/injected"]),
        );

        let merged = merge_renderer_settings(renderer, &authoritative).unwrap();
        assert_eq!(
            merged.previous_download_folders,
            authoritative.previous_download_folders
        );
        assert_eq!(merged.nickname, "Allowed change");
        assert_eq!(merged.shared_folders, authoritative.shared_folders);
        assert_eq!(
            merged.default_shared_folder_seeded,
            authoritative.default_shared_folder_seeded
        );
        assert_eq!(merged.folder_priorities, authoritative.folder_priorities);
        assert_eq!(
            merged.pending_share_states,
            authoritative.pending_share_states
        );
        assert_eq!(
            merged.pending_file_priorities,
            authoritative.pending_file_priorities
        );
        assert_eq!(
            merged.pending_folder_allowlists,
            authoritative.pending_folder_allowlists
        );
        assert_eq!(
            merged.shared_folder_scan_cursors,
            authoritative.shared_folder_scan_cursors
        );
    }

    /// A save from the Settings page keeps what a later build stored, and the
    /// webview, which is never sent those keys, cannot add any.
    #[test]
    fn a_renderer_save_keeps_the_keys_this_build_does_not_know() {
        let mut authoritative = AppSettings::default();
        authoritative
            .extra
            .insert("future_setting".into(), serde_json::json!({"level": 3}));

        let mut renderer = serde_json::to_value(&authoritative).unwrap();
        let object = renderer.as_object_mut().unwrap();
        assert!(!object.contains_key("future_setting"), "never sent to the webview");
        assert!(!object.contains_key("extra"));
        object.insert("nickname".into(), serde_json::json!("Changed"));
        object.insert("renderer_invented".into(), serde_json::json!(true));

        let merged = merge_renderer_settings(renderer, &authoritative).unwrap();
        assert_eq!(merged.nickname, "Changed");
        assert_eq!(merged.extra, authoritative.extra);

        let on_disk: serde_json::Value =
            serde_json::from_str(&crate::storage::config::settings_json(&merged).unwrap()).unwrap();
        assert_eq!(on_disk["future_setting"], serde_json::json!({"level": 3}));
        assert!(on_disk.get("renderer_invented").is_none());
        assert_eq!(on_disk["nickname"], "Changed");
    }

    /// A private-message policy or idle time a later build offers is kept on
    /// load and survives re-saving the page around it, but cannot be chosen
    /// here. Damage is still repaired.
    #[test]
    fn a_later_builds_choice_is_kept_but_cannot_be_chosen() {
        let mut later = AppSettings {
            room_dm_policy: " Friends ".into(),
            auto_away_minutes: 120,
            ..AppSettings::default()
        };
        assert!(soft_repair_settings(&mut later), "trimmed and lowercased");
        assert_eq!(later.room_dm_policy, "friends");
        assert_eq!(later.auto_away_minutes, 120);
        assert!(!soft_repair_settings(&mut later.clone()), "nothing left to repair");
        validate_settings(&later).expect("a later build's values load");
        assert_eq!(crate::types::room_dm_policy_in_force(&later.room_dm_policy), "ask");

        refuse_unoffered_choices(&later, &later).expect("re-saving around them works");
        let chosen_here = AppSettings {
            room_dm_policy: "off".into(),
            auto_away_minutes: 30,
            ..later.clone()
        };
        refuse_unoffered_choices(&chosen_here, &later).expect("moving to an offered choice");

        let defaults = AppSettings::default();
        let err = refuse_unoffered_choices(
            &AppSettings { room_dm_policy: "friends".into(), ..defaults.clone() },
            &defaults,
        )
        .unwrap_err();
        assert!(err.contains("settings_room_dm_policy_invalid"), "{err}");
        let err = refuse_unoffered_choices(
            &AppSettings { auto_away_minutes: 120, ..defaults.clone() },
            &defaults,
        )
        .unwrap_err();
        assert!(err.contains("settings_auto_away_invalid"), "{err}");

        let mut damaged = AppSettings {
            room_dm_policy: "not a policy!".into(),
            ..AppSettings::default()
        };
        assert!(soft_repair_settings(&mut damaged));
        assert_eq!(damaged.room_dm_policy, "ask");
        let mut long = AppSettings { room_dm_policy: "a".repeat(64), ..AppSettings::default() };
        assert!(soft_repair_settings(&mut long));
        assert_eq!(long.room_dm_policy, "ask");
    }

    /// A file-offer setting a later build offers is kept on load, lets nobody
    /// offer here, and survives re-saving the page around it, but cannot be
    /// chosen here. Damage is still repaired.
    #[test]
    fn a_later_builds_file_offer_setting_is_kept_and_lets_nobody_offer() {
        let mut later = AppSettings {
            channel_file_offers: " Mutual_Friends ".into(),
            ..AppSettings::default()
        };
        assert!(soft_repair_settings(&mut later), "trimmed and lowercased");
        assert_eq!(later.channel_file_offers, "mutual_friends");
        assert!(!soft_repair_settings(&mut later.clone()), "nothing left to repair");
        validate_settings(&later).expect("a later build's value loads");
        let on_disk: serde_json::Value =
            serde_json::from_str(&crate::storage::config::settings_json(&later).unwrap()).unwrap();
        assert_eq!(on_disk["channel_file_offers"], "mutual_friends");
        assert_eq!(
            crate::types::channel_file_offers_in_force(&later.channel_file_offers),
            crate::types::CHANNEL_FILE_OFFERS_NOBODY
        );

        refuse_unoffered_choices(&later, &later).expect("re-saving around it works");
        let chosen_here = AppSettings { channel_file_offers: "friends".into(), ..later.clone() };
        refuse_unoffered_choices(&chosen_here, &later).expect("moving to an offered choice");

        let defaults = AppSettings::default();
        let err = refuse_unoffered_choices(
            &AppSettings { channel_file_offers: "mutual_friends".into(), ..defaults.clone() },
            &defaults,
        )
        .unwrap_err();
        assert!(err.contains("settings_channel_file_offers_invalid"), "{err}");

        let long = "a".repeat(64);
        for damage in ["not a choice!", "", long.as_str()] {
            let mut damaged = AppSettings { channel_file_offers: damage.into(), ..defaults.clone() };
            assert!(soft_repair_settings(&mut damaged), "{damage:?}");
            assert_eq!(damaged.channel_file_offers, crate::types::CHANNEL_FILE_OFFERS_EVERYONE);
            assert!(validate_settings(&AppSettings { channel_file_offers: damage.into(), ..defaults.clone() })
                .unwrap_err()
                .contains("settings_channel_file_offers_invalid"));
        }
    }
}
