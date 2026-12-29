//! Applying a staged eMule import at launch, before anything reads the files
//! it changes. Each part is recorded in a report rather than aborting the rest,
//! and each is safe to repeat: a crash midway runs it again at the next launch.

use super::*;
use crate::storage::config::AppConfig;
use crate::storage::database::Database;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportItem {
    pub kind: String,
    pub ok: bool,
    pub count: u64,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportReport {
    pub applied_at: i64,
    pub source_dir: String,
    pub items: Vec<ReportItem>,
    /// Set once the UI has shown the post-launch notice.
    #[serde(default)]
    pub seen: bool,
    /// Downloads that could not go back to eMule yet, as they are when the
    /// report is read.
    #[serde(default)]
    pub waiting: Vec<WaitingReturn>,
}

/// What the rest of startup needs from an apply.
#[derive(Debug, Default)]
pub struct Applied {
    /// Folders the user approved in the import preview, which
    /// `initialize_approved_roots` must now approve as explicit additions.
    pub new_roots: Vec<String>,
}

/// Folders an applied import shares, kept until the approved-root registry has
/// taken them. The staging folder is gone by then, and a launch that fails
/// before approving them would leave them configured but unapproved, which
/// fails closed.
const ROOTS_FILE: &str = "emule-import-roots.json";

/// Roots an applied import still needs approved: this launch's and any a
/// failed earlier launch did not get to.
pub fn pending_root_additions(data_dir: &Path, applied: Option<&Applied>) -> Vec<String> {
    let mut roots: Vec<String> = std::fs::read(data_dir.join(ROOTS_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    for root in applied.map_or(&[][..], |a| &a.new_roots) {
        if !roots.contains(root) {
            roots.push(root.clone());
        }
    }
    roots
}

/// The registry has the roots [`pending_root_additions`] named.
pub fn root_additions_approved(data_dir: &Path) {
    match std::fs::remove_file(data_dir.join(ROOTS_FILE)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            tracing::warn!("eMule import: could not remove {ROOTS_FILE}: {e}")
        }
        _ => {}
    }
}

fn remember_root_additions(data_dir: &Path, roots: &[String]) {
    let all = pending_root_additions(
        data_dir,
        Some(&Applied {
            new_roots: roots.to_vec(),
        }),
    );
    let written = serde_json::to_vec(&all)
        .map_err(std::io::Error::other)
        .and_then(|bytes| crate::security::atomic_write(&data_dir.join(ROOTS_FILE), &bytes, true));
    if let Err(e) = written {
        tracing::warn!("eMule import: could not record the folders to approve: {e}");
    }
}

fn stored_report(data_dir: &Path) -> Option<ImportReport> {
    serde_json::from_slice(&std::fs::read(data_dir.join(REPORT_FILE)).ok()?).ok()
}

/// The last import's report, with the downloads waiting to go back to eMule
/// now. Those can be there with no report, from an import that was canceled:
/// it is then one with no items, and nothing to announce.
pub fn read_report(data_dir: &Path) -> Option<ImportReport> {
    let waiting = waiting_returns(data_dir);
    match stored_report(data_dir) {
        Some(report) => Some(ImportReport { waiting, ..report }),
        None if waiting.is_empty() => None,
        None => Some(ImportReport {
            applied_at: 0,
            source_dir: String::new(),
            items: Vec::new(),
            seen: true,
            waiting,
        }),
    }
}

pub fn mark_report_seen(data_dir: &Path) {
    if let Some(mut report) = stored_report(data_dir) {
        report.seen = true;
        if let Ok(bytes) = serde_json::to_vec_pretty(&report) {
            let _ = crate::security::atomic_write(&data_dir.join(REPORT_FILE), &bytes, false);
        }
    }
}

struct Report(Vec<ReportItem>);

impl Report {
    fn record(&mut self, kind: &str, result: anyhow::Result<u64>) {
        let item = match result {
            Ok(count) => ReportItem {
                kind: kind.to_string(),
                ok: true,
                count,
                detail: None,
            },
            Err(e) => {
                tracing::warn!("eMule import: {kind} failed: {e:#}");
                ReportItem {
                    kind: kind.to_string(),
                    ok: false,
                    count: 0,
                    detail: Some(format!("{e:#}")),
                }
            }
        };
        self.0.push(item);
    }
}

/// Apply `emule-import-pending/` if there is one. `None` when nothing was staged.
pub fn apply_pending(data_dir: &Path, db: &Database, config: &mut AppConfig) -> Option<Applied> {
    set_aside_unreadable(data_dir);
    let config_path = config.config_path().to_path_buf();
    apply_manifest(data_dir, db, &mut config.settings, &config_path)
}

fn apply_manifest(
    data_dir: &Path,
    db: &Database,
    settings: &mut crate::types::AppSettings,
    config_path: &Path,
) -> Option<Applied> {
    let Some(mut manifest) = read_manifest(data_dir) else {
        retry_at_launch(data_dir, db);
        return None;
    };
    // Downloads both staged and waiting to go back: canceling this import, or
    // applying it, was cut short with only that left to do. Applied again it
    // would take back what the user canceled.
    let undoing = match read_returns(data_dir) {
        Ok(waiting) => waiting.iter().any(|w| manifest.downloads.iter().any(|d| d.id == w.id)),
        Err(e) => {
            tracing::warn!("eMule import: left for the next launch, the list of returns cannot be read: {e}");
            return None;
        }
    };
    let pending = pending_dir(data_dir);
    let mut report = Report(Vec::new());
    let mut applied = Applied::default();
    // Whether the staging folder is still the only record of downloads that
    // could not go back to eMule. It then stays, and the next launch, or
    // Discard, tries them again.
    let mut keep_pending = false;
    tracing::info!("Applying the eMule import staged from {}", manifest.source_dir);

    if manifest.version != MANIFEST_VERSION || !manifest.complete || undoing {
        let reason = if manifest.version != MANIFEST_VERSION {
            format!("staged by an incompatible build (version {})", manifest.version)
        } else {
            "the import did not finish, so it was undone".to_string()
        };
        // Hands any moved downloads back to eMule.
        let undone = discard_now(data_dir, Some(db));
        keep_pending = undone.is_err();
        report.record(
            "manifest",
            Err(match undone {
                Ok(0) => anyhow::anyhow!(reason),
                Ok(waiting) => anyhow::anyhow!("{reason}, except for downloads still waiting to go back: {waiting}"),
                Err(e) => {
                    tracing::warn!("eMule import: could not undo the staged import: {e}");
                    anyhow::anyhow!("{reason}, except for downloads still waiting to go back: {e}")
                }
            }),
        );
    } else {
        let backup = data_dir.join(format!(
            "pre-emule-import-{}",
            chrono::Utc::now().format("%Y%m%d%H%M%S")
        ));
        if manifest.cryptkey {
            report.record("identity", apply_identity(data_dir, &pending, &backup, &manifest));
        }
        if manifest.credits {
            report.record("credits", apply_credits(&pending, db));
        }
        if manifest.known_met {
            report.record("known_files", apply_known_met(data_dir, &pending));
        }
        if manifest.known2 {
            report.record("aich_hashes", apply_known2(data_dir, &pending));
        }
        if manifest.server_met {
            report.record("servers", apply_server_met(data_dir, &pending));
        }
        if manifest.nodes_dat {
            report.record("nodes", apply_nodes_dat(data_dir, &pending));
        }
        if manifest.ipfilter_dat {
            let result = apply_ipfilter(data_dir, &pending, &backup);
            if result.is_err() {
                // Switched on for the list that did not get there.
                manifest.settings.ip_filter_enabled = None;
            }
            report.record("ipfilter", result);
        }
        let changes_settings = manifest.settings != SettingsChanges::default()
            || !manifest.shared_folders.is_empty();
        if changes_settings {
            let result = apply_settings(settings, config_path, &manifest, &mut applied);
            if !applied.new_roots.is_empty() {
                remember_root_additions(data_dir, &applied.new_roots);
            }
            let folders = applied.new_roots.len() as u64;
            report.record("settings", result.map(|()| folders));
        }
        if !manifest.downloads.is_empty() {
            let mut stranded = Vec::new();
            report.record(
                "downloads",
                apply_downloads(db, data_dir, &settings.download_folder, &manifest, &mut stranded),
            );
            // Recorded before the staging folder goes, and returned after.
            if let Err(e) = add_returns(data_dir, stranded.clone()) {
                tracing::warn!("eMule import: could not record the downloads to return: {e}");
                keep_pending = true;
                // Everything else has been applied, so what is left is an
                // import to undo.
                let left = Manifest { downloads: stranded, complete: false, ..manifest.clone() };
                if let Err(e) = write_manifest(&pending, &left) {
                    tracing::warn!("eMule import: could not record the downloads still staged: {e}");
                }
            }
        }
    }

    let result = ImportReport {
        applied_at: chrono::Utc::now().timestamp(),
        source_dir: manifest.source_dir.clone(),
        items: report.0,
        seen: false,
        waiting: Vec::new(),
    };
    match serde_json::to_vec_pretty(&result) {
        Ok(bytes) => {
            if let Err(e) = crate::security::atomic_write(&data_dir.join(REPORT_FILE), &bytes, false) {
                tracing::warn!("eMule import: could not write the report: {e}");
            }
        }
        Err(e) => tracing::warn!("eMule import: could not serialize the report: {e}"),
    }
    // Removed even when an item failed: every step above is idempotent, but
    // re-applying a failed one at every launch would only repeat its error.
    if keep_pending {
        return Some(applied);
    }
    match remove_pending(data_dir) {
        Err(e) => tracing::warn!("eMule import: could not remove {}: {e}", pending.display()),
        Ok(()) => retry_at_launch(data_dir, db),
    }
    Some(applied)
}

/// Try the downloads waiting to go back to eMule again.
fn retry_at_launch(data_dir: &Path, db: &Database) {
    match retry_returns(data_dir, Some(db)) {
        Ok(0) => {}
        Ok(waiting) => tracing::warn!("eMule import: {waiting} downloads still wait to go back to eMule"),
        Err(e) => tracing::warn!("eMule import: could not see to the downloads waiting to go back: {e:#}"),
    }
}

fn back_up(file: &Path, backup_dir: &Path) -> anyhow::Result<()> {
    if file.exists() {
        std::fs::create_dir_all(backup_dir)?;
        let name = file.file_name().ok_or_else(|| anyhow::anyhow!("no file name"))?;
        let target = backup_dir.join(name);
        std::fs::copy(file, &target)?;
        crate::security::restrict_file_permissions(&target);
    }
    Ok(())
}

/// eMule's user hash and SecIdent key together: the identity peers hold this
/// user's credits against. Ember's previous identity is kept in the backup.
fn apply_identity(
    data_dir: &Path,
    pending: &Path,
    backup: &Path,
    manifest: &Manifest,
) -> anyhow::Result<u64> {
    let hash_hex = manifest
        .user_hash
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("no user hash staged"))?;
    let hash: [u8; 16] = hex::decode(hash_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("staged user hash is not 16 bytes"))?;
    for name in ["identity.json", "identity.protected", "cryptkey.dat"] {
        back_up(&data_dir.join(name), backup)?;
    }
    let key = std::fs::read(pending.join("cryptkey.dat"))?;
    // Sealed for this account as it was staged. One that no longer opens would
    // leave secure identification off and fail every backup.
    crate::storage::secret_store::unprotect(&key)
        .map_err(|e| anyhow::anyhow!("the staged eMule key can no longer be opened: {e}"))?;
    let key_path = data_dir.join("cryptkey.dat");
    crate::security::atomic_write(&key_path, &key, true)?;
    if let Err(e) = crate::storage::identity::NodeIdentity::replace_user_hash(data_dir, hash) {
        // eMule's key beside Ember's hash is neither identity; put Ember's back.
        let restored = match std::fs::read(backup.join("cryptkey.dat")) {
            Ok(previous) => crate::security::atomic_write(&key_path, &previous, true),
            Err(_) => std::fs::remove_file(&key_path),
        };
        if let Err(restore) = restored {
            tracing::warn!("eMule import: could not restore Ember's cryptkey.dat: {restore}");
        }
        return Err(e);
    }
    Ok(1)
}

/// Merge eMule's credits into the database: the larger total and the later
/// time win, and a peer key eMule verified is kept with its anchor set, or the
/// anti-theft reset would wipe the totals at the peer's next verification.
fn apply_credits(pending: &Path, db: &Database) -> anyhow::Result<u64> {
    use crate::network::ed2k::credits::IdentState;
    let imported: Vec<formats::EmuleCredit> =
        serde_json::from_slice(&std::fs::read(pending.join("credits.json"))?)?;
    let mut rows = db.load_credits()?;
    let mut by_hash: std::collections::HashMap<[u8; 16], usize> =
        rows.iter().enumerate().map(|(i, row)| (row.0, i)).collect();
    // A key eMule stored is one the peer must still prove it holds here, as
    // eMule itself loads such a record (IS_IDNEEDED, `ClientCredits.cpp:293-302`);
    // the anchor flag keeps the imported totals through that first check.
    let needed = IdentState::Needed.to_u8();
    for credit in &imported {
        let has_key = !credit.public_key.is_empty();
        match by_hash.get(&credit.user_hash) {
            Some(&i) => {
                let row = &mut rows[i];
                row.1 = row.1.max(credit.uploaded);
                row.2 = row.2.max(credit.downloaded);
                row.3 = row.3.max(credit.last_seen);
                // A key on an unanchored row was never proven here and is
                // dropped when credits load, so eMule's key replaces it.
                if has_key && (row.4.is_empty() || !row.8) {
                    row.4 = credit.public_key.clone();
                    row.6 = needed;
                    row.8 = true;
                }
            }
            None => {
                by_hash.insert(credit.user_hash, rows.len());
                rows.push((
                    credit.user_hash,
                    credit.uploaded,
                    credit.downloaded,
                    credit.last_seen,
                    credit.public_key.clone(),
                    0,
                    if has_key { needed } else { IdentState::Unknown.to_u8() },
                    None,
                    has_key,
                    String::new(),
                    String::new(),
                    0,
                ));
            }
        }
    }
    let refs: Vec<crate::storage::database::CreditRowRef<'_>> = rows
        .iter()
        .map(|(h, u, d, l, p, ip, st, eh, cv, name, software, seen)| {
            (h, *u, *d, *l, p.as_slice(), *ip, *st, eh.as_ref(), *cv, name.as_str(), software.as_str(), *seen)
        })
        .collect();
    db.save_all_credits(&refs)?;
    Ok(imported.len() as u64)
}

fn apply_known_met(data_dir: &Path, pending: &Path) -> anyhow::Result<u64> {
    use crate::storage::known_files::KnownFileList;
    let path = data_dir.join("known.met");
    let mut ours = KnownFileList::load_checked(&path)?;
    let theirs = KnownFileList::from_bytes(&std::fs::read(pending.join("known.met"))?)?;
    let before = ours.file_count();
    ours.absorb_missing_from(theirs);
    // Held before the save, which is where pathless records get pruned.
    crate::storage::known_files::hold_pruning(data_dir)?;
    // Counted after: a catalog that would outgrow what loads back sheds its
    // oldest pathless records while saving.
    ours.save(&path)?;
    Ok(ours.file_count().saturating_sub(before) as u64)
}

/// Staging built a copy of Ember's `known2_64.met` with eMule's sets added, so
/// this swaps it in, after taking over what Ember saved since that copy.
fn apply_known2(data_dir: &Path, pending: &Path) -> anyhow::Result<u64> {
    use crate::network::ed2k::aich::Known2Store;
    let ours = data_dir.join("known2_64.met");
    let staged = pending.join("known2_64.met");
    crate::security::recover_interrupted_replace(&ours);
    if !staged.exists() {
        // Swapped in by an earlier run of this apply that did not finish.
        return Ok(Known2Store::open(&ours)?.len() as u64);
    }
    if ours.is_file() {
        Known2Store::open(&staged)?.copy_missing_from(&ours, &mut |_, _| {})?;
    }
    // The staging folder sits in the data directory, so this is a rename.
    std::fs::rename(&staged, &ours)?;
    Ok(Known2Store::open(&ours)?.len() as u64)
}

fn apply_server_met(data_dir: &Path, pending: &Path) -> anyhow::Result<u64> {
    use crate::network::ed2k::server_list::ServerList;
    let path = data_dir.join("server.met");
    // Merging into an empty list in place of one that would not load would
    // replace every server Ember holds with eMule's.
    let mut list = match ServerList::load_server_met(&path) {
        Ok(list) => list,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ServerList::new(),
        Err(e) => anyhow::bail!("Ember's server.met could not be read, so it was left as it is: {e}"),
    };
    // The user's own list, so the priorities they set in eMule come along.
    let stats = list.merge_from_bytes_filtered(&std::fs::read(pending.join("server.met"))?, false, None, true)?;
    if stats.added + stats.updated + stats.filtered + stats.at_capacity == 0 {
        anyhow::bail!("eMule's server.met has no servers Ember can read");
    }
    if stats.added + stats.updated > 0 {
        ServerList::write_server_met_bytes(&path, &list.to_server_met_bytes()?)?;
    }
    Ok(stats.added as u64)
}

/// eMule's contacts replace Ember's only when there are more of them: both are
/// the same bootstrap list, and the bigger one reaches the network sooner.
fn apply_nodes_dat(data_dir: &Path, pending: &Path) -> anyhow::Result<u64> {
    use crate::network::kad::bootstrap::load_nodes_dat;
    let path = data_dir.join("nodes.dat");
    let staged = pending.join("nodes.dat");
    let theirs = load_nodes_dat(&staged)?.len();
    let ours = load_nodes_dat(&path).map_or(0, |c| c.len());
    if theirs > ours {
        crate::security::atomic_write(&path, &std::fs::read(&staged)?, false)?;
        Ok(theirs as u64)
    } else {
        Ok(0)
    }
}

fn apply_ipfilter(data_dir: &Path, pending: &Path, backup: &Path) -> anyhow::Result<u64> {
    let path = data_dir.join("ipfilter.dat");
    let staged = pending.join("ipfilter.dat");
    // Refuse a file the loader cannot read rather than swap a working filter for it.
    let ranges = crate::network::kad::ip_filter::IpFilter::new(true, false)
        .load_from_file(&staged)
        .filter(|&n| n > 0)
        .ok_or_else(|| anyhow::anyhow!("eMule's ipfilter.dat has no ranges Ember can read"))?;
    back_up(&path, backup)?;
    let list = std::fs::read(&staged)?;
    let list = crate::network::kad::ip_filter::fit_for_older_versions(&list);
    // The user's own list, which the automatic updates must not replace. First,
    // so there is no such list without the note.
    crate::ipfilter_update::note_installed(data_dir, false)?;
    crate::security::atomic_write(&path, &list, false)?;
    crate::storage::ipfilter_edits::update(data_dir, |edits| edits.list_replaced());
    Ok(ranges as u64)
}

fn apply_settings(
    current: &mut crate::types::AppSettings,
    config_path: &Path,
    manifest: &Manifest,
    applied: &mut Applied,
) -> anyhow::Result<()> {
    let changes = &manifest.settings;
    let mut settings = current.clone();
    if let Some(nickname) = changes.nickname.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        settings.nickname = nickname.to_string();
    }
    if let Some(port) = changes.tcp_port {
        settings.tcp_port = port;
    }
    if let Some(port) = changes.udp_port {
        settings.udp_port = port;
    }
    if let Some(speed) = changes.max_upload_speed {
        settings.max_upload_speed = speed;
    }
    if let Some(speed) = changes.max_download_speed {
        settings.max_download_speed = speed;
    }
    if let Some(max) = changes.max_sources_per_file {
        settings.max_sources_per_file = max;
    }
    if let Some(enabled) = changes.obfuscation_enabled {
        settings.obfuscation_enabled = enabled;
    }
    if let Some(enabled) = changes.ip_filter_enabled {
        settings.ip_filter_enabled = enabled;
    }
    let mut new_roots = Vec::new();
    if let Some(folder) = changes.download_folder.clone() {
        if folder != settings.download_folder {
            settings.previous_download_folders = crate::storage::part_folders::previous_after_change(
                &settings.download_folder,
                &settings.previous_download_folders,
                &folder,
            );
            settings.download_folder = folder.clone();
            new_roots.push(folder);
        }
    }
    // Staged folders are canonical; a configured one may be spelled without
    // the `\\?\` prefix or in another case, and would not compare equal.
    let canonical = |p: &str| Path::new(p).canonicalize().unwrap_or_else(|_| PathBuf::from(p));
    for folder in &manifest.shared_folders {
        let path = canonical(folder);
        // An overlap either way is skipped, as the Library refuses one: the
        // folder is already covered, or taking it would widen a narrower share.
        if settings.shared_folders.iter().any(|existing| {
            let existing = canonical(existing);
            path.starts_with(&existing) || existing.starts_with(&path)
        }) {
            continue;
        }
        if crate::commands::settings::room_for_shared_folder(&settings).is_err() {
            tracing::warn!("eMule import: too many shared folders; {folder} and the ones after it were left out");
            break;
        }
        settings.shared_folders.push(folder.clone());
        let flat = manifest.flat_shares.iter().find(|share| share.folder == *folder);
        let limit = flat.map(|share| (flat_share_entries(share), Vec::new()));
        crate::commands::sharing::set_added_folder_allowlist(
            &mut settings.pending_folder_allowlists,
            folder,
            limit.as_ref(),
        );
        new_roots.push(folder.clone());
    }
    // eMule's values come in from its own ranges: an unlimited upload with
    // Upload Speed Sense on, or more sources than Ember allows, would otherwise
    // fail validation and take the shared folders down with them.
    crate::commands::settings::soft_repair_settings(&mut settings);
    crate::commands::settings::validate_settings(&settings).map_err(|e| anyhow::anyhow!(e))?;
    settings.settings_revision = settings.settings_revision.saturating_add(1);
    let data = crate::storage::config::settings_json(&settings)?;
    AppConfig::write_to_disk(&data, config_path, config_path)?;
    *current = settings;
    applied.new_roots = new_roots;
    Ok(())
}

/// A flat share's list: a flat entry for its folder and for each folder eMule
/// listed inside it, spelled as discovery records them, so the files directly
/// in each are offered, those added later too, and nothing in their other
/// subfolders.
fn flat_share_entries(share: &super::FlatShare) -> Vec<String> {
    let folder = Path::new(&share.folder);
    std::iter::once(folder.to_path_buf())
        .chain(
            share
                .listed_inside
                .iter()
                .map(PathBuf::from)
                .filter(|dir| dir.starts_with(folder)),
        )
        .map(|dir| {
            let dir = dir.canonicalize().unwrap_or(dir);
            crate::sharing::indexer::flat_entry(&crate::commands::share_browser::display_fs_path(&dir))
        })
        .collect()
}

/// Give each staged download its transfer row, then its real name. The row
/// comes first: until it exists the part keeps its staging prefix, which the
/// orphan sweep leaves alone. `stranded` gets those with files still staged:
/// the ones that could not be placed, which are to go back to eMule, and any
/// placed whose staged copy could not be deleted.
fn apply_downloads(
    db: &Database,
    data_dir: &Path,
    download_folder: &str,
    manifest: &Manifest,
    stranded: &mut Vec<StagedDownload>,
) -> anyhow::Result<u64> {
    let folder = Path::new(download_folder);
    let temp = folder.join("Temp");
    let mut placed = 0u64;
    let mut failures = Vec::new();
    for download in &manifest.downloads {
        // Before anything is made or taken for missing. The row is left as it
        // is: a run cut short may have placed the files on the drive that is
        // not there, and without a row the orphan sweep would delete them.
        let there = staging_there(download, data_dir)
            .and_then(|_| volume_there(&temp, folder, None, None, data_dir));
        if let Err(e) = there {
            failures.push(format!("{}: {e}", download.file_name));
            stranded.push(download.clone());
            continue;
        }
        let final_part = temp.join(format!("{}.part", download.id));
        let final_met = temp.join(format!("{}.part.met", download.id));
        let (part, met) = (staged_part(download), staged_met(download));
        // Placed by an earlier run, and not this one's to undo: Ember may have
        // downloaded more into it since.
        let earlier = [final_part.exists(), final_met.exists()];
        let result = (|| -> anyhow::Result<()> {
            std::fs::create_dir_all(&temp)?;
            db.save_transfer(&imported_transfer(download))?;
            if !final_part.exists() && !part.exists() {
                anyhow::bail!("staged data for {} is missing", download.file_name);
            }
            place(download, &temp)
        })();
        match result {
            Ok(()) => {
                placed += 1;
                if let Err(e) = clear_staged(download) {
                    tracing::warn!("eMule import: could not delete the staged copy of {}: {e}", download.file_name);
                    stranded.push(StagedDownload { settled: true, ..download.clone() });
                }
            }
            Err(e) => {
                // Undo what reached the final names: a partial copy is dropped
                // while its source is still staged, a finished move goes back.
                for ((staged, at_final), earlier) in [(&part, &final_part), (&met, &final_met)].into_iter().zip(earlier) {
                    if earlier {
                        continue;
                    }
                    let drop_final = staged.exists()
                        || (at_final.exists()
                            && move_or_copy(at_final, staged, &mut |_| {}).is_ok());
                    if drop_final {
                        let _ = std::fs::remove_file(at_final);
                    }
                }
                stranded.push(download.clone());
                // A part still under its final name keeps its row, or the
                // orphan sweep would delete it as unowned.
                if is_there(&final_part).is_ok_and(|there| !there) {
                    let _ = db.remove_transfer(&download.id);
                }
                failures.push(format!("{e:#}"));
            }
        }
    }
    if !failures.is_empty() {
        anyhow::bail!(
            "{placed} of {} placed; {}",
            manifest.downloads.len(),
            failures.join("; ")
        );
    }
    Ok(placed)
}

/// Give a staged download's files their real names in `temp`. Each on its own: a
/// run cut short may have placed one and not the other. A file under its real
/// name is complete, since copies land there by rename. The download folder may
/// have changed since staging, which is when this copies.
fn place(download: &StagedDownload, temp: &Path) -> anyhow::Result<()> {
    let (part, met) = (staged_part(download), staged_met(download));
    // Before it goes under its final name, so that no run of this, cut short or
    // not, leaves the marks where Ember reads them.
    if met.exists() {
        drop_foreign_verified_marks(&met)?;
    }
    for (staged, name) in [(&part, "part"), (&met, "part.met")] {
        let at_final = temp.join(format!("{}.{name}", download.id));
        if !at_final.exists() && staged.exists() {
            move_or_copy(staged, &at_final, &mut |_| {})?;
        }
    }
    Ok(())
}

/// Finish a download waiting to go back to eMule whose `.part` had already
/// reached its real name where it was staged: Ember has it. `false` when it had
/// not. Its row is what keeps the orphan sweep from it.
pub(super) fn finish_placed(db: &Database, download: &StagedDownload, data_dir: &Path) -> anyhow::Result<bool> {
    let temp = Path::new(&download.temp_dir);
    if download.settled || !is_there(&temp.join(format!("{}.part", download.id)))? {
        return Ok(false);
    }
    staging_there(download, data_dir)?;
    if !db.transfer_exists(&download.id) {
        db.save_transfer(&imported_transfer(download))?;
    }
    place(download, temp)?;
    clear_staged(download)?;
    Ok(true)
}

/// Take Ember's own record of checked parts out of a `.part.met` it did not
/// write in this profile: Ember serves and previews such parts unread, and
/// nothing here ever hashed them. They are hashed once the download runs.
fn drop_foreign_verified_marks(met: &Path) -> anyhow::Result<()> {
    use crate::network::ed2k::part_tracker::without_verified_marks;
    // One that does not parse has no marks the loader would find either.
    if let Ok(Some(stripped)) = without_verified_marks(&std::fs::read(met)?) {
        crate::security::atomic_write(met, &stripped, false)?;
    }
    Ok(())
}

fn imported_transfer(download: &StagedDownload) -> crate::types::Transfer {
    use crate::types::{Transfer, TransferDirection, TransferHealth, TransferStatus};
    let progress = if download.file_size == 0 {
        0.0
    } else {
        download.completed as f64 / download.file_size as f64 * 100.0
    };
    Transfer {
        id: download.id.clone(),
        file_name: download.file_name.clone(),
        file_hash: download.file_hash.clone(),
        peer_id: String::new(),
        peer_name: String::new(),
        direction: TransferDirection::Download,
        status: if download.paused {
            TransferStatus::Paused
        } else {
            TransferStatus::Searching
        },
        progress,
        speed: 0,
        total_size: download.file_size,
        transferred: download.completed,
        completed_size: download.completed,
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
        health: TransferHealth::Healthy,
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
        expected_aich: None,
        ember_file_hash: None,
        completed_path: None,
        up_part_status: None,
        up_part_count: None,
        up_part_fill: None,
        up_peer_part_status: None,
        ember_verified: false,
        friends_only: false,
        browsable: None,
        friend_hash: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Outside the system temp folder on purpose: on Windows that sits under
    /// `AppData`, which `validate_settings` refuses as a download or share root.
    fn scratch(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("emule-import-{name}-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// `scan` keeps one preview for the whole process, as the app has one
    /// import screen; tests that scan must not replace each other's.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn emule_cryptkey() -> Vec<u8> {
        use base64::Engine as _;
        use rsa::pkcs8::EncodePrivateKey;
        let key = rsa::PrivateKey::new_unchecked(&mut getrandom_sys::SysRng, 384).unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(key.to_pkcs8_der().unwrap().as_bytes());
        // Crypto++ breaks its base64 every 72 columns.
        encoded
            .as_bytes()
            .chunks(72)
            .flat_map(|line| line.iter().copied().chain(*b"\n"))
            .collect()
    }

    /// A folder shared the eMule way offers its own files and those of the
    /// folders eMule listed inside it, those added later too, and nothing
    /// from the rest of its tree.
    #[test]
    fn a_flat_share_offers_only_the_files_emule_shared() {
        let root = scratch("flat").canonicalize().unwrap();
        let listed = root.join("Listed");
        let unlisted = root.join("Unlisted");
        for dir in [&listed.join("Deeper"), &unlisted] {
            std::fs::create_dir_all(dir).unwrap();
        }
        for file in [
            root.join("top.mkv"),
            listed.join("listed.mkv"),
            listed.join("Deeper").join("deeper.mkv"),
            unlisted.join("unlisted.mkv"),
        ] {
            std::fs::write(file, b"x").unwrap();
        }
        let share = FlatShare {
            folder: root.to_string_lossy().into_owned(),
            listed_inside: vec![listed.to_string_lossy().into_owned()],
        };
        let entries = flat_share_entries(&share);
        assert_eq!(entries.len(), 2, "one for the folder and one for the folder listed inside it");

        let key = crate::search::index::normalize_path_key;
        let spelled = |p: PathBuf| crate::commands::share_browser::display_fs_path(&p);
        let mut settings = crate::types::AppSettings::default();
        let folder = share.folder.clone();
        crate::commands::sharing::set_added_folder_allowlist(
            &mut settings.pending_folder_allowlists,
            &folder,
            Some(&(entries, Vec::new())),
        );
        let offers = crate::sharing::indexer::AllowlistOffers::new(&settings.pending_folder_allowlists);
        assert!(offers.offers(&spelled(root.join("top.mkv"))));
        assert!(offers.offers(&spelled(listed.join("listed.mkv"))));
        assert!(offers.offers(&spelled(root.join("added-later.mkv"))), "a file added since");
        assert!(offers.offers(&spelled(listed.join("added-later.mkv"))));
        assert!(!offers.offers(&spelled(listed.join("Deeper").join("deeper.mkv"))));
        assert!(!offers.offers(&spelled(unlisted.join("unlisted.mkv"))));
        assert!(!offers.offers_folder(&spelled(unlisted.clone())), "a subfolder is not offered");
        assert!(settings.pending_folder_allowlists.contains_key(&key(&folder)));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn known_met_with_one_file(hash: [u8; 16], name: &str, size: u32) -> Vec<u8> {
        let mut buf = vec![0x0E];
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&[0x02, 1, 0, 0x01]);
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(&[0x03, 1, 0, 0x02]);
        buf.extend_from_slice(&size.to_le_bytes());
        buf
    }

    /// The whole path a migrating user takes: an eMule folder is scanned,
    /// staged, and applied at "launch" into a fresh profile.
    #[test]
    fn an_emule_profile_is_staged_and_applied_at_launch() {
        let _serial = serial();
        let root = scratch("e2e");
        let emule = root.join("eMule").join("config");
        let temp = root.join("eMule").join("Temp");
        let incoming = root.join("eMule").join("Incoming");
        let shared = root.join("Archive");
        let data = root.join("data");
        let downloads = root.join("EmberDownloads");
        for dir in [&emule, &temp, &incoming, &shared, &data, &downloads] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let ini = format!(
            "[eMule]\nNick=Migrant\nPort=4711\nUDPPort=4721\nIncomingDir={}\nTempDir={}\n",
            incoming.display(),
            temp.display()
        );
        std::fs::write(emule.join("preferences.ini"), ini).unwrap();
        let mut dat = vec![0x14];
        dat.extend_from_slice(&[0x5A; 16]);
        std::fs::write(emule.join("preferences.dat"), dat).unwrap();
        std::fs::write(emule.join("cryptkey.dat"), emule_cryptkey()).unwrap();
        let mut clients = vec![0x12];
        clients.extend_from_slice(&1u32.to_le_bytes());
        let mut record = vec![0x33; 16];
        for value in [100u32, 200, chrono::Utc::now().timestamp() as u32, 0, 0] {
            record.extend_from_slice(&value.to_le_bytes());
        }
        record.extend_from_slice(&[0, 0, 0]);
        record.extend_from_slice(&[0u8; 80]);
        clients.extend(record);
        std::fs::write(emule.join("clients.met"), clients).unwrap();
        std::fs::write(emule.join("shareddir.dat"), format!("{}\n", shared.display())).unwrap();
        std::fs::write(emule.join("known.met"), known_met_with_one_file([0x44; 16], "old.mkv", 1234)).unwrap();

        let part = temp.join("001.part");
        std::fs::write(&part, vec![0u8; 1000]).unwrap();
        let mut tracker = PartTracker::new(1000, &part);
        tracker.set_file_hash([0x77; 16]);
        tracker.set_file_name("movie.avi");
        tracker.save();

        let source = register_source(&root.join("eMule")).expect("found through the install folder");
        let ctx = ScanContext {
            data_dir: data.clone(),
            ..ScanContext::default()
        };
        let preview = scan(source.id, &ctx).unwrap();
        assert!(preview.identity);
        assert_eq!(preview.credits, 1);
        assert_eq!(preview.known_files, 1);
        assert_eq!(preview.downloads.len(), 1);
        assert_eq!(preview.downloads[0].status, DownloadStatus::Ready);
        let archive = preview
            .shared_folders
            .iter()
            .position(|f| f.status == FolderStatus::Ready && f.path.ends_with("Archive"))
            .expect("the shared folder is importable");

        let selection = EmuleImportSelection {
            token: preview.token,
            preferences: true,
            library: true,
            shared_folders: vec![archive],
            identity: true,
            credits: true,
            downloads: vec![0],
            ..EmuleImportSelection::default()
        };
        let downloads_str = downloads.to_string_lossy().into_owned();
        let summary = stage(&data, &downloads_str, &selection, &mut |_| {}).unwrap();
        assert_eq!(summary.downloads, 1);
        assert!(!part.exists(), "a download on the same drive is moved, not copied");

        let db = Database::open_at(&data.join("ember.db")).unwrap();
        let mut settings = crate::types::AppSettings {
            download_folder: downloads_str.clone(),
            shared_folders: Vec::new(),
            ..crate::types::AppSettings::default()
        };
        let config_path = data.join("config.json");
        let applied = apply_manifest(&data, &db, &mut settings, &config_path).expect("staged");

        assert_eq!(settings.nickname, "Migrant");
        assert_eq!((settings.tcp_port, settings.udp_port), (4711, 4721));
        assert!(settings.shared_folders.iter().any(|f| f.ends_with("Archive")));
        assert_eq!(applied.new_roots.len(), 1);
        assert!(config_path.exists());

        let credits = db.load_credits().unwrap();
        assert!(credits.iter().any(|row| row.0 == [0x33; 16] && row.1 == 100 && row.2 == 200));

        let known = crate::storage::known_files::KnownFileList::load_checked(&data.join("known.met")).unwrap();
        assert!(known.find_by_hash(&[0x44; 16]).is_some());

        let transfers = db.get_incomplete_downloads().unwrap();
        assert_eq!(transfers.len(), 1);
        let id = &transfers[0].id;
        assert!(downloads.join("Temp").join(format!("{id}.part")).exists());
        assert!(downloads.join("Temp").join(format!("{id}.part.met")).exists());

        let report = read_report(&data).expect("a report is written");
        assert!(report.items.iter().all(|item| item.ok), "{:?}", report.items);
        assert!(!data.join(PENDING_DIR).exists(), "staging is cleared once applied");

        let mut cm = crate::network::ed2k::credits::CreditManager::new();
        cm.load_or_create_keypair(&data);
        assert!(!cm.crypto_unreadable(), "the imported key loads as Ember's own");
        assert!(!cm.our_public_key().is_empty());

        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A part marked checked in the eMule folder was not checked by this
    /// Ember, so the import does not take the mark's word for it.
    #[test]
    fn an_imported_download_brings_no_verified_parts() {
        let root = scratch("marks");
        let part = root.join("003.part");
        let met = root.join("003.part.met");
        // A file of one part has its own hash as that part's.
        let hash = [0x79; 16];
        let mut tracker = PartTracker::new(500, &part);
        tracker.set_file_hash(hash);
        tracker.set_part_hashes(vec![hash]);
        tracker.set_file_name("marked.iso");
        tracker.fill_range(0, 500);
        tracker.set_part_verified(0);
        tracker.save();
        let marked = std::fs::read(&met).unwrap();

        drop_foreign_verified_marks(&met).unwrap();
        let stripped = std::fs::read(&met).unwrap();
        assert!(stripped.len() < marked.len());
        drop_foreign_verified_marks(&met).unwrap();
        assert_eq!(std::fs::read(&met).unwrap(), stripped, "nothing left to take");
        let summary = crate::network::ed2k::part_tracker::summarize_part_met(&stripped).unwrap();
        assert_eq!((summary.file_hash, summary.file_size), (hash, 500));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_discarded_import_puts_moved_downloads_back() {
        let _serial = serial();
        let (root, part, data, downloads, preview) = one_download_profile("discard");
        let temp = part.parent().unwrap().to_path_buf();
        let selection = EmuleImportSelection {
            token: preview.token,
            downloads: vec![0],
            ..EmuleImportSelection::default()
        };
        stage(&data, &downloads.to_string_lossy(), &selection, &mut |_| {}).unwrap();
        assert!(!part.exists());

        discard(&data).unwrap();
        assert!(part.exists(), "the part file is back where eMule keeps it");
        assert!(temp.join("002.part.met").exists());
        assert!(read_manifest(&data).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// An eMule folder holding one unfinished download, scanned. Returns the
    /// scratch root, the `.part`, the data and download folders, and the preview.
    fn one_download_profile(name: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf, EmulePreview) {
        let root = scratch(name);
        let emule = root.join("config");
        let temp = root.join("Temp");
        let data = root.join("data");
        let downloads = root.join("dl");
        for dir in [&emule, &temp, &data, &downloads] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(
            emule.join("preferences.ini"),
            format!("[eMule]\nTempDir={}\n", temp.display()),
        )
        .unwrap();
        let part = temp.join("002.part");
        std::fs::write(&part, vec![1u8; 500]).unwrap();
        let mut tracker = PartTracker::new(500, &part);
        tracker.set_file_hash([0x78; 16]);
        tracker.set_file_name("keep.iso");
        tracker.save();

        let source = register_source(&emule).unwrap();
        let preview = scan(
            source.id,
            &ScanContext {
                data_dir: data.clone(),
                ..ScanContext::default()
            },
        )
        .unwrap();
        (root, part, data, downloads, preview)
    }

    /// On emberd an import keeps to its `browse_under` folders: a shared folder
    /// or a download outside them is shown as such and never staged, and
    /// eMule's Incoming folder never becomes the download folder, which is the
    /// config's.
    #[test]
    fn an_import_on_emberd_keeps_to_its_browse_under_folders() {
        let _serial = serial();
        let root = scratch("bounded");
        let allowed = root.join("allowed");
        let emule = allowed.join("eMule").join("config");
        let temp = allowed.join("eMule").join("Temp");
        let incoming = allowed.join("eMule").join("Incoming");
        let shared = allowed.join("Shared");
        let elsewhere = root.join("elsewhere");
        let elsewhere_temp = elsewhere.join("Temp");
        let data = root.join("data");
        let downloads = root.join("dl");
        for dir in [&emule, &temp, &incoming, &shared, &elsewhere_temp, &data, &downloads] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(
            emule.join("preferences.ini"),
            format!(
                "[eMule]\nIncomingDir={}\nTempDir={}\nTempDirs={}\n",
                incoming.display(),
                temp.display(),
                elsewhere_temp.display()
            ),
        )
        .unwrap();
        std::fs::write(emule.join("shareddir.dat"), format!("{}\n{}\n", shared.display(), elsewhere.display())).unwrap();
        for (dir, hash, name) in [(&temp, 0x71, "inside.iso"), (&elsewhere_temp, 0x72, "outside.iso")] {
            let part = dir.join("001.part");
            std::fs::write(&part, vec![1u8; 500]).unwrap();
            let mut tracker = PartTracker::new(500, &part);
            tracker.set_file_hash([hash; 16]);
            tracker.set_file_name(name);
            tracker.save();
        }

        let source = register_source(&emule).unwrap();
        let preview = scan(
            source.id,
            &ScanContext {
                data_dir: data.clone(),
                bounds: Some(vec![allowed.clone()]),
                ..ScanContext::default()
            },
        )
        .unwrap();
        let status_of = |name: &str| preview.downloads.iter().find(|d| d.name == name).map(|d| d.status);
        assert_eq!(status_of("inside.iso"), Some(DownloadStatus::Ready));
        assert_eq!(status_of("outside.iso"), Some(DownloadStatus::OutsideServer));
        let folder_status = |dir: &PathBuf| {
            let shown = crate::commands::share_browser::display_fs_path(&dir.canonicalize().unwrap());
            preview.shared_folders.iter().find(|f| f.path == shown).map(|f| f.status)
        };
        assert_eq!(folder_status(&shared), Some(FolderStatus::Ready));
        assert_eq!(folder_status(&elsewhere), Some(FolderStatus::OutsideServer));

        let selection = EmuleImportSelection {
            token: preview.token,
            incoming_as_download_folder: true,
            shared_folders: (0..preview.shared_folders.len()).collect(),
            downloads: (0..preview.downloads.len()).collect(),
            ..EmuleImportSelection::default()
        };
        let summary = stage(&data, &downloads.to_string_lossy(), &selection, &mut |_| {}).unwrap();
        assert_eq!(summary.downloads, 1, "only the download inside");
        let manifest = read_manifest(&data).unwrap();
        assert!(manifest.settings.download_folder.is_none(), "the config's download folder stays");
        let outside = elsewhere.canonicalize().unwrap().to_string_lossy().into_owned();
        assert!(!manifest.shared_folders.contains(&outside));
        assert!(elsewhere_temp.join("001.part").exists(), "the download outside stays where it is");
        discard(&data).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_stage_that_did_not_finish_is_undone_at_launch() {
        let _serial = serial();
        let (root, part, data, downloads, preview) = one_download_profile("interrupted");
        let selection = EmuleImportSelection {
            token: preview.token,
            downloads: vec![0],
            ..EmuleImportSelection::default()
        };
        stage(&data, &downloads.to_string_lossy(), &selection, &mut |_| {}).unwrap();
        assert!(!part.exists());
        // What a stage killed after moving the download leaves behind.
        let mut manifest = read_manifest(&data).unwrap();
        manifest.complete = false;
        write_manifest(&pending_dir(&data), &manifest).unwrap();

        let db = Database::open_at(&data.join("ember.db")).unwrap();
        let mut settings = crate::types::AppSettings {
            download_folder: downloads.to_string_lossy().into_owned(),
            ..crate::types::AppSettings::default()
        };
        apply_manifest(&data, &db, &mut settings, &data.join("config.json")).unwrap();

        assert!(part.exists(), "the download went back to eMule");
        assert!(db.get_incomplete_downloads().unwrap().is_empty());
        let report = read_report(&data).unwrap();
        assert!(report.items.iter().any(|item| item.kind == "manifest" && !item.ok));
        assert!(!data.join(PENDING_DIR).exists());
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// eMule's folder is out of reach at the launch that undoes the import, on
    /// a drive unplugged say: what was staged from it stays recorded, and goes
    /// back once the folder is there again.
    #[test]
    fn downloads_that_cannot_go_back_stay_staged_for_the_next_launch() {
        let _serial = serial();
        let (root, part, data, downloads, preview) = one_download_profile("stranded");
        let selection = EmuleImportSelection {
            token: preview.token,
            downloads: vec![0],
            ..EmuleImportSelection::default()
        };
        stage(&data, &downloads.to_string_lossy(), &selection, &mut |_| {}).unwrap();
        let mut manifest = read_manifest(&data).unwrap();
        assert_eq!(manifest.downloads[0].moved, Some(true));
        manifest.complete = false;
        write_manifest(&pending_dir(&data), &manifest).unwrap();
        let temp = part.parent().unwrap().to_path_buf();

        let db = Database::open_at(&data.join("ember.db")).unwrap();
        let mut settings = crate::types::AppSettings {
            download_folder: downloads.to_string_lossy().into_owned(),
            ..crate::types::AppSettings::default()
        };
        // Another drive under the same letter.
        simulate_volume(&temp, Some("another"));
        apply_manifest(&data, &db, &mut settings, &data.join("config.json")).unwrap();
        end_simulation(&temp);
        assert!(staged_part(&manifest.downloads[0]).exists());
        assert_eq!(read_returns(&data).unwrap().len(), 1, "still recorded");
        assert_eq!(read_report(&data).unwrap().waiting[0].file_name, "keep.iso");
        assert!(!data.join(PENDING_DIR).exists());

        // Deleted since, from a drive that is there: made again, not waited for.
        std::fs::remove_dir_all(&temp).unwrap();
        assert!(apply_manifest(&data, &db, &mut settings, &data.join("config.json")).is_none());
        assert!(part.exists());
        assert!(read_returns(&data).unwrap().is_empty());
        assert!(read_report(&data).unwrap().waiting.is_empty());
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The download drive is unplugged at the launch that applies the import:
    /// the staged files cannot be seen, and must not be taken for returned.
    #[test]
    fn downloads_staged_on_an_unplugged_drive_stay_recorded() {
        let _serial = serial();
        let (root, part, data, downloads, preview) = one_download_profile("unplugged");
        let selection = EmuleImportSelection {
            token: preview.token,
            downloads: vec![0],
            ..EmuleImportSelection::default()
        };
        stage(&data, &downloads.to_string_lossy(), &selection, &mut |_| {}).unwrap();
        let away = root.join("away");
        std::fs::rename(&downloads, &away).unwrap();

        let db = Database::open_at(&data.join("ember.db")).unwrap();
        let mut settings = crate::types::AppSettings {
            download_folder: downloads.to_string_lossy().into_owned(),
            ..crate::types::AppSettings::default()
        };
        simulate_volume(&downloads, Some("another"));
        apply_manifest(&data, &db, &mut settings, &data.join("config.json")).unwrap();
        end_simulation(&downloads);
        assert!(!downloads.exists(), "no folder is made where the drive belongs");
        assert_eq!(read_returns(&data).unwrap().len(), 1);
        assert!(!data.join(PENDING_DIR).exists());
        assert!(db.get_incomplete_downloads().unwrap().is_empty());

        std::fs::rename(&away, &downloads).unwrap();
        assert!(apply_manifest(&data, &db, &mut settings, &data.join("config.json")).is_none());
        assert!(part.exists(), "the download went back to eMule");
        assert!(read_returns(&data).unwrap().is_empty());
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// One download whose drive is gone holds up neither Discard nor the next
    /// import, and is still there to go back once the drive is.
    #[test]
    fn a_download_that_cannot_go_back_does_not_hold_up_the_next_import() {
        let _serial = serial();
        let (root, part, data, downloads, preview) = one_download_profile("next");
        let temp = part.parent().unwrap().to_path_buf();
        let target = downloads.to_string_lossy().into_owned();
        let selection = EmuleImportSelection {
            token: preview.token,
            downloads: vec![0],
            ..EmuleImportSelection::default()
        };
        stage(&data, &target, &selection, &mut |_| {}).unwrap();
        let first = read_manifest(&data).unwrap().downloads.remove(0);
        assert!(first.temp_volume.is_some() && first.source_volume.is_some());

        simulate_volume(&temp, Some("another"));
        discard(&data).unwrap();
        assert!(read_manifest(&data).is_none());
        assert_eq!(read_returns(&data).unwrap(), vec![first.clone()]);
        let report = read_report(&data).unwrap();
        assert!(report.seen && report.items.is_empty() && report.waiting.len() == 1);

        // The other drive has a download of its own under the same name.
        std::fs::write(&part, vec![2u8; 500]).unwrap();
        let mut tracker = PartTracker::new(500, &part);
        tracker.set_file_hash([0x79; 16]);
        tracker.set_file_name("second.iso");
        tracker.save();
        let context = ScanContext { data_dir: data.clone(), ..ScanContext::default() };
        let preview = scan(preview.source.id, &context).unwrap();
        stage(&data, &target, &EmuleImportSelection { token: preview.token, ..selection }, &mut |_| {}).unwrap();
        let second = read_manifest(&data).unwrap().downloads;
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].file_name, "second.iso");
        assert!(staged_part(&first).exists() && staged_part(&second[0]).exists());
        assert_eq!(read_returns(&data).unwrap(), vec![first.clone()]);

        discard(&data).unwrap();
        assert_eq!(std::fs::read(&part).unwrap(), vec![2u8; 500]);
        assert!(staged_part(&first).exists());
        end_simulation(&temp);
        discard(&data).unwrap();
        assert_eq!(std::fs::read(temp.join("001.part")).unwrap(), vec![1u8; 500], "beside the one there now");
        assert!(read_returns(&data).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Ember closed between recording the downloads of a canceled import as
    /// waiting and removing the import: it is undone, not applied.
    #[test]
    fn a_cancel_that_was_cut_short_is_finished_at_launch() {
        let _serial = serial();
        let (root, part, data, downloads, preview) = one_download_profile("canceled");
        let selection = EmuleImportSelection {
            token: preview.token,
            downloads: vec![0],
            ..EmuleImportSelection::default()
        };
        stage(&data, &downloads.to_string_lossy(), &selection, &mut |_| {}).unwrap();
        add_returns(&data, read_manifest(&data).unwrap().downloads).unwrap();

        let db = Database::open_at(&data.join("ember.db")).unwrap();
        let mut settings = crate::types::AppSettings {
            download_folder: downloads.to_string_lossy().into_owned(),
            ..crate::types::AppSettings::default()
        };
        apply_manifest(&data, &db, &mut settings, &data.join("config.json")).unwrap();
        assert!(part.exists());
        assert!(db.get_incomplete_downloads().unwrap().is_empty());
        assert!(read_returns(&data).unwrap().is_empty());
        assert!(!data.join(PENDING_DIR).exists());
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A run cut short had given the `.part` its real name: Ember keeps the
    /// download, with the row the orphan sweep goes by.
    #[test]
    fn a_download_already_among_embers_own_is_finished_there() {
        let _serial = serial();
        let (root, part, data, downloads, preview) = one_download_profile("placed");
        let selection = EmuleImportSelection {
            token: preview.token,
            downloads: vec![0],
            ..EmuleImportSelection::default()
        };
        stage(&data, &downloads.to_string_lossy(), &selection, &mut |_| {}).unwrap();
        let download = read_manifest(&data).unwrap().downloads.remove(0);
        let placed = downloads.join("Temp").join(format!("{}.part", download.id));
        std::fs::rename(staged_part(&download), &placed).unwrap();

        discard(&data).unwrap();
        assert_eq!(read_returns(&data).unwrap().len(), 1, "left for the launch, which has the database");
        let db = Database::open_at(&data.join("ember.db")).unwrap();
        assert_eq!(retry_returns(&data, Some(&db)).unwrap(), 0);
        assert!(placed.exists() && placed.with_extension("part.met").exists());
        assert!(db.transfer_exists(&download.id));
        assert!(!part.exists() && !staged_met(&download).exists());
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hash_sets_ember_saves_after_staging_survive_the_swap() {
        use crate::network::ed2k::aich::{AICHRecoveryHashSet, Known2Store};
        let _serial = serial();
        let set = |n: u8| AICHRecoveryHashSet {
            root_hash: [n; 20],
            leaf_hashes: vec![[n; 20]; 2],
            file_size: 2 * 184_320,
        };
        let root = scratch("known2");
        let emule = root.join("config");
        let data = root.join("data");
        for dir in [&emule, &data] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(emule.join("preferences.ini"), "[eMule]\n").unwrap();
        Known2Store::open(&emule.join("known2_64.met")).unwrap().append(&[set(1)]).unwrap();
        let ours = data.join("known2_64.met");
        Known2Store::open(&ours).unwrap().append(&[set(2)]).unwrap();

        let source = register_source(&emule).unwrap();
        let preview = scan(
            source.id,
            &ScanContext {
                data_dir: data.clone(),
                ..ScanContext::default()
            },
        )
        .unwrap();
        let selection = EmuleImportSelection {
            token: preview.token,
            library: true,
            ..EmuleImportSelection::default()
        };
        stage(&data, "", &selection, &mut |_| {}).unwrap();
        // Saved by the running app between staging and the restart.
        Known2Store::open(&ours).unwrap().append(&[set(3)]).unwrap();

        let db = Database::open_at(&data.join("ember.db")).unwrap();
        let mut settings = crate::types::AppSettings::default();
        apply_manifest(&data, &db, &mut settings, &data.join("config.json")).unwrap();

        let merged = Known2Store::open(&ours).unwrap();
        assert!([1, 2, 3].iter().all(|&n| merged.contains(&[n; 20])));
        assert_eq!(merged.len(), 3);
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn server_met_with(servers: &[([u8; 4], u16)]) -> Vec<u8> {
        let mut buf = vec![0x0E];
        buf.extend_from_slice(&(servers.len() as u32).to_le_bytes());
        for (ip, port) in servers {
            buf.extend_from_slice(ip);
            buf.extend_from_slice(&port.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
        }
        buf
    }

    /// Either side failing leaves Ember's own list exactly as it was and says
    /// so in the report, rather than putting eMule's servers, or nothing, in
    /// its place.
    #[test]
    fn a_server_met_import_that_cannot_merge_leaves_embers_list_alone() {
        use crate::network::ed2k::server_list::ServerList;
        let root = scratch("servers");
        let (data, pending) = (root.join("data"), root.join("pending"));
        for dir in [&data, &pending] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let ours = data.join("server.met");
        let theirs = pending.join("server.met");

        let unreadable = [0x7Fu8, 1, 0, 0, 0, 0, 0, 0, 0];
        std::fs::write(&ours, unreadable).unwrap();
        std::fs::write(&theirs, server_met_with(&[([1, 2, 3, 4], 4661)])).unwrap();
        assert!(apply_server_met(&data, &pending).is_err(), "Ember's list would not load");
        assert_eq!(std::fs::read(&ours).unwrap(), unreadable);

        let held = server_met_with(&[([5, 6, 7, 8], 4242)]);
        std::fs::write(&ours, &held).unwrap();
        for garbage in [&b""[..], b"\x0E\x01", b"\x7F\x01\x00\x00\x00junk"] {
            std::fs::write(&theirs, garbage).unwrap();
            assert!(apply_server_met(&data, &pending).is_err(), "{garbage:?} has no servers");
            assert_eq!(std::fs::read(&ours).unwrap(), held, "{garbage:?}");
        }

        std::fs::write(&theirs, server_met_with(&[([1, 2, 3, 4], 4661)])).unwrap();
        assert_eq!(apply_server_met(&data, &pending).unwrap(), 1);
        assert_eq!(ServerList::load_server_met(&ours).unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// An imported list is the user's, so the daily update of the default list
    /// leaves it alone; a refused one changes nothing.
    #[test]
    fn an_imported_ip_filter_is_recorded_as_the_users_own() {
        let root = scratch("ipfilter");
        let (data, pending) = (root.join("data"), root.join("pending"));
        for dir in [&data, &pending] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let backup = root.join("backup");
        let staged = pending.join("ipfilter.dat");

        std::fs::write(&staged, b"no ranges here\n").unwrap();
        assert!(apply_ipfilter(&data, &pending, &backup).is_err());
        assert!(crate::ipfilter_update::read_record(&data).from_default);

        std::fs::write(&staged, b"1.0.0.0 - 1.0.0.255 , 000 , eMule\n").unwrap();
        assert_eq!(apply_ipfilter(&data, &pending, &backup).unwrap(), 1);
        let record = crate::ipfilter_update::read_record(&data);
        assert!(!record.from_default);
        assert!(record.updated_at > 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Ember 1.9.0 blocks everyone over a list larger than it reads.
    #[test]
    fn an_imported_ip_filter_is_kept_within_what_older_versions_read() {
        const OLDER_LIMIT: usize = 50 * 1024 * 1024;
        let root = scratch("ipfilter-large");
        let (data, pending) = (root.join("data"), root.join("pending"));
        for dir in [&data, &pending] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let description = "d".repeat(8000);
        let rows = OLDER_LIMIT / description.len() + 1;
        let mut list = String::new();
        for n in 0..rows {
            // Every other /24, so that none merge.
            let net = std::net::Ipv4Addr::from(0x0100_0000 + n as u32 * 512);
            list.push_str(&format!("{net} - {net} , 000 , {description}\n"));
        }
        assert!(list.len() > OLDER_LIMIT);
        std::fs::write(pending.join("ipfilter.dat"), &list).unwrap();
        assert_eq!(apply_ipfilter(&data, &pending, &root.join("backup")).unwrap(), rows as u64);
        let stored = data.join("ipfilter.dat");
        assert!(std::fs::metadata(&stored).unwrap().len() <= OLDER_LIMIT as u64);
        let mut filter = crate::network::kad::ip_filter::IpFilter::new(true, false);
        assert_eq!(filter.load_from_file(&stored), Some(rows));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_utf8_name_emule_writes_first_is_the_one_kept() {
        let hash = [0x21; 16];
        let mut buf = vec![0x0E];
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&3u32.to_le_bytes());
        let utf8 = [&[0xEF, 0xBB, 0xBF][..], "Café.mkv".as_bytes()].concat();
        let ansi = b"Caf\xE9.mkv".to_vec();
        for name in [utf8, ansi] {
            buf.extend_from_slice(&[0x02, 1, 0, 0x01]);
            buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
            buf.extend_from_slice(&name);
        }
        buf.extend_from_slice(&[0x03, 1, 0, 0x02]);
        buf.extend_from_slice(&1234u32.to_le_bytes());

        let list = crate::storage::known_files::KnownFileList::from_bytes(&buf).unwrap();
        assert_eq!(list.find_by_hash(&hash).unwrap().file_name, "Café.mkv");
    }

    #[test]
    fn a_stale_or_failed_stage_leaves_the_preview_usable() {
        let _serial = serial();
        let (root, part, data, downloads, preview) = one_download_profile("retry");
        let downloads = downloads.to_string_lossy().into_owned();
        let selection = EmuleImportSelection {
            token: preview.token,
            downloads: vec![0],
            ..EmuleImportSelection::default()
        };

        let stale = EmuleImportSelection {
            token: preview.token ^ 1,
            ..selection.clone()
        };
        assert!(stage(&data, &downloads, &stale, &mut |_| {}).is_err());
        assert!(
            stage(&data, "", &selection, &mut |_| {}).is_err(),
            "nowhere to place the download"
        );
        assert!(part.exists(), "a failed stage moves nothing");

        stage(&data, &downloads, &selection, &mut |_| {}).expect("the same preview stages");
        assert!(!part.exists());
        assert!(
            stage(&data, &downloads, &selection, &mut |_| {}).is_err(),
            "a preview whose downloads were moved cannot be staged twice"
        );
        assert!(read_manifest(&data).is_some(), "and the refused retry leaves the staged import alone");

        discard(&data).unwrap();
        assert!(part.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
