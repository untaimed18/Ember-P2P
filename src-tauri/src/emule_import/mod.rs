//! Importing an existing eMule or aMule installation (issue 126).
//!
//! Three steps, so nothing is swapped underneath a running process. Credits,
//! the SecIdent key and `known.met` are all held in memory and written back
//! as whole snapshots, so a file changed on disk behind them would simply be
//! overwritten:
//!
//! * [`scan`] reads the eMule config folder and reports what it would bring.
//! * [`stage`] converts the chosen parts into `emule-import-pending/` in the
//!   data directory, and moves or copies in-progress downloads beside Ember's
//!   own. This is where the slow copying happens, with progress.
//! * [`apply::apply_pending`] runs at the next launch, before the stores, the
//!   approved-root registry and the network read anything, and writes a report.
//!
//! The renderer never names a path. An eMule folder is one this module found
//! or the user picked in a native dialog, referred to by id, and a selection
//! is category flags plus indices into the preview.

pub mod apply;
pub mod formats;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::network::ed2k::messages::ED2K_MAX_FILE_SIZE_BYTES;
use crate::network::ed2k::part_tracker::{summarize_part_met, PartMetSummary, PartTracker};
use crate::storage::database::Database;

pub const PENDING_DIR: &str = "emule-import-pending";
pub const MANIFEST_FILE: &str = "manifest.json";
pub const REPORT_FILE: &str = "emule-import-report.json";
/// Staged downloads still to go back to eMule ([`retry_returns`]). Apart from
/// the staging folder, so that one whose drive is gone does not hold up the
/// next import, nor is lost with it.
const RETURNS_FILE: &str = "emule-import-returns.json";
const MANIFEST_VERSION: u32 = 1;
/// Credits unused this long are left behind, as Ember's own are
/// (`CREDIT_EXPIRY_DAYS`, eMule's 150).
const CREDIT_MAX_AGE_SECS: i64 = crate::network::ed2k::credits::CREDIT_EXPIRY_DAYS * 24 * 3600;
/// Counting the subfolders a recursive share would add stops here.
const SUBFOLDER_COUNT_CAP: usize = 5_000;
/// Prefix a staged `.part` carries until its transfer row exists. The orphan
/// sweep only deletes files named by a bare UUID, so a staged download that
/// never got its row is left alone rather than deleted.
pub const STAGED_PART_PREFIX: &str = "emule-import-";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EmuleClient {
    Emule,
    Amule,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmuleInstall {
    pub id: u32,
    pub path: String,
    pub client: EmuleClient,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FolderStatus {
    Ready,
    /// A whole data drive. Importable, flagged so the user sees what it means.
    DriveRoot,
    /// The system or profile drive, a system folder, or Ember's own data.
    Refused,
    Missing,
    /// Inside another listed folder; Ember shares subfolders, so it comes along.
    Covered,
    AlreadyShared,
    /// Holds a folder Ember already shares. Ember's shares do not overlap, and
    /// taking this one would widen that share past any files it was limited to.
    ContainsShared,
    /// emberd: outside its `browse_under` folders ([`ScanContext::bounds`]).
    OutsideServer,
}

#[derive(Debug, Clone, Serialize)]
pub struct SharedFolderPreview {
    pub path: String,
    pub status: FolderStatus,
    /// Subfolders Ember will share that eMule did not: eMule shares exactly the
    /// folders listed, Ember a folder and everything under it.
    pub newly_shared_subfolders: usize,
    pub subfolder_count_capped: bool,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DownloadStatus {
    Ready,
    MissingData,
    AlreadyDownloading,
    AlreadyHave,
    /// Held open by eMule, which is still running.
    InUse,
    /// emberd: its `.part` is outside the eMule folder and the `browse_under`
    /// folders ([`ScanContext::bounds`]).
    OutsideServer,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadPreview {
    pub name: String,
    pub size: u64,
    pub done: u64,
    pub paused: bool,
    pub status: DownloadStatus,
    /// Size of the `.part` on disk, which a copy writes in full.
    pub part_bytes: u64,
    /// Whether the `.part` shares a volume with the download folder, and with
    /// eMule's incoming folder: a move when it does, a copy when it does not.
    /// `None` when that could not be told.
    pub same_volume_as_download_folder: Option<bool>,
    pub same_volume_as_incoming: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmulePreview {
    pub token: u64,
    pub source: EmuleInstall,
    pub nickname: Option<String>,
    pub tcp_port: Option<u16>,
    pub udp_port: Option<u16>,
    pub incoming_dir: Option<String>,
    /// Bytes per second, 0 for unlimited.
    pub max_upload: Option<u64>,
    pub max_download: Option<u64>,
    /// eMule's user hash and a SecIdent key it can use were both found.
    pub identity: bool,
    pub credits: usize,
    pub expired_credits: usize,
    pub known_files: usize,
    pub known2_sets: usize,
    pub known2_bytes: u64,
    pub shared_folders: Vec<SharedFolderPreview>,
    pub downloads: Vec<DownloadPreview>,
    pub servers: usize,
    pub nodes: usize,
    pub ipfilter: bool,
    /// Free space where copied downloads and the staged hash sets would go.
    pub free_download_folder: Option<u64>,
    pub free_incoming: Option<u64>,
    pub free_data_dir: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct EmuleImportSelection {
    pub token: u64,
    #[serde(default)]
    pub preferences: bool,
    #[serde(default)]
    pub incoming_as_download_folder: bool,
    #[serde(default)]
    pub library: bool,
    #[serde(default)]
    pub shared_folders: Vec<usize>,
    /// Of `shared_folders`, the ones to share as eMule did: their own files,
    /// and those of the folders eMule listed inside them, and no others.
    #[serde(default)]
    pub shared_folders_flat: Vec<usize>,
    #[serde(default)]
    pub identity: bool,
    #[serde(default)]
    pub credits: bool,
    #[serde(default)]
    pub downloads: Vec<usize>,
    #[serde(default)]
    pub servers: bool,
    #[serde(default)]
    pub nodes: bool,
    #[serde(default)]
    pub ipfilter: bool,
}

/// Settings an import changes, applied at the next launch.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SettingsChanges {
    pub nickname: Option<String>,
    pub tcp_port: Option<u16>,
    pub udp_port: Option<u16>,
    pub max_upload_speed: Option<u64>,
    pub max_download_speed: Option<u64>,
    pub max_sources_per_file: Option<u32>,
    pub obfuscation_enabled: Option<bool>,
    pub download_folder: Option<String>,
    pub ip_filter_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StagedDownload {
    pub id: String,
    pub file_hash: String,
    pub file_name: String,
    pub file_size: u64,
    pub completed: u64,
    pub paused: bool,
    /// `<download folder>/Temp`, where the staged files wait under
    /// [`STAGED_PART_PREFIX`].
    pub temp_dir: String,
    /// eMule's `.part` and `.part.met`, where the download goes back to if the
    /// import is undone ([`return_download`]).
    pub source_part: String,
    pub source_met: String,
    /// Whether the `.part` left eMule rather than being copied. `None` until
    /// it is placed, and for one staged by an earlier build: what is on disk
    /// decides then, which is what makes an interrupted stage undoable.
    #[serde(default)]
    pub moved: Option<bool>,
    /// Where the volumes holding `temp_dir` and eMule's folder are mounted,
    /// for those on one of their own ([`mount_point_of`]), so that an empty
    /// mount point is not taken for a folder whose files are gone. Kept here
    /// because eMule's folder is not one `part_folders` knows, and a download
    /// folder changed since is one it forgets.
    #[serde(default)]
    pub temp_mount: Option<PathBuf>,
    #[serde(default)]
    pub source_mount: Option<PathBuf>,
    /// Which volumes those are ([`live_volume`]): another one can be mounted at
    /// the same place, or take the same drive letter. `None` where that cannot
    /// be told, and from an earlier build.
    #[serde(default)]
    pub temp_volume: Option<String>,
    #[serde(default)]
    pub source_volume: Option<String>,
    /// The download is safe under another name, in eMule's folder again or in
    /// Ember's own, so that what is still staged is to spare. Written before
    /// any of it is deleted.
    #[serde(default)]
    pub settled: bool,
}

/// A folder shared the way eMule shares one: its own files, not its
/// subfolders. eMule shares a folder listed inside it in the same way, so
/// those come along for their own files too.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FlatShare {
    pub folder: String,
    #[serde(default)]
    pub listed_inside: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub staged_at: i64,
    pub source_dir: String,
    pub settings: SettingsChanges,
    pub shared_folders: Vec<String>,
    /// Of `shared_folders`, those shared without their subfolders.
    #[serde(default)]
    pub flat_shares: Vec<FlatShare>,
    /// Hex. The matching `cryptkey.dat` is staged beside the manifest.
    pub user_hash: Option<String>,
    pub cryptkey: bool,
    pub credits: bool,
    pub known_met: bool,
    pub known2: bool,
    pub server_met: bool,
    pub nodes_dat: bool,
    pub ipfilter_dat: bool,
    pub downloads: Vec<StagedDownload>,
    /// Set once staging finished. The manifest is written before each
    /// download moves, so one without this was left by a stage that did not
    /// finish, and is undone rather than applied.
    #[serde(default)]
    pub complete: bool,
}

/// What `stage` put in place, for the UI.
#[derive(Debug, Clone, Serialize)]
pub struct StageSummary {
    pub shared_folders: usize,
    pub downloads: usize,
    pub copied_downloads: usize,
    pub identity: bool,
    pub credits: usize,
    pub known_files: usize,
    pub known2_sets: usize,
    pub restart_required: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StageProgress {
    pub phase: &'static str,
    pub done: u64,
    pub total: u64,
}

/// eMule folders found or picked this session, by id.
fn sources() -> &'static std::sync::Mutex<Vec<(PathBuf, EmuleClient)>> {
    static SOURCES: std::sync::OnceLock<std::sync::Mutex<Vec<(PathBuf, EmuleClient)>>> =
        std::sync::OnceLock::new();
    SOURCES.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// The last scan, which a stage call must name by token.
fn last_scan() -> &'static std::sync::Mutex<Option<Scan>> {
    static LAST: std::sync::OnceLock<std::sync::Mutex<Option<Scan>>> = std::sync::OnceLock::new();
    LAST.get_or_init(|| std::sync::Mutex::new(None))
}

/// The eMule config folder `dir` names, if any: the folder itself, or an eMule
/// install folder holding a `config` subfolder.
pub fn config_dir_of(dir: &Path) -> Option<(PathBuf, EmuleClient)> {
    for candidate in [dir.to_path_buf(), dir.join("config")] {
        if candidate.join("amule.conf").is_file() {
            return Some((candidate, EmuleClient::Amule));
        }
        if candidate.join("preferences.ini").is_file()
            || (candidate.join("known.met").is_file() && candidate.join("clients.met").is_file())
        {
            return Some((candidate, EmuleClient::Emule));
        }
    }
    None
}

/// Record a folder the user picked (or detection found) and give it an id.
pub fn register_source(dir: &Path) -> Option<EmuleInstall> {
    let (config_dir, client) = config_dir_of(dir)?;
    let config_dir = config_dir.canonicalize().unwrap_or(config_dir);
    let mut sources = sources().lock().unwrap_or_else(|e| e.into_inner());
    let id = match sources.iter().position(|(p, _)| *p == config_dir) {
        Some(index) => index,
        None => {
            sources.push((config_dir.clone(), client));
            sources.len() - 1
        }
    };
    Some(EmuleInstall {
        id: id as u32,
        path: crate::commands::share_browser::display_fs_path(&config_dir),
        client,
    })
}

fn source_by_id(id: u32) -> Option<(PathBuf, EmuleClient)> {
    sources()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(id as usize)
        .cloned()
}

/// Where eMule and aMule keep their config by default.
fn default_locations() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let env = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        for var in ["LOCALAPPDATA", "APPDATA"] {
            if let Some(base) = env(var) {
                out.push(base.join("eMule").join("config"));
            }
        }
        if let Some(base) = env("APPDATA") {
            out.push(base.join("aMule"));
        }
        for var in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(base) = env(var) {
                out.push(base.join("eMule").join("config"));
            }
        }
    }
    if let Some(home) = env("HOME").or_else(|| env("USERPROFILE")) {
        out.push(home.join(".aMule"));
        out.push(home.join("Library").join("Application Support").join("aMule"));
    }
    out
}

pub fn detect() -> Vec<EmuleInstall> {
    default_locations()
        .iter()
        .filter(|dir| dir.is_dir())
        .filter_map(|dir| register_source(dir))
        .collect()
}

/// What Ember already has, so the preview can say what an import would add.
#[derive(Debug, Default)]
pub struct ScanContext {
    pub data_dir: PathBuf,
    pub download_folder: String,
    pub shared_folders: Vec<String>,
    pub downloading: HashSet<[u8; 16]>,
    pub library: HashSet<[u8; 16]>,
    /// emberd: its `browse_under` folders, the only ones an import may share,
    /// or take downloads from besides the eMule folder's own. Its download
    /// folder is its config's, so eMule's Incoming folder cannot become it.
    /// `None` on the desktop, where the user picked every folder involved.
    pub bounds: Option<Vec<PathBuf>>,
}

/// Whether `path`, canonical, lies in one of `roots`.
fn within(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| {
        let root = root.canonicalize().unwrap_or_else(|_| root.clone());
        path.starts_with(&root)
    })
}

struct ScannedDownload {
    part: PathBuf,
    met: PathBuf,
    summary: PartMetSummary,
    done: u64,
    status: DownloadStatus,
}

struct Scan {
    token: u64,
    config_dir: PathBuf,
    prefs: formats::EmulePrefs,
    user_hash: Option<[u8; 16]>,
    keypair: Option<(Vec<u8>, Vec<u8>)>,
    credits: Vec<formats::EmuleCredit>,
    known_met: Option<PathBuf>,
    known_files: usize,
    known2: Option<PathBuf>,
    known2_sets: usize,
    folders: Vec<(PathBuf, FolderStatus)>,
    downloads: Vec<ScannedDownload>,
    server_met: Option<PathBuf>,
    nodes_dat: Option<PathBuf>,
    ipfilter: Option<PathBuf>,
    /// Scanned within [`ScanContext::bounds`]: never sets the download folder.
    bounded: bool,
}

fn existing(path: PathBuf) -> Option<PathBuf> {
    path.is_file().then_some(path)
}

/// The nearest part of `path` that exists: the download folder's `Temp`, or
/// the folder itself, may not have been created yet.
fn existing_ancestor(path: &Path) -> Option<&Path> {
    path.ancestors().find(|p| !p.as_os_str().is_empty() && p.exists())
}

fn free_space(path: &Path) -> Option<u64> {
    fs2::available_space(existing_ancestor(path)?).ok()
}

/// Whether a rename between `a` and `b` can move rather than copy.
fn same_volume(a: &Path, b: &Path) -> Option<bool> {
    let (a, b) = (existing_ancestor(a)?, existing_ancestor(b)?);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(std::fs::metadata(a).ok()?.dev() == std::fs::metadata(b).ok()?.dev())
    }
    #[cfg(not(unix))]
    {
        let key = |p: &Path| crate::sharing::volume_key(&p.canonicalize().ok()?);
        Some(key(a)? == key(b)?)
    }
}

/// Read the eMule folder `source_id` names and describe what an import brings.
pub fn scan(source_id: u32, ctx: &ScanContext) -> anyhow::Result<EmulePreview> {
    let (config_dir, client) =
        source_by_id(source_id).ok_or_else(|| anyhow::anyhow!("unknown eMule folder"))?;
    let install = EmuleInstall {
        id: source_id,
        path: crate::commands::share_browser::display_fs_path(&config_dir),
        client,
    };
    let base_dir = config_dir.parent().unwrap_or(&config_dir).to_path_buf();
    let prefs_file = match client {
        EmuleClient::Amule => config_dir.join("amule.conf"),
        EmuleClient::Emule => config_dir.join("preferences.ini"),
    };
    let mut prefs = std::fs::read(&prefs_file)
        .map(|bytes| formats::parse_preferences(&formats::decode_text(&bytes), &base_dir))
        .unwrap_or_default();
    // Defaults eMule and aMule fall back to when the preference is unset.
    let default_dir = |name: &str| {
        [base_dir.join(name), config_dir.join(name)]
            .into_iter()
            .find(|dir| dir.is_dir())
    };
    if prefs.temp_dirs.is_empty() {
        prefs.temp_dirs.extend(default_dir("Temp"));
    }
    if prefs.incoming_dir.as_ref().is_none_or(|dir| !dir.is_dir()) {
        prefs.incoming_dir = prefs
            .incoming_dir
            .filter(|dir| dir.is_dir())
            .or_else(|| default_dir("Incoming"));
    }

    let user_hash = std::fs::read(config_dir.join("preferences.dat"))
        .ok()
        .and_then(|dat| formats::parse_user_hash(&dat));
    let keypair = std::fs::read(config_dir.join("cryptkey.dat"))
        .ok()
        .and_then(|raw| crate::network::ed2k::credits::decode_emule_cryptkey(&raw));

    let now = chrono::Utc::now().timestamp();
    let mut credits = std::fs::read(config_dir.join("clients.met"))
        .ok()
        .and_then(|data| formats::parse_clients_met(&data).ok())
        .unwrap_or_default();
    let total_credits = credits.len();
    credits.retain(|c| now.saturating_sub(c.last_seen) < CREDIT_MAX_AGE_SECS);
    let expired_credits = total_credits - credits.len();

    let known_met = existing(config_dir.join("known.met"));
    let known_files = known_met
        .as_ref()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|data| crate::storage::known_files::KnownFileList::from_bytes(&data).ok())
        .map_or(0, |list| list.file_count());
    let known2 = existing(config_dir.join("known2_64.met"));
    let (known2_sets, known2_bytes) = known2.as_ref().map_or((0, 0), |p| {
        let sets = crate::network::ed2k::aich::Known2Store::open(p).map_or(0, |s| s.len());
        (sets, std::fs::metadata(p).map_or(0, |m| m.len()))
    });

    let folders = classify_shared_folders(&config_dir, &prefs, ctx);
    let listed: HashSet<PathBuf> = folders.iter().map(|(p, _)| p.clone()).collect();
    let folder_previews = folders
        .iter()
        .map(|(path, status)| {
            let (newly, capped) = if matches!(status, FolderStatus::Ready | FolderStatus::DriveRoot) {
                count_unlisted_subfolders(path, &listed)
            } else {
                (0, false)
            };
            SharedFolderPreview {
                path: crate::commands::share_browser::display_fs_path(path),
                status: *status,
                newly_shared_subfolders: newly,
                subfolder_count_capped: capped,
            }
        })
        .collect();

    let mut downloads = scan_downloads(&prefs.temp_dirs, ctx);
    if let Some(roots) = ctx.bounds.as_deref() {
        // eMule's install folder holds its config and Temp folders; aMule's
        // folder is its config folder, whose parent is the whole home.
        let own = match client {
            EmuleClient::Emule => base_dir.clone(),
            EmuleClient::Amule => config_dir.clone(),
        };
        let roots: Vec<PathBuf> = roots.iter().cloned().chain([own]).collect();
        for download in &mut downloads {
            let part = download.part.canonicalize().unwrap_or_else(|_| download.part.clone());
            if download.status != DownloadStatus::MissingData && !within(&part, &roots) {
                download.status = DownloadStatus::OutsideServer;
            }
        }
    }
    let download_folder = PathBuf::from(&ctx.download_folder);
    let download_previews = downloads
        .iter()
        .map(|d| DownloadPreview {
            name: d.summary.file_name.clone(),
            size: d.summary.file_size,
            done: d.done,
            paused: d.summary.paused,
            status: d.status,
            part_bytes: std::fs::metadata(&d.part).map_or(0, |m| m.len()),
            same_volume_as_download_folder: same_volume(&d.part, &download_folder),
            same_volume_as_incoming: prefs
                .incoming_dir
                .as_deref()
                .and_then(|incoming| same_volume(&d.part, incoming)),
        })
        .collect();

    let server_met = existing(config_dir.join("server.met"));
    let servers = server_met.as_ref().map_or(0, |p| {
        crate::network::ed2k::server_list::ServerList::load_server_met(p).map_or(0, |l| l.len())
    });
    let nodes_dat = existing(config_dir.join("nodes.dat"));
    let nodes = nodes_dat
        .as_ref()
        .map_or(0, |p| crate::network::kad::bootstrap::load_nodes_dat(p).map_or(0, |c| c.len()));
    let ipfilter = existing(config_dir.join("ipfilter.dat"))
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.len() > 0));

    let token = crate::commands::js_safe_token();
    let preview = EmulePreview {
        token,
        source: install,
        nickname: prefs.nickname.clone(),
        tcp_port: prefs.tcp_port,
        udp_port: prefs.udp_port,
        // Offered as the download folder, which emberd takes from its config.
        incoming_dir: prefs
            .incoming_dir
            .as_ref()
            .filter(|_| ctx.bounds.is_none())
            .map(|p| crate::commands::share_browser::display_fs_path(p)),
        max_upload: prefs.max_upload,
        max_download: prefs.max_download,
        identity: user_hash.is_some() && keypair.is_some(),
        credits: credits.len(),
        expired_credits,
        known_files,
        known2_sets,
        known2_bytes,
        shared_folders: folder_previews,
        downloads: download_previews,
        servers,
        nodes,
        ipfilter: ipfilter.is_some(),
        free_download_folder: free_space(&download_folder),
        free_incoming: prefs.incoming_dir.as_deref().and_then(free_space),
        free_data_dir: free_space(&ctx.data_dir),
    };
    // The incoming folder came out of a folder the user picked, so the wizard
    // and Settings may offer it as the download folder like a picked one.
    if let Some(incoming) = prefs.incoming_dir.as_ref().filter(|_| ctx.bounds.is_none()) {
        crate::commands::settings::remember_picked_download_root(incoming);
    }
    *last_scan().lock().unwrap_or_else(|e| e.into_inner()) = Some(Scan {
        token,
        config_dir,
        prefs,
        user_hash,
        keypair,
        credits,
        known_met,
        known_files,
        known2,
        known2_sets,
        folders,
        downloads,
        server_met,
        nodes_dat,
        ipfilter,
        bounded: ctx.bounds.is_some(),
    });
    Ok(preview)
}

/// The folders eMule shared (`shareddir.dat`, plus the incoming folder, which
/// eMule shares implicitly), canonicalized and judged by the rules
/// `add_shared_folder_limited` applies.
fn classify_shared_folders(
    config_dir: &Path,
    prefs: &formats::EmulePrefs,
    ctx: &ScanContext,
) -> Vec<(PathBuf, FolderStatus)> {
    let mut listed = std::fs::read(config_dir.join("shareddir.dat"))
        .map(|bytes| formats::parse_shared_dirs(&formats::decode_text(&bytes)))
        .unwrap_or_default();
    if let Some(incoming) = prefs.incoming_dir.clone() {
        listed.push(incoming);
    }
    let data_canon = ctx.data_dir.canonicalize().unwrap_or_else(|_| ctx.data_dir.clone());
    let ember_shares: Vec<PathBuf> = ctx
        .shared_folders
        .iter()
        .map(|f| PathBuf::from(f).canonicalize().unwrap_or_else(|_| PathBuf::from(f)))
        .collect();
    let mut out: Vec<(PathBuf, FolderStatus)> = Vec::new();
    for path in listed {
        let Ok(canonical) = path.canonicalize() else {
            out.push((path, FolderStatus::Missing));
            continue;
        };
        if !canonical.is_dir() {
            out.push((canonical, FolderStatus::Missing));
            continue;
        }
        if out.iter().any(|(p, _)| *p == canonical) {
            continue;
        }
        if ctx.bounds.as_deref().is_some_and(|roots| !within(&canonical, roots)) {
            out.push((canonical, FolderStatus::OutsideServer));
            continue;
        }
        let sensitive = crate::sharing::path_has_sensitive_component(&canonical);
        let covers_data = data_canon == canonical || data_canon.starts_with(&canonical);
        let status = if sensitive || covers_data {
            FolderStatus::Refused
        } else {
            match crate::sharing::drive_root_share(&canonical) {
                crate::sharing::DriveRootShare::Refused => FolderStatus::Refused,
                _ if ember_shares.iter().any(|s| canonical.starts_with(s)) => {
                    FolderStatus::AlreadyShared
                }
                _ if ember_shares.iter().any(|s| s.starts_with(&canonical)) => {
                    FolderStatus::ContainsShared
                }
                crate::sharing::DriveRootShare::NeedsConfirmation => FolderStatus::DriveRoot,
                crate::sharing::DriveRootShare::NotARoot => FolderStatus::Ready,
            }
        };
        out.push((canonical, status));
    }
    // A folder inside another importable one is shared along with it.
    let importable: Vec<PathBuf> = out
        .iter()
        .filter(|(_, s)| matches!(s, FolderStatus::Ready | FolderStatus::DriveRoot))
        .map(|(p, _)| p.clone())
        .collect();
    for (path, status) in &mut out {
        if matches!(status, FolderStatus::Ready | FolderStatus::DriveRoot)
            && importable.iter().any(|outer| outer != path && path.starts_with(outer))
        {
            *status = FolderStatus::Covered;
        }
    }
    out
}

/// Subfolders under `root` that eMule did not list, which a recursive share
/// would now offer. Walks at most [`SUBFOLDER_COUNT_CAP`] folders.
fn count_unlisted_subfolders(root: &Path, listed: &HashSet<PathBuf>) -> (usize, bool) {
    let mut stack = vec![root.to_path_buf()];
    let (mut unlisted, mut walked) = (0usize, 0usize);
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() || file_type.is_symlink() {
                continue;
            }
            if crate::sharing::is_sensitive_dir_name(&entry.file_name().to_string_lossy()) {
                continue;
            }
            walked += 1;
            if walked > SUBFOLDER_COUNT_CAP {
                return (unlisted, true);
            }
            let path = entry.path();
            let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
            if !listed.contains(&canonical) {
                unlisted += 1;
            }
            stack.push(path);
        }
    }
    (unlisted, false)
}

fn scan_downloads(temp_dirs: &[PathBuf], ctx: &ScanContext) -> Vec<ScannedDownload> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for dir in temp_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(stem) = strip_suffix_ignore_case(&name, ".part.met") else {
                continue;
            };
            let part = dir.join(format!("{stem}.part"));
            // eMule keeps a `.bak` of the previous save; use it when the
            // current one does not parse, and stage whichever one did.
            // A size past the ed2k ceiling is a corrupt record, not a download:
            // nothing could ever fetch it, and summed into the move total it
            // overflows.
            let Some((met, summary)) = [entry.path(), dir.join(format!("{stem}.part.met.bak"))]
                .into_iter()
                .find_map(|met| {
                    let summary = summarize_part_met(&std::fs::read(&met).ok()?).ok()?;
                    (summary.file_size <= ED2K_MAX_FILE_SIZE_BYTES).then_some((met, summary))
                })
            else {
                continue;
            };
            if !seen.insert(summary.file_hash) {
                continue;
            }
            let status = if !part.is_file() {
                DownloadStatus::MissingData
            } else if ctx.downloading.contains(&summary.file_hash) {
                DownloadStatus::AlreadyDownloading
            } else if ctx.library.contains(&summary.file_hash) {
                DownloadStatus::AlreadyHave
            } else if in_use(&part) {
                DownloadStatus::InUse
            } else {
                DownloadStatus::Ready
            };
            let done = if status == DownloadStatus::MissingData {
                0
            } else {
                PartTracker::new_with_identity(summary.file_size, &part, summary.file_hash)
                    .completed_bytes()
            };
            out.push(ScannedDownload {
                part,
                met,
                summary,
                done,
                status,
            });
        }
    }
    out.sort_by(|a, b| a.summary.file_name.cmp(&b.summary.file_name));
    out
}

/// Whether another process has `path` open. eMule holds every download's
/// `.part` open while it runs, and moving one out from under it would leave a
/// copy it keeps writing to. Unix has no such exclusion to test for.
#[cfg(windows)]
fn in_use(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
        .is_err_and(|e| e.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
}

#[cfg(not(windows))]
fn in_use(_path: &Path) -> bool {
    false
}

fn strip_suffix_ignore_case<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
    let cut = name.len().checked_sub(suffix.len())?;
    (name.is_char_boundary(cut) && name[cut..].eq_ignore_ascii_case(suffix)).then(|| &name[..cut])
}

fn pending_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(PENDING_DIR)
}

pub fn read_manifest(data_dir: &Path) -> Option<Manifest> {
    let path = pending_dir(data_dir).join(MANIFEST_FILE);
    crate::security::recover_interrupted_replace(&path);
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

pub(crate) fn staged_part(download: &StagedDownload) -> PathBuf {
    Path::new(&download.temp_dir).join(format!("{STAGED_PART_PREFIX}{}.part", download.id))
}

pub(crate) fn staged_met(download: &StagedDownload) -> PathBuf {
    Path::new(&download.temp_dir).join(format!("{STAGED_PART_PREFIX}{}.part.met", download.id))
}

/// Hand a staged download back to eMule's folder, or delete it when eMule
/// still has the same download itself.
///
/// eMule reuses the number of a download that left, so the names it had can
/// belong to another one by now. It then goes back beside it, both files under
/// the next free number: eMule loads every `.part.met` in its folder. Nothing
/// is ever overwritten, and on an error what was not returned is still staged.
///
/// Both volumes have to be the ones it was staged on and from before anything
/// is written, deleted, or taken for returned. A folder of eMule's that was
/// deleted is made again, on a volume known to be the right one.
///
/// `settled` records that the download is back, before the staged files go: a
/// try cut short after that has only those left to delete.
fn return_download(
    download: &StagedDownload,
    data_dir: &Path,
    settled: &mut dyn FnMut() -> std::io::Result<()>,
) -> std::io::Result<()> {
    let (part, met) = (staged_part(download), staged_met(download));
    let confirmed = staging_there(download, data_dir)?;
    for staged in [&part, &met] {
        remove_if_there(&copying_path(staged))?;
    }
    if !download.settled && is_there(&Path::new(&download.temp_dir).join(format!("{}.part", download.id)))? {
        return Err(std::io::Error::other(
            "it is among Ember's own downloads, and is seen to when Ember restarts",
        ));
    }
    if !is_there(&part)? && !is_there(&met)? {
        // Returned by a try that was cut short, or deleted by the user.
        if confirmed || download.settled || emule_kept_it(download, data_dir) {
            return Ok(());
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("its files are not in {}, which may be on another drive", download.temp_dir),
        ));
    }
    if !download.settled {
        let dir = Path::new(&download.source_part).parent().unwrap_or(Path::new(""));
        if !source_there(download, data_dir)? && !is_there(dir)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("{} is gone, and its drive cannot be told from another one", dir.display()),
            ));
        }
        if !emule_has_it(download, &part, &met) {
            std::fs::create_dir_all(dir)?;
            put_back(download, dir, &part, &met)?;
        }
        settled()?;
    }
    clear_staged(download)
}

/// Place the staged files in eMule's folder `dir`, or see that an earlier try
/// did.
fn put_back(download: &StagedDownload, dir: &Path, part: &Path, met: &Path) -> std::io::Result<()> {
    let (has_part, has_met) = (is_there(part)?, is_there(met)?);
    let ours = our_mets(dir, download)?;
    // Told from another download of the same file by its whole contents.
    let same_met = |placed: &Path| !has_met || same_contents(met, placed);
    if has_part && ours.iter().any(|(to_part, to_met)| same_met(to_met) && same_contents(part, to_part)) {
        return Ok(());
    }
    let half = ours
        .into_iter()
        .find(|(to_part, to_met)| has_part && is_there(to_part).is_ok_and(|there| !there) && same_met(to_met));
    let (to_part, to_met) = match half {
        Some(names) => names,
        None => new_names(download, dir, has_part, has_met.then_some(met))?,
    };
    // The `.part.met` first: should this stop in between, the next try finds
    // it by its hash and puts the `.part` beside it.
    let place_met = has_met && !same_contents(met, &to_met);
    if place_met {
        move_new(met, &to_met)?;
    }
    if has_part {
        if let Err(e) = move_new(part, &to_part) {
            if place_met {
                if !is_there(met).unwrap_or(true) {
                    let _ = move_new(&to_met, met);
                } else if same_contents(met, &to_met) {
                    let _ = std::fs::remove_file(&to_met);
                }
            }
            return Err(e);
        }
    }
    // What a copy cut short left at this number, which is this download's now.
    // Only Ember names files so.
    for placed in [&to_part, &to_met] {
        let _ = std::fs::remove_file(copying_path(placed));
    }
    if to_part != Path::new(&download.source_part) {
        tracing::info!("eMule import: {} went back to {}", download.file_name, to_part.display());
    }
    Ok(())
}

/// Delete the staged files of a download that is safe elsewhere. One that
/// cannot be deleted is an error, so that it is tried again.
fn clear_staged(download: &StagedDownload) -> std::io::Result<()> {
    remove_if_there(&staged_part(download))?;
    remove_if_there(&staged_met(download))
}

fn remove_if_there(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Whether there is a file at `path`. Unlike `exists`, one that cannot be asked
/// about is an error rather than missing.
fn is_there(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// [`volume_there`] for the folder the download is staged in.
fn staging_there(download: &StagedDownload, data_dir: &Path) -> std::io::Result<bool> {
    let temp = Path::new(&download.temp_dir);
    volume_there(
        temp,
        temp.parent().unwrap_or(temp),
        download.temp_volume.as_deref(),
        download.temp_mount.as_deref(),
        data_dir,
    )
}

/// [`volume_there`] for eMule's folder.
fn source_there(download: &StagedDownload, data_dir: &Path) -> std::io::Result<bool> {
    let dir = Path::new(&download.source_part).parent().unwrap_or(Path::new(""));
    volume_there(dir, dir, download.source_volume.as_deref(), download.source_mount.as_deref(), data_dir)
}

/// An error while `folder` is not on the volume it was on when the download was
/// staged: `volume`, and `mount` where that was mounted, if on one of its own.
///
/// Whether that is certain. Without a recorded volume all that can be asked is
/// whether some volume is there, by `reach`, the folder `part_folders` knows.
/// Nor is it certain of a network share, whose name stays when the disk behind
/// it is changed.
fn volume_there(
    folder: &Path,
    reach: &Path,
    volume: Option<&str>,
    mount: Option<&Path>,
    data_dir: &Path,
) -> std::io::Result<bool> {
    let there = match volume {
        Some(volume) => live_volume(folder, data_dir).as_deref() == Some(volume),
        None => {
            mount.is_none_or(|mount| is_mount_point(mount, &device_of))
                && crate::storage::part_folders::folder_reachable(reach)
        }
    };
    if !there {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("the drive holding {} is not connected", folder.display()),
        ));
    }
    Ok(volume.is_some_and(|volume| !volume.starts_with(SHARE_VOLUME)))
}

/// What [`live_volume`] starts a network share's name with.
const SHARE_VOLUME: &str = "share:";

/// The volume `folder` is on, or was before it was deleted: that of its nearest
/// ancestor still there. `None` when that cannot be told.
fn live_volume(folder: &Path, data_dir: &Path) -> Option<String> {
    #[cfg(test)]
    if let Some(simulated) = simulated_volume(folder) {
        return simulated;
    }
    for path in folder.ancestors() {
        match std::fs::metadata(path) {
            Ok(_) => return volume_id(path, data_dir),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    None
}

/// The serial a volume was formatted with, which NTFS, FAT and exFAT all have.
/// A network share goes by its name instead: the serial it reports is the
/// server's to make up. A file system without one reports 0, which names
/// nothing.
#[cfg(windows)]
fn volume_id(path: &Path, _data_dir: &Path) -> Option<String> {
    use std::path::{Component, Prefix};
    let real = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if let Some(Component::Prefix(prefix)) = real.components().next() {
        if let Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) = prefix.kind() {
            let name = format!("{}/{}", server.to_string_lossy(), share.to_string_lossy());
            return Some(format!("{SHARE_VOLUME}{}", name.to_lowercase()));
        }
    }
    let serial = crate::security::filesystem::volume_serial(&real).ok()?;
    (serial != 0).then(|| format!("serial:{serial:08x}"))
}

/// The UUID on the file system, where Linux tells it. The device number is not
/// kept, being another one after a remount, but one shared with Ember's own
/// data says that the folder is on the volume that has it. `None` for the rest:
/// network mounts, and other volumes on macOS or in a container.
#[cfg(unix)]
fn volume_id(path: &Path, data_dir: &Path) -> Option<String> {
    let real = path.canonicalize().ok()?;
    if let Some(volume) = crate::security::volume::volume_of(&real) {
        return Some(format!("fs:{}", volume.id));
    }
    (device_of(&real)? == device_of(data_dir)?).then(|| "data".to_string())
}

/// Volumes tests put in place of the real ones, by the folder they hold.
#[cfg(test)]
fn simulated_volumes() -> &'static std::sync::Mutex<Vec<(PathBuf, Option<String>)>> {
    static VOLUMES: std::sync::Mutex<Vec<(PathBuf, Option<String>)>> = std::sync::Mutex::new(Vec::new());
    &VOLUMES
}

#[cfg(test)]
fn simulated_volume(folder: &Path) -> Option<Option<String>> {
    let volumes = simulated_volumes().lock().unwrap_or_else(|e| e.into_inner());
    volumes.iter().find(|(root, _)| folder.starts_with(root)).map(|(_, volume)| volume.clone())
}

/// Make everything under `root` read as on `volume`, or on none that answers.
#[cfg(test)]
fn simulate_volume(root: &Path, volume: Option<&str>) {
    end_simulation(root);
    let mut volumes = simulated_volumes().lock().unwrap_or_else(|e| e.into_inner());
    volumes.push((root.to_path_buf(), volume.map(str::to_string)));
}

#[cfg(test)]
fn end_simulation(root: &Path) {
    simulated_volumes().lock().unwrap_or_else(|e| e.into_inner()).retain(|(known, _)| known != root);
}

/// The device `path` is on. `None` when it cannot be asked, and on Windows,
/// where the drive or share root says whether a volume is there.
fn device_of(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|meta| meta.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Where the volume holding `folder` is mounted: its outermost ancestor on the
/// same device. `None` when that is the root's own, or cannot be told.
fn mount_point_of(folder: &Path, device: &dyn Fn(&Path) -> Option<u64>) -> Option<PathBuf> {
    let on = device(folder)?;
    let mut mount = folder;
    for ancestor in folder.ancestors().skip(1) {
        if device(ancestor)? != on {
            return Some(mount.to_path_buf());
        }
        mount = ancestor;
    }
    None
}

/// Whether a volume is mounted at `mount`: it is on another device than the
/// folder it is in.
fn is_mount_point(mount: &Path, device: &dyn Fn(&Path) -> Option<u64>) -> bool {
    match (device(mount), mount.parent().and_then(device)) {
        (Some(there), Some(above)) => there != above,
        _ => false,
    }
}

/// [`mount_point_of`] for a folder as the user or eMule names it.
fn mount_of(folder: &Path) -> Option<PathBuf> {
    mount_point_of(&folder.canonicalize().ok()?, &device_of)
}

/// Whether eMule has this very download under the names it was staged from, so
/// the staged files are not needed: they were copied from it, or hold exactly
/// what it does.
fn emule_has_it(download: &StagedDownload, part: &Path, met: &Path) -> bool {
    let source_part = Path::new(&download.source_part);
    let source_met = Path::new(&download.source_met);
    let named = is_met_of(source_met, download) || is_met_of(&met_beside(source_part), download);
    source_part.exists()
        && named
        && (download.moved == Some(false)
            || ((!part.exists() || same_contents(part, source_part))
                && (!met.exists() || same_contents(met, source_met))))
}

/// Whether eMule has a download of the same file at least as far along as the
/// staged one was. Its files being gone is then no loss, wherever they went.
fn emule_kept_it(download: &StagedDownload, data_dir: &Path) -> bool {
    let Some(dir) = Path::new(&download.source_part).parent() else {
        return false;
    };
    let Some(hash) = hex::decode(&download.file_hash).ok().and_then(|hash| <[u8; 16]>::try_from(hash).ok()) else {
        return false;
    };
    source_there(download, data_dir).is_ok()
        && our_mets(dir, download).is_ok_and(|ours| {
            ours.iter().any(|(part, _)| {
                part.is_file()
                    && PartTracker::new_with_identity(download.file_size, part, hash).completed_bytes()
                        >= download.completed
            })
        })
}

/// The names a staged download goes back under when none of it is in eMule's
/// folder yet: its own, or the next free number. `met` is its staged
/// `.part.met`, if there.
fn new_names(
    download: &StagedDownload,
    dir: &Path,
    has_part: bool,
    met: Option<&Path>,
) -> std::io::Result<(PathBuf, PathBuf)> {
    let home = (PathBuf::from(&download.source_part), PathBuf::from(&download.source_met));
    if !has_part {
        // Its `.part` went back without it; not when that name has a
        // `.part.met` already, which is then another download's.
        let taken = home.1.exists() || (home.0.exists() && met_beside(&home.0).exists());
        return if taken { free_names(dir) } else { Ok(home) };
    }
    let met_fits = !home.1.exists()
        || match met {
            Some(met) => same_contents(met, &home.1),
            None => is_met_of(&home.1, download),
        };
    if !home.0.exists() && met_fits { Ok(home) } else { free_names(dir) }
}

/// Every `.part.met` in `dir` for this download's file, with the name of its
/// `.part`, which may not be there.
fn our_mets(dir: &Path, download: &StagedDownload) -> std::io::Result<Vec<(PathBuf, PathBuf)>> {
    let mut ours = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(stem) = strip_suffix_ignore_case(&name, ".part.met") else {
            continue;
        };
        if is_met_of(&entry.path(), download) {
            ours.push((dir.join(format!("{stem}.part")), entry.path()));
        }
    }
    Ok(ours)
}

/// The first number eMule would give a new download in `dir` (`001.part`, …)
/// with none of its files there.
fn free_names(dir: &Path) -> std::io::Result<(PathBuf, PathBuf)> {
    const MAX_NUMBER: u32 = 99_999;
    std::fs::metadata(dir)?;
    (1..=MAX_NUMBER)
        .map(|n| dir.join(format!("{n:03}.part")))
        .find(|part| {
            let met = met_beside(part);
            !part.exists() && !met.exists() && !with_suffix(&met, ".bak").exists()
        })
        .map(|part| {
            let met = met_beside(&part);
            (part, met)
        })
        .ok_or_else(|| std::io::Error::other(format!("no free download number in {}", dir.display())))
}

/// Whether `met` is a `.part.met` for this download's file.
fn is_met_of(met: &Path, download: &StagedDownload) -> bool {
    std::fs::read(met)
        .ok()
        .and_then(|bytes| summarize_part_met(&bytes).ok())
        .is_some_and(|summary| hex::encode(summary.file_hash).eq_ignore_ascii_case(&download.file_hash))
}

/// Whether both files are there and hold the same bytes. One that cannot be
/// read counts as different, which keeps both.
fn same_contents(a: &Path, b: &Path) -> bool {
    use std::io::Read;
    let compare = || -> std::io::Result<bool> {
        let (mut a, mut b) = (std::fs::File::open(a)?, std::fs::File::open(b)?);
        let mut left = a.metadata()?.len();
        if left != b.metadata()?.len() {
            return Ok(false);
        }
        let (mut from_a, mut from_b) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
        while left > 0 {
            let n = left.min(1 << 20) as usize;
            a.read_exact(&mut from_a[..n])?;
            b.read_exact(&mut from_b[..n])?;
            if from_a[..n] != from_b[..n] {
                return Ok(false);
            }
            left -= n as u64;
        }
        Ok(true)
    };
    compare().unwrap_or(false)
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// The `.part.met` of a `.part`.
fn met_beside(part: &Path) -> PathBuf {
    with_suffix(part, ".met")
}

/// Where [`copy_file`] writes a copy until it is complete.
fn copying_path(to: &Path) -> PathBuf {
    with_suffix(to, ".copying")
}

/// Move a file, or copy it when it is on another volume. Returns whether it
/// moved. A copy lands under its real name only once complete, so a file at
/// `to` is never a partial one.
fn move_or_copy(from: &Path, to: &Path, progress: &mut dyn FnMut(u64)) -> std::io::Result<bool> {
    if std::fs::rename(from, to).is_ok() {
        return Ok(true);
    }
    copy_file(from, to, true, progress).map(|()| false)
}

/// [`move_or_copy`] to a name nothing has: one taken meanwhile is an error,
/// and both files stay as they are.
fn move_new(from: &Path, to: &Path) -> std::io::Result<()> {
    if to.exists() {
        return Err(name_taken(to));
    }
    if std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    copy_file(from, to, false, &mut |_| {})
}

fn name_taken(path: &Path) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("{} is already there", path.display()),
    )
}

/// Copy a file, which lands under its real name only once complete. Without
/// `replace`, a file that took the name while this copied is left alone.
fn copy_file(from: &Path, to: &Path, replace: bool, progress: &mut dyn FnMut(u64)) -> std::io::Result<()> {
    let tmp = copying_path(to);
    let copied = (|| {
        let mut reader = std::fs::File::open(from)?;
        let mut writer = std::fs::File::create(&tmp)?;
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = std::io::Read::read(&mut reader, &mut buf)?;
            if n == 0 {
                break;
            }
            std::io::Write::write_all(&mut writer, &buf[..n])?;
            progress(n as u64);
        }
        writer.sync_all()?;
        drop(writer);
        if !replace && to.exists() {
            return Err(name_taken(to));
        }
        std::fs::rename(&tmp, to)
    })();
    if copied.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    copied
}

/// Convert the selected parts of the last scan into `emule-import-pending/`
/// and place selected downloads under `<download folder>/Temp`.
///
/// `download_folder` is the one Ember will use after the next launch: the
/// current one, or eMule's incoming folder when that is selected too.
pub fn stage(
    data_dir: &Path,
    current_download_folder: &str,
    selection: &EmuleImportSelection,
    progress: &mut dyn FnMut(StageProgress),
) -> anyhow::Result<StageSummary> {
    let _one_at_a_time = working();
    let scan = {
        let mut slot = last_scan().lock().unwrap_or_else(|e| e.into_inner());
        match slot.take() {
            Some(scan) if scan.token == selection.token => scan,
            other => {
                *slot = other;
                anyhow::bail!("the preview is out of date; scan the eMule folder again");
            }
        }
    };
    let result = stage_scan(data_dir, current_download_folder, selection, &scan, progress);
    // A failed stage has put back whatever it moved, so the same preview can
    // be tried again. A successful one has moved the downloads it describes.
    if result.is_err() {
        let mut slot = last_scan().lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(scan);
        }
    }
    result
}

/// eMule's Incoming folder, chosen as Ember's download folder, is one the
/// settings refuse (a drive root or a system folder). Its own error, so the
/// page can say so in the user's language.
#[derive(Debug)]
pub struct IncomingFolderRefused(pub String);

impl std::fmt::Display for IncomingFolderRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "eMule's Incoming folder ({}) cannot be Ember's download folder: a drive root or a \
             system folder is refused; leave that option off and choose the download folder in Settings",
            self.0
        )
    }
}

impl std::error::Error for IncomingFolderRefused {}

/// eMule's Incoming folder, chosen as Ember's download folder, is in, inside or
/// around a room's library.
#[derive(Debug)]
pub struct IncomingFolderInRoomLibrary;

impl std::fmt::Display for IncomingFolderInRoomLibrary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("eMule's Incoming folder is in a room library, or is inside or around one")
    }
}

impl std::error::Error for IncomingFolderInRoomLibrary {}

/// eMule's Incoming folder, as the download folder an import would set.
fn incoming_download_folder(scan: &Scan) -> Option<String> {
    scan.prefs
        .incoming_dir
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
}

fn stage_scan(
    data_dir: &Path,
    current_download_folder: &str,
    selection: &EmuleImportSelection,
    scan: &Scan,
    progress: &mut dyn FnMut(StageProgress),
) -> anyhow::Result<StageSummary> {
    let incoming_as_download_folder = selection.incoming_as_download_folder && !scan.bounded;
    // Checked before anything is staged or discarded. Applied at the next
    // launch, a folder the settings refuse fails the whole settings step there,
    // and the nickname, ports and shared folders go with it.
    if incoming_as_download_folder {
        if let Some(folder) = incoming_download_folder(scan) {
            if crate::commands::settings::validate_download_folder(&folder).is_err() {
                return Err(IncomingFolderRefused(folder).into());
            }
            // As a settings save has it: only when that would move it there.
            let parts = |path: &str| crate::commands::settings::normalized_path_components(Path::new(path));
            if parts(&folder) != parts(current_download_folder)
                && crate::sharing::room_library::overlaps_download_folder(Path::new(&folder))
            {
                return Err(IncomingFolderInRoomLibrary.into());
            }
        }
    }
    // Downloads of an earlier import that cannot go back yet are recorded
    // apart, and do not hold this one up.
    discard_now(data_dir, None)?;
    let pending = pending_dir(data_dir);
    std::fs::create_dir_all(&pending)?;

    let mut manifest = Manifest {
        version: MANIFEST_VERSION,
        staged_at: chrono::Utc::now().timestamp(),
        source_dir: scan.config_dir.to_string_lossy().into_owned(),
        settings: SettingsChanges::default(),
        shared_folders: Vec::new(),
        flat_shares: Vec::new(),
        user_hash: None,
        cryptkey: false,
        credits: false,
        known_met: false,
        known2: false,
        server_met: false,
        nodes_dat: false,
        ipfilter_dat: false,
        downloads: Vec::new(),
        complete: false,
    };
    let mut summary = StageSummary {
        shared_folders: 0,
        downloads: 0,
        copied_downloads: 0,
        identity: false,
        credits: 0,
        known_files: 0,
        known2_sets: 0,
        restart_required: true,
    };

    if selection.identity {
        if let (Some(hash), Some((public, private))) = (scan.user_hash, scan.keypair.as_ref()) {
            let bytes = crate::network::ed2k::credits::encode_keypair_file(public, private)?;
            crate::security::atomic_write(&pending.join("cryptkey.dat"), &bytes, true)?;
            manifest.user_hash = Some(hex::encode(hash));
            manifest.cryptkey = true;
            summary.identity = true;
        }
    }
    if selection.credits && !scan.credits.is_empty() {
        crate::security::atomic_write(
            &pending.join("credits.json"),
            &serde_json::to_vec(&scan.credits)?,
            true,
        )?;
        manifest.credits = true;
        summary.credits = scan.credits.len();
    }
    if selection.library {
        if let Some(known_met) = scan.known_met.as_ref() {
            std::fs::copy(known_met, pending.join("known.met"))?;
            manifest.known_met = true;
            summary.known_files = scan.known_files;
        }
        if let Some(known2) = scan.known2.as_ref() {
            // Ember's own sets go in first, so the launch that applies this
            // swaps one file for another instead of merging a possibly
            // multi-gigabyte file before any window shows. A copy taken while
            // Ember appends may end in a torn record, which `open` drops; the
            // apply picks up whatever was saved after this copy.
            let staged_path = pending.join("known2_64.met");
            let ours = data_dir.join("known2_64.met");
            crate::security::recover_interrupted_replace(&ours);
            if ours.is_file() {
                std::fs::copy(&ours, &staged_path)?;
            }
            let mut staged = crate::network::ed2k::aich::Known2Store::open(&staged_path)?;
            staged.copy_missing_from(known2, &mut |done, total| {
                progress(StageProgress {
                    phase: "known2",
                    done,
                    total,
                })
            })?;
            manifest.known2 = !staged.is_empty();
            summary.known2_sets = scan.known2_sets;
        }
    }
    for (flag, source, name, slot) in [
        (selection.servers, scan.server_met.as_ref(), "server.met", &mut manifest.server_met),
        (selection.nodes, scan.nodes_dat.as_ref(), "nodes.dat", &mut manifest.nodes_dat),
        (selection.ipfilter, scan.ipfilter.as_ref(), "ipfilter.dat", &mut manifest.ipfilter_dat),
    ] {
        if let (true, Some(source)) = (flag, source) {
            std::fs::copy(source, pending.join(name))?;
            *slot = true;
        }
    }
    if manifest.ipfilter_dat {
        manifest.settings.ip_filter_enabled = Some(true);
    }

    for &index in &selection.shared_folders {
        if let Some((path, FolderStatus::Ready | FolderStatus::DriveRoot)) = scan.folders.get(index) {
            manifest.shared_folders.push(path.to_string_lossy().into_owned());
            if selection.shared_folders_flat.contains(&index) {
                manifest.flat_shares.push(FlatShare {
                    folder: path.to_string_lossy().into_owned(),
                    listed_inside: scan
                        .folders
                        .iter()
                        .filter(|(inner, status)| {
                            *status == FolderStatus::Covered && inner.starts_with(path)
                        })
                        .map(|(inner, _)| inner.to_string_lossy().into_owned())
                        .collect(),
                });
            }
        }
    }
    summary.shared_folders = manifest.shared_folders.len();

    if selection.preferences {
        let prefs = &scan.prefs;
        manifest.settings.nickname = prefs.nickname.clone();
        manifest.settings.tcp_port = prefs.tcp_port;
        manifest.settings.udp_port = prefs.udp_port;
        manifest.settings.max_upload_speed = prefs.max_upload;
        manifest.settings.max_download_speed = prefs.max_download;
        manifest.settings.max_sources_per_file = prefs.max_sources_per_file;
        manifest.settings.obfuscation_enabled = prefs.obfuscation;
    }
    if incoming_as_download_folder {
        manifest.settings.download_folder = incoming_download_folder(scan);
    }

    let download_folder = manifest
        .settings
        .download_folder
        .clone()
        .unwrap_or_else(|| current_download_folder.to_string());
    let chosen: Vec<&ScannedDownload> = selection
        .downloads
        .iter()
        .filter_map(|&i| scan.downloads.get(i))
        .filter(|d| d.status == DownloadStatus::Ready)
        .collect();
    if !chosen.is_empty() {
        if download_folder.is_empty() {
            anyhow::bail!("no download folder to place the downloads in");
        }
        // Checked again here, before anything moves: eMule may have been
        // started since the preview.
        if let Some(busy) = chosen.iter().find(|d| in_use(&d.part)) {
            anyhow::bail!(
                "{} is open in eMule; close eMule and try again",
                busy.summary.file_name
            );
        }
        let temp_dir = Path::new(&download_folder).join("Temp");
        std::fs::create_dir_all(&temp_dir)?;
        let total: u64 = chosen
            .iter()
            .fold(0u64, |total, d| total.saturating_add(d.summary.file_size));
        let mut done = 0u64;
        for download in chosen {
            let record = StagedDownload {
                id: uuid::Uuid::new_v4().to_string(),
                file_hash: hex::encode(download.summary.file_hash),
                file_name: download.summary.file_name.clone(),
                file_size: download.summary.file_size,
                completed: download.done,
                paused: download.summary.paused,
                temp_dir: temp_dir.to_string_lossy().into_owned(),
                source_part: download.part.to_string_lossy().into_owned(),
                source_met: download.met.to_string_lossy().into_owned(),
                moved: None,
                temp_mount: mount_of(&temp_dir),
                source_mount: download.part.parent().and_then(mount_of),
                temp_volume: live_volume(&temp_dir, data_dir),
                source_volume: download.part.parent().and_then(|dir| live_volume(dir, data_dir)),
                settled: false,
            };
            // On disk before anything moves: if Ember dies mid-copy, the next
            // stage or launch finds this download and can hand it back.
            manifest.downloads.push(record.clone());
            let placed = write_manifest(&pending, &manifest).and_then(|()| {
                let moved = move_or_copy(&download.part, &staged_part(&record), &mut |n| {
                    done += n;
                    progress(StageProgress {
                        phase: "downloads",
                        done,
                        total,
                    })
                })?;
                if let Some(placed) = manifest.downloads.last_mut() {
                    placed.moved = Some(moved);
                }
                write_manifest(&pending, &manifest)?;
                if !moved {
                    // eMule keeps the part, so it keeps the `.part.met` too.
                    copy_file(&download.met, &staged_met(&record), true, &mut |_| {})?;
                } else if !move_or_copy(&download.met, &staged_met(&record), &mut |_| {})? {
                    // The part left eMule, so its `.part.met` goes with it.
                    let _ = std::fs::remove_file(&download.met);
                }
                Ok(moved)
            });
            match placed {
                Ok(moved) => summary.copied_downloads += usize::from(!moved),
                Err(e) => {
                    if let Err(undo) = discard_now(data_dir, None) {
                        tracing::warn!("eMule import: could not undo the staged downloads: {undo}");
                    }
                    anyhow::bail!("could not place {}: {e}", download.summary.file_name);
                }
            }
        }
    }
    summary.downloads = manifest.downloads.len();

    manifest.complete = true;
    if let Err(e) = write_manifest(&pending, &manifest) {
        if let Err(undo) = discard_now(data_dir, None) {
            tracing::warn!("eMule import: could not undo the staged downloads: {undo}");
        }
        return Err(e.into());
    }
    Ok(summary)
}

fn write_manifest(pending: &Path, manifest: &Manifest) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(manifest).map_err(std::io::Error::other)?;
    crate::security::atomic_write(&pending.join(MANIFEST_FILE), &bytes, true)
}

/// A staging folder whose manifest does not parse, left by another build, is
/// kept under a new name rather than deleted: it may list downloads that were
/// moved out of eMule.
fn set_aside_unreadable(data_dir: &Path) {
    let pending = pending_dir(data_dir);
    if !pending.join(MANIFEST_FILE).exists() || read_manifest(data_dir).is_some() {
        return;
    }
    let aside = data_dir.join(format!(
        "{PENDING_DIR}-unreadable-{}",
        chrono::Utc::now().format("%Y%m%d%H%M%S")
    ));
    match std::fs::rename(&pending, &aside) {
        Ok(()) => tracing::warn!(
            "eMule import: set aside a staged import this build cannot read, at {}",
            aside.display()
        ),
        Err(e) => tracing::warn!("eMule import: could not set aside {}: {e}", pending.display()),
    }
}

/// Selected shared folders that are whole drives, which the user confirms in a
/// native dialog before they are staged.
pub fn selected_drive_roots(selection: &EmuleImportSelection) -> Vec<(usize, PathBuf)> {
    let slot = last_scan().lock().unwrap_or_else(|e| e.into_inner());
    let Some(scan) = slot.as_ref().filter(|s| s.token == selection.token) else {
        return Vec::new();
    };
    selection
        .shared_folders
        .iter()
        .filter_map(|&i| match scan.folders.get(i) {
            Some((path, FolderStatus::DriveRoot)) => Some((i, path.clone())),
            _ => None,
        })
        .collect()
}

/// Undo a staged import that has not been applied: put moved downloads back,
/// delete copied ones, and remove the staging folder. Downloads that cannot go
/// back yet, of this import or an earlier one, are tried again by the next
/// call and at each launch; [`waiting_returns`] lists them.
pub fn discard(data_dir: &Path) -> anyhow::Result<()> {
    let _one_at_a_time = working();
    discard_now(data_dir, None).map(drop)
}

/// Held while files are staged or returned, so that no two calls work from the
/// same record.
fn working() -> std::sync::MutexGuard<'static, ()> {
    static WORKING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    WORKING.lock().unwrap_or_else(|e| e.into_inner())
}

/// [`discard`], with how many downloads still wait to go back.
///
/// They are recorded as waiting before the manifest that lists them goes, and
/// only then returned. Cut short in between they are in both, which the next
/// launch takes for what it is ([`apply::apply_pending`]).
fn discard_now(data_dir: &Path, db: Option<&Database>) -> anyhow::Result<usize> {
    set_aside_unreadable(data_dir);
    if let Some(manifest) = read_manifest(data_dir) {
        add_returns(data_dir, manifest.downloads)?;
    } else if is_there(&pending_dir(data_dir).join(MANIFEST_FILE))? {
        anyhow::bail!("a staged import this build cannot read could not be set aside");
    }
    remove_pending(data_dir)?;
    retry_returns(data_dir, db)
}

/// Remove the staging folder, its manifest first: without that, what is left of
/// the folder is nothing to apply.
fn remove_pending(data_dir: &Path) -> std::io::Result<()> {
    let pending = pending_dir(data_dir);
    remove_if_there(&pending.join(MANIFEST_FILE))?;
    match std::fs::remove_dir_all(&pending) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Returns {
    downloads: Vec<StagedDownload>,
}

/// The downloads still to go back to eMule. A record that does not parse is
/// kept under a new name, as a manifest is ([`set_aside_unreadable`]).
fn read_returns(data_dir: &Path) -> std::io::Result<Vec<StagedDownload>> {
    let path = data_dir.join(RETURNS_FILE);
    crate::security::recover_interrupted_replace(&path);
    let bytes = match std::fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        read => read?,
    };
    match serde_json::from_slice::<Returns>(&bytes) {
        Ok(returns) => Ok(returns.downloads),
        Err(e) => {
            let aside = data_dir.join(format!("{RETURNS_FILE}-unreadable-{}", uuid::Uuid::new_v4()));
            std::fs::rename(&path, &aside)?;
            tracing::warn!("eMule import: set aside an unreadable list of returns, at {}: {e}", aside.display());
            Ok(Vec::new())
        }
    }
}

fn write_returns(data_dir: &Path, downloads: &[StagedDownload]) -> std::io::Result<()> {
    let path = data_dir.join(RETURNS_FILE);
    if downloads.is_empty() {
        return remove_if_there(&path);
    }
    let returns = Returns { downloads: downloads.to_vec() };
    let bytes = serde_json::to_vec_pretty(&returns).map_err(std::io::Error::other)?;
    crate::security::atomic_write(&path, &bytes, true)
}

/// Record `downloads` as waiting to go back, beside those that already are.
fn add_returns(data_dir: &Path, downloads: Vec<StagedDownload>) -> std::io::Result<()> {
    if downloads.is_empty() {
        return Ok(());
    }
    let mut waiting = read_returns(data_dir)?;
    for mut download in downloads {
        match waiting.iter_mut().find(|known| known.id == download.id) {
            Some(known) => {
                download.settled |= known.settled;
                *known = download;
            }
            None => waiting.push(download),
        }
    }
    write_returns(data_dir, &waiting)
}

/// Hand back every download waiting to go, and return how many still are. `db`,
/// at launch, also lets one that had already reached Ember's own downloads be
/// finished there.
fn retry_returns(data_dir: &Path, db: Option<&Database>) -> anyhow::Result<usize> {
    let mut waiting = read_returns(data_dir)?;
    let mut at = 0;
    while at < waiting.len() {
        let download = waiting[at].clone();
        let placed = match db {
            Some(db) => apply::finish_placed(db, &download, data_dir),
            None => Ok(false),
        };
        let returned = match placed {
            Ok(true) => Ok(()),
            Ok(false) => return_download(&download, data_dir, &mut || {
                waiting[at].settled = true;
                write_returns(data_dir, &waiting)
            })
            .map_err(anyhow::Error::from),
            Err(e) => Err(e),
        };
        match returned {
            Ok(()) => {
                waiting.remove(at);
                write_returns(data_dir, &waiting)?;
            }
            Err(e) => {
                tracing::warn!("eMule import: {} still has to go back: {e:#}", download.file_name);
                at += 1;
            }
        }
    }
    Ok(waiting.iter().filter(|download| !download.settled).count())
}

/// Stop trying to hand back the waiting download `id`, for a drive that is
/// never coming back. Only its record goes: a file of it stays where it is.
pub fn forget_return(data_dir: &Path, id: &str) -> anyhow::Result<()> {
    let _one_at_a_time = working();
    // Still staged as well, its import is being undone, and being on the list
    // is what tells the next launch not to apply it.
    let manifest = pending_dir(data_dir).join(MANIFEST_FILE);
    if is_there(&manifest)?
        && read_manifest(data_dir).is_none_or(|manifest| manifest.downloads.iter().any(|d| d.id == id))
    {
        anyhow::bail!("its import is still being canceled; restart Ember first");
    }
    let mut waiting = read_returns(data_dir)?;
    let Some(at) = waiting.iter().position(|download| download.id == id) else {
        return Ok(());
    };
    // Already under its own name among Ember's downloads, which the next
    // launch makes it one of. Unlisted, it could be swept up as an orphan.
    if is_there(&Path::new(&waiting[at].temp_dir).join(format!("{id}.part")))? {
        anyhow::bail!("Ember finishes this download at its next start");
    }
    let forgotten = waiting.remove(at);
    write_returns(data_dir, &waiting)?;
    tracing::warn!(
        "eMule import: no longer waiting to return {} to {}; its data, if any, stays at {}",
        forgotten.file_name,
        forgotten.source_part,
        staged_part(&forgotten).display()
    );
    Ok(())
}

/// A download that could not go back to eMule yet, for the user to see which
/// drive it needs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitingReturn {
    pub id: String,
    pub file_name: String,
    pub staged_in: String,
    /// Its data, which stays there when the user has it taken off the list.
    pub staged_file: String,
    pub returns_to: String,
}

/// Every [`WaitingReturn`]. Only reads, and leaves an unreadable record to
/// [`read_returns`].
fn waiting_returns(data_dir: &Path) -> Vec<WaitingReturn> {
    let shown = |path: &Path| crate::commands::share_browser::display_fs_path(path);
    std::fs::read(data_dir.join(RETURNS_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Returns>(&bytes).ok())
        .unwrap_or_default()
        .downloads
        .iter()
        .filter(|download| !download.settled)
        .map(|download| WaitingReturn {
            id: download.id.clone(),
            file_name: download.file_name.clone(),
            staged_in: shown(Path::new(&download.temp_dir)),
            staged_file: shown(&staged_part(download)),
            returns_to: shown(Path::new(&download.source_part).parent().unwrap_or(Path::new(""))),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// eMule's Incoming folder at a drive root, chosen as the download
    /// folder, is refused before anything is staged, with an error of its own
    /// the command turns into a translated one.
    #[test]
    fn an_incoming_folder_the_settings_refuse_is_its_own_error() {
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        let scan = Scan {
            token: 1,
            config_dir: std::env::temp_dir(),
            prefs: formats::EmulePrefs { incoming_dir: Some(PathBuf::from(root)), ..Default::default() },
            user_hash: None,
            keypair: None,
            credits: Vec::new(),
            known_met: None,
            known_files: 0,
            known2: None,
            known2_sets: 0,
            folders: Vec::new(),
            downloads: Vec::new(),
            server_met: None,
            nodes_dat: None,
            ipfilter: None,
            bounded: false,
        };
        let selection = EmuleImportSelection { token: 1, incoming_as_download_folder: true, ..Default::default() };
        let untouched = std::env::temp_dir().join("ember-emule-import-refused-never-created");
        let error = stage_scan(&untouched, "", &selection, &scan, &mut |_| {}).unwrap_err();
        let refused = error.downcast_ref::<IncomingFolderRefused>().expect("its own error");
        assert_eq!(refused.0, root);
        assert!(!untouched.exists(), "nothing staged");
    }

    fn part_met(hash: [u8; 16], name: &str, size: u64) -> Vec<u8> {
        let mut buf = vec![0xE0];
        buf.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&[0x02, 1, 0, 0x01]);
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(&[0x0B, 1, 0, 0x02]);
        buf.extend_from_slice(&size.to_le_bytes());
        buf
    }

    /// A staged download in a scratch folder: `emule` is eMule's temp folder,
    /// and the download came from `001.part` there.
    struct Staged {
        root: PathBuf,
        emule: PathBuf,
        download: StagedDownload,
    }

    const OURS: [u8; 16] = [0xA1; 16];
    const OTHER: [u8; 16] = [0xB2; 16];

    impl Staged {
        fn new(moved: Option<bool>) -> Self {
            let root = std::env::temp_dir().join(format!(
                "ember-emule-return-{}-{:016x}",
                std::process::id(),
                rand::random::<u64>()
            ));
            let (emule, temp) = (root.join("emule"), root.join("ember"));
            std::fs::create_dir_all(&emule).unwrap();
            std::fs::create_dir_all(&temp).unwrap();
            let download = StagedDownload {
                id: "id".into(),
                file_hash: hex::encode(OURS),
                file_name: "ours.bin".into(),
                file_size: 100,
                completed: 0,
                paused: false,
                temp_dir: temp.to_string_lossy().into_owned(),
                source_part: emule.join("001.part").to_string_lossy().into_owned(),
                source_met: emule.join("001.part.met").to_string_lossy().into_owned(),
                moved,
                temp_mount: None,
                source_mount: None,
                temp_volume: Some("test".into()),
                source_volume: Some("test".into()),
                settled: false,
            };
            simulate_volume(&root, Some("test"));
            std::fs::write(staged_part(&download), b"our data").unwrap();
            std::fs::write(staged_met(&download), part_met(OURS, "ours.bin", 100)).unwrap();
            Self { root, emule, download }
        }

        fn give_back(&self) -> std::io::Result<()> {
            return_download(&self.download, &self.root, &mut || Ok(()))
        }

        /// Forget which volumes it was staged on and from, as for one staged
        /// by an earlier build.
        fn forget_volumes(&mut self) {
            self.download.temp_volume = None;
            self.download.source_volume = None;
        }

        fn all_staged(&self) -> bool {
            staged_part(&self.download).exists() && staged_met(&self.download).exists()
        }

        /// A download of eMule's own under `number`.
        fn emule_has(&self, number: &str, hash: [u8; 16], data: &[u8]) {
            std::fs::write(self.emule.join(format!("{number}.part")), data).unwrap();
            std::fs::write(self.emule.join(format!("{number}.part.met")), part_met(hash, "e.bin", 100)).unwrap();
        }

        fn data(&self, number: &str) -> Option<Vec<u8>> {
            std::fs::read(self.emule.join(format!("{number}.part"))).ok()
        }

        fn hash(&self, number: &str) -> Option<[u8; 16]> {
            let bytes = std::fs::read(self.emule.join(format!("{number}.part.met"))).ok()?;
            Some(summarize_part_met(&bytes).unwrap().file_hash)
        }

        fn nothing_staged(&self) -> bool {
            !staged_part(&self.download).exists() && !staged_met(&self.download).exists()
        }

        fn files(&self) -> usize {
            std::fs::read_dir(&self.emule).unwrap().count()
        }
    }

    impl Drop for Staged {
        fn drop(&mut self) {
            end_simulation(&self.root);
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn a_moved_download_goes_back_under_its_own_name_while_that_is_free() {
        for moved in [Some(true), None] {
            let s = Staged::new(moved);
            s.give_back().unwrap();
            assert_eq!(s.data("001").as_deref(), Some(&b"our data"[..]));
            assert_eq!(s.hash("001"), Some(OURS));
            assert!(s.nothing_staged());
        }
    }

    /// eMule gave `001` to another download, or to the same file added again:
    /// either way the staged data exists nowhere else.
    #[test]
    fn a_moved_download_whose_name_was_reused_goes_back_under_a_free_number() {
        for (moved, reused_by) in [(Some(true), OTHER), (Some(true), OURS), (None, OTHER), (None, OURS)] {
            let s = Staged::new(moved);
            s.emule_has("001", reused_by, b"theirs");
            // Half a pair holds its number too.
            std::fs::write(s.emule.join("002.part.met"), b"x").unwrap();
            std::fs::write(s.emule.join("003.part.met.bak"), b"x").unwrap();
            s.give_back().unwrap();
            assert_eq!(s.data("001").as_deref(), Some(&b"theirs"[..]));
            assert_eq!(s.hash("001"), Some(reused_by));
            assert_eq!(s.data("004").as_deref(), Some(&b"our data"[..]));
            assert_eq!(s.hash("004"), Some(OURS));
            assert!(s.nothing_staged());
        }
    }

    #[test]
    fn a_copy_is_deleted_only_while_emule_still_has_the_download() {
        let s = Staged::new(Some(false));
        s.emule_has("001", OURS, b"our data, and more since");
        s.give_back().unwrap();
        assert!(s.nothing_staged());
        assert_eq!(s.files(), 2, "eMule kept its own");

        let s = Staged::new(Some(false));
        s.emule_has("001", OTHER, b"theirs");
        s.give_back().unwrap();
        assert_eq!(s.data("001").as_deref(), Some(&b"theirs"[..]));
        assert_eq!(s.data("002").as_deref(), Some(&b"our data"[..]));
        assert_eq!(s.hash("002"), Some(OURS));
    }

    /// Nothing recorded whether it was moved: an identical source is proof
    /// enough that the staged files are spare.
    #[test]
    fn an_interrupted_copy_identical_to_its_source_is_deleted() {
        let s = Staged::new(None);
        std::fs::copy(staged_part(&s.download), &s.download.source_part).unwrap();
        std::fs::copy(staged_met(&s.download), &s.download.source_met).unwrap();
        s.give_back().unwrap();
        assert!(s.nothing_staged());
        assert_eq!(s.files(), 2);
    }

    #[test]
    fn halves_of_a_download_are_put_back_together() {
        // Staging stopped with the `.part.met` still in eMule's folder.
        let s = Staged::new(None);
        std::fs::rename(staged_met(&s.download), &s.download.source_met).unwrap();
        s.give_back().unwrap();
        assert_eq!(s.data("001").as_deref(), Some(&b"our data"[..]));
        assert_eq!((s.hash("001"), s.files()), (Some(OURS), 2));

        // An earlier return stopped after placing it under a free number.
        let s = Staged::new(Some(true));
        s.emule_has("001", OTHER, b"theirs");
        std::fs::rename(staged_met(&s.download), s.emule.join("002.part.met")).unwrap();
        s.give_back().unwrap();
        assert_eq!(s.data("002").as_deref(), Some(&b"our data"[..]));
        assert_eq!((s.hash("002"), s.files()), (Some(OURS), 4));

        // The `.part` went back alone, as earlier builds returned it first.
        let s = Staged::new(None);
        std::fs::rename(staged_part(&s.download), &s.download.source_part).unwrap();
        s.give_back().unwrap();
        assert_eq!((s.hash("001"), s.files()), (Some(OURS), 2));
        assert!(s.nothing_staged());
    }

    /// eMule's folder is gone. On the volume it was on it was deleted, and is
    /// made again; with another one there, or none, the download waits.
    #[test]
    fn a_download_goes_back_only_to_the_volume_it_came_from() {
        let s = Staged::new(Some(true));
        std::fs::remove_dir_all(&s.emule).unwrap();
        for volume in [None, Some("another")] {
            simulate_volume(&s.root, volume);
            assert!(s.give_back().is_err());
            assert!(!s.emule.exists(), "nothing is made on the wrong volume");
            assert!(s.all_staged());
        }

        simulate_volume(&s.root, Some("test"));
        s.give_back().unwrap();
        assert_eq!(s.data("001").as_deref(), Some(&b"our data"[..]));
        assert_eq!((s.hash("001"), s.files()), (Some(OURS), 2));
        assert!(s.nothing_staged());
    }

    /// The staged files are nowhere to be seen: with another drive in place of
    /// theirs they are still to be returned, on their own they are gone.
    #[test]
    fn missing_staged_files_are_taken_for_returned_only_on_their_own_volume() {
        let s = Staged::new(Some(true));
        let temp = PathBuf::from(&s.download.temp_dir);
        let away = s.root.join("away");
        std::fs::rename(&temp, &away).unwrap();
        // The other drive can have the same folders on it.
        std::fs::create_dir_all(&temp).unwrap();
        for volume in [None, Some("another")] {
            simulate_volume(&s.root, volume);
            assert!(s.give_back().is_err());
        }
        simulate_volume(&s.root, Some("test"));
        assert!(s.give_back().is_ok());

        std::fs::remove_dir(&temp).unwrap();
        std::fs::rename(&away, &temp).unwrap();
        s.give_back().unwrap();
        assert_eq!((s.hash("001"), s.files()), (Some(OURS), 2));
    }

    /// Staged by an earlier build, or where a volume has no name: an ordinary
    /// return works, and nothing is concluded from files that are not there.
    #[test]
    fn without_a_known_volume_missing_files_keep_waiting() {
        let mut s = Staged::new(Some(true));
        s.forget_volumes();
        s.give_back().unwrap();
        assert_eq!((s.hash("001"), s.files()), (Some(OURS), 2));
        assert!(s.give_back().is_ok(), "eMule has it, as far along as it was");

        s.download.completed = 101;
        assert!(s.give_back().is_err(), "a download of the same file that is behind is no proof");
        s.download.settled = true;
        assert!(s.give_back().is_ok(), "recorded as returned");
        s.download.settled = false;
        s.download.completed = 0;
        std::fs::remove_dir_all(&s.emule).unwrap();
        std::fs::create_dir_all(&s.emule).unwrap();
        assert!(s.give_back().is_err());

        let mut s = Staged::new(Some(true));
        s.forget_volumes();
        std::fs::remove_dir_all(&s.emule).unwrap();
        assert!(s.give_back().is_err());
        assert!(!s.emule.exists() && s.all_staged(), "made only on a volume known to be the right one");
    }

    /// A share keeps its name when the disk behind it is changed, so it is no
    /// proof that files missing from it are gone.
    #[test]
    fn a_network_share_is_not_certain() {
        let mut s = Staged::new(Some(true));
        let share = format!("{SHARE_VOLUME}nas/files");
        s.download.temp_volume = Some(share.clone());
        s.download.source_volume = Some(share.clone());
        simulate_volume(&s.root, Some(&share));
        s.give_back().unwrap();
        assert_eq!((s.hash("001"), s.files()), (Some(OURS), 2));
        std::fs::remove_file(s.emule.join("001.part")).unwrap();
        assert!(s.give_back().is_err());
    }

    #[test]
    fn a_folders_volume_is_told_even_once_it_is_deleted() {
        let root = std::env::temp_dir().join(format!("ember-emule-volume-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&root).unwrap();
        let volume = live_volume(&root, &root);
        assert!(volume.is_some(), "Ember's own data is on it");
        assert_eq!(live_volume(&root.join("no").join("such"), &root), volume);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A return to another drive killed while the `.part` was being copied goes
    /// on where it was, rather than under one more number.
    #[test]
    fn a_return_cut_short_goes_on_under_the_same_number() {
        let s = Staged::new(Some(true));
        s.emule_has("001", OTHER, b"theirs");
        std::fs::copy(staged_met(&s.download), s.emule.join("002.part.met")).unwrap();
        std::fs::write(s.emule.join("002.part.copying"), b"our").unwrap();
        s.give_back().unwrap();
        assert_eq!(s.data("002").as_deref(), Some(&b"our data"[..]));
        assert_eq!((s.hash("002"), s.files()), (Some(OURS), 4));
        assert!(s.nothing_staged());
    }

    /// Killed once both copies were complete: nothing is left but to delete the
    /// staged files.
    #[test]
    fn a_return_that_was_complete_is_not_made_twice() {
        let s = Staged::new(Some(true));
        s.emule_has("001", OTHER, b"theirs");
        std::fs::copy(staged_part(&s.download), s.emule.join("002.part")).unwrap();
        std::fs::copy(staged_met(&s.download), s.emule.join("002.part.met")).unwrap();
        s.give_back().unwrap();
        assert_eq!(s.files(), 4);
        assert!(s.nothing_staged());
    }

    /// The same file in eMule's folder, but not what was staged: eMule's own.
    #[test]
    fn a_met_that_is_not_the_staged_one_is_left_to_emule() {
        let s = Staged::new(Some(true));
        s.emule_has("001", OTHER, b"theirs");
        let theirs = part_met(OURS, "e.bin", 100);
        std::fs::write(s.emule.join("002.part.met"), &theirs).unwrap();
        s.give_back().unwrap();
        assert!(s.data("002").is_none());
        assert_eq!(std::fs::read(s.emule.join("002.part.met")).unwrap(), theirs);
        assert_eq!(s.data("003").as_deref(), Some(&b"our data"[..]));
    }

    /// The staged files can be read but not deleted: that is an error, and the
    /// next try deletes them without placing the download again.
    #[cfg(windows)]
    #[test]
    fn staged_files_that_cannot_be_deleted_are_tried_again() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let mut s = Staged::new(Some(true));
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(staged_part(&s.download))
            .unwrap();
        let mut settled = false;
        let first = return_download(&s.download, &s.root, &mut || {
            settled = true;
            Ok(())
        });
        assert!(first.is_err() && settled);
        assert_eq!((s.hash("001"), s.files()), (Some(OURS), 2));
        drop(held);
        // eMule went on with it meanwhile.
        std::fs::write(s.emule.join("001.part"), b"our data, and more").unwrap();
        s.download.settled = true;
        s.give_back().unwrap();
        assert_eq!(s.files(), 2);
        assert!(s.nothing_staged());
    }

    #[test]
    fn returns_are_merged_and_each_is_tried() {
        let blocked = Staged::new(Some(true));
        let free = Staged::new(Some(true));
        let data = &free.root;
        let named = |s: &Staged, id: &str| {
            let mut download = s.download.clone();
            download.id = id.into();
            std::fs::rename(staged_part(&s.download), staged_part(&download)).unwrap();
            std::fs::rename(staged_met(&s.download), staged_met(&download)).unwrap();
            download
        };
        let (a, b) = (named(&blocked, "a"), named(&free, "b"));
        simulate_volume(&blocked.root, None);
        add_returns(data, vec![a.clone()]).unwrap();
        add_returns(data, vec![b, a.clone()]).unwrap();
        assert_eq!(read_returns(data).unwrap().len(), 2);

        assert_eq!(retry_returns(data, None).unwrap(), 1);
        assert_eq!((free.hash("001"), free.files()), (Some(OURS), 2));
        assert_eq!(read_returns(data).unwrap(), vec![a]);
        assert_eq!(waiting_returns(data).len(), 1);

        simulate_volume(&blocked.root, Some("test"));
        assert_eq!(retry_returns(data, None).unwrap(), 0);
        assert_eq!((blocked.hash("001"), blocked.files()), (Some(OURS), 2));
        assert!(!data.join(RETURNS_FILE).exists());
    }

    #[test]
    fn a_return_the_user_gives_up_on_leaves_its_files() {
        let s = Staged::new(Some(true));
        let mut other = s.download.clone();
        other.id = "other".into();
        add_returns(&s.root, vec![s.download.clone(), other.clone()]).unwrap();

        // Finished by the next launch, so not to be forgotten.
        let placed = Path::new(&s.download.temp_dir).join(format!("{}.part", s.download.id));
        std::fs::write(&placed, b"x").unwrap();
        assert!(forget_return(&s.root, &s.download.id).is_err());
        std::fs::remove_file(&placed).unwrap();

        // An import being undone is known by its downloads being on the list.
        std::fs::create_dir_all(pending_dir(&s.root)).unwrap();
        std::fs::write(pending_dir(&s.root).join(MANIFEST_FILE), b"{ not json").unwrap();
        assert!(forget_return(&s.root, &s.download.id).is_err());
        assert_eq!(read_returns(&s.root).unwrap().len(), 2);
        std::fs::remove_dir_all(pending_dir(&s.root)).unwrap();

        forget_return(&s.root, &s.download.id).unwrap();
        assert_eq!(read_returns(&s.root).unwrap(), vec![other]);
        assert!(staged_part(&s.download).exists() && staged_met(&s.download).exists());
        forget_return(&s.root, "unknown").unwrap();
        forget_return(&s.root, "other").unwrap();
        assert!(!s.root.join(RETURNS_FILE).exists());
    }

    #[test]
    fn an_unreadable_list_of_returns_is_kept() {
        let s = Staged::new(Some(true));
        std::fs::write(s.root.join(RETURNS_FILE), b"{ not json").unwrap();
        add_returns(&s.root, vec![s.download.clone()]).unwrap();
        assert_eq!(read_returns(&s.root).unwrap().len(), 1);
        let aside = std::fs::read_dir(&s.root).unwrap().flatten().filter(|entry| {
            entry.file_name().to_string_lossy().starts_with(&format!("{RETURNS_FILE}-unreadable-"))
        });
        assert_eq!(aside.count(), 1);
    }

    #[test]
    fn a_download_staged_by_an_earlier_build_still_loads() {
        let old = r#"{"id":"i","file_hash":"00","file_name":"f","file_size":1,"completed":0,
            "paused":false,"temp_dir":"t","source_part":"p","source_met":"m"}"#;
        let download: StagedDownload = serde_json::from_str(old).unwrap();
        assert_eq!((download.moved, download.temp_volume, download.source_volume), (None, None, None));
        assert!(!download.settled);
    }

    #[test]
    fn a_mount_point_is_where_the_device_changes() {
        let nas = Path::new("/home/me/nas");
        let mounted = |path: &Path| Some(if path.starts_with("/home/me/nas") { 45u64 } else { 1 });
        let unmounted = |_: &Path| Some(1u64);
        let folder = Path::new("/home/me/nas/eMule/Temp");
        assert_eq!(mount_point_of(folder, &mounted).as_deref(), Some(nas));
        assert_eq!(mount_point_of(Path::new("/home/me/dl"), &mounted), None, "on the root's own");
        assert_eq!(mount_point_of(folder, &|_: &Path| None), None, "it cannot be asked");
        assert!(is_mount_point(nas, &mounted));
        assert!(!is_mount_point(nas, &unmounted));
    }

    /// The `.part` is held open, so only its `.part.met` could go back: neither
    /// does, and nothing is left in eMule's folder without the other.
    #[cfg(windows)]
    #[test]
    fn a_return_that_fails_halfway_is_undone() {
        use std::os::windows::fs::OpenOptionsExt;
        let s = Staged::new(Some(true));
        let held = std::fs::OpenOptions::new().read(true).share_mode(0).open(staged_part(&s.download)).unwrap();
        assert!(s.give_back().is_err());
        assert_eq!(s.files(), 0);
        assert!(staged_part(&s.download).exists() && staged_met(&s.download).exists());
        drop(held);
        s.give_back().unwrap();
        assert_eq!((s.hash("001"), s.files()), (Some(OURS), 2));
    }

    /// Summed into the staging total, two such sizes overflowed — a panic,
    /// since release builds keep overflow checks on.
    #[test]
    fn a_part_met_claiming_an_impossible_size_is_not_offered() {
        let dir = std::env::temp_dir().join(format!(
            "ember-emule-sizes-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for (stem, hash, size) in [
            ("001", [0x11; 16], u64::MAX),
            ("002", [0x22; 16], 1u64 << 63),
            ("003", [0x33; 16], 1000),
        ] {
            std::fs::write(dir.join(format!("{stem}.part.met")), part_met(hash, "f.bin", size))
                .unwrap();
            std::fs::write(dir.join(format!("{stem}.part")), vec![0u8; 16]).unwrap();
        }
        let found = scan_downloads(std::slice::from_ref(&dir), &ScanContext::default());
        assert_eq!(found.len(), 1, "only the plausible download is listed");
        assert_eq!(found[0].summary.file_hash, [0x33; 16]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
