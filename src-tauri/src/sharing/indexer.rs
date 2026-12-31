use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tracing::{debug, info, warn};

use crate::network::ed2k::hash::hash_file_combined_cancellable;
use crate::search::index::normalize_path_key;
use crate::types::FileInfo;

pub struct FileIndexer;

const MAX_DISCOVERED_FILES: usize = 100_000;
/// eMule's `MAX_EMULE_FILE_SIZE`: 256 GiB, the largest file eD2K can carry.
const MAX_EMULE_FILE_SIZE: u64 = 0x40_0000_0000;

/// Whether discovery offers a file of `size` bytes. eMule's shared walk skips
/// both ends (`CSharedFileList`): an empty file is the same 31D6CFE0… hash for
/// every one of them, offered to servers as if it were content, and past
/// 256 GiB no eD2K client can transfer it.
fn shareable_size(size: u64) -> bool {
    size > 0 && size <= MAX_EMULE_FILE_SIZE
}
/// Upper bound on the directory frontier (`pending`) during discovery.
///
/// `MAX_DISCOVERED_FILES` bounds the returned page, but the globally sorted
/// heap holds every sibling of every directory opened so far, and children are
/// enqueued before any cap check: one very wide directory (~500k entries) cost
/// ~100 MB of transient heap on top of the ~50 MB the page itself holds. Twice
/// the page cap, so no tree whose page can be returned in full ever trims.
const MAX_PENDING_FRONTIER: usize = 2 * MAX_DISCOVERED_FILES;
/// Directory entries one [`FileIndexer::measure_directories`] call looks at
/// before it settles for a lower bound. Far past what the time budget usually
/// allows on a local disk; it bounds the walk on a filesystem that answers
/// `read_dir` faster than it is worth counting.
const MAX_MEASURED_ENTRIES: u64 = 2_000_000;

/// Files and bytes a share would offer, as counted ahead of the scan.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryMeasure {
    pub files: u64,
    pub bytes: u64,
    /// Every entry was counted. False when the walk was cancelled or ran out
    /// of budget, which makes `files` and `bytes` lower bounds.
    pub complete: bool,
}

/// Whether an entry a folder listed may still be there though looking at it
/// failed with `error`. A file deleted meanwhile is gone; one whose folder is
/// not found either is on a share or drive that went away, which Windows
/// reports the same way.
fn may_still_be_there(entry: &Path, error: &std::io::Error) -> bool {
    error.kind() != std::io::ErrorKind::NotFound
        || !entry.parent().is_some_and(|folder| folder.try_exists().unwrap_or(false))
}

#[derive(Debug, Default)]
pub struct DiscoveryResult {
    pub files: Vec<FileInfo>,
    /// This page stopped short of the folder's end and `next_cursor` resumes
    /// after it: at the file cap, or at the frontier's gap. Only the first is
    /// worth telling the user about; see [`Self::reached_file_cap`].
    pub truncated: bool,
    /// This page does not represent the whole folder — either it hit the cap or
    /// it resumed from a cursor and therefore skipped everything before it.
    /// Callers must not reconcile (delete missing rows) against a partial page.
    /// Kept separate from `truncated`: every resumed page omits its prefix, so
    /// folding the two together raised the cap warning on ordinary reloads.
    pub partial: bool,
    /// Entries between this page's start and its end were never visited (the
    /// traversal frontier was trimmed, or the folder itself could not be read),
    /// so the page does not even account for its own stretch of the folder.
    pub frontier_trimmed: bool,
    /// Normalized path after which the next bounded scan should continue.
    /// `None` means this page reached the end of the folder.
    pub next_cursor: Option<String>,
    /// Folders that could not be listed to the end, the scanned folder itself
    /// among them, and entries that could not be looked at. What is there is
    /// unknown, not gone: rows at or under them must not be reconciled away
    /// against this page.
    pub unreadable: Vec<String>,
}

impl DiscoveryResult {
    /// The folder holds more than `MAX_DISCOVERED_FILES`, so this page
    /// stopped at the cap: the "only the first N files" notice. A page that
    /// stopped at the frontier's gap is truncated too, with fewer.
    pub fn reached_file_cap(&self) -> bool {
        self.truncated && self.files.len() >= MAX_DISCOVERED_FILES
    }

    /// Nothing of the folder was seen: it could not be read, or was refused.
    /// Such a page says nothing about where its paging stands.
    pub fn saw_nothing(&self) -> bool {
        self.frontier_trimmed && self.files.is_empty() && self.next_cursor.is_none()
    }
}

thread_local! {
    /// The Stop of the scan walking folders on this thread; see [`stoppable`].
    static WALK_STOP: std::cell::RefCell<Option<std::sync::Arc<AtomicBool>>> =
        const { std::cell::RefCell::new(None) };
}

fn walk_stopped() -> bool {
    WALK_STOP.with_borrow(|stop| stop.as_ref().is_some_and(|stop| stop.load(Ordering::Relaxed)))
}

/// Run `walk` so that setting `stop` ends its folder walks between two
/// entries. A walk ended so has seen nothing, which no caller takes for an
/// empty folder. For a caller that looks at `stop` itself afterwards.
pub fn stoppable<T>(stop: &std::sync::Arc<AtomicBool>, walk: impl FnOnce() -> T) -> T {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            WALK_STOP.set(None);
        }
    }
    let _clear = Clear;
    WALK_STOP.set(Some(stop.clone()));
    walk()
}

/// Whether `folder`, a shared root, is gone from the very volume it was
/// approved on while that volume is there, deleted or moved, rather than on
/// one not plugged in or offline. Blocking.
///
/// Only a Windows path names its volume. Elsewhere an unplugged volume's
/// mount point can vanish with it, so this never claims a folder is gone.
pub(crate) fn folder_gone_from_present_volume(folder: &Path) -> bool {
    #[cfg(windows)]
    {
        let recorded = crate::security::filesystem::approved_roots()
            .ok()
            .and_then(|roots| roots.recorded_target(folder));
        folder_gone_from_recorded_volume(folder, recorded, crate::security::filesystem::volume_serial)
    }
    #[cfg(not(windows))]
    {
        let _ = folder;
        false
    }
}

/// [`folder_gone_from_present_volume`] for a folder whose approval recorded
/// `recorded`: its canonical target and the serial of the volume that was
/// on. `serial_of` reads the volume of a path, following junctions and mount
/// points. The nearest ancestor of the target that answers must be on that
/// same volume: another drive that took its letter, or a junction or mount
/// point whose volume is missing, leaves the folder offline. With nothing
/// recorded it is offline too.
#[cfg(any(windows, test))]
fn folder_gone_from_recorded_volume(
    folder: &Path,
    recorded: Option<(std::path::PathBuf, u64)>,
    serial_of: impl Fn(&Path) -> std::io::Result<u64>,
) -> bool {
    let not_found = |path: &Path| matches!(serial_of(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    let Some((target, volume)) = recorded else {
        return false;
    };
    if !not_found(folder) {
        return false;
    }
    target
        .ancestors()
        .find_map(|path| match serial_of(path) {
            Ok(serial) => Some(path != target && serial == volume),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => Some(false),
        })
        .unwrap_or(false)
}

/// What a flat entry's last component is: a NUL, which no file or folder on
/// any system can be named, so the entry is never a path that exists.
const FLAT_ENTRY_NAME: char = '\0';

/// The allowlist entry that offers the files directly in `folder` and nothing
/// in its subfolders, including files added later: a flat share, as eMule
/// shares a folder. It sits under its folder like any entry, so moving,
/// clearing and tidying a list carry it unchanged.
pub(crate) fn flat_entry(folder: &str) -> String {
    let key = normalize_path_key(folder);
    if key.ends_with(std::path::MAIN_SEPARATOR) {
        format!("{key}{FLAT_ENTRY_NAME}")
    } else {
        format!("{key}{}{FLAT_ENTRY_NAME}", std::path::MAIN_SEPARATOR)
    }
}

/// Whether an allowlist of `normalize_path_key` forms offers the file or
/// folder at `key`: it is listed, or sits inside a listed folder. `..=at` as
/// well, for a drive root, whose key keeps its separator. A flat entry offers
/// no folder; [`allowlist_permits_file`] is what reads it.
pub(crate) fn allowlist_permits(allowed: &HashSet<String>, key: &str) -> bool {
    allowed.contains(key)
        || key.rmatch_indices(std::path::MAIN_SEPARATOR).any(|(at, _)| {
            allowed.contains(&key[..at]) || allowed.contains(&key[..=at])
        })
}

/// [`allowlist_permits`] for a file, which a flat entry for the folder it is
/// directly in takes in too. What discovery walks; what is offered is
/// [`allowlist_offers_file`].
pub(crate) fn allowlist_permits_file(allowed: &HashSet<String>, key: &str) -> bool {
    allowlist_permits(allowed, key) || flat_covers(allowed, key)
}

/// Whether a folder's list offers the file at `key`: listed, inside a listed
/// folder, or directly in a flat entry's folder and not withheld there. A
/// file the user unshares from a flat share stays in the folder the entry
/// names, so the withheld list is what keeps it off: known.met has one flag
/// per content, which a copy shared elsewhere sets.
pub(crate) fn allowlist_offers_file(allowed: &HashSet<String>, withheld: Option<&HashSet<String>>, key: &str) -> bool {
    allowlist_permits(allowed, key)
        || (flat_covers(allowed, key) && !withheld.is_some_and(|withheld| allowlist_permits(withheld, key)))
}

fn flat_covers(allowed: &HashSet<String>, key: &str) -> bool {
    key.rfind(std::path::MAIN_SEPARATOR)
        .is_some_and(|at| allowed.contains(&format!("{}{FLAT_ENTRY_NAME}", &key[..=at])))
}

pub(crate) fn is_flat_entry(entry: &str) -> bool {
    entry.ends_with(FLAT_ENTRY_NAME)
}

/// Whether `entry` is the flat entry for the folder the file at `key` is
/// directly in.
pub(crate) fn flat_entry_offers(entry: &str, key: &str) -> bool {
    entry.strip_suffix(FLAT_ENTRY_NAME).is_some_and(|folder| {
        key.rfind(std::path::MAIN_SEPARATOR).is_some_and(|at| &key[..=at] == folder)
    })
}

/// The folder allowlists as sets, for asking about many paths.
#[derive(Debug, Default)]
pub(crate) struct AllowlistOffers {
    lists: Vec<(String, HashSet<String>)>,
    /// Each partly shared folder's withheld files, which its flat entries do
    /// not offer.
    withheld: std::collections::HashMap<String, HashSet<String>>,
}

impl AllowlistOffers {
    /// Without the withheld files: for asking about folders, or lists that
    /// hold no flat entry.
    pub(crate) fn new(allowlists: &std::collections::HashMap<String, Vec<String>>) -> Self {
        Self::with_withheld(allowlists, &std::collections::HashMap::new())
    }

    pub(crate) fn with_withheld(
        allowlists: &std::collections::HashMap<String, Vec<String>>,
        withheld: &std::collections::HashMap<String, Vec<String>>,
    ) -> Self {
        let sets = |lists: &std::collections::HashMap<String, Vec<String>>| {
            lists
                .iter()
                .map(|(folder, entries)| (folder.clone(), entries.iter().cloned().collect::<HashSet<_>>()))
                .collect::<Vec<_>>()
        };
        Self {
            lists: sets(allowlists),
            withheld: sets(withheld).into_iter().collect(),
        }
    }

    /// Whether the file at `path` may be offered: no partly shared folder
    /// holds it, or the innermost one that does offers it.
    pub(crate) fn offers(&self, path: &str) -> bool {
        self.innermost(path).is_none_or(|(folder, allowed)| {
            allowlist_offers_file(allowed, self.withheld.get(folder), &normalize_path_key(path))
        })
    }

    /// [`Self::offers`] for a folder, which a flat entry never offers.
    pub(crate) fn offers_folder(&self, path: &str) -> bool {
        self.innermost(path)
            .is_none_or(|(_, allowed)| allowlist_permits(allowed, &normalize_path_key(path)))
    }

    fn innermost(&self, path: &str) -> Option<(&String, &HashSet<String>)> {
        self.lists
            .iter()
            .filter(|(folder, _)| crate::security::path_within_dir(path, folder))
            .max_by_key(|(folder, _)| folder.len())
            .map(|(folder, allowed)| (folder, allowed))
    }
}

/// The lists discovery walks for each partly shared folder: its allowlist and
/// the files the user unshared from it, which stay in the Library as unshared
/// files. Only for discovery; what is offered is the allowlist alone.
pub fn discovery_lists(
    allowlists: &std::collections::HashMap<String, Vec<String>>,
    withheld: &std::collections::HashMap<String, Vec<String>>,
) -> std::collections::HashMap<String, Vec<String>> {
    allowlists
        .iter()
        .map(|(folder, entries)| {
            let mut walked = entries.clone();
            walked.extend(withheld.get(folder).into_iter().flatten().cloned());
            (folder.clone(), walked)
        })
        .collect()
}

/// What discovery may return from a folder shared with only some of its
/// contents: the allowlisted files and folders, reached through the folders
/// that lead to them. Nothing else in the folder is offered, so walking and
/// hashing the rest of its tree only cost time and filled the Library with
/// files that could not be shared.
#[derive(Debug, Clone)]
pub struct DiscoveryScope {
    entries: HashSet<String>,
    /// Every folder with an entry somewhere below it.
    ancestors: HashSet<String>,
}

impl DiscoveryScope {
    /// The scope for `root` from the folder allowlists, keyed as settings keys
    /// them. `None` for a folder shared whole.
    pub fn for_root(
        root: &str,
        allowlists: &std::collections::HashMap<String, Vec<String>>,
    ) -> Option<Self> {
        let entries = allowlists.get(&normalize_path_key(root))?;
        Some(Self::new(entries))
    }

    pub fn new(entries: &[String]) -> Self {
        let entries: HashSet<String> = entries.iter().map(|entry| normalize_path_key(entry)).collect();
        let mut ancestors = HashSet::new();
        for entry in &entries {
            for (at, _) in entry.rmatch_indices(std::path::MAIN_SEPARATOR) {
                if !ancestors.insert(entry[..at].to_string()) {
                    break;
                }
            }
        }
        Self { entries, ancestors }
    }

    fn admits_file(&self, key: &str) -> bool {
        allowlist_permits_file(&self.entries, key)
    }

    fn admits_dir(&self, key: &str) -> bool {
        self.ancestors.contains(key) || allowlist_permits(&self.entries, key)
    }

    /// The entry at `key` was itself chosen, or leads to one that was, rather
    /// than only sitting in a chosen folder.
    fn names(&self, key: &str) -> bool {
        self.entries.contains(key) || self.ancestors.contains(key)
    }
}

/// A [`DiscoveryScope`] for every partly shared folder, built once for a pass
/// that resolves many paths.
#[derive(Debug, Default)]
pub struct DiscoveryScopes {
    by_root: std::collections::HashMap<String, DiscoveryScope>,
}

impl DiscoveryScopes {
    /// From the folder allowlists, keyed as settings keys them.
    pub fn new(allowlists: &std::collections::HashMap<String, Vec<String>>) -> Self {
        Self {
            by_root: allowlists
                .iter()
                .map(|(root, entries)| (normalize_path_key(root), DiscoveryScope::new(entries)))
                .collect(),
        }
    }

    /// `None` for a folder shared whole.
    pub fn for_root(&self, root: &str) -> Option<&DiscoveryScope> {
        self.by_root.get(&normalize_path_key(root))
    }
}

/// Credential basenames that must never be published, whatever directory they
/// are found in — `SENSITIVE_DIR_NAMES` only covers the well-known homes of
/// these files, and users copy them elsewhere.
///
/// Matched as a whole basename rather than as a substring: the real secrets
/// always use the bare name (`~/.aws/credentials`, `~/.netrc`), while an
/// ordinary file that merely contains one of these words —
/// `credentials-explained.mp4`, `my_credentials_list.txt` — is legitimate
/// shareable content and stays shareable.
const SENSITIVE_SHARE_FILE_NAMES: &[&str] = &[
    "credentials",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_ed25519",
    "id_ed25519_sk",
    ".env",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".dockercfg",
    // Plaintext tokens and shell histories (which routinely hold pasted
    // secrets) that live directly in a home folder.
    ".git-credentials",
    "credentials.toml",
    ".my.cnf",
    ".vault-token",
    ".s3cfg",
    ".bash_history",
    ".zsh_history",
    // fish keeps its under `~/.local/share/fish`.
    "fish_history",
    ".python_history",
    ".psql_history",
    ".mysql_history",
    ".node_repl_history",
    // Browser credential and cookie stores, wherever the profile sits
    // (including Flatpak's `~/.var/app/*`).
    "logins.json",
    "key3.db",
    "key4.db",
    "cookies.sqlite",
    "login data",
    "web data",
    "cookies",
    // Ember profile material. `is_excluded_share_location` only matches the
    // live data directory; a copy elsewhere would be hashed and announced.
    "identity.json",
    "cryptkey.dat",
    "chat-history.key",
    EMBER_DB_BASENAME,
];

/// Live SQLite file. `storage/database.rs` hard-codes this name with no
/// exported constant. Sidecars (`-wal`, `-shm`) and corrupt-open backups
/// (`ember.db.<timestamp>.corrupt`) are matched from this same base.
const EMBER_DB_BASENAME: &str = "ember.db";

/// Extensions that only ever carry private keys or key stores. Unlike the
/// basenames above these are unambiguous, so any file with one is excluded.
/// `keyring` is a GNOME keyring and `kwl` a KDE wallet.
const SENSITIVE_SHARE_FILE_EXTENSIONS: &[&str] =
    &["pem", "ppk", "pfx", "p12", "kdbx", "keystore", "jks", "keyring", "kwl"];

/// Names discovery refuses to share: partial downloads, their sidecars, our own
/// temp/backup files, and credential material. Shared with the `known.met`
/// hydration path, which re-admits records without walking the directory tree —
/// a stale record written before one of these rules existed would otherwise
/// come straight back into the shared index.
pub fn is_excluded_share_file_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    // Windows filenames are case-insensitive, so every rule matches on the
    // lowercased name; otherwise `identity.PEM` or `Archive.BAK` slips through.
    let name = name.to_ascii_lowercase();
    if SENSITIVE_SHARE_FILE_NAMES.contains(&name.as_str())
        // `.env.local`, `.env.production`, … are the same secret with an
        // environment suffix.
        || name.starts_with(".env.")
        || is_sensitive_share_name_variant(&name, EMBER_DB_BASENAME)
        || is_sensitive_share_name_variant(&name, "identity.json")
        || is_sensitive_share_name_variant(&name, "cryptkey.dat")
        || is_sensitive_share_name_variant(&name, "chat-history.key")
    {
        return true;
    }
    if let Some(extension) = path
        .extension()
        .map(|extension| extension.to_string_lossy().to_ascii_lowercase())
    {
        if SENSITIVE_SHARE_FILE_EXTENSIONS.contains(&extension.as_str()) {
            return true;
        }
    }
    name.ends_with(".part")
        || name.ends_with(".part.met")
        || name.ends_with(".met.tmp")
        // Another program's in-progress write: a browser download, a torrent
        // client's incomplete file, an Office lock, a save-in-progress temp.
        // Each ends in a rename to the real name (or a delete). `.tmp` is the
        // broad one — a user's own `.tmp` file stops being shareable too,
        // which is rare and costs little next to hashing and announcing a file
        // that is only ever a half-written copy of something else.
        || name.ends_with(".tmp")
        || name.ends_with(".crdownload")
        || name.ends_with(".!qb")
        || name.starts_with("~$")
        || name.ends_with(".migration-tmp")
        || name.ends_with(".bak")
        // A profile backup is a key container: it holds the DPAPI-unwrapped
        // identity and SecIdent keys, the chat-history key and the database.
        // Nothing stops the user pointing the export save dialog at a shared
        // folder, and once there it was hashed and announced to KAD, the eD2K
        // offer list and the Ember DHT like any other file — publicly fetchable
        // and attackable offline behind only the passphrase. Excluded by name so
        // archives written before this rule are dropped on the next scan too.
        || name.ends_with(".emberbackup")
        || name.ends_with(".partial")
        || name == crate::sharing::feed_downloads::MARKER
}

/// App-created copies of a denylisted base (`-wal`, `.*.corrupt`,
/// `.ember-replace-bak`). The `.`/`-` separator avoids `identity.jsonl`.
fn is_sensitive_share_name_variant(name: &str, base: &str) -> bool {
    name.strip_prefix(base)
        .is_some_and(|rest| rest.starts_with('.') || rest.starts_with('-'))
}

/// Our own data directory, canonicalized once per process.
///
/// `is_excluded_share_location` runs inside the filesystem-watcher callback,
/// which is the thread draining `ReadDirectoryChangesW`. That buffer is a fixed
/// size and a slow handler is how its events get dropped — which would leave
/// files copied into a shared folder unindexed, and so unservable, until a
/// manual reload. Resolving the directory per event put a known-folder lookup
/// and a second `canonicalize` in front of every one. The path is fixed for the
/// life of the process: the env override is read at startup and the OS
/// per-user location does not move.
fn canonical_data_dir() -> &'static Path {
    static CANONICAL: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    CANONICAL.get_or_init(|| {
        let dir = crate::storage::paths::resolve_data_dir();
        dir.canonicalize().unwrap_or(dir)
    })
}

/// True when any component of `path` is a directory discovery refuses to
/// descend into, or the path lives under our own data directory.
pub fn is_excluded_share_location(path: &Path) -> bool {
    if crate::sharing::path_has_index_skip_component(path) {
        return true;
    }
    let data_canon = canonical_data_dir();
    if let Ok(canonical) = path.canonicalize() {
        if canonical == data_canon || canonical.starts_with(data_canon) {
            return true;
        }
    }
    false
}

/// Entries discovery refuses on sight, whatever their name: what Windows marks
/// hidden *and* system — how it flags what it owns on a volume (recycle bins,
/// restore points, desktop.ini). A shared drive root walks straight into them.
///
/// Links are for the caller to refuse, by `is_symlink`: that is every reparse
/// point that leads somewhere else. OneDrive marks its files and folders with
/// one too, and refusing them all left a share in OneDrive empty.
#[cfg(target_os = "windows")]
pub(crate) fn walk_skips_metadata(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
    const HIDDEN_SYSTEM: u32 = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
    metadata.file_attributes() & HIDDEN_SYSTEM == HIDDEN_SYSTEM
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn walk_skips_metadata(_metadata: &std::fs::Metadata) -> bool {
    false
}

/// Hidden, as the share picker leaves it out: sharing the folder around it must
/// not offer what the picker never showed. Elsewhere than on Windows the picker
/// lists dot files, so nothing counts as hidden.
#[cfg(target_os = "windows")]
pub(crate) fn is_hidden(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    metadata.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn is_hidden(_metadata: &std::fs::Metadata) -> bool {
    false
}

/// A file whose contents are not on this computer, only its name: reading one
/// makes OneDrive download it, so hashing a folder of them would fetch it all.
///
/// `RECALL_ON_OPEN` only beside the mark such a file has: Windows gives the
/// same bit to any file with extended attributes, which other programs add, and
/// taken for online only those went from the Library.
#[cfg(target_os = "windows")]
pub(crate) fn is_online_only(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.is_file() && attributes_say_online_only(metadata.file_attributes())
}

#[cfg(target_os = "windows")]
fn attributes_say_online_only(attributes: u32) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x1000;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x4_0000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    attributes & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS != 0
        || (attributes & FILE_ATTRIBUTE_RECALL_ON_OPEN != 0
            && attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) != 0)
}

#[cfg(not(target_os = "windows"))]
pub(crate) fn is_online_only(_metadata: &std::fs::Metadata) -> bool {
    false
}

/// Refuse to read a file that went online only after it was listed.
fn refuse_online_only(path: &Path, metadata: &std::fs::Metadata) -> anyhow::Result<()> {
    if is_online_only(metadata) {
        anyhow::bail!("not on this computer, only online: {}", path.display());
    }
    Ok(())
}

/// Answers for a path without a walk what the walk would: whether it, or a
/// folder between it and its shared root, is hidden and was not chosen by name,
/// or is left out for being kept in the cloud (`sharing::cloud`). Blocking.
pub(crate) struct HiddenPaths {
    roots: Vec<String>,
    scopes: DiscoveryScopes,
    folders: std::collections::HashMap<std::path::PathBuf, bool>,
}

impl HiddenPaths {
    /// `lists` as [`discovery_lists`] makes them.
    pub(crate) fn new(roots: Vec<String>, lists: &std::collections::HashMap<String, Vec<String>>) -> Self {
        Self { roots, scopes: DiscoveryScopes::new(lists), folders: Default::default() }
    }

    pub(crate) fn hides(&mut self, path: &Path) -> bool {
        // Nothing counts as hidden elsewhere, see [`is_hidden`].
        if !cfg!(windows) {
            return false;
        }
        let text = path.to_string_lossy();
        let Some(root) = self.roots.iter().find(|root| crate::security::path_within_dir(&text, root)) else {
            return false;
        };
        let scope = self.scopes.for_root(root);
        let hidden = |at: &Path| {
            std::fs::symlink_metadata(at).is_ok_and(|metadata| {
                crate::sharing::cloud::holds(&metadata)
                    || (is_hidden(&metadata)
                        && !scope.is_some_and(|scope| scope.names(&normalize_path_key(&at.to_string_lossy()))))
            })
        };
        let root_key = normalize_path_key(root);
        let root_held = *self
            .folders
            .entry(std::path::PathBuf::from(root))
            .or_insert_with(|| crate::sharing::cloud::holds_folder(Path::new(root)));
        if root_held {
            return true;
        }
        let below_root = path
            .ancestors()
            .skip(1)
            .take_while(|at| normalize_path_key(&at.to_string_lossy()) != root_key)
            .collect::<Vec<_>>();
        hidden(path)
            || below_root.into_iter().any(|at| *self.folders.entry(at.to_path_buf()).or_insert_with(|| hidden(at)))
    }
}

/// How many files at `path`, or in the folder it is, a walk would list if they
/// were not kept in the cloud: those on this computer. Counting stops at
/// [`MAX_COUNTED_IN_CLOUD`], enough for a question about them. Blocking.
#[cfg(target_os = "windows")]
fn local_files_in(path: &Path, metadata: &std::fs::Metadata) -> usize {
    let counts = |path: &Path, metadata: &std::fs::Metadata| {
        !is_online_only(metadata) && !is_excluded_share_file_name(path) && shareable_size(metadata.len())
    };
    if !metadata.is_dir() {
        return usize::from(counts(path, metadata));
    }
    let mut count = 0;
    let mut looked_at = 0usize;
    let mut folders = vec![path.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            looked_at += 1;
            if count >= MAX_COUNTED_IN_CLOUD || looked_at >= MAX_COUNTED_IN_CLOUD * 10 || walk_stopped() {
                return count;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_symlink() || walk_skips_metadata(&metadata) || is_hidden(&metadata) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if metadata.is_dir() {
                if !crate::sharing::is_index_skip_dir_name(&name) && !crate::sharing::is_private_receive_dir_name(&name) {
                    folders.push(entry.path());
                }
            } else if counts(&entry.path(), &metadata) {
                count += 1;
            }
        }
    }
    count
}

#[cfg(target_os = "windows")]
const MAX_COUNTED_IN_CLOUD: usize = 10_000;

/// How many online-only files the last walk of each folder left out.
fn online_only_seen() -> &'static parking_lot::Mutex<std::collections::HashMap<String, usize>> {
    static SEEN: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashMap<String, usize>>> =
        std::sync::OnceLock::new();
    SEEN.get_or_init(Default::default)
}

/// How many files in `folders` the last scan left out for being online only.
pub fn online_only_in(folders: &[String]) -> usize {
    let seen = online_only_seen().lock();
    folders.iter().filter_map(|folder| seen.get(&normalize_path_key(folder))).sum()
}

/// True when every key under the directory keyed `dir_key` (which ends in a
/// separator, so it prefixes all of them) sorts at or before `cursor`: the
/// cursor is past the directory and not inside it.
fn subtree_sorts_before_cursor(dir_key: &str, cursor: &str) -> bool {
    cursor > dir_key && !cursor.starts_with(dir_key)
}

#[cfg(test)]
thread_local! {
    /// Lets a test walk a directory small enough to create past the cap.
    static FRONTIER_CAP: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_PENDING_FRONTIER) };
    /// Whether [`FileIndexer::refuse_unapproved_root`] asks the registry on
    /// this thread.
    static CHECK_APPROVAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn frontier_cap() -> usize {
    #[cfg(test)]
    {
        FRONTIER_CAP.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        MAX_PENDING_FRONTIER
    }
}

/// Queue a discovery entry, keeping the frontier at [`MAX_PENDING_FRONTIER`]
/// by letting the largest key go, and lowering `dropped_floor` to the smallest
/// key let go so far: the walk must not emit anything at or past it.
fn insert_bounded(
    pending: &mut BTreeMap<String, (std::path::PathBuf, bool)>,
    dropped_floor: &mut Option<String>,
    key: String,
    path: std::path::PathBuf,
    is_directory: bool,
) {
    let dropped = if pending.len() < frontier_cap() {
        pending.insert(key, (path, is_directory));
        return;
    } else if pending.last_key_value().is_some_and(|(largest, _)| *largest > key) {
        let (largest, _) = pending.pop_last().expect("the frontier is full");
        pending.insert(key, (path, is_directory));
        largest
    } else {
        key
    };
    if dropped_floor.as_ref().is_none_or(|floor| dropped < *floor) {
        *dropped_floor = Some(dropped);
    }
}

/// How long a file has to go unmodified before a rescan hashes it. Another
/// program still writing it would otherwise have it read end to end on every
/// rescan its own writes trigger, only for the size/mtime check around the
/// hash to throw the result away.
pub const SETTLE_PERIOD_SECS: i64 = 45;

/// Leeway for a modification time ahead of our clock. Beyond it the time is
/// wrong rather than recent, and waiting for it would defer the file for as
/// long as the skew lasts.
const SETTLE_FUTURE_TOLERANCE_SECS: i64 = 60;

/// True when a file last modified at `modified_at` (Unix seconds) may still be
/// being written.
pub fn still_settling(modified_at: i64, now: i64) -> bool {
    modified_at > now.saturating_sub(SETTLE_PERIOD_SECS)
        && modified_at <= now.saturating_add(SETTLE_FUTURE_TOLERANCE_SECS)
}

/// The innermost of `roots` holding `path`, matched the way `path_within_dir`
/// compares: the root a walk reaches `path` from.
fn innermost_root<'a>(roots: &'a [String], path: &str) -> Option<&'a Path> {
    roots
        .iter()
        .filter(|root| crate::security::path_within_dir(path, root))
        .map(Path::new)
        .max_by_key(|root| root.components().count())
}

/// The components of `path` below `root`, which holds it, however either is
/// spelled (`\\?\`, case).
fn components_below(root: &Path, path: &Path) -> std::path::PathBuf {
    let display =
        |path: &Path| std::path::PathBuf::from(crate::commands::share_browser::display_fs_path(path));
    let depth = display(root).components().count();
    display(path).components().skip(depth).collect()
}

/// Whether a folder between a root and the entry `below` it is one Ember files
/// private receives into, which a walk of the root never enters. The root
/// itself is not tested: sharing one of those folders on purpose works.
fn private_receive_dir_on_the_way(below: &Path) -> bool {
    below.parent().is_some_and(|folders| {
        folders
            .components()
            .any(|folder| crate::sharing::is_private_receive_dir_name(&folder.as_os_str().to_string_lossy()))
    })
}

/// Whether the walk of the innermost of `roots` holding the file at `path`
/// passes through a folder of private receives on the way, so would never
/// find it. For records re-admitted without a walk. A file in a room's
/// library is never found, whatever holds it.
pub fn under_private_receive_dir(roots: &[String], path: &Path) -> bool {
    crate::sharing::room_library::holds(path)
        || innermost_root(roots, &path.to_string_lossy()).is_some_and(|root| {
            private_receive_dir_on_the_way(&components_below(root, path))
                || crate::sharing::feed_downloads::walk_passes_feeds_dir(root, path)
        })
}

/// One path a filesystem event named, resolved for a scoped rescan.
#[derive(Debug)]
pub enum ScopedDiscovery {
    /// Gone, or nothing discovery would ever share: no row may remain at or
    /// under it.
    Removed,
    /// What discovery finds at or under the path now. `partial` as in
    /// [`DiscoveryResult`]: rows it did not list must not be reconciled away.
    Found { files: Vec<FileInfo>, partial: bool },
    /// Could not be examined, or lies outside every shared root as spelled:
    /// leave its rows alone.
    Skip,
}

/// The AICH top-up's MD4 found a file whose bytes are not the content
/// `known.met` files it under, although its size and modification time are
/// unchanged (an editor that rewrites in place and keeps the time). Carries
/// what the read computed, so the row can take its real identity instead of
/// going on advertising one its bytes no longer match.
#[derive(Debug)]
pub struct ContentChanged {
    pub path: String,
    pub stored_ed2k: String,
    pub ed2k: String,
    pub aich: String,
    /// Only when this read was asked for it; the stored one describes the old
    /// content, so `None` means "not known yet", not "keep the record's".
    pub ember: Option<String>,
    pub part_hashes: Vec<[u8; 16]>,
    pub size: u64,
    pub modified_at: i64,
}

impl std::fmt::Display for ContentChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} hashes to {} but known.met has {}",
            self.path, self.ed2k, self.stored_ed2k
        )
    }
}

impl std::error::Error for ContentChanged {}

impl FileIndexer {
    /// The refusal for a shared root whose approval no longer matches what
    /// sits at the path: another drive under the same letter or mount point,
    /// or the folder swapped for a link to somewhere else. Uploads already
    /// refused such a root, but discovery walked it, so whatever had taken its
    /// place was hashed and announced before anything was asked. Shaped like
    /// an unreachable root, so its existing rows are kept rather than
    /// reconciled away, and nothing new comes in until it is re-approved.
    ///
    /// `None`, walk it, while there is no registry: before startup installs
    /// one, and in tests that have not opted in. A missing root is left to the
    /// walk, which already treats it as unreachable. Blocking.
    pub fn refuse_unapproved_root(dir: &str) -> Option<DiscoveryResult> {
        // The registry is process-wide, so one test installing it for its own
        // roots made every other test's scratch folder unapproved. A test of
        // this check opts in on its own thread, under the registry's lock.
        #[cfg(test)]
        if !CHECK_APPROVAL.with(std::cell::Cell::get) {
            return None;
        }
        let registry = crate::security::filesystem::approved_roots().ok()?;
        let path = Path::new(dir);
        if std::fs::symlink_metadata(path).is_err() {
            return None;
        }
        let error = registry.verify_root(path).err()?;
        warn!("Not scanning shared folder {dir} until it is re-approved: {error}");
        Some(DiscoveryResult {
            partial: true,
            frontier_trimmed: true,
            ..DiscoveryResult::default()
        })
    }

    /// [`Self::discover_directory_page_in`], going on where a page ended early
    /// for want of room in its frontier rather than at the file cap. Such a
    /// page left the rest of a very large folder to a later scan, and unlike at
    /// the cap nothing said so. Each part is as bounded as a page is.
    pub fn discover_pages_in(
        root: &str,
        cursor: Option<&str>,
        scope: Option<&DiscoveryScope>,
    ) -> DiscoveryResult {
        let mut whole = Self::discover_directory_page_in(root, cursor, scope);
        while whole.truncated && !whole.frontier_trimmed && whole.files.len() < MAX_DISCOVERED_FILES {
            let Some(from) = whole.next_cursor.clone() else {
                break;
            };
            let next = Self::discover_directory_page_in(root, Some(&from), scope);
            // The folder went away in between, or the walk was stopped: what
            // was found stands, and a later scan goes on from here.
            if next.saw_nothing() || next.next_cursor.as_ref().is_some_and(|end| *end <= from) {
                break;
            }
            whole.files.extend(next.files);
            whole.unreadable.extend(next.unreadable);
            whole.truncated = next.truncated;
            whole.frontier_trimmed |= next.frontier_trimmed;
            whole.next_cursor = next.next_cursor;
            // A later part always omits what came before it, which here is not
            // missing: only the first part's own start counts.
            whole.partial = whole.truncated || whole.frontier_trimmed || cursor.is_some();
        }
        whole
    }

    /// [`Self::discover_pages_in`] for a shared root, refused while
    /// the root is not approved; see [`Self::refuse_unapproved_root`].
    pub fn discover_root_page_in(
        root: &str,
        cursor: Option<&str>,
        scope: Option<&DiscoveryScope>,
    ) -> DiscoveryResult {
        Self::refuse_unapproved_root(root)
            .unwrap_or_else(|| Self::discover_pages_in(root, cursor, scope))
    }

    /// Resolve one event path under `roots` the way a full walk of its root
    /// would see it. Blocking.
    ///
    /// The walk's refusals are applied to every directory between the root and
    /// the path, not only to the path: an event inside a recycle bin or a
    /// junction names an ordinary-looking file whose parent the full walk never
    /// enters.
    pub fn discover_scoped_path(
        roots: &[String],
        scopes: &DiscoveryScopes,
        path: &Path,
    ) -> ScopedDiscovery {
        // Event paths are the watched root joined with the changed name, but
        // paths queued by a share are spelled for display (no `\\?\`, the
        // case the user picked), so the root is matched the way
        // `path_within_dir` compares and the path re-spelled under it.
        let Some(root) = innermost_root(roots, &path.to_string_lossy()) else {
            return ScopedDiscovery::Skip;
        };
        // Neither found nor removed: an unapproved root is unreachable until
        // re-approved, as for a full pass.
        if Self::refuse_unapproved_root(&root.to_string_lossy()).is_some() {
            return ScopedDiscovery::Skip;
        }
        let below = components_below(root, path);
        let respelled = if below.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(&below)
        };
        let path = respelled.as_path();
        let scope = scopes.for_root(&root.to_string_lossy());
        // The root is walked as a full pass walks it. The refusals below are
        // for what lies inside it: a drive root is hidden and system, and an
        // allowlist names entries under the root, never the root itself.
        if path == root {
            let result = Self::discover_directory_page_in(&path.to_string_lossy(), None, scope);
            return ScopedDiscovery::Found {
                partial: result.partial || !result.unreadable.is_empty(),
                files: result.files,
            };
        }
        if private_receive_dir_on_the_way(&below)
            || crate::sharing::cloud::holds_folder(root)
            || crate::sharing::feed_downloads::walk_passes_feeds_dir(root, path)
            || crate::sharing::room_library::holds(path)
            || is_excluded_share_location(path)
        {
            return ScopedDiscovery::Removed;
        }
        let key = normalize_path_key(&path.to_string_lossy());
        // Gone from a folder that is there. With the folder itself gone its
        // drive is, and its files are offline rather than deleted.
        let gone = || {
            if std::fs::metadata(root).is_ok() {
                ScopedDiscovery::Removed
            } else {
                ScopedDiscovery::Skip
            }
        };
        let skips = |at: &Path, metadata: &std::fs::Metadata| {
            metadata.is_symlink()
                || walk_skips_metadata(metadata)
                || crate::sharing::cloud::holds(metadata)
                || (is_hidden(metadata)
                    && !scope.is_some_and(|scope| scope.names(&normalize_path_key(&at.to_string_lossy()))))
        };
        for ancestor in path.ancestors().skip(1) {
            if ancestor == root || !ancestor.starts_with(root) {
                break;
            }
            match std::fs::symlink_metadata(ancestor) {
                Ok(metadata) if skips(ancestor, &metadata) => {
                    return ScopedDiscovery::Removed;
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return gone(),
                Err(_) => return ScopedDiscovery::Skip,
            }
        }
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return gone(),
            Err(_) => return ScopedDiscovery::Skip,
        };
        if skips(path, &metadata) || is_online_only(&metadata) {
            return ScopedDiscovery::Removed;
        }
        if metadata.is_dir() {
            let private = path
                .file_name()
                .is_some_and(|name| crate::sharing::is_private_receive_dir_name(&name.to_string_lossy()));
            if private || scope.is_some_and(|scope| !scope.admits_dir(&key)) {
                return ScopedDiscovery::Removed;
            }
            // A download folder's `Feeds` holds nothing shared but the
            // folders of feeds that share their files.
            if crate::sharing::feed_downloads::is_feeds_dir(path) {
                let mut partial = false;
                let mut files = Vec::new();
                for dir in crate::sharing::feed_downloads::sharing_dirs_in(path) {
                    let result = Self::discover_directory_page_in(&dir.to_string_lossy(), None, scope);
                    partial |= result.partial || !result.unreadable.is_empty();
                    files.extend(result.files);
                }
                return ScopedDiscovery::Found { partial, files };
            }
            let result = Self::discover_directory_page_in(&path.to_string_lossy(), None, scope);
            return ScopedDiscovery::Found {
                partial: result.partial || !result.unreadable.is_empty(),
                files: result.files,
            };
        }
        if !metadata.is_file()
            || is_excluded_share_file_name(path)
            || scope.is_some_and(|scope| !scope.admits_file(&key))
        {
            return ScopedDiscovery::Removed;
        }
        match Self::discover_file(path) {
            Ok(info) if !shareable_size(info.size) => ScopedDiscovery::Removed,
            Ok(info) => ScopedDiscovery::Found {
                files: vec![info],
                partial: false,
            },
            Err(error) => {
                warn!("Failed to discover {}: {error}", path.display());
                ScopedDiscovery::Skip
            }
        }
    }

    /// Discover one deterministic page of a directory -- metadata only, no
    /// hashing. Files are returned with empty hash/aich_hash so they can be
    /// shown in the UI immediately, under a temporary id from the path until
    /// their real ED2K hash is computed. The indexer keeps a bounded, globally
    /// sorted page in memory. Cursor pages advance strictly forward; once the
    /// end is reached, a later scan resets to the beginning.
    ///
    /// `scope` limits the walk for a folder shared with only some of its
    /// contents. A scoped page is still the whole of what the folder offers,
    /// so it reconciles like any other.
    pub fn discover_directory_page_in(
        dir: &str,
        cursor: Option<&str>,
        scope: Option<&DiscoveryScope>,
    ) -> DiscoveryResult {
        let mut files = Vec::new();
        let mut truncated = false;
        let mut saw_before_cursor = false;
        let path = Path::new(dir);

        if !path.exists() || !path.is_dir() {
            warn!("Directory does not exist or is not a directory: {dir}");
            // `partial` so a folder that is temporarily unreachable (an
            // unmounted drive) is never treated as an authoritative empty
            // listing that reconciliation would delete every row against, and
            // `frontier_trimmed` so it cannot finish a paged cycle either.
            return DiscoveryResult {
                files,
                truncated: false,
                partial: true,
                frontier_trimmed: true,
                next_cursor: None,
                unreadable: Vec::new(),
            };
        }

        // Defense in depth: if a parent of the Ember data dir was somehow
        // shared, never walk into it (config, identity, known.met, …).
        let data_dir = crate::storage::paths::resolve_data_dir();
        let data_canon = data_dir.canonicalize().unwrap_or(data_dir);
        let root_canon = path.canonicalize().ok();
        // A folder in a room's library is the room's alone, however it came to
        // be listed as shared.
        if crate::sharing::room_library::holds(path)
            || root_canon.as_deref().is_some_and(crate::sharing::room_library::holds)
        {
            warn!("Refusing to discover a folder in a room library: {dir}");
            return DiscoveryResult {
                files,
                truncated: false,
                partial: true,
                frontier_trimmed: true,
                next_cursor: None,
                unreadable: Vec::new(),
            };
        }
        if let Some(root_canon) = root_canon {
            if root_canon == data_canon || root_canon.starts_with(&data_canon) {
                warn!("Refusing to discover the application data directory: {dir}");
                // `partial`: this is a refusal, not an authoritative empty
                // listing, so nothing should be reconciled away because of it.
                return DiscoveryResult {
                    files,
                    truncated: false,
                    partial: true,
                    frontier_trimmed: true,
                    next_cursor: None,
                    unreadable: Vec::new(),
                };
            }
        }

        info!("Discovering files in: {dir}");

        // A recursive walker's sort orders siblings, not the complete DFS
        // traversal: on Windows `a\\child` may arrive before sibling `a0`, even
        // though `a0` sorts first by our cursor key. That is why this is a
        // best-first directory queue rather than `walkdir` (a dependency this
        // tree no longer carries, for the same reason) — it produces a globally
        // ordered stream, which is what makes an early page cutoff safe without
        // dropping files between cursor pages.
        //
        // Ordered like a min-heap but bounded from the top: at the frontier cap
        // the largest key is the one let go, so what stays is always the
        // smallest keys seen, and `dropped_floor` marks where the first gap
        // begins. Nothing at or past it is emitted, so a page never skips an
        // entry it should have listed; it ends just before, truncated, and the
        // next page resumes from its cursor. Stopping the read at the cap
        // instead lost every entry of a 200k+ folder past the cap, on every
        // page, for good, and marked each such page trimmed, so the paged
        // cycle that removes deleted files could never complete.
        let mut pending: BTreeMap<String, (std::path::PathBuf, bool)> = BTreeMap::new();
        let mut dropped_floor: Option<String> = None;
        // A root that exists but cannot be listed (a network share dropping,
        // access revoked) is as unreachable as a missing one.
        if let Err(error) = std::fs::read_dir(path) {
            warn!("Failed to read shared directory {dir}: {error}");
            return DiscoveryResult {
                files,
                truncated: false,
                partial: true,
                frontier_trimmed: true,
                next_cursor: None,
                unreadable: Vec::new(),
            };
        }

        // A complete listing with nothing in it, so what was listed goes.
        #[cfg(target_os = "windows")]
        if crate::sharing::cloud::holds_folder(path) {
            let count = match std::fs::symlink_metadata(path) {
                Ok(metadata) if crate::sharing::cloud::asking() => local_files_in(path, &metadata),
                _ => 0,
            };
            info!("Left out {dir}, which OneDrive or a similar program syncs");
            crate::sharing::cloud::note_left_out(dir, count, false);
            online_only_seen().lock().remove(&normalize_path_key(dir));
            return DiscoveryResult::default();
        }

        let online_only = std::cell::RefCell::new(Vec::<String>::new());
        // What `sharing::cloud` leaves out, each with how many files it is.
        let in_cloud = std::cell::RefCell::new(Vec::<(String, usize)>::new());

        // Returns false when `directory` cannot be listed.
        let enqueue_children = |directory: &Path,
                                pending: &mut BTreeMap<String, (std::path::PathBuf, bool)>,
                                dropped_floor: &mut Option<String>,
                                saw_before_cursor: &mut bool,
                                unreadable: &mut Vec<String>|
         -> bool {
            let entries = match std::fs::read_dir(directory) {
                Ok(entries) => entries,
                Err(error) => {
                    warn!(
                        "Failed to read shared directory {}: {error}",
                        directory.display()
                    );
                    return false;
                }
            };
            for entry in entries {
                if walk_stopped() {
                    return true;
                }
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        // Nothing more comes after an error, so the rest of
                        // the folder went unseen.
                        warn!("Failed to enumerate {}: {error}", directory.display());
                        unreadable.push(directory.to_string_lossy().into_owned());
                        continue;
                    }
                };
                let entry_path = entry.path();
                let file_type = match entry.file_type() {
                    Ok(file_type) => file_type,
                    Err(error) => {
                        warn!("Failed to inspect {}: {error}", entry_path.display());
                        if may_still_be_there(&entry_path, &error) {
                            unreadable.push(entry_path.to_string_lossy().into_owned());
                        }
                        continue;
                    }
                };
                if file_type.is_symlink() {
                    continue;
                }
                #[cfg(target_os = "windows")]
                {
                    if let Ok(metadata) = entry.metadata() {
                        let hidden = is_hidden(&metadata);
                        let online = is_online_only(&metadata);
                        if walk_skips_metadata(&metadata) {
                            continue;
                        }
                        let cloud = crate::sharing::cloud::holds(&metadata);
                        if hidden || online || cloud {
                            let key = normalize_path_key(&entry_path.to_string_lossy());
                            if hidden && !scope.is_some_and(|scope| scope.names(&key)) {
                                continue;
                            }
                            if cloud {
                                let wanted = scope.is_none_or(|scope| {
                                    if file_type.is_dir() { scope.admits_dir(&key) } else { scope.admits_file(&key) }
                                });
                                if wanted
                                    && crate::sharing::cloud::asking()
                                    && cursor.is_none_or(|value| key.as_str() > value)
                                {
                                    let count = local_files_in(&entry_path, &metadata);
                                    in_cloud.borrow_mut().push((key, count));
                                }
                                continue;
                            }
                            if online {
                                if scope.is_none_or(|scope| scope.admits_file(&key))
                                    && cursor.is_none_or(|value| key.as_str() > value)
                                    && !is_excluded_share_file_name(&entry_path)
                                {
                                    online_only.borrow_mut().push(key);
                                }
                                continue;
                            }
                        }
                    }
                }
                if file_type.is_dir() {
                    let dir_name = entry.file_name().to_string_lossy().into_owned();
                    if crate::sharing::is_index_skip_dir_name(&dir_name)
                        || crate::sharing::is_private_receive_dir_name(&dir_name)
                    {
                        continue;
                    }
                    // A download folder's `Feeds` is entered for the folders of
                    // feeds that share their files, and no further.
                    let dirs = if crate::sharing::feed_downloads::is_feeds_dir(&entry_path) {
                        crate::sharing::feed_downloads::sharing_dirs_in(&entry_path)
                    } else {
                        vec![entry_path]
                    };
                    for entry_path in dirs {
                        let mut key = normalize_path_key(&entry_path.to_string_lossy());
                        if scope.is_some_and(|scope| !scope.admits_dir(&key)) {
                            continue;
                        }
                        if crate::sharing::room_library::holds(&entry_path) {
                            continue;
                        }
                        if let Ok(canonical) = entry_path.canonicalize() {
                            if canonical == data_canon
                                || canonical.starts_with(&data_canon)
                                || crate::sharing::room_library::holds(&canonical)
                            {
                                continue;
                            }
                        }
                        key.push(std::path::MAIN_SEPARATOR);
                        // Skipped here rather than when popped: queued, entries
                        // before the cursor took frontier room on every resumed
                        // page, crowding out the ones the page resumed for.
                        if cursor.is_some_and(|value| subtree_sorts_before_cursor(&key, value)) {
                            *saw_before_cursor = true;
                            continue;
                        }
                        insert_bounded(pending, dropped_floor, key, entry_path, true);
                    }
                } else if file_type.is_file() {
                    let key = normalize_path_key(&entry_path.to_string_lossy());
                    if scope.is_some_and(|scope| !scope.admits_file(&key)) {
                        continue;
                    }
                    if cursor.is_some_and(|value| key.as_str() <= value) {
                        *saw_before_cursor = true;
                        continue;
                    }
                    insert_bounded(pending, dropped_floor, key, entry_path, false);
                }
            }
            true
        };
        let mut unreadable = Vec::new();
        let mut frontier_trimmed = !enqueue_children(
            path,
            &mut pending,
            &mut dropped_floor,
            &mut saw_before_cursor,
            &mut unreadable,
        );
        let mut stopped_at_gap = false;
        // The last entry this page dealt with, emitted or not. Where a page
        // stops at the gap, its cursor: an emitted file alone cannot be, as a
        // run of entries that emit nothing (empty folders, zero-byte files)
        // longer than the frontier would end every page before its first
        // file, and with no cursor each scan restarted and stopped there.
        let mut last_processed: Option<String> = None;

        while let Some((key, (entry_path, is_directory))) = pending.pop_first() {
            if walk_stopped() {
                break;
            }
            if dropped_floor.as_ref().is_some_and(|floor| key >= *floor) {
                stopped_at_gap = true;
                break;
            }
            if is_directory {
                // A full page cannot take more files, so descending further only
                // grows the frontier. Stop and report the cap: the next scan
                // resumes from the cursor and picks these directories up there.
                if files.len() >= MAX_DISCOVERED_FILES {
                    truncated = true;
                    break;
                }
                // Everything under it sorts before the cursor, so the page
                // could only discard it after reading the directory.
                if cursor.is_some_and(|value| subtree_sorts_before_cursor(&key, value)) {
                    saw_before_cursor = true;
                    continue;
                }
                if !enqueue_children(
                    &entry_path,
                    &mut pending,
                    &mut dropped_floor,
                    &mut saw_before_cursor,
                    &mut unreadable,
                ) {
                    unreadable.push(entry_path.to_string_lossy().into_owned());
                }
                last_processed = Some(key);
                continue;
            }
            if is_excluded_share_file_name(&entry_path) {
                last_processed = Some(key);
                continue;
            }
            // Decided on the key the entry was queued under, before any stat:
            // testing after `discover_file` re-stated every file ahead of the
            // cursor on every page.
            if cursor.is_some_and(|value| key.as_str() <= value) {
                // Never mix paths before the current cursor into this page:
                // doing so makes the persisted cursor move backward and cycles
                // pages. Keep the page partial so callers preserve prior index
                // rows until the cursor explicitly resets after the end of the
                // traversal.
                saw_before_cursor = true;
                continue;
            }
            if files.len() >= MAX_DISCOVERED_FILES {
                // The priority queue guarantees this is the next global path
                // after the returned page.
                truncated = true;
                break;
            }
            match Self::discover_file(&entry_path) {
                Ok(info) if !shareable_size(info.size) => {}
                Ok(info) => {
                    debug!("Discovered: {}", info.name);
                    files.push(info);
                }
                Err(error) => {
                    warn!("Failed to discover {}: {error}", entry_path.display());
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| may_still_be_there(&entry_path, error))
                    {
                        unreadable.push(entry_path.to_string_lossy().into_owned());
                    }
                }
            }
            last_processed = Some(key);
        }
        if walk_stopped() {
            info!("Stopped listing {dir}");
            return DiscoveryResult {
                partial: true,
                frontier_trimmed: true,
                ..DiscoveryResult::default()
            };
        }
        // Emptied without reaching the gap: everything kept emitted nothing
        // (empty folders, excluded names), and what was let go is still
        // unvisited. Not a complete listing.
        if pending.is_empty() && dropped_floor.is_some() && !truncated {
            stopped_at_gap = true;
        }

        // A non-initial page necessarily omits every entry before its cursor,
        // so it can never be reconciled against — but that is not the cap being
        // hit, and only the cap should advance the cursor or warn the user.
        // Conflating them made every resumed page claim truncation, which both
        // pinned the "only the first N files were indexed" banner on ordinary
        // reloads and re-published a cursor for the page that finished the
        // folder, costing an extra full re-walk before the cursor could reset.
        // A trimmed frontier also means entries were never visited, so the page
        // is not an authoritative listing of the folder either.
        if stopped_at_gap {
            if last_processed.is_none() {
                // No cursor to resume from: fall back to what a full frontier
                // always meant, a page that settles nothing.
                frontier_trimmed = true;
            } else {
                truncated = true;
            }
            warn!(
                "Discovery in {dir} held more than {MAX_PENDING_FRONTIER} pending entries; \
                 this page ends before the first one it had to let go"
            );
        }
        let partial = truncated || frontier_trimmed || (cursor.is_some() && saw_before_cursor);
        let next_cursor = if stopped_at_gap {
            last_processed
        } else {
            truncated
                .then(|| files.last().map(|file| normalize_path_key(&file.path)))
                .flatten()
        };
        if truncated && !stopped_at_gap {
            warn!(
                "Discovery page in {dir} reached file cap {MAX_DISCOVERED_FILES}; a later scan resumes after {}",
                next_cursor.as_deref().unwrap_or_default()
            );
        }
        info!("Discovered {} files from {dir}", files.len());
        {
            let mut seen = online_only_seen().lock();
            let key = normalize_path_key(dir);
            // A resumed page adds to what the ones before it left out.
            // What lies past this page's end is counted by the next.
            let before = seen.remove(&key).filter(|_| cursor.is_some()).unwrap_or(0);
            let on_page = |key: &&String| next_cursor.as_ref().is_none_or(|end| *key <= end);
            let count = before + online_only.borrow().iter().filter(on_page).count();
            if count > 0 {
                info!("Left out {count} files in {dir} that are not on this computer");
                seen.insert(key, count);
            }
        }
        {
            let on_page = |key: &str| next_cursor.as_deref().is_none_or(|end| key <= end);
            let count = in_cloud.borrow().iter().filter(|(key, _)| on_page(key)).map(|(_, count)| count).sum();
            crate::sharing::cloud::note_left_out(dir, count, cursor.is_some());
        }
        DiscoveryResult {
            files,
            truncated,
            partial,
            frontier_trimmed,
            next_cursor,
            unreadable,
        }
    }

    /// Count the files discovery would find under `roots`, and their bytes,
    /// without building a page of them: the share picker's preview of what a
    /// share is about to offer. Walks by the same rules as
    /// [`Self::discover_directory_page`] so the preview agrees with the scan;
    /// order does not matter for a count, so a plain stack replaces the sorted
    /// queue. Roots nested inside another root are counted once.
    ///
    /// Stops early — reporting what it has, with `complete` false — when
    /// `cancel` is set, `deadline` passes, or [`MAX_MEASURED_ENTRIES`] entries
    /// have been looked at. Unreadable folders are skipped the way discovery
    /// skips them, so they do not make a count incomplete.
    pub fn measure_directories(
        roots: &[std::path::PathBuf],
        deadline: std::time::Instant,
        cancel: &AtomicBool,
    ) -> DirectoryMeasure {
        use std::sync::atomic::Ordering;

        let data_canon = canonical_data_dir();
        let mut measure = DirectoryMeasure {
            complete: true,
            ..DirectoryMeasure::default()
        };
        let mut unique: Vec<&std::path::PathBuf> = Vec::new();
        for root in roots {
            if roots.iter().any(|other| other != root && root.starts_with(other)) {
                continue;
            }
            if !unique.contains(&root) {
                unique.push(root);
            }
        }

        let mut stack: Vec<std::path::PathBuf> = Vec::new();
        for root in unique {
            if is_excluded_share_location(root) || !root.is_dir() {
                continue;
            }
            stack.push(root.clone());
        }

        let mut visited: u64 = 0;
        while let Some(directory) = stack.pop() {
            let entries = match std::fs::read_dir(&directory) {
                Ok(entries) => entries,
                Err(_) => continue,
            };
            for entry in entries {
                visited += 1;
                // Checked every few hundred entries rather than on each one:
                // `Instant::now` is a syscall on some platforms.
                if visited.is_multiple_of(256)
                    && (cancel.load(Ordering::Relaxed) || std::time::Instant::now() >= deadline)
                {
                    measure.complete = false;
                    return measure;
                }
                if visited > MAX_MEASURED_ENTRIES || stack.len() >= MAX_PENDING_FRONTIER {
                    measure.complete = false;
                    return measure;
                }
                let Ok(entry) = entry else { continue };
                let Ok(file_type) = entry.file_type() else { continue };
                if file_type.is_symlink() {
                    continue;
                }
                let metadata = entry.metadata().ok();
                if metadata
                    .as_ref()
                    .is_some_and(|metadata| walk_skips_metadata(metadata) || is_hidden(metadata) || is_online_only(metadata))
                {
                    continue;
                }
                let entry_path = entry.path();
                if file_type.is_dir() {
                    let dir_name = entry.file_name().to_string_lossy().into_owned();
                    if crate::sharing::is_index_skip_dir_name(&dir_name)
                        || crate::sharing::is_private_receive_dir_name(&dir_name)
                        || crate::sharing::room_library::holds(&entry_path)
                    {
                        continue;
                    }
                    let dirs = if crate::sharing::feed_downloads::is_feeds_dir(&entry_path) {
                        crate::sharing::feed_downloads::sharing_dirs_in(&entry_path)
                    } else {
                        vec![entry_path]
                    };
                    for entry_path in dirs {
                        if let Ok(canonical) = entry_path.canonicalize() {
                            if canonical == data_canon || canonical.starts_with(data_canon) {
                                continue;
                            }
                        }
                        stack.push(entry_path);
                    }
                } else if file_type.is_file() {
                    if is_excluded_share_file_name(&entry_path)
                        || metadata.as_ref().is_some_and(|metadata| !shareable_size(metadata.len()))
                    {
                        continue;
                    }
                    measure.files += 1;
                    measure.bytes += metadata.map_or(0, |metadata| metadata.len());
                }
            }
        }
        measure
    }

    /// Collect file metadata WITHOUT hashing (instant).
    /// The file gets a temporary id derived from its path until hashing completes.
    pub fn discover_file(path: &Path) -> anyhow::Result<FileInfo> {
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.is_symlink() {
            anyhow::bail!("refusing to index symlink: {}", path.display());
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let extension = path
            .extension()
            .map(|e| e.to_string_lossy().to_string())
            .unwrap_or_default();
        let modified_at = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let folder = path
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let path_str = path.to_string_lossy().to_string();
        // Use the full path (not a 64-bit hash) so the temporary id is unique
        // per file. A hashed id can collide for two distinct paths, and
        // `remove_file_by_id` removes the first match — which could drop the
        // wrong pending entry during concurrent hashing.
        let temp_id = format!("pending:{path_str}");

        Ok(FileInfo {
            id: temp_id,
            name,
            path: path_str,
            size: metadata.len(),
            hash: String::new(),
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            extension,
            modified_at,
            priority: "normal".to_string(),
            requests: 0,
            accepted: 0,
            bytes_transferred: 0,
            alltime_requests: 0,
            alltime_accepted: 0,
            alltime_transferred: 0,
            complete_sources: 0,
            folder,
            shared: true,
            // Newly discovered files are public. Any persisted friends-only
            // restriction is reapplied from known.met once the hash is known.
            friends_only: false,
            shared_kad: false,
            shared_ed2k: false,
            shared_ember: false,
        })
    }

    /// Computes ed2k, AICH, part hashes, and ember
    /// BLAKE3 (plus size/mtime) in a single pass for `known.met`.
    ///
    /// Bytes read are added to `progress` as they land, which is how the scan
    /// tells a large file on a slow drive from a read that has stopped.
    pub fn hash_file_cancellable(
        path: &Path,
        cancelled: &AtomicBool,
        progress: &AtomicU64,
    ) -> anyhow::Result<(String, String, Vec<[u8; 16]>, String, u64, i64)> {
        let before = std::fs::symlink_metadata(path)?;
        if before.is_symlink() {
            anyhow::bail!("refusing to hash symlink: {}", path.display());
        }
        refuse_online_only(path, &before)?;
        let before_modified = before.modified().ok();
        let (ed2k, aich, part_hashes, ember) =
            hash_file_combined_cancellable(path, cancelled, progress)?;
        let after = std::fs::symlink_metadata(path)?;
        let after_modified = after.modified().ok();
        if before.len() != after.len() || before_modified != after_modified {
            anyhow::bail!("file changed while hashing: {}", path.display());
        }
        let modified_at = after_modified
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0);
        Ok((ed2k, aich, part_hashes, ember, after.len(), modified_at))
    }

    /// Compute only the digests a record is actually missing, carrying forward
    /// the ed2k hash — and, when it is not the thing being recovered, the AICH
    /// root — that `known.met` already holds.
    ///
    /// Same shape and same guarantees as [`Self::hash_file_cancellable`] — the
    /// symlink refusal and the size/mtime check on both sides of the read are
    /// identical — so callers can swap between them per file.
    ///
    /// Two routes, because the cheap one cannot answer for AICH:
    ///
    /// - Digest only. BLAKE3 alone, which runs several times faster than a
    ///   pass that also drives MD4 and SHA-1 (measured at 5.6 GB/s against
    ///   618 MB/s), so a library whose records are otherwise complete is
    ///   limited by the drive rather than the CPU.
    /// - Anything involving AICH. The leaf hashes only exist as a by-product of
    ///   a pass that walks the file in blocks, so this takes the shared
    ///   single-pass reader and asks it for exactly what is missing. It costs
    ///   the ed2k MD4 whether or not we need it, which buys something back:
    ///   see the cross-check below.
    ///
    /// The AICH route returns the part hashes it computed. A record carrying an
    /// ed2k hash does *not* imply it carries them: the reconcile writes an empty
    /// list rather than re-read a file on the network task, and `known.met`
    /// clears a stored list whose length stopped describing the file. Since
    /// `resolve_from_known` sends every matched record here rather than to the
    /// full pass, this is the only pass that opens these files, and the list is
    /// a by-product of the MD4 it runs anyway — so dropping it would strand
    /// those records with no hashset for `OP_HASHSETREQUEST`. The cross-check
    /// below has already proved the list describes the id it is filed under.
    ///
    /// The digest-only route returns an empty list because it computes no MD4 to
    /// derive one from. `fresh_part_hash_handoff` reads empty as "nothing new to
    /// hand over" rather than as an erasure.
    ///
    /// What the digest-only route gives up is that the full pass would have
    /// recomputed the MD4 and noticed a file whose contents changed without its
    /// size or mtime moving. That is not a protection being removed so much as
    /// one that was never offered: every file this scan *doesn't* queue is
    /// accepted on the strength of the same path+size+mtime match, by
    /// `resolve_from_known`.
    ///
    /// The AICH route does not get to make that trade, and must not. Its output
    /// is served to peers as recovery data for bytes they got from us, so a root
    /// computed over contents that no longer match the id it is filed under
    /// would be worse than no root at all — it would point a downloader's repair
    /// at the wrong bytes. Since the MD4 is already running, the recomputed ed2k
    /// is compared against the stored one and a mismatch fails the file rather
    /// than recording anything. The caller leaves it for next time.
    ///
    /// Every digest it does not compute is carried forward from the record,
    /// never returned empty. The caller assigns this tuple straight onto an
    /// index row — `updated_file.ember_file_hash = ember_file_hash` — so a
    /// field left blank because it was not asked for would read as an erasure
    /// and withdraw a digest the record already had.
    pub fn hash_file_top_up_cancellable(
        path: &Path,
        known_ed2k: String,
        known_aich: String,
        known_ember: String,
        want: crate::network::ed2k::hash::WantedDigests,
        cancelled: &AtomicBool,
        progress: &AtomicU64,
    ) -> anyhow::Result<(String, String, Vec<[u8; 16]>, String, u64, i64)> {
        let before = std::fs::symlink_metadata(path)?;
        if before.is_symlink() {
            anyhow::bail!("refusing to hash symlink: {}", path.display());
        }
        refuse_online_only(path, &before)?;
        let before_modified = before.modified().ok();

        let (aich, ember, part_hashes) = if want.aich {
            let mut file = std::fs::File::open(path)?;
            let digests = crate::network::ed2k::hash::hash_open_file_digests_tracked(
                &mut file, want, cancelled, progress,
            )?;
            if digests.ed2k != known_ed2k {
                // Nothing is recorded against the old id, but the file is not
                // left advertising it either: the caller gets what the bytes
                // actually are, and the size and time they were read at.
                let after = std::fs::symlink_metadata(path)?;
                let after_modified = after.modified().ok();
                if before.len() != after.len() || before_modified != after_modified {
                    anyhow::bail!("file changed while hashing: {}", path.display());
                }
                return Err(anyhow::Error::new(ContentChanged {
                    path: path.display().to_string(),
                    stored_ed2k: known_ed2k,
                    ed2k: digests.ed2k,
                    aich: digests.aich.map(hex::encode).unwrap_or_default(),
                    ember: digests.ember.map(hex::encode),
                    part_hashes: digests.part_hashes,
                    size: after.len(),
                    modified_at: after_modified
                        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|duration| duration.as_secs() as i64)
                        .unwrap_or(0),
                }));
            }
            (
                digests.aich.map(hex::encode).unwrap_or(known_aich),
                digests.ember.map(hex::encode).unwrap_or(known_ember),
                digests.part_hashes,
            )
        } else {
            (
                known_aich,
                crate::network::ed2k::hash::blake3_file_cancellable(path, cancelled, progress)?,
                Vec::new(),
            )
        };

        let after = std::fs::symlink_metadata(path)?;
        let after_modified = after.modified().ok();
        if before.len() != after.len() || before_modified != after_modified {
            anyhow::bail!("file changed while hashing: {}", path.display());
        }
        let modified_at = after_modified
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0);
        Ok((
            known_ed2k,
            aich,
            part_hashes,
            ember,
            after.len(),
            modified_at,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shared folder deleted from the volume it was approved on, while that
    /// volume is there, is gone; one that is there, or on a drive that is not,
    /// is not.
    #[test]
    fn a_folder_is_gone_only_from_its_own_volume_while_it_is_there() {
        let base = std::env::temp_dir().join(format!("ember-gone-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let base = base.canonicalize().unwrap();
        let serial_of = crate::security::filesystem::volume_serial;
        let volume = serial_of(&base).unwrap();
        let deleted = base.join("deleted");
        let recorded = |target: &Path, volume: u64| Some((target.to_path_buf(), volume));

        assert!(!folder_gone_from_recorded_volume(&base, recorded(&base, volume), serial_of));
        assert!(folder_gone_from_recorded_volume(&deleted, recorded(&deleted, volume), serial_of));
        assert!(
            !folder_gone_from_recorded_volume(&deleted, recorded(&deleted, volume ^ 1), serial_of),
            "another volume is where it was"
        );
        assert!(!folder_gone_from_recorded_volume(&deleted, None, serial_of), "nothing recorded");
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            !folder_gone_from_present_volume(&deleted),
            "a folder never approved has nothing recorded"
        );
        #[cfg(windows)]
        {
            let absent_drive = ('D'..='Z')
                .map(|letter| format!("{letter}:\\"))
                .find(|root| !Path::new(root).exists());
            if let Some(root) = absent_drive {
                let shared = Path::new(&root).join("Shared");
                assert!(!folder_gone_from_recorded_volume(&shared, recorded(&shared, volume), serial_of));
            }
        }
    }

    /// Volumes as a drive letter reused by another drive, and a junction to an
    /// unplugged drive, leave them: neither makes a shared folder look deleted.
    #[cfg(windows)]
    #[test]
    fn a_reused_drive_letter_or_dangling_junction_leaves_a_folder_offline() {
        use std::collections::HashMap;
        use std::io::{Error, ErrorKind};
        let volumes: HashMap<&Path, u64> = HashMap::from([
            (Path::new(r"E:\"), 0xB),
            (Path::new(r"C:\"), 0xC),
            (Path::new(r"C:\Media"), 0xC),
        ]);
        let serial_of = |path: &Path| {
            volumes
                .get(path)
                .copied()
                .ok_or_else(|| Error::from(ErrorKind::NotFound))
        };
        let on_drive_a = Some((std::path::PathBuf::from(r"E:\Music"), 0xA));
        assert!(
            !folder_gone_from_recorded_volume(Path::new(r"E:\Music"), on_drive_a, serial_of),
            "drive B took E: while drive A is away"
        );
        let on_drive_b = Some((std::path::PathBuf::from(r"E:\Music"), 0xB));
        assert!(
            folder_gone_from_recorded_volume(Path::new(r"E:\Music"), on_drive_b, serial_of),
            "deleted from drive B, which is there"
        );
        let through_junction = Some((std::path::PathBuf::from(r"F:\Movies"), 0xF));
        assert!(
            !folder_gone_from_recorded_volume(Path::new(r"C:\Media\Movies"), through_junction, serial_of),
            "C:\\Media leads to F:, which is unplugged"
        );
        let unreadable = |path: &Path| {
            if path == Path::new(r"E:\") {
                Err(Error::from(ErrorKind::PermissionDenied))
            } else {
                Err(Error::from(ErrorKind::NotFound))
            }
        };
        assert!(
            !folder_gone_from_recorded_volume(
                Path::new(r"E:\Music"),
                Some((std::path::PathBuf::from(r"E:\Music"), 0xB)),
                unreadable
            ),
            "a volume that cannot be read is not taken for there"
        );
    }

    /// A full frontier keeps the smallest keys, whatever order they arrive
    /// in, and remembers the smallest it let go: the walk stops there, so a
    /// page ends at a gap instead of skipping over it.
    #[test]
    fn a_full_frontier_keeps_the_smallest_keys_and_marks_the_gap() {
        let mut pending = BTreeMap::new();
        let mut floor = None;
        for i in (0..MAX_PENDING_FRONTIER).rev() {
            insert_bounded(&mut pending, &mut floor, format!("k{:07}", i + 10), "p".into(), false);
        }
        assert!(floor.is_none(), "nothing let go below the cap");

        let largest = format!("k{:07}", MAX_PENDING_FRONTIER - 1 + 10);
        insert_bounded(&mut pending, &mut floor, "k0000001".to_string(), "p".into(), false);
        assert_eq!(pending.len(), MAX_PENDING_FRONTIER);
        assert!(pending.contains_key("k0000001"), "a smaller key displaces the largest");
        assert!(!pending.contains_key(&largest));
        assert_eq!(floor.as_deref(), Some(largest.as_str()));

        insert_bounded(&mut pending, &mut floor, "z".to_string(), "p".into(), false);
        assert!(!pending.contains_key("z"), "a key past every queued one is let go itself");
        assert_eq!(floor.as_deref(), Some(largest.as_str()), "the floor is the smallest let go");
    }

    /// The digest the migration writes is what a download later verifies
    /// against, so the short-cut pass has to agree with the full one byte for
    /// byte. Everything else it returns is carried through from `known.met`
    /// unchanged. The digest-only route computes no part hashes; the AICH route
    /// runs the MD4 anyway, so it must hand back the same list the full pass
    /// produces — it is the only pass that reopens a record whose hashset was
    /// left empty.
    #[test]
    fn the_digest_only_pass_agrees_with_the_full_one() {
        let dir = std::env::temp_dir().join(format!(
            "ember-digest-only-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("sample.bin");

        // Over PARTSIZE, so the full pass produces real part hashes and the
        // contrast with the short-cut's empty list is meaningful.
        let size = crate::network::ed2k::hash::PARTSIZE as usize + 4096;
        let mut data = vec![0u8; size];
        let mut x: u32 = 0x9E37_79B9;
        for b in data.iter_mut() {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (x >> 24) as u8;
        }
        std::fs::write(&path, &data).expect("write sample");

        let flag = AtomicBool::new(false);
        let full_read = AtomicU64::new(0);
        let (ed2k, aich, parts, ember, full_size, full_mtime) =
            FileIndexer::hash_file_cancellable(&path, &flag, &full_read).expect("full pass");
        assert!(!parts.is_empty(), "a multi-part file has part hashes");

        let short_read = AtomicU64::new(0);
        let (short_ed2k, short_aich, short_parts, short_ember, short_size, short_mtime) =
            FileIndexer::hash_file_top_up_cancellable(
                &path,
                ed2k.clone(),
                aich.clone(),
                String::new(),
                crate::network::ed2k::hash::WantedDigests {
                    aich: false,
                    ember: true,
                },
                &flag,
                &short_read,
            )
            .expect("digest-only pass");

        // What the scan watches to tell a slow read from a stuck one, so both
        // readers have to report the whole file.
        assert_eq!(full_read.into_inner(), size as u64);
        assert_eq!(short_read.into_inner(), size as u64);

        assert_eq!(short_ember, ember, "the digest must match the full pass");
        assert_eq!(short_ed2k, ed2k);
        assert_eq!(short_aich, aich);
        assert_eq!(short_size, full_size);
        assert_eq!(short_mtime, full_mtime);
        assert!(
            short_parts.is_empty(),
            "part hashes stay on the known.met record rather than being recomputed"
        );

        // The AICH route is the one whose output is served to peers as repair
        // data, so it has to agree with the full pass too — and it recomputes
        // the ed2k in passing, which is what lets it refuse a file whose
        // contents no longer match the id they are filed under.
        let (aich_ed2k, recovered_aich, aich_parts, aich_ember, _, _) =
            FileIndexer::hash_file_top_up_cancellable(
                &path,
                ed2k.clone(),
                String::new(),
                String::new(),
                crate::network::ed2k::hash::WantedDigests {
                    aich: true,
                    ember: true,
                },
                &flag,
                &AtomicU64::new(0),
            )
            .expect("aich top-up pass");
        assert_eq!(
            recovered_aich, aich,
            "a recovered root must match the one the full pass computes"
        );
        assert_eq!(aich_ember, ember, "one read still answers for both");
        assert_eq!(aich_ed2k, ed2k);
        assert_eq!(
            aich_parts, parts,
            "the AICH route is the only pass that reopens a record left without \
             a hashset, and it computes these anyway — dropping them leaves \
             OP_HASHSETREQUEST with nothing to answer from"
        );

        // Filed under the wrong id, the root would point a downloader's repair
        // at the wrong bytes, so the mismatch fails the file rather than
        // recording anything.
        let wrong_id = "00".repeat(16);
        let refused = FileIndexer::hash_file_top_up_cancellable(
            &path,
            wrong_id,
            String::new(),
            String::new(),
            crate::network::ed2k::hash::WantedDigests {
                aich: true,
                ember: false,
            },
            &flag,
            &AtomicU64::new(0),
        );
        let refused = refused.expect_err(
            "an AICH root must never be recorded against contents that hash to something else",
        );
        // But what the bytes are comes back, so the row can stop advertising
        // an id they no longer have.
        let changed = refused
            .downcast_ref::<ContentChanged>()
            .expect("a mismatch reports the content it found");
        assert_eq!(changed.ed2k, ed2k);
        assert_eq!(changed.aich, aich);
        assert_eq!(changed.part_hashes, parts);
        assert_eq!(changed.ember, None, "not asked for, so not known");

        // A root recovered on its own must hand the stored digest back
        // untouched, not blank it. The scan consumer assigns this tuple
        // straight onto the row.
        let (_, _, _, carried_ember, _, _) = FileIndexer::hash_file_top_up_cancellable(
            &path,
            ed2k.clone(),
            String::new(),
            ember.clone(),
            crate::network::ed2k::hash::WantedDigests {
                aich: true,
                ember: false,
            },
            &flag,
            &AtomicU64::new(0),
        )
        .expect("aich-only top-up");
        assert_eq!(
            carried_ember, ember,
            "a digest that was not asked for must be carried forward, never returned empty"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Stopping a scan has to stop this pass too, mid-file, the same way the
    /// full one stops — on both routes, since they read the file by different
    /// paths and only one of them was ever exercised here.
    #[test]
    fn the_top_up_pass_honours_cancellation() {
        let dir = std::env::temp_dir().join(format!(
            "ember-digest-cancel-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("sample.bin");
        std::fs::write(&path, vec![7u8; 4 * 1024 * 1024]).expect("write sample");

        let flag = AtomicBool::new(true);
        for want in [
            crate::network::ed2k::hash::WantedDigests {
                aich: false,
                ember: true,
            },
            crate::network::ed2k::hash::WantedDigests {
                aich: true,
                ember: true,
            },
        ] {
            let result = FileIndexer::hash_file_top_up_cancellable(
                &path,
                "ab".repeat(16),
                "cd".repeat(20),
                String::new(),
                want,
                &flag,
                &AtomicU64::new(0),
            );
            assert!(
                result.is_err(),
                "{want:?}: an already-cancelled pass must not return a digest"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Outside the system temp folder: on Windows that sits under `AppData`,
    /// a component the share rules refuse.
    fn scratch_tree(label: &str) -> std::path::PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("ember-indexer-{label}-{:016x}", rand::random::<u64>()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn a_directory_is_skipped_only_when_the_cursor_is_past_all_of_it() {
        let sep = std::path::MAIN_SEPARATOR;
        let dir = format!("{sep}s{sep}a{sep}");
        assert!(subtree_sorts_before_cursor(&dir, &format!("{sep}s{sep}b")));
        assert!(
            !subtree_sorts_before_cursor(&dir, &format!("{sep}s{sep}a{sep}m.bin")),
            "a cursor inside the directory means part of it is still ahead"
        );
        assert!(!subtree_sorts_before_cursor(&dir, &format!("{sep}s{sep}0")));
    }

    /// A resumed page must still return exactly the files after its cursor,
    /// now that the cursor is tested before anything is stat'ed and whole
    /// directories behind it are never opened.
    #[test]
    fn a_resumed_page_lists_exactly_what_follows_its_cursor() {
        let root = scratch_tree("cursor");
        for rel in ["a/1.bin", "a/2.bin", "b/c/3.bin", "b/4.bin", "d.bin"] {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"x").unwrap();
        }
        let root_str = root.to_string_lossy().to_string();
        let full = FileIndexer::discover_directory_page_in(&root_str, None, None);
        let keys: Vec<String> = full.files.iter().map(|f| normalize_path_key(&f.path)).collect();
        assert_eq!(keys.len(), 5);
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted, "discovery is globally ordered");

        let resumed = FileIndexer::discover_directory_page_in(&root_str, Some(&keys[2]), None);
        let resumed_keys: Vec<String> =
            resumed.files.iter().map(|f| normalize_path_key(&f.path)).collect();
        assert_eq!(resumed_keys, keys[3..].to_vec());
        assert!(resumed.partial, "a resumed page omits its prefix");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A shared folder is walked only while it is the one approved: not a
    /// folder never approved, and not another folder put in an approved one's
    /// place, by the full walk or the watcher's. Refused, a page looks like an
    /// unreachable folder, so the rows already indexed stay.
    #[test]
    fn only_the_approved_folder_at_a_path_is_walked() {
        let _registry = crate::security::filesystem::test_registry_lock();
        let base = scratch_tree("approval");
        let data = base.join("data");
        let approved = base.join("approved");
        let other = base.join("other");
        for dir in [&data, &approved, &other] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(approved.join("a.bin"), b"x").unwrap();
        std::fs::write(other.join("b.bin"), b"x").unwrap();
        let approved_str = approved.to_string_lossy().into_owned();
        let other_str = other.to_string_lossy().into_owned();
        crate::security::filesystem::initialize_approved_roots(&data, std::slice::from_ref(&approved_str))
            .unwrap();
        CHECK_APPROVAL.with(|check| check.set(true));

        let page = FileIndexer::discover_root_page_in(&approved_str, None, None);
        assert_eq!(page.files.len(), 1, "the approved folder is walked");
        let refused = FileIndexer::discover_root_page_in(&other_str, None, None);
        assert!(refused.saw_nothing() && refused.partial, "never approved: {refused:?}");

        // Another folder put where the approved one was.
        std::fs::rename(&approved, base.join("approved-original")).unwrap();
        std::fs::create_dir_all(&approved).unwrap();
        std::fs::write(approved.join("stand-in.bin"), b"x").unwrap();
        let swapped = FileIndexer::discover_root_page_in(&approved_str, None, None);
        assert!(swapped.saw_nothing(), "a different folder at the path: {swapped:?}");
        let scoped = FileIndexer::discover_scoped_path(
            std::slice::from_ref(&approved_str),
            &DiscoveryScopes::default(),
            &approved.join("stand-in.bin"),
        );
        assert!(matches!(scoped, ScopedDiscovery::Skip), "the watcher's walk refuses it too: {scoped:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// More entries that yield no file (empty folders here) than the frontier
    /// holds, ahead of the only file. No page may claim to be the whole
    /// folder before reaching it, and each must resume past the last; one
    /// that ended with no cursor sent every scan back to the start.
    #[test]
    fn a_run_of_empty_entries_longer_than_the_frontier_is_paged_past() {
        let root = scratch_tree("gap");
        for i in 0..10 {
            std::fs::create_dir_all(root.join(format!("e{i}"))).unwrap();
        }
        std::fs::write(root.join("f.bin"), b"x").unwrap();
        let root_str = root.to_string_lossy().to_string();
        FRONTIER_CAP.with(|cap| cap.set(4));

        let mut cursor: Option<String> = None;
        let mut found = false;
        for _ in 0..10 {
            let page = FileIndexer::discover_directory_page_in(&root_str, cursor.as_deref(), None);
            if !page.files.is_empty() {
                assert!(page.files.iter().all(|f| f.path.ends_with("f.bin")));
                found = true;
                break;
            }
            assert!(page.partial, "a page short of the file is not the whole folder");
            let next = page.next_cursor.expect("a page that stops early says where to resume");
            assert!(cursor.as_ref().is_none_or(|previous| next > *previous), "pages move forward");
            cursor = Some(next);
        }
        FRONTIER_CAP.with(|cap| cap.set(MAX_PENDING_FRONTIER));
        assert!(found, "the file after the run is reached");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A folder too large for one frontier is listed in one go all the same,
    /// and then counts as listed whole.
    #[test]
    fn a_folder_larger_than_the_frontier_is_listed_to_its_end() {
        let root = scratch_tree("pages");
        for i in 0..10 {
            std::fs::write(root.join(format!("f{i}.bin")), b"x").unwrap();
        }
        let root_str = root.to_string_lossy().to_string();
        FRONTIER_CAP.with(|cap| cap.set(4));
        let whole = FileIndexer::discover_pages_in(&root_str, None, None);
        let resumed = FileIndexer::discover_pages_in(
            &root_str,
            Some(&normalize_path_key(&root.join("f3.bin").to_string_lossy())),
            None,
        );
        FRONTIER_CAP.with(|cap| cap.set(MAX_PENDING_FRONTIER));
        assert_eq!(whole.files.len(), 10);
        assert!(!whole.partial && whole.next_cursor.is_none());
        assert_eq!(resumed.files.len(), 6);
        assert!(resumed.partial, "what came before the cursor is not in it");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A walk that was stopped is not an empty folder.
    #[test]
    fn a_stopped_walk_has_seen_nothing() {
        let root = scratch_tree("stopped");
        std::fs::write(root.join("f.bin"), b"x").unwrap();
        let root_str = root.to_string_lossy().to_string();
        let stop = std::sync::Arc::new(AtomicBool::new(true));
        let page = stoppable(&stop, || FileIndexer::discover_pages_in(&root_str, None, None));
        assert!(page.saw_nothing() && page.partial);
        let page = FileIndexer::discover_pages_in(&root_str, None, None);
        assert_eq!(page.files.len(), 1, "and only that one is stopped");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A large folder whose drive goes away mid-cycle must not have its empty
    /// page read as the one that finished the folder, which would remove
    /// every row the earlier pages found.
    #[test]
    fn an_unreachable_folder_cannot_finish_a_paged_cycle() {
        let root = scratch_tree("unreachable");
        let root_str = root.to_string_lossy().to_string();
        let _ = std::fs::remove_dir_all(&root);
        let page = FileIndexer::discover_directory_page_in(&root_str, Some("x"), None);
        assert!(page.partial && page.frontier_trimmed && page.next_cursor.is_none());

        let mut cycles = crate::sharing::paged_cycle::PagedCycles::default();
        let indexed = vec![format!("{root_str}/a"), format!("{root_str}/b")];
        let first = crate::sharing::paged_cycle::PageFacts {
            cursor: None,
            next: Some("x".into()),
            frontier_trimmed: false,
        };
        cycles.note_page(&root_str, &first, || indexed.clone(), std::iter::once(indexed[0].as_str()));
        let gone = crate::sharing::paged_cycle::PageFacts {
            cursor: Some("x".into()),
            next: page.next_cursor,
            frontier_trimmed: page.frontier_trimmed,
        };
        assert!(cycles.note_page(&root_str, &gone, Vec::new, std::iter::empty()).is_none());
    }

    /// A subfolder that cannot be listed is reported rather than read as
    /// empty, and a rescan that meets one is not a listing to reconcile by.
    #[cfg(unix)]
    #[test]
    fn a_subfolder_that_cannot_be_listed_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch_tree("unlistable");
        let locked = root.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("a.bin"), b"x").unwrap();
        std::fs::write(root.join("b.bin"), b"x").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = std::fs::read_dir(&locked).is_ok();
        let root_str = root.to_string_lossy().to_string();
        let page = FileIndexer::discover_directory_page_in(&root_str, None, None);
        let scoped = FileIndexer::discover_scoped_path(
            std::slice::from_ref(&root_str),
            &DiscoveryScopes::default(),
            &root,
        );
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if !readable {
            assert_eq!(page.unreadable, vec![locked.to_string_lossy().to_string()]);
            assert!(!page.partial, "the rest of the page is still a full listing");
            assert!(matches!(scoped, ScopedDiscovery::Found { partial: true, .. }));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Only a file its folder no longer has is gone: a share that dropped
    /// answers "not found" for the file and for its folder alike.
    #[test]
    fn an_entry_is_gone_only_while_its_folder_answers() {
        use std::io::{Error, ErrorKind};
        let tree = scratch_tree("still-there");
        let not_found = Error::from(ErrorKind::NotFound);
        assert!(!may_still_be_there(&tree.join("deleted.bin"), &not_found));
        assert!(may_still_be_there(&tree.join("no-such-share").join("a.bin"), &not_found));
        assert!(may_still_be_there(&tree.join("locked.bin"), &Error::from(ErrorKind::PermissionDenied)));
        let _ = std::fs::remove_dir_all(&tree);
    }

    #[test]
    fn recently_written_files_are_left_to_settle() {
        let now = 1_000_000;
        assert!(still_settling(now, now));
        assert!(still_settling(now - SETTLE_PERIOD_SECS + 1, now));
        assert!(!still_settling(now - SETTLE_PERIOD_SECS, now));
        assert!(!still_settling(0, now), "an unknown mtime does not wait");
        assert!(
            !still_settling(now + 10 * 60, now),
            "a clock-skewed mtime must not defer a file for the length of the skew"
        );
    }

    #[test]
    fn scoped_discovery_resolves_files_folders_and_deletions() {
        let root = scratch_tree("scoped");
        let roots = vec![root.to_string_lossy().to_string()];
        let no_lists = DiscoveryScopes::default();
        let file = root.join("album").join("song.mp3");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"x").unwrap();
        std::fs::write(root.join("album").join("cover.jpg"), b"y").unwrap();

        match FileIndexer::discover_scoped_path(&roots, &no_lists, &file) {
            ScopedDiscovery::Found { files, partial } => {
                assert_eq!(files.len(), 1);
                assert!(!partial);
            }
            other => panic!("expected the file, got {other:?}"),
        }
        match FileIndexer::discover_scoped_path(&roots, &no_lists, &root.join("album")) {
            ScopedDiscovery::Found { files, .. } => assert_eq!(files.len(), 2),
            other => panic!("expected the folder's files, got {other:?}"),
        }
        assert!(matches!(
            FileIndexer::discover_scoped_path(&roots, &no_lists, &root.join("gone.mkv")),
            ScopedDiscovery::Removed
        ));
        let part = root.join("album").join("x.part");
        std::fs::write(&part, b"z").unwrap();
        assert!(matches!(
            FileIndexer::discover_scoped_path(&roots, &no_lists, &part),
            ScopedDiscovery::Removed
        ));
        assert!(
            matches!(
                FileIndexer::discover_scoped_path(&roots, &no_lists, Path::new("/elsewhere/a.mkv")),
                ScopedDiscovery::Skip
            ),
            "a path under no shared root is not ours to reconcile"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Chat attachments and room transfers land in folders inside the download
    /// folder that a walk of a share holding it never enters. An event there
    /// must not index what the walk refuses, nor may startup hydration bring
    /// such a record back; a share of the folder itself still offers it.
    #[test]
    fn private_receive_folders_are_refused_below_a_root_but_not_as_one() {
        let root = scratch_tree("private");
        let roots = vec![root.to_string_lossy().to_string()];
        let no_lists = DiscoveryScopes::default();
        let chat = root.join("x").join(crate::network::chat_attach::CHAT_FILES_DIR);
        let room = root.join(crate::network::ember::xfer::CHANNEL_FILES_DIR);
        for folder in [&chat, &room] {
            std::fs::create_dir_all(folder).unwrap();
            std::fs::write(folder.join("a.jpg"), b"x").unwrap();
        }

        for path in [chat.join("a.jpg"), chat.clone(), room.join("a.jpg"), room.clone()] {
            assert!(
                matches!(
                    FileIndexer::discover_scoped_path(&roots, &no_lists, &path),
                    ScopedDiscovery::Removed
                ),
                "{}",
                path.display()
            );
        }
        assert!(under_private_receive_dir(&roots, &chat.join("a.jpg")));
        assert!(!under_private_receive_dir(&roots, &root.join("x").join("a.jpg")));
        let page = FileIndexer::discover_directory_page_in(&roots[0], None, None);
        assert!(page.files.is_empty(), "{:?}", page.files);

        let shared_on_purpose = vec![roots[0].clone(), chat.to_string_lossy().to_string()];
        match FileIndexer::discover_scoped_path(&shared_on_purpose, &no_lists, &chat.join("a.jpg")) {
            ScopedDiscovery::Found { files, .. } => assert_eq!(files.len(), 1),
            other => panic!("a shared Chat Files folder offers its files, got {other:?}"),
        }
        match FileIndexer::discover_scoped_path(&shared_on_purpose, &no_lists, &chat) {
            ScopedDiscovery::Found { files, .. } => assert_eq!(files.len(), 1),
            other => panic!("a rescan of the shared folder walks it, got {other:?}"),
        }
        assert!(!under_private_receive_dir(&shared_on_purpose, &chat.join("a.jpg")));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A folder in a room's library is never walked for sharing: not below a
    /// shared folder, not on an event, not on hydration, and not even when it
    /// is listed as a shared folder itself, unlike the private receive
    /// folders above.
    /// Extended attributes share a bit with files that are only online, and any
    /// program may add them to a file that is here.
    #[cfg(target_os = "windows")]
    #[test]
    fn a_file_with_extended_attributes_is_not_online_only() {
        const ARCHIVE: u32 = 0x20;
        assert!(!attributes_say_online_only(ARCHIVE));
        assert!(!attributes_say_online_only(ARCHIVE | 0x4_0000), "extended attributes alone");
        assert!(attributes_say_online_only(ARCHIVE | 0x4_0000 | 0x400));
        assert!(attributes_say_online_only(ARCHIVE | 0x4_0000 | 0x1000));
        assert!(attributes_say_online_only(ARCHIVE | 0x40_0000));
        assert!(!attributes_say_online_only(ARCHIVE | 0x400), "synced, and here");
    }

    /// What the question about cloud files counts: files that would be listed.
    #[cfg(target_os = "windows")]
    #[test]
    fn files_in_a_cloud_folder_are_counted_as_a_walk_would_list_them() {
        let dir = std::env::temp_dir().join(format!("ember-cloud-files-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(dir.join("In").join(".ssh")).unwrap();
        for file in ["a.mkv", "In/b.mkv", "In/c.part", "In/.ssh/key.txt"] {
            std::fs::write(dir.join(file), b"x").unwrap();
        }
        std::fs::write(dir.join("empty.mkv"), b"").unwrap();
        let count = |path: &Path| local_files_in(path, &std::fs::symlink_metadata(path).unwrap());
        assert_eq!(count(&dir), 2);
        assert_eq!(count(&dir.join("a.mkv")), 1);
        assert_eq!(count(&dir.join("empty.mkv")), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn room_library_folders_are_never_walked_for_sharing() {
        let root = scratch_tree("room-library");
        let roots = vec![root.to_string_lossy().to_string()];
        let no_lists = DiscoveryScopes::default();
        let library = root.join("Kept");
        std::fs::create_dir_all(&library).unwrap();
        std::fs::write(library.join("a.jpg"), b"x").unwrap();
        std::fs::write(root.join("open.jpg"), b"x").unwrap();
        let channel = "5e1f0000000000000000000000000001";
        crate::sharing::room_library::set(
            channel,
            crate::sharing::room_library::RoomLibrary {
                open: true,
                folders: vec![library.to_string_lossy().to_string()],
            },
        );

        let page = FileIndexer::discover_directory_page_in(&roots[0], None, None);
        let names: Vec<&str> = page.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["open.jpg"]);
        for path in [library.join("a.jpg"), library.clone()] {
            assert!(matches!(
                FileIndexer::discover_scoped_path(&roots, &no_lists, &path),
                ScopedDiscovery::Removed
            ));
        }
        assert!(under_private_receive_dir(&roots, &library.join("a.jpg")));
        let listed = FileIndexer::discover_directory_page_in(&library.to_string_lossy(), None, None);
        assert!(listed.files.is_empty() && listed.partial, "refused, not an empty listing");

        crate::sharing::room_library::set(channel, crate::sharing::room_library::RoomLibrary::default());
        assert!(!under_private_receive_dir(&roots, &library.join("a.jpg")));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A share holding a download folder walks into its `Feeds` for the folder
    /// of a feed that shares its files, and for nothing else there.
    #[test]
    fn a_share_holding_feeds_reaches_only_a_sharing_feeds_folder() {
        use crate::sharing::feed_downloads as feeds;
        let _sharing = feeds::sharing_test_lock();
        let root = scratch_tree("feeds-share");
        let roots = vec![root.to_string_lossy().to_string()];
        let no_lists = DiscoveryScopes::default();
        let shared = format!("Shared {}", uuid::Uuid::new_v4());
        let dir = feeds::feeds_dir(&root);
        for folder in [shared.as_str(), "Private"] {
            std::fs::create_dir_all(dir.join(folder)).unwrap();
            std::fs::write(dir.join(folder).join("a.mp3"), b"x").unwrap();
        }
        feeds::mark_feeds_dir(&dir);
        let names = |files: &[crate::types::FileInfo]| {
            let mut paths: Vec<String> = files.iter().map(|file| file.path.clone()).collect();
            paths.sort();
            paths
        };

        let page = FileIndexer::discover_directory_page_in(&roots[0], None, None);
        assert!(page.files.is_empty(), "{:?}", page.files);

        feeds::set_sharing([shared.clone()]);
        let wanted = vec![dir.join(&shared).join("a.mp3").to_string_lossy().to_string()];
        let page = FileIndexer::discover_directory_page_in(&roots[0], None, None);
        assert_eq!(names(&page.files), wanted);
        match FileIndexer::discover_scoped_path(&roots, &no_lists, &dir) {
            ScopedDiscovery::Found { files, .. } => assert_eq!(names(&files), wanted),
            other => panic!("a rescan of Feeds finds the sharing feed's files, got {other:?}"),
        }
        assert!(!under_private_receive_dir(&roots, &dir.join(&shared).join("a.mp3")));
        assert!(under_private_receive_dir(&roots, &dir.join("Private").join("a.mp3")));
        assert!(matches!(
            FileIndexer::discover_scoped_path(&roots, &no_lists, &dir.join("Private").join("a.mp3")),
            ScopedDiscovery::Removed
        ));

        feeds::set_sharing([]);
        match FileIndexer::discover_scoped_path(&roots, &no_lists, &dir) {
            ScopedDiscovery::Found { files, .. } => assert!(files.is_empty(), "{files:?}"),
            other => panic!("a rescan of Feeds finds nothing once it stops sharing, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Roots are stored canonicalized (`\\?\C:\…` on Windows) while a share
    /// queues its paths spelled for display; the rescan must still find them,
    /// and record them under the root as stored.
    #[test]
    fn scoped_discovery_matches_a_display_spelled_path_to_its_stored_root() {
        let root = scratch_tree("spelling").canonicalize().unwrap();
        let roots = vec![root.to_string_lossy().to_string()];
        std::fs::write(root.join("song.mp3"), b"x").unwrap();
        let shown = std::path::PathBuf::from(crate::commands::share_browser::display_fs_path(&root));
        match FileIndexer::discover_scoped_path(&roots, &DiscoveryScopes::default(), &shown.join("song.mp3")) {
            ScopedDiscovery::Found { files, .. } => {
                assert_eq!(files.len(), 1);
                assert_eq!(Path::new(&files[0].path), root.join("song.mp3"));
            }
            other => panic!("expected the file, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    fn page_names(result: &DiscoveryResult) -> Vec<String> {
        let mut names: Vec<String> = result.files.iter().map(|f| f.name.clone()).collect();
        names.sort();
        names
    }

    #[test]
    fn a_partly_shared_folder_walks_only_its_allowlist() {
        let root = scratch_tree("allowlist");
        let key = |path: &Path| normalize_path_key(&path.to_string_lossy());
        std::fs::create_dir_all(root.join("sub").join("deep")).unwrap();
        std::fs::create_dir_all(root.join("other")).unwrap();
        for file in ["a.mp3", "b.mp3", "sub/c.mp3", "sub/deep/d.mp3", "other/e.mp3"] {
            std::fs::write(root.join(file), b"x").unwrap();
        }
        let root_str = root.to_string_lossy().to_string();

        // "Include subfolders" off: only the folder's own files that were picked.
        let own_files = DiscoveryScope::new(&[key(&root.join("a.mp3"))]);
        let page = FileIndexer::discover_directory_page_in(&root_str, None, Some(&own_files));
        assert_eq!(page_names(&page), ["a.mp3"]);
        assert!(!page.partial, "a scoped page is the whole of what the folder offers");

        // A dropped subfolder is offered whole, and the walk reaches it
        // through its parent without taking the parent's own files.
        let deep = DiscoveryScope::new(&[key(&root.join("sub").join("deep")), key(&root.join("b.mp3"))]);
        let page = FileIndexer::discover_directory_page_in(&root_str, None, Some(&deep));
        assert_eq!(page_names(&page), ["b.mp3", "d.mp3"]);

        let mut lists = std::collections::HashMap::new();
        lists.insert(key(&root), vec![key(&root.join("a.mp3"))]);
        let lists = DiscoveryScopes::new(&lists);
        let roots = vec![root_str.clone()];
        assert!(matches!(
            FileIndexer::discover_scoped_path(&roots, &lists, &root.join("b.mp3")),
            ScopedDiscovery::Removed
        ));
        assert!(matches!(
            FileIndexer::discover_scoped_path(&roots, &lists, &root.join("sub")),
            ScopedDiscovery::Removed
        ));
        match FileIndexer::discover_scoped_path(&roots, &lists, &root.join("a.mp3")) {
            ScopedDiscovery::Found { files, .. } => assert_eq!(files.len(), 1),
            other => panic!("expected the allowlisted file, got {other:?}"),
        }
        match FileIndexer::discover_scoped_path(&roots, &lists, &root) {
            ScopedDiscovery::Found { files, partial } => {
                assert_eq!(page_names(&DiscoveryResult { files, ..Default::default() }), ["a.mp3"]);
                assert!(!partial);
            }
            other => panic!("a rescan of the root walks what it offers, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A flat share walks its folder's own files, a file added since among
    /// them, and none of its subfolders; a folder named inside it with a flat
    /// entry of its own adds that folder's files and no deeper.
    #[test]
    fn a_flat_share_walks_one_level_and_keeps_up() {
        let root = scratch_tree("flat");
        let key = |path: &Path| normalize_path_key(&path.to_string_lossy());
        std::fs::create_dir_all(root.join("sub").join("deep")).unwrap();
        for file in ["a.mp3", "sub/c.mp3", "sub/deep/d.mp3"] {
            std::fs::write(root.join(file), b"x").unwrap();
        }
        let root_str = root.to_string_lossy().to_string();
        let flat = DiscoveryScope::new(&[flat_entry(&root_str)]);
        let page = FileIndexer::discover_directory_page_in(&root_str, None, Some(&flat));
        assert_eq!(page_names(&page), ["a.mp3"]);

        let with_sub = DiscoveryScope::new(&[flat_entry(&root_str), flat_entry(&root.join("sub").to_string_lossy())]);
        let page = FileIndexer::discover_directory_page_in(&root_str, None, Some(&with_sub));
        assert_eq!(page_names(&page), ["a.mp3", "c.mp3"]);

        std::fs::write(root.join("later.mp3"), b"x").unwrap();
        let lists = std::collections::HashMap::from([(key(&root), vec![flat_entry(&root_str)])]);
        let scopes = DiscoveryScopes::new(&lists);
        let roots = vec![root_str.clone()];
        match FileIndexer::discover_scoped_path(&roots, &scopes, &root.join("later.mp3")) {
            ScopedDiscovery::Found { files, .. } => assert_eq!(files.len(), 1),
            other => panic!("expected the file added later, got {other:?}"),
        }
        assert!(matches!(
            FileIndexer::discover_scoped_path(&roots, &scopes, &root.join("sub").join("c.mp3")),
            ScopedDiscovery::Removed
        ));
        let offers = AllowlistOffers::new(&lists);
        assert!(offers.offers(&root.join("later.mp3").to_string_lossy()));
        assert!(!offers.offers(&root.join("sub").join("c.mp3").to_string_lossy()));
        assert!(!offers.offers_folder(&root.join("sub").to_string_lossy()));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Files on a drive that is gone are offline, not deleted.
    #[test]
    fn a_path_is_removed_only_from_a_folder_that_is_there() {
        let root = scratch_tree("gone");
        let roots = vec![root.to_string_lossy().into_owned()];
        let whole = DiscoveryScopes::new(&std::collections::HashMap::new());
        for path in [root.join("a.mp3"), root.join("sub").join("a.mp3")] {
            assert!(matches!(FileIndexer::discover_scoped_path(&roots, &whole, &path), ScopedDiscovery::Removed));
        }
        std::fs::remove_dir_all(&root).unwrap();
        for path in [root.join("a.mp3"), root.join("sub").join("a.mp3")] {
            assert!(matches!(FileIndexer::discover_scoped_path(&roots, &whole, &path), ScopedDiscovery::Skip));
        }
    }

    /// The share picker leaves hidden files and folders out, so sharing the
    /// folder around them must not offer them. One chosen by name is shared.
    #[cfg(windows)]
    #[test]
    fn hidden_entries_are_shared_only_when_chosen() {
        let root = scratch_tree("hidden");
        std::fs::create_dir_all(root.join("secret")).unwrap();
        std::fs::write(root.join("plain.mp3"), b"x").unwrap();
        std::fs::write(root.join("kept.mp3"), b"x").unwrap();
        std::fs::write(root.join("secret").join("in.mp3"), b"x").unwrap();
        for name in ["kept.mp3", "secret"] {
            let status = std::process::Command::new("attrib").arg("+h").arg(root.join(name)).status().unwrap();
            assert!(status.success());
        }
        let names = |scope: Option<&DiscoveryScope>| {
            let result = FileIndexer::discover_directory_page_in(&root.to_string_lossy(), None, scope);
            let mut names: Vec<String> = result.files.into_iter().map(|file| file.name).collect();
            names.sort();
            names
        };
        assert_eq!(names(None), ["plain.mp3"]);
        let inside = root.join("secret").to_string_lossy().into_owned();
        let kept = root.join("kept.mp3").to_string_lossy().into_owned();
        assert_eq!(names(Some(&DiscoveryScope::new(&[inside, kept]))), ["in.mp3", "kept.mp3"]);

        let roots = vec![root.to_string_lossy().into_owned()];
        let whole = DiscoveryScopes::new(&std::collections::HashMap::new());
        for path in [root.join("kept.mp3"), root.join("secret").join("in.mp3")] {
            assert!(matches!(
                FileIndexer::discover_scoped_path(&roots, &whole, &path),
                ScopedDiscovery::Removed
            ));
        }
        let mut hidden = HiddenPaths::new(roots.clone(), &std::collections::HashMap::new());
        assert!(hidden.hides(&root.join("kept.mp3")) && hidden.hides(&root.join("secret").join("in.mp3")));
        assert!(!hidden.hides(&root.join("plain.mp3")));
        let lists = std::collections::HashMap::from([(
            normalize_path_key(&root.to_string_lossy()),
            vec![normalize_path_key(&root.join("secret").to_string_lossy())],
        )]);
        assert!(!HiddenPaths::new(roots.clone(), &lists).hides(&root.join("secret").join("in.mp3")), "chosen");
        let measured = FileIndexer::measure_directories(
            std::slice::from_ref(&root),
            std::time::Instant::now() + std::time::Duration::from_secs(30),
            &AtomicBool::new(false),
        );
        assert_eq!(measured.files, 1, "the picker's count agrees");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A drive root reports itself hidden and system, and an allowlist names
    /// the entries under it, never the root: a rescan naming the root must
    /// walk it rather than report it gone, which removed every row it had.
    #[cfg(windows)]
    #[test]
    fn a_scoped_rescan_of_a_partly_shared_drive_root_walks_it() {
        let drive = format!(
            "{}\\",
            std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string())
        );
        let listed = format!("{drive}ember-scope-{:016x}.bin", rand::random::<u64>());
        let lists = std::collections::HashMap::from([(
            normalize_path_key(&drive),
            vec![normalize_path_key(&listed)],
        )]);
        let roots = vec![drive.clone()];
        match FileIndexer::discover_scoped_path(&roots, &DiscoveryScopes::new(&lists), Path::new(&drive)) {
            ScopedDiscovery::Found { files, partial } => {
                assert!(files.is_empty(), "nothing listed exists: {files:?}");
                assert!(!partial);
            }
            other => panic!("expected the root to be walked, got {other:?}"),
        }
    }

    #[test]
    fn allowlist_offers_follow_the_innermost_partly_shared_folder() {
        let sep = std::path::MAIN_SEPARATOR;
        let music = normalize_path_key(&format!("C:{sep}music"));
        let live = format!("{music}{sep}live");
        let lists = std::collections::HashMap::from([
            (music.clone(), vec![format!("{music}{sep}a.mp3"), live.clone()]),
            (live.clone(), vec![format!("{live}{sep}b.mp3")]),
        ]);
        let offers = AllowlistOffers::new(&lists);
        assert!(offers.offers(&format!("{music}{sep}a.mp3")));
        assert!(!offers.offers(&format!("{music}{sep}c.mp3")));
        assert!(offers.offers(&format!("{live}{sep}b.mp3")));
        assert!(!offers.offers(&format!("{live}{sep}c.mp3")), "the nested list decides");
        assert!(offers.offers(&format!("D:{sep}films{sep}d.mkv")), "no list, shared whole");
    }

    #[test]
    fn excludes_credential_files() {
        for name in [
            "credentials",
            "id_rsa",
            "id_ed25519",
            ".env",
            ".env.production",
            ".netrc",
            "_netrc",
            ".npmrc",
            "server.pem",
            "backup.kdbx",
            "release.jks",
            "debug.keystore",
            "client.PFX",
            "identity.json",
            "Identity.JSON",
            "cryptkey.dat",
            "chat-history.key",
            "ember.db",
            "ember.db-wal",
            "ember.db-shm",
            "Ember.DB-WAL",
            "ember.db.20260819120000.corrupt",
            "ember.db.20260819120000.1.corrupt",
            "Ember.DB.20260819120000.corrupt",
            "ember.db.20260819120000.corrupt-wal",
            "identity.json.corrupt",
            "Identity.JSON.corrupt",
            "identity.json.ember-replace-bak",
            "cryptkey.dat.20260819120000.corrupt",
            "chat-history.key.ember-replace-bak",
            "kdewallet.kwl",
            "login.keyring",
            "fish_history",
            ".vault-token",
            ".s3cfg",
            "Web Data",
            "cookies.sqlite",
        ] {
            assert!(
                is_excluded_share_file_name(&Path::new(r"C:\Users\me\Documents").join(name)),
                "{name} must never be shared"
            );
        }
    }

    /// Discovery and the watcher have to agree on these: a name the watcher
    /// ignores but discovery indexes leaves a row nobody updates.
    #[test]
    fn excludes_other_programs_in_progress_writes() {
        for name in [
            "movie.mkv.crdownload",
            "Linux.iso.!qB",
            "~$report.docx",
            "draft.docx.TMP",
        ] {
            assert!(is_excluded_share_file_name(Path::new(name)), "{name}");
        }
        assert!(!is_excluded_share_file_name(Path::new("template.docx")));
        assert!(!is_excluded_share_file_name(Path::new("tmp-notes.txt")));
    }

    #[test]
    fn excludes_partials_and_backups_case_insensitively() {
        assert!(is_excluded_share_file_name(Path::new("movie.avi.part")));
        assert!(is_excluded_share_file_name(Path::new(
            "profile.emberbackup"
        )));
        assert!(is_excluded_share_file_name(Path::new("Archive.BAK")));
    }

    #[test]
    fn allows_ordinary_files_that_merely_mention_credentials() {
        // Whole-basename (or an app-owned base plus `.`/`-`), so real content
        // that merely contains these words stays shareable.
        for name in [
            "credentials-explained.mp4",
            "my_credentials_list.txt",
            "id_rsa.pub",
            "environment.txt",
            "keynote deck.key",
            "ember.database.sql",
            "identity.jsonl",
        ] {
            assert!(
                !is_excluded_share_file_name(&Path::new(r"C:\Users\me\Videos").join(name)),
                "{name} is ordinary content and must stay shareable"
            );
        }
    }

    fn measure_fixture(tag: &str) -> std::path::PathBuf {
        let dir = scratch_tree(&format!("measure-{tag}"));
        std::fs::create_dir_all(dir.join("sub").join("deeper")).expect("temp dirs");
        std::fs::write(dir.join("a.txt"), b"12345").expect("a");
        std::fs::write(dir.join("sub").join("b.bin"), vec![0u8; 100]).expect("b");
        std::fs::write(dir.join("sub").join("deeper").join("c.dat"), vec![0u8; 1000]).expect("c");
        // Discovery refuses these, so the preview must not count them either.
        std::fs::write(dir.join("sub").join("movie.part"), b"partial").expect("part");
        std::fs::write(dir.join(".env"), b"SECRET=1").expect("env");
        dir
    }

    #[test]
    fn measuring_counts_what_discovery_would_share() {
        let dir = measure_fixture("agree");
        let flag = AtomicBool::new(false);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let measure =
            FileIndexer::measure_directories(std::slice::from_ref(&dir), deadline, &flag);
        let discovered = FileIndexer::discover_directory_page_in(&dir.to_string_lossy(), None, None);
        assert!(measure.complete);
        assert_eq!(measure.files, discovered.files.len() as u64);
        assert_eq!(measure.files, 3);
        assert_eq!(measure.bytes, 1105);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn measuring_a_folder_and_its_subfolder_counts_it_once() {
        let dir = measure_fixture("nested");
        let flag = AtomicBool::new(false);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let measure =
            FileIndexer::measure_directories(&[dir.join("sub"), dir.clone()], deadline, &flag);
        assert_eq!(measure.files, 3);
        assert_eq!(measure.bytes, 1105);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_passed_deadline_reports_an_incomplete_count() {
        let dir = measure_fixture("deadline");
        // Enough entries that the walk reaches its first budget check.
        for i in 0..300 {
            std::fs::write(dir.join(format!("f{i}.txt")), b"x").expect("file");
        }
        let flag = AtomicBool::new(false);
        let measure =
            FileIndexer::measure_directories(std::slice::from_ref(&dir), std::time::Instant::now(), &flag);
        assert!(!measure.complete);
        assert!(measure.files < 303);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
