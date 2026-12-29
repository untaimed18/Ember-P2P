use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

const ROOT_STATE_VERSION: u32 = 1;
const ROOT_STATE_FILE: &str = "approved_roots.json";
const ROOT_TRANSACTION_FILE: &str = "approved_roots.transaction.json";

/// File-system identity captured without following the final path component.
/// On Windows this is the volume serial + 64-bit file ID returned by
/// `GetFileInformationByHandle`, together with the reparse attribute. On Unix
/// this is `st_dev` + `st_ino` from `lstat`, plus birth time when the
/// filesystem reports it, so replacing a root at the same path cannot retain a
/// prior approval even if the inode number is recycled.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct ObjectIdentity {
    #[serde(default)]
    pub volume_serial: u64,
    #[serde(default)]
    pub file_id: u64,
    /// Recorded for diagnostics and to keep an existing `approved_roots.json`
    /// round-tripping unchanged. Deliberately not part of equality; see the
    /// `PartialEq` impl below.
    #[serde(default)]
    pub attributes: u32,
    /// It leads somewhere else: a link, a junction or a mount point. Not a file
    /// or folder that only carries a mark of the storage it is kept by, see
    /// [`keeps_its_own_data`].
    #[serde(default)]
    pub reparse_point: bool,
    /// Object birth time in Unix nanoseconds, or `0` when unknown (Windows,
    /// filesystems without `STATX_BTIME`, records written before this field).
    /// Compared only when both sides are non-zero so an upgrade cannot revoke
    /// every existing approval.
    #[serde(default)]
    pub created_ns: u64,
}

/// Only the volume serial and the file ID name an object; `dwFileAttributes` is
/// mutable metadata that a live system changes underneath us. Comparing it made
/// enabling NTFS compression, clearing "allow contents indexed", marking a
/// folder hidden or read-only, or a sync client toggling its pinned bits
/// indistinguishable from the folder having been replaced — which revoked the
/// approval durably and, for the download folder, with no way back.
///
/// The reparse flag stays in the comparison: an existing empty directory can be
/// turned into a junction in place, keeping its file ID, so it is a genuine
/// change of what the path names rather than metadata drift.
///
/// Unix birth time is stored on the identity but compared only in
/// [`same_approved_object`]: putting a "0 means unknown" wildcard into
/// `PartialEq` would break `Eq`. `chmod` does not change birth time, so this
/// is not the metadata-drift trap `attributes` was.
impl PartialEq for ObjectIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.volume_serial == other.volume_serial
            && self.file_id == other.file_id
            && self.reparse_point == other.reparse_point
    }
}

/// True when `live` is still the object `stored` was captured from.
///
/// ext4 and tmpfs often recycle `st_ino` on `rmdir`+`mkdir` of the same path,
/// so inode number alone cannot tell a replacement from the original. Birth
/// time can, when both records have it. A `0` value means "unknown" (Windows,
/// old `approved_roots.json`, filesystems without `STATX_BTIME`) and is not
/// treated as a mismatch, so an upgrade cannot revoke every existing approval.
///
/// The body happens to be symmetric today, but callers must still pass the
/// persisted record as `stored` and the freshly-`lstat`ed one as `live`. The
/// obvious tightening — honouring `0` only from `stored`, because a live stat on
/// a btime-capable filesystem always reports one — reads as a no-op change and
/// would silently fail open at any call site that had them the other way round.
fn same_approved_object(stored: &ObjectIdentity, live: &ObjectIdentity) -> bool {
    // Up to 1.9.2 a OneDrive folder was recorded as a reparse point like any
    // link. It is one still, by its attributes, and not one that leads away.
    let recorded_as_link = stored.reparse_point
        && !live.reparse_point
        && live.attributes & WINDOWS_REPARSE_ATTRIBUTE != 0;
    let stored = &ObjectIdentity { reparse_point: stored.reparse_point && !recorded_as_link, ..*stored };
    stored == live
        && (stored.created_ns == 0 || live.created_ns == 0 || stored.created_ns == live.created_ns)
}

/// `FILE_ATTRIBUTE_REPARSE_POINT`; no other system's identities have attributes.
const WINDOWS_REPARSE_ATTRIBUTE: u32 = 0x400;

/// Whether a reparse point with `tag` is an ordinary file or folder where it
/// is, marked by the storage that keeps it: OneDrive and other cloud folders,
/// deduplicated and compressed files. Anything else may lead elsewhere.
#[cfg(windows)]
fn keeps_its_own_data(tag: u32) -> bool {
    const CLOUD: u32 = 0x9000_001A;
    // `IO_REPARSE_TAG_CLOUD_1` to `_F` differ in these bits alone.
    const CLOUD_VARIANT: u32 = 0x0000_F000;
    const ONEDRIVE: u32 = 0x8000_0021;
    const DEDUP: u32 = 0x8000_0013;
    const WOF: u32 = 0x8000_0017;
    tag & !CLOUD_VARIANT == CLOUD || matches!(tag, ONEDRIVE | DEDUP | WOF)
}

/// Whether the open object leads somewhere else. One whose tag cannot be read
/// is taken to.
#[cfg(windows)]
fn leads_elsewhere(handle: windows_sys::Win32::Foundation::HANDLE, attributes: u32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_TAG_INFO,
    };
    if attributes & WINDOWS_REPARSE_ATTRIBUTE == 0 {
        return false;
    }
    let mut info: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    let read = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    read == 0 || !keeps_its_own_data(info.ReparseTag)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ApprovedRoot {
    configured: String,
    canonical: String,
    configured_identity: ObjectIdentity,
    target_identity: ObjectIdentity,
    /// The filesystem the target is on, named by what is written on it. `None`
    /// where that cannot be told, which leaves [`ApprovedRoot::verify`] exactly
    /// as strict as the identities alone make it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    volume: Option<crate::security::volume::VolumeId>,
}

/// What to do when a recorded root no longer has the identity it was approved
/// with (folder deleted and recreated, volume re-imaged, path swapped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityMismatch {
    /// Surface the error. Used for explicit settings actions, where the user
    /// is waiting on the result and must be told the root was rejected.
    Reject,
    /// Keep every record, as `KeepUnrelated` does, and carry on past a root
    /// that cannot be approved, which is left as it was. Used at startup: the
    /// process must not be unable to launch over one.
    Keep,
    /// Keep the record of a root this change is not about, and as `Reject` for
    /// one it is adding. Used for a settings save, a folder being added or
    /// removed, or one re-approved: one share deleted and made again used to
    /// fail all of them, taking another folder off the shared list included.
    /// The record grants
    /// nothing to what is there now, as every use checks it, and is good again
    /// when the approved folder is back: another USB stick may have had its
    /// drive letter for a while.
    KeepUnrelated,
}

/// Whether [`ApprovedRoot::verify`] found something else at the root, rather
/// than being unable to look. The system reports the latter with its own error
/// code; only the former carries Ember's message instead.
fn is_identity_mismatch(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied && error.raw_os_error().is_none()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedRoots {
    version: u32,
    roots: Vec<ApprovedRoot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedRootTransaction {
    version: u32,
    configured_keys: Vec<String>,
    previous: PersistedRoots,
    next: PersistedRoots,
}

/// Prepared approved-root change. Callers may commit it before writing a
/// second durable file and roll it back if that write fails.
pub struct ApprovedRootUpdate {
    registry: Arc<ApprovedRootRegistry>,
    previous: HashMap<String, ApprovedRoot>,
    next: HashMap<String, ApprovedRoot>,
    configured_keys: Vec<String>,
    committed: bool,
}

/// Registry of roots the user approved. A configured path is not sufficient:
/// every use reopens the root without following its final component and checks
/// that both the configured object and its canonical target still have the
/// identities recorded when approval was granted.
pub struct ApprovedRootRegistry {
    state_path: PathBuf,
    roots: parking_lot::RwLock<HashMap<String, ApprovedRoot>>,
}

static ROOT_REGISTRY: OnceLock<parking_lot::RwLock<Option<Arc<ApprovedRootRegistry>>>> =
    OnceLock::new();

fn global_slot() -> &'static parking_lot::RwLock<Option<Arc<ApprovedRootRegistry>>> {
    ROOT_REGISTRY.get_or_init(|| parking_lot::RwLock::new(None))
}

#[cfg(test)]
static ROOT_REGISTRY_TEST_LOCK: OnceLock<parking_lot::Mutex<()>> = OnceLock::new();

/// Serialize tests that replace the process-global approved-root registry.
///
/// Production initializes this registry once. Tests intentionally install
/// isolated registries, so parallel test execution must not let one test
/// replace another test's roots while an asynchronous file open is pending.
#[cfg(test)]
pub(crate) fn test_registry_lock() -> parking_lot::MutexGuard<'static, ()> {
    ROOT_REGISTRY_TEST_LOCK
        .get_or_init(|| parking_lot::Mutex::new(()))
        .lock()
}

/// Folders under Ember's own data directory that it serves and writes files
/// in for itself, such as feeds' lists: the user never picks them and keeps
/// nothing of theirs there, so they are not in the approval registry, whose
/// records are the user's choices. Matched by exact path, and checked on
/// each use to be a real directory rather than a link to elsewhere.
fn internal_roots() -> &'static parking_lot::RwLock<HashSet<String>> {
    static INTERNAL: OnceLock<parking_lot::RwLock<HashSet<String>>> = OnceLock::new();
    INTERNAL.get_or_init(Default::default)
}

/// Let `dir`, a folder of Ember's own under its data directory, be used as
/// an approved root (see [`internal_roots`]).
pub fn add_internal_root(dir: &Path) {
    internal_roots().write().insert(path_key(dir));
}

/// [`ApprovedRootRegistry::verify_root`] for an internal root: its canonical
/// form, when it is a directory and not a reparse point.
fn verify_internal_root(configured: &Path) -> io::Result<PathBuf> {
    ensure_not_reparse(configured)?;
    let canonical = configured.canonicalize()?;
    if !canonical.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("internal root is not a directory: {}", configured.display()),
        ));
    }
    Ok(canonical)
}

fn path_key(path: &Path) -> String {
    let mut value = path.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        if let Some(rest) = value.strip_prefix("//?/UNC/") {
            value = format!("//{rest}");
        } else if let Some(rest) = value.strip_prefix("//?/") {
            value = rest.to_string();
        }
        value.to_ascii_lowercase()
    } else {
        value
    }
}

fn random_hex() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn io_other(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

fn configured_root_keys(configured_roots: &[String]) -> Vec<String> {
    let mut keys: Vec<String> = configured_roots
        .iter()
        .filter(|root| !root.is_empty())
        .map(|root| path_key(Path::new(root)))
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

impl ApprovedRoot {
    fn capture(configured: &Path) -> io::Result<Self> {
        let canonical = configured.canonicalize()?;
        let configured_identity = object_identity(configured)?;
        let target_identity = object_identity(&canonical)?;
        Ok(Self {
            configured: configured.to_string_lossy().into_owned(),
            canonical: canonical.to_string_lossy().into_owned(),
            configured_identity,
            target_identity,
            volume: crate::security::volume::volume_of(&canonical),
        })
    }

    /// The canonical root, and a replacement record when the root is the
    /// approved folder under identities the kernel has since renumbered.
    fn verify(&self) -> io::Result<(PathBuf, Option<ApprovedRoot>)> {
        let configured = PathBuf::from(&self.configured);
        let canonical = configured.canonicalize()?;
        let configured_identity = object_identity(&configured)?;
        let target_identity = object_identity(&canonical)?;
        if path_key(&canonical) == path_key(Path::new(&self.canonical)) {
            if same_approved_object(&self.configured_identity, &configured_identity)
                && same_approved_object(&self.target_identity, &target_identity)
            {
                return Ok((canonical, None));
            }
            if let Some(remounted) = self.remounted(
                crate::security::volume::volume_of(&canonical).as_ref(),
                configured_identity,
                target_identity,
            ) {
                return Ok((canonical, Some(remounted)));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "approved root changed identity since it was authorized: {}",
                configured.display()
            ),
        ))
    }

    /// This record, re-identified, when the live root is the approved folder
    /// on the approved filesystem and only the kernel's numbering moved.
    ///
    /// A remount can renumber `st_dev` on Linux, and on filesystems whose
    /// driver invents inode numbers, `st_ino` too. It cannot change the UUID on
    /// the filesystem, the path, or a birth time, so those still have to match,
    /// and so does the inode wherever it is stored on disk. A configured path
    /// that is itself a symlink gets no such allowance: its identity is the
    /// link's, on whatever filesystem holds the link.
    fn remounted(
        &self,
        live_volume: Option<&crate::security::volume::VolumeId>,
        configured_identity: ObjectIdentity,
        target_identity: ObjectIdentity,
    ) -> Option<ApprovedRoot> {
        let volume = self.volume.as_ref()?;
        if live_volume != Some(volume) {
            return None;
        }
        if self.configured_identity.reparse_point || configured_identity.reparse_point {
            return None;
        }
        let same_object = |stored: &ObjectIdentity, live: &ObjectIdentity| {
            stored.reparse_point == live.reparse_point
                && (!volume.persistent_inodes || stored.file_id == live.file_id)
                && (stored.created_ns == 0
                    || live.created_ns == 0
                    || stored.created_ns == live.created_ns)
        };
        (same_object(&self.configured_identity, &configured_identity)
            && same_object(&self.target_identity, &target_identity))
        .then(|| ApprovedRoot {
            configured_identity,
            target_identity,
            ..self.clone()
        })
    }
}

impl ApprovedRootRegistry {
    fn snapshot_from(roots: &HashMap<String, ApprovedRoot>) -> PersistedRoots {
        PersistedRoots {
            version: ROOT_STATE_VERSION,
            roots: roots.values().cloned().collect(),
        }
    }

    fn persist_roots(&self, roots: &HashMap<String, ApprovedRoot>) -> io::Result<()> {
        let data = serde_json::to_vec_pretty(&Self::snapshot_from(roots))
            .map_err(|error| io_other(format!("serialize approved roots: {error}")))?;
        crate::security::atomic_write(&self.state_path, &data, true)
    }

    fn transaction_path(&self) -> PathBuf {
        self.state_path.with_file_name(ROOT_TRANSACTION_FILE)
    }

    fn persist_transaction(
        &self,
        previous: &HashMap<String, ApprovedRoot>,
        next: &HashMap<String, ApprovedRoot>,
        configured_keys: &[String],
    ) -> io::Result<()> {
        let transaction = PersistedRootTransaction {
            version: ROOT_STATE_VERSION,
            configured_keys: configured_keys.to_vec(),
            previous: Self::snapshot_from(previous),
            next: Self::snapshot_from(next),
        };
        let data = serde_json::to_vec_pretty(&transaction)
            .map_err(|error| io_other(format!("serialize approved-root transaction: {error}")))?;
        crate::security::atomic_write(&self.transaction_path(), &data, true)
    }

    fn build_next(
        &self,
        configured_roots: &[String],
        explicit_additions: &[String],
        reapprovals: &[String],
        on_mismatch: IdentityMismatch,
    ) -> io::Result<(HashMap<String, ApprovedRoot>, HashMap<String, ApprovedRoot>)> {
        let reapprovals: HashSet<String> = reapprovals
            .iter()
            .filter(|root| !root.is_empty())
            .map(|root| path_key(Path::new(root)))
            .collect();
        let additions: HashSet<String> = explicit_additions
            .iter()
            .map(|root| path_key(Path::new(root)))
            .chain(reapprovals.iter().cloned())
            .collect();
        let current = self.roots.read().clone();
        let mut next = HashMap::new();
        for configured in configured_roots.iter().filter(|root| !root.is_empty()) {
            let configured_path = Path::new(configured);
            let key = path_key(configured_path);
            // An explicit re-approval ignores whatever record is on file so the
            // path is captured afresh — otherwise a stale record would be
            // verified against the object that replaced it and rejected again.
            let existing = current.get(&key).filter(|_| !reapprovals.contains(&key));
            if let Some(existing) = existing {
                let record = match existing.verify() {
                    Ok((canonical, remounted)) => {
                        if remounted.is_some() {
                            tracing::info!(
                                "{} is on the same drive under a new device number; keeping its approval",
                                configured_path.display()
                            );
                        }
                        let mut record = remounted.unwrap_or_else(|| existing.clone());
                        if record.volume.is_none() {
                            // Approved before volumes were recorded. It has just
                            // verified, so the volume it is on now is its own.
                            record.volume = crate::security::volume::volume_of(&canonical);
                        }
                        record
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        // Offline removable/network roots retain their prior
                        // identity and simply fail every attempted operation
                        // until the same object returns.
                        existing.clone()
                    }
                    Err(error)
                        if on_mismatch == IdentityMismatch::Keep
                            || (on_mismatch == IdentityMismatch::KeepUnrelated
                                && !additions.contains(&key)) =>
                    {
                        // Something else there, a locked drive or a failing
                        // share. Every use of the root checks it again, so
                        // keeping the record grants nothing.
                        tracing::warn!(
                            "The approved root {} does not check out ({error}); keeping its record, \
                             unusable until it does or is re-approved",
                            configured_path.display()
                        );
                        existing.clone()
                    }
                    Err(error) => return Err(error),
                };
                next.insert(key, record);
            } else if additions.contains(&key) {
                match ApprovedRoot::capture(configured_path) {
                    Ok(captured) => {
                        next.insert(key, captured);
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        // There is no identity to approve yet. Keep it absent
                        // and fail closed if an operation is attempted —
                        // unless a record already exists, which means this is a
                        // re-approval (or re-add) of a root that is merely
                        // offline. Dropping it there would destroy a still-good
                        // approval that comes back with the volume, turning a
                        // recovery action into permanent breakage.
                        if let Some(previous) = current.get(&key) {
                            next.insert(key, previous.clone());
                        }
                    }
                    // At startup, as for a mismatch: the root stays as it was
                    // rather than the process being unable to launch over it.
                    Err(error) if on_mismatch == IdentityMismatch::Keep => {
                        tracing::warn!(
                            "Could not approve {}: {error}. It stays unusable until re-approved.",
                            configured_path.display()
                        );
                        if let Some(previous) = current.get(&key) {
                            next.insert(key, previous.clone());
                        }
                    }
                    Err(error) => return Err(error),
                }
            } else if crate::security::is_network_path(configured) {
                // Looking at it would connect to its server and offer it the
                // user's credentials, which only their approval may bring
                // about. Treated as offline, and so unapproved, untouched.
                tracing::warn!(
                    "configured root on a network share has no approved identity record and is \
                     not opened until re-approved: {}",
                    configured_path.display()
                );
            } else if std::fs::metadata(configured_path)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            {
                // Still-offline root that had no capturable identity during
                // the one-time migration. It remains unusable and unapproved.
            } else {
                // Settings may have been persisted before approval succeeded.
                // Keep the root absent so operations fail closed, but do not
                // brick process startup — an explicit UI action must approve it.
                tracing::warn!(
                    "configured root has no approved identity record and will stay unusable until re-approved: {}",
                    configured_path.display()
                );
            }
        }
        Ok((current, next))
    }

    /// Build, but do not persist or publish, a replacement root set.
    ///
    /// `reapprovals` re-captures a root whose recorded identity no longer
    /// matches. It is threaded through the transaction rather than applied by a
    /// separate [`ApprovedRootRegistry::reapprove_roots`] call so the recovery
    /// commits and rolls back with the settings write.
    ///
    /// Any other root whose identity changed keeps its record, which no longer
    /// verifies, and the Library offers it for re-approval; one in
    /// `explicit_additions` fails the call instead, since that is the root the
    /// user is waiting on.
    pub fn prepare_update(
        self: &Arc<Self>,
        configured_roots: &[String],
        explicit_additions: &[String],
        reapprovals: &[String],
    ) -> io::Result<ApprovedRootUpdate> {
        let (previous, next) = self.build_next(
            configured_roots,
            explicit_additions,
            reapprovals,
            IdentityMismatch::KeepUnrelated,
        )?;
        Ok(ApprovedRootUpdate {
            registry: self.clone(),
            previous,
            next,
            configured_keys: configured_root_keys(configured_roots),
            committed: false,
        })
    }

    /// Replace the configured root set after an explicit settings action.
    /// Existing roots must retain identity; only paths in `explicit_additions`
    /// may create a new approval record.
    pub fn update_roots(
        &self,
        configured_roots: &[String],
        explicit_additions: &[String],
    ) -> io::Result<()> {
        self.update_roots_with_policy(
            configured_roots,
            explicit_additions,
            &[],
            IdentityMismatch::Reject,
        )
    }

    /// Re-approve configured roots that lost their approval, without requiring
    /// the user to change the configured value.
    ///
    /// A root whose identity no longer matches stays unusable until the
    /// approved folder is back, because only a path the user just *added* gets
    /// a new identity captured. A shared folder can be removed and re-added in
    /// Settings; the download folder cannot — re-picking the same folder is not
    /// an addition — so every download failed with no in-app way back. This is
    /// that way back. It grants approval to whatever object now sits at the
    /// configured path, so it must only ever run from an explicit user action,
    /// never automatically at startup.
    ///
    /// Roots that are not listed keep the approval they already hold, one that
    /// does not check out now included: a recovery action must neither be
    /// blocked by an unrelated root nor cost it its approval while another
    /// stick has its drive letter. What is there instead gains nothing, as
    /// [`Self::verify_root`] checks the identity on every use. Returns an error if a requested root could not be approved
    /// after all — it is absent, offline, or not among `configured_roots` — so
    /// the caller can say so instead of reporting a recovery that did nothing.
    pub fn reapprove_roots(
        &self,
        configured_roots: &[String],
        roots_to_reapprove: &[String],
    ) -> io::Result<()> {
        self.update_roots_with_policy(
            configured_roots,
            &[],
            roots_to_reapprove,
            IdentityMismatch::KeepUnrelated,
        )?;
        for root in roots_to_reapprove.iter().filter(|root| !root.is_empty()) {
            self.verify_root(Path::new(root))?;
        }
        Ok(())
    }

    fn update_roots_with_policy(
        &self,
        configured_roots: &[String],
        explicit_additions: &[String],
        reapprovals: &[String],
        on_mismatch: IdentityMismatch,
    ) -> io::Result<()> {
        let (_, next) = self.build_next(
            configured_roots,
            explicit_additions,
            reapprovals,
            on_mismatch,
        )?;
        self.persist_roots(&next)?;
        *self.roots.write() = next;
        Ok(())
    }

    /// The canonical target recorded when `configured` was approved, from
    /// memory: no disk access.
    pub(crate) fn recorded_canonical(&self, configured: &str) -> Option<String> {
        self.roots
            .read()
            .get(&path_key(Path::new(configured)))
            .map(|record| record.canonical.clone())
    }

    /// The canonical target recorded when `configured` was approved, and the
    /// serial of the volume it was on, from memory: no disk access. `None`
    /// without a record, or one written before serials were.
    pub fn recorded_target(&self, configured: &Path) -> Option<(PathBuf, u64)> {
        self.roots
            .read()
            .get(&path_key(configured))
            .filter(|record| record.target_identity.volume_serial != 0)
            .map(|record| {
                (
                    PathBuf::from(&record.canonical),
                    record.target_identity.volume_serial,
                )
            })
    }

    /// Whether `configured` was approved and something else is there now, as
    /// opposed to it being offline or unreadable. Blocking.
    pub fn is_replaced(&self, configured: &Path) -> bool {
        let record = self.roots.read().get(&path_key(configured)).cloned();
        record.is_some_and(|record| record.verify().is_err_and(|error| is_identity_mismatch(&error)))
    }

    /// Whether `configured` has an approval record, from memory: no disk
    /// access. The record may be of a folder no longer there; only
    /// [`Self::verify_root`] says whether it can be used.
    pub fn is_recorded(&self, configured: &Path) -> bool {
        self.roots.read().contains_key(&path_key(configured))
    }

    /// Whether `configured` has an approval record and, as far as can be told,
    /// is still on the volume it was approved on: not another stick mounted
    /// there since, nor the bare mount point of one that is away. In a
    /// container neither volume can be named, and they count as the same.
    /// Blocking.
    fn is_recorded_on_same_volume(&self, configured: &Path) -> bool {
        let Some(record) = self.roots.read().get(&path_key(configured)).cloned() else {
            return false;
        };
        let Ok(canonical) = configured.canonicalize() else {
            return false;
        };
        let live = crate::security::volume::volume_of(&canonical);
        if live.map(|volume| volume.id) != record.volume.map(|volume| volume.id) {
            return false;
        }
        // Elsewhere the serial is a device number, which a remount may change.
        let serial = record.target_identity.volume_serial;
        !cfg!(windows)
            || serial == 0
            || object_identity(&canonical).is_ok_and(|live| live.volume_serial == serial)
    }

    pub fn verify_root(&self, configured: &Path) -> io::Result<PathBuf> {
        let key = path_key(configured);
        let record = self.roots.read().get(&key).cloned();
        let Some(record) = record else {
            if internal_roots().read().contains(&key) {
                return verify_internal_root(configured);
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("path is not an approved root: {}", configured.display()),
            ));
        };
        let (canonical, remounted) = record.verify()?;
        if let Some(remounted) = remounted {
            // Held in memory so every later check takes the fast path; startup
            // re-derives and persists it. Only over the record just verified,
            // in case a settings change replaced it in between.
            let mut roots = self.roots.write();
            if roots.get(&key) == Some(&record) {
                tracing::info!(
                    "{} is on the same drive under a new device number; keeping its approval",
                    configured.display()
                );
                roots.insert(key, remounted);
            }
        }
        Ok(canonical)
    }

    pub fn verify_existing_path(
        &self,
        candidate: &Path,
        allowed_roots: &[String],
    ) -> io::Result<PathBuf> {
        refuse_network_path_outside(candidate, allowed_roots)?;
        let canonical = candidate.canonicalize()?;
        if !canonical.is_file() && !canonical.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target is not a regular file or directory",
            ));
        }
        for root in allowed_roots.iter().filter(|root| !root.is_empty()) {
            let root_path = Path::new(root);
            let Ok(verified_root) = self.verify_root(root_path) else {
                continue;
            };
            if canonical.starts_with(&verified_root) {
                // Reopen the canonical target without following its final
                // component. A canonical regular target must not itself be a
                // reparse point.
                let target_identity = object_identity(&canonical)?;
                if target_identity.reparse_point {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "target is a reparse point",
                    ));
                }
                return Ok(canonical);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "target is outside the approved roots",
        ))
    }

    /// Validate a not-yet-created output by pinning and checking its parent.
    pub fn verify_output_path(
        &self,
        candidate: &Path,
        allowed_roots: &[String],
    ) -> io::Result<PathBuf> {
        refuse_network_path_outside(candidate, allowed_roots)?;
        match object_identity(candidate) {
            Ok(identity) if identity.reparse_point => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "output final component is a symlink or reparse point",
                ));
            }
            Ok(_) => return self.verify_existing_path(candidate, allowed_roots),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let parent = candidate
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "output has no parent"))?;
        let canonical_parent = self.verify_existing_path(parent, allowed_roots)?;
        ensure_not_reparse(&canonical_parent)?;
        let name = candidate.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "output has no file name")
        })?;
        Ok(canonical_parent.join(name))
    }
}

impl ApprovedRootUpdate {
    /// Persist the prepared set before publishing it to readers. A persistence
    /// failure leaves the exact prior in-memory set untouched.
    pub fn commit(&mut self) -> io::Result<()> {
        if self.committed {
            return Ok(());
        }
        self.registry
            .persist_transaction(&self.previous, &self.next, &self.configured_keys)?;
        if let Err(error) = self.registry.persist_roots(&self.next) {
            let _ = std::fs::remove_file(self.registry.transaction_path());
            return Err(error);
        }
        *self.registry.roots.write() = self.next.clone();
        self.committed = true;
        Ok(())
    }

    /// Restore the exact root identities that existed before `commit`.
    pub fn rollback(&mut self) -> io::Result<()> {
        if !self.committed {
            return Ok(());
        }
        self.registry.persist_roots(&self.previous)?;
        *self.registry.roots.write() = self.previous.clone();
        self.committed = false;
        let _ = std::fs::remove_file(self.registry.transaction_path());
        Ok(())
    }

    /// Mark the paired settings write complete. If journal cleanup fails, the
    /// next startup recognizes that config already matches `next` and safely
    /// finishes the transaction.
    pub fn finish(&mut self) -> io::Result<()> {
        match std::fs::remove_file(self.registry.transaction_path()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// Initialize the process registry. The first run migrates all current roots.
/// Once state exists, an unknown configured root is not silently approved at
/// startup; it must have been added by an explicit settings action.
pub fn initialize_approved_roots(
    data_dir: &Path,
    configured_roots: &[String],
) -> io::Result<Arc<ApprovedRootRegistry>> {
    initialize_approved_roots_with_additions(data_dir, configured_roots, &[], &[], &[])
}

/// [`initialize_approved_roots`], also approving `explicit_additions` — roots
/// the user approved in an eMule import's preview before the restart that
/// applied it — and capturing `reapprovals` afresh whatever is on file for
/// them: the folders emberd's operator names, which every start vouches for
/// again. A container recreated over the same mounts can give each a new
/// device and inode, which would otherwise revoke it on every `docker run`.
/// `reapprovals_if_recorded` are captured afresh the same way, but only those
/// with a record on file and still on the volume it names: folders someone
/// approved before, which nothing else (a restored backup's settings, say)
/// can add by naming them, nor another drive by being mounted there. Every
/// one must also be in `configured_roots`.
pub fn initialize_approved_roots_with_additions(
    data_dir: &Path,
    configured_roots: &[String],
    explicit_additions: &[String],
    reapprovals: &[String],
    reapprovals_if_recorded: &[String],
) -> io::Result<Arc<ApprovedRootRegistry>> {
    let state_path = data_dir.join(ROOT_STATE_FILE);
    let transaction_path = data_dir.join(ROOT_TRANSACTION_FILE);
    // An interrupted replace parks this file under a fixed backup name. Reading
    // that as "absent" is the one case that fails *open*: it looks like a first
    // run, so every configured root is captured fresh — silently approving
    // whatever object now sits at each path, which is exactly what the
    // "must have been added by an explicit settings action" rule below forbids.
    crate::security::recover_interrupted_replace(&state_path);
    crate::security::recover_interrupted_replace(&transaction_path);
    let state_exists = state_path.exists();
    let mut roots: HashMap<String, ApprovedRoot> = if state_exists {
        match read_persisted_roots(&state_path) {
            Ok(roots) => roots,
            // Corrupt content: the file will never parse, so quarantining it and
            // continuing with nothing approved is the only way forward. Every root
            // fails closed until re-approved from Settings, and the empty set is
            // persisted below so this stays deliberate rather than looking like a
            // fresh install on the next launch.
            Err(error) if is_unparseable_root_state(&error) => {
                tracing::error!(
                    "Approved-root state at {} is unusable ({error}); quarantining it. \
                     Shared folders and the download folder must be re-approved in Settings.",
                    state_path.display()
                );
                quarantine_file(&state_path);
                HashMap::new()
            }
            // The file is intact; we just could not read it this time — a sharing
            // violation from a SYSTEM-level scanner, or a transient I/O error.
            // Treating that as corruption quarantined good state and then wrote an
            // empty set over it, so one unlucky startup permanently unapproved
            // every shared folder and the download folder. Worse, `quarantine_file`
            // renames to a fixed name, so a second occurrence discarded the copy
            // that still held the real approvals. Fail the launch instead and let
            // the user retry, matching `NodeIdentity::load_or_create`, which
            // refuses to mint a new identity on a transient error for the same
            // reason.
            Err(error) => {
                tracing::error!(
                    "Approved-root state at {} could not be read ({error}); refusing to \
                     discard it. Retry, or move the file aside if it is genuinely damaged.",
                    state_path.display()
                );
                return Err(error);
            }
        }
    } else {
        HashMap::new()
    };

    match read_root_transaction(&transaction_path) {
        Ok(Some(transaction)) => {
            let selected = if configured_root_keys(configured_roots) == transaction.configured_keys
            {
                transaction.next
            } else {
                transaction.previous
            };
            roots = selected
                .roots
                .into_iter()
                .map(|root| (path_key(Path::new(&root.configured)), root))
                .collect();
            let data = serde_json::to_vec_pretty(&ApprovedRootRegistry::snapshot_from(&roots))
                .map_err(|error| {
                    io_other(format!("serialize recovered approved roots: {error}"))
                })?;
            crate::security::atomic_write(&state_path, &data, true)?;
            let _ = std::fs::remove_file(&transaction_path);
        }
        Ok(None) => {}
        // Content that will never parse is quarantined; a transient failure to
        // read is not. This used to quarantine on any error kind while claiming
        // parity with the state file, which distinguishes the two — so one
        // sharing violation discarded the crash-recovery journal, and an
        // interrupted settings save could then leave a configured root with no
        // approval record until it was re-approved by hand.
        Err(error) if is_unparseable_root_state(&error) => {
            tracing::error!(
                "Approved-root transaction journal at {} is unusable ({error}); quarantining it.",
                transaction_path.display()
            );
            quarantine_file(&transaction_path);
        }
        Err(error) => {
            tracing::error!(
                "Could not read the approved-root transaction journal at {} ({error}); \
                 leaving it in place for the next launch.",
                transaction_path.display()
            );
        }
    }

    let registry = Arc::new(ApprovedRootRegistry {
        state_path,
        roots: parking_lot::RwLock::new(roots),
    });
    let mut additions = if state_exists {
        Vec::new()
    } else {
        configured_roots.to_vec()
    };
    additions.extend(explicit_additions.iter().cloned());
    let mut reapprovals = reapprovals.to_vec();
    reapprovals.extend(
        reapprovals_if_recorded
            .iter()
            .filter(|root| registry.is_recorded_on_same_volume(Path::new(root.as_str())))
            .cloned(),
    );
    // Startup goes on past roots whose identity changed rather than refusing to
    // run: a folder that was deleted and recreated (or a re-imaged volume)
    // otherwise left the app unable to launch at all, with no in-app way to
    // recover. Their records stay, and verify again once the approved folder is
    // back; until then the Library offers the share for re-approval.
    registry.update_roots_with_policy(
        configured_roots,
        &additions,
        &reapprovals,
        IdentityMismatch::Keep,
    )?;
    *global_slot().write() = Some(registry.clone());
    Ok(registry)
}

/// Whether an error from [`read_persisted_roots`] means the file's *content* is
/// unusable, as opposed to the read itself having failed.
///
/// Both arrive as `io::Error` because the parse failures are wrapped into one,
/// so the kind is what separates "this will never parse" from "try again".
fn is_unparseable_root_state(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
    )
}

fn read_persisted_roots(state_path: &Path) -> io::Result<HashMap<String, ApprovedRoot>> {
    let data = std::fs::read(state_path)?;
    // `InvalidData`, not `Other`: the caller quarantines on that kind and only on
    // that kind, so a parse failure must be distinguishable from the `std::fs::read`
    // above having failed for an environmental reason.
    let persisted: PersistedRoots = serde_json::from_slice(&data).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("parse approved roots: {error}"),
        )
    })?;
    if persisted.version != ROOT_STATE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsupported approved-root state version {}",
                persisted.version
            ),
        ));
    }
    Ok(persisted
        .roots
        .into_iter()
        .map(|root| (path_key(Path::new(&root.configured)), root))
        .collect())
}

fn read_root_transaction(transaction_path: &Path) -> io::Result<Option<PersistedRootTransaction>> {
    let data = match std::fs::read(transaction_path) {
        Ok(data) => data,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    // `InvalidData`, matching `read_persisted_roots`: the caller quarantines on
    // that kind and only on that kind, so a parse failure has to be
    // distinguishable from the `std::fs::read` above failing environmentally.
    let transaction: PersistedRootTransaction = serde_json::from_slice(&data).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("parse approved-root transaction: {error}"),
        )
    })?;
    if transaction.version != ROOT_STATE_VERSION
        || transaction.previous.version != ROOT_STATE_VERSION
        || transaction.next.version != ROOT_STATE_VERSION
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported approved-root transaction version",
        ));
    }
    Ok(Some(transaction))
}

/// Move an unusable state file aside so startup can continue and the original
/// bytes remain available for diagnosis. Best-effort: if the rename fails there
/// is nothing further to do, the caller already treats the state as absent.
fn quarantine_file(path: &Path) {
    let mut quarantined = path.as_os_str().to_os_string();
    quarantined.push(".corrupt.bak");
    if let Err(error) = std::fs::rename(path, PathBuf::from(quarantined)) {
        tracing::warn!("Failed to quarantine {}: {error}", path.display());
    }
}

pub fn approved_roots() -> io::Result<Arc<ApprovedRootRegistry>> {
    global_slot().read().clone().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "approved-root registry is not initialized",
        )
    })
}

pub fn verify_existing_path(candidate: &Path, allowed_roots: &[String]) -> io::Result<PathBuf> {
    approved_roots()?.verify_existing_path(candidate, allowed_roots)
}

/// A finished file at the path Ember recorded when it wrote it, resolved
/// within the approved roots when it is still under one, else within the
/// folder it was written into.
///
/// A download folder stops being an approved root once the user moves to
/// another and no part file is left in it, but what Ember finished there is
/// still the user's download. `recorded` must come from Ember's own record of
/// that write, never from the renderer: outside the roots, all that vouches
/// for it is that it still sits directly in a folder named `landing_dir`
/// (`Downloads`, `Chat Files`), with neither that folder nor the file a
/// reparse point, so nothing swapped in since can send the open elsewhere.
pub fn verify_recorded_file(
    recorded: &Path,
    allowed_roots: &[String],
    landing_dir: &str,
) -> io::Result<PathBuf> {
    verify_recorded_file_nested(recorded, allowed_roots, landing_dir, 0)
}

/// [`verify_recorded_file`], where outside the roots the file may also sit up
/// to `max_depth` folders below `landing_dir` — a download category's folder
/// inside `Downloads` — none of them a reparse point either.
pub fn verify_recorded_file_nested(
    recorded: &Path,
    allowed_roots: &[String],
    landing_dir: &str,
    max_depth: usize,
) -> io::Result<PathBuf> {
    verify_existing_path(recorded, allowed_roots).or_else(|error| {
        verify_in_landing_dir(recorded, landing_dir, max_depth).map_err(|_| error)
    })
}

fn verify_in_landing_dir(recorded: &Path, landing_dir: &str, max_depth: usize) -> io::Result<PathBuf> {
    refuse_network_path_outside(recorded, &[])?;
    let outside = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "target is not where Ember recorded writing it",
        )
    };
    if !recorded.is_absolute() {
        return Err(outside());
    }
    // The nearest ancestor named `landing_dir`, at most `max_depth` folders
    // above the file's own.
    let (depth, landing) = recorded
        .ancestors()
        .skip(1)
        .take(max_depth + 1)
        .enumerate()
        .find(|(_, dir)| is_landing_dir(dir, landing_dir))
        .ok_or_else(outside)?;
    for dir in recorded.ancestors().skip(1).take(depth + 1) {
        ensure_not_reparse(dir)?;
    }
    let canonical_landing = landing.canonicalize()?;
    let canonical = recorded.canonicalize()?;
    if canonical.ancestors().nth(depth + 1) != Some(canonical_landing.as_path())
        || !canonical.is_file()
    {
        return Err(outside());
    }
    ensure_not_reparse(&canonical)?;
    Ok(canonical)
}

/// `dir` is named `landing_dir`, compared as the platform's file system
/// compares names: a folder that already existed as `downloads` is reused,
/// and canonical paths carry its own spelling.
pub fn is_landing_dir(dir: &Path, landing_dir: &str) -> bool {
    dir.file_name().is_some_and(|name| {
        if cfg!(any(windows, target_os = "macos")) {
            name.to_string_lossy().eq_ignore_ascii_case(landing_dir)
        } else {
            name == landing_dir
        }
    })
}

pub fn verify_output_path(candidate: &Path, allowed_roots: &[String]) -> io::Result<PathBuf> {
    approved_roots()?.verify_output_path(candidate, allowed_roots)
}

pub fn ensure_not_reparse(path: &Path) -> io::Result<()> {
    if object_identity(path)?.reparse_point {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("reparse points are not allowed here: {}", path.display()),
        ));
    }
    Ok(())
}

/// Open a new output without following a final reparse point.
pub fn create_new_nofollow(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

fn single_path_component(name: &std::ffi::OsStr) -> io::Result<&std::ffi::OsStr> {
    let as_path = Path::new(name);
    if as_path.components().count() != 1
        || as_path.components().next().is_none_or(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file name must be a single path component",
        ));
    }
    as_path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "file name must be a single path component",
        )
    })
}

#[cfg(unix)]
fn created_ns(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .created()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|duration| {
            duration
                .as_secs()
                .checked_mul(1_000_000_000)
                .and_then(|secs| secs.checked_add(u64::from(duration.subsec_nanos())))
        })
        .unwrap_or(0)
}

#[cfg(unix)]
pub(crate) fn object_identity_from_file(file: &File) -> io::Result<ObjectIdentity> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    Ok(ObjectIdentity {
        volume_serial: metadata.dev(),
        file_id: metadata.ino(),
        attributes: 0,
        reparse_point: false,
        created_ns: created_ns(&metadata),
    })
}

#[cfg(windows)]
pub(crate) fn object_identity_from_file(file: &File) -> io::Result<ObjectIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let result = unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &mut info) };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ObjectIdentity {
        volume_serial: info.dwVolumeSerialNumber as u64,
        file_id: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
        attributes: info.dwFileAttributes,
        reparse_point: leads_elsewhere(file.as_raw_handle().cast(), info.dwFileAttributes),
        created_ns: 0,
    })
}

pub fn opened_file_identity(file: &File) -> io::Result<ObjectIdentity> {
    object_identity_from_file(file)
}

/// The serial of the volume `path` is on, past any junction, symlink or
/// mount point that leads to it: what [`ObjectIdentity::volume_serial`]
/// records for an object there.
#[cfg(windows)]
pub(crate) fn volume_serial(path: &Path) -> io::Result<u64> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES};
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    Ok(object_identity_from_file(&file)?.volume_serial)
}

#[cfg(unix)]
pub(crate) fn volume_serial(path: &Path) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata(path)?.dev())
}

#[cfg(unix)]
fn open_directory_nofollow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

/// `path` as the NUL-terminated wide string `CreateFileW` takes. One too long
/// for `MAX_PATH` gets the extended-length prefix, as `std::fs` gives it, so
/// deep download folders open like any other.
#[cfg(windows)]
fn windows_wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    // `std::fs` adds the prefix from 248 units: a directory's path is
    // limited to `MAX_PATH` less room for an 8.3 file name.
    const LONGEST_UNPREFIXED: usize = 247;
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    let prefixed = |prefix: &str| prefix.encode_utf16().collect::<Vec<u16>>();
    let mut long = if wide.len() <= LONGEST_UNPREFIXED
        || wide.starts_with(&prefixed(r"\\?\"))
        || wide.starts_with(&prefixed(r"\\.\"))
    {
        wide
    } else {
        match std::path::absolute(path) {
            Ok(absolute) => {
                let absolute: Vec<u16> = absolute.as_os_str().encode_wide().collect();
                match absolute.strip_prefix(prefixed(r"\\").as_slice()) {
                    Some(share) => [prefixed(r"\\?\UNC\").as_slice(), share].concat(),
                    None if absolute.get(1) == Some(&u16::from(b':')) => {
                        [prefixed(r"\\?\").as_slice(), absolute.as_slice()].concat()
                    }
                    None => absolute,
                }
            }
            Err(_) => wide,
        }
    };
    long.push(0);
    long
}

#[cfg(windows)]
fn open_windows_path(path: &Path, desired_access: u32, directory: bool) -> io::Result<File> {
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = windows_wide_path(path);
    let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
    if directory {
        flags |= FILE_FLAG_BACKUP_SEMANTICS;
    }
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
}

#[cfg(windows)]
fn create_windows_new_file(path: &Path) -> io::Result<File> {
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };
    const DELETE_ACCESS: u32 = 0x0001_0000;
    const WRITE_DAC_ACCESS: u32 = 0x0004_0000;

    let wide = windows_wide_path(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE | DELETE_ACCESS | WRITE_DAC_ACCESS,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
}

#[cfg(windows)]
fn delete_opened_file(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
    };
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle().cast(),
            FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn open_directory_nofollow(path: &Path) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
    open_windows_path(path, FILE_READ_ATTRIBUTES, true)
}

fn open_verified_directory(
    path: &Path,
    allowed_roots: &[String],
) -> io::Result<(PathBuf, File, ObjectIdentity)> {
    let verified = verify_existing_path(path, allowed_roots)?;
    if !verified.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "approved path is not a directory",
        ));
    }
    ensure_not_reparse(&verified)?;
    let expected = object_identity(&verified)?;
    let handle = open_directory_nofollow(&verified)?;
    let opened = object_identity_from_file(&handle)?;
    if opened != expected || opened.reparse_point || !handle.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "approved directory changed while it was opened",
        ));
    }
    Ok((verified, handle, opened))
}

fn verified_parent_handle(
    parent: &Path,
    allowed_roots: &[String],
) -> io::Result<(PathBuf, File, ObjectIdentity)> {
    refuse_network_path_outside(parent, allowed_roots)?;
    open_verified_directory(parent, allowed_roots)
}

/// Refuse, before anything resolves it, a network path that is not inside an
/// approved root by its text alone. Resolving `\\host\share\x` opens an SMB
/// session that offers the user's NTLM credentials to that host, so the
/// containment checks that canonicalize first had already leaked them by the
/// time they said no. A share the user approved as a root still passes, and so
/// does a path under a root's recorded canonical form: a mapped drive `Z:\x`
/// canonicalizes to `\\?\UNC\server\share\x`, and the move into Downloads and
/// the Library's delete work on canonical paths. A local path is checked
/// exactly as before. Windows only: elsewhere `//x` is an ordinary path.
fn refuse_network_path_outside(candidate: &Path, allowed_roots: &[String]) -> io::Result<()> {
    if !cfg!(windows) {
        return Ok(());
    }
    let text = candidate.to_string_lossy();
    if !crate::security::is_network_path(&text) {
        return Ok(());
    }
    let registry = global_slot().read().clone();
    let inside = allowed_roots
        .iter()
        .filter(|root| !root.is_empty())
        .any(|root| {
            crate::security::path_within_dir(&text, root)
                || registry
                    .as_ref()
                    .and_then(|registry| registry.recorded_canonical(root))
                    .is_some_and(|canonical| crate::security::path_within_dir(&text, &canonical))
        });
    if inside {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "network path is outside the approved roots",
        ))
    }
}

#[cfg(unix)]
fn component_cstring(name: &std::ffi::OsStr) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file name contains NUL"))
}

#[cfg(unix)]
fn openat_child(
    parent: &File,
    name: &std::ffi::OsStr,
    flags: i32,
    mode: libc::mode_t,
) -> io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let name = component_cstring(name)?;
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn link_opened_file_at(
    source: &File,
    destination_parent: &File,
    name: &std::ffi::OsStr,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let destination_name = component_cstring(name)?;
    let empty = c"";
    if unsafe {
        libc::linkat(
            source.as_raw_fd(),
            empty.as_ptr(),
            destination_parent.as_raw_fd(),
            destination_name.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    } == 0
    {
        return Ok(());
    }
    let direct_error = io::Error::last_os_error();
    if direct_error.kind() == io::ErrorKind::AlreadyExists {
        return Err(direct_error);
    }

    // Normal users can be denied AT_EMPTY_PATH even for their own file.
    // Following the procfs descriptor symlink still names the exact open file
    // description, so it retains handle identity without reopening by path.
    let proc_path = std::ffi::CString::new(format!("/proc/self/fd/{}", source.as_raw_fd()))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid source descriptor"))?;
    if unsafe {
        libc::linkat(
            libc::AT_FDCWD,
            proc_path.as_ptr(),
            destination_parent.as_raw_fd(),
            destination_name.as_ptr(),
            libc::AT_SYMLINK_FOLLOW,
        )
    } == 0
    {
        return Ok(());
    }
    let proc_error = io::Error::last_os_error();
    if proc_error.kind() == io::ErrorKind::NotFound {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "handle-relative hard links require AT_EMPTY_PATH or procfs",
        ));
    }
    Err(proc_error)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn link_opened_file_at(
    _source: &File,
    _destination_parent: &File,
    _name: &std::ffi::OsStr,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "this platform has no race-free open-handle hard-link API",
    ))
}

#[cfg(windows)]
fn final_path_from_file(file: &File) -> io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, VOLUME_NAME_DOS,
    };

    let handle = file.as_raw_handle().cast();
    let needed =
        unsafe { GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, FILE_NAME_NORMALIZED) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut wide = vec![0u16; needed as usize + 1];
    let written = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            wide.as_mut_ptr(),
            wide.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    };
    if written == 0 || written as usize >= wide.len() {
        return Err(io::Error::last_os_error());
    }
    wide.truncate(written as usize);
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&wide)))
}

#[cfg(windows)]
fn opened_child_parent_matches(file: &File, verified_parent: &Path) -> io::Result<bool> {
    let opened = final_path_from_file(file)?;
    let Some(opened_parent) = opened.parent() else {
        return Ok(false);
    };
    Ok(path_key(opened_parent) == path_key(verified_parent))
}

#[cfg(windows)]
fn link_opened_file_at(
    source: &File,
    destination_parent: &File,
    name: &std::ffi::OsStr,
) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Wdk::Storage::FileSystem::{
        FileLinkInformation, NtSetInformationFile, FILE_LINK_INFORMATION, FILE_LINK_INFORMATION_0,
    };
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    let wide: Vec<u16> = name.encode_wide().collect();
    let name_bytes = wide
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "hard-link name is too long"))?;
    let header_len = std::mem::offset_of!(FILE_LINK_INFORMATION, FileName);
    let total_len = header_len
        .checked_add(name_bytes as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "hard-link name is too long"))?;
    let word_size = std::mem::size_of::<usize>();
    let mut storage = vec![0usize; total_len.div_ceil(word_size)];
    let info = storage.as_mut_ptr().cast::<FILE_LINK_INFORMATION>();
    unsafe {
        std::ptr::write(
            info,
            FILE_LINK_INFORMATION {
                Anonymous: FILE_LINK_INFORMATION_0 {
                    ReplaceIfExists: false,
                },
                RootDirectory: destination_parent.as_raw_handle().cast(),
                FileNameLength: name_bytes,
                FileName: [0],
            },
        );
        std::ptr::copy_nonoverlapping(
            wide.as_ptr(),
            std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
            wide.len(),
        );
    }

    let mut status_block = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtSetInformationFile(
            source.as_raw_handle().cast(),
            &mut status_block,
            info.cast(),
            u32::try_from(total_len).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "link buffer too large")
            })?,
            FileLinkInformation,
        )
    };
    if status < 0 {
        let os_error = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(os_error as i32));
    }
    Ok(())
}

/// Open an existing approved regular file and validate the opened object before
/// returning it. No truncation or write occurs until this validation succeeds.
pub fn open_existing_approved(
    path: &Path,
    allowed_roots: &[String],
    writable: bool,
) -> io::Result<(PathBuf, File)> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let name =
        single_path_component(path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path has no file name")
        })?)?;
    let (verified_parent, parent_handle, parent_identity) =
        verified_parent_handle(parent, allowed_roots)?;
    let verified = verified_parent.join(name);
    #[cfg(unix)]
    let _ = &parent_identity;
    #[cfg(windows)]
    let _ = &parent_handle;

    #[cfg(unix)]
    let file = {
        let access = if writable {
            libc::O_RDWR
        } else {
            libc::O_RDONLY
        };
        openat_child(
            &parent_handle,
            name,
            access | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )?
    };
    #[cfg(windows)]
    let file = {
        use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
        let access = if writable {
            GENERIC_READ | GENERIC_WRITE
        } else {
            GENERIC_READ
        };
        let file = open_windows_path(&verified, access, false)?;
        if object_identity(&verified_parent)? != parent_identity
            || !opened_child_parent_matches(&file, &verified_parent)?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "opened file escaped or replaced its approved parent",
            ));
        }
        file
    };

    let opened = object_identity_from_file(&file)?;
    if opened.reparse_point || !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "approved final component is not a regular non-reparse file",
        ));
    }
    Ok((verified, file))
}

fn split_verified_file_parent(
    path: &Path,
    allowed_roots: &[String],
) -> io::Result<(PathBuf, File, ObjectIdentity, std::ffi::OsString)> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let name =
        single_path_component(path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path has no file name")
        })?)?;
    let (verified_parent, parent_handle, parent_identity) =
        verified_parent_handle(parent, allowed_roots)?;
    Ok((
        verified_parent,
        parent_handle,
        parent_identity,
        name.to_os_string(),
    ))
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HardLinkTestPoint {
    SourcePinned,
    DestinationLinked,
}

#[cfg(test)]
struct HardLinkTestHook {
    point: HardLinkTestPoint,
    reached: std::sync::mpsc::SyncSender<()>,
    resume: parking_lot::Mutex<std::sync::mpsc::Receiver<()>>,
}

#[cfg(test)]
fn hard_link_test_hook_slot(
) -> &'static parking_lot::Mutex<Option<std::sync::Arc<HardLinkTestHook>>> {
    static SLOT: OnceLock<parking_lot::Mutex<Option<std::sync::Arc<HardLinkTestHook>>>> =
        OnceLock::new();
    SLOT.get_or_init(|| parking_lot::Mutex::new(None))
}

#[cfg(test)]
fn install_hard_link_test_hook(
    point: HardLinkTestPoint,
) -> (
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::SyncSender<()>,
) {
    let (reached_tx, reached_rx) = std::sync::mpsc::sync_channel(0);
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(0);
    let hook = std::sync::Arc::new(HardLinkTestHook {
        point,
        reached: reached_tx,
        resume: parking_lot::Mutex::new(resume_rx),
    });
    let previous = hard_link_test_hook_slot().lock().replace(hook);
    assert!(previous.is_none(), "hard-link test hook already installed");
    (reached_rx, resume_tx)
}

#[cfg(test)]
fn hard_link_test_pause(point: HardLinkTestPoint) {
    let hook = {
        let mut slot = hard_link_test_hook_slot().lock();
        if slot.as_ref().is_some_and(|hook| hook.point == point) {
            slot.take()
        } else {
            None
        }
    };
    if let Some(hook) = hook {
        let _ = hook.reached.send(());
        let _ = hook.resume.lock().recv();
    }
}

/// Create a hard link to the exact opened source object. The destination name
/// is claimed exclusively and then reopened without following reparses; a
/// path swap can therefore cause a clean failure but cannot publish a
/// different object.
pub fn hard_link_approved(
    source_path: &Path,
    destination_path: &Path,
    allowed_roots: &[String],
    expected_source: &ObjectIdentity,
) -> io::Result<PathBuf> {
    let (verified_source, source) = open_existing_approved(source_path, allowed_roots, false)?;
    let source_identity = object_identity_from_file(&source)?;
    if &source_identity != expected_source {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "approved hard-link source changed identity",
        ));
    }

    let (destination_parent, destination_parent_handle, destination_parent_identity, name) =
        split_verified_file_parent(destination_path, allowed_roots)?;
    let destination = destination_parent.join(&name);

    #[cfg(unix)]
    {
        let _ = (&verified_source, destination_parent_identity);
        #[cfg(test)]
        hard_link_test_pause(HardLinkTestPoint::SourcePinned);
        link_opened_file_at(&source, &destination_parent_handle, &name)?;
        #[cfg(test)]
        hard_link_test_pause(HardLinkTestPoint::DestinationLinked);

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let linked_result = openat_child(
            &destination_parent_handle,
            &name,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        );
        #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
        let linked_result = openat_child(
            &destination_parent_handle,
            &name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        );
        let linked = match linked_result {
            Ok(linked) => linked,
            Err(error) => {
                // If the name still denotes our exact source object, remove
                // only that identity. A replacement (including a symlink)
                // fails the identity gate and is left untouched.
                let _ =
                    remove_approved_file_if_identity(&destination, allowed_roots, &source_identity);
                return Err(error);
            }
        };
        let linked_identity = object_identity_from_file(&linked)?;
        if linked_identity != source_identity
            || linked_identity.reparse_point
            || !linked.metadata()?.is_file()
        {
            // The source handle was linked atomically, so an identity mismatch
            // means the destination name was replaced after the link. Never
            // unlink that replacement by pathname.
            let _ = remove_approved_file_if_identity(&destination, allowed_roots, &source_identity);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "hard-link destination did not bind the verified source",
            ));
        }
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
        const DELETE_ACCESS: u32 = 0x0001_0000;
        let link_source = open_windows_path(
            &verified_source,
            FILE_READ_ATTRIBUTES | DELETE_ACCESS,
            false,
        )?;
        let link_source_identity = object_identity_from_file(&link_source)?;
        let source_parent = verified_source
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "source has no parent"))?;
        if link_source_identity != source_identity
            || link_source_identity.reparse_point
            || !link_source.metadata()?.is_file()
            || !opened_child_parent_matches(&link_source, source_parent)?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "approved hard-link source changed before handle pinning",
            ));
        }

        #[cfg(test)]
        hard_link_test_pause(HardLinkTestPoint::SourcePinned);
        link_opened_file_at(&link_source, &destination_parent_handle, &name)?;
        #[cfg(test)]
        hard_link_test_pause(HardLinkTestPoint::DestinationLinked);

        let linked =
            match open_windows_path(&destination, FILE_READ_ATTRIBUTES | DELETE_ACCESS, false) {
                Ok(linked) => linked,
                Err(error) => {
                    let _ = remove_approved_file_if_identity(
                        &destination,
                        allowed_roots,
                        &source_identity,
                    );
                    return Err(error);
                }
            };
        let linked_identity = object_identity_from_file(&linked)?;
        if linked_identity != source_identity
            || linked_identity.reparse_point
            || !linked.metadata()?.is_file()
        {
            // A different identity can only be a replacement installed after
            // the handle-relative link. It is not ours, so never delete it.
            let _ = remove_approved_file_if_identity(&destination, allowed_roots, &source_identity);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "hard-link destination did not bind the verified source",
            ));
        }
        if object_identity(&destination_parent)? != destination_parent_identity
            || !opened_child_parent_matches(&linked, &destination_parent)?
        {
            // `linked` is still the exact source object this call linked.
            // Handle deletion therefore cannot target a path replacement.
            delete_opened_file(&linked)?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "hard-link destination parent changed during publication",
            ));
        }
    }

    Ok(destination)
}

/// Rename `source_path` to `destination_path` in the same approved directory,
/// failing with `AlreadyExists` instead of replacing whatever is there. The
/// rename is relative to the verified directory's handle and the source must
/// still be `expected_source`; on Windows the exact opened object is renamed,
/// elsewhere a swap of the name is caught afterwards and reported.
pub fn rename_approved_no_replace(
    source_path: &Path,
    destination_path: &Path,
    allowed_roots: &[String],
    expected_source: &ObjectIdentity,
) -> io::Result<PathBuf> {
    move_approved_no_replace_inner(
        source_path,
        destination_path,
        allowed_roots,
        expected_source,
        true,
    )
}

/// [`rename_approved_no_replace`] into another approved directory on the same
/// volume, so the file is renamed rather than copied: across volumes it fails
/// instead. Both directories are pinned, and on Windows the exact opened
/// object is moved.
pub fn move_approved_no_replace(
    source_path: &Path,
    destination_path: &Path,
    allowed_roots: &[String],
    expected_source: &ObjectIdentity,
) -> io::Result<PathBuf> {
    move_approved_no_replace_inner(
        source_path,
        destination_path,
        allowed_roots,
        expected_source,
        false,
    )
}

fn move_approved_no_replace_inner(
    source_path: &Path,
    destination_path: &Path,
    allowed_roots: &[String],
    expected_source: &ObjectIdentity,
    same_directory: bool,
) -> io::Result<PathBuf> {
    let (parent, parent_handle, parent_identity, source_name) =
        split_verified_file_parent(source_path, allowed_roots)?;
    let (destination_parent, destination_handle, destination_parent_identity, destination_name) =
        split_verified_file_parent(destination_path, allowed_roots)?;
    if same_directory && destination_parent_identity != parent_identity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "approved rename must stay in one directory",
        ));
    }
    let destination = destination_parent.join(&destination_name);

    #[cfg(unix)]
    {
        let _ = &parent;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let source = openat_child(&parent_handle, &source_name, flags, 0)?;
        if &object_identity_from_file(&source)? != expected_source {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "approved rename source changed identity",
            ));
        }
        rename_at_no_replace(&parent_handle, &source_name, &destination_handle, &destination_name)?;
        let renamed = openat_child(&destination_handle, &destination_name, flags, 0)?;
        if &object_identity_from_file(&renamed)? != expected_source {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "approved rename published a replaced source",
            ));
        }
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
        const DELETE_ACCESS: u32 = 0x0001_0000;
        let _ = &parent_handle;
        let source = open_windows_path(
            &parent.join(&source_name),
            FILE_READ_ATTRIBUTES | DELETE_ACCESS,
            false,
        )?;
        let source_identity = object_identity_from_file(&source)?;
        if &source_identity != expected_source
            || source_identity.reparse_point
            || !source.metadata()?.is_file()
            || object_identity(&parent)? != parent_identity
            || !opened_child_parent_matches(&source, &parent)?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "approved rename source changed before handle pinning",
            ));
        }
        rename_opened_file_at(&source, &destination_handle, &destination_name)?;
        if object_identity(&destination_parent)? != destination_parent_identity
            || !opened_child_parent_matches(&source, &destination_parent)?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "approved rename left its directory",
            ));
        }
    }

    Ok(destination)
}

#[cfg(target_os = "linux")]
fn rename_at_no_replace(
    from_parent: &File,
    from: &std::ffi::OsStr,
    to_parent: &File,
    to: &std::ffi::OsStr,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (from_c, to_c) = (component_cstring(from)?, component_cstring(to)?);
    let (from_fd, to_fd) = (from_parent.as_raw_fd(), to_parent.as_raw_fd());
    if unsafe {
        libc::renameat2(from_fd, from_c.as_ptr(), to_fd, to_c.as_ptr(), libc::RENAME_NOREPLACE)
    } != 0
    {
        let error = io::Error::last_os_error();
        // A file system without RENAME_NOREPLACE.
        if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) {
            return link_then_unlink_at(from_parent, from, to_parent, to);
        }
        return Err(error);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn rename_at_no_replace(
    from_parent: &File,
    from: &std::ffi::OsStr,
    to_parent: &File,
    to: &std::ffi::OsStr,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (from, to) = (component_cstring(from)?, component_cstring(to)?);
    let (from_fd, to_fd) = (from_parent.as_raw_fd(), to_parent.as_raw_fd());
    if unsafe { libc::renameatx_np(from_fd, from.as_ptr(), to_fd, to.as_ptr(), libc::RENAME_EXCL) }
        != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn link_then_unlink_at(
    from_parent: &File,
    from: &std::ffi::OsStr,
    to_parent: &File,
    to: &std::ffi::OsStr,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (from, to) = (component_cstring(from)?, component_cstring(to)?);
    let (from_fd, to_fd) = (from_parent.as_raw_fd(), to_parent.as_raw_fd());
    if unsafe { libc::linkat(from_fd, from.as_ptr(), to_fd, to.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::unlinkat(from_fd, from.as_ptr(), 0) } != 0 {
        let error = io::Error::last_os_error();
        // Not moved after all: take the new name back off, so a retry does
        // not find it taken and link the file under yet another name.
        unsafe { libc::unlinkat(to_fd, to.as_ptr(), 0) };
        return Err(error);
    }
    Ok(())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn rename_at_no_replace(
    from_parent: &File,
    from: &std::ffi::OsStr,
    to_parent: &File,
    to: &std::ffi::OsStr,
) -> io::Result<()> {
    link_then_unlink_at(from_parent, from, to_parent, to)
}

/// Rename the opened `file` to `parent/<name>`, refusing to replace an
/// existing `name`.
#[cfg(windows)]
fn rename_opened_file_at(file: &File, parent: &File, name: &std::ffi::OsStr) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Wdk::Storage::FileSystem::{
        FileRenameInformation, NtSetInformationFile, FILE_RENAME_INFORMATION,
        FILE_RENAME_INFORMATION_0,
    };
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    let wide: Vec<u16> = name.encode_wide().collect();
    let name_bytes = wide
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "rename target is too long"))?;
    let header_len = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let total_len = header_len
        .checked_add(name_bytes as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "rename target is too long"))?;
    let word_size = std::mem::size_of::<usize>();
    let mut storage = vec![0usize; total_len.div_ceil(word_size)];
    let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    unsafe {
        std::ptr::write(
            info,
            FILE_RENAME_INFORMATION {
                Anonymous: FILE_RENAME_INFORMATION_0 {
                    ReplaceIfExists: false,
                },
                RootDirectory: parent.as_raw_handle().cast(),
                FileNameLength: name_bytes,
                FileName: [0],
            },
        );
        std::ptr::copy_nonoverlapping(
            wide.as_ptr(),
            std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
            wide.len(),
        );
    }

    let mut status_block = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle().cast(),
            &mut status_block,
            info.cast(),
            u32::try_from(total_len).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "rename buffer too large")
            })?,
            FileRenameInformation,
        )
    };
    if status < 0 {
        let os_error = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(os_error as i32));
    }
    Ok(())
}

fn remove_approved_file_inner(
    path: &Path,
    allowed_roots: &[String],
    expected: Option<&ObjectIdentity>,
) -> io::Result<()> {
    let (verified_parent, parent_handle, parent_identity, name) =
        split_verified_file_parent(path, allowed_roots)?;
    #[cfg(unix)]
    let _ = (&verified_parent, &parent_identity);
    #[cfg(windows)]
    let _ = &parent_handle;

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let opened = openat_child(
            &parent_handle,
            &name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )?;
        let opened_identity = object_identity_from_file(&opened)?;
        if expected.is_some_and(|identity| identity != &opened_identity)
            || opened_identity.reparse_point
            || !opened.metadata()?.is_file()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "approved file changed before deletion",
            ));
        }
        let original_name = component_cstring(&name)?;
        let quarantine_component = format!(".ember-delete-{}", random_hex());
        let quarantine_name = component_cstring(std::ffi::OsStr::new(&quarantine_component))?;
        // POSIX has no portable unlink-by-file-descriptor. Atomically move the
        // current final component to an unguessable name first, then verify
        // that moved object before unlinking it. A swap at the original name
        // can therefore move an unexpected object aside, but it cannot delete
        // that unexpected object.
        if unsafe {
            libc::renameat(
                parent_handle.as_raw_fd(),
                original_name.as_ptr(),
                parent_handle.as_raw_fd(),
                quarantine_name.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let quarantined = openat_child(
            &parent_handle,
            std::ffi::OsStr::new(&quarantine_component),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )?;
        if object_identity_from_file(&quarantined)? != opened_identity
            || !quarantined.metadata()?.is_file()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "approved file changed during deletion quarantine",
            ));
        }
        if unsafe { libc::unlinkat(parent_handle.as_raw_fd(), quarantine_name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
        const DELETE_ACCESS: u32 = 0x0001_0000;
        let opened = open_windows_path(
            &verified_parent.join(&name),
            DELETE_ACCESS | FILE_READ_ATTRIBUTES,
            false,
        )?;
        let opened_identity = object_identity_from_file(&opened)?;
        if expected.is_some_and(|identity| identity != &opened_identity)
            || opened_identity.reparse_point
            || object_identity(&verified_parent)? != parent_identity
            || !opened_child_parent_matches(&opened, &verified_parent)?
            || !opened.metadata()?.is_file()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "approved file changed before deletion",
            ));
        }
        delete_opened_file(&opened)
    }
}

/// Verify `parent`, hold its directory handle, and create `parent/<name>`
/// relative to that handle on Unix. Windows lacks a stable Win32
/// handle-relative create primitive, so it validates both the opened file's
/// final parent and the pinned parent before returning, without deleting by
/// pathname on failure.
pub fn create_new_in_approved_parent(
    parent: &Path,
    name: &std::ffi::OsStr,
    allowed_roots: &[String],
) -> io::Result<(PathBuf, File)> {
    let file_name = single_path_component(name)?;
    let (verified_parent, parent_handle, parent_identity) =
        verified_parent_handle(parent, allowed_roots)?;
    #[cfg(unix)]
    let _ = &parent_identity;
    #[cfg(windows)]
    let _ = &parent_handle;
    let candidate = verified_parent.join(file_name);

    #[cfg(unix)]
    let file = openat_child(
        &parent_handle,
        file_name,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )?;
    #[cfg(windows)]
    let file = create_windows_new_file(&candidate)?;

    let opened = object_identity_from_file(&file)?;
    if opened.reparse_point || !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "created output is not a regular non-reparse file",
        ));
    }
    #[cfg(windows)]
    {
        if object_identity(&verified_parent)? != parent_identity
            || !opened_child_parent_matches(&file, &verified_parent)?
        {
            // Never clean up through `candidate`: a swapped parent could make
            // pathname deletion target an unrelated file. Closing leaves at
            // worst the empty, exclusively-created object for orphan cleanup.
            let _ = delete_opened_file(&file);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "approved parent changed during create",
            ));
        }
    }
    Ok((candidate, file))
}

/// Open an existing approved path for read/write, or create it under a pinned
/// parent when absent. Existing files are opened and handle-validated before
/// truncation.
pub fn open_or_create_approved(
    path: &Path,
    allowed_roots: &[String],
    truncate_existing: bool,
) -> io::Result<(PathBuf, File)> {
    match open_existing_approved(path, allowed_roots, true) {
        Ok((verified, file)) => {
            if truncate_existing {
                file.set_len(0)?;
            }
            return Ok((verified, file));
        }
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        Err(_) => {}
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    create_new_in_approved_parent(parent, name, allowed_roots)
}

/// Ensure `root/<name>` exists as a real directory inside an approved root.
/// Unix creation is directory-handle-relative. Windows validates the opened
/// directory's final parent before returning and performs no path cleanup if a
/// parent swap is detected.
pub fn prepare_approved_subdir(
    root: &Path,
    name: &str,
    allowed_roots: &[String],
) -> io::Result<PathBuf> {
    prepare_approved_subdir_with(root, name, allowed_roots, false)
}

/// [`prepare_approved_subdir`] for a folder the user files finished downloads
/// in, such as a download category's: on Unix one it creates takes the
/// permission bits of `root` (still under the umask) rather than owner-only,
/// so a `Downloads` opened up to a media server running as another user
/// opens its category folders too, and a private one keeps them private.
/// Windows folders inherit their parent's ACL either way.
pub fn prepare_approved_subdir_like_parent(
    root: &Path,
    name: &str,
    allowed_roots: &[String],
) -> io::Result<PathBuf> {
    prepare_approved_subdir_with(root, name, allowed_roots, true)
}

fn prepare_approved_subdir_with(
    root: &Path,
    name: &str,
    allowed_roots: &[String],
    like_parent: bool,
) -> io::Result<PathBuf> {
    #[cfg(windows)]
    let _ = like_parent;
    let file_name = single_path_component(std::ffi::OsStr::new(name))?;
    let (verified_root, root_handle, root_identity) = open_verified_directory(root, allowed_roots)?;
    #[cfg(unix)]
    let _ = &root_identity;
    #[cfg(windows)]
    let _ = &root_handle;
    let candidate = verified_root.join(file_name);

    #[cfg(unix)]
    let open_child = || {
        openat_child(
            &root_handle,
            file_name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
    };
    // Attributes only: asking to delete it as well fails with a sharing
    // violation while any program holds the folder as its working folder.
    #[cfg(windows)]
    let open_child = || {
        use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
        open_windows_path(&candidate, FILE_READ_ATTRIBUTES, true)
    };

    let directory = match open_child() {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                use std::os::unix::fs::PermissionsExt;
                let mode = if like_parent {
                    root_handle.metadata()?.permissions().mode() & 0o777
                } else {
                    0o700
                };
                let name = component_cstring(file_name)?;
                if unsafe {
                    libc::mkdirat(root_handle.as_raw_fd(), name.as_ptr(), mode as libc::mode_t)
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            #[cfg(windows)]
            std::fs::create_dir(&candidate)?;
            open_child()?
        }
        Err(error) => return Err(error),
    };
    let opened = object_identity_from_file(&directory)?;
    if opened.reparse_point || !directory.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "approved subdirectory is not a real directory",
        ));
    }
    #[cfg(windows)]
    {
        if object_identity(&verified_root)? != root_identity
            || !opened_child_parent_matches(&directory, &verified_root)?
        {
            // Do not delete the opened directory on mismatch: after a junction
            // swap of the approved root, that handle may point at an
            // attacker-chosen path. Leaving an orphan under our real root is
            // preferable to deleting outside the approved tree.
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "approved root changed during directory create/open",
            ));
        }
    }
    Ok(candidate)
}

/// Re-pin an output parent and create a new file without following a final
/// reparse. Used by completion/copy paths after `verify_output_path`.
pub fn create_new_verified_output(
    verified_output: &Path,
    allowed_roots: &[String],
) -> io::Result<(PathBuf, File)> {
    let parent = verified_output
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "output has no parent"))?;
    let name = verified_output
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "output has no file name"))?;
    create_new_in_approved_parent(parent, name, allowed_roots)
}

/// Remove a regular file without allowing a swapped pathname to redirect the
/// deletion outside an approved directory handle.
pub fn remove_approved_file(path: &Path, allowed_roots: &[String]) -> io::Result<()> {
    remove_approved_file_inner(path, allowed_roots, None)
}

/// Remove only if the final component still names the exact object previously
/// pinned by the caller. Used by delayed/retried cleanup paths.
pub fn remove_approved_file_if_identity(
    path: &Path,
    allowed_roots: &[String],
    expected: &ObjectIdentity,
) -> io::Result<()> {
    remove_approved_file_inner(path, allowed_roots, Some(expected))
}

/// Private, random, per-process directory beneath a pinned system temp root.
pub struct PinnedTempDir {
    path: PathBuf,
    temp_root: PathBuf,
    temp_identity: ObjectIdentity,
    own_identity: ObjectIdentity,
}

/// Remove `%TEMP%/Ember` working directories belonging to a run that has ended.
///
/// A [`PinnedTempDir`] reclaims itself on `Drop`, and for previews the only
/// production trigger for that drop is the graceful-shutdown path — so a crash,
/// a kill, or an OS shutdown leaves the whole directory behind. The name carries
/// the pid, so the next launch creates a fresh one and never looks at the old,
/// and Windows does not reclaim `%TEMP%` on its own. Each preview inside is
/// bounded only by `PREVIEW_MAX_BYTES` (64 MiB), so without this they accumulate
/// across restarts for as long as the install lives.
///
/// Safe to key on the pid because single-instance is enforced at startup: a
/// directory tagged with any other pid cannot belong to a live Ember.
pub fn sweep_orphaned_temp_dirs() {
    let Ok(temp_root) = std::env::temp_dir().canonicalize() else {
        return;
    };
    let base = temp_root.join("Ember");
    let Ok(entries) = std::fs::read_dir(&base) else {
        return;
    };
    let own_pid = std::process::id().to_string();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        // `{kind}-{pid}-{hex}`. `kind` may itself contain a dash, and the hex
        // suffix never does, so the pid is always the second-from-last segment.
        let parts: Vec<&str> = name.split('-').collect();
        let Some(pid) = parts.len().checked_sub(2).map(|index| parts[index]) else {
            continue;
        };
        if pid == own_pid || pid.parse::<u32>().is_err() {
            continue;
        }
        if !entry.path().is_dir() {
            continue;
        }
        match std::fs::remove_dir_all(entry.path()) {
            Ok(()) => tracing::info!(
                "Removed an abandoned Ember temp directory ({name}); a previous run did not \
                 shut down cleanly"
            ),
            Err(error) => tracing::warn!(
                %error,
                "could not remove the abandoned Ember temp directory {name}"
            ),
        }
    }
}

impl PinnedTempDir {
    pub fn create(kind: &str) -> io::Result<Self> {
        let temp_root = std::env::temp_dir().canonicalize()?;
        ensure_not_reparse(&temp_root)?;
        let temp_identity = object_identity(&temp_root)?;
        let base = temp_root.join("Ember");
        if !base.exists() {
            std::fs::create_dir(&base)?;
        }
        ensure_not_reparse(&base)?;
        crate::security::restrict_file_permissions_checked(&base)?;
        for _ in 0..32 {
            let path = base.join(format!(
                "{}-{}-{}",
                crate::security::sanitize_filename(kind),
                std::process::id(),
                random_hex()
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => {
                    crate::security::restrict_file_permissions_checked(&path)?;
                    let own_identity = object_identity(&path)?;
                    return Ok(Self {
                        path,
                        temp_root,
                        temp_identity,
                        own_identity,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate private temp directory",
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn verify(&self) -> io::Result<()> {
        if self.temp_root.canonicalize()? != self.temp_root
            || object_identity(&self.temp_root)? != self.temp_identity
            || self.path.canonicalize()? != self.path
            || object_identity(&self.path)? != self.own_identity
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pinned temporary directory changed identity",
            ));
        }
        ensure_not_reparse(&self.temp_root)?;
        ensure_not_reparse(&self.path)
    }

    pub fn create_random_file(&self, stem: &str, extension: &str) -> io::Result<(PathBuf, File)> {
        self.verify()?;
        let stem = crate::security::sanitize_filename(stem);
        let extension = crate::security::sanitize_filename(extension);
        for _ in 0..32 {
            let name = if extension.is_empty() {
                format!("{stem}-{}", random_hex())
            } else {
                format!("{stem}-{}.{}", random_hex(), extension)
            };
            let path = self.path.join(name);
            match create_new_nofollow(&path) {
                Ok(file) => {
                    // The shared helper re-opens no-follow with WRITE_DAC;
                    // `create_new_nofollow` does not request that access, so the
                    // returned handle cannot carry the ACL write itself.
                    crate::security::restrict_file_permissions_checked(&path)?;
                    return Ok((path, file));
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate private temporary file",
        ))
    }
}

impl Drop for PinnedTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

const PASSIVE_EXTENSIONS: &[&str] = &[
    // Plain, non-script text/data.
    "txt", "md", "csv", "json", "xml",
    // Raster images (SVG/HTML deliberately excluded).
    "bmp", "gif", "jpeg", "jpg", "png", "webp",
    // Media handled by passive players. This has to cover every extension
    // `network::ed2k::preview` will offer to preview, or the Preview button
    // enables itself and `launch_preview` then refuses after copying the
    // verified prefix — see
    // `preview::tests::every_previewable_extension_can_actually_be_launched`.
    // All of these are container/codec formats a media player decodes; none
    // carries script or markup, which is the line this list draws.
    "3gp", "aac", "ape", "avi", "divx", "flac", "flv", "m4a", "m4v", "mkv", "mov", "mp3", "mp4",
    "mpeg", "mpg", "ogg", "ogm", "ogv", "opus", "rm", "rmvb", "ts", "vob", "wav", "webm", "wma",
    "wmv",
    // PDF is retained for ordinary document usability; active office and
    // archive/container formats remain reveal-only.
    "pdf",
];

fn normalized_open_extension(name: &str) -> Option<String> {
    let component = Path::new(name).file_name()?.to_string_lossy();
    if component.contains('\0') || component.contains(':') {
        return None;
    }
    let normalized = component.trim_end_matches([' ', '.']);
    if normalized.is_empty() {
        return None;
    }
    Path::new(normalized)
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.trim_end_matches([' ', '.']).to_ascii_lowercase())
        .filter(|extension| !extension.is_empty())
}

/// Conservative one-click launch policy. The declared network name and the
/// actual canonical target must resolve to the same passive extension after
/// Windows trailing-dot/space normalization; ADS syntax is always rejected.
pub fn passive_type_agrees(declared_name: &str, actual_target: &Path) -> bool {
    let Some(declared) = normalized_open_extension(declared_name) else {
        return false;
    };
    let Some(actual_name) = actual_target.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let Some(actual) = normalized_open_extension(actual_name) else {
        return false;
    };
    declared == actual && PASSIVE_EXTENSIONS.contains(&actual.as_str())
}

/// Absolute path to a Windows system binary, e.g. `"explorer.exe"` or
/// `r"System32\netsh.exe"`.
///
/// `CreateProcessW` searches the running executable's directory and the
/// process working directory *before* `System32`, and the NSIS installer
/// defaults to a per-user, user-writable install directory — so spawning any
/// of these by bare name lets a same-user attacker who drops `explorer.exe`
/// or `netsh.exe` next to `Ember.exe` run their code in our process context.
/// Note that `explorer.exe` lives in `%SystemRoot%` itself while the rest
/// live under `System32`, hence the caller-supplied relative path.
#[cfg(windows)]
pub(crate) fn windows_system_path(relative: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(
        std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
    )
    .join(relative)
}

/// Rewrite a `canonicalize`d Windows path for Shell APIs. `\\?\C:\...` loses
/// the prefix; `\\?\UNC\server\share` must become `\\server\share`, not the
/// relative-looking `UNC\server\share` that a naive `\\?\` strip produces.
#[cfg(any(windows, test))]
fn strip_extended_path_prefix(value: &str) -> String {
    match value.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => value.strip_prefix(r"\\?\").unwrap_or(value).to_string(),
    }
}

#[cfg(windows)]
#[cfg(feature = "desktop")]
pub fn reveal_in_file_manager(path: &Path) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    let value = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not UTF-8"))?;
    if value.contains('"') || value.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains unsupported characters",
        ));
    }
    let clean = strip_extended_path_prefix(value);
    std::process::Command::new(windows_system_path("explorer.exe"))
        .raw_arg(format!(r#"/select,"{clean}""#))
        .spawn()?;
    Ok(())
}

/// Launch `path` in the user's default application.
///
/// On Windows the extended-length `\\?\` prefix has to come off first. Every
/// path here comes from `canonicalize`, which always produces that form, and
/// the Shell APIs behind `opener` reject it — so "Open" failed for every file
/// while the neighbouring "Show in folder" worked, because
/// `reveal_in_file_manager` already strips it. A path that genuinely needs
/// the prefix to exceed MAX_PATH cannot be launched by the shell either way.
#[cfg(target_os = "windows")]
#[cfg(feature = "desktop")]
pub fn open_with_default_app(path: &Path) -> io::Result<()> {
    let value = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not UTF-8"))?;
    let clean = strip_extended_path_prefix(value);
    opener::open(clean).map_err(|e| io::Error::other(e.to_string()))
}

/// Launch `path` in the user's default application.
///
/// Linux cannot hand this straight to `opener`, because an AppImage does not
/// run in an ordinary environment. The `AppRun` prepends the bundled tree to
/// `LD_LIBRARY_PATH`, the GStreamer plugin paths and `XDG_DATA_DIRS` so *this*
/// process can find its own WebKit; `xdg-open` then hands the file to Totem,
/// mpv or VLC, which start against those libraries and die immediately. Both
/// Preview and Open end up here, which is why both looked like they did
/// nothing at all. So the AppDir is subtracted from the child's environment
/// before the host's `xdg-open` is asked to take over.
#[cfg(target_os = "linux")]
#[cfg(feature = "desktop")]
pub fn open_with_default_app(path: &Path) -> io::Result<()> {
    spawn_linux_host_open(path.as_os_str())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
#[cfg(feature = "desktop")]
pub fn open_with_default_app(path: &Path) -> io::Result<()> {
    opener::open(path).map_err(|e| io::Error::other(e.to_string()))
}

/// Hand `file` to `player`, the external media player the user chose.
///
/// Spawned directly, never through a shell and never through `opener`: the
/// program is named by configuration and the file by us, so there is no
/// command line for either to be re-parsed out of. Nothing is waited on, for
/// the same reason [`spawn_linux_host_open`] waits on nothing — a player runs
/// until the user closes it.
///
/// On Linux the AppImage runtime is subtracted first. This is the same trap
/// `open_with_default_app` documents: a player started with the bundle's
/// `LD_LIBRARY_PATH` and GStreamer paths in place dies immediately, which is
/// what made Preview look like it did nothing at all. Choosing the player
/// explicitly does not change that — it only changes who picks the binary.
///
/// On Windows the `\\?\` prefix comes off for the reason
/// [`open_with_default_app`] gives, and because some players (VLC among them)
/// cannot open the extended form either.
#[cfg(feature = "desktop")]
pub fn launch_with_player(player: &Path, file: &Path) -> io::Result<()> {
    use std::process::Stdio;
    let mut cmd = std::process::Command::new(player);
    #[cfg(all(unix, not(target_os = "macos")))]
    apply_host_desktop_env(&mut cmd);
    #[cfg(windows)]
    {
        let value = file
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not UTF-8"))?;
        cmd.arg(strip_extended_path_prefix(value));
    }
    #[cfg(not(windows))]
    cmd.arg(file);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

/// Launch an already-validated URL with the user's default handler.
///
/// Same AppImage problem as [`open_with_default_app`], and worse in one
/// respect: a browser started with the bundle's `LD_LIBRARY_PATH` in place
/// usually refuses to come up at all, so the website button, the share targets
/// and a link opened from a room were dead on Linux for the same reason
/// Preview was.
///
/// Deciding whether a URL is *safe* to open belongs to the caller — see
/// `validate_external_url` and the consent gates in `commands::settings`. This
/// only decides how it is launched.
#[cfg(feature = "desktop")]
pub fn open_url_with_default_app(url: &str) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        spawn_linux_host_open(std::ffi::OsStr::new(url))
    }
    #[cfg(not(target_os = "linux"))]
    {
        opener::open(url).map_err(|e| io::Error::other(e.to_string()))
    }
}

/// Environment the AppImage `AppRun` points at the bundled tree so *this*
/// process can load its own WebKit and GStreamer. A child that is meant to be
/// the user's own desktop application must not inherit any of it.
///
/// Every entry is *reduced*, never blanked: the `AppRun` prepends its paths to
/// whatever the session already had, so only the entries under `$APPDIR` come
/// off and the user's own values survive. `Some(fallback)` marks the three
/// where an empty result would leave the child unable to find the host's
/// programs, `.desktop` files or configuration at all, so those fall back to
/// the filesystem defaults instead of being unset.
///
/// Deliberately absent: `GTK_IM_MODULE`, `GTK_MODULES` and their relatives.
/// Those hold module *names* (`ibus`), not paths, so nothing distinguishes a
/// bundled value from the session's own — and dropping the session's would take
/// the user's input method away from whatever we launch.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
#[cfg(feature = "desktop")]
const APPIMAGE_PATH_VARS: &[(&str, Option<&str>)] = &[
    ("PATH", Some("/usr/local/bin:/usr/bin:/bin")),
    ("XDG_DATA_DIRS", Some("/usr/local/share:/usr/share")),
    ("XDG_CONFIG_DIRS", Some("/etc/xdg")),
    ("LD_LIBRARY_PATH", None),
    ("LD_PRELOAD", None),
    ("GDK_PIXBUF_MODULEDIR", None),
    ("GDK_PIXBUF_MODULE_FILE", None),
    ("GIO_MODULE_DIR", None),
    ("GI_TYPELIB_PATH", None),
    ("GSETTINGS_SCHEMA_DIR", None),
    ("GST_PLUGIN_PATH", None),
    ("GST_PLUGIN_SCANNER", None),
    ("GST_PLUGIN_SYSTEM_PATH", None),
    ("GST_PLUGIN_SYSTEM_PATH_1_0", None),
    ("GST_REGISTRY", None),
    ("GST_REGISTRY_1_0", None),
    ("GTK_DATA_PREFIX", None),
    ("GTK_EXE_PREFIX", None),
    ("GTK_IM_MODULE_FILE", None),
    ("GTK_PATH", None),
    ("PERL5LIB", None),
    ("PERLLIB", None),
    ("PYTHONHOME", None),
    ("PYTHONPATH", None),
    ("QT_PLUGIN_PATH", None),
    ("QT_QPA_PLATFORM_PLUGIN_PATH", None),
];

/// Variables naming the bundle itself. Unlike the paths above there is nothing
/// to reduce — the whole value is about this AppImage, and `ARGV0` in
/// particular confuses any shell that inherits it.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
#[cfg(feature = "desktop")]
const APPIMAGE_MARKER_VARS: &[&str] = &["APPDIR", "APPIMAGE", "APPIMAGE_UUID", "ARGV0", "OWD"];

/// Drop colon-separated entries that live inside `appdir` (the bundled tree).
#[cfg(any(all(unix, not(target_os = "macos")), test))]
#[cfg(feature = "desktop")]
fn strip_colon_prefix_entries(value: &std::ffi::OsStr, appdir: &Path) -> std::ffi::OsString {
    let raw = value.to_string_lossy();
    let kept: Vec<&str> = raw
        .split(':')
        .filter(|part| !part.is_empty() && !Path::new(part).starts_with(appdir))
        .collect();
    std::ffi::OsString::from(kept.join(":"))
}

/// What [`apply_host_desktop_env`] should do with one inherited variable.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
#[derive(Debug, PartialEq, Eq)]
#[cfg(feature = "desktop")]
enum HostEnvAction {
    /// Nothing in the value came from the bundle, so it is the session's own.
    Leave,
    Remove,
    Set(std::ffi::OsString),
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
#[cfg(feature = "desktop")]
fn host_env_action(value: &std::ffi::OsStr, appdir: &Path, fallback: Option<&str>) -> HostEnvAction {
    let kept = strip_colon_prefix_entries(value, appdir);
    if kept.as_os_str() == value {
        return HostEnvAction::Leave;
    }
    if !kept.is_empty() {
        return HostEnvAction::Set(kept);
    }
    match fallback {
        Some(default) => HostEnvAction::Set(std::ffi::OsString::from(default)),
        None => HostEnvAction::Remove,
    }
}

/// Point a child at the host desktop instead of this AppImage's runtime.
///
/// Gated on `APPDIR` rather than on `APPIMAGE`, because the AppDir is the tree
/// being subtracted and every `AppRun` exports it. A `.deb` install or a
/// `cargo run` has neither and needs nothing done.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
#[cfg(feature = "desktop")]
fn apply_host_desktop_env(cmd: &mut std::process::Command) {
    let Some(appdir) = std::env::var_os("APPDIR").map(PathBuf::from) else {
        return;
    };
    for key in APPIMAGE_MARKER_VARS {
        cmd.env_remove(key);
    }
    // Ember's font configuration, but never one the user set themselves.
    let ours = std::env::var_os(crate::appimage_fonts::OVERRIDE_MARKER);
    if ours.is_some() && std::env::var_os("FONTCONFIG_FILE") == ours {
        cmd.env_remove("FONTCONFIG_FILE");
    }
    cmd.env_remove(crate::appimage_fonts::OVERRIDE_MARKER);
    for (key, fallback) in APPIMAGE_PATH_VARS {
        let Some(value) = std::env::var_os(key) else {
            continue;
        };
        match host_env_action(&value, &appdir, *fallback) {
            HostEnvAction::Leave => {}
            HostEnvAction::Remove => {
                cmd.env_remove(key);
            }
            HostEnvAction::Set(value) => {
                cmd.env(key, value);
            }
        }
    }
}

/// Ask the host's opener to handle `target`, with the AppImage runtime removed.
///
/// `xdg-open` is spawned directly instead of through `opener` because `opener`
/// inherits our environment. The absolute path is tried first so a bundled
/// `xdg-open` earlier in `PATH` cannot win; `gio open` covers hosts that ship
/// GLib's opener but not `xdg-utils`.
///
/// Nothing is waited on, matching what `opener` does here: `xdg-open` may
/// `exec` the player it picked, so waiting would block Open and Preview until
/// the user quit VLC.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
#[cfg(feature = "desktop")]
fn spawn_linux_host_open(target: &std::ffi::OsStr) -> io::Result<()> {
    use std::process::Stdio;
    let attempts: [(&str, &[&str]); 4] = [
        ("/usr/bin/xdg-open", &[]),
        ("xdg-open", &[]),
        ("/usr/bin/gio", &["open"]),
        ("gio", &["open"]),
    ];
    for (program, leading_args) in attempts {
        let mut cmd = std::process::Command::new(program);
        apply_host_desktop_env(&mut cmd);
        cmd.args(leading_args)
            .arg(target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if cmd.spawn().is_ok() {
            return Ok(());
        }
    }
    // `opener` carries its own copy of the `xdg-open` script for hosts that
    // have none, and knows to reach for `wslview` under WSL — both of which the
    // attempts above give up on. It runs with our environment, which is why it
    // is the last resort rather than the first choice.
    opener::open(target).map_err(|e| io::Error::other(e.to_string()))
}

#[cfg(target_os = "macos")]
#[cfg(feature = "desktop")]
pub fn reveal_in_file_manager(path: &Path) -> io::Result<()> {
    std::process::Command::new("open")
        .arg("-R")
        .arg(path)
        .spawn()?;
    Ok(())
}

/// How one file manager wants to be told "show this file in its folder".
///
/// `--select` is not a shared convention, which is what broke this. Nautilus
/// and Dolphin document the option; Nemo does not have it at all, and GLib's
/// option parser *rejects the whole command line* when it sees an unknown
/// long option, so `nemo --select …` exited without opening a window. Because
/// the process nonetheless spawned, the old loop read that as success and
/// never tried anything else — so "Open file location" and the Library's
/// "Open folder containing the file" did nothing whatsoever on Cinnamon,
/// which is Linux Mint's default desktop.
///
/// Nemo does select a file when handed the path on its own. Thunar, Caja and
/// PCManFM have no selection support in any form — handed a *file* they
/// behave like `xdg-open` and would launch it in a media player instead of
/// showing the folder, so they are given the parent directory instead.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(feature = "desktop")]
enum RevealStyle {
    /// `fm --select <file>`
    SelectFlag,
    /// `fm <file>` — opens the parent with the file highlighted.
    BarePath,
    /// `fm <parent>` — no highlight available, so just show the folder.
    ParentOnly,
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
#[cfg(feature = "desktop")]
const LINUX_REVEAL_COMMANDS: &[(&str, RevealStyle)] = &[
    ("nautilus", RevealStyle::SelectFlag),
    ("dolphin", RevealStyle::SelectFlag),
    ("nemo", RevealStyle::BarePath),
    ("caja", RevealStyle::ParentOnly),
    ("thunar", RevealStyle::ParentOnly),
    ("pcmanfm", RevealStyle::ParentOnly),
];

/// Percent-encode `path` into a `file://` URI for the D-Bus call.
///
/// Everything outside the RFC 3986 unreserved set is escaped, `/` excepted.
/// That is stricter than it needs to be for a URI, and deliberately so: it
/// also guarantees the result cannot contain a quote or a bracket, which is
/// what lets [`show_item_over_dbus`] paste it into `gdbus`'s `['…']` array
/// literal without the path being able to break out of it.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
#[cfg(feature = "desktop")]
fn file_uri(path: &Path) -> io::Result<String> {
    let value = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not UTF-8"))?;
    let mut uri = String::from("file://");
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                uri.push(byte as char);
            }
            other => uri.push_str(&format!("%{other:02X}")),
        }
    }
    Ok(uri)
}

/// Ask the session's file manager to show `path` selected in its parent.
///
/// This is the freedesktop interface for exactly this action, and it is the
/// only approach that reaches the file manager the user actually chose rather
/// than the first one we happen to find on `PATH`. Nautilus, Dolphin, Nemo,
/// Caja and Thunar (1.8.3+) all export it, and the name is D-Bus activatable,
/// so it works whether or not a window is already open.
///
/// It also sidesteps the AppImage problem outright: the file manager is
/// started by the bus daemon, not by us, so it never inherits the bundle's
/// `LD_LIBRARY_PATH` in the first place.
///
/// Unlike the spawn-and-hope fallbacks, the exit status *is* checked — these
/// are one-shot RPC clients that return as soon as the call is answered, so
/// there is nothing to wait on beyond the reply. Both are capped well below
/// their multi-second default reply timeouts so a desktop with no such
/// service falls through quickly instead of hanging the menu action.
#[cfg(any(all(unix, not(target_os = "macos")), test))]
#[cfg(feature = "desktop")]
fn show_item_over_dbus(path: &Path) -> io::Result<()> {
    use std::process::Stdio;
    const DEST: &str = "org.freedesktop.FileManager1";
    const OBJECT: &str = "/org/freedesktop/FileManager1";
    let uri = file_uri(path)?;

    let gdbus_array = format!("['{uri}']");
    let mut attempts: Vec<(&str, Vec<String>)> = Vec::new();
    for program in ["/usr/bin/gdbus", "gdbus"] {
        attempts.push((
            program,
            vec![
                "call".into(),
                "--session".into(),
                "--timeout".into(),
                "3".into(),
                "--dest".into(),
                DEST.into(),
                "--object-path".into(),
                OBJECT.into(),
                "--method".into(),
                format!("{DEST}.ShowItems"),
                gdbus_array.clone(),
                String::new(),
            ],
        ));
    }
    // `dbus-send` for hosts that ship dbus' own tools but not GLib's.
    for program in ["/usr/bin/dbus-send", "dbus-send"] {
        attempts.push((
            program,
            vec![
                "--session".into(),
                "--print-reply".into(),
                "--reply-timeout=3000".into(),
                format!("--dest={DEST}"),
                OBJECT.into(),
                format!("{DEST}.ShowItems"),
                format!("array:string:{uri}"),
                "string:".into(),
            ],
        ));
    }

    for (program, args) in attempts {
        let mut cmd = std::process::Command::new(program);
        apply_host_desktop_env(&mut cmd);
        let status = cmd
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if matches!(status, Ok(status) if status.success()) {
            return Ok(());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no org.freedesktop.FileManager1 service answered",
    ))
}

#[cfg(all(unix, not(target_os = "macos")))]
#[cfg(feature = "desktop")]
pub fn reveal_in_file_manager(path: &Path) -> io::Result<()> {
    use std::process::Stdio;

    if show_item_over_dbus(path).is_ok() {
        return Ok(());
    }

    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "target has no parent directory"))?;

    for (program, style) in LINUX_REVEAL_COMMANDS {
        let mut cmd = std::process::Command::new(program);
        apply_host_desktop_env(&mut cmd);
        match style {
            RevealStyle::SelectFlag => {
                cmd.arg("--select").arg(path);
            }
            RevealStyle::BarePath => {
                cmd.arg(path);
            }
            RevealStyle::ParentOnly => {
                cmd.arg(parent);
            }
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if cmd.spawn().is_ok() {
            return Ok(());
        }
    }

    // No file manager we know by name, so fall back to whatever handles a
    // directory. Through `spawn_linux_host_open` rather than a bare
    // `xdg-open` so this last resort gets the same AppImage-stripped
    // environment, the absolute-path-first lookup and the `gio open` and
    // `opener` backstops that Open and Preview already rely on.
    spawn_linux_host_open(parent.as_os_str())
}

#[cfg(windows)]
pub fn object_identity(path: &Path) -> io::Result<ObjectIdentity> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = windows_wide_path(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let result = unsafe { GetFileInformationByHandle(handle, &mut info) };
    let reparse_point = result != 0 && leads_elsewhere(handle, info.dwFileAttributes);
    let close_result = unsafe { CloseHandle(handle) };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    if close_result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ObjectIdentity {
        volume_serial: info.dwVolumeSerialNumber as u64,
        file_id: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
        attributes: info.dwFileAttributes,
        reparse_point,
        created_ns: 0,
    })
}

#[cfg(not(windows))]
pub fn object_identity(path: &Path) -> io::Result<ObjectIdentity> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)?;
    Ok(ObjectIdentity {
        volume_serial: metadata.dev(),
        file_id: metadata.ino(),
        attributes: 0,
        reparse_point: metadata.file_type().is_symlink(),
        created_ns: created_ns(&metadata),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A network path outside every approved root is refused before anything
    /// resolves it; one under an approved share, and any local path, go on to
    /// the ordinary checks.
    #[cfg(windows)]
    #[test]
    fn network_paths_outside_the_roots_are_refused_unresolved() {
        let roots = vec![r"C:\Share".to_string(), r"\\nas\media".to_string()];
        for refused in [
            r"\\attacker\share\x.mkv",
            r"//attacker/share/x.mkv",
            r"\\?\UNC\attacker\share\x.mkv",
            r"\\.\C:\..\UNC\attacker\share",
            r"\\nas\other\x.mkv",
        ] {
            assert!(
                refuse_network_path_outside(Path::new(refused), &roots).is_err(),
                "{refused}"
            );
        }
        // A UNC path's root is `\\server\share`, which `..` cannot climb above.
        for passed in [
            r"\\nas\media\film.mkv",
            r"\\nas\media\..\film.mkv",
            r"C:\Share\x.mkv",
            r"D:\elsewhere\x.mkv",
        ] {
            assert!(refuse_network_path_outside(Path::new(passed), &roots).is_ok(), "{passed}");
        }
    }

    /// A mapped drive canonicalizes to `\\?\UNC\…`: paths under an approved
    /// root's recorded canonical form must pass, or nothing could complete
    /// into, or be deleted from, a download folder on a mapped drive.
    #[cfg(windows)]
    #[test]
    fn a_mapped_drive_roots_canonical_unc_paths_pass() {
        let _guard = test_registry_lock();
        let previous = global_slot().read().clone();
        let identity: ObjectIdentity = serde_json::from_str("{}").unwrap();
        let configured = r"Z:\Ember".to_string();
        let mut roots = HashMap::new();
        roots.insert(
            path_key(Path::new(&configured)),
            ApprovedRoot {
                configured: configured.clone(),
                canonical: r"\\?\UNC\nas\share\Ember".to_string(),
                configured_identity: identity.clone(),
                target_identity: identity,
                volume: None,
            },
        );
        *global_slot().write() = Some(Arc::new(ApprovedRootRegistry {
            state_path: std::env::temp_dir().join("ember-unused-roots.json"),
            roots: parking_lot::RwLock::new(roots),
        }));
        let allowed = [configured];
        let canonical_part = Path::new(r"\\?\UNC\nas\share\Ember\Temp\x.part");
        let other_share = Path::new(r"\\?\UNC\nas\other\x.part");
        let accepted = refuse_network_path_outside(canonical_part, &allowed).is_ok();
        let refused = refuse_network_path_outside(other_share, &allowed).is_err();
        *global_slot().write() = previous;
        assert!(accepted, "under the root's canonical form");
        assert!(refused, "another share stays refused");
    }

    /// A completion copy's name in a deep download folder runs past
    /// `MAX_PATH`; the handles Ember opens itself must still reach it.
    #[cfg(windows)]
    #[test]
    fn files_past_max_path_open_and_identify() {
        let base = std::env::temp_dir().join(format!(
            "ember-long-path-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let mut deep = base.clone();
        while deep.as_os_str().len() < 280 {
            deep = deep.join("a-rather-long-download-folder-name");
        }
        std::fs::create_dir_all(&deep).unwrap();
        let file =
            deep.join(".ember-copy-0123456789abcdef.0b2b2352-0daa-4f1e-9d6b-1e3c5d7f9a10.tmp");
        drop(create_windows_new_file(&file).unwrap());
        assert!(file.as_os_str().len() > 300);
        let opened = open_windows_path(&file, windows_sys::Win32::Foundation::GENERIC_READ, false)
            .unwrap();
        assert_eq!(
            object_identity(&file).unwrap(),
            object_identity_from_file(&opened).unwrap()
        );
        drop(opened);
        let wide = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        assert_eq!(windows_wide_path(Path::new(r"C:\short")), wide("C:\\short\0"));
        let share = format!(r"\\nas\media\{}", "d".repeat(260));
        assert_eq!(
            windows_wide_path(Path::new(&share)),
            wide(&format!("\\\\?\\UNC\\nas\\media\\{}\0", "d".repeat(260)))
        );
        let _ = std::fs::remove_dir_all(base);
    }

    /// A program whose working folder is Temp or Downloads, or an Open dialog
    /// left there, holds the folder open without letting it be deleted.
    /// Preparing the folders only reads them, so it goes ahead (issue 179).
    #[cfg(windows)]
    #[test]
    fn a_folder_another_program_holds_open_is_still_prepared() {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        const FILE_LIST_DIRECTORY: u32 = 0x0001;
        const SYNCHRONIZE: u32 = 0x0010_0000;
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-subdir-held-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let (root, data) = (base.join("root"), base.join("data"));
        for path in [root.join("Temp"), root.join("Downloads"), data.clone()] {
            std::fs::create_dir_all(path).unwrap();
        }
        let allowed = [root.to_string_lossy().into_owned()];
        initialize_approved_roots(&data, &allowed).unwrap();

        // As Windows holds a process's working folder: shared for reading and
        // writing, not for deletion.
        let held: Vec<_> = ["Temp", "Downloads"]
            .iter()
            .map(|name| {
                let wide = windows_wide_path(&root.join(name));
                let handle = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        FILE_LIST_DIRECTORY | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        std::ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS,
                        std::ptr::null_mut(),
                    )
                };
                assert_ne!(handle, INVALID_HANDLE_VALUE, "{name}");
                handle
            })
            .collect();
        let prepared = ["Temp", "Downloads"].map(|name| prepare_approved_subdir(&root, name, &allowed));
        for handle in held {
            unsafe { CloseHandle(handle) };
        }
        for (name, prepared) in ["Temp", "Downloads"].iter().zip(prepared) {
            let made = prepared.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(made.ends_with(name) && made.is_dir(), "{name}: {}", made.display());
        }
        let _ = std::fs::remove_dir_all(base);
    }

    /// A category folder takes its parent's permission bits under the umask,
    /// so a media server allowed into Downloads is allowed into it; the
    /// ordinary approved folders stay owner-only.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_category_folder_is_as_open_as_the_folder_it_is_made_in() {
        use std::os::unix::fs::PermissionsExt;
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-subdir-mode-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let (root, data) = (base.join("root"), base.join("data"));
        let downloads = root.join("Downloads");
        for path in [&downloads, &data] {
            std::fs::create_dir_all(path).unwrap();
        }
        let allowed = [root.to_string_lossy().into_owned()];
        initialize_approved_roots(&data, &allowed).unwrap();
        let umask = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix("Umask:"))
                    .and_then(|value| u32::from_str_radix(value.trim(), 8).ok())
            })
            .unwrap_or(0o022);
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        for parent_mode in [0o755, 0o750, 0o700] {
            std::fs::set_permissions(&downloads, std::fs::Permissions::from_mode(parent_mode))
                .unwrap();
            let name = format!("Cat{parent_mode:o}");
            let made = prepare_approved_subdir_like_parent(&downloads, &name, &allowed).unwrap();
            assert_eq!(mode(&made), parent_mode & !umask, "under {parent_mode:o}");
        }
        std::fs::set_permissions(&downloads, std::fs::Permissions::from_mode(0o755)).unwrap();
        let private = prepare_approved_subdir(&downloads, "Plain", &allowed).unwrap();
        assert_eq!(mode(&private), 0o700 & !umask);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn approved_rename_publishes_the_pinned_file_and_never_replaces() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-approved-rename-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let (root, data) = (base.join("root"), base.join("data"));
        let (dir, other_dir) = (root.join("Downloads"), root.join("Elsewhere"));
        for path in [&dir, &other_dir, &data] {
            std::fs::create_dir_all(path).unwrap();
        }
        let allowed = [root.to_string_lossy().into_owned()];
        initialize_approved_roots(&data, &allowed).unwrap();
        let staged = dir.join(".copy.tmp");
        std::fs::write(&staged, b"copy").unwrap();
        let identity = object_identity(&staged).unwrap();
        let taken = dir.join("taken.bin");
        std::fs::write(&taken, b"theirs").unwrap();

        let error = rename_approved_no_replace(&staged, &taken, &allowed, &identity).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert_eq!(std::fs::read(&taken).unwrap(), b"theirs");
        assert!(
            rename_approved_no_replace(&staged, &other_dir.join("x.bin"), &allowed, &identity)
                .is_err(),
            "stays in one directory"
        );
        let other = dir.join("other.tmp");
        std::fs::write(&other, b"other").unwrap();
        assert!(
            rename_approved_no_replace(&other, &dir.join("y.bin"), &allowed, &identity).is_err(),
            "only the pinned object is renamed"
        );

        let published =
            rename_approved_no_replace(&staged, &dir.join("free.bin"), &allowed, &identity)
                .unwrap();
        assert_eq!(std::fs::read(&published).unwrap(), b"copy");
        assert!(!staged.exists());
        assert_eq!(object_identity(&published).unwrap(), identity);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn approved_move_renames_the_pinned_file_into_another_directory_and_never_replaces() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-approved-move-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let (root, data) = (base.join("root"), base.join("data"));
        let (dir, aside) = (root.join("Temp"), root.join("Temp").join("orphaned"));
        for path in [&aside, &data] {
            std::fs::create_dir_all(path).unwrap();
        }
        let allowed = [root.to_string_lossy().into_owned()];
        initialize_approved_roots(&data, &allowed).unwrap();
        let part = dir.join("a.part");
        std::fs::write(&part, b"progress").unwrap();
        let identity = object_identity(&part).unwrap();
        let taken = aside.join("taken.part");
        std::fs::write(&taken, b"theirs").unwrap();

        let error = move_approved_no_replace(&part, &taken, &allowed, &identity).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "{error}");
        assert_eq!(std::fs::read(&taken).unwrap(), b"theirs");
        let other = dir.join("b.part");
        std::fs::write(&other, b"other").unwrap();
        assert!(
            move_approved_no_replace(&other, &aside.join("b.part"), &allowed, &identity).is_err(),
            "only the pinned object is moved"
        );

        let moved = move_approved_no_replace(&part, &aside.join("a.part"), &allowed, &identity)
            .unwrap();
        assert_eq!(std::fs::read(aside.join("a.part")).unwrap(), b"progress");
        assert!(!part.exists());
        assert_eq!(
            object_identity(&moved).unwrap(),
            identity,
            "renamed, not copied"
        );
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn passive_policy_normalizes_and_rejects_ads() {
        assert!(passive_type_agrees("movie.MP4", Path::new("movie (1).mp4")));
        assert!(passive_type_agrees("photo.jpg. ", Path::new("photo.jpg")));
        assert!(!passive_type_agrees("report.pdf", Path::new("report.exe")));
        assert!(!passive_type_agrees(
            "movie.mp4",
            Path::new("movie.mp4:payload.exe")
        ));
        assert!(!passive_type_agrees("script.ps1", Path::new("script.ps1")));
        assert!(!passive_type_agrees("page.html", Path::new("page.html")));
    }

    #[test]
    fn strip_extended_path_prefix_rewrites_unc_and_drive_paths() {
        assert_eq!(
            strip_extended_path_prefix(r"\\?\UNC\server\share\file.txt"),
            r"\\server\share\file.txt"
        );
        assert_eq!(
            strip_extended_path_prefix(r"\\?\C:\Users\a\file.txt"),
            r"C:\Users\a\file.txt"
        );
        assert_eq!(
            strip_extended_path_prefix(r"C:\Users\a\file.txt"),
            r"C:\Users\a\file.txt"
        );
        assert_eq!(
            strip_extended_path_prefix(r"\\server\share\file.txt"),
            r"\\server\share\file.txt"
        );
    }

    #[test]
    #[cfg(feature = "desktop")]
    fn strip_colon_prefix_entries_drops_the_appdir_tree() {
        let appdir = Path::new("/tmp/Ember.AppDir");
        let value = std::ffi::OsString::from(
            "/tmp/Ember.AppDir/usr/bin:/usr/bin:/tmp/Ember.AppDir/usr/lib:/usr/local/bin",
        );
        assert_eq!(
            strip_colon_prefix_entries(&value, appdir).to_string_lossy(),
            "/usr/bin:/usr/local/bin"
        );
        // Component-wise, so a sibling directory whose name merely starts with
        // the AppDir's is not mistaken for part of the bundle.
        let neighbour = std::ffi::OsString::from("/tmp/Ember.AppDirOld/usr/bin");
        assert_eq!(
            strip_colon_prefix_entries(&neighbour, appdir).to_string_lossy(),
            "/tmp/Ember.AppDirOld/usr/bin"
        );
    }

    /// The rule that keeps this from breaking the launched application: a
    /// variable the *session* set is none of our business, and one the bundle
    /// filled entirely has to go away rather than be handed over empty — an
    /// empty `GST_PLUGIN_SYSTEM_PATH_1_0` means "no plugins", not "the
    /// defaults".
    #[test]
    #[cfg(feature = "desktop")]
    fn host_env_action_only_subtracts_what_the_bundle_added() {
        let appdir = Path::new("/tmp/Ember.AppDir");

        assert_eq!(
            host_env_action(std::ffi::OsStr::new("ibus"), appdir, None),
            HostEnvAction::Leave
        );
        assert_eq!(
            host_env_action(std::ffi::OsStr::new("/usr/lib/x86_64-linux-gnu"), appdir, None),
            HostEnvAction::Leave
        );
        assert_eq!(
            host_env_action(
                std::ffi::OsStr::new("/tmp/Ember.AppDir/usr/lib:/usr/lib"),
                appdir,
                None
            ),
            HostEnvAction::Set(std::ffi::OsString::from("/usr/lib"))
        );
        assert_eq!(
            host_env_action(
                std::ffi::OsStr::new("/tmp/Ember.AppDir/usr/lib/gstreamer-1.0"),
                appdir,
                None
            ),
            HostEnvAction::Remove
        );
        // PATH and XDG_DATA_DIRS carry a fallback, because a child with neither
        // cannot find the host's programs or its `.desktop` files.
        assert_eq!(
            host_env_action(
                std::ffi::OsStr::new("/tmp/Ember.AppDir/usr/bin"),
                appdir,
                Some("/usr/bin")
            ),
            HostEnvAction::Set(std::ffi::OsString::from("/usr/bin"))
        );
    }

    #[test]
    #[cfg(feature = "desktop")]
    fn host_desktop_env_is_callable_without_appimage_vars() {
        let mut cmd = std::process::Command::new("true");
        apply_host_desktop_env(&mut cmd);
    }

    /// The Linux launch path cannot be compiled on Windows, where this is
    /// normally developed, so it is `cfg`-visible to tests purely so that
    /// `cargo test` type checks its body. Referencing it is the whole point —
    /// calling it would hand a file to the developer's own desktop.
    #[test]
    #[cfg(feature = "desktop")]
    fn the_host_open_path_type_checks_off_linux() {
        let launcher: fn(&std::ffi::OsStr) -> io::Result<()> = spawn_linux_host_open;
        let _ = launcher;
        let reveal: fn(&Path) -> io::Result<()> = show_item_over_dbus;
        let _ = reveal;
    }

    /// The bug this table exists to prevent. Nemo has no `--select`, and
    /// GLib rejects an unknown long option by refusing the whole command
    /// line, so it exited without a window while still reporting a
    /// successful spawn — which is why "Open file location" was silent on
    /// Cinnamon. Nothing may hand `--select` to a file manager that does not
    /// document it, and the three with no selection support at all must get
    /// the parent directory, never the file: handed a file they act like
    /// `xdg-open` and would play it instead of showing where it lives.
    #[test]
    #[cfg(feature = "desktop")]
    fn only_file_managers_that_document_select_are_given_it() {
        let style = |name: &str| {
            LINUX_REVEAL_COMMANDS
                .iter()
                .find(|(program, _)| *program == name)
                .map(|(_, style)| *style)
        };
        assert_eq!(style("nautilus"), Some(RevealStyle::SelectFlag));
        assert_eq!(style("dolphin"), Some(RevealStyle::SelectFlag));
        assert_eq!(style("nemo"), Some(RevealStyle::BarePath));
        assert_eq!(style("caja"), Some(RevealStyle::ParentOnly));
        assert_eq!(style("thunar"), Some(RevealStyle::ParentOnly));
        assert_eq!(style("pcmanfm"), Some(RevealStyle::ParentOnly));
    }

    /// The encoding is what keeps a filename from breaking out of the
    /// `['…']` array literal `gdbus` is handed, so the quote, the bracket
    /// and the backslash matter as much as the space.
    #[test]
    #[cfg(feature = "desktop")]
    fn file_uri_escapes_everything_a_gdbus_array_literal_would_read() {
        assert_eq!(
            file_uri(Path::new("/home/u/Videos/clip.mp4")).unwrap(),
            "file:///home/u/Videos/clip.mp4"
        );
        assert_eq!(
            file_uri(Path::new("/home/u/a b.mp4")).unwrap(),
            "file:///home/u/a%20b.mp4"
        );
        let hostile = file_uri(Path::new("/home/u/'] , ['file:///etc/passwd")).unwrap();
        assert!(!hostile.contains('\''), "{hostile}");
        assert!(!hostile.contains('['), "{hostile}");
        assert!(!hostile.contains(']'), "{hostile}");
        assert_eq!(
            file_uri(Path::new("/home/u/naïve #1.mp4")).unwrap(),
            "file:///home/u/na%C3%AFve%20%231.mp4"
        );
    }

    /// Both orderings are asserted because the predicate is symmetric as
    /// written, not because callers may choose an order: `verify` passes the
    /// persisted record as `stored`. If a future change makes the `0` wildcard
    /// one-sided, the second assertion here is the one expected to fail.
    #[cfg(windows)]
    #[test]
    fn only_marks_of_the_storage_itself_are_not_links() {
        for tag in [0x9000_001A, 0x9000_601A, 0x9000_F01A, 0x8000_0021, 0x8000_0013, 0x8000_0017] {
            assert!(keeps_its_own_data(tag), "{tag:#x}");
        }
        // A symlink, a junction or mount point, WSL's symlink, an app alias.
        for tag in [0xA000_000C, 0xA000_0003, 0xA000_001D, 0x8000_001B, 0] {
            assert!(!keeps_its_own_data(tag), "{tag:#x}");
        }
    }

    /// 1.9.2 recorded a OneDrive folder as a link. The folder must keep its
    /// approval, and a folder turned into a real link must lose it.
    #[test]
    fn a_cloud_folder_recorded_as_a_link_keeps_its_approval() {
        let folder = ObjectIdentity {
            volume_serial: 7,
            file_id: 9,
            attributes: WINDOWS_REPARSE_ATTRIBUTE,
            reparse_point: false,
            created_ns: 0,
        };
        let recorded = ObjectIdentity { reparse_point: true, ..folder };
        assert!(same_approved_object(&recorded, &folder));
        assert!(!same_approved_object(&folder, &recorded), "it leads elsewhere now");
        let plain = ObjectIdentity { attributes: 0, ..folder };
        assert!(!same_approved_object(&recorded, &plain), "a link, replaced by a folder");
    }

    #[test]
    fn same_approved_object_ignores_unknown_birth_time_but_not_a_known_mismatch() {
        let base = ObjectIdentity {
            volume_serial: 1,
            file_id: 2,
            attributes: 0,
            reparse_point: false,
            created_ns: 0,
        };
        let with_birth = ObjectIdentity {
            created_ns: 42,
            ..base.clone()
        };
        assert!(same_approved_object(&base, &with_birth));
        assert!(same_approved_object(&with_birth, &base));
        assert!(!same_approved_object(
            &with_birth,
            &ObjectIdentity {
                created_ns: 43,
                ..base
            }
        ));
    }

    #[test]
    fn output_parent_must_remain_inside_root() {
        let base = std::env::temp_dir().join(format!(
            "ember-root-registry-test-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let state_path = base.join(ROOT_STATE_FILE);
        let registry = ApprovedRootRegistry {
            state_path,
            roots: parking_lot::RwLock::new(HashMap::new()),
        };
        let root_string = root.to_string_lossy().into_owned();
        registry
            .update_roots(
                std::slice::from_ref(&root_string),
                std::slice::from_ref(&root_string),
            )
            .unwrap();
        assert!(registry
            .verify_output_path(&root.join("new.bin"), std::slice::from_ref(&root_string))
            .is_ok());
        assert!(registry
            .verify_output_path(
                &base.join("outside.bin"),
                std::slice::from_ref(&root_string)
            )
            .is_err());
        let _ = std::fs::remove_dir_all(base);
    }

    #[cfg(windows)]
    #[test]
    fn junction_retarget_invalidates_approved_root() {
        use std::os::windows::process::CommandExt;
        let base = std::env::temp_dir().join(format!(
            "ember-junction-root-test-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let target_one = base.join("one");
        let target_two = base.join("two");
        let junction = base.join("approved");
        std::fs::create_dir_all(&target_one).unwrap();
        std::fs::create_dir_all(&target_two).unwrap();
        let create = |target: &Path| {
            std::process::Command::new("cmd")
                .args([
                    "/c",
                    "mklink",
                    "/J",
                    junction.to_str().unwrap(),
                    target.to_str().unwrap(),
                ])
                .creation_flags(0x08000000)
                .output()
                .unwrap()
        };
        assert!(create(&target_one).status.success());
        let registry = ApprovedRootRegistry {
            state_path: base.join(ROOT_STATE_FILE),
            roots: parking_lot::RwLock::new(HashMap::new()),
        };
        let configured = junction.to_string_lossy().into_owned();
        registry
            .update_roots(
                std::slice::from_ref(&configured),
                std::slice::from_ref(&configured),
            )
            .unwrap();
        assert!(registry.verify_root(&junction).is_ok());

        std::fs::remove_dir(&junction).unwrap();
        assert!(create(&target_two).status.success());
        assert!(
            registry.verify_root(&junction).is_err(),
            "retargeted junction must not retain approval"
        );
        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn unknown_configured_root_stays_unusable_without_bricking_update() {
        let base = std::env::temp_dir().join(format!(
            "ember-unapproved-root-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let approved = base.join("approved");
        let stranger = base.join("stranger");
        std::fs::create_dir_all(&approved).unwrap();
        std::fs::create_dir_all(&stranger).unwrap();
        let registry = ApprovedRootRegistry {
            state_path: base.join(ROOT_STATE_FILE),
            roots: parking_lot::RwLock::new(HashMap::new()),
        };
        let approved_s = approved.to_string_lossy().into_owned();
        registry
            .update_roots(
                std::slice::from_ref(&approved_s),
                std::slice::from_ref(&approved_s),
            )
            .unwrap();
        let stranger_s = stranger.to_string_lossy().into_owned();
        let roots = [approved_s.clone(), stranger_s.clone()];
        registry.update_roots(&roots, &[]).unwrap();
        assert!(registry.verify_root(&approved).is_ok());
        assert!(registry.verify_root(&stranger).is_err());
        let _ = std::fs::remove_dir_all(base);
    }

    #[cfg(unix)]
    #[test]
    fn unix_directory_replace_invalidates_approved_root_identity() {
        let base = std::env::temp_dir().join(format!(
            "ember-inode-root-test-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("approved");
        std::fs::create_dir_all(&root).unwrap();
        let registry = ApprovedRootRegistry {
            state_path: base.join(ROOT_STATE_FILE),
            roots: parking_lot::RwLock::new(HashMap::new()),
        };
        let configured = root.to_string_lossy().into_owned();
        registry
            .update_roots(
                std::slice::from_ref(&configured),
                std::slice::from_ref(&configured),
            )
            .unwrap();
        assert!(registry.verify_root(&root).is_ok());
        let original = object_identity(&root).unwrap();
        std::fs::remove_dir(&root).unwrap();
        std::fs::create_dir(&root).unwrap();
        if object_identity(&root).unwrap() == original {
            // ext4/tmpfs often recycle `st_ino` on the next mkdir of the same
            // name. Park reused objects until the path names a different inode
            // — the case `st_dev`+`st_ino` itself is meant to reject. Birth
            // time still rejects a same-inode replacement in `verify_root`
            // when the filesystem reports it.
            let mut decoys = Vec::new();
            loop {
                let decoy = base.join(format!("decoy-{}", decoys.len()));
                std::fs::rename(&root, &decoy).unwrap();
                decoys.push(decoy);
                std::fs::create_dir(&root).unwrap();
                if object_identity(&root).unwrap() != original {
                    break;
                }
                assert!(
                    decoys.len() < 32,
                    "could not obtain a distinct directory identity"
                );
            }
        }
        assert!(
            registry.verify_root(&root).is_err(),
            "replaced directory must not retain approval"
        );
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn create_new_in_approved_parent_rejects_outside_parent() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-create-parent-test-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let state_path = base.join(ROOT_STATE_FILE);
        let registry = ApprovedRootRegistry {
            state_path,
            roots: parking_lot::RwLock::new(HashMap::new()),
        };
        let root_string = root.to_string_lossy().into_owned();
        registry
            .update_roots(
                std::slice::from_ref(&root_string),
                std::slice::from_ref(&root_string),
            )
            .unwrap();
        *global_slot().write() = Some(Arc::new(registry));
        let allowed = [root_string];
        assert!(
            create_new_in_approved_parent(&outside, std::ffi::OsStr::new("x.bin"), &allowed)
                .is_err()
        );
        let (path, file) =
            create_new_in_approved_parent(&root, std::ffi::OsStr::new("ok.bin"), &allowed).unwrap();
        drop(file);
        let canonical_root = root.canonicalize().unwrap();
        assert!(
            path.starts_with(&canonical_root),
            "created {} must stay under {}",
            path.display(),
            canonical_root.display()
        );
        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn an_internal_root_is_served_and_written_without_an_approval_record() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-internal-root-test-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let (user, data, internal, other) =
            (base.join("user"), base.join("data"), base.join("data").join("lists"), base.join("other"));
        for dir in [&user, &internal, &other] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let list = internal.join("list.emulecollection");
        std::fs::write(&list, b"list").unwrap();
        std::fs::write(other.join("x.bin"), b"x").unwrap();
        let user_root = user.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&user_root)).unwrap();
        let internal_root = [internal.to_string_lossy().into_owned()];

        assert!(open_existing_approved(&list, &internal_root, false).is_err(), "not yet internal");
        add_internal_root(&internal);
        let (_, mut opened) = open_existing_approved(&list, &internal_root, false).unwrap();
        let mut read = String::new();
        std::io::Read::read_to_string(&mut opened, &mut read).unwrap();
        assert_eq!(read, "list");
        assert!(verify_output_path(&internal.join("fetched.emulecollection"), &internal_root).is_ok());
        let outside = [other.to_string_lossy().into_owned()];
        assert!(open_existing_approved(&other.join("x.bin"), &outside, false).is_err(), "only the folder added");
        assert!(
            open_existing_approved(&other.join("x.bin"), &internal_root, false).is_err(),
            "nothing outside it through it"
        );
        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn opened_file_handle_cannot_be_retargeted_before_truncate() {
        use std::io::Write;

        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-open-handle-test-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let target = root.join("target.part");
        let moved = root.join("opened-object.part");
        std::fs::write(&target, b"approved bytes").unwrap();
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        let allowed = [root_string];

        let (_, mut opened) = open_existing_approved(&target, &allowed, true).unwrap();
        std::fs::rename(&target, &moved).unwrap();
        std::fs::write(&target, b"replacement must survive").unwrap();
        opened.set_len(0).unwrap();
        opened.write_all(b"opened").unwrap();

        assert_eq!(std::fs::read(&moved).unwrap(), b"opened");
        assert_eq!(std::fs::read(&target).unwrap(), b"replacement must survive");
        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    #[cfg(unix)]
    #[test]
    fn final_symlink_is_rejected_before_open_or_delete() {
        use std::os::unix::fs::symlink;

        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-final-symlink-test-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let victim = root.join("victim.bin");
        let candidate = root.join("candidate.part");
        std::fs::write(&victim, b"must survive").unwrap();
        symlink(&victim, &candidate).unwrap();
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        let allowed = [root_string];

        assert!(open_or_create_approved(&candidate, &allowed, true).is_err());
        assert!(remove_approved_file(&candidate, &allowed).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"must survive");

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    #[cfg(windows)]
    #[test]
    fn windows_final_file_reparse_is_rejected_before_open_or_delete() {
        use std::os::windows::fs::symlink_file;

        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-final-reparse-test-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let victim = root.join("victim.bin");
        let candidate = root.join("candidate.part");
        std::fs::write(&victim, b"must survive").unwrap();
        if let Err(error) = symlink_file(&victim, &candidate) {
            // Windows requires Developer Mode or SeCreateSymbolicLinkPrivilege.
            // Keep CI portable while exercising the path whenever available.
            if error.kind() == io::ErrorKind::PermissionDenied || error.raw_os_error() == Some(1314)
            {
                let _ = std::fs::remove_dir_all(base);
                return;
            }
            panic!("could not create final-component symlink: {error}");
        }
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        let allowed = [root_string];

        assert!(open_or_create_approved(&candidate, &allowed, true).is_err());
        assert!(remove_approved_file(&candidate, &allowed).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"must survive");

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn hard_link_uses_pinned_source_after_name_replacement() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-hard-link-source-race-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let source = root.join("source.part");
        let moved_source = root.join("source-opened.part");
        let destination = root.join("finished.bin");
        std::fs::write(&source, b"pinned source").unwrap();
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        let allowed = vec![root_string];
        let (_, opened) = open_existing_approved(&source, &allowed, false).unwrap();
        let expected = opened_file_identity(&opened).unwrap();
        drop(opened);

        let (reached, resume) = install_hard_link_test_hook(HardLinkTestPoint::SourcePinned);
        let thread_source = source.clone();
        let thread_destination = destination.clone();
        let thread_allowed = allowed.clone();
        let thread_expected = expected.clone();
        let worker = std::thread::spawn(move || {
            hard_link_approved(
                &thread_source,
                &thread_destination,
                &thread_allowed,
                &thread_expected,
            )
        });
        reached
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("hard-link worker pinned its source handle");
        std::fs::rename(&source, &moved_source).unwrap();
        std::fs::write(&source, b"replacement source").unwrap();
        resume.send(()).unwrap();

        let linked_path = worker.join().unwrap().unwrap();
        let (_, linked) = open_existing_approved(&linked_path, &allowed, false).unwrap();
        assert_eq!(opened_file_identity(&linked).unwrap(), expected);
        assert_eq!(std::fs::read(&linked_path).unwrap(), b"pinned source");
        assert_eq!(std::fs::read(&source).unwrap(), b"replacement source");

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn hard_link_validation_never_deletes_destination_replacement() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-hard-link-destination-race-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let source = root.join("source.part");
        let destination = root.join("finished.bin");
        std::fs::write(&source, b"pinned source").unwrap();
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        let allowed = vec![root_string];
        let (_, opened) = open_existing_approved(&source, &allowed, false).unwrap();
        let expected = opened_file_identity(&opened).unwrap();
        drop(opened);

        let (reached, resume) = install_hard_link_test_hook(HardLinkTestPoint::DestinationLinked);
        let thread_source = source.clone();
        let thread_destination = destination.clone();
        let thread_allowed = allowed.clone();
        let worker = std::thread::spawn(move || {
            hard_link_approved(
                &thread_source,
                &thread_destination,
                &thread_allowed,
                &expected,
            )
        });
        reached
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("hard-link worker created the destination link");
        std::fs::remove_file(&destination).unwrap();
        std::fs::write(&destination, b"replacement must survive").unwrap();
        resume.send(()).unwrap();

        assert!(worker.join().unwrap().is_err());
        assert_eq!(
            std::fs::read(&destination).unwrap(),
            b"replacement must survive"
        );
        assert_eq!(std::fs::read(&source).unwrap(), b"pinned source");

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn identity_checked_cleanup_rejects_name_replacement() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-cleanup-identity-test-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let candidate = root.join("candidate.part");
        let moved = root.join("candidate-original.part");
        std::fs::write(&candidate, b"original").unwrap();
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        let allowed = [root_string];
        let (_, opened) = open_existing_approved(&candidate, &allowed, false).unwrap();
        let expected = opened_file_identity(&opened).unwrap();
        drop(opened);

        std::fs::rename(&candidate, &moved).unwrap();
        std::fs::write(&candidate, b"replacement must survive").unwrap();
        assert!(remove_approved_file_if_identity(&candidate, &allowed, &expected).is_err());
        assert_eq!(
            std::fs::read(&candidate).unwrap(),
            b"replacement must survive"
        );

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    #[cfg(unix)]
    #[test]
    fn unix_parent_handle_create_ignores_later_symlink_swap() {
        use std::os::unix::fs::symlink;

        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-openat-parent-test-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let parent = root.join("parent");
        let moved = root.join("parent-opened");
        let outside = base.join("outside");
        let data = base.join("data");
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        let allowed = [root_string];
        let (_, parent_handle, _) = verified_parent_handle(&parent, &allowed).unwrap();

        std::fs::rename(&parent, &moved).unwrap();
        symlink(&outside, &parent).unwrap();
        let created = openat_child(
            &parent_handle,
            std::ffi::OsStr::new("created.part"),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
        .unwrap();
        drop(created);

        assert!(moved.join("created.part").exists());
        assert!(!outside.join("created.part").exists());
        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    /// A root that no longer has its approved identity (folder deleted and
    /// recreated, volume re-imaged) used to abort the setup hook, so the app
    /// could not launch at all and there was no in-app way to recover. Startup
    /// must keep going; the root stays unusable, on every later launch too.
    #[test]
    fn startup_survives_a_root_with_changed_identity_without_trusting_it() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-identity-revoke-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();

        // Rewrite the recorded identity so it cannot match what is on disk.
        // Equivalent to the folder being replaced, but deterministic.
        let state_path = data.join(ROOT_STATE_FILE);
        let mut persisted: PersistedRoots =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(persisted.roots.len(), 1);
        for record in &mut persisted.roots {
            record.configured_identity.file_id ^= 0xFFFF_FFFF;
            record.target_identity.file_id ^= 0xFFFF_FFFF;
        }
        std::fs::write(&state_path, serde_json::to_vec(&persisted).unwrap()).unwrap();

        let registry = initialize_approved_roots(&data, std::slice::from_ref(&root_string))
            .expect("startup must survive a root whose identity changed");
        assert!(
            registry.verify_root(&root).is_err(),
            "a changed root must fail closed until it is re-approved"
        );
        let reloaded: PersistedRoots =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(reloaded.roots, persisted.roots, "the record is still of the approved folder");
        let registry = initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        assert!(registry.verify_root(&root).is_err(), "nor trusted on the next launch");

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    /// Another stick under a share's drive letter costs the share nothing,
    /// neither when Ember starts nor when another share is re-approved: it is
    /// unusable meanwhile, and approved again when its own folder is back.
    #[test]
    fn a_share_whose_place_is_taken_is_approved_again_once_it_is_back() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-place-taken-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let [share, other, stranger, unplugged, data] =
            ["share", "other", "stranger", "unplugged", "data"].map(|name| base.join(name));
        for dir in [&share, &other, &stranger, &data] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let roots: Vec<String> =
            [&share, &other].iter().map(|dir| dir.to_string_lossy().into_owned()).collect();
        initialize_approved_roots(&data, &roots).unwrap();
        std::fs::rename(&share, &unplugged).unwrap();
        std::fs::rename(&stranger, &share).unwrap();

        let registry = initialize_approved_roots(&data, &roots).unwrap();
        assert!(registry.verify_root(&share).is_err(), "what is there now is not approved");
        assert!(registry.is_replaced(&share), "and the share is offered for re-approval");

        registry.reapprove_roots(&roots, std::slice::from_ref(&roots[1])).unwrap();
        assert!(registry.verify_root(&other).is_ok());
        assert!(registry.verify_root(&share).is_err(), "re-approving another share is not approving this one");

        std::fs::rename(&share, &stranger).unwrap();
        std::fs::rename(&unplugged, &share).unwrap();
        assert!(registry.verify_root(&share).is_ok(), "its own folder is back");
        let restarted = initialize_approved_roots(&data, &roots).unwrap();
        assert!(restarted.verify_root(&share).is_ok());

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    /// A root re-approved at startup, as emberd does for the folders its
    /// operator names, is captured afresh whatever is on file: recreating a
    /// container over the same mounts gives them new identities, and left to
    /// the revocation above they needed re-approving after every `docker run`.
    #[test]
    fn startup_reapproval_recaptures_a_root_whose_identity_changed() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-identity-reapprove-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();

        let state_path = data.join(ROOT_STATE_FILE);
        let mut persisted: PersistedRoots =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        for record in &mut persisted.roots {
            record.configured_identity.file_id ^= 0xFFFF_FFFF;
            record.target_identity.file_id ^= 0xFFFF_FFFF;
        }
        std::fs::write(&state_path, serde_json::to_vec(&persisted).unwrap()).unwrap();

        let registry = initialize_approved_roots_with_additions(
            &data,
            std::slice::from_ref(&root_string),
            &[],
            std::slice::from_ref(&root_string),
            &[],
        )
        .unwrap();
        assert!(registry.verify_root(&root).is_ok(), "re-approved at startup, so usable");
        let reloaded: PersistedRoots =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(reloaded.roots.len(), 1, "and the new identity is what is on file");

        // A root re-approved that is not there keeps the startup alive.
        let missing = base.join("missing").to_string_lossy().into_owned();
        let both = vec![root_string.clone(), missing.clone()];
        initialize_approved_roots_with_additions(&data, &both, &[], &both, &[])
            .expect("a re-approved root that is not there must not stop the start");

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    /// emberd re-approves the folders shared from its web interface only if
    /// they were approved before: a root merely configured, as a restored
    /// backup's shares are, stays unapproved, and one on file is captured
    /// afresh as the operator's are.
    #[test]
    fn reapproval_if_recorded_needs_a_record() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-reapprove-recorded-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let (approved, restored, data) = (base.join("approved"), base.join("restored"), base.join("data"));
        for dir in [&approved, &restored, &data] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let approved_string = approved.to_string_lossy().into_owned();
        let restored_string = restored.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&approved_string)).unwrap();

        let state_path = data.join(ROOT_STATE_FILE);
        let mut persisted: PersistedRoots =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        for record in &mut persisted.roots {
            record.configured_identity.file_id ^= 0xFFFF_FFFF;
            record.target_identity.file_id ^= 0xFFFF_FFFF;
        }
        std::fs::write(&state_path, serde_json::to_vec(&persisted).unwrap()).unwrap();

        let both = vec![approved_string, restored_string];
        let registry = initialize_approved_roots_with_additions(&data, &both, &[], &[], &both).unwrap();
        assert!(registry.verify_root(&approved).is_ok(), "approved before, so captured afresh");
        assert!(registry.verify_root(&restored).is_err(), "never approved here, so it waits");

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    /// Another drive mounted where an approved one was is not approved by a
    /// restart of emberd, and the record of the approved one is kept for when
    /// it is back.
    #[test]
    fn reapproval_if_recorded_refuses_another_volume() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-reapprove-volume-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let (root, data) = (base.join("root"), base.join("data"));
        for dir in [&root, &data] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let roots = vec![root.to_string_lossy().into_owned()];
        initialize_approved_roots(&data, &roots).unwrap();

        let state_path = data.join(ROOT_STATE_FILE);
        let read_state = || -> PersistedRoots {
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap()
        };
        let mut persisted = read_state();
        for record in &mut persisted.roots {
            for identity in [&mut record.configured_identity, &mut record.target_identity] {
                identity.volume_serial ^= 0xFFFF;
                identity.file_id ^= 0xFFFF_FFFF;
            }
            if !cfg!(windows) {
                record.volume = Some(crate::security::volume::VolumeId {
                    id: "another-drive:/".into(),
                    persistent_inodes: true,
                });
            }
        }
        std::fs::write(&state_path, serde_json::to_vec(&persisted).unwrap()).unwrap();

        let registry =
            initialize_approved_roots_with_additions(&data, &roots, &[], &[], &roots).unwrap();
        assert!(registry.verify_root(&root).is_err(), "another drive is there");
        assert_eq!(read_state().roots, persisted.roots, "the approved drive keeps its record");

        // Named by the operator, the path is approved whatever is there.
        let registry =
            initialize_approved_roots_with_additions(&data, &roots, &[], &roots, &[]).unwrap();
        assert!(registry.verify_root(&root).is_ok());

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    /// Attribute bits are not identity. Compression, the content-indexed flag,
    /// hidden/read-only and a sync client's pinned bits all change without the
    /// folder being replaced, and each one used to revoke the approval durably.
    #[test]
    fn attribute_drift_keeps_an_approved_root() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-attribute-drift-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();

        // Flip the recorded attribute word the way the filesystem would when
        // the folder is compressed or excluded from the index. Every other
        // recorded field still describes the object that is on disk.
        let state_path = data.join(ROOT_STATE_FILE);
        let mut persisted: PersistedRoots =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(persisted.roots.len(), 1);
        for record in &mut persisted.roots {
            record.configured_identity.attributes ^= 0x0000_2800;
            record.target_identity.attributes ^= 0x0000_2800;
        }
        std::fs::write(&state_path, serde_json::to_vec(&persisted).unwrap()).unwrap();

        let registry =
            initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        assert!(
            registry.verify_root(&root).is_ok(),
            "attribute drift must not look like a replaced directory"
        );
        let reloaded: PersistedRoots =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(
            reloaded.roots.len(),
            1,
            "the approval must survive on disk too"
        );

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    /// A revoked root — the download folder deleted and recreated, say — has to
    /// be recoverable in place. Settings cannot re-add it, because its value
    /// never changed, so an explicit re-approval is the only way back.
    #[test]
    fn revoked_root_can_be_reapproved_without_changing_its_path() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-reapprove-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();

        let state_path = data.join(ROOT_STATE_FILE);
        let mut persisted: PersistedRoots =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        for record in &mut persisted.roots {
            record.configured_identity.file_id ^= 0xFFFF_FFFF;
            record.target_identity.file_id ^= 0xFFFF_FFFF;
        }
        std::fs::write(&state_path, serde_json::to_vec(&persisted).unwrap()).unwrap();

        let registry =
            initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        assert!(registry.verify_root(&root).is_err(), "must start revoked");

        registry
            .reapprove_roots(
                std::slice::from_ref(&root_string),
                std::slice::from_ref(&root_string),
            )
            .expect("an explicit re-approval must restore a revoked root");
        assert!(registry.verify_root(&root).is_ok());

        // And it must be durable: the next launch has to find the record.
        let reopened =
            initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        assert!(reopened.verify_root(&root).is_ok());

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    fn identity(volume_serial: u64, file_id: u64, created_ns: u64) -> ObjectIdentity {
        ObjectIdentity {
            volume_serial,
            file_id,
            attributes: 0,
            reparse_point: false,
            created_ns,
        }
    }

    fn approved_on(volume: &str, persistent_inodes: bool, id: ObjectIdentity) -> ApprovedRoot {
        ApprovedRoot {
            configured: "/media/u/VOLUME_8TB/CONDIVISI".to_string(),
            canonical: "/media/u/VOLUME_8TB/CONDIVISI".to_string(),
            configured_identity: id.clone(),
            target_identity: id,
            volume: Some(crate::security::volume::VolumeId {
                id: volume.to_string(),
                persistent_inodes,
            }),
        }
    }

    /// The tester's drives: plugged back in, the kernel numbered them
    /// differently, and startup revoked every shared folder on them.
    #[test]
    fn a_remounted_drive_keeps_its_approval() {
        let record = approved_on("A1B2:/", true, identity(0x0821, 5000, 77));
        let volume = record.volume.clone();
        let live = identity(0x0831, 5000, 77);
        let refreshed = record
            .remounted(volume.as_ref(), live.clone(), live.clone())
            .expect("same filesystem, same inode, same birth time");
        assert_eq!(refreshed.target_identity, live, "the record follows the new numbering");
        assert_eq!(refreshed.volume, record.volume);

        // exFAT and FUSE make inode numbers up at mount time, so there only
        // the device number and the inode are allowed to move.
        let fat = approved_on("ABCD-1234:/", false, identity(0x0831, 12, 0));
        let fat_volume = fat.volume.clone();
        let remounted = identity(0x0035, 98, 0);
        assert!(fat
            .remounted(fat_volume.as_ref(), remounted.clone(), remounted)
            .is_some());
    }

    #[test]
    fn a_remount_allowance_never_covers_a_different_folder() {
        let record = approved_on("A1B2:/", true, identity(0x0821, 5000, 77));
        let volume = record.volume.clone();

        let other_inode = identity(0x0831, 6000, 77);
        assert!(
            record
                .remounted(volume.as_ref(), other_inode.clone(), other_inode)
                .is_none(),
            "a stored inode is the folder's own; a different one is a different folder"
        );

        let reborn = identity(0x0831, 5000, 78);
        assert!(
            record.remounted(volume.as_ref(), reborn.clone(), reborn).is_none(),
            "a different birth time is a recreated folder"
        );

        let other_drive = crate::security::volume::VolumeId {
            id: "FFFF:/".to_string(),
            persistent_inodes: true,
        };
        let live = identity(0x0831, 5000, 77);
        assert!(
            record
                .remounted(Some(&other_drive), live.clone(), live.clone())
                .is_none(),
            "an empty mount point, or another drive, at the same path"
        );
        assert!(
            record.remounted(None, live.clone(), live.clone()).is_none(),
            "a volume that cannot be named now proves nothing"
        );

        let mut unnamed = record.clone();
        unnamed.volume = None;
        assert!(
            unnamed.remounted(volume.as_ref(), live.clone(), live.clone()).is_none(),
            "a record without a volume stays exactly as strict as before"
        );

        let mut link = live.clone();
        link.reparse_point = true;
        assert!(
            record.remounted(volume.as_ref(), link, live).is_none(),
            "a configured symlink's identity is the link's, not the drive's"
        );
    }

    /// Re-approving a root that is merely offline must not destroy its record.
    /// Capturing a fresh identity fails with `NotFound`, and dropping the
    /// approval there would turn "unplugged drive" into permanent breakage that
    /// survives the drive coming back.
    #[test]
    fn reapproving_an_offline_root_keeps_its_existing_record() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-reapprove-offline-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let root_string = root.to_string_lossy().into_owned();
        let registry =
            initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        let before = std::fs::read(data.join("approved_roots.json")).unwrap();

        // Simulate the volume going away, then ask for a re-approval anyway.
        std::fs::remove_dir_all(&root).unwrap();
        registry
            .update_roots_with_policy(
                std::slice::from_ref(&root_string),
                &[],
                std::slice::from_ref(&root_string),
                IdentityMismatch::Reject,
            )
            .unwrap();
        assert_eq!(
            std::fs::read(data.join("approved_roots.json")).unwrap(),
            before,
            "an offline root's approval must survive a re-approval attempt"
        );

        // Recreating the path is a *different* object (new file id), so it must
        // still fail closed — the point is that the record was kept for the
        // original object rather than deleted, not that any directory at that
        // path now inherits the approval.
        std::fs::create_dir_all(&root).unwrap();
        let reopened =
            initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();
        assert!(reopened.verify_root(&root).is_err());

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    /// Re-approval only touches the paths it was given: an unrelated root is
    /// neither granted an approval it never had nor silently kept when its
    /// identity has moved.
    #[test]
    fn reapproval_does_not_approve_unrelated_roots() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-reapprove-scope-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let approved = base.join("approved");
        let stranger = base.join("stranger");
        let data = base.join("data");
        std::fs::create_dir_all(&approved).unwrap();
        std::fs::create_dir_all(&stranger).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let approved_string = approved.to_string_lossy().into_owned();
        let stranger_string = stranger.to_string_lossy().into_owned();
        let registry =
            initialize_approved_roots(&data, std::slice::from_ref(&approved_string)).unwrap();

        let configured = [approved_string.clone(), stranger_string];
        registry
            .reapprove_roots(&configured, std::slice::from_ref(&approved_string))
            .unwrap();
        assert!(registry.verify_root(&approved).is_ok());
        assert!(
            registry.verify_root(&stranger).is_err(),
            "a root that was not re-approved must stay unapproved"
        );

        // A path that is not configured at all cannot be approved this way.
        let outsider = base.join("outsider");
        std::fs::create_dir_all(&outsider).unwrap();
        let outsider_string = outsider.to_string_lossy().into_owned();
        assert!(registry
            .reapprove_roots(&configured, std::slice::from_ref(&outsider_string))
            .is_err());
        assert!(registry.verify_root(&outsider).is_err());

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    /// An explicit settings action still refuses a root whose identity moved —
    /// the user is waiting on that result and must be told, not silently
    /// downgraded.
    #[test]
    fn explicit_update_still_rejects_changed_identity() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-identity-reject-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let root_string = root.to_string_lossy().into_owned();
        let registry =
            initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();

        std::fs::remove_dir_all(&root).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        let recaptured = ApprovedRoot::capture(&root).unwrap();
        let stale = registry.roots.read().values().next().cloned().unwrap();
        if recaptured.configured_identity != stale.configured_identity {
            assert!(
                registry
                    .update_roots(std::slice::from_ref(&root_string), &[])
                    .is_err(),
                "explicit updates must surface an identity mismatch"
            );
        }

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }

    /// A settings change goes through past a replaced root it is not about:
    /// what is there now is not approved, and the folder that was is again
    /// once it is back. It still refuses when the replaced root is the one
    /// being added.
    #[test]
    fn a_settings_change_keeps_the_record_of_a_replaced_root() {
        let base = std::env::temp_dir().join(format!(
            "ember-root-keep-unrelated-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let [replaced, spare, good] = ["replaced", "spare", "good"].map(|name| base.join(name));
        for dir in [&replaced, &spare, &good] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let roots: Vec<String> =
            [&replaced, &good].iter().map(|dir| dir.to_string_lossy().into_owned()).collect();
        let registry = Arc::new(ApprovedRootRegistry {
            state_path: base.join(ROOT_STATE_FILE),
            roots: parking_lot::RwLock::new(HashMap::new()),
        });
        registry.update_roots(&roots, &roots).unwrap();
        // Another stick under the same drive letter.
        let unplugged = base.join("unplugged");
        std::fs::rename(&replaced, &unplugged).unwrap();
        assert!(!registry.is_replaced(&replaced), "offline is not replaced");
        std::fs::rename(&spare, &replaced).unwrap();
        assert!(registry.is_replaced(&replaced));

        assert!(
            registry.prepare_update(&roots, std::slice::from_ref(&roots[0]), &[]).is_err(),
            "the root being added must be the one that was approved"
        );

        let mut update = registry.prepare_update(&roots, &[], &[]).unwrap();
        update.commit().unwrap();
        update.finish().unwrap();
        assert!(registry.is_recorded(&replaced));
        assert!(registry.is_replaced(&replaced), "still offered for re-approval");
        assert!(registry.verify_root(&replaced).is_err(), "what is there now is not approved");
        assert!(registry.verify_root(&good).is_ok());
        assert!(!registry.is_replaced(&good));

        std::fs::rename(&replaced, &spare).unwrap();
        std::fs::rename(&unplugged, &replaced).unwrap();
        assert!(registry.verify_root(&replaced).is_ok(), "the approved one is back");
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn only_a_changed_identity_counts_as_a_mismatch() {
        assert!(is_identity_mismatch(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "approved root changed identity since it was authorized: x",
        )));
        // Access denied (Windows) / EACCES (Unix): could not look.
        let denied = io::Error::from_raw_os_error(if cfg!(windows) { 5 } else { 13 });
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        assert!(!is_identity_mismatch(&denied));
        assert!(!is_identity_mismatch(&io::Error::other("busy")));
    }

    /// Unreadable approval state is quarantined instead of blocking launch.
    #[test]
    fn corrupt_approved_root_state_is_quarantined_not_fatal() {
        let _registry_guard = test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-root-state-corrupt-{}-{}",
            std::process::id(),
            random_hex()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let root_string = root.to_string_lossy().into_owned();
        initialize_approved_roots(&data, std::slice::from_ref(&root_string)).unwrap();

        let state_path = data.join(ROOT_STATE_FILE);
        std::fs::write(&state_path, b"{ not valid json").unwrap();

        let registry = initialize_approved_roots(&data, std::slice::from_ref(&root_string))
            .expect("startup must survive unreadable approval state");
        assert!(registry.verify_root(&root).is_err());
        assert!(
            data.join(format!("{ROOT_STATE_FILE}.corrupt.bak")).exists(),
            "original bytes must be kept for diagnosis"
        );

        *global_slot().write() = None;
        let _ = std::fs::remove_dir_all(base);
    }
}
