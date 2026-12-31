//! Which download folder holds a download's `.part`.
//!
//! A download keeps its `.part` and `.part.met` in the `Temp` of the download
//! folder it started in, and its finished file goes to the `Downloads` of the
//! folder that is current when it completes — eMule keeps its temp
//! directories apart from the incoming one the same way. Changing the
//! download folder therefore leaves unfinished downloads where they are, and
//! the old folder is remembered in `AppSettings::previous_download_folders`
//! until none of them is left in it.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The most earlier download folders remembered at once, newest first. Each
/// is an approved root, so a restored or hand-edited config cannot list an
/// unbounded number of them.
pub const MAX_PREVIOUS_DOWNLOAD_FOLDERS: usize = 16;

/// How long startup waits for the download folders to be listed. An offline
/// network share can hold `read_dir` for tens of seconds, and this runs
/// before the window exists. A folder that has not answered by then is
/// unknown, never empty.
pub(crate) const STARTUP_LISTING_BUDGET: Duration = Duration::from_secs(2);

/// The most earlier folders for finished files remembered at once, newest
/// first. Each is an approved root.
pub const MAX_PREVIOUS_COMPLETED_FOLDERS: usize = 8;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DownloadFolders {
    /// The download folder. Feeds, chat and channel files are always in it,
    /// and so are the `Temp` and `Downloads` of a user who chose no other
    /// folder for them.
    pub current: PathBuf,
    /// Earlier folders whose `Temp` still holds something.
    pub previous: Vec<PathBuf>,
    /// The folder whose `Temp` new `.part` files go to, when not `current`.
    pub temp: Option<PathBuf>,
    /// The folder finished downloads land in, directly, when not the
    /// `Downloads` of `current`. The user's own files may be in it too.
    pub completed: Option<PathBuf>,
    /// Earlier `completed` folders, newest first.
    pub previous_completed: Vec<PathBuf>,
}

/// A folder finished downloads are in, and the approved root it is reached
/// through: `<root>/Downloads`, or `root` itself for one the user chose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinishedIn {
    pub root: PathBuf,
    pub dir: PathBuf,
}

impl FinishedIn {
    /// The `Downloads` of a download folder.
    pub fn under(root: &Path) -> Self {
        Self { root: root.to_path_buf(), dir: root.join("Downloads") }
    }

    /// A folder chosen for finished files.
    pub fn direct(folder: &Path) -> Self {
        Self { root: folder.to_path_buf(), dir: folder.to_path_buf() }
    }

    pub fn is_direct(&self) -> bool {
        self.root == self.dir
    }

    /// The root as an approved-root string.
    pub fn root_text(&self) -> String {
        self.root.to_string_lossy().into_owned()
    }
}

/// Held by the workers and the upload listener, which outlive a settings
/// change: a running download completes into the folder current at that
/// moment, not the one it was started under.
pub type SharedDownloadFolders = Arc<parking_lot::RwLock<DownloadFolders>>;

/// Where [`DownloadFolders::locate_part`] found a download's part files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartLocation {
    /// This folder's `Temp` holds its `.part` or `.part.met`.
    Found(PathBuf),
    /// No folder holds either; these folders could not be looked at.
    Absent { unreachable: Vec<PathBuf> },
}

/// What this run knows about where part files are. Read by the network loop,
/// which must not touch the disk to answer.
#[derive(Default)]
struct Located {
    /// Where each download's part files were last found or opened, this
    /// session or (restored from the database's record) the last.
    folders: HashMap<String, PathBuf>,
    /// Downloads a worker last found waiting for the folder their part files
    /// are in ([`DownloadFolders::folder_to_resume_in`]).
    held: HashSet<String>,
    /// Other part file owners this run created files for.
    owners: HashSet<String>,
    /// Bytes of each download's `.part` known to be allocated on disk, and
    /// since when (`None`: since before this run).
    allocated: HashMap<String, PartAllocation>,
}

/// What [`note_part_allocation`] recorded of a download's `.part`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartAllocation {
    pub bytes: u64,
    /// Since when at least `bytes` have been allocated; `None` from before
    /// this run. A free-space reading taken earlier still counts them free.
    pub since: Option<std::time::Instant>,
}

fn located() -> &'static parking_lot::Mutex<Located> {
    static LOCATED: std::sync::OnceLock<parking_lot::Mutex<Located>> = std::sync::OnceLock::new();
    LOCATED.get_or_init(Default::default)
}

/// Remember that this download's part files are in `folder`.
pub fn note_located(transfer_id: &str, folder: &Path) {
    located()
        .lock()
        .folders
        .insert(transfer_id.to_string(), folder.to_path_buf());
}

/// Let a held download start over in `current`, the way out when the drive
/// with its progress is gone for good: `true` when it was held, and its
/// part files are now taken to be in `current`. The user asks for this by
/// resuming it.
pub fn start_over_if_held(transfer_id: &str, current: &Path) -> bool {
    let mut located = located().lock();
    if !located.held.remove(transfer_id) {
        return false;
    }
    located
        .folders
        .insert(transfer_id.to_string(), current.to_path_buf());
    located.allocated.remove(transfer_id);
    true
}

/// Remember that this run creates part files for `owner`, a room transfer's
/// `ember-xfer-<hex>`.
pub fn note_part_owner(owner: &str) {
    located().lock().owners.insert(owner.to_string());
}

/// Whether this run created, found or is holding part files for `owner`.
/// The startup orphan sweep never removes those, whatever their dates say.
pub fn known_this_run(owner: &str) -> bool {
    let located = located().lock();
    located.folders.contains_key(owner) || located.owners.contains(owner)
}

/// Remember that `bytes` of this download's `.part` are allocated on disk,
/// as read at `at` (`None`: allocated before this run). No more than was
/// noted before keeps the earlier time: that much was allocated since then.
pub fn note_part_allocation(transfer_id: &str, bytes: u64, at: Option<std::time::Instant>) {
    let mut located = located().lock();
    let since = match located.allocated.get(transfer_id) {
        Some(known) if bytes <= known.bytes => known.since.min(at),
        _ => at,
    };
    located
        .allocated
        .insert(transfer_id.to_string(), PartAllocation { bytes, since });
}

/// Forget what was noted of this download's `.part`: it was made anew.
pub fn forget_part_allocation(transfer_id: &str) {
    located().lock().allocated.remove(transfer_id);
}

/// What is known of this download's `.part` allocation: read at startup or
/// when a worker last opened it. Non-blocking.
pub fn part_allocation(transfer_id: &str) -> Option<PartAllocation> {
    located().lock().allocated.get(transfer_id).copied()
}

/// The folder this download's part files were last found in. Non-blocking.
pub fn located_folder(transfer_id: &str) -> Option<PathBuf> {
    located().lock().folders.get(transfer_id).cloned()
}

/// Whether `folder` may hold this download's part files as far as this run
/// knows: they were last there. Non-blocking.
pub fn may_hold_parts(transfer_id: &str, folder: &Path) -> bool {
    located()
        .lock()
        .folders
        .get(transfer_id)
        .is_some_and(|known| same_path(known, folder))
}

/// Whether `folder` can be looked at: it exists, or it is gone from a volume
/// that is still there. Only the volume decides — the drive or share root on
/// Windows, the mount point elsewhere — so a folder the user deleted, parents
/// and all, is not taken for an unplugged drive.
pub(crate) fn folder_reachable(folder: &Path) -> bool {
    #[cfg(test)]
    if unplugged_volumes()
        .lock()
        .iter()
        .any(|volume| folder.starts_with(volume))
    {
        return false;
    }
    match std::fs::symlink_metadata(folder) {
        // Made again below the empty mount point, it is not the folder on the
        // volume: unless a download has been started in it since, it says
        // nothing of what that one holds.
        Ok(_) => known_volume_mounted(folder) != Some(false) || folder.join("Temp").exists(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            known_volume_mounted(folder).unwrap_or_else(|| volume_present(folder))
        }
        Err(_) => false,
    }
}

/// Each download folder on a volume of its own, with where that volume is
/// mounted, as [`remember_volumes`] last knew them.
fn known_mounts() -> &'static parking_lot::Mutex<Vec<(PathBuf, PathBuf)>> {
    static MOUNTS: std::sync::OnceLock<parking_lot::Mutex<Vec<(PathBuf, PathBuf)>>> =
        std::sync::OnceLock::new();
    MOUNTS.get_or_init(Default::default)
}

/// Whether the volume `folder` was last seen on is mounted now, `None` when it
/// was not seen on one of its own.
fn known_volume_mounted(folder: &Path) -> Option<bool> {
    let mount = known_mounts()
        .lock()
        .iter()
        .find(|(known, _)| same_path(known, folder))
        .map(|(_, mount)| mount.clone())?;
    Some(is_mount_point(&mount, &device_of))
}

/// Whether `folder` was on a volume of its own at an earlier start and that is
/// not mounted now. For before [`remember_volumes`] has read the record:
/// anything made in the folder then is made below the empty mount point, and
/// reads as the volume being there with nothing on it. As there, a `Temp` in
/// the folder says that it is used where it is now.
pub(crate) fn volume_missing(db: &crate::storage::database::Database, folder: &Path) -> bool {
    cfg!(unix)
        && !folder.join("Temp").exists()
        && db.download_folder_mounts().is_ok_and(|recorded| {
            recorded
                .iter()
                .find(|(known, _)| same_path(Path::new(known), folder))
                .is_some_and(|(_, mount)| !is_mount_point(Path::new(mount), &device_of))
        })
}

/// The device number (`st_dev`) of the file system `path` is on. `None` when
/// it cannot be asked, and on Windows, where the drive or share root says
/// what [`volume_present`] needs.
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

/// Where the volume holding `folder` is mounted: its outermost ancestor still
/// on the same device. `None` when that is the root's own, or cannot be told.
///
/// The mount point is what is kept between runs rather than the device number,
/// which may be another one after every boot (btrfs, NFS, a disk found in a
/// different order): a folder deleted from a disk that is there would then
/// have read as on one that is not.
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

/// Learn where the volumes of the download folders are mounted, for
/// [`folder_reachable`] to tell a volume that is gone from a folder that is.
/// Without it only the usual places for removable volumes are known, and an
/// empty `/home/me/nas` read as a folder whose downloads had been deleted.
///
/// A folder whose recorded volume is not mounted keeps its record, whatever
/// is at its path now. Touches the disk for at most
/// [`STARTUP_LISTING_BUDGET`], and not at all on Windows. A folder chosen
/// since the last start is learnt at the next one.
pub(crate) fn remember_volumes(db: &crate::storage::database::Database, folders: &[PathBuf]) {
    if !cfg!(unix) {
        return;
    }
    let recorded = match db.download_folder_mounts() {
        Ok(recorded) => recorded,
        Err(e) => {
            tracing::warn!("Could not read where download folders are mounted: {e}");
            return;
        }
    };
    let seen = probe_within(folders, STARTUP_LISTING_BUDGET, |folder| {
        folder
            .canonicalize()
            .ok()
            .and_then(|folder| mount_point_of(&folder, &device_of))
    });
    let mut mounts: Vec<(String, String)> = Vec::new();
    for (folder, seen) in folders.iter().zip(seen) {
        // A name that is not text could not be found again from the record.
        let Some(name) = folder.to_str() else {
            continue;
        };
        let known = recorded
            .iter()
            .find(|(known, _)| same_folder(known, name))
            .map(|(_, mount)| mount.clone());
        let mount = match (known, seen) {
            // It did not answer in time: nothing new is known of it.
            (known, None) => known,
            (Some(known), Some(_)) if !is_mount_point(Path::new(&known), &device_of) => Some(known),
            (_, Some(seen)) => seen.and_then(|mount| mount.to_str().map(str::to_string)),
        };
        if let Some(mount) = mount {
            mounts.push((name.to_string(), mount));
        }
    }
    {
        let mut known = known_mounts().lock();
        known.retain(|(known, _)| !folders.iter().any(|folder| same_path(folder, known)));
        known.extend(mounts.iter().map(|(folder, mount)| (PathBuf::from(folder), PathBuf::from(mount))));
    }
    let mut before = recorded;
    before.sort();
    let mut now = mounts.clone();
    now.sort();
    if before != now {
        if let Err(e) = db.set_download_folder_mounts(&mounts) {
            tracing::warn!("Could not record where download folders are mounted: {e}");
        }
    }
}

#[cfg(test)]
fn unplugged_volumes() -> &'static parking_lot::Mutex<Vec<PathBuf>> {
    static UNPLUGGED: std::sync::OnceLock<parking_lot::Mutex<Vec<PathBuf>>> =
        std::sync::OnceLock::new();
    UNPLUGGED.get_or_init(Default::default)
}

/// Make every folder under `volume` read as on a volume that is not there,
/// or, with `unplugged` false, as it really is.
#[cfg(test)]
pub(crate) fn simulate_unplugged(volume: &Path, unplugged: bool) {
    let mut volumes = unplugged_volumes().lock();
    volumes.retain(|known| known != volume);
    if unplugged {
        volumes.push(volume.to_path_buf());
    }
}

/// Whether the drive letter or share `folder` is on answers.
#[cfg(windows)]
fn volume_present(folder: &Path) -> bool {
    folder
        .ancestors()
        .last()
        .is_some_and(|root| std::fs::symlink_metadata(root).is_ok())
}

/// Whether the volume `folder` is on is mounted: its nearest existing
/// ancestor is not where removable and network volumes are mounted, nor an
/// empty mount point there.
#[cfg(unix)]
fn volume_present(folder: &Path) -> bool {
    for ancestor in folder.ancestors().skip(1) {
        match std::fs::symlink_metadata(ancestor) {
            Ok(_) => return !where_volumes_mount(ancestor) && !unmounted_mount_point(ancestor),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    false
}

/// `/` and the folders removable and network volumes are mounted in.
#[cfg(unix)]
fn where_volumes_mount(dir: &Path) -> bool {
    ["/", "/mnt", "/media", "/run/media", "/Volumes"]
        .iter()
        .any(|mounts| dir == Path::new(mounts))
        || dir.parent().is_some_and(|parent| {
            parent == Path::new("/media") || parent == Path::new("/run/media")
        })
}

/// An empty folder where volumes are mounted, as an fstab mount point is
/// while its volume is not.
#[cfg(unix)]
fn unmounted_mount_point(dir: &Path) -> bool {
    dir.parent().is_some_and(where_volumes_mount)
        && std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_none())
}

impl DownloadFolders {
    pub fn new(current: &str, previous: &[String]) -> Self {
        Self {
            current: PathBuf::from(current),
            previous: previous
                .iter()
                .filter(|folder| !folder.is_empty())
                .map(PathBuf::from)
                .collect(),
            ..Self::default()
        }
    }

    pub fn shared(self) -> SharedDownloadFolders {
        Arc::new(parking_lot::RwLock::new(self))
    }

    /// Every folder whose `Temp` may hold part files, [`Self::part_root`]
    /// first. Never one for finished files: a `Temp` in there is the user's.
    fn all(&self) -> impl Iterator<Item = &Path> {
        let temp = self.temp.as_deref();
        temp.into_iter()
            .chain(
                std::iter::once(self.current.as_path())
                    .chain(self.previous.iter().map(PathBuf::as_path))
                    .filter(move |folder| !temp.is_some_and(|temp| same_path(temp, folder))),
            )
            .filter(|folder| !folder.as_os_str().is_empty())
    }

    /// The folder whose `Temp` a new download's `.part` goes to.
    pub fn part_root(&self) -> &Path {
        self.temp.as_deref().unwrap_or(&self.current)
    }

    /// Whether a part file can be in no folder but [`Self::part_root`].
    fn only_one(&self) -> bool {
        self.previous.is_empty() && self.temp.is_none()
    }

    /// Where a download that finishes now lands.
    pub fn finished(&self) -> FinishedIn {
        self.completed
            .as_deref()
            .map_or_else(|| FinishedIn::under(&self.current), FinishedIn::direct)
    }

    /// Every folder finished downloads may be in, [`Self::finished`] first.
    /// One can be inside another: a file is in the innermost that holds it.
    pub fn finished_places(&self) -> Vec<FinishedIn> {
        let mut places = vec![self.finished()];
        let direct = self.previous_completed.iter().map(|folder| FinishedIn::direct(folder));
        let under = std::iter::once(&self.current)
            .chain(&self.previous)
            .filter(|folder| !folder.as_os_str().is_empty())
            .map(|folder| FinishedIn::under(folder));
        for place in direct.chain(under) {
            if !places.iter().any(|known| same_path(&known.dir, &place.dir)) {
                places.push(place);
            }
        }
        places
    }

    /// [`Self::finished_places`] without the `Downloads` of earlier download
    /// folders: the folders ever chosen for finished files, and the `Downloads`
    /// of the current one.
    pub fn current_finished_places(&self) -> Vec<FinishedIn> {
        let mut places = self.finished_places();
        places.retain(|place| place.is_direct() || place.root == self.current);
        places
    }

    /// Every folder a download's files, finished or not, may be in, as
    /// approved-root strings: [`Self::roots`], then those for finished files.
    /// For opening, deleting and recovering a file Ember has on record, never
    /// for a sweep that looks for part files.
    pub fn file_roots(&self) -> Vec<String> {
        let mut roots = self.roots();
        for folder in self.completed.iter().chain(&self.previous_completed) {
            let folder = folder.to_string_lossy().into_owned();
            if !roots.iter().any(|known| same_folder(known, &folder)) {
                roots.push(folder);
            }
        }
        roots
    }

    /// Every folder that may hold part files as an approved-root string, the
    /// one new ones go to first.
    pub fn roots(&self) -> Vec<String> {
        self.all()
            .map(|folder| folder.to_string_lossy().into_owned())
            .collect()
    }

    /// Where `<transfer_id>.part` would be in each folder, in that order.
    pub fn part_paths(&self, transfer_id: &str) -> Vec<PathBuf> {
        self.all()
            .map(|folder| folder.join("Temp").join(format!("{transfer_id}.part")))
            .collect()
    }

    /// The first folder, current first, whose `Temp` holds this download's
    /// `.part` or `.part.met`. One where asking failed for another reason
    /// than the file not being there could hold them. Blocking.
    pub fn locate_part(&self, transfer_id: &str) -> PartLocation {
        let names = [
            format!("{transfer_id}.part"),
            format!("{transfer_id}.part.met"),
        ];
        let mut unreachable = Vec::new();
        for folder in self.all() {
            let temp = folder.join("Temp");
            let mut unknown = false;
            for name in &names {
                match std::fs::symlink_metadata(temp.join(name)) {
                    Ok(_) => {
                        note_located(transfer_id, folder);
                        return PartLocation::Found(folder.to_path_buf());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => unknown = true,
                }
            }
            if unknown || !folder_reachable(folder) {
                unreachable.push(folder.to_path_buf());
            }
        }
        PartLocation::Absent { unreachable }
    }

    /// [`Self::locate_part`], where only the folder that can hold this
    /// download's part files — the one they were last in, or the current one
    /// for a download with no such folder — counts as unreachable. Another
    /// folder that cannot be looked at is no evidence either way. Blocking.
    pub fn locate_own_part(&self, transfer_id: &str) -> PartLocation {
        let home = located_folder(transfer_id)
            .filter(|last_seen| self.all().any(|folder| same_path(folder, last_seen)))
            .unwrap_or_else(|| self.part_root().to_path_buf());
        match self.locate_part(transfer_id) {
            PartLocation::Absent { unreachable } => PartLocation::Absent {
                unreachable: unreachable
                    .into_iter()
                    .filter(|folder| same_path(folder, &home))
                    .collect(),
            },
            found => found,
        }
    }

    /// The folder whose `Temp` holds this download's `.part` or `.part.met`,
    /// or [`Self::part_root`] for a download that has neither yet.
    ///
    /// Blocking, but it only touches the disk when there is another folder.
    pub fn part_folder_for(&self, transfer_id: &str) -> PathBuf {
        if self.only_one() {
            return self.part_root().to_path_buf();
        }
        match self.locate_part(transfer_id) {
            PartLocation::Found(folder) => folder,
            PartLocation::Absent { .. } => self.part_root().to_path_buf(),
        }
    }

    /// `<folder>/Temp/<transfer_id>.part` in [`Self::part_folder_for`].
    pub fn part_path_for(&self, transfer_id: &str) -> PathBuf {
        self.part_folder_for(transfer_id)
            .join("Temp")
            .join(format!("{transfer_id}.part"))
    }

    /// The folder a download worker opens this download's `.part` in, or
    /// `Err` with the folder its part files were last in when that one
    /// cannot be reached.
    ///
    /// Starting such a download in the current folder would begin a second
    /// `.part` from zero, and once the drive came back the current folder's
    /// copy would win and strand the real progress. A download found nowhere
    /// waits for the folder it was last in while that one cannot be reached;
    /// it starts over in the current folder once that folder answers without
    /// its part files, when it has no such folder, or when the user resumes
    /// it while it waits ([`start_over_if_held`]). Blocking.
    pub fn folder_to_resume_in(&self, transfer_id: &str) -> Result<PathBuf, PathBuf> {
        if self.only_one() {
            return Ok(self.part_root().to_path_buf());
        }
        let resume_in = self.resume_folder(transfer_id);
        let mut located = located().lock();
        match &resume_in {
            Ok(_) => located.held.remove(transfer_id),
            Err(_) => located.held.insert(transfer_id.to_string()),
        };
        resume_in
    }

    fn resume_folder(&self, transfer_id: &str) -> Result<PathBuf, PathBuf> {
        let unreachable = match self.locate_part(transfer_id) {
            PartLocation::Found(folder) => return Ok(folder),
            PartLocation::Absent { unreachable } => unreachable,
        };
        let last_seen = located_folder(transfer_id)
            .filter(|last_seen| self.all().any(|folder| same_path(folder, last_seen)));
        match last_seen.and_then(|last_seen| {
            unreachable
                .into_iter()
                .find(|folder| same_path(folder, &last_seen))
        }) {
            Some(folder) => Err(folder),
            None => Ok(self.part_root().to_path_buf()),
        }
    }
}

/// The id a `.part` or `.part.met` file name belongs to.
fn part_owner(name: &str) -> Option<&str> {
    name.strip_suffix(".part.met")
        .or_else(|| name.strip_suffix(".part"))
        .filter(|id| !id.is_empty())
}

/// Whether a part file owner is one the startup orphan sweep
/// (`commands::transfers::sweep_orphan_part_files`) manages: a download's
/// UUID or a room transfer.
fn swept_owner(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok() || id.starts_with("ember-xfer-")
}

/// Whether `folder`'s `Temp` holds a part file whose owner `keep` accepts.
///
/// A folder that cannot be reached at all counts as holding one: an unplugged
/// drive or an offline share is no evidence that its downloads are gone, and
/// forgetting the folder would revoke its approval for when it comes back.
fn holds_parts(folder: &Path, keep: impl Fn(&str) -> bool) -> bool {
    match std::fs::read_dir(folder.join("Temp")) {
        Ok(entries) => entries.flatten().any(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(part_owner)
                .is_some_and(&keep)
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => !folder_reachable(folder),
        Err(_) => true,
    }
}

/// The names of the `.part` and `.part.met` files in `folder`'s `Temp`, or
/// `None` when they cannot be known: the folder cannot be reached, or
/// listing it failed for another reason than its `Temp` not being there.
/// Blocking.
pub(crate) fn part_names(folder: &Path) -> Option<HashSet<String>> {
    match std::fs::read_dir(folder.join("Temp")) {
        Ok(entries) => Some(
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| part_owner(name).is_some())
                .collect(),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            folder_reachable(folder).then(HashSet::new)
        }
        Err(_) => None,
    }
}

/// Whether `names`, from [`part_names`], hold a `.part` or `.part.met` of
/// `transfer_id`.
pub(crate) fn names_hold(names: &HashSet<String>, transfer_id: &str) -> bool {
    names.contains(&format!("{transfer_id}.part"))
        || names.contains(&format!("{transfer_id}.part.met"))
}

/// What startup learns about a download folder: the [`part_names`] in its
/// `Temp` (`None`: unknown) and what it resolves to (`None`: unknown).
#[derive(Clone, Debug, Default)]
struct FolderListing {
    parts: Option<HashSet<String>>,
    canonical: Option<PathBuf>,
    /// A feed still followed has files in it. For one that cannot be reached,
    /// whether any feed followed has a folder it could be holding files in.
    feeds: Option<bool>,
}

impl FolderListing {
    fn read(folder: &Path) -> Self {
        Self {
            parts: part_names(folder),
            canonical: folder.canonicalize().ok(),
            feeds: folder_reachable(folder)
                .then(|| crate::sharing::feed_downloads::holds_followed_files(folder)),
        }
    }
}

/// `probe` of each folder, run in parallel. One that has not answered within
/// `budget` is `None`; its thread is left to finish on its own.
pub(crate) fn probe_within<T: Send + 'static>(
    folders: &[PathBuf],
    budget: Duration,
    probe: fn(&Path) -> T,
) -> Vec<Option<T>> {
    let (tx, rx) = std::sync::mpsc::channel();
    for (index, folder) in folders.iter().enumerate() {
        let tx = tx.clone();
        let folder = folder.clone();
        let spawned = std::thread::Builder::new()
            .name("ember-part-folder-listing".into())
            .spawn(move || {
                let _ = tx.send((index, probe(&folder)));
            });
        if let Err(e) = spawned {
            tracing::warn!("Could not list {}: {e}", folders[index].display());
        }
    }
    drop(tx);
    let mut probed: Vec<Option<T>> = folders.iter().map(|_| None).collect();
    let deadline = std::time::Instant::now() + budget;
    while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
        match rx.recv_timeout(left) {
            Ok((index, value)) => probed[index] = Some(value),
            Err(_) => break,
        }
    }
    probed
}

/// Each folder's [`FolderListing`], read in parallel; one that has not
/// answered within `budget` is unknown.
fn list_folders_within(folders: &[PathBuf], budget: Duration) -> Vec<FolderListing> {
    probe_within(folders, budget, FolderListing::read)
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect()
}

pub(crate) fn same_folder(a: &str, b: &str) -> bool {
    same_path(Path::new(a), Path::new(b))
}

fn same_path(a: &Path, b: &Path) -> bool {
    crate::commands::settings::normalized_path_components(a)
        == crate::commands::settings::normalized_path_components(b)
}

#[cfg(test)]
fn previous_after_change(
    old_current: &str,
    old_previous: &[String],
    new_current: &str,
) -> Vec<String> {
    previous_after_change_keeping(old_current, old_previous, new_current, &[])
}

/// The previous download folders once the download folder moves from
/// `old_current` to `new_current`.
///
/// Any part file at all keeps a folder: something may still be writing it — a
/// running download, a chat attachment, a room transfer — and each of those
/// needs the folder approved until it finishes. Startup narrows this down to
/// the downloads that survive a restart ([`retain_needed`]). So does a file of
/// a feed still followed, which its page finds nowhere else.
///
/// And one of `finished_files`: the files of finished downloads the transfer
/// list still shows. Open, Reveal and Cancel on such a row need the folder
/// approved, so it stays until the list forgets them — at the next start,
/// where [`retain_needed`] no longer counts them. Blocking.
fn previous_after_change_keeping(
    old_current: &str,
    old_previous: &[String],
    new_current: &str,
    finished_files: &[String],
) -> Vec<String> {
    let mut previous: Vec<String> = Vec::new();
    let mut feeds_only: Vec<String> = Vec::new();
    for folder in std::iter::once(old_current).chain(old_previous.iter().map(String::as_str)) {
        if folder.is_empty()
            || same_folder(folder, new_current)
            || previous.iter().any(|kept| same_folder(kept, folder))
        {
            continue;
        }
        let holds_finished = finished_files
            .iter()
            .any(|file| crate::security::path_within_dir(file, folder));
        if holds_finished || holds_parts(Path::new(folder), |_| true) {
            previous.push(folder.to_string());
        } else if crate::sharing::feed_downloads::holds_followed_files(Path::new(folder)) {
            previous.push(folder.to_string());
            feeds_only.push(folder.to_string());
        }
    }
    // Past the most kept, those with nothing but feeds' files go first, the
    // oldest before the rest: an unfinished download needs its folder more.
    while previous.len() > MAX_PREVIOUS_DOWNLOAD_FOLDERS {
        let Some(oldest) = feeds_only.pop() else { break };
        previous.retain(|folder| *folder != oldest);
    }
    previous.truncate(MAX_PREVIOUS_DOWNLOAD_FOLDERS);
    previous
}

/// The previous folders once the settings leave the folders `old` with
/// `new_current` as the download folder: [`previous_after_change_keeping`]
/// decides for each folder part files could be in, the one for unfinished
/// files among them. That one may be listed while it still is the one, which
/// [`DownloadFolders::roots`] counts once. Blocking.
pub fn previous_after_settings_change(
    old: &DownloadFolders,
    new_current: &str,
    finished_files: &[String],
) -> Vec<String> {
    match old.roots().split_first() {
        Some((first, rest)) => {
            previous_after_change_keeping(first, rest, new_current, finished_files)
        }
        None => Vec::new(),
    }
}

/// The earlier folders for finished files once `old` is no longer the one,
/// newest first. Kept without looking at the disk: a copy still running into
/// `old`, one a crash left there, and Open on what finished there all need it.
pub fn previous_completed_after_change(old: &str, earlier: &[String], new: &str) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for folder in std::iter::once(old).chain(earlier.iter().map(String::as_str)) {
        if !folder.is_empty()
            && !same_folder(folder, new)
            && !kept.iter().any(|known| same_folder(known, folder))
        {
            kept.push(folder.to_string());
        }
    }
    kept.truncate(MAX_PREVIOUS_COMPLETED_FOLDERS);
    kept
}

/// What the database says about the unfinished downloads.
#[derive(Debug, Default)]
pub struct UnfinishedDownloads {
    /// Every one of them, whose part files the orphan sweep leaves alone.
    pub ids: HashSet<String>,
    /// Those with bytes on disk, each with the folder its `.part` was last
    /// recorded in (empty when unknown).
    pub with_progress: HashMap<String, String>,
}

/// The previous download folders still needed, given `listings[i]` for
/// `folders[i]`. `folders[0]` is the current folder and the rest are the
/// previous ones, in order. `awaiting_cleanup` are folders holding files a
/// Cancel or a completion could not remove yet.
///
/// A folder that can be listed is kept while it holds a part file of an
/// unfinished download, or an orphan the startup sweep is about to remove
/// from it — forgotten first, the folder would lose its approval and the
/// orphan, which can be a whole file whose removal failed after completion,
/// would stay behind for good. One whose part files are unknown — it cannot
/// be reached, or did not answer in time — is kept while it is the folder
/// the `.part` of an unfinished download with progress in none of the
/// folders that were listed was last recorded in. Either is kept while a feed
/// followed has files in it, or, not reached, may have.
fn retain_needed(
    folders: &[PathBuf],
    listings: &[FolderListing],
    unfinished: &UnfinishedDownloads,
    awaiting_cleanup: &[String],
) -> Vec<String> {
    let listed = |id: &str| {
        listings
            .iter()
            .filter_map(|listing| listing.parts.as_ref())
            .any(|names| names_hold(names, id))
    };
    let mut recorded_in = HashSet::new();
    for (id, recorded) in &unfinished.with_progress {
        if listed(id) {
            continue;
        }
        if let Some(index) = folders
            .iter()
            .position(|folder| same_folder(&folder.to_string_lossy(), recorded))
        {
            recorded_in.insert(index);
        }
    }
    folders
        .iter()
        .zip(listings)
        .enumerate()
        .skip(1)
        .filter(|(index, (folder, listing))| {
            let folder = folder.to_string_lossy();
            awaiting_cleanup
                .iter()
                .any(|pending| same_folder(pending, &folder))
                || listing.feeds.unwrap_or_else(crate::sharing::feed_downloads::any_followed)
                || match &listing.parts {
                    Some(names) => names
                        .iter()
                        .filter_map(|name| part_owner(name))
                        .any(|id| unfinished.ids.contains(id) || swept_owner(id)),
                    None => recorded_in.contains(index),
                }
        })
        .map(|(_, (folder, _))| folder.to_string_lossy().into_owned())
        .collect()
}

/// The previous folders, in order, that pass the download folder's checks
/// on what they resolve to — the config load could only check the text — and
/// resolve to a folder neither the current one nor an earlier entry does.
/// One that did not resolve is kept: the checks on its text stand.
fn resolve_previous(folders: &[PathBuf], listings: &[FolderListing]) -> Vec<usize> {
    let mut taken: Vec<Vec<String>> = listings[0]
        .canonical
        .iter()
        .map(|canonical| crate::commands::settings::normalized_path_components(canonical))
        .collect();
    let mut kept = Vec::new();
    for (index, listing) in listings.iter().enumerate().skip(1) {
        if let Some(canonical) = &listing.canonical {
            if crate::commands::settings::resolved_download_folder_refused(canonical) {
                tracing::warn!(
                    "Forgetting earlier download folder that resolves to where downloads cannot \
                     go: {}",
                    folders[index].display()
                );
                continue;
            }
            let key = crate::commands::settings::normalized_path_components(canonical);
            if taken.contains(&key) {
                continue;
            }
            taken.push(key);
        }
        kept.push(index);
    }
    kept
}

/// Check the previous download folders against what they resolve to, and
/// forget those no unfinished download needs any more. Runs at startup,
/// before the approved roots are built from the settings: nothing is writing
/// to them yet, and only a download the database still lists can resume from
/// one. Touches the disk for at most [`STARTUP_LISTING_BUDGET`].
pub fn forget_finished_previous_folders(
    db: &crate::storage::database::Database,
    config: &mut crate::storage::config::AppConfig,
) {
    if let Err(e) = db.forget_finished_part_folders() {
        tracing::warn!("Could not forget the part folders of finished downloads: {e}");
    }
    let previous = &config.settings.previous_download_folders;
    // First, since the listings below ask whether each folder can be reached.
    let known: Vec<PathBuf> = config
        .settings
        .download_folders()
        .file_roots()
        .into_iter()
        .map(PathBuf::from)
        .collect();
    remember_volumes(db, &known);
    if previous.is_empty() {
        return;
    }
    let folders: Vec<PathBuf> = std::iter::once(config.settings.download_folder.as_str())
        .chain(previous.iter().map(String::as_str))
        .map(PathBuf::from)
        .collect();
    let listings = list_folders_within(&folders, STARTUP_LISTING_BUDGET);
    let resolved = resolve_previous(&folders, &listings);
    let folders: Vec<PathBuf> = std::iter::once(0)
        .chain(resolved.iter().copied())
        .map(|index| folders[index].clone())
        .collect();
    let listings: Vec<FolderListing> = std::iter::once(0)
        .chain(resolved.iter().copied())
        .map(|index| listings[index].clone())
        .collect();
    let kept = match (
        db.incomplete_downloads_owning_partials(),
        db.incomplete_downloads_with_progress(),
        db.deferred_file_removals(),
    ) {
        (Ok(ids), Ok(with_progress), Ok(deferred)) => {
            let awaiting_cleanup: Vec<String> =
                deferred.into_iter().map(|(_, folder)| folder).collect();
            retain_needed(
                &folders,
                &listings,
                &UnfinishedDownloads { ids, with_progress },
                &awaiting_cleanup,
            )
        }
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
            tracing::warn!(
                "Keeping earlier download folders: unfinished downloads unreadable ({e})"
            );
            folders[1..]
                .iter()
                .map(|folder| folder.to_string_lossy().into_owned())
                .collect()
        }
    };
    if kept.len() == previous.len() {
        return;
    }
    let mut settings = config.settings.clone();
    settings.previous_download_folders = kept;
    let saved = config
        .prepare_save_settings(&settings)
        .and_then(|(data, tmp, path)| {
            crate::storage::config::AppConfig::write_to_disk(&data, &tmp, &path)
        });
    match saved {
        Ok(()) => config.settings = settings,
        Err(e) => tracing::warn!("Could not forget finished download folders: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "ember-part-folders-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn folder(&self, name: &str) -> String {
            let folder = self.0.join(name);
            std::fs::create_dir_all(folder.join("Temp")).unwrap();
            folder.to_string_lossy().into_owned()
        }

        /// A folder on a volume that is not there.
        fn offline(&self, name: &str) -> String {
            simulate_unplugged(&self.unplugged(), true);
            self.unplugged().join(name).to_string_lossy().into_owned()
        }

        fn unplugged(&self) -> PathBuf {
            self.0.join("unplugged")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            simulate_unplugged(&self.unplugged(), false);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn touch(folder: &str, name: &str) {
        std::fs::write(Path::new(folder).join("Temp").join(name), b"x").unwrap();
    }

    fn uuid() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    #[test]
    fn a_download_is_found_in_the_folder_it_started_in() {
        let scratch = Scratch::new();
        let old = scratch.folder("old");
        let new = scratch.folder("new");
        touch(&old, "started-before.part");
        touch(&old, "only-met.part.met");
        let folders = DownloadFolders::new(&new, std::slice::from_ref(&old));

        assert_eq!(
            folders.part_folder_for("started-before"),
            PathBuf::from(&old)
        );
        assert_eq!(
            folders.part_path_for("started-before"),
            PathBuf::from(&old).join("Temp").join("started-before.part")
        );
        assert_eq!(
            folders.part_folder_for("only-met"),
            PathBuf::from(&old),
            "a `.part.met` alone still says where the download's progress is"
        );
        assert_eq!(
            folders.part_folder_for("brand-new"),
            PathBuf::from(&new),
            "a download with nothing on disk starts in the current folder"
        );
        touch(&new, "started-before.part");
        assert_eq!(
            folders.part_folder_for("started-before"),
            PathBuf::from(&new),
            "the current folder wins if both have one"
        );
    }

    #[test]
    fn a_located_part_is_remembered_without_asking_the_disk_again() {
        let scratch = Scratch::new();
        let old = scratch.folder("old");
        let new = scratch.folder("new");
        let id = uuid();
        touch(&old, &format!("{id}.part"));
        let folders = DownloadFolders::new(&new, std::slice::from_ref(&old));
        assert_eq!(located_folder(&id), None);

        folders.part_folder_for(&id);
        assert_eq!(located_folder(&id), Some(PathBuf::from(&old)));
    }

    #[test]
    fn a_download_whose_folder_is_offline_is_held_rather_than_restarted() {
        let scratch = Scratch::new();
        let new = scratch.folder("new");
        let offline = scratch.offline("old");
        let other_offline = scratch.offline("older");
        let folders = DownloadFolders::new(&new, &[offline.clone(), other_offline.clone()]);

        let seen_there = uuid();
        note_located(&seen_there, Path::new(&offline));
        assert_eq!(
            folders.folder_to_resume_in(&seen_there),
            Err(PathBuf::from(&offline)),
            "its progress is on the drive that is not connected"
        );

        let never_started = uuid();
        assert_eq!(
            folders.folder_to_resume_in(&never_started),
            Ok(PathBuf::from(&new)),
            "with no progress anywhere, nothing is waited for"
        );

        let unrecorded = uuid();
        assert_eq!(
            folders.folder_to_resume_in(&unrecorded),
            Ok(PathBuf::from(&new)),
            "progress with no record of where it is is not held for an unrelated drive: it \
             starts over, as a missing `.part` always has"
        );

        let recorded_nowhere_known = uuid();
        note_located(&recorded_nowhere_known, &scratch.0.join("forgotten"));
        assert_eq!(
            folders.folder_to_resume_in(&recorded_nowhere_known),
            Ok(PathBuf::from(&new)),
            "a record of a folder that is no longer a download folder says nothing"
        );

        let seen_in_current = uuid();
        note_located(&seen_in_current, Path::new(&new));
        assert_eq!(
            folders.folder_to_resume_in(&seen_in_current),
            Ok(PathBuf::from(&new)),
            "an offline folder it was never in does not hold it"
        );

        let seen_in_a_reachable_earlier_folder = uuid();
        let gone = scratch.folder("gone");
        note_located(&seen_in_a_reachable_earlier_folder, Path::new(&gone));
        assert_eq!(
            folders.folder_to_resume_in(&seen_in_a_reachable_earlier_folder),
            Ok(PathBuf::from(&new)),
            "its folder is there and its part is not: it starts over"
        );
    }

    #[test]
    fn a_held_download_resumes_once_its_folder_is_back() {
        let scratch = Scratch::new();
        let new = scratch.folder("new");
        let offline = scratch.offline("old");
        let folders = DownloadFolders::new(&new, std::slice::from_ref(&offline));
        let id = uuid();
        note_located(&id, Path::new(&offline));
        assert!(folders.folder_to_resume_in(&id).is_err());

        simulate_unplugged(&scratch.unplugged(), false);
        std::fs::create_dir_all(Path::new(&offline).join("Temp")).unwrap();
        touch(&offline, &format!("{id}.part"));
        assert_eq!(
            folders.folder_to_resume_in(&id),
            Ok(PathBuf::from(&offline))
        );
        assert!(
            !start_over_if_held(&id, Path::new(&new)),
            "no longer held: a Resume leaves its progress where it is"
        );
        assert_eq!(located_folder(&id), Some(PathBuf::from(&offline)));
    }

    /// The way out when the drive is gone for good: resuming a held download
    /// starts it over in the current folder, and it is not held again.
    #[test]
    fn resuming_a_held_download_starts_it_over_in_the_current_folder() {
        let scratch = Scratch::new();
        let new = scratch.folder("new");
        let offline = scratch.offline("old");
        let folders = DownloadFolders::new(&new, std::slice::from_ref(&offline));
        let (held, paused) = (uuid(), uuid());
        note_located(&held, Path::new(&offline));
        note_located(&paused, Path::new(&offline));
        assert_eq!(folders.folder_to_resume_in(&held), Err(PathBuf::from(&offline)));

        assert!(
            !start_over_if_held(&paused, Path::new(&new)),
            "one no worker has found waiting is left alone"
        );
        assert_eq!(located_folder(&paused), Some(PathBuf::from(&offline)));
        assert!(start_over_if_held(&held, Path::new(&new)));
        assert_eq!(folders.folder_to_resume_in(&held), Ok(PathBuf::from(&new)));
        assert!(!start_over_if_held(&held, Path::new(&new)), "once");
    }

    /// A download started over has a new `.part`: the old one's allocation no
    /// longer stands for it.
    #[test]
    fn starting_a_held_download_over_forgets_its_old_allocation() {
        let scratch = Scratch::new();
        let new = scratch.folder("new");
        let offline = scratch.offline("old");
        let folders = DownloadFolders::new(&new, std::slice::from_ref(&offline));
        let held = uuid();
        note_located(&held, Path::new(&offline));
        note_part_allocation(&held, 1 << 30, None);
        assert_eq!(folders.folder_to_resume_in(&held), Err(PathBuf::from(&offline)));
        assert!(start_over_if_held(&held, Path::new(&new)));
        assert_eq!(part_allocation(&held), None);
    }

    /// No more than was allocated before keeps the earlier time, since that
    /// much has been on disk since then; more is as new as its reading.
    #[test]
    fn an_allocation_is_dated_from_when_that_much_was_first_seen() {
        let id = uuid();
        let (first, later) = (std::time::Instant::now(), std::time::Instant::now() + Duration::from_secs(5));
        note_part_allocation(&id, 100, None);
        note_part_allocation(&id, 100, Some(later));
        assert_eq!(part_allocation(&id), Some(PartAllocation { bytes: 100, since: None }), "since before this run");

        let id = uuid();
        note_part_allocation(&id, 100, Some(first));
        note_part_allocation(&id, 200, Some(later));
        assert_eq!(part_allocation(&id), Some(PartAllocation { bytes: 200, since: Some(later) }));
        forget_part_allocation(&id);
        assert_eq!(part_allocation(&id), None);
    }

    /// For Remove from List, an unrelated folder that is not connected does
    /// not stop it, and the one that can hold the download's part files does.
    #[test]
    fn only_the_folder_that_can_hold_a_download_counts_when_unreachable() {
        let scratch = Scratch::new();
        let new = scratch.folder("new");
        let old = scratch.folder("old");
        let offline = scratch.offline("older");
        let folders = DownloadFolders::new(&new, &[old.clone(), offline.clone()]);
        let absent = |unreachable: &[&str]| PartLocation::Absent {
            unreachable: unreachable.iter().map(PathBuf::from).collect(),
        };

        let in_current = uuid();
        touch(&new, &format!("{in_current}.part"));
        assert_eq!(folders.locate_own_part(&in_current), PartLocation::Found(PathBuf::from(&new)));

        let unrecorded = uuid();
        assert_eq!(folders.locate_own_part(&unrecorded), absent(&[]));
        assert_eq!(folders.locate_part(&unrecorded), absent(&[offline.as_str()]));

        let recorded_offline = uuid();
        note_located(&recorded_offline, Path::new(&offline));
        assert_eq!(folders.locate_own_part(&recorded_offline), absent(&[offline.as_str()]));

        let recorded_old = uuid();
        note_located(&recorded_old, Path::new(&old));
        touch(&old, &format!("{recorded_old}.part.met"));
        assert_eq!(
            folders.locate_own_part(&recorded_old),
            PartLocation::Found(PathBuf::from(&old))
        );

        let current_offline = DownloadFolders::new(&offline, &[]);
        assert_eq!(current_offline.locate_own_part(&unrecorded), absent(&[offline.as_str()]));
    }

    /// Deleting `D:\P2P` along with the `D:\P2P\Ember` download folder in it
    /// leaves no parent, but the drive is there: nothing is offline.
    #[test]
    fn a_deleted_folder_on_a_present_volume_is_not_offline() {
        let scratch = Scratch::new();
        let new = scratch.folder("new");
        let deleted = scratch
            .0
            .join("deleted")
            .join("Ember")
            .to_string_lossy()
            .into_owned();
        let folders = DownloadFolders::new(&new, std::slice::from_ref(&deleted));
        let id = uuid();
        note_located(&id, Path::new(&deleted));
        assert_eq!(
            folders.locate_part(&id),
            PartLocation::Absent {
                unreachable: Vec::new()
            }
        );
        assert_eq!(folders.folder_to_resume_in(&id), Ok(PathBuf::from(&new)));
    }

    /// `/home/me/nas` is a volume while it is on another device than the
    /// folder it is in, and an empty folder of the disk below once it is not.
    #[test]
    fn a_mount_point_is_told_by_the_device_changing_at_it() {
        let folder = Path::new("/home/me/nas/dl/Ember");
        let mounted = |path: &Path| Some(if path.starts_with("/home/me/nas") { 45u64 } else { 1 });
        let unmounted = |_: &Path| Some(1u64);
        let nas = PathBuf::from("/home/me/nas");
        assert_eq!(mount_point_of(folder, &mounted), Some(nas.clone()));
        assert_eq!(mount_point_of(Path::new("/home/me/dl"), &mounted), None, "on the root's own");
        assert_eq!(mount_point_of(folder, &unmounted), None);
        assert_eq!(mount_point_of(folder, &|_: &Path| None), None, "it cannot be asked");
        assert!(is_mount_point(&nas, &mounted));
        assert!(!is_mount_point(&nas, &unmounted));
        // Another number after a boot is the same mount point still.
        let renumbered = |path: &Path| Some(if path.starts_with("/home/me/nas") { 52u64 } else { 1 });
        assert!(is_mount_point(&nas, &renumbered));
    }

    /// A folder recorded on a volume that is no longer mounted is offline,
    /// gone from the empty mount point or made again in it, and its downloads
    /// are held rather than taken for deleted.
    #[test]
    fn a_folder_whose_recorded_volume_is_not_mounted_is_offline() {
        let scratch = Scratch::new();
        // On the same device as the scratch folder it is in, so nothing is
        // mounted at it.
        let mount = scratch.0.join("nas");
        std::fs::create_dir_all(&mount).unwrap();
        let folder = mount.join("Ember");
        assert!(folder_reachable(&folder), "nothing says it is on a volume of its own");
        known_mounts().lock().push((folder.clone(), mount));

        assert!(!folder_reachable(&folder));
        assert_eq!(part_names(&folder), None);
        let new = scratch.folder("new");
        let folders = DownloadFolders::new(&new, &[folder.to_string_lossy().into_owned()]);
        let id = uuid();
        note_located(&id, &folder);
        assert_eq!(folders.folder_to_resume_in(&id), Err(folder.clone()));

        std::fs::create_dir_all(&folder).unwrap();
        assert!(!folder_reachable(&folder), "made again below the mount point");
        // Used since: what is in it can be looked at, and removed.
        std::fs::create_dir_all(folder.join("Temp")).unwrap();
        assert!(folder_reachable(&folder));
        known_mounts().lock().retain(|(known, _)| *known != folder);
    }

    /// The volume decides: a missing drive letter on Windows reads as offline
    /// whatever is below it.
    #[cfg(windows)]
    #[test]
    fn a_folder_on_a_drive_letter_that_is_not_there_is_offline() {
        let Some(missing) = (b'D'..=b'Z')
            .rev()
            .map(|letter| PathBuf::from(format!("{}:\\", letter as char)))
            .find(|root| std::fs::symlink_metadata(root).is_err())
        else {
            return;
        };
        assert!(!folder_reachable(&missing.join("P2P").join("Ember")));
        assert!(folder_reachable(&std::env::temp_dir().join("no-such").join("Ember")));
    }

    #[test]
    fn roots_and_part_paths_list_the_current_folder_first() {
        let folders = DownloadFolders::new("/dl/new", &["/dl/old".to_string(), String::new()]);
        assert_eq!(
            folders.roots(),
            vec!["/dl/new".to_string(), "/dl/old".to_string()]
        );
        assert_eq!(
            folders.part_paths("id"),
            vec![
                PathBuf::from("/dl/new").join("Temp").join("id.part"),
                PathBuf::from("/dl/old").join("Temp").join("id.part"),
            ]
        );
    }

    #[test]
    fn the_approved_roots_keep_every_folder_a_download_is_in() {
        let settings = crate::types::AppSettings {
            shared_folders: vec!["/share".into()],
            download_folder: "/dl/new".into(),
            previous_download_folders: vec!["/dl/old".into()],
            ..crate::types::AppSettings::default()
        };
        assert_eq!(
            settings.configured_roots(),
            ["/share", "/dl/new", "/dl/old"]
        );
    }

    fn settings_with(temp: &str, completed: &str) -> crate::types::AppSettings {
        crate::types::AppSettings {
            shared_folders: Vec::new(),
            download_folder: "/dl/new".into(),
            previous_download_folders: vec!["/dl/old".into()],
            temp_folder: temp.into(),
            completed_folder: completed.into(),
            ..crate::types::AppSettings::default()
        }
    }

    /// Nobody who chose no folder of their own is to notice there is a choice.
    #[test]
    fn with_no_folder_chosen_nothing_is_different() {
        let folders = settings_with("", "").download_folders();
        assert_eq!(folders, DownloadFolders::new("/dl/new", &["/dl/old".to_string()]));
        assert_eq!(folders.part_root(), Path::new("/dl/new"));
        assert_eq!(folders.finished(), FinishedIn::under(Path::new("/dl/new")));
        assert_eq!(folders.file_roots(), folders.roots());
        assert_eq!(folders.finished_places().len(), 2, "the old folder's Downloads as well");
        assert_eq!(folders.current_finished_places(), [folders.finished()]);
    }

    #[test]
    fn the_folders_for_finished_and_unfinished_files_are_told_apart() {
        let mut settings = settings_with("/parts", "/films");
        settings.previous_completed_folders = vec!["/films-before".into()];
        let folders = settings.download_folders();
        assert_eq!(folders.part_root(), Path::new("/parts"));
        assert_eq!(folders.finished(), FinishedIn::direct(Path::new("/films")));
        assert_eq!(
            folders.roots(),
            ["/parts", "/dl/new", "/dl/old"],
            "never one for finished files: the sweep would clear a Temp of the user's in it"
        );
        assert_eq!(folders.file_roots(), ["/parts", "/dl/new", "/dl/old", "/films", "/films-before"]);
        assert_eq!(settings.configured_roots(), folders.file_roots());
        let dirs: Vec<PathBuf> = folders.finished_places().into_iter().map(|place| place.dir).collect();
        assert_eq!(
            dirs,
            [
                PathBuf::from("/films"),
                PathBuf::from("/films-before"),
                Path::new("/dl/new").join("Downloads"),
                Path::new("/dl/old").join("Downloads"),
            ]
        );
        assert_eq!(folders.current_finished_places().len(), 3);

        // One earlier download folder chosen for unfinished files is one folder.
        assert_eq!(settings_with("/dl/old", "").download_folders().roots(), ["/dl/old", "/dl/new"]);
    }

    /// Choosing a folder for unfinished files leaves the ones under way where
    /// they are, and taking the choice back finds those it gathered.
    #[test]
    fn a_download_stays_where_it_started_when_the_folder_for_unfinished_files_changes() {
        let scratch = Scratch::new();
        let (base, parts, other) = (scratch.folder("base"), scratch.folder("parts"), scratch.folder("other"));
        touch(&base, "before.part");
        touch(&parts, "after.part");
        let with_temp = |temp: &str, previous: Vec<String>| DownloadFolders {
            temp: (!temp.is_empty()).then(|| PathBuf::from(temp)),
            ..DownloadFolders::new(&base, &previous)
        };
        let chosen = with_temp(&parts, Vec::new());
        assert_eq!(chosen.part_folder_for("before"), PathBuf::from(&base));
        assert_eq!(chosen.part_folder_for("after"), PathBuf::from(&parts));
        assert_eq!(chosen.part_folder_for("brand-new"), PathBuf::from(&parts));

        for next in ["", other.as_str()] {
            let previous = previous_after_settings_change(&chosen, &base, &[]);
            assert_eq!(previous, std::slice::from_ref(&parts));
            let changed = with_temp(next, previous);
            assert_eq!(changed.part_folder_for("after"), PathBuf::from(&parts));
            assert_eq!(changed.part_folder_for("before"), PathBuf::from(&base));
        }

        // Its drive away, one with progress there waits for it.
        let offline = scratch.offline("parts");
        let away = with_temp(&offline, Vec::new());
        let id = uuid();
        note_located(&id, Path::new(&offline));
        assert_eq!(away.folder_to_resume_in(&id), Err(PathBuf::from(&offline)));
    }

    #[test]
    fn earlier_folders_for_finished_files_are_remembered_newest_first() {
        let change = previous_completed_after_change;
        assert!(change("", &[], "/films").is_empty(), "the default is not one");
        assert_eq!(change("/films", &["/older".into()], ""), ["/films", "/older"]);
        assert_eq!(change("/films", &["/older".into()], "/older"), ["/films"], "back to an earlier one");
        let many: Vec<String> = (0..20).map(|n| format!("/films-{n}")).collect();
        let kept = change("/films", &many, "");
        assert_eq!((kept.len(), kept[0].as_str()), (MAX_PREVIOUS_COMPLETED_FOLDERS, "/films"));
    }

    #[test]
    fn a_folder_change_remembers_the_old_folder_only_while_it_holds_parts() {
        let scratch = Scratch::new();
        let a = scratch.folder("a");
        let b = scratch.folder("b");
        let c = scratch.folder("c");
        touch(&a, "unfinished.part");
        touch(&a, "unfinished.part.met");

        assert_eq!(previous_after_change(&a, &[], &b), vec![a.clone()]);
        assert!(
            previous_after_change(&b, &[], &c).is_empty(),
            "a folder with nothing unfinished in it is not kept"
        );
        assert_eq!(
            previous_after_change(&b, std::slice::from_ref(&a), &c),
            vec![a.clone()],
            "an earlier folder still holding a download is carried over"
        );
        assert!(
            previous_after_change(&b, std::slice::from_ref(&a), &a).is_empty(),
            "moving back to a previous folder makes it current again"
        );
        assert_eq!(
            previous_after_change(&a, std::slice::from_ref(&a), &b),
            vec![a.clone()],
            "listed once"
        );
    }

    #[test]
    fn a_folder_change_keeps_at_most_the_newest_previous_folders() {
        let scratch = Scratch::new();
        let older: Vec<String> = (0..MAX_PREVIOUS_DOWNLOAD_FOLDERS + 4)
            .map(|i| {
                let folder = scratch.folder(&format!("old-{i}"));
                touch(&folder, "unfinished.part");
                folder
            })
            .collect();
        let current = scratch.folder("current");
        touch(&current, "unfinished.part");
        let new = scratch.folder("new");

        let kept = previous_after_change(&current, &older, &new);
        assert_eq!(kept.len(), MAX_PREVIOUS_DOWNLOAD_FOLDERS);
        assert_eq!(kept[0], current, "the folder just left is the newest");
    }

    #[test]
    fn a_folder_holding_a_listed_finished_download_is_kept_on_a_change() {
        let scratch = Scratch::new();
        let a = scratch.folder("a");
        let b = scratch.folder("b");
        let finished = std::path::Path::new(&a)
            .join("Downloads")
            .join("film.mkv")
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            previous_after_change_keeping(&a, &[], &b, std::slice::from_ref(&finished)),
            vec![a.clone()],
            "its finished file keeps the folder"
        );
        let elsewhere = std::path::Path::new(&b)
            .join("Downloads")
            .join("film.mkv")
            .to_string_lossy()
            .into_owned();
        assert!(
            previous_after_change_keeping(&a, &[], &b, &[elsewhere]).is_empty(),
            "a finished file in another folder does not"
        );
    }

    #[test]
    fn an_unreachable_previous_folder_is_kept_on_a_change() {
        let scratch = Scratch::new();
        let gone = scratch.offline("old");
        let new = scratch.folder("new");
        assert_eq!(previous_after_change(&gone, &[], &new), vec![gone]);
    }

    /// `with_progress` pairs each id with the folder recorded for it.
    fn unfinished(ids: &[&str], with_progress: &[(&str, &str)]) -> UnfinishedDownloads {
        UnfinishedDownloads {
            ids: ids.iter().map(|id| id.to_string()).collect(),
            with_progress: with_progress
                .iter()
                .map(|(id, folder)| (id.to_string(), folder.to_string()))
                .collect(),
        }
    }

    /// Current first; an `offline:` name is a folder on a missing volume.
    fn folders(scratch: &Scratch, names: &[&str]) -> Vec<PathBuf> {
        names
            .iter()
            .map(|name| match name.strip_prefix("offline:") {
                Some(name) => PathBuf::from(scratch.offline(name)),
                None => PathBuf::from(scratch.folder(name)),
            })
            .collect()
    }

    #[test]
    fn startup_keeps_folders_holding_an_unfinished_download_or_a_sweepable_orphan() {
        let scratch = Scratch::new();
        let (live, orphan) = (uuid(), uuid());
        let folders = folders(&scratch, &["current", "owned", "orphan", "foreign"]);
        let path = |i: usize| folders[i].to_string_lossy().into_owned();
        touch(&path(1), &format!("{live}.part"));
        touch(&path(2), &format!("{orphan}.part"));
        touch(&path(3), "not-ember.part");
        touch(&path(3), "ember-write-probe");
        let listings = list_folders_within(&folders, Duration::from_secs(5));

        assert_eq!(
            retain_needed(&folders, &listings, &unfinished(&[&live], &[(&live, &path(1))]), &[]),
            vec![path(1), path(2)],
            "the orphan's folder stays approved until the startup sweep has removed it"
        );
        assert_eq!(
            retain_needed(&folders, &listings, &unfinished(&[], &[]), &[]),
            vec![path(1), path(2)],
            "with nothing unfinished, every part file is an orphan, and its folder is kept \
             for the sweep"
        );
        assert_eq!(
            retain_needed(&folders, &listings, &unfinished(&[], &[]), &[path(3)]),
            vec![path(1), path(2), path(3)],
            "a folder with files a Cancel could not remove yet is kept until they are"
        );
    }

    /// A folder left with nothing in it but a followed feed's files is kept:
    /// the feed's page looks for them, and shares them, nowhere else.
    #[test]
    fn startup_keeps_a_folder_a_followed_feed_has_files_in() {
        let scratch = Scratch::new();
        let folders = folders(&scratch, &["current", "feeds", "empty"]);
        let mut listings = list_folders_within(&folders, Duration::from_secs(5));
        listings[1].feeds = Some(true);
        assert_eq!(
            retain_needed(&folders, &listings, &unfinished(&[], &[]), &[]),
            vec![folders[1].to_string_lossy().into_owned()]
        );
    }

    #[test]
    fn startup_keeps_an_offline_folder_for_progress_that_may_be_on_it() {
        let scratch = Scratch::new();
        let (here, elsewhere, unrecorded, gone) = (uuid(), uuid(), uuid(), uuid());
        let folders = folders(&scratch, &["current", "offline:old", "offline:older", "listed"]);
        let path = |i: usize| folders[i].to_string_lossy().into_owned();
        touch(&path(0), &format!("{here}.part"));
        let listings = list_folders_within(&folders, Duration::from_secs(5));
        assert_eq!(listings[1].parts, None);
        let retain = |unfinished: UnfinishedDownloads| {
            retain_needed(&folders, &listings, &unfinished, &[])
        };

        assert!(
            retain(unfinished(&[&here], &[(&here, &path(1))])).is_empty(),
            "every download with progress is accounted for elsewhere"
        );
        assert!(
            retain(unfinished(&[&here, &elsewhere], &[(&here, &path(0))])).is_empty(),
            "a download with no bytes yet cannot be stranded"
        );
        assert_eq!(
            retain(unfinished(&[&elsewhere], &[(&elsewhere, &path(1))])),
            vec![path(1)],
            "progress found in no reachable folder is waited for on the folder it was in"
        );
        assert!(
            retain(unfinished(&[&unrecorded], &[(&unrecorded, "")])).is_empty(),
            "progress with no folder on record keeps no folder that did not answer: it starts \
             over rather than waiting for one it may never have been in"
        );
        assert!(
            retain(unfinished(&[&unrecorded], &[(&unrecorded, "/no/longer/a/folder")]))
                .is_empty(),
            "nor with a record of a folder that is not one of them"
        );
        assert!(
            retain(unfinished(&[&gone], &[(&gone, &path(3))])).is_empty(),
            "its recorded folder answered without it: the progress is gone, nothing is held"
        );
    }

    /// A slow drive that has not spun up within the budget is unknown, not
    /// empty, so the download recorded on it is not forgotten.
    #[test]
    fn a_folder_that_does_not_answer_in_time_is_unknown() {
        let slow = |_: &Path| {
            std::thread::sleep(Duration::from_millis(500));
            Some(HashSet::<String>::new())
        };
        let probed = probe_within(&[PathBuf::from("slow")], Duration::from_millis(20), slow);
        assert!(probed[0].is_none());

        let scratch = Scratch::new();
        let (current, slow_drive) = (scratch.folder("current"), scratch.folder("slow"));
        let folders = [PathBuf::from(&current), PathBuf::from(&slow_drive)];
        let listings = [FolderListing::read(&folders[0]), FolderListing::default()];
        let id = uuid();
        assert_eq!(
            retain_needed(&folders, &listings, &unfinished(&[&id], &[(&id, &slow_drive)]), &[]),
            vec![slow_drive]
        );
    }

    #[test]
    fn a_folder_that_cannot_be_listed_is_unknown_not_empty() {
        let scratch = Scratch::new();
        let broken = scratch.0.join("broken");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(broken.join("Temp"), b"not a folder").unwrap();
        assert_eq!(part_names(&broken), None);
        let deleted = scratch.0.join("deleted");
        assert_eq!(part_names(&deleted), Some(HashSet::new()), "no Temp on a present volume");
        assert!(holds_parts(&broken, |_| false), "kept on a folder change, too");
    }

    /// The config load checks only the text; what an earlier folder resolves
    /// to is checked here, at startup, where a slow drive has a time limit.
    #[test]
    fn startup_drops_earlier_folders_that_resolve_badly_or_to_a_duplicate() {
        let (current, old, system, root) = if cfg!(windows) {
            (r"Q:\Ember Now", r"Q:\Ember Old", r"Q:\Windows\Ember", r"Q:\")
        } else {
            ("/srv/ember-now", "/srv/ember-old", "/etc/ember", "/")
        };
        let listing = |canonical: Option<&str>| FolderListing {
            parts: Some(HashSet::new()),
            canonical: canonical.map(PathBuf::from),
            feeds: Some(false),
        };
        let folders: Vec<PathBuf> = ["current", "old", "offline", "alias", "link", "drive"]
            .iter()
            .map(PathBuf::from)
            .collect();
        let listings = [
            listing(Some(current)),
            listing(Some(old)),
            listing(None),
            listing(Some(old)),
            listing(Some(system)),
            listing(Some(root)),
        ];
        assert_eq!(
            resolve_previous(&folders, &listings),
            vec![1, 2],
            "a second spelling of a folder, a link into a system folder and a drive root go; \
             one that did not resolve stays"
        );
        assert!(
            resolve_previous(&folders[..2], &[listing(Some(current)), listing(Some(current))])
                .is_empty(),
            "one that resolves to the current folder is the current folder"
        );
    }
}
