//! Files OneDrive, or another program that syncs files the same way, marks in a
//! folder that is shared.
//!
//! Up to 1.9.4 no walk went past such a mark, so none of them was ever in the
//! Library and whoever shared a folder around them never learned that they
//! would be. They stay out until the user says otherwise
//! (`AppSettings::share_cloud_files`), asked once in the Library.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::search::index::normalize_path_key;

/// Whether marked files are left out.
static HELD: AtomicBool = AtomicBool::new(false);
/// Whether the user is still to be asked, so that they are worth counting.
static ASKING: AtomicBool = AtomicBool::new(false);

/// Go by the user's `choice` from here on. Not asked yet leaves them out.
pub fn set(choice: Option<bool>) {
    ASKING.store(choice.is_none(), Ordering::Release);
    HELD.store(choice != Some(true), Ordering::Release);
}

/// Whether marked files are left out now.
pub(crate) fn leaves_out() -> bool {
    HELD.load(Ordering::Acquire)
}

pub(crate) fn asking() -> bool {
    ASKING.load(Ordering::Acquire)
}

/// Whether what `metadata` is of is left out for being synced, and for a folder
/// everything in it. For what is no link: a link that leads elsewhere has the
/// same attribute.
pub(crate) fn holds(metadata: &std::fs::Metadata) -> bool {
    HELD.load(Ordering::Acquire) && is_marked(metadata)
}

/// [`holds`] of the folder at `path`: a shared one that is itself synced is left
/// out with all in it, or a file saved there would be shared in the moment
/// before it gets its own mark. Blocking.
pub(crate) fn holds_folder(path: &Path) -> bool {
    HELD.load(Ordering::Acquire) && std::fs::symlink_metadata(path).is_ok_and(|metadata| is_marked(&metadata))
}

#[cfg(windows)]
fn is_marked(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    !metadata.is_symlink() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_marked(_metadata: &std::fs::Metadata) -> bool {
    false
}

/// Which of `paths`, of files, are left out for a mark on them or on a folder
/// up to the one of `roots` they are in. Blocking.
pub(crate) fn held_among(paths: Vec<String>, roots: &[String]) -> Vec<String> {
    if !HELD.load(Ordering::Acquire) {
        return Vec::new();
    }
    let mut folders: HashMap<PathBuf, bool> = HashMap::new();
    let within = |at: &Path| {
        let at = at.to_string_lossy();
        roots.iter().any(|root| crate::security::path_within_dir(&at, root))
    };
    paths
        .into_iter()
        .filter(|file| {
            let path = Path::new(file);
            holds_folder(path)
                || path.ancestors().skip(1).take_while(|at| within(at)).any(|at| {
                    *folders.entry(at.to_path_buf()).or_insert_with(|| holds_folder(at))
                })
        })
        .collect()
}

/// How many files on this computer the last walk of each folder left out.
fn seen() -> &'static parking_lot::Mutex<HashMap<String, usize>> {
    static SEEN: std::sync::OnceLock<parking_lot::Mutex<HashMap<String, usize>>> = std::sync::OnceLock::new();
    SEEN.get_or_init(Default::default)
}

/// Record that a walk of `folder` left out `count` files, besides those of the
/// pages before it when it `resumed` one.
pub(crate) fn note_left_out(folder: &str, count: usize, resumed: bool) {
    let mut seen = seen().lock();
    let key = normalize_path_key(folder);
    let before = seen.remove(&key).filter(|_| resumed).unwrap_or(0);
    if before + count > 0 {
        seen.insert(key, before + count);
    }
}

/// How many files in `folders` the last scan left out, that are on this
/// computer and would be shared. 0 once the user has been asked.
pub fn left_out_in(folders: &[String]) -> usize {
    if !asking() {
        return 0;
    }
    let seen = seen().lock();
    folders.iter().filter_map(|folder| seen.get(&normalize_path_key(folder))).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_that_goes_on_adds_to_what_was_left_out() {
        let folder = if cfg!(windows) { r"C:\ember-cloud-count" } else { "/ember-cloud-count" };
        let count = || seen().lock().get(&normalize_path_key(folder)).copied();
        note_left_out(folder, 3, false);
        note_left_out(folder, 2, true);
        assert_eq!(count(), Some(5));
        note_left_out(folder, 1, false);
        assert_eq!(count(), Some(1), "a new walk counts anew");
        note_left_out(folder, 0, false);
        assert_eq!(count(), None);
    }

    #[test]
    fn an_ordinary_file_is_not_marked() {
        let here = std::fs::symlink_metadata(env!("CARGO_MANIFEST_DIR")).unwrap();
        assert!(!is_marked(&here));
    }
}
