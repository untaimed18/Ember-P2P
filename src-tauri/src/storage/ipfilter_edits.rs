//! The user's own edits to the IP filter, kept apart from the list itself.
//!
//! A range added or removed on the Security page lives in `ipfilter.dat` like
//! every other, so installing a new list — a download, an import, or the daily
//! automatic update — used to take the user's edits with the old one. They are
//! recorded here as well and re-applied to each list that replaces it.
//!
//! Edits made before this file existed are not in it; they are lost on the
//! next new list as they always were.

use std::path::{Path, PathBuf};

use crate::network::kad::ip_filter::IpFilter;

const EDITS_FILE: &str = "ipfilter_edits.json";

/// Ceiling on each list, so a runaway caller cannot grow the file without
/// bound. Far beyond what anyone edits by hand.
const MAX_EDITS: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EditedRange {
    pub start: u32,
    pub end: u32,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct IpFilterEdits {
    /// Ranges the user added.
    #[serde(default)]
    pub added: Vec<EditedRange>,
    /// Ranges the user removed from a list: taken out again from each new one.
    #[serde(default)]
    pub removed: Vec<EditedRange>,
}

impl IpFilterEdits {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }

    fn same(range: &EditedRange, start: u32, end: u32) -> bool {
        range.start == start && range.end == end
    }

    /// The user added `start..=end`: a removal of the same range is undone.
    pub fn record_add(&mut self, start: u32, end: u32, description: String) {
        self.removed.retain(|r| !Self::same(r, start, end));
        if !self.added.iter().any(|r| Self::same(r, start, end)) && self.added.len() < MAX_EDITS {
            self.added.push(EditedRange { start, end, description });
        }
    }

    /// The user removed the row `start..=end`. The Security page shows ranges
    /// merged, so the row may hold several: every range they added inside it
    /// is forgotten, and unless the row was exactly one of those, whatever the
    /// list had inside it is taken out of every new list too.
    pub fn record_remove(&mut self, start: u32, end: u32) {
        let exactly_added = self.added.iter().any(|r| Self::same(r, start, end));
        self.added.retain(|r| r.start < start || r.end > end);
        if exactly_added {
            return;
        }
        if !self.removed.iter().any(|r| Self::same(r, start, end)) && self.removed.len() < MAX_EDITS {
            self.removed.push(EditedRange { start, end, description: String::new() });
        }
    }

    /// Re-apply the edits to a freshly loaded list. Changes nothing in one
    /// that already carries them.
    pub fn apply(&self, filter: &mut IpFilter) {
        filter.remove_all_within(self.removed.iter().map(|range| (range.start, range.end)));
        filter.add_ranges(
            self.added
                .iter()
                .map(|range| (range.start, range.end, range.description.clone())),
        );
    }
}

fn edits_path(data_dir: &Path) -> PathBuf {
    data_dir.join(EDITS_FILE)
}

/// The recorded edits; none when the file is missing or unreadable. Blocking.
pub fn load(data_dir: &Path) -> IpFilterEdits {
    let _guard = EDITS_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    read(data_dir).unwrap_or_else(|error| {
        tracing::warn!("Could not read your IP filter edits, so they are not applied: {error}");
        IpFilterEdits::default()
    })
}

/// The recorded edits. A damaged file is moved aside and reads as none; an
/// error means the edits may still be on disk, so nothing may be saved over
/// them. The caller holds [`EDITS_LOCK`].
fn read(data_dir: &Path) -> std::io::Result<IpFilterEdits> {
    let path = edits_path(data_dir);
    crate::security::recover_interrupted_replace(&path);
    let bytes = match crate::storage::config::read_with_retry(&path) {
        Ok(bytes) => bytes,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && !crate::security::interrupted_replace_backup_exists(&path) =>
        {
            return Ok(IpFilterEdits::default());
        }
        Err(error) => return Err(error),
    };
    match serde_json::from_slice(&bytes) {
        Ok(edits) => Ok(edits),
        Err(error) => {
            let aside = data_dir.join(format!(
                "{EDITS_FILE}.{}.corrupt",
                chrono::Utc::now().format("%Y%m%d%H%M%S%3f")
            ));
            std::fs::rename(&path, &aside)?;
            tracing::warn!(
                "The IP filter edits were damaged ({error}); kept as {}",
                aside.display()
            );
            Ok(IpFilterEdits::default())
        }
    }
}

/// Serializes the read-modify-write in [`update`], which the network task
/// spawns once per edit.
static EDITS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Change the recorded edits and save them. Blocking.
pub fn update(data_dir: &Path, change: impl FnOnce(&mut IpFilterEdits)) {
    let _guard = EDITS_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut edits = match read(data_dir) {
        Ok(edits) => edits,
        Err(error) => {
            tracing::warn!(
                "Not recording this IP filter edit: the earlier ones could not be read: {error}"
            );
            return;
        }
    };
    change(&mut edits);
    match serde_json::to_vec(&edits) {
        Ok(bytes) => {
            if let Err(error) = crate::security::atomic_write(&edits_path(data_dir), &bytes, false) {
                tracing::warn!("Could not save the IP filter edits: {error}");
            }
        }
        Err(error) => tracing::warn!("Could not save the IP filter edits: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ember-ipfilter-edits-{name}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_damaged_file_is_set_aside_before_the_next_edit_is_saved() {
        let dir = scratch("damaged");
        std::fs::write(edits_path(&dir), b"{\"added\":[{").unwrap();
        update(&dir, |edits| edits.record_add(1, 2, "mine".into()));
        assert_eq!(load(&dir).added.len(), 1);
        let kept: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".corrupt"))
            .collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(std::fs::read(kept[0].path()).unwrap(), b"{\"added\":[{");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A folder in the file's place stands in for one that cannot be read.
    #[test]
    fn edits_that_cannot_be_read_are_neither_set_aside_nor_saved_over() {
        let dir = scratch("unreadable");
        std::fs::create_dir(edits_path(&dir)).unwrap();
        assert!(read(&dir).is_err());
        update(&dir, |_| panic!("nothing may be changed or saved"));
        assert!(load(&dir).is_empty());
        assert!(edits_path(&dir).is_dir());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn applying_the_edits_twice_changes_nothing_more() {
        let mut edits = IpFilterEdits::default();
        edits.record_remove(100, 200);
        edits.record_add(150, 160, "mine".into());
        let mut list = IpFilter::new(true, false);
        list.add_ranges([(50, 250, "list".to_string())]);
        edits.apply(&mut list);
        let once = list.canonical_dat_bytes();
        edits.apply(&mut list);
        assert_eq!(list.canonical_dat_bytes(), once);
        assert_eq!(list.range_count(), 3);
    }

    #[test]
    fn removing_an_added_range_forgets_it_instead_of_recording_a_removal() {
        let mut edits = IpFilterEdits::default();
        edits.record_add(10, 20, "mine".into());
        edits.record_remove(10, 20);
        assert!(edits.is_empty());
    }

    #[test]
    fn adding_back_a_removed_range_undoes_the_removal() {
        let mut edits = IpFilterEdits::default();
        edits.record_remove(10, 20);
        assert_eq!(edits.removed.len(), 1);
        edits.record_add(10, 20, String::new());
        assert!(edits.removed.is_empty());
        assert_eq!(edits.added.len(), 1);
    }

    #[test]
    fn edits_are_reapplied_to_a_new_list() {
        let mut list = IpFilter::new(true, false);
        list.add_range(Ipv4Addr::new(1, 0, 0, 0), Ipv4Addr::new(1, 0, 0, 255), "list".into());
        let mut edits = IpFilterEdits::default();
        edits.record_remove(u32::from(Ipv4Addr::new(1, 0, 0, 0)), u32::from(Ipv4Addr::new(1, 0, 0, 255)));
        edits.record_add(
            u32::from(Ipv4Addr::new(9, 9, 9, 0)),
            u32::from(Ipv4Addr::new(9, 9, 9, 255)),
            "mine".into(),
        );
        edits.apply(&mut list);
        assert_eq!(list.range_count(), 1);
        let bytes = String::from_utf8(list.canonical_dat_bytes()).unwrap();
        assert!(bytes.contains("9.9.9.0"));
        assert!(!bytes.contains("1.0.0.0"));
    }

    /// The page shows a list range and an adjacent added one as one merged
    /// row. Removing that row unblocks both, and a new list must not bring
    /// either back.
    #[test]
    fn removing_a_merged_row_stays_removed_in_the_next_list() {
        let ip = |a, b, c, d| u32::from(Ipv4Addr::new(a, b, c, d));
        let list = |filter: &mut IpFilter| {
            filter.add_range(Ipv4Addr::new(5, 6, 7, 0), Ipv4Addr::new(5, 6, 7, 255), "list".into());
            filter.add_range(Ipv4Addr::new(8, 8, 8, 0), Ipv4Addr::new(8, 8, 8, 255), "elsewhere".into());
        };
        let mut edits = IpFilterEdits::default();
        edits.record_add(ip(5, 6, 8, 0), ip(5, 6, 8, 255), "mine".into());
        // The merged row 5.6.7.0 - 5.6.8.255 is what the page offers to remove.
        edits.record_remove(ip(5, 6, 7, 0), ip(5, 6, 8, 255));
        assert!(edits.added.is_empty(), "the added range inside the row is forgotten");

        let mut next = IpFilter::new(true, false);
        list(&mut next);
        next.mark_ranges_ready();
        edits.apply(&mut next);
        assert!(!next.is_blocked(Ipv4Addr::new(5, 6, 8, 1)));
        assert!(!next.is_blocked(Ipv4Addr::new(5, 6, 7, 1)));
        assert!(next.is_blocked(Ipv4Addr::new(8, 8, 8, 1)), "ranges outside the row stay");

        // A later list whose range reaches past the removed row on both sides
        // keeps blocking only what lies outside it.
        let mut wider = IpFilter::new(true, false);
        wider.add_range(Ipv4Addr::new(5, 6, 6, 0), Ipv4Addr::new(5, 6, 9, 255), "wider".into());
        wider.mark_ranges_ready();
        edits.apply(&mut wider);
        assert!(!wider.is_blocked(Ipv4Addr::new(5, 6, 7, 1)));
        assert!(!wider.is_blocked(Ipv4Addr::new(5, 6, 8, 255)));
        assert!(wider.is_blocked(Ipv4Addr::new(5, 6, 6, 255)));
        assert!(wider.is_blocked(Ipv4Addr::new(5, 6, 9, 0)));
    }
}
