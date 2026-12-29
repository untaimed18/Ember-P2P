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

/// Ceiling on the rows of a list kept with a range added over them.
pub const MAX_ROWS_UNDER: usize = 20_000;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EditedRange {
    pub start: u32,
    pub end: u32,
    #[serde(default)]
    pub description: String,
    /// What was there before it. On a removal, the ranges of the user's own it
    /// took with it, for when it is put back; on an addition, the ranges the
    /// list had there, for when it is taken back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub took: Vec<EditedRange>,
    /// On an addition, that `took` is not of the installed list: it was added
    /// before that was read, so the list does not have it either.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unread: bool,
}

impl EditedRange {
    fn row(&self) -> (u32, u32, String) {
        (self.start, self.end, self.description.clone())
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

    #[cfg(test)]
    pub fn record_add(&mut self, start: u32, end: u32, description: String) {
        self.record_add_over(start, end, description, Vec::new(), false);
    }

    /// The user added `start..=end`, where the list had the ranges `under`
    /// already: a removal of the same range is undone. `unread` when that is
    /// not known yet ([`EditedRange::unread`]).
    pub fn record_add_over(
        &mut self,
        start: u32,
        end: u32,
        description: String,
        under: Vec<(u32, u32, String)>,
        unread: bool,
    ) {
        self.removed.retain(|r| !Self::same(r, start, end));
        if !self.has_added(start, end) && self.added.len() < MAX_EDITS {
            let took = Self::ranges(self.list_rows_under(start, end, under));
            self.added.push(EditedRange { start, end, description, took, unread });
        }
    }

    pub fn has_added(&self, start: u32, end: u32) -> bool {
        self.added.iter().any(|r| Self::same(r, start, end))
    }

    /// `under`, rows of a list with these edits in it, with what the list had
    /// itself where the user's own ranges cover it: they are taken back on
    /// their own, and must not stay behind as the list's when this one is.
    pub fn list_rows_under(&self, start: u32, end: u32, under: Vec<(u32, u32, String)>) -> Vec<(u32, u32, String)> {
        Self::rows_without(start, end, under, &self.added)
    }

    fn rows_without(
        start: u32,
        end: u32,
        rows: Vec<(u32, u32, String)>,
        own: &[EditedRange],
    ) -> Vec<(u32, u32, String)> {
        let own: Vec<_> = own.iter().filter(|r| r.start <= end && r.end >= start).collect();
        if own.is_empty() {
            return rows;
        }
        let mut list = IpFilter::new(true, false);
        list.add_ranges(rows);
        list.remove_all_within(own.iter().map(|r| (r.start, r.end)));
        list.add_ranges(own.iter().flat_map(|r| &r.took).map(EditedRange::row));
        list.rows_within(start, end, usize::MAX)
    }

    fn ranges(rows: Vec<(u32, u32, String)>) -> Vec<EditedRange> {
        rows.into_iter()
            .map(|(start, end, description)| EditedRange { start, end, description, took: Vec::new(), unread: false })
            .collect()
    }

    /// The list is in that `start..=end` was added before: it has `under`
    /// there, or, for `None`, is still the one the user added it to.
    pub fn record_under(&mut self, start: u32, end: u32, under: Option<Vec<(u32, u32, String)>>) {
        if let Some(range) = self.added.iter_mut().find(|r| Self::same(r, start, end)) {
            range.unread = false;
            if let Some(under) = under {
                range.took = Self::ranges(under);
            }
        }
    }

    /// The user removed the row `start..=end`. The Security page shows ranges
    /// merged, so the row may hold several: every range they added inside it
    /// is forgotten, and whatever a list has inside it is taken out of every
    /// new one too. Also when the row was exactly one they added, as the list
    /// may have had the same.
    pub fn record_remove(&mut self, start: u32, end: u32, description: String) {
        let (took, added): (Vec<_>, Vec<_>) = std::mem::take(&mut self.added)
            .into_iter()
            .partition(|r| r.start >= start && r.end <= end);
        self.added = added;
        if let Some(removed) = self.removed.iter_mut().find(|r| Self::same(r, start, end)) {
            removed.took.extend(took);
        } else if self.removed.len() < MAX_EDITS {
            self.removed.push(EditedRange { start, end, description, took, unread: false });
        }
    }

    /// The user put back the row they had removed at `start..=end`: a list
    /// that has it may block it again, and so do their own ranges inside it.
    pub fn record_restore(&mut self, start: u32, end: u32) {
        let (restored, removed): (Vec<_>, Vec<_>) = std::mem::take(&mut self.removed)
            .into_iter()
            .partition(|r| Self::same(r, start, end));
        self.removed = removed;
        // What was added inside the row since has the list under it again.
        for row in &restored {
            for range in self.added.iter_mut().filter(|r| r.start <= row.end && r.end >= row.start) {
                let (from, to) = (range.start.max(row.start), range.end.min(row.end));
                let back = Self::rows_without(from, to, vec![(from, to, row.description.clone())], &row.took);
                let mut list = IpFilter::new(true, false);
                list.add_ranges(range.took.iter().map(EditedRange::row).chain(back));
                range.took = Self::ranges(list.rows_within(range.start, range.end, usize::MAX));
            }
        }
        for range in restored.into_iter().flat_map(|r| r.took) {
            if !self.added.iter().any(|r| Self::same(r, range.start, range.end)) {
                self.added.push(range);
            }
        }
    }

    /// The user took back `start..=end`, which they had added.
    pub fn record_take_back(&mut self, start: u32, end: u32) {
        self.added.retain(|r| !Self::same(r, start, end));
    }

    /// Re-apply the edits to a freshly loaded list. Changes nothing in one
    /// that already carries them.
    pub fn apply(&self, filter: &mut IpFilter) {
        filter.remove_all_within(self.removed.iter().map(|range| (range.start, range.end)));
        self.add_to(filter);
    }

    /// [`Self::apply`] to a list as it came from its source, noting what it
    /// has under each added range in place of what the list before it had.
    pub fn apply_to_new_list(&mut self, filter: &mut IpFilter) {
        filter.remove_all_within(self.removed.iter().map(|range| (range.start, range.end)));
        for range in &mut self.added {
            let mut under = filter.rows_within(range.start, range.end, MAX_ROWS_UNDER);
            // A list saved from Ember has the range itself.
            under.retain(|row| (row.0, row.1, &row.2) != (range.start, range.end, &range.description));
            range.took = Self::ranges(under);
            range.unread = false;
        }
        self.add_to(filter);
    }

    /// Note what the installed list, just read into `filter`, has under each
    /// range added before it was. Whether there were any.
    pub fn read_under(&mut self, filter: &IpFilter) -> bool {
        let (mut unread, read): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.added).into_iter().partition(|r| r.unread);
        for range in &mut unread {
            let under = filter.rows_within(range.start, range.end, MAX_ROWS_UNDER);
            // The list was saved with the others in it.
            range.took = Self::ranges(Self::rows_without(range.start, range.end, under, &read));
            range.unread = false;
        }
        self.added = read;
        let any = !unread.is_empty();
        self.added.extend(unread);
        any
    }

    /// Another list was put in place of the installed one, without the edits.
    pub fn list_replaced(&mut self) {
        for range in &mut self.added {
            range.unread = true;
        }
    }

    /// Take over what `noted` says a list has under the added ranges.
    pub fn take_under_from(&mut self, noted: &Self) {
        for range in &mut self.added {
            if let Some(same) = noted.added.iter().find(|r| Self::same(r, range.start, range.end)) {
                range.took.clone_from(&same.took);
                range.unread = same.unread;
            }
        }
    }

    /// Only the edits that touch `start..=end`.
    pub fn touching(&self, start: u32, end: u32) -> Self {
        let near = |ranges: &[EditedRange]| {
            ranges.iter().filter(|r| r.start <= end && r.end >= start).cloned().collect()
        };
        Self { added: near(&self.added), removed: near(&self.removed) }
    }

    fn add_to(&self, filter: &mut IpFilter) {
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
    let before = edits.clone();
    change(&mut edits);
    if edits == before {
        return;
    }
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

    fn rows(ranges: &[EditedRange]) -> Vec<(u32, u32)> {
        ranges.iter().map(|r| (r.start, r.end)).collect()
    }

    /// The live list shows the user's first range under the second, and what
    /// the list had is known only from the first.
    #[test]
    fn a_range_added_over_another_of_the_users_does_not_keep_it_as_the_lists() {
        let mut edits = IpFilterEdits::default();
        edits.record_add_over(10, 50, "first".into(), vec![(20, 30, "list".into())], false);
        let under = vec![(25, 50, "first".into()), (70, 75, "list".into())];
        edits.record_add_over(25, 80, "second".into(), under, false);
        assert_eq!(rows(&edits.added[1].took), [(25, 30), (70, 75)]);
    }

    /// The installed list was saved with the first range in it, and was not
    /// read yet when the second was added.
    #[test]
    fn a_range_added_before_the_list_is_read_learns_what_the_list_has() {
        let mut edits = IpFilterEdits::default();
        edits.record_add_over(10, 50, "first".into(), vec![(20, 30, "list".into())], false);
        edits.record_add_over(25, 80, "second".into(), Vec::new(), true);
        let mut installed = IpFilter::new(true, false);
        installed.add_ranges([(10, 50, "first".to_string()), (70, 75, "list".to_string())]);
        assert!(edits.read_under(&installed) && !edits.read_under(&installed));
        assert_eq!(rows(&edits.added[1].took), [(25, 30), (70, 75)]);
        assert_eq!(rows(&edits.added[0].took), [(20, 30)]);
    }

    /// Remove a row, add part of it back, then put the row back: the list is
    /// under the added part again.
    #[test]
    fn putting_a_row_back_puts_the_list_back_under_what_was_added_inside_it() {
        let mut edits = IpFilterEdits::default();
        edits.record_add(5, 8, "mine".into());
        edits.record_remove(5, 30, "list".into());
        edits.record_add(7, 20, "again".into());
        edits.record_restore(5, 30);
        assert_eq!(rows(&edits.added[0].took), [(9, 20)]);
        assert_eq!((edits.added[1].start, edits.added[1].end), (5, 8));
    }

    #[test]
    fn a_new_list_replaces_what_an_added_range_had_under_it() {
        let mut edits = IpFilterEdits::default();
        edits.record_add_over(10, 50, "mine".into(), vec![(20, 30, "old".into())], false);
        edits.record_remove(42, 44, String::new());
        let mut next = IpFilter::new(true, false);
        next.add_ranges([(5, 12, "new".to_string()), (40, 45, "new".to_string())]);
        let mut noted = edits.clone();
        noted.apply_to_new_list(&mut next);
        edits.take_under_from(&noted);
        assert_eq!(rows(&edits.added[0].took), [(10, 12), (40, 41), (45, 45)]);
        assert!(next.rows_within(10, 50, 10).iter().map(|row| row.1 - row.0 + 1).sum::<u32>() == 41);

        // Its own range in the list, as one saved from Ember has, is not the
        // list's.
        let mut own = IpFilter::new(true, false);
        own.add_ranges([(10, 50, "mine".to_string())]);
        edits.removed.clear();
        edits.apply_to_new_list(&mut own);
        assert!(edits.added[0].took.is_empty());
    }

    #[test]
    fn applying_the_edits_twice_changes_nothing_more() {
        let mut edits = IpFilterEdits::default();
        edits.record_remove(100, 200, String::new());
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
    fn a_range_removed_added_back_and_removed_again_stays_out_of_the_next_list() {
        let mut edits = IpFilterEdits::default();
        edits.record_remove(10, 20, "list".into());
        edits.record_add(10, 20, "mine".into());
        edits.record_remove(10, 20, "mine".into());
        let mut next = IpFilter::new(true, false);
        next.add_ranges([(10, 20, "list".to_string())]);
        edits.apply(&mut next);
        assert_eq!(next.range_count(), 0);
    }

    #[test]
    fn putting_a_removed_row_back_brings_back_the_ranges_added_inside_it() {
        let mut edits = IpFilterEdits::default();
        edits.record_add(10, 20, "mine".into());
        edits.record_remove(5, 30, "row".into());
        assert!(edits.added.is_empty());
        edits.record_restore(5, 30);
        assert!(edits.removed.is_empty());
        assert_eq!((edits.added[0].start, edits.added[0].end), (10, 20));
        edits.record_take_back(10, 20);
        assert!(edits.is_empty());
    }

    #[test]
    fn adding_back_a_removed_range_undoes_the_removal() {
        let mut edits = IpFilterEdits::default();
        edits.record_remove(10, 20, String::new());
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
        let removed = [Ipv4Addr::new(1, 0, 0, 0), Ipv4Addr::new(1, 0, 0, 255)].map(u32::from);
        edits.record_remove(removed[0], removed[1], String::new());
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
        edits.record_remove(ip(5, 6, 7, 0), ip(5, 6, 8, 255), String::new());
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
