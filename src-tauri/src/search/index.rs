use std::collections::{HashMap, HashSet};

use crate::network::kad::publish::{is_kad_keyword_separator, kad_keyword_lowercase};
use crate::search::merge::ORIGIN_LOCAL;
use crate::types::{FileInfo, SearchResult};

pub struct LocalIndex {
    files: Vec<FileInfo>,
    /// Keyed by `normalize_path_key(file.path)` so Windows paths that differ
    /// only in case resolve to the same index entry.
    path_map: HashMap<String, usize>,
    hash_map: HashMap<String, Vec<usize>>,
    /// Keyed by `FileInfo::id`. Buckets rather than a single index because ids
    /// are only unique while a row is a placeholder (those embed the path): a
    /// completed row is keyed by its content hash, so two copies of the same
    /// file share one id exactly as they share one `hash_map` key.
    id_map: HashMap<String, Vec<usize>>,
    /// How many `path_map` keys sit under each directory key (no trailing
    /// separator). Kept in step with `path_map`'s key set — changed only when a
    /// key is newly inserted or actually removed — so "is anything indexed
    /// under this folder" is a lookup instead of a walk of every row.
    dir_counts: HashMap<String, usize>,
}

/// Every ancestor directory of a normalized path key, without trailing
/// separators: `d:\films\a.mkv` gives `d:` and `d:\films`.
fn ancestor_dir_keys(key: &str) -> impl Iterator<Item = &str> {
    key.match_indices(std::path::MAIN_SEPARATOR)
        .map(move |(at, _)| &key[..at])
}

fn count_key_dirs(dir_counts: &mut HashMap<String, usize>, key: &str) {
    for dir in ancestor_dir_keys(key) {
        match dir_counts.get_mut(dir) {
            Some(count) => *count += 1,
            None => {
                dir_counts.insert(dir.to_string(), 1);
            }
        }
    }
}

fn uncount_key_dirs(dir_counts: &mut HashMap<String, usize>, key: &str) {
    for dir in ancestor_dir_keys(key) {
        if let Some(count) = dir_counts.get_mut(dir) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                dir_counts.remove(dir);
            }
        }
    }
}

/// Temporary id for a row that has never been hashed, so the index has nothing
/// else to identify it by. Cancelling the scan discards these: without a hash
/// they cannot be served, searched or published.
pub const PENDING_ID_PREFIX: &str = "pending:";

/// Temporary id for an *already hashed* row queued for a one-time top-up in
/// the foreground.
///
/// A separate prefix because the two have opposite cancellation semantics and
/// sharing one wiped the Library. On the first launch after the digest
/// migration landed, every record in an older `known.met` needs a top-up, so
/// every row carried a temp id — and `remove_pending_files`, whose contract is
/// "drop the unhashed rows", then deleted the entire library the moment the
/// user pressed Stop. Those rows have a valid eD2K hash and full metadata and
/// lack only an optional digest, so they must survive.
///
/// No production path mints one of these any more: both one-time repairs — the
/// AICH root and the Ember digest — now go to the background top-up pass, and
/// the scan is once again only ever about files that cannot be served at all.
/// The prefix and the guards keyed on it stay because they are what keep that
/// separation safe if a foreground repair is ever reintroduced, and because
/// `HashProgressEmitter` still asks the question in order to answer "none",
/// which is now a measured answer rather than an assumed one.
pub const REHASH_ID_PREFIX: &str = "rehash:";

/// Result of applying a hash-wide share-state change. `hashes` contains each
/// complete file identity once for `known.met` persistence; `changed_paths`
/// also counts pending rows, which have no hash to persist yet.
#[derive(Debug, Default)]
pub struct ShareMutation {
    pub hashes: Vec<String>,
    pub changed_paths: usize,
    pub pending_paths: Vec<String>,
    /// Paths of *hashed* rows that were flipped. Used to clear any stale
    /// pending intent recorded for the same path while the file was hashing,
    /// so the intent cannot resurrect an old share state on a later rehash.
    pub hashed_paths: Vec<String>,
}

/// What [`LocalIndex::set_priority_by_paths`] changed.
#[derive(Debug, Default)]
pub struct PriorityBatch {
    /// Rows changed, every copy counted.
    pub changed: usize,
    /// Each changed content hash once, for `known.met`.
    pub hashes: Vec<String>,
    /// Requested paths whose content changed, to clear their pending intents.
    pub hashed_paths: Vec<String>,
    /// Requested paths still hashing that changed, to record as intents.
    pub pending_paths: Vec<String>,
    /// The changed rows as they were, for [`LocalIndex::revert_user_fields`].
    pub undo: Vec<UserFieldsUndo>,
    /// The changed hashed rows as they were, to put their priority back in
    /// `known.met` if the change cannot be completed.
    pub before_rows: Vec<FileInfo>,
}

/// One row's priority and friends-only scope before and after a mutation; see
/// [`LocalIndex::user_fields_changed_since`].
#[derive(Debug, Clone)]
pub struct UserFieldsUndo {
    key: String,
    before: (String, bool),
    after: (String, bool),
}

/// Windows filesystems are (by default) case-insensitive; indexing a path that
/// arrived from the watcher in one casing and lookups that arrive from the UI
/// in another would spuriously miss. Lowercase the path on Windows; preserve
/// it exactly on other platforms where case matters.
#[inline]
pub(crate) fn normalize_path_key(path: &str) -> String {
    if cfg!(windows) {
        let normalized = path.replace('/', "\\");
        let normalized = normalized
            .strip_prefix(r"\\?\UNC\")
            .map(|rest| format!(r"\\{rest}"))
            .or_else(|| normalized.strip_prefix(r"\\?\").map(str::to_string))
            .unwrap_or(normalized);
        normalized.to_lowercase()
    } else {
        path.to_string()
    }
}

impl LocalIndex {
    pub fn new() -> Self {
        Self {
            files: Vec::new(),
            path_map: HashMap::new(),
            hash_map: HashMap::new(),
            id_map: HashMap::new(),
            dir_counts: HashMap::new(),
        }
    }

    /// Whether a row sits at `path` or anywhere under it. Cheap enough for the
    /// FS watcher to ask about every departed path it cannot rule out by name.
    pub fn has_rows_at_or_under(&self, path: &str) -> bool {
        let key = normalize_path_key(path);
        self.path_map.contains_key(&key)
            || self
                .dir_counts
                .contains_key(key.trim_end_matches(std::path::MAIN_SEPARATOR))
    }

    /// Insert or update a batch, patching the lookup maps as it goes.
    ///
    /// This used to upsert every row against a freshly built path snapshot and
    /// then call `rebuild_indices()`: two full passes over the whole index, the
    /// second of which re-lowercases and re-tokenizes every stored name and
    /// rebuilds four maps from scratch. Both ran with the index write lock
    /// held, and tokio's `RwLock` is fair, so a queued writer blocks new
    /// readers — a folder add on a large library stalled upload hash
    /// resolution and every index-reading command for the length of the
    /// rebuild, with no `.await` inside to yield the worker thread either.
    ///
    /// Cost is now proportional to the batch rather than to the index. That
    /// rests on `path_map` being authoritative for a *miss*, which it is:
    /// every method that mutates `files` reconciles the maps before it
    /// returns, so a key absent from `path_map` is absent from the index. A
    /// stale *hit* is still verified against the row it names.
    pub fn add_files(&mut self, files: Vec<FileInfo>) {
        for file in files {
            let key = normalize_path_key(&file.path);
            let existing = match self.path_map.get(&key) {
                Some(&pos)
                    if self
                        .files
                        .get(pos)
                        .is_some_and(|f| normalize_path_key(&f.path) == key) =>
                {
                    Some(pos)
                }
                // A map entry naming a row that no longer holds this path.
                Some(_) => self
                    .files
                    .iter()
                    .position(|f| normalize_path_key(&f.path) == key),
                None => None,
            };
            self.place_file_indexed(file, existing);
        }
    }

    /// Insert or update one file, patching the maps for just its slot.
    ///
    /// The download-completion path calls this with the index write lock held
    /// on the network task, so the full `rebuild_indices()` this used to end
    /// with re-tokenized the entire library for every finished transfer.
    pub fn add_file(&mut self, file: FileInfo) {
        self.upsert_file_indexed(file);
    }

    /// Insert/update a file and incrementally patch `path_map`/`hash_map`/
    /// `name_tokens` so lookups (`get_by_hash`, `get_by_path`) see the file
    /// immediately, without paying the O(n) `rebuild_indices` cost. Used by the
    /// per-file hashing loop: previously this only touched `files`, so a freshly
    /// hashed share stayed invisible to the upload path (and path lookups) until
    /// the entire folder scan finished and called `rebuild()`.
    pub fn add_file_no_rebuild(&mut self, file: FileInfo) {
        self.upsert_file_indexed(file);
    }

    pub fn rebuild(&mut self) {
        self.rebuild_indices();
    }

    /// Replace the rows at or under `folders` with `discovered`.
    ///
    /// This and every other folder- or prefix-scoped method here matches with
    /// [`crate::security::path_within_dir`], so a shared drive root covers the
    /// rows on it. Callers pass stored shared folders or paths under one —
    /// never a folder taken straight from a request, which could name a drive
    /// that is not shared.
    pub fn reconcile_files_for_folders(
        &mut self,
        folders: &[String],
        discovered: Vec<FileInfo>,
        remove_missing: bool,
    ) {
        // Use case-normalized keys so a discovered file isn't dropped (then
        // re-added) just because its path casing differs from the stored one
        // on a case-insensitive filesystem.
        if remove_missing {
            let discovered_keys: HashSet<String> = discovered
                .iter()
                .map(|file| normalize_path_key(&file.path))
                .collect();
            let before = self.files.len();
            self.files.retain(|file| {
                !folders
                    .iter()
                    .any(|folder| crate::security::path_within_dir(&file.path, folder))
                    || discovered_keys.contains(&normalize_path_key(&file.path))
            });
            // `retain` closes the gaps it leaves, so every position after the
            // first dropped row moved and the maps no longer describe `files`.
            // `add_files` reads `path_map` as authoritative, so the maps have
            // to be put right *before* the batch rather than after it.
            if self.files.len() != before {
                self.rebuild_indices();
            }
        }
        self.add_files(discovered);
    }

    /// Cap on local-library hits returned for one query. Network search is
    /// bounded separately (15k tab rows); this only covers files we share.
    pub const LOCAL_SEARCH_MAX: usize = 1000;

    /// Boolean name search with no type/size/extension narrowing.
    #[cfg(test)]
    pub fn search(&self, query: &str) -> Vec<SearchResult> {
        self.search_with_filters(query, None, None, None, None)
    }

    /// Boolean name search, plus optional type/size/extension filters.
    ///
    /// A query with no word long enough for the networks (`U2`) is looked for
    /// by its short words; an empty one still scans when a filter is present,
    /// so type- or size-only searches can list matching shared files.
    pub fn search_with_filters(
        &self,
        query: &str,
        file_type: Option<&str>,
        min_size: Option<u64>,
        max_size: Option<u64>,
        file_extension: Option<&str>,
    ) -> Vec<SearchResult> {
        // Same boolean grammar as KAD/server (`AND`/`OR`/`NOT`/`-`/quotes).
        let query = nfkc(query);
        let expr = crate::search::query::parse(&query);
        let short = if expr.is_none() { ShortWords::parse(&query) } else { None };
        let has_filters = file_type.is_some_and(|t| !t.is_empty())
            || file_extension.is_some_and(|e| !e.trim_start_matches('.').is_empty())
            || min_size.is_some_and(|v| v > 0)
            || max_size.is_some_and(|v| v > 0);
        if expr.is_none() && short.is_none() && !has_filters {
            return Vec::new();
        }
        let positive = match (&expr, &short) {
            (Some(expr), _) => expr.positive_terms(),
            (None, Some(short)) => short.include.clone(),
            (None, None) => Vec::new(),
        };
        // `ed2k::<hash>` names files outright. The directive text appears in no
        // filename, so the keyword path below could only ever answer "not
        // shared" for a file that is sitting in the library — including the one
        // whose own link the user just pasted.
        let exact_hashes = expr
            .as_ref()
            .and_then(|e| e.exact_file_hashes())
            .unwrap_or_default();

        let mut results: Vec<(usize, LocalHitRank)> = self
            .files
            .iter()
            .enumerate()
            .filter_map(|(idx, file)| {
                // Filters first: integer and extension compares are far cheaper
                // than the per-file `to_lowercase` allocation, and a type- or
                // size-only search (empty `expr`) now scans the whole library,
                // so the name never has to be lowered for the rows it rejects.
                if !local_file_matches_filters(
                    file,
                    file_type,
                    min_size,
                    max_size,
                    file_extension,
                ) {
                    return None;
                }
                if !exact_hashes.is_empty() {
                    return exact_hashes
                        .iter()
                        .any(|hash| hash.eq_ignore_ascii_case(&file.hash))
                        .then_some((idx, LocalHitRank::default()));
                }
                let expr = match (expr.as_ref(), short.as_ref()) {
                    (Some(expr), _) => expr,
                    (None, Some(short)) => {
                        let name_lower = kad_keyword_lowercase(&nfkc(&file.name));
                        return short
                            .matches(&name_lower)
                            .then(|| (idx, LocalHitRank::of(&name_lower, &positive)));
                    }
                    (None, None) => return Some((idx, LocalHitRank::default())),
                };
                // The terms' lowercaser; see `QueryExpr::matches_name`.
                let name_lower = kad_keyword_lowercase(&nfkc(&file.name));
                if !expr.matches(&name_lower) {
                    return None;
                }
                Some((idx, LocalHitRank::of(&name_lower, &positive)))
            })
            .collect();
        // Rows with equal ranks fall back to name, then path (unique per row),
        // so the rows kept past the cap do not depend on insertion order.
        let order = |a: &(usize, LocalHitRank), b: &(usize, LocalHitRank)| {
            let (fa, fb) = (&self.files[a.0], &self.files[b.0]);
            a.1.cmp(&b.1)
                .then_with(|| fa.name.cmp(&fb.name))
                .then_with(|| fa.path.cmp(&fb.path))
        };

        if results.len() > Self::LOCAL_SEARCH_MAX {
            // Said out loud, because the rows past the cap are indistinguishable
            // from files the library does not hold — and "my own file did not
            // come up" is the one search failure a user can be certain about.
            tracing::debug!(
                "local search matched {} files; returning the {} best-scoring",
                results.len(),
                Self::LOCAL_SEARCH_MAX,
            );
            results.select_nth_unstable_by(Self::LOCAL_SEARCH_MAX - 1, order);
            results.truncate(Self::LOCAL_SEARCH_MAX);
        }
        results.sort_unstable_by(order);

        results
            .into_iter()
            .filter_map(|(idx, _rank)| self.files.get(idx).map(file_to_local_result))
            .collect()
    }

    /// The paths of every indexed copy of `hash`.
    pub fn paths_for_hash(&self, hash: &str) -> Vec<String> {
        self.hash_map
            .get(hash)
            .map(|indices| {
                indices
                    .iter()
                    .filter_map(|&idx| self.files.get(idx).map(|f| f.path.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn get_by_hash(&self, hash: &str) -> Option<&FileInfo> {
        // When multiple shares have the same MD4 (e.g. the user re-added
        // the same file from two folders), pick a deterministic winner
        // rather than `indices.first()` (which depends on insertion order).
        // Preference order: a currently shared copy first, then highest upload
        // priority, then shortest path so results don't flip between runs as
        // folders rescan. A transient duplicate-state mismatch must never make
        // the upload resolver pick an unshared row and reject a hash that still
        // has another explicitly shared physical copy.
        let indices = self.hash_map.get(hash)?;
        let mut best: Option<&FileInfo> = None;
        for &idx in indices {
            let Some(candidate) = self.files.get(idx) else {
                continue;
            };
            best = Some(match best {
                None => candidate,
                Some(prev) => {
                    let p_prev = crate::network::ed2k::upload::priority_weight(&prev.priority);
                    let p_cand = crate::network::ed2k::upload::priority_weight(&candidate.priority);
                    let (offered, prev_offered) = (candidate.is_offered(), prev.is_offered());
                    if (offered && !prev_offered)
                        || (offered == prev_offered
                            && (p_cand > p_prev
                                || (p_cand == p_prev && candidate.path.len() < prev.path.len())))
                    {
                        candidate
                    } else {
                        prev
                    }
                }
            });
        }
        best
    }

    /// The shared copies of `hash`, in the order to try them: the one
    /// [`Self::get_by_hash`] picks, then the others, those on a drive that is
    /// unplugged last.
    pub fn shared_copies(&self, hash: &str) -> Vec<FileInfo> {
        let Some(best) = self.get_by_hash(hash) else {
            return Vec::new();
        };
        let mut copies: Vec<FileInfo> = std::iter::once(best)
            .chain(self.files_with_hash(hash).filter(|file| file.path != best.path))
            .filter(|file| file.is_offered())
            .cloned()
            .collect();
        if copies.len() > 1 {
            copies.sort_by_cached_key(|file| crate::sharing::offline::is_offline(&file.path));
        }
        copies
    }

    /// Look a row up by path.
    ///
    /// The stored index is re-checked against `files` for the same reason
    /// [`Self::position_by_id`] and [`Self::remove_file_by_path`] re-check
    /// theirs: `path_map` is patched incrementally, so a drifted entry must only
    /// fail to find a row, never resolve onto an unrelated one. This was the
    /// single reader that took the map's word for it — and it is the one the
    /// upload path and the Library's own queries go through, where answering
    /// with the wrong file is worse than answering with none.
    pub fn get_by_path(&self, path: &str) -> Option<&FileInfo> {
        let key = normalize_path_key(path);
        let file = self.path_map.get(&key).and_then(|&idx| self.files.get(idx))?;
        (normalize_path_key(&file.path) == key).then_some(file)
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn all_files(&self) -> &[FileInfo] {
        &self.files
    }

    /// Replace a pending discovery row with its completed identity while
    /// retaining the *current* user-controlled state. Share/priority edits can
    /// arrive while hashing is in progress, so cloning the stale discovery
    /// snapshot here would undo an explicit Unshare or priority change.
    ///
    /// Returns the completed row only when the pending row still exists. A
    /// folder removal or cancellation that removed it wins over hash completion.
    ///
    /// `queued` is the priority the row had when it was queued: another one now
    /// was set while it was hashing, and stands. Otherwise `completed` may bring
    /// what its content already had under another name; "normal" says nothing.
    pub fn finalize_pending_hash_queued_as(
        &mut self,
        pending_id: &str,
        mut completed: FileInfo,
        queued: &str,
    ) -> Option<FileInfo> {
        let pending = &self.files[self.position_by_id(pending_id)?].priority;
        if pending != queued || completed.priority == "normal" {
            completed.priority = pending.clone();
        }
        self.finalize(pending_id, completed)
    }

    /// [`Self::finalize_pending_hash_queued_as`], with the row's own priority.
    #[cfg(test)]
    pub fn finalize_pending_hash(&mut self, pending_id: &str, completed: FileInfo) -> Option<FileInfo> {
        let priority = self.files[self.position_by_id(pending_id)?].priority.clone();
        self.finalize(pending_id, FileInfo { priority, ..completed })
    }

    fn finalize(&mut self, pending_id: &str, mut completed: FileInfo) -> Option<FileInfo> {
        let pos = self.position_by_id(pending_id)?;
        let pending = self.swap_remove_indexed(pos)?;
        // Both sides can restrict, and the stricter wins. `completed` carries
        // what the content's hash says — an unshare or friends-only choice
        // made under another path, or fail-closed after a lost known.met —
        // and a pending row is discovered shared and unrestricted by default,
        // so taking the pending row's flags alone re-published a file the
        // user had withheld the moment it was renamed, moved or copied.
        completed.shared = pending.shared && completed.shared;
        completed.bytes_transferred = pending.bytes_transferred;
        completed.requests = pending.requests;
        completed.accepted = pending.accepted;
        completed.alltime_requests = pending.alltime_requests;
        completed.alltime_accepted = pending.alltime_accepted;
        completed.alltime_transferred = pending.alltime_transferred;
        completed.complete_sources = pending.complete_sources;
        // `set_friends_only_by_paths` deliberately accepts rows that are still
        // hashing, so a restriction applied during that window has to survive
        // completion or it is silently discarded at the moment the file becomes
        // servable.
        completed.friends_only = pending.friends_only || completed.friends_only;
        self.add_file_no_rebuild(completed.clone());
        Some(completed)
    }

    /// Return all unique file hashes present in the index.
    pub fn all_hashes(&self) -> Vec<String> {
        self.hash_map.keys().cloned().collect()
    }

    pub fn remove_files_by_path_prefix(&mut self, prefix: &str) {
        self.files
            .retain(|f| !crate::security::path_within_dir(&f.path, prefix));
        self.rebuild_indices();
    }

    /// Remove every row `remove` picks, returning how many went.
    pub fn remove_files_where(&mut self, remove: impl Fn(&FileInfo) -> bool) -> usize {
        let before = self.files.len();
        self.files.retain(|file| !remove(file));
        let removed = before - self.files.len();
        if removed > 0 {
            self.rebuild_indices();
        }
        removed
    }

    /// Remove indexed rows that are no longer covered by any active shared
    /// root, returning every removed row (including pending/unhashed rows).
    /// Used by whole-settings root topology changes where replacing a parent
    /// with one of its children must retain the child's existing entries.
    pub fn remove_files_outside_folders(&mut self, folders: &[String]) -> Vec<FileInfo> {
        let mut removed = Vec::new();
        self.files.retain(|file| {
            let keep = folders
                .iter()
                .any(|folder| crate::security::path_within_dir(&file.path, folder));
            if !keep {
                removed.push(file.clone());
            }
            keep
        });
        if !removed.is_empty() {
            self.rebuild_indices();
        }
        removed
    }

    /// Remove all files that still have a "pending:..." temp id (unhashed).
    ///
    /// Deliberately does not touch [`REHASH_ID_PREFIX`] rows. Those are already
    /// hashed and fully described by `known.met`; they are only queued for an
    /// optional digest top-up, so discarding them on cancellation would empty
    /// the Library of files that are perfectly servable.
    pub fn remove_pending_files(&mut self) {
        let before = self.files.len();
        self.files.retain(|f| !f.id.starts_with(PENDING_ID_PREFIX));
        if self.files.len() != before {
            self.rebuild_indices();
        }
    }

    /// Give up on a placeholder row whose hash pass ended without a result,
    /// returning the row only if it was actually removed.
    ///
    /// The two placeholder kinds part company here. An unhashed row goes: with
    /// no hash it cannot be served, searched or published, so keeping it would
    /// only show the user a file that does not work. A re-hash row stays and is
    /// merely put back under its content-hash id — it was already complete, and
    /// what it missed was an optional digest top-up, so dropping it would
    /// unshare a healthy file because an antivirus scanner held it for a moment.
    ///
    /// Only `id` changes on the kept path, so `id_map` is the one index that
    /// needs repointing.
    pub fn abandon_hash_placeholder(&mut self, temp_id: &str) -> Option<FileInfo> {
        let pos = self.position_by_id(temp_id)?;
        if temp_id.starts_with(REHASH_ID_PREFIX) && !self.files[pos].hash.is_empty() {
            let content_id = self.files[pos].hash.clone();
            self.files[pos].id = content_id.clone();
            // The row keeps its slot, so only the id key moves; every other
            // map still points at `pos`.
            if let Some(v) = self.id_map.get_mut(temp_id) {
                v.retain(|&i| i != pos);
                if v.is_empty() {
                    self.id_map.remove(temp_id);
                }
            }
            self.id_map.entry(content_id).or_default().push(pos);
            return None;
        }
        self.swap_remove_indexed(pos)
    }

    /// Remove only the pending (unhashed) entries that fall under one of
    /// `prefixes`. Used when a single folder's scan is cancelled: the global
    /// `remove_pending_files` would also drop the in-progress entries of other
    /// folders that are still being scanned concurrently, making their files
    /// vanish from the library until the next reload.
    pub fn remove_pending_files_under(&mut self, prefixes: &[String]) {
        if prefixes.is_empty() {
            return;
        }
        let before = self.files.len();
        self.files.retain(|f| {
            !(f.id.starts_with(PENDING_ID_PREFIX)
                && prefixes
                    .iter()
                    .any(|p| crate::security::path_within_dir(&f.path, p)))
        });
        if self.files.len() != before {
            self.rebuild_indices();
        }
    }

    /// Remove a file by its `id` field (handles temporary "pending:..." ids
    /// assigned during the discovery phase before hashing completes).
    /// Uses swap_remove + targeted index patching so cost is O(k) in the
    /// removed file's token count, not O(n) per call.
    pub fn remove_file_by_id(&mut self, id: &str) -> Option<FileInfo> {
        let pos = self.position_by_id(id)?;
        self.swap_remove_indexed(pos)
    }

    /// Lowest index of a row carrying `id`, matching the semantics of the
    /// `files.iter().position(...)` scan this replaces.
    ///
    /// The scan ran once per completed file with the index write lock held and
    /// compared `String` ids, so a full-library hash pass was O(n²) string
    /// comparisons with every reader (upload hash resolution, the UI's shared
    /// file queries) blocked behind it. Bucket entries are re-checked against
    /// `files` so a drifted map can only fail to find a row, never resolve one
    /// caller's completion onto an unrelated file.
    fn position_by_id(&self, id: &str) -> Option<usize> {
        self.id_map
            .get(id)?
            .iter()
            .copied()
            .filter(|&idx| self.files.get(idx).is_some_and(|file| file.id == id))
            .min()
    }

    /// Remove a file by path.
    ///
    /// The stored index is re-checked against `files` for the same reason
    /// [`Self::position_by_id`] re-checks its buckets: a drifted map must only
    /// fail to find a row, never resolve onto an unrelated one — and here a
    /// stale entry would also index past the end of `files`.
    pub fn remove_file_by_path(&mut self, path: &str) -> Option<FileInfo> {
        let key = normalize_path_key(path);
        let pos = *self.path_map.get(&key)?;
        if self.files.get(pos).map(|f| normalize_path_key(&f.path)) != Some(key) {
            return None;
        }
        self.swap_remove_indexed(pos)
    }

    /// swap_remove the file at `pos` and incrementally patch path_map,
    /// hash_map, and name_tokens so callers don't need a full rebuild.
    ///
    /// `None` for an out-of-range `pos`. Callers resolve `pos` from one of the
    /// index maps, so an entry that outlived its row would otherwise panic here
    /// — on the unsigned `len() - 1` when `files` is empty, or inside
    /// `swap_remove` otherwise.
    fn swap_remove_indexed(&mut self, pos: usize) -> Option<FileInfo> {
        if pos >= self.files.len() {
            return None;
        }
        let last_idx = self.files.len() - 1;
        let moved = pos != last_idx;
        let moved_key = if moved {
            Some((
                self.files[last_idx].path.clone(),
                self.files[last_idx].hash.clone(),
                self.files[last_idx].id.clone(),
            ))
        } else {
            None
        };

        let removed = self.files.swap_remove(pos);

        let removed_key = normalize_path_key(&removed.path);
        if self.path_map.remove(&removed_key).is_some() {
            uncount_key_dirs(&mut self.dir_counts, &removed_key);
        }
        if !removed.hash.is_empty() {
            if let Some(v) = self.hash_map.get_mut(&removed.hash) {
                v.retain(|&i| i != pos && i != last_idx);
                if v.is_empty() {
                    self.hash_map.remove(&removed.hash);
                }
            }
        }
        if !removed.id.is_empty() {
            if let Some(v) = self.id_map.get_mut(&removed.id) {
                v.retain(|&i| i != pos && i != last_idx);
                if v.is_empty() {
                    self.id_map.remove(&removed.id);
                }
            }
        }
        if let Some((moved_path, moved_hash, moved_id)) = moved_key {
            // The moved element previously lived at `last_idx`; repoint all of
            // its index entries to `pos`. The removed-file cleanup above only
            // stripped the *removed* file's hash (which usually differs from the
            // moved file's), so we must explicitly remove the stale `last_idx`
            // from the moved file's own buckets before adding `pos`. Without
            // this, `hash_map` accumulates dangling indices (out-of-bounds, or
            // pointing at an unrelated file once the slot is reused) until the
            // next full `rebuild()`.
            let moved_path_key = normalize_path_key(&moved_path);
            if self.path_map.insert(moved_path_key.clone(), pos).is_none() {
                count_key_dirs(&mut self.dir_counts, &moved_path_key);
            }
            if !moved_hash.is_empty() {
                let v = self.hash_map.entry(moved_hash).or_default();
                v.retain(|&i| i != last_idx && i != pos);
                v.push(pos);
            }
            if !moved_id.is_empty() {
                let v = self.id_map.entry(moved_id).or_default();
                v.retain(|&i| i != last_idx && i != pos);
                v.push(pos);
            }
        }

        Some(removed)
    }

    /// Merge all-time upload counters for many files in one pass.
    ///
    /// The periodic cache refresh applies these for every known file while
    /// holding the index write lock, which blocks every IPC reader of the
    /// library. Calling [`Self::update_alltime_stats`] per file paid a fresh
    /// `hex::encode` allocation for the key plus a `Vec<usize>` clone of the
    /// hash's index list on each one — hundreds of thousands of allocations
    /// inside that critical section for a large share. This reuses one key
    /// buffer and borrows the index list in place.
    pub fn update_alltime_stats_bulk(&mut self, stats: &[([u8; 16], u32, u32, u64)]) {
        let files = &mut self.files;
        let hash_map = &self.hash_map;
        // `hex::encode_to_slice` into a fixed stack buffer rather than 16
        // `write!` calls per record: at a full library that was ~2.2M
        // formatter invocations per pass, all of it inside the index write
        // lock this function already holds.
        let mut key_buf = [0u8; 32];
        for (file_hash, requests, accepted, transferred) in stats {
            if hex::encode_to_slice(file_hash, &mut key_buf).is_err() {
                continue;
            }
            // Always valid ASCII by construction; `continue` keeps this
            // panic-free without asserting that.
            let Ok(key) = std::str::from_utf8(&key_buf) else {
                continue;
            };
            let Some(indices) = hash_map.get(key) else {
                continue;
            };
            for &idx in indices {
                if let Some(file) = files.get_mut(idx) {
                    file.alltime_requests = *requests;
                    file.alltime_accepted = *accepted;
                    file.alltime_transferred = *transferred;
                }
            }
        }
    }

    /// Session request/accept counters when peers ask for / get a slot for
    /// this file. All-time counters advance only when the authoritative
    /// known.met record accepted the same update.
    pub fn apply_upload_share_deltas(
        &mut self,
        hash_hex: &str,
        inc_requests: u32,
        inc_accepted: u32,
        persist_alltime: bool,
    ) {
        if inc_requests == 0 && inc_accepted == 0 {
            return;
        }
        if let Some(indices) = self.hash_map.get(hash_hex).cloned() {
            for idx in indices {
                if let Some(file) = self.files.get_mut(idx) {
                    file.requests = file.requests.saturating_add(inc_requests);
                    file.accepted = file.accepted.saturating_add(inc_accepted);
                    if persist_alltime {
                        file.alltime_requests = file.alltime_requests.saturating_add(inc_requests);
                        file.alltime_accepted = file.alltime_accepted.saturating_add(inc_accepted);
                    }
                }
            }
        }
    }

    /// The rows holding `hash_hex`, looked up the way the upload counters
    /// above apply their deltas.
    pub fn files_with_hash<'a>(&'a self, hash_hex: &str) -> impl Iterator<Item = &'a FileInfo> {
        self.hash_map
            .get(hash_hex)
            .into_iter()
            .flatten()
            .filter_map(|&i| self.files.get(i))
    }

    /// Update the known complete-source count for a file (from SourceManager periodic sync).
    pub fn update_complete_sources(&mut self, hash_hex: &str, count: u32) {
        if let Some(indices) = self.hash_map.get(hash_hex).cloned() {
            for idx in indices {
                if let Some(file) = self.files.get_mut(idx) {
                    file.complete_sources = count;
                }
            }
        }
    }

    /// Add bytes uploaded this session and to the displayed all-time total for this file.
    pub fn apply_upload_completed_bytes(
        &mut self,
        hash_hex: &str,
        bytes: u64,
        persist_alltime: bool,
    ) {
        if bytes == 0 {
            return;
        }
        if let Some(indices) = self.hash_map.get(hash_hex).cloned() {
            for idx in indices {
                if let Some(file) = self.files.get_mut(idx) {
                    file.bytes_transferred = file.bytes_transferred.saturating_add(bytes);
                    if persist_alltime {
                        file.alltime_transferred = file.alltime_transferred.saturating_add(bytes);
                    }
                }
            }
        }
    }

    pub fn set_file_priority_by_path(&mut self, path: &str, priority: &str) -> bool {
        self.set_file_priority_by_path_count(path, priority) > 0
    }

    /// Hash-wide counterpart of [`set_file_priority_by_path`]. Returns every
    /// path that changed so bulk-operation feedback remains accurate when one
    /// selected duplicate updates several physical copies.
    pub fn set_file_priority_by_path_count(&mut self, path: &str, priority: &str) -> usize {
        let key = normalize_path_key(path);
        let Some(selected) = self
            .files
            .iter()
            .find(|file| normalize_path_key(&file.path) == key)
        else {
            return 0;
        };
        let hash = selected.hash.clone();
        let mut changed = 0usize;
        for file in &mut self.files {
            let is_target = if hash.is_empty() {
                normalize_path_key(&file.path) == key
            } else {
                file.hash == hash
            };
            if is_target && file.priority != priority {
                file.priority = priority.to_string();
                changed += 1;
            }
        }
        changed
    }

    /// [`Self::set_file_priority_by_path_count`] for many paths in one pass.
    ///
    /// Calling that per path scanned the whole library for each one, under the
    /// index write lock: selecting 10k files of a 100k library and setting a
    /// priority was a billion row visits while every reader waited. The rules
    /// are the same: a hashed path changes every copy of its content, a pending
    /// one only itself.
    pub fn set_priority_by_paths(&mut self, paths: &[String], priority: &str) -> PriorityBatch {
        let mut hashes: HashSet<String> = HashSet::new();
        let mut pending_keys: HashSet<String> = HashSet::new();
        let mut requested_hashed: Vec<(String, String)> = Vec::new();
        let mut requested_pending: Vec<String> = Vec::new();
        for path in paths {
            let Some(row) = self.get_by_path(path) else {
                continue;
            };
            if row.hash.is_empty() {
                pending_keys.insert(normalize_path_key(path));
                requested_pending.push(path.clone());
            } else {
                hashes.insert(row.hash.clone());
                requested_hashed.push((path.clone(), row.hash.clone()));
            }
        }
        let mut batch = PriorityBatch::default();
        let mut changed_hashes: HashSet<String> = HashSet::new();
        let mut changed_pending: HashSet<String> = HashSet::new();
        for file in &mut self.files {
            if file.priority == priority {
                continue;
            }
            let key = if file.hash.is_empty() {
                let key = normalize_path_key(&file.path);
                if !pending_keys.contains(&key) {
                    continue;
                }
                changed_pending.insert(key.clone());
                key
            } else if hashes.contains(&file.hash) {
                changed_hashes.insert(file.hash.clone());
                batch.before_rows.push(file.clone());
                normalize_path_key(&file.path)
            } else {
                continue;
            };
            batch.undo.push(UserFieldsUndo {
                key,
                before: (file.priority.clone(), file.friends_only),
                after: (priority.to_string(), file.friends_only),
            });
            file.priority = priority.to_string();
            batch.changed += 1;
        }
        for (path, hash) in requested_hashed {
            if changed_hashes.contains(&hash) {
                batch.hashed_paths.push(path);
            }
        }
        batch.hashes = changed_hashes.into_iter().collect();
        batch.pending_paths = requested_pending
            .into_iter()
            .filter(|path| changed_pending.contains(&normalize_path_key(path)))
            .collect();
        batch
    }

    /// Apply `priority` to every file that lives under `folder` (the folder
    /// itself or any descendant), mirroring eMule's per-directory priority.
    /// Returns the `(path, hash)` of each file actually changed so the caller
    /// can push the new priority into `known.met`. Files already at `priority`
    /// are skipped so the returned set stays minimal.
    pub fn set_priority_under_folder(
        &mut self,
        folder: &str,
        priority: &str,
    ) -> Vec<(String, String)> {
        let hashes: HashSet<String> = self
            .files
            .iter()
            .filter(|file| crate::security::path_within_dir(&file.path, folder))
            .filter(|&file| !file.hash.is_empty() ).map(|file| file.hash.clone())
            .collect();
        let pending_paths: HashSet<String> = self
            .files
            .iter()
            .filter(|file| {
                file.hash.is_empty() && crate::security::path_within_dir(&file.path, folder)
            })
            .map(|file| normalize_path_key(&file.path))
            .collect();
        let mut changed = Vec::new();
        for file in &mut self.files {
            if (hashes.contains(&file.hash)
                || (file.hash.is_empty()
                    && pending_paths.contains(&normalize_path_key(&file.path))))
                && file.priority != priority
            {
                file.priority = priority.to_string();
                changed.push((file.path.clone(), file.hash.clone()));
            }
        }
        changed
    }

    /// Like [`set_priority_under_folder`](Self::set_priority_under_folder),
    /// but restricted to paths present in `only_paths`. Used at startup so a
    /// shared folder's configured default priority seeds genuinely new files
    /// (no prior `known.met` record) without clobbering a per-file priority
    /// that was just restored from an existing record — a per-file override
    /// should stick even if it happens to differ from the folder's current
    /// default, exactly like `set_file_priority` intends.
    pub fn set_priority_under_folder_for_paths(
        &mut self,
        folder: &str,
        priority: &str,
        only_paths: &HashSet<String>,
    ) -> Vec<(String, String)> {
        let hashes: HashSet<String> = self
            .files
            .iter()
            .filter(|file| only_paths.contains(&normalize_path_key(&file.path)))
            .filter(|file| crate::security::path_within_dir(&file.path, folder))
            .filter(|&file| !file.hash.is_empty() ).map(|file| file.hash.clone())
            .collect();
        let pending_paths: HashSet<String> = self
            .files
            .iter()
            .filter(|file| {
                file.hash.is_empty()
                    && only_paths.contains(&normalize_path_key(&file.path))
                    && crate::security::path_within_dir(&file.path, folder)
            })
            .map(|file| normalize_path_key(&file.path))
            .collect();
        let mut changed = Vec::new();
        for file in &mut self.files {
            if (hashes.contains(&file.hash)
                || (file.hash.is_empty()
                    && pending_paths.contains(&normalize_path_key(&file.path))))
                && file.priority != priority
            {
                file.priority = priority.to_string();
                changed.push((file.path.clone(), file.hash.clone()));
            }
        }
        changed
    }

    /// Both freshly computed digests in one pass over the index: the
    /// background top-up's, and a completed download's.
    ///
    /// This replaced a pair of setters that each walked every row, called back
    /// to back under a single `write()` — so each repaired file held the index's
    /// write lock for two full scans, once per file across a pass that runs for
    /// hours, against the lock search and the Library UI contend on.
    ///
    /// Keyed by content hash rather than path: both digests are derived from
    /// the bytes, so every copy of this content has the same answer and only a
    /// single copy is ever read.
    ///
    /// Never clears: an empty argument means the pass did not ask for that
    /// digest on this file, not that the file has none. Overwriting a stored
    /// AICH root with nothing would withdraw recovery data the record already
    /// had.
    pub fn set_top_up_digests_by_hash(
        &mut self,
        hash: &str,
        ember_file_hash: &str,
        aich_hash: &str,
    ) -> bool {
        if hash.is_empty() || (ember_file_hash.is_empty() && aich_hash.is_empty()) {
            return false;
        }
        let mut changed = false;
        for file in &mut self.files {
            if file.hash != hash {
                continue;
            }
            if !ember_file_hash.is_empty() && file.ember_file_hash != ember_file_hash {
                file.ember_file_hash = ember_file_hash.to_string();
                changed = true;
            }
            if !aich_hash.is_empty() && file.aich_hash != aich_hash {
                file.aich_hash = aich_hash.to_string();
                changed = true;
            }
        }
        changed
    }

    /// Every path [`Self::set_file_shared_by_path`] acts on for `path`: it, or
    /// once hashed every copy of its content, whatever each is shared as now.
    /// Empty when the index does not hold `path`.
    pub fn paths_shared_with(&self, path: &str) -> Vec<String> {
        let key = normalize_path_key(path);
        let Some(selected) = self.files.iter().find(|file| normalize_path_key(&file.path) == key) else {
            return Vec::new();
        };
        let hash = &selected.hash;
        self.files
            .iter()
            .filter(|file| {
                if hash.is_empty() {
                    normalize_path_key(&file.path) == key
                } else {
                    &file.hash == hash
                }
            })
            .map(|file| file.path.clone())
            .collect()
    }

    pub fn set_file_shared_by_path(&mut self, path: &str, shared: bool) -> ShareMutation {
        let key = normalize_path_key(path);
        let Some(selected) = self
            .files
            .iter()
            .find(|file| normalize_path_key(&file.path) == key)
        else {
            return ShareMutation::default();
        };
        let hash = selected.hash.clone();
        let mut mutation = ShareMutation::default();
        // `mutation.hashes` once each, without a scan of it per row.
        let mut noted: HashSet<String> = HashSet::new();
        for file in &mut self.files {
            let is_target = if hash.is_empty() {
                normalize_path_key(&file.path) == key
            } else {
                file.hash == hash
            };
            if is_target && file.shared != shared {
                file.shared = shared;
                mutation.changed_paths += 1;
                if file.hash.is_empty() {
                    mutation.pending_paths.push(file.path.clone());
                } else {
                    mutation.hashed_paths.push(file.path.clone());
                    if noted.insert(file.hash.clone()) {
                        mutation.hashes.push(file.hash.clone());
                    }
                }
            }
        }
        mutation
    }

    pub fn set_shared_by_path_prefix(&mut self, prefix: &str, shared: bool) -> ShareMutation {
        let hashes: HashSet<String> = self
            .files
            .iter()
            .filter(|file| crate::security::path_within_dir(&file.path, prefix))
            .filter(|&file| !file.hash.is_empty() ).map(|file| file.hash.clone())
            .collect();
        let pending_paths: HashSet<String> = self
            .files
            .iter()
            .filter(|file| {
                file.hash.is_empty() && crate::security::path_within_dir(&file.path, prefix)
            })
            .map(|file| normalize_path_key(&file.path))
            .collect();
        let mut mutation = ShareMutation::default();
        // `mutation.hashes` once each, without a scan of it per row.
        let mut noted: HashSet<String> = HashSet::new();
        for file in &mut self.files {
            if (hashes.contains(&file.hash)
                || (file.hash.is_empty()
                    && pending_paths.contains(&normalize_path_key(&file.path))))
                && file.shared != shared
            {
                file.shared = shared;
                mutation.changed_paths += 1;
                if file.hash.is_empty() {
                    mutation.pending_paths.push(file.path.clone());
                } else {
                    mutation.hashed_paths.push(file.path.clone());
                    if noted.insert(file.hash.clone()) {
                        mutation.hashes.push(file.hash.clone());
                    }
                }
            }
        }
        mutation
    }

    /// Bulk variant of [`set_file_shared_by_path`](Self::set_file_shared_by_path)
    /// for an explicit path list (the Library multi-select share/unshare
    /// actions). Returns the ed2k hash of every file actually flipped, so
    /// callers can push a `known.met` persistence command per file without a
    /// second round of path lookups. Files with no hash yet (still hashing)
    /// are skipped — there's no known.met record to persist the flag into
    /// yet, mirroring `set_shared_by_path_prefix`.
    /// Every path [`Self::set_shared_by_paths`] acts on for `paths`, in one
    /// pass: those of them the index holds, and every copy of the content of
    /// those hashed, whatever each is shared as now.
    pub fn paths_shared_with_any(&self, paths: &[String]) -> Vec<String> {
        let keys: HashSet<String> = paths.iter().map(|p| normalize_path_key(p)).collect();
        let hashes: HashSet<&str> = self
            .files
            .iter()
            .filter(|file| !file.hash.is_empty() && keys.contains(&normalize_path_key(&file.path)))
            .map(|file| file.hash.as_str())
            .collect();
        self.files
            .iter()
            .filter(|file| {
                if file.hash.is_empty() {
                    keys.contains(&normalize_path_key(&file.path))
                } else {
                    hashes.contains(file.hash.as_str())
                }
            })
            .map(|file| file.path.clone())
            .collect()
    }

    pub fn set_shared_by_paths(&mut self, paths: &[String], shared: bool) -> ShareMutation {
        let keys: HashSet<String> = paths.iter().map(|p| normalize_path_key(p)).collect();
        let hashes: HashSet<String> = self
            .files
            .iter()
            .filter(|file| keys.contains(&normalize_path_key(&file.path)))
            .filter(|&file| !file.hash.is_empty() ).map(|file| file.hash.clone())
            .collect();
        let pending_paths: HashSet<String> = self
            .files
            .iter()
            .filter(|file| file.hash.is_empty() && keys.contains(&normalize_path_key(&file.path)))
            .map(|file| normalize_path_key(&file.path))
            .collect();
        let mut mutation = ShareMutation::default();
        // `mutation.hashes` once each, without a scan of it per row.
        let mut noted: HashSet<String> = HashSet::new();
        for file in &mut self.files {
            if (hashes.contains(&file.hash)
                || (file.hash.is_empty()
                    && pending_paths.contains(&normalize_path_key(&file.path))))
                && file.shared != shared
            {
                file.shared = shared;
                mutation.changed_paths += 1;
                if file.hash.is_empty() {
                    mutation.pending_paths.push(file.path.clone());
                } else {
                    mutation.hashed_paths.push(file.path.clone());
                    if noted.insert(file.hash.clone()) {
                        mutation.hashes.push(file.hash.clone());
                    }
                }
            }
        }
        mutation
    }

    /// Undo `mutation`, which set `shared`, on the rows it flipped that still
    /// carry that flag. Nothing else is touched, so rows hashed or changed
    /// meanwhile keep their state.
    pub fn revert_share_mutation(&mut self, mutation: &ShareMutation, shared: bool) {
        let keys: HashSet<String> = mutation
            .pending_paths
            .iter()
            .chain(&mutation.hashed_paths)
            .map(|path| normalize_path_key(path))
            .collect();
        for file in &mut self.files {
            if file.shared == shared && keys.contains(&normalize_path_key(&file.path)) {
                file.shared = !shared;
            }
        }
    }

    /// The rows whose priority or friends-only scope differ from `before`, a
    /// copy of the rows taken just ahead of a mutation: what
    /// [`Self::revert_user_fields`] needs to undo that mutation alone.
    pub fn user_fields_changed_since(&self, before: &[FileInfo]) -> Vec<UserFieldsUndo> {
        let prior: HashMap<String, (&str, bool)> = before
            .iter()
            .map(|f| (normalize_path_key(&f.path), (f.priority.as_str(), f.friends_only)))
            .collect();
        self.files
            .iter()
            .filter_map(|f| {
                let key = normalize_path_key(&f.path);
                let (priority, friends_only) = *prior.get(&key)?;
                (priority != f.priority || friends_only != f.friends_only).then(|| UserFieldsUndo {
                    key,
                    before: (priority.to_string(), friends_only),
                    after: (f.priority.clone(), f.friends_only),
                })
            })
            .collect()
    }

    /// Put back what [`Self::user_fields_changed_since`] recorded, on rows that
    /// still hold the value the mutation set. Unlike restoring a whole copy,
    /// this keeps everything else that happened meanwhile: rows a scan hashed
    /// (which keep their path), upload counters, other commands' changes.
    pub fn revert_user_fields(&mut self, undo: &[UserFieldsUndo]) {
        let by_key: HashMap<&str, &UserFieldsUndo> =
            undo.iter().map(|u| (u.key.as_str(), u)).collect();
        for file in &mut self.files {
            let Some(u) = by_key.get(normalize_path_key(&file.path).as_str()) else {
                continue;
            };
            if file.priority == u.after.0 {
                file.priority = u.before.0.clone();
            }
            if file.friends_only == u.after.1 {
                file.friends_only = u.before.1;
            }
        }
    }

    /// Restrict (or unrestrict) a batch of paths to mutual friends.
    ///
    /// Deliberately independent of `shared`: scope answers "who may see this",
    /// `shared` answers "is it offered at all". Flipping scope on an unshared
    /// file is harmless and takes effect if the user shares it again.
    ///
    /// Mirrors `set_shared_by_paths`, including its content-level semantics —
    /// every copy of the same hash moves together, because scope is a property
    /// of the content we publish, not of one path on disk.
    pub fn set_friends_only_by_paths(
        &mut self,
        paths: &[String],
        friends_only: bool,
    ) -> ShareMutation {
        let keys: HashSet<String> = paths.iter().map(|p| normalize_path_key(p)).collect();
        let hashes: HashSet<String> = self
            .files
            .iter()
            .filter(|file| keys.contains(&normalize_path_key(&file.path)))
            .filter(|&file| !file.hash.is_empty() ).map(|file| file.hash.clone())
            .collect();
        let pending_paths: HashSet<String> = self
            .files
            .iter()
            .filter(|file| file.hash.is_empty() && keys.contains(&normalize_path_key(&file.path)))
            .map(|file| normalize_path_key(&file.path))
            .collect();
        let mut mutation = ShareMutation::default();
        // `mutation.hashes` once each, without a scan of it per row.
        let mut noted: HashSet<String> = HashSet::new();
        for file in &mut self.files {
            if (hashes.contains(&file.hash)
                || (file.hash.is_empty()
                    && pending_paths.contains(&normalize_path_key(&file.path))))
                && file.friends_only != friends_only
            {
                file.friends_only = friends_only;
                mutation.changed_paths += 1;
                if file.hash.is_empty() {
                    mutation.pending_paths.push(file.path.clone());
                } else {
                    mutation.hashed_paths.push(file.path.clone());
                    if noted.insert(file.hash.clone()) {
                        mutation.hashes.push(file.hash.clone());
                    }
                }
            }
        }
        mutation
    }

    /// OR `friends_only` onto index rows whose MD4 is in `hashes`.
    ///
    /// known.met is the durable source of the restriction. A path/mtime
    /// rematch can insert a public row for a hash that is already restricted
    /// on disk; after that catalog is absorbed, this restores the flag so
    /// advertise, badges, and upload resolution agree.
    pub fn or_friends_only_from_hashes(&mut self, hashes: &HashSet<[u8; 16]>) {
        if hashes.is_empty() {
            return;
        }
        for file in &mut self.files {
            if file.friends_only || file.hash.is_empty() {
                continue;
            }
            let Ok(bytes) = hex::decode(&file.hash) else {
                continue;
            };
            if bytes.len() != 16 {
                continue;
            }
            let mut hash = [0u8; 16];
            hash.copy_from_slice(&bytes);
            if hashes.contains(&hash) {
                file.friends_only = true;
            }
        }
    }

    /// Like `upsert_file`, but keeps `path_map`/`hash_map`/`name_tokens`
    /// consistent for the affected slot so no full rebuild is required.
    fn upsert_file_indexed(&mut self, file: FileInfo) {
        let key = normalize_path_key(&file.path);
        // `path_map` is authoritative here: `finalize_pending_hash` arrives
        // straight after `swap_remove_indexed`, which patches the map
        // incrementally. The scan this replaces recomputed
        // `normalize_path_key` (two heap allocations on Windows) for every
        // stored row, per hashed file, with the index write lock held — ~15ms
        // at `MAX_DISCOVERED_FILES`, blocking upload hash resolution and the
        // UI's queries for the length of a scan. Keep the scan as a fallback
        // for a map that has drifted, and verify the hit actually points at
        // this path so a stale entry cannot overwrite an unrelated row.
        //
        // A miss is a miss, as in `add_files`. It used to scan as well, and
        // every hashed file misses, its pending row just removed, so hashing
        // a large new share paid that pass once per file.
        let existing = match self.path_map.get(&key) {
            Some(&pos)
                if self
                    .files
                    .get(pos)
                    .is_some_and(|f| normalize_path_key(&f.path) == key) =>
            {
                Some(pos)
            }
            Some(_) => self
                .files
                .iter()
                .position(|f| normalize_path_key(&f.path) == key),
            None => None,
        };
        self.place_file_indexed(file, existing);
    }

    /// Write `file` into the row at `existing` (or append it) and patch the
    /// four lookup maps for just that row.
    fn place_file_indexed(&mut self, mut file: FileInfo, existing: Option<usize>) {
        if let Some(pos) = existing {
            // `remove_index_entries` only touches the maps, so `files[pos]` is
            // still the outgoing row and can be read for its runtime state.
            let old = self.files[pos].clone();
            self.remove_index_entries(pos, &old);
            preserve_runtime_state(&self.files[pos], &mut file);
            self.files[pos] = file;
            self.add_index_entries(pos);
        } else {
            let idx = self.files.len();
            self.files.push(file);
            self.add_index_entries(idx);
        }
    }

    /// Remove the map contributions of the file currently (or formerly) at
    /// `pos`. `file` must describe the path/hash/name whose entries are being
    /// removed (it may differ from `self.files[pos]` when replacing in place).
    fn remove_index_entries(&mut self, pos: usize, file: &FileInfo) {
        let path_key = normalize_path_key(&file.path);
        if self.path_map.remove(&path_key).is_some() {
            uncount_key_dirs(&mut self.dir_counts, &path_key);
        }
        if !file.hash.is_empty() {
            if let Some(v) = self.hash_map.get_mut(&file.hash) {
                v.retain(|&i| i != pos);
                if v.is_empty() {
                    self.hash_map.remove(&file.hash);
                }
            }
        }
        if !file.id.is_empty() {
            if let Some(v) = self.id_map.get_mut(&file.id) {
                v.retain(|&i| i != pos);
                if v.is_empty() {
                    self.id_map.remove(&file.id);
                }
            }
        }
    }

    /// Add the map contributions for the file at `pos` (derived from
    /// `self.files[pos]`).
    fn add_index_entries(&mut self, pos: usize) {
        let (path_key, hash, id) = {
            let file = &self.files[pos];
            (
                normalize_path_key(&file.path),
                file.hash.clone(),
                file.id.clone(),
            )
        };
        if self.path_map.insert(path_key.clone(), pos).is_none() {
            count_key_dirs(&mut self.dir_counts, &path_key);
        }
        if !hash.is_empty() {
            self.hash_map.entry(hash).or_default().push(pos);
        }
        if !id.is_empty() {
            self.id_map.entry(id).or_default().push(pos);
        }
    }

    fn rebuild_indices(&mut self) {
        self.path_map.clear();
        self.hash_map.clear();
        self.id_map.clear();
        self.dir_counts.clear();
        for (idx, file) in self.files.iter().enumerate() {
            let path_key = normalize_path_key(&file.path);
            if !self.path_map.contains_key(&path_key) {
                count_key_dirs(&mut self.dir_counts, &path_key);
            }
            self.path_map.insert(path_key, idx);
            if !file.hash.is_empty() {
                self.hash_map
                    .entry(file.hash.clone())
                    .or_default()
                    .push(idx);
            }
            if !file.id.is_empty() {
                self.id_map.entry(file.id.clone()).or_default().push(idx);
            }
        }
    }
}

fn preserve_runtime_state(existing: &FileInfo, file: &mut FileInfo) {
    // Other content now sits at this path (a file copied or moved over
    // another, keeping its mtime, matched to its own known.met record). Its
    // row already says what its hash's share intent and known.met allow, so
    // the stricter of the two wins, as in `finalize_pending_hash`. Copying the
    // old row's `shared` over it republished content the user had unshared,
    // until the next cold start. The old content's counters and publish state
    // are not this file's either.
    let content_changed = !file.hash.is_empty() && !existing.hash.eq_ignore_ascii_case(&file.hash);
    if content_changed {
        file.shared = existing.shared && file.shared;
        file.friends_only = existing.friends_only || file.friends_only;
        // A still-hashing placeholder is this same file, not other content:
        // a priority set on it (or its folder's default) is the user's, as
        // `finalize_pending_hash` keeps it.
        if existing.hash.is_empty() {
            file.priority = existing.priority.clone();
        }
        return;
    }
    file.priority = existing.priority.clone();
    file.requests = existing.requests;
    file.accepted = existing.accepted;
    file.bytes_transferred = existing.bytes_transferred;
    file.alltime_requests = existing.alltime_requests;
    file.alltime_accepted = existing.alltime_accepted;
    file.alltime_transferred = existing.alltime_transferred;
    file.complete_sources = existing.complete_sources;
    file.shared = existing.shared;
    file.shared_kad = existing.shared_kad;
    file.shared_ed2k = existing.shared_ed2k;
    file.shared_ember = existing.shared_ember;
    // Carried for the same reason as `shared`, and more urgently: a rediscovered
    // row is built with `friends_only: false`, so dropping it here silently
    // republishes a restricted file to the open network — the watcher firing or
    // the user reloading a folder is enough. known.met keeps the flag, so the
    // restriction reappears at the next restart, which makes the exposure
    // intermittent and near-invisible rather than obvious.
    file.friends_only = existing.friends_only;
}

/// Categorize a file by its extension, matching eMule's g_aED2KFileTypes table
/// `text` in NFKC, the form the library is searched in. A name copied off a
/// Mac arrives decomposed (`e` and a combining accent), a full-width one in
/// code points of its own, and neither met a query typed the ordinary way.
fn nfkc(text: &str) -> std::borrow::Cow<'_, str> {
    if text.is_ascii() {
        return std::borrow::Cow::Borrowed(text);
    }
    icu_normalizer::ComposingNormalizerBorrowed::new_nfkc().normalize(text)
}

/// The words of a query too short for any network (`U2`, `tv -sport`), which
/// the library can still look for: as whole words of a name, since two letters
/// are a substring of half of any library. A word after `-` keeps a name out.
struct ShortWords {
    include: Vec<String>,
    exclude: Vec<String>,
}

impl ShortWords {
    fn parse(query: &str) -> Option<Self> {
        // Words that must all be there, and words that must not: a query with
        // OR or a group asks for something else, and would be answered as if
        // every word were needed.
        if query.contains(['(', ')']) || query.split_whitespace().any(|raw| raw == "OR") {
            return None;
        }
        let mut include = Vec::new();
        let mut exclude = Vec::new();
        let mut not = false;
        for raw in query.split_whitespace() {
            match raw {
                "AND" => continue,
                "NOT" => {
                    not = true;
                    continue;
                }
                _ => {}
            }
            let (words, raw) = match raw.strip_prefix('-') {
                Some(rest) => (&mut exclude, rest),
                None if std::mem::take(&mut not) => (&mut exclude, raw),
                None => (&mut include, raw),
            };
            words.extend(
                kad_keyword_lowercase(raw)
                    .split(is_kad_keyword_separator)
                    .filter(|word| !word.is_empty())
                    .map(str::to_string),
            );
        }
        (!include.is_empty()).then_some(Self { include, exclude })
    }

    fn matches(&self, name_lower: &str) -> bool {
        let words: HashSet<&str> = name_lower.split(is_kad_keyword_separator).collect();
        self.include.iter().all(|word| words.contains(word.as_str()))
            && !self.exclude.iter().any(|word| words.contains(word.as_str()))
    }
}

fn local_file_matches_filters(
    file: &FileInfo,
    file_type: Option<&str>,
    min_size: Option<u64>,
    max_size: Option<u64>,
    file_extension: Option<&str>,
) -> bool {
    if let Some(min) = min_size {
        if min > 0 && file.size < min {
            return false;
        }
    }
    if let Some(max) = max_size {
        if max > 0 && file.size > max {
            return false;
        }
    }
    if let Some(ext) = file_extension {
        let want = ext.trim_start_matches('.').to_lowercase();
        if !want.is_empty() {
            let got = file.extension.trim_start_matches('.').to_lowercase();
            if got != want {
                return false;
            }
        }
    }
    if let Some(ft) = file_type {
        if !ft.is_empty() {
            let inferred = infer_file_type(&file.extension);
            let admitted = if ft == "Pro" {
                crate::search::merge::is_program_wire_type(&inferred)
            } else {
                inferred == ft
            };
            if !admitted {
                return false;
            }
        }
    }
    true
}

/// How well a library name answers a query's positive terms; the better hit
/// orders first. All zero for a hash or filter-only listing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
struct LocalHitRank {
    whole_words: std::cmp::Reverse<usize>,
    substrings: std::cmp::Reverse<usize>,
    /// Byte offset of the earliest term occurrence.
    first_at: usize,
    name_chars: usize,
}

impl LocalHitRank {
    /// `name_lower` and `terms` lowercased alike (see `QueryExpr::matches_name`).
    fn of(name_lower: &str, terms: &[String]) -> Self {
        if terms.is_empty() {
            return Self::default();
        }
        let mut whole_words = 0;
        let mut substrings = 0;
        let mut first_at = usize::MAX;
        for term in terms.iter().filter(|t| !t.is_empty()) {
            let mut found = false;
            let mut whole = false;
            for (at, _) in name_lower.match_indices(term.as_str()) {
                if !found {
                    found = true;
                    first_at = first_at.min(at);
                }
                let before = name_lower[..at].chars().next_back();
                let after = name_lower[at + term.len()..].chars().next();
                if before.is_none_or(is_kad_keyword_separator)
                    && after.is_none_or(is_kad_keyword_separator)
                {
                    whole = true;
                    break;
                }
            }
            substrings += usize::from(found);
            whole_words += usize::from(whole);
        }
        Self {
            whole_words: std::cmp::Reverse(whole_words),
            substrings: std::cmp::Reverse(substrings),
            first_at,
            name_chars: name_lower.chars().count(),
        }
    }
}

fn file_to_local_result(file: &FileInfo) -> SearchResult {
    SearchResult {
        file: file.clone(),
        peer_id: "local".to_string(),
        peer_name: "You".to_string(),
        availability: 1,
        file_type: infer_file_type(&file.extension),
        source_addresses: vec!["local".to_string()],
        rating: None,
        comment: None,
        media: None,
        spam_rating: 0,
        is_spam: false,
        clean_name: String::new(),
        other_names: Vec::new(),
        result_origin: ORIGIN_LOCAL.to_string(),
        origin_server_ip: None,
        spam_reasons: Vec::new(),
        spam_reason_details: Vec::new(),
    }
}

/// Map a filename extension to the eMule `FT_FILETYPE` search string
/// (`Audio`, `Video`, `Image`, `Pro`, `Doc`, `Arc`, `Iso`, `EmuleCollection`).
/// Mirrors eMule `GetED2KFileTypeSearchTerm` / `otherfunctions.cpp`. Modern
/// formats (webm, opus, svg, etc.) that postdate eMule are included in the
/// appropriate category. The page has the same lists (`src/lib/fileTypes.ts`),
/// which `fileTypes.test.ts` checks.
pub fn infer_file_type(extension: &str) -> String {
    match extension.to_lowercase().as_str() {
        // Audio -- eMule ED2KFT_AUDIO + modern additions (opus)
        "aac" | "ac3" | "aif" | "aifc" | "aiff" | "amr" | "ape" | "au" | "aud" | "audio"
        | "cda" | "dmf" | "dsm" | "dts" | "far" | "flac" | "it" | "m1a" | "m2a" | "m4a" | "mdl"
        | "med" | "mid" | "midi" | "mka" | "mod" | "mp1" | "mp2" | "mp3" | "mpa" | "mpc"
        | "mtm" | "ogg" | "opus" | "psm" | "ptm" | "ra" | "rmi" | "s3m" | "snd" | "stm" | "umx"
        | "wav" | "wma" | "xm" | "dff" | "dsf" | "m4r" | "oga" | "tak" | "tta" | "weba" | "wv"
        | "kar" | "mxm" | "vdjstems" => "Audio".into(),

        // Video -- eMule ED2KFT_VIDEO + modern additions (webm)
        "3g2" | "3gp" | "3gp2" | "3gpp" | "amv" | "asf" | "avi" | "bik" | "divx" | "dvr-ms"
        | "flc" | "fli" | "flic" | "flv" | "hdmov" | "ifo" | "m1v" | "m2t" | "m2ts" | "m2v"
        | "m4b" | "m4v" | "mkv" | "mov" | "movie" | "mp1v" | "mp2v" | "mp4" | "mpe" | "mpeg"
        | "mpg" | "mpv" | "mpv1" | "mpv2" | "ogm" | "pva" | "qt" | "ram" | "ratdvd" | "rm"
        | "rmm" | "rmvb" | "rv" | "smil" | "smk" | "swf" | "tp" | "ts" | "vid" | "video"
        | "vob" | "vp6" | "webm" | "wm" | "wmv" | "xvid" | "f4v" | "mts" | "mxf" | "ogv"
        | "cdg" => "Video".into(),

        // Image -- eMule ED2KFT_IMAGE + modern additions (svg, webp)
        "bmp" | "emf" | "gif" | "ico" | "jfif" | "jpe" | "jpeg" | "jpg" | "pct" | "pcx" | "pic"
        | "pict" | "png" | "psd" | "psp" | "svg" | "tga" | "tif" | "tiff" | "webp" | "wmf"
        | "wmp" | "xif" | "ai" | "arw" | "avif" | "cr2" | "cr3" | "dng" | "eps" | "heic" | "heif"
        | "jp2" | "jxl" | "nef" => "Image".into(),

        // Program -- eMule ED2KFT_PROGRAM + modern additions (apk, deb, rpm, scr, app)
        "bat" | "cmd" | "com" | "exe" | "hta" | "js" | "jse" | "msc" | "vbe" | "vbs" | "wsf"
        | "wsh" | "apk" | "app" | "deb" | "rpm" | "scr" | "appimage" | "ipk" | "jar" | "msix"
        | "ps1" => "Pro".into(),

        // Document -- eMule ED2KFT_DOCUMENT + modern additions (docx, xlsx, pptx, odt, etc.)
        // and subtitles, but for `sub`, which eMule has as a CD image's
        "chm" | "css" | "diz" | "doc" | "dot" | "hlp" | "htm" | "html" | "nfo" | "pdf" | "pps"
        | "ppt" | "ps" | "rtf" | "text" | "txt" | "wri" | "xls" | "xml" | "docx" | "xlsx"
        | "pptx" | "odt" | "ods" | "odp" | "epub" | "djvu" | "lit" | "mobi" | "azw"
        | "ass" | "azw3" | "csv" | "docm" | "fb2" | "idx" | "log" | "md" | "pptm" | "smi" | "srt"
        | "ssa" | "vtt" | "xlsm" | "gp3" | "gp4" | "gp5" | "gpx" | "md5" | "sfv" | "torrent" => "Doc".into(),

        // Archive -- eMule ED2KFT_ARCHIVE + modern additions (xz)
        "7z" | "ace" | "alz" | "arc" | "arj" | "bz2" | "cab" | "cbr" | "cbz" | "gz" | "hqx"
        | "lha" | "lzh" | "msi" | "pak" | "par" | "par2" | "rar" | "sit" | "sitx" | "tar"
        | "tbz2" | "tgz" | "xpi" | "xz" | "z" | "zip" | "cb7" | "cbt" | "lz" | "lzma" | "tbz" | "txz"
        | "zipx" | "zst" => "Arc".into(),

        // CD-Image -- eMule ED2KFT_CDIMAGE
        "bin" | "bwa" | "bwi" | "bws" | "bwt" | "ccd" | "cue" | "dmg" | "img" | "iso" | "mdf"
        | "mds" | "nrg" | "sub" | "toast" | "cdi" | "chd" | "isz" | "vhd" | "vhdx" => "Iso".into(),

        // Collection
        "emulecollection" => "EmuleCollection".into(),

        _ => String::new(),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::normalize_path_key;

    #[test]
    fn windows_path_keys_collapse_separator_and_case_aliases() {
        assert_eq!(
            normalize_path_key(r"C:\Downloads\Video.mkv"),
            normalize_path_key("c:/downloads/video.mkv"),
        );
    }

    #[test]
    fn windows_path_keys_collapse_extended_path_prefix() {
        assert_eq!(
            normalize_path_key(r"\\?\C:\Downloads\Video.mkv"),
            normalize_path_key(r"C:\Downloads\Video.mkv"),
        );
    }
}

#[cfg(test)]
mod local_index_tests {
    use super::{LocalIndex, REHASH_ID_PREFIX};

    /// Path-unique, matching what the foreground repair used to mint: both
    /// `finalize_pending_hash` and `remove_file_by_id` take the first match, so
    /// a content-keyed id let one copy's outcome land on a different, healthy
    /// copy.
    fn rehash_id(path: &str) -> String {
        format!("{REHASH_ID_PREFIX}{path}")
    }
    use crate::types::FileInfo;
    use std::collections::HashSet;

    /// The bulk merge builds its lookup key by hand into a reused buffer
    /// instead of calling `hex::encode` per row. If that spelling ever drifts
    /// from what `hash_map` is keyed on, nothing breaks loudly — every lookup
    /// simply misses and the all-time columns quietly stop advancing, on a
    /// path that only runs on a 5s timer.
    #[test]
    fn bulk_alltime_merge_finds_rows_by_the_same_key_hex_encode_produces() {
        let raw: [u8; 16] = [
            0x00, 0x0f, 0x10, 0xa0, 0xff, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe,
            0x0a, 0xb0,
        ];
        let hash = hex::encode(raw);
        let mut index = LocalIndex::new();
        index.add_files(vec![file("A/one.bin", &hash, true, "normal")]);

        index.update_alltime_stats_bulk(&[(raw, 7, 3, 4096)]);

        let row = index.get_by_hash(&hash).expect("row resolves by hex key");
        assert_eq!(row.alltime_requests, 7);
        assert_eq!(row.alltime_accepted, 3);
        assert_eq!(row.alltime_transferred, 4096);
    }

    /// Unshared content copied over a shared file of the same name (Explorer
    /// keeps the mtime) must stay unshared: the path's old row is not a reason
    /// to publish what the new content's own intent withholds.
    #[test]
    fn other_content_at_a_path_keeps_its_own_restrictions() {
        let shared_hash = "11".repeat(16);
        let withheld_hash = "22".repeat(16);
        let mut index = LocalIndex::new();
        let mut old = file("B/song.mp3", &shared_hash, true, "high");
        old.alltime_requests = 9;
        index.add_files(vec![old]);

        let mut replaced = file("B/song.mp3", &withheld_hash, false, "normal");
        replaced.friends_only = false;
        index.add_file(replaced);
        let row = index.get_by_hash(&withheld_hash).expect("the new content is indexed");
        assert!(!row.shared, "unshared content stays unshared");
        assert_eq!(row.alltime_requests, 0, "the old content's counters are not its own");

        // The same content again keeps the row's runtime state, as before.
        let mut again = file("B/song.mp3", &withheld_hash, true, "normal");
        again.alltime_requests = 0;
        index.add_file(again);
        assert!(!index.get_by_hash(&withheld_hash).unwrap().shared);

        // And a path restricted to friends keeps that for new content too.
        let mut friends = file("C/a.bin", &"33".repeat(16), true, "normal");
        friends.friends_only = true;
        index.add_files(vec![friends]);
        index.add_file(file("C/a.bin", &"44".repeat(16), true, "normal"));
        assert!(index.get_by_hash(&"44".repeat(16)).unwrap().friends_only);
    }

    /// The key buffer is reused across rows, so a short-lived bug in the
    /// clear-then-rebuild would leave one row's key prefixed onto the next.
    #[test]
    fn bulk_alltime_merge_does_not_bleed_keys_between_rows() {
        let a: [u8; 16] = [0xaa; 16];
        let b: [u8; 16] = [0xbb; 16];
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file("A/a.bin", &hex::encode(a), true, "normal"),
            file("A/b.bin", &hex::encode(b), true, "normal"),
        ]);

        index.update_alltime_stats_bulk(&[(a, 1, 1, 10), (b, 2, 2, 20)]);

        assert_eq!(index.get_by_hash(&hex::encode(a)).unwrap().alltime_requests, 1);
        assert_eq!(index.get_by_hash(&hex::encode(b)).unwrap().alltime_requests, 2);
        // A hash nobody shares is skipped rather than mis-applied.
        index.update_alltime_stats_bulk(&[([0xcc; 16], 9, 9, 9)]);
        assert_eq!(index.get_by_hash(&hex::encode(a)).unwrap().alltime_requests, 1);
        assert_eq!(index.get_by_hash(&hex::encode(b)).unwrap().alltime_requests, 2);
    }

    fn file(path: &str, hash: &str, shared: bool, priority: &str) -> FileInfo {
        FileInfo {
            id: hash.to_string(),
            name: path.rsplit(['/', '\\']).next().unwrap_or(path).to_string(),
            path: path.to_string(),
            size: 1,
            hash: hash.to_string(),
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            extension: "bin".to_string(),
            modified_at: 0,
            priority: priority.to_string(),
            requests: 0,
            accepted: 0,
            bytes_transferred: 0,
            alltime_requests: 0,
            alltime_accepted: 0,
            alltime_transferred: 0,
            complete_sources: 0,
            folder: path
                .rsplit_once(['/', '\\'])
                .map_or_else(String::new, |(folder, _)| folder.to_string()),
            shared,
            friends_only: false,
            shared_kad: false,
            shared_ed2k: false,
            shared_ember: false,
        }
    }

    /// A share change whose save fails is undone on the rows it flipped alone:
    /// a row a scan hashed meanwhile, or one another command changed, keeps
    /// what it has now.
    #[test]
    fn reverting_a_share_change_touches_only_the_rows_it_flipped() {
        let h = |byte: u8| format!("{byte:02x}").repeat(16);
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file("S/a.bin", &h(1), true, "normal"),
            file("S/copy-of-a.bin", &h(1), true, "normal"),
            file("S/b.bin", &h(2), true, "normal"),
        ]);
        let mutation = index.set_file_shared_by_path("S/a.bin", false);
        assert_eq!(mutation.changed_paths, 2);
        // Meanwhile: another command unshares b, and a scan finishes a new row.
        index.set_file_shared_by_path("S/b.bin", false);
        index.add_files(vec![file("S/new.bin", &h(3), false, "normal")]);

        index.revert_share_mutation(&mutation, false);
        assert!(index.get_by_path("S/a.bin").unwrap().shared);
        assert!(index.get_by_path("S/copy-of-a.bin").unwrap().shared, "every copy it flipped");
        assert!(!index.get_by_path("S/b.bin").unwrap().shared, "another command's change stays");
        assert!(!index.get_by_path("S/new.bin").unwrap().shared, "a row it never flipped");
    }

    /// What an unshare is about to act on is known before it runs, so its
    /// folder lists can be cleared first: every copy, already unshared or not.
    #[test]
    fn the_paths_an_unshare_reaches_are_known_before_it_runs() {
        let h = |byte: u8| format!("{byte:02x}").repeat(16);
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file("S/a.bin", &h(1), true, "normal"),
            file("T/copy-of-a.bin", &h(1), false, "normal"),
            file("S/b.bin", &h(2), true, "normal"),
            file("S/pending.bin", "", true, "normal"),
            file("S/other-pending.bin", "", true, "normal"),
        ]);
        let mut one = index.paths_shared_with("S/a.bin");
        one.sort();
        assert_eq!(one, vec!["S/a.bin", "T/copy-of-a.bin"]);
        assert_eq!(index.paths_shared_with("S/pending.bin"), vec!["S/pending.bin"]);
        assert!(index.paths_shared_with("S/unknown.bin").is_empty());

        let asked = vec!["S/a.bin".to_string(), "S/pending.bin".to_string(), "S/gone.bin".to_string()];
        let mut many = index.paths_shared_with_any(&asked);
        many.sort();
        assert_eq!(many, vec!["S/a.bin", "S/pending.bin", "T/copy-of-a.bin"]);
        let mut acted: Vec<String> = {
            let mutation = index.set_shared_by_paths(&asked, false);
            mutation.hashed_paths.into_iter().chain(mutation.pending_paths).collect()
        };
        acted.sort();
        assert!(acted.iter().all(|path| many.contains(path)), "nothing outside what was named");
    }

    /// One pass applies what a call per path did: a hashed path moves every
    /// copy of its content, a pending one itself, and an unknown path nothing.
    #[test]
    fn a_priority_batch_changes_what_one_call_per_path_did() {
        let h = |byte: u8| format!("{byte:02x}").repeat(16);
        let mut index = LocalIndex::new();
        let mut pending = file("S/pending.bin", "", true, "normal");
        pending.id = "pending:S/pending.bin".to_string();
        index.add_files(vec![
            file("S/a.bin", &h(1), true, "normal"),
            file("T/copy-of-a.bin", &h(1), true, "normal"),
            file("S/b.bin", &h(2), true, "normal"),
            pending,
        ]);
        let batch = index.set_priority_by_paths(
            &["S/a.bin".into(), "S/pending.bin".into(), "S/missing.bin".into()],
            "high",
        );
        assert_eq!(batch.changed, 3);
        assert_eq!(batch.hashes, vec![h(1)]);
        assert_eq!(batch.hashed_paths, vec!["S/a.bin".to_string()]);
        assert_eq!(batch.pending_paths, vec!["S/pending.bin".to_string()]);
        assert_eq!(batch.before_rows.len(), 2, "both copies, as they were");
        assert!(batch.before_rows.iter().all(|row| row.priority == "normal"));
        assert_eq!(index.get_by_path("T/copy-of-a.bin").unwrap().priority, "high");
        assert_eq!(index.get_by_path("S/b.bin").unwrap().priority, "normal");

        index.revert_user_fields(&batch.undo);
        for path in ["S/a.bin", "T/copy-of-a.bin", "S/pending.bin"] {
            assert_eq!(index.get_by_path(path).unwrap().priority, "normal", "{path}");
        }
    }

    /// Set to normal while it hashes, a file must not finish with its folder's
    /// default; and content with a priority of its own keeps it under a new name.
    #[test]
    fn a_finished_hash_keeps_the_priority_that_was_chosen() {
        let finish = |now: &str, queued: &str, known: &str| {
            let mut index = LocalIndex::new();
            let mut pending = file("A/new.bin", "", true, now);
            pending.id = "pending:A/new.bin".to_string();
            index.add_file(pending);
            let done = file("A/new.bin", &format!("{:032x}", 7), true, known);
            index.finalize_pending_hash_queued_as("pending:A/new.bin", done, queued).unwrap().priority
        };
        assert_eq!(finish("high", "high", "normal"), "high", "its folder's default");
        assert_eq!(finish("normal", "high", "normal"), "normal", "set back meanwhile");
        assert_eq!(finish("high", "high", "low"), "low", "the content's own");
        assert_eq!(finish("release", "high", "low"), "release", "set meanwhile");
    }

    /// A priority change whose save fails is undone on the rows it changed,
    /// and only in that field. Restoring a whole copy of the index instead put
    /// a row the scan had hashed since back to pending, and lost counters.
    #[test]
    fn reverting_a_priority_change_keeps_what_happened_since() {
        let h = |byte: u8| format!("{byte:02x}").repeat(16);
        let mut index = LocalIndex::new();
        let mut pending = file("S/pending.bin", "", true, "normal");
        pending.id = "pending:S/pending.bin".to_string();
        index.add_files(vec![
            pending,
            file("S/b.bin", &h(2), true, "normal"),
            file("S/c.bin", &h(3), true, "normal"),
        ]);
        let before = index.all_files().to_vec();
        index.set_file_priority_by_path("S/pending.bin", "high");
        index.set_file_priority_by_path("S/b.bin", "high");
        let undo = index.user_fields_changed_since(&before);
        assert_eq!(undo.len(), 2);

        // Meanwhile: the scan finishes the pending row, b uploads, and
        // another command changes c.
        let finished = index
            .finalize_pending_hash("pending:S/pending.bin", file("S/pending.bin", &h(1), true, "normal"))
            .expect("pending row still there");
        assert_eq!(finished.priority, "high");
        index.apply_upload_completed_bytes(&h(2), 500, true);
        index.set_file_priority_by_path("S/c.bin", "low");

        index.revert_user_fields(&undo);
        let done = index.get_by_path("S/pending.bin").unwrap();
        assert_eq!(done.hash, h(1), "the scan's result stays");
        assert_eq!(done.priority, "normal");
        let b = index.get_by_path("S/b.bin").unwrap();
        assert_eq!(b.priority, "normal");
        assert_eq!(b.bytes_transferred, 500, "counters stay");
        assert_eq!(index.get_by_path("S/c.bin").unwrap().priority, "low", "not this mutation's");
    }

    /// The directory counts behind `has_rows_at_or_under` are patched at every
    /// place `path_map` changes, so each kind of mutation has to leave them
    /// exactly as a recount from scratch would.
    #[test]
    fn directory_counts_answer_what_is_under_a_folder_through_every_mutation() {
        fn recount(index: &LocalIndex) -> std::collections::HashMap<String, usize> {
            let mut counts = std::collections::HashMap::new();
            for key in index.path_map.keys() {
                super::count_key_dirs(&mut counts, key);
            }
            counts
        }
        let h = |byte: u8| format!("{byte:02x}").repeat(16);
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file("S/Album/a.bin", &h(1), true, "normal"),
            file("S/Album/Live/b.bin", &h(2), true, "normal"),
            file("S/Other/c.bin", &h(3), true, "normal"),
        ]);
        assert!(index.has_rows_at_or_under("S/Album"));
        assert!(index.has_rows_at_or_under("S/Album/"));
        assert!(index.has_rows_at_or_under("S/Album/Live"));
        assert!(index.has_rows_at_or_under("S/Album/a.bin"), "a row at the path itself");
        assert!(!index.has_rows_at_or_under("S/Alb"), "a name prefix is not a folder");
        assert!(!index.has_rows_at_or_under("S/Album2"));
        assert!(!index.has_rows_at_or_under("S/Album/a.bin.part"));
        #[cfg(windows)]
        assert!(
            index.has_rows_at_or_under(r"s\ALBUM"),
            "folder keys fold case and separators on Windows"
        );
        assert_eq!(index.dir_counts, recount(&index));

        // Swap-remove, including the row moved into the freed slot.
        index.remove_file_by_path("S/Album/Live/b.bin");
        assert!(!index.has_rows_at_or_under("S/Album/Live"));
        assert!(index.has_rows_at_or_under("S/Album"));
        assert_eq!(index.dir_counts, recount(&index));

        // Replacing a row in place must not count its folders twice.
        index.add_files(vec![file("S/Album/a.bin", &h(4), true, "normal")]);
        assert_eq!(index.dir_counts, recount(&index));
        index.remove_file_by_path("S/Album/a.bin");
        assert!(!index.has_rows_at_or_under("S/Album"));

        // Retain-then-rebuild.
        index.remove_files_by_path_prefix("S/Other");
        assert!(!index.has_rows_at_or_under("S"));
        assert!(index.dir_counts.is_empty());
        index.add_files(vec![file("S/New/d.bin", &h(5), true, "normal")]);
        index.rebuild();
        assert!(index.has_rows_at_or_under("S/New"));
        assert_eq!(index.dir_counts, recount(&index));
    }

    /// `add_files` patches the four lookup maps as it goes instead of clearing
    /// and rebuilding them, and reads `path_map` to decide new-versus-existing.
    /// So a batch has to leave exactly what a rebuild would have: one row per
    /// path, replacements in place, and every lookup resolving.
    #[test]
    fn a_batch_replaces_known_paths_and_appends_new_ones() {
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file("A/one.bin", &"a".repeat(32), true, "normal"),
            file("A/two.bin", &"b".repeat(32), true, "normal"),
        ]);

        // Second batch: one path already indexed (with a new hash), one new.
        //
        // The known path is re-stated in a different casing on Windows only.
        // `normalize_path_key` folds case there and nowhere else, because that
        // is where the filesystem does — on Linux `a/ONE.bin` and `A/one.bin`
        // are two different files, and matching them would be the bug. Asking
        // for the fold unconditionally is what made this test fail on Linux:
        // it counted 4 rows, which was the correct answer to the wrong
        // question.
        let known_path = if cfg!(windows) {
            "a/ONE.bin"
        } else {
            "A/one.bin"
        };
        index.add_files(vec![
            file(known_path, &"c".repeat(32), true, "high"),
            file("A/three.bin", &"d".repeat(32), true, "normal"),
        ]);

        assert_eq!(index.all_files().len(), 3, "no duplicate row for one.bin");
        // Replaced in place, and reachable under its new hash but not its old.
        assert_eq!(
            index.get_by_hash(&"c".repeat(32)).map(|f| f.path.clone()),
            Some(known_path.to_string())
        );
        assert!(index.get_by_hash(&"a".repeat(32)).is_none());
        assert!(index.get_by_hash(&"d".repeat(32)).is_some());
        // Untouched rows keep resolving.
        assert!(index.get_by_hash(&"b".repeat(32)).is_some());
        // Every map entry still names the row that holds that path.
        for (key, &pos) in &index.path_map {
            let row = index
                .all_files()
                .get(pos)
                .expect("path_map entry points inside files");
            assert_eq!(&super::normalize_path_key(&row.path), key);
        }
    }

    /// A batch arriving after rows were dropped is the case `path_map` cannot
    /// speak for on its own: `retain` closes the gaps it leaves, so the maps
    /// have to be rebuilt before the batch reads them.
    #[test]
    fn a_batch_after_a_removal_still_resolves_every_row() {
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file("A/one.bin", &"a".repeat(32), true, "normal"),
            file("A/two.bin", &"b".repeat(32), true, "normal"),
            file("A/three.bin", &"c".repeat(32), true, "normal"),
        ]);
        // Drops `A/two.bin`, which moves `A/three.bin` down a slot.
        index.reconcile_files_for_folders(
            &["A".to_string()],
            vec![
                file("A/one.bin", &"a".repeat(32), true, "normal"),
                file("A/three.bin", &"c".repeat(32), true, "normal"),
            ],
            true,
        );
        assert_eq!(index.all_files().len(), 2);
        assert!(index.get_by_hash(&"b".repeat(32)).is_none());

        index.add_files(vec![file("A/four.bin", &"d".repeat(32), true, "normal")]);
        assert_eq!(index.all_files().len(), 3);
        for hash in ["a", "c", "d"] {
            assert!(
                index.get_by_hash(&hash.repeat(32)).is_some(),
                "{hash} lost after a removal followed by a batch"
            );
        }
        for (key, &pos) in &index.path_map {
            let row = index.all_files().get(pos).expect("in range");
            assert_eq!(&super::normalize_path_key(&row.path), key);
        }
    }

    /// `path_map` entries are patched incrementally, so a bug anywhere in that
    /// bookkeeping leaves an index pointing past the end of `files` or at an
    /// unrelated row. Removal must degrade to "not found" the way
    /// `position_by_id` already does, rather than panicking on the unsigned
    /// `len() - 1` or swap-removing whatever now occupies the slot.
    #[test]
    fn removal_ignores_a_stale_path_map_entry() {
        let mut index = LocalIndex::new();
        index.add_files(vec![file(
            "A/keep.bin",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            true,
            "normal",
        )]);

        // Out of range: the row this entry described is gone entirely.
        index
            .path_map
            .insert(super::normalize_path_key("A/ghost.bin"), 99);
        assert!(index.remove_file_by_path("A/ghost.bin").is_none());

        // In range but pointing at a different file than the key names.
        index
            .path_map
            .insert(super::normalize_path_key("A/wrong.bin"), 0);
        assert!(index.remove_file_by_path("A/wrong.bin").is_none());

        assert!(
            index.get_by_path("A/keep.bin").is_some(),
            "a stale entry must not take an unrelated row with it"
        );

        // An empty index is the case that made `len() - 1` underflow.
        let mut empty = LocalIndex::new();
        empty
            .path_map
            .insert(super::normalize_path_key("A/ghost.bin"), 0);
        assert!(empty.remove_file_by_path("A/ghost.bin").is_none());
    }

    #[test]
    fn path_share_change_is_hash_wide() {
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file(
                "A/copy.bin",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                true,
                "normal",
            ),
            file(
                "B/copy.bin",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                true,
                "normal",
            ),
        ]);

        let mutation = index.set_file_shared_by_path("A/copy.bin", false);

        assert_eq!(mutation.changed_paths, 2);
        assert_eq!(mutation.hashes, vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]);
        assert!(!index.get_by_path("A/copy.bin").unwrap().shared);
        assert!(!index.get_by_path("B/copy.bin").unwrap().shared);
    }

    #[test]
    fn or_friends_only_from_hashes_marks_matching_public_row() {
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file(
                "A/public.bin",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                true,
                "normal",
            ),
            file(
                "B/other.bin",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                true,
                "normal",
            ),
        ]);
        let mut hashes = HashSet::new();
        hashes.insert([0xaa; 16]);
        index.or_friends_only_from_hashes(&hashes);
        assert!(
            index.get_by_path("A/public.bin").unwrap().friends_only,
            "a rematched public row must inherit known.met friends-only"
        );
        assert!(
            !index.get_by_path("B/other.bin").unwrap().friends_only,
            "unrelated hashes must stay public"
        );
    }

    #[test]
    fn share_mutation_reports_hashed_paths_for_intent_cleanup() {
        // Every flipped *hashed* row must surface its path so a stale
        // pending intent recorded for the same path (while the file was
        // hashing) is cleared and cannot resurrect an old share state on a
        // later rehash. Pending rows go to pending_paths instead.
        let mut index = LocalIndex::new();
        let mut pending = file("A/pending.bin", "", true, "normal");
        pending.id = "pending:A/pending.bin".to_string();
        index.add_files(vec![
            file(
                "A/hashed.bin",
                "cccccccccccccccccccccccccccccccc",
                true,
                "normal",
            ),
            file(
                "B/hashed.bin",
                "cccccccccccccccccccccccccccccccc",
                true,
                "normal",
            ),
            pending,
        ]);

        let mutation = index.set_shared_by_paths(
            &["A/hashed.bin".to_string(), "A/pending.bin".to_string()],
            false,
        );

        assert_eq!(mutation.changed_paths, 3);
        let mut hashed_paths = mutation.hashed_paths.clone();
        hashed_paths.sort();
        assert_eq!(hashed_paths, vec!["A/hashed.bin", "B/hashed.bin"]);
        assert_eq!(mutation.pending_paths, vec!["A/pending.bin"]);
    }

    #[test]
    fn path_priority_change_is_hash_wide() {
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file(
                "A/copy.bin",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                true,
                "normal",
            ),
            file(
                "B/copy.bin",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                true,
                "normal",
            ),
        ]);

        assert_eq!(
            index.set_file_priority_by_path_count("A/copy.bin", "high"),
            2
        );
        assert_eq!(index.get_by_path("A/copy.bin").unwrap().priority, "high");
        assert_eq!(index.get_by_path("B/copy.bin").unwrap().priority, "high");
    }

    /// A pasted `ed2k::<hash>` asks about one exact file. Matching it as a
    /// keyword tested the directive text against filenames it cannot appear
    /// in, so the library answered "not shared" for a file it was sharing.
    #[test]
    fn an_ed2k_directive_matches_a_shared_file_by_hash() {
        let hash = "abcdefabcdefabcdefabcdefabcdefab";
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file("A/wanted.bin", hash, true, "normal"),
            file("A/other.bin", &"f".repeat(32), true, "normal"),
        ]);

        // Upper-cased on the way in, the way eMule's own menu item writes it.
        let hits = index.search(&format!("ed2k::{}", hash.to_uppercase()));
        assert_eq!(hits.len(), 1, "the named file, and only it");
        assert_eq!(hits[0].file.hash, hash);

        assert!(
            index.search(&format!("ed2k::{}", "b".repeat(32))).is_empty(),
            "a hash we do not share must not match anything"
        );
    }

    #[test]
    fn hash_lookup_prefers_a_shared_duplicate() {
        let hash = "abababababababababababababababab";
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file("A/x.bin", hash, false, "release"),
            file("B/longer-shared-copy.bin", hash, true, "verylow"),
        ]);

        let resolved = index.get_by_hash(hash).expect("hash should resolve");
        assert!(resolved.shared);
        assert_eq!(resolved.path, "B/longer-shared-copy.bin");
    }

    #[test]
    fn unpersisted_share_interest_only_updates_session_counters() {
        let hash = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
        let mut index = LocalIndex::new();
        index.add_file(file("A/file.bin", hash, true, "normal"));

        index.apply_upload_share_deltas(hash, 2, 1, false);
        let session_only = index.get_by_hash(hash).unwrap();
        assert_eq!(session_only.requests, 2);
        assert_eq!(session_only.accepted, 1);
        assert_eq!(session_only.alltime_requests, 0);
        assert_eq!(session_only.alltime_accepted, 0);

        index.apply_upload_share_deltas(hash, 3, 2, true);
        let persisted = index.get_by_hash(hash).unwrap();
        assert_eq!(persisted.requests, 5);
        assert_eq!(persisted.accepted, 3);
        assert_eq!(persisted.alltime_requests, 3);
        assert_eq!(persisted.alltime_accepted, 2);
    }

    #[test]
    fn folder_unshare_includes_pending_rows() {
        let mut index = LocalIndex::new();
        index.add_files(vec![file("A/pending.bin", "", true, "normal")]);

        let mutation = index.set_shared_by_path_prefix("A", false);

        assert_eq!(mutation.changed_paths, 1);
        assert!(mutation.hashes.is_empty());
        assert!(!index.get_by_path("A/pending.bin").unwrap().shared);
    }

    /// The one-time digest migration queues *every* already-hashed row for a
    /// top-up, so sharing the `pending:` prefix with genuinely unhashed rows
    /// meant the first press of "Stop hashing" after upgrading emptied the
    /// whole Library — files with valid hashes, metadata and counters, gone
    /// until the next restart, and unservable in the meantime.
    #[test]
    fn cancelling_a_scan_keeps_rows_that_only_wanted_a_digest() {
        let mut index = LocalIndex::new();
        let mut unhashed = file("A/new.bin", "", true, "normal");
        unhashed.id = "pending:A/new.bin".to_string();
        let mut rehashing = file(
            "A/known.bin",
            "dddddddddddddddddddddddddddddddd",
            true,
            "normal",
        );
        rehashing.id = rehash_id("A/known.bin");
        index.add_files(vec![unhashed, rehashing]);

        index.remove_pending_files();

        assert!(
            index.get_by_path("A/new.bin").is_none(),
            "an unhashed row has no hash and cannot be served, so it goes"
        );
        assert_eq!(
            index
                .get_by_path("A/known.bin")
                .expect("an already-hashed row must survive cancellation")
                .hash,
            "dddddddddddddddddddddddddddddddd"
        );
    }

    /// A digest pass that fails — an antivirus lock, a sleeping drive — must
    /// not unshare a file that was already complete. The row goes back to its
    /// content-hash id instead of being dropped.
    #[test]
    fn abandoning_a_digest_pass_restores_the_content_hash_id() {
        let mut index = LocalIndex::new();
        let mut rehashing = file(
            "A/known.bin",
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            true,
            "normal",
        );
        rehashing.id = rehash_id("A/known.bin");
        index.add_file(rehashing);

        assert!(
            index
                .abandon_hash_placeholder(&rehash_id("A/known.bin"))
                .is_none(),
            "the row is kept, so nothing is handed back to the caller"
        );
        assert_eq!(
            index.get_by_path("A/known.bin").unwrap().id,
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
        );

        // An unhashed row has nothing to fall back on and is still removed.
        let mut unhashed = file("A/new.bin", "", true, "normal");
        unhashed.id = "pending:A/new.bin".to_string();
        index.add_file(unhashed);
        assert!(
            index
                .abandon_hash_placeholder("pending:A/new.bin")
                .is_some(),
            "an unhashed row is removed and returned"
        );
        assert!(index.get_by_path("A/new.bin").is_none());
    }

    #[test]
    fn finalize_pending_hash_keeps_live_share_and_priority() {
        let mut index = LocalIndex::new();
        let mut pending = file("A/pending.bin", "", true, "normal");
        pending.id = "pending:A/pending.bin".to_string();
        index.add_file(pending);

        let _ = index.set_file_shared_by_path("A/pending.bin", false);
        assert_eq!(
            index.set_file_priority_by_path_count("A/pending.bin", "high"),
            1
        );

        let completed = file(
            "A/pending.bin",
            "cccccccccccccccccccccccccccccccc",
            true,
            "normal",
        );
        let finalized = index
            .finalize_pending_hash("pending:A/pending.bin", completed)
            .expect("pending row should still exist");

        assert!(!finalized.shared);
        assert_eq!(finalized.priority, "high");
        assert!(index.get_by_path("A/pending.bin").is_some());
        assert!(!index.get_by_path("A/pending.bin").unwrap().shared);
        assert_eq!(index.get_by_path("A/pending.bin").unwrap().priority, "high");
    }

    /// The other direction: the pending row is untouched, but the content it
    /// turns out to be was unshared or restricted under another path. The
    /// completed row's flags, which carry that, must survive the merge.
    #[test]
    fn finalize_pending_hash_keeps_what_the_hash_says() {
        let mut index = LocalIndex::new();
        let mut pending = file("B/renamed.bin", "", true, "normal");
        pending.id = "pending:B/renamed.bin".to_string();
        index.add_file(pending);

        let mut completed = file("B/renamed.bin", "dddddddddddddddddddddddddddddddd", false, "normal");
        completed.friends_only = true;
        let finalized = index
            .finalize_pending_hash("pending:B/renamed.bin", completed)
            .expect("pending row should still exist");
        assert!(!finalized.shared, "an unshared hash stays unshared under its new path");
        assert!(finalized.friends_only, "a restriction follows the content");
    }

    #[test]
    fn finalize_pending_hash_lands_on_its_own_row() {
        // `upsert_file_indexed` resolves the row through `path_map` instead of
        // scanning every stored row; with neighbours present the completed
        // identity must still land on its own path and leave the other lookups
        // intact (the pending row is swap_removed first, moving another row).
        let mut index = LocalIndex::new();
        let mut pending = file("A/second.bin", "", true, "normal");
        pending.id = "pending:A/second.bin".to_string();
        index.add_files(vec![
            file("A/first.bin", &"a".repeat(32), true, "normal"),
            pending,
            file("A/third.bin", &"b".repeat(32), true, "normal"),
        ]);

        let completed = file("A/second.bin", &"c".repeat(32), true, "normal");
        index
            .finalize_pending_hash("pending:A/second.bin", completed)
            .expect("pending row should still exist");

        assert_eq!(index.file_count(), 3);
        assert_eq!(
            index.get_by_path("A/second.bin").unwrap().hash,
            "c".repeat(32)
        );
        assert_eq!(
            index.get_by_hash(&"c".repeat(32)).unwrap().path,
            "A/second.bin"
        );
        assert_eq!(
            index.get_by_hash(&"a".repeat(32)).unwrap().path,
            "A/first.bin"
        );
        assert_eq!(
            index.get_by_hash(&"b".repeat(32)).unwrap().path,
            "A/third.bin"
        );
    }

    /// Every stored id must resolve to exactly what the linear scan
    /// `position_by_id` replaced would have found.
    fn assert_id_map_matches_scan(index: &LocalIndex) {
        for (idx, stored) in index.all_files().iter().enumerate() {
            assert!(!stored.id.is_empty(), "test rows must carry an id");
            assert_eq!(
                index.position_by_id(&stored.id),
                index
                    .all_files()
                    .iter()
                    .position(|candidate| candidate.id == stored.id),
                "id_map disagrees with a linear scan at {idx} ({})",
                stored.id
            );
        }
    }

    /// Hash completion resolves its row through `id_map` instead of scanning
    /// every row, so the map has to survive the swap_remove + push that each
    /// completion performs. A drifted map is worse than the scan it replaced:
    /// the completion would be silently lost, or land on another file's row.
    #[test]
    fn id_lookup_tracks_inserts_removals_and_finalizations() {
        let mut index = LocalIndex::new();
        let mut pending_one = file("A/one.bin", "", true, "normal");
        pending_one.id = "pending:A/one.bin".to_string();
        let mut pending_two = file("A/two.bin", "", true, "normal");
        pending_two.id = "pending:A/two.bin".to_string();
        index.add_files(vec![
            file("A/kept.bin", &"a".repeat(32), true, "normal"),
            pending_one,
            pending_two,
        ]);
        assert_id_map_matches_scan(&index);

        // Completing a row that is not last swap_removes it, moving the final
        // row into its slot — both ids have to be repointed.
        index
            .finalize_pending_hash(
                "pending:A/one.bin",
                file("A/one.bin", &"b".repeat(32), true, "normal"),
            )
            .expect("the pending row is still there");
        assert_id_map_matches_scan(&index);

        assert!(index.remove_file_by_id(&"a".repeat(32)).is_some());
        assert_id_map_matches_scan(&index);

        index
            .finalize_pending_hash(
                "pending:A/two.bin",
                file("A/two.bin", &"c".repeat(32), true, "normal"),
            )
            .expect("the second pending row outlives the removal");
        assert_id_map_matches_scan(&index);

        assert_eq!(index.file_count(), 2);
        assert_eq!(index.get_by_path("A/one.bin").unwrap().hash, "b".repeat(32));
        assert_eq!(index.get_by_path("A/two.bin").unwrap().hash, "c".repeat(32));
        assert!(
            index.remove_file_by_id("pending:A/one.bin").is_none(),
            "a consumed placeholder id must not resolve to anything"
        );
    }

    #[test]
    fn indexed_upsert_replaces_the_row_for_a_known_path() {
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file("A/one.bin", &"a".repeat(32), true, "normal"),
            file("A/two.bin", &"b".repeat(32), true, "normal"),
        ]);

        // Same path, new content hash: the `path_map` hit must replace in place
        // rather than append a second row for the same file.
        index.add_file_no_rebuild(file("A/two.bin", &"e".repeat(32), true, "normal"));

        assert_eq!(index.file_count(), 2);
        assert_eq!(index.get_by_path("A/two.bin").unwrap().hash, "e".repeat(32));
        assert!(index.get_by_hash(&"b".repeat(32)).is_none());
        assert_eq!(
            index.get_by_hash(&"e".repeat(32)).unwrap().path,
            "A/two.bin"
        );
        assert_eq!(
            index.get_by_hash(&"a".repeat(32)).unwrap().path,
            "A/one.bin"
        );
    }

    #[test]
    fn active_child_root_keeps_child_and_reports_pending_removal() {
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file(
                "/library/parent/child/kept.bin",
                "dddddddddddddddddddddddddddddddd",
                true,
                "normal",
            ),
            file("/library/parent/other/pending.bin", "", true, "normal"),
        ]);
        let active_roots = vec!["/library/parent/child".to_string()];

        let removed = index.remove_files_outside_folders(&active_roots);

        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].path, "/library/parent/other/pending.bin");
        assert!(index
            .get_by_path("/library/parent/child/kept.bin")
            .is_some());
        assert!(index
            .get_by_path("/library/parent/other/pending.bin")
            .is_none());
    }

    #[test]
    fn type_only_search_lists_matching_shared_files() {
        let mut index = LocalIndex::new();
        let mut song = file("A/track.mp3", &"1".repeat(32), true, "normal");
        song.extension = "mp3".to_string();
        song.size = 5_000;
        let mut movie = file("A/film.mkv", &"2".repeat(32), true, "normal");
        movie.extension = "mkv".to_string();
        movie.size = 50_000;
        index.add_files(vec![song, movie]);

        let audio = index.search_with_filters("", Some("Audio"), None, None, None);
        assert_eq!(audio.len(), 1);
        assert_eq!(audio[0].file.name, "track.mp3");

        let sized = index.search_with_filters("", None, Some(10_000), None, None);
        assert_eq!(sized.len(), 1);
        assert_eq!(sized[0].file.name, "film.mkv");
    }

    /// Program covers what eMule files under it on the wire: programs,
    /// archives and disc images, and nothing else.
    #[test]
    fn a_program_search_lists_programs_archives_and_disc_images() {
        let mut index = LocalIndex::new();
        let files = ["office.exe", "office.rar", "office.iso", "the office.mkv"]
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let mut f = file(&format!("A/{name}"), &format!("{i:032x}"), true, "normal");
                f.extension = name.rsplit_once('.').unwrap().1.to_string();
                f
            })
            .collect();
        index.add_files(files);
        let mut names: Vec<String> = index
            .search_with_filters("office", Some("Pro"), None, None, None)
            .into_iter()
            .map(|r| r.file.name)
            .collect();
        names.sort();
        assert_eq!(names, ["office.exe", "office.iso", "office.rar"]);
    }

    /// Words too short for the networks are looked for in the library, as
    /// whole words, rather than standing for "everything the filters allow".
    #[test]
    fn a_query_of_short_words_finds_them_in_the_library() {
        let mut index = LocalIndex::new();
        let files = ["U2 - One.mp3", "Mu2.mp3", "U2 Live TV.mp3", "Other.mp3"]
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let mut f = file(&format!("A/{name}"), &format!("{i:032x}"), true, "normal");
                f.extension = "mp3".to_string();
                f
            })
            .collect();
        index.add_files(files);
        let names = |query: &str, file_type: Option<&str>| -> Vec<String> {
            let mut names: Vec<String> = index
                .search_with_filters(query, file_type, None, None, None)
                .into_iter()
                .map(|r| r.file.name)
                .collect();
            names.sort();
            names
        };
        assert_eq!(names("U2", None), ["U2 - One.mp3", "U2 Live TV.mp3"]);
        assert_eq!(names("u2", Some("Audio")), ["U2 - One.mp3", "U2 Live TV.mp3"]);
        assert_eq!(names("u2 -tv", Some("Audio")), ["U2 - One.mp3"]);
        assert_eq!(names("U2 NOT TV", None), ["U2 - One.mp3"], "NOT leaves the word out, as - does");
        assert_eq!(names("U2 AND TV", None), ["U2 Live TV.mp3"]);
        assert!(names("U2 OR TV", None).is_empty(), "not answered as AND");
        assert_eq!(names("", Some("Audio")).len(), 4, "a filter alone still lists");
    }

    /// A name in another Unicode form of the same text is found.
    #[test]
    fn a_decomposed_or_full_width_name_is_found() {
        let mut index = LocalIndex::new();
        let files = ["Cafe\u{0301} Noir.mp3", "\u{FF2D}\u{FF55}\u{FF53}\u{FF49}\u{FF43} Box.mp3"]
            .iter()
            .enumerate()
            .map(|(i, name)| file(&format!("A/{name}"), &format!("{i:032x}"), true, "normal"))
            .collect();
        index.add_files(files);
        assert_eq!(index.search("café noir").len(), 1);
        assert_eq!(index.search("music box").len(), 1);
    }

    #[test]
    fn empty_query_without_filters_returns_nothing() {
        let mut index = LocalIndex::new();
        index.add_files(vec![file(
            "A/track.mp3",
            &"1".repeat(32),
            true,
            "normal",
        )]);
        assert!(index.search("").is_empty());
        assert!(index.search("  ").is_empty());
    }

    fn names(results: &[crate::types::SearchResult]) -> Vec<&str> {
        results.iter().map(|r| r.file.name.as_str()).collect()
    }

    #[test]
    fn local_hits_rank_whole_words_then_position_then_length() {
        let mut index = LocalIndex::new();
        index.add_files(
            [
                "A/the matrixreloaded.mkv",
                "A/old matrix film.mkv",
                "A/matrix trilogy box set.mkv",
                "A/matrix.mkv",
                "A/thematrix.mkv",
            ]
            .iter()
            .enumerate()
            .map(|(i, path)| file(path, &format!("{i:032x}"), true, "normal"))
            .collect(),
        );
        assert_eq!(
            names(&index.search("matrix")),
            vec![
                "matrix.mkv",
                "matrix trilogy box set.mkv",
                "old matrix film.mkv",
                "thematrix.mkv",
                "the matrixreloaded.mkv",
            ]
        );
    }

    #[test]
    fn local_hits_matching_more_terms_rank_first() {
        let mut index = LocalIndex::new();
        index.add_files(vec![
            file("A/alpha only.bin", &"1".repeat(32), true, "normal"),
            file("A/alpha and beta.bin", &"2".repeat(32), true, "normal"),
        ]);
        assert_eq!(
            names(&index.search("alpha OR beta")),
            vec!["alpha and beta.bin", "alpha only.bin"]
        );
    }

    /// Past the cap the best hits are kept, whatever order the library was
    /// indexed in.
    #[test]
    fn the_local_cap_keeps_the_best_hits_in_any_insertion_order() {
        let build = |reverse: bool| {
            let mut paths: Vec<String> = (0..LocalIndex::LOCAL_SEARCH_MAX + 10)
                .map(|i| format!("A/xsong{i:05}.mp3"))
                .collect();
            paths.push("A/song.mp3".to_string());
            if reverse {
                paths.reverse();
            }
            let mut index = LocalIndex::new();
            index.add_files(
                paths
                    .iter()
                    .enumerate()
                    .map(|(i, path)| file(path, &format!("{i:032x}"), true, "normal"))
                    .collect(),
            );
            index
                .search("song")
                .into_iter()
                .map(|r| r.file.path)
                .collect::<Vec<_>>()
        };
        let forward = build(false);
        assert_eq!(forward.len(), LocalIndex::LOCAL_SEARCH_MAX);
        assert_eq!(forward[0], "A/song.mp3");
        assert_eq!(forward[1], "A/xsong00000.mp3");
        assert_eq!(
            forward.last().unwrap(),
            &format!("A/xsong{:05}.mp3", LocalIndex::LOCAL_SEARCH_MAX - 2)
        );
        assert_eq!(forward, build(true));
    }
}
