//! Saving known.met: the periodic save, and the commands that answer only once
//! their change is on disk ([`CatalogCommits`]).
//!
//! One save runs at a time, and each takes its snapshot when it starts, so an
//! older snapshot never lands over a newer one. Commands arriving meanwhile
//! wait together for the next save.

use super::*;
use crate::storage::known_files::{KnownFileRecord, UnsettledLifts, NOT_WRITTEN};
use crate::storage::share_intent::{self, ExplicitMark, RecordedWrite, UnshareOrigin};

type FileHash = [u8; 16];

/// Which of a record's two sharing choices a command changes. Both are
/// handled as "restricted or not": unshared, or friends-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(in crate::network) enum ShareScope {
    Shared,
    FriendsOnly,
}

impl ShareScope {
    fn restricts(self, record: &KnownFileRecord) -> bool {
        match self {
            Self::Shared => !record.is_shared,
            Self::FriendsOnly => record.friends_only,
        }
    }

    fn set(self, record: &mut KnownFileRecord, restrict: bool) {
        match self {
            Self::Shared => record.is_shared = !restrict,
            Self::FriendsOnly => record.friends_only = restrict,
        }
    }

    fn intent_restricts(self, hash: &FileHash) -> bool {
        match self {
            Self::Shared => share_intent::unshare_origin(hash).is_some(),
            Self::FriendsOnly => share_intent::is_friends_only(hash),
        }
    }
}

/// What the share intent held before a command wrote it.
pub(in crate::network) enum PriorIntents {
    Shared(HashMap<FileHash, ExplicitMark>, u64),
    FriendsOnly(HashMap<FileHash, bool>, u64),
    /// The command's write to it failed.
    Unwritten,
}

impl From<RecordedWrite<ExplicitMark>> for PriorIntents {
    fn from(write: RecordedWrite<ExplicitMark>) -> Self {
        Self::Shared(write.prior.into_iter().collect(), write.seq)
    }
}

impl From<RecordedWrite<bool>> for PriorIntents {
    fn from(write: RecordedWrite<bool>) -> Self {
        Self::FriendsOnly(write.prior.into_iter().collect(), write.seq)
    }
}

struct ScopeChange {
    restrict: bool,
    /// The record's value when the command arrived; `None` without a record.
    was_restricted: Option<bool>,
    /// An earlier command on the same choice was still unsaved then.
    conflicted: bool,
    /// A lift nobody is waiting for any more, turned into the restriction that
    /// undoes it. Its caller has reported it as failed.
    revoked: bool,
}

struct ScopeCommit {
    scope: ShareScope,
    changes: HashMap<FileHash, ScopeChange>,
    prior: PriorIntents,
    /// Who the unshares in it are by; `None` for a friends-only change and for
    /// the network's own.
    unshare_origin: Option<UnshareOrigin>,
}

impl ScopeCommit {
    /// Whether its caller puts the Library rows of an unshare back to shared
    /// when told it failed. Only the user's own unshare does: a folder's list
    /// withholds some copies, and correcting the rows by hash would unshare
    /// the ones it offers too.
    fn puts_rows_back(&self) -> bool {
        self.unshare_origin == Some(UnshareOrigin::User)
    }

    /// Whether `change` makes `hash` more public than it was: sharing what is
    /// shared already lifts nothing.
    fn lifts(&self, hash: &FileHash, change: &ScopeChange) -> bool {
        let intent_restricted = match &self.prior {
            PriorIntents::Shared(marks, _) => {
                matches!(marks.get(hash), Some(ExplicitMark::Denied(_)))
            }
            PriorIntents::FriendsOnly(choices, _) => choices.get(hash) == Some(&true),
            PriorIntents::Unwritten => false,
        };
        !change.restrict && (change.was_restricted != Some(false) || intent_restricted)
    }
}

enum CommitKind {
    Priority { value: u8, before: HashMap<FileHash, u8> },
    Scope(ScopeCommit),
}

pub(in crate::network) enum CommitReply {
    Priority(oneshot::Sender<Result<(), String>>),
    Shared {
        tx: oneshot::Sender<Result<usize, String>>,
        count: usize,
    },
    FriendsOnly {
        tx: oneshot::Sender<Result<Vec<String>, String>>,
        /// Hashes known.met had no record for.
        unrecorded: Vec<String>,
    },
    /// The network's own change; nobody asked.
    Nobody,
}

impl CommitReply {
    /// The caller has stopped waiting, and so reported a failure.
    fn is_closed(&self) -> bool {
        match self {
            Self::Priority(tx) => tx.is_closed(),
            Self::Shared { tx, .. } => tx.is_closed(),
            Self::FriendsOnly { tx, .. } => tx.is_closed(),
            Self::Nobody => false,
        }
    }

    /// `written` is false for a save known.met declined (it is not loaded
    /// yet, or unreadable past a prefix): the change holds in memory, and the
    /// friends-only caller keeps its pending intents for every hash. What
    /// would be lost is reported as failed instead
    /// ([`CatalogCommit::lost_if_unsaved`]). Returns whether the caller was
    /// still there to hear it.
    fn saved(self, written: bool, kind: &CommitKind) -> bool {
        match self {
            Self::Priority(tx) => tx.send(Ok(())).is_ok(),
            Self::Shared { tx, count } => tx.send(Ok(count)).is_ok(),
            Self::FriendsOnly { tx, unrecorded } => {
                let unsaved = match kind {
                    CommitKind::Scope(commit) if !written => {
                        commit.changes.keys().map(hex::encode).collect()
                    }
                    _ => unrecorded,
                };
                tx.send(Ok(unsaved)).is_ok()
            }
            Self::Nobody => true,
        }
    }

    fn failed(self, error: &str) {
        match self {
            Self::Priority(tx) => {
                let _ = tx.send(Err(format!("Failed to persist upload priority: {error}")));
            }
            Self::Shared { tx, .. } => {
                let _ = tx.send(Err(format!("Failed to persist file sharing state: {error}")));
            }
            Self::FriendsOnly { tx, .. } => {
                let _ = tx.send(Err(format!("Failed to persist file share scope: {error}")));
            }
            Self::Nobody => {}
        }
    }
}

struct CatalogCommit {
    kind: CommitKind,
    reply: CommitReply,
}

impl CatalogCommit {
    fn change(&self, scope: ShareScope, hash: &FileHash) -> Option<&ScopeChange> {
        match &self.kind {
            CommitKind::Scope(commit) if commit.scope == scope => commit.changes.get(hash),
            _ => None,
        }
    }

    /// Whether the next start would undo this if known.met is not written: a
    /// priority is kept nowhere else, and a record that still says unshared or
    /// friends-only puts that back over the share intent. A restriction stands
    /// in the share intent.
    fn lost_if_unsaved(&self) -> bool {
        match &self.kind {
            CommitKind::Priority { .. } => true,
            CommitKind::Scope(commit) => {
                commit.changes.iter().any(|(hash, change)| commit.lifts(hash, change))
            }
        }
    }

    /// The files this restricts.
    fn restrictions(&self) -> HashSet<(ShareScope, FileHash)> {
        match &self.kind {
            CommitKind::Priority { .. } => HashSet::new(),
            CommitKind::Scope(commit) => commit
                .changes
                .iter()
                .filter(|(_, change)| change.restrict)
                .map(|(hash, _)| (commit.scope, *hash))
                .collect(),
        }
    }

    /// An earlier command's lift of `hash` is on disk, so that is what this
    /// one goes back to if it fails.
    fn build_on_lift(&mut self, scope: ShareScope, hash: &FileHash) {
        let CommitKind::Scope(commit) = &mut self.kind else {
            return;
        };
        if commit.scope != scope {
            return;
        }
        let Some(change) = commit.changes.get_mut(hash) else {
            return;
        };
        change.was_restricted = Some(false);
        change.conflicted = false;
        match &mut commit.prior {
            PriorIntents::Shared(marks, _) => {
                marks.insert(*hash, ExplicitMark::Allowed);
            }
            PriorIntents::FriendsOnly(choices, _) => {
                choices.insert(*hash, false);
            }
            PriorIntents::Unwritten => {}
        }
    }
}

enum IntentRestore {
    Shared(Vec<(FileHash, ExplicitMark)>, u64),
    FriendsOnly(Vec<(FileHash, bool)>, u64),
}

impl IntentRestore {
    fn hashes(&self) -> Vec<(ShareScope, FileHash)> {
        match self {
            Self::Shared(marks, _) => {
                marks.iter().map(|(hash, _)| (ShareScope::Shared, *hash)).collect()
            }
            Self::FriendsOnly(choices, _) => {
                choices.iter().map(|(hash, _)| (ShareScope::FriendsOnly, *hash)).collect()
            }
        }
    }

    /// The hashes left as they are: written since, or not saved. Blocking.
    fn apply(self, store: &share_intent::ShareIntentStore) -> HashSet<(ShareScope, FileHash)> {
        let (scope, (kept, error)) = match self {
            Self::Shared(marks, seq) => {
                (ShareScope::Shared, store.restore_explicit_batch(&marks, seq))
            }
            Self::FriendsOnly(choices, seq) => {
                (ShareScope::FriendsOnly, store.restore_friends_only_batch(&choices, seq))
            }
        };
        if let Some(error) = error {
            error!("Could not save the share intent after a failed known.met save: {error}");
        }
        kept.into_iter().map(|hash| (scope, hash)).collect()
    }
}

/// Undo intents off the runtime. Returns those that were not undone.
fn restore_intents(restores: Vec<IntentRestore>) -> HashSet<(ShareScope, FileHash)> {
    match share_intent::global() {
        Ok(store) => restores.into_iter().flat_map(|restore| restore.apply(&store)).collect(),
        Err(_) => restores.iter().flat_map(IntentRestore::hashes).collect(),
    }
}

/// Restrict or lift `hash` in a catalog. Returns whether that changed it.
fn set_record(known_files: &mut KnownFileList, scope: ShareScope, hash: &FileHash, restrict: bool) -> bool {
    let differs = known_files
        .find_by_hash(hash)
        .is_some_and(|record| scope.restricts(record) != restrict);
    if differs {
        if let Some(record) = known_files.find_by_hash_mut(hash) {
            scope.set(record, restrict);
        }
    }
    differs
}

/// Which of `lifts` the share intent restricts all the same: something other
/// than a command did so since, such as a download completing under a category
/// that keeps it back. Blocking: a writer holds the store across its fsync.
fn restricted_by_intent(lifts: Vec<(ShareScope, FileHash)>) -> HashSet<(ShareScope, FileHash)> {
    lifts
        .into_iter()
        .filter(|(scope, hash)| scope.intent_restricts(hash))
        .collect()
}

/// What a save has to do on the blocking pool before it writes its snapshot.
pub(in crate::network) struct SavePlan {
    lifts: Vec<(ShareScope, FileHash)>,
    /// Intents of the lifts revoked since they were asked for.
    restores: Vec<IntentRestore>,
}

impl SavePlan {
    /// Blocking. The intents first, so that a crash after the save finds the
    /// revoked lifts withheld by both files.
    pub(in crate::network) fn prepare(self, snapshot: &mut KnownFileList) {
        if !self.restores.is_empty() {
            restore_intents(self.restores);
        }
        for (scope, hash) in &self.lifts {
            set_record(snapshot, *scope, hash, false);
        }
    }
}

/// Commands whose change is not on disk yet, in the order they arrived.
///
/// A restriction (unshare, friends-only) and a priority take effect in the
/// live catalog at once. A lift is only written into the snapshot being saved,
/// and reaches the live catalog when that save has landed, so a restriction
/// is never lifted before the lift is durable. The share intent is written by
/// the command before it gets here, for both directions: at startup every
/// unshared or restricted record is folded back into it, and it outranks a
/// record that says otherwise, so a crash between the two files leaves
/// whichever is more private in effect.
///
/// When a save fails each record goes back only where no later command has
/// touched the same choice; that command then decides it. A restriction made
/// while an earlier command was unsaved stays even if its own save fails.
///
/// A lift whose caller gave up waiting has been reported as failed, so it is
/// revoked rather than saved, or restricted again if the save beat it.
///
/// The Library rows already show a lift as done. What must stay off the open
/// network regardless is kept on the catalog ([`UnsettledLifts`]), which every
/// publish and upload gate reads.
#[derive(Default)]
pub(in crate::network) struct CatalogCommits {
    queued: Vec<CatalogCommit>,
    in_flight: Vec<CatalogCommit>,
    /// Lifts that failed, until their Library rows are seen to be back.
    failed: HashSet<(ShareScope, FileHash)>,
    /// The user's unshares that stand though they were reported as failed, and
    /// since when: the caller puts its Library rows back to shared, which the
    /// next reconcile that sees it corrects.
    standing_unshares: HashMap<FileHash, std::time::Instant>,
    reconcile_due: bool,
    /// Since when commands have waited for known.met to be loaded.
    waiting_for_catalog: Option<std::time::Instant>,
}

/// How long commands wait at startup for known.met to be loaded, before which
/// no save can take them. Half of what their callers wait for an answer
/// (`CMD_REPLY_TIMEOUT`), which leaves time for the save.
const CATALOG_LOAD_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a [`CatalogCommits::standing_unshares`] entry waits for its rows
/// to be put back, which the caller does as soon as it has given up.
const STANDING_UNSHARE_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

impl CatalogCommits {
    pub(in crate::network) fn has_queued(&self) -> bool {
        !self.queued.is_empty()
    }

    /// Whether the waiting commands should wait on for `known_path` to be
    /// loaded, rather than have their save declined.
    fn await_catalog(&mut self, known_files: &KnownFileList, known_path: &std::path::Path) -> bool {
        if self.queued.is_empty()
            || known_files.was_read_in_full()
            || matches!(known_path.try_exists(), Ok(false))
        {
            return false;
        }
        self.waiting_for_catalog
            .get_or_insert_with(std::time::Instant::now)
            .elapsed()
            < CATALOG_LOAD_WAIT
    }

    /// Whether what is published has to be reconciled after a change that did
    /// not come about. Asked once.
    pub(in crate::network) fn take_reconcile_due(&mut self) -> bool {
        std::mem::take(&mut self.reconcile_due)
    }

    pub(in crate::network) fn has_standing_unshares(&self) -> bool {
        !self.standing_unshares.is_empty()
    }

    /// The standing unshares to correct the Library rows of, given the hashes
    /// whose rows say shared.
    pub(in crate::network) fn take_standing_unshares(
        &mut self,
        known_files: &KnownFileList,
        shared_rows: &HashSet<FileHash>,
    ) -> HashSet<FileHash> {
        let mut due = HashSet::new();
        self.standing_unshares.retain(|hash, since| {
            if shared_rows.contains(hash) {
                if known_files.is_denied(hash) {
                    due.insert(*hash);
                }
                return false;
            }
            since.elapsed() < STANDING_UNSHARE_WAIT
        });
        due
    }

    pub(in crate::network) fn has_failed_lifts(&self) -> bool {
        !self.failed.is_empty()
    }

    /// Stop withholding failed lifts whose Library rows no longer say public.
    /// `public` are the hashes of those that do.
    pub(in crate::network) fn forget_reverted_lifts(
        &mut self,
        known_files: &mut KnownFileList,
        public: &HashSet<FileHash>,
    ) {
        self.failed.retain(|(_, hash)| public.contains(hash));
        self.publish_unsettled(known_files);
    }

    /// Bring the catalog's [`UnsettledLifts`] up to date.
    fn publish_unsettled(&self, known_files: &mut KnownFileList) {
        let mut lifts = UnsettledLifts {
            failed: self.failed.iter().map(|(_, hash)| *hash).collect(),
            ..Default::default()
        };
        for commit in self.in_flight.iter().chain(&self.queued) {
            let CommitKind::Scope(commit) = &commit.kind else {
                continue;
            };
            let unsettled = match commit.scope {
                ShareScope::Shared => &mut lifts.shared,
                ShareScope::FriendsOnly => &mut lifts.friends_only,
            };
            for (hash, change) in &commit.changes {
                if change.restrict {
                    unsettled.remove(hash);
                } else if commit.lifts(hash, change) {
                    unsettled.insert(*hash);
                }
            }
        }
        known_files.set_unsettled_lifts(lifts);
    }

    pub(in crate::network) fn commit_priority(
        &mut self,
        known_files: &mut KnownFileList,
        hashes: &[FileHash],
        value: u8,
        tx: oneshot::Sender<Result<(), String>>,
    ) {
        let mut before = HashMap::new();
        for hash in hashes {
            if let Some(record) = known_files.find_by_hash_mut(hash) {
                before.entry(*hash).or_insert(record.upload_priority);
                record.upload_priority = value;
            }
        }
        if before.is_empty() {
            let _ = tx.send(Ok(()));
            return;
        }
        known_files.mark_dirty();
        self.queued.push(CatalogCommit {
            kind: CommitKind::Priority { value, before },
            reply: CommitReply::Priority(tx),
        });
    }

    /// `wanted` says of each hash whether it is to be restricted.
    pub(in crate::network) fn commit_scope(
        &mut self,
        known_files: &mut KnownFileList,
        scope: ShareScope,
        wanted: &HashMap<FileHash, bool>,
        prior: PriorIntents,
        unshare_origin: Option<UnshareOrigin>,
        reply: CommitReply,
    ) {
        let mut changes = HashMap::with_capacity(wanted.len());
        for (hash, restrict) in wanted {
            // Over an unsaved lift the choice still counts as restricted, even
            // where a reconcile has read the lift from the share intent.
            let unsettled = known_files.unsettled_lifts();
            let lifting = match scope {
                ShareScope::Shared => unsettled.shared.contains(hash),
                ShareScope::FriendsOnly => unsettled.friends_only.contains(hash),
            };
            let was_restricted = known_files
                .find_by_hash(hash)
                .map(|record| lifting || scope.restricts(record));
            if *restrict {
                set_record(known_files, scope, hash, true);
            } else if scope == ShareScope::Shared {
                // Shared anew: its rows are not to be corrected any more.
                self.standing_unshares.remove(hash);
            }
            let conflicted = self
                .in_flight
                .iter()
                .chain(&self.queued)
                .any(|earlier| earlier.change(scope, hash).is_some());
            changes.insert(
                *hash,
                ScopeChange {
                    restrict: *restrict,
                    was_restricted,
                    conflicted,
                    revoked: false,
                },
            );
        }
        known_files.mark_dirty();
        self.queued.push(CatalogCommit {
            kind: CommitKind::Scope(ScopeCommit { scope, changes, prior, unshare_origin }),
            reply,
        });
        self.publish_unsettled(known_files);
    }

    /// Hand every waiting command to the save about to start, whose snapshot
    /// is to be taken after this. Lifts whose caller is gone are revoked.
    pub(in crate::network) fn begin_save(&mut self, known_files: &mut KnownFileList) -> SavePlan {
        self.in_flight.append(&mut self.queued);
        let mut revoked = Vec::new();
        for commit in self.in_flight.iter_mut().filter(|commit| commit.reply.is_closed()) {
            let CommitKind::Scope(commit) = &mut commit.kind else {
                continue;
            };
            let lifted: Vec<FileHash> = commit
                .changes
                .iter()
                .filter(|(hash, change)| commit.lifts(hash, change))
                .map(|(hash, _)| *hash)
                .collect();
            for hash in lifted {
                if let Some(change) = commit.changes.get_mut(&hash) {
                    change.restrict = true;
                    change.revoked = true;
                }
                revoked.push((commit.scope, hash));
            }
        }
        if !revoked.is_empty() {
            info!("Undoing {} share change(s) whose caller stopped waiting", revoked.len());
            let mut changed = false;
            for (scope, hash) in &revoked {
                changed |= set_record(known_files, *scope, hash, true);
            }
            if changed {
                known_files.mark_dirty();
            }
            self.failed.extend(revoked);
        }
        self.publish_unsettled(known_files);
        SavePlan {
            lifts: self.landing_lifts(),
            restores: self.restores(|_, _, change| change.revoked),
        }
    }

    /// The lifts of the save in flight that no later command in it takes back.
    fn landing_lifts(&self) -> Vec<(ShareScope, FileHash)> {
        let mut last: HashMap<(ShareScope, FileHash), bool> = HashMap::new();
        for commit in &self.in_flight {
            if let CommitKind::Scope(commit) = &commit.kind {
                for (hash, change) in &commit.changes {
                    last.insert((commit.scope, *hash), change.restrict);
                }
            }
        }
        last.into_iter()
            .filter(|(_, restrict)| !restrict)
            .map(|(key, _)| key)
            .collect()
    }

    /// The save landed (or was declined, `!written`). `restricted` are the
    /// lifts the share intent restricts again ([`restricted_by_intent`]).
    /// A declined save fails the commands it would lose
    /// ([`CatalogCommit::lost_if_unsaved`]), whose intents
    /// [`Self::declined_restores`] puts back.
    pub(in crate::network) fn settle_saved(
        &mut self,
        known_files: &mut KnownFileList,
        written: bool,
        restricted: &HashSet<(ShareScope, FileHash)>,
    ) {
        if written {
            self.settle_standing(known_files, true, restricted);
            return;
        }
        // One at a time, with those after it waiting as later commands do.
        let declined = self.in_flight.len();
        let mut all = std::mem::take(&mut self.in_flight);
        all.append(&mut self.queued);
        self.queued = all;
        for _ in 0..declined {
            let commit = self.queued.remove(0);
            let lost = commit.lost_if_unsaved();
            // A restriction in it stands, as the share intent has it.
            let kept = commit.restrictions();
            self.in_flight.push(commit);
            if lost {
                self.settle_failed(known_files, &kept, NOT_WRITTEN);
            } else {
                self.settle_standing(known_files, false, restricted);
            }
        }
    }

    /// [`Self::settle_saved`] for commands whose change stands.
    fn settle_standing(
        &mut self,
        known_files: &mut KnownFileList,
        written: bool,
        restricted: &HashSet<(ShareScope, FileHash)>,
    ) {
        let mut done = VecDeque::from(std::mem::take(&mut self.in_flight));
        let mut differs_from_disk = false;
        while let Some(CatalogCommit { kind, reply }) = done.pop_front() {
            let heard = reply.saved(written, &kind);
            let CommitKind::Scope(commit) = kind else {
                continue;
            };
            let scope = commit.scope;
            let mut owed = HashMap::new();
            for (hash, change) in &commit.changes {
                let mut touched_later = false;
                let mut restricted_later = false;
                for later in done.iter().chain(&self.queued) {
                    if let Some(later) = later.change(scope, hash) {
                        touched_later = true;
                        restricted_later |= later.restrict;
                    }
                }
                if change.revoked {
                    self.reconcile_due = true;
                    if !touched_later {
                        differs_from_disk |= set_record(known_files, scope, hash, true);
                    }
                    continue;
                }
                if change.restrict {
                    if !heard && !touched_later && commit.puts_rows_back() {
                        self.standing_unshares.insert(*hash, std::time::Instant::now());
                        self.reconcile_due = true;
                    }
                    continue;
                }
                if restricted_later {
                    continue;
                }
                if !heard && commit.lifts(hash, change) {
                    // Saved, but its caller has reported it as failed. A later
                    // command decides instead where there is one.
                    if !touched_later {
                        set_record(known_files, scope, hash, true);
                        self.failed.insert((scope, *hash));
                        owed.insert(
                            *hash,
                            ScopeChange {
                                restrict: true,
                                was_restricted: Some(true),
                                conflicted: change.conflicted,
                                revoked: true,
                            },
                        );
                    }
                    continue;
                }
                if restricted.contains(&(scope, *hash)) {
                    differs_from_disk = true;
                    continue;
                }
                for later in done.iter_mut().chain(self.queued.iter_mut()) {
                    later.build_on_lift(scope, hash);
                }
                self.failed.remove(&(scope, *hash));
                set_record(known_files, scope, hash, false);
            }
            if !owed.is_empty() {
                differs_from_disk = true;
                self.queued.push(CatalogCommit {
                    kind: CommitKind::Scope(ScopeCommit {
                        scope,
                        changes: owed,
                        prior: commit.prior,
                        unshare_origin: None,
                    }),
                    reply: CommitReply::Nobody,
                });
            }
        }
        if differs_from_disk {
            known_files.mark_dirty();
        }
        self.publish_unsettled(known_files);
    }

    /// The share-intent entries to undo once the save in flight has failed.
    fn intent_restores(&self) -> Vec<IntentRestore> {
        self.restores(|_, _, change| !change.revoked && !(change.restrict && change.conflicted))
    }

    /// The share-intent entries to undo once the save in flight was declined:
    /// those of the lifts it fails.
    fn declined_restores(&self) -> Vec<IntentRestore> {
        self.restores(|commit, hash, change| commit.lifts(hash, change))
    }

    /// What the intents of the `chosen` changes in flight go back to, where no
    /// later command has touched them.
    fn restores(
        &self,
        chosen: impl Fn(&ScopeCommit, &FileHash, &ScopeChange) -> bool,
    ) -> Vec<IntentRestore> {
        let mut restores = Vec::new();
        for (at, commit) in self.in_flight.iter().enumerate() {
            let CommitKind::Scope(commit) = &commit.kind else {
                continue;
            };
            let undone = commit.changes.iter().filter(|&(hash, change)| {
                chosen(commit, hash, change)
                    && !self.in_flight[at + 1..]
                        .iter()
                        .chain(&self.queued)
                        .any(|later| later.change(commit.scope, hash).is_some())
            });
            // A failed lift made over an unsaved command ends restricted: what
            // the intent held then was that command's, not something durable.
            match &commit.prior {
                PriorIntents::Shared(marks, seq) => {
                    let marks: Vec<_> = undone
                        .filter_map(|(hash, change)| {
                            let mark = *marks.get(hash)?;
                            let mark = match mark {
                                ExplicitMark::Denied(_) => mark,
                                _ if change.conflicted => {
                                    ExplicitMark::Denied(share_intent::UnshareOrigin::Unknown)
                                }
                                _ => mark,
                            };
                            Some((*hash, mark))
                        })
                        .collect();
                    if !marks.is_empty() {
                        restores.push(IntentRestore::Shared(marks, *seq));
                    }
                }
                PriorIntents::FriendsOnly(choices, seq) => {
                    let choices: Vec<_> = undone
                        .filter_map(|(hash, change)| {
                            Some((*hash, *choices.get(hash)? || change.conflicted))
                        })
                        .collect();
                    if !choices.is_empty() {
                        restores.push(IntentRestore::FriendsOnly(choices, *seq));
                    }
                }
                PriorIntents::Unwritten => {}
            }
        }
        restores
    }

    /// The save failed. `kept` are the intents [`restore_intents`] left alone;
    /// a restriction that stands there stands on the record too.
    fn settle_failed(
        &mut self,
        known_files: &mut KnownFileList,
        kept: &HashSet<(ShareScope, FileHash)>,
        error: &str,
    ) {
        let mut done = VecDeque::from(std::mem::take(&mut self.in_flight));
        let mut changed = false;
        while let Some(CatalogCommit { kind, reply }) = done.pop_front() {
            match &kind {
                CommitKind::Priority { value, before } => {
                    for (hash, old) in before {
                        // A later command failing too then goes back past
                        // this one, to a value that was saved.
                        let later = done.iter_mut().chain(self.queued.iter_mut()).find_map(|later| {
                            match &mut later.kind {
                                CommitKind::Priority { before, .. } => before.get_mut(hash),
                                CommitKind::Scope(_) => None,
                            }
                        });
                        if let Some(later_before) = later {
                            *later_before = *old;
                            continue;
                        }
                        if let Some(record) = known_files.find_by_hash_mut(hash) {
                            if record.upload_priority == *value {
                                record.upload_priority = *old;
                                changed = true;
                            }
                        }
                    }
                }
                CommitKind::Scope(commit) => {
                    let scope = commit.scope;
                    self.reconcile_due = true;
                    for (hash, change) in &commit.changes {
                        let touched_later = done
                            .iter()
                            .chain(&self.queued)
                            .any(|later| later.change(scope, hash).is_some());
                        if touched_later {
                            continue;
                        }
                        let restrict = if change.revoked {
                            true
                        } else if change.restrict {
                            if change.conflicted
                                || change.was_restricted != Some(false)
                                || kept.contains(&(scope, *hash))
                            {
                                if commit.puts_rows_back() {
                                    self.standing_unshares.insert(*hash, std::time::Instant::now());
                                }
                                continue;
                            }
                            false
                        } else {
                            // Not applied here yet, but a reconcile may have
                            // read it from the share intent.
                            if !commit.lifts(hash, change) {
                                continue;
                            }
                            self.failed.insert((scope, *hash));
                            change.was_restricted != Some(false)
                        };
                        changed |= set_record(known_files, scope, hash, restrict);
                    }
                }
            }
            reply.failed(error);
        }
        if changed {
            known_files.mark_dirty();
        }
        self.publish_unsettled(known_files);
    }

    /// Fail the save in flight without waiting for the share intent to be put
    /// back: its lifts are restricted again, and its restrictions stay.
    pub(in crate::network) fn fail_in_flight(&mut self, known_files: &mut KnownFileList, error: &str) {
        let mut all: HashSet<(ShareScope, FileHash)> = HashSet::new();
        for commit in &self.in_flight {
            if let CommitKind::Scope(commit) = &commit.kind {
                all.extend(commit.changes.keys().map(|hash| (commit.scope, *hash)));
            }
        }
        self.settle_failed(known_files, &all, error);
    }

    /// Answer everything still waiting once no save can cover it any more.
    /// The share intent keeps what each command wrote: whichever of it and
    /// known.met is more private wins at the next launch.
    pub(in crate::network) fn abandon(&mut self) {
        for commit in self.in_flight.drain(..).chain(self.queued.drain(..)) {
            commit.reply.failed("Ember closed before the change was saved");
        }
    }
}

/// Take in the outcome of a save: the dirty flag, and the commands it covered.
pub(in crate::network) async fn finish_known_met_save(
    commits: &mut CatalogCommits,
    known_files: &mut KnownFileList,
    result: KnownMetSaveResult,
) {
    match result.result {
        Ok(written) => {
            if written {
                known_files.mark_saved_if_generation(result.generation);
            } else {
                known_files.mark_save_failed();
                warn!("known.met save was declined; will retry");
                let restores = commits.declined_restores();
                if !restores.is_empty() {
                    let _ = tokio::task::spawn_blocking(move || restore_intents(restores)).await;
                }
            }
            let lifts = commits.landing_lifts();
            let restricted = if lifts.is_empty() {
                HashSet::new()
            } else {
                let all: HashSet<_> = lifts.iter().copied().collect();
                tokio::task::spawn_blocking(move || restricted_by_intent(lifts))
                    .await
                    .unwrap_or(all)
            };
            commits.settle_saved(known_files, written, &restricted);
        }
        Err(e) => {
            known_files.mark_save_failed();
            error!("Failed to save known.met: {e}");
            let restores = commits.intent_restores();
            let kept = if restores.is_empty() {
                HashSet::new()
            } else {
                let all: HashSet<_> = restores.iter().flat_map(IntentRestore::hashes).collect();
                tokio::task::spawn_blocking(move || restore_intents(restores))
                    .await
                    .unwrap_or(all)
            };
            commits.settle_failed(known_files, &kept, &e.to_string());
        }
    }
}

/// Saves of known.met that failed in a row.
static FAILED_SAVES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Whether the last two saves failed, for a page that was not there to hear it.
pub(crate) fn library_save_failing() -> bool {
    FAILED_SAVES.load(std::sync::atomic::Ordering::Relaxed) >= 2
}

/// Whether the user is to be told, given one more save's outcome: at the second
/// failure in a row, and not again until one has worked. One alone is usually a
/// backup tool or antivirus holding the file.
fn save_failure_is_news(failed_before: &std::sync::atomic::AtomicU32, failed: bool) -> bool {
    use std::sync::atomic::Ordering;
    if failed {
        failed_before.fetch_add(1, Ordering::Relaxed) == 1
    } else {
        failed_before.store(0, Ordering::Relaxed);
        false
    }
}

/// A save reported back. Commands that arrived while it ran are picked up by
/// the next one, which the loop starts on its next pass.
pub(in crate::network) async fn on_known_met_save_result(
    result: KnownMetSaveResult,
    state: &mut NetworkState,
    known_files: &mut KnownFileList,
    shared_friends_only_hashes: &upload_server::SharedFriendsOnlyHashes,
    known_met_save_in_flight: &mut bool,
    known_met_save_started_at: &mut Option<tokio::time::Instant>,
    app_handle: &crate::host::AppHandle,
) {
    *known_met_save_in_flight = false;
    *known_met_save_started_at = None;
    if save_failure_is_news(&FAILED_SAVES, result.result.is_err()) {
        let _ = app_handle.emit("library-save-failing", ());
    }
    if matches!(result.result, Ok(true)) {
        // After the records that took counts over, so a crash finds them in one
        // of the two.
        let data_dir = state.data_dir.clone();
        tokio::task::spawn_blocking(move || crate::storage::early_uploads::save(&data_dir));
    }
    let covered_commands = !state.catalog_commits.in_flight.is_empty();
    finish_known_met_save(&mut state.catalog_commits, known_files, result).await;
    if covered_commands {
        sync_shared_friends_only_hashes(shared_friends_only_hashes, known_files);
    }
}

/// Start a background save of a dirty catalog, unless one is running or the
/// lock is held. Also run as soon as a save finishes when
/// `known_met_save_soon` asks for it, and whenever commands are waiting: those
/// are saved even where the periodic save would not be tried, since they are
/// owed an answer.
pub(in crate::network) fn start_known_met_save(
    state: &mut NetworkState,
    known_files: &mut KnownFileList,
    known_met_save_in_flight: &mut bool,
    known_met_save_result_tx: &mpsc::UnboundedSender<KnownMetSaveResult>,
    known_met_save_started_at: &mut Option<tokio::time::Instant>,
) {
    // `is_authoritative` gates the attempt because the periodic interval's
    // first tick fires immediately, roughly half a second before the
    // deferred known.met load lands. Without it every launch spent a
    // blocking task and the save lock on a write `save` then refused,
    // and reported the refusal back as `Ok(false)` — indistinguishable
    // from a genuine known_paths.dat durability failure, so the result arm
    // logged "save completed but companion was not durable" immediately
    // after `save` had logged that it skipped. Nothing was lost either way
    // (the catalog stays dirty and the next tick, by which time the load
    // has landed, writes it), but the pair of contradictory warnings
    // described a failure that never happened. The `|| !exists` arm
    // mirrors `save`'s own condition, which refuses only when *both* hold.
    // Gating on `is_authoritative` alone would also block a genuine first
    // run — where there is no catalog on disk to protect and `save` would
    // have written happily — and because `authoritative` is only ever set
    // by the deferred load's absorb, a panic in that task would then skip
    // every periodic save for the rest of the session.
    if *known_met_save_in_flight {
        return;
    }
    // Declined now, a command would be answered as failed that the same save
    // a moment later takes. The loop asks again on every pass.
    if state.catalog_commits.await_catalog(known_files, &state.data_dir.join("known.met")) {
        return;
    }
    if !state.catalog_commits.has_queued()
        && (!known_files.is_dirty()
            || !(known_files.is_authoritative() || !state.data_dir.join("known.met").exists()))
    {
        return;
    }
    // Other writers hold this across their fsync. The catalog stays dirty, so
    // a skipped tick is just a save two minutes later, where waiting here
    // stalled the whole event loop behind someone else's disk.
    let Ok(ownership) = state.known_met_save_lock.clone().try_lock_owned() else {
        debug!("known.met save lock busy; deferring the save");
        return;
    };
    state.known_met_save_soon = false;
    let known_path = state.data_dir.join("known.met");
    let plan = state.catalog_commits.begin_save(known_files);
    let generation = known_files.dirty_generation();
    let mut snapshot = known_files.snapshot();
    ed2k::upload::publish_known_records(&state.known_records_shared, known_files);
    let tx = known_met_save_result_tx.clone();
    *known_met_save_in_flight = true;
    *known_met_save_started_at = Some(tokio::time::Instant::now());
    tokio::spawn(async move {
        // Whether known.met was written, and whether its companion
        // known_paths.dat was too.
        let saved = tokio::task::spawn_blocking(move || -> anyhow::Result<(bool, bool)> {
            let _ownership = ownership;
            plan.prepare(&mut snapshot);
            let written = snapshot.save_reporting(&known_path)?;
            Ok((written, !snapshot.is_dirty()))
        })
        .await
        .map_err(|e| anyhow::anyhow!("known.met save task failed: {e}"))
        .and_then(|r| r);
        // The commands are saved once known.met is. The catalog stays dirty
        // until both are: no generation it reaches is this one.
        let generation = if matches!(saved, Ok((_, true))) { generation } else { u64::MAX };
        let result = saved.map(|(written, _)| written);
        let _ = tx.send(KnownMetSaveResult { generation, result });
    });
}

#[allow(clippy::too_many_arguments)]
pub(in crate::network) async fn on_known_met_save_tick(
    state: &mut NetworkState,
    known_files: &mut KnownFileList,
    aich_set_rx: &mut mpsc::Receiver<ed2k::aich::AICHRecoveryHashSet>,
    known2_in_flight_len: &mut usize,
    known2_save_in_flight: &mut bool,
    known2_save_started_at: &mut Option<tokio::time::Instant>,
    known_met_save_in_flight: &mut bool,
    known_met_save_result_tx: &mpsc::UnboundedSender<KnownMetSaveResult>,
    known_met_save_started_at: &mut Option<tokio::time::Instant>,
    periodic_save_result_tx: &mpsc::UnboundedSender<PeriodicSaveResult>,
) {
    if *known_met_save_in_flight
        && known_met_save_started_at
            .is_some_and(|started| started.elapsed() > std::time::Duration::from_secs(300))
    {
        warn!(
            "known.met save exceeded watchdog timeout; retaining serialized ownership and suppressing overlapping retries"
        );
    }
    sync_ember_publish_to_known(
        &state.ember_source_publish_unix,
        &state.ember_keyword_publish_unix,
        known_files,
    );
    start_known_met_save(
        state,
        known_files,
        known_met_save_in_flight,
        known_met_save_result_tx,
        known_met_save_started_at,
    );
    while let Ok(hs) = aich_set_rx.try_recv() {
        // Only the not-yet-appended queue is bounded; the file is not. A
        // queue this deep means appends keep failing, and refusing (rather
        // than evicting) keeps the sets that are already waiting.
        if state.pending_known2_sets.len() >= MAX_AICH_HASH_SETS {
            warn!(
                "known2_64.met append queue at cap ({}), dropping new set for root {}",
                MAX_AICH_HASH_SETS,
                hex::encode(hs.root_hash),
            );
            continue;
        }
        state.pending_known2_sets.push(hs);
    }
    // Appends only what is new. Until the deferred load has indexed the file
    // there is no store to append to, and the sets simply wait.
    if !state.pending_known2_sets.is_empty()
        && !*known2_save_in_flight
        && ed2k::aich::known2_store().read().is_some()
    {
        let hash_sets = state.pending_known2_sets.clone();
        *known2_in_flight_len = hash_sets.len();
        let tx = periodic_save_result_tx.clone();
        *known2_save_in_flight = true;
        *known2_save_started_at = Some(tokio::time::Instant::now());
        tokio::spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                ed2k::aich::append_known2_sets(&hash_sets)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| format!("known2_64.met save task failed: {e}"))
            .and_then(|r| r);
            let _ = tx.send(PeriodicSaveResult {
                job: PeriodicSaveJob::Known2,
                result,
            });
        });
    }

    // Visibility for the other AICH cache. Same eviction-is-
    // unsafe argument applies, so we surface a soft warning
    // instead of silently dropping entries — operators
    // running pathological libraries will see the log and
    // can intervene (split shares, increase the cap).
    if state.aich_root_map.len() >= MAX_AICH_ROOT_MAP_SOFT_CAP {
        warn!(
            "aich_root_map size {} above soft cap {}; \
             consider trimming the file library",
            state.aich_root_map.len(),
            MAX_AICH_ROOT_MAP_SOFT_CAP,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: FileHash = [0xA1; 16];
    const B: FileHash = [0xB2; 16];

    fn catalog() -> KnownFileList {
        let mut known = KnownFileList::new();
        for hash in [A, B] {
            known.add_or_update(KnownFileRecord {
                file_hash: hash,
                part_hashes: Vec::new(),
                file_name: hex::encode(hash),
                file_size: 4,
                file_path: format!("C:/Library/{}", hex::encode(hash)),
                aich_hash: String::new(),
                ember_file_hash: String::new(),
                modified_at: 1,
                all_time_transferred: 0,
                all_time_requested: 0,
                all_time_accepted: 0,
                upload_priority: 1,
                last_publish_src: 0,
                last_shared: 0,
                is_shared: true,
                friends_only: false,
                complete_sources: 0,
                last_ember_source_publish: 0,
                last_ember_keyword_publish: 0,
                media: None,
                media_scanned: false,
            });
        }
        known
    }

    fn priority(known: &KnownFileList, hash: FileHash) -> u8 {
        known.find_by_hash(&hash).unwrap().upload_priority
    }

    fn shared(known: &KnownFileList, hash: FileHash) -> bool {
        known.find_by_hash(&hash).unwrap().is_shared
    }

    fn set_priority(
        commits: &mut CatalogCommits,
        known: &mut KnownFileList,
        hashes: &[FileHash],
        value: u8,
    ) -> oneshot::Receiver<Result<(), String>> {
        let (tx, rx) = oneshot::channel();
        commits.commit_priority(known, hashes, value, tx);
        rx
    }

    fn set_shared(
        commits: &mut CatalogCommits,
        known: &mut KnownFileList,
        hash: FileHash,
        share: bool,
        prior: ExplicitMark,
    ) -> oneshot::Receiver<Result<usize, String>> {
        set_shared_by(commits, known, hash, share, prior, UnshareOrigin::User)
    }

    fn set_shared_by(
        commits: &mut CatalogCommits,
        known: &mut KnownFileList,
        hash: FileHash,
        share: bool,
        prior: ExplicitMark,
        origin: UnshareOrigin,
    ) -> oneshot::Receiver<Result<usize, String>> {
        let (tx, rx) = oneshot::channel();
        commits.commit_scope(
            known,
            ShareScope::Shared,
            &HashMap::from([(hash, !share)]),
            PriorIntents::Shared(HashMap::from([(hash, prior)]), 0),
            Some(origin),
            CommitReply::Shared { tx, count: 1 },
        );
        rx
    }

    fn unrestricted() -> HashSet<(ShareScope, FileHash)> {
        HashSet::new()
    }

    #[test]
    fn a_failed_save_undoes_only_its_own_records() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        let mut first = set_priority(&mut commits, &mut known, &[A, B], 2);
        commits.begin_save(&mut known);
        // Both arrive while the save runs, and neither may be lost to it.
        let mut second = set_priority(&mut commits, &mut known, &[B], 3);
        known.add_all_time_transferred(&A, 100);

        commits.settle_failed(&mut known, &HashSet::new(), "disk full");
        assert!(first.try_recv().unwrap().is_err());
        assert!(second.try_recv().is_err(), "not answered before its own save");
        assert_eq!(priority(&known, A), 1);
        assert_eq!(priority(&known, B), 3, "the later command's value stands");
        assert_eq!(known.find_by_hash(&A).unwrap().all_time_transferred, 100);

        // Failing as well, it goes back past the first to the saved value.
        commits.begin_save(&mut known);
        commits.settle_failed(&mut known, &HashSet::new(), "disk full");
        assert!(second.try_recv().unwrap().is_err());
        assert_eq!(priority(&known, B), 1);
    }

    #[test]
    fn an_unshare_holds_at_once_and_is_undone_when_it_cannot_be_saved() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        let mut reply = set_shared(&mut commits, &mut known, A, false, ExplicitMark::Unset);
        assert!(!shared(&known, A));
        assert!(commits.begin_save(&mut known).lifts.is_empty(), "the snapshot already has it");
        let restores = commits.intent_restores();
        assert!(matches!(&restores[..], [IntentRestore::Shared(marks, _)]
            if marks[..] == [(A, ExplicitMark::Unset)]));
        commits.settle_failed(&mut known, &HashSet::new(), "disk full");
        assert!(shared(&known, A));
        assert!(reply.try_recv().unwrap().is_err());

        // Not where its denial still stands in the share intent.
        let _reply = set_shared(&mut commits, &mut known, A, false, ExplicitMark::Unset);
        commits.begin_save(&mut known);
        commits.settle_failed(&mut known, &HashSet::from([(ShareScope::Shared, A)]), "disk full");
        assert!(!shared(&known, A));
    }

    #[test]
    fn a_share_reaches_the_live_catalog_only_once_saved() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        known.find_by_hash_mut(&A).unwrap().is_shared = false;
        let denied = ExplicitMark::Denied(share_intent::UnshareOrigin::User);
        let mut reply = set_shared(&mut commits, &mut known, A, true, denied);
        assert!(!shared(&known, A));

        let plan = commits.begin_save(&mut known);
        let mut snapshot = known.snapshot();
        plan.prepare(&mut snapshot);
        assert!(shared(&snapshot, A), "it is what gets saved");
        assert!(!shared(&known, A));
        assert!(reply.try_recv().is_err(), "nor answered yet");

        commits.settle_saved(&mut known, true, &unrestricted());
        assert!(shared(&known, A));
        assert_eq!(reply.try_recv().unwrap(), Ok(1));
    }

    #[test]
    fn an_unshare_during_a_share_wins_whichever_save_fails() {
        for (share_saved, unshare_saved) in [(true, true), (true, false), (false, true), (false, false)] {
            let (mut commits, mut known) = (CatalogCommits::default(), catalog());
            known.find_by_hash_mut(&A).unwrap().is_shared = false;
            let denied = ExplicitMark::Denied(share_intent::UnshareOrigin::User);
            let _share = set_shared(&mut commits, &mut known, A, true, denied);
            commits.begin_save(&mut known);
            let _unshare = set_shared(&mut commits, &mut known, A, false, ExplicitMark::Allowed);
            for saved in [share_saved, unshare_saved] {
                if saved {
                    commits.settle_saved(&mut known, true, &unrestricted());
                } else {
                    assert!(
                        commits.intent_restores().is_empty(),
                        "nothing may lift the later denial"
                    );
                    commits.settle_failed(&mut known, &HashSet::new(), "disk full");
                }
                assert!(!shared(&known, A));
                assert!(commits.begin_save(&mut known).lifts.is_empty());
            }
        }
    }

    #[test]
    fn a_share_during_an_unshare_ends_private_when_both_fail() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        let _unshare = set_shared(&mut commits, &mut known, A, false, ExplicitMark::Unset);
        commits.begin_save(&mut known);
        let user_denied = ExplicitMark::Denied(share_intent::UnshareOrigin::User);
        let _share = set_shared(&mut commits, &mut known, A, true, user_denied);
        assert!(commits.intent_restores().is_empty());
        commits.settle_failed(&mut known, &HashSet::new(), "disk full");
        assert!(!shared(&known, A));

        assert_eq!(commits.begin_save(&mut known).lifts, [(ShareScope::Shared, A)]);
        let restores = commits.intent_restores();
        assert!(matches!(&restores[..], [IntentRestore::Shared(marks, _)]
            if marks[..] == [(A, user_denied)]));
        commits.settle_failed(&mut known, &HashSet::new(), "disk full");
        assert!(!shared(&known, A));
    }

    #[test]
    fn a_second_share_failing_leaves_the_first_ones_save_standing() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        known.find_by_hash_mut(&A).unwrap().is_shared = false;
        let denied = ExplicitMark::Denied(share_intent::UnshareOrigin::User);
        let _first = set_shared(&mut commits, &mut known, A, true, denied);
        commits.begin_save(&mut known);
        let _second = set_shared(&mut commits, &mut known, A, true, ExplicitMark::Allowed);
        commits.settle_saved(&mut known, true, &unrestricted());
        assert!(shared(&known, A));
        commits.begin_save(&mut known);
        let restores = commits.intent_restores();
        assert!(matches!(&restores[..], [IntentRestore::Shared(marks, _)]
            if marks[..] == [(A, ExplicitMark::Allowed)]));
        commits.settle_failed(&mut known, &HashSet::new(), "disk full");
        assert!(shared(&known, A));
    }

    /// Each save holds everything up to its own start and nothing later, and
    /// a change made while it ran keeps the catalog dirty.
    #[tokio::test]
    async fn a_save_covers_the_commands_before_it_and_no_later_one() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        let mut first = set_priority(&mut commits, &mut known, &[A], 2);
        let mut second = set_priority(&mut commits, &mut known, &[B], 3);
        let older = known.snapshot();
        let generation = known.dirty_generation();
        commits.begin_save(&mut known);
        assert!(!commits.has_queued(), "waiting commands share one save");

        let mut third = set_priority(&mut commits, &mut known, &[A], 4);
        assert_eq!((priority(&older, A), priority(&older, B)), (2, 3));
        finish_known_met_save(
            &mut commits,
            &mut known,
            KnownMetSaveResult { generation, result: Ok(true) },
        )
        .await;
        assert_eq!(first.try_recv().unwrap(), Ok(()));
        assert_eq!(second.try_recv().unwrap(), Ok(()));
        assert!(third.try_recv().is_err());
        assert!(known.is_dirty() && commits.has_queued());

        let generation = known.dirty_generation();
        assert_eq!(priority(&known.snapshot(), A), 4);
        commits.begin_save(&mut known);
        finish_known_met_save(
            &mut commits,
            &mut known,
            KnownMetSaveResult { generation, result: Ok(true) },
        )
        .await;
        assert_eq!(third.try_recv().unwrap(), Ok(()));
        assert!(!known.is_dirty());
    }

    #[test]
    fn a_declined_save_reports_every_friends_only_hash_unsaved() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        let (tx, mut rx) = oneshot::channel();
        commits.commit_scope(
            &mut known,
            ShareScope::FriendsOnly,
            &HashMap::from([(A, true)]),
            PriorIntents::Unwritten,
            None,
            CommitReply::FriendsOnly { tx, unrecorded: Vec::new() },
        );
        commits.begin_save(&mut known);
        commits.settle_saved(&mut known, false, &unrestricted());
        assert!(known.find_by_hash(&A).unwrap().friends_only);
        assert_eq!(rx.try_recv().unwrap(), Ok(vec![hex::encode(A)]));
    }

    /// known.met still says what it did, and the next start goes by it.
    #[test]
    fn a_declined_save_fails_a_priority_and_a_share() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        known.find_by_hash_mut(&A).unwrap().is_shared = false;
        let denied = ExplicitMark::Denied(UnshareOrigin::User);
        let mut priority_reply = set_priority(&mut commits, &mut known, &[A], 3);
        let mut share = set_shared(&mut commits, &mut known, A, true, denied);
        commits.begin_save(&mut known);
        let restores = commits.declined_restores();
        assert!(matches!(&restores[..], [IntentRestore::Shared(marks, _)]
            if marks[..] == [(A, denied)]));
        commits.settle_saved(&mut known, false, &unrestricted());
        assert!(priority_reply.try_recv().unwrap().is_err());
        assert!(share.try_recv().unwrap().is_err());
        assert_eq!(priority(&known, A), 1);
        assert!(!shared(&known, A) && known.is_withheld(&A) && commits.has_failed_lifts());
        assert!(!commits.has_queued());
    }

    /// The share intent keeps an unshare, and nothing is lost of a share of
    /// what is shared already.
    #[test]
    fn a_declined_save_leaves_an_unshare_standing() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        let mut unshare = set_shared(&mut commits, &mut known, A, false, ExplicitMark::Unset);
        let mut again = set_shared(&mut commits, &mut known, B, true, ExplicitMark::Allowed);
        commits.begin_save(&mut known);
        assert!(commits.declined_restores().is_empty());
        commits.settle_saved(&mut known, false, &unrestricted());
        assert_eq!(unshare.try_recv().unwrap(), Ok(1));
        assert_eq!(again.try_recv().unwrap(), Ok(1));
        assert!(!shared(&known, A) && shared(&known, B));
    }

    /// Of an unshare and a share of one file in a declined save, the later
    /// decides, and either way it ends unshared.
    #[test]
    fn a_declined_save_never_lifts_an_unshare_made_beside_a_share() {
        let denied = ExplicitMark::Denied(UnshareOrigin::User);
        for share_first in [true, false] {
            let (mut commits, mut known) = (CatalogCommits::default(), catalog());
            known.find_by_hash_mut(&A).unwrap().is_shared = !share_first;
            let (mut share, mut unshare);
            if share_first {
                share = set_shared(&mut commits, &mut known, A, true, denied);
                unshare = set_shared(&mut commits, &mut known, A, false, ExplicitMark::Allowed);
            } else {
                unshare = set_shared(&mut commits, &mut known, A, false, ExplicitMark::Unset);
                share = set_shared(&mut commits, &mut known, A, true, denied);
            }
            commits.begin_save(&mut known);
            assert_eq!(commits.declined_restores().is_empty(), share_first, "a later unshare is not undone");
            commits.settle_saved(&mut known, false, &unrestricted());
            assert!(share.try_recv().unwrap().is_err());
            assert_eq!(unshare.try_recv().unwrap(), Ok(1));
            assert!(!shared(&known, A), "share first: {share_first}");
        }
    }

    /// known.met still keeps the file to friends, and the next start with it.
    #[test]
    fn a_declined_save_fails_a_lift_of_friends_only() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        known.find_by_hash_mut(&A).unwrap().friends_only = true;
        let (tx, mut rx) = oneshot::channel();
        commits.commit_scope(
            &mut known,
            ShareScope::FriendsOnly,
            &HashMap::from([(A, false)]),
            PriorIntents::FriendsOnly(HashMap::from([(A, true)]), 0),
            None,
            CommitReply::FriendsOnly { tx, unrecorded: Vec::new() },
        );
        commits.begin_save(&mut known);
        let restores = commits.declined_restores();
        assert!(matches!(&restores[..], [IntentRestore::FriendsOnly(choices, _)]
            if choices[..] == [(A, true)]));
        commits.settle_saved(&mut known, false, &unrestricted());
        assert!(rx.try_recv().unwrap().unwrap_err().contains("restart Ember"));
        assert!(known.find_by_hash(&A).unwrap().friends_only && known.is_withheld(&A));
    }

    #[test]
    fn commands_wait_for_a_catalog_that_is_still_loading() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        let here = std::env::temp_dir();
        assert!(!commits.await_catalog(&known, &here), "nothing waits");
        let _reply = set_priority(&mut commits, &mut known, &[A], 2);
        assert!(!commits.await_catalog(&known, &here.join("ember-no-such-known.met")), "a first run");
        assert!(commits.await_catalog(&known, &here));
        known.mark_authoritative_for_tests();
        assert!(!commits.await_catalog(&known, &here), "loaded");
    }

    #[test]
    fn a_lift_is_withheld_until_it_settles_and_after_a_failure_until_the_row_is_back() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        known.find_by_hash_mut(&A).unwrap().is_shared = false;
        let denied = ExplicitMark::Denied(share_intent::UnshareOrigin::User);
        let _first = set_shared(&mut commits, &mut known, A, true, denied);
        let _already_shared = set_shared(&mut commits, &mut known, B, true, ExplicitMark::Allowed);
        assert!(known.is_withheld(&A) && !known.is_withheld(&B));
        commits.begin_save(&mut known);
        assert!(known.is_withheld(&A));
        commits.settle_failed(&mut known, &HashSet::new(), "disk full");
        assert!(known.is_withheld(&A) && commits.has_failed_lifts());
        assert!(commits.take_reconcile_due() && !commits.take_reconcile_due());

        commits.forget_reverted_lifts(&mut known, &HashSet::from([A]));
        assert!(known.is_withheld(&A), "its row still says public");
        commits.forget_reverted_lifts(&mut known, &HashSet::new());
        assert!(!known.is_withheld(&A));

        let _again = set_shared(&mut commits, &mut known, A, true, denied);
        commits.begin_save(&mut known);
        commits.settle_saved(&mut known, true, &unrestricted());
        assert!(!known.is_withheld(&A) && shared(&known, A));
    }

    /// A share, then an unshare of the same file before the share is saved.
    /// Both callers put their rows back, the unshare's last, which leaves the
    /// row saying shared over an unshare that stands.
    #[test]
    fn an_unshare_over_an_unsaved_share_stands_and_its_row_is_corrected() {
        let public = HashSet::from([A]);
        for timed_out in [true, false] {
            let (mut commits, mut known) = (CatalogCommits::default(), catalog());
            known.find_by_hash_mut(&A).unwrap().is_shared = false;
            let denied = ExplicitMark::Denied(share_intent::UnshareOrigin::User);
            let share = set_shared(&mut commits, &mut known, A, true, denied);
            commits.begin_save(&mut known);
            let unshare = set_shared(&mut commits, &mut known, A, false, ExplicitMark::Allowed);
            // What the unshare's command wrote to the share intent first.
            known.set_denied_for_tests(share_intent::DeniedHashes::of(&[A]));
            let waiting = if timed_out {
                drop((share, unshare));
                None
            } else {
                Some((share, unshare))
            };
            for _ in 0..2 {
                if timed_out {
                    commits.settle_saved(&mut known, true, &unrestricted());
                } else {
                    assert!(commits.intent_restores().is_empty(), "the denial is not undone");
                    commits.settle_failed(&mut known, &HashSet::new(), "disk full");
                }
                assert!(!shared(&known, A) && known.is_denied(&A));
                commits.begin_save(&mut known);
            }
            assert!(!commits.has_queued(), "timed out: {timed_out}");
            assert!(commits.take_reconcile_due());
            // Nothing to correct until the caller has put the row back.
            assert!(commits.take_standing_unshares(&known, &HashSet::new()).is_empty());
            assert!(commits.has_standing_unshares());
            assert_eq!(commits.take_standing_unshares(&known, &public), public);
            assert!(!commits.has_standing_unshares());
            drop(waiting);
        }
    }

    #[test]
    fn only_the_users_own_unshare_has_its_rows_corrected() {
        for origin in [UnshareOrigin::Allowlist, UnshareOrigin::Unknown, UnshareOrigin::User] {
            let by_user = origin == UnshareOrigin::User;
            // Saved with nobody listening.
            let (mut commits, mut known) = (CatalogCommits::default(), catalog());
            drop(set_shared_by(&mut commits, &mut known, A, false, ExplicitMark::Unset, origin));
            commits.begin_save(&mut known);
            commits.settle_saved(&mut known, true, &unrestricted());
            assert!(!shared(&known, A), "it stands whoever made it");
            assert_eq!(commits.has_standing_unshares(), by_user, "{origin:?}");

            // Not saved, and its denial could not be taken back.
            let (mut commits, mut known) = (CatalogCommits::default(), catalog());
            let _reply = set_shared_by(&mut commits, &mut known, A, false, ExplicitMark::Unset, origin);
            commits.begin_save(&mut known);
            commits.settle_failed(&mut known, &HashSet::from([(ShareScope::Shared, A)]), "disk full");
            assert!(!shared(&known, A));
            assert_eq!(commits.has_standing_unshares(), by_user, "{origin:?}");
        }
    }

    /// The share intent stops denying a share before it is saved, so the one
    /// sync that tells the upload listener comes after the commit.
    #[test]
    fn a_sync_after_the_commit_never_shows_the_upload_listener_an_unsaved_share() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        known.find_by_hash_mut(&A).unwrap().is_shared = false;
        let dest: upload_server::SharedFriendsOnlyHashes =
            Arc::new(std::sync::RwLock::new(Default::default()));
        let denied = ExplicitMark::Denied(UnshareOrigin::User);
        let _reply = set_shared(&mut commits, &mut known, A, true, denied);
        sync_shared_friends_only_hashes(&dest, &mut known);
        assert!(upload_server::friends_only_snapshot_contains(&dest, &A));

        commits.begin_save(&mut known);
        commits.settle_saved(&mut known, true, &unrestricted());
        sync_shared_friends_only_hashes(&dest, &mut known);
        assert!(!upload_server::friends_only_snapshot_contains(&dest, &A), "saved, so everyone's");
    }

    #[test]
    fn an_unshare_nobody_waited_for_has_its_row_corrected_unless_shared_again() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        known.set_denied_for_tests(share_intent::DeniedHashes::of(&[A]));
        drop(set_shared(&mut commits, &mut known, A, false, ExplicitMark::Unset));
        commits.begin_save(&mut known);
        commits.settle_saved(&mut known, true, &unrestricted());
        assert!(!shared(&known, A) && commits.take_reconcile_due());
        assert!(commits.has_standing_unshares());

        let denied = ExplicitMark::Denied(share_intent::UnshareOrigin::User);
        let _again = set_shared(&mut commits, &mut known, A, true, denied);
        assert!(!commits.has_standing_unshares());

        // One that was heard has its row as asked.
        let _heard = set_shared(&mut commits, &mut known, B, false, ExplicitMark::Unset);
        commits.begin_save(&mut known);
        commits.settle_saved(&mut known, true, &unrestricted());
        assert!(!commits.has_standing_unshares());
    }

    #[test]
    fn the_user_hears_of_failing_saves_once() {
        let failed = std::sync::atomic::AtomicU32::new(0);
        let mut told = |ok: bool| save_failure_is_news(&failed, !ok);
        assert_eq!([false, false, false].map(&mut told), [false, true, false]);
        assert!(!told(true));
        assert_eq!([false, false].map(&mut told), [false, true], "and again after one that worked");
    }

    #[test]
    fn a_failed_restriction_asks_for_a_reconcile() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        let _reply = set_shared(&mut commits, &mut known, A, false, ExplicitMark::Unset);
        commits.begin_save(&mut known);
        assert!(!commits.take_reconcile_due());
        commits.settle_failed(&mut known, &HashSet::new(), "disk full");
        assert!(commits.take_reconcile_due());
        assert!(!known.is_withheld(&A), "it is public again, as before");
    }

    #[test]
    fn a_lift_nobody_waits_for_is_not_saved() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        known.find_by_hash_mut(&A).unwrap().is_shared = false;
        let denied = ExplicitMark::Denied(share_intent::UnshareOrigin::User);
        drop(set_shared(&mut commits, &mut known, A, true, denied));
        // What a reconcile reads from the share intent meanwhile.
        known.find_by_hash_mut(&A).unwrap().is_shared = true;

        let plan = commits.begin_save(&mut known);
        assert!(plan.lifts.is_empty());
        assert!(matches!(&plan.restores[..], [IntentRestore::Shared(marks, _)]
            if marks[..] == [(A, denied)]));
        assert!(!shared(&known, A) && known.is_withheld(&A));
        commits.settle_saved(&mut known, true, &unrestricted());
        assert!(!shared(&known, A) && !commits.has_queued());
        assert!(commits.take_reconcile_due());
    }

    #[test]
    fn a_lift_saved_after_its_caller_left_is_restricted_again() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        known.find_by_hash_mut(&A).unwrap().is_shared = false;
        let denied = ExplicitMark::Denied(share_intent::UnshareOrigin::User);
        let reply = set_shared(&mut commits, &mut known, A, true, denied);
        assert_eq!(commits.begin_save(&mut known).lifts, [(ShareScope::Shared, A)]);
        drop(reply);
        commits.settle_saved(&mut known, true, &unrestricted());
        assert!(!shared(&known, A) && known.is_withheld(&A));
        assert!(commits.has_queued() && known.is_dirty());

        let plan = commits.begin_save(&mut known);
        assert!(plan.lifts.is_empty());
        assert!(matches!(&plan.restores[..], [IntentRestore::Shared(marks, _)]
            if marks[..] == [(A, denied)]));
        assert!(!shared(&known.snapshot(), A));
        commits.settle_saved(&mut known, true, &unrestricted());
        assert!(!commits.has_queued() && !shared(&known, A));
    }

    #[test]
    fn failing_the_save_in_flight_leaves_everything_restricted() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        known.find_by_hash_mut(&A).unwrap().is_shared = false;
        let denied = ExplicitMark::Denied(share_intent::UnshareOrigin::User);
        let mut share = set_shared(&mut commits, &mut known, A, true, denied);
        let mut unshare = set_shared(&mut commits, &mut known, B, false, ExplicitMark::Unset);
        commits.begin_save(&mut known);
        commits.fail_in_flight(&mut known, "disk stuck");
        assert!(share.try_recv().unwrap().is_err() && unshare.try_recv().unwrap().is_err());
        assert!(!shared(&known, A) && !shared(&known, B));
        assert!(commits.begin_save(&mut known).lifts.is_empty(), "the final save carries no lift");
    }

    #[test]
    fn closing_answers_every_waiting_command() {
        let (mut commits, mut known) = (CatalogCommits::default(), catalog());
        let mut running = set_priority(&mut commits, &mut known, &[A], 2);
        commits.begin_save(&mut known);
        let mut waiting = set_shared(&mut commits, &mut known, B, false, ExplicitMark::Unset);
        commits.abandon();
        assert!(running.try_recv().unwrap().is_err());
        assert!(waiting.try_recv().unwrap().is_err());
        assert!(!shared(&known, B), "a restriction is not lifted by giving up on it");
    }
}
