use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

const STATE_FILE: &str = "share_intent.json";
const STATE_VERSION: u32 = 1;
const MAX_INTENTS: usize = 1_000_000;

/// Process-local fail-closed latch used when durable share-intent persistence
/// fails after catalog corruption. `effective_shared` consults this even when
/// the on-disk store could not be updated.
static FORCE_UNSHARED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedShareIntent {
    version: u32,
    /// A known.met catalog existed on an earlier successful load. Its later
    /// loss/corruption must therefore not be interpreted as a clean first run.
    catalog_seen: bool,
    /// Once entered, unknown rediscovered hashes default to unshared. Explicit
    /// per-hash allows remain possible and durable.
    fail_closed: bool,
    #[serde(default)]
    denied: HashSet<String>,
    #[serde(default)]
    explicit_allow: HashSet<String>,
    /// Hashes the user restricted to friends. known.met keeps the same flag,
    /// but alone it was the only copy: a lost or partly read catalog lifted
    /// every restriction, and fail-closed mode still offered a hash in
    /// `explicit_allow` publicly. Absent in files written before 1.7.2, so
    /// the first load after an upgrade seeds it from known.met.
    #[serde(default)]
    friends_only: HashSet<String>,
    /// The `denied` hashes a partly shared folder's list withheld, rather than
    /// the user. Widening that share offers these again; the user's own
    /// unshares stay. See [`UnshareOrigin`].
    #[serde(default)]
    auto_denied: HashSet<String>,
    /// The `denied` hashes whose origin is not known: denied before origins
    /// were recorded, or re-derived from known.met, which keeps none.
    #[serde(default)]
    origin_unknown: HashSet<String>,
    /// Origins are recorded in this store. False for one written before
    /// 1.7.2, or rewritten since by a build that drops the two sets above;
    /// its denials are then all of unknown origin.
    #[serde(default)]
    origins_recorded: bool,
}

impl Default for PersistedShareIntent {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            catalog_seen: false,
            fail_closed: false,
            denied: HashSet::new(),
            explicit_allow: HashSet::new(),
            friends_only: HashSet::new(),
            auto_denied: HashSet::new(),
            origin_unknown: HashSet::new(),
            origins_recorded: true,
        }
    }
}

/// Who took a hash off the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnshareOrigin {
    /// The user unshared it. Replaces any origin the hash had.
    User,
    /// A partly shared folder's list withheld it.
    Allowlist,
    /// Not known: a denial re-asserted from the Library or known.met state.
    Unknown,
}

/// What the store said explicitly about one hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExplicitMark {
    Denied(UnshareOrigin),
    Allowed,
    /// Neither: the catalog's own value applies.
    Unset,
}

/// A write that can be undone per hash, unless something wrote the hash since.
#[derive(Debug)]
pub struct RecordedWrite<T> {
    /// What each hash of the batch held before it.
    pub prior: Vec<([u8; 16], T)>,
    /// The write's place in the write order.
    pub seq: u64,
}

impl PersistedShareIntent {
    fn mark_of(&self, key: &str) -> ExplicitMark {
        match self.origin_of(key) {
            Some(origin) => ExplicitMark::Denied(origin),
            None if self.explicit_allow.contains(key) => ExplicitMark::Allowed,
            None => ExplicitMark::Unset,
        }
    }

    /// Put `key` back to exactly `mark`, origin included.
    fn set_mark(&mut self, key: String, mark: ExplicitMark) {
        self.denied.remove(&key);
        self.auto_denied.remove(&key);
        self.origin_unknown.remove(&key);
        self.explicit_allow.remove(&key);
        match mark {
            ExplicitMark::Denied(origin) => self.deny(key, origin),
            ExplicitMark::Allowed => self.allow(key),
            ExplicitMark::Unset => {}
        }
    }

    fn origin_of(&self, key: &str) -> Option<UnshareOrigin> {
        if !self.denied.contains(key) {
            None
        } else if self.auto_denied.contains(key) {
            Some(UnshareOrigin::Allowlist)
        } else if self.origin_unknown.contains(key) {
            Some(UnshareOrigin::Unknown)
        } else {
            Some(UnshareOrigin::User)
        }
    }

    /// Deny `key`. Only the user's own unshare changes the origin of a hash
    /// already denied: a list withholding what the user unshared, or a
    /// re-asserted denial, must not make it look automatic.
    fn deny(&mut self, key: String, origin: UnshareOrigin) {
        self.explicit_allow.remove(&key);
        let newly = !self.denied.contains(&key);
        if origin == UnshareOrigin::User {
            self.auto_denied.remove(&key);
            self.origin_unknown.remove(&key);
        } else if newly {
            match origin {
                UnshareOrigin::Allowlist => self.auto_denied.insert(key.clone()),
                _ => self.origin_unknown.insert(key.clone()),
            };
        }
        self.denied.insert(key);
    }

    fn allow(&mut self, key: String) {
        self.denied.remove(&key);
        self.auto_denied.remove(&key);
        self.origin_unknown.remove(&key);
        self.explicit_allow.insert(key);
    }

    fn set_friends_only(&mut self, choices: &[([u8; 16], bool)]) {
        for (hash, on) in choices {
            let key = normalize_hash(hash);
            if *on {
                self.friends_only.insert(key);
            } else {
                self.friends_only.remove(&key);
            }
        }
    }

    fn deny_in_effect(&self, key: &str, origin: UnshareOrigin) -> bool {
        self.denied.contains(key)
            && !self.explicit_allow.contains(key)
            && (origin != UnshareOrigin::User || self.origin_of(key) == Some(UnshareOrigin::User))
    }

    /// Origins for a store that kept none, and the origin sets cut back to
    /// what is still denied.
    fn settle_origins(&mut self) {
        if !self.origins_recorded {
            self.origin_unknown = self.denied.clone();
            self.auto_denied.clear();
            self.origins_recorded = true;
        }
        let denied = &self.denied;
        self.auto_denied.retain(|key| denied.contains(key));
        self.origin_unknown
            .retain(|key| denied.contains(key) && !self.auto_denied.contains(key));
    }
}

/// The hashes sharing is refused for, by the rules of
/// [`ShareIntentStore::effective_shared`]: what must not be offered whatever
/// the Library row or the catalog says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeniedHashes {
    /// Nothing may be shared: the store failed, or has yet to settle.
    everything: bool,
    denied: HashSet<[u8; 16]>,
    /// While sharing fails closed, the only hashes that may be.
    allowed_only: Option<HashSet<[u8; 16]>>,
}

impl DeniedHashes {
    pub fn contains(&self, hash: &[u8; 16]) -> bool {
        self.everything
            || self.denied.contains(hash)
            || self.allowed_only.as_ref().is_some_and(|allowed| !allowed.contains(hash))
    }

    /// Whether this is no answer about any one file, only that none may be
    /// shared for now.
    pub fn is_everything(&self) -> bool {
        self.everything
    }

    /// Whether this file was unshared itself, rather than held back with every
    /// other while sharing fails closed.
    pub fn names(&self, hash: &[u8; 16]) -> bool {
        self.denied.contains(hash)
    }

    /// Whether a file not named here may be shared: not while nothing may, nor
    /// while only the files known to be shared may.
    pub fn is_by_file(&self) -> bool {
        !self.everything && self.allowed_only.is_none()
    }

    #[cfg(test)]
    pub(crate) fn failing_closed(denied: &[[u8; 16]], allowed: &[[u8; 16]]) -> Arc<Self> {
        Arc::new(Self {
            everything: false,
            denied: denied.iter().copied().collect(),
            allowed_only: Some(allowed.iter().copied().collect()),
        })
    }

    pub(crate) fn everything() -> Arc<Self> {
        Arc::new(Self { everything: true, ..Default::default() })
    }

    #[cfg(test)]
    pub(crate) fn of(hashes: &[[u8; 16]]) -> Arc<Self> {
        Arc::new(Self {
            denied: hashes.iter().copied().collect(),
            ..Default::default()
        })
    }
}

fn decode_hashes(keys: &HashSet<String>) -> HashSet<[u8; 16]> {
    keys.iter()
        .filter_map(|key| {
            let mut hash = [0u8; 16];
            hex::decode_to_slice(key, &mut hash).ok()?;
            Some(hash)
        })
        .collect()
}

/// The store as of its last change, for readers that must not wait for its
/// lock, which a writer holds across an fsync.
#[derive(Default)]
struct IntentView {
    denied: Arc<DeniedHashes>,
    friends_only: Arc<HashSet<[u8; 16]>>,
}

impl IntentView {
    fn of(state: &PersistedShareIntent) -> Self {
        Self {
            denied: Arc::new(DeniedHashes {
                everything: false,
                denied: decode_hashes(&state.denied),
                allowed_only: state.fail_closed.then(|| decode_hashes(&state.explicit_allow)),
            }),
            friends_only: Arc::new(decode_hashes(&state.friends_only)),
        }
    }
}

/// Moves whenever the answers of [`denied_hashes_if_ready`] and
/// [`friends_only_hashes_if_ready`] may have changed.
static INTENT_EPOCH: AtomicU64 = AtomicU64::new(1);

/// See [`INTENT_EPOCH`]. Read it before the hashes it is to vouch for.
pub fn intent_epoch() -> u64 {
    INTENT_EPOCH.load(Ordering::Acquire)
}

fn bump_intent_epoch() {
    INTENT_EPOCH.fetch_add(1, Ordering::AcqRel);
}

pub struct ShareIntentStore {
    /// Held only to swap or copy it.
    view: parking_lot::RwLock<Arc<IntentView>>,
    path: std::path::PathBuf,
    state: parking_lot::RwLock<PersistedShareIntent>,
    /// [`WRITE_SEQUENCE`] value of the last explicit write per hash, this
    /// session. Taken only while `state` is write-locked.
    write_seq: parking_lot::Mutex<HashMap<[u8; 16], u64>>,
    /// The same for friends-only choices.
    scope_seq: parking_lot::Mutex<HashMap<[u8; 16], u64>>,
}

/// Orders explicit share-intent writes; see
/// [`ShareIntentStore::set_explicit_batch_unless_newer`].
static WRITE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A point in the share-intent write order. A batch applied later with
/// [`set_explicit_batch_unless_newer`] cannot override any write that lands
/// after this call returns.
pub fn write_ticket() -> u64 {
    WRITE_SEQUENCE.load(Ordering::Acquire)
}

enum Slot {
    Uninitialized,
    /// share_intent.json is loaded but known.met has not been folded in yet.
    /// Readers wait: acting on this state would miss the catalog's unshared
    /// records and could publish a file the user unshared. The generation ties
    /// the state to one [`PendingInit`], so a guard outliving its
    /// initialization cannot settle a newer one.
    Pending(u64),
    Ready(Arc<ShareIntentStore>),
    Failed,
}

static NEXT_INIT_GENERATION: AtomicU64 = AtomicU64::new(1);

struct GlobalSlot {
    slot: parking_lot::RwLock<Slot>,
    /// Held while `slot` changes so a waiter cannot miss the notification
    /// between its check and its wait.
    settle: parking_lot::Mutex<()>,
    settled: parking_lot::Condvar,
}

impl GlobalSlot {
    fn set(&self, value: Slot) {
        let _settle = self.settle.lock();
        *self.slot.write() = value;
        bump_intent_epoch();
        self.settled.notify_all();
    }

    /// Replace `Pending(generation)` with `value`; any other state is left
    /// alone. Returns whether the replacement happened.
    fn settle_pending(&self, generation: u64, value: Slot) -> bool {
        let _settle = self.settle.lock();
        let mut slot = self.slot.write();
        if !matches!(*slot, Slot::Pending(current) if current == generation) {
            return false;
        }
        *slot = value;
        bump_intent_epoch();
        self.settled.notify_all();
        true
    }

    fn resolved(&self) -> Option<io::Result<Arc<ShareIntentStore>>> {
        match &*self.slot.read() {
            Slot::Ready(store) => Some(Ok(store.clone())),
            Slot::Pending(_) => None,
            Slot::Uninitialized => Some(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "share-intent store is not initialized",
            ))),
            Slot::Failed => Some(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "share-intent store failed to initialize",
            ))),
        }
    }
}

static SHARE_INTENT: OnceLock<GlobalSlot> = OnceLock::new();

#[cfg(test)]
static SHARE_INTENT_TEST_LOCK: OnceLock<parking_lot::Mutex<()>> = OnceLock::new();

/// Serialize tests that install the process-global share-intent store.
#[cfg(test)]
pub(crate) fn test_store_lock() -> parking_lot::MutexGuard<'static, ()> {
    SHARE_INTENT_TEST_LOCK
        .get_or_init(|| parking_lot::Mutex::new(()))
        .lock()
}

fn global_slot() -> &'static GlobalSlot {
    SHARE_INTENT.get_or_init(|| GlobalSlot {
        slot: parking_lot::RwLock::new(Slot::Uninitialized),
        settle: parking_lot::Mutex::new(()),
        settled: parking_lot::Condvar::new(),
    })
}

fn normalize_hash(hash: &[u8; 16]) -> String {
    hex::encode(hash)
}

fn io_other(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

fn write_state(path: &Path, state: &PersistedShareIntent) -> io::Result<()> {
    let data = serde_json::to_vec_pretty(state)
        .map_err(|error| io_other(format!("serialize share intent: {error}")))?;
    crate::security::atomic_write(path, &data, true)
}

impl ShareIntentStore {
    fn persist_state(&self, state: &PersistedShareIntent) -> io::Result<()> {
        write_state(&self.path, state)
    }

    /// Bring the view up to `state`, once a change to it stands.
    fn publish_view(&self, state: &PersistedShareIntent) {
        let view = Arc::new(IntentView::of(state));
        *self.view.write() = view;
        bump_intent_epoch();
    }

    fn mutate(
        &self,
        mutation: impl FnOnce(&mut PersistedShareIntent) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut guard = self.state.write();
        let before = guard.clone();
        mutation(&mut guard)?;
        if let Err(error) = self.persist_state(&guard) {
            *guard = before;
            return Err(error);
        }
        self.publish_view(&guard);
        Ok(())
    }

    pub fn effective_shared(&self, hash: &[u8; 16], catalog_value: bool) -> bool {
        if FORCE_UNSHARED.load(Ordering::Acquire) {
            return false;
        }
        let key = normalize_hash(hash);
        let state = self.state.read();
        if state.denied.contains(&key) {
            false
        } else if state.explicit_allow.contains(&key) {
            true
        } else if state.fail_closed {
            false
        } else {
            catalog_value
        }
    }

    /// Returns whether anything changed. A batch that is already in effect
    /// is not persisted: the reconcile re-asserts every independent deny on
    /// each pass, and each persist is a pretty-printed, fsync'd rewrite of
    /// the whole store.
    #[cfg(test)]
    pub fn set_explicit_batch(&self, updates: &[([u8; 16], bool)]) -> io::Result<bool> {
        self.apply_explicit_batch(updates, None, UnshareOrigin::User)
    }

    /// [`Self::set_explicit_batch_from`], reporting what it replaced, for a
    /// caller that may have to undo it ([`Self::restore_explicit_batch`]).
    pub fn set_explicit_batch_recording(
        &self,
        updates: &[([u8; 16], bool)],
        origin: UnshareOrigin,
    ) -> io::Result<RecordedWrite<ExplicitMark>> {
        let mut state = self.state.write();
        let mut write_seq = self.write_seq.lock();
        let prior = updates
            .iter()
            .map(|(hash, _)| (*hash, state.mark_of(&normalize_hash(hash))))
            .collect();
        let (_, seq) = self.apply_explicit_locked(&mut state, &mut write_seq, updates, None, origin)?;
        Ok(RecordedWrite { prior, seq })
    }

    /// Put each hash back to its mark, except those written after `seq`.
    /// Returns the hashes that do not hold their mark now, and the error if
    /// the store could not be saved. A denial is kept in memory even then: it
    /// only withholds, and the next launch re-derives it from known.met.
    pub fn restore_explicit_batch(
        &self,
        marks: &[([u8; 16], ExplicitMark)],
        seq: u64,
    ) -> (HashSet<[u8; 16]>, Option<io::Error>) {
        let mut state = self.state.write();
        let mut write_seq = self.write_seq.lock();
        let (todo, newer): (Vec<_>, Vec<_>) = marks
            .iter()
            .copied()
            .partition(|(hash, _)| write_seq.get(hash).is_none_or(|last| *last <= seq));
        let mut kept: HashSet<[u8; 16]> = newer.into_iter().map(|(hash, _)| hash).collect();
        if todo.is_empty() {
            return (kept, None);
        }
        let before = state.clone();
        for (hash, mark) in &todo {
            state.set_mark(normalize_hash(hash), *mark);
        }
        let error = self.persist_state(&state).err();
        if error.is_some() {
            *state = before;
            for (hash, mark) in &todo {
                if matches!(mark, ExplicitMark::Denied(_)) {
                    state.set_mark(normalize_hash(hash), *mark);
                } else {
                    kept.insert(*hash);
                }
            }
        }
        self.publish_view(&state);
        let restored = WRITE_SEQUENCE.fetch_add(1, Ordering::AcqRel) + 1;
        for (hash, _) in &todo {
            write_seq.insert(*hash, restored);
        }
        (kept, error)
    }

    /// [`Self::set_explicit_batch`], with the denials in it recorded as made
    /// by `origin`.
    pub fn set_explicit_batch_from(
        &self,
        updates: &[([u8; 16], bool)],
        origin: UnshareOrigin,
    ) -> io::Result<bool> {
        self.apply_explicit_batch(updates, None, origin)
    }

    /// [`Self::set_explicit_batch`] for a decision made at [`write_ticket`]
    /// `ticket` and applied later: any hash written since then is left alone.
    /// Last-applied-wins is wrong for a write that was queued before a newer
    /// one — a deferred unshare landing after the user re-shared would deny
    /// the file for good while the Library and known.met say shared. The
    /// denials re-assert state seen elsewhere, so they are of unknown origin.
    pub fn set_explicit_batch_unless_newer(
        &self,
        updates: &[([u8; 16], bool)],
        ticket: u64,
    ) -> io::Result<bool> {
        self.apply_explicit_batch(updates, Some(ticket), UnshareOrigin::Unknown)
    }

    /// Who unshared `hash`, or `None` when it is not denied.
    pub fn unshare_origin(&self, hash: &[u8; 16]) -> Option<UnshareOrigin> {
        self.state.read().origin_of(&normalize_hash(hash))
    }

    fn apply_explicit_batch(
        &self,
        updates: &[([u8; 16], bool)],
        ticket: Option<u64>,
        origin: UnshareOrigin,
    ) -> io::Result<bool> {
        let mut state = self.state.write();
        let mut write_seq = self.write_seq.lock();
        self.apply_explicit_locked(&mut state, &mut write_seq, updates, ticket, origin)
            .map(|(changed, _)| changed)
    }

    /// Whether anything changed, and the write's place in the write order.
    fn apply_explicit_locked(
        &self,
        state: &mut PersistedShareIntent,
        write_seq: &mut HashMap<[u8; 16], u64>,
        updates: &[([u8; 16], bool)],
        ticket: Option<u64>,
        origin: UnshareOrigin,
    ) -> io::Result<(bool, u64)> {
        let updates: Vec<([u8; 16], bool)> = updates
            .iter()
            .copied()
            .filter(|(hash, _)| {
                ticket.is_none_or(|ticket| write_seq.get(hash).is_none_or(|seq| *seq <= ticket))
            })
            .collect();
        let seq = WRITE_SEQUENCE.fetch_add(1, Ordering::AcqRel) + 1;
        let in_effect = updates.iter().all(|(hash, shared)| {
            let key = normalize_hash(hash);
            if *shared {
                state.explicit_allow.contains(&key) && !state.denied.contains(&key)
            } else {
                state.deny_in_effect(&key, origin)
            }
        });
        if !in_effect {
            let before = state.clone();
            for (hash, shared) in &updates {
                let key = normalize_hash(hash);
                if *shared {
                    state.allow(key);
                } else {
                    state.deny(key, origin);
                }
            }
            if state
                .denied
                .len()
                .saturating_add(state.explicit_allow.len())
                > MAX_INTENTS
            {
                *state = before;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "share-intent store exceeds its safety limit",
                ));
            }
            if let Err(error) = self.persist_state(state) {
                *state = before;
                return Err(error);
            }
            self.publish_view(state);
        }
        // Stamped even when nothing changed: a re-share of an already-allowed
        // file is still newer than a deny queued before it.
        for (hash, _) in &updates {
            write_seq.insert(*hash, seq);
        }
        Ok((!in_effect, seq))
    }

    pub fn enter_fail_closed(&self) -> io::Result<()> {
        self.mutate(|state| {
            state.catalog_seen = true;
            note_fail_closed_entered(state);
            Ok(())
        })?;
        FORCE_UNSHARED.store(false, Ordering::Release);
        bump_intent_epoch();
        Ok(())
    }

    pub fn mark_catalog_seen(&self) -> io::Result<()> {
        if self.state.read().catalog_seen {
            return Ok(());
        }
        self.mutate(|state| {
            state.catalog_seen = true;
            Ok(())
        })
    }

    pub fn note_catalog_missing(&self) -> io::Result<()> {
        let state = self.state.read();
        if !state.catalog_seen || state.fail_closed {
            return Ok(());
        }
        drop(state);
        self.enter_fail_closed()
    }

    pub fn is_fail_closed(&self) -> bool {
        self.state.read().fail_closed
    }

    /// Share new files again as the settings say. What is unshared or restricted
    /// stays so, and so does `unshared`: files nothing but this held back, which
    /// known.met may still have as shared.
    pub fn leave_fail_closed(&self, unshared: &[[u8; 16]]) -> io::Result<()> {
        let denied: Vec<([u8; 16], bool)> = unshared.iter().map(|hash| (*hash, false)).collect();
        self.set_explicit_batch_from(&denied, UnshareOrigin::Unknown)?;
        self.mutate(|state| {
            state.fail_closed = false;
            Ok(())
        })
    }

    pub fn is_friends_only(&self, hash: &[u8; 16]) -> bool {
        self.state.read().friends_only.contains(&normalize_hash(hash))
    }

    /// Record friends-only choices. Returns whether anything changed (and was
    /// persisted); a batch already in effect is not rewritten.
    pub fn set_friends_only_batch(&self, updates: &[([u8; 16], bool)]) -> io::Result<bool> {
        let write = self.set_friends_only_recording(updates)?;
        Ok(write
            .prior
            .iter()
            .zip(updates)
            .any(|((_, was), (_, on))| was != on))
    }

    /// [`Self::set_friends_only_batch`], reporting what it replaced, for a
    /// caller that may have to undo it ([`Self::restore_friends_only_batch`]).
    pub fn set_friends_only_recording(
        &self,
        updates: &[([u8; 16], bool)],
    ) -> io::Result<RecordedWrite<bool>> {
        let mut state = self.state.write();
        let mut scope_seq = self.scope_seq.lock();
        let prior: Vec<([u8; 16], bool)> = updates
            .iter()
            .map(|(hash, _)| (*hash, state.friends_only.contains(&normalize_hash(hash))))
            .collect();
        if prior.iter().zip(updates).any(|((_, was), (_, on))| was != on) {
            let before = state.clone();
            state.set_friends_only(updates);
            let saved = if state.friends_only.len() > MAX_INTENTS {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "share-intent store exceeds its safety limit",
                ))
            } else {
                self.persist_state(&state)
            };
            if let Err(error) = saved {
                *state = before;
                return Err(error);
            }
            self.publish_view(&state);
        }
        // Stamped even when nothing changed, as explicit writes are.
        let seq = WRITE_SEQUENCE.fetch_add(1, Ordering::AcqRel) + 1;
        for (hash, _) in updates {
            scope_seq.insert(*hash, seq);
        }
        Ok(RecordedWrite { prior, seq })
    }

    /// [`Self::restore_explicit_batch`] for friends-only choices; here it is a
    /// restriction that is kept in memory when the save fails.
    pub fn restore_friends_only_batch(
        &self,
        choices: &[([u8; 16], bool)],
        seq: u64,
    ) -> (HashSet<[u8; 16]>, Option<io::Error>) {
        let mut state = self.state.write();
        let mut scope_seq = self.scope_seq.lock();
        let (todo, newer): (Vec<_>, Vec<_>) = choices
            .iter()
            .copied()
            .partition(|(hash, _)| scope_seq.get(hash).is_none_or(|last| *last <= seq));
        let mut kept: HashSet<[u8; 16]> = newer.into_iter().map(|(hash, _)| hash).collect();
        if todo.is_empty() {
            return (kept, None);
        }
        let before = state.clone();
        state.set_friends_only(&todo);
        let error = self.persist_state(&state).err();
        if error.is_some() {
            *state = before;
            let (restrict, lift): (Vec<_>, Vec<_>) = todo.iter().copied().partition(|(_, on)| *on);
            state.set_friends_only(&restrict);
            kept.extend(lift.into_iter().map(|(hash, _)| hash));
        }
        self.publish_view(&state);
        let restored = WRITE_SEQUENCE.fetch_add(1, Ordering::AcqRel) + 1;
        for (hash, _) in &todo {
            scope_seq.insert(*hash, restored);
        }
        (kept, error)
    }
}

/// Synchronous form of [`initialize_in_background`].
#[cfg(test)]
pub fn initialize(data_dir: &Path) -> io::Result<Arc<ShareIntentStore>> {
    let path = data_dir.join(STATE_FILE);
    let (mut state, _) = read_persisted(&path)?;
    absorb_known_catalog(data_dir, &mut state);
    install(path, state)
}

/// Initialize the independent share-intent store and migrate every existing
/// known.met `is_shared=false` record. If known.met existed previously but is
/// now absent or corrupt, the durable store enters fail-closed mode.
///
/// share_intent.json is read on the calling thread, and rewritten there when it
/// changed, so an unreadable store, or one that has to change and cannot, stays
/// fatal to startup. A damaged one is set aside instead. The known.met
/// migration (a parse of up to 256 MiB) runs on its own thread; until it lands,
/// [`global`] — and with it every share-state read and write — blocks rather
/// than answer from a state missing the catalog's unshared records. If the
/// migration cannot be persisted, the store settles as failed and sharing
/// stays fail-closed for the session.
pub fn initialize_in_background(data_dir: &Path) -> io::Result<()> {
    let path = data_dir.join(STATE_FILE);
    let (mut state, mut on_disk) = read_persisted(&path)?;
    // Only what is not there yet: with the disk full, writing the same again
    // kept Ember from starting.
    if on_disk.as_ref() != Some(&state) {
        write_state(&path, &state)?;
        on_disk = Some(state.clone());
    }
    let pending = PendingInit::begin();
    let data_dir = data_dir.to_path_buf();
    std::thread::Builder::new()
        .name("share-intent-init".into())
        .spawn(move || {
            absorb_known_catalog(&data_dir, &mut state);
            match install_pending(pending.generation, path, state, on_disk.as_ref()) {
                Ok(()) => pending.disarm(),
                Err(error) => {
                    tracing::error!("Failed to persist migrated share intent: {error}")
                }
            }
        })?;
    Ok(())
}

/// Block until a background [`initialize_in_background`] has settled. Returns
/// immediately when none is in flight. Lets blocking-pool callers absorb the
/// wait before they reach per-file [`effective_shared`] calls on an async task.
pub fn wait_until_initialized() {
    let _ = global();
}

/// Settles a background initialization that ends without installing a store
/// (persist failure, panic, or a thread that never started) as failed, so
/// waiters in [`global`] fall through to the fail-closed path instead of
/// hanging.
struct PendingInit {
    generation: u64,
}

impl PendingInit {
    fn begin() -> Self {
        let generation = NEXT_INIT_GENERATION.fetch_add(1, Ordering::Relaxed);
        global_slot().set(Slot::Pending(generation));
        Self { generation }
    }

    fn disarm(self) {
        std::mem::forget(self);
    }
}

impl Drop for PendingInit {
    fn drop(&mut self) {
        if global_slot().settle_pending(self.generation, Slot::Failed) {
            FORCE_UNSHARED.store(true, Ordering::Release);
            bump_intent_epoch();
            tracing::error!(
                "Share-intent initialization did not complete; sharing is disabled for this session"
            );
        }
    }
}

/// Read a file another program may hold for a moment, as an antivirus or a
/// backup does just after a start.
fn read_patiently(path: &Path) -> io::Result<Vec<u8>> {
    let mut tries = 0;
    loop {
        match std::fs::read(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound && tries < 10 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
            result => return result,
        }
    }
}

/// Set a damaged store aside and go on without it. known.met has the unshares
/// and restrictions as well, and is absorbed next. For what only this file held,
/// sharing is held back as after a lost known.met, until the user lifts that.
fn replace_damaged(path: &Path, error: &serde_json::Error) -> io::Result<PersistedShareIntent> {
    let aside = path.with_extension(format!("damaged-{}", chrono::Utc::now().timestamp()));
    tracing::error!("Damaged {} ({error}); set aside as {}", path.display(), aside.display());
    std::fs::rename(path, &aside)?;
    let mut state = PersistedShareIntent { catalog_seen: true, ..Default::default() };
    note_fail_closed_entered(&mut state);
    Ok(state)
}

/// The store, and what is on disk of it: `None` for one that is not there, or
/// that says something else.
fn read_persisted(path: &Path) -> io::Result<(PersistedShareIntent, Option<PersistedShareIntent>)> {
    // Same interrupt window as identity/cryptkey: a parked backup with nothing
    // at `path` looks like a first run, and the persist that follows would then
    // restore the bak only to overwrite it with empty denied/allow sets.
    crate::security::recover_interrupted_replace(path);
    let state_existed = path.exists();
    let state = if state_existed {
        let data = read_patiently(path)?;
        let parsed: PersistedShareIntent = match serde_json::from_slice(&data) {
            Ok(parsed) => parsed,
            Err(error) => return replace_damaged(path, &error).map(|state| (state, None)),
        };
        if parsed.version != STATE_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported share-intent version {}", parsed.version),
            ));
        }
        if parsed
            .denied
            .len()
            .saturating_add(parsed.explicit_allow.len())
            > MAX_INTENTS
            || parsed.friends_only.len() > MAX_INTENTS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "share-intent store exceeds its safety limit",
            ));
        }
        let on_disk = parsed.clone();
        let mut parsed = parsed;
        parsed.settle_origins();
        (parsed, Some(on_disk))
    } else {
        (PersistedShareIntent::default(), None)
    };
    Ok(state)
}

fn absorb_known_catalog(data_dir: &Path, state: &mut PersistedShareIntent) {
    let known_path = data_dir.join("known.met");
    // The records alone: everything here goes by hash, and a path index held
    // by another program is no reason to go without them.
    let loaded = crate::storage::known_files::KnownFileList::load_records(&known_path);
    // Asked after the load, which goes on trying to restore a parked replace
    // backup. Asked before, a catalog it restored would read as missing and,
    // with `catalog_seen`, persist fail-closed for good. One still parked is
    // there all the same.
    let known_existed = known_path.exists()
        || crate::security::interrupted_replace_backup_exists(&known_path);
    match loaded {
        Ok(known) if known_existed => {
            state.catalog_seen = true;
            for record in known.all_records().filter(|record| !record.is_shared) {
                state.deny(normalize_hash(&record.file_hash), UnshareOrigin::Unknown);
            }
            // Added, never removed here: lifting a restriction goes through
            // `set_friends_only_batch` together with the known.met record.
            for record in known.all_records().filter(|record| record.friends_only) {
                if state.friends_only.len() >= MAX_INTENTS {
                    break;
                }
                state.friends_only.insert(normalize_hash(&record.file_hash));
            }
            // The unshares and restrictions past the readable part are gone
            // with it, as for a catalog that could not be read at all.
            if known.lost_records() {
                tracing::error!("known.met read only in part; enabling fail-closed sharing");
                note_fail_closed_entered(state);
            }
        }
        Ok(_) => {
            if state.catalog_seen {
                note_fail_closed_entered(state);
            }
        }
        // There, but not readable just now, which proves nothing lost. Failing
        // closed is saved and outlasts this session, so the choices already
        // recorded here stand as they are, and the next launch absorbs the
        // catalog again. Not when none was ever absorbed: its unshares are
        // then in no other place, and failing closed is what keeps them.
        Err(error)
            if state.catalog_seen
                && error.is::<crate::storage::known_files::CatalogUnreadable>() =>
        {
            tracing::warn!("{error}; share intent keeps what it already holds");
        }
        Err(error) => {
            tracing::error!(
                "known.met security-state load failed: {error}; enabling fail-closed sharing"
            );
            // A corrupt existing catalog is proof of prior state even on the
            // feature's first migration run.
            if known_existed || state.catalog_seen {
                state.catalog_seen = true;
                note_fail_closed_entered(state);
            }
        }
    }
}

/// Set once this process has put sharing into fail-closed mode, for the
/// notice that tells the user why their files are unshared.
static FAIL_CLOSED_THIS_SESSION: AtomicBool = AtomicBool::new(false);

fn note_fail_closed_entered(state: &mut PersistedShareIntent) {
    if !state.fail_closed {
        FAIL_CLOSED_THIS_SESSION.store(true, Ordering::Release);
    }
    state.fail_closed = true;
}

/// Whether this process lost the file catalog (damaged, or gone after it had
/// been seen) and so began failing closed: no file is offered unless the user
/// shared it themselves. Not set by a store already failing closed at launch.
pub fn fail_closed_this_session() -> bool {
    FAIL_CLOSED_THIS_SESSION.load(Ordering::Acquire)
}

fn persisted_store(
    path: std::path::PathBuf,
    state: PersistedShareIntent,
    on_disk: Option<&PersistedShareIntent>,
) -> io::Result<Arc<ShareIntentStore>> {
    let store = Arc::new(ShareIntentStore {
        view: parking_lot::RwLock::new(Arc::new(IntentView::of(&state))),
        path,
        state: parking_lot::RwLock::new(state),
        write_seq: parking_lot::Mutex::new(HashMap::new()),
        scope_seq: parking_lot::Mutex::new(HashMap::new()),
    });
    if on_disk != Some(&*store.state.read()) {
        store.persist_state(&store.state.read())?;
    }
    Ok(store)
}

/// Whether files nobody shared by name are held back, since a catalog was lost
/// in this session or an earlier one.
pub fn holds_back_new_files() -> bool {
    global().is_ok_and(|store| store.is_fail_closed())
}

pub fn leave_fail_closed(unshared: &[[u8; 16]]) -> io::Result<()> {
    global()?.leave_fail_closed(unshared)
}

#[cfg(test)]
fn install(
    path: std::path::PathBuf,
    state: PersistedShareIntent,
) -> io::Result<Arc<ShareIntentStore>> {
    let store = persisted_store(path, state, None)?;
    global_slot().set(Slot::Ready(store.clone()));
    Ok(store)
}

/// Persist and install the store for `generation`. A superseded
/// initialization neither writes nor installs.
fn install_pending(
    generation: u64,
    path: std::path::PathBuf,
    state: PersistedShareIntent,
    on_disk: Option<&PersistedShareIntent>,
) -> io::Result<()> {
    if !matches!(*global_slot().slot.read(), Slot::Pending(current) if current == generation) {
        return Ok(());
    }
    let store = persisted_store(path, state, on_disk)?;
    global_slot().settle_pending(generation, Slot::Ready(store));
    Ok(())
}

/// The installed store. While [`initialize_in_background`] is still migrating
/// known.met this blocks until it settles.
pub fn global() -> io::Result<Arc<ShareIntentStore>> {
    let global = global_slot();
    if let Some(result) = global.resolved() {
        return result;
    }
    let mut settle = global.settle.lock();
    loop {
        if let Some(result) = global.resolved() {
            return result;
        }
        global.settled.wait(&mut settle);
    }
}

pub fn effective_shared(hash: &[u8; 16], catalog_value: bool) -> bool {
    if FORCE_UNSHARED.load(Ordering::Acquire) {
        return false;
    }
    global()
        .map(|store| store.effective_shared(hash, catalog_value))
        .unwrap_or(false)
}

/// Whether the user restricted this content to friends. A store that failed to
/// initialize answers false here, but shares nothing at all then
/// ([`effective_shared`] is false for every hash).
pub fn is_friends_only(hash: &[u8; 16]) -> bool {
    global()
        .map(|store| store.is_friends_only(hash))
        .unwrap_or(false)
}

/// Every friends-only hash, for the backstops that otherwise read only
/// known.met. Never waits: before the store has settled this is empty, and
/// known.met's own records still apply.
pub fn friends_only_hashes_if_ready() -> HashSet<[u8; 16]> {
    let Some(Ok(store)) = global_slot().resolved() else {
        return HashSet::new();
    };
    let view = store.view.read().clone();
    (*view.friends_only).clone()
}

/// The hashes [`effective_shared`] refuses whatever the catalog says, as of
/// the last change that was saved. Never waits. Until the store has settled,
/// and if it failed to, that is every hash; before one is set up at all, which
/// is before the network starts, none.
pub fn denied_hashes_if_ready() -> Arc<DeniedHashes> {
    if FORCE_UNSHARED.load(Ordering::Acquire) {
        return DeniedHashes::everything();
    }
    match &*global_slot().slot.read() {
        Slot::Ready(store) => store.view.read().denied.clone(),
        Slot::Pending(_) | Slot::Failed => DeniedHashes::everything(),
        Slot::Uninitialized => Arc::default(),
    }
}

/// See [`ShareIntentStore::set_friends_only_batch`].
pub fn set_friends_only_batch(updates: &[([u8; 16], bool)]) -> io::Result<bool> {
    global()?.set_friends_only_batch(updates)
}

/// See [`ShareIntentStore::set_friends_only_recording`].
pub fn set_friends_only_recording(
    updates: &[([u8; 16], bool)],
) -> io::Result<RecordedWrite<bool>> {
    global()?.set_friends_only_recording(updates)
}

/// See [`ShareIntentStore::set_explicit_batch_recording`].
pub fn set_explicit_batch_recording(
    updates: &[([u8; 16], bool)],
    origin: UnshareOrigin,
) -> io::Result<RecordedWrite<ExplicitMark>> {
    global()?.set_explicit_batch_recording(updates, origin)
}

/// See [`ShareIntentStore::set_explicit_batch_from`]. Returns whether the
/// store changed (and was persisted).
pub fn set_explicit_batch_from(
    updates: &[([u8; 16], bool)],
    origin: UnshareOrigin,
) -> io::Result<bool> {
    global()?.set_explicit_batch_from(updates, origin)
}

/// See [`ShareIntentStore::unshare_origin`]. `None` too when the store is not
/// available.
pub fn unshare_origin(hash: &[u8; 16]) -> Option<UnshareOrigin> {
    global().ok()?.unshare_origin(hash)
}

/// See [`ShareIntentStore::set_explicit_batch_unless_newer`].
pub fn set_explicit_batch_unless_newer(
    updates: &[([u8; 16], bool)],
    ticket: u64,
) -> io::Result<bool> {
    global()?.set_explicit_batch_unless_newer(updates, ticket)
}

/// Enter durable fail-closed mode. If persistence fails, latch a process-local
/// unshared-all flag so rediscovery cannot publish until the store recovers.
pub fn enter_fail_closed() -> io::Result<()> {
    match global()?.enter_fail_closed() {
        Ok(()) => Ok(()),
        Err(error) => {
            force_unshared_all();
            Err(error)
        }
    }
}

pub fn note_catalog_missing() -> io::Result<()> {
    match global()?.note_catalog_missing() {
        Ok(()) => Ok(()),
        Err(error) => {
            force_unshared_all();
            Err(error)
        }
    }
}

pub fn force_unshared_all() {
    FORCE_UNSHARED.store(true, Ordering::Release);
    bump_intent_epoch();
}

#[cfg(test)]
pub fn clear_force_unshared_for_tests() {
    FORCE_UNSHARED.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_store(fail_closed: bool) -> ShareIntentStore {
        ShareIntentStore {
            view: Default::default(),
            path: std::env::temp_dir().join(format!(
                "ember-share-intent-test-{}-{}.json",
                std::process::id(),
                rand::random::<u64>()
            )),
            state: parking_lot::RwLock::new(PersistedShareIntent {
                fail_closed,
                ..Default::default()
            }),
            write_seq: parking_lot::Mutex::new(HashMap::new()),
            scope_seq: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    /// The snapshot has to answer as `effective_shared` does for a file the
    /// catalog says is shared.
    #[test]
    fn the_denied_snapshot_follows_every_change() {
        let _lock = test_store_lock();
        let store = test_store(false);
        let (a, b) = ([0x91; 16], [0x92; 16]);
        let agrees = |store: &ShareIntentStore| {
            let denied = store.view.read().denied.clone();
            for hash in [a, b] {
                assert_eq!(denied.contains(&hash), !store.effective_shared(&hash, true));
            }
        };
        let epoch = intent_epoch();
        let write = store
            .set_explicit_batch_recording(&[(a, false)], UnshareOrigin::User)
            .unwrap();
        assert!(store.view.read().denied.contains(&a));
        assert!(intent_epoch() > epoch);
        agrees(&store);
        store.restore_explicit_batch(&write.prior, write.seq);
        assert!(!store.view.read().denied.contains(&a));
        agrees(&store);
        store.set_explicit_batch_from(&[(a, false)], UnshareOrigin::Allowlist).unwrap();
        agrees(&store);
        store.set_explicit_batch(&[(a, true)]).unwrap();
        assert!(!store.view.read().denied.contains(&a), "a share lifts it");
        agrees(&store);

        // Failing closed, only what was shared by name is.
        store
            .mutate(|state| {
                state.fail_closed = true;
                Ok(())
            })
            .unwrap();
        assert!(!store.view.read().denied.contains(&a) && store.view.read().denied.contains(&b));
        agrees(&store);

        store.set_friends_only_batch(&[(b, true)]).unwrap();
        assert!(store.view.read().friends_only.contains(&b));
        let _ = std::fs::remove_file(&store.path);
    }

    #[test]
    fn everything_is_denied_while_the_store_is_unsettled() {
        let _lock = test_store_lock();
        let _reset = SlotReset;
        clear_force_unshared_for_tests();
        let pending = PendingInit::begin();
        assert!(denied_hashes_if_ready().contains(&[0x93; 16]));
        drop(pending);
        assert!(denied_hashes_if_ready().contains(&[0x93; 16]), "nor once it has failed");
    }

    #[test]
    fn a_recorded_write_is_undone_exactly_unless_written_since() {
        let store = test_store(false);
        let (listed, unset, touched) = ([0x81; 16], [0x82; 16], [0x83; 16]);
        store.set_explicit_batch_from(&[(listed, false)], UnshareOrigin::Allowlist).unwrap();
        let write = store
            .set_explicit_batch_recording(
                &[(listed, true), (unset, false), (touched, false)],
                UnshareOrigin::User,
            )
            .unwrap();
        assert_eq!(
            write.prior,
            [
                (listed, ExplicitMark::Denied(UnshareOrigin::Allowlist)),
                (unset, ExplicitMark::Unset),
                (touched, ExplicitMark::Unset),
            ]
        );
        // The same value written again is still a newer choice.
        store.set_explicit_batch(&[(touched, false)]).unwrap();

        let (kept, error) = store.restore_explicit_batch(&write.prior, write.seq);
        assert!(error.is_none());
        assert_eq!(kept, HashSet::from([touched]));
        assert_eq!(store.unshare_origin(&listed), Some(UnshareOrigin::Allowlist));
        assert!(store.effective_shared(&unset, true) && !store.effective_shared(&unset, false));
        assert!(!store.effective_shared(&touched, true));
        let _ = std::fs::remove_file(&store.path);
    }

    #[test]
    fn a_recorded_friends_only_write_is_undone_unless_written_since() {
        let store = test_store(false);
        let (plain, touched) = ([0x84; 16], [0x85; 16]);
        let write = store
            .set_friends_only_recording(&[(plain, true), (touched, true)])
            .unwrap();
        store.set_friends_only_batch(&[(touched, true)]).unwrap();
        let (kept, error) = store.restore_friends_only_batch(&write.prior, write.seq);
        assert!(error.is_none());
        assert_eq!(kept, HashSet::from([touched]));
        assert!(!store.is_friends_only(&plain));
        assert!(store.is_friends_only(&touched));
        let _ = std::fs::remove_file(&store.path);
    }

    #[test]
    fn friends_only_choices_are_kept_and_lifted() {
        let store = test_store(false);
        let (a, b) = ([0x61; 16], [0x62; 16]);
        assert!(store.set_friends_only_batch(&[(a, true), (b, true)]).unwrap());
        assert!(store.is_friends_only(&a) && store.is_friends_only(&b));
        assert!(!store.set_friends_only_batch(&[(a, true)]).unwrap(), "already in effect");

        assert!(store.set_friends_only_batch(&[(b, false)]).unwrap());
        assert!(store.is_friends_only(&a) && !store.is_friends_only(&b));

        let written: PersistedShareIntent =
            serde_json::from_slice(&std::fs::read(&store.path).unwrap()).unwrap();
        assert!(written.friends_only.contains(&hex::encode(a)), "persisted");
        assert!(!written.friends_only.contains(&hex::encode(b)));
        let _ = std::fs::remove_file(&store.path);
    }

    #[test]
    fn a_store_written_before_friends_only_was_kept_still_loads() {
        let old = br#"{"version":1,"catalog_seen":true,"fail_closed":false,"denied":[],"explicit_allow":[]}"#;
        let parsed: PersistedShareIntent = serde_json::from_slice(old).unwrap();
        assert!(parsed.friends_only.is_empty());
    }

    #[test]
    fn an_unshare_keeps_who_made_it() {
        let store = test_store(false);
        let (listed, by_user, both) = ([0x71; 16], [0x72; 16], [0x73; 16]);
        store
            .set_explicit_batch_from(&[(listed, false), (both, false)], UnshareOrigin::Allowlist)
            .unwrap();
        store.set_explicit_batch(&[(by_user, false), (both, false)]).unwrap();
        assert_eq!(store.unshare_origin(&listed), Some(UnshareOrigin::Allowlist));
        assert_eq!(store.unshare_origin(&by_user), Some(UnshareOrigin::User));
        assert_eq!(store.unshare_origin(&both), Some(UnshareOrigin::User), "the user's unshare wins");

        // A list withholding, or a re-asserted denial, does not relabel the
        // user's unshare.
        assert!(!store
            .set_explicit_batch_from(&[(by_user, false)], UnshareOrigin::Allowlist)
            .unwrap());
        store.set_explicit_batch_unless_newer(&[(by_user, false)], write_ticket()).unwrap();
        assert_eq!(store.unshare_origin(&by_user), Some(UnshareOrigin::User));

        // A share clears the origin, and a later denial records its own.
        store.set_explicit_batch(&[(listed, true)]).unwrap();
        assert_eq!(store.unshare_origin(&listed), None);
        store.set_explicit_batch_unless_newer(&[(listed, false)], write_ticket()).unwrap();
        assert_eq!(store.unshare_origin(&listed), Some(UnshareOrigin::Unknown));

        let written: PersistedShareIntent =
            serde_json::from_slice(&std::fs::read(&store.path).unwrap()).unwrap();
        assert!(written.origins_recorded);
        assert!(written.origin_unknown.contains(&hex::encode(listed)));
        let _ = std::fs::remove_file(&store.path);
    }

    /// A damaged store once kept Ember from starting at all, every time.
    #[test]
    fn a_damaged_store_is_set_aside_and_new_files_are_held_back() {
        let base = temp_base("damaged");
        let path = base.join(STATE_FILE);
        std::fs::write(&path, b"{ not json").unwrap();
        let (state, on_disk) = read_persisted(&path).unwrap();
        assert!(state.fail_closed && state.catalog_seen);
        assert_eq!(on_disk, None);
        assert!(!path.exists());
        let kept = std::fs::read_dir(&base)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().contains("damaged-"));
        assert!(kept, "the damaged file is kept");
        let _ = std::fs::remove_dir_all(base);
    }

    /// With the disk full, writing again what was there already kept Ember from
    /// starting.
    #[test]
    fn a_store_that_did_not_change_is_not_written_again() {
        let base = temp_base("unchanged");
        let path = base.join(STATE_FILE);
        write_state(&path, &PersistedShareIntent { catalog_seen: true, origins_recorded: true, ..Default::default() })
            .unwrap();
        let (state, on_disk) = read_persisted(&path).unwrap();
        assert_eq!(on_disk.as_ref(), Some(&state));
        std::fs::remove_file(&path).unwrap();
        persisted_store(path.clone(), state.clone(), on_disk.as_ref()).unwrap();
        assert!(!path.exists());
        let store = persisted_store(path.clone(), PersistedShareIntent { fail_closed: true, ..state }, on_disk.as_ref())
            .unwrap();
        assert!(path.exists() && store.is_fail_closed());
        let listed = [0x5A; 16];
        assert!(!store.effective_shared(&listed, true));
        store.leave_fail_closed(&[listed]).unwrap();
        assert!(!read_persisted(&path).unwrap().0.fail_closed);
        assert!(!store.effective_shared(&listed, true), "one listed as not shared stays so");
        assert!(store.effective_shared(&[0x5B; 16], true), "a new one is shared");
        let _ = std::fs::remove_dir_all(base);
    }

    /// A store from before origins were recorded, or rewritten by such a
    /// build after a downgrade, cannot say who unshared anything.
    #[test]
    fn a_store_without_origins_loads_its_denials_as_unknown() {
        let base = temp_base("origins");
        let path = base.join(STATE_FILE);
        let hash = hex::encode([0x74; 16]);
        std::fs::write(
            &path,
            format!(
                r#"{{"version":1,"catalog_seen":true,"fail_closed":false,"denied":["{hash}"],"explicit_allow":[],"auto_denied":["{hash}"]}}"#
            ),
        )
        .unwrap();
        let (state, on_disk) = read_persisted(&path).unwrap();
        assert_ne!(on_disk.as_ref(), Some(&state), "to be written with the origins");
        assert!(state.origins_recorded);
        assert_eq!(state.origin_of(&hash), Some(UnshareOrigin::Unknown));

        let mut fresh = PersistedShareIntent::default();
        fresh.settle_origins();
        assert!(fresh.origins_recorded, "a new store records origins from the start");
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn queued_deny_cannot_override_a_newer_share() {
        let store = test_store(false);
        let (reshared, untouched) = ([0x51; 16], [0x52; 16]);
        // The reconcile decides to deny both, but its write is deferred.
        let ticket = write_ticket();
        // Meanwhile the user re-shares one of them; an allow already in
        // effect still counts as the newer write.
        store.set_explicit_batch(&[(reshared, true)]).unwrap();
        store.set_explicit_batch(&[(reshared, true)]).unwrap();

        store
            .set_explicit_batch_unless_newer(&[(reshared, false), (untouched, false)], ticket)
            .unwrap();
        assert!(
            store.effective_shared(&reshared, false),
            "a deny queued before the re-share must not re-deny it"
        );
        assert!(
            !store.effective_shared(&untouched, true),
            "hashes nobody wrote since the ticket still get the deny"
        );

        // A write made after the stale one still applies normally.
        store.set_explicit_batch(&[(reshared, false)]).unwrap();
        assert!(!store.effective_shared(&reshared, true));
        let _ = std::fs::remove_file(&store.path);
    }

    #[test]
    fn fail_closed_requires_explicit_allow() {
        let store = test_store(true);
        let hash = [0x42; 16];
        assert!(!store.effective_shared(&hash, true));
        store.set_explicit_batch(&[(hash, true)]).unwrap();
        assert!(store.effective_shared(&hash, false));
        store.set_explicit_batch(&[(hash, false)]).unwrap();
        assert!(!store.effective_shared(&hash, true));
        let _ = std::fs::remove_file(&store.path);
    }

    #[test]
    fn deny_is_independent_of_catalog_value() {
        let store = test_store(false);
        let hash = [0x24; 16];
        store.set_explicit_batch(&[(hash, false)]).unwrap();
        assert!(!store.effective_shared(&hash, true));
        let _ = std::fs::remove_file(&store.path);
    }

    #[test]
    fn batch_already_in_effect_is_not_persisted() {
        let store = test_store(false);
        let (a, b) = ([0x31; 16], [0x32; 16]);
        assert!(store.set_explicit_batch(&[(a, false), (b, true)]).unwrap());
        assert!(store.path.exists());
        std::fs::remove_file(&store.path).unwrap();

        assert!(!store.set_explicit_batch(&[(a, false), (b, true)]).unwrap());
        assert!(!store.set_explicit_batch(&[]).unwrap());
        assert!(
            !store.path.exists(),
            "a batch that changes nothing must not rewrite the store"
        );

        assert!(store.set_explicit_batch(&[(a, false), (b, false)]).unwrap());
        assert!(store.path.exists(), "a real change is still persisted");
        assert!(!store.effective_shared(&b, true));
        let _ = std::fs::remove_file(&store.path);
    }

    #[test]
    fn force_unshared_blocks_even_without_durable_fail_closed() {
        let _lock = test_store_lock();
        clear_force_unshared_for_tests();
        let store = test_store(false);
        let hash = [0x11; 16];
        assert!(store.effective_shared(&hash, true));
        force_unshared_all();
        assert!(!effective_shared(&hash, true));
        clear_force_unshared_for_tests();
        let _ = std::fs::remove_file(&store.path);
    }

    fn save_catalog_with_unshared(base: &Path, hash: [u8; 16]) {
        use crate::storage::known_files::{KnownFileList, KnownFileRecord};
        let mut known = KnownFileList::new();
        known.add_or_update(KnownFileRecord {
            file_hash: hash,
            part_hashes: Vec::new(),
            file_name: "unshared.bin".into(),
            file_size: 4,
            file_path: base.join("unshared.bin").to_string_lossy().into_owned(),
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            modified_at: 1,
            all_time_transferred: 0,
            all_time_requested: 0,
            all_time_accepted: 0,
            upload_priority: 0,
            last_publish_src: 0,
            last_shared: 0,
            is_shared: false,
            friends_only: false,
            complete_sources: 0,
            last_ember_source_publish: 0,
            last_ember_keyword_publish: 0,
            media: None,
            media_scanned: false,
        });
        known.save(&base.join("known.met")).unwrap();
    }

    fn temp_base(label: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!(
            "ember-share-intent-{label}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn migrates_unshared_known_record_and_detects_later_loss() {
        let _lock = test_store_lock();
        let base = temp_base("migration");
        let hash = [0x5a; 16];
        save_catalog_with_unshared(&base, hash);

        let migrated = initialize(&base).unwrap();
        assert!(!migrated.effective_shared(&hash, true));
        std::fs::remove_file(base.join("known.met")).unwrap();
        let after_loss = initialize(&base).unwrap();
        assert!(after_loss.is_fail_closed());
        assert!(!after_loss.effective_shared(&[0x77; 16], true));
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn initialize_restores_interrupted_replace_before_first_run_persist() {
        let _lock = test_store_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-share-intent-recover-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let hash = [0x7e; 16];
        let first = initialize(&base).unwrap();
        first.set_explicit_batch(&[(hash, false)]).unwrap();
        assert!(!first.effective_shared(&hash, true));
        let path = base.join("share_intent.json");
        let bak = path.with_file_name("share_intent.json.ember-replace-bak");
        std::fs::rename(&path, &bak).unwrap();
        let restored = initialize(&base).unwrap();
        assert!(
            !restored.effective_shared(&hash, true),
            "denied hashes parked in the replace backup must survive a missing live file"
        );
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn background_initialize_migrates_catalog_before_readers_see_it() {
        let _lock = test_store_lock();
        let base = temp_base("background");
        let hash = [0x3c; 16];
        save_catalog_with_unshared(&base, hash);

        initialize_in_background(&base).unwrap();
        let store = global().unwrap();
        assert!(!store.effective_shared(&hash, true));
        assert!(!effective_shared(&hash, true));
        let _ = std::fs::remove_dir_all(base);
    }

    /// Tests that drive the slot by hand must not leave it `Pending` when they
    /// fail: every later `global()` caller in the test binary would hang.
    struct SlotReset;

    impl Drop for SlotReset {
        fn drop(&mut self) {
            global_slot().set(Slot::Uninitialized);
            clear_force_unshared_for_tests();
        }
    }

    #[test]
    fn global_waits_for_pending_initialization() {
        let _lock = test_store_lock();
        let _reset = SlotReset;
        let base = temp_base("pending");
        let pending = PendingInit::begin();
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || tx.send(global().is_ok()).unwrap());
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(100)).is_err(),
            "readers must not observe a store before the catalog migration lands"
        );
        install_pending(
            pending.generation,
            base.join(STATE_FILE),
            PersistedShareIntent::default(),
            None,
        )
        .unwrap();
        pending.disarm();
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap());
        waiter.join().unwrap();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn abandoned_initialization_settles_fail_closed() {
        let _lock = test_store_lock();
        let _reset = SlotReset;
        drop(PendingInit::begin());
        assert!(global().is_err());
        assert!(!effective_shared(&[0x19; 16], true));
    }

    #[test]
    fn stale_pending_guard_cannot_settle_a_newer_initialization() {
        let _lock = test_store_lock();
        let _reset = SlotReset;
        let base = temp_base("stale");
        let stale = PendingInit::begin();
        let current = PendingInit::begin();
        drop(stale);
        assert!(
            matches!(*global_slot().slot.read(), Slot::Pending(g) if g == current.generation)
        );
        install_pending(
            current.generation,
            base.join(STATE_FILE),
            PersistedShareIntent::default(),
            None,
        )
        .unwrap();
        current.disarm();
        assert!(global().is_ok());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn known_met_writes_wait_for_pending_initialization() {
        let _lock = test_store_lock();
        let _reset = SlotReset;
        let base = temp_base("write-gate");
        let pending = PendingInit::begin();
        let writer_base = base.clone();
        let writer = std::thread::spawn(move || {
            crate::storage::known_files::KnownFileList::new()
                .save(&writer_base.join("known.met"))
                .unwrap()
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            !base.join("known.met").exists(),
            "known.met must not be rewritten while the migration may be reading it"
        );
        install_pending(
            pending.generation,
            base.join(STATE_FILE),
            PersistedShareIntent::default(),
            None,
        )
        .unwrap();
        pending.disarm();
        writer.join().unwrap();
        assert!(base.join("known.met").exists());
        let _ = std::fs::remove_dir_all(base);
    }

    /// The unshares are in known.met itself, so they are taken in, and sharing
    /// does not fail closed, though its path index cannot be read.
    #[test]
    fn an_unreadable_path_index_does_not_fail_closed() {
        let _lock = test_store_lock();
        let base = temp_base("index-unreadable");
        let hash = [0x6e; 16];
        save_catalog_with_unshared(&base, hash);
        let index = base.join("known_paths.dat");
        std::fs::remove_file(&index).ok();
        std::fs::create_dir(&index).unwrap();
        let store = initialize(&base).unwrap();
        assert!(!store.is_fail_closed());
        assert!(!store.effective_shared(&hash, true));
        let _ = std::fs::remove_dir_all(base);
    }

    /// A scanner holding the parked catalog at launch must not turn sharing
    /// off for good, unless its unshares were never taken in here.
    #[cfg(windows)]
    #[test]
    fn a_parked_catalog_that_is_held_does_not_fail_closed() {
        use std::os::windows::fs::OpenOptionsExt;
        let _lock = test_store_lock();
        let park_and_hold = |base: &Path| {
            let bak = base.join("known.met.ember-replace-bak");
            std::fs::rename(base.join("known.met"), &bak).unwrap();
            // Shared for reading only, so not for a rename.
            std::fs::OpenOptions::new().read(true).share_mode(1).open(&bak).unwrap()
        };
        let hash = [0x6c; 16];
        let base = temp_base("parked-held");
        save_catalog_with_unshared(&base, hash);
        initialize(&base).unwrap();
        let held = park_and_hold(&base);
        let store = initialize(&base).unwrap();
        assert!(!store.is_fail_closed());
        assert!(!store.effective_shared(&hash, true), "what it held already stands");
        assert!(store.effective_shared(&[0x6d; 16], true));
        drop(held);
        let store = initialize(&base).unwrap();
        assert!(!store.is_fail_closed() && !store.effective_shared(&hash, true));
        let _ = std::fs::remove_dir_all(base);

        let base = temp_base("parked-unseen");
        save_catalog_with_unshared(&base, hash);
        std::fs::remove_file(base.join(STATE_FILE)).ok();
        let held = park_and_hold(&base);
        assert!(initialize(&base).unwrap().is_fail_closed(), "its unshares are known nowhere else");
        drop(held);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn parked_catalog_backup_is_restored_before_the_missing_check() {
        let _lock = test_store_lock();
        let base = temp_base("parked-catalog");
        let hash = [0x6b; 16];
        save_catalog_with_unshared(&base, hash);
        initialize(&base).unwrap();
        std::fs::rename(
            base.join("known.met"),
            base.join("known.met.ember-replace-bak"),
        )
        .unwrap();
        let reopened = initialize(&base).unwrap();
        assert!(
            !reopened.is_fail_closed(),
            "a restorable catalog is not a lost one"
        );
        assert!(!reopened.effective_shared(&hash, true));
        let _ = std::fs::remove_dir_all(base);
    }
}
