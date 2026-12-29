//! Background persistence: credits, `server.met`, `ipfilter.dat`, and the
//! AICH cache.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;

/// Cap on `pending_known2_sets`: recovery sets computed this session and not
/// yet appended to `known2_64.met`. The file itself has no cap (see
/// `ed2k::aich::Known2Store`); this only bounds what can pile up in memory if
/// appends keep failing, and a queue this deep means something is wrong.
pub(super) const MAX_AICH_HASH_SETS: usize = 10_000;

/// Soft cap on `aich_root_map` (ed2k → AICH root hash). At ~60 B per
/// entry, 100k mappings is ~6 MB — well within budget, but we log a
/// warning past this point so a runaway insert path is observable in
/// production logs without silently degrading corruption-recovery
/// integrity (eviction would risk losing the only trusted root for
/// a given file).
pub(super) const MAX_AICH_ROOT_MAP_SOFT_CAP: usize = 100_000;
pub(super) static AICH_CACHE_WRITE_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> =
    std::sync::OnceLock::new();

pub(super) fn persist_aich_cache_entry(
    path: &Path,
    file_hash: [u8; 16],
    aich_hash: [u8; 20],
) -> std::io::Result<()> {
    let _guard = AICH_CACHE_WRITE_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .map_err(|_| std::io::Error::other("AICH cache lock poisoned"))?;
    const MAX_CACHE_BYTES: u64 = 16 * 1024 * 1024;
    let mut entries = std::collections::BTreeMap::<String, String>::new();
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.len() > MAX_CACHE_BYTES => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "AICH cache exceeds size limit",
            ));
        }
        Ok(_) => {
            let contents = std::fs::read_to_string(path)?;
            for line in contents.lines() {
                let Some((file, root)) = line.split_once('=') else {
                    continue;
                };
                if file.len() == 32
                    && root.len() == 40
                    && file.bytes().all(|byte| byte.is_ascii_hexdigit())
                    && root.bytes().all(|byte| byte.is_ascii_hexdigit())
                    && entries.len() < MAX_AICH_ROOT_MAP_SOFT_CAP
                {
                    entries.insert(file.to_ascii_lowercase(), root.to_ascii_lowercase());
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    entries.insert(hex::encode(file_hash), hex::encode(aich_hash));
    if entries.len() > MAX_AICH_ROOT_MAP_SOFT_CAP {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "AICH cache entry limit reached",
        ));
    }
    let mut output = String::with_capacity(entries.len().saturating_mul(74));
    for (file, root) in entries {
        output.push_str(&file);
        output.push('=');
        output.push_str(&root);
        output.push('\n');
    }
    crate::security::atomic_write(path, output.as_bytes(), true)
}

pub(super) async fn flush_credit_state(
    credit_manager: &Arc<RwLock<CreditManager>>,
    db: &Arc<Database>,
    data_dir: &std::path::Path,
    cleanup_stale: bool,
    save_ownership: &Arc<tokio::sync::Mutex<()>>,
) {
    // Serialize snapshot creation as well as persistence. If two callers
    // captured snapshots first and only serialized the writes, an older
    // snapshot could acquire the slot second and overwrite the newer flush.
    let ownership = save_ownership.clone().lock_owned().await;
    if cleanup_stale {
        let mut cm_w = credit_manager.write().await;
        cm_w.cleanup_stale(ed2k::credits::CREDIT_EXPIRY_DAYS);
    }

    // Skip the whole sequence when nothing has changed since the last
    // successful flush. It is expensive — a SQLite transaction, an
    // `incremental_vacuum`, a `clients.met` copy and an fsync'd rewrite — and
    // this ran unconditionally every 60s, rewriting byte-identical state
    // ~1,440 times a day on a node whose peers had gone quiet. The sweep
    // above marks dirty when it evicts, so ageing still gets persisted; the
    // generation is captured after it for that reason.
    let flush_generation = {
        let cm = credit_manager.read().await;
        if !cm.is_dirty() {
            return;
        }
        cm.dirty_generation()
    };

    fn credit_row(r: &ed2k::credits::CreditRecord) -> crate::storage::database::CreditRow {
        (
            r.user_hash,
            r.uploaded,
            r.downloaded,
            r.last_seen,
            r.persisted_public_key().to_vec(),
            r.ident_ip,
            r.ident_state.to_u8(),
            r.ember_hash,
            r.crypto_verified_once,
            r.peer_name.clone(),
            r.client_software.clone(),
            r.seen_ip,
        )
    }
    // Only the rows touched since the last successful flush are written: a
    // key still in the map is upserted, one that is gone is deleted. The
    // keys are taken under the write lock, which is then downgraded so the
    // row copies and the `clients.met` serialization see exactly that state
    // while readers (the upload dispatcher) keep running.
    let (serialized_bytes, flush_keys, owned, removed, links, key_links) = {
        let mut cm_w = credit_manager.write().await;
        let flush_keys = cm_w.begin_flush();
        let cm = cm_w.downgrade();
        let bytes = cm.serialize();
        let mut records: Vec<crate::storage::database::CreditRow> = Vec::new();
        let mut removed: Vec<[u8; 16]> = Vec::new();
        // `proven_ember_hash` of each row written, which lives in its own table.
        let mut links: Vec<([u8; 16], Option<[u8; 16]>)> = Vec::new();
        // And its key link, which lives in another.
        let mut key_links: Vec<([u8; 16], Option<([u8; 16], Vec<u8>)>)> = Vec::new();
        let key_link = |r: &ed2k::credits::CreditRecord| {
            r.signed_ember_link().map(|(eh, key)| (eh, key.to_vec()))
        };
        if flush_keys.full_sync {
            for r in cm.all_records() {
                records.push(credit_row(r));
                if r.proven_ember_hash.is_some() {
                    links.push((r.user_hash, r.proven_ember_hash));
                }
                if let Some(link) = key_link(r) {
                    key_links.push((r.user_hash, Some(link)));
                }
            }
        } else {
            for key in &flush_keys.credit_keys {
                match cm.get_record(key) {
                    Some(r) => {
                        records.push(credit_row(r));
                        links.push((r.user_hash, r.proven_ember_hash));
                        key_links.push((r.user_hash, key_link(r)));
                    }
                    None => removed.push(*key),
                }
            }
        }
        (bytes, flush_keys, records, removed, links, key_links)
    };
    let full_sync = flush_keys.full_sync;
    // Own the save slot through the blocking DB/cache write itself. If the
    // async parent is aborted while spawn_blocking is running, this owned
    // guard remains inside the blocking closure, so shutdown cannot race a
    // newer snapshot against the still-running periodic write. The closure
    // hands the guard back so it is held until `finish_flush` below has run:
    // released earlier, the next flush could `begin_flush` in between.
    let db_ref = db.clone();
    let data_dir = data_dir.to_path_buf();
    let save_result = tokio::task::spawn_blocking(move || {
        let refs: Vec<crate::storage::database::CreditRowRef<'_>> = owned
            .iter()
            .map(|(h, u, d, l, p, ip, st, eh, cv, name, software, seen)| {
                (
                    h,
                    *u,
                    *d,
                    *l,
                    p.as_slice(),
                    *ip,
                    *st,
                    eh.as_ref(),
                    *cv,
                    name.as_str(),
                    software.as_str(),
                    *seen,
                )
            })
            .collect();
        // Persist SQLite first: it is authoritative on load. Only refresh the
        // clients.met cache after that transaction succeeds.
        let result = if full_sync {
            db_ref.sync_all_credits(&refs)
        } else {
            db_ref.save_credit_changes(&refs, &removed)
        };
        // Display-only, so a failure here is logged rather than holding the
        // credits back: the next touch of the row writes it again.
        if result.is_ok() {
            if let Err(e) = db_ref.save_credit_ember_links(&links, &removed, full_sync) {
                debug!("Failed to save Known Ember Peers links: {e}");
            }
            // Logged too: a link that misses disk is proven again on the
            // peer's next session, and the next touch of the row rewrites it.
            if let Err(e) = db_ref.save_credit_key_links(&key_links, &removed, full_sync) {
                debug!("Failed to save Ember key links: {e}");
            }
        }
        if result.is_ok() && (full_sync || !removed.is_empty()) {
            db_ref.incremental_vacuum();
        }
        let mut cache_written = false;
        if result.is_ok() {
            let clients_met = data_dir.join("clients.met");
            let clients_bak = data_dir.join("clients.met.bak");
            if clients_met.exists() {
                if let Err(e) = std::fs::copy(&clients_met, &clients_bak) {
                    debug!("Failed to create clients.met backup: {e}");
                }
            }
            match crate::security::atomic_write(&clients_met, &serialized_bytes, false) {
                Ok(()) => cache_written = true,
                Err(e) => debug!("Failed to finalize clients.met: {e}"),
            }
        }
        (result, cache_written, ownership)
    })
    .await;
    match &save_result {
        Ok((Ok(()), cache_written, _)) => {
            let mut cm = credit_manager.write().await;
            // SQLite holds this flush's rows. Keys marked while the blocking
            // write ran are in the unsaved set, untouched by this.
            cm.finish_flush(&flush_keys);
            if *cache_written {
                // Disk now matches the snapshot. A mutation that landed while
                // the blocking write ran bumped the generation, so the flag
                // stays set and the next tick persists it instead of dropping
                // it.
                cm.mark_saved_if_generation(flush_generation);
            } else {
                debug!("clients.met cache write failed; keeping credits dirty for the next tick");
            }
        }
        Ok((Err(e), _, _)) => error!("Failed to save credits: {e}"),
        Err(e) => error!("Credit save task failed: {e}"),
    }
    if !matches!(save_result, Ok((Ok(()), _, _))) {
        debug!("Skipping clients.met cache write because the DB credit flush failed");
    }
    drop(save_result);
}

pub(super) fn spawn_credit_flush(
    credit_manager: Arc<RwLock<CreditManager>>,
    db: Arc<Database>,
    data_dir: std::path::PathBuf,
    cleanup_stale: bool,
    save_ownership: Arc<tokio::sync::Mutex<()>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        flush_credit_state(
            &credit_manager,
            &db,
            &data_dir,
            cleanup_stale,
            &save_ownership,
        )
        .await;
    })
}

/// Serialize `server.met` on the network task, write it on the blocking pool
/// so select-arm saves don't stall UDP/timers/IPC on disk sync.
///
/// Each call bumps `generation`; a writer only commits if it is still the
/// latest generation when it reaches disk, so overlapping saves cannot
/// clobber newer metadata with an older snapshot.
pub(super) fn spawn_save_server_met(
    list: &ed2k::server_list::ServerList,
    path: PathBuf,
    generation: &std::sync::Arc<std::sync::atomic::AtomicU64>,
    save_lock: &std::sync::Arc<std::sync::Mutex<()>>,
) {
    let gen = generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    match list.to_server_met_bytes() {
        Ok(buf) => {
            let generation = generation.clone();
            let save_lock = save_lock.clone();
            tokio::task::spawn_blocking(move || {
                let _guard = match save_lock.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if generation.load(std::sync::atomic::Ordering::Relaxed) != gen {
                    return;
                }
                if let Err(e) = ed2k::server_list::ServerList::write_server_met_bytes(&path, &buf) {
                    warn!("Failed to save server.met: {e}");
                }
            });
        }
        Err(e) => warn!("Failed to serialize server.met: {e}"),
    }
}

/// Persist the live range list to `ipfilter.dat` after a manual edit.
///
/// Adding or removing a range used to touch memory only, so a range the user
/// blocked was gone after the next launch and one they deliberately unblocked
/// came back — a security control silently reverting while the Security page
/// reported success. Only the row pointers are taken here on the network task;
/// writing the list out, a second or so for a large one, is the blocking
/// pool's, and is skipped for an edit a newer one has superseded.
pub(super) fn spawn_save_ipfilter_dat(ip_filter: &IpFilter, path: PathBuf) {
    if ipfilter_dat_may_be_written(ip_filter) {
        spawn_ordered_ipfilter_rows(path, next_ipfilter_save_generation(), ip_filter.rows());
    }
}

/// [`spawn_save_ipfilter_dat`] for edits made while a list was being loaded,
/// unless another has been installed since that load read it at `generation`.
pub(super) fn spawn_save_ipfilter_dat_if_current(ip_filter: &IpFilter, path: PathBuf, generation: u64) {
    use std::sync::atomic::Ordering;
    if !ipfilter_dat_may_be_written(ip_filter) {
        return;
    }
    let next = generation + 1;
    if IPFILTER_SAVE_GENERATION
        .compare_exchange(generation, next, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        spawn_ordered_ipfilter_rows(path, next, ip_filter.rows());
    } else {
        debug!("A newer ipfilter.dat was installed; your edits are re-applied when it loads");
    }
}

fn ipfilter_dat_may_be_written(ip_filter: &IpFilter) -> bool {
    // Never serialize a list that was never read. Startup skips the file
    // entirely while the filter is disabled, so writing the live (empty)
    // list would replace the user's whole downloaded blacklist with the one
    // range they just added. An edit waits for the list to load first
    // (`ensure_ipfilter_loading`), so this is reached when that failed.
    if !ip_filter.has_loaded_ranges() {
        warn!("Not writing ipfilter.dat: the persisted list was never loaded this session");
        return false;
    }
    true
}

fn spawn_ordered_ipfilter_rows(
    path: PathBuf,
    gen: u64,
    rows: kad::ip_filter::IpFilterRows,
) -> tokio::task::JoinHandle<()> {
    // Permit rows block nothing, and a file of them alone loads as a list with
    // no ranges: no blocked range left is no file.
    queue_ipfilter_write(path, gen, move || {
        if rows.blocks_nothing() {
            Vec::new()
        } else {
            kad::ip_filter::saved_by_ember(rows.canonical_dat_bytes())
        }
    })
}

static IPFILTER_SAVE_GENERATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
static IPFILTER_SAVE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The same generation + lock gate as [`spawn_save_server_met`]: each edit
/// spawns its own full rewrite, the blocking pool runs them in any order, and
/// without the gate the last rename to land — not the last edit — decided
/// what was on disk.
fn queue_ipfilter_write(
    path: PathBuf,
    gen: u64,
    bytes: impl FnOnce() -> Vec<u8> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    use std::sync::atomic::Ordering;
    tokio::task::spawn_blocking(move || {
        let _guard = IPFILTER_SAVE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if IPFILTER_SAVE_GENERATION.load(Ordering::Acquire) != gen {
            return;
        }
        let bytes = bytes();
        // No ranges left: an absent file is "nothing to filter", where an
        // empty one reads at startup as a damaged list and fails closed.
        if bytes.is_empty() {
            // Settle a parked replace first, or it would be restored over the
            // absent file and bring the old list back.
            crate::security::recover_interrupted_replace(&path);
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => warn!("Failed to remove the emptied ipfilter.dat: {e}"),
            }
            return;
        }
        let bytes = kad::ip_filter::fit_for_older_versions(&bytes);
        // Refused over the loader's limit: the list on disk still loads, and
        // the edit is re-applied to it then (`load_ipfilter_with_edits`).
        if let Err(e) = check_ipfilter_size(&bytes)
            .and_then(|()| crate::security::atomic_write(&path, &bytes, false))
        {
            warn!("Failed to persist ipfilter.dat after a manual range change: {e}");
        }
    })
}

fn next_ipfilter_save_generation() -> u64 {
    IPFILTER_SAVE_GENERATION.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1
}

#[cfg(test)]
fn spawn_ordered_ipfilter_write(path: PathBuf, bytes: Vec<u8>) -> tokio::task::JoinHandle<()> {
    queue_ipfilter_write(path, next_ipfilter_save_generation(), move || bytes)
}

/// An error for a list the loader would refuse to read back. Converting one
/// to the canonical text can take it over the limit its source was under.
fn check_ipfilter_size(bytes: &[u8]) -> std::io::Result<()> {
    const MAX: usize = kad::ip_filter::MAX_IPFILTER_FILE_BYTES;
    if bytes.len() > MAX {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "the IP filter is {} bytes, over the {} MiB limit",
                bytes.len(),
                MAX / (1024 * 1024)
            ),
        ));
    }
    Ok(())
}

/// Make every manual-edit save queued so far a no-op. For a caller about to
/// replace the live list wholesale: those saves serialize the list it is
/// replacing.
pub(super) fn supersede_queued_ipfilter_saves() {
    next_ipfilter_save_generation();
}

/// Replace `ipfilter.dat` through the manual-edit gate: supersedes every
/// queued edit save and writes after any already in progress, so neither can
/// land an older list over this one. Every writer of `ipfilter.dat` outside
/// startup must come through here. A list over the loader's size limit is
/// refused with the installed one, and any queued edit save, left as they
/// were. Blocks; call from the blocking pool.
pub(crate) fn write_ipfilter_dat_superseding(
    path: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<()> {
    install_ipfilter_dat(path, bytes, std::time::Duration::ZERO)
}

/// [`write_ipfilter_dat_superseding`] for an automatic update. One comes every
/// day, so the list kept to go back to is replaced only once it is a week old:
/// a bad list is not always noticed by the next day.
pub(crate) fn write_ipfilter_dat_updating(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    install_ipfilter_dat(path, bytes, std::time::Duration::from_secs(7 * 24 * 3600))
}

fn install_ipfilter_dat(
    path: &std::path::Path,
    bytes: &[u8],
    keep_previous_for: std::time::Duration,
) -> std::io::Result<()> {
    let bytes = kad::ip_filter::fit_for_older_versions(bytes);
    check_ipfilter_size(&bytes)?;
    supersede_queued_ipfilter_saves();
    let _guard = IPFILTER_SAVE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let kept = keep_previous_ipfilter(path, &bytes, keep_previous_for);
    let written = crate::security::atomic_write(path, &bytes, false);
    if kept && written.is_ok() {
        date_previous_ipfilter(path);
    }
    // Again now the file has changed: a load that noted the generation before
    // this and read the old list must not take itself for current.
    supersede_queued_ipfilter_saves();
    written
}

/// The list the last install replaced, beside the installed one: what to
/// import to go back to it.
pub(crate) const PREVIOUS_IPFILTER_NAME: &str = "ipfilter.previous.dat";

/// Set the list at `path` aside before `bytes` replace it, unless the one set
/// aside before is younger than `keep_for`. Best effort: a new list is not to
/// be refused for want of room for the old one. Returns whether it was, for
/// [`date_previous_ipfilter`] once the new one is in.
fn keep_previous_ipfilter(path: &std::path::Path, bytes: &[u8], keep_for: std::time::Duration) -> bool {
    crate::security::recover_interrupted_replace(path);
    let same_length = std::fs::metadata(path).is_ok_and(|meta| meta.len() == bytes.len() as u64);
    if !path.exists() || (same_length && std::fs::read(path).is_ok_and(|old| old == bytes)) {
        return false;
    }
    let previous = path.with_file_name(PREVIOUS_IPFILTER_NAME);
    let age = std::fs::metadata(&previous).and_then(|meta| meta.modified()).ok().and_then(|at| at.elapsed().ok());
    if age.is_some_and(|age| age < keep_for) {
        return false;
    }
    let staged = path.with_file_name(format!("{PREVIOUS_IPFILTER_NAME}.tmp"));
    let _ = std::fs::remove_file(&staged);
    // A second name for the same file where the disk can do that, which spares
    // copying 50 MB: every write of the list replaces the file, never its text.
    let kept = std::fs::hard_link(path, &staged)
        .or_else(|_| std::fs::copy(path, &staged).map(|_| ()))
        .and_then(|()| std::fs::rename(&staged, &previous));
    if let Err(e) = &kept {
        warn!("Could not keep a copy of the IP filter being replaced: {e}");
    }
    let _ = std::fs::remove_file(&staged);
    kept.is_ok()
}

/// Date the list just set aside from now, not from when it was installed, so
/// one that was months old is kept its full week too. Only once the new list
/// is in: until then the two names may be one file.
fn date_previous_ipfilter(path: &std::path::Path) {
    let previous = path.with_file_name(PREVIOUS_IPFILTER_NAME);
    let dated = std::fs::File::options()
        .write(true)
        .open(previous)
        .and_then(|file| file.set_modified(std::time::SystemTime::now()));
    if let Err(e) = dated {
        debug!("Could not date the IP filter kept to go back to: {e}");
    }
}

/// Delete what a crash in the middle of saving a list left behind: hidden
/// copies of up to 128 MB nothing looks for again. Blocking.
pub(super) fn remove_ipfilter_leftovers(data_dir: &Path) {
    // Whatever writes one of these holds the lock, so none is in use.
    let _guard = IPFILTER_SAVE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Ok(entries) = std::fs::read_dir(data_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let left_over = (name.starts_with(".ipfilter.dat.") && name.ends_with(".tmp"))
            || name == format!("{PREVIOUS_IPFILTER_NAME}.tmp")
            // Kept by older versions while they read an import, and what they
            // left of writing one.
            || name.starts_with(".ipfilter-stage-")
            || name.starts_with("..ipfilter-stage-");
        if left_over {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => info!("Removed {name}, left behind by an interrupted save"),
                Err(e) => warn!("Could not remove {name}, left behind by an interrupted save: {e}"),
            }
        }
    }
}

/// Rewrite `ipfilter.dat` with what a load made of the list it read at
/// `generation`, unless a newer list was installed since, whose own reload
/// follows. `generation` moves on with the write. `new_list` when it is not
/// the installed one, which is then kept to go back to. Blocks.
fn write_ipfilter_dat_if_current(
    path: &std::path::Path,
    bytes: &[u8],
    generation: &mut u64,
    new_list: bool,
) -> std::io::Result<()> {
    let bytes = kad::ip_filter::fit_for_older_versions(bytes);
    check_ipfilter_size(&bytes)?;
    let _guard = IPFILTER_SAVE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if IPFILTER_SAVE_GENERATION.load(std::sync::atomic::Ordering::Acquire) != *generation {
        info!("Leaving ipfilter.dat alone: a newer list was installed while this one loaded");
        return Ok(());
    }
    let kept = new_list && keep_previous_ipfilter(path, &bytes, std::time::Duration::ZERO);
    crate::security::atomic_write(path, &bytes, false)?;
    if kept {
        date_previous_ipfilter(path);
    }
    // An edit save queued before the load would otherwise still count itself
    // the latest and put the old list back.
    let next = *generation + 1;
    if IPFILTER_SAVE_GENERATION
        .compare_exchange(
            *generation,
            next,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_ok()
    {
        *generation = next;
    }
    Ok(())
}

/// Read `path`, the installed `ipfilter.dat`, into `filter` with the user's
/// own edits re-applied (`storage::ipfilter_edits`). Normally the file already
/// carries them, which makes this a no-op; it does not when the list was
/// installed without them (an eMule import) or saving them into it failed.
///
/// Returns the ranges the file itself holds, as `load_from_file` does: edits
/// are not put on a list that read as damaged. Blocking.
pub(super) fn load_ipfilter_with_edits(
    filter: &mut IpFilter,
    path: &std::path::Path,
) -> Option<usize> {
    load_ipfilter_and_edits(filter, path).map(|(count, _)| count)
}

/// [`load_ipfilter_with_edits`], and the edits it applied.
fn load_ipfilter_and_edits(
    filter: &mut IpFilter,
    path: &std::path::Path,
) -> Option<(usize, crate::storage::ipfilter_edits::IpFilterEdits)> {
    use crate::storage::ipfilter_edits;
    let count = filter.load_from_file(path)?;
    let mut edits = ipfilter_edits::IpFilterEdits::default();
    if count > 0 || filter.has_permit_ranges() {
        if let Some(data_dir) = path.parent() {
            edits = ipfilter_edits::load(data_dir);
            if edits.read_under(filter) {
                ipfilter_edits::update(data_dir, |saved| saved.take_under_from(&edits));
            }
            edits.apply(filter);
        }
    }
    Some((count, edits))
}

/// A list a load brought, with the user's edits it already has in it.
pub(super) struct LoadedList {
    filter: IpFilter,
    edits: crate::storage::ipfilter_edits::IpFilterEdits,
}

#[cfg(test)]
impl From<IpFilter> for LoadedList {
    fn from(filter: IpFilter) -> Self {
        Self { filter, edits: Default::default() }
    }
}

/// A change the user made to the range list by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeEdit {
    /// `under` is what the list had there already; `unread` when that was not
    /// the list the edit ends up in, which is still being read.
    Add { start: u32, end: u32, description: String, under: Vec<(u32, u32, String)>, unread: bool },
    /// What the list that was being read has under a range added meanwhile;
    /// `None` when it came to nothing and the one before it stays. Changes no
    /// list.
    Under { start: u32, end: u32, under: Option<Vec<(u32, u32, String)>> },
    Remove { start: u32, end: u32, description: String },
    /// Put back a row that was removed.
    Restore { start: u32, end: u32, description: String },
    /// Take back a range that was added, leaving what the list had there.
    TakeBack { start: u32, end: u32, under: Vec<(u32, u32, String)> },
}

impl RangeEdit {
    fn bounds(&self) -> (u32, u32) {
        match self {
            Self::Add { start, end, .. }
            | Self::Under { start, end, .. }
            | Self::Remove { start, end, .. }
            | Self::Restore { start, end, .. }
            | Self::TakeBack { start, end, .. } => (*start, *end),
        }
    }

    fn apply(&self, filter: &mut IpFilter) {
        match self {
            Self::Add { start, end, description, .. } | Self::Restore { start, end, description } => {
                filter.add_ranges([(*start, *end, description.clone())]);
            }
            Self::Remove { start, end, .. } => filter.remove_all_within([(*start, *end)]),
            Self::Under { .. } => {}
            Self::TakeBack { start, end, under } => {
                filter.remove_all_within([(*start, *end)]);
                filter.add_ranges(under.iter().cloned());
            }
        }
    }

    fn record(self, edits: &mut crate::storage::ipfilter_edits::IpFilterEdits) {
        match self {
            Self::Add { start, end, description, under, unread } => {
                edits.record_add_over(start, end, description, under, unread)
            }
            Self::Under { start, end, under } => edits.record_under(start, end, under),
            Self::Remove { start, end, description } => edits.record_remove(start, end, description),
            Self::Restore { start, end, .. } => edits.record_restore(start, end),
            Self::TakeBack { start, end, .. } => edits.record_take_back(start, end),
        }
    }
}

/// Edits not in `ipfilter_edits.json` yet, by data folder, in the order they
/// were made. The blocking pool runs its tasks in any order, so each saves
/// whatever is here rather than an edit of its own.
static UNSAVED_RANGE_EDITS: std::sync::Mutex<Vec<(PathBuf, RangeEdit)>> =
    std::sync::Mutex::new(Vec::new());

fn unsaved_range_edits() -> std::sync::MutexGuard<'static, Vec<(PathBuf, RangeEdit)>> {
    UNSAVED_RANGE_EDITS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Record an edit so it outlives the list it was made on
/// (`storage::ipfilter_edits`).
pub(super) fn record_range_edit(data_dir: &Path, edit: RangeEdit) {
    let data_dir = data_dir.to_path_buf();
    unsaved_range_edits().push((data_dir.clone(), edit));
    tokio::task::spawn_blocking(move || save_range_edits(&data_dir));
}

/// The user's own edits, those still to be saved included. Blocking.
pub(crate) fn range_edits_now(data_dir: &Path) -> crate::storage::ipfilter_edits::IpFilterEdits {
    save_range_edits(data_dir);
    crate::storage::ipfilter_edits::load(data_dir)
}

/// Blocking.
fn save_range_edits(data_dir: &Path) {
    if !unsaved_range_edits().iter().any(|(dir, _)| dir == data_dir) {
        return;
    }
    crate::storage::ipfilter_edits::update(data_dir, |edits| {
        let mut unsaved = unsaved_range_edits();
        let (due, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut *unsaved)
            .into_iter()
            .partition(|(dir, _)| dir == data_dir);
        *unsaved = rest;
        drop(unsaved);
        for (_, edit) in due {
            edit.record(edits);
        }
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LoadKind {
    /// Replace the live list with the one at this path.
    Reload(PathBuf),
    /// Read the installed list, which this session has not yet.
    Installed,
}

/// A load, and who is to hear of it.
pub(super) struct LoadRequest {
    pub(super) kind: LoadKind,
    waiters: Vec<oneshot::Sender<Result<(), String>>>,
}

impl LoadRequest {
    pub(super) fn answer(self, result: Result<(), String>) {
        for waiter in self.waiters {
            let _ = waiter.send(result.clone());
        }
    }
}

enum LoggedEdit {
    /// Already made to the live list.
    Applied(RangeEdit),
    /// Edits on record that overlap the one just undone, made again after it.
    Staying(crate::storage::ipfilter_edits::IpFilterEdits),
    /// A removal asked for before the installed list was read, so whether
    /// there is such a row is not known until it is.
    AwaitingRemove {
        start: Ipv4Addr,
        end: Ipv4Addr,
        tx: oneshot::Sender<bool>,
    },
}

/// What [`IpFilterLoads::replay`] found out about removals that had to wait.
#[derive(Default)]
pub(super) struct Replayed {
    pub(super) answers: Vec<(oneshot::Sender<bool>, bool)>,
    /// Edits to record now, in order.
    pub(super) record: Vec<RangeEdit>,
}

/// An IP filter list read off the event loop.
pub(super) struct IpFilterLoaded {
    /// The save generation of the `ipfilter.dat` it matches; `None` when the
    /// task died.
    pub(super) generation: Option<u64>,
    pub(super) outcome: Result<LoadedList, String>,
}

/// Loads of the IP filter, one at a time in the order they were asked for, so
/// the newest is always the last to be applied. A reload of the path already
/// waiting joins it. The live filter stays in force until a load lands.
pub(super) struct IpFilterLoads {
    tx: mpsc::UnboundedSender<IpFilterLoaded>,
    running: Option<LoadRequest>,
    queued: VecDeque<LoadRequest>,
    /// When the last try to read the installed list failed, if none has worked
    /// since.
    pub(super) installed_failed_at: Option<std::time::Instant>,
    /// Edits made since the first of these loads began. A load may have read
    /// `ipfilter_edits.json` before they were in it, so they are made again to
    /// what it brings; doing so twice changes nothing.
    log: Vec<LoggedEdit>,
}

impl IpFilterLoads {
    pub(super) fn new(tx: mpsc::UnboundedSender<IpFilterLoaded>) -> Self {
        Self {
            tx,
            running: None,
            queued: VecDeque::new(),
            installed_failed_at: None,
            log: Vec::new(),
        }
    }

    pub(super) fn is_busy(&self) -> bool {
        self.running.is_some() || !self.queued.is_empty()
    }

    fn request(&mut self, kind: LoadKind, waiter: Option<oneshot::Sender<Result<(), String>>>) {
        if let Some(last) = self.queued.back_mut().filter(|last| last.kind == kind) {
            last.waiters.extend(waiter);
            return;
        }
        self.queued.push_back(LoadRequest {
            kind,
            waiters: waiter.into_iter().collect(),
        });
    }

    fn start_next(&mut self) -> Option<LoadKind> {
        if self.running.is_some() {
            return None;
        }
        self.running = self.queued.pop_front();
        self.running.as_ref().map(|request| request.kind.clone())
    }

    /// The load that has just reported back.
    pub(super) fn finish_running(&mut self) -> Option<LoadRequest> {
        self.running.take()
    }

    fn await_remove(&mut self, start: Ipv4Addr, end: Ipv4Addr, tx: oneshot::Sender<bool>) {
        self.log.push(LoggedEdit::AwaitingRemove { start, end, tx });
    }

    pub(super) fn awaits_remove(&self) -> bool {
        self.log
            .iter()
            .any(|edit| matches!(edit, LoggedEdit::AwaitingRemove { .. }))
    }

    /// Forget the logged edits; whether there were any. For when no load is
    /// left that could be missing them.
    fn clear_log(&mut self) -> bool {
        !std::mem::take(&mut self.log).is_empty()
    }

    /// Once the last load is in, the `generation` to save the live list over
    /// if edits were made meanwhile. Never after a load that failed: the file
    /// may be a list installed since, of which the live one is not a newer
    /// version. The edits are in `ipfilter_edits.json` for the next load.
    pub(super) fn save_due(&mut self, installed: bool, generation: Option<u64>) -> Option<u64> {
        if self.is_busy() || !self.clear_log() || !installed {
            return None;
        }
        generation
    }

    /// Make the logged edits to `filter`, settling the removals that waited.
    pub(super) fn replay(&mut self, filter: &mut IpFilter) -> Replayed {
        let mut replayed = Replayed::default();
        let mut settled = false;
        for logged in std::mem::take(&mut self.log) {
            let edit = match logged {
                LoggedEdit::Applied(edit) => {
                    edit.apply(filter);
                    edit
                }
                LoggedEdit::Staying(edits) => {
                    edits.apply(filter);
                    self.log.push(LoggedEdit::Staying(edits));
                    continue;
                }
                LoggedEdit::AwaitingRemove { start, end, tx } => {
                    let removed = filter.remove_range(start, end);
                    replayed.answers.push((tx, removed.is_some()));
                    let Some(description) = removed else {
                        continue;
                    };
                    settled = true;
                    RangeEdit::Remove { start: u32::from(start), end: u32::from(end), description }
                }
            };
            // This removal is recorded only now, so what came after it is
            // recorded again to stay after it.
            if settled {
                replayed.record.push(edit.clone());
            }
            self.log.push(LoggedEdit::Applied(edit));
        }
        replayed
    }

    /// The ranges added since these loads began, which knew nothing of the list
    /// that was coming.
    fn added_unread(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.log.iter().filter_map(|logged| match logged {
            LoggedEdit::Applied(RangeEdit::Add { start, end, unread: true, .. }) => Some((*start, *end)),
            _ => None,
        })
    }

    /// The last load failed, and the list before it stays: what the ranges
    /// added meanwhile were added to is that one.
    pub(super) fn keep_what_was_under(&self) -> Vec<RangeEdit> {
        self.added_unread().map(|(start, end)| RangeEdit::Under { start, end, under: None }).collect()
    }

    /// Put `fresh` in force in place of `live`, under the settings in effect
    /// now. Returns the list it replaced, to be dropped off the loop.
    pub(super) fn install(
        &mut self,
        live: &mut IpFilter,
        fresh: impl Into<LoadedList>,
        kind: &LoadKind,
    ) -> (IpFilter, Replayed) {
        let LoadedList { filter: mut fresh, edits } = fresh.into();
        // Before those ranges are put in it. The load has seen to the ones it
        // found on record.
        let under: Vec<_> = self
            .added_unread()
            .filter(|&(start, end)| !edits.has_added(start, end))
            .map(|(start, end)| {
                let rows = fresh.rows_within(start, end, crate::storage::ipfilter_edits::MAX_ROWS_UNDER);
                RangeEdit::Under { start, end, under: Some(edits.list_rows_under(start, end, rows)) }
            })
            .collect();
        if *kind == LoadKind::Installed {
            // The startup load got there first, with the same file.
            if live.has_loaded_ranges() && live.ranges_ready() {
                let mut replayed = self.replay(live);
                replayed.record.extend(under);
                return (fresh, replayed);
            }
            // Ranges added before the list was read are the user's.
            fresh.merge_ranges_from(live);
        } else {
            fresh.carry_range_hits_from(live);
        }
        fresh.carry_total_hits_from(live);
        let mut replayed = self.replay(&mut fresh);
        replayed.record.extend(under);
        fresh.set_enabled(live.is_enabled());
        fresh.set_block_private(live.blocks_private());
        fresh.mark_ranges_ready();
        (std::mem::replace(live, fresh), replayed)
    }
}

/// Queue a reload of the list at `path`; `tx` hears once it is applied.
pub(super) fn request_ipfilter_reload(
    state: &mut NetworkState,
    path: PathBuf,
    tx: Option<oneshot::Sender<Result<(), String>>>,
) {
    if path == state.data_dir.join("ipfilter.dat") {
        // The download/import commands write ipfilter.dat themselves and then
        // send this. An edit save still queued holds the list being replaced
        // and would land over theirs.
        supersede_queued_ipfilter_saves();
    }
    state.ip_filter_loads.request(LoadKind::Reload(path), tx);
    start_next_ipfilter_load(state);
}

/// Start the next waiting load unless one is running.
pub(super) fn start_next_ipfilter_load(state: &mut NetworkState) {
    let Some(kind) = state.ip_filter_loads.start_next() else {
        return;
    };
    let data_dir = state.data_dir.clone();
    let tx = state.ip_filter_loads.tx.clone();
    tokio::spawn(async move {
        let loaded = tokio::task::spawn_blocking(move || {
            // Before the file is read: see `write_ipfilter_dat_superseding`.
            let mut generation =
                IPFILTER_SAVE_GENERATION.load(std::sync::atomic::Ordering::Acquire);
            save_range_edits(&data_dir);
            let installed = data_dir.join("ipfilter.dat");
            let outcome = match kind {
                LoadKind::Reload(path) => read_replacement_list(&path, &installed, &mut generation),
                LoadKind::Installed => read_installed_list(&installed),
            };
            IpFilterLoaded { generation: Some(generation), outcome }
        })
        .await
        .unwrap_or_else(|e| {
            error!("IP filter load task panicked: {e}; keeping the previous filter");
            IpFilterLoaded {
                generation: None,
                outcome: Err("IP filter reload task failed".into()),
            }
        });
        let _ = tx.send(loaded);
    });
}

/// The installed list, for a filter that has read none. An unusable one is an
/// error, which leaves an enabled filter fail-closed. Blocking.
fn read_installed_list(path: &Path) -> Result<LoadedList, String> {
    {
        // Under the lock: a writer's own replace parks the file for a moment.
        let _guard = IPFILTER_SAVE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::security::recover_interrupted_replace(path);
    }
    let mut fresh = IpFilter::new(true, false);
    match load_ipfilter_and_edits(&mut fresh, path) {
        Some((n @ 1.., edits)) => {
            info!("Loaded {n} IP filter entries from the installed list");
            Ok(LoadedList { filter: fresh, edits })
        }
        // Rows that all permit: a list that blocks nothing.
        Some((0, edits)) if fresh.has_permit_ranges() => Ok(LoadedList { filter: fresh, edits }),
        Some((0, _)) => Err("ipfilter.dat contained no valid ranges".into()),
        None => Err("Failed to read ipfilter.dat".into()),
    }
}

/// The list at `path`, with the user's edits, to replace the live one; and
/// `installed` rewritten to match it. Blocking.
///
/// An import is validated from a private staged copy, then its bytes are
/// persisted atomically. This keeps startup and the live filter coherent even
/// if an external source file is replaced while an import is in progress.
fn read_replacement_list(
    path: &Path,
    installed: &Path,
    generation: &mut u64,
) -> Result<LoadedList, String> {
    const MAX_BYTES: u64 = kad::ip_filter::MAX_IPFILTER_FILE_BYTES as u64;
    let too_large = || {
        format!(
            "Imported IP filter exceeds the {} MiB limit",
            MAX_BYTES / (1024 * 1024)
        )
    };
    let mut staged = None;
    let mut imported_p2b = false;
    if path != installed {
        // Defense in depth: `pick_and_import_ipfilter_file` (the only caller
        // that can supply an arbitrary local path, and only one the user
        // picked in the OS dialog) enforces this same limit before sending the
        // command, but another path can in principle come from any future
        // caller too. Stat-and-reject here so no caller can have an unbounded
        // file copied into ipfilter.dat.
        match std::fs::metadata(path) {
            Ok(meta) if meta.len() > MAX_BYTES => {
                warn!("Refusing to import IP filter from {path:?}: {} bytes is over the cap", meta.len());
                return Err(too_large());
            }
            Ok(_) => {}
            Err(e) => {
                warn!("Failed to stat IP filter import path {path:?}: {e}");
                return Err(format!("Failed to read imported IP filter: {e}"));
            }
        }
        let bytes = std::fs::read(path)
            .map_err(|error| format!("Failed to read imported IP filter: {error}"))?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(too_large());
        }
        let extension = path
            .extension()
            .and_then(|extension| extension.to_str())
            .map(|extension| extension.to_ascii_lowercase());
        let extension = match extension.as_deref() {
            Some("p2b") => "p2b",
            Some("p2p") => "p2p",
            _ => "dat",
        };
        imported_p2b = extension == "p2b";
        let staged_path = installed.with_file_name(format!(
            ".ipfilter-stage-{}-{}.{extension}",
            std::process::id(),
            uuid::Uuid::new_v4(),
        ));
        crate::security::atomic_write(&staged_path, &bytes, false)
            .map_err(|error| format!("Failed to stage imported IP filter: {error}"))?;
        staged = Some((staged_path, bytes));
    }

    let mut fresh = IpFilter::new(true, false);
    let count = fresh.load_from_file(staged.as_ref().map_or(path, |(staged, _)| staged.as_path()));
    if let Some((staged, _)) = &staged {
        let _ = std::fs::remove_file(staged);
    }
    let range_count = match count {
        Some(n @ 1..) => n,
        Some(0) => {
            warn!("Refusing zero-range IP filter from {path:?}; keeping the previous filter");
            return Err("IP filter contains no valid ranges".into());
        }
        None => {
            warn!("Failed to read IP filter {path:?}; keeping the previous filter");
            return Err("Failed to parse IP filter".into());
        }
    };
    // The user's own additions and removals outlive the list they were made on
    // (`storage::ipfilter_edits`).
    let data_dir = installed.parent().unwrap_or(Path::new("."));
    let mut edits = crate::storage::ipfilter_edits::load(data_dir);
    let has_own_edits = match &staged {
        Some((_, bytes)) => bytes.starts_with(kad::ip_filter::SAVED_BY_EMBER),
        None => starts_as_saved_by_ember(path),
    };
    if has_own_edits {
        // What was under each stays as recorded: the list cannot tell.
        edits.read_under(&fresh);
        edits.apply(&mut fresh);
    } else if !edits.is_empty() {
        edits.apply_to_new_list(&mut fresh);
    }
    let with_edits = |fresh: &IpFilter| {
        let text = fresh.canonical_dat_bytes();
        if edits.is_empty() { text } else { kad::ip_filter::saved_by_ember(text) }
    };
    if let Some((_, bytes)) = staged {
        // `ipfilter.dat` is always loaded as text on startup. Preserve `.p2p`
        // text verbatim, but convert `.p2b` binary input into canonical eMule
        // text before it replaces that stable path. With edits re-applied the
        // list on disk carries them too, unless converting it takes it over
        // the size limit: every load re-applies them, so the list as it came
        // will do.
        let persisted = if imported_p2b || !edits.is_empty() {
            let canonical = with_edits(&fresh);
            if !imported_p2b && canonical.len() as u64 > MAX_BYTES {
                bytes
            } else {
                canonical
            }
        } else {
            bytes
        };
        write_ipfilter_dat_if_current(installed, &persisted, generation, true).map_err(|error| {
            warn!("Failed to persist IP filter to {installed:?}: {error}");
            format!("Failed to persist imported IP filter: {error}")
        })?;
        crate::storage::ipfilter_edits::update(data_dir, |saved| saved.take_under_from(&edits));
    } else if !edits.is_empty() {
        // Before the list has them in it, when it can no longer tell.
        crate::storage::ipfilter_edits::update(data_dir, |saved| saved.take_under_from(&edits));
        // A downloaded list was written to ipfilter.dat before this reload;
        // rewrite it with the edits in. If that fails the next load re-applies
        // them to the list as it came.
        if let Err(error) =
            write_ipfilter_dat_if_current(installed, &with_edits(&fresh), generation, false)
        {
            warn!("Could not save the IP filter with your edits re-applied: {error}");
        }
    }
    info!("Parsed {range_count} IP filter ranges from {path:?}");
    Ok(LoadedList { filter: fresh, edits })
}

/// See [`kad::ip_filter::SAVED_BY_EMBER`].
fn starts_as_saved_by_ember(path: &Path) -> bool {
    use std::io::Read;
    let mut start = [0u8; kad::ip_filter::SAVED_BY_EMBER.len()];
    std::fs::File::open(path).and_then(|mut file| file.read_exact(&mut start)).is_ok()
        && start == kad::ip_filter::SAVED_BY_EMBER
}

/// Whether there is no installed list, which is what lets an enabled filter
/// open without one. Not one a crash left parked by an interrupted replace,
/// which is restored first, nor one that cannot be looked at just now.
pub(super) fn ipfilter_dat_is_absent(path: &Path) -> bool {
    // A writer at work parks the file for a moment too, and is putting a list
    // there. Not waited for: it holds this across an fsync.
    let _guard = match IPFILTER_SAVE_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return false,
    };
    crate::security::recover_interrupted_replace(path);
    matches!(path.try_exists(), Ok(false)) && !crate::security::interrupted_replace_backup_exists(path)
}

/// The filter to start with. Closed if it is `enabled` and its list cannot be
/// used, open if there is none. With the filter off nothing is read. Blocking.
pub(super) fn read_startup_ipfilter(path: &Path, enabled: bool, block_private: bool) -> IpFilter {
    let mut filter = IpFilter::new(enabled, block_private);
    if !enabled || ipfilter_dat_is_absent(path) {
        info!("Loaded IP filter: enabled={enabled}, block_private={block_private}, no ranges read");
        filter.mark_ranges_ready();
        return filter;
    }
    match load_ipfilter_with_edits(&mut filter, path) {
        Some(n @ 1..) => {
            info!("Loaded IP filter: enabled={enabled}, block_private={block_private}, ranges={n}");
            filter.mark_ranges_ready();
            filter
        }
        // Readable rows that all permit: a list that blocks nothing, not a
        // damaged one.
        Some(0) if filter.has_permit_ranges() => {
            info!("IP filter at {} blocks no ranges", path.display());
            filter.mark_ranges_ready();
            filter
        }
        // A failure to read it must not run as an enabled, empty blacklist.
        // Nor may the empty result count as the list having been read, or
        // turning the filter off and on would open it.
        failed => {
            warn!(
                "IP filter at {} {}; leaving the enabled filter fail-closed until a successful reload",
                path.display(),
                if failed.is_some() { "contained no valid ranges" } else { "could not be read" }
            );
            IpFilter::new(enabled, block_private)
        }
    }
}

/// See that the installed list is read if it has not been this session: a
/// session that starts with the filter off reads none. True when there is
/// nothing to wait for, the list being loaded or there being none.
pub(super) fn ensure_ipfilter_loading(state: &mut NetworkState) -> bool {
    if state.ip_filter.has_loaded_ranges() {
        return true;
    }
    if !state.ip_filter_loads.is_busy() {
        if ipfilter_dat_is_absent(&state.data_dir.join("ipfilter.dat")) {
            return true;
        }
        state.ip_filter_loads.request(LoadKind::Installed, None);
        start_next_ipfilter_load(state);
    }
    false
}

/// Add a range by hand. It is in force at once, whatever is loading.
pub(super) fn add_ipfilter_range(
    state: &mut NetworkState,
    start: Ipv4Addr,
    end: Ipv4Addr,
    description: String,
) {
    let unread = !own_the_live_list_if_loaded(state) || state.ip_filter_loads.is_busy();
    let (first, last) = (u32::from(start), u32::from(end));
    let edit = RangeEdit::Add {
        start: first,
        end: last,
        description: description.clone(),
        under: state.ip_filter.rows_within(first, last, crate::storage::ipfilter_edits::MAX_ROWS_UNDER),
        unread,
    };
    state.ip_filter.add_range(start, end, description);
    keep_range_edit(state, edit);
}

/// Remove a range by hand and answer `tx` with whether there was one. If the
/// installed list has yet to be read, that is known, and done, once it is.
/// Returns whether the live list changed.
pub(super) fn remove_ipfilter_range(
    state: &mut NetworkState,
    start_ip: &str,
    end_ip: &str,
    tx: oneshot::Sender<bool>,
) -> bool {
    let (Ok(start), Ok(end)) = (start_ip.parse::<Ipv4Addr>(), end_ip.parse::<Ipv4Addr>()) else {
        let _ = tx.send(false);
        return false;
    };
    if !own_the_live_list_if_loaded(state) {
        state.ip_filter_loads.await_remove(start, end, tx);
        return false;
    }
    let removed = state.ip_filter.remove_range(start, end);
    let found = removed.is_some();
    if let Some(description) = removed {
        keep_range_edit(
            state,
            RangeEdit::Remove { start: u32::from(start), end: u32::from(end), description },
        );
    }
    let _ = tx.send(found);
    found
}

/// Undo an edit the user made by hand: put back a row they removed, or take
/// back a range they added. `rest` are the edits that stay, made again after
/// it: one of them may overlap it.
///
/// False when nothing was done because a list is being read: what it has there
/// is known once it is in, so ask again then. Not for a list that cannot be
/// read, which would never be.
pub(super) fn undo_range_edit(
    state: &mut NetworkState,
    edit: RangeEdit,
    rest: &crate::storage::ipfilter_edits::IpFilterEdits,
) -> bool {
    // Tried just now, that is, by this undo's last attempt: one that failed
    // long ago may be readable again.
    let unreadable = !state.ip_filter_loads.is_busy()
        && state
            .ip_filter_loads
            .installed_failed_at
            .is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(3));
    let loaded = own_the_live_list_if_loaded(state) && !state.ip_filter_loads.is_busy();
    if !loaded && !unreadable {
        return false;
    }
    edit.apply(&mut state.ip_filter);
    let rest = rest.touching(edit.bounds().0, edit.bounds().1);
    rest.apply(&mut state.ip_filter);
    keep_range_edit(state, edit);
    if state.ip_filter_loads.is_busy() && !rest.is_empty() {
        state.ip_filter_loads.log.push(LoggedEdit::Staying(rest));
    }
    true
}

/// Before an edit by hand: whether the installed list is in, or there is none,
/// so that the live list is what there is to edit and save. If not, it is being
/// read.
///
/// The filter is ready then as well. With no list installed, an edit in the
/// first seconds used to leave it waiting for the startup load, which passes
/// over a list already edited, and so everyone blocked until a restart.
fn own_the_live_list_if_loaded(state: &mut NetworkState) -> bool {
    let loaded = ensure_ipfilter_loading(state);
    if loaded {
        state.ip_filter.mark_loaded_from_disk();
        state.ip_filter.mark_ranges_ready();
    }
    loaded
}

/// Record an edit just made to the live list, and save the list; or, while
/// another is loading, note it for that one: `ipfilter.dat` may already be the
/// new list, and the live one must not be written over it.
fn keep_range_edit(state: &mut NetworkState, edit: RangeEdit) {
    record_range_edit(&state.data_dir, edit.clone());
    if state.ip_filter_loads.is_busy() {
        state.ip_filter_loads.log.push(LoggedEdit::Applied(edit));
    } else {
        spawn_save_ipfilter_dat(&state.ip_filter, state.data_dir.join("ipfilter.dat"));
    }
}

/// Have the installed list read when the filter is toggled on without a prior
/// disk load. The live filter stays fail-closed until that has succeeded; a
/// zero-range or unreadable file leaves it that way.
pub(super) async fn load_ipfilter_on_enable(state: &mut NetworkState) {
    if !state.ip_filter.is_enabled() || state.ip_filter.has_loaded_ranges() {
        return;
    }
    if ensure_ipfilter_loading(state) {
        state.ip_filter.mark_ranges_ready();
        state
            .ip_filter
            .update_shared_snapshot(&state.shared_ip_filter);
    }
}

pub(super) struct DeferredDiskLoads {
    pub(super) ip_filter: IpFilter,
    pub(super) known_files: KnownFileList,
    pub(super) known2: Option<ed2k::aich::Known2Store>,
    pub(super) aich_root_map: HashMap<[u8; 16], [u8; 20]>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// These tests drive the process-wide save gate, so one's generation bump
    /// would otherwise supersede the other's writes.
    async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
        static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        SERIAL.lock().await
    }

    #[tokio::test]
    async fn ip_filter_saves_that_land_out_of_order_keep_the_latest_edit() {
        let _serial = serial().await;
        let dir = std::env::temp_dir().join(format!(
            "ember-ipfilter-order-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ipfilter.dat");
        // Both writers queue behind the lock, so neither can reach disk until
        // both generations exist — the worst case for "last rename wins".
        let (older, newer) = {
            let _held = IPFILTER_SAVE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            let older = spawn_ordered_ipfilter_write(path.clone(), b"older".to_vec());
            let newer = spawn_ordered_ipfilter_write(path.clone(), b"newer".to_vec());
            (older, newer)
        };
        newer.await.unwrap();
        older.await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"newer");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ip_filter_import_is_not_overwritten_by_a_queued_edit_save() {
        let _serial = serial().await;
        let dir = std::env::temp_dir().join(format!(
            "ember-ipfilter-import-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ipfilter.dat");
        // An edit save is queued behind an in-progress write when the import
        // arrives; whichever reaches the lock first, the import must be what
        // is left on disk.
        let held = IPFILTER_SAVE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let edit = spawn_ordered_ipfilter_write(path.clone(), b"stale edit".to_vec());
        let import_path = path.clone();
        let import = tokio::task::spawn_blocking(move || {
            write_ipfilter_dat_superseding(&import_path, b"imported list")
        });
        // Give the import time to supersede the edit and queue on the lock,
        // the ordering this test is about. Both writers run on the blocking
        // pool, so a blocking sleep here does not stall them.
        std::thread::sleep(std::time::Duration::from_millis(50));
        drop(held);
        import.await.unwrap().unwrap();
        edit.await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"imported list");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_list_the_loader_would_refuse_never_replaces_the_installed_one() {
        let _serial = serial().await;
        let dir = std::env::temp_dir().join(format!(
            "ember-ipfilter-oversize-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ipfilter.dat");
        std::fs::write(&path, b"installed").unwrap();
        let oversize = vec![0u8; kad::ip_filter::MAX_IPFILTER_FILE_BYTES + 1];
        assert!(write_ipfilter_dat_superseding(&path, &oversize).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"installed");
        spawn_ordered_ipfilter_write(path.clone(), oversize).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"installed");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_list_an_install_replaces_is_kept_and_a_daily_update_leaves_it_be() {
        let _serial = serial().await;
        let dir = std::env::temp_dir().join(format!(
            "ember-ipfilter-previous-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ipfilter.dat");
        let previous = dir.join(PREVIOUS_IPFILTER_NAME);
        write_ipfilter_dat_superseding(&path, b"first").unwrap();
        assert!(!previous.exists());
        let last_month = std::time::SystemTime::now() - std::time::Duration::from_secs(30 * 24 * 3600);
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(last_month).unwrap();

        write_ipfilter_dat_updating(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&previous).unwrap(), b"first");
        write_ipfilter_dat_updating(&path, b"third").unwrap();
        assert_eq!(std::fs::read(&previous).unwrap(), b"first", "too young to go");

        write_ipfilter_dat_superseding(&path, b"mine").unwrap();
        assert_eq!(std::fs::read(&previous).unwrap(), b"third");
        write_ipfilter_dat_superseding(&path, b"mine").unwrap();
        assert_eq!(std::fs::read(&previous).unwrap(), b"third", "the same list again");
        let mut generation = IPFILTER_SAVE_GENERATION.load(std::sync::atomic::Ordering::Acquire);
        write_ipfilter_dat_if_current(&path, b"imported", &mut generation, true).unwrap();
        assert_eq!(std::fs::read(&previous).unwrap(), b"mine");
        write_ipfilter_dat_if_current(&path, b"imported, with edits", &mut generation, false).unwrap();
        assert_eq!(std::fs::read(&previous).unwrap(), b"mine");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "nothing left lying about");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The list on disk may lack the user's edits; loading it puts them back,
    /// but not onto a file that holds no list.
    #[test]
    fn loading_the_installed_list_reapplies_the_users_edits() {
        let dir = std::env::temp_dir().join(format!(
            "ember-ipfilter-with-edits-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ipfilter.dat");
        let ip = |a, b, c, d| std::net::Ipv4Addr::new(a, b, c, d);
        crate::storage::ipfilter_edits::update(&dir, |edits| {
            edits.record_remove(u32::from(ip(1, 0, 0, 0)), u32::from(ip(1, 0, 0, 255)), "List".into());
            edits.record_add(u32::from(ip(9, 9, 9, 0)), u32::from(ip(9, 9, 9, 255)), "mine".into());
        });
        std::fs::write(
            &path,
            "1.0.0.0 - 1.0.0.255 , 000 , List\n2.0.0.0 - 2.0.0.255 , 000 , List\n",
        )
        .unwrap();
        let mut filter = IpFilter::new(true, false);
        assert_eq!(load_ipfilter_with_edits(&mut filter, &path), Some(2));
        assert!(!filter.is_blocked(ip(1, 0, 0, 1)));
        assert!(filter.is_blocked(ip(2, 0, 0, 1)));
        assert!(filter.is_blocked(ip(9, 9, 9, 1)));

        std::fs::write(&path, "<html>not a list</html>\n").unwrap();
        let mut damaged = IpFilter::new(true, false);
        assert_eq!(load_ipfilter_with_edits(&mut damaged, &path), Some(0));
        assert_eq!(damaged.range_count(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A loaded, enabled list blocking the /24 at each of `nets`.
    fn list(nets: &[Ipv4Addr]) -> IpFilter {
        let mut filter = IpFilter::new(true, false);
        for net in nets {
            filter.add_range(*net, Ipv4Addr::from(u32::from(*net) + 255), "list".into());
        }
        filter.mark_loaded_from_disk();
        filter.mark_ranges_ready();
        filter
    }

    fn range(net: Ipv4Addr) -> (u32, u32) {
        (u32::from(net), u32::from(net) + 255)
    }

    fn loads() -> IpFilterLoads {
        IpFilterLoads::new(mpsc::unbounded_channel().0)
    }

    const ONE: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 0);
    const TWO: Ipv4Addr = Ipv4Addr::new(2, 0, 0, 0);
    const NINE: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 0);

    #[test]
    fn the_newest_reload_is_applied_last_and_every_caller_is_answered() {
        let mut loads = loads();
        let mut live = list(&[NINE]);
        let ask = |loads: &mut IpFilterLoads, path: &str| {
            let (tx, rx) = oneshot::channel();
            loads.request(LoadKind::Reload(path.into()), Some(tx));
            rx
        };
        let mut first = ask(&mut loads, "a");
        assert_eq!(loads.start_next(), Some(LoadKind::Reload("a".into())));
        let mut second = ask(&mut loads, "b");
        let mut third = ask(&mut loads, "b");
        assert_eq!(loads.start_next(), None, "one at a time");
        assert!(live.is_blocked(NINE), "the list in force stays until a swap");

        let request = loads.finish_running().unwrap();
        let _ = loads.install(&mut live, list(&[ONE]), &request.kind);
        request.answer(Ok(()));
        assert_eq!(first.try_recv().unwrap(), Ok(()));
        assert!(second.try_recv().is_err(), "not answered by an older list");
        assert!(live.is_blocked(ONE) && !live.is_blocked(NINE));

        assert_eq!(loads.start_next(), Some(LoadKind::Reload("b".into())));
        let request = loads.finish_running().unwrap();
        let _ = loads.install(&mut live, list(&[TWO]), &request.kind);
        request.answer(Ok(()));
        assert_eq!(second.try_recv().unwrap(), Ok(()));
        assert_eq!(third.try_recv().unwrap(), Ok(()), "the same file asked for twice is read once");
        assert!(live.is_blocked(TWO) && !live.is_blocked(ONE));
        assert!(!loads.is_busy());
    }

    #[test]
    fn edits_and_settings_changed_during_a_load_hold_after_the_swap() {
        let mut loads = loads();
        let mut live = list(&[ONE]);
        loads.request(LoadKind::Reload("new".into()), None);
        loads.start_next();
        let (added, removed) = (range(NINE), range(ONE));
        loads.log.push(LoggedEdit::Applied(RangeEdit::Add {
            start: added.0,
            end: added.1,
            description: "mine".into(),
            under: Vec::new(),
            unread: false,
        }));
        loads.log.push(LoggedEdit::Applied(RangeEdit::Remove {
            start: removed.0,
            end: removed.1,
            description: String::new(),
        }));
        live.set_block_private(true);

        let request = loads.finish_running().unwrap();
        // The new list was read before either edit.
        let (_, replayed) = loads.install(&mut live, list(&[ONE, TWO]), &request.kind);
        assert!(replayed.answers.is_empty() && replayed.record.is_empty());
        assert!(live.is_blocked(NINE) && live.is_blocked(TWO));
        assert!(!live.is_blocked(ONE));
        assert!(live.blocks_private() && live.is_enabled());

        live.set_enabled(false);
        let _ = loads.install(&mut live, list(&[TWO]), &request.kind);
        assert!(!live.is_enabled(), "switched off while it loaded");
        assert!(live.is_blocked_readonly(Ipv4Addr::new(192, 168, 0, 1)));
        assert!(loads.clear_log() && !loads.clear_log());
    }

    /// A new list that was read before the undo has both of the user's ranges.
    #[test]
    fn undoing_a_range_during_a_load_leaves_one_that_overlaps_it() {
        let mut loads = loads();
        let mut live = list(&[ONE]);
        loads.request(LoadKind::Reload("new".into()), None);
        loads.start_next();
        let (start, end) = range(NINE);
        let mut rest = crate::storage::ipfilter_edits::IpFilterEdits::default();
        rest.record_add(start, start + 10, "stays".into());
        loads.log.push(LoggedEdit::Applied(RangeEdit::TakeBack { start, end, under: Vec::new() }));
        loads.log.push(LoggedEdit::Staying(rest));
        let request = loads.finish_running().unwrap();
        let _ = loads.install(&mut live, list(&[NINE, TWO]), &request.kind);
        assert!(live.is_blocked(Ipv4Addr::from(start + 10)) && live.is_blocked(TWO));
        assert!(!live.is_blocked(Ipv4Addr::from(start + 11)));
    }

    /// Added while a list was being read: what is under it is what that list
    /// has there, or, if it came to nothing, what the one before it has.
    #[test]
    fn a_range_added_during_a_load_learns_what_is_under_it_from_the_new_list() {
        let (start, end) = range(TWO);
        let add = || {
            LoggedEdit::Applied(RangeEdit::Add {
                start: start - 5,
                end: end + 5,
                description: "mine".into(),
                under: Vec::new(),
                unread: true,
            })
        };
        let mut loads = loads();
        let mut live = list(&[ONE]);
        loads.request(LoadKind::Reload("new".into()), None);
        loads.start_next();
        loads.log.push(add());
        assert_eq!(
            loads.keep_what_was_under(),
            [RangeEdit::Under { start: start - 5, end: end + 5, under: None }]
        );
        let request = loads.finish_running().unwrap();
        let (_, replayed) = loads.install(&mut live, list(&[TWO]), &request.kind);
        assert!(live.is_blocked(Ipv4Addr::from(end + 5)));
        let [RangeEdit::Under { under: Some(under), .. }] = &replayed.record[..] else {
            panic!("not what the new list has: {:?}", replayed.record);
        };
        assert_eq!(under.iter().map(|row| (row.0, row.1)).collect::<Vec<_>>(), [(start, end)]);

        // One the load found on record already knows.
        let mut edits = crate::storage::ipfilter_edits::IpFilterEdits::default();
        edits.record_add(start - 5, end + 5, "mine".into());
        let fresh = LoadedList { filter: list(&[TWO]), edits };
        let (_, replayed) = loads.install(&mut live, fresh, &request.kind);
        assert!(replayed.record.is_empty());
    }

    #[test]
    fn a_crash_while_saving_leaves_nothing_behind_for_long() {
        let dir = std::env::temp_dir().join(format!(
            "ember-ipfilter-leftovers-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let kept = ["ipfilter.dat", "ipfilter.previous.dat", "ipfilter.dat.ember-replace-bak", "ipfilter_edits.json"];
        let left = [
            ".ipfilter.dat.12.00ff.tmp",
            "ipfilter.previous.dat.tmp",
            ".ipfilter-stage-12-ab.p2p",
            "..ipfilter-stage-12-ab.p2p.12.00ff.tmp",
        ];
        for name in kept.iter().chain(&left) {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        remove_ipfilter_leftovers(&dir);
        assert!(kept.iter().all(|name| dir.join(name).exists()));
        assert!(!left.iter().any(|name| dir.join(name).exists()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn enabling_an_unread_filter_blocks_everyone_until_the_list_is_in() {
        let mut loads = loads();
        let mut live = IpFilter::new(false, false);
        live.set_enabled(true);
        loads.request(LoadKind::Installed, None);
        loads.start_next();
        assert!(live.is_blocked(TWO));

        // A removal cannot be judged before the list is read. A later add of
        // the same range must still come after it.
        let (tx, mut rx) = oneshot::channel();
        loads.await_remove(ONE, Ipv4Addr::from(range(ONE).1), tx);
        let again = RangeEdit::Add {
            start: range(ONE).0,
            end: range(ONE).1,
            description: "again".into(),
            under: Vec::new(),
            unread: false,
        };
        loads.log.push(LoggedEdit::Applied(again.clone()));
        assert!(rx.try_recv().is_err() && loads.awaits_remove());

        let request = loads.finish_running().unwrap();
        let (_, replayed) = loads.install(&mut live, list(&[ONE]), &request.kind);
        assert!(!live.is_blocked(TWO));
        assert!(live.is_blocked(ONE));
        let [RangeEdit::Remove { start, end, .. }, then] = &replayed.record[..] else {
            panic!("not a removal and what came after it: {:?}", replayed.record);
        };
        assert_eq!(((*start, *end), then), (range(ONE), &again));
        for (tx, removed) in replayed.answers {
            let _ = tx.send(removed);
        }
        assert_eq!(rx.try_recv(), Ok(true));
        assert!(!loads.awaits_remove());
    }

    #[test]
    fn edits_made_during_a_failed_load_do_not_save_the_old_list() {
        let edit = || {
            let (start, end) = range(NINE);
            LoggedEdit::Applied(RangeEdit::TakeBack { start, end, under: Vec::new() })
        };
        let mut loads = loads();
        loads.log.push(edit());
        assert_eq!(loads.save_due(false, Some(7)), None, "the reload failed");
        loads.log.push(edit());
        assert_eq!(loads.save_due(false, None), None, "or panicked");
        assert_eq!(loads.save_due(true, Some(7)), None, "and they are not kept for later");

        loads.log.push(edit());
        loads.request(LoadKind::Reload("next".into()), None);
        assert_eq!(loads.save_due(true, Some(7)), None, "another load is waiting");
        loads.start_next();
        loads.finish_running();
        assert_eq!(loads.save_due(true, Some(8)), Some(8));
    }

    #[tokio::test]
    async fn a_load_does_not_write_its_list_over_one_installed_since() {
        let _serial = serial().await;
        let dir = std::env::temp_dir().join(format!(
            "ember-ipfilter-newer-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ipfilter.dat");
        let current = || IPFILTER_SAVE_GENERATION.load(std::sync::atomic::Ordering::Acquire);

        let mut read_at = current();
        let newer = b"2.0.0.0 - 2.0.0.255 , 000 , New\n";
        write_ipfilter_dat_superseding(&path, newer).unwrap();
        write_ipfilter_dat_if_current(&path, b"older", &mut read_at, false).unwrap();
        spawn_save_ipfilter_dat_if_current(&list(&[ONE]), path.clone(), read_at);
        assert_eq!(std::fs::read(&path).unwrap(), newer);

        // With nothing newer, the list is rewritten with the user's edits in.
        crate::storage::ipfilter_edits::update(&dir, |edits| {
            edits.record_add(range(NINE).0, range(NINE).1, "mine".into());
        });
        let mut read_at = current();
        let Ok(LoadedList { filter: mut loaded, .. }) = read_replacement_list(&path, &path, &mut read_at) else {
            panic!("a list that can be read");
        };
        assert!(loaded.is_blocked(NINE) && loaded.is_blocked(TWO));
        assert!(starts_as_saved_by_ember(&path));
        assert!(std::fs::read_to_string(&path).unwrap().contains("9.9.9.0"));
        assert_eq!(read_at, current(), "an edit made meanwhile may be saved on top");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Turning a filter off and on again asks only whether its list has been
    /// read; one that could not be used has not.
    #[tokio::test]
    async fn a_startup_list_that_cannot_be_used_leaves_the_filter_closed_and_unread() {
        let _serial = serial().await;
        let dir = std::env::temp_dir().join(format!(
            "ember-ipfilter-startup-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ipfilter.dat");

        let mut none = read_startup_ipfilter(&path, true, false);
        assert!(none.ranges_ready() && !none.is_blocked(TWO), "no list, nothing to block");

        std::fs::write(&path, "<html>not a list</html>\n").unwrap();
        let mut damaged = read_startup_ipfilter(&path, true, false);
        assert!(damaged.is_blocked(TWO) && !damaged.ranges_ready());
        assert!(!damaged.has_loaded_ranges());

        // A replace a crash interrupted leaves the list under another name.
        let parked = dir.join("ipfilter.dat.ember-replace-bak");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&parked, "1.0.0.0 - 1.0.0.255 , 000 , List\n").unwrap();
        assert!(!ipfilter_dat_is_absent(&path));
        assert!(path.exists() && !parked.exists());
        let mut restored = read_startup_ipfilter(&path, true, false);
        assert!(restored.is_blocked(ONE) && !restored.is_blocked(TWO));
        assert!(restored.has_loaded_ranges());

        std::fs::remove_file(&path).unwrap();
        assert!(ipfilter_dat_is_absent(&path));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A range added over some the list had takes only itself away again, and
    /// not another of the user's that overlaps it.
    #[test]
    fn taking_an_added_range_back_leaves_what_the_list_had_there() {
        let mut edits = crate::storage::ipfilter_edits::IpFilterEdits::default();
        let mut live = IpFilter::new(true, false);
        live.add_ranges([(5, 12, "list".to_string()), (90, 95, "list".to_string())]);
        live.mark_ranges_ready();
        for (start, end) in [(10, 50), (40, 60)] {
            let under = live.rows_within(start, end, 100);
            let edit = RangeEdit::Add { start, end, description: "mine".into(), under, unread: false };
            edit.apply(&mut live);
            edit.record(&mut edits);
        }
        let under = edits.added[0].took.iter().map(|r| (r.start, r.end, r.description.clone())).collect();
        let back = RangeEdit::TakeBack { start: 10, end: 50, under };
        back.apply(&mut live);
        back.record(&mut edits);
        edits.apply(&mut live);
        let left: Vec<_> = live.rows_within(0, 100, 100).into_iter().map(|(start, end, _)| (start, end)).collect();
        assert_eq!(left, [(5, 12), (40, 60), (90, 95)]);
    }

    #[test]
    fn edits_are_recorded_in_the_order_they_were_made() {
        let dir = std::env::temp_dir().join(format!(
            "ember-ipfilter-edit-order-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (start, end) = range(ONE);
        unsaved_range_edits().extend([
            (dir.clone(), RangeEdit::Remove { start, end, description: String::new() }),
            (dir.clone(), RangeEdit::Add { start, end, description: "mine".into(), under: Vec::new(), unread: false }),
        ]);
        save_range_edits(&dir);
        let edits = crate::storage::ipfilter_edits::load(&dir);
        assert_eq!((edits.added.len(), edits.removed.len()), (1, 0));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Removing the last range must not leave an empty `ipfilter.dat`: startup
    /// reads an empty list as damaged and blocks every peer.
    #[tokio::test]
    async fn removing_the_last_range_removes_the_file() {
        let _serial = serial().await;
        let dir = std::env::temp_dir().join(format!(
            "ember-ipfilter-empty-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ipfilter.dat");
        let mut filter = IpFilter::new(true, false);
        filter.mark_loaded_from_disk();
        filter.add_range(
            std::net::Ipv4Addr::new(5, 6, 7, 0),
            std::net::Ipv4Addr::new(5, 6, 7, 255),
            "leecher".into(),
        );
        spawn_ordered_ipfilter_write(path.clone(), filter.canonical_dat_bytes())
            .await
            .unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > 0);

        let row = ["5.6.7.0", "5.6.7.255"].map(|ip| ip.parse().unwrap());
        assert_eq!(filter.remove_range(row[0], row[1]).as_deref(), Some("leecher"));
        spawn_ordered_ipfilter_write(path.clone(), filter.canonical_dat_bytes())
            .await
            .unwrap();
        assert!(!path.exists(), "an empty list is no file, which loads as no ranges");
        let _ = std::fs::remove_dir_all(dir);
    }
}
