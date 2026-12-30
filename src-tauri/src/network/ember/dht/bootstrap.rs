use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use tracing::{info, warn};

use super::peer_cache::CachedContact;
use super::{EmberContact, EmberNodeId};

const NODES_EMBER_MAGIC: u32 = 0x454D_4233; // "EMB3" in LE
/// v2 appends a per-entry miss count, so how many consecutive sessions have
/// failed to reach an address survives the restart it is counting. v1 files
/// still load — every entry simply starts with a clean slate.
const NODES_EMBER_VERSION: u8 = 2;
const NODES_EMBER_VERSION_WITHOUT_MISSES: u8 = 1;
/// Contacts `load_nodes` will parse from one file, whatever its header claims.
///
/// Same reasoning as [`MAX_PERSISTED_RECORDS`], and taken from the same place —
/// the ceiling the save path is called with — so the two cannot drift. The
/// header field is a `u16`, so without this a hand-edited or corrupt file buys
/// 65,535 parse iterations, as many Ed25519 point decompressions and as many
/// `add_contact` calls, all on the startup path.
const MAX_PERSISTED_CONTACTS: usize = crate::network::EMBER_PERSIST_MAX_CONTACTS;

/// Byte ceiling on `nodes_ember.dat` before it is read at all.
///
/// The parse loop is already capped, so a forged header cannot drive an
/// allocation — but `std::fs::read` happens first and will happily pull a
/// hand-edited or corrupted multi-gigabyte file entirely into memory on the
/// startup path. `MAX_PERSISTED_CONTACTS` (1,000) contacts of roughly a hundred
/// bytes each is about 100 KB, so this is well over an order of magnitude of slack while
/// still bounding the read. `kad/bootstrap.rs` guards its own loader the same
/// way.
const MAX_NODES_EMBER_BYTES: u64 = 4 * 1024 * 1024;

/// Byte ceiling on `store_ember.dat`, for the same reason. A record takes fewer
/// bytes in the file than it is charged in the store, so a save of a full
/// 48 MiB store fits with room to spare.
pub(crate) const MAX_STORE_EMBER_BYTES: u64 = 64 * 1024 * 1024;

/// Copy the current file aside before it is replaced.
///
/// Deliberately best-effort and silent: we would rather commit the new file
/// than refuse the save because a backup could not be made. This is what makes
/// a thinned-table write recoverable — `save_nodes` only refuses to overwrite
/// when the table is *empty*, so a table cut to a handful of contacts by a
/// `block_private_ips` toggle or by `remove_stale`
/// after an outage will legitimately be persisted over a healthy 200-contact
/// file, and without this the previous contents were unrecoverable. Mirrors
/// `kad/bootstrap.rs`, which has kept a `.bak` for `nodes.dat` all along.
fn backup_before_overwrite(path: &Path) {
    if !path.exists() {
        return;
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".bak");
    let bak = path.with_file_name(name);
    if let Err(e) = std::fs::copy(path, &bak) {
        tracing::debug!("Could not back up {} before overwrite: {e}", path.display());
    }
}

/// Keep a copy of a file that loaded only in part, as `<name>.partial`, so the
/// bytes past the damage outlive the save that replaces it.
///
/// One copy, which the next partial load overwrites. A copy per load, named by
/// the time as this used to be, left another file the size of the store behind
/// on every launch that met the same damage, and nothing ever removed them.
fn keep_partial_copy(path: &Path) -> std::io::Result<PathBuf> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".partial");
    let copy = path.with_file_name(name);
    std::fs::copy(path, &copy)?;
    Ok(copy)
}

/// Remove the `<name>.bak.<unix seconds>` copies earlier builds made of a
/// file that loaded only in part. The plain `<name>.bak` is
/// [`backup_before_overwrite`]'s and stays.
fn clear_stamped_partial_copies(path: &Path) {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let prefix = format!("{name}.bak.");
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let stamped = file_name
            .to_str()
            .and_then(|n| n.strip_prefix(&prefix))
            .is_some_and(|stamp| !stamp.is_empty() && stamp.bytes().all(|b| b.is_ascii_digit()));
        if stamped {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// What this session knows about the on-disk nodes file, which is what decides
/// whether overwriting it is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodesFileState {
    /// Never read this session. The file may hold peers this run knows nothing
    /// about, so it must not be overwritten.
    Unread,
    /// Read, and everything its header declared came back.
    Loaded,
    /// Read, but the header declared more contacts than parsed — a truncated
    /// or corrupted file. `recovered` is how many did parse.
    Truncated { recovered: usize },
}

/// Why `nodes_ember.dat` did not load, which decides whether the file may be
/// moved aside or has to be left exactly where it is.
#[derive(Debug)]
pub enum NodesLoadError {
    /// The file could not be read at all — on Windows, routinely a sharing
    /// violation from antivirus, the indexer or backup software. Says nothing
    /// about the contents, so the next launch simply tries again.
    Io(std::io::Error),
    /// Written by a newer build. Intact, and readable again once that build is
    /// back, so it must not be moved or overwritten by this one.
    TooNew(u8),
    /// Not a nodes file any build could read: too small, too large or the
    /// wrong magic.
    Corrupt(String),
}

impl std::fmt::Display for NodesLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "could not read nodes_ember.dat: {e}"),
            Self::TooNew(version) => write!(
                f,
                "nodes_ember.dat is version {version}, newer than this build reads \
                 ({NODES_EMBER_VERSION})"
            ),
            Self::Corrupt(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for NodesLoadError {}

/// [`load_nodes_with_state`] at launch, with the copy the last save kept
/// (`<name>.bak`) standing in for what a damaged file lost; the next save would
/// put the damage in its place. Settles a file that did not load, see
/// [`settle_unloadable_nodes`]. An entry in both comes last from the file
/// itself, which is the one the cache keeps.
pub fn load_nodes_or_copy(path: &Path) -> (Vec<CachedContact>, NodesFileState) {
    let loaded = load_nodes_with_state(path);
    let damaged = matches!(
        &loaded,
        Err(NodesLoadError::Corrupt(_)) | Ok((_, NodesFileState::Truncated { .. }))
    );
    let mut contacts = Vec::new();
    if damaged {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(".bak");
        match load_nodes_with_state(&path.with_file_name(name)) {
            Ok((copy, _)) => {
                info!("Took {} Ember contact(s) from the last good copy", copy.len());
                contacts = copy;
            }
            Err(e) => warn!("No usable copy of {} either: {e}", path.display()),
        }
    }
    match loaded {
        Ok((entries, file_state)) => {
            contacts.extend(entries);
            (contacts, file_state)
        }
        Err(e) => (contacts, settle_unloadable_nodes(path, &e)),
    }
}

/// Deal with a nodes file that failed to load, and return the state the save
/// path should run under for the rest of the session.
///
/// Only a corrupt file is moved aside, to a dated `.unreadable.<ts>` copy:
/// left in place it would keep this session and every later one `Unread`, so
/// the node could never persist a contact again. Anything else stays put and
/// `Unread`, because the contents are intact — a newer build's file is the
/// whole address book for when that build is back, and an I/O failure is
/// usually gone by the next launch.
pub fn settle_unloadable_nodes(path: &Path, err: &NodesLoadError) -> NodesFileState {
    let NodesLoadError::Corrupt(_) = err else {
        warn!(
            "{err}; leaving {} in place, and this session will not overwrite it",
            path.display()
        );
        return NodesFileState::Unread;
    };
    warn!("Failed to load {}: {err}", path.display());
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let quarantine = path.with_extension(format!("dat.unreadable.{ts}"));
    match std::fs::rename(path, &quarantine) {
        Ok(()) => {
            warn!(
                "Moved the unreadable {} aside to {} so this node can remember peers again",
                path.display(),
                quarantine.display()
            );
            NodesFileState::Loaded
        }
        Err(e) => {
            warn!(
                "Could not move the unreadable {} aside ({e}); peer persistence stays \
                 disabled until it is removed",
                path.display()
            );
            NodesFileState::Unread
        }
    }
}

/// Persist the bootstrap cache to `nodes_ember.dat`, unless `file_state` says
/// the file on disk holds contacts this session has no right to discard.
///
/// Format:
///   magic(4) + version(1) + count(u16 LE) +
///   for each contact:
///     node_id(16) + addr_type(1) + ip(4 or 16) + port(2 BE) +
///     noise_pub(32) + ed25519_pub(32) + last_seen(i64 LE) + misses(1)
pub fn save_nodes(
    path: &Path,
    contacts: &[CachedContact],
    file_state: NodesFileState,
) -> anyhow::Result<()> {
    // Never trade a usable bootstrap file for an empty one. A table can be
    // momentarily empty (startup, the transport toggled off, a network drop),
    // and overwriting the file at that moment leaves the next launch with no
    // way back into the network at all.
    if contacts.is_empty() && path.exists() {
        info!(
            "Skipping Ember nodes save: routing table empty but {} already exists",
            path.display()
        );
        return Ok(());
    }

    // A file we could not read is not a file with nothing in it. `load_nodes`
    // fails with the contents perfectly intact on a version downgrade or —
    // routinely on Windows — a sharing violation from antivirus, the indexer
    // or backup software. The cache then starts empty, nothing re-reads the
    // file, and the next save would overwrite two hundred remembered peers with
    // whatever this one session managed to find. Only a file no build could
    // read is moved aside and released from this guard — see
    // `settle_unloadable_nodes`. `save_store` has taken the same flag for the
    // same reason all along.
    if matches!(file_state, NodesFileState::Unread) && path.exists() {
        info!(
            "Skipping Ember nodes save: this session never loaded {}, so what it \
             holds cannot be compared with what is there",
            path.display()
        );
        return Ok(());
    }

    // A partial read is not authority to shrink the file. The parse recovered
    // some of a header that claimed more, and the timestamped backup keeps the
    // original bytes — but nothing ever reads that backup, so writing back
    // fewer contacts than were recovered is the step that makes the loss
    // permanent, one launch at a time. Growing past the recovered count is
    // allowed, which is how a node that has since met more peers replaces the
    // damaged file with a whole one.
    if let NodesFileState::Truncated { recovered } = file_state {
        if contacts.len() < recovered && path.exists() {
            info!(
                "Skipping Ember nodes save: {} was truncated on load ({recovered} contact(s) \
                 recovered) and this session holds only {}, which would make the loss permanent",
                path.display(),
                contacts.len(),
            );
            return Ok(());
        }
    }

    // Build the full file in memory first, then commit via
    // `atomic_write`. The previous implementation did
    // `File::create -> write -> drop -> rename` without `sync_all`,
    // which on a Windows or pre-fsync Linux crash can leave the
    // renamed file with zero / partial bytes. `atomic_write` does
    // tmp + write + sync + rename + dir-sync (Unix), matching what
    // `nodes.dat` and `known.met` use elsewhere.
    let mut buf: Vec<u8> = Vec::with_capacity(8 + contacts.len() * 100);
    buf.write_u32::<LittleEndian>(NODES_EMBER_MAGIC)?;
    buf.write_u8(NODES_EMBER_VERSION)?;
    let count = contacts.len().min(u16::MAX as usize);
    buf.write_u16::<LittleEndian>(count as u16)?;

    for entry in contacts.iter().take(count) {
        let contact = &entry.contact;
        buf.write_all(&contact.node_id.0)?;

        match contact.addr.ip() {
            std::net::IpAddr::V4(ip) => {
                buf.write_u8(4)?;
                buf.write_all(&ip.octets())?;
            }
            std::net::IpAddr::V6(ip) => {
                buf.write_u8(6)?;
                buf.write_all(&ip.octets())?;
            }
        }
        buf.write_u16::<byteorder::BigEndian>(contact.addr.port())?;
        buf.write_all(&contact.noise_pub)?;
        buf.write_all(&contact.ed25519_pub)?;
        buf.write_i64::<LittleEndian>(contact.last_seen)?;
        buf.write_u8(entry.misses)?;
    }

    backup_before_overwrite(path);
    crate::security::atomic_write(path, &buf, false)?;
    info!("Saved {} Ember DHT contacts to {}", count, path.display());
    Ok(())
}

/// Load remembered contacts from `nodes_ember.dat`.
///
/// The persisted `last_seen` is returned as written, because the bootstrap
/// cache ranks by it and decides on it whether a session reached the peer. It
/// must not reach the routing table, which needs every restored entry to look
/// unproven — [`super::peer_cache::BootstrapCache::seed_batch`] is what
/// enforces that, and is the only supported way to get contacts from here into
/// a table.
/// Test-only: production reads through [`load_nodes_with_state`], because the
/// save path has to know whether the file came back whole.
#[cfg(test)]
pub fn load_nodes(path: &Path) -> anyhow::Result<Vec<CachedContact>> {
    load_nodes_with_state(path)
        .map(|(contacts, _)| contacts)
        .map_err(Into::into)
}

/// [`load_nodes`], plus whether the file was whole. The save path needs the
/// second half — see [`NodesFileState`].
pub fn load_nodes_with_state(
    path: &Path,
) -> Result<(Vec<CachedContact>, NodesFileState), NodesLoadError> {
    crate::security::recover_interrupted_replace(path);
    clear_stamped_partial_copies(path);
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() > MAX_NODES_EMBER_BYTES {
            return Err(NodesLoadError::Corrupt(format!(
                "nodes_ember.dat too large ({} bytes, max {MAX_NODES_EMBER_BYTES})",
                meta.len()
            )));
        }
    }
    let data = std::fs::read(path).map_err(NodesLoadError::Io)?;
    // The seven-byte header is all the reads below take before the loop, so
    // past this check none of them can fail.
    if data.len() < 7 {
        return Err(NodesLoadError::Corrupt("nodes_ember.dat too small".into()));
    }
    let short = |_| NodesLoadError::Corrupt("nodes_ember.dat header is short".into());

    let mut cursor = std::io::Cursor::new(&data);
    let magic = cursor.read_u32::<LittleEndian>().map_err(short)?;
    if magic != NODES_EMBER_MAGIC {
        return Err(NodesLoadError::Corrupt(format!(
            "Invalid nodes_ember.dat magic: 0x{magic:08x}"
        )));
    }

    let version = cursor.read_u8().map_err(short)?;
    if version > NODES_EMBER_VERSION {
        return Err(NodesLoadError::TooNew(version));
    }

    let declared = cursor.read_u16::<LittleEndian>().map_err(short)? as usize;
    if declared > MAX_PERSISTED_CONTACTS {
        warn!(
            "nodes_ember.dat declares {declared} contacts, more than this build writes; \
             reading the first {MAX_PERSISTED_CONTACTS}"
        );
    }
    let count = declared.min(MAX_PERSISTED_CONTACTS);
    let mut contacts = Vec::with_capacity(count);
    // Contacts dropped because their persisted Ed25519 key was unusable. Tracked
    // separately so the truncation check below doesn't misfire when we
    // legitimately skip a corrupt entry mid-file.
    let mut dropped = 0usize;

    for _ in 0..count {
        let mut node_id = [0u8; 16];
        if cursor.read_exact(&mut node_id).is_err() {
            break;
        }

        let addr_type = match cursor.read_u8() {
            Ok(t) => t,
            Err(_) => break,
        };
        let ip = match addr_type {
            4 => {
                let mut octets = [0u8; 4];
                if cursor.read_exact(&mut octets).is_err() {
                    break;
                }
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets))
            }
            6 => {
                let mut octets = [0u8; 16];
                if cursor.read_exact(&mut octets).is_err() {
                    break;
                }
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
            }
            _ => {
                warn!("Unknown address type {addr_type} in nodes_ember.dat, stopping");
                break;
            }
        };

        let port = match cursor.read_u16::<byteorder::BigEndian>() {
            Ok(p) => p,
            Err(_) => break,
        };

        let mut noise_pub = [0u8; 32];
        let mut ed25519_pub = [0u8; 32];
        if cursor.read_exact(&mut noise_pub).is_err()
            || cursor.read_exact(&mut ed25519_pub).is_err()
        {
            break;
        }

        // When the *previous* session last heard from this contact. Kept for
        // the cache, which needs it to tell a session that reached the peer
        // from one that only remembered it, and stripped on the way into the
        // routing table, which needs every restored entry to look unproven.
        //
        // Kept raw here; the clamp belongs to the cache, which is the only
        // thing that knows what "before this session" means. Clamping to
        // wall-clock now would not have worked: `load_nodes` runs *after*
        // `BootstrapCache::new` stamps the session start, so "now" is at or
        // past it, and a future-dated entry would still satisfy "did we reach
        // anybody this run" — the exact guard the clamp was meant to protect.
        // After an NTP correction on a machine whose clock was fast, that is
        // every entry in the file at once.
        let persisted_last_seen = cursor.read_i64::<LittleEndian>().unwrap_or(0);

        // Absent in v1, where every entry starts even.
        let misses = if version > NODES_EMBER_VERSION_WITHOUT_MISSES {
            match cursor.read_u8() {
                Ok(m) => m,
                Err(_) => break,
            }
        } else {
            0
        };

        // Re-derive the node id from the persisted Ed25519 key rather than
        // trusting the on-disk `node_id`. If the file was tampered with (or
        // corrupted), a mismatched id must not let a contact masquerade under
        // an identity it doesn't control — the derived id is authoritative and
        // matches what the first PING will re-verify.
        let Some(derived) = crate::network::ember::crypto::node_id_from_ed25519_bytes(&ed25519_pub)
        else {
            warn!("Skipping nodes_ember.dat contact with invalid Ed25519 key");
            dropped += 1;
            continue;
        };
        let _ = node_id; // persisted id is advisory; derived id is authoritative

        contacts.push(CachedContact {
            contact: EmberContact {
                node_id: EmberNodeId(derived),
                addr: SocketAddr::new(ip, port),
                noise_pub,
                ed25519_pub,
                last_seen: persisted_last_seen,
                failed_queries: 0,
            },
            misses,
        });
    }

    // Detect partial/truncated load. The header declared `count`
    // contacts but the loop bailed early on the first short read,
    // leaving us with fewer. Without this check, the next save would
    // silently overwrite the on-disk file with the truncated list,
    // permanently shrinking the persisted DHT bootstrap set.
    // Mirrors `kad::bootstrap::backup_if_short_load`. `dropped` entries were
    // parsed successfully but discarded for an invalid key, so they don't count
    // as truncation.
    let file_state = if contacts.len() + dropped < count {
        warn!(
            "Ember DHT nodes file declared {count} contacts but only {} loaded; \
             likely a corrupted or truncated file. Backing up before next save.",
            contacts.len(),
        );
        match keep_partial_copy(path) {
            Ok(copy) => info!("Backed up partial nodes_ember.dat to {}", copy.display()),
            Err(e) => warn!("Failed to back up partial nodes_ember.dat: {e}"),
        }
        NodesFileState::Truncated {
            recovered: contacts.len(),
        }
    } else {
        NodesFileState::Loaded
    };

    info!(
        "Loaded {} Ember DHT contacts from {}",
        contacts.len(),
        path.display()
    );
    Ok((contacts, file_state))
}

const STORE_EMBER_MAGIC: u32 = 0x454D_5331; // "EMS1" in LE
const STORE_EMBER_VERSION: u8 = 1;
/// Largest record body accepted from the file. A record has to fit an Ember
/// datagram to have arrived over the wire in the first place, so anything larger
/// on disk is corruption or tampering.
const MAX_PERSISTED_RECORD_BYTES: usize = 4096;
/// Records `load_store` will parse from one file, whatever its header claims.
///
/// Taken from the ceiling the save path writes under rather than restated, so the
/// two cannot drift apart and start discarding records a file we wrote really did
/// contain.
const MAX_PERSISTED_RECORDS: usize = crate::network::EMBER_PERSIST_MAX_RECORDS;

/// Persist the local record store to `store_ember.dat`.
///
/// Written on shutdown only, not on a timer. The store can be several megabytes
/// and a periodic write of that size is exactly the every-few-minutes disk hitch
/// that was removed from the peer-list save; an abnormal exit falls back to what
/// happens today, which is replication refilling the store within the hour.
///
/// Format:
///   magic(4) + version(1) + count(u32 LE) +
///   for each record:
///     key(16) + created_at(i64 LE) + publisher_key(32) + signature(64) +
///     ip_present(1) + ip(4, only when present) + data_len(u32 LE) + data
pub fn save_store(
    path: &Path,
    records: &[super::store::PersistedRecord],
    store_was_loaded: bool,
) -> anyhow::Result<()> {
    if records.is_empty() {
        // Nothing resident. Whether that is worth acting on depends entirely on
        // whether this session ever managed to read the file, which is why the
        // caller has to say so rather than have it inferred here.
        //
        // Deleting unconditionally destroyed the one copy at the worst moment: a
        // corrupt or locked file, or one written by a build this cannot read,
        // leaves the store empty, and the old code then removed the file it had
        // failed to load. Keeping it unconditionally is no better in the other
        // direction — an all-lapsed file can never make the store non-empty again,
        // so nothing would ever rewrite it, and every launch would pay a signature
        // check per record to reject all of them, forever.
        if !store_was_loaded {
            if path.exists() {
                info!(
                    "Skipping Ember store save: this session never loaded {}",
                    path.display()
                );
            }
            return Ok(());
        }
        if path.exists() {
            info!(
                "Removing {}: the store it held is gone or entirely lapsed",
                path.display()
            );
            let _ = std::fs::remove_file(path);
        }
        return Ok(());
    }

    let mut buf: Vec<u8> = Vec::with_capacity(64 + records.len() * 160);
    buf.write_u32::<LittleEndian>(STORE_EMBER_MAGIC)?;
    buf.write_u8(STORE_EMBER_VERSION)?;
    buf.write_u32::<LittleEndian>(records.len() as u32)?;

    for record in records {
        buf.write_all(&record.key)?;
        buf.write_i64::<LittleEndian>(record.created_at)?;
        buf.write_all(&record.publisher_key)?;
        buf.write_all(&record.signature)?;
        match record.attributed_ip {
            Some(ip) => {
                buf.write_u8(1)?;
                buf.write_all(&ip.octets())?;
            }
            None => buf.write_u8(0)?,
        }
        buf.write_u32::<LittleEndian>(record.data.len() as u32)?;
        buf.write_all(&record.data)?;
    }

    backup_before_overwrite(path);
    crate::security::atomic_write(path, &buf, false)?;
    info!(
        "Saved {} Ember DHT records to {}",
        records.len(),
        path.display()
    );
    Ok(())
}

/// Load records from `store_ember.dat`.
///
/// Nothing here is trusted: every record goes back through
/// [`super::store::DhtStore::restore`], which re-verifies its publisher
/// signature and recomputes expiry from the signed creation time. A short or
/// malformed file yields whatever parsed cleanly before the damage.
pub fn load_store(path: &Path) -> anyhow::Result<Vec<super::store::PersistedRecord>> {
    crate::security::recover_interrupted_replace(path);
    clear_stamped_partial_copies(path);
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() > MAX_STORE_EMBER_BYTES {
            anyhow::bail!(
                "store_ember.dat too large ({} bytes, max {MAX_STORE_EMBER_BYTES})",
                meta.len()
            );
        }
    }
    let data = std::fs::read(path)?;
    if data.len() < 9 {
        anyhow::bail!("store_ember.dat too small");
    }

    let mut cursor = std::io::Cursor::new(&data);
    let magic = cursor.read_u32::<LittleEndian>()?;
    if magic != STORE_EMBER_MAGIC {
        anyhow::bail!("Invalid store_ember.dat magic: 0x{magic:08x}");
    }
    let version = cursor.read_u8()?;
    if version > STORE_EMBER_VERSION {
        anyhow::bail!("Unsupported store_ember.dat version {version}");
    }

    // The declared count sizes nothing up front — a forged header must not be able
    // to ask for an allocation the file cannot possibly fill — and it is also
    // capped, because the loop it bounds is what decides how many records the
    // caller then verifies. A file crafted with millions of small records would
    // otherwise turn one launch into millions of signature checks on the startup
    // path. Anything past the ceiling this build writes is content we would refuse
    // to store anyway.
    let declared = cursor.read_u32::<LittleEndian>()? as usize;
    if declared > MAX_PERSISTED_RECORDS {
        warn!(
            "store_ember.dat declares {declared} records, more than this build writes; \
             reading the first {MAX_PERSISTED_RECORDS}"
        );
    }
    let count = declared.min(MAX_PERSISTED_RECORDS);
    let mut out: Vec<super::store::PersistedRecord> = Vec::new();
    for _ in 0..count {
        let mut key = [0u8; 16];
        if cursor.read_exact(&mut key).is_err() {
            break;
        }
        let Ok(created_at) = cursor.read_i64::<LittleEndian>() else {
            break;
        };
        let mut publisher_key = [0u8; 32];
        if cursor.read_exact(&mut publisher_key).is_err() {
            break;
        }
        let mut signature = [0u8; 64];
        if cursor.read_exact(&mut signature).is_err() {
            break;
        }
        let Ok(ip_present) = cursor.read_u8() else {
            break;
        };
        let attributed_ip = if ip_present == 1 {
            let mut octets = [0u8; 4];
            if cursor.read_exact(&mut octets).is_err() {
                break;
            }
            Some(std::net::Ipv4Addr::from(octets))
        } else {
            None
        };
        let Ok(len) = cursor.read_u32::<LittleEndian>() else {
            break;
        };
        let len = len as usize;
        if len == 0 || len > MAX_PERSISTED_RECORD_BYTES {
            warn!("store_ember.dat declares a {len}-byte record; stopping there");
            break;
        }
        let mut body = vec![0u8; len];
        if cursor.read_exact(&mut body).is_err() {
            break;
        }
        out.push(super::store::PersistedRecord {
            key,
            data: body,
            signature,
            publisher_key,
            created_at,
            attributed_ip,
        });
    }

    if out.len() < count {
        warn!(
            "store_ember.dat declared {count} records but {} parsed; \
             likely a corrupted or truncated file. Backing up before next save.",
            out.len()
        );
        match keep_partial_copy(path) {
            Ok(copy) => info!("Backed up partial store_ember.dat to {}", copy.display()),
            Err(e) => warn!("Failed to back up partial store_ember.dat: {e}"),
        }
    }
    info!(
        "Loaded {} Ember DHT records from {}",
        out.len(),
        path.display()
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;

    /// A directory no other run will be holding, in the manner of
    /// `part_tracker`'s `temp_part_path`.
    ///
    /// These tests used a fixed name each, and cleaned up with a
    /// `remove_dir_all` at the end of the body — which a failing or panicking
    /// test never reaches. So one bad run left a directory behind for the next
    /// one to inherit, and two of these went red intermittently on a tree where
    /// nothing near them had changed. The comments in `save_nodes` name the
    /// other half of it: on Windows a read or write here can lose a race with
    /// antivirus, the indexer or backup software, and a path shared with a
    /// previous run is one more thing that can be holding the file.
    fn temp_nodes_dir(name: &str) -> PathBuf {
        let unique = format!(
            "ember-nodes-{}-{}-{name}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        std::env::temp_dir().join(unique)
    }

    /// Cut short or unreadable, a damaged file costs no contact while the copy
    /// beside it is whole.
    #[test]
    fn a_damaged_file_is_made_good_from_its_copy() {
        let dir = temp_nodes_dir("copy");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes_ember.dat");
        let book: Vec<CachedContact> = (1..=8).map(make_contact).collect();
        let ids = |c: &[CachedContact]| c.iter().map(|e| e.contact.node_id).collect::<std::collections::HashSet<_>>();
        for _ in 0..2 {
            save_nodes(&path, &book, NodesFileState::Loaded).unwrap();
        }
        let whole = std::fs::read(&path).unwrap();

        std::fs::write(&path, &whole[..whole.len() / 2]).unwrap();
        let (contacts, state) = load_nodes_or_copy(&path);
        assert_eq!(ids(&contacts), ids(&book));
        assert!(matches!(state, NodesFileState::Truncated { .. }));

        std::fs::write(&path, b"definitely not a nodes file").unwrap();
        let (contacts, state) = load_nodes_or_copy(&path);
        assert_eq!((ids(&contacts), state), (ids(&book), NodesFileState::Loaded));

        std::fs::remove_dir_all(&dir).ok();
    }

    fn make_contact(id: u8) -> CachedContact {
        // `load_nodes` re-derives the node id from the Ed25519 key and drops
        // contacts whose key isn't a valid curve point, so use a real keypair
        // (any 32 bytes is a valid Ed25519 seed).
        let sk = ed25519_dalek::SigningKey::from_bytes(&[id; 32]);
        let vk = sk.verifying_key();
        CachedContact {
            contact: EmberContact {
                node_id: EmberNodeId(crate::network::ember::crypto::node_id_from_public_key(&vk)),
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, 1, 2, id)), 4662),
                noise_pub: [id; 32],
                ed25519_pub: vk.to_bytes(),
                last_seen: 1000 + id as i64,
                failed_queries: 0,
            },
            misses: id % 3,
        }
    }

    #[test]
    fn save_load_round_trip() {
        let dir = temp_nodes_dir("roundtrip");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes_ember.dat");

        let contacts = vec![make_contact(1), make_contact(2), make_contact(3)];
        save_nodes(&path, &contacts, NodesFileState::Loaded).unwrap();
        let loaded = load_nodes(&path).unwrap();

        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded[0].contact.node_id, contacts[0].contact.node_id);
        assert_eq!(loaded[0].contact.addr, contacts[0].contact.addr);
        assert_eq!(loaded[0].contact.noise_pub, contacts[0].contact.noise_pub);
        assert_eq!(loaded[2].contact.node_id, contacts[2].contact.node_id);
        // The cache keeps the real timestamp — it is what tells a session that
        // reached the peer from one that only remembered it. Stripping it is
        // `BootstrapCache::seed_batch`'s job, on the way into the table.
        assert!(loaded
            .iter()
            .zip(&contacts)
            .all(|(l, c)| l.contact.last_seen == c.contact.last_seen));
        // Miss counts have to survive the restart they are counting, or an
        // address can never be retired.
        assert!(loaded
            .iter()
            .zip(&contacts)
            .all(|(l, c)| l.misses == c.misses));

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A file we could not read is not a file with nothing in it. `load_nodes`
    /// fails with the contents intact on a version downgrade or a Windows
    /// sharing violation from antivirus or backup software — and the next save
    /// would then bury two hundred remembered peers under whatever one session
    /// happened to find.
    #[test]
    fn a_session_that_could_not_read_the_file_must_not_overwrite_it() {
        let dir = temp_nodes_dir("unread");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes_ember.dat");

        let book: Vec<CachedContact> = (1..=8).map(make_contact).collect();
        save_nodes(&path, &book, NodesFileState::Loaded).unwrap();
        let before = std::fs::read(&path).unwrap();

        // This session never loaded it and found one peer of its own.
        save_nodes(&path, &[make_contact(9)], NodesFileState::Unread).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "the unread book must survive untouched"
        );
        assert_eq!(load_nodes(&path).unwrap().len(), 8);

        // A session that did read it is free to rewrite it.
        save_nodes(&path, &[make_contact(9)], NodesFileState::Loaded).unwrap();
        assert_eq!(load_nodes(&path).unwrap().len(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A file that lost half its contacts to truncation must not then lose the
    /// rest to the session that recovered them. The partial copy keeps the
    /// bytes, but nothing ever reads it back, so writing a smaller set over
    /// the live file is what makes the loss permanent — one launch at a time,
    /// which is the ratchet the whole bootstrap cache exists to break.
    #[test]
    fn a_truncated_load_is_not_licence_to_shrink_the_file() {
        let dir = temp_nodes_dir("truncated");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes_ember.dat");

        let book: Vec<CachedContact> = (1..=8).map(make_contact).collect();
        save_nodes(&path, &book, NodesFileState::Loaded).unwrap();

        // Lop off the tail so the header still claims eight.
        let whole = std::fs::read(&path).unwrap();
        std::fs::write(&path, &whole[..whole.len() * 2 / 3]).unwrap();

        let (recovered, file_state) = load_nodes_with_state(&path).unwrap();
        assert!(
            recovered.len() < 8,
            "the point of the fixture is that some contacts are gone"
        );
        assert_eq!(
            file_state,
            NodesFileState::Truncated {
                recovered: recovered.len()
            }
        );

        // A session holding fewer than were recovered must leave the file be.
        let damaged = std::fs::read(&path).unwrap();
        save_nodes(&path, &[make_contact(9)], file_state).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            damaged,
            "one contact must not overwrite the several the parse rescued"
        );

        // Growing past what was recovered is how the damaged file gets
        // replaced, so that has to still work.
        let grown: Vec<CachedContact> = (1..=12).map(make_contact).collect();
        save_nodes(&path, &grown, file_state).unwrap();
        assert_eq!(load_nodes(&path).unwrap().len(), 12);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A downgrade followed by an upgrade must find the newer build's address
    /// book where it left it. Quarantining the file, or releasing the guard so
    /// this build's first save replaced it, would lose the whole book.
    #[test]
    fn a_file_from_a_newer_build_is_left_in_place_and_guarded() {
        let dir = temp_nodes_dir("too-new");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes_ember.dat");

        let book: Vec<CachedContact> = (1..=4).map(make_contact).collect();
        save_nodes(&path, &book, NodesFileState::Loaded).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[4] = NODES_EMBER_VERSION + 1;
        std::fs::write(&path, &bytes).unwrap();

        let err = load_nodes_with_state(&path).unwrap_err();
        assert!(matches!(err, NodesLoadError::TooNew(v) if v == NODES_EMBER_VERSION + 1));
        let file_state = settle_unloadable_nodes(&path, &err);
        assert_eq!(file_state, NodesFileState::Unread);

        save_nodes(&path, &[make_contact(9)], file_state).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "the newer build's file must survive this session untouched"
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "nothing moved aside");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A read that failed says nothing about the contents, so it is retried
    /// next launch rather than treated as corruption.
    #[test]
    fn a_file_that_could_not_be_read_is_left_in_place_and_guarded() {
        let dir = temp_nodes_dir("io");
        // A directory where the file should be: `metadata` succeeds, `read`
        // fails, on every platform.
        let path = dir.join("nodes_ember.dat");
        std::fs::create_dir_all(&path).unwrap();

        let err = load_nodes_with_state(&path).unwrap_err();
        assert!(matches!(err, NodesLoadError::Io(_)), "{err:?}");
        assert_eq!(settle_unloadable_nodes(&path, &err), NodesFileState::Unread);
        assert!(path.is_dir(), "left exactly where it was");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A file no build could read would keep persistence disabled on every
    /// launch, so it is moved aside once and saving resumes.
    #[test]
    fn a_corrupt_file_is_moved_aside_and_saving_resumes() {
        let dir = temp_nodes_dir("corrupt");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes_ember.dat");
        std::fs::write(&path, b"definitely not a nodes file").unwrap();

        let err = load_nodes_with_state(&path).unwrap_err();
        assert!(matches!(err, NodesLoadError::Corrupt(_)), "{err:?}");
        let file_state = settle_unloadable_nodes(&path, &err);
        assert_eq!(file_state, NodesFileState::Loaded);
        assert!(!path.exists(), "moved aside");
        let aside: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(aside.len(), 1);
        assert!(aside[0].starts_with("nodes_ember.dat.unreadable."), "{aside:?}");

        save_nodes(&path, &[make_contact(9)], file_state).unwrap();
        assert_eq!(load_nodes(&path).unwrap().len(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The same flag must not stop a brand-new profile from ever saving: with
    /// no file to protect there is nothing to lose.
    #[test]
    fn a_missing_file_is_still_written_even_if_nothing_was_loaded() {
        let dir = temp_nodes_dir("fresh");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes_ember.dat");
        let _ = std::fs::remove_file(&path);

        save_nodes(&path, &[make_contact(3)], NodesFileState::Unread).unwrap();
        assert_eq!(load_nodes(&path).unwrap().len(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The loader reports what the file says, including a nonsensical
    /// timestamp. Deciding what counts as "before this session" needs the
    /// session start, which only the cache knows, so the clamp lives there —
    /// see `BootstrapCache::load` and its
    /// `a_future_dated_entry_cannot_fake_having_been_reached` test.
    #[test]
    fn the_loader_reports_the_timestamp_the_file_carries() {
        let dir = temp_nodes_dir("future");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes_ember.dat");

        let mut ahead = make_contact(5);
        let far_future = chrono::Utc::now().timestamp() + 86_400;
        ahead.contact.last_seen = far_future;
        save_nodes(&path, &[ahead], NodesFileState::Loaded).unwrap();

        let loaded = load_nodes(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].contact.last_seen, far_future);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// v1 files predate the miss count. They must still load, with every entry
    /// starting even rather than being refused or misparsed.
    #[test]
    fn a_v1_file_loads_with_a_clean_slate() {
        let dir = temp_nodes_dir("v1");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes_ember.dat");

        let contacts = [make_contact(7), make_contact(8)];
        let mut buf: Vec<u8> = Vec::new();
        buf.write_u32::<LittleEndian>(NODES_EMBER_MAGIC).unwrap();
        buf.write_u8(NODES_EMBER_VERSION_WITHOUT_MISSES).unwrap();
        buf.write_u16::<LittleEndian>(contacts.len() as u16).unwrap();
        for entry in &contacts {
            let c = &entry.contact;
            buf.write_all(&c.node_id.0).unwrap();
            buf.write_u8(4).unwrap();
            let std::net::IpAddr::V4(ip) = c.addr.ip() else {
                unreachable!()
            };
            buf.write_all(&ip.octets()).unwrap();
            buf.write_u16::<byteorder::BigEndian>(c.addr.port()).unwrap();
            buf.write_all(&c.noise_pub).unwrap();
            buf.write_all(&c.ed25519_pub).unwrap();
            buf.write_i64::<LittleEndian>(c.last_seen).unwrap();
        }
        std::fs::write(&path, &buf).unwrap();

        let loaded = load_nodes(&path).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].contact.node_id, contacts[0].contact.node_id);
        assert_eq!(loaded[1].contact.addr, contacts[1].contact.addr);
        assert!(loaded.iter().all(|c| c.misses == 0));

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The header count is a `u16` and the save path never writes more than
    /// `EMBER_PERSIST_MAX_CONTACTS`, so anything above that is a corrupt or
    /// hand-edited file asking the startup path for up to 65,535 key
    /// decompressions and `add_contact` calls.
    #[test]
    fn a_file_declaring_more_contacts_than_we_write_is_capped() {
        let dir = temp_nodes_dir("overlong");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes_ember.dat");

        // Distinct real keypairs: the loader re-derives each id from its key,
        // and duplicates would be indistinguishable from a shorter file.
        let overlong: Vec<CachedContact> = (0..(MAX_PERSISTED_CONTACTS as u16 + 5))
            .map(|i| {
                let mut seed = [0u8; 32];
                seed[..2].copy_from_slice(&i.to_le_bytes());
                let vk = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
                CachedContact::new(EmberContact {
                    node_id: EmberNodeId(crate::network::ember::crypto::node_id_from_public_key(
                        &vk,
                    )),
                    addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, 1, 2, 3)), 4662 + i),
                    noise_pub: [1u8; 32],
                    ed25519_pub: vk.to_bytes(),
                    last_seen: 1000,
                    failed_queries: 0,
                })
            })
            .collect();
        save_nodes(&path, &overlong, NodesFileState::Loaded).unwrap();

        let loaded = load_nodes(&path).unwrap();
        assert_eq!(
            loaded.len(),
            MAX_PERSISTED_CONTACTS,
            "the loader must stop at the ceiling the save path writes under"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Every launch that meets the same damaged store file keeps one copy of
    /// it, not one more each time, and the stamped copies earlier builds left
    /// are cleared; the save path's own backup is not touched.
    #[test]
    fn a_partial_store_load_keeps_one_rolling_copy() {
        let dir = temp_nodes_dir("store-partial");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store_ember.dat");
        let records: Vec<super::super::store::PersistedRecord> = (0..4u8)
            .map(|i| super::super::store::PersistedRecord {
                key: [i; 16],
                data: vec![i; 200],
                signature: [i; 64],
                publisher_key: [i; 32],
                created_at: 1000,
                attributed_ip: None,
            })
            .collect();
        save_store(&path, &records, true).unwrap();
        let whole = std::fs::read(&path).unwrap();
        std::fs::write(&path, &whole[..whole.len() - 100]).unwrap();
        for leftover in ["store_ember.dat.bak.1700000000", "store_ember.dat.bak", "store_ember.dat.bak.notes"] {
            std::fs::write(dir.join(leftover), b"x").unwrap();
        }

        for _ in 0..3 {
            assert_eq!(load_store(&path).unwrap().len(), 3);
        }
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["store_ember.dat", "store_ember.dat.bak", "store_ember.dat.bak.notes", "store_ember.dat.partial"]
        );
        assert_eq!(std::fs::read(dir.join("store_ember.dat.partial")).unwrap(), whole[..whole.len() - 100]);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn save_load_with_ipv6() {
        let dir = temp_nodes_dir("v6");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nodes_ember_v6.dat");

        let sk = ed25519_dalek::SigningKey::from_bytes(&[0xCC; 32]);
        let vk = sk.verifying_key();
        let contacts = vec![CachedContact::new(EmberContact {
            node_id: EmberNodeId(crate::network::ember::crypto::node_id_from_public_key(&vk)),
            addr: SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                9999,
            ),
            noise_pub: [0xBB; 32],
            ed25519_pub: vk.to_bytes(),
            last_seen: 42,
            failed_queries: 0,
        })];
        save_nodes(&path, &contacts, NodesFileState::Loaded).unwrap();
        let loaded = load_nodes(&path).unwrap();

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].contact.node_id, contacts[0].contact.node_id);
        assert_eq!(
            loaded[0].contact.addr,
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                9999
            )
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
