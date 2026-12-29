//! Persistent and reputation-driven IP bans, and syncing the banned set to
//! the upload listener.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;

type BanWrite = Box<dyn FnOnce() + Send>;

/// The one thread every ban and unban is written to the database from.
///
/// One thread, so the writes land in the order the event loop decided them: on
/// the blocking pool an unban could be overtaken by the ban it answers, and
/// the next rebuild of the ban set would bring the ban back. `None` when the
/// thread could not be started.
fn ban_writer() -> Option<&'static std::sync::mpsc::Sender<BanWrite>> {
    static WRITER: std::sync::OnceLock<Option<std::sync::mpsc::Sender<BanWrite>>> =
        std::sync::OnceLock::new();
    WRITER
        .get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::channel::<BanWrite>();
            std::thread::Builder::new()
                .name("ember-ban-writer".into())
                .spawn(move || {
                    while let Ok(write) = rx.recv() {
                        // The next write must not be lost to this one's panic.
                        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(write)).is_err() {
                            error!("A ban write panicked; that ban or unban may not be on disk");
                        }
                    }
                })
                .map(|_| tx)
                .map_err(|e| warn!("Could not start the ban writer ({e}); writing bans in place"))
                .ok()
        })
        .as_ref()
}

/// Queue a ban or unban's database write behind those already queued, without
/// waiting for the disk. Written in place when there is no writer to take it.
pub(super) fn queue_ban_write(write: impl FnOnce() + Send + 'static) {
    let write: BanWrite = Box::new(write);
    match ban_writer() {
        Some(writer) => {
            if let Err(std::sync::mpsc::SendError(write)) = writer.send(write) {
                write();
            }
        }
        None => write(),
    }
}

/// [`queue_ban_write`], waiting for the write and what it answers. An error
/// means the write panicked.
pub(super) async fn run_ban_write<T: Send + 'static>(
    write: impl FnOnce() -> T + Send + 'static,
) -> Result<T, oneshot::error::RecvError> {
    let (tx, rx) = oneshot::channel();
    queue_ban_write(move || {
        let _ = tx.send(write());
    });
    rx.await
}

/// Apply a durable automatic IP ban: add it to the canonical in-memory
/// ban set (`state.banned_ips`), mirror the whole set to the shared
/// upload set, and persist it to the DB `banned_ips` table with a finite
/// expiry. The in-memory ban is in force on return; the row follows from the
/// ban writer ([`queue_ban_write`]). Persisting is what lets these bans survive both a process
/// restart and the periodic `banned_ips` cap-reset (which rebuilds the
/// in-memory set from the database), as opposed to reputation bans whose
/// lifetime is already governed (with its own TTL) by `reputation.json` +
/// per-user-hash enforcement.
///
/// `ttl_secs` is the caller's judgement about what the ban is evidence *of*:
/// [`AUTO_BAN_TTL_BEHAVIOUR_SECS`] for a timing heuristic, and
/// [`AUTO_BAN_TTL_CONTENT_SECS`] for bytes that failed a hash or a broken
/// protocol exchange. One constant used to serve both, at the longer value.
pub(super) fn apply_persistent_ip_ban(
    banned_ips: &mut HashSet<Ipv4Addr>,
    shared_banned_ips: &ed2k::upload::SharedBannedIps,
    db: &Arc<Database>,
    ip: Ipv4Addr,
    reason: &str,
    ttl_secs: u64,
) {
    note_ban_change();
    if banned_ips.insert(ip) {
        warn!(
            "Auto-ban: banning IP {ip} for {}h ({reason})",
            ttl_secs / 3600
        );
    }
    if let Ok(mut shared) = shared_banned_ips.write() {
        *shared = banned_ips.clone();
    }
    let expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        .saturating_add(ttl_secs);
    let db = db.clone();
    let reason = reason.to_string();
    queue_ban_write(move || {
        if let Err(e) = db.ban_ip(ip, &reason, expires_at) {
            warn!("Failed to persist auto-ban for {ip}: {e}");
        }
    });
}

/// How long an address stays shut for a user banned by hand, from when they
/// were last connected from it. The ban on the user has no end, but sooner or
/// later the address is someone else's.
pub(super) const MANUAL_BAN_ADDRESS_SECS: u64 = 24 * 3600;

/// Record `ip` as an address of `peer_id_hex`, banned by hand: on the peer,
/// for the Security page to show, and shut for [`MANUAL_BAN_ADDRESS_SECS`].
/// Blocking; for the ban writer.
pub(super) fn save_address_of_banned_user(db: &Database, peer_id_hex: &str, ip: Ipv4Addr) {
    let expires_at = chrono::Utc::now().timestamp().max(0) as u64 + MANUAL_BAN_ADDRESS_SECS;
    if let Err(e) = db
        .add_banned_peer_address(peer_id_hex, ip)
        .and_then(|()| db.ban_address_of(peer_id_hex, ip, expires_at))
    {
        warn!("Failed to persist banned IP {ip} for peer {peer_id_hex}: {e}");
    }
}

/// Whether the user behind `user_hash` is banned, by hand or for behaviour.
/// Reputation knows of a ban by hand for a day only, after which someone the
/// user banned could be a download source again.
pub(super) fn is_user_banned(state: &NetworkState, user_hash: &[u8; 16]) -> bool {
    state.reputation.is_banned(user_hash) || ed2k::upload::udp_hash_is_banned(user_hash)
}

/// Lifetime for a ban earned by *behaviour we inferred from timing* — asking too
/// often, or too many connections in a window.
///
/// eMule's `CLIENTBANTIME` (`Opcodes.h:122`), two hours, and it is what
/// `CUpDownClient::Ban()` grants for the `AddRequestCount` strike that Ember's
/// leech counter reproduces. Ember was applying seven days to the same evidence,
/// which is 84 times as long — and per IP, so one misbehaving client behind a
/// CGNAT or VPN egress took every other client at that address down with it for
/// a week.
///
/// It was also internally inconsistent: `AbuseTracker`'s own in-memory ban already
/// expires after `BAN_DURATION_SECS` (two hours, eMule's `BAN_TIMEOUT`), so the
/// tracker considered a peer forgiven while its persisted mirror kept the address
/// blocked for the rest of the week.
///
/// Unlike eMule's these are still written to the database. That is deliberate:
/// the periodic ban-set rebuild reads from durable sources, so an in-memory-only
/// entry would be dropped at an arbitrary moment rather than at a known time. A
/// two-hour ban that also survives a restart is both more predictable and
/// slightly stricter than eMule, which is the right direction for the one
/// property we are choosing not to copy.
pub(super) const AUTO_BAN_TTL_BEHAVIOUR_SECS: u64 = 2 * 3600;

/// Lifetime for a ban earned by *evidence about content*, where the peer either
/// sent bytes that failed a hash or broke the protocol outright.
///
/// Longer than the other, as the peer produced this evidence by sending us
/// data, but hours all the same. The ban is on the address, so everyone behind
/// the same VPN exit or CGNAT is shut out with the one who earned it, and a
/// part damaged on our own disk looks just like one sent damaged. It was a
/// week.
pub(super) const AUTO_BAN_TTL_CONTENT_SECS: u64 = 4 * 3600;

// The split only means something while the two differ. Collapsing them — in
// either direction — would silently restore one lifetime for both kinds of
// evidence, which is the bug this pair replaced.
const _: () = assert!(AUTO_BAN_TTL_CONTENT_SECS > AUTO_BAN_TTL_BEHAVIOUR_SECS);

/// Ceiling on the enforced ban set, above which it is rebuilt from durable
/// sources rather than allowed to grow.
pub(super) const MAX_BANNED_IPS: usize = 10_000;

/// The durable half of the ban-set rebuild: the addresses banned for now,
/// automatically or for a user banned by hand.
///
/// Read on the blocking pool and delivered back to the loop, because
/// `get_banned_ips` is a synchronous SQLite call behind one
/// process-wide connection mutex. Running them inline on the 60s reputation
/// tick blocked the tokio worker driving the whole `select!` — UDP receive,
/// KAD timers and IPC included — and every other `Database` user with it.
pub(super) type BannedIpsSyncInputs = Vec<Ipv4Addr>;

/// Bans and unbans made this session, so that a rebuild whose rows were read
/// before the latest of them can be told from one that knows of it.
static BAN_CHANGES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Note a ban or unban, before or after its rows are written. A rebuild under
/// way is dropped for it, and the next one, a minute on, has it.
pub(super) fn note_ban_change() {
    BAN_CHANGES.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

/// Where [`note_ban_change`] has got to.
pub(super) fn ban_changes() -> u64 {
    BAN_CHANGES.load(std::sync::atomic::Ordering::Acquire)
}

/// Kick off the durable half of the ban-set rebuild on the blocking pool.
///
/// One outstanding read at a time, so a slow disk cannot queue a backlog of
/// identical queries. A failed read is reported as `None` so the receiver
/// keeps the current set instead of wiping bans, and so is one that a ban or
/// an unban overtook.
pub(super) fn request_banned_ips_sync(
    in_flight: &mut bool,
    db: &Arc<Database>,
    tx: &mpsc::UnboundedSender<(u64, Option<BannedIpsSyncInputs>)>,
) {
    if *in_flight {
        return;
    }
    *in_flight = true;
    let asked_at = ban_changes();
    let db = db.clone();
    let tx = tx.clone();
    tokio::task::spawn_blocking(move || {
        // Behind the bans and unbans still queued: a rebuild from rows that
        // lack them would lift a ban just made, or restore one just lifted.
        let (landed_tx, landed_rx) = std::sync::mpsc::channel::<()>();
        queue_ban_write(move || {
            let _ = landed_tx.send(());
        });
        let _ = landed_rx.recv();
        match db.get_banned_ips() {
            Ok(banned) => {
                let _ = tx.send((asked_at, Some(banned)));
            }
            Err(e) => {
                warn!("banned_ips sync skipped: DB read failed ({e}); keeping in-memory set");
                let _ = tx.send((asked_at, None));
            }
        }
    });
}

/// Rebuild the in-memory enforced ban set from durable sources plus
/// still-active reputation bans. This is what makes:
/// - DB auto-ban TTLs actually expire in a long-running session (H2)
/// - reputation 24h bans leave `banned_ips` after `lift_expired_bans` (H1)
///
/// Fail-closed on DB errors: the caller keeps the current set rather than
/// wiping bans when the read half failed.
pub(super) fn apply_enforced_banned_ips(
    state: &mut NetworkState,
    shared_banned_ips: &ed2k::upload::SharedBannedIps,
    banned: Vec<Ipv4Addr>,
) {
    let mut rebuilt: HashSet<Ipv4Addr> = banned.into_iter().collect();

    // The addresses a node ban was observed on are mirrored into IP reputation
    // when the ban is applied (`apply_reputation_ban_ips`), and the banned
    // identity itself is refused by user hash wherever sources are picked.
    // Nothing here re-derives addresses from the identity: the user hash on a
    // KAD source record and the ID of a routing-table contact are both
    // whatever the sender claimed, so a banned peer could otherwise point its
    // own ban at any address it liked.
    for ip in state.reputation.currently_banned_ips() {
        rebuilt.insert(ip);
    }

    state.banned_ips = rebuilt;
    if let Ok(mut shared) = shared_banned_ips.write() {
        *shared = state.banned_ips.clone();
    }
}

/// Soften/fail-closed helper used whenever a reputation event newly bans a
/// peer: mirror each observed IP into IP-reputation (so periodic
/// `sync_enforced_banned_ips` rebuilds keep them) and into `banned_ips`.
pub(super) fn apply_reputation_ban_ips(
    state: &mut NetworkState,
    shared_banned_ips: &ed2k::upload::SharedBannedIps,
    ips: impl IntoIterator<Item = Ipv4Addr>,
    user_hash: &[u8; 16],
) {
    let mut any = false;
    for ip in ips {
        state.reputation.mirror_node_ban_to_ip(ip, user_hash);
        if state.banned_ips.insert(ip) {
            warn!(
                "Reputation ban: banning IP {} (user_hash {})",
                ip,
                hex::encode(user_hash)
            );
        }
        any = true;
    }
    if any {
        if let Ok(mut shared) = shared_banned_ips.write() {
            *shared = state.banned_ips.clone();
        }
    }
}

/// Upload `Failed` endings that are session/queue mechanics rather than
/// evidence the peer sent bad data — must not feed `FailedChunk`. That
/// includes a session `upload.rs` found to have ended without fault (our
/// side failing, or a peer that stopped reading, which eMule does not
/// penalise either) and a slot we ended for a file we could not serve.
pub(super) fn is_neutral_upload_failure(error: &str) -> bool {
    let lower = error.to_lowercase();
    lower.contains("before any data")
        || lower.contains("slot rotated")
        || lower.contains("peer banned")
        || lower.contains("network disconnected")
        || lower.contains("cancelled")
        || lower.contains("auto-banned")
        || lower.contains("without fault")
        || lower.contains("cannot be served")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_unban_is_written_after_the_ban_it_answers() {
        let path = std::env::temp_dir().join(format!(
            "ember-ban-writer-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let db = Arc::new(Database::open_at(&path).expect("open db"));
        let (kept, lifted) = (Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(203, 0, 113, 8));
        let mut banned = HashSet::new();
        let shared: ed2k::upload::SharedBannedIps = Default::default();

        // Holds the writer up, so both bans are still queued at the unban.
        queue_ban_write(|| std::thread::sleep(std::time::Duration::from_millis(100)));
        for ip in [kept, lifted] {
            apply_persistent_ip_ban(&mut banned, &shared, &db, ip, "test", 3600);
            assert!(banned.contains(&ip), "in force before it is on disk");
            assert!(shared.read().unwrap().contains(&ip));
        }
        let unban_db = db.clone();
        run_ban_write(move || unban_db.unban_ip(lifted)).await.unwrap().unwrap();
        assert_eq!(db.get_banned_ips().unwrap(), vec![kept]);

        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn a_ban_write_that_panics_does_not_stop_the_next() {
        assert!(run_ban_write::<()>(|| panic!("expected by this test")).await.is_err());
        assert_eq!(run_ban_write(|| 7).await, Ok(7));
    }

    #[test]
    fn our_own_session_endings_are_no_strike_against_the_peer() {
        for neutral in [
            "Session ended without fault: bandwidth limiter stopped",
            "Peer asked for a file it cannot be served",
            "Slot rotated before any data was sent",
            "Peer disconnected before any data transferred",
        ] {
            assert!(is_neutral_upload_failure(neutral), "{neutral}");
        }
        assert!(!is_neutral_upload_failure("Session ended: RequestParts too short"));
        assert!(!is_neutral_upload_failure("Session ended: connection reset by peer"));
    }
}
