//! Frontend/IPC command dispatch for the network task.
//!
//! What belongs here: `handle_command_inner` — the single `match` over
//! [`NetworkCommand`] that every Tauri command ultimately drives — and the
//! panic-isolating `handle_command` wrapper around it.
//!
//! What does not belong here: the network event loop itself, the other
//! dispatchers it drives (`handle_udp_packet`, `handle_download_event`,
//! `handle_upload_event`), and the helpers the arms call. Those stay in the
//! parent module.
//!
//! The glob `use super::*` below is deliberate. This is a pure code-motion
//! split of a ~50k-line module: the arms reach well over a hundred
//! parent-module helpers, constants and `NetworkState` fields, so an explicit
//! import list would be enormous, would churn on every edit, and would buy no
//! real isolation while `NetworkState` is still shared by value. The boundary
//! this file draws is "command dispatch is edited here", not a dependency
//! firewall.

use super::*;

// Ember Transfer replies travel to the UI through a Tauri command's `Result`,
// so they carry the same coded shape the rest of the command layer uses and
// stay translatable.
use crate::commands::errors::coded;

/// Remove every hash-pass handoff for a file in the index, returning the ones
/// the reconcile will write into a record. Draining the rest too is what keeps
/// a handoff for a file whose record already matched from staying resident
/// forever.
pub(super) fn drain_fresh_part_hashes(
    fresh: &mut HashMap<[u8; 16], Vec<[u8; 16]>>,
    index_hashes: &HashSet<[u8; 16]>,
    wanted: &HashSet<[u8; 16]>,
) -> HashMap<[u8; 16], Vec<[u8; 16]>> {
    let mut kept = HashMap::new();
    fresh.retain(|hash, part_hashes| {
        if !index_hashes.contains(hash) {
            return true;
        }
        if wanted.contains(hash) {
            kept.insert(*hash, std::mem::take(part_hashes));
        }
        false
    });
    kept
}

/// Whether index row `f` (hash `fh`) has to be written into known.met: its
/// record is missing or describes the file as it was, or the row is
/// restricted to friends where the record is not.
pub(super) fn known_record_drifted(known_files: &KnownFileList, fh: &[u8; 16], f: &FileInfo) -> bool {
    // Refresh-on-drift fix: if a record already exists for this hash but its
    // `file_path` or `modified_at` no longer match what we just discovered on
    // disk, rewrite the record with the current values. See
    // `KnownFileList::record_needs_refresh` for the full rationale — short
    // version, this breaks the "permanent rehash loop" that surfaces whenever
    // an external process touches a shared file's metadata. A row restricted
    // by a pending intent alone (a save known.met declined) is written through
    // the same way.
    known_files.record_needs_refresh(
        fh,
        &f.path,
        f.size,
        f.modified_at,
        &f.name,
        &f.aich_hash,
        &f.ember_file_hash,
    ) || (f.friends_only && known_files.find_by_hash(fh).is_some_and(|r| !r.friends_only))
}

/// Whether row `f` names its content otherwise than its record does.
pub(super) fn known_record_renamed(known_files: &KnownFileList, fh: &[u8; 16], f: &FileInfo) -> bool {
    known_files.find_by_hash(fh).is_some_and(|record| record.file_name != f.name)
}

/// Write index row `f` (hash `fh`) into known.met, keeping what the existing
/// record knows that the row does not: the all-time counters, the share flag,
/// the publish times, the media probe. Part hashes come from `fresh` (the
/// hashing pass's byproduct) when the record has none. `denied` is an unshare
/// decided by this reconcile.
pub(super) fn write_known_record(
    known_files: &mut KnownFileList,
    fh: [u8; 16],
    f: &FileInfo,
    fresh: &mut HashMap<[u8; 16], Vec<[u8; 16]>>,
    denied: bool,
) {
    use crate::storage::known_files::KnownFileRecord;
    // Preserve cumulative counters from the existing record (uploaded bytes /
    // request totals shouldn't reset just because mtime drifted).
    let existing = known_files.find_by_hash(&fh).cloned();
    let (att, atr, ata, prio, lps, is_shared, sources) = match &existing {
        Some(r) => (
            r.all_time_transferred.max(f.bytes_transferred),
            r.all_time_requested.max(f.requests),
            r.all_time_accepted.max(f.accepted),
            r.upload_priority,
            r.last_publish_src,
            // Preserve the persisted share flag across a metadata-drift
            // refresh — a user's unshare/share toggle goes through
            // `SetFileShared`, not this path, so this rewrite must never
            // silently flip it back.
            r.is_shared,
            // Preserve the last-known Peers count too — a metadata-drift
            // refresh has nothing to do with source availability, so it must
            // not reset the count back to 0. The periodic source-count sync is
            // the only place that should ever change this value.
            r.complete_sources,
        ),
        // Brand-new record: seed both from the file's current live state (its
        // priority may already reflect a shared-folder default; a file can
        // only be unshared here if it was toggled off before its very first
        // known.met record existed).
        None => (
            f.bytes_transferred,
            f.requests,
            f.accepted,
            crate::storage::known_files::priority_str_to_u8(&f.priority),
            0,
            f.shared,
            f.complete_sources,
        ),
    };
    let is_shared = !denied && crate::storage::share_intent::effective_shared(&fh, is_shared);
    let mut part_hashes = existing
        .as_ref()
        .map(|r| r.part_hashes.clone())
        .unwrap_or_default();
    if part_hashes.len() != ed2k::hash::ed2k_known_met_part_hash_count(f.size) {
        // Prefer the part hashes already produced as a byproduct of the
        // initial ED2K+AICH combined hash pass (`hash_file_combined_cancellable`,
        // stashed by the hashing task into `fresh_part_hashes`) over re-reading
        // the whole file from disk a second time. Every never-before-known file
        // used to take the fallback branch below on its first
        // SharedFilesChanged, so on a fresh share of a large library this loop
        // ran a full re-hash for many files in a row — sequentially, on the
        // network event loop task — which is what starved KAD UDP/timers/IPC
        // snapshots (contacts, search activity) for the whole hashing pass.
        // spawn_blocking alone didn't fix that: it only keeps the disk I/O off
        // the async worker threads, not off *this* task.
        if let Some(cached) = fresh.remove(&fh) {
            part_hashes = cached;
        } else {
            // Do not await a full-file re-hash on the network task — that
            // starved KAD/IPC for large libraries. Empty part hashes here are
            // filled on the next combined hash pass.
            debug!(
                "Deferring part-hash re-read for {}; using empty until next hash pass",
                f.path
            );
            part_hashes = Vec::new();
        }
    }
    known_files.add_or_update(KnownFileRecord {
        file_hash: fh,
        part_hashes,
        file_name: f.name.clone(),
        file_size: f.size,
        file_path: f.path.clone(),
        aich_hash: if !f.aich_hash.is_empty() {
            f.aich_hash.clone()
        } else {
            existing
                .as_ref()
                .map(|r| r.aich_hash.clone())
                .unwrap_or_default()
        },
        ember_file_hash: if !f.ember_file_hash.is_empty() {
            f.ember_file_hash.clone()
        } else {
            existing
                .as_ref()
                .map(|r| r.ember_file_hash.clone())
                .unwrap_or_default()
        },
        modified_at: f.modified_at,
        all_time_transferred: att,
        all_time_requested: atr,
        all_time_accepted: ata,
        upload_priority: prio,
        last_publish_src: lps,
        last_shared: chrono::Utc::now().timestamp() as u32,
        is_shared,
        // Fail closed. A rediscovered or rehashed file arrives with
        // `friends_only = false` straight from `discover_file`, and letting
        // that win would quietly republish content the user had restricted.
        // Lifting a restriction goes through `SetFilesFriendsOnly`, which
        // clears the record before any reconcile runs, so an intentional
        // unrestrict is unaffected.
        friends_only: f.friends_only || existing.as_ref().is_some_and(|r| r.friends_only),
        complete_sources: sources,
        last_ember_source_publish: existing
            .as_ref()
            .map(|r| r.last_ember_source_publish)
            .unwrap_or(0),
        last_ember_keyword_publish: existing
            .as_ref()
            .map(|r| r.last_ember_keyword_publish)
            .unwrap_or(0),
        // A rehash does not change the bytes' media, so carry the probe result
        // rather than making the publisher read the file again.
        media: existing.as_ref().and_then(|r| r.media.clone()),
        media_scanned: existing.as_ref().is_some_and(|r| r.media_scanned),
    });
    // The keyword records out carry the name the file had then. Cleared
    // outright: a record takes over a later time, but never the lack of one.
    if existing.is_some_and(|r| r.file_name != f.name) {
        known_files.set_last_ember_keyword_publish(&fh, 0);
    }
}

/// The denials a reconcile records for content known.met has no record of:
/// every hash with an unshared row, `unshared` being those rows. That is how
/// an unshare made while the file was still hashing reaches the share intent.
///
/// Not where another copy is `shared` and the unshared ones are only what
/// their folder's list leaves out (not `chosen`): the list withholds a path,
/// and one denial would withhold the content everywhere. Any other unshared
/// row is somebody's choice and denies the hash, whatever its copies say.
///
/// This only adds denials. One already in the share intent, as an unshare of
/// hashed content is from the moment it is accepted, stays and decides the
/// record (`effective_shared` in [`write_known_record`]) even while a row
/// still says shared.
fn denied_by_rows(
    unshared: Vec<([u8; 16], String)>,
    shared: &HashSet<[u8; 16]>,
    chosen: impl Fn(&str) -> bool,
) -> Vec<([u8; 16], bool)> {
    let denied: HashSet<[u8; 16]> = unshared
        .into_iter()
        .filter(|(hash, path)| !shared.contains(hash) || chosen(path))
        .map(|(hash, _)| hash)
        .collect();
    denied.into_iter().map(|hash| (hash, false)).collect()
}

/// Whether an unshared Library row at a path is somebody's choice, rather than
/// only left out of its partly shared folder's list. The user's are any file
/// the list alone offers, one they unshared from such a folder
/// (`withheld_folder_files`), and one unshared while it was hashing.
fn unshared_by_choice(settings: &AppSettings) -> impl Fn(&str) -> bool {
    use crate::sharing::indexer::{allowlist_permits, AllowlistOffers};
    let lists = AllowlistOffers::new(&settings.pending_folder_allowlists);
    let by_user: HashSet<String> = settings
        .withheld_folder_files
        .values()
        .flatten()
        .chain(
            settings
                .pending_share_states
                .iter()
                .filter(|(_, shared)| !**shared)
                .map(|(path, _)| path),
        )
        .cloned()
        .collect();
    move |path: &str| {
        lists.offers(path)
            || allowlist_permits(&by_user, &crate::search::index::normalize_path_key(path))
    }
}

/// Transfer ids whose `.part` existed at the last probe, for the reconcile's
/// OP_OFFERFILES change check and the offer drain's partial files. The probe
/// runs on the blocking pool after they read this, so each sees the previous
/// pass's answer. A download stale here makes the check request a drain that
/// finds nothing new to send; one the probe finds for the first time sets
/// `grew`, which requests a drain that offers it.
#[derive(Default)]
pub(in crate::network) struct PartPresence {
    generation: u64,
    pub(in crate::network) present: HashSet<String>,
    grew: bool,
}

impl PartPresence {
    fn land(&mut self, generation: u64, present: HashSet<String>) {
        // Probes can finish out of order; an older one must not overwrite a
        // newer answer.
        if generation <= self.generation {
            return;
        }
        self.generation = generation;
        if present.iter().any(|id| !self.present.contains(id)) {
            self.grew = true;
        }
        self.present = present;
    }
}

pub(in crate::network) fn part_presence() -> &'static parking_lot::Mutex<PartPresence> {
    static PRESENCE: std::sync::OnceLock<parking_lot::Mutex<PartPresence>> =
        std::sync::OnceLock::new();
    PRESENCE.get_or_init(Default::default)
}

/// Whether a probe has found a `.part` it had not seen since this was last
/// asked.
pub(in crate::network) fn take_part_presence_grew() -> bool {
    std::mem::take(&mut part_presence().lock().grew)
}

fn release_peer_file_claims(file_hash_hex: Option<&str>) {
    let Some(hash) = file_hash_hex
        .and_then(|h| hex::decode(h).ok())
        .and_then(|raw| <[u8; 16]>::try_from(raw.as_slice()).ok())
    else {
        return;
    };
    ed2k::peer_sessions::release_file_claims(&hash);
}

/// The roots a cancelled download's tracker may delete its `.part.met` under.
/// The tracker names the file in the folder its `.part` is in, which is an
/// earlier download folder for a download started before the folder changed.
fn met_delete_roots(settings: &AppSettings) -> Vec<String> {
    settings.download_roots()
}

pub(in crate::network) fn spawn_part_presence_probe(candidates: Vec<(String, PathBuf)>) {
    static NEXT_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let generation = NEXT_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    tokio::task::spawn_blocking(move || {
        let present: HashSet<String> = candidates
            .into_iter()
            .filter(|(_, path)| path.exists())
            .map(|(id, _)| id)
            .collect();
        part_presence().lock().land(generation, present);
    });
}

/// Panic-isolating wrapper around [`handle_command_inner`]. Frontend/IPC
/// commands drive nearly every operation; a panic in one handler must not
/// permanently freeze networking, so it is caught and the loop carries on.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_command(
    socket: &UdpSocket,
    cmd: NetworkCommand,
    state: &mut NetworkState,
    local_index: &Arc<RwLock<LocalIndex>>,
    fresh_part_hashes: &Arc<RwLock<HashMap<[u8; 16], Vec<[u8; 16]>>>>,
    settings: &AppSettings,
    dl_event_tx: &mpsc::Sender<DownloadEvent>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    credit_manager: &Arc<RwLock<CreditManager>>,
    stats_manager: &mut StatsManager,
    known_files: &mut KnownFileList,
    _server_udp: &ServerUdpSocket,
    firewall_probe_ips: &upload_server::FirewallProbeSet,
    shared_banned_ips: &upload_server::SharedBannedIps,
    shared_banned_hashes: &upload_server::SharedBannedHashes,
    shared_friends_only_hashes: &upload_server::SharedFriendsOnlyHashes,
    shared_server_addr: &Arc<RwLock<Option<SocketAddr>>>,
    shared_ember_payload: &ember::SharedEmberPayload,
    ember_payload_generation: &ember::EmberPayloadGeneration,
    geoip: &crate::geoip::GeoIpReader,
    friend_hashes: &crate::app_state::SharedFriendHashes,
    mutual_friend_hashes: &crate::app_state::SharedFriendHashes,
    ember_hash: [u8; 16],
    ul_event_tx: &mpsc::Sender<upload_server::UploadEvent>,
    ed25519_pubkey: [u8; 32],
    ed25519_secret_key: [u8; 32],
    upload_queue: &ed2k::upload::UploadQueueRef,
    status_writes: &Arc<TransferStatusWriteClock>,
) {
    if let Err(p) = std::panic::AssertUnwindSafe(handle_command_inner(
        socket,
        cmd,
        state,
        local_index,
        fresh_part_hashes,
        settings,
        dl_event_tx,
        bandwidth_limiter,
        db,
        app_handle,
        transfer_manager,
        source_manager,
        credit_manager,
        stats_manager,
        known_files,
        _server_udp,
        firewall_probe_ips,
        shared_banned_ips,
        shared_banned_hashes,
        shared_friends_only_hashes,
        shared_server_addr,
        shared_ember_payload,
        ember_payload_generation,
        geoip,
        friend_hashes,
        mutual_friend_hashes,
        ember_hash,
        ul_event_tx,
        ed25519_pubkey,
        ed25519_secret_key,
        upload_queue,
        status_writes,
    ))
    .catch_unwind()
    .await
    {
        error!(
            "Network command handler panicked (recovered, network loop continues): {}",
            describe_panic(&*p)
        );
    }
}

/// Why a file may not be offered to a friend whose session has not shown it
/// honours friends-only markings, or `None` when it may.
///
/// The offer's friends-only flag rides a trailing byte older builds never
/// read; one of those would file the copy as public and republish it, which
/// cannot be taken back. A file not marked here is held back too while the
/// catalog that would say so is not trusted (`known.met` still loading, or
/// only read in part), with its own reason, since it may well be public.
fn friends_only_offer_refusal(
    restricted: bool,
    catalog_trusted: bool,
    session_honours_friends_only: bool,
) -> Option<String> {
    if session_honours_friends_only || (!restricted && catalog_trusted) {
        return None;
    }
    Some(if restricted {
        coded(
            "peers_offer_needs_newer_ember",
            "Your friend's Ember is too old to keep friends-only files private",
        )
    } else {
        coded(
            "peers_offer_library_unconfirmed",
            "Ember cannot yet confirm this file is not friends-only",
        )
    })
}

/// Whether a search with no positive keyword still searches on its filters
/// alone: only when the box is genuinely empty and it is not a related search.
fn is_filter_only_search(query: &str, has_usable_filters: bool, related_hashes: &[String]) -> bool {
    has_usable_filters && query.trim().is_empty() && related_hashes.is_empty()
}

/// eMule's "Search Related Files" request: the `related::<hash>` term alone.
///
/// Never given the panel's constraints: a server ANDs them into a filename
/// search, which then answers with every file that passes the filters.
fn related_search_expression(co_share_term: &str) -> Vec<u8> {
    kad::messages::build_search_expression_with_node(
        Some(crate::search::query::QueryExpr::Term(co_share_term.to_string()).to_wire_bytes()),
        &kad::messages::SearchConstraints::default(),
    )
}

/// The words every row of the connected server's answer to this search should
/// share at least one of. A row sharing none answers some other request, and
/// is dropped (`SearchTicket::match_terms`).
///
/// Lenient on purpose, since servers match substrings: any one positive term
/// is enough. Empty — accept everything — wherever a correct row need not
/// contain a typed word at all: a related search, a server directive, a
/// filter-only search, and a letter servers spell in ways of their own
/// ([`crate::search::query::term_is_comparable`]).
fn server_reply_match_terms(
    query_expr: Option<&crate::search::query::QueryExpr>,
    related: bool,
) -> Vec<String> {
    let Some(expr) = query_expr.filter(|_| !related) else {
        return Vec::new();
    };
    if expr.contains_server_directive() {
        return Vec::new();
    }
    let terms = expr.positive_terms();
    if !terms.iter().all(|term| crate::search::query::term_is_comparable(term)) {
        return Vec::new();
    }
    terms
}

/// The keyword request for the connected server, given whether it has
/// large-file support.
///
/// A server without it refuses a 64-bit size leaf, but it cannot index a file
/// past 4 GiB either, so a maximum above that excludes nothing it holds and
/// goes as the largest 32-bit size. A minimum above it leaves such a server
/// nothing to answer with: `None`.
fn server_keyword_expression(
    search_expr: &[u8],
    query_expr: Option<&crate::search::query::QueryExpr>,
    constraints: &kad::messages::SearchConstraints<'_>,
    large_files: bool,
) -> Option<Vec<u8>> {
    const LARGEST_32BIT_SIZE: u64 = u32::MAX as u64;
    if large_files || !kad::messages::search_expression_uses_64bit(search_expr) {
        return Some(search_expr.to_vec());
    }
    if constraints.min_size.is_some_and(|min| min > LARGEST_32BIT_SIZE) {
        return None;
    }
    let clamped = kad::messages::SearchConstraints {
        max_size: constraints.max_size.map(|max| max.min(LARGEST_32BIT_SIZE)),
        ..*constraints
    };
    Some(kad::messages::build_search_expression_with_node(
        query_expr.map(|expr| expr.to_wire_bytes()),
        &clamped,
    ))
}

/// The term a KAD keyword search walks to: the longest, and the first of
/// equally long ones. Measured in UTF-8 bytes, the unit the publisher's own
/// keyword rule uses (a word is kept at 3 bytes or more); every term passed
/// that rule, so a trailing extension-like word is never longer than the
/// words before it and never wins over them.
fn kad_lookup_keyword(terms: &[String]) -> Option<&String> {
    terms
        .iter()
        .reduce(|best, term| if term.len() > best.len() { term } else { best })
}

/// Sides of an `OR` looked up on KAD, each a walk of its own; as on Ember.
const MAX_KAD_OR_WALKS: usize = 3;

/// The terms a KAD search walks to, and whether sides of an `OR` were left out.
///
/// One when some term is in every match, since its key holds them all. An `OR`
/// with none has a key per side, and walking just one found one side only.
fn kad_lookup_keywords(expr: &crate::search::query::QueryExpr) -> (Vec<String>, bool) {
    if let Some(keyword) = kad_lookup_keyword(&expr.required_terms()) {
        return (vec![keyword.clone()], false);
    }
    let mut keywords: Vec<String> = Vec::new();
    for branch in expr.without_short_words().iter().flat_map(or_branches) {
        if let Some(keyword) = kad_lookup_keyword(&branch) {
            if !keywords.contains(keyword) {
                keywords.push(keyword.clone());
            }
        }
    }
    let left_out = keywords.len() > MAX_KAD_OR_WALKS;
    keywords.truncate(MAX_KAD_OR_WALKS);
    (keywords, left_out)
}

#[allow(clippy::too_many_arguments)]
async fn handle_command_inner(
    socket: &UdpSocket,
    cmd: NetworkCommand,
    state: &mut NetworkState,
    local_index: &Arc<RwLock<LocalIndex>>,
    fresh_part_hashes: &Arc<RwLock<HashMap<[u8; 16], Vec<[u8; 16]>>>>,
    settings: &AppSettings,
    dl_event_tx: &mpsc::Sender<DownloadEvent>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    credit_manager: &Arc<RwLock<CreditManager>>,
    stats_manager: &mut StatsManager,
    known_files: &mut KnownFileList,
    _server_udp: &ServerUdpSocket,
    firewall_probe_ips: &upload_server::FirewallProbeSet,
    shared_banned_ips: &upload_server::SharedBannedIps,
    shared_banned_hashes: &upload_server::SharedBannedHashes,
    shared_friends_only_hashes: &upload_server::SharedFriendsOnlyHashes,
    shared_server_addr: &Arc<RwLock<Option<SocketAddr>>>,
    shared_ember_payload: &ember::SharedEmberPayload,
    ember_payload_generation: &ember::EmberPayloadGeneration,
    geoip: &crate::geoip::GeoIpReader,
    friend_hashes: &crate::app_state::SharedFriendHashes,
    mutual_friend_hashes: &crate::app_state::SharedFriendHashes,
    ember_hash: [u8; 16],
    ul_event_tx: &mpsc::Sender<upload_server::UploadEvent>,
    ed25519_pubkey: [u8; 32],
    ed25519_secret_key: [u8; 32],
    upload_queue: &ed2k::upload::UploadQueueRef,
    status_writes: &Arc<TransferStatusWriteClock>,
) {
    match cmd {
        NetworkCommand::SearchFiles {
            query,
            method,
            request_id,
            tx,
            search_filters,
            related_hashes,
            exclude_hashes,
            owned_hashes,
        } => {
            // Cancel the prior request while it is still `active_search_request`
            // so cancel can clear the UDP queue and emit `search-complete`.
            // Taking first used to skip both, leaving the old tab spinning and
            // leftover UDP packets tagged under the new request.
            if let Some(active) = state.active_search_request.as_mut() {
                // Replaced rather than stopped: only this search can be
                // continued, so the prior one's tab must not offer it.
                active.continued = false;
                let prior_id = active.request_id;
                cancel_search_request(state, app_handle, prior_id);
            }
            state.active_search_request = None;
            // Only the latest search can be continued with Search More.
            state.finished_search = None;
            // Any second server request still queued belongs to that prior
            // search, which is now gone; this one queues its own below.
            state.server_followup_search = None;

            let mut tx = Some(tx);
            let mut local_results: Option<Vec<SearchResult>> = Some(Vec::new());
            let ui_file_type = search_filters.as_ref().and_then(|f| f.file_type.clone());
            // eMule: Arc/Iso → Pro on the wire, and keep their type for the
            // post-filter; Program keeps its own for the library and Ember rows.
            let file_type_filter =
                crate::search::merge::client_search_file_type_filter(ui_file_type.as_deref());
            let wire_file_type =
                crate::search::merge::wire_search_file_type(ui_file_type.as_deref())
                    .map(|s| s.to_string());
            let mut active_request = ActiveSearchRequest {
                file_type_filter: file_type_filter.clone(),
                min_size: search_filters.as_ref().and_then(|f| f.min_size),
                max_size: search_filters.as_ref().and_then(|f| f.max_size),
                file_extension: search_filters
                    .as_ref()
                    .and_then(|f| f.file_extension.clone()),
                min_availability: search_filters.as_ref().and_then(|f| f.min_availability),
                // Not one still being connected to, which is not asked.
                server_ip: state.server_addr.filter(|_| state.server_connected).map(|a| a.ip().to_string()),
                exclude_hashes: exclude_hashes.iter().cloned().collect(),
                cleanup_strings: crate::search::cleanup::parse_cleanup_strings(&settings.filename_cleanups),
                // Seeded with the library hashes the caller resolved, so every
                // streamed packet of this search scores them as files we hold
                // rather than as rows in whatever result set they arrived in.
                batch_spam: crate::search::spam::BatchSpamContext::for_owned_hashes(owned_hashes),
                ..ActiveSearchRequest::new(request_id)
            };

            // eMule's native "Search Related Files": the connected server is
            // asked for files commonly shared *alongside* these hashes. Only
            // that one server gets it, and only when it advertises support —
            // the whole point is its global view of who shares what, which no
            // other leg of the search has. It is asked in *addition* to the
            // keyword query rather than instead of it; see the two-phase send
            // below. The co-share term goes on that one TCP expression only,
            // never on the shared `search_expr`, because a server without
            // `SRV_TCPFLG_RELATEDSEARCH` would read `related::<hash>` as a
            // filename substring and answer with nothing useful. The UI runs a
            // related search as a `Server`-method search — eMule's feature is
            // server-side — so in practice no other leg ever sees one; the
            // per-leg gates below stay honest rather than trusting that.
            let server_flags = state
                .server_connection
                .as_ref()
                .map(|c| c.session.server_flags);
            let co_share_term =
                if related_hashes.is_empty() || !server_supports_related_search(state) {
                    None
                } else {
                    crate::search::related::co_share_term(&related_hashes)
                };
            // Which of the two questions a related search is about to ask, and
            // on whose authority. Without this the log could not tell a
            // co-share request from the keyword fallback — both appear as one
            // `OP_SEARCHREQUEST` of unremarkable length — so "no results" gave
            // no way to tell a server with nothing to say from a request that
            // never asked the right question.
            if !related_hashes.is_empty() {
                match co_share_term.as_deref() {
                    Some(term) => info!(
                        "Related search: asking the server {term} (flags 0x{:04X})",
                        server_flags.unwrap_or(0)
                    ),
                    None => info!(
                        "Related search: no co-share request — server flags 0x{:04X} lack \
                         SRV_TCPFLG_RELATEDSEARCH (0x{:04X}); falling back to keywords '{query}'",
                        server_flags.unwrap_or(0),
                        crate::network::ed2k::server::SRV_TCPFLG_RELATEDSEARCH,
                    ),
                }
            }

            // Parse the raw query into a boolean keyword tree (implicit AND,
            // explicit AND/OR/NOT, `-` negation, "quoted phrases", and
            // parentheses). Operator-free queries still tokenize exactly like
            // before (byte-identical wire expression). `positive_terms`
            // (negated terms excluded) drive the Kad lookup keyword and spam
            // scoring; the full tree drives the wire expression and the local
            // Kad result filter.
            let query_expr = crate::search::query::parse(&query);
            let keywords: Vec<String> = query_expr
                .as_ref()
                .map(|e| e.positive_terms())
                .unwrap_or_default();
            // Match wire encoding: zero numerics and empty type/ext are dropped
            // by `build_search_expression_with_node`, so treat them as absent.
            let has_usable_filters = search_filters.as_ref().is_some_and(|f| {
                f.file_type.as_ref().is_some_and(|t| !t.is_empty())
                    || f.file_extension.as_ref().is_some_and(|e| !e.is_empty())
                    || f.min_size.is_some_and(|v| v > 0)
                    || f.max_size.is_some_and(|v| v > 0)
                    || f.min_availability.is_some_and(|v| v > 0)
            }) || wire_file_type.as_ref().is_some_and(|t| !t.is_empty());
            // Whether the keyword legs have anything to send at all. A related
            // search can legitimately have nothing: a file named `S01E02.mkv`
            // is all marker and no title, so the co-share request carries the
            // whole search. Every keyword leg is gated on this rather than on
            // its own reading of `keywords` so none of them can put an empty
            // expression on the wire.
            //
            // Filters alone only make a search when nothing was typed and no
            // file was named: a related search's panel filters narrow its rows
            // here instead, and a query whose words were all too short is not
            // a request for everything that passes the filters.
            let filter_only = keywords.is_empty()
                && is_filter_only_search(&query, has_usable_filters, &related_hashes);
            let has_keyword_query = !keywords.is_empty() || filter_only;
            // A co-share request needs no keywords: the hashes *are* the query.
            // Without this a related search on a file whose name yields no
            // searchable token (all words under the eD2k 3-byte minimum) would
            // bail out here even though the server could still answer it.
            if !has_keyword_query && co_share_term.is_none() {
                if let Some(tx) = tx.take() {
                    let _ = tx.send(local_results.take().unwrap_or_default());
                }
                let _ = app_handle.emit("search-complete", SearchCompleteEvent::done(request_id));
                return;
            }
            active_request.keywords = keywords.clone();
            // Words no network looks up are checked on what comes back. Not for
            // a related search or a directive, whose rows need not hold a word
            // of the query.
            let short_words = query_expr
                .as_ref()
                .filter(|expr| {
                    related_hashes.is_empty()
                        && !expr.contains_server_directive()
                        && expr.has_short_words()
                })
                .cloned();
            if short_words.as_ref().is_some_and(|expr| expr.has_unlooked_words()) {
                emit_search_notice(app_handle, request_id, "ShortWords");
            }
            active_request.short_words = short_words;

            // Build the search expression once, reuse for KAD + TCP + UDP.
            // Single keyword → string leaf; multiple → AND tree. Any size /
            // availability / type / extension filters are AND-combined as
            // numeric/meta-string leaves (eMule `GetSearchPacket`) so the
            // remote node filters *before* truncating to its result cap —
            // a client-side-only filter can't recover hits lost to that cap.
            // Arc/Iso are remapped to Pro on the wire (eMule ED2KFTSTR).
            let search_constraints = kad::messages::SearchConstraints {
                file_type: wire_file_type.as_deref(),
                file_extension: search_filters
                    .as_ref()
                    .and_then(|f| f.file_extension.as_deref()),
                min_size: search_filters.as_ref().and_then(|f| f.min_size),
                max_size: search_filters.as_ref().and_then(|f| f.max_size),
                min_availability: search_filters.as_ref().and_then(|f| f.min_availability),
            };

            // Which networks this search is allowed to reach, and why, lives
            // in `search_legs` — including the one rule a related search
            // depends on: `Server` asks the connected server and nothing else.
            // `ed2k::<hash>` and `related::<hash>` are instructions to an eD2k
            // server, not words to match against filenames, so the keyword
            // DHTs have nothing to look up: Kad would walk to
            // MD4("ed2k::<hash>") and Ember would hash the same text — keys no
            // publisher has ever written. Reporting no lookupable keyword keeps
            // both legs out of it and leaves the directive to the legs that
            // resolve it from a server's own index. A related search already
            // arrives as `SearchMethod::Server`; this is what makes a directive
            // the user typed or pasted behave the same way.
            let server_directive_query = query_expr
                .as_ref()
                .is_some_and(|expr| expr.contains_server_directive());
            let mut legs = search_legs(
                method,
                has_keyword_query,
                !keywords.is_empty() && !server_directive_query,
            );
            // A filter-only expression matches every file that passes it; the
            // connected server caps its answer, but the global sweep would ask
            // it of every server in the list.
            if filter_only {
                legs.udp = false;
                // KAD and Ember look up a word, and there is none.
                if method == SearchMethod::Global && state.server_connected {
                    emit_search_notice(app_handle, request_id, "FiltersServerOnly");
                }
            }
            // Only while connected, as eMule's global search. The page says a
            // search with no server and no KAD runs on Ember alone, and this
            // sent its words to every server in the list all the same. Search
            // More asks them once there is one.
            let servers_later = legs.udp && !state.server_connected;
            if !state.server_connected {
                legs.udp = false;
            }
            // Each server knows only its own sources, so asked for ten of them
            // two servers with six each would both leave the file out. With
            // several to ask, the total is judged here as answers add up
            // (`note_ed2k_batch_availability`), and each is asked for a quarter
            // of it: for none, a broad search filled their answers, which they
            // cut short, with files that would be dropped here.
            let search_constraints = kad::messages::SearchConstraints {
                min_availability: search_constraints
                    .min_availability
                    .map(|min| if legs.udp { min.div_ceil(4) } else { min }),
                ..search_constraints
            };
            let kad_constraints = kad::messages::SearchConstraints {
                min_availability: search_filters.as_ref().and_then(|f| f.min_availability),
                ..search_constraints
            };
            let search_expr = kad::messages::build_search_expression_with_node(
                query_expr.as_ref().map(|expr| expr.to_wire_bytes()),
                &search_constraints,
            );

            // --- TCP server search ---
            let mut server_asked = false;
            let server_large_files = state.server_connection.as_ref().is_some_and(|c| {
                c.session.server_flags & ed2k::server::SRV_TCPFLG_LARGEFILES != 0
            });
            let server_keyword_expr = if has_keyword_query {
                server_keyword_expression(
                    &search_expr,
                    query_expr.as_ref(),
                    &search_constraints,
                    server_large_files,
                )
            } else {
                Some(search_expr.clone())
            };
            let server_has_keyword_query = has_keyword_query && server_keyword_expr.is_some();
            // The panel filters narrow the co-share answer's rows
            // (`active_request.min_size` and friends) rather than riding on
            // the request. Both questions are sent under the same
            // `request_id`, so both answers land in the same tab; the
            // co-share request goes out from the poll loop once the first
            // has delivered.
            let (first_expr, followup_expr) = server_search_phases(
                server_keyword_expr.as_deref().unwrap_or_default(),
                co_share_term.as_deref().map(related_search_expression),
                server_has_keyword_query,
            );
            let server_too_small_for_query =
                legs.server && state.server_connected && server_keyword_expr.is_none();
            if server_too_small_for_query {
                info!("TCP server search skipped: the server cannot search for files over 4 GiB");
                emit_search_notice(app_handle, request_id, "ServerNoLargeFiles");
            }
            let keyword_match_terms = if has_keyword_query {
                server_reply_match_terms(query_expr.as_ref(), !related_hashes.is_empty())
            } else {
                Vec::new()
            };
            active_request.reply_match_terms = keyword_match_terms.clone();
            if legs.server && state.server_connected && !first_expr.is_empty() {
                if let Some(conn) = state.server_connection.as_mut() {
                    let ticket = crate::network::ed2k::server::SearchTicket {
                        request_id,
                        match_terms: if server_has_keyword_query {
                            keyword_match_terms
                        } else {
                            Vec::new()
                        },
                    };
                    match conn.send_search_expr_bytes(ticket, &first_expr) {
                        Ok(_) => {
                            server_asked = true;
                            active_request.server_pending = true;
                            state.server_search_more_due_at = None;
                            state.server_search_more_requests = 0;
                            state.pending_server_search = Some(PendingServerSearch {
                                tx: None,
                                results: Vec::new(),
                                request_id,
                                answered: false,
                            });
                            state.server_search_age = 0;
                            // Queued only now that the first request is on the
                            // wire: a write that failed leaves a connection in
                            // no state to carry a second search, and nothing
                            // else would ever retire the leg it opened.
                            state.server_followup_search =
                                followup_expr.map(|expr| (request_id, expr));
                            if state.server_followup_search.is_some() {
                                info!(
                                    "TCP server search started for '{query}', co-share request for {} hash(es) queued behind it",
                                    related_hashes.len()
                                );
                            } else if co_share_term.is_some() {
                                // A co-share request carries the whole search,
                                // so there is no `query` to name: logging one
                                // printed `for ''` and made the only line a
                                // related search produces unreadable.
                                info!(
                                    "TCP server co-share request started for {} hash(es)",
                                    related_hashes.len()
                                );
                            } else {
                                info!("TCP server search started for '{query}'");
                            }
                        }
                        Err(e) => {
                            debug!("TCP server search failed to send: {e}");
                        }
                    }
                }
            }

            // --- UDP global search ---
            if legs.udp || servers_later {
                active_request.udp_search_expr = search_expr.clone();
                active_request.udp_search_expr_32 =
                    if kad::messages::search_expression_uses_64bit(&search_expr) {
                        server_keyword_expression(
                            &search_expr,
                            query_expr.as_ref(),
                            &search_constraints,
                            false,
                        )
                    } else {
                        None
                    };
            }
            if legs.udp {
                let mut dropped = 0usize;
                for (packet, addr) in udp_search_packets(
                    state,
                    &search_expr,
                    active_request.udp_search_expr_32.as_deref(),
                    true,
                ) {
                    if state.udp_search_queue.len() >= MAX_UDP_SEARCH_QUEUE {
                        dropped = dropped.saturating_add(1);
                        continue;
                    }
                    state.udp_search_queue.push_back((request_id, packet, addr));
                }
                if dropped > 0 {
                    debug!(
                        "UDP global search queue at cap ({}); dropped {} additional server packet(s)",
                        MAX_UDP_SEARCH_QUEUE, dropped,
                    );
                }
                if !state.udp_search_queue.is_empty() {
                    server_asked = true;
                    active_request.udp_pending = true;
                    state.server_udp_search_age = 0;
                    // One second per queued packet safely exceeds the real
                    // ~750ms `udp_search_timer` send throttle (eMule
                    // UDPSEARCHSPEED), so this comfortably covers the worst
                    // case where every queued server must be drained before
                    // the post-drain grace period even starts counting.
                    active_request.udp_search_deadline = chrono::Utc::now().timestamp()
                        + state.udp_search_queue.len() as i64
                        + UDP_SEARCH_HARD_DEADLINE_BUFFER_SECS;
                    info!(
                        "UDP global search queued for {} servers",
                        state.udp_search_queue.len()
                    );
                }
            }

            // A server leg that `ServerNoLargeFiles` already explained is not
            // also "unavailable".
            if ((legs.server && !server_too_small_for_query) || legs.udp) && !server_asked {
                emit_search_notice(app_handle, request_id, "ServerUnavailable");
            }

            // --- KAD search ---
            let mut kad_skip_phase: Option<&'static str> = None;
            let kad_started = 'kad: {
                if !legs.kad {
                    break 'kad false;
                }
                // KAD needs the parsed boolean expression. Positive terms being
                // present is already what gates the Kad leg, but guard here too —
                // before any side effects — so future logic drift degrades to a
                // skipped KAD search instead of panicking the whole network task.
                let Some(query_expr) = query_expr.clone() else {
                    kad_skip_phase = Some("KadBusy");
                    break 'kad false;
                };
                let (lookup_keywords, sides_left_out) = kad_lookup_keywords(&query_expr);
                let Some((primary_keyword, other_sides)) = lookup_keywords.split_first() else {
                    kad_skip_phase = Some("KadBusy");
                    break 'kad false;
                };
                if sides_left_out {
                    emit_search_notice(app_handle, request_id, "OrLimit");
                }
                let keyword_hash = kad::publish::keyword_to_kad_id(primary_keyword);
                info!(
                    "Searching KAD ({} keywords) -> hash {}",
                    keywords.len(),
                    keyword_hash
                );

                let closest = state
                    .routing_table
                    .find_closest_prefer_verified(&keyword_hash, SEARCH_INITIAL_CONTACTS);

                if closest.is_empty() {
                    info!("KAD search: no closest contacts in routing table");
                    kad_skip_phase = Some("KadNoContacts");
                    break 'kad false;
                }

                let sid = start_kad_search(
                    state,
                    app_handle,
                    keyword_hash,
                    SearchType::FindKeyword,
                    closest,
                );

                if sid == SearchId(0) {
                    info!("KAD search: rejected (too many active searches)");
                    kad_skip_phase = Some("KadBusy");
                    break 'kad false;
                }
                // eMule GetSearchPacket (Kad): for AND-only trees, strip the
                // lookup keyword from restrictive terms — the DHT target
                // already selects that word. Empty terms are valid
                // (unrestricted startPos). OR/NOT keep the full tree.
                let kad_keyword_node = match query_expr.without_short_words() {
                    Some(sent) if !sent.contains_or() && !sent.contains_not() => sent
                        .without_term(primary_keyword)
                        .map(|e| e.to_wire_bytes()),
                    sent => sent.map(|e| e.to_wire_bytes()),
                };
                let kad_search_expr = kad::messages::build_search_expression_with_node(
                    kad_keyword_node,
                    &kad_constraints,
                );
                if let Some(search) = state.search_manager.get_mut(&sid) {
                    search.search_terms_data = kad_search_expr.clone();
                    search.answer_filter = Some(query_expr.clone());
                }
                // Claim the oneshot before marking the leg pending. The other
                // order left `kad_pending` set on a leg that never started, and
                // nothing else clears it — so `maybe_finish_active_search` would
                // wait on it forever and `search-complete` would never fire.
                let Some(search_tx) = tx.take() else {
                    tracing::error!("KAD search: tx already consumed");
                    break 'kad false;
                };
                active_request.kad_ran = true;
                let walk = |tx, local_results| PendingKeywordSearch {
                    tx,
                    local_results,
                    keywords: keywords.clone(),
                    query_expr: query_expr.clone(),
                    request_id,
                    last_streamed_count: 0,
                    last_streamed_at: std::time::Instant::now(),
                    file_type_filter: file_type_filter.clone(),
                };
                state.pending_keyword_searches.insert(sid, walk(None, Vec::new()));
                for keyword in other_sides {
                    let target = kad::publish::keyword_to_kad_id(keyword);
                    let closest = state
                        .routing_table
                        .find_closest_prefer_verified(&target, SEARCH_INITIAL_CONTACTS);
                    let side = start_kad_search(state, app_handle, target, SearchType::FindKeyword, closest);
                    if side == SearchId(0) || state.pending_keyword_searches.contains_key(&side) {
                        emit_search_notice(app_handle, request_id, "OrLimit");
                        continue;
                    }
                    if let Some(search) = state.search_manager.get_mut(&side) {
                        search.search_terms_data = kad_search_expr.clone();
                        search.answer_filter = Some(query_expr.clone());
                    }
                    state.pending_keyword_searches.insert(side, walk(None, Vec::new()));
                }
                // The reply goes with a walk only once all have started:
                // starting one can take the place of an older one, and a leg
                // with none left would never end.
                let rows = local_results.take().unwrap_or_default();
                match state
                    .pending_keyword_searches
                    .values_mut()
                    .find(|pending| pending.request_id == request_id)
                {
                    Some(pending) => {
                        pending.tx = Some(search_tx);
                        pending.local_results = rows;
                        active_request.kad_pending = true;
                    }
                    None => {
                        let _ = search_tx.send(rows);
                    }
                }
                true
            };

            if let Some(phase) = kad_skip_phase {
                let _ = app_handle.emit(
                    "search-progress",
                    SearchProgressEvent {
                        request_id,
                        nodes_contacted: 0,
                        results_so_far: 0,
                        phase: phase.to_string(),
                    },
                );
            }

            // --- Ember DHT keyword search (slice 10 + multi-keyword wire) ---
            // Streaming-only: it never touches the invoke oneshot (`tx`); its
            // hits arrive via `search-results` events and it gates
            // `search-complete` through `ember_pending`. Walks a term every
            // match contains when there is one (`ember_walk_query`), else the
            // longest positive keyword; remaining keyword hashes ride on
            // FIND_VALUE for peer-side file_hash intersection on AND-only
            // queries (OR skips extras — that intersection would drop the
            // non-matching half). Its first drive starts its extra walks — the
            // walked word's older spelling and the OR branches that key misses
            // (`ember_walk_plan`) — and it reports once they have all finished,
            // the walk on its next word that a full key starts included.
            // Filename filtering remains defense-in-depth via `query_expr`.
            // Deliberately not gated on having contacts. With none the search
            // completes immediately from whatever the local store holds
            // rather than being skipped, which keeps a momentarily empty
            // table from silently dropping the Ember leg of a search.
            if legs.ember && settings.ember_native_enabled {
                // Walk a term every match contains when there is one, as the
                // KAD leg does. Without an OR that is every positive term.
                let query = ember_walk_query(&active_request.keywords, query_expr.as_ref());
                let hashed = ember::dht::search::compute_keyword_hashes(&query);
                if let Some((primary_hash, _)) = hashed.first() {
                    // AND-only: remaining keyword hashes ride on FIND_VALUE so
                    // peers that hold those keys can intersect file hashes.
                    // OR must not — that intersection is AND semantics and
                    // drops the non-matching half at any peer that stored a
                    // secondary key. Local `query_expr.matches` still applies.
                    let extras = ember::dht::search::extra_keyword_hashes(
                        &hashed,
                        !query_expr.as_ref().is_some_and(|e| e.contains_or()),
                    );
                    let ember_search_id = state.ember_search.start_find_value(
                        ember::dht::EmberNodeId(*primary_hash),
                        extras.clone(),
                        state.ember_dht.routing(),
                    );
                    if ember_search_id.is_none() {
                        // The pool holds a quarter of its slots back for user
                        // searches (`MAX_BACKGROUND_SEARCHES`), so reaching this
                        // means even the reserve is spent. Say so: this leg
                        // silently vanishing is indistinguishable from "the
                        // Ember network has nothing", which sent people looking
                        // for a fault in their DHT setup that was not there.
                        // Mirrors the `KadBusy` notice above.
                        warn!(
                            "Ember search pool exhausted ({} active); this query runs without its Ember leg",
                            state.ember_search.active_count()
                        );
                        let _ = app_handle.emit(
                            "search-progress",
                            SearchProgressEvent {
                                request_id,
                                nodes_contacted: 0,
                                results_so_far: 0,
                                phase: "EmberBusy".to_string(),
                            },
                        );
                    }
                    if let Some(search_id) = ember_search_id {
                        // Hand the size and type limits to the responders, so a
                        // narrow search does not spend its result budget on
                        // records it would discard at emit. Availability is not
                        // sent: an Ember record carries no source count, and the
                        // number the page shows counts publishers across the
                        // network, which no single responder can see.
                        if let Some(search) = state.ember_search.get_mut(search_id) {
                            search.set_value_constraints(ember_keyword_constraints(
                                active_request.file_type_filter.clone(),
                                active_request.min_size,
                                active_request.max_size,
                                active_request.file_extension.clone(),
                            ));
                        }
                        seed_ember_local_records(state, search_id, primary_hash, &extras);
                        seed_ember_session_search_contacts(state, search_id);
                        state.ember_keyword_searches.insert(
                            search_id,
                            EmberKeywordSearch {
                                request_id,
                                keywords: active_request.keywords.clone(),
                                query_expr: query_expr.clone(),
                                file_type_filter: active_request.file_type_filter.clone(),
                                min_size: active_request.min_size,
                                max_size: active_request.max_size,
                                file_extension: active_request.file_extension.clone(),
                                min_availability: active_request.min_availability,
                                last_streamed_count: 0,
                                last_streamed_at: std::time::Instant::now(),
                                streamed_files: HashSet::new(),
                                streamed_publishers: HashSet::new(),
                            },
                        );
                        active_request.ember_pending = true;
                        active_request.ember_ran = true;
                        drive_ember_search(socket, state, search_id).await;
                    }
                } else {
                    emit_search_notice(app_handle, request_id, "EmberNoKeyword");
                }
            }

            if !kad_started {
                if let Some(tx) = tx.take() {
                    let _ = tx.send(local_results.take().unwrap_or_default());
                }
                if !active_request.server_pending
                    && !active_request.udp_pending
                    && !active_request.ember_pending
                {
                    let _ = app_handle.emit("search-complete", SearchCompleteEvent::done(request_id));
                    return;
                }
            }

            state.active_search_request = Some(active_request);
        }

        NetworkCommand::SearchMore { request_id, tx } => {
            let _ = tx.send(start_search_more(state, request_id));
        }

        NetworkCommand::CancelSearch { request_id } => {
            cancel_search_request(state, app_handle, request_id);
            info!("Cancelled search request {}", request_id);
        }

        NetworkCommand::CancelDownload {
            transfer_id,
            mut cleanup_ack,
        } => {
            // eMule: CPartFile::DeletePartFile -> StopFile -> PauseFile ->
            //   CSearchManager::StopSearch(GetKadFileSearchID(), true)
            // Remove from pending_downloads so no new searches are started
            let removed_pending = state.pending_downloads.remove(&transfer_id);

            // Resolve the file hash up front, before the teardown below drops
            // the state that carries it. Every caller removes the transfer
            // from `TransferManager` *before* sending this command, and a
            // started download is no longer in `pending_downloads`, so by the
            // time the old lookup ran (after `per_file_sources.remove`) both
            // sources were empty and the unpublish below was dead code for
            // every download that had actually run: we kept advertising as a
            // source for a file we had just deleted, and leaked its publish,
            // ack, blackbox and AICH-recovery entries for the session.
            let cancel_hash = removed_pending
                .as_ref()
                .map(|p| p.file_hash.clone())
                .or_else(|| {
                    transfer_manager
                        .try_read()
                        .ok()
                        .and_then(|mgr| mgr.get_transfer(&transfer_id).map(|t| t.file_hash.clone()))
                })
                .or_else(|| {
                    state
                        .per_file_sources
                        .get(&transfer_id)
                        .map(|sources| hex::encode(sources.file_hash))
                });

            // This handler serves both Stop (`cleanup_ack: None`, keeps the
            // `.part` and its `.part.met` for resume) and Cancel/Remove, which
            // delete them. Only the deleting form may discard the part writer's
            // trailing fsync — see `TransferControl::discard`.
            let deleting = cleanup_ack.is_some();
            // A download that no longer asks anyone has no queue place worth
            // keeping our other downloads away from.
            release_peer_file_claims(cancel_hash.as_deref());

            // Cancel control first so detached per-source tasks bail before
            // we ACK cleanup / delete .part files (N1).
            {
                let mgr = transfer_manager.read().await;
                if let Some(control) = mgr.get_control(&transfer_id) {
                    if deleting {
                        control.discard();
                    } else {
                        control.cancel();
                    }
                }
            }

            // Find and stop all active KAD source searches for this transfer
            let search_ids: Vec<SearchId> = state
                .download_source_searches
                .iter()
                .filter(|(_, (tid, _))| tid == &transfer_id)
                .map(|(sid, _)| *sid)
                .collect();
            for sid in &search_ids {
                state.download_source_searches.remove(sid);
                if let Some(removed) = state.search_manager.remove(sid) {
                    state
                        .routing_table
                        .release_contacts_in_use(&removed.in_use_ids);
                }
            }

            state.active_source_senders.remove(&transfer_id);
            // Lockstep with the metadata sender (see field doc on
            // `active_established_senders`). Without this, a cancelled
            // download leaves a dead `EstablishedSource` channel
            // registered; future LowID callbacks for the same hash
            // would hit `Closed` on dispatch and waste a round.
            state.active_established_senders.remove(&transfer_id);
            state.active_source_overflow.remove(&transfer_id);
            // eMule's `StopFile` zeroes both `m_LastSearchTimeKad` and
            // `m_TotalSearchesKad`, so a stopped file searches afresh when it
            // is resumed. (A worker that ends and is re-queued keeps it.)
            state.active_kad_search_state.remove(&transfer_id);
            // And `ResumeFile` zeroes `m_LastSearchTime`, so the resumed file
            // rides the next server source frame instead of waiting out
            // SERVERREASKTIME. A stopped file is asked nothing until then, so
            // clearing the stamp now has the same effect.
            if let Some(fh) = cancel_hash.as_deref().and_then(parse_ed2k_hash16) {
                state.server_tcp_srcreq_file_at.remove(&fh);
            }
            // `deleting` was captured at the top of this arm, *before*
            // `cleanup_ack.take()` below. The ack is moved into the join task
            // when a worker is running, so a later `cleanup_ack.is_some()`
            // would be false for every live download and would skip tracker
            // removal + `.part.met` suppression — in-flight saves then recreate
            // the sidecar after cleanup.
            // Stop and Cancel both drop the file's live source list, as eMule's
            // `StopFile` does (`RemoveAllSources`); Pause is what keeps it. Kept,
            // a resumed stopped file inherited every reask timer from before
            // the Stop: the peers it had just been downloading from were held
            // back for up to 29 minutes, and the server and KAD answers naming
            // them again were not passed on, so the download sat idle. Fresh,
            // it starts as a new download does — from `SourceManager`'s
            // registry and whatever the resume's server and KAD asks return.
            state.per_file_sources.remove(&transfer_id);
            state.held_sources.remove(&transfer_id);
            if deleting {
                for part_path in settings.download_folders().part_paths(&transfer_id) {
                    ed2k::part_tracker::mark_met_saves_suppressed(
                        &part_path.with_extension("part.met"),
                    );
                }
            }
            let cancel_tracker = if deleting {
                state.tracker_registry.lock().remove(&transfer_id)
            } else {
                None
            };
            if let Some(handle) = state.download_handles.remove(&transfer_id) {
                // Stop path: preserve .part.met for resume. Snapshot the
                // tracker `Arc` here (a cheap registry lookup) so the save can
                // run off-loop with the rest of the teardown.
                let stop_tracker = if !deleting {
                    state.tracker_registry.lock().get(&transfer_id).cloned()
                } else {
                    None
                };
                handle.abort();
                // Join off the network task. `abort()` cannot pre-empt a worker
                // parked in `spawn_blocking` (final verify, MD4, fsync) — which
                // is precisely the state a cancel interrupts — so awaiting the
                // join here stalled UDP receive, all 41 timers and every IPC
                // snapshot for up to 5 s *per row*, and batch cancel enqueues
                // one command per selected row. Bounding the wait did not fix
                // that; a bounded freeze is still a freeze.
                //
                // The ack moves into the spawned task rather than staying at
                // the tail of this handler because `cancel_transfers_batch`
                // deletes `.part` files on the strength of it — it has to keep
                // meaning "the worker is really gone", or a live worker could
                // write after the delete. Everything still done inline below is
                // in-memory state with no such dependency.
                let ack = cleanup_ack.take();
                let tid = transfer_id.clone();
                let delete_roots = deleting.then(|| met_delete_roots(settings));
                tokio::spawn(async move {
                    if let Some(tracker) = stop_tracker {
                        save_part_tracker_snapshot(tracker, &tid, "cancel/stop").await;
                    }
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), handle).await;
                    if let (Some(tracker), Some(allowed)) = (cancel_tracker, delete_roots) {
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(2),
                            tracker.read(),
                        )
                        .await
                        {
                            Ok(t) => t.delete_met(&allowed),
                            Err(_) => warn!(
                                "Timed out acquiring tracker lock to delete .part.met for {tid}"
                            ),
                        }
                    }
                    if let Some(tx) = ack {
                        let _ = tx.send(());
                    }
                });
            } else if let Some(tracker) = cancel_tracker {
                let allowed = met_delete_roots(settings);
                tokio::spawn(async move {
                    if let Ok(t) =
                        tokio::time::timeout(std::time::Duration::from_secs(2), tracker.read())
                            .await
                    {
                        t.delete_met(&allowed);
                    }
                });
            }

            // Remove partial download from KAD source publish. `cancel_hash`
            // was resolved at the top of this handler, before teardown.
            if let Some(fh) = cancel_hash {
                if let Ok(hb) = hex::decode(&fh) {
                    if hb.len() >= 16 {
                        let kad_hash = md4_bytes_to_kad_id(&hb[..16]);
                        state.publish_manager.remove_file(&kad_hash);
                        state.source_publish_acks.remove(&kad_hash);
                        let mut fh_arr = [0u8; 16];
                        fh_arr.copy_from_slice(&hb[..16]);
                        // Stop keeps the `.part`, and who sent its bytes with it.
                        if deleting {
                            state.corruption_blackbox.remove_file(&fh_arr);
                        }
                        if let Ok(mut map) = state.aich_recovery_pending.write() {
                            map.retain(|(file_hash, _), _| *file_hash != fh_arr);
                        }
                        // Its mirrors go with it, so adding the file again
                        // later starts from its new link, not from mirrors
                        // this session already gave up on.
                        if deleting {
                            ed2k::web_sources::forget(&fh_arr);
                            let db_web = db.clone();
                            let fh_web = fh.clone();
                            tokio::task::spawn_blocking(move || {
                                if let Err(e) = db_web.delete_transfer_web_sources(&fh_web) {
                                    debug!("Could not forget the web sources of {fh_web}: {e}");
                                }
                            });
                        }
                    }
                }
            }

            // Drop any KAD-callback placeholder timestamps for this
            // transfer so they don't linger until the 180s timeout
            // sweep catches them. The periodic sweep tolerates stale
            // keys (it returns no-op when the row is gone), but
            // clearing here keeps the map tight and avoids a race
            // where a restart-download for the same transfer_id
            // within the sweep window would inherit pre-cancel
            // timestamps. See the parallel cleanup in
            // `PauseDownload` below.
            state
                .callback_row_pending_since
                .retain(|(tid, _, _), _| tid != &transfer_id);
            // The last per-transfer maps without a teardown, inert once the
            // row is gone but growing for the process lifetime. Only once it
            // is gone: a stopped row keeps the status clock, or a status
            // write still queued from before the Stop ("searching") lands
            // after "stopped" unchallenged and the download restarts itself
            // on the next launch. It keeps the friend it is from too, or
            // Resume waited for a friend nothing would ask any more; ending
            // the friendship drops that by itself.
            if deleting {
                state.transfer_friend_hint.remove(&transfer_id);
                super::friend_transfer::forget_found_publicly(&transfer_id);
                transfer_status_write_clock().forget(&transfer_id);
                super::event_loop::forget_download_retry_state(&transfer_id);
                super::ed2k::multi_source::clear_inconclusive_final_verifies(&transfer_id);
            }

            if removed_pending.is_some() || !search_ids.is_empty() {
                info!(
                    "CancelDownload {}: removed pending_download={}, stopped {} KAD source search(es)",
                    transfer_id, removed_pending.is_some(), search_ids.len()
                );
            }

            if let Some(tx) = cleanup_ack {
                let _ = tx.send(());
            }
        }

        NetworkCommand::SetPendingPriority { transfer_id, priority } => {
            if let Some(pending) = state.pending_downloads.get_mut(&transfer_id) {
                pending.priority = priority_str_to_u32(&priority);
            }
        }

        NetworkCommand::PauseDownload { transfer_id } => {
            // eMule PauseFile: tear down active network state but keep source
            // knowledge so the download can be resumed quickly.
            // Cancel the shared control BEFORE aborting the worker so detached
            // per-source tasks observe teardown cooperatively (N1).
            {
                let mgr = transfer_manager.read().await;
                if let Some(control) = mgr.get_control(&transfer_id) {
                    control.cancel();
                }
                let file_hash = mgr.get_transfer(&transfer_id).map(|t| t.file_hash.as_str());
                release_peer_file_claims(file_hash);
                // eMule's `ResumeFile` zeroes `m_LastSearchTime`, so a resumed
                // file asks the server for sources in its next source frame
                // rather than waiting out SERVERREASKTIME. No path asks the
                // server about a paused file, so clearing the stamp here is
                // the same thing: the first ask after this is the resume's.
                if let Some(fh) = file_hash.and_then(parse_ed2k_hash16) {
                    state.server_tcp_srcreq_file_at.remove(&fh);
                }
            }
            if let Some(handle) = state.download_handles.remove(&transfer_id) {
                // Same reasoning as `CancelDownload`: snapshot the tracker
                // `Arc` on the loop, then save and join off it. Pause was the
                // worse of the two — `save_registered_part_tracker` is itself a
                // 2 s lock wait plus a 5 s `spawn_blocking` fsync, so this
                // handler could hold the network task for ~12 s per row before
                // the next command was even looked at.
                let tracker = state.tracker_registry.lock().get(&transfer_id).cloned();
                handle.abort();
                let tid = transfer_id.clone();
                tokio::spawn(async move {
                    if let Some(tracker) = tracker {
                        save_part_tracker_snapshot(tracker, &tid, "pause").await;
                    }
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), handle).await;
                });
            }
            // Assert the invariant the UI depends on: a paused row has no
            // worker, so it must not still read Active. `pause_transfers_batch`
            // pauses the control and writes Paused under the manager's write
            // lock before this command is enqueued, so normally there is nothing
            // to repair — but this handler is the last step of a pause, and an
            // Active row with no worker behind it is a dead end for the user:
            // the transfer view offers the controls for a running transfer and
            // none of them apply. Cheaper to re-establish it here than to trust
            // every start path forever.
            {
                let mut mgr = transfer_manager.write().await;
                let stale_active = mgr
                    .get_transfer(&transfer_id)
                    .is_some_and(|t| matches!(t.status, TransferStatus::Active));
                if stale_active {
                    warn!(
                        "Pause left {transfer_id} marked Active with no worker; restoring Paused"
                    );
                    mgr.update_status(&transfer_id, TransferStatus::Paused);
                    drop(mgr);
                    let _ = app_handle.emit(
                        "transfer-status",
                        serde_json::json!({
                            "id": transfer_id,
                            "status": "paused",
                        }),
                    );
                }
            }
            // Drop KAD-callback placeholder timestamps: the manager
            // clears `source_details` for this transfer on pause
            // (see `TransferManager::pause`), so any pending_since
            // entries would be orphaned until the sweep. Resuming
            // the download within the 180s sweep window would let
            // the freshly-added placeholders inherit stale
            // timestamps via `.insert(...)` overwrite, which works,
            // but proactively clearing here keeps the invariant
            // "pending_since only tracks rows that exist".
            state
                .callback_row_pending_since
                .retain(|(tid, _, _), _| tid != &transfer_id);
            // Pause keeps the row, so the status clock entry stays live, and so
            // does which friend it is from: nothing else says so as it resumes,
            // and a friend who can only connect to us is found by it alone.
            state.active_source_senders.remove(&transfer_id);
            // Pause = worker is gone; keep both sender maps in lockstep
            // so a callback that arrives mid-pause doesn't try to
            // dispatch to a dead established channel.
            state.active_established_senders.remove(&transfer_id);
            state.active_source_overflow.remove(&transfer_id);
            // eMule's `PauseFile` keeps the KAD search clock, except that it
            // stops a search still running and zeroes its time, so the resumed
            // file may search again (the count stands). Here the search runs on
            // to report what it finds, and the next may follow once it ends.
            if state
                .download_source_searches
                .values()
                .any(|(tid, _)| tid == &transfer_id)
            {
                if let Some(clock) = state.active_kad_search_state.get_mut(&transfer_id) {
                    if let Some(due) = std::time::Instant::now()
                        .checked_sub(kad_source_search_interval(clock.1))
                    {
                        clock.0 = due;
                    }
                }
            }
            if let Some(pfs) = state.per_file_sources.get_mut(&transfer_id) {
                pfs.pause_active_states();
            }

            // Keep download_source_searches mappings alive so in-flight KAD
            // searches can still register discovered sources into
            // SourceManager when they complete. The search completion
            // handler checks `pending_downloads` to decide whether to start
            // the transfer; paused downloads STAY in `pending_downloads`
            // but have their `PendingDownload::control` marked paused, so
            // `try_start_pending_download_from_known_sources` guards against
            // starting them until resumed. (L4: earlier comment wrongly
            // said paused downloads are "removed from pending_downloads".)
            let in_flight = state
                .download_source_searches
                .values()
                .filter(|(tid, _)| tid == &transfer_id)
                .count();

            info!(
                "PauseDownload {}: aborted task, removed sender, {} in-flight KAD search(es) will drain naturally",
                transfer_id, in_flight
            );
        }

        NetworkCommand::StartDownload {
            file_hash,
            file_name,
            file_size,
            peer_ip,
            peer_port,
            extra_sources,
            ember_file_hash,
            expected_aich,
            transfer_id,
            control,
            discovery_only,
            friend_ember_hash,
        } => {
            // A slot came free for one that still has no disk space to go
            // with it. The source retry tick starts it when it has.
            let discovery_only =
                discovery_only || state.waits_for_disk_room.contains(&transfer_id);
            // Before anything below can advertise the partial: a copy of a
            // file its owner restricts to friends stays friends-only here.
            // Restricting needs no membership check — it only narrows what
            // we ourselves publish. A copy we already share publicly keeps
            // the user's own scope.
            let from_restricting_friend = super::friend_transfer::keep_as_restricted_as_friend(
                state, db, transfer_manager, local_index, known_files, &transfer_id, &file_hash, friend_ember_hash,
            )
            .await;
            let transfer_friends_only = from_restricting_friend
                || transfer_manager
                    .read()
                    .await
                    .get_transfer(&transfer_id)
                    .is_some_and(|t| t.friends_only);
            if transfer_friends_only {
                control.mark_friends_only();
                // Marked before it got here, a failed one resumed say, it can
                // still be published from when it was public.
                if let Some(hash) = parse_ed2k_hash16(file_hash.trim()) {
                    if state.publish_manager.has_record(&md4_bytes_to_kad_id(&hash))
                        && !hash16_has_public_copy(&hash, &*local_index.read().await, known_files)
                    {
                        withdraw_from_open_network(state, known_files, &HashSet::from([hash]));
                    }
                }
            }
            // Seed expected BLAKE3 from search/UI so verify does not depend
            // solely on having processed an Ember keyword hit this session.
            // Non-search starts (deep link, friend browse, collections) often
            // omit the digest — fall back to known.met / shared library when
            // we already hashed this file before.
            if let Ok(bytes) = hex::decode(file_hash.trim()) {
                if let Ok(ed2k) = <[u8; 16]>::try_from(bytes.as_slice()) {
                    // Provenance, not arrival order, decides which digest a
                    // transfer enforces. The caller's digest is the row the user
                    // clicked, so it outranks any plurality a background walk
                    // seeded; known.met and the library index are bytes hashed
                    // here, so they outrank everything remote.
                    let mut digest = parse_ember_file_hash(&ember_file_hash);
                    let mut provenance = EmberDigestProvenance::UserSelected;
                    if digest == [0u8; 32] {
                        if let Some(rec) = known_files.find_by_hash(&ed2k) {
                            digest = parse_ember_file_hash(&rec.ember_file_hash);
                            provenance = EmberDigestProvenance::Local;
                        }
                    }
                    if digest == [0u8; 32] {
                        // `try_read`: a library scan holds this lock across
                        // `rebuild_indices`, and this arm runs inside the
                        // network `select!`, so waiting for it stalled all
                        // networking behind a full re-index. Missing the
                        // fallback is survivable — the digest is only a
                        // second-guess after known.met, ed2k and AICH still
                        // verify the file, and the completed-file hash seeds
                        // the map for next time — whereas blocking here is not.
                        let hash_hex = hex::encode(ed2k);
                        match local_index.try_read() {
                            Ok(idx) => {
                                if let Some(f) = idx.get_by_hash(&hash_hex) {
                                    digest = parse_ember_file_hash(&f.ember_file_hash);
                                    provenance = EmberDigestProvenance::Local;
                                }
                            }
                            Err(_) => debug!(
                                "Library index busy; starting {transfer_id} without its local Ember digest"
                            ),
                        }
                    }
                    seed_ember_content_hash(
                        &mut state.ember_content_hashes,
                        ed2k,
                        digest,
                        provenance,
                    );
                }
            }

            let has_source = !crate::security::names_no_peer_address(&peer_ip) && peer_port > 0;
            // Best-effort: a friend-browse download almost always implies an
            // active friend session, so this binding is usually already
            // known this session (see `EmberFriendConnected` /
            // `reseed_friend_endpoint`) or persisted from a prior one.
            // `None` here just means the primary seed gets registered
            // anonymously, same as before this field existed.
            //
            // Require current friend membership before trusting this
            // caller-supplied hash: `start_download` is a Tauri IPC command,
            // so a compromised/malicious renderer script could otherwise
            // pass an arbitrary `ember_hash` to bind our own choice of
            // `peer_ip`/`peer_port` into a *real* friend's (or any other
            // previously-seen peer's) `sources.met` identity — poisoning
            // future `reseed_friend_endpoint` relocations for that peer.
            let friend_peer_user_hash = match friend_ember_hash {
                Some(eh) if friend_hashes.read().await.contains(&eh) => {
                    // Same membership-checked hash also drives the
                    // `OP_EMBER_XFER_REQ` fallback when dialing this friend
                    // fails, so record it against the transfer.
                    super::friend_transfer::note_download_friend(state, db, &transfer_id, eh);
                    credit_manager.read().await.find_user_hash_by_ember(&eh)
                }
                _ => None,
            };

            let publish_file_name = file_name.clone();
            let publish_ext = std::path::Path::new(&file_name)
                .extension()
                .map(|e| e.to_string_lossy().to_string())
                .unwrap_or_default();

            if has_source {
                let hash_bytes = match hex::decode(&file_hash) {
                    Ok(b) if b.len() == 16 => {
                        let mut arr = [0u8; 16];
                        arr.copy_from_slice(&b);
                        arr
                    }
                    _ => {
                        error!("Invalid file hash: {file_hash}");
                        return;
                    }
                };
                let source_addr: SocketAddr = match format!("{peer_ip}:{peer_port}").parse() {
                    Ok(a) => a,
                    Err(e) => {
                        error!("Invalid peer address: {e}");
                        return;
                    }
                };

                // Validate primary + extras with the shared admissibility
                // gate so we don't hand the multi-source manager addresses
                // we refuse to dial (IP filter, banlist, self, port 0).
                // The cap mirrors `MAX_SOURCE_ADDRS` from the search merge
                // path so a bug in the frontend can't push an unbounded list.
                const MAX_SEED_EXTRA_SOURCES: usize = 49;
                let mut seen_addrs: std::collections::HashSet<(Ipv4Addr, u16)> =
                    std::collections::HashSet::new();
                let primary_ok = match source_addr.ip() {
                    std::net::IpAddr::V4(primary_v4) => {
                        seen_addrs.insert((primary_v4, source_addr.port()));
                        admit_new_source(state, primary_v4, source_addr.port(), None)
                    }
                    _ => false,
                };
                if !primary_ok {
                    warn!(
                        "StartDownload rejecting primary source {peer_ip}:{peer_port} (filtered/banned/self/undialable)"
                    );
                    // Fall through without registering the primary; extras
                    // may still seed the download if any are admissible.
                }
                let mut validated_extras: Vec<(Ipv4Addr, u16, String)> =
                    Vec::with_capacity(extra_sources.len().min(MAX_SEED_EXTRA_SOURCES));
                for (extra_ip_str, extra_port) in extra_sources.iter().take(MAX_SEED_EXTRA_SOURCES)
                {
                    if extra_ip_str.is_empty() || *extra_port == 0 {
                        continue;
                    }
                    let parsed_ip: Ipv4Addr = match extra_ip_str.parse() {
                        Ok(ip) => ip,
                        Err(_) => continue,
                    };
                    if !admit_new_source(state, parsed_ip, *extra_port, None) {
                        continue;
                    }
                    if !seen_addrs.insert((parsed_ip, *extra_port)) {
                        continue;
                    }
                    validated_extras.push((parsed_ip, *extra_port, extra_ip_str.clone()));
                }

                {
                    let mut sm = source_manager.write().await;
                    if primary_ok {
                        if let std::net::IpAddr::V4(v4) = source_addr.ip() {
                            match friend_peer_user_hash {
                                // Register with identity up front so a friend
                                // download that restarts before completing even
                                // one Hello handshake still has a `sources.met`
                                // row `reseed_friend_endpoint` can relocate.
                                Some(uh) => {
                                    sm.register_source_full_opts(
                                        hash_bytes,
                                        v4,
                                        source_addr.port(),
                                        0,
                                        uh,
                                        0,
                                        // This branch is reached only for a
                                        // friend transfer, which is the Ember
                                        // overlay by definition.
                                        Some(crate::types::SourceOrigin::Ember),
                                    );
                                }
                                None => {
                                    // The address a StartDownload was issued
                                    // with. It came from a search hit, and
                                    // which network produced that hit is not
                                    // carried this far — so claim nothing and
                                    // let the first network to re-announce
                                    // this peer name itself.
                                    sm.register_source(hash_bytes, v4, source_addr.port(), None);
                                }
                            }
                        }
                    }
                    for (parsed_ip, extra_port, _) in &validated_extras {
                        sm.register_source(hash_bytes, *parsed_ip, *extra_port, None);
                    }
                }

                // Queued / add-paused: keep seeds in SourceManager and run
                // full-network discovery without starting dial workers.
                if discovery_only {
                    let pending_priority = {
                        let mgr = transfer_manager.read().await;
                        mgr.get_transfer(&transfer_id)
                            .map(|t| priority_str_to_u32(&t.priority))
                            .unwrap_or(1)
                    };
                    let kad_now = std::time::Instant::now();
                    let kad_available = kad_ready_for_sources(state)
                        && kad_source_search_may_start(state, &transfer_id, kad_now);
                    let kad_hash = md4_bytes_to_kad_id(&hash_bytes);
                    let mut closest = state
                        .routing_table
                        .find_closest_prefer_verified(&kad_hash, SEARCH_INITIAL_CONTACTS);
                    let kad_search_started = if kad_available && !closest.is_empty() {
                        closest.sort_by_key(|c| c.is_tcp_firewalled() as u8);
                        let sid = start_kad_search(
                            state,
                            app_handle,
                            kad_hash,
                            SearchType::FindSource { file_size },
                            closest,
                        );
                        if sid != SearchId(0) {
                            state
                                .download_source_searches
                                .insert(sid, (transfer_id.clone(), hash_bytes));
                            note_kad_source_search(state, &transfer_id, kad_now);
                            info!(
                                "Started KAD source search {} for queued/paused download {}",
                                sid.0, transfer_id
                            );
                            let _ = app_handle.emit(
                                "transfer:source-search",
                                serde_json::json!({
                                    "transfer_id": &transfer_id,
                                    "kind": "kad_search",
                                }),
                            );
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    insert_pending_download_bounded(
                        &mut state.pending_downloads,
                        transfer_id.clone(),
                        PendingDownload {
                            transfer_id: transfer_id.clone(),
                            file_hash: file_hash.clone(),
                            file_name: file_name.clone(),
                            file_size,
                            expected_aich: expected_aich.clone(),
                            control,
                            search_count: if kad_search_started { 1 } else { 0 },
                            last_search_at: kad_search_started.then(std::time::Instant::now),
                            priority: pending_priority,
                        },
                    );
                    queue_server_source_ask(
                        state,
                        &transfer_id,
                        hash_bytes,
                        file_size,
                        std::time::Instant::now(),
                    );
                    if network_ready_for_sources(state) {
                        let packets = build_all_getsources_packets(state, &hash_bytes, file_size);
                        if !packets.is_empty() {
                            let room =
                                MAX_UDP_SOURCE_QUEUE.saturating_sub(state.udp_source_queue.len());
                            state
                                .udp_source_queue
                                .extend(packets.into_iter().take(room));
                        }
                    }
                    if let Ok(hb) = hex::decode(&file_hash) {
                        if hb.len() >= 16 {
                            let mut raw = [0u8; 16];
                            raw.copy_from_slice(&hb[..16]);
                            let restricted = transfer_friends_only
                                || crate::sharing::feed_files::is_internal_fetch(&transfer_id)
                                || crate::sharing::feed_downloads::is_private(&transfer_id)
                                || {
                                let idx = local_index.read().await;
                                !known_files.is_authoritative()
                                    || idx
                                        .get_by_hash(&file_hash.to_ascii_lowercase())
                                        .is_some_and(|f| f.friends_only)
                                    || known_files
                                        .find_by_hash(&raw)
                                        .is_some_and(|r| r.friends_only)
                                    || known_files.is_withheld(&raw)
                            };
                            if !restricted {
                                state.publish_manager.add_file(PublishableFile {
                                    file_hash: md4_bytes_to_kad_id(&hb[..16]),
                                    file_name: publish_file_name,
                                    file_size,
                                    file_type: crate::search::index::infer_file_type(&publish_ext),
                                    keyword_publishable: false,
                                    last_source_publish: known_files
                                        .find_by_hash(&raw)
                                        .map(|r| r.last_publish_src as i64)
                                        .unwrap_or(0),
                                });
                            }
                        }
                    }
                    info!(
                        "Discovery-only StartDownload for {}: seeds registered, KAD/TCP/UDP asked",
                        transfer_id
                    );
                    return;
                }

                // Promoting / active start: drop any prior discovery-only
                // pending entry and pull the sources we already know into the
                // seed list. `MAX_SEED_EXTRA_SOURCES` bounds what the caller
                // handed us; these are our own, and a resumed download has to
                // get all of them back. Capped at 49 too, a paused download
                // with hundreds of sources came back with fifty, and the rest
                // stayed out until discovery happened to report them again.
                // The worker paces its dials with its own connection budget.
                //
                // Only the ones due a reask are dialled now. One we asked
                // inside its reask window — a queue we were waiting in when
                // the user paused, say — waits in `held_sources` until it
                // falls due, as eMule's resume leaves each source to its own
                // `GetTimeUntilReask`. Redialling all of them at once on every
                // resume is what eMule uploaders score as aggressive, and a
                // few quick pause/resumes would get us banned across the swarm.
                state.pending_downloads.remove(&transfer_id);
                let seed_cap = state.max_sources_per_file.max(MAX_SEED_EXTRA_SOURCES);
                let mut held_list: Vec<(Ipv4Addr, u16)> = Vec::new();
                // per_file_sources first (EPX / soft-kept peers that may not be
                // in SourceManager, and the only place that remembers which
                // ones were sending to us or had us queued). Register into SM
                // so later rediscovery and pause→resume stay consistent.
                let (pfs_dialable, held_back) = state
                    .per_file_sources
                    .get_mut(&transfer_id)
                    .map(|pfs| {
                        pfs.grant_pause_redials();
                        (pfs.dialable_sources(), pfs.held_back_sources())
                    })
                    .unwrap_or_default();
                let sm_sources = source_manager.read().await.get_sources(&hash_bytes);
                if !pfs_dialable.is_empty() {
                    let sm_known: std::collections::HashSet<(Ipv4Addr, u16)> =
                        sm_sources.iter().copied().collect();
                    let mut sm = source_manager.write().await;
                    for (ip, port, udp_port) in pfs_dialable {
                        if validated_extras.len() + held_list.len() >= seed_cap {
                            break;
                        }
                        // Do not re-immortalize inbound callback/push-grant
                        // ephemeral ports as reconnectable HighID rows.
                        if sm.is_session_only_port(&hash_bytes, ip, port) {
                            continue;
                        }
                        if !is_source_admissible(state, ip, port, None) {
                            continue;
                        }
                        if !seen_addrs.insert((ip, port)) {
                            continue;
                        }
                        // `per_file_sources` is a mixed pool — EPX peers sit in
                        // it beside ones some other network found — so this
                        // asserts nothing and leaves the origin to whichever
                        // path actually discovered each peer. One SM already
                        // holds keeps the identity and origin it has there.
                        if !sm_known.contains(&(ip, port)) {
                            sm.register_source_full(hash_bytes, ip, port, udp_port, [0u8; 16], None);
                        }
                        if held_back.contains_key(&(ip, port)) {
                            held_list.push((ip, port));
                        } else {
                            validated_extras.push((ip, port, ip.to_string()));
                        }
                    }
                }
                for (ip, port) in sm_sources {
                    if validated_extras.len() + held_list.len() >= seed_cap {
                        break;
                    }
                    if !is_source_admissible(state, ip, port, None) {
                        continue;
                    }
                    if !seen_addrs.insert((ip, port)) {
                        continue;
                    }
                    if held_back.contains_key(&(ip, port)) {
                        held_list.push((ip, port));
                    } else {
                        validated_extras.push((ip, port, ip.to_string()));
                    }
                }
                // The address the download was started with is held back on
                // the same terms: on a resume it is usually a peer we were
                // just talking to.
                let mut dial_primary = primary_ok;
                if let (true, std::net::IpAddr::V4(v4)) = (primary_ok, source_addr.ip()) {
                    if held_back.contains_key(&(v4, source_addr.port())) {
                        dial_primary = false;
                        held_list.push((v4, source_addr.port()));
                    }
                }
                // With every known source held back there would be no worker
                // to hand them to as they fall due, so the best of them (first
                // in `dialable_sources` order) is asked now: one early ask
                // rather than a download that sits idle.
                if !dial_primary && validated_extras.is_empty() && !held_list.is_empty() {
                    let (ip, port) = held_list.remove(0);
                    if primary_ok && source_addr == SocketAddr::from((ip, port)) {
                        dial_primary = true;
                    } else {
                        validated_extras.push((ip, port, ip.to_string()));
                    }
                }

                let download_sources = {
                    let sm = source_manager.read().await;
                    let mut sources =
                        Vec::with_capacity(usize::from(dial_primary) + validated_extras.len());
                    if dial_primary {
                        let uh = if let std::net::IpAddr::V4(v4) = source_addr.ip() {
                            sm.get_user_hash(&hash_bytes, v4, source_addr.port())
                        } else {
                            None
                        };
                        let co = if let std::net::IpAddr::V4(v4) = source_addr.ip() {
                            sm.get_connect_options(&hash_bytes, v4, source_addr.port())
                        } else {
                            None
                        };
                        sources.push(DownloadSource {
                            peer_ip: peer_ip.clone(),
                            peer_port,
                            available_parts: Vec::new(),
                            peer_user_hash: uh,
                            peer_connect_options: co,
                        });
                    }
                    for (parsed_ip, extra_port, extra_ip_str) in &validated_extras {
                        let uh = sm.get_user_hash(&hash_bytes, *parsed_ip, *extra_port);
                        let co = sm.get_connect_options(&hash_bytes, *parsed_ip, *extra_port);
                        sources.push(DownloadSource {
                            peer_ip: extra_ip_str.clone(),
                            peer_port: *extra_port,
                            available_parts: Vec::new(),
                            peer_user_hash: uh,
                            peer_connect_options: co,
                        });
                    }
                    sources
                };
                if download_sources.is_empty() {
                    warn!(
                        "StartDownload {transfer_id}: no admissible sources after filter/ban checks — \
                         queueing pending discovery without spawning a worker"
                    );
                    let pending_priority = {
                        let mgr = transfer_manager.read().await;
                        mgr.get_transfer(&transfer_id)
                            .map(|t| priority_str_to_u32(&t.priority))
                            .unwrap_or(1)
                    };
                    // As for a worker below: a start overtaken by a Pause
                    // must not set the row searching, nor displace the
                    // control a later Resume made.
                    if !control.is_cancelled() {
                        let mut mgr = transfer_manager.write().await;
                        mgr.update_status(&transfer_id, TransferStatus::Searching);
                        mgr.register_control(&transfer_id, control.clone());
                    }
                    insert_pending_download_bounded(
                        &mut state.pending_downloads,
                        transfer_id.clone(),
                        PendingDownload {
                            transfer_id: transfer_id.clone(),
                            file_hash: file_hash.clone(),
                            file_name: file_name.clone(),
                            file_size,
                            expected_aich: expected_aich.clone(),
                            control,
                            search_count: 0,
                            last_search_at: None,
                            priority: pending_priority,
                        },
                    );
                } else {
                    if !validated_extras.is_empty() {
                        info!(
                        "Seeded multi-source download {} with primary {}:{} + {} extra source(s)",
                        transfer_id,
                        peer_ip,
                        peer_port,
                        validated_extras.len()
                    );
                    }
                    let (src_inject_tx, src_inject_rx) = mpsc::channel::<DownloadSource>(32);
                    let (est_inject_tx, est_inject_rx) =
                        mpsc::channel::<ed2k::multi_source::EstablishedSource>(
                            ESTABLISHED_SOURCE_CHANNEL_CAP,
                        );
                    let expected_aich_master = expected_aich_bytes(expected_aich.as_deref());
                    let ms_download = MultiSourceDownload {
                        // Clone instead of move so the outer `transfer_id`
                        // survives for the source-discovery dispatch below.
                        transfer_id: transfer_id.clone(),
                        file_hash: hash_bytes,
                        file_name,
                        file_size,
                        sources: download_sources,
                        download_folders: state.download_folders.clone(),
                        user_hash: state.user_hash,
                        nickname: state.shared_nickname.clone(),
                        tcp_port: advertised_tcp_port(state),
                        udp_port: advertised_udp_port(state),
                        bandwidth_limiter: bandwidth_limiter.clone(),
                        control: control.clone(),
                        source_manager: Some(source_manager.clone()),
                        comment_manager: Some(state.comment_manager.clone()),
                        credit_manager: Some(credit_manager.clone()),
                        shared_buddy_info: Some(state.shared_buddy_info.clone()),
                        obfuscation_enabled: state.obfuscation_enabled,
                        server_addr: state.server_addr,
                        new_source_rx: Some(src_inject_rx),
                        new_established_rx: Some(est_inject_rx),
                        ed2k_limits: settings.ed2k_download_limits(),
                        ember_hash,
                        ed25519_public_key: ed25519_pubkey,
                        ed25519_secret_key,
                        friend_hashes: Some(friend_hashes.clone()),
                        ember_payload: shared_ember_payload.clone(),
                        ember_payload_generation: ember_payload_generation.clone(),
                        ip_filter: Some(state.shared_ip_filter.clone()),
                        banned_ips: Some(shared_banned_ips.clone()),
                        external_ip: state.external_ip,
                        aich_pending: Some(state.aich_recovery_pending.clone()),
                        trusted_aich_master: expected_aich_master
                            .or_else(|| state.aich_root_map.get(&hash_bytes).copied()),
                        expected_aich_master,
                        ember_file_hash: state
                            .ember_content_hashes
                            .get(&hash_bytes)
                            .map(|pin| pin.digest)
                            .unwrap_or([0u8; 32]),
                        geoip: geoip.clone(),
                        tracker_registry: Some(state.tracker_registry.clone()),
                        sx_overhead: stats_manager.sx_counters.clone(),
                        epx_overhead: stats_manager.epx_counters.clone(),
                    };

                    let tx = dl_event_tx.clone();
                    let tid = ms_download.transfer_id.clone();
                    let tid2 = tid.clone();
                    state
                        .active_source_senders
                        .insert(tid.clone(), src_inject_tx);
                    // A held-back queue we were waiting in is shown as that,
                    // with its rank, as eMule lists such a source On Queue.
                    // Left alone, the row Pause marked failed would stay
                    // hidden from the drawer until the source falls due.
                    for (ip, port) in &held_list {
                        if let Some(Some(rank)) = held_back.get(&(*ip, *port)) {
                            let _ = dl_event_tx.try_send(DownloadEvent::SourceDetail {
                                transfer_id: tid.clone(),
                                ip: ip.to_string(),
                                port: *port,
                                status: "queued".to_string(),
                                queue_rank: *rank,
                                speed: 0,
                                transferred: 0,
                                client_software: String::new(),
                                peer_name: String::new(),
                                failure_kind: None,
                                available_parts: None,
                                total_parts: None,
                                country_code: None,
                            });
                        }
                    }
                    if held_list.is_empty() {
                        state.held_sources.remove(&tid);
                    } else {
                        info!(
                            "StartDownload {tid}: {} known source(s) not due a reask yet; held until they are",
                            held_list.len()
                        );
                        state.held_sources.insert(tid.clone(), std::mem::take(&mut held_list));
                    }
                    state
                        .active_established_senders
                        .insert(tid.clone(), est_inject_tx);
                    let tx2 = tx.clone();
                    let old_tracker = state.tracker_registry.lock().get(&tid2).cloned();
                    if let Some(old_handle) = state.download_handles.remove(&tid2) {
                        // Per-source tasks are detached `tokio::spawn`s that
                        // only stop when their TransferControl is cancelled.
                        // Aborting the worker handle does not reach them.
                        // Skip cancel when the manager already holds *this*
                        // control (pause→resume registers the new one first).
                        {
                            let mgr = transfer_manager.read().await;
                            if let Some(existing) = mgr.get_control(&tid2) {
                                if !std::sync::Arc::ptr_eq(&existing, &control) {
                                    existing.cancel();
                                }
                            }
                        }
                        debug!(
                            "Aborting existing download task for {tid2} before starting new one"
                        );
                        old_handle.abort();
                        // Joined off the network task, matching `CancelDownload`
                        // and `PauseDownload`. `abort()` cannot pre-empt a worker
                        // parked in `spawn_blocking` (final verify, MD4, fsync),
                        // so waiting here held UDP receive, every timer and every
                        // IPC snapshot for up to 7 s — on the very path a user
                        // hits by resuming a download. Ordering of the `.part`
                        // hand-off does not depend on this wait:
                        // `PART_WRITER_GATES` in the write coordinator holds the
                        // new `PartFileWriter` until the old writer thread has
                        // closed its handle, whichever start path spawned it.
                        let teardown_tid = tid2.clone();
                        tokio::spawn(async move {
                            let _ =
                                tokio::time::timeout(std::time::Duration::from_secs(5), old_handle)
                                    .await;
                            if let Some(tracker) = old_tracker {
                                let _ = tokio::time::timeout(
                                    std::time::Duration::from_secs(2),
                                    async {
                                        loop {
                                            let idle = {
                                                let t = tracker.read().await;
                                                t.in_progress_part_count() == 0
                                                    && t.write_reservation_count() == 0
                                            };
                                            if idle {
                                                break;
                                            }
                                            tokio::time::sleep(std::time::Duration::from_millis(
                                                20,
                                            ))
                                            .await;
                                        }
                                    },
                                )
                                .await;
                            }
                            debug!("Previous download worker for {teardown_tid} finished teardown");
                        });
                    }
                    // The worker's own Completed / Failed are honoured only
                    // while its control is the registered one, and Pause and
                    // Cancel reach it only through the registry. Not for a
                    // control already cancelled: a late command from before a
                    // Pause must not displace the control a later Resume made.
                    if !control.is_cancelled() {
                        let mut mgr = transfer_manager.write().await;
                        if let Some(existing) = mgr.get_control(&tid2) {
                            if !std::sync::Arc::ptr_eq(&existing, &control) {
                                existing.cancel();
                                mgr.register_control(&tid2, control.clone());
                            }
                        } else if mgr.get_transfer(&tid2).is_some() {
                            mgr.register_control(&tid2, control.clone());
                        }
                    }
                    let generation = Some(control.generation());
                    let handle = tokio::spawn(async move {
                        if let Err(e) = ms_download.run(tx).await {
                            error!("Multi-source download failed: {e}");
                            let kind = classify_error(&e.to_string());
                            let _ = tx2
                                .send(DownloadEvent::Failed {
                                    transfer_id: tid,
                                    error: e.to_string(),
                                    failure_kind: kind,
                                    generation,
                                })
                                .await;
                        }
                    });
                    state.download_handles.insert(tid2, handle);
                } // end non-empty sources spawn

                // ─── Source-discovery fan-out for new downloads ──────────────
                //
                // Without this a download added with a single seed peer
                // (the common path: user clicks Download on a search
                // result, frontend passes the first `source_addresses`
                // entry) would only see that one peer until the next
                // periodic sweep — the KAD source search clock
                // (`kad_source_search_interval`) and the 4-minute TCP
                // `OP_GETSOURCES` batch. A search result reporting
                // "27 sources" then looked like it had exactly one in the
                // transfer view, and a single failed connection left the
                // file stuck. Match the `has_source = false` branch's
                // behavior so the moment a download starts, every
                // source-discovery channel is already in flight.
                let ask = ask_networks_for_sources(
                    socket,
                    state,
                    app_handle,
                    settings,
                    &transfer_id,
                    hash_bytes,
                    file_size,
                )
                .await;

                // Seed the Ember sweep so it schedules its next lookup on the
                // normal cadence instead of re-firing immediately (the KAD leg
                // keeps its own clock). A leg with nowhere to send this ask
                // records (now, 0), which lets its sweep retry as soon as that
                // network is available again.
                let asked_at = std::time::Instant::now();
                state
                    .ember_source_search_state
                    .insert(transfer_id.clone(), (asked_at, u32::from(ask.ember)));
                // Empty-seed pending was inserted with search_count=0; stamp the
                // fan-out so the 5s retry timer does not start a duplicate FindSource.
                if ask.kad {
                    if let Some(pd) = state.pending_downloads.get_mut(&transfer_id) {
                        pd.search_count = pd.search_count.max(1);
                        pd.last_search_at = Some(std::time::Instant::now());
                    }
                }
            } else {
                info!("No source address for {file_hash}, starting KAD source search");

                let hash_bytes = match hex::decode(&file_hash) {
                    Ok(b) if b.len() == 16 => b,
                    _ => {
                        error!("Invalid file hash: {file_hash}");
                        return;
                    }
                };
                let mut file_hash_arr = [0u8; 16];
                file_hash_arr.copy_from_slice(&hash_bytes);

                let now = chrono::Utc::now().timestamp();

                // Persist download to database for resume across restarts.
                // Check for an existing DB row first so we don't clobber
                // progress/priority when a queued download is promoted. Not a
                // fetch for the feeds code: it is not the user's download, and
                // the feeds code asks again after a restart.
                if !crate::sharing::feed_files::is_internal_fetch(&transfer_id) {
                    // Discovery for a queued or added-paused row is not a
                    // start, and a control paused or cancelled while this
                    // command waited is the user's later word: either way the
                    // status already saved stands.
                    let write_searching =
                        !discovery_only && !control.is_paused() && !control.is_cancelled();
                    // A row the user cancelled while this command waited is
                    // gone from the manager and must not be saved back.
                    let tracked_status = transfer_manager
                        .read()
                        .await
                        .get_transfer(&transfer_id)
                        .map(|t| t.status.clone());
                    let db_ref = db.clone();
                    let tid = transfer_id.clone();
                    let fname = file_name.clone();
                    let fhash = file_hash.clone();
                    let expected_for_db = expected_aich.clone();
                    let ember_for_db =
                        crate::security::parse_ember_file_hash(Some(&ember_file_hash))
                            .ok()
                            .flatten();
                    let clock = Arc::clone(status_writes);
                    let seq = clock.next_seq();
                    tokio::task::spawn_blocking(move || {
                        if db_ref.transfer_exists(&tid) {
                            if write_searching {
                                apply_transfer_status_write(&clock, &db_ref, &tid, "searching", seq);
                            }
                        } else if let Some(status) = tracked_status {
                            let db_transfer = Transfer {
                                id: tid,
                                file_name: fname,
                                file_hash: fhash,
                                peer_id: String::new(),
                                peer_name: String::new(),
                                direction: TransferDirection::Download,
                                status,
                                progress: 0.0,
                                speed: 0,
                                total_size: file_size,
                                transferred: 0,
                                completed_size: 0,
                                started_at: now,
                                failure_reason: None,
                                failure_code: None,
                                failure_kind: None,
                                failure_stage: None,
                                priority: "auto".to_string(),
                                sources: 0,
                                active_sources: 0,
                                queued_sources: 0,
                                queue_rank: None,
                                last_seen_complete: None,
                                last_received: None,
                                health: TransferHealth::Healthy,
                                health_reason: None,
                                health_code: None,
                                stalled_since: None,
                                category: String::new(),
                                wait_time: 0,
                                upload_time: 0,
                                a4af_sources: 0,
                                max_sources: 0,
                                preview_priority: false,
                                preview_ready: false,
                                ember_sources: 0,
                                client_software: String::new(),
                                country_code: None,
                                user_hash: None,
                                ember_hash: None,
                                expected_aich: expected_for_db,
                                ember_file_hash: ember_for_db,
                                completed_path: None,
                                up_part_status: None,
                                up_part_count: None,
                                up_part_fill: None,
                                up_peer_part_status: None,
                                ember_verified: false,
                                friends_only: transfer_friends_only,
                                browsable: None,
                                friend_hash: None,
                            };
                            // Not best-effort: this row is what lets the download
                            // resume after a restart, so a swallowed failure here
                            // costs the whole transfer with nothing in the log to
                            // explain it. Matches the sibling saves elsewhere in
                            // this file, which all log.
                            if let Err(e) = db_ref.save_transfer(&db_transfer) {
                                warn!(
                                    "Failed to persist download {}; it will not resume after a restart: {e}",
                                    db_transfer.id
                                );
                            }
                        }
                    });
                }

                let ask = ask_networks_for_sources(
                    socket,
                    state,
                    app_handle,
                    settings,
                    &transfer_id,
                    file_hash_arr,
                    file_size,
                )
                .await;
                // Seed the Ember sweep so it re-asks on the normal backoff
                // rather than immediately. A leg with nowhere to send this ask
                // records (now, 0), which lets the sweep try again as soon as
                // Ember is available. The KAD leg stamped the file's own clock.
                state
                    .ember_source_search_state
                    .insert(transfer_id.clone(), (std::time::Instant::now(), u32::from(ask.ember)));

                // Look up actual priority from the transfer manager if this
                // is a promoted/re-started download, otherwise default to normal.
                let pending_priority = {
                    let mgr = transfer_manager.read().await;
                    mgr.get_transfer(&transfer_id)
                        .map(|t| priority_str_to_u32(&t.priority))
                        .unwrap_or(1)
                };
                insert_pending_download_bounded(
                    &mut state.pending_downloads,
                    transfer_id.clone(),
                    PendingDownload {
                        transfer_id: transfer_id.clone(),
                        file_hash: file_hash.clone(),
                        file_name,
                        file_size,
                        expected_aich,
                        control,
                        search_count: u32::from(ask.kad),
                        last_search_at: ask.kad.then(std::time::Instant::now),
                        priority: pending_priority,
                    },
                );
            }

            if let Ok(hb) = hex::decode(&file_hash) {
                if hb.len() >= 16 {
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(&hb[..16]);
                    let restricted = transfer_friends_only
                        || crate::sharing::feed_files::is_internal_fetch(&transfer_id)
                        || crate::sharing::feed_downloads::is_private(&transfer_id)
                        || {
                        let idx = local_index.read().await;
                        idx.get_by_hash(&file_hash.to_ascii_lowercase())
                            .is_some_and(|f| f.friends_only)
                            || known_files
                                .find_by_hash(&raw)
                                .is_some_and(|r| r.friends_only)
                            || known_files.is_withheld(&raw)
                            || !known_files.is_authoritative()
                    };
                    if !restricted {
                        state.publish_manager.add_file(PublishableFile {
                            file_hash: md4_bytes_to_kad_id(&hb[..16]),
                            file_name: publish_file_name,
                            file_size,
                            file_type: crate::search::index::infer_file_type(&publish_ext),
                            keyword_publishable: false,
                            last_source_publish: known_files
                                .find_by_hash(&raw)
                                .map(|r| r.last_publish_src as i64)
                                .unwrap_or(0),
                        });
                        info!("Published partial download to KAD source publish");
                    }
                }
            }
        }

        NetworkCommand::AnnounceFiles { files } => {
            let restricted = {
                let idx = local_index.read().await;
                collect_friends_only_hashes(&idx, known_files)
            };
            for file in files {
                // Friends-only files are never announced to KAD. Publishing a
                // source or keyword for one would make it discoverable by
                // search even though browse hides it. known.met restrictions
                // win over an index row that still looks public.
                if !kad_may_advertise_complete(&file, known_files, &restricted) {
                    continue;
                }
                if let Ok(raw_bytes) = hex::decode(&file.hash) {
                    if raw_bytes.len() != 16 {
                        continue;
                    }
                    let kad_hash = md4_bytes_to_kad_id(&raw_bytes);
                    let publishable = PublishableFile {
                        file_hash: kad_hash,
                        file_name: file.name.clone(),
                        file_size: file.size,
                        file_type: crate::search::index::infer_file_type(&file.extension),
                        keyword_publishable: true,
                        last_source_publish: {
                            let mut raw = [0u8; 16];
                            raw.copy_from_slice(&raw_bytes);
                            known_files
                                .find_by_hash(&raw)
                                .map(|r| r.last_publish_src as i64)
                                .unwrap_or(0)
                        },
                    };
                    state.publish_manager.add_file(publishable);
                }
            }
            info!(
                "Registered {} files for KAD publishing",
                state.publish_manager.file_count()
            );
        }

        NetworkCommand::RepublishFile { file_hash_hex } => {
            let Ok(raw_bytes) = hex::decode(&file_hash_hex) else {
                warn!("RepublishFile: invalid hex in file hash");
                return;
            };
            if raw_bytes.len() != 16 {
                warn!(
                    "RepublishFile: expected 16-byte MD4 hash, got {}",
                    raw_bytes.len()
                );
                return;
            }
            let kad_hash = md4_bytes_to_kad_id(&raw_bytes);
            state.publish_manager.reset_source_publish(&kad_hash);
            state.publish_manager.reset_keyword_publish(&kad_hash);
            // The saved time too, or the next library change brings it back.
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&raw_bytes);
            if let Some(record) = known_files.find_by_hash_mut(&raw) {
                record.last_publish_src = 0;
                known_files.mark_dirty();
            }
            info!(
                "Scheduled immediate KAD republish for file hash {}",
                &file_hash_hex[..file_hash_hex.len().min(16)]
            );
        }

        NetworkCommand::PublishNote {
            file_hash,
            file_name,
            file_size,
            rating,
            comment,
            tx,
        } => {
            // Refused rather than kept for later: the note would name a file
            // the user has taken off the open network.
            if !known_files.is_authoritative() {
                let _ = tx.send(Err(coded("feeds_library_loading", "Your library is still loading; retry shortly")));
                return;
            }
            if !kad_note_may_publish_now(&file_hash, local_index, known_files, transfer_manager, &state.comment_manager).await {
                let _ = tx.send(Err(coded(
                    "search_note_not_shared",
                    "This file is not shared publicly, so its note was not published",
                )));
                return;
            }
            let closest = state
                .routing_table
                .find_closest_prefer_verified(&file_hash, SEARCH_INITIAL_CONTACTS);

            if closest.is_empty() {
                debug!("No contacts to publish note to");
                let _ = tx.send(Err(coded(
                    "search_no_kad_contacts",
                    "No live KAD contacts available to publish note",
                )));
                return;
            }

            let sid = start_kad_search(
                state,
                app_handle,
                file_hash,
                SearchType::StoreNotes,
                closest,
            );
            if sid == SearchId(0) {
                debug!("Failed to start StoreNotes search: too many active searches");
                let _ = tx.send(Err(coded("search_kad_busy", "KAD publish capacity is busy; retry shortly")));
            } else {
                let local_note_file = {
                    let index = local_index.read().await;
                    index
                        .get_by_hash(&hex::encode(kad::publish::kad_id_to_md4_bytes(&file_hash)))
                        .cloned()
                };
                let message = build_publish_notes_message(
                    state.local_id,
                    file_hash,
                    local_note_file,
                    file_name.as_deref(),
                    file_size,
                    rating,
                    &comment,
                );
                state.pending_note_publishes.insert(
                    sid,
                    PendingNotePublish {
                        file_hash,
                        rating,
                        comment: comment.clone(),
                        file_name: file_name.clone(),
                        file_size,
                        message,
                    },
                );
                info!(
                    "Started StoreNotes search {} for file {} (rating={}, comment_len={})",
                    sid.0,
                    file_hash,
                    rating,
                    comment.len()
                );
                // Track (and persist) the note right away with a
                // `last_publish: 0` sentinel — not `now_ts` — so it survives
                // a crash/restart before this attempt finishes and, if this
                // attempt sends to zero nodes, the round-robin republish
                // scheduler's `now_ts - note.last_publish > REPUBLISH_NOTE_SECS`
                // due-check finds it immediately eligible for retry instead
                // of waiting a full 24h. `last_publish` is only bumped to a
                // real timestamp once PublishNotesReq packets actually go
                // out (the `sent > 0` branch in the StoreNotes
                // search-completion handler), so the 24h timer can't be
                // reset by a search that found no reachable nodes.
                if rating > 0 || !comment.trim().is_empty() {
                    state.published_notes.insert(
                        file_hash,
                        PublishedNote {
                            rating,
                            comment: comment.clone(),
                            file_name: file_name.clone(),
                            file_size,
                            last_publish: 0,
                        },
                    );
                    if let Err(e) = db.save_published_note(
                        &file_hash.to_hex(),
                        rating,
                        &comment,
                        0,
                        file_name.as_deref(),
                        file_size,
                    ) {
                        warn!("Failed to persist published note for republish: {e}");
                    }
                }
                let _ = tx.send(Ok(()));
            }
        }

        NetworkCommand::BanPeer { peer_id_hex } => {
            if let Some(kad_id) = KadId::from_hex(&peer_id_hex) {
                // The addresses this user is connected from, or waits in our
                // queue from, so the ban also covers what goes by address
                // (accept loop, UDP). Not those in KAD records, source
                // exchanges or the routing table: anyone can file any address
                // under any user there, which got other people banned.
                // Elsewhere the user is known by hash (`is_user_banned`).
                let mut ips_to_ban = ed2k::peer_sessions::addresses_of(&kad_id.0);
                if state.routing_table.remove(&kad_id) {
                    info!("Removed banned peer {} from routing table", peer_id_hex);
                    state.stats.connected_peers = state.routing_table.len() as u32;
                }
                // eMule drops a banned client from the waiting list
                // (`CUpDownClient::Ban` → `RemoveFromWaitingQueue`). Left in
                // place, the row kept answering its UDP reasks with a rank,
                // and the peer kept its place in a queue it can never be
                // served from. Its addresses are the ones the live-session
                // capture would have banned had it been connected.
                //
                // The hash is published before the purge: a re-ask landing
                // between the two would otherwise queue the peer again.
                if let Ok(mut set) = shared_banned_hashes.write() {
                    set.insert(kad_id.0);
                }
                if kad_id.0 != [0u8; 16] {
                    // Keeps a row restored from the last session, if that
                    // merge is still pending, from bringing the peer back.
                    ed2k::upload_queue_store::note_asked(&ed2k::upload::QueueIdentity::UserHash(
                        kad_id.0,
                    ));
                    let queued_ips: Vec<std::net::IpAddr> = upload_queue
                        .lock()
                        .await
                        .iter()
                        .filter(|entry| entry.user_hash == kad_id.0)
                        .flat_map(|entry| entry.current_addr.map(|a| a.ip()).into_iter().chain(entry.last_ip))
                        .collect();
                    for ip in queued_ips {
                        let v4 = match ip {
                            std::net::IpAddr::V4(v4) => Some(v4),
                            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped(),
                        };
                        // `0.0.0.0/8` is the stand-in a relayed session is
                        // queued under (`relayed_session_addr`), not an
                        // address anyone can be banned at.
                        if let Some(v4) =
                            v4.filter(|v4| v4.octets()[0] != 0 && !ips_to_ban.contains(v4))
                        {
                            ips_to_ban.push(v4);
                        }
                    }
                    let purged =
                        ed2k::upload::purge_queue_rows_for_banned_hash(upload_queue, &kad_id.0).await;
                    if purged > 0 {
                        info!("Removed {purged} upload-queue row(s) of banned peer {peer_id_hex}");
                    }
                }
                // `0.0.0.0/8` names nobody: identity-only source rows and
                // older stored addresses use `0.0.0.0` as a placeholder, and
                // relayed sessions are recorded in the rest of the block.
                ips_to_ban.retain(|ip| ip.octets()[0] != 0);
                note_ban_change();
                for ip in &ips_to_ban {
                    state.banned_ips.insert(*ip);
                }
                // Published before the persistence below rather than after it.
                // The upload accept path, the download workers and the Ember
                // relay all gate on these shared sets, and none of them are on
                // this loop — so leaving the sync behind an awaited SQLite write
                // left a window, as long as that write takes under a library
                // scan, in which the peer the user just banned could still be
                // admitted. Nothing in the write depends on the sets.
                if let Ok(mut shared) = shared_banned_ips.write() {
                    *shared = state.banned_ips.clone();
                }
                // Keep ReputationManager in sync so Trust badges and
                // reputation-gated connect paths see the manual ban
                // immediately (UnbanPeer already cleared this side).
                state.reputation.apply_manual_ban(&kad_id.0);
                // Persist each IP against this peer so the ban survives a
                // restart and so unban_peer clears it again.
                //
                // One blocking hop for the whole address set, rather than a
                // synchronous `rusqlite` write per IP on this thread: a peer
                // seen at many addresses turned a single ban into an N-deep
                // stall, each element of it waiting on `Database`'s
                // `Mutex<Connection>` while holding the runtime worker that
                // runs this loop. Off-thread, the worker is free to drive other
                // tasks for the duration instead.
                //
                // Awaited, not fire-and-forget, and that is load-bearing.
                // `add_banned_peer_address` upserts with `banned = 1`, so
                // detached it could land behind a later command's write and
                // re-ban a peer on disk that every in-memory set reports as
                // clear, until the next restart rebuilt the bans from it.
                //
                // Awaiting orders this against the *commands* that follow, which
                // is what `UnbanPeer` needs — but not against the IPC task,
                // which writes `banned = 0` itself before it enqueues that
                // command. That half is closed at the other end: `UnbanPeer`
                // re-asserts the row rather than trusting a write it did not
                // sequence.
                {
                    let ban_db = db.clone();
                    let ban_peer = peer_id_hex.clone();
                    let ban_ips = ips_to_ban.clone();
                    // On the ban writer, behind any automatic ban still queued.
                    let persisted = run_ban_write(move || {
                        for ip in ban_ips {
                            save_address_of_banned_user(&ban_db, &ban_peer, ip);
                        }
                    })
                    .await;
                    if let Err(e) = persisted {
                        warn!("Ban persistence task for {peer_id_hex} failed: {e}");
                    }
                }
            }
        }

        NetworkCommand::UnbanPeer { peer_id_hex } => {
            note_ban_change();
            let banned_before = state.banned_ips.clone();
            // `commands::peers::unban_peer` already cleared the row before it
            // enqueued this, so the write below is normally a no-op — but the
            // two are not ordered by anything. `BanPeer` upserts `banned = 1`
            // from a blocking task this loop awaits, and the IPC unban writes
            // `banned = 0` concurrently with it, so an unban issued while a ban
            // was still queued behind a busy database could be overwritten by
            // the ban it was answering. On disk the peer then stayed banned
            // while every in-memory set said otherwise, and the next launch
            // rebuilt the bans from the row.
            //
            // Re-asserting here fixes that because the loop *does* order this
            // against `BanPeer`: that handler cannot still be persisting when
            // this one runs. Awaited for the same reason it is there — the
            // point of the blocking hop is to free the worker, not to give up
            // the ordering.
            {
                let unban_db = db.clone();
                let unban_peer = peer_id_hex.clone();
                // On the ban writer, so a ban address captured from a live
                // session and still queued lands before this, not after.
                let cleared = run_ban_write(move || {
                    unban_db.unban_peer(&unban_peer)?;
                    unban_db.unban_addresses_of(&unban_peer)
                })
                .await;
                match cleared {
                    Ok(Err(e)) => {
                        warn!("Failed to clear the persisted ban for {peer_id_hex}: {e}")
                    }
                    Err(e) => warn!("Unban persistence task for {peer_id_hex} failed: {e}"),
                    Ok(Ok(ips)) => {
                        for ip in ips {
                            state.banned_ips.remove(&ip);
                        }
                    }
                }
            }
            if let Ok(mut shared) = shared_banned_ips.write() {
                *shared = state.banned_ips.clone();
            }
            // Also remove from upload-only banned set, and clear any
            // reputation ban for this user hash — otherwise the source /
            // callback paths (which gate on `reputation.is_banned`) would
            // keep the peer blocked despite the UI showing them unbanned.
            if let Some(kad_id) = KadId::from_hex(&peer_id_hex) {
                if let Ok(mut set) = shared_banned_hashes.write() {
                    set.remove(&kad_id.0);
                }
                if state.reputation.clear_ban(&kad_id.0) {
                    debug!("Cleared reputation ban for {peer_id_hex}");
                }
                // A reputation ban takes in the address it was earned at;
                // clear that too or the next rebuild would bring it back from
                // `currently_banned_ips`.
                for ip in state.reputation.addresses_banned_with(&kad_id.0) {
                    let _ = state.reputation.clear_ip_ban(ip);
                    state.banned_ips.remove(&ip);
                }
                if let Ok(mut shared) = shared_banned_ips.write() {
                    *shared = state.banned_ips.clone();
                }
            }
            for ip in banned_before.difference(&state.banned_ips) {
                for pfs in state.per_file_sources.values_mut() {
                    pfs.release_banned(*ip);
                }
                // The counts that would shut it again at once.
                state.corruption_blackbox.forgive(*ip);
                ed2k::upload::forgive_address(*ip).await;
            }
            info!("Unbanned peer {peer_id_hex}");
        }

        NetworkCommand::GetNetworkStatsSnapshot { tx } => {
            // Always reflect the live checker — poll consumers must not see a
            // stale "Unknown" after connect-backs / HighID already proved Open.
            state.stats.tcp_status = format!("{:?}", state.firewall_checker.tcp_status());
            state.stats.udp_status = format!("{:?}", state.firewall_checker.udp_status());
            // EmberDHT status-bar gauges — same sources as GetEmberDiagnostics.
            let (ember_contacts, ember_verified) = ember_dht_ui_contact_counts(state);
            state.stats.ember_dht_contacts = ember_contacts;
            state.stats.ember_dht_verified_contacts = ember_verified;
            state.stats.ed2k_low_id = state.server_connected.then_some(state.low_id);
            state.stats.tcp_listen_failed =
                super::TCP_LISTEN_FAILED.load(std::sync::atomic::Ordering::Relaxed);
            state.stats.advertised_tcp_port = advertised_tcp_port(state);
            state.stats.advertised_udp_port = advertised_udp_port(state);
            state.stats.quic_udp_port = state.quic_port.unwrap_or(0);
            state.stats.session_age_secs = state.session_started.elapsed().as_secs();
            state.stats.kad_heard_secs_ago = state
                .last_kad_contact
                .map(|at| chrono::Utc::now().timestamp().saturating_sub(at).clamp(0, u32::MAX as i64) as u32);
            let _ = tx.send(state.stats.clone());
        }

        NetworkCommand::FeedReachNetwork { tx } => {
            let reach = state.rendezvous_registered.then(|| super::feed_reach::NetworkReach {
                rendezvous_url: settings.rendezvous_url.clone(),
                external_ip: state.external_ip,
                tcp_port: advertised_tcp_port(state),
                nat: state.friend_nat_context.clone(),
            });
            let _ = tx.send(reach);
        }

        NetworkCommand::GetEmberDiagnostics { tx } => {
            let mut diag = state.ember_diagnostics.clone();
            mirror_ember_dht_counters(state, &mut diag);
            diag.ember_peers_known = state.known_ember_peers.len() as u32;
            diag.ember_sessions = state.ember_transport.session_count() as u32;
            diag.local_noise_public_key =
                hex::encode(state.ember_transport.local_noise_public_key());
            diag.ember_dht_node_id = state.ember_dht.local_id().to_hex();
            diag.local_ed25519_public_key = hex::encode(state.ember_dht.ed25519_public_key());
            let (ember_contacts, ember_verified) = ember_dht_ui_contact_counts(state);
            diag.ember_dht_contacts = ember_contacts;
            diag.ember_dht_verified_contacts = ember_verified;
            diag.ember_dht_relaying_for = u32::try_from(
                state.ember_dht.relaying_for_count(std::time::Instant::now()),
            )
            .unwrap_or(u32::MAX);
            // The headline count is buckets + cache + session extras, and those
            // three behave nothing alike — only the first is liveness-pinged.
            // Splitting them is what tells "we hold twelve peers" apart from
            // "we hold three and nine are parked where nothing will probe them".
            diag.ember_dht_cached_contacts = state.ember_dht.routing().cached_len() as u32;
            diag.ember_dht_session_contacts = ember_session_overlay_extras(state, false) as u32;
            if note_ember_verified_contacts(
                &mut state.ember_verified_highwater,
                diag.ember_dht_verified_contacts,
            ) {
                state.ember_verified_highwater_dirty = true;
            }
            diag.ember_dht_verified_highwater_today = state.ember_verified_highwater.daily;
            diag.ember_dht_verified_highwater = state.ember_verified_highwater.alltime;
            diag.ember_dht_estimated_nodes = state
                .ember_dht
                .routing()
                .estimated_network_size()
                .unwrap_or(0)
                .min(u32::MAX as u64) as u32;
            // Before the backlog, as the republish pass reads them: what is
            // due depends on whether the storer is selective now.
            state.ember_dht.refresh_selective_storer();
            let store_totals = ember_store_totals(state);
            diag.ember_dht_republish_backlog = store_totals.republish_due.min(u32::MAX as usize) as u32;
            diag.ember_dht_replication_paused = ember_storer_republish_paused(state);
            let (reach_open, reach_firewalled, reach_unknown) = state.ember_dht.reach_census();
            diag.ember_dht_contacts_reach_open = reach_open.min(u32::MAX as usize) as u32;
            diag.ember_dht_contacts_reach_firewalled = reach_firewalled.min(u32::MAX as usize) as u32;
            diag.ember_dht_contacts_reach_unknown = reach_unknown.min(u32::MAX as usize) as u32;
            diag.ember_dht_seconds_since_inbound = state.ember_last_inbound.map(|at| {
                chrono::Utc::now()
                    .timestamp()
                    .saturating_sub(at)
                    .clamp(0, u32::MAX as i64) as u32
            });
            diag.ember_dht_active_searches = state.ember_search.active_count() as u32;
            diag.ember_dht_published_files = state.ember_published_sources.len() as u32;
            diag.ember_dht_publishable_files = ember_publishable_total(state, local_index, known_files).await;
            diag.ember_dht_stored_keys = store_totals.keys as u32;
            diag.ember_dht_stored_records = store_totals.records as u32;
            diag.ember_dht_stored_for_others_keys = store_totals.foreign_keys as u32;
            diag.ember_dht_stored_for_others_records = store_totals.foreign_records as u32;
            let (store_bytes, store_byte_limit) = state.ember_dht.store_byte_usage();
            diag.ember_dht_store_bytes = store_bytes as u64;
            diag.ember_dht_store_byte_limit = store_byte_limit as u64;
            // Both publish paths: single-record operations (proxy-store
            // forwarding, the manual command) plus batches awaiting an ack.
            // Reading only the former showed zero while the batch publisher
            // was doing all the work.
            diag.ember_dht_active_publishes = (state.ember_publish.active_count()
                + state.ember_batch_publish.in_flight.len())
                as u32;
            diag.ember_dht_avg_replication = if diag.ember_dht_publishes_completed > 0 {
                (diag.ember_dht_replication_sum / diag.ember_dht_publishes_completed as u64) as u32
            } else {
                0
            };
            diag.ember_dht_observed_addr = state
                .ember_observed_votes
                .confirmed()
                .map(|a| a.to_string())
                .unwrap_or_default();
            {
                let fs = state.friend_xfer_stats;
                diag.friend_xfer_connect_back_requested = fs.connect_back_requested;
                diag.friend_xfer_punch_requested = fs.punch_requested;
                diag.friend_xfer_accepted = fs.accepted;
                diag.friend_xfer_declined = fs.declined;
                diag.friend_xfer_connected = fs.connected;
                diag.friend_xfer_timed_out = fs.timed_out;
                diag.friend_xfer_inbound_accepted = fs.inbound_accepted;
                diag.friend_xfer_inbound_declined = fs.inbound_declined;
            }
            if let Some(ref broker) = state.connection_broker {
                let bs = broker.stats();
                diag.broker_relay_attempts = bs.relay_attempts;
                diag.broker_relay_successes = bs.relay_successes;
                diag.broker_relay_failures = bs.relay_failures;
                diag.broker_active_attempts = broker.active_attempts() as u32;
                diag.broker_relay_candidates = broker.usable_relay_count() as u32;
                diag.broker_oldest_attempt_age_secs = broker.oldest_attempt_age_secs().unwrap_or(0);
            }
            {
                let rm = state.relay_manager.lock().await;
                diag.relay_sessions_active = rm.active_count() as u32;
                diag.relay_sessions_max = rm.session_limit() as u32;
                diag.relay_bytes_relayed = rm.total_bytes_relayed();
            }
            let _ = tx.send(diag);
        }

        #[cfg(debug_assertions)]
        NetworkCommand::SendEmberPing {
            addr,
            peer_pubkey,
            tx,
        } => {
            // Feature gate: refuse here so the harness gets a clear
            // "feature off" string instead of a silent timeout.
            if !settings.ember_native_enabled {
                let _ = tx.send(Err("Ember-native transport is disabled".to_string()));
                return;
            }

            // Resolve the peer's Noise pubkey: prefer an explicit
            // value from the caller, otherwise fall back to the cache
            // populated from KAD source publishes carrying
            // `EMBER_NOISE_PUB_TAG`. A cache miss is surfaced as a
            // clear error so the harness can distinguish "we have no
            // key for this peer" from "Noise handshake failed".
            let resolved_pubkey = match peer_pubkey {
                Some(k) => k,
                None => match (addr.ip(), addr.port()) {
                    (std::net::IpAddr::V4(v4), port) => {
                        match lookup_ember_noise_key(&state.ember_noise_keys, v4, port) {
                            Some(k) => k,
                            None => {
                                let _ = tx.send(Err(format!(
                                    "No cached Ember Noise pubkey for {addr}; \
                                     pass peer_pubkey_hex explicitly or wait for \
                                     a KAD source publish to populate the cache"
                                )));
                                return;
                            }
                        }
                    }
                    _ => {
                        let _ = tx.send(Err(
                            "Noise pubkey lookup is IPv4-only — pass peer_pubkey_hex explicitly"
                                .into(),
                        ));
                        return;
                    }
                },
            };

            // Bound the pending map. A stuck peer (no Pong reply) keeps
            // an entry around until `cleanup` reaps the session, but
            // each entry is small and the cap prevents a misbehaving
            // peer or a chatty harness from growing the map unboundedly.
            if state.ember_pending_pings.len() >= MAX_EMBER_PENDING_PINGS {
                let _ = tx.send(Err(format!(
                    "Too many in-flight Ember pings ({})",
                    state.ember_pending_pings.len()
                )));
                return;
            }

            // Cryptographically random nonce so two harness operators
            // probing the same peer do not collide on a sequential
            // counter (and so the entry cannot be predicted by a
            // third party watching the wire).
            let nonce: u64 = rand::random();

            let payload = ember::transport::EmberControlMessage::Ping { nonce }.encode();

            let mut sent_on_wire = false;
            match state
                .ember_transport
                .prepare_outgoing(addr, Some(&resolved_pubkey), &payload)
            {
                ember::transport::OutgoingResult::Ready { packet }
                | ember::transport::OutgoingResult::HandshakeStarted { packet } => {
                    if let Err(e) =
                        send_ember_udp(socket, &packet, addr, &state.ember_dht_overhead).await
                    {
                        let _ = tx.send(Err(format!("send_to({addr}) failed: {e}")));
                        return;
                    }
                    sent_on_wire = true;
                }
                ember::transport::OutgoingResult::Queued => {
                    // Message queued behind an in-progress handshake;
                    // it'll be flushed when the handshake completes,
                    // and the matching Pong will resolve the oneshot
                    // exactly the same way as the Ready path.
                }
                ember::transport::OutgoingResult::Error(err) => {
                    let _ = tx.send(Err(format!("Ember transport error: {err}")));
                    return;
                }
            }

            if sent_on_wire {
                state.ember_diagnostics.ember_pings_sent =
                    state.ember_diagnostics.ember_pings_sent.saturating_add(1);
            }

            let (pong_tx, pong_rx) = oneshot::channel();
            state
                .ember_pending_pings
                .insert(nonce, (std::time::Instant::now(), pong_tx));

            let _ = tx.send(Ok(EmberPingPending { pong_rx }));
        }

        #[cfg(debug_assertions)]
        NetworkCommand::AddEmberDhtContact {
            addr,
            ed25519_pub,
            noise_pub,
            tx,
        } => {
            // Derive the node ID from the supplied Ed25519 key so the
            // contact is self-consistent (`node_id == BLAKE3(pub)[..16]`)
            // exactly like one learned from a signed frame. A key that
            // isn't a valid curve point is rejected outright.
            let node_id = match ember::crypto::verifying_key_from_bytes(&ed25519_pub) {
                Some(vk) => ember::dht::EmberNodeId(ember::crypto::node_id_from_public_key(&vk)),
                None => {
                    let _ = tx.send(Err("Invalid Ed25519 public key".to_string()));
                    return;
                }
            };
            let contact = ember::dht::EmberContact {
                node_id,
                addr,
                noise_pub,
                ed25519_pub,
                last_seen: chrono::Utc::now().timestamp(),
                failed_queries: 0,
            };
            if state.ember_dht.add_contact(contact) {
                let _ = tx.send(Ok(()));
            } else {
                let _ = tx.send(Err(
                    "Contact not added (it is our own ID, hit a subnet-diversity limit, or its bucket is full)"
                        .to_string(),
                ));
            }
        }

        NetworkCommand::GetEmberDhtContacts { tx } => {
            let local_id = state.ember_dht.local_id();
            let mut seen: HashSet<[u8; 16]> = HashSet::new();
            let mut contacts: Vec<EmberDhtContactInfo> = Vec::new();
            // Replacement-cache entries too, so the rows add up to the headline
            // contact count, which counts them (`ember_dht_ui_contact_counts`).
            for c in state
                .ember_dht
                .contacts()
                .into_iter()
                .chain(state.ember_dht.cached_contacts())
            {
                if !seen.insert(c.node_id.0) {
                    continue;
                }
                let mut info = ember_dht_contact_info(&c, local_id);
                info.addr.clear();
                info.noise_pub.clear();
                info.ed25519_pub.clear();
                contacts.push(info);
            }
            // Firsthand session peers the public table refused (LAN while
            // `block_private_ips` is on). The gauges already count them as
            // verified; omitting them here left the contact table empty on a
            // LAN island that the status bar called connected.
            for c in state.ember_session_dht_contacts.values() {
                if !seen.insert(c.node_id.0) {
                    continue;
                }
                let mut info = ember_dht_contact_info(c, local_id);
                info.addr.clear();
                info.noise_pub.clear();
                info.ed25519_pub.clear();
                contacts.push(info);
            }
            let _ = tx.send(contacts);
        }

        NetworkCommand::GetEmberDhtSearches { tx } => {
            let searches = state
                .ember_search
                .snapshot()
                .into_iter()
                .map(|s| EmberDhtSearchInfo {
                    id: s.id,
                    search_type: s.search_type,
                    target: s.target,
                    keyword_count: s.keyword_count,
                    results: s.results,
                    queried: s.queried,
                    in_flight: s.in_flight,
                    responded: s.responded,
                    pending: s.pending,
                    complete: s.complete,
                    age_secs: s.started_at_secs,
                })
                .collect();
            let _ = tx.send(searches);
        }

        NetworkCommand::GetEmberDhtStore { tx } => {
            const MAX_STORE_ROWS: usize = 500;
            let entries = state
                .ember_dht
                .store_entries(MAX_STORE_ROWS)
                .into_iter()
                .map(|e| EmberDhtStoreInfo {
                    key: hex::encode(e.key),
                    record_count: e.record_count,
                    keyword_records: e.keyword_records,
                    source_records: e.source_records,
                })
                .collect();
            let _ = tx.send(entries);
        }

        #[cfg(debug_assertions)]
        NetworkCommand::SendEmberDhtPing {
            addr,
            peer_pubkey,
            tx,
        } => {
            // Same feature gate and Noise-key resolution as
            // SendEmberPing, but the frame is a signed DHT PING — so a
            // successful round trip also seeds both routing tables.
            if !settings.ember_native_enabled {
                let _ = tx.send(Err("Ember-native transport is disabled".to_string()));
                return;
            }

            let resolved_pubkey = match peer_pubkey {
                Some(k) => k,
                None => match (addr.ip(), addr.port()) {
                    (std::net::IpAddr::V4(v4), port) => {
                        match lookup_ember_noise_key(&state.ember_noise_keys, v4, port) {
                            Some(k) => k,
                            None => {
                                let _ = tx.send(Err(format!(
                                    "No cached Ember Noise pubkey for {addr}; \
                                     pass peer_pubkey_hex explicitly or wait for \
                                     a KAD source publish to populate the cache"
                                )));
                                return;
                            }
                        }
                    }
                    _ => {
                        let _ = tx.send(Err(
                            "Noise pubkey lookup is IPv4-only — pass peer_pubkey_hex explicitly"
                                .into(),
                        ));
                        return;
                    }
                },
            };

            if state.ember_dht_pending_pings.len() >= MAX_EMBER_PENDING_PINGS {
                let _ = tx.send(Err(format!(
                    "Too many in-flight Ember DHT pings ({})",
                    state.ember_dht_pending_pings.len()
                )));
                return;
            }

            let (request_id, frame) = state.ember_dht.build_ping();

            let mut sent_on_wire = false;
            match state
                .ember_transport
                .prepare_outgoing(addr, Some(&resolved_pubkey), &frame)
            {
                ember::transport::OutgoingResult::Ready { packet }
                | ember::transport::OutgoingResult::HandshakeStarted { packet } => {
                    if let Err(e) =
                        send_ember_udp(socket, &packet, addr, &state.ember_dht_overhead).await
                    {
                        let _ = tx.send(Err(format!("send_to({addr}) failed: {e}")));
                        return;
                    }
                    sent_on_wire = true;
                }
                ember::transport::OutgoingResult::Queued => {}
                ember::transport::OutgoingResult::Error(err) => {
                    let _ = tx.send(Err(format!("Ember transport error: {err}")));
                    return;
                }
            }

            if sent_on_wire {
                state.ember_diagnostics.ember_dht_pings_sent = state
                    .ember_diagnostics
                    .ember_dht_pings_sent
                    .saturating_add(1);
            }

            let (pong_tx, pong_rx) = oneshot::channel();
            state
                .ember_dht_pending_pings
                .insert(request_id, (std::time::Instant::now(), addr, pong_tx));

            let _ = tx.send(Ok(EmberPingPending { pong_rx }));
        }

        #[cfg(debug_assertions)]
        NetworkCommand::SendEmberDhtFindNode {
            addr,
            peer_pubkey,
            target,
            tx,
        } => {
            // Single-hop FIND_NODE: ask one peer for the k contacts it
            // knows closest to `target`, and hand the answer back to the
            // dev panel. Same feature gate and Noise-key resolution as
            // SendEmberDhtPing; the iterative multi-hop driver is a later
            // slice that loops this primitive.
            if !settings.ember_native_enabled {
                let _ = tx.send(Err("Ember-native transport is disabled".to_string()));
                return;
            }

            let resolved_pubkey = match peer_pubkey {
                Some(k) => k,
                None => match (addr.ip(), addr.port()) {
                    (std::net::IpAddr::V4(v4), port) => {
                        match lookup_ember_noise_key(&state.ember_noise_keys, v4, port) {
                            Some(k) => k,
                            None => {
                                let _ = tx.send(Err(format!(
                                    "No cached Ember Noise pubkey for {addr}; \
                                     pass peer_pubkey_hex explicitly or wait for \
                                     a KAD source publish to populate the cache"
                                )));
                                return;
                            }
                        }
                    }
                    _ => {
                        let _ = tx.send(Err(
                            "Noise pubkey lookup is IPv4-only — pass peer_pubkey_hex explicitly"
                                .into(),
                        ));
                        return;
                    }
                },
            };

            if state.ember_dht_pending_finds.len() >= MAX_EMBER_PENDING_PINGS {
                let _ = tx.send(Err(format!(
                    "Too many in-flight Ember DHT finds ({})",
                    state.ember_dht_pending_finds.len()
                )));
                return;
            }

            // A blank target means "show me whatever this peer knows" —
            // a random ID exercises the closest-set logic without caring
            // where it lands in the keyspace.
            let target = ember::dht::EmberNodeId(target.unwrap_or_else(rand::random));
            let (request_id, frame) = state.ember_dht.build_find_node(target);

            let mut sent_on_wire = false;
            match state
                .ember_transport
                .prepare_outgoing(addr, Some(&resolved_pubkey), &frame)
            {
                ember::transport::OutgoingResult::Ready { packet }
                | ember::transport::OutgoingResult::HandshakeStarted { packet } => {
                    if let Err(e) =
                        send_ember_udp(socket, &packet, addr, &state.ember_dht_overhead).await
                    {
                        let _ = tx.send(Err(format!("send_to({addr}) failed: {e}")));
                        return;
                    }
                    sent_on_wire = true;
                }
                ember::transport::OutgoingResult::Queued => {}
                ember::transport::OutgoingResult::Error(err) => {
                    let _ = tx.send(Err(format!("Ember transport error: {err}")));
                    return;
                }
            }

            if sent_on_wire {
                state.ember_diagnostics.ember_dht_find_nodes_sent = state
                    .ember_diagnostics
                    .ember_dht_find_nodes_sent
                    .saturating_add(1);
            }

            let (contacts_tx, contacts_rx) = oneshot::channel();
            state
                .ember_dht_pending_finds
                .insert(request_id, (std::time::Instant::now(), addr, contacts_tx));

            let _ = tx.send(Ok(EmberDhtFindPending { contacts_rx }));
        }

        #[cfg(debug_assertions)]
        NetworkCommand::SendEmberDhtIterativeFindNode { target, tx } => {
            // Start a multi-hop lookup and let the driver fan out
            // FIND_NODE rounds across the closest contacts it learns.
            if !settings.ember_native_enabled {
                let _ = tx.send(Err("Ember-native transport is disabled".to_string()));
                return;
            }

            let target = ember::dht::EmberNodeId(target.unwrap_or_else(rand::random));
            let search_id = match start_ember_find_node(state, target) {
                Some(id) => id,
                None => {
                    let _ = tx.send(Err(format!(
                        "Too many active Ember DHT searches ({})",
                        state.ember_search.active_count()
                    )));
                    return;
                }
            };

            let (contacts_tx, contacts_rx) = oneshot::channel();
            state
                .ember_dht_pending_lookups
                .insert(search_id, contacts_tx);
            let _ = tx.send(Ok(EmberDhtLookupPending { contacts_rx }));

            // Kick off the first round (and resolve immediately if the
            // routing table had nothing to seed the shortlist with).
            drive_ember_search(socket, state, search_id).await;
        }

        #[cfg(debug_assertions)]
        NetworkCommand::PublishEmberKeyword {
            keyword,
            file_name,
            file_size,
            file_hash,
            tx,
        } => {
            if !settings.ember_native_enabled {
                let _ = tx.send(Err("Ember-native transport is disabled".to_string()));
                return;
            }

            // Prefer the content BLAKE3 from the shared library when this
            // file_hash is one of ours; otherwise leave zeros (dev/random hash).
            let ember_file_hash = {
                let hash_hex = hex::encode(file_hash);
                let idx = local_index.read().await;
                idx.get_by_hash(&hash_hex)
                    .map(|f| parse_ember_file_hash(&f.ember_file_hash))
                    .unwrap_or([0u8; 32])
            };
            let record = state.ember_dht.build_keyword_record(
                &keyword,
                file_hash,
                ember_file_hash,
                file_size,
                &file_name,
            );
            let key = record.keyword_hash;
            let key_hex = hex::encode(key);
            let targets = ember_overlay_publish_targets(state, key);

            let publish_id = match state.ember_publish.start_publish_to(record, targets) {
                Some(id) => id,
                None => {
                    let _ = tx.send(Err(format!(
                        "Too many active Ember DHT publishes ({})",
                        state.ember_publish.active_count()
                    )));
                    return;
                }
            };

            let (result_tx, result_rx) = oneshot::channel();
            state
                .ember_dht_pending_publishes
                .insert(publish_id, result_tx);
            let _ = tx.send(Ok(EmberPublishPending {
                key: key_hex,
                result_rx,
            }));

            // Fan out the STOREs (and resolve immediately if the routing
            // table had no targets to store on).
            drive_ember_publish(socket, state, publish_id).await;
        }

        #[cfg(debug_assertions)]
        NetworkCommand::FindEmberValue { keyword, tx } => {
            if !settings.ember_native_enabled {
                let _ = tx.send(Err("Ember-native transport is disabled".to_string()));
                return;
            }

            let hashed = ember::dht::search::compute_keyword_hashes(&keyword);
            let Some((primary_hash, _)) = hashed.first() else {
                let _ = tx.send(Err("Keyword is empty".to_string()));
                return;
            };
            let extras: Vec<[u8; 16]> = hashed.iter().skip(1).map(|(h, _)| *h).collect();
            let primary = ember::dht::EmberNodeId(*primary_hash);
            let search_id = match state.ember_search.start_find_value(
                primary,
                extras.clone(),
                state.ember_dht.routing(),
            ) {
                Some(id) => id,
                None => {
                    let _ = tx.send(Err(format!(
                        "Too many active Ember DHT searches ({})",
                        state.ember_search.active_count()
                    )));
                    return;
                }
            };

            seed_ember_local_records(state, search_id, primary_hash, &extras);
            seed_ember_session_search_contacts(state, search_id);

            let (answer_tx, answer_rx) = oneshot::channel();
            state
                .ember_dht_pending_value_lookups
                .insert(search_id, answer_tx);
            let _ = tx.send(Ok(EmberValueLookupPending { search_id, answer_rx }));

            // Kick off the first round (and resolve immediately if the
            // routing table had nothing to seed the shortlist with).
            drive_ember_search(socket, state, search_id).await;
        }

        NetworkCommand::PublishEmberRecord { record, tx } => {
            // An owner's edit or ban. The command has told them it is done, so
            // one that does not go is retried as the owner loop's own are,
            // rather than waiting hours for the next republish.
            let snapshot_of = owner_snapshot_room(&record);
            if !settings.ember_native_enabled {
                if let Some(channel_id) = snapshot_of {
                    bring_owner_snapshot_forward(state, channel_id);
                }
                let _ = tx.send(Err("Ember-native transport is disabled".to_string()));
                return;
            }
            #[cfg(debug_assertions)]
            let key_hex = hex::encode(record.keyword_hash);
            let publish_id = match start_own_channel_publish(state, *record) {
                Some(id) => id,
                None => {
                    if let Some(channel_id) = snapshot_of {
                        bring_owner_snapshot_forward(state, channel_id);
                    }
                    let _ = tx.send(Err(format!(
                        "Too many active Ember DHT publishes ({})",
                        state.ember_publish.active_count()
                    )));
                    return;
                }
            };
            // Before the drive below, which can end the publish.
            if let Some(channel_id) = snapshot_of {
                state.owner_snapshot_publishes.insert(publish_id, channel_id);
            }
            let (result_tx, result_rx) = oneshot::channel();
            state
                .ember_dht_pending_publishes
                .insert(publish_id, result_tx);
            let _ = tx.send(Ok(EmberPublishPending {
                #[cfg(debug_assertions)]
                key: key_hex,
                result_rx,
            }));
            drive_ember_publish(socket, state, publish_id).await;
        }

        NetworkCommand::FindEmberKeys { keys, publisher, lookup, for_user, tx } => {
            if !settings.ember_native_enabled {
                let _ = tx.send(Err("Ember-native transport is disabled".to_string()));
                return;
            }
            if keys.is_empty() {
                let _ = tx.send(Err("No DHT keys".to_string()));
                return;
            }
            let cap = ember::dht::messages::MAX_FIND_VALUE_KEYS;
            let keys: Vec<[u8; 16]> = keys.into_iter().take(cap).collect();
            let primary_hash = keys[0];
            let extras: Vec<[u8; 16]> = keys.iter().skip(1).copied().collect();
            let primary = ember::dht::EmberNodeId(primary_hash);
            // Background pool, not the user reserve, unless the user is waiting
            // on it. Channel Discover and the other raw-key gathers behind this
            // command retry on their own ticks, so a refusal costs them a few
            // seconds; a keyword search has no second chance, and nor has a
            // feed's "Check now". Taking the reserve here is what made the
            // user's Ember leg disappear while automatic work filled the pool,
            // so the last few slots stay a keyword search's either way.
            let routing = state.ember_dht.routing();
            let started = if for_user {
                state.ember_search.start_feeding_find_value(primary, extras.clone(), routing)
            } else {
                state.ember_search.start_background_find_value(primary, extras.clone(), routing)
            };
            let search_id = match started {
                Some(id) => id,
                None => {
                    let _ = tx.send(Err(format!(
                        "Too many active Ember DHT searches ({})",
                        state.ember_search.active_count()
                    )));
                    return;
                }
            };
            if let Some(search) = state.ember_search.get_mut(search_id) {
                search.mark_raw_lookup(lookup);
                if let Some(publisher) = publisher {
                    search.set_record_filter(ember::dht::search::published_by(publisher));
                }
            }
            seed_ember_local_records(state, search_id, &primary_hash, &extras);
            seed_ember_session_search_contacts(state, search_id);
            let (answer_tx, answer_rx) = oneshot::channel();
            state
                .ember_dht_pending_value_lookups
                .insert(search_id, answer_tx);
            let _ = tx.send(Ok(EmberValueLookupPending { search_id, answer_rx }));
            drive_ember_search(socket, state, search_id).await;
        }

        NetworkCommand::CancelEmberSearch { search_id } => {
            // The Tauri waiter is out of time. Drop the slot rather than let
            // FIND_VALUE run to SEARCH_TIMEOUT_SECS (60s) after one of its own
            // few seconds. A waiter still listening is handed what was gathered.
            //
            // Same teardown as the expiry backstop. Releasing the slot without
            // releasing everything else keyed by this id let `alloc_id` hand the
            // id straight to another walk, which then delivered its records into
            // the abandoned caller's map.
            release_ember_search_state(state, app_handle, search_id);
        }

        NetworkCommand::FanoutChannelGossip { body } => {
            if !settings.ember_native_enabled {
                return;
            }
            if let Some(gossip) = ember::channel::ChannelGossip::decode(&body) {
                remember_originated_gossip(state, &gossip);
            }
            fanout_channel_gossip_body(socket, state, db, body, None).await;
        }

        NetworkCommand::FanoutChannelChat { bodies } => {
            if !settings.ember_native_enabled {
                return;
            }
            for body in bodies {
                if let Some(gossip) = ember::channel::ChannelGossip::decode(&body) {
                    remember_originated_gossip(state, &gossip);
                }
                fanout_channel_gossip_body(socket, state, db, body, None).await;
            }
        }

        NetworkCommand::PushFeedHead { blob } => {
            let friends: Vec<[u8; 16]> = state.ember_sessions.read().await.keys().copied().collect();
            let seed = state.local_ed25519_seed;
            for friend in friends {
                let _ = send_encrypted_chat_ext(
                    &state.ember_sessions,
                    &seed,
                    friend,
                    ed2k::messages::EMBER_EXT_FEED_HEAD,
                    &blob,
                )
                .await;
            }
        }

        NetworkCommand::SendRoomDm { channel_id, member, payload } => {
            if !settings.ember_native_enabled {
                return;
            }
            super::room_dm::send_private_frame(socket, state, db, channel_id, member, &payload).await;
        }

        NetworkCommand::SendChannelTyping { channel_id, typing } => {
            if !settings.ember_native_enabled {
                return;
            }
            send_channel_typing(socket, state, db, channel_id, typing).await;
        }

        NetworkCommand::RefreshChannelMembers { channel_id } => {
            state.channel_roster_cache = None;
            state.channel_view_cache.remove(&channel_id);
            if !settings.ember_native_enabled || db.chat_locked() {
                return;
            }
            let channel_id_hex = hex::encode(channel_id);
            let Ok(Some(ch)) = db.get_channel(&channel_id_hex) else {
                return;
            };
            let now = chrono::Utc::now().timestamp();
            state.channel_presence_empty_looks.remove(&channel_id);
            start_channel_presence_fetch(socket, state, db, &ch, channel_id, now).await;
        }

        NetworkCommand::RefreshChannelOwnerRecords { channel_id } => {
            refresh_channel_owner_records_now(socket, state, db, settings, channel_id).await;
        }

        NetworkCommand::ChannelKeysChanged { channel_id } => {
            state.channel_roster_cache = None;
            state.channel_view_cache.remove(&channel_id);
            state.channel_epoch_fetch_at.remove(&channel_id);
            state.channel_presence_empty_looks.remove(&channel_id);
            let _ = app_handle.emit(
                "ember:channel-moderation",
                serde_json::json!({ "channel_id": hex::encode(channel_id) }),
            );
        }

        NetworkCommand::PublishOwnedChannelSettings => {
            maybe_publish_channel_settings(socket, state, db, settings).await;
        }

        NetworkCommand::HandOutChannelKeyRecords { channel_id, epoch, records } => {
            queue_urgent_epoch_records(state, channel_id, epoch, records);
            if settings.ember_native_enabled {
                drain_channel_epoch_handouts(socket, state, db).await;
            }
        }

        NetworkCommand::AnnounceChannelPresence {
            channel_id,
            departed,
            done,
        } => {
            state.channel_roster_cache = None;
            state.channel_view_cache.remove(&channel_id);
            if !settings.ember_native_enabled || db.chat_locked() {
                return;
            }
            let now = chrono::Utc::now().timestamp();
            // Its leave notice is owed as well, and goes on the next tick.
            state.channel_departures_now |= departed;
            flood_channel_presence_beacon(socket, state, db, channel_id, departed, now).await;
            if let Some(done) = done {
                let _ = done.send(());
            }
        }

        NetworkCommand::SetChannelFocus { channel_id } => {
            if let Some(cid) = channel_id {
                state.channel_roster_cache = None;
                state.channel_view_cache.remove(&cid);
            }
            if state.channel_focused == channel_id {
                return;
            }
            state.channel_focused = channel_id;
            // Walk it now rather than at the next gate. Opening a room is the
            // moment its roster is most likely to be wrong and the only moment
            // anyone is looking, so making them wait even the focused interval
            // for the first refresh would waste the part that matters.
            let Some(channel_id) = channel_id else {
                return;
            };
            state.channel_presence_empty_looks.remove(&channel_id);
            // Drop this room's catch-up stamps so the next history-sync tick
            // asks again. Opening a fifth room used to wait out the 5-minute
            // gate while looking empty. Only stamps past the focus interval
            // go — see `CHANNEL_HISTORY_FOCUS_RESYNC_SECS` for why re-asking
            // on every switch would get the honest catch-up refused.
            let focus_gate = std::time::Duration::from_secs(
                ember::channel::CHANNEL_HISTORY_FOCUS_RESYNC_SECS,
            );
            let focus_now = std::time::Instant::now();
            state.channel_history_sync_at.retain(|(cid, _), at| {
                *cid != channel_id || focus_now.saturating_duration_since(*at) < focus_gate
            });
            // A dropped stamp's watermark is meaningless on its own: the next
            // ask records a fresh one, and leaving the old value behind would
            // let a stale frontier decide the walk interval.
            state
                .channel_history_sync_mark
                .retain(|key, _| state.channel_history_sync_at.contains_key(key));
            if !settings.ember_native_enabled || db.chat_locked() {
                return;
            }
            let Ok(Some(ch)) = db.get_channel(&hex::encode(channel_id)) else {
                return;
            };
            let now = chrono::Utc::now().timestamp();
            start_channel_presence_fetch(socket, state, db, &ch, channel_id, now).await;
        }

        NetworkCommand::OfferChannelTransfer {
            channel_id,
            peer,
            xfer_id,
            path,
            name,
            size,
            root,
            stamp,
            tx,
        } => {
            if !settings.ember_native_enabled {
                let _ = tx.send(Err(coded(
                    "channels_ember_disabled",
                    "Channels require the Ember Network to be on",
                )));
                return;
            }
            let offer = OutgoingXferOffer { channel_id, peer, xfer_id, path, name, size, root, stamp };
            let _ = start_xfer_offer(socket, state, db, app_handle, offer, tx).await;
        }

        NetworkCommand::RespondChannelTransfer {
            xfer_id,
            accept,
            download_folder,
            tx,
        } => {
            // Read rather than remove: if the disk work below fails, the offer
            // has to stay answerable. Consuming it first left the user with an
            // error, no way to retry or decline, and a sender still waiting.
            let Some(offer) = state.xfer_pending.get(&xfer_id) else {
                let _ = tx.send(Err(coded(
                    "channels_xfer_not_found",
                    "That transfer is no longer waiting",
                )));
                return;
            };
            let offer = ember::xfer::PendingOffer {
                channel_id: offer.channel_id,
                peer: offer.peer,
                key: offer.key,
                name: offer.name.clone(),
                size: offer.size,
                root: offer.root,
                received_at: offer.received_at,
            };
            if accept {
                begin_xfer_accept(state, db, app_handle, xfer_id, offer, download_folder, tx);
            } else {
                answer_xfer_offer(socket, state, db, app_handle, xfer_id, offer, false, tx).await;
            }
        }

        NetworkCommand::CancelChannelTransfer { xfer_id, tx } => {
            // A fetch from a room library still waiting for its offer.
            if super::room_library::cancel_pull(state, app_handle, &xfer_id) {
                let _ = tx.send(Ok(()));
                return;
            }
            let me = state.local_ed25519_pubkey;
            #[allow(clippy::type_complexity)]
            let mut target: Option<(
                [u8; 16],
                [u8; 32],
                [u8; 32],
                String,
                u64,
                &'static str,
            )> = None;
            if let Some(offer) = state.xfer_pending.remove(&xfer_id) {
                target = Some((
                    offer.channel_id,
                    offer.peer,
                    offer.key,
                    offer.name,
                    offer.size,
                    "receive",
                ));
            } else if let Some(recv) = state.xfer_recv.remove(&xfer_id) {
                discard_part_file(recv.part_path.clone());
                target = Some((
                    recv.channel_id,
                    recv.peer,
                    recv.key,
                    recv.name,
                    recv.size,
                    "receive",
                ));
            } else if let Some(send) = state.xfer_send.remove(&xfer_id) {
                target = Some((
                    send.channel_id,
                    send.peer,
                    send.key,
                    send.name,
                    send.size,
                    "send",
                ));
            } else if let Some((channel_id, peer, key, name, size)) =
                abandon_xfer_finishing(state, &xfer_id)
            {
                // Every byte is in and it is being verified. The finish sees
                // the mark before it moves the file, or takes it back out.
                target = Some((channel_id, peer, key, name, size, "receive"));
            }
            let Some((channel_id, peer, key, name, size, direction)) = target else {
                let _ = tx.send(Err(coded(
                    "channels_xfer_not_found",
                    "That transfer is no longer running",
                )));
                return;
            };
            let plain = ember::channel::encode_xfer_cancel(
                &key,
                &me,
                &peer,
                &xfer_id,
                ember::channel::XferCancel::User,
            );
            send_xfer_frame(socket, state, db, channel_id, peer, &plain).await;
            // A library offers its file again until it hears back: with this
            // and what went before it lost, that would come up as a prompt.
            if direction == "receive" {
                let no = ember::channel::encode_xfer_reply(
                    &key,
                    &me,
                    &peer,
                    &xfer_id,
                    ember::channel::XferReply::Decline,
                );
                super::channel_xfer::remember_declined_xfer(xfer_id, channel_id, peer, no);
            }
            emit_xfer_update(
                app_handle,
                &xfer_id,
                &channel_id,
                &peer,
                direction,
                &name,
                size,
                0,
                "cancelled",
            );
            let _ = tx.send(Ok(()));
        }

        NetworkCommand::DropChannelTransfers { channel_id, member } => {
            // `delete_owned_channel` tombstones the row and then sends this, so
            // it is the point at which the network task learns a room it may be
            // publishing for is gone. The cached roster still holds the
            // pre-tombstone row, and the owner-publish pass skips only rows
            // whose `deleted` flag it can see — so without this, a destroyed
            // room could be re-STOREd once more, with a 24 h record TTL, inside
            // the cache's TTL. Dropping the snapshot costs one re-read.
            state.channel_roster_cache = None;
            if member.is_none() {
                forget_channel_state(state, db, &channel_id);
            }
            drop_channel_transfers_for(
                state,
                app_handle,
                channel_id,
                member,
                if member.is_some() {
                    "not_allowed"
                } else {
                    "cancelled"
                },
            );
        }

        NetworkCommand::ListChannelTransfers { tx } => {
            let mut out = Vec::new();
            for (xfer_id, offer) in &state.xfer_pending {
                out.push(ChannelTransferSnapshot {
                    xfer_id: hex::encode(xfer_id),
                    channel_id: hex::encode(offer.channel_id),
                    peer_pubkey: hex::encode(offer.peer),
                    direction: "receive".into(),
                    name: offer.name.clone(),
                    size: offer.size,
                    transferred: 0,
                    status: "awaiting".into(),
                    risky: crate::security::is_dangerous_extension(&offer.name),
                });
            }
            for (xfer_id, recv) in &state.xfer_recv {
                out.push(ChannelTransferSnapshot {
                    xfer_id: hex::encode(xfer_id),
                    channel_id: hex::encode(recv.channel_id),
                    peer_pubkey: hex::encode(recv.peer),
                    direction: "receive".into(),
                    name: recv.name.clone(),
                    size: recv.size,
                    transferred: recv.bytes_received(),
                    status: "active".into(),
                    risky: crate::security::is_dangerous_extension(&recv.name),
                });
            }
            for (xfer_id, send) in &state.xfer_send {
                out.push(ChannelTransferSnapshot {
                    xfer_id: hex::encode(xfer_id),
                    channel_id: hex::encode(send.channel_id),
                    peer_pubkey: hex::encode(send.peer),
                    direction: "send".into(),
                    name: send.name.clone(),
                    size: send.size,
                    transferred: send
                        .sent_blocks
                        .saturating_mul(ember::channel::XFER_BLOCK_SIZE as u64)
                        .min(send.size),
                    status: if send.accepted { "active" } else { "offered" }.into(),
                    risky: crate::security::is_dangerous_extension(&send.name),
                });
            }
            out.extend(super::room_library::pull_snapshots(state));
            // emberd's page has no folder to find them in afterwards.
            #[cfg(feature = "server")]
            out.extend(super::channel_xfer::landed_receive_rows());
            let _ = tx.send(out);
        }

        NetworkCommand::AskRoomLibrary {
            channel_id,
            peer,
            request,
            tx,
        } => {
            if !settings.ember_native_enabled {
                let _ = tx.send(Err(coded(
                    "channels_ember_disabled",
                    "Channels require the Ember Network to be on",
                )));
                return;
            }
            super::room_library::ask(socket, state, db, channel_id, peer, request, tx).await;
        }

        NetworkCommand::PullRoomLibraryFile { request, tx } => {
            if !settings.ember_native_enabled {
                let _ = tx.send(Err(coded(
                    "channels_ember_disabled",
                    "Channels require the Ember Network to be on",
                )));
                return;
            }
            let _ = tx.send(super::room_library::queue_pull(state, app_handle, request));
        }

        NetworkCommand::RoomLibraryChanged { channel_id, tx } => {
            super::room_library::library_changed(socket, state, db, app_handle, channel_id).await;
            let _ = tx.send(());
        }

        NetworkCommand::ListRoomLibraries { channel_id, tx } => {
            let _ = tx.send(super::room_library::open_members(state, channel_id));
        }

        #[cfg(debug_assertions)]
        NetworkCommand::RunEmberMaintenance { tx } => {
            if !settings.ember_native_enabled {
                let _ = tx.send(Err("Ember-native transport is disabled".to_string()));
                return;
            }
            // `force = true`: the on-demand command bypasses the staleness
            // gates so a refresh / ping / republish can be observed right
            // away even on a freshly-active table.
            let result = run_ember_maintenance(socket, state, true).await;
            let _ = tx.send(Ok(result));
        }

        NetworkCommand::GetDownloadFileDetails { transfer_id, tx } => {
            let details = download_file_details(state, &transfer_id).await;
            let _ = tx.send(details);
        }
        NetworkCommand::RenameDownload {
            transfer_id,
            file_name,
            tx,
        } => {
            // The control first: it refuses once completion has read the name,
            // and a refused rename must change nothing else.
            let accepted = {
                let mgr = transfer_manager.read().await;
                mgr.get_control(&transfer_id)
                    .is_none_or(|control| control.set_pending_rename(&file_name))
            };
            if !accepted {
                let _ = tx.send(false);
                return;
            }
            if let Some(pd) = state.pending_downloads.get_mut(&transfer_id) {
                pd.file_name = file_name.clone();
            }
            let tracker = state.tracker_registry.lock().get(&transfer_id).cloned();
            if let Some(tracker) = tracker {
                let name = file_name.clone();
                tokio::spawn(async move {
                    let snap = {
                        let mut t = tracker.write().await;
                        t.set_file_name(&name);
                        t.snapshot_for_save()
                    };
                    ed2k::part_tracker::save_snapshot_async(snap).await;
                });
            }
            let _ = tx.send(true);
        }
        NetworkCommand::GetUploadQueueSnapshot { tx } => {
            // Off the network task, as for the Known Clients snapshot below:
            // it scores up to `HARD_UPLOAD_QUEUE_SIZE` rows and the Transfers
            // page polls it.
            let upload_queue = upload_queue.clone();
            let credit_manager = credit_manager.clone();
            let local_index = local_index.clone();
            let transfer_manager = transfer_manager.clone();
            let friend_hashes = friend_hashes.clone();
            let mutual_friend_hashes = mutual_friend_hashes.clone();
            let geoip = geoip.clone();
            tokio::spawn(async move {
                let snap = upload_queue_snapshot(
                    &upload_queue,
                    &credit_manager,
                    &local_index,
                    &transfer_manager,
                    &friend_hashes,
                    &mutual_friend_hashes,
                    &geoip,
                )
                .await;
                let _ = tx.send(snap);
            });
        }

        NetworkCommand::GetKnownClientsSnapshot { tx } => {
            // Built off the network task. The snapshot joins a `spawn_blocking`
            // SQLite read for friend metadata and then walks every persisted
            // credit record — up to `MAX_CREDIT_RECORDS`, 50,000 — and the
            // Known Clients tab polls it every 8 s for as long as it is open,
            // so awaiting it inline was a periodic stall of UDP receive, all
            // the timers and every other IPC request. Each handle is an `Arc`,
            // so the clones are cheap and the task borrows nothing from `state`.
            let credit_manager = credit_manager.clone();
            let friend_hashes = friend_hashes.clone();
            let mutual_friend_hashes = mutual_friend_hashes.clone();
            let upload_queue = upload_queue.clone();
            let geoip = geoip.clone();
            let db = db.clone();
            tokio::spawn(async move {
                let snap = known_clients_snapshot(
                    &credit_manager,
                    &friend_hashes,
                    &mutual_friend_hashes,
                    &upload_queue,
                    &geoip,
                    &db,
                )
                .await;
                let _ = tx.send(snap);
            });
        }

        NetworkCommand::GetKnownClientCounts { tx } => {
            // Off the network task for the same reason as the snapshot above:
            // the record walk is bounded by `MAX_CREDIT_RECORDS`. It is far
            // cheaper per record — an integer test, no allocation — but this
            // is the poll that runs whichever tab is showing, so it is the one
            // that must never be the thing holding up UDP receive.
            let credit_manager = credit_manager.clone();
            let upload_queue = upload_queue.clone();
            tokio::spawn(async move {
                let counts = known_client_counts(&credit_manager, &upload_queue).await;
                let _ = tx.send(counts);
            });
        }

        NetworkCommand::GetAntiLeechSnapshot { tx } => {
            let _ = tx.send(antileech_snapshot(state));
        }

        NetworkCommand::SetAntiLeechPatterns { patterns, tx } => {
            let _ = tx.send(antileech_set_patterns(state, patterns));
        }

        NetworkCommand::SetAntiLeechEnabled { enabled, tx } => {
            let _ = tx.send(antileech_set_enabled(state, enabled));
        }

        NetworkCommand::ResetAntiLeechToDefaults { tx } => {
            let _ = tx.send(antileech_reset_defaults(state));
        }

        NetworkCommand::GetKadContactsSnapshot { tx } => {
            let _ = tx.send(kad_contacts_snapshot(state, state.local_id));
        }

        NetworkCommand::GetKadSearchesSnapshot { tx } => {
            let _ = tx.send(kad_searches_snapshot(state));
        }

        NetworkCommand::CancelKadSearch { id } => {
            // K30: release routing-table in-use refs first (so the
            // contacts can be cleaned up normally) then drop the search.
            let sid = crate::network::kad::search::SearchId(id);
            let rendezvous_target = rendezvous_search_target(state);
            if let Some(removed) = state.search_manager.remove(&sid) {
                // Beyond the in-use refs, a cancelled search can still have
                // pending IPC oneshots (`pending_keyword_searches` /
                // `pending_notes_searches`) and bookkeeping entries
                // (`download_source_searches`, `store_keyword_searches`,
                // `store_source_searches`, `pending_note_publishes`) keyed on
                // this `sid`. Without this, callers of `find_notes`/global
                // search hang until their own IPC timeout instead of
                // resolving immediately, and `active_search_request.kad_pending`
                // can be left stuck set so `search-complete` never fires.
                finalize_removed_searches(
                    state,
                    app_handle,
                    &[sid],
                    &removed.in_use_ids,
                    rendezvous_target,
                );
                info!("KAD search {id} cancelled by user");
            } else {
                debug!("KAD search {id} not found (already completed?) — ignoring cancel");
            }
        }

        NetworkCommand::IsFriendDiscoverable { tx } => {
            let _ = tx.send(state.rendezvous_registered && !state.last_presence_blocked);
        }

        NetworkCommand::IsIdentityOnlineElsewhere { tx } => {
            let _ = tx.send(state.identity_online_elsewhere);
        }

        NetworkCommand::GetOnlineFriends { tx } => {
            let now = chrono::Utc::now().timestamp();
            {
                let sessions = state.ember_sessions.read().await;
                let friends = friend_hashes.read().await;
                for (eh, handle) in sessions.iter() {
                    if handle.is_fresh() && friends.contains(eh) {
                        state.online_friends.entry(*eh).or_insert(now);
                    }
                }
            }
            let online: Vec<String> = state.online_friends.keys().map(hex::encode).collect();
            let _ = tx.send(online);
        }

        NetworkCommand::GetFriendStatuses { tx } => {
            let statuses = state
                .friend_statuses
                .iter()
                .filter(|(eh, _)| state.online_friends.contains_key(*eh))
                .map(|(eh, status)| (hex::encode(eh), *status))
                .collect();
            let _ = tx.send(statuses);
        }

        NetworkCommand::GetIdleAway { tx } => {
            let _ = tx.send(state.idle_away);
        }

        NetworkCommand::FindNotes {
            file_hash,
            file_size,
            request_id,
            tx,
        } => {
            let closest = state
                .routing_table
                .find_closest_prefer_verified(&file_hash, SEARCH_INITIAL_CONTACTS);

            if closest.is_empty() {
                let _ = tx.send(Ok(Vec::new()));
                return;
            }

            let sid = start_kad_search(
                state,
                app_handle,
                file_hash,
                SearchType::FindNotes { file_size },
                closest,
            );
            if sid == SearchId(0) {
                warn!("FindNotes rejected: active search cap reached");
                let _ = tx.send(Err(coded("search_kad_busy", "Too many active KAD searches")));
                return;
            }
            state.pending_notes_searches.insert(sid, (request_id, tx));
        }

        NetworkCommand::FindSources {
            transfer_id,
            file_hash,
            file_size,
            tx,
        } => {
            // The renderer names the transfer and the file separately, and this
            // is the only caller that can make them disagree — the two internal
            // ones derive the hash from the download they are starting. What
            // arrives here decides both which peers get asked and which
            // transfer's source list the answers are written into, so an
            // unmatched pair would attach peers holding one file to a download
            // of another. Refused rather than reconciled: a pair the UI never
            // produces is a bug or a forgery, and neither half is the one to
            // trust.
            {
                let mgr = transfer_manager.read().await;
                if let Some(transfer) = mgr.get_transfer(&transfer_id) {
                    if !transfer
                        .file_hash
                        .eq_ignore_ascii_case(&hex::encode(file_hash))
                    {
                        warn!(
                            "Find sources for {transfer_id} named a different file than the transfer holds; refusing"
                        );
                        let _ = tx.send(crate::types::SourceAskOutcome::default());
                        return;
                    }
                }
            }
            let outcome = ask_networks_for_sources(
                socket,
                state,
                app_handle,
                settings,
                &transfer_id,
                file_hash,
                file_size,
            )
            .await;
            let asked_at = std::time::Instant::now();
            // Stamp the Ember sweep so the ask the user just made counts as
            // this round's ask: without it the periodic sweep sees a file it
            // has not asked about recently and immediately asks again, which
            // on a repeatedly clicked button is how one file talks over every
            // other download's turn. The KAD leg stamped its own clock, and
            // asks KAD only when that clock allows, as eMule has no button
            // that skips it.
            state
                .ember_source_search_state
                .insert(transfer_id.clone(), (asked_at, u32::from(outcome.ember)));
            if outcome.kad {
                if let Some(pd) = state.pending_downloads.get_mut(&transfer_id) {
                    pd.search_count = pd.search_count.max(1);
                    pd.last_search_at = Some(std::time::Instant::now());
                }
            }
            info!(
                "Find sources for {transfer_id}: asked KAD={} Ember={} server={} server UDP={}",
                outcome.kad, outcome.ember, outcome.server, outcome.server_udp
            );
            let _ = tx.send(outcome);
        }

        NetworkCommand::BootstrapContacts { contacts, tx } => {
            // Our own export path (`export_bootstrap_contacts`) caps at 200
            // contacts, but a hand-crafted or third-party-client nodes.dat
            // is only bounded by the download size cap (10-16MB), which
            // could still hold hundreds of thousands of small contact
            // records. Cap injection well above the normal 200-contact norm
            // (to tolerate larger legitimate lists from other clients)
            // without letting a pathological file drive an unbounded burst
            // of routing-table insert work on this single command handler.
            let declared_count = contacts.len();
            if declared_count > MAX_BOOTSTRAP_CONTACTS {
                warn!(
                    "BootstrapContacts: {declared_count} contacts exceeds cap, truncating to {MAX_BOOTSTRAP_CONTACTS}"
                );
            }
            let contacts: Vec<_> = contacts
                .into_iter()
                .take(applied_bootstrap_contact_count(declared_count))
                .filter(|contact| kad_contact_allowed(state, contact.ip))
                .collect();
            // Insert-only: a supplied list is hearsay about contacts we may
            // already know better (`RoutingTable::insert_if_new`).
            let count = count_accepted_bootstrap_contacts(contacts.iter().cloned(), |contact| {
                state.routing_table.insert_if_new(contact)
            });
            let table_size = state.routing_table.len();
            info!(
                "Injected {} bootstrap contacts, routing table now has {} entries",
                count, table_size
            );

            // eMule: GetBootstrapContacts returns at most 20 contacts.
            // Limit bootstrap requests to prevent flooding the event loop.
            let sample_size = count.min(20);
            for contact in contacts.iter().take(sample_size) {
                let addr = SocketAddr::new(contact.ip.into(), contact.udp_port);
                let msg = KadMessage::BootstrapReq;
                if let Ok(packet) = messages::encode_packet(&msg) {
                    if !kad_request_allowed(state, addr, &packet) {
                        continue;
                    }
                    state.flood_protection.track_request(addr, 0x01);
                    let _ = send_raw_kad(socket, state, &packet, addr).await;
                }
            }
            info!("Sent bootstrap requests to {sample_size} contacts (table has {table_size})");
            let _ = tx.send(count);
        }

        NetworkCommand::ReloadIpFilter { path, tx } => {
            // Read and parsed off the loop, up to 128 MiB of it. The live
            // filter stays in place until the new list is swapped in
            // (`on_ip_filter_loaded`), which is also when `tx` is answered;
            // on failure it stays for good.
            request_ipfilter_reload(state, path, tx);
        }

        NetworkCommand::GetIpFilterStats {
            query,
            sort,
            sort_asc,
            offset,
            limit,
            tx,
        } => {
            state.ip_filter.collect_shared_hits(&state.shared_ip_filter);
            let view = state.ip_filter.stats_view();
            tokio::task::spawn_blocking(move || {
                let _ = tx.send(view.query(&query, &sort, sort_asc, offset, limit));
            });
        }

        NetworkCommand::AddIpRange {
            start_ip,
            end_ip,
            description,
        } => {
            if let (Ok(start), Ok(end)) = (start_ip.parse::<Ipv4Addr>(), end_ip.parse::<Ipv4Addr>())
            {
                add_ipfilter_range(state, start, end, description);
                state
                    .ip_filter
                    .update_shared_snapshot(&state.shared_ip_filter);
                state.routing_table.evict_filtered_contacts();
                info!(
                    "Added IP filter range {start_ip} - {end_ip}, total ranges: {}",
                    state.ip_filter.range_count()
                );
                apply_server_ip_filter(
                    state,
                    shared_server_addr,
                    app_handle,
                    settings.filter_servers_by_ip,
                )
                .await;
            }
        }

        NetworkCommand::RemoveIpRange {
            start_ip,
            end_ip,
            tx,
        } => {
            if remove_ipfilter_range(state, &start_ip, &end_ip, tx) {
                state
                    .ip_filter
                    .update_shared_snapshot(&state.shared_ip_filter);
                info!(
                    "Removed IP filter range {start_ip} - {end_ip}, total ranges: {}",
                    state.ip_filter.range_count()
                );
                apply_server_ip_filter(state, shared_server_addr, app_handle, settings.filter_servers_by_ip).await;
            } else {
                debug!("RemoveIpRange: no matching range {start_ip} - {end_ip}, or the list is still loading");
            }
        }

        NetworkCommand::UndoIpRangeEdit { edit, rest, tx } => {
            if !undo_range_edit(state, edit, &rest) {
                let _ = tx.send(false);
                return;
            }
            state
                .ip_filter
                .update_shared_snapshot(&state.shared_ip_filter);
            state.routing_table.evict_filtered_contacts();
            apply_server_ip_filter(state, shared_server_addr, app_handle, settings.filter_servers_by_ip).await;
            let _ = tx.send(true);
        }

        NetworkCommand::SetIpFilterEnabled { enabled } => {
            // Enabling closes the filter until its ranges are known to be in.
            state.ip_filter.set_enabled(enabled);
            // Boot only reads ipfilter.dat when the filter is already
            // enabled, so a session that started disabled has an empty
            // range set. Without loading here, toggling the filter on at
            // runtime would "enable" a filter that blocks nothing but
            // private/special IPs — the persisted ranges would only take
            // effect after a manual re-import or a restart-while-enabled.
            // Keyed on "have we read the file", not "is the list empty". A
            // single manual range added while the filter was off used to make
            // the count non-zero and skip this load entirely, so enabling the
            // filter armed it with essentially nothing.
            //
            // The file is read off the loop; until it is in, or for good if
            // it cannot be read, the filter stays fail-closed.
            let ready = enabled && ensure_ipfilter_loading(state);
            if ready {
                state.ip_filter.mark_ranges_ready();
            }
            state
                .ip_filter
                .update_shared_snapshot(&state.shared_ip_filter);
            if ready {
                state.routing_table.evict_filtered_contacts();
            }
            // Off as well: the servers it blocked are free to use again.
            if ready || !enabled {
                apply_server_ip_filter(
                    state,
                    shared_server_addr,
                    app_handle,
                    settings.filter_servers_by_ip,
                )
                .await;
            }
            info!("IP filter enabled: {enabled}");
        }

        NetworkCommand::SetBlockPrivateIps { block_private } => {
            state.ip_filter.set_block_private(block_private);
            state
                .ip_filter
                .update_shared_snapshot(&state.shared_ip_filter);
            state.routing_table.set_block_private_ips(block_private);
            purge_ember_ip_blocked_peers(state);
            state.ember_dht.set_block_private_ips(block_private);
            apply_server_ip_filter(state, shared_server_addr, app_handle, settings.filter_servers_by_ip).await;
            info!("Block private IPs: {block_private}");
        }

        NetworkCommand::KadConnect => {
            // The node opens `Connecting` and moves only between that and
            // `Connected`, so this finds it on its way or there. A connected
            // node keeps its session; one still connecting bootstraps again.
            if state.stats.status == NetworkStatus::Connected {
                debug!("KAD connect requested while connected; nothing to do");
                return;
            }
            info!("KAD connect requested");
            // Nothing to un-gate for uploads: the listener is taken down only
            // by shutdown, which does not come back.
            state.stats.status = NetworkStatus::Connecting;
            state.self_lookup_done = false;
            state.last_self_lookup = 0;
            state.kad_started_at = crate::network::monotonic_secs();
            state
                .routing_table
                .reset_big_timer_global(chrono::Utc::now().timestamp());
            let _ = app_handle.emit("network-status", NetworkStatus::Connecting);

            // Reload routing table from saved nodes.dat (eMule recreates RoutingZone on Start).
            // Legacy contacts have no verified bit and remain unverified
            // until the normal Hello/ACK flow promotes them.
            let nodes_path = state.data_dir.join("nodes.dat");
            if state.routing_table.is_empty() {
                if nodes_path.exists() {
                    match bootstrap::load_nodes_dat_with_format(&nodes_path) {
                        Ok((saved, _fmt)) => {
                            for c in &saved {
                                state.routing_table.insert(c.clone());
                            }
                            info!("Loaded {} contacts from nodes.dat on connect", saved.len());
                        }
                        Err(e) => warn!("Failed to load nodes.dat on connect: {e}"),
                    }
                }
            }

            let contacts: Vec<KadContact> = state.routing_table.all_contacts().cloned().collect();
            if contacts.is_empty() {
                let default_contacts = bootstrap::default_bootstrap_contacts();
                for c in &default_contacts {
                    state.routing_table.insert(c.clone());
                }
                for contact in &default_contacts {
                    let addr = SocketAddr::new(contact.ip.into(), contact.udp_port);
                    let msg = KadMessage::BootstrapReq;
                    if let Ok(packet) = messages::encode_packet(&msg) {
                        if !kad_request_allowed(state, addr, &packet) {
                            continue;
                        }
                        state.flood_protection.track_request(addr, 0x01);
                        let _ = send_raw_kad(socket, state, &packet, addr).await;
                    }
                }
                info!(
                    "Bootstrapped from {} default contacts",
                    default_contacts.len()
                );
            } else {
                for contact in contacts.iter().take(20) {
                    let addr = SocketAddr::new(contact.ip.into(), contact.udp_port);
                    let msg = KadMessage::BootstrapReq;
                    if let Ok(packet) = messages::encode_packet(&msg) {
                        if !kad_request_allowed(state, addr, &packet) {
                            continue;
                        }
                        state.flood_protection.track_request(addr, 0x01);
                        let _ = send_raw_kad(socket, state, &packet, addr).await;
                    }
                }
                info!(
                    "Sent bootstrap requests to {} existing contacts",
                    contacts.len().min(20)
                );
            }

            // Firewall check is deferred to the periodic bootstrap_timer recheck,
            // which runs once we have verified contacts (table_size >= 10).
            // Sending checks here against stale nodes.dat contacts produces
            // false Firewalled results because those contacts may be offline.
            //
            // eD2K is intentionally not started here — use the Servers page
            // (or Settings → Auto-Connect Server) to join a server.
        }

        NetworkCommand::KadBootstrapIp { ip, port, tx } => {
            info!("KAD bootstrap from IP {ip}:{port}");
            let outcome: Result<String, String> = if !(11..=65535).contains(&port) {
                // eMule's convention is "tcp_port = udp_port - 10".
                // For any UDP port < 11, that produces 0 (or wraps with
                // saturating_sub) — a silently broken contact whose
                // TCP port is unusable. Reject up front with a clear
                // error rather than insert a poison record into the
                // routing table.
                Err(format!(
                    "Invalid UDP port {port} for manual bootstrap (must be ≥ 11 so the implied TCP port = UDP-10 is non-zero)",
                ))
            } else if let Ok(addr_ip) = ip.parse::<Ipv4Addr>() {
                let contact = KadContact {
                    id: KadId::zero(),
                    ip: addr_ip,
                    udp_port: port,
                    tcp_port: port - 10,
                    version: KADEMLIA_VERSION,
                    last_seen: chrono::Utc::now().timestamp(),
                    verified: false,
                    contact_type: CONTACT_TYPE_NEW,
                    udp_key: None,
                    kad_options: 0,
                    created_at: chrono::Utc::now().timestamp(),
                    expires_at: 0,
                    last_type_set: 0,
                    received_hello: false,
                };
                state.routing_table.insert(contact);

                let addr = SocketAddr::new(addr_ip.into(), port);
                let msg = KadMessage::BootstrapReq;
                match messages::encode_packet(&msg) {
                    Ok(packet) if !kad_request_allowed(state, addr, &packet) => Err(format!(
                        "Bootstrap request to {addr} not sent: it was already asked twice in the last minute"
                    )),
                    Ok(packet) => {
                        state.flood_protection.track_request(addr, 0x01);
                        match send_raw_kad(socket, state, &packet, addr).await {
                            Ok(_) => {
                                info!("Sent bootstrap request to {addr}");
                                Ok(format!(
                                    "Bootstrap request sent to {addr} — contacts will appear as they respond"
                                ))
                            }
                            Err(e) => Err(format!("Failed to send bootstrap packet: {e}")),
                        }
                    }
                    Err(e) => Err(format!("Failed to encode bootstrap packet: {e}")),
                }
            } else {
                warn!("Invalid bootstrap IP: {ip}");
                Err(format!("Invalid bootstrap IP: {ip}"))
            };
            let _ = tx.send(outcome);
        }

        NetworkCommand::KadBootstrapContacts { contacts, tx } => {
            // The download and the `nodes.dat` parse already happened on the
            // IPC task (`kad_bootstrap_url`); only these two steps need the
            // network task, and both are cheap. Contacts arrive unproven —
            // K3: a URL-supplied file is an unproven seed list whatever its
            // verified bytes claim, because honouring them would let one
            // pasted link put contacts straight into lookup and publish
            // target selection.
            let contacts: Vec<_> =
                contacts.into_iter().filter(|contact| kad_contact_allowed(state, contact.ip)).collect();
            let count = contacts.len();
            info!("KAD bootstrap from {count} downloaded contact(s)");
            for c in &contacts {
                state.routing_table.insert_if_new(c.clone());
            }
            for contact in contacts.iter().take(20) {
                let addr = SocketAddr::new(contact.ip.into(), contact.udp_port);
                let msg = KadMessage::BootstrapReq;
                if let Ok(packet) = messages::encode_packet(&msg) {
                    if !kad_request_allowed(state, addr, &packet) {
                        continue;
                    }
                    // K17: track outgoing bootstrap requests so the periodic
                    // sweeps do not double-send to the same contact.
                    state.flood_protection.track_request(addr, 0x01);
                    let _ = send_raw_kad(socket, state, &packet, addr).await;
                }
            }
            info!("Loaded {count} contacts from URL, bootstrapping");
            let _ = tx.send(Ok(format!("Loaded {count} contacts from nodes.dat")));
        }

        NetworkCommand::KadBootstrapClients { tx } => {
            info!("KAD bootstrap from connected clients");
            let contacts: Vec<KadContact> = state
                .routing_table
                .all_contacts()
                .filter(|contact| contact.verified && !contact.is_dead())
                .cloned()
                .collect();
            let send_count = contacts.len().min(20);
            let mut actually_sent = 0usize;
            for contact in contacts.iter().take(send_count) {
                let addr = SocketAddr::new(contact.ip.into(), contact.udp_port);
                // K17: the KadBootstrapIp path tracks outgoing bootstrap
                // requests in flood_protection so we don't double-send.
                // This bulk path didn't, meaning a rapid user-triggered
                // rebootstrap could send duplicate BootstrapReqs to the
                // same contact within the flood window — we'd then reject
                // our own replies. Track every send here too.
                let msg = KadMessage::BootstrapReq;
                if let Ok(packet) = messages::encode_packet(&msg) {
                    if !kad_request_allowed(state, addr, &packet) {
                        continue;
                    }
                    state.flood_protection.track_request(addr, 0x01);
                    if send_raw_kad(socket, state, &packet, addr).await.is_ok() {
                        actually_sent += 1;
                    }
                }
            }
            info!("Sent bootstrap requests to {actually_sent}/{send_count} connected contacts");
            let _ = tx.send(if actually_sent > 0 {
                Ok(actually_sent)
            } else {
                Err("No known contacts are available for bootstrap".to_string())
            });
        }

        NetworkCommand::RecheckFirewall { tx } => {
            // Before the check starts, not after: one with nobody to ask still
            // stamps its start, which put off the automatic check for an hour
            // on a node that had only just begun to find contacts.
            const RECHECK_REQUESTS: usize = 4;
            const RECHECK_CANDIDATES: usize = 16;
            let candidates: Vec<KadContact> = state
                .routing_table
                .all_contacts()
                .filter(|contact| contact.verified && !contact.is_dead())
                .take(RECHECK_CANDIDATES)
                .cloned()
                .collect();
            if candidates.is_empty() {
                let _ = tx.send(Err("No verified contacts available for firewall recheck".to_string()));
                return;
            }

            info!("Rechecking firewall status");
            state.firewall_checks_sent = 0;

            state.firewall_checker.start_check();
            clear_external_udp_for_firewall_recheck(state);
            if let Ok(mut probes) = firewall_probe_ips.lock() {
                probes.clear();
            }

            // Only requests that left count, as in the automatic check. A send
            // can be held back by its destination's budget, spent when the
            // automatic check asked the same contact moments ago, so a held
            // one is passed over for the next contact rather than waited on as
            // if it had gone.
            let fw_tcp_port = advertised_tcp_port(state);
            let mut tried = 0usize;
            for contact in &candidates {
                if state.firewall_checks_sent as usize >= RECHECK_REQUESTS {
                    break;
                }
                tried += 1;
                let addr = SocketAddr::new(contact.ip.into(), contact.udp_port);
                let (msg, track_opcode) = if contact.version > KADEMLIA_VERSION6_49ABETA {
                    (
                        KadMessage::Firewalled2Req {
                            tcp_port: fw_tcp_port,
                            user_hash: state.user_hash,
                            connect_options: build_kad_connect_options(state),
                        },
                        0x53u8,
                    )
                } else {
                    (
                        KadMessage::FirewalledReq {
                            tcp_port: fw_tcp_port,
                        },
                        0x50u8,
                    )
                };
                if let Ok(packet) = messages::encode_packet(&msg) {
                    // In the probe set before the request leaves, since the
                    // peer's connect-back races our return from the send; out
                    // again if it never left.
                    let newly_probed = firewall_probe_ips
                        .lock()
                        .is_ok_and(|mut probes| probes.insert(contact.ip));
                    if send_kad_packet(socket, &packet, addr, state, &contact.id).await.is_ok() {
                        state.flood_protection.track_request(addr, track_opcode);
                        state.firewall_checks_sent += 1;
                        state.firewall_checker.record_tcp_request_sent(contact.ip);
                    } else if newly_probed {
                        if let Ok(mut probes) = firewall_probe_ips.lock() {
                            probes.remove(&contact.ip);
                        }
                    }
                }
            }

            let mut pings_sent = 0usize;
            for contact in candidates.iter().skip(tried) {
                if pings_sent >= RECHECK_REQUESTS {
                    break;
                }
                let addr = SocketAddr::new(contact.ip.into(), contact.udp_port);
                let msg = KadMessage::Ping;
                if let Ok(packet) = messages::encode_packet(&msg) {
                    if send_kad_packet(socket, &packet, addr, state, &contact.id).await.is_ok() {
                        state.flood_protection.track_request(addr, 0x60);
                        state.firewall_checker.record_udp_port_probe_sent();
                        pings_sent += 1;
                    }
                }
            }

            // Eagerly dispatch UDP firewall probes (uses previous external port
            // or falls back to settings.udp_port). Pong handler will also retry.
            dispatch_udp_firewall_probe_requests(state, app_handle, settings);

            info!(
                "Sent {} firewall checks and {} ping probes",
                state.firewall_checks_sent,
                pings_sent
            );
            let _ = tx.send(
                if state.firewall_checks_sent > 0 || pings_sent > 0 {
                    Ok((state.firewall_checks_sent as usize) + pings_sent)
                } else {
                    Err("No verified contacts available for firewall recheck".to_string())
                },
            );
        }

        NetworkCommand::UpdateSettings { .. } => {
            // Handled inline in the command dispatch loop (start_network)
            // to allow updating the owned `settings` variable.
        }

        NetworkCommand::ChatMailboxRound => {
            start_chat_mailbox_round(
                state,
                db,
                app_handle,
                settings,
                ed25519_secret_key,
                ed25519_pubkey,
                true,
            );
        }

        NetworkCommand::ConnectToServer { ip, port, tx } => {
            let target = format!("{ip}:{port}");
            let result =
                initiate_server_connect(state, settings, app_handle, shared_server_addr, ip, port)
                    .await
                    .map_err(|reason| match reason {
                        ServerDialRefusal::NotInList => coded(
                            "server_not_in_list",
                            "That server is not in your server list. Add it first.",
                        ),
                        ServerDialRefusal::BlockedByIpFilter => crate::commands::errors::coded_ctx(
                            "server_blocked_by_ip_filter",
                            "That server is blocked by your IP filter",
                            target,
                        ),
                    });
            let _ = tx.send(result);
        }

        NetworkCommand::DisconnectServer => {
            info!("Disconnecting from ed2k server");
            state.server_reconnect_held_by_filter = false;
            state.server_auto_reconnect = false;
            if let Some(handle) = state.pending_server_connect.take() {
                handle.abort();
            }
            handle_server_disconnect(state, shared_server_addr, app_handle, "User disconnected")
                .await;
        }

        NetworkCommand::AddServer { ip, port, name, tx } => {
            use crate::network::ed2k::server_list::{AddServerOutcome, ServerEntry};
            let result = match ip.parse::<std::net::Ipv4Addr>() {
                Err(_) => Err(format!("Invalid server IP: {ip}")),
                Ok(_) if port == 0 => Err("Server port must not be zero".to_string()),
                Ok(_) => {
                    let mut entry = ServerEntry::new(ip.clone(), port);
                    entry.name = name.clone();
                    // A user-added server is static (eMule semantics): it is
                    // exempt from automatic fail-count pruning.
                    entry.is_static = true;
                    match state.server_list.add_filtered(
                        entry,
                        settings.filter_servers_by_ip,
                        &mut state.ip_filter,
                    ) {
                        AddServerOutcome::Added => {
                            let met_path = state.data_dir.join("server.met");
                            spawn_save_server_met(
                                &state.server_list,
                                met_path.clone(),
                                &state.server_met_save_generation,
                                &state.server_met_save_lock,
                            );
                            Ok(format!("Added server {ip}:{port}"))
                        }
                        AddServerOutcome::Duplicate => Err(crate::commands::errors::coded_ctx(
                            "server_already_listed",
                            "That server is already in your server list",
                            format!("{ip}:{port}"),
                        )),
                        AddServerOutcome::Filtered => Err(crate::commands::errors::coded_ctx(
                            "server_blocked_by_ip_filter",
                            "That server is blocked by your IP filter",
                            format!("{ip}:{port}"),
                        )),
                        AddServerOutcome::AtCapacity => Err(crate::commands::errors::coded_ctx(
                            "server_list_full",
                            "Your server list is full; remove a server first",
                            format!("{ip}:{port}"),
                        )),
                    }
                }
            };
            let _ = tx.send(result);
        }

        NetworkCommand::RemoveServer { ip, port, tx } => {
            let result = if state.server_list.remove(&ip, port) {
                let met_path = state.data_dir.join("server.met");
                spawn_save_server_met(
                    &state.server_list,
                    met_path.clone(),
                    &state.server_met_save_generation,
                    &state.server_met_save_lock,
                );
                forget_removed_server_as_target(state, app_handle, shared_server_addr, &ip, port)
                    .await;
                Ok(format!("Removed server {ip}:{port}"))
            } else {
                Err(format!("Server {ip}:{port} not found in the list"))
            };
            let _ = tx.send(result);
        }

        NetworkCommand::SetServerStatic {
            ip,
            port,
            is_static,
            tx,
        } => {
            let result = if state.server_list.set_static(&ip, port, is_static) {
                let met_path = state.data_dir.join("server.met");
                spawn_save_server_met(
                    &state.server_list,
                    met_path,
                    &state.server_met_save_generation,
                    &state.server_met_save_lock,
                );
                Ok(format!("Updated static flag for server {ip}:{port}"))
            } else {
                Err(format!("Server {ip}:{port} not found in the list"))
            };
            let _ = tx.send(result);
        }

        NetworkCommand::SetServerPriority {
            ip,
            port,
            priority,
            tx,
        } => {
            use crate::network::ed2k::server_list::ServerPriority;
            let result = match ServerPriority::parse_name(&priority) {
                None => Err(format!("Unknown server priority {priority}")),
                Some(priority) => {
                    if state.server_list.set_priority(&ip, port, priority) {
                        let met_path = state.data_dir.join("server.met");
                        spawn_save_server_met(
                            &state.server_list,
                            met_path,
                            &state.server_met_save_generation,
                            &state.server_met_save_lock,
                        );
                        Ok(format!("Set server {ip}:{port} priority"))
                    } else {
                        Err(format!("Server {ip}:{port} not found in the list"))
                    }
                }
            };
            let _ = tx.send(result);
        }

        NetworkCommand::GetServerListSnapshot { tx } => {
            let _ = tx.send(
                state
                    .server_list
                    .servers()
                    .iter()
                    .map(server_entry_to_info)
                    .collect(),
            );
        }

        NetworkCommand::GetConnectedServerSnapshot { tx } => {
            let _ = tx.send(connected_server_info(state));
        }

        NetworkCommand::GetEmberTransferActivity { tx } => {
            // A chat attachment arriving counts too: its bytes bypass the
            // bandwidth limiter, and a restart fails it and deletes its part.
            let _ = tx.send(
                state.xfer_send.len()
                    + state.xfer_recv.len()
                    + state.xfer_streams.len()
                    + state.xfer_finish_in_flight
                    + state.xfer_accepting.len()
                    + super::chat_attach::running_fetches(state),
            );
        }

        NetworkCommand::GetEd2kServerIntent { tx } => {
            let wanted = state.server_connected
                || state.pending_server_connect.is_some()
                || state.server_auto_reconnect;
            let _ = tx.send(
                wanted
                    .then(|| state.preferred_ed2k_server.clone())
                    .flatten(),
            );
        }

        NetworkCommand::SetUploadPriorities {
            file_hashes,
            priority,
            tx,
        } => {
            let mut parsed = Vec::with_capacity(file_hashes.len());
            for file_hash_hex in file_hashes {
                let hash_bytes = match hex::decode(&file_hash_hex) {
                    Ok(bytes) if bytes.len() == 16 => bytes,
                    Ok(bytes) => {
                        let _ = tx.send(Err(format!(
                            "Invalid upload-priority hash {file_hash_hex}: expected 16 bytes, got {}",
                            bytes.len()
                        )));
                        return;
                    }
                    Err(e) => {
                        let _ = tx.send(Err(format!(
                            "Invalid upload-priority hash {file_hash_hex}: {e}"
                        )));
                        return;
                    }
                };
                let mut hash = [0u8; 16];
                hash.copy_from_slice(&hash_bytes);
                // A file a running scan has just hashed gets its record only at
                // that scan's reconcile, which seeds the priority from the
                // index row the command already changed. Refusing it failed
                // the whole batch for every file hashed since the scan began.
                if known_files.find_by_hash(&hash).is_some() {
                    parsed.push(hash);
                } else if let Some(reason) =
                    known_files.refuses_unrecorded(&state.data_dir.join("known.met"))
                {
                    // Not such a file, perhaps: known.met was not read, so it
                    // may have a record this copy does not know of, and the
                    // next start would bring the old priority back.
                    let _ = tx.send(Err(reason.to_string()));
                    return;
                }
            }
            // A Library command must not report a priority change as durable
            // merely because it was queued for the 120s periodic writer. The
            // loop starts a save for it on its next pass and answers when that
            // lands, so a restart right after the IPC reply keeps the state
            // the UI displayed.
            state
                .catalog_commits
                .commit_priority(known_files, &parsed, priority, tx);
        }

        NetworkCommand::SetFilesShared { updates, origin, tx } => {
            let mut parsed = Vec::with_capacity(updates.len());
            let mut error = None;
            for (file_hash_hex, shared) in updates {
                match hex::decode(&file_hash_hex) {
                    Ok(bytes) if bytes.len() == 16 => {
                        let mut hash = [0u8; 16];
                        hash.copy_from_slice(&bytes);
                        // A file a running scan has just hashed gets its record
                        // only at that scan's reconcile, which takes its flag
                        // from the index row; until then the share intent
                        // below is all that holds the choice.
                        parsed.push((hash, shared));
                    }
                    Ok(bytes) => {
                        error = Some(format!(
                            "File hash {file_hash_hex} has {} bytes, expected 16",
                            bytes.len()
                        ));
                        break;
                    }
                    Err(e) => {
                        error = Some(format!("Invalid file hash {file_hash_hex}: {e}"));
                        break;
                    }
                }
            }
            if let Some(error) = error {
                let _ = tx.send(Err(error));
                return;
            }
            // The share intent first, for both directions: the loop waits for
            // this small fsync'd write, then the known.met save runs off it.
            //
            // Unsharing: the denial outranks a record that still says shared,
            // so the file is off the network from here on, crash or not.
            // Re-sharing: known.met still says unshared, and the startup
            // migration re-derives a denial from every such record, so a crash
            // before it is saved leaves the file unshared. The other way round
            // it stayed so for good: known.met dropped the flag while the
            // store still denied the hash, `effective_shared` consults
            // `denied` first, and that migration only ever inserts denials,
            // with no surface anywhere explaining the difference.
            //
            // The live record follows the same rule (`CatalogCommits`):
            // unshared at once, shared only once known.met holds it.
            let mut unshare: HashMap<[u8; 16], bool> = HashMap::with_capacity(parsed.len());
            for (hash, shared) in &parsed {
                *unshare.entry(*hash).or_default() |= !shared;
            }
            if unshare.is_empty() {
                let _ = tx.send(Ok(0));
                return;
            }
            // A share of a file with no record while known.met is unread: the
            // record there may say unshared, and would undo this at the next
            // start. Refused before anything changes. An unshare is not, since
            // the share intent alone keeps it.
            if unshare.values().all(|unshare| !unshare)
                && unshare.keys().any(|hash| known_files.find_by_hash(hash).is_none())
            {
                if let Some(reason) = known_files.refuses_unrecorded(&state.data_dir.join("known.met")) {
                    let _ = tx.send(Err(reason.to_string()));
                    return;
                }
            }
            let intent: Vec<([u8; 16], bool)> =
                unshare.iter().map(|(hash, unshare)| (*hash, !unshare)).collect();
            let written = tokio::task::spawn_blocking(move || {
                crate::storage::share_intent::set_explicit_batch_recording(&intent, origin)
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|result| result.map_err(|e| e.to_string()));
            let prior = match written {
                Ok(write) => PriorIntents::from(write),
                Err(e) => {
                    let _ = tx.send(Err(format!(
                        "Failed to persist independent share intent: {e}"
                    )));
                    return;
                }
            };
            let unshared: HashSet<[u8; 16]> = unshare
                .iter()
                .filter(|(_, unshare)| **unshare)
                .map(|(hash, _)| *hash)
                .collect();
            let count = parsed.len();
            let recorded = unshare.keys().any(|hash| known_files.find_by_hash(hash).is_some());
            let answer_now = if recorded {
                // See SetUploadPriorities: answered once saved, so
                // share/unshare cannot appear successful and then revert on
                // the next start.
                state.catalog_commits.commit_scope(
                    known_files,
                    ShareScope::Shared,
                    &unshare,
                    prior,
                    Some(origin),
                    CommitReply::Shared { tx, count },
                );
                None
            } else {
                Some(tx)
            };
            // Once, and only now: the share intent no longer denies a share
            // the commit above marks as unsettled, and its Library rows
            // already say public, so the upload listener must not see the one
            // without the other. Nothing is awaited since the intent was
            // written, so an unshare is in force there no later for it.
            sync_shared_friends_only_hashes(shared_friends_only_hashes, known_files);
            // Off the network from here on, not from the caller's reconcile
            // once this is saved: the KAD tick runs every 2 s.
            if !unshared.is_empty() {
                withdraw_from_open_network(state, known_files, &unshared);
                let mut sm = source_manager.write().await;
                for hash in &unshared {
                    sm.remove_file(hash);
                }
            }
            if let Some(tx) = answer_now {
                let _ = tx.send(Ok(count));
            }
        }

        NetworkCommand::OfferFileToFriend {
            ember_hash: friend_eh,
            file_hash,
            tx,
        } => {
            if !friend_hashes.read().await.contains(&friend_eh) {
                let _ = tx.send(Err("Can only send files to friends".into()));
                return;
            }
            // Only offer something we would actually serve. Resolving the
            // name and size here also means the recipient's prompt describes
            // the real file rather than anything the sender typed.
            let hash_hex = hex::encode(file_hash);
            let entry = {
                let idx = local_index.read().await;
                idx.get_by_hash(&hash_hex)
                    .filter(|f| f.is_friend_visible() && !known_files.is_denied(&file_hash))
                    .map(|f| (f.name.clone(), f.size, f.ember_file_hash.clone()))
            };
            let Some((file_name, file_size, ember_hex)) = entry else {
                let _ = tx.send(Err("File is not shared".into()));
                return;
            };
            let ember_file_hash = if ember_hex.len() == 64 {
                let mut digest = [0u8; 32];
                hex::decode_to_slice(&ember_hex, &mut digest)
                    .ok()
                    .map(|_| digest)
            } else {
                None
            };
            // A friends-only file is only offerable to a mutual friend, for
            // the same reason it is only servable to one.
            let restricted = {
                let idx = local_index.read().await;
                hash16_is_friends_only(&file_hash, &idx, known_files)
            };
            if restricted && !mutual_friend_hashes.read().await.contains(&friend_eh) {
                let _ = tx.send(Err("File is restricted to mutual friends".into()));
                return;
            }
            // Until known.met is absorbed a restricted row can read public,
            // and the recipient would republish it.
            let friends_only = restricted || !known_files.is_authoritative();
            let payload = ed2k::messages::build_ember_file_offer(&ed2k::messages::EmberFileOffer {
                file_hash,
                file_size,
                file_name,
                ember_file_hash,
                friends_only,
            });
            let sessions = state.ember_sessions.read().await;
            let Some(session) = sessions
                .get(&friend_eh)
                .filter(|h| h.is_fresh() && h.is_secure_v2())
            else {
                drop(sessions);
                let _ = tx.send(Err("Friend is offline".into()));
                return;
            };
            // Browse holds friends-only files back from an older session for
            // the reason `friends_only_offer_refusal` gives.
            if let Some(error) = friends_only_offer_refusal(
                restricted,
                known_files.is_authoritative(),
                session.honours_friends_only(),
            ) {
                drop(sessions);
                let _ = tx.send(Err(error));
                return;
            }
            let mut framed = Vec::with_capacity(6 + payload.len());
            framed.push(OP_EMULEPROT);
            framed.extend_from_slice(&((1 + payload.len()) as u32).to_le_bytes());
            framed.push(ed2k::messages::OP_EMBER_FILE_OFFER);
            framed.extend_from_slice(&payload);
            let result = session.tx.try_send(framed);
            drop(sessions);
            match result {
                Ok(()) => {
                    info!("Offered {hash_hex} to friend {}", hex::encode(friend_eh));
                    let _ = tx.send(Ok(()));
                }
                Err(_) => {
                    let _ = tx.send(Err("Connection to friend closed".into()));
                }
            }
        }

        NetworkCommand::ChatAttachmentPreflight { ember_hash: friend_eh, tx } => {
            // A friend we cannot reach yet still gets the file: it queues.
            let result = if friend_hashes.read().await.contains(&friend_eh) {
                super::chat_attach::offer_path(state, settings, &friend_eh)
                    .await
                    .map(|_| ())
            } else {
                Err(coded("peers_not_friend", "Can only send files to friends"))
            };
            let _ = tx.send(result);
        }

        NetworkCommand::SendChatAttachment {
            ember_hash: friend_eh,
            xfer_id,
            path,
            name,
            size,
            root,
            tx,
        } => {
            if !friend_hashes.read().await.contains(&friend_eh) {
                let _ = tx.send(Err(coded("peers_not_friend", "Can only send files to friends")));
                return;
            }
            let result = super::chat_attach::send_offer(
                state, db, app_handle, settings, friend_eh, xfer_id, path, name, size, root,
            )
            .await;
            let _ = tx.send(result);
        }

        NetworkCommand::RespondChatAttachment {
            xfer_id,
            accept,
            tx,
        } => {
            let result =
                super::chat_attach::respond(state, db, app_handle, settings, credit_manager, xfer_id, accept).await;
            let _ = tx.send(result);
        }

        NetworkCommand::CancelChatAttachment { xfer_id, tx } => {
            let result = super::chat_attach::cancel(state, db, app_handle, settings, xfer_id).await;
            let _ = tx.send(result);
        }

        NetworkCommand::RetryChatAttachment { xfer_id, tx } => {
            let result = super::chat_attach::retry(state, db, app_handle, settings, xfer_id).await;
            let _ = tx.send(result);
        }

        NetworkCommand::ForgetKnownPaths { paths } => {
            let forgotten = known_files.forget_paths(&paths);
            debug!("known.met forgot {forgotten} of {} gone paths", paths.len());
        }

        NetworkCommand::ForgetKnownPathsUnder { root, keep_roots } => {
            let forgotten = known_files.forget_paths_under(&root, &keep_roots);
            debug!("known.met forgot {forgotten} paths under a removed folder");
        }

        NetworkCommand::SetFilesFriendsOnly { updates, tx } => {
            let mut parsed = Vec::with_capacity(updates.len());
            let mut error = None;
            for (file_hash_hex, friends_only) in updates {
                match hex::decode(&file_hash_hex) {
                    Ok(bytes) if bytes.len() == 16 => {
                        let mut hash = [0u8; 16];
                        hash.copy_from_slice(&bytes);
                        // No record yet: a file a running scan has just hashed.
                        // Its reconcile ORs in the index row's scope, which the
                        // command already set, and both upload and publishing
                        // read that row meanwhile; see `SetUploadPriorities`.
                        parsed.push((hash, friends_only));
                    }
                    Ok(bytes) => {
                        error = Some(format!(
                            "File hash {file_hash_hex} has {} bytes, expected 16",
                            bytes.len()
                        ));
                        break;
                    }
                    Err(e) => {
                        error = Some(format!("Invalid file hash {file_hash_hex}: {e}"));
                        break;
                    }
                }
            }
            if let Some(error) = error {
                let _ = tx.send(Err(error));
                return;
            }
            // The share intent's copy first, so a restriction outlives a lost
            // or partly read known.met. Off the loop: it is an fsync'd write.
            // A restriction it cannot record still stands on known.met (or the
            // caller's pending intents). A lift it cannot record fails here,
            // before known.met changes: left behind, the intent's entry would
            // put the restriction straight back at the next reconcile.
            let mut restrict: HashMap<[u8; 16], bool> = HashMap::with_capacity(parsed.len());
            for (hash, friends_only) in &parsed {
                *restrict.entry(*hash).or_default() |= *friends_only;
            }
            // As for a share above: the unread record may be restricted.
            if restrict.values().all(|friends_only| !friends_only)
                && restrict.keys().any(|hash| known_files.find_by_hash(hash).is_none())
            {
                if let Some(reason) = known_files.refuses_unrecorded(&state.data_dir.join("known.met")) {
                    let _ = tx.send(Err(reason.to_string()));
                    return;
                }
            }
            let intent_updates: Vec<([u8; 16], bool)> =
                restrict.iter().map(|(hash, on)| (*hash, *on)).collect();
            let intent_result = tokio::task::spawn_blocking(move || {
                crate::storage::share_intent::set_friends_only_recording(&intent_updates)
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|result| result.map_err(|e| e.to_string()));
            let prior = match intent_result {
                Ok(write) => PriorIntents::from(write),
                Err(e) if restrict.values().any(|friends_only| !friends_only) => {
                    let _ = tx.send(Err(format!("Failed to persist file share scope: {e}")));
                    return;
                }
                Err(e) => {
                    warn!("Could not record friends-only choices in the share intent: {e}");
                    PriorIntents::Unwritten
                }
            };
            let unrecorded: Vec<String> = restrict
                .keys()
                .filter(|hash| known_files.find_by_hash(hash).is_none())
                .map(hex::encode)
                .collect();
            // Nothing to save when no hash had a record.
            let answer_now = if restrict.len() > unrecorded.len() {
                // Answered once saved, exactly as SetFilesShared is.
                // Restricting a file to friends is a privacy decision:
                // reporting success and then losing it on the next start
                // would silently republish the file to the open network. The
                // restriction holds from here on; a lift reaches the live
                // record only when it is saved.
                state.catalog_commits.commit_scope(
                    known_files,
                    ShareScope::FriendsOnly,
                    &restrict,
                    prior,
                    None,
                    CommitReply::FriendsOnly { tx, unrecorded },
                );
                None
            } else {
                Some((tx, unrecorded))
            };
            let restricted: HashSet<[u8; 16]> = restrict
                .iter()
                .filter(|(_, friends_only)| **friends_only)
                .map(|(hash, _)| *hash)
                .collect();
            if !restricted.is_empty() {
                withdraw_from_open_network(state, known_files, &restricted);
                let mut sm = source_manager.write().await;
                for hash in &restricted {
                    sm.remove_file(hash);
                }
            }
            sync_shared_friends_only_hashes(shared_friends_only_hashes, known_files);
            if let Some((tx, unrecorded)) = answer_now {
                let _ = tx.send(Ok(unrecorded));
            }
        }

        NetworkCommand::UnpublishEmberFiles { file_hashes, tx } => {
            let retracted: HashSet<[u8; 16]> = file_hashes
                .iter()
                .filter_map(|hash_hex| parse_ed2k_hash16(hash_hex))
                .collect();
            if !retracted.is_empty() {
                retract_ember_publish(state, known_files, &retracted);
                // Source exchange answers from this map, so a file we no longer
                // offer must stop contributing peers to it.
                let mut sources = source_manager.write().await;
                for hash in &retracted {
                    sources.remove_file(hash);
                }
                info!(
                    "Ember: withdrew publications for {} file(s) no longer shared",
                    retracted.len()
                );
            }
            let _ = tx.send(retracted.len());
        }

        NetworkCommand::WithdrawNeverShared { mut hashes } => {
            super::room_library::never_shared_changed(socket, state, db, app_handle).await;
            // Ember has records of complete files alone, so those go for every
            // one of them.
            retract_ember_publish(state, known_files, &hashes);
            // One that is being downloaded again keeps its sources, and its
            // parts are shared as any download's are.
            {
                let mgr = transfer_manager.read().await;
                for transfer in mgr.active.values().chain(mgr.queue.iter()) {
                    let running = transfer.direction == TransferDirection::Download
                        && !matches!(transfer.status, TransferStatus::Completed | TransferStatus::Failed);
                    if let Some(hash) = running.then(|| parse_ed2k_hash16(&transfer.file_hash)).flatten() {
                        hashes.remove(&hash);
                    }
                }
            }
            withdraw_from_open_network(state, known_files, &hashes);
            {
                let mut sources = source_manager.write().await;
                for hash in &hashes {
                    sources.remove_file(hash);
                }
            }
            // Only what strangers were told of: for the rest, going easy on
            // whoever asks would say that we have it. Which is which is not
            // known before known.met is read, nor was anything offered then.
            if known_files.is_authoritative() {
                let index = local_index.read().await;
                crate::sharing::never_shared::note_stopped(
                    hashes
                        .into_iter()
                        .filter(|hash| !known_files.is_denied(hash) && !hash16_is_friends_only(hash, &index, known_files)),
                );
            }
        }

        NetworkCommand::StartupLibraryIndexed => {
            // The first moment the index says which files we serve, so when last
            // session's waiters can rejoin the upload queue. Not any reconcile:
            // a settings save can send one while discovery is still running.
            if let Some(pending) = state.restored_upload_queue.as_mut() {
                pending.make_due();
            }
            ed2k::upload_queue_store::merge_when_ready(
                &mut state.restored_upload_queue,
                upload_queue,
                local_index,
                transfer_manager,
            )
            .await;
        }

        NetworkCommand::SharedFilesChangedAck { tx: reconcile_ack } => {
            // One pass under the read guard, keeping only the hashes and the
            // rows whose record drifted. Startup hashing fires this every 30 s,
            // and cloning the whole index each time was most of its cost.
            // Taken before the index is read: the deny below is decided from
            // this observation but lands later on the blocking pool, so a
            // share the user makes in between must win over it.
            let intent_ticket = crate::storage::share_intent::write_ticket();
            state.ember_publishable_total = None;
            let mut index_hashes: HashSet<[u8; 16]> = HashSet::new();
            // Of content with no record yet: the unshared rows, and the hashes
            // of the shared ones.
            let mut new_unshared: Vec<([u8; 16], String)> = Vec::new();
            let mut new_shared: HashSet<[u8; 16]> = HashSet::new();
            let mut drifted = Vec::new();
            {
                let index = local_index.read().await;
                for f in index.all_files() {
                    let mut fh = [0u8; 16];
                    if hex::decode_to_slice(&f.hash, &mut fh).is_err() {
                        continue;
                    }
                    index_hashes.insert(fh);
                    if known_files.find_by_hash(&fh).is_none() {
                        if f.shared {
                            new_shared.insert(fh);
                        } else {
                            new_unshared.push((fh, f.path.clone()));
                        }
                    }
                    if known_record_drifted(known_files, &fh, f) {
                        drifted.push((fh, f.clone()));
                    }
                }
            }
            let independent_denies: Vec<([u8; 16], bool)> =
                if new_unshared.iter().any(|(hash, _)| new_shared.contains(hash)) {
                    // By the settings as saved: a list a command has changed
                    // is not in the loop's own copy yet.
                    let config = app_handle
                        .try_state::<crate::app_state::AppState>()
                        .map(|state| state.config.clone());
                    let live = match config {
                        Some(config) => Some(config.read().await.settings.clone()),
                        None => None,
                    };
                    let chosen = unshared_by_choice(live.as_ref().unwrap_or(settings));
                    // A new record takes the flag of the first row written.
                    drifted.sort_by_key(|(_, f)| !f.shared);
                    denied_by_rows(new_unshared, &new_shared, chosen)
                } else {
                    denied_by_rows(new_unshared, &new_shared, |_| true)
                };
            // Applied to the records below directly rather than read back
            // through `effective_shared`, so the rewrite of share_intent.json
            // (fsync'd, and `global()` can wait on the startup migration) can
            // run on the blocking pool instead of this task.
            let denied_now: HashSet<[u8; 16]> =
                independent_denies.iter().map(|(hash, _)| *hash).collect();
            let deny_persist = (!independent_denies.is_empty()).then(|| {
                tokio::task::spawn_blocking(move || {
                    crate::storage::share_intent::set_explicit_batch_unless_newer(
                        &independent_denies,
                        intent_ticket,
                    )
                })
            });
            let mut fresh_for_drifted = {
                let drifted_hashes: HashSet<[u8; 16]> =
                    drifted.iter().map(|(hash, _)| *hash).collect();
                let mut fresh = fresh_part_hashes.write().await;
                drain_fresh_part_hashes(&mut fresh, &index_hashes, &drifted_hashes)
            };
            let mut renamed: HashSet<[u8; 16]> = HashSet::new();
            for (fh, f) in &drifted {
                let fh = *fh;
                // Before known.met is read a second copy under another name
                // would look like a rename, being compared with the first.
                if known_files.is_authoritative() && known_record_renamed(known_files, &fh, f) {
                    renamed.insert(fh);
                }
                write_known_record(known_files, fh, f, &mut fresh_for_drifted, denied_now.contains(&fh));
                // Real BLAKE3 just landed (or was refreshed) — drop publish
                // timers so the next tick advertises the digest instead of
                // waiting out a zeros publish.
                if !f.ember_file_hash.is_empty() {
                    state.ember_source_publish_at.remove(&fh);
                    state.ember_keyword_publish_at.remove(&fh);
                    state.ember_source_publish_unix.remove(&fh);
                    state.ember_keyword_publish_unix.remove(&fh);
                }
            }
            // Everything under the old name goes, a round under way included,
            // or its answer would mark the file published for twelve hours. The
            // badge stays: the file is still published.
            let lit: Vec<[u8; 16]> = renamed
                .iter()
                .filter(|hash| state.ember_published_sources.contains(*hash))
                .copied()
                .collect();
            retract_ember_publish(state, known_files, &renamed);
            state.ember_published_sources.extend(lit);
            // A lift that failed is withheld until its caller has put the row
            // back, which this pass sees.
            if state.catalog_commits.has_failed_lifts() {
                let public: HashSet<[u8; 16]> = local_index
                    .read()
                    .await
                    .all_files()
                    .iter()
                    .filter(|f| f.is_public_listable())
                    .filter_map(|f| parse_ed2k_hash16(&f.hash))
                    .collect();
                state.catalog_commits.forget_reverted_lifts(known_files, &public);
            }
            // Index friends_only can OR onto a known.met record here; the
            // upload listener reads the snapshot, not this list.
            sync_shared_friends_only_hashes(shared_friends_only_hashes, known_files);
            or_index_friends_only_from_known(local_index, known_files).await;
            // An unshare that stands though its caller reported it as failed
            // has had its rows put back to shared. Nothing is offered by them,
            // but the Library should not say otherwise.
            if state.catalog_commits.has_standing_unshares() {
                let shared_rows: HashSet<[u8; 16]> = local_index
                    .read()
                    .await
                    .all_files()
                    .iter()
                    .filter(|f| f.shared)
                    .filter_map(|f| parse_ed2k_hash16(&f.hash))
                    .collect();
                let standing = state.catalog_commits.take_standing_unshares(known_files, &shared_rows);
                let changed = unshare_library_rows(local_index, &standing).await;
                if changed > 0 {
                    info!("{changed} Library row(s) set unshared, as recorded, after a change that was given up on");
                    announce_library_rows_changed(app_handle);
                }
            }
            // Until known.met is absorbed, kad_may_advertise_* is false for
            // every hash. Reconciling anyway would retain([]) — wiping a
            // first-publish that landed in the same session.
            if !known_files.is_authoritative() {
                info!("Skipping KAD/eD2K advertise reconcile until known.met is absorbed");
            } else {
                let collect_offers = state.server_connected;
                let mut seen_hashes = std::collections::HashSet::new();
                let mut seen_offer_hashes = std::collections::HashSet::new();
                let (restricted, files, ember_keep, mut offer_files) = {
                    let index = local_index.read().await;
                    let restricted = collect_friends_only_hashes(&index, known_files);
                    let mut files: Vec<PublishableFile> = Vec::new();
                    let mut ember_keep: HashSet<[u8; 16]> = HashSet::new();
                    let mut offer_files: Vec<ed2k::server::OfferFile> = Vec::new();
                    for f in index.all_files() {
                        if !kad_may_advertise_complete(f, known_files, &restricted) {
                            continue;
                        }
                        let Some(raw) = parse_ed2k_hash16(&f.hash) else {
                            continue;
                        };
                        ember_keep.insert(raw);
                        if seen_hashes.insert(f.hash.clone()) {
                            files.push(PublishableFile {
                                file_hash: md4_bytes_to_kad_id(&raw),
                                file_name: f.name.clone(),
                                file_size: f.size,
                                file_type: crate::search::index::infer_file_type(&f.extension),
                                keyword_publishable: true,
                                last_source_publish: known_files
                                    .find_by_hash(&raw)
                                    .map(|r| r.last_publish_src as i64)
                                    .unwrap_or(0),
                            });
                        }
                        if collect_offers && seen_offer_hashes.insert(f.hash.clone()) {
                            offer_files.push(ed2k::server::OfferFile {
                                hash: raw,
                                name: f.name.clone(),
                                size: f.size,
                                is_complete: true,
                                file_type: ed2k::server::offer_file_type(&f.name),
                            });
                        }
                    }
                    (restricted, files, ember_keep, offer_files)
                };
                let shared_count = files.len();
                // Reconcile rather than wipe. The old `clear_all()` here threw
                // away every in-memory keyword publish timestamp on each
                // shared-file change; since keyword times (unlike source times)
                // are not persisted to known.met, that re-queued the whole
                // keyword set and keyword publishing never settled to its 24h
                // interval. `add_files_batch` updates file metadata while
                // keeping existing keyword timestamps (`or_insert`); the
                // `retain_files` call after the partials loop then evicts
                // anything no longer shared. `desired` accumulates every hash
                // we re-register so retain knows what to keep.
                let mut desired: std::collections::HashSet<KadId> =
                    files.iter().map(|f| f.file_hash).collect();
                state.publish_manager.add_files_batch(files);

                // Re-add active partial downloads to KAD publish, and collect
                // the partial OP_OFFERFILES candidates in the same pass.
                let mut partial_count = 0u32;
                let download_folders = settings.download_folders();
                let mut partial_offers: Vec<(String, Vec<PathBuf>, ed2k::server::OfferFile)> =
                    Vec::new();
                {
                    let mgr = transfer_manager.read().await;
                    for transfer in mgr.active.values().chain(mgr.queue.iter()) {
                        if transfer.direction != TransferDirection::Download {
                            continue;
                        }
                        if matches!(
                            transfer.status,
                            TransferStatus::Completed | TransferStatus::Failed
                        ) {
                            continue;
                        }
                        if !transfer_may_advertise_partial(known_files, &restricted, transfer) {
                            continue;
                        }
                        if transfer.file_hash.is_empty() {
                            continue;
                        }
                        let Some(raw) = parse_ed2k_hash16(&transfer.file_hash) else {
                            continue;
                        };
                        if seen_hashes.insert(transfer.file_hash.clone()) {
                            let ext = std::path::Path::new(&transfer.file_name)
                                .extension()
                                .map(|e| e.to_string_lossy().to_string())
                                .unwrap_or_default();
                            let partial_hash = md4_bytes_to_kad_id(&raw);
                            desired.insert(partial_hash);
                            state.publish_manager.add_file(PublishableFile {
                                file_hash: partial_hash,
                                file_name: transfer.file_name.clone(),
                                file_size: transfer.total_size,
                                file_type: crate::search::index::infer_file_type(&ext),
                                keyword_publishable: false,
                                last_source_publish: known_files
                                    .find_by_hash(&raw)
                                    .map(|r| r.last_publish_src as i64)
                                    .unwrap_or(0),
                            });
                            partial_count += 1;
                        }
                        if collect_offers && seen_offer_hashes.insert(transfer.file_hash.clone()) {
                            partial_offers.push((
                                transfer.id.clone(),
                                download_folders.part_paths(&transfer.id),
                                ed2k::server::OfferFile {
                                    hash: raw,
                                    name: transfer.file_name.clone(),
                                    size: transfer.total_size,
                                    is_complete: false,
                                    file_type: ed2k::server::offer_file_type(&transfer.file_name),
                                },
                            ));
                        }
                    }
                }
                // Evict publish records for files no longer shared/downloading
                // and drop their source-ack counters; orphaned keyword targets
                // are pruned inside `retain_files`. Retained files keep their
                // source and keyword publish timestamps, so already-published
                // work is not needlessly repeated.
                state.publish_manager.retain_files(&desired);
                // The rendezvous advert is deliberately not a library file, so it
                // is never in `desired`. Dropping its counter mid-publish made the
                // completion handler read zero acks, conclude the advert had not
                // been stored, and re-advertise on the next tick — every time a
                // library change happened to overlap a rendezvous publish.
                let rendezvous_key = kad::publish::ember_rendezvous_key();
                state
                    .source_publish_acks
                    .retain(|hash, _| desired.contains(hash) || *hash == rendezvous_key);
                // Same eviction for the Ember badge set. Ember publishes only
                // complete, publicly listable files (no partials), so unsharing
                // one must darken its badge exactly as it does for KAD.
                state
                    .ember_published_sources
                    .retain(|hash| ember_keep.contains(hash));
                info!("Re-populated publish manager with {shared_count} shared + {partial_count} partial downloads after change");

                // eMule: re-send OP_OFFERFILES to the server when shared files change
                if collect_offers {
                    let probe: Vec<(String, PathBuf)> = partial_offers
                        .iter()
                        .flat_map(|(id, paths, _)| {
                            paths.iter().map(move |path| (id.clone(), path.clone()))
                        })
                        .collect();
                    {
                        let presence = part_presence().lock();
                        offer_files.extend(
                            partial_offers
                                .into_iter()
                                .filter(|(id, _, _)| presence.present.contains(id))
                                .map(|(_, _, offer)| offer),
                        );
                    }
                    spawn_part_presence_probe(probe);
                    let signature = offer_files_signature(&offer_files);
                    if state.last_offer_files_signature == Some(signature) {
                        debug!(
                            "Skipping OP_OFFERFILES resend: offer set unchanged ({} files)",
                            offer_files.len()
                        );
                    } else {
                        // Defer the actual send to the main loop's incremental drain so
                        // this Ack returns immediately and does not block IPC. The
                        // drain publishes only hashes this session has not offered;
                        // re-sending the whole list is what Lugdunum answers with
                        // "Too many files republished by your client software."
                        state.request_offer_files = true;
                    }
                }
            }
            match deny_persist {
                None => {
                    let _ = reconcile_ack.send(Ok(()));
                }
                Some(persist) => {
                    tokio::spawn(async move {
                        let result = match persist.await {
                            Ok(Ok(_)) => Ok(()),
                            Ok(Err(error)) => Err(format!(
                                "Failed to persist independent unshare intent: {error}"
                            )),
                            Err(error) => Err(format!(
                                "Independent unshare intent task failed: {error}"
                            )),
                        };
                        let _ = reconcile_ack.send(result);
                    });
                }
            }
        }

        NetworkCommand::RemoveNote { file_hash, tx } => {
            let _ = tx.send(keep_library_note(state, db, local_index, &file_hash, 0, "").await);
        }

        NetworkCommand::SetFileComment {
            file_hash,
            rating,
            comment,
            tx,
        } => {
            // `save_file_comment` is a synchronous `rusqlite` write behind
            // `Database`'s `Mutex<Connection>`, so calling it on this thread
            // held the runtime worker running this loop for however long
            // another writer (library scan, statistics flush) was already
            // inside that mutex. Moving it to the blocking pool frees the
            // worker to drive other tasks while it waits.
            //
            // Awaited rather than detached, because the row is an upsert keyed
            // by file hash: two detached writes for the same file complete in
            // whatever order the pool schedules them, so editing a comment
            // twice in quick succession could persist the *older* text and only
            // reveal it after a restart, once the in-memory manager that had
            // the right answer was gone.
            let comment_db = db.clone();
            let comment_hash = file_hash.clone();
            let saved_comment = comment.clone();
            let saved = tokio::task::spawn_blocking(move || {
                comment_db.save_file_comment(&comment_hash, rating, &saved_comment)
            })
            .await;
            // Reported rather than only logged: the Library shows "Saved" on
            // success, and a comment that never reached the database is gone
            // after a restart. Taken into memory only once saved, so what the
            // app shows and shares is what a restart will have.
            let result = match saved {
                Ok(Ok(())) => {
                    let _ = keep_library_note(state, db, local_index, &file_hash, rating, &comment).await;
                    state
                        .comment_manager
                        .write()
                        .await
                        .set_our_comment(&file_hash, rating, comment);
                    Ok(())
                }
                Ok(Err(e)) => {
                    warn!("Failed to save comment for {file_hash}: {e}");
                    Err(format!("Failed to save comment: {e}"))
                }
                Err(e) => {
                    warn!("Comment persistence task for {file_hash} failed: {e}");
                    Err(format!("Comment persistence task failed: {e}"))
                }
            };
            let _ = tx.send(result);
        }

        NetworkCommand::GetFileComments { file_hash, tx } => {
            let cm = state.comment_manager.read().await;
            let avg = cm.average_rating(&file_hash);
            let fake = cm.has_fake_rating(&file_hash);
            let (_our_rating, _our_comment) = cm.get_our_comment(&file_hash);
            if fake {
                debug!("File {} has fake rating reports", file_hash);
            }
            if avg > 0.0 {
                debug!("File {} average rating: {:.1}", file_hash, avg);
            }
            let info = cm.get_comments(&file_hash).cloned();
            let _ = tx.send(info);
        }

        NetworkCommand::MergeServerMet { data, tx } => {
            let result = state.server_list.merge_from_bytes_filtered(
                &data,
                settings.filter_servers_by_ip,
                Some(&mut state.ip_filter),
                false,
            );
            if result.is_ok() {
                let met_path = state.data_dir.join("server.met");
                spawn_save_server_met(
                    &state.server_list,
                    met_path,
                    &state.server_met_save_generation,
                    &state.server_met_save_lock,
                );
            }
            let _ = tx.send(result);
        }

        NetworkCommand::PreviewFile {
            transfer_id,
            tx,
            single_flight,
        } => {
            let download_folders = settings.download_folders();
            let preview_player = settings.preview_player.clone();
            let tm = transfer_manager.clone();
            tokio::spawn(async move {
                // Dropped when this task ends, which is what makes the claim
                // cover the blocking work rather than only the caller's wait.
                let _single_flight = single_flight;
                let result = async {
                    let mgr_guard = tm.read().await;
                    let transfer = mgr_guard
                        .get_transfer(&transfer_id)
                        .ok_or_else(|| "Transfer not found".to_string())?;

                    let file_name = transfer.file_name.clone();
                    let file_size = transfer.total_size;
                    let expected_aich = transfer.expected_aich.clone();
                    let expected_hash = parse_ed2k_hash16(&transfer.file_hash)
                        .ok_or_else(|| "Invalid transfer hash".to_string())?;
                    let tid = transfer.id.clone();
                    drop(mgr_guard);

                    let part_path = download_folders.part_path_for(&tid);

                    if !part_path.exists() {
                        return Err(
                            "Part file not found — download may not have started".to_string(),
                        );
                    }

                    let part_path = crate::security::filesystem::verify_existing_path(
                        &part_path,
                        &download_folders.roots(),
                    )
                    .map_err(|e| format!("Invalid or changed part-file path: {e}"))?;
                    let file_name_for_preview = file_name.clone();

                    tokio::task::spawn_blocking(move || {
                        // Bound to this download's own hash: a sidecar that
                        // describes another file, or whose hashset does not
                        // come to that hash, vouches for no part.
                        let tracker = ed2k::part_tracker::PartTracker::new_with_identity(
                            file_size,
                            &part_path,
                            expected_hash,
                        );
                        let completed_bytes = tracker.completed_bytes();
                        let has_part_hashes = ed2k::transfer::verify_hashset(
                            &expected_hash,
                            tracker.part_hashes(),
                            file_size,
                        );
                        let verified_complete_parts = tracker.verified_parts();
                        let part_size = ed2k::hash::PARTSIZE;

                        if !ed2k::preview::can_preview(
                            &file_name_for_preview,
                            file_size,
                            completed_bytes,
                            has_part_hashes,
                            &verified_complete_parts,
                            part_size,
                        ) {
                            return Err(
                                "File is not ready for preview (need the first 256KB downloaded and MD4-verified, and a previewable file type)".to_string(),
                            );
                        }
                        if let Some(expected) = expected_aich {
                            if !tracker.all_complete() {
                                return Err(
                                    "AICH-pinned previews require final AICH verification"
                                        .to_string(),
                                );
                            }
                            let set =
                                ed2k::aich::AICHRecoveryHashSet::build_from_file(&part_path)
                                    .map_err(|e| format!("AICH preview verification failed: {e}"))?;
                            if !hex::encode(set.root_hash).eq_ignore_ascii_case(&expected) {
                                return Err("Expected AICH hash mismatch; preview blocked".into());
                            }
                        }
                        let verified_ranges = ed2k::preview::preview_ranges(
                            &file_name_for_preview,
                            file_size,
                            &verified_complete_parts,
                            part_size,
                        );

                        let preview_path = ed2k::preview::create_preview_file(
                            &part_path,
                            &verified_ranges,
                            &file_name_for_preview,
                        )
                        .map_err(|e| format!("Failed to create preview file: {e}"))?;

                        ed2k::preview::launch_preview(&preview_path, &preview_player)
                            .map_err(|e| format!("Failed to launch preview: {e}"))?;

                        // The full path is PII (username, folder layout) and the
                        // launcher logs the basename for the same reason. Nothing
                        // reads this string, so it carries no path.
                        Ok("Preview launched".to_string())
                    })
                    .await
                    .map_err(|e| format!("Preview task panicked: {e}"))?
                }
                .await;
                let _ = tx.send(result);
            });
        }

        NetworkCommand::FriendHasDownload { transfer_id, file_hash, friend, addr } => {
            if !friend_hashes.read().await.contains(&friend) {
                return;
            }
            let Some(hash) = parse_ed2k_hash16(&file_hash) else {
                return;
            };
            // Before any of it can come from them. One started from a link, before
            // they offered it, was public, and went on being offered to everyone.
            super::friend_transfer::keep_as_restricted_as_friend(
                state, db, transfer_manager, local_index, known_files, &transfer_id, &file_hash, Some(friend),
            )
            .await;
            super::friend_transfer::note_download_friend(state, db, &transfer_id, friend);
            if let Some((ip, port)) = addr.filter(|(ip, port)| is_source_admissible(state, *ip, *port, None)) {
                // For a worker that has yet to start, which reads them there.
                if let Some(user_hash) = credit_manager.read().await.find_user_hash_by_ember(&friend) {
                    source_manager.write().await.register_source_full_opts(
                        hash, ip, port, 0, user_hash, 0, Some(crate::types::SourceOrigin::Ember),
                    );
                } else {
                    source_manager.write().await.register_source(
                        hash, ip, port, Some(crate::types::SourceOrigin::Ember),
                    );
                }
                let source = ed2k::multi_source::DownloadSource {
                    peer_ip: ip.to_string(),
                    peer_port: port,
                    available_parts: Vec::new(),
                    peer_user_hash: credit_manager.read().await.find_user_hash_by_ember(&friend),
                    peer_connect_options: None,
                };
                inject_source_into_active_transfers(state, hash, std::slice::from_ref(&transfer_id), &source, 0);
            }
        }

        NetworkCommand::MoreDownloadSources { transfer_id, file_hash, addrs } => {
            let Some(hash) = parse_ed2k_hash16(&file_hash) else {
                return;
            };
            // Asked again here: it may have ended, or become a file kept among
            // friends, while this waited its turn.
            let wanted = {
                let manager = transfer_manager.read().await;
                manager.pending_transfer_id_for_hash(&file_hash).as_deref() == Some(transfer_id.as_str())
                    && manager.get_transfer(&transfer_id).is_some_and(|transfer| !transfer.friends_only)
            };
            if !wanted || crate::sharing::feed_downloads::is_feed_download(&transfer_id) {
                return;
            }
            // One without sources looks again now, not at its next retry.
            if let Some(pending) = state.pending_downloads.get_mut(&transfer_id) {
                pending.last_search_at = None;
            }
            for (peer_ip, peer_port) in addrs {
                let Ok(ip) = peer_ip.parse::<Ipv4Addr>() else {
                    continue;
                };
                if !is_source_admissible(state, ip, peer_port, None) {
                    continue;
                }
                source_manager.write().await.register_source(hash, ip, peer_port, None);
                let source = ed2k::multi_source::DownloadSource {
                    peer_ip,
                    peer_port,
                    available_parts: Vec::new(),
                    peer_user_hash: None,
                    peer_connect_options: None,
                };
                inject_source_into_active_transfers(state, hash, std::slice::from_ref(&transfer_id), &source, 0);
            }
        }

        // UpdateIpFilterFromUrl removed — download now happens directly in the command handler with DNS-pinned client
        NetworkCommand::SendChatMessage {
            ember_hash: friend_eh,
            message,
            reply_to,
            msg_id,
            tx,
        } => {
            let meta = crate::storage::database::ChatRowMeta { msg_id, reply_to };
            if !settings.chat_allowed_with(&friend_eh) {
                let _ = tx.send(Err(if settings.friend_chat_disabled {
                    "Chat is disabled in Friends settings".into()
                } else {
                    "Chat is disabled for this friend".into()
                }));
            } else if !friend_hashes.read().await.contains(&friend_eh) {
                let _ = tx.send(Err("Can only chat with friends".into()));
            } else {
                // Only reuse the session if it's actually fresh (see
                // `EmberSessionHandle::is_fresh`). A stale entry's mpsc
                // channel is usually still open — its receiver lives in a
                // writer loop that hasn't yet noticed the peer is gone —
                // so `try_send` below would silently "succeed" into a
                // socket write that never reaches anyone, and the caller
                // would see `Ok(())` for a message that's actually lost.
                // Falling through to the reconnect branch instead gives
                // the message a real chance of delivery.
                let sender = {
                    let sessions = state.ember_sessions.read().await;
                    sessions
                        .get(&friend_eh)
                        .filter(|h| h.is_fresh() && h.is_secure_v2())
                        .cloned()
                };
                // Someone who has not accepted yet can already be connected,
                // and their Ember drops chat from anyone not on its list. The
                // message waits, and goes once they accept.
                let awaiting_accept =
                    sender.is_some() && !mutual_friend_hashes.read().await.contains(&friend_eh);
                if let Some(sender) = sender.filter(|_| !awaiting_accept) {
                    // Every friend session's `EmberSessionHandle` carries
                    // the peer's verified Ed25519 pubkey (see its doc
                    // comment), so encryption is always possible for a
                    // live session — there is no plaintext-fallback path.
                    let peer_pubkey = sender.peer_ember_pubkey();
                    match crate::network::ember::crypto::encrypt_chat_for_peer(
                        &ed25519_secret_key,
                        &peer_pubkey,
                        message.as_bytes(),
                    ) {
                        None => {
                            // Can only happen if the peer's already-verified
                            // pubkey somehow isn't a valid curve point, which
                            // the secure-v2 handshake should have ruled out —
                            // treat as an internal error rather than ever
                            // silently sending plaintext.
                            let _ = tx.send(Err("ChatEncryptFailed".into()));
                        }
                        Some(_) => {
                            if !friend_hashes.read().await.contains(&friend_eh) {
                                let _ = tx.send(Err("Can only chat with friends".into()));
                                return;
                            }
                            let hash_hex = hex::encode(friend_eh);
                            let ttl_secs = settings.chat_disappear_secs_for(&friend_eh);
                            let pending_id = match queue_outbound_chat_message(
                                db.clone(),
                                hash_hex.clone(),
                                message.clone(),
                                ttl_secs,
                                meta,
                            )
                            .await
                            {
                                // Tried before, and it had worked.
                                Ok(row) if row.delivered => {
                                    let _ = tx.send(Err(format!("ChatAlreadyDelivered:{}", row.id)));
                                    return;
                                }
                                Ok(row) if !row.fresh => {
                                    schedule_chat_flush(state, friend_eh, std::time::Duration::ZERO);
                                    let _ = tx.send(Err(format!("ChatAlreadyQueued:{}", row.id)));
                                    return;
                                }
                                Ok(row) => row.id,
                                Err(error) => {
                                    warn!(
                                        "Refusing to hand off chat without a durable outbox row: {error}"
                                    );
                                    let _ = tx.send(Err(error));
                                    return;
                                }
                            };
                            // An older message still queued goes first. Sent
                            // live, this one would overtake it; the flush sends
                            // both, oldest first.
                            let (db_first, hex_first) = (db.clone(), hash_hex.clone());
                            let older_queued = tokio::task::spawn_blocking(move || {
                                db_first.pending_chat_messages(&hex_first, 1)
                            })
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .and_then(|rows| rows.first().map(|(id, _, _)| *id))
                            .is_some_and(|first| first != pending_id);
                            if older_queued {
                                schedule_chat_flush(state, friend_eh, std::time::Duration::ZERO);
                                let _ = tx.send(Err(format!("ChatAlreadyQueued:{pending_id}")));
                                return;
                            }
                            // A round that started while the friend was away
                            // may be leaving this row in the mailbox: with its
                            // id ahead of it, the friend shows it once.
                            let db_ids = db.clone();
                            let hex_ids = hash_hex.clone();
                            let (mailbox_id, row_meta) = tokio::task::spawn_blocking(move || {
                                let mailbox = db_ids
                                    .assign_chat_mailbox_ids(&hex_ids, &[pending_id])
                                    .ok()
                                    .and_then(|ids| ids.get(&pending_id).map(|(msg_id, _)| *msg_id));
                                let meta = db_ids
                                    .chat_row_meta(&hex_ids, &[pending_id])
                                    .ok()
                                    .and_then(|metas| metas.get(&pending_id).copied());
                                (mailbox, meta)
                            })
                            .await
                            .unwrap_or_default();
                            // Sent with its timer or not yet: bare, it would
                            // expire here and stay with the friend. The queued
                            // row goes out with the next flush.
                            let Some(frames) = chat_row_frames(
                                &ed25519_secret_key,
                                &peer_pubkey,
                                sender.has_feature(ed2k::messages::EMBER_FEATURE_CHAT_V2),
                                &message,
                                row_meta,
                                mailbox_id,
                                (ttl_secs > 0).then_some(ttl_secs),
                            ) else {
                                debug!("Chat {pending_id} stays queued: a frame for it could not be sealed");
                                schedule_chat_flush(state, friend_eh, CHAT_RETRY_AFTER);
                                let _ = tx.send(Err(format!("ChatAlreadyQueued:{pending_id}")));
                                return;
                            };
                            // Only a friend who tells a message by its id
                            // would not show one sent again twice.
                            let told_by_id = mailbox_id.is_some()
                                || (row_meta.is_some()
                                    && sender.has_feature(ed2k::messages::EMBER_FEATURE_CHAT_V2));
                            match try_send_frames_together(&sender.tx, frames) {
                                Ok(()) => {
                                    if told_by_id {
                                        super::unconfirmed_chat::note(
                                            friend_eh,
                                            sender.session_id(),
                                            super::unconfirmed_chat::Sent::Message(pending_id),
                                        );
                                    }
                                    match mark_outbound_chat_delivered(db.clone(), hash_hex.clone(), pending_id).await
                                    {
                                        Ok(expires_at) => {
                                            let _ = app_handle.emit(
                                                "ember:chat-message",
                                                serde_json::json!({
                                                    "user_hash": hex::encode(friend_eh),
                                                    "id": pending_id,
                                                    "message": message,
                                                    "direction": "sent",
                                                    "timestamp": chrono::Utc::now().timestamp(),
                                                    "expires_at": expires_at,
                                                    "msg_id": row_meta.map(|(msg_id, _)| hex::encode(msg_id)),
                                                    "reply_to": reply_to.map(hex::encode),
                                                }),
                                            );
                                            let _ = tx.send(Ok(()));
                                        }
                                        Err(error) => {
                                            // Sent, so not retried: a flush would
                                            // send it a second time.
                                            warn!(
                                                "Sent chat message remains queued because delivery persistence failed: {error}"
                                            );
                                            let _ = tx.send(Err(format!(
                                                "ChatAlreadyQueued:{pending_id}"
                                            )));
                                        }
                                    }
                                }
                                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                    schedule_chat_flush(state, friend_eh, CHAT_RETRY_AFTER);
                                    let _ = tx.send(Err(format!("ChatAlreadyQueued:{pending_id}")));
                                }
                                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                    let _ = tx.send(Err(format!("ChatAlreadyQueued:{pending_id}")));
                                }
                            }
                        }
                    }
                } else {
                    // Queue before initiating a connection. The successful
                    // `EmberFriendConnected` event flushes this durable row;
                    // sending a separate direct copy after connect races that
                    // flush and can duplicate the chat packet.
                    let queued_hash = hex::encode(friend_eh);
                    let queued_id = match queue_outbound_chat_message(
                        db.clone(),
                        queued_hash,
                        message.clone(),
                        settings.chat_disappear_secs_for(&friend_eh),
                        meta,
                    )
                    .await
                    {
                        Ok(row) if row.delivered => {
                            let _ = tx.send(Ok(()));
                            return;
                        }
                        Ok(row) => row.id,
                        Err(error) => {
                            warn!(
                                    "Refusing to auto-connect chat without a durable outbox row: {error}"
                                );
                            let _ = tx.send(Err(error));
                            return;
                        }
                    };
                    let _ = tx.send(Err(format!("ChatAlreadyQueued:{queued_id}")));
                    // Left in the chat mailbox now if they collect from it,
                    // rather than at the next round.
                    start_chat_mailbox_round(
                        state,
                        db,
                        app_handle,
                        settings,
                        ed25519_secret_key,
                        ed25519_pubkey,
                        true,
                    );
                    if awaiting_accept {
                        debug!("Chat remains queued until the friend accepts");
                    } else if state.outbound_session_tasks.contains_key(&friend_eh) {
                        debug!("Chat remains queued while an existing friend connection attempt finishes");
                    } else {
                        let db2 = db.clone();
                        let hash_hex = hex::encode(friend_eh);
                        let addr_opt =
                            tokio::task::spawn_blocking(move || db2.get_friend_address(&hash_hex))
                                .await
                                .ok()
                                .and_then(|r| r.ok())
                                .flatten();
                        if let Some((ip_str, port)) = addr_opt {
                            if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                                let addr = SocketAddr::new(ip.into(), port);
                                let reserved_at = std::time::Instant::now();
                                state
                                    .outbound_session_tasks
                                    .insert(friend_eh, reserved_at);
                                let our_user_hash = state.user_hash;
                                let our_ember_hash = ember_hash;
                                let nickname = settings.nickname.clone();
                                let client_id = crate::network::ed2k::messages::hello_client_id();
                                let tcp = advertised_tcp_port(state);
                                let udp = advertised_udp_port(state);
                                let obfs = settings.friend_session_encryption;
                                let sessions_clone = state.ember_sessions.clone();
                                let ul_tx = ul_event_tx.clone();
                                let fh = friend_hashes.clone();
                                let db3 = db.clone();
                                let ul_tx2 = ul_event_tx.clone();
                                let rv_url = settings.rendezvous_url.clone();
                                let nat_ctx = state.friend_nat_context.clone();
                                // debug! (not info!) because the Ember hash + address pair
                                // is identity-correlatable PII; we keep it for troubleshooting
                                // but don't surface it in the default log stream.
                                debug!(
                                    "Auto-connecting to friend {} for chat at {}",
                                    hex::encode(friend_eh),
                                    addr
                                );
                                tokio::spawn(async move {
                                    match ed2k::friend_connect::connect_friend_with_fallback(
                                        addr,
                                        friend_eh,
                                        our_user_hash,
                                        our_ember_hash,
                                        nickname,
                                        client_id,
                                        tcp,
                                        udp,
                                        obfs,
                                        sessions_clone.clone(),
                                        ul_tx,
                                        fh.clone(),
                                        Some(ed25519_pubkey),
                                        Some(ed25519_secret_key),
                                        rv_url,
                                        nat_ctx,
                                    )
                                    .await
                                    {
                                        Ok(_handle) => {
                                            if !fh.read().await.contains(&friend_eh) {
                                                debug!(
                                                    "Friend was removed while auto-connecting queued chat"
                                                );
                                                let _ = ul_tx2.send(upload_server::UploadEvent {
                                                    transfer_id: String::new(),
                                                    kind: upload_server::UploadEventKind::EmberFriendSearchFailed { ember_hash: friend_eh, reserved_at: Some(reserved_at) },
                                                }).await;
                                                return;
                                            }
                                            // `EmberFriendConnected` flushes the
                                            // already-queued row, so no direct
                                            // packet is sent here. Emit it
                                            // ourselves: `connect_friend_with_fallback`
                                            // returns Ok *without* emitting when it
                                            // reuses an existing session, which
                                            // would otherwise leave the message
                                            // queued indefinitely while the friend
                                            // shows online. A redundant emit is safe
                                            // — the flush is a no-op once the rows
                                            // are marked delivered. The endpoint
                                            // sentinels keep the handler's address
                                            // update and source reseed out of it;
                                            // that arm is gated on a real ip/port,
                                            // and the dial already recorded them.
                                            let _ = ul_tx2.send(upload_server::UploadEvent {
                                                transfer_id: String::new(),
                                                kind: upload_server::UploadEventKind::EmberFriendConnected {
                                                    ember_hash: friend_eh,
                                                    peer_user_hash: [0u8; 16],
                                                    ip: std::net::Ipv4Addr::UNSPECIFIED,
                                                    port: 0,
                                                },
                                            }).await;
                                        }
                                        Err(e) => {
                                            debug!(
                                                "Auto-connect for chat to {} failed: {e}",
                                                hex::encode(friend_eh)
                                            );
                                            // Stored IP is dead — clear it so the
                                            // next chat attempt skips the
                                            // multi-second TCP timeout against
                                            // the same address and goes straight
                                            // to rendezvous. One the IP filter, a ban or
                                            // a missing network interface kept us from
                                            // dialling was never tried.
                                            if !ed2k::friend_connect::friend_dial_was_refused(&e) {
                                                let hash_hex_clear = hex::encode(friend_eh);
                                                let db_for_clear = db3.clone();
                                                let _ = tokio::task::spawn_blocking(move || {
                                                    db_for_clear.clear_friend_address(&hash_hex_clear)
                                                })
                                                .await;
                                            }
                                        }
                                    }
                                    // Always release the outbound-task slot
                                    // (success or failure). On Ok the live
                                    // session lives in ember_sessions; the
                                    // slot only gated this connect attempt.
                                    let _ = ul_tx2.send(upload_server::UploadEvent {
                                        transfer_id: String::new(),
                                        kind: upload_server::UploadEventKind::EmberFriendSearchFailed { ember_hash: friend_eh, reserved_at: Some(reserved_at) },
                                    }).await;
                                });
                            } else {
                                // Stored IP wasn't a parseable v4 address —
                                // wipe it so the next attempt falls through
                                // to rendezvous instead of repeating the
                                // same parse failure. No `outbound_session_tasks`
                                // entry was inserted in this branch, so no
                                // cleanup event is required here.
                                let hash_hex_clear = hex::encode(friend_eh);
                                let db_for_clear = db.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    db_for_clear.clear_friend_address(&hash_hex_clear)
                                })
                                .await;
                                debug!("Queued chat cannot use stored invalid friend IP address");
                            }
                        } else {
                            let rv_url = settings.rendezvous_url.clone();
                            let our_uh = state.user_hash;
                            let our_eh = ember_hash;
                            let nick = settings.nickname.clone();
                            let cid = crate::network::ed2k::messages::hello_client_id();
                            let tcp = advertised_tcp_port(state);
                            let udp = advertised_udp_port(state);
                            let obfs = settings.friend_session_encryption;
                            let sess = state.ember_sessions.clone();
                            let ultx = ul_event_tx.clone();
                            let fh = friend_hashes.clone();
                            let ultx2 = ul_event_tx.clone();
                            let nat_ctx = state.friend_nat_context.clone();
                            let reserved_at = std::time::Instant::now();
                            state
                                .outbound_session_tasks
                                .insert(friend_eh, reserved_at);
                            debug!(
                                "No stored address for {}, trying rendezvous for chat",
                                hex::encode(friend_eh)
                            );
                            tokio::spawn(async move {
                                match crate::network::rendezvous::lookup(
                                    &rv_url,
                                    &our_eh,
                                    &ed25519_pubkey,
                                    &ed25519_secret_key,
                                    &friend_eh,
                                )
                                .await
                                {
                                    Ok(Some((ip, port))) => {
                                        let addr = std::net::SocketAddr::new(ip.into(), port);
                                        match ed2k::friend_connect::connect_friend_with_fallback(
                                            addr,
                                            friend_eh,
                                            our_uh,
                                            our_eh,
                                            nick,
                                            cid,
                                            tcp,
                                            udp,
                                            obfs,
                                            sess,
                                            ultx,
                                            fh.clone(),
                                            Some(ed25519_pubkey),
                                            Some(ed25519_secret_key),
                                            rv_url.clone(),
                                            nat_ctx,
                                        )
                                        .await
                                        {
                                            Ok(_handle) => {
                                                if !fh.read().await.contains(&friend_eh) {
                                                    debug!(
                                                        "Friend was removed while rendezvous-connecting queued chat"
                                                    );
                                                    let _ = ultx2.send(upload_server::UploadEvent {
                                                        transfer_id: String::new(),
                                                        kind: upload_server::UploadEventKind::EmberFriendSearchFailed { ember_hash: friend_eh, reserved_at: Some(reserved_at) },
                                                    }).await;
                                                    return;
                                                }
                                                // `EmberFriendConnected` flushes the
                                                // durable outbox row created before
                                                // this attempt. Emit it ourselves:
                                                // the connect returns Ok *without*
                                                // emitting when it reuses an existing
                                                // session, which would leave the
                                                // message queued while the friend
                                                // shows online. A redundant emit is
                                                // safe, and the endpoint sentinels
                                                // keep the handler's address update
                                                // and source reseed out of it.
                                                let _ = ultx2.send(upload_server::UploadEvent {
                                                    transfer_id: String::new(),
                                                    kind: upload_server::UploadEventKind::EmberFriendConnected {
                                                        ember_hash: friend_eh,
                                                        peer_user_hash: [0u8; 16],
                                                        ip: std::net::Ipv4Addr::UNSPECIFIED,
                                                        port: 0,
                                                    },
                                                }).await;
                                            }
                                            Err(e) => {
                                                debug!(
                                                    "Queued chat rendezvous connection failed: {e}"
                                                );
                                            }
                                        }
                                    }
                                    _ => {
                                        debug!("Queued chat friend is offline");
                                    }
                                }
                                // Always release the outbound-task slot
                                // (success or failure) so the next chat /
                                // browse / auto-retry isn't blocked for
                                // the 10-min TTL. EmberFriendSearchFailed
                                // (not EmberFriendDisconnected) avoids
                                // misleading offline UI events.
                                let _ = ultx2.send(upload_server::UploadEvent {
                                    transfer_id: String::new(),
                                    kind: upload_server::UploadEventKind::EmberFriendSearchFailed { ember_hash: friend_eh, reserved_at: Some(reserved_at) },
                                }).await;
                            });
                        }
                    }
                }
            }
        }

        NetworkCommand::SendChatTyping {
            ember_hash: friend_eh,
            typing,
        } => {
            if !settings.chat_allowed_with(&friend_eh) || !friend_hashes.read().await.contains(&friend_eh) {
                return;
            }
            let _ = send_encrypted_chat_ext(
                &state.ember_sessions,
                &ed25519_secret_key,
                friend_eh,
                ed2k::messages::EMBER_EXT_CHAT_TYPING,
                &[u8::from(typing)],
            )
            .await;
        }

        NetworkCommand::SendChatReadReceipt { ember_hash: friend_eh } => {
            if !settings.read_receipts_with(&friend_eh)
                || !friend_hashes.read().await.contains(&friend_eh)
            {
                return;
            }
            flush_pending_read_receipt(db, &state.ember_sessions, &ed25519_secret_key, friend_eh).await;
        }

        NetworkCommand::FlushChatSignals { ember_hash: friend_eh } => {
            if settings.chat_allowed_with(&friend_eh) && friend_hashes.read().await.contains(&friend_eh) {
                flush_chat_signals(db, &state.ember_sessions, &ed25519_secret_key, friend_eh).await;
            }
        }

        NetworkCommand::CancelBrowseFriend {
            ember_hash: friend_eh,
            request_id,
        } => {
            if cancel_browse_request(&mut state.pending_browse_requests, friend_eh, &request_id) {
                dispatch_browse_head(state, app_handle, friend_eh).await;
            }
        }

        NetworkCommand::BrowseSource {
            transfer_id,
            ip,
            port,
            user_hash,
            awaiting_callback,
            request_id,
            tx,
        } => {
            let started = super::source_browse::start_source_browse(
                state,
                settings,
                transfer_manager,
                source_manager,
                shared_banned_ips,
                app_handle,
                ember_hash,
                super::source_browse::SourceBrowseArgs {
                    transfer_id,
                    ip,
                    port,
                    user_hash,
                    awaiting_callback,
                    request_id,
                },
            )
            .await;
            let _ = tx.send(started);
        }

        NetworkCommand::BrowseFriend {
            ember_hash: friend_eh,
            request_id,
            filter,
            tx,
        } => {
            if !friend_hashes.read().await.contains(&friend_eh) {
                let _ = tx.send(Err("Can only browse friends".into()));
            } else if !mutual_friend_hashes.read().await.contains(&friend_eh) {
                let _ = tx.send(Err(
                    "Browse is only available after both of you have accepted the friendship"
                        .into(),
                ));
            } else {
                // `friend_browse_disabled` only refuses *inbound* listing
                // (answered with an empty BROWSE_RES). Outbound browse is
                // still allowed: hiding our share list is not the same as
                // opting out of looking at theirs.
                // See the identical `filter(|h| h.is_fresh())` in
                // `SendChatMessage` above: reusing a stale session here
                // would queue the browse request into a channel whose
                // socket write never reaches a live peer.
                let sender = state
                    .ember_sessions
                    .read()
                    .await
                    .get(&friend_eh)
                    .filter(|handle| handle.is_fresh() && handle.is_secure_v2())
                    .cloned();
                if let Some(sender) = sender {
                    match enqueue_browse_request(
                        &mut state.pending_browse_requests,
                        friend_eh,
                        request_id.clone(),
                        sender.session_id(),
                    ) {
                        Err(()) => {
                            let _ = tx.send(Err("Duplicate browse request".into()));
                        }
                        Ok(()) => {
                            set_browse_filter(&mut state.pending_browse_requests, friend_eh, &request_id, filter);
                            dispatch_browse_head(state, app_handle, friend_eh).await;
                            if browse_request_is_pending(
                                &state.pending_browse_requests,
                                friend_eh,
                                &request_id,
                            ) {
                                let _ = tx.send(Ok(()));
                            } else {
                                let _ = tx.send(Err(
                                    "Friend session closed before browse could be sent".into(),
                                ));
                            }
                        }
                    }
                } else {
                    if state.outbound_session_tasks.contains_key(&friend_eh) {
                        let _ =
                            tx.send(Err("Connecting to friend, please retry in a moment".into()));
                    } else {
                        if enqueue_browse_request(
                            &mut state.pending_browse_requests,
                            friend_eh,
                            request_id.clone(),
                            0,
                        )
                        .is_err()
                        {
                            let _ = tx.send(Err("Duplicate browse request".into()));
                            return;
                        }
                        set_browse_filter(&mut state.pending_browse_requests, friend_eh, &request_id, filter);
                        let db2 = db.clone();
                        let hash_hex = hex::encode(friend_eh);
                        let addr_opt =
                            tokio::task::spawn_blocking(move || db2.get_friend_address(&hash_hex))
                                .await
                                .ok()
                                .and_then(|r| r.ok())
                                .flatten();
                        if let Some((ip_str, port)) = addr_opt {
                            if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                                let addr = SocketAddr::new(ip.into(), port);
                                let reserved_at = std::time::Instant::now();
                                state
                                    .outbound_session_tasks
                                    .insert(friend_eh, reserved_at);
                                let our_user_hash = state.user_hash;
                                let our_ember_hash = ember_hash;
                                let nickname = settings.nickname.clone();
                                let client_id = crate::network::ed2k::messages::hello_client_id();
                                let tcp = advertised_tcp_port(state);
                                let udp = advertised_udp_port(state);
                                let obfs = settings.friend_session_encryption;
                                let sessions_clone = state.ember_sessions.clone();
                                let ul_tx = ul_event_tx.clone();
                                let fh = friend_hashes.clone();
                                let browse_event_tx = ul_event_tx.clone();
                                let ul_tx2 = ul_event_tx.clone();
                                let rv_url = settings.rendezvous_url.clone();
                                let nat_ctx = state.friend_nat_context.clone();
                                info!(
                                    "Auto-connecting to friend {} for browse at {}",
                                    hex::encode(friend_eh),
                                    addr
                                );
                                let db3 = db.clone();
                                tokio::spawn(async move {
                                    match ed2k::friend_connect::connect_friend_with_fallback(
                                        addr,
                                        friend_eh,
                                        our_user_hash,
                                        our_ember_hash,
                                        nickname,
                                        client_id,
                                        tcp,
                                        udp,
                                        obfs,
                                        sessions_clone.clone(),
                                        ul_tx,
                                        fh,
                                        Some(ed25519_pubkey),
                                        Some(ed25519_secret_key),
                                        rv_url,
                                        nat_ctx,
                                    )
                                    .await
                                    {
                                        Ok(handle) => {
                                            let _ = browse_event_tx
                                                .send(upload_server::UploadEvent {
                                                    transfer_id: String::new(),
                                                    kind: upload_server::UploadEventKind::EmberBrowseSessionReady {
                                                        ember_hash: friend_eh,
                                                        request_id,
                                                        session_id: handle.session_id,
                                                        tx,
                                                    },
                                                })
                                                .await;
                                        }
                                        Err(e) => {
                                            info!(
                                                "Auto-connect for browse to {} failed: {e}",
                                                hex::encode(friend_eh)
                                            );
                                            let _ = browse_event_tx
                                                .send(upload_server::UploadEvent {
                                                    transfer_id: String::new(),
                                                    kind: upload_server::UploadEventKind::EmberBrowseSessionFailed {
                                                        ember_hash: friend_eh,
                                                        request_id,
                                                        error: format!("Could not connect: {e}"),
                                                        tx,
                                                    },
                                                })
                                                .await;
                                            // Stored IP is dead; clear it so
                                            // the next browse / chat attempt
                                            // jumps straight to rendezvous
                                            // instead of paying for the same
                                            // dial timeout. Same rationale as
                                            // the chat path above, and the same
                                            // exception.
                                            if !ed2k::friend_connect::friend_dial_was_refused(&e) {
                                                let hash_hex_clear = hex::encode(friend_eh);
                                                let _ = tokio::task::spawn_blocking(move || {
                                                    db3.clear_friend_address(&hash_hex_clear)
                                                })
                                                .await;
                                            }
                                        }
                                    }
                                    // Always release the outbound-task slot
                                    // (success or failure). On Ok the live
                                    // session lives in ember_sessions; the
                                    // slot only gated this connect attempt.
                                    let _ = ul_tx2.send(upload_server::UploadEvent {
                                        transfer_id: String::new(),
                                        kind: upload_server::UploadEventKind::EmberFriendSearchFailed { ember_hash: friend_eh, reserved_at: Some(reserved_at) },
                                    }).await;
                                });
                            } else {
                                // Stored IP isn't a parseable v4 address; wipe
                                // it so the next attempt falls through to
                                // rendezvous. No outbound-task slot was
                                // inserted in this branch.
                                let hash_hex_clear = hex::encode(friend_eh);
                                let db_for_clear = db.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    db_for_clear.clear_friend_address(&hash_hex_clear)
                                })
                                .await;
                                let _ = remove_browse_request(
                                    &mut state.pending_browse_requests,
                                    friend_eh,
                                    &request_id,
                                );
                                let _ = tx.send(Err("Invalid friend IP address".into()));
                            }
                        } else {
                            let rv_url = settings.rendezvous_url.clone();
                            let our_uh = state.user_hash;
                            let our_eh = ember_hash;
                            let nick = settings.nickname.clone();
                            let cid = crate::network::ed2k::messages::hello_client_id();
                            let tcp = advertised_tcp_port(state);
                            let udp = advertised_udp_port(state);
                            let obfs = settings.friend_session_encryption;
                            let sess = state.ember_sessions.clone();
                            let ultx = ul_event_tx.clone();
                            let fh = friend_hashes.clone();
                            let app2 = app_handle.clone();
                            let browse_event_tx = ul_event_tx.clone();
                            let ultx2 = ul_event_tx.clone();
                            let nat_ctx = state.friend_nat_context.clone();
                            let reserved_at = std::time::Instant::now();
                            state
                                .outbound_session_tasks
                                .insert(friend_eh, reserved_at);
                            info!(
                                "No stored address for {}, trying rendezvous for browse",
                                hex::encode(friend_eh)
                            );
                            tokio::spawn(async move {
                                match crate::network::rendezvous::lookup(
                                    &rv_url,
                                    &our_eh,
                                    &ed25519_pubkey,
                                    &ed25519_secret_key,
                                    &friend_eh,
                                )
                                .await
                                {
                                    Ok(Some((ip, port))) => {
                                        let addr = std::net::SocketAddr::new(ip.into(), port);
                                        match ed2k::friend_connect::connect_friend_with_fallback(
                                            addr,
                                            friend_eh,
                                            our_uh,
                                            our_eh,
                                            nick,
                                            cid,
                                            tcp,
                                            udp,
                                            obfs,
                                            sess,
                                            ultx,
                                            fh,
                                            Some(ed25519_pubkey),
                                            Some(ed25519_secret_key),
                                            rv_url.clone(),
                                            nat_ctx,
                                        )
                                        .await
                                        {
                                            Ok(handle) => {
                                                let _ = app2.emit(
                                                    "ember:friend-online",
                                                    serde_json::json!({
                                                        "user_hash": hex::encode(friend_eh),
                                                    }),
                                                );
                                                let _ = browse_event_tx
                                                    .send(upload_server::UploadEvent {
                                                        transfer_id: String::new(),
                                                        kind: upload_server::UploadEventKind::EmberBrowseSessionReady {
                                                            ember_hash: friend_eh,
                                                            request_id,
                                                            session_id: handle.session_id,
                                                            tx,
                                                        },
                                                    })
                                                    .await;
                                            }
                                            Err(e) => {
                                                let _ = browse_event_tx
                                                    .send(upload_server::UploadEvent {
                                                        transfer_id: String::new(),
                                                        kind: upload_server::UploadEventKind::EmberBrowseSessionFailed {
                                                            ember_hash: friend_eh,
                                                            request_id,
                                                            error: format!("Could not connect: {e}"),
                                                            tx,
                                                        },
                                                    })
                                                    .await;
                                            }
                                        }
                                    }
                                    _ => {
                                        let _ = browse_event_tx
                                            .send(upload_server::UploadEvent {
                                                transfer_id: String::new(),
                                                kind: upload_server::UploadEventKind::EmberBrowseSessionFailed {
                                                    ember_hash: friend_eh,
                                                    request_id,
                                                    error: "Friend is offline".into(),
                                                    tx,
                                                },
                                            })
                                            .await;
                                    }
                                }
                                // Always release the outbound-task slot
                                // (success or failure). EmberFriendSearchFailed
                                // not EmberFriendDisconnected — see chat path.
                                let _ = ultx2.send(upload_server::UploadEvent {
                                    transfer_id: String::new(),
                                    kind: upload_server::UploadEventKind::EmberFriendSearchFailed { ember_hash: friend_eh, reserved_at: Some(reserved_at) },
                                }).await;
                            });
                        }
                    }
                }
            }
        }

        NetworkCommand::FriendRemoved {
            ember_hash: removed_hash,
            tx,
        } => {
            super::friends::forget_friend_network_state(
                state,
                settings,
                app_handle,
                upload_queue,
                transfer_manager,
                removed_hash,
                "Friend was removed",
            )
            .await;
            let _ = tx.send(());
        }

        NetworkCommand::DeclineFriendRequest {
            ember_hash: decline_hash,
        } => {
            // The queued row is the authority on whether a refusal is owed and
            // where the sender was last seen. `reject_and_queue_friend_decline`
            // wrote it in the same transaction that deleted the request, so by
            // the time this runs the address here is the only copy left.
            let db_lookup = db.clone();
            let queued =
                tokio::task::spawn_blocking(move || db_lookup.pending_friend_request_declines())
                    .await
                    .ok()
                    .and_then(|rows| rows.ok())
                    .and_then(|rows| {
                        rows.into_iter()
                            .find(|(hash, ..)| hash == &hex::encode(decline_hash))
                    });
            let Some((hash_hex, last_ip, last_port)) = queued else {
                debug!(
                    "No friend-request decline owed to {}",
                    hex::encode(decline_hash)
                );
                return;
            };
            let stored = last_ip
                .parse::<std::net::IpAddr>()
                .ok()
                .filter(|_| last_port > 0)
                .map(|ip| std::net::SocketAddr::new(ip, last_port));
            // Same delivery path the retry sweep uses, so a rejection gets the
            // rendezvous fallback too rather than only the stored address. The
            // row stays queued if this attempt fails.
            tokio::spawn(crate::network::deliver_friend_request_verdict(
                crate::network::FriendRequestVerdict::Decline,
                db.clone(),
                settings.rendezvous_url.clone(),
                hash_hex,
                decline_hash,
                stored,
                state.user_hash,
                ember_hash,
                settings.nickname.clone(),
                crate::network::ed2k::messages::hello_client_id(),
                advertised_tcp_port(state),
                advertised_udp_port(state),
                settings.friend_session_encryption,
                ed25519_pubkey,
                ed25519_secret_key,
            ));
        }

        NetworkCommand::RetractFriendRequest {
            ember_hash: retract_hash,
        } => {
            deliver_owed_verdict(
                crate::network::FriendRequestVerdict::Withdraw,
                retract_hash,
                db,
                state,
                settings,
                ember_hash,
                ed25519_pubkey,
                ed25519_secret_key,
            )
            .await;
        }

        NetworkCommand::NotifyFriendRemoved {
            ember_hash: removed_hash,
        } => {
            deliver_owed_verdict(
                crate::network::FriendRequestVerdict::Remove,
                removed_hash,
                db,
                state,
                settings,
                ember_hash,
                ed25519_pubkey,
                ed25519_secret_key,
            )
            .await;
        }

        NetworkCommand::FindFriendAndConnect {
            ember_hash: target_hash,
        } => {
            // Skip if the friend is already online or has a live
            // session. Mirrors the pre-existing guard in
            // `RetryFriendSearch`. Without this, the new
            // `EmberFriendSearchFailed` cleanup (which clears
            // `outbound_session_tasks[target_hash]` even when a
            // session for `target_hash` is alive) would let a
            // subsequent `FindFriendAndConnect` re-trigger a
            // wasteful rendezvous + dial against a peer we're
            // already talking to.
            if state.online_friends.contains_key(&target_hash)
                || state
                    .ember_sessions
                    .read()
                    .await
                    .get(&target_hash)
                    .is_some_and(|h| h.is_fresh())
            {
                debug!(
                    "FindFriendAndConnect: {} already online/connected, skipping",
                    hex::encode(target_hash),
                );
            } else if let std::collections::hash_map::Entry::Vacant(e) =
                state.outbound_session_tasks.entry(target_hash)
            {
                e.insert(std::time::Instant::now());
                let _ = app_handle.emit(
                    "ember:friend-searching",
                    serde_json::json!({
                        "user_hash": hex::encode(target_hash),
                    }),
                );
                spawn_rendezvous_friend_lookup(
                    settings,
                    state,
                    db,
                    ember_hash,
                    target_hash,
                    app_handle,
                    friend_hashes,
                    ul_event_tx,
                    ed25519_pubkey,
                    ed25519_secret_key,
                );
            }
        }

        NetworkCommand::ForceRendezvousRegister => {
            // Expire the heartbeat clock so the network loop's next tick
            // re-publishes intro + pairwise presence without waiting ~120s.
            state.rendezvous_last_register = None;
            state.rendezvous_force_register_at = Some(tokio::time::Instant::now());
        }

        NetworkCommand::RetryFriendSearch {
            ember_hash: target_hash,
            tx,
        } => {
            let hash_hex = hex::encode(target_hash);

            if !friend_hashes.read().await.contains(&target_hash) {
                let _ = tx.send(Err("Can only retry search for friends".into()));
                return;
            }

            if state.online_friends.contains_key(&target_hash)
                || state
                    .ember_sessions
                    .read()
                    .await
                    .get(&target_hash)
                    .is_some_and(|h| h.is_fresh())
            {
                info!("RetryFriendSearch: {} already online/connected", hash_hex);
                let _ = tx.send(Ok(()));
                return;
            }

            // Same in-flight guard `FindFriendAndConnect` applies. Without it a
            // retry pressed while the first attempt is still running dogpiles
            // the rendezvous and races two `connect_friend_with_fallback` dials
            // at one identity — and `outbound_session_tasks` holds a single
            // entry per target, so the insert below would overwrite the running
            // attempt's marker and leave the cleanup sweep able to see only one
            // of the two. A search is already underway, which is what the user
            // asked for, so this reports success rather than an error.
            if state.outbound_session_tasks.contains_key(&target_hash) {
                info!(
                    "RetryFriendSearch: {} already has a search in flight",
                    hash_hex
                );
                let _ = tx.send(Ok(()));
                return;
            }

            state
                .outbound_session_tasks
                .insert(target_hash, std::time::Instant::now());
            let _ = app_handle.emit(
                "ember:friend-searching",
                serde_json::json!({
                    "user_hash": hash_hex,
                }),
            );

            spawn_rendezvous_friend_lookup(
                settings,
                state,
                db,
                ember_hash,
                target_hash,
                app_handle,
                friend_hashes,
                ul_event_tx,
                ed25519_pubkey,
                ed25519_secret_key,
            );

            let _ = tx.send(Ok(()));
        }

        NetworkCommand::GetPeerReputationBatch { user_hashes, tx } => {
            // Decay once for the whole batch, for the same reason the
            // single-peer arm does it: the UI should see the score the tracker
            // would act on.
            state.reputation.maybe_decay();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            // Read the manual-ban set once rather than per hash: it is behind a
            // `std::sync::RwLock` shared with the upload server.
            let manual_bans = shared_banned_hashes.read().ok();
            let mut out: HashMap<String, Option<PeerReputationInfo>> =
                HashMap::with_capacity(user_hashes.len());
            for user_hash in user_hashes {
                let manual_banned = manual_bans
                    .as_ref()
                    .map(|s| s.contains(&user_hash))
                    .unwrap_or(false);
                let info = match state.reputation.get_peer(&user_hash) {
                    Some(p) => Some(PeerReputationInfo {
                        score: p.score,
                        successful_transfers: p.successful_transfers,
                        failed_transfers: p.failed_transfers,
                        is_banned: p.is_banned(now) || manual_banned,
                        first_seen: p.first_seen,
                        last_interaction: p.last_interaction,
                    }),
                    // Manual ban with no tracker history still needs a row so
                    // the Known Clients Trust column shows "banned".
                    None if manual_banned => Some(PeerReputationInfo {
                        score: 0,
                        successful_transfers: 0,
                        failed_transfers: 0,
                        is_banned: true,
                        first_seen: now,
                        last_interaction: now,
                    }),
                    None => None,
                };
                out.insert(hex::encode(user_hash), info);
            }
            let _ = tx.send(out);
        }

        NetworkCommand::GetReputationStats { tx } => {
            let by_hand = shared_banned_hashes.read().map(|s| s.clone()).unwrap_or_default();
            let _ = tx.send(ReputationStatsInfo {
                tracked_peers: state.reputation.tracked_count(),
                banned_peers: state.reputation.banned_count(&by_hand),
                banned_ips: state.banned_ips.len(),
            });
        }

        NetworkCommand::ListBehaviourBans { tx } => {
            let by_hand = shared_banned_hashes.read().map(|s| s.clone()).unwrap_or_default();
            let _ = tx.send(state.reputation.bans_for_behaviour(&by_hand));
        }

        NetworkCommand::LiftAutoBan { ip, user_hash, tx } => {
            let by_hand = user_hash
                .is_some_and(|hash| shared_banned_hashes.read().is_ok_and(|set| set.contains(&hash)));
            if let Some(hash) = user_hash.filter(|_| !by_hand) {
                state.reputation.clear_ban(&hash);
            }
            let Some(ip) = ip else {
                let _ = tx.send(Ok(!by_hand));
                return;
            };
            note_ban_change();
            let write_db = db.clone();
            let written = run_ban_write(move || write_db.lift_auto_ban(ip)).await;
            let outcome = match written {
                Ok(Ok(held)) => {
                    state.reputation.clear_ip_ban(ip);
                    state.corruption_blackbox.forgive(ip);
                    ed2k::upload::forgive_address(ip).await;
                    // It stays shut for a peer the user banned there.
                    if !held {
                        state.banned_ips.remove(&ip);
                        if let Ok(mut shared) = shared_banned_ips.write() {
                            *shared = state.banned_ips.clone();
                        }
                        for pfs in state.per_file_sources.values_mut() {
                            pfs.release_banned(ip);
                        }
                    }
                    info!("Lifted the automatic ban on {ip}");
                    Ok(!held && !by_hand)
                }
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("the ban could not be written".to_string()),
            };
            let _ = tx.send(outcome);
        }

        NetworkCommand::Shutdown { .. } => {}
    }
}

#[cfg(test)]
mod search_request_tests {
    use super::{
        is_filter_only_search, kad_lookup_keyword, related_search_expression,
        server_keyword_expression, server_reply_match_terms,
    };
    use crate::network::kad::messages::{
        build_search_expression_with_node, search_expression_uses_64bit, SearchConstraints,
    };
    use crate::search::query::parse;

    #[test]
    fn a_server_without_large_files_gets_its_size_limit_in_32_bits() {
        const GIB: u64 = 1 << 30;
        let expr = parse("movie").unwrap();
        let expr_for = |constraints: &SearchConstraints| {
            build_search_expression_with_node(Some(expr.to_wire_bytes()), constraints)
        };
        let over = SearchConstraints {
            min_size: Some(GIB),
            max_size: Some(8 * GIB),
            ..Default::default()
        };
        let full = expr_for(&over);
        assert!(search_expression_uses_64bit(&full));
        assert_eq!(
            server_keyword_expression(&full, Some(&expr), &over, true).as_deref(),
            Some(full.as_slice()),
            "a large-file server is sent the search unchanged"
        );
        let clamped = server_keyword_expression(&full, Some(&expr), &over, false).unwrap();
        assert!(!search_expression_uses_64bit(&clamped));
        assert_eq!(
            clamped,
            expr_for(&SearchConstraints {
                max_size: Some(u64::from(u32::MAX)),
                ..over
            })
        );

        // Nothing such a server indexes can meet a minimum past 4 GiB.
        let big_min = SearchConstraints {
            min_size: Some(5 * GIB),
            ..Default::default()
        };
        let full = expr_for(&big_min);
        assert_eq!(server_keyword_expression(&full, Some(&expr), &big_min, false), None);

        // A search with no size past 4 GiB goes out as it is.
        let small = SearchConstraints {
            max_size: Some(GIB),
            ..Default::default()
        };
        let full = expr_for(&small);
        assert_eq!(
            server_keyword_expression(&full, Some(&expr), &small, false).as_deref(),
            Some(full.as_slice())
        );
    }

    const HASH: &str = "AABBCCDDEEFF00112233445566778899";

    fn lookup(query: &str) -> Option<String> {
        let terms = parse(query).unwrap().required_terms();
        kad_lookup_keyword(&terms).cloned()
    }

    #[test]
    fn the_kad_lookup_word_is_the_first_of_the_longest() {
        assert_eq!(lookup("linux mint iso").as_deref(), Some("linux"));
        assert_eq!(lookup("abcd wxyz").as_deref(), Some("abcd"));
        assert_eq!(lookup("star wars").as_deref(), Some("star"));
        // A trailing three-letter word ties at best, and a tie keeps the
        // earlier word.
        assert_eq!(lookup("foo bar mp3").as_deref(), Some("foo"));
        assert_eq!(lookup("ubuntu iso").as_deref(), Some("ubuntu"));
        assert_eq!(lookup("mp3").as_deref(), Some("mp3"));
        assert_eq!(kad_lookup_keyword(&[]), None);
        assert_eq!(lookup("big flac").as_deref(), Some("flac"));
        // Bytes, as the publisher counts them: two CJK characters are six.
        assert_eq!(lookup("abcd 東京").as_deref(), Some("東京"));
    }

    /// `matrix OR reloaded` was looked up as `reloaded` alone.
    #[test]
    fn an_or_is_looked_up_on_kad_by_each_of_its_sides() {
        let lookup = |query: &str| super::kad_lookup_keywords(&parse(query).unwrap());
        let one = |keyword: &str| (vec![keyword.to_string()], false);
        assert_eq!(lookup("matrix OR reloaded"), (vec!["matrix".into(), "reloaded".into()], false));
        assert_eq!(lookup("(big lebowski) OR (blade runner)").0, ["lebowski", "runner"]);
        assert_eq!(lookup("(ubuntu OR debian) 24").0, ["ubuntu", "debian"]);
        // One key holds every match when some word is in all of them.
        assert_eq!(lookup("matrix (dvd OR bluray)"), one("matrix"));
        assert_eq!(lookup("matrix reloaded -cam"), one("reloaded"));
        assert_eq!(lookup("matrix OR matrix"), one("matrix"));
        let (keywords, left_out) = lookup("one1 OR two2 OR three OR four");
        assert_eq!((keywords.len(), left_out), (3, true));
    }

    #[test]
    fn the_related_request_is_the_bare_term_whatever_the_filters() {
        let term = format!("related::{HASH}");
        let wire = related_search_expression(&term);
        let mut expected = vec![0x01];
        expected.extend_from_slice(&(term.len() as u16).to_le_bytes());
        expected.extend_from_slice(term.as_bytes());
        assert_eq!(wire, expected, "no AND node, no constraint leaf");
    }

    #[test]
    fn filters_alone_search_only_with_an_empty_box_and_no_seed() {
        let none: Vec<String> = Vec::new();
        let seed = vec![HASH.to_lowercase()];
        assert!(is_filter_only_search("", true, &none));
        assert!(is_filter_only_search("   ", true, &none));
        assert!(!is_filter_only_search("", false, &none));
        // Every word under the 3-byte minimum is not an empty box.
        assert!(!is_filter_only_search("a b", true, &none));
        assert!(!is_filter_only_search("", true, &seed), "a related search's filters narrow its rows");
    }

    #[test]
    fn server_reply_terms_are_the_positive_words_of_a_plain_search() {
        let expr = parse("matrix reloaded -cam").unwrap();
        assert_eq!(
            server_reply_match_terms(Some(&expr), false),
            vec!["matrix".to_string(), "reloaded".to_string()]
        );
    }

    #[test]
    fn server_reply_terms_accept_everything_where_a_row_need_not_share_a_word() {
        let plain = parse("matrix").unwrap();
        assert!(server_reply_match_terms(Some(&plain), true).is_empty(), "related");
        assert!(server_reply_match_terms(None, false).is_empty(), "filter-only");
        let directive = parse(&format!("related::{HASH} video")).unwrap();
        assert!(server_reply_match_terms(Some(&directive), false).is_empty());
        let own_letter = parse("straße").unwrap();
        assert!(server_reply_match_terms(Some(&own_letter), false).is_empty());
        // Any other word is one a late answer to another search is told by.
        use crate::search::query::name_contains_any_term;
        for (word, answer) in [("café", "CAFE Paris.avi"), ("война", "Война и мир.avi"), ("東京", "東京物語.avi")] {
            let terms = server_reply_match_terms(Some(&parse(word).unwrap()), false);
            assert!(!terms.is_empty(), "{word}");
            assert!(name_contains_any_term(answer, &terms), "{word}");
            assert!(!name_contains_any_term("ubuntu.iso", &terms), "{word}");
        }
    }
}

#[cfg(test)]
mod friends_only_offer_tests {
    use super::friends_only_offer_refusal;

    fn code(error: Option<String>) -> Option<String> {
        error.map(|e| {
            let envelope: serde_json::Value = serde_json::from_str(&e).expect("a coded error");
            envelope["code"].as_str().expect("with a code").to_string()
        })
    }

    #[test]
    fn a_friend_who_honours_the_marking_gets_any_file() {
        for (restricted, trusted) in [(true, true), (true, false), (false, false), (false, true)] {
            assert_eq!(friends_only_offer_refusal(restricted, trusted, true), None);
        }
    }

    #[test]
    fn an_older_friend_gets_only_a_file_known_to_be_public() {
        assert_eq!(friends_only_offer_refusal(false, true, false), None);
        assert_eq!(
            code(friends_only_offer_refusal(true, true, false)).as_deref(),
            Some("peers_offer_needs_newer_ember")
        );
        assert_eq!(
            code(friends_only_offer_refusal(true, false, false)).as_deref(),
            Some("peers_offer_needs_newer_ember")
        );
        assert_eq!(
            code(friends_only_offer_refusal(false, false, false)).as_deref(),
            Some("peers_offer_library_unconfirmed")
        );
    }
}

#[cfg(test)]
mod reconcile_helper_tests {
    use super::*;

    fn library_row(hash: [u8; 16], path: &str, shared: bool) -> FileInfo {
        serde_json::from_value(serde_json::json!({
            "id": path, "name": "a.bin", "path": path, "size": 1,
            "hash": hex::encode(hash), "extension": "bin", "modified_at": 0,
            "shared": shared,
        }))
        .unwrap()
    }

    #[test]
    fn a_copy_its_folders_list_leaves_out_does_not_deny_the_shared_one() {
        let (listed, by_user, alone) = ([0xD1; 16], [0xD2; 16], [0xD3; 16]);
        let rows = vec![
            (listed, "listed/left-out.bin".to_string()),
            (by_user, "listed/left-out.bin".to_string()),
            (by_user, "whole/unshared-while-hashing.bin".to_string()),
            (alone, "listed/left-out.bin".to_string()),
        ];
        let chosen = |path: &str| path.starts_with("whole/");
        let denied: HashSet<_> =
            denied_by_rows(rows, &HashSet::from([listed, by_user]), chosen).into_iter().collect();
        assert_eq!(
            denied,
            HashSet::from([(by_user, false), (alone, false)]),
            "the user's unshare stands over a shared copy, and a file with none is denied as before"
        );
    }

    /// A partly shared folder holds files its list never named beside ones the
    /// user took off it; only the first are no choice of theirs.
    #[test]
    fn a_file_the_user_took_off_a_list_is_unshared_by_choice() {
        let key = crate::search::index::normalize_path_key;
        let sep = std::path::MAIN_SEPARATOR;
        let root = std::env::temp_dir().join("ember-listed").to_string_lossy().into_owned();
        let at = |name: &str| format!("{root}{sep}{name}");
        let settings = AppSettings {
            pending_folder_allowlists: HashMap::from([(key(&root), vec![key(&at("listed.bin"))])]),
            withheld_folder_files: HashMap::from([(key(&root), vec![key(&at("taken-off.bin"))])]),
            pending_share_states: HashMap::from([
                (key(&at("hashing.bin")), false),
                (key(&at("wanted.bin")), true),
            ]),
            ..AppSettings::default()
        };
        let chosen = unshared_by_choice(&settings);
        assert!(!chosen(&at("never-named.bin")));
        assert!(!chosen(&at("wanted.bin")));
        for name in ["listed.bin", "taken-off.bin", "hashing.bin"] {
            assert!(chosen(&at(name)), "{name}");
        }
        assert!(chosen(&format!("{root}-elsewhere{sep}any.bin")), "no list has a say there");
    }

    /// A new name makes the keyword records due again, as they carry the old one.
    #[test]
    fn a_renamed_file_loses_its_keyword_stamp_and_no_other() {
        let _lock = crate::storage::share_intent::test_store_lock();
        let hash = [0xD6; 16];
        let (mut known, mut fresh) = (KnownFileList::new(), HashMap::new());
        let row = library_row(hash, "/a.bin", true);
        write_known_record(&mut known, hash, &row, &mut fresh, false);
        known.set_last_ember_keyword_publish(&hash, 77);
        known.set_last_ember_source_publish(&hash, 78);

        assert!(!known_record_renamed(&known, &hash, &row));
        write_known_record(&mut known, hash, &row, &mut fresh, false);
        assert_eq!(known.find_by_hash(&hash).unwrap().last_ember_keyword_publish, 77);

        let renamed = FileInfo { name: "b.bin".into(), path: "/b.bin".into(), ..row };
        assert!(known_record_renamed(&known, &hash, &renamed));
        write_known_record(&mut known, hash, &renamed, &mut fresh, false);
        let record = known.find_by_hash(&hash).unwrap();
        assert_eq!((record.last_ember_keyword_publish, record.last_ember_source_publish), (0, 78));
    }

    #[test]
    fn a_users_denial_outlasts_a_row_that_still_says_shared() {
        let _lock = crate::storage::share_intent::test_store_lock();
        crate::storage::share_intent::clear_force_unshared_for_tests();
        let base = std::env::temp_dir().join(format!(
            "ember-stale-row-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let store = crate::storage::share_intent::initialize(&base).unwrap();
        let (unshared, mixed) = ([0xD4; 16], [0xD5; 16]);
        store.set_explicit_batch(&[(unshared, false)]).unwrap();

        // The row is behind the unshare, so the reconcile adds no denial.
        assert!(denied_by_rows(Vec::new(), &HashSet::from([unshared]), |_| true).is_empty());
        let mut known = KnownFileList::new();
        let mut fresh = HashMap::new();
        write_known_record(&mut known, unshared, &library_row(unshared, "/a.bin", true), &mut fresh, false);
        assert!(!known.find_by_hash(&unshared).unwrap().is_shared);
        assert_eq!(
            store.unshare_origin(&unshared),
            Some(crate::storage::share_intent::UnshareOrigin::User)
        );

        // Without one, the shared copy written first makes the record's flag.
        for (path, shared) in [("/b.bin", true), ("/list/b.bin", false)] {
            write_known_record(&mut known, mixed, &library_row(mixed, path, shared), &mut fresh, false);
        }
        assert!(known.find_by_hash(&mixed).unwrap().is_shared);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn cancel_deletes_the_part_met_in_the_earlier_folder_its_part_is_in() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-cancel-met-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let (old, new, data) = (base.join("old"), base.join("new"), base.join("data"));
        for dir in [old.join("Temp"), new.join("Temp"), data.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let settings = AppSettings {
            download_folder: new.to_string_lossy().into_owned(),
            previous_download_folders: vec![old.to_string_lossy().into_owned()],
            ..AppSettings::default()
        };
        crate::security::filesystem::initialize_approved_roots(&data, &settings.download_roots())
            .unwrap();
        let part = old
            .join("Temp")
            .join(format!("{}.part", uuid::Uuid::new_v4()));
        std::fs::write(&part, vec![0u8; 16]).unwrap();
        let met = part.with_extension("part.met");
        std::fs::write(&met, b"met").unwrap();
        let tracker = ed2k::part_tracker::PartTracker::new(16, &part);

        tracker.delete_met(std::slice::from_ref(&settings.download_folder));
        assert!(met.exists(), "the current folder alone does not reach it");
        tracker.delete_met(&met_delete_roots(&settings));
        assert!(!met.exists());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn drain_removes_every_indexed_handoff_and_returns_only_wanted() {
        let (kept, unused, foreign) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        let mut fresh = HashMap::from([
            (kept, vec![[0xAA; 16]]),
            (unused, vec![[0xBB; 16]]),
            (foreign, vec![[0xCC; 16]]),
        ]);
        let index = HashSet::from([kept, unused]);
        let wanted = HashSet::from([kept]);
        let drained = drain_fresh_part_hashes(&mut fresh, &index, &wanted);
        assert_eq!(drained, HashMap::from([(kept, vec![[0xAA; 16]])]));
        assert_eq!(
            fresh.keys().copied().collect::<Vec<_>>(),
            vec![foreign],
            "handoffs for indexed files are drained even when unused; others stay"
        );
    }

    #[tokio::test]
    async fn part_presence_probe_records_only_existing_parts() {
        let dir = std::env::temp_dir().join(format!(
            "ember-part-presence-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let present_id = format!("present-{}", rand::random::<u64>());
        let absent_id = format!("absent-{}", rand::random::<u64>());
        let present_path = dir.join(format!("{present_id}.part"));
        std::fs::write(&present_path, b"x").unwrap();
        spawn_part_presence_probe(vec![
            (present_id.clone(), present_path),
            (absent_id.clone(), dir.join(format!("{absent_id}.part"))),
        ]);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !part_presence().lock().present.contains(&present_id) {
            assert!(std::time::Instant::now() < deadline, "probe never landed");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(!part_presence().lock().present.contains(&absent_id));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_part_found_for_the_first_time_asks_for_another_drain() {
        let ids = |list: &[&str]| list.iter().map(|id| id.to_string()).collect::<HashSet<_>>();
        let mut presence = PartPresence::default();
        presence.land(1, ids(&["a"]));
        assert!(std::mem::take(&mut presence.grew));

        presence.land(2, ids(&["a"]));
        assert!(!presence.grew, "the same answer again offers nothing new");
        presence.land(3, ids(&[]));
        assert!(!presence.grew, "nor does a part going away");

        presence.land(2, ids(&["b"]));
        assert!(!presence.grew, "an older probe landing late is ignored");
        assert!(presence.present.is_empty());

        presence.land(4, ids(&["b"]));
        assert!(presence.grew);
        assert_eq!(presence.present, ids(&["b"]));
    }
}
