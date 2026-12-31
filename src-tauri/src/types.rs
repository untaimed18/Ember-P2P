use crate::network::kad::types::{DEFAULT_TCP_PORT, DEFAULT_UDP_PORT};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileInfo {
    pub id: String,
    pub name: String,
    pub path: String,
    pub size: u64,
    pub hash: String,
    /// AICH root hash (SHA-1 Merkle tree over 180KB blocks), hex-encoded
    #[serde(default)]
    pub aich_hash: String,
    /// Streaming BLAKE3 of file contents (slice 18), hex-encoded. Empty when
    /// unknown (legacy share / not yet hashed). Discovery still keys off
    /// eD2K MD4 in [`Self::hash`].
    #[serde(default)]
    pub ember_file_hash: String,
    pub extension: String,
    pub modified_at: i64,
    /// Upload priority: "verylow", "low", "normal", "high", "release", "auto"
    #[serde(default = "default_file_priority")]
    pub priority: String,
    /// Requests received this session
    #[serde(default)]
    pub requests: u32,
    /// Requests accepted this session
    #[serde(default)]
    pub accepted: u32,
    /// Bytes uploaded for this file this session
    #[serde(default)]
    pub bytes_transferred: u64,
    /// All-time requests (from known.met)
    #[serde(default)]
    pub alltime_requests: u32,
    /// All-time accepted requests (from known.met)
    #[serde(default)]
    pub alltime_accepted: u32,
    /// All-time bytes uploaded for this file (from known.met)
    #[serde(default)]
    pub alltime_transferred: u64,
    /// Number of known complete sources
    #[serde(default)]
    pub complete_sources: u32,
    /// Folder path (directory containing the file)
    #[serde(default)]
    pub folder: String,
    /// Whether this file is actively shared (user can toggle off to stop publishing)
    #[serde(default = "default_true")]
    pub shared: bool,
    /// Restricts an otherwise-shared file to mutual friends. Only meaningful
    /// while `shared` is true. A friends-only file is never offered to an
    /// ed2k server, published to KAD, listed in a public browse answer, or
    /// served to a peer that is not an authenticated mutual friend — hiding
    /// it from browse alone would still leak it through search.
    #[serde(default)]
    pub friends_only: bool,
    /// Whether this file is currently published on KAD (runtime status)
    #[serde(default)]
    pub shared_kad: bool,
    /// Whether this file is currently offered to an ed2k server (runtime status)
    #[serde(default)]
    pub shared_ed2k: bool,
    /// Whether a source record for this file is live on the Ember DHT
    /// (runtime status). Set only once storers have acknowledged the
    /// publish, so it means "other Ember users can find this", not
    /// "we tried".
    #[serde(default)]
    pub shared_ember: bool,
}

impl FileInfo {
    /// True when this file may be advertised to the open network: offered to
    /// an ed2k server, published to KAD, or listed in a public browse answer.
    /// Every such path must go through this rather than testing `shared`
    /// directly, otherwise a friends-only file stays hidden from browse but
    /// remains discoverable by search.
    #[inline]
    pub fn is_public_listable(&self) -> bool {
        self.is_offered() && !self.friends_only
    }

    /// True when this file may be listed to, or served to, an authenticated
    /// mutual friend. Friends see public and friends-only shares alike.
    #[inline]
    pub fn is_friend_visible(&self) -> bool {
        self.is_offered()
    }

    /// True when the file is offered to anyone at all: shared, and not of a
    /// type the user never shares (`sharing::never_shared`). `shared` alone is
    /// the choice made for the file, for code that keeps or restores it.
    #[inline]
    pub fn is_offered(&self) -> bool {
        self.shared && !crate::sharing::never_shared::is_never_shared(&self.name)
    }
}

fn default_true() -> bool {
    true
}

/// Web services a fresh profile starts with.
///
/// The availability lookup ships configured rather than empty. The feature
/// exists to answer "why will this download not finish?", and a lookup you have
/// to go and set up before you can ask is a lookup you will not use on the day
/// you need it. It costs nothing until it is clicked: nothing is contacted, and
/// nothing about it runs in the background.
///
/// This is also what an existing profile picks up, since a `config.json`
/// written before the field existed has no key for `serde` to read.
fn default_web_services() -> Vec<crate::webservices::WebService> {
    vec![crate::webservices::WebService {
        name: crate::webservices::EXAMPLE_SERVICE_NAME.to_string(),
        url: crate::webservices::EXAMPLE_SERVICE_URL.to_string(),
    }]
}

/// One of [`AppSettings::unopened_shares`]: the folder, and what limited its
/// sharing, or it would come back shared whole.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnopenedShare {
    pub folder: String,
    /// Its part of [`AppSettings::pending_folder_allowlists`].
    #[serde(default)]
    pub allowlists: std::collections::HashMap<String, Vec<String>>,
    /// Its part of [`AppSettings::withheld_folder_files`].
    #[serde(default)]
    pub withheld: std::collections::HashMap<String, Vec<String>>,
}

fn default_filename_cleanups() -> String {
    crate::search::cleanup::DEFAULT_CLEANUP_STRINGS.to_string()
}

fn default_file_priority() -> String {
    "normal".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: String,
    pub addresses: Vec<String>,
    pub nickname: String,
    pub last_seen: i64,
    pub files_shared: u32,
    pub banned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transfer {
    pub id: String,
    pub file_name: String,
    pub file_hash: String,
    pub peer_id: String,
    pub peer_name: String,
    pub direction: TransferDirection,
    pub status: TransferStatus,
    pub progress: f64,
    pub speed: u64,
    pub total_size: u64,
    /// Session transferred bytes (eMule: GetTransferred). For uploads this
    /// is cumulative wire bytes and may exceed [`total_size`] when the peer
    /// re-requests blocks.
    pub transferred: u64,
    /// Unique completed size (eMule: GetCompletedSize). For downloads this
    /// includes resumed data; for uploads it is unique per-part coverage
    /// this session (re-requests do not inflate it).
    #[serde(default)]
    pub completed_size: u64,
    pub started_at: i64,
    #[serde(default)]
    pub failure_reason: Option<String>,
    /// Stable discriminator for [`failure_reason`](Self::failure_reason), from
    /// `TransferFailureCode` in `network::ed2k::transfer`. The English above is
    /// what logs and history read; this is what the UI translates, so a
    /// re-wording there cannot drop the row back to English. `None` on rows
    /// written before the codes existed.
    #[serde(default)]
    pub failure_code: Option<String>,
    #[serde(default)]
    pub failure_kind: Option<String>,
    #[serde(default)]
    pub failure_stage: Option<String>,
    /// Priority for this transfer, using eMule's full ladder:
    /// "verylow" | "low" | "normal" | "high" | "release" | "auto".
    ///
    /// Interpreted differently depending on [`direction`](TransferDirection):
    /// - For downloads: relative source-slot allocation across our own
    ///   transfers (higher = more in-flight source requests).
    /// - For uploads: remote slot ranking when a peer is in our upload queue
    ///   (higher = earlier slot grant).
    ///
    /// The shared upload-priority stored on a [`FileInfo`] is copied into the
    /// upload-direction [`Transfer::priority`] when a peer connects, so both
    /// fields share a single domain to simplify IPC and keep eMule
    /// compatibility.
    #[serde(default = "default_priority")]
    pub priority: String,
    #[serde(default)]
    pub sources: u32,
    #[serde(default)]
    pub active_sources: u32,
    #[serde(default)]
    pub queued_sources: u32,
    /// Best queue rank across active sources (eMule QR display)
    #[serde(default)]
    pub queue_rank: Option<u32>,
    /// Timestamp when a complete source was last seen (eMule: lastseencomplete)
    #[serde(default)]
    pub last_seen_complete: Option<i64>,
    /// Timestamp of last data reception (eMule: GetLastReceptionDate)
    #[serde(default)]
    pub last_received: Option<i64>,
    #[serde(default = "default_transfer_health")]
    pub health: TransferHealth,
    #[serde(default)]
    pub health_reason: Option<String>,
    /// Stable discriminator for [`health_reason`](Self::health_reason), from
    /// `TransferHealthCode` in `sharing::manager`. `retrying_after` composes
    /// with [`failure_code`](Self::failure_code), which the row carries at the
    /// same time.
    #[serde(default)]
    pub health_code: Option<String>,
    #[serde(default)]
    pub stalled_since: Option<i64>,
    /// Category name (eMule: category tabs)
    #[serde(default)]
    pub category: String,
    /// Upload: how long client waited in queue before the slot was granted,
    /// in **seconds** (eMule: GetWaitTime). A fixed snapshot taken once at
    /// grant time, not a live counter — unlike `upload_time` below, this is
    /// never updated again for the life of the row. The frontend formats it
    /// as seconds; keep this doc's unit in sync with
    /// `UploadEventKind::Started::wait_seconds`, which is where the value
    /// actually comes from.
    #[serde(default)]
    pub wait_time: u64,
    /// Upload: how long the upload has been active (ms) (eMule: GetUpStartTimeDelay)
    #[serde(default)]
    pub upload_time: u64,
    /// A4AF (Asked For Another File) source count
    #[serde(default)]
    pub a4af_sources: u32,
    /// Max source limit for this file
    #[serde(default)]
    pub max_sources: u32,
    /// eMule-style preview priority: download first and last parts first
    #[serde(default)]
    pub preview_priority: bool,
    /// True when this download has enough verified data for `preview_file` to
    /// succeed right now: a previewable media type plus the first ED2K part
    /// (covering the first 256 KB) fully downloaded and MD4-verified. Computed
    /// live from tracker state; drives the UI's Preview-button enablement so
    /// the action is greyed out until a preview would actually work.
    #[serde(default)]
    pub preview_ready: bool,
    /// Sources discovered via Ember Peer Exchange
    #[serde(default)]
    pub ember_sources: u32,
    /// Client software name (uploads only, e.g. "eMule 0.50")
    #[serde(default)]
    pub client_software: String,
    /// ISO country code of the peer (uploads only, e.g. "DE")
    #[serde(default)]
    pub country_code: Option<String>,
    /// ED2K user hash of the peer (uploads only, 32 hex chars)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_hash: Option<String>,
    /// Ember identity of the peer (uploads only). Friends are keyed by this,
    /// not [`user_hash`]; the uploads-pane Add Friend action must use it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ember_hash: Option<String>,
    /// Optional trusted AICH master supplied by an ed2k link/collection.
    /// This is local verification policy only and does not alter ordinary
    /// MD4-only eMule transfers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_aich: Option<String>,
    /// Optional Ember content BLAKE3 (64 hex chars) supplied by an ed2k
    /// `eh=` link, friend browse/offer, or collection entry. Local
    /// verification policy; omitted from IPC when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ember_file_hash: Option<String>,
    /// Absolute path of the finished file on disk (downloads only).
    ///
    /// Completion moves the `.part` to `Downloads/<name>`, but
    /// `move_part_to_final` deduplicates against a pre-existing file by
    /// appending ` (n)` to the stem. Reconstructing the path from
    /// `file_name` alone therefore points at the wrong file whenever a
    /// name collision occurred. We capture the real destination here so
    /// Open/Reveal target exactly the file we wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_path: Option<String>,
    /// Upload-direction only: hex bitmap of ED2K parts fully served to
    /// this peer during the current session (byte index = `part / 8`,
    /// bit index = `part % 8`, LSB-first within each byte). Drives the
    /// eMule-style chunked "Up Status" parts bar in the UI — the analog
    /// of eMule's `m_DoneBlocks_list` green fill in `DrawUpStatusBar`.
    /// `None` for downloads and for uploads that have not yet completed
    /// a full part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_part_status: Option<String>,
    /// Upload-direction only: total ED2K part count of the file
    /// (`ceil(total_size / PARTSIZE)`), paired with [`up_part_status`]
    /// so the UI renders the correct number of segments.
    ///
    /// [`up_part_status`]: Transfer::up_part_status
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_part_count: Option<u32>,
    /// Upload-direction only: hex, one byte per part (shares
    /// [`up_part_count`]), of how much of each part has been delivered this
    /// session — 0 none, 1..=254 partly, 255 whole. Lets the parts bar draw
    /// parts this peer is finishing from other sources too, which
    /// [`up_part_status`] never lights.
    ///
    /// [`up_part_status`]: Transfer::up_part_status
    /// [`up_part_count`]: Transfer::up_part_count
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_part_fill: Option<String>,
    /// Upload-direction only: hex bitmap (same packing as [`up_part_status`],
    /// shares [`up_part_count`]) of the ED2K parts the downloader advertised it
    /// already had at request time — eMule's `m_abyUpPartStatus`. Drives the
    /// dark "peer already has" shading drawn beneath the green served-this-
    /// session fill on the parts bar. `None` when the peer advertised no parts
    /// or didn't send an extended request.
    ///
    /// [`up_part_status`]: Transfer::up_part_status
    /// [`up_part_count`]: Transfer::up_part_count
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_peer_part_status: Option<String>,
    /// Downloads only: the file's Ember content BLAKE3 was checked against
    /// `nodes_ember.dat`/DHT-sourced hash during this completion and matched
    /// (see `DownloadEvent::Completed::ember_verified`). `false` covers both
    /// "no Ember hash was known to check" and the crash-recovery re-verify
    /// paths, which only re-check the ed2k/AICH hash — so this only ever
    /// claims a check that actually ran.
    #[serde(default)]
    pub ember_verified: bool,
    /// Downloads only: the friend this file came from restricts it to
    /// friends, so our copy is never advertised or served on the open network
    /// (server offers, KAD, Ember, EPX, source exchange) and is shared
    /// friends-only once complete. Only ever set, never cleared.
    #[serde(default)]
    pub friends_only: bool,
    /// Uploads only: whether the peer's Hello lets others view its shared
    /// files (or `Some(false)` after a refusal). `None` for downloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browsable: Option<bool>,
    /// Uploads only: verified mutual friend's Ember hash (32-char hex), so
    /// clicking Browse routes through Ember's friend-browse protocol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friend_hash: Option<String>,
}

fn default_priority() -> String {
    "normal".to_string()
}

fn default_transfer_health() -> TransferHealth {
    TransferHealth::Healthy
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum TransferStatus {
    Searching,
    Queued,
    Active,
    Paused,
    /// eMule "Stopped": removed from active download but not deleted (different from Paused)
    Stopped,
    Verifying,
    Completing,
    Completed,
    Failed,
    /// Waiting for hash verification after loading
    Hashing,
    /// Insufficient disk space
    Insufficient,
    /// No needed parts available from any source
    NoneNeeded,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransferHealth {
    Healthy,
    Degraded,
    Stalled,
}

/// Per-source detail for a download (eMule-style source list)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceInfo {
    pub ip: String,
    pub port: u16,
    pub status: SourceStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_rank: Option<u32>,
    pub speed: u64,
    pub transferred: u64,
    #[serde(default)]
    pub client_software: String,
    #[serde(default)]
    pub peer_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_parts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_parts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    /// Stable peer identity (eD2k user hash). Mirrors eMule's
    /// `CUpDownClient` identity: a peer keeps this across connection
    /// direction and port changes, so it is used to coalesce rows for the
    /// same peer that would otherwise appear twice — once at its advertised
    /// listening port (from server/KAD/SX discovery) and once at the
    /// ephemeral outbound port of an adopted inbound (LowID/callback/
    /// push-grant) connection. `None` when the identity isn't known yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_hash: Option<[u8; 16]>,
    /// Which network told us about this peer. `None` while unknown — a source
    /// whose origin was never recorded (and not restored from `sources.met`).
    /// See [`SourceOrigin`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<SourceOrigin>,
    /// True for a row we seeded from a discovery answer that we have not
    /// contacted yet — a KAD/Ember callback request or a LowID server relay.
    ///
    /// These used to be marked by writing the label into `client_software`
    /// ("KAD Callback", "Ember Callback", "Low ID (Server Relay)"), which
    /// `TransferManager::is_callback_placeholder_row` then string-matched.
    /// That made the software field say where the peer came from rather than
    /// what it runs, so neither fact could be shown on its own. The provenance
    /// now lives in `origin` and the placeholder-ness lives here, leaving
    /// `client_software` free to mean only what the peer's Hello said.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub placeholder: bool,
    /// Whether the peer lets others view its shared files (eMule's "View
    /// Files"), from the MISCOPTIONS1 tag of its Hello. `None` until we have
    /// handshaken with it, or when its client sends no such tag. `Some(true)`
    /// is still only a maybe: eMule cannot say "friends only" in this flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browsable: Option<bool>,
    /// Verified mutual friend's Ember hash (32-char hex) when this source is
    /// already a mutual friend, so Browse routes through Ember's friend browse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friend_hash: Option<String>,
}

/// Where a source was first learned from — eMule's `CUpDownClient::m_nSourceFrom`
/// (`SF_SERVER` / `SF_KADEMLIA` / `SF_SOURCE_EXCHANGE` …), widened to cover the
/// Ember overlay, which eMule has no equivalent of.
///
/// There is deliberately no `Passive` here, though eMule has `SF_PASSIVE`.
/// eMule sets it when a stranger connects to *us* and turns out to want a file
/// we are also downloading; Ember never adds a source that way. Every inbound
/// adoption it performs (`register_inbound_callback_ports`) is a callback or
/// push-grant we asked for, for a peer some other network already told us
/// about — so the variant could never be produced, and a column value that
/// cannot occur is its own kind of lie.
///
/// eMule's enum is wider in three more places, and those are the cases that
/// still read as unknown here: `SF_LINK` (a source hint in a pasted ed2k link),
/// `SF_SOURCE_SEEDS` (the handful it redials from a part file after a restart)
/// and `SF_SEARCH_RESULT`. Ember's equivalents — the primary peer and the
/// `extra_sources` of `StartDownload` — are registered with no origin, so they
/// label themselves the first time a network does mention them (`origin` is
/// filled when unset, so nothing has to overwrite anything) and stay blank only
/// if none ever does. Worth a variant each if that blank turns out to be common;
/// it was not worth inventing a network for them.
///
/// Recorded once, when the source is first registered, and never revised. That
/// matters: a peer learned from KAD is routinely re-announced later over source
/// exchange or by a server, and an origin that tracked the most recent mention
/// would drift to whichever network gossiped most. eMule sets `m_nSourceFrom`
/// at construction for the same reason. The value is persisted in a trailing
/// `EORG` section of `sources.met` so a restart does not blank the column.
///
/// An earlier version of this feature (removed in 97489faf) had no field at all
/// and instead inferred the origin at read time from whether `SourceEntry`
/// carried a server IP. That was wrong in both directions: `server_ip` is
/// back-filled onto an existing row by any later announcement that supplies one,
/// so a KAD source re-announced over SX began reporting itself as an eD2K one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceOrigin {
    /// An eD2K server answered with it (`OP_FOUNDSOURCES`, or the UDP global
    /// `OP_GLOBFOUNDSOURCES`), including the LowID callback relay.
    Server,
    /// A KAD source search or publish — eMule's `SF_KADEMLIA`.
    Kad,
    /// The Ember overlay: an Ember DHT source answer, or a friend session.
    Ember,
    /// Peer exchange: eD2K source exchange (`OP_ANSWERSOURCES`) or its Ember
    /// counterpart (EPX). One value rather than two because both mean the same
    /// thing to someone reading the column — another peer, not a network,
    /// passed this address along.
    Exchange,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SourceStatus {
    Connecting,
    WaitCallback,
    Queued,
    QueueFull,
    NoNeededParts,
    Stalled,
    Transferring,
    Completed,
    Failed,
    /// A friend we cannot dial, which we have asked over their friend session
    /// to reach us instead (`OP_EMBER_XFER_REQ`). Distinct from
    /// [`Self::WaitCallback`], which is the eD2K server / KAD-buddy callback:
    /// this one needs no server, no buddy, and no HighID on either side.
    FriendConnect,
    /// A friend source with no usable transport in either direction, because
    /// we sit behind a symmetric NAT. Shown rather than dropped so the cause
    /// is visible; it clears by itself once our reachability changes.
    Unreachable,
    /// Every part this peer holds is already being fetched from someone else, so
    /// there is nothing to ask it for yet. Re-offered about a minute later.
    ///
    /// Its own state because the alternatives both lie. It was rendered as
    /// [`Self::NoNeededParts`], which says the peer is useless when it is not,
    /// and then as [`Self::Connecting`], which says a dial is in progress when
    /// none is — and a row that sits at "Connecting" for minutes is the single
    /// thing that makes a healthy download look broken.
    PartsBusy,
    /// Waiting for one of our own connection slots, having not dialled yet. Also
    /// re-offered shortly; the cap is per file and saturates on any busy
    /// download.
    ///
    /// Distinct from [`Self::Connecting`] for the same reason as
    /// [`Self::PartsBusy`]: nothing is being attempted, so reporting an attempt
    /// hides the one fact that explains the wait.
    WaitingForSlot,
}

impl SourceStatus {
    /// The exact wire string this variant serializes to, and the closed
    /// vocabulary the frontend's `SourceInfo['status']` union enumerates.
    ///
    /// `transfer-source-detail` events used to carry the raw status string the
    /// download worker produced, while the `list_transfer_sources` snapshot
    /// carried this normalized enum. Worker-only strings therefore reached the
    /// UI, which has no case for them and rendered "Unknown" — and on the next
    /// snapshot the same row came back as `Failed` via the normalizer's
    /// catch-all, which the drawer *deletes*. Emitting this keeps both paths on
    /// one vocabulary.
    pub fn as_wire(&self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::WaitCallback => "wait_callback",
            Self::Queued => "queued",
            Self::QueueFull => "queue_full",
            Self::NoNeededParts => "no_needed_parts",
            Self::Stalled => "stalled",
            Self::Transferring => "transferring",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::FriendConnect => "friend_connect",
            Self::Unreachable => "unreachable",
            Self::PartsBusy => "parts_busy",
            Self::WaitingForSlot => "waiting_for_slot",
        }
    }
}

/// Media metadata for a search hit (eMule `FT_MEDIA_*` tags). Each field is
/// optional because a remote node only fills the ones it knows. Grouped into a
/// single optional struct so a hit with no media info serializes to nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaMetadata {
    /// Playback length in whole seconds (eMule `FT_MEDIA_LENGTH`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<u32>,
    /// Bitrate in kbps (eMule `FT_MEDIA_BITRATE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitrate: Option<u32>,
    /// Codec label, e.g. "mp3", "h264" (eMule `FT_MEDIA_CODEC`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artist: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub album: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

impl MediaMetadata {
    /// True when no field carries a value (so callers can collapse to `None`).
    pub fn is_empty(&self) -> bool {
        self.duration.is_none()
            && self.bitrate.is_none()
            && self.codec.is_none()
            && self.artist.is_none()
            && self.album.is_none()
            && self.title.is_none()
    }

    /// Wrap in `Some` only when at least one field is set.
    pub fn into_option(self) -> Option<MediaMetadata> {
        if self.is_empty() {
            None
        } else {
            Some(self)
        }
    }
}

/// Which networks a source ask actually reached.
///
/// A `false` leg was skipped, and always for the same kind of reason: nowhere
/// to send it. No KAD session or no contacts close to the hash, Ember disabled
/// or no overlay peers, no eD2K server session (or one still inside its
/// post-login settle), no eligible servers for the UDP fan-out. Skipping never
/// stops the remaining legs from being asked.
///
/// What each leg *finds* is not in here. Answers arrive on each network's own
/// schedule, are written into the transfer by the same paths the periodic
/// source sweeps use, and are reported to the UI by `transfer:source-search`
/// events as they land.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct SourceAskOutcome {
    pub kad: bool,
    pub ember: bool,
    /// The connected eD2K server, asked over TCP.
    pub server: bool,
    /// `server` is false because that server was asked for this file within
    /// the last 15 minutes (eMule's `SERVERREASKTIME`), not for want of one.
    pub server_recent: bool,
    /// The other eligible servers, asked over UDP.
    pub server_udp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    pub file: FileInfo,
    pub peer_id: String,
    pub peer_name: String,
    pub availability: u32,
    pub file_type: String,
    pub source_addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rating: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Media metadata (duration/bitrate/codec/artist/album/title) when the
    /// source advertised any (eMule `FT_MEDIA_*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaMetadata>,
    #[serde(default)]
    pub spam_rating: u32,
    #[serde(default)]
    pub is_spam: bool,
    #[serde(default)]
    pub clean_name: String,
    /// Other names the file is shared under, as sent: every one seen beside
    /// `file.name`, first seen first, at most
    /// [`crate::search::merge::MAX_OTHER_NAMES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_names: Vec<String>,
    /// Where the hit came from: `KAD`, `Server`, `UDP`, `Local`, `Notes`, or combined (e.g. `KAD · Server`).
    #[serde(default)]
    pub result_origin: String,
    /// eD2k server IP this hit was learned from (connected TCP server or UDP
    /// reply source). Used when marking spam so server reputation can train,
    /// and when explaining a row so the tooltip matches list scoring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_server_ip: Option<String>,
    /// Reasons from the enrichment pass that set `spam_rating` / `is_spam`.
    /// The search UI prefers this over a second one-off explain call, which
    /// cannot reconstruct batch-local heuristics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spam_reasons: Vec<String>,
    /// The same reasons carrying the discriminator and numbers the UI needs to
    /// render them in the active locale. Additive alongside `spam_reasons`,
    /// which stays the English the logs and older frontends read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spam_reason_details: Vec<crate::search::spam::SpamReason>,
}

/// Response from [`crate::commands::transfers::start_download`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartDownloadResponse {
    pub transfer_id: String,
    /// True when this file was already in the active download queue (same ed2k hash).
    pub already_queued: bool,
    /// The download already queued is a feed's, shown on the Feeds page
    /// rather than in Transfers.
    #[serde(default)]
    pub in_feed: bool,
    /// Added paused, as the setting asks: it does not start by itself.
    #[serde(default)]
    pub paused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkStats {
    pub connected_peers: u32,
    pub upload_speed: u64,
    pub download_speed: u64,
    pub total_uploaded: u64,
    pub total_downloaded: u64,
    pub status: NetworkStatus,
    pub external_ip: String,
    pub firewalled: bool,
    pub buddy_status: String,
    pub upnp_mapped: bool,
    /// UPnP removed its forwards because the router's address is not the one
    /// peers see (a VPN, typically). Not a failure; nothing for the user to do.
    #[serde(default)]
    pub upnp_stood_down: bool,
    pub stores_acknowledged: u32,
    pub kad_users_estimate: u32,
    #[serde(default)]
    pub tcp_status: String,
    #[serde(default)]
    pub udp_status: String,
    /// STUN-probed NAT class (`ember::nat::NatType` debug name), or `"Unknown"`
    /// before the probe resolves. Surfaced because it decides whether friend
    /// hole-punching can work at all: a symmetric NAT re-maps per destination,
    /// so the port we register with the rendezvous server is not the port a
    /// friend would arrive on, and two symmetric peers cannot punch to each
    /// other at all.
    #[serde(default)]
    pub nat_type: String,
    /// Ember users connected to in the last 24 hours, or since the start
    #[serde(default)]
    pub ember_peers: u32,
    /// Sources new to us that other Ember users named (EPX), this session
    #[serde(default)]
    pub epx_sources_received: u32,
    /// Current eD2K server connection status: "connected", "connecting", or "disconnected"
    #[serde(default)]
    pub server_status: String,
    /// While connected to an eD2K server: whether it gave us a LowID. `None`
    /// when not connected. Tracks the server's own ID changes (a port test that
    /// promotes us to HighID mid-session).
    #[serde(default)]
    pub ed2k_low_id: Option<bool>,
    /// STUN/NATMAP-style keep-alive is actively refreshing mappings this session.
    #[serde(default)]
    pub stun_keepalive_active: bool,
    /// Last STUN-discovered public UDP port (0 = unknown).
    #[serde(default)]
    pub public_udp_port: u16,
    /// Last discovered public TCP listen port (0 = unknown / same as local).
    #[serde(default)]
    pub public_tcp_port: u16,
    /// Whether the last TCP mapping hold (reuseaddr connect) succeeded.
    #[serde(default)]
    pub tcp_mapping_hold_ok: bool,
    /// Live Ember DHT routing-table contacts — status-bar EmberDHT peer count.
    #[serde(default)]
    pub ember_dht_contacts: u32,
    /// Of [`ember_dht_contacts`], those that have answered us. The status bar
    /// and search readiness use this so gossip-only leads do not look like a
    /// joined overlay.
    #[serde(default)]
    pub ember_dht_verified_contacts: u32,
    /// SecIdent RSA key: `"available"`, `"unavailable"` (never had a key),
    /// or `"broken"` (cryptkey.dat exists but could not be read).
    #[serde(default)]
    pub secident_status: String,
    /// The router's own WAN address from UPnP, empty when it said none.
    #[serde(default)]
    pub upnp_wan_ip: String,
    /// The TCP listen port could not be opened: another program holds it.
    #[serde(default)]
    pub tcp_listen_failed: bool,
    /// Seconds since a KAD packet last arrived, as of this snapshot. `None`
    /// when none has, or not for so long that KAD counts as disconnected.
    #[serde(default)]
    pub kad_heard_secs_ago: Option<u32>,
    /// The UDP port actually bound, which is the configured one unless it
    /// was taken.
    #[serde(default)]
    pub bound_udp_port: u16,
    /// The UDP port QUIC is bound to, 0 before it binds. The same as
    /// `bound_udp_port` when QUIC shares that socket.
    #[serde(default)]
    pub quic_udp_port: u16,
    /// What this session started with, which a saved change only replaces
    /// at the next restart: the TCP port it listens on (or tried to), the UDP
    /// port it was configured with, and whether UPnP was turned on.
    #[serde(default)]
    pub session_tcp_port: u16,
    #[serde(default)]
    pub session_udp_port: u16,
    #[serde(default)]
    pub session_upnp_enabled: bool,
    /// This session keeps every connection on a chosen network interface that
    /// is a VPN's, so UPnP does not run whatever `session_upnp_enabled` says.
    /// Kept on an ordinary adapter, UPnP runs from it and this is false.
    #[serde(default)]
    pub interface_bound: bool,
    /// The ports peers are told to dial (`advertised_tcp_port` and
    /// `advertised_udp_port` in `network::nat_mapping`), which is where the
    /// outside has to get through. Unlike `public_tcp_port` and
    /// `public_udp_port`, a live UPnP forward outranks a STUN remap, and an
    /// unconfirmed STUN observation does not count.
    #[serde(default)]
    pub advertised_tcp_port: u16,
    #[serde(default)]
    pub advertised_udp_port: u16,
    /// How long the network loop has run, in seconds, by the monotonic clock:
    /// a change to the system clock does not move it. As of the stats
    /// snapshot it came in.
    #[serde(default)]
    pub session_age_secs: u64,
}

/// Diagnostic counters for the Ember mesh (EPX, LowID broker). Surfaced
/// via `get_ember_diagnostics`; status-bar gauges (`ember_dht_contacts`,
/// `ember_dht_verified_contacts`) also live on `NetworkStats` for the hot
/// poll path.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmberDiagnostics {
    /// Source-exchange events accepted from a connected Ember peer this session.
    pub epx_events_received: u32,
    /// Total unique Ember peers tracked in the mesh discovery cache.
    pub ember_peers_known: u32,
    /// LowID broker: peer/server relay attempts scheduled this session.
    pub broker_relay_attempts: u32,
    /// LowID broker: relay connections that reached the transfer path.
    pub broker_relay_successes: u32,
    /// LowID broker: relay failures reported this session.
    pub broker_relay_failures: u32,
    /// LowID broker: connection attempts in flight right now.
    pub broker_active_attempts: u32,
    /// LowID broker: friends' relays that could be asked now.
    pub broker_relay_candidates: u32,
    /// Age in seconds of the longest-running in-flight broker attempt
    /// (0 when idle) — a stuck attempt surfaces as a growing value.
    pub broker_oldest_attempt_age_secs: u64,
    /// Friend transfers: `OP_EMBER_XFER_REQ`s asking a friend to dial us.
    #[serde(default)]
    pub friend_xfer_connect_back_requested: u32,
    /// Friend transfers: requests asking for a coordinated hole-punch.
    #[serde(default)]
    pub friend_xfer_punch_requested: u32,
    /// Friend transfers: requests a friend accepted.
    #[serde(default)]
    pub friend_xfer_accepted: u32,
    /// Friend transfers: requests a friend declined.
    #[serde(default)]
    pub friend_xfer_declined: u32,
    /// Friend transfers: connections adopted into a waiting download. The only
    /// counter that proves the mechanism worked end to end.
    #[serde(default)]
    pub friend_xfer_connected: u32,
    /// Friend transfers: requests that timed out without a connection.
    #[serde(default)]
    pub friend_xfer_timed_out: u32,
    /// Friend transfers: inbound requests we accepted (we are the uploader).
    #[serde(default)]
    pub friend_xfer_inbound_accepted: u32,
    /// Friend transfers: inbound requests we declined.
    #[serde(default)]
    pub friend_xfer_inbound_declined: u32,
    /// Relay sessions this node is currently bridging for other peers.
    pub relay_sessions_active: u32,
    /// Most relay sessions carried at once (`max_relay_sessions`); 0 while
    /// relaying for other peers is off.
    #[serde(default)]
    pub relay_sessions_max: u32,
    /// Total bytes this node has relayed for other peers this session
    /// (in-flight sessions plus completed ones).
    pub relay_bytes_relayed: u64,
    /// Established Noise sessions held by `EmberTransport`.
    pub ember_sessions: u32,
    /// `EmberControlMessage::Ping` packets we sent over the transport
    /// this session. Bumped when `prepare_outgoing` succeeds.
    pub ember_pings_sent: u32,
    /// `EmberControlMessage::Ping` packets we received and replied to.
    pub ember_pings_received: u32,
    /// `EmberControlMessage::Pong` packets we received in response to
    /// a ping we initiated.
    pub ember_pongs_received: u32,
    /// Local Noise X25519 public key advertised by `EmberTransport`,
    /// hex-encoded. Surfaces here so the harness can dial this node
    /// without needing a separate identity command.
    #[serde(default)]
    pub local_noise_public_key: String,
    /// Our 128-bit Ember DHT node ID (`BLAKE3(ed25519_pub)[..16]`),
    /// hex-encoded. Equal to the `ember_hash`.
    #[serde(default)]
    pub ember_dht_node_id: String,
    /// Our Ed25519 public key, hex-encoded. A peer needs this (plus our
    /// address and Noise key) to seed us into their DHT routing table.
    #[serde(default)]
    pub local_ed25519_public_key: String,
    /// Live contacts in the Ember DHT routing table.
    #[serde(default)]
    pub ember_dht_contacts: u32,
    /// Of the above, contacts that have actually answered us. The rest are
    /// gossip we have been told about and not yet reached, so a table that
    /// looks full while this stays near zero is a node that is not really in
    /// the network — which the total alone cannot show.
    #[serde(default)]
    pub ember_dht_verified_contacts: u32,
    /// Rough size of the whole Ember network, from how tightly the peers we
    /// have proven are packed around our own ID (see
    /// `RoutingTable::estimated_network_size`), never below the peers that
    /// have answered plus ourselves; zero with nobody at all. A diagnostic
    /// only: it is an estimate, and a determined peer could skew it.
    #[serde(default)]
    pub ember_dht_estimated_nodes: u32,
    /// Records held for other publishers that are due to be replicated onward
    /// and have not been yet. Persistently above the per-cycle budget means
    /// replication is falling behind, which a republish count cannot show.
    #[serde(default)]
    pub ember_dht_republish_backlog: u32,
    /// Storer replication is off because the overlay is no larger than one
    /// replica set, so [`Self::ember_dht_republish_backlog`] reads zero for
    /// work deliberately not done rather than work finished.
    #[serde(default)]
    pub ember_dht_replication_paused: bool,
    /// Of our records a storer refused this session, those refused because we
    /// already held our share under that key (the 150-per-publisher cap).
    #[serde(default)]
    pub ember_dht_our_refused_publisher_cap: u32,
    /// Refused because the key, or the storer's whole store, was full.
    #[serde(default)]
    pub ember_dht_our_refused_full: u32,
    /// Refused because the storer knows closer nodes to the key.
    #[serde(default)]
    pub ember_dht_our_refused_not_closest: u32,
    /// Refused as invalid or out of date — a sign of clock skew or a bug.
    #[serde(default)]
    pub ember_dht_our_refused_invalid: u32,
    /// Refused with no reason given: a storer predating reasons, or one this
    /// build does not name.
    #[serde(default)]
    pub ember_dht_our_refused_unexplained: u32,
    /// Verified contacts that say unsolicited UDP reaches them.
    #[serde(default)]
    pub ember_dht_contacts_reach_open: u32,
    /// Verified contacts that say their UDP port is filtered, or from 1.9.5 that
    /// it probably is.
    #[serde(default)]
    pub ember_dht_contacts_reach_firewalled: u32,
    /// Verified contacts that say nothing about their port: older builds, or a
    /// check not yet concluded.
    #[serde(default)]
    pub ember_dht_contacts_reach_unknown: u32,
    /// Seconds since any Ember DHT frame arrived, or `None` if none ever has
    /// (zero is a frame this second). The one number that separates "still
    /// joining" from "joined and quiet" from "stuck", none of which the other
    /// counters distinguish.
    #[serde(default)]
    pub ember_dht_seconds_since_inbound: Option<u32>,
    /// Ember DHT `PING` frames the dev panel sent this session.
    ///
    /// Only the debug harness increments this, not the three automatic probe
    /// paths — those land in [`Self::ember_dht_liveness_pings_sent`]. Named as
    /// though it counted every `PING` frame, which is what it is for: to show
    /// that a hand-driven probe left the machine at all.
    #[serde(default)]
    pub ember_dht_pings_sent: u32,
    /// Ember DHT `PING` frames we received and answered this session.
    #[serde(default)]
    pub ember_dht_pings_received: u32,
    /// Ember DHT `PONG` frames we received in response to our pings.
    #[serde(default)]
    pub ember_dht_pongs_received: u32,
    /// Ember DHT `FIND_NODE` queries we sent this session (includes the
    /// per-hop queries fanned out by iterative lookups).
    #[serde(default)]
    pub ember_dht_find_nodes_sent: u32,
    /// Ember DHT `FIND_NODE` queries we received and answered this session.
    #[serde(default)]
    pub ember_dht_find_nodes_received: u32,
    /// Contact-list replies (`PEER_LIST`) we received this session.
    ///
    /// Paired with [`Self::ember_dht_gossip_contacts`] this separates the two
    /// reasons a table stops growing, which otherwise look identical from
    /// outside: zero replies means our `ANNOUNCE_PEER` is going unanswered,
    /// while replies carrying no contacts means the peers genuinely have
    /// nobody to introduce.
    #[serde(default)]
    pub ember_dht_peer_lists_received: u32,
    /// Contacts carried in inbound gossip (`PEER_LIST`, `FOUND_NODE`,
    /// `ANNOUNCE_PEER`) this session, counted before admission — including
    /// ones we already hold.
    #[serde(default)]
    pub ember_dht_gossip_contacts: u32,
    /// Of those, peers we did not already hold and the table accepted.
    #[serde(default)]
    pub ember_dht_gossip_new: u32,
    /// Of those, ones the table turned away on IP policy or diversity caps.
    #[serde(default)]
    pub ember_dht_gossip_refused: u32,
    /// Gossip leads we declined to probe because the peer that named them has
    /// a record of naming addresses that never answer.
    ///
    /// Separates the two reasons a table with plenty of inbound gossip still
    /// will not grow: nobody is naming anyone reachable, or a few peers are
    /// naming a great many unreachable ones. Never non-zero while the table is
    /// starved — see `network::ember::dht::gossip`.
    #[serde(default)]
    pub ember_dht_gossip_leads_rationed: u32,
    /// Introducers currently rationed (gauge). A handful here alongside a
    /// large `ember_dht_gossip_contacts` is the signature of gossip volume
    /// that is not worth what it costs to check.
    #[serde(default)]
    pub ember_dht_gossip_introducers_rationed: u32,
    /// Times we asked a friend for its Ember DHT contacts over the
    /// authenticated friend session, which only happens while our own table is
    /// short of a working set.
    #[serde(default)]
    pub ember_dht_friend_contact_asks: u32,
    /// Contacts a friend answered with that our routing table accepted.
    ///
    /// Paired with the asks, this is what says whether the friend route is
    /// carrying a cold join: asks climbing with this flat means friends are on
    /// builds that predate the sub-type, or have nothing verified to share.
    #[serde(default)]
    pub ember_dht_friend_contacts_learned: u32,
    /// Times we asked a friend to meet over UDP (`EMBER_EXT_DHT_MEET`) because
    /// we held no verified contact for it.
    #[serde(default)]
    pub ember_dht_friend_meets: u32,
    /// Friends that became verified contacts within a meet's interval.
    ///
    /// Read against the meets: attempts that never convert are the
    /// both-ends-symmetric case the simultaneous open cannot cross, measured
    /// rather than assumed.
    #[serde(default)]
    pub ember_dht_friend_meets_converted: u32,
    /// Iterative Ember DHT lookups currently running (gauge, not a
    /// counter).
    #[serde(default)]
    pub ember_dht_active_searches: u32,
    /// Distinct keys held in the local Ember DHT record store (gauge).
    #[serde(default)]
    pub ember_dht_stored_keys: u32,
    /// Total signed records held in the local Ember DHT store (gauge).
    #[serde(default)]
    pub ember_dht_stored_records: u32,
    /// Of the above, distinct keys holding at least one record authored by
    /// someone other than us — what we're genuinely storing on the
    /// network's behalf, rather than a record of our own that happens to
    /// have landed in our own store (see `EmberDht::foreign_store_stats`).
    #[serde(default)]
    pub ember_dht_stored_for_others_keys: u32,
    /// Of `ember_dht_stored_records`, how many were authored by someone
    /// other than us (see `ember_dht_stored_for_others_keys`).
    #[serde(default)]
    pub ember_dht_stored_for_others_records: u32,
    /// Bytes the local store's records are charged (gauge), and the most it
    /// may hold, past which it evicts and refuses.
    #[serde(default)]
    pub ember_dht_store_bytes: u64,
    #[serde(default)]
    pub ember_dht_store_byte_limit: u64,
    /// Records we accepted (verified + stored) this session. Counted per
    /// record rather than per frame, since a `STORE_BATCH` carries many.
    #[serde(default)]
    pub ember_dht_stores_received: u32,
    /// `FIND_VALUE` queries we received and answered this session.
    #[serde(default)]
    pub ember_dht_find_values_received: u32,
    /// Publishes currently in flight (gauge, not a counter): single-record
    /// publish operations plus `STORE_BATCH` frames awaiting an ack. Not a
    /// record count — one batch carries many records.
    #[serde(default)]
    pub ember_dht_active_publishes: u32,
    /// Bucket-refresh lookups launched by the maintenance loop this
    /// session (slice 6).
    #[serde(default)]
    pub ember_dht_refreshes: u32,
    /// Automatic verification `PING`s sent this session.
    ///
    /// Three paths feed this, not just the maintenance sweep it was originally
    /// documented as: the 60-second liveness pass over stale contacts,
    /// `probe_ember_gossip_leads` (a lead someone named, which has to answer
    /// before it counts as verified) and `probe_bucket_oldest` (a full bucket's
    /// incumbent, whose silence promotes the newcomer waiting in the
    /// replacement cache). One number because all three register in
    /// `ember_dht_maint_pings` and share its fault, evict and promote
    /// semantics — a probe from any of them verifies a contact or costs it a
    /// strike. Reading it as the maintenance budget alone overstates that
    /// budget during a join, when the other two dominate.
    #[serde(default)]
    pub ember_dht_liveness_pings_sent: u32,
    /// Of [`Self::ember_dht_contacts`], the ones parked in a bucket's
    /// replacement cache rather than holding a slot.
    ///
    /// Worth its own row because a parked contact is invisible to the thing
    /// that would promote it: `contacts_due_for_ping` reads `all_contacts`,
    /// which is buckets only, so a cache entry is never liveness-pinged and can
    /// never verify itself. It depends entirely on `promote_cached_contacts`
    /// moving it into a bucket first, and that requires the IP policy to admit
    /// it — so a peer parked while `ipfilter.dat` was loading, or a LAN address
    /// under `block_private_ips`, can sit here indefinitely while the headline
    /// contact count says the overlay is healthier than it is.
    #[serde(default)]
    pub ember_dht_cached_contacts: u32,
    /// Of [`Self::ember_dht_contacts`], firsthand session peers the public
    /// table refused outright — typically LAN or CGNAT while
    /// `block_private_ips` is on. Counted, reachable, but not routing entries.
    #[serde(default)]
    pub ember_dht_session_contacts: u32,
    /// Contacts dropped from the routing table this session because they
    /// stopped answering — repeated liveness-ping failures and the staleness
    /// purge. Genuinely gone: nothing remembers them but the bootstrap cache.
    #[serde(default)]
    pub ember_dht_contacts_evicted: u32,
    /// Contacts moved out of a bucket into its replacement cache this session
    /// because the diversity limits tightened as the table grew.
    ///
    /// Counted apart from [`Self::ember_dht_contacts_evicted`] because it means
    /// something quite different: these peers answered, are still remembered,
    /// and can be promoted back if a slot frees up. Sharing one counter made a
    /// healthy table reclaiming a cold-start allowance look identical to peers
    /// going dark.
    #[serde(default)]
    pub ember_dht_contacts_demoted: u32,
    /// Stored records re-published (replicated) to the closest nodes by
    /// the maintenance loop this session.
    #[serde(default)]
    pub ember_dht_records_republished: u32,
    /// KAD-bridge bootstrap `PING`s sent this session (slice 13): while the
    /// DHT table is still sparse, the maintenance loop DHT-pings Ember peers
    /// learned from KAD source publishes so their signed `PONG` folds them
    /// into the routing table. Self-disables once the table is bootstrapped.
    #[serde(default)]
    pub ember_dht_kad_bridge_pings: u32,
    /// Ember DHT *source* records (re)published for our shared files this
    /// session (slice 9): one per STORE attempt fanned out by the publish
    /// tick, so a non-zero value means we are advertising ourselves as a
    /// source on the DHT.
    #[serde(default)]
    pub ember_dht_sources_published: u32,
    /// Ember DHT source lookups started for active/pending downloads this
    /// session (slice 9).
    #[serde(default)]
    pub ember_dht_source_searches: u32,
    /// Verified source records discovered via Ember DHT `FIND_VALUE` for our
    /// downloads this session (slice 9), before dedup/injection filtering.
    #[serde(default)]
    pub ember_dht_source_records_found: u32,
    /// Ember DHT *keyword* records (re)published for our shared files this
    /// session (slice 8): incremented once per file whose keyword records
    /// have all been confirmed stored by a peer.
    #[serde(default)]
    pub ember_dht_keywords_published: u32,
    /// Slice 14: inbound Ember DHT frames dropped by the rate limiter, for any
    /// of its five reasons — a full address table, the per-address frame
    /// window, the per-node STORE budget, the aggregate per-address STORE
    /// ceiling, or the lookup window.
    ///
    /// Declared long before anything filled it in, which is what left
    /// `DhtProtection::dropped_rate_limited` marked dead with a comment saying
    /// it was "kept for the diagnostics surface to report drops". Now populated,
    /// and only worth reading beside `ember_dht_store_addr_ceiling`: this total
    /// climbing while that stays flat is ordinary pacing, and the two climbing
    /// together is one address flooding the store under rotating identities.
    #[serde(default)]
    pub ember_dht_rate_limited: u32,
    /// Ember datagrams dropped before decryption because the sender's IP is on
    /// the ban list (eD2K reputation bans and manual bans included).
    #[serde(default)]
    pub ember_udp_dropped_banned: u32,
    /// Ember datagrams dropped before decryption by the per-IP packet rate
    /// limit. Distinct from `ember_dht_rate_limited`, which counts decrypted
    /// DHT frames refused by the frame limiter.
    #[serde(default)]
    pub ember_udp_dropped_rate_limited: u32,
    /// Room frames and EPX controls dropped after decryption because the IP
    /// filter lists the sender. DHT frames never consult the filter.
    #[serde(default)]
    pub ember_udp_dropped_filtered: u32,
    /// Routing-table admissions refused to a peer that had already answered us,
    /// because its address is unroutable or private under `block_private_ips`.
    /// Attempts, not peers: a refused peer is offered again with each frame.
    #[serde(default)]
    pub ember_dht_refused_ip_policy: u32,
    /// As `ember_dht_refused_ip_policy`, for a /24 already at its share of the
    /// bucket or the table.
    #[serde(default)]
    pub ember_dht_refused_subnet: u32,
    /// As `ember_dht_refused_ip_policy`, for an address already at its share
    /// of the table.
    #[serde(default)]
    pub ember_dht_refused_per_ip: u32,
    /// Slice 14: inbound STORE frames rejected as short-window signature replays.
    #[serde(default)]
    pub ember_dht_store_replays: u32,
    /// Slice 15: true when our TCP port is firewalled (LowID, or KAD, the
    /// server or the outside-in probe found it closed) and Ember DHT source
    /// records go out naming an endorsed buddy that relays callbacks. A closed
    /// UDP port alone does not set it: with TCP open the records carry our own
    /// address.
    #[serde(default)]
    pub ember_dht_firewalled_publishing: bool,
    /// True when firewalled with no HighID buddy yet — source STORE is skipped.
    #[serde(default)]
    pub ember_dht_waiting_buddy: bool,
    /// Slice 15: true when Ember is on but we have no external IPv4 to put
    /// in source records (STUN / HighID / KAD have not produced one yet).
    #[serde(default)]
    pub ember_dht_udp_unreachable: bool,
    /// Whether anything has tested our TCP port, as of the source publisher's
    /// last pass. Until then the three reachability flags above can all read
    /// false, which says nothing about reachability.
    #[serde(default)]
    pub ember_dht_reachability_known: bool,
    /// Buddy PROXY_STORE requests we sent this session (firewalled publisher).
    #[serde(default)]
    pub ember_dht_buddy_publishes: u32,
    /// PROXY_STORE requests we accepted and fanned out as a HighID buddy.
    #[serde(default)]
    pub ember_dht_buddy_forwards: u32,
    /// Storers that took a record we fanned out as someone's buddy. Kept
    /// apart from `ember_dht_stores_acked`, which is about our own records.
    #[serde(default)]
    pub ember_dht_buddy_forward_stores_acked: u32,
    /// Storers that refused or never answered one of those records.
    #[serde(default)]
    pub ember_dht_buddy_forward_stores_failed: u32,
    /// Firewalled Ember users we are relaying for right now: publishers whose
    /// PROXY_STORE we accepted within the callback window, whose searchers'
    /// callback requests we still pass on. Live, not a session total.
    #[serde(default)]
    pub ember_dht_relaying_for: u32,
    /// Firewalled source records we parked because the buddy named in the
    /// trailer had not signed for that endpoint — a forged or lapsed
    /// endorsement, or a record published before endorsements existed. Rising
    /// steadily on a healthy network means the callback path is unavailable to
    /// us and downloads are falling back to the relay/park route.
    #[serde(default)]
    pub ember_dht_buddy_unendorsed: u32,
    /// Firewalled source records we parked because the endorsement was
    /// well-formed but the identity it names is not one we have heard from at
    /// that address. The endorsement is signed under a key the publisher
    /// supplies, so on its own it binds the endpoint to nobody; this counter is
    /// the second gate refusing. Expected to be non-zero on a cold routing
    /// table and to fall as contacts verify — sustained growth means the
    /// callback path is unavailable and downloads use the relay/park route.
    #[serde(default)]
    pub ember_dht_buddy_uncorroborated: u32,
    /// `BUDDY_ENDORSE_REQ` frames we sent, asking a reachable peer to relay
    /// for us while firewalled. Rising with no endorsements beside it means
    /// nobody answers, and no source record of ours can be placed.
    #[serde(default)]
    pub ember_dht_buddy_endorse_asks: u32,
    /// Endorsements received in answer, each letting us name that peer as
    /// our buddy.
    #[serde(default)]
    pub ember_dht_buddy_endorsements: u32,
    /// Buddies our firewalled source records are named at now: one, or a few
    /// for a library one cannot keep on.
    #[serde(default)]
    pub ember_dht_source_buddies: u32,
    /// Ember `CALLBACK_REQ` frames we sent (searcher → buddy).
    #[serde(default)]
    pub ember_dht_callback_sent: u32,
    /// `CALLBACK_REQ`s we bounced to a firewalled publisher.
    #[serde(default)]
    pub ember_dht_callback_forwards: u32,
    /// `CALLBACK`s we honoured by connecting back to the searcher.
    #[serde(default)]
    pub ember_dht_callback_connects: u32,
    /// Outbound `FIND_VALUE` frames sent this session (slice 17).
    #[serde(default)]
    pub ember_dht_find_values_sent: u32,
    /// Completed FIND_VALUE searches that gathered at least one record.
    #[serde(default)]
    pub ember_dht_search_hits: u32,
    /// Completed FIND_VALUE searches that returned no records.
    #[serde(default)]
    pub ember_dht_search_misses: u32,
    /// Iterative search rounds that dispatched at least one query.
    #[serde(default)]
    pub ember_dht_search_rounds: u32,
    /// Inbound FIND_VALUE answered with FOUND_VALUE (we held matching records).
    #[serde(default)]
    pub ember_dht_find_value_hits: u32,
    /// Inbound FIND_VALUE answered with FOUND_NODE (miss / continue walk).
    #[serde(default)]
    pub ember_dht_find_value_misses: u32,
    /// Inbound FIND_VALUE answers that could not carry every matching record
    /// this node holds, because one datagram fits only about five. Each such
    /// answer reports where to resume, so a searcher can page through the rest;
    /// this counts how often that is needed at all.
    #[serde(default)]
    pub ember_dht_found_value_truncated: u32,
    /// Records left out of those answers. Read against
    /// `ember_dht_found_value_truncated`: how often the cap binds versus how
    /// much it costs when it does.
    #[serde(default)]
    pub ember_dht_found_value_withheld: u32,
    /// Outbound STORE_ACK receipts (successful remote stores) this session.
    #[serde(default)]
    pub ember_dht_stores_acked: u32,
    /// Outbound STORE targets that failed or timed out this session.
    #[serde(default)]
    pub ember_dht_stores_failed: u32,
    /// Of `ember_dht_stores_acked`, copies passed on for other publishers.
    #[serde(default)]
    pub ember_dht_replica_stores_acked: u32,
    /// Of `ember_dht_stores_failed`, copies passed on for other publishers.
    #[serde(default)]
    pub ember_dht_replica_stores_failed: u32,
    /// Sum of `acked` counts across finished publishes (for avg replication).
    #[serde(default)]
    pub ember_dht_replication_sum: u64,
    /// Finished publish operations this session (denominator for avg replication).
    #[serde(default)]
    pub ember_dht_publishes_completed: u32,
    /// Average STORE replication depth this session (`replication_sum / publishes`).
    #[serde(default)]
    pub ember_dht_avg_replication: u32,
    /// Slice 19: inbound Ember DHT frames rejected as malformed.
    #[serde(default)]
    pub ember_dht_malformed: u32,
    /// Inbound Ember DHT frames refused because the version byte is outside
    /// this build's supported range. Counted separately from `ember_dht_malformed`
    /// so a peer we cannot speak to does not look like packet loss.
    /// Sum of [`Self::ember_dht_version_peer_older`] and
    /// [`Self::ember_dht_version_peer_newer`].
    #[serde(default)]
    pub ember_dht_version_mismatch: u32,
    /// Of those mismatches, frames whose version byte is *below* this build —
    /// the sender should update.
    #[serde(default)]
    pub ember_dht_version_peer_older: u32,
    /// Of those mismatches, frames whose version byte is *above* this build —
    /// we should update.
    #[serde(default)]
    pub ember_dht_version_peer_newer: u32,
    /// Networks (/24) that sent an older or a newer version within the last hour.
    /// These drive the Ember page's two banners. A single Noise session can mint
    /// a high byte, so even several are a hint to run the signed updater, not
    /// proof of a release and not an install URL.
    #[serde(default)]
    pub ember_dht_version_older_nets: u32,
    #[serde(default)]
    pub ember_dht_version_newer_nets: u32,
    /// Sessions given up this session because requests on them went unanswered.
    #[serde(default)]
    pub ember_sessions_given_up: u32,
    /// Completed KAD lookups of the Ember rendezvous key this session.
    #[serde(default)]
    pub ember_dht_rendezvous_lookups: u32,
    /// How many of those lookups returned no other Ember node after dropping
    /// our own advert. The bootstrap canary: a cold node that keeps drawing
    /// blanks is not going to join.
    #[serde(default)]
    pub ember_dht_rendezvous_empty: u32,
    /// Advertised Ember nodes in the most recent rendezvous lookup, after
    /// dropping self. A gauge, not a counter.
    #[serde(default)]
    pub ember_dht_rendezvous_last_peers: u32,
    /// Highest load any storer has reported for the Ember rendezvous key this
    /// session, on the eMule 0–100 scale.
    ///
    /// The tripwire for sharding the rendezvous key space. That work is due
    /// "once one bucket's 1000-entry cap is in sight", and no lookup can see
    /// it: `ember_dht_rendezvous_last_peers` counts what one source search
    /// returned, and such a search stops querying at 20 results. A storer's
    /// load byte is its own report of how full it is for the key — the same
    /// signal the keyword publish path already backs off on at 90 — so this is
    /// what actually answers the question. Read 90 or above as due.
    #[serde(default)]
    pub ember_dht_rendezvous_key_load: u32,
    /// Slice 19: observed-IP votes recorded from PONG payloads.
    #[serde(default)]
    pub ember_dht_observed_votes: u32,
    /// Slice 19: confirmed observed external address (`ip:port`), if any.
    #[serde(default)]
    pub ember_dht_observed_addr: String,
    /// Shared files that have a confirmed Ember DHT *source* record right
    /// now. Unlike the session counters above this falls again when a file is
    /// unshared or the overlay is switched off, so it is what the UI should
    /// use to answer "can other people find my files". It is also the exact
    /// set behind the Library's Ember badge, so the two cannot disagree.
    #[serde(default)]
    pub ember_dht_published_files: u32,
    /// Complete, publicly listable shared files Ember will advertise: hashed,
    /// with their BLAKE3 digest. The denominator for the Ember page's
    /// "published of total" readout; the gap vs
    /// [`Self::ember_dht_published_files`] is files still waiting for a
    /// confirmed source record.
    #[serde(default)]
    pub ember_dht_publishable_files: u32,
    /// Every source listed in an EPX payload we accepted, before any
    /// filtering. The denominator for EPX yield: compare against
    /// `NetworkStats::epx_sources_received`, which counts only the ones that
    /// were new to a download of ours. A large gap means we are spending
    /// bandwidth on exchanges that tell us nothing.
    #[serde(default)]
    pub epx_sources_offered: u32,
    /// EPX sources for a file we *are* downloading that were still dropped —
    /// IP-filtered, banned, known-dead, or an unreachable LowID peer. Distinct
    /// from the much larger set we skip because the file is not ours: this
    /// counts sources a peer thought were worth sending and we judged unusable,
    /// so a peer feeding us junk shows up here rather than silently.
    #[serde(default)]
    pub epx_sources_filtered: u32,
    /// Inbound DHT records refused because the store is holding its maximum
    /// number of distinct keys. Unlike the byte budget there is no eviction
    /// here, so a sustained count means new keys — including ones this node is
    /// genuinely closest to — are being turned away.
    #[serde(default)]
    pub ember_dht_store_key_cap_rejections: u32,
    /// STORE frames whose publisher signature did not parse, or whose DHT
    /// key did not match the record's own content key.
    #[serde(default)]
    pub ember_dht_store_reject_verify: u32,
    /// STORE frames refused because the Ed25519 signature did not verify.
    #[serde(default)]
    pub ember_dht_store_reject_signature: u32,
    /// STORE frames refused because the signed creation time was too far
    /// in the future or already past TTL.
    #[serde(default)]
    pub ember_dht_store_reject_timestamp: u32,
    /// Source records, and public rooms' members, refused by the per-address cap.
    #[serde(default)]
    pub ember_dht_store_reject_source_ip_cap: u32,
    /// Records refused because one publisher already holds its share of the key.
    #[serde(default)]
    pub ember_dht_store_reject_publisher_cap: u32,
    /// Records refused because the key already holds `MAX_RECORDS_PER_KEY`.
    #[serde(default)]
    pub ember_dht_store_reject_per_key_cap: u32,
    /// Source records whose declared IP did not match the Noise sender.
    #[serde(default)]
    pub ember_dht_store_reject_source_ip: u32,
    /// STORE records for keys this node is not close enough to hold.
    #[serde(default)]
    pub ember_dht_store_reject_proximity: u32,
    /// STORE records for new keys refused because our store is full.
    #[serde(default)]
    pub ember_dht_store_reject_no_room: u32,
    /// Searches where both keyword DHT legs ran, so the three counts below have
    /// a denominator.
    #[serde(default)]
    pub ember_dht_recall_searches: u32,
    /// Files both keyword DHTs found, across those searches.
    #[serde(default)]
    pub ember_dht_recall_both: u32,
    /// Files only KAD found. This pulling ahead of `ember_only` is Ember's
    /// recall lagging, which is the trigger for richer keyword indexing.
    #[serde(default)]
    pub ember_dht_recall_kad_only: u32,
    /// Files only Ember found — worth knowing before anyone tunes the Ember
    /// tokenizer toward KAD's.
    #[serde(default)]
    pub ember_dht_recall_ember_only: u32,
    /// Frames refused by the aggregate per-address STORE ceiling.
    ///
    /// The store's per-publisher shares are keyed on the publisher's key, so a
    /// flood spending a fresh keypair per record is never over its share and
    /// that rule never fires. This ceiling is keyed on the address instead, so
    /// it is where such a flood becomes visible. Zero means the proof-of-work
    /// question is still hypothetical.
    #[serde(default)]
    pub ember_dht_store_addr_ceiling: u32,
    /// Peers that have told us which wire versions they can decode.
    ///
    /// Read against `ember_dht_verified_contacts`: while this trails it, a frame
    /// shaped for a version older builds cannot parse would still partition the
    /// overlay, because the peers that would refuse it are the ones missing here.
    #[serde(default)]
    pub ember_dht_version_advertisers: u32,
    /// Verified inbound keyword records whose key no word in their own signed
    /// name hashes to. Not a refusal — the key is not recomputable from the wire, so
    /// this is the closest a storer can come to asking whether a publisher
    /// derived its key or chose it. A name too short to yield any word counts
    /// here too, since no word could find it.
    #[serde(default)]
    pub ember_dht_keyword_key_off_name: u32,
    /// Inbound records of a type this build does not know that were stored.
    /// Not a refusal — refusing would make every new record type a wire break —
    /// but such a record escapes every type-specific rule, and it is not
    /// replicated onward.
    #[serde(default)]
    pub ember_dht_unknown_record_types: u32,
    /// Completed FIND_VALUE searches this session (hits, misses, and timeouts).
    /// Denominator for the search-quality averages below.
    #[serde(default)]
    pub ember_dht_search_outcomes: u32,
    /// Sum of shortlist nodes that answered across those searches.
    #[serde(default)]
    pub ember_dht_search_nodes_answered: u64,
    /// Sum of FIND_VALUE durations in milliseconds.
    #[serde(default)]
    pub ember_dht_search_elapsed_ms_sum: u64,
    /// Sum of verified records gathered across those searches.
    #[serde(default)]
    pub ember_dht_search_records_sum: u64,
    /// Of [`Self::ember_dht_search_outcomes`], the user's keyword searches.
    ///
    /// Source, channel, feed and rendezvous lookups walk their whole shortlist
    /// by design, so they dominate the overall average; this is the number that
    /// says how long somebody waits on the Search page.
    #[serde(default)]
    pub ember_dht_keyword_search_outcomes: u32,
    /// Sum of those keyword searches' durations in milliseconds.
    #[serde(default)]
    pub ember_dht_keyword_search_elapsed_ms_sum: u64,
    /// Highest verified-contact count seen today (local calendar day),
    /// persisted across restart.
    #[serde(default)]
    pub ember_dht_verified_highwater_today: u32,
    /// Highest verified-contact count ever recorded on this node.
    #[serde(default)]
    pub ember_dht_verified_highwater: u32,
}

/// Serializable KAD contact info for the frontend (mirrors eMule KadContactListCtrl columns)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KadContactInfo {
    pub id: String,
    #[serde(rename = "type")]
    pub contact_type: u8,
    pub version: u8,
    pub distance: String,
    pub ip_verified: bool,
    pub bootstrap: bool,
}

/// Serializable KAD search entry for the frontend (mirrors eMule KadSearchListCtrl columns)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KadSearchInfo {
    pub id: u64,
    pub target: String,
    #[serde(rename = "type")]
    pub search_type: String,
    pub name: String,
    pub status: String,
    pub load: u32,
    pub load_response: u32,
    pub load_total: u32,
    pub packets_sent: u32,
    pub request_answer: u32,
    pub responses: u32,
    /// K30: unix timestamp (seconds) when the search was created. The
    /// UI derives an "age" column from this so users can see if a
    /// search is fresh or stuck.
    pub started_at: i64,
}

impl Default for NetworkStats {
    fn default() -> Self {
        Self {
            connected_peers: 0,
            upload_speed: 0,
            download_speed: 0,
            total_uploaded: 0,
            total_downloaded: 0,
            status: NetworkStatus::Disconnected,
            external_ip: String::new(),
            firewalled: false,
            buddy_status: String::from("none"),
            upnp_mapped: false,
            upnp_stood_down: false,
            stores_acknowledged: 0,
            kad_users_estimate: 0,
            tcp_status: String::from("Unknown"),
            udp_status: String::from("Unknown"),
            nat_type: String::from("Unknown"),
            ember_peers: 0,
            epx_sources_received: 0,
            server_status: String::from("disconnected"),
            ed2k_low_id: None,
            stun_keepalive_active: false,
            public_udp_port: 0,
            public_tcp_port: 0,
            tcp_mapping_hold_ok: false,
            ember_dht_contacts: 0,
            ember_dht_verified_contacts: 0,
            secident_status: String::from("unavailable"),
            upnp_wan_ip: String::new(),
            tcp_listen_failed: false,
            kad_heard_secs_ago: None,
            bound_udp_port: 0,
            quic_udp_port: 0,
            session_tcp_port: 0,
            session_udp_port: 0,
            session_upnp_enabled: false,
            interface_bound: false,
            advertised_tcp_port: 0,
            advertised_udp_port: 0,
            session_age_secs: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum NetworkStatus {
    Connected,
    Connecting,
    Disconnected,
}

/// `AppSettings::download_category_sharing`: a category's finished downloads
/// are offered to mutual friends only.
pub const CATEGORY_SHARING_FRIENDS: &str = "friends";
/// `AppSettings::download_category_sharing`: a category's finished downloads
/// are not shared.
pub const CATEGORY_SHARING_OFF: &str = "off";

#[derive(Debug, Clone, Serialize, Deserialize)]
// Do not use `deny_unknown_fields`: a config.json written by a newer Ember
// build (extra keys) must still load on downgrade. Unknown keys are kept in
// `extra` and written back; missing known fields use `#[serde(default)]` /
// field defaults where set. Completely unreadable JSON still falls back to
// defaults after backup.
pub struct AppSettings {
    pub nickname: String,
    /// Add [`NICKNAME_SITE_TAG`] after [`Self::nickname`] where eD2K servers
    /// and eMule clients see it, as eMule's own default name is its website.
    /// Ember peers never see it: it is left out of the Ember hello and taken
    /// off a received name. On by default; the Settings page shows the name as
    /// eMule users see it, with the switch beside it.
    #[serde(default = "default_true")]
    pub nickname_site_tag: bool,
    /// Unique handle used in Channels, claimed on Rendezvous. Empty until
    /// the user chooses one. Distinct from [`Self::nickname`], which is the
    /// friend display name and is not unique.
    #[serde(default)]
    pub channel_username: String,
    /// The language shown as a flag beside our username in room member
    /// lists: a code from `CHANNEL_LANGUAGES`, or empty for none. Chosen by
    /// the user rather than taken from the app language, which is often not
    /// the language they speak and is not ours to publish unasked.
    #[serde(default)]
    pub channel_language: String,
    /// A second language shown beside the first, for someone who writes in
    /// two: a code from `CHANNEL_LANGUAGES`, or empty for none. Published only
    /// beside a first and when it differs from it.
    #[serde(default)]
    pub channel_language_secondary: String,
    pub shared_folders: Vec<String>,
    pub download_folder: String,
    /// Earlier download folders whose `Temp` still holds unfinished downloads.
    /// A download keeps its `.part` in the folder it started in (see
    /// `storage::part_folders`), so each of these stays an approved root
    /// until nothing is left in it. Backend-owned (see
    /// `BACKEND_OWNED_SETTINGS_FIELDS`): an entry here grants file access.
    #[serde(default)]
    pub previous_download_folders: Vec<String>,
    /// The folder finished downloads land in, directly; empty for the
    /// `Downloads` of [`Self::download_folder`]. Like that one it changes only
    /// to a folder the native picker returned.
    #[serde(default)]
    pub completed_folder: String,
    /// The folder whose `Temp` new `.part` files go to; empty for
    /// [`Self::download_folder`].
    #[serde(default)]
    pub temp_folder: String,
    /// Earlier [`Self::completed_folder`]s, newest first, still approved for
    /// what finished in them. Backend-owned, as an entry grants file access.
    #[serde(default)]
    pub previous_completed_folders: Vec<String>,
    pub max_upload_speed: u64,
    pub max_download_speed: u64,
    /// How many downloads hold a slot at once, 1 to [`MAX_DOWNLOADS_CEILING`].
    /// Not what bounds the load: `max_connections` and
    /// `max_connections_per_five_secs` do, for all downloads together.
    pub max_concurrent_downloads: u32,
    /// One-shot marker for the upgrade that raised the default of
    /// [`Self::max_concurrent_downloads`]; see
    /// `storage::config::raise_default_max_downloads`. Backend-owned.
    #[serde(default)]
    pub max_downloads_default_raised: bool,
    /// Most upload slots open at once, or `0` for Auto: eMule has no such
    /// setting and opens slots by how much the upload rate can feed
    /// (`CUploadQueue::AcceptNewClient`).
    #[serde(default = "default_max_uploads")]
    pub max_concurrent_uploads: u32,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub nodes_dat_path: String,
    pub upnp_enabled: bool,
    /// The network interface every connection leaves from, so traffic meant
    /// for a VPN cannot take the ordinary connection; empty for any. The
    /// adapter's GUID on Windows and its name on Linux (see `net_bind`). Read
    /// at startup.
    #[serde(default)]
    pub bind_interface: String,
    /// The interface's name when it was chosen, to name it by while it is not
    /// connected.
    #[serde(default)]
    pub bind_interface_name: String,
    /// Keep full-cone / CGNAT port mappings alive with STUN (and a TCP
    /// hold from the listen port), and advertise the discovered public
    /// ports for HighID. Safe no-op on open/UPnP networks; disable if
    /// outbound STUN is blocked on your network.
    #[serde(default = "default_true")]
    pub stun_keepalive_enabled: bool,
    /// Prefer obfuscated (encrypted) KAD communication when the peer supports it
    #[serde(default = "default_true")]
    pub obfuscation_enabled: bool,
    /// Enable IP filter to block known-bad IP ranges (loads ipfilter.dat)
    #[serde(default = "default_true")]
    pub ip_filter_enabled: bool,
    /// Download the bundled default IP filter again once the installed one is
    /// a day old (`ipfilter_update`). Only a list that came from the default
    /// URL is replaced, and the user's own range edits are re-applied to it.
    #[serde(default = "default_true")]
    pub ip_filter_auto_update: bool,
    /// Apply IP filter ranges / private blocking to incoming TCP upload
    /// connections only. Off by default: VPN IPs commonly appear in
    /// ipfilter.dat "hosting" ranges, silently breaking connectivity for
    /// a large portion of users. Kad and eD2K UDP still always consult the
    /// list. Outbound filtering still applies, and the abuse tracker / ban
    /// list protect against misbehaving inbound peers. Truly-unroutable
    /// "bogus" IPs (loopback, multicast, documentation, class-E, …) are
    /// always rejected inbound regardless of this toggle.
    #[serde(default)]
    pub filter_incoming_connections: bool,
    /// Answer standard ed2k "View Files" requests (`OP_ASKSHAREDFILES`) from
    /// any peer — eMule, aMule, MLDonkey, or any other compatible client —
    /// with our real shared-file list (`OP_ASKSHAREDFILESANSWER`). This is
    /// the classic eDonkey2000/eMule "browse shared files" feature; it is
    /// unrelated to the Ember-only friend browse feature
    /// (`friend_browse_disabled`), which uses a separate, authenticated
    /// mechanism. Off by default: exposing your file list to any anonymous
    /// peer is a new capability, not a restriction on an existing one, so
    /// it must be explicitly opted into. When off, requests get a polite
    /// `OP_ASKSHAREDDENIEDANS` refusal rather than being silently dropped,
    /// matching real eMule's "deny" behavior.
    #[serde(default)]
    pub allow_shared_files_browse: bool,
    /// eMule-style web services: external sites that can be opened for a
    /// specific file from its context menu, with the file's hash, name or size
    /// substituted into a URL template.
    ///
    /// Ships with the availability lookup already configured — see
    /// [`default_web_services`]. Opening one does tell that site which file you
    /// are looking for, which is why it only ever happens on an explicit click
    /// and why the list is editable; but it is a lookup a user reaches for when
    /// a download is stuck, and it has to be there at that moment.
    #[serde(default = "default_web_services")]
    pub web_services: Vec<crate::webservices::WebService>,
    /// Download categories the user made, offered beside the built-in ones
    /// (Audio, Video, …) in the Transfers category menu and filter. Only the
    /// names live here; each download stores its own category string.
    #[serde(default)]
    pub download_categories: Vec<String>,
    /// Where finished downloads of a category go: category value (one of
    /// `download_categories` or a built-in such as `Video`) to a folder inside
    /// `Downloads`, up to three levels written with `/`. A category with no
    /// entry finishes in `Downloads` itself. Read when a download finishes,
    /// so a change reaches downloads already running, and a finished file is
    /// never moved because its category changed. See
    /// `storage::category_folders`.
    #[serde(default)]
    pub download_category_folders: std::collections::BTreeMap<String, String>,
    /// How each category's downloads are shared once they finish:
    /// [`CATEGORY_SHARING_FRIENDS`] for mutual friends only,
    /// [`CATEGORY_SHARING_OFF`] for not at all. A category not listed is
    /// shared as `share_completed_downloads` says. Read when a download
    /// finishes, like the folders.
    #[serde(default)]
    pub download_category_sharing: std::collections::BTreeMap<String, String>,
    /// Block private/LAN/CGNAT IPs across KAD contact admission, outbound
    /// dials, UDP ingest, and (when filter-incoming is on) inbound TCP.
    /// Bogus/unroutable space is always rejected regardless of this toggle.
    #[serde(default = "default_true")]
    pub block_private_ips: bool,
    /// Also apply IP filter to ed2k servers (eMule: "Filter servers by IP")
    #[serde(default = "default_true")]
    pub filter_servers_by_ip: bool,
    /// Accept new servers from connected server's OP_SERVERLIST (eMule: "Update server list when connecting")
    #[serde(default = "default_true")]
    pub add_servers_from_server: bool,
    /// Accept new servers from ed2k clients (eMule: "Update server list from clients")
    #[serde(default = "default_true")]
    pub add_servers_from_clients: bool,
    /// Path to server.met file for ed2k server list
    #[serde(default)]
    pub server_list_path: String,
    /// Automatically connect to an ed2k server on startup (eMule: "Autoconnect" for server).
    /// Defaults to `false`, unlike KAD, which always bootstraps on startup:
    /// KAD is the peer index the rest of the app is useless without, whereas a
    /// server is one operator's machine seeing every request you make, so that
    /// one stays opt-in. KAD Connect never starts an eD2K session — use the
    /// Servers page or enable this setting.
    #[serde(default)]
    pub auto_connect_server: bool,
    /// Maximum sources tracked per file (eMule: maxsourceperfile, default 400)
    #[serde(default = "default_max_sources_per_file")]
    pub max_sources_per_file: u32,
    /// Maximum total TCP connections (eMule: maxconnections, default 500).
    ///
    /// One machine-wide budget shared by the upload listener and the outbound
    /// download sources, as in eMule — every `CClientReqSocket` joins one list
    /// whoever dialled it, and `TooManySockets` gates both directions against
    /// its length. Downloads leave a reserve free so a burst of them can never
    /// cost us the ability to accept a peer that wants to queue with us; see
    /// `ed2k::multi_source::listener_reserve`.
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    /// Most new client connections one five-second window may count before we
    /// stop opening more (eMule: `MaxConnectionsPerFiveSeconds`, default 20 via
    /// `MAXCONPER5SEC`). `0` disables the gate.
    ///
    /// Bounds the *rate* of socket creation rather than the count, which is
    /// what keeps consumer routers and NAT tables from choking on a burst.
    /// Accepted connections count toward it but are never refused by it, as in
    /// eMule: by the time we could refuse one it has already crossed the router.
    #[serde(default = "default_max_connections_per_five_secs")]
    pub max_connections_per_five_secs: u32,
    /// Add new downloads in paused state (eMule: addnewfilespaused)
    #[serde(default)]
    pub add_downloads_paused: bool,
    /// Open the Transfers page when the user starts a download: from Search,
    /// a link, the download history, a friend's offer, or "Download selected"
    /// in a friend's files. Never for downloads Ember starts on its own.
    /// Frontend-only, like the `popups_*` switches.
    #[serde(default)]
    pub open_transfers_on_download: bool,
    /// Automatically remove completed downloads from the list
    #[serde(default)]
    pub remove_finished_downloads: bool,
    /// Share each download as it finishes, as eMule does. Off, a finished
    /// download stays unshared until shared from the Library or Transfers.
    /// Parts of a download still running are shared either way: that is how
    /// an eD2K swarm spreads a file.
    #[serde(default = "default_true")]
    pub share_completed_downloads: bool,
    /// File types that are never shared, by the end of their name:
    /// `nfo|txt|url` (see `sharing::never_shared`).
    #[serde(default)]
    pub never_shared_extensions: String,
    /// Save each download as `[Ember-P2P] <name>` when it completes.
    #[serde(default)]
    pub tag_completed_downloads: bool,
    /// Globally prioritize the first and last part of every download so media
    /// files become previewable as early as possible (eMule's global "preview
    /// priority" preference). When on, every transfer behaves as if its
    /// per-file preview-priority toggle were enabled, without mutating that
    /// per-file flag. Off by default (rarest-first is best for swarm health).
    #[serde(default)]
    pub preview_priority_all: bool,
    /// Download from the web sources (`s=` HTTP/HTTPS mirrors) an ed2k link
    /// names, alongside eD2K/KAD/Ember peers. On by default, as in eMule. What
    /// a mirror sends is verified like a peer's; the mirror does learn this
    /// computer's address, as any web server does.
    #[serde(default = "default_true")]
    pub web_sources_enabled: bool,
    /// A copied eD2K link of a finished file carries the mirrors its download
    /// proved (`s=`), which eMule reads too. On by default; off for someone
    /// whose mirror is a server of their own they would rather not pass on.
    #[serde(default = "default_true")]
    pub copied_links_carry_mirrors: bool,
    /// Absolute path to an external media player for Preview, or empty to
    /// hand the file to the system's default handler (eMule's "Video Player"
    /// preference).
    ///
    /// Write-gated on provenance, not on shape: this names a program Ember
    /// will execute, so a path the renderer invented is local code execution
    /// over IPC. `update_settings` refuses a *change* to this field unless
    /// `pick_preview_player` produced that exact path this session — the same
    /// rule `download_folder` is under, for a stronger reason. Clearing it
    /// back to empty is always allowed, because that is the safe default.
    #[serde(default)]
    pub preview_player: String,
    /// Enable the AntiLeech client-software filter. Pattern list lives in
    /// `<data_dir>/antileech.dat` and is loaded at startup; toggling this
    /// at runtime is supported via the `set_antileech_enabled` Tauri
    /// command. On by default: the built-in patterns name only clients that
    /// take without giving back. Matching uses the rendered software label
    /// plus the peer's mod tag.
    #[serde(default = "default_true")]
    pub antileech_enabled: bool,
    /// Upload Speed Sense: dynamically adjust upload limit based on network latency
    #[serde(default)]
    pub uss_enabled: bool,
    /// Pipe-separated substrings to remove from filenames for display cleanup
    #[serde(default = "default_filename_cleanups")]
    pub filename_cleanups: String,
    /// Enable the search spam filter (eMule-compatible multi-signal scoring)
    #[serde(default = "default_true")]
    pub spam_filter_enabled: bool,
    /// Search spam profile: `balanced` (default) or `aggressive`
    #[serde(default = "default_spam_filter_profile")]
    pub spam_filter_profile: String,
    /// Max time (seconds) to wait in remote upload queue before giving up (eMule-style; default 1800)
    #[serde(default = "default_download_queue_wait_secs")]
    pub download_queue_wait_secs: u64,
    /// Extra multi-source retry rounds after initial source tasks (default 3)
    #[serde(default = "default_multisource_retry_rounds")]
    pub multisource_retry_rounds: u32,
    /// Maximum download file size in GiB (1–593; default 593 — the ed2k
    /// part-count ceiling, see `ed2k_download_limits`)
    #[serde(default = "default_max_download_file_size_gib")]
    pub max_download_file_size_gib: u32,
    /// Max seconds to wait for a keyword/global search to finish (30–600; default 120).
    #[serde(default = "default_search_timeout_secs")]
    pub search_timeout_secs: u64,
    /// When false, the UI stops persisting recent search queries (the search
    /// history dropdown) to local storage. Frontend-only behavior — the backend
    /// just round-trips it. Defaults to true so existing users keep the prior
    /// "history is saved" behavior.
    #[serde(default = "default_true")]
    pub save_search_history: bool,
    /// Ask before closing a search tab that has results or is still searching.
    /// Frontend-only, like `save_search_history`.
    #[serde(default = "default_true")]
    pub confirm_close_search_tab: bool,
    /// Where deleting a file sends it — the Library's Delete and a finished
    /// download's Cancel: false (the default) moves it to the Recycle Bin /
    /// Trash, true deletes it outright. Turning it on takes a native
    /// confirmation in `update_settings`, so a compromised webview cannot
    /// switch it on and then wipe shared folders for good through Delete.
    #[serde(default)]
    pub delete_permanently: bool,
    /// Whether the first-time setup wizard has been completed
    #[serde(default)]
    pub setup_complete: bool,
    /// Internal migration marker: the default Downloads share has already
    /// been considered. Once true, startup must not recreate a folder the
    /// user subsequently removed.
    #[serde(default)]
    pub default_shared_folder_seeded: bool,
    /// Monotonic optimistic-concurrency token for whole-settings saves.
    #[serde(default)]
    pub settings_revision: u64,

    /// Retained so existing `config.json` still deserializes. Unsolicited
    /// friend requests always queue for approval; a verified reciprocal from
    /// someone already on the friends list always auto-confirms — adding them
    /// was the approval. The inbound handler does not read this flag.
    #[serde(default = "default_true")]
    pub friend_require_approval: bool,
    /// Disable incoming chat messages from friends
    #[serde(default)]
    pub friend_chat_disabled: bool,
    /// Send and display friend-chat read receipts. Off both ways: we neither
    /// tell friends we have read their messages nor show when they have read
    /// ours.
    #[serde(default = "default_true")]
    pub friend_chat_read_receipts: bool,
    /// Disappearing messages, in seconds; 0 is off. A message we send carries
    /// this timer and is deleted on both sides once it runs out — counted from
    /// delivery here and from when the friend reads it there. Received
    /// messages are also deleted from this device after it, or after the
    /// sender's own timer if that is shorter. Applies to messages from when it
    /// is set onward. See [`CHAT_DISAPPEAR_CHOICES`].
    #[serde(default)]
    pub chat_disappear_secs: u32,
    /// Leave chat for a friend who is offline in the rendezvous chat mailbox,
    /// and collect what friends left for us there. Messages are sealed end to
    /// end and the server keeps them at most a week; the message also stays
    /// queued here until the friend confirms it, so nothing depends on the
    /// server keeping it.
    #[serde(default = "default_true")]
    pub chat_mailbox_enabled: bool,
    /// Refuse inbound friend-browse listings. Outbound browse is unaffected.
    #[serde(default)]
    pub friend_browse_disabled: bool,
    /// A friend browsing our files sees the folder each is in: the shared
    /// folder's name and the folders below it, never the path above. Off by
    /// default, as how a library is arranged can say more than its files.
    #[serde(default)]
    pub friend_browse_shows_folders: bool,
    /// Decline files friends send: chat attachments and file offers. Chat
    /// itself is unaffected, and a friend's own `files` override wins.
    #[serde(default)]
    pub friend_files_disabled: bool,
    /// Encrypt friend sessions with RC4 obfuscation (default true)
    #[serde(default = "default_true")]
    pub friend_session_encryption: bool,
    /// Who may offer you a file in a channel: `"everyone"`, `"friends"`, or
    /// `"nobody"`.
    ///
    /// Only governs whether the offer is *shown*. Accepting is always an
    /// explicit choice, so the permissive default cannot cost more than a
    /// prompt you dismiss. `"friends"` compares the member's Ed25519 key
    /// against the friends list by its derived Ember hash.
    ///
    /// A value this build does not offer may be a later build's, so it is
    /// kept as read rather than reset, and acts as `"nobody"` here (see
    /// [`channel_file_offers_in_force`]). Settings refuses changing to one.
    #[serde(default = "default_channel_file_offers")]
    pub channel_file_offers: String,
    /// Who may send you a private message through a room you share:
    /// `"ask"` (the first message from someone waits for you to accept),
    /// `"anyone"`, or `"off"`.
    ///
    /// A value this build does not offer may be a later build's, so it is
    /// kept as read rather than reset, and acts as `"ask"` here (see
    /// [`room_dm_policy_in_force`]). Settings refuses changing to one.
    #[serde(default = "default_room_dm_policy")]
    pub room_dm_policy: String,
    /// Room members you ignore: their lines are hidden, and their private
    /// messages dropped before they are stored. `None` until the list the
    /// webview used to keep to itself has been moved here.
    ///
    /// Read leniently: an entry this build cannot read is dropped on its own,
    /// rather than failing the whole config and resetting every setting.
    #[serde(default, deserialize_with = "deserialize_ignored_members")]
    pub ignored_members: Option<Vec<IgnoredMember>>,
    /// Files a friend sends in chat at or under this many megabytes are
    /// fetched without asking; larger ones wait for an explicit accept. Zero
    /// asks every time.
    ///
    /// What messaging apps do, and it is a threshold rather than on/off because
    /// "small" is a judgement about someone's disk and connection. Only friends
    /// can send attachments at all, and `friend_chat_disabled` refuses them
    /// outright, so this never makes a stranger's file land on disk.
    #[serde(default = "default_chat_attachment_auto_accept_mb")]
    pub chat_attachment_auto_accept_mb: u64,
    /// Per-friend exceptions to the friend settings above, keyed by the
    /// friend's lowercase hex hash. A field left unset follows the global
    /// setting, so a friend with no entry is treated exactly as before.
    ///
    /// Backend-owned: only `set_friend_overrides` writes it, one friend at a
    /// time, so a whole-settings save from a page opened earlier cannot put
    /// back an override the user has since changed.
    ///
    /// Read leniently: an entry this build cannot read is dropped on its own,
    /// rather than failing the whole config and resetting every setting.
    #[serde(default, deserialize_with = "deserialize_friend_overrides")]
    pub friend_overrides: std::collections::BTreeMap<String, FriendOverrides>,
    /// The status friends see while we are online. Offline needs no setting:
    /// a friend without a session to us shows us offline whatever this says.
    ///
    /// Backend-owned: only `set_friend_status` writes it.
    #[serde(default, deserialize_with = "deserialize_friend_status")]
    pub friend_status: FriendStatus,
    /// Show friends Away after this many minutes without keyboard or mouse
    /// input, while the status is Online; 0 is off. A status set by hand to
    /// Away or Busy is never changed. See [`AUTO_AWAY_CHOICES`].
    ///
    /// A time this build does not offer is kept as read: it may be a later
    /// build's, and it is a number of minutes whichever build reads it.
    /// Settings refuses changing to one.
    #[serde(default = "default_auto_away_minutes")]
    pub auto_away_minutes: u32,
    /// Rendezvous server URL for friend discovery
    #[serde(default = "default_rendezvous_url")]
    pub rendezvous_url: String,
    /// Join the Ember-native Noise-encrypted overlay — the UDP transport and
    /// the Kademlia DHT — alongside the existing eMule KAD/eD2K stack.
    ///
    /// **Always on.** The DHT has no central bootstrap: a node finds its
    /// first contacts through the KAD bridge, peer exchange, DHT gossip, and
    /// its persisted contact file, so the overlay only works when ordinary
    /// clients take part in it. The Settings and Ember-page switches stay
    /// visible but cannot turn this off.
    ///
    /// See [`Self::ember_default_on_migrated`] for how upgrades from the
    /// opt-in era are handled.
    #[serde(default = "default_true")]
    pub ember_native_enabled: bool,
    /// One-shot marker for the upgrade that made [`Self::ember_native_enabled`]
    /// default to on (and later, always on).
    ///
    /// Every config written while the overlay was opt-in stores an explicit
    /// `false` that records the old default rather than a preference, so the
    /// loader flips those once and sets this. A later stored `false` is also
    /// turned back on: the overlay can no longer be disabled.
    ///
    /// Backend-owned (see `BACKEND_OWNED_SETTINGS_FIELDS`): letting the
    /// renderer clear it would re-run the migration.
    #[serde(default)]
    pub ember_default_on_migrated: bool,
    /// Whether this node will carry relay traffic for other peers.
    ///
    /// Relaying was previously implicit: any node with a public address and a
    /// bound QUIC port self-signed an attestation and advertised it, with no
    /// way to decline. That was tolerable while attestations only travelled
    /// within a file swarm, but they are now forwarded between friends, so a
    /// reachable node can be asked to relay for pairs it never traded with.
    /// Defaults to on — relaying is what makes symmetric-NAT pairs work at all
    /// — but is now a choice rather than an assumption.
    #[serde(default = "default_relay_for_peers")]
    pub relay_for_peers: bool,
    /// Ceiling on concurrent relay sessions carried for other peers. Bounds
    /// the uplink a generous node donates; `0` is treated as "use the default"
    /// rather than "relay nothing", which [`Self::relay_for_peers`] expresses.
    #[serde(default = "default_max_relay_sessions")]
    pub max_relay_sessions: u32,
    /// Whether QUIC shares the KAD / Ember UDP socket, so one forwarded UDP
    /// port carries everything. `config.json` only: the way back to a separate
    /// QUIC socket should packet classification misbehave somewhere in the
    /// field. Read at startup.
    #[serde(default = "default_true")]
    pub quic_shares_udp_port: bool,
    /// What to do when the user closes the main window via the title-bar X.
    ///
    /// - `"ask"` (default): emit a dialog asking the user to choose.
    /// - `"tray"`: hide the window to the system tray; the app keeps
    ///   running and seeding/downloading in the background.
    /// - `"exit"`: fully quit the application as if the user picked
    ///   File → Exit.
    ///
    /// Stored as a string (not an enum) to mirror `spam_filter_profile`
    /// — easier to extend later without breaking deserialization for
    /// users on older configs.
    #[serde(default = "default_close_to_tray_behavior")]
    pub close_to_tray_behavior: String,
    /// Hide the main window to the system tray when it is minimized, instead
    /// of leaving it on the taskbar. Without a visible tray icon the window
    /// stays minimized. Off by default.
    #[serde(default)]
    pub minimize_to_tray: bool,
    /// Maximize the main window when Ember launches.
    ///
    /// The window is created at its configured size (see `tauri.conf.json`)
    /// and maximized during startup when this is set — it's a launch-time
    /// preference, not a live toggle, so changing it only takes effect on
    /// the next launch. Off by default.
    ///
    /// `alias = "launch_fullscreen"` accepts this field's former name (shipped
    /// in an intermediate build) so an existing `config.json` still maps the
    /// old key onto `launch_maximized`. Without the alias the legacy key would
    /// be ignored as unknown and the preference would silently reset to the
    /// default. The old boolean carries over unchanged; the canonical name is
    /// written back on the next save.
    #[serde(default, alias = "launch_fullscreen")]
    pub launch_maximized: bool,
    /// Per-shared-folder default upload priority (eMule: directory priority).
    /// Maps a shared folder path to one of the priority strings
    /// (`verylow`/`low`/`normal`/`high`/`release`/`auto`). Files discovered
    /// under a folder adopt its priority unless individually overridden.
    #[serde(default)]
    pub folder_priorities: std::collections::HashMap<String, String>,
    /// Explicit share choices made for files that were still hashing. Keys are
    /// normalized paths; values are applied before their first hash completes
    /// so an unshare action survives an app restart.
    #[serde(default)]
    pub pending_share_states: std::collections::HashMap<String, bool>,
    /// Explicit priorities made for files that were still hashing. Kept
    /// separately from folder defaults because an explicit action must win.
    #[serde(default)]
    pub pending_file_priorities: std::collections::HashMap<String, String>,
    /// Files restricted to friends while they were still hashing. Normalized
    /// paths. Until the hash lands nothing else holds the restriction, so a
    /// restart in between brought the file up public; applied like the two
    /// above, and dropped once `known.met` has the record.
    #[serde(default)]
    pub pending_friends_only: std::collections::HashSet<String>,
    /// Folders shared by dropping specific files: later newly-seen files in
    /// that folder stay unshared until chosen. Keys are normalized folder
    /// paths; values are the normalized file paths that should be shared.
    /// Backend-owned (see `BACKEND_OWNED_SETTINGS_FIELDS`).
    #[serde(default)]
    pub pending_folder_allowlists: std::collections::HashMap<String, Vec<String>>,
    /// Files of a partly shared folder that the user unshared, keyed like
    /// `pending_folder_allowlists`. Discovery walks only what a folder's
    /// allowlist names, so these are walked too and stay in the Library as
    /// unshared files instead of disappearing, while the allowlist no longer
    /// offers them. Backend-owned (see `BACKEND_OWNED_SETTINGS_FIELDS`).
    #[serde(default)]
    pub withheld_folder_files: std::collections::HashMap<String, Vec<String>>,
    /// Resume keys for bounded shared-folder discovery pages. Each normalized
    /// folder path advances only after its page has been committed, so folders
    /// larger than the in-memory scan budget are eventually indexed in full.
    #[serde(default)]
    pub shared_folder_scan_cursors: std::collections::HashMap<String, String>,
    /// Install updates without asking: wait until nothing is transferring and
    /// the user is away, warn for a minute, then update and reopen the way the
    /// session was left (`auto_update::silent`). On by default, since the
    /// people who most need a fix are the ones who leave Ember in the tray; a
    /// profile from before that default is asked instead
    /// ([`Self::silent_update_offered`]), and one from before silent updates
    /// existed is read as off (`storage::config::parse_settings`). Update
    /// *checks* have no setting: they always run, at launch and hourly
    /// (`auto_update::scheduler`). Configs from before that still carry
    /// `auto_check_updates` and `update_check_frequency`; serde ignores them.
    #[serde(default = "default_true")]
    pub silent_update_enabled: bool,
    /// Whether this profile has been offered silent updates once, after they
    /// became the default. A one-shot marker: a fresh install has them on and
    /// nothing to offer (`true`); a profile from before has not been asked
    /// (`false`), and is, once, by a notice. Backend-owned (see
    /// `BACKEND_OWNED_SETTINGS_FIELDS`), written by `answer_silent_update_offer`.
    #[serde(default)]
    pub silent_update_offered: bool,

    /// Keep the installer each update was made with, and share it over eD2K
    /// from `<download folder>/Ember releases`, for people who cannot reach
    /// GitHub (`release_share`). Off by default: it shares a file.
    #[serde(default)]
    pub share_ember_installer: bool,
    /// Fetch every file of each new Ember release, check it against the
    /// release signature, and share it from the same folder: for a computer
    /// that stays on, so a release's eD2K links have a source from the start.
    #[serde(default)]
    pub seed_ember_releases: bool,
    /// The release folder Ember put in `shared_folders` for the two settings
    /// above, so turning them off, or moving the download folder, takes back
    /// exactly that one. Empty when none is. Backend-owned.
    #[serde(default)]
    pub ember_releases_folder: String,
    /// The feed folders Ember put in `shared_folders` for feeds whose files
    /// are shared (`sharing::feed_shares`), so turning a feed's sharing off
    /// takes back exactly those and never one the user shared. Backend-owned.
    #[serde(default)]
    pub feed_share_folders: Vec<String>,

    /// Master switch for desktop notifications. Off means Ember never asks the
    /// OS to show anything, whatever the per-event switches below say.
    ///
    /// Defaults on, because it pairs with
    /// [`notifications_only_when_unfocused`], which also defaults on — so an
    /// existing profile upgrading into this gains notifications only for the
    /// moments it was previously silent, not a stream of them while the user
    /// is looking at the window.
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    /// Only notify while Ember is not the focused window (including hidden to
    /// tray). Turn off to be told regardless of what is on screen.
    #[serde(default = "default_true")]
    pub notifications_only_when_unfocused: bool,
    /// A download finished and verified.
    #[serde(default = "default_true")]
    pub notify_download_complete: bool,
    /// A download failed for a reason that is not the user cancelling it.
    #[serde(default = "default_true")]
    pub notify_download_failed: bool,
    /// A mutual friend came online.
    #[serde(default = "default_true")]
    pub notify_friend_online: bool,
    /// A friend sent a chat message, or offered a file.
    #[serde(default = "default_true")]
    pub notify_friend_message: bool,
    /// Show what a friend wrote in the notification. The system keeps those in
    /// a history of its own, which outlives a deleted message.
    #[serde(default = "default_true")]
    pub notify_message_text: bool,
    /// Somebody asked to be friends.
    #[serde(default = "default_true")]
    pub notify_friend_request: bool,
    /// Somebody viewed our shared files: an ed2k client's "View Files", or a
    /// friend browsing over Ember. Only answered browses notify; refusals go
    /// to the server log alone.
    #[serde(default = "default_true")]
    pub notify_shares_browsed: bool,
    /// A message arrived in a joined channel.
    ///
    /// The only one of these that defaults **off**: a room is a group
    /// conversation that can carry hundreds of messages an hour, and the
    /// per-room mute in Settings → Channels is a poor substitute for never
    /// having opted in. Muted rooms and ignored members are excluded either
    /// way.
    #[serde(default)]
    pub notify_channel_message: bool,
    /// A followed feed has new files.
    #[serde(default = "default_true")]
    pub notify_feed_update: bool,

    /// Show the confirmation and info pop-ups (toasts) each part of the window
    /// raises: "Download queued", "Link copied" and the like. Off hides only
    /// those for that part; warnings, errors and Undo offers always show.
    /// Frontend-only, like `save_search_history`: the backend round-trips them.
    #[serde(default = "default_true")]
    pub popups_downloads: bool,
    #[serde(default = "default_true")]
    pub popups_search: bool,
    #[serde(default = "default_true")]
    pub popups_library: bool,
    #[serde(default = "default_true")]
    pub popups_friends: bool,
    #[serde(default = "default_true")]
    pub popups_channels: bool,
    #[serde(default = "default_true")]
    pub popups_feeds: bool,
    #[serde(default = "default_true")]
    pub popups_network: bool,
    /// Offer Undo after a download is cancelled or removed from the list. Off
    /// cancels as soon as it is confirmed. Frontend-only, like the pop-ups.
    #[serde(default = "default_true")]
    pub offer_download_undo: bool,
    /// Warnings the user asked not to be shown again, by the names in
    /// [`MUTABLE_NOTICES`]. Each comes back at every start while the condition
    /// it reports lasts, which is not news after the first time.
    ///
    /// Backend-owned: only `set_notice_muted` writes it. A name this build
    /// does not know is kept as read: it may be a later build's.
    #[serde(default)]
    pub muted_notices: Vec<String>,

    /// Hold a system sleep inhibitor while a transfer is actually working, so
    /// an overnight download is not cut off by the OS idle timer. The display
    /// is left alone — only sleep is deferred, and only while there is work.
    ///
    /// Honored on Windows and Linux; see [`crate::power::supported`]. The Settings
    /// toggle is disabled where no inhibitor exists rather than offering a
    /// switch that does nothing.
    #[serde(default = "default_true")]
    pub prevent_sleep_while_active: bool,

    /// Apply [`Self::bandwidth_schedule`] instead of using
    /// [`Self::max_upload_speed`] / [`Self::max_download_speed`] at every hour
    /// of every day. Off means the rules are stored but never consulted.
    #[serde(default)]
    pub bandwidth_schedule_enabled: bool,
    /// Ordered timetable of clock-driven upload/download caps. The first rule
    /// whose window is open wins; when none is, the manual limits above apply.
    /// See [`crate::bandwidth::schedule`].
    #[serde(default)]
    pub bandwidth_schedule: Vec<crate::bandwidth::schedule::BandwidthScheduleRule>,

    /// Use [`Self::alt_max_upload_speed`] / [`Self::alt_max_download_speed`]
    /// in place of every other limit, the schedule included, until switched
    /// off again. Flipped from the tray and the status bar as well as Settings.
    #[serde(default)]
    pub alt_speed_enabled: bool,
    /// Bytes per second; 0 is unlimited, as for the manual limits.
    #[serde(default = "default_alt_max_upload_speed")]
    pub alt_max_upload_speed: u64,
    #[serde(default = "default_alt_max_download_speed")]
    pub alt_max_download_speed: u64,

    /// Hold uploads to [`Self::upload_quota_speed`] for the rest of the local
    /// day once [`Self::upload_quota_gb`] has been uploaded since midnight.
    /// For connections metered by volume, and for ISPs that throttle or flag a
    /// home line once its upload passes some daily amount. Applied after every
    /// other upload limit, and never raises one: the lower of the two holds.
    #[serde(default)]
    pub upload_quota_enabled: bool,
    /// Gigabytes (10^9 bytes) uploaded since local midnight before the quota
    /// takes effect, `1..=MAX_UPLOAD_QUOTA_GB`.
    #[serde(default = "default_upload_quota_gb")]
    pub upload_quota_gb: u32,
    /// Bytes per second uploads are held to once the quota is reached. Never 0:
    /// a quota that stopped uploads outright would also stop the eD2K credit
    /// that keeps downloads moving, and the manual limit is where "no uploads"
    /// belongs.
    #[serde(default = "default_upload_quota_speed")]
    pub upload_quota_speed: u64,

    /// Hash shared files at background CPU and disk priority, so a first scan
    /// of a large library does not slow the rest of the machine. On by
    /// default; off hashes at normal priority, which is faster on a busy
    /// machine. See `sharing::disk::hash_at_background_priority`.
    #[serde(default = "default_true")]
    pub hash_low_priority: bool,
    /// Watch shared folders for changes and index new or changed files as they
    /// appear. Off, the Library picks up changes only when reloaded, at the
    /// next launch, or when a folder is added; each watched folder costs the
    /// operating system a watch per subfolder, which a very large tree on
    /// Linux can run out of.
    #[serde(default = "default_true")]
    pub watch_shared_folders: bool,
    /// Whether files OneDrive or its like keeps in shared folders are shared
    /// (`sharing::cloud`). `None` until the user has been asked, the first time
    /// there are any; they are left out until then.
    #[serde(default)]
    pub share_cloud_files: Option<bool>,
    /// Folders that were shared, and that `emberd`'s config does not open: not
    /// shared, and put back once it does, or in the desktop app. Backend-owned.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unopened_shares: Vec<UnopenedShare>,

    /// Register Ember to start when the user signs in. The OS entry is written
    /// when this changes, and a leftover one removed at launch while it is off.
    #[serde(default)]
    pub launch_at_login: bool,
    /// A launch at sign-in comes up in the tray rather than on the desktop.
    #[serde(default = "default_true")]
    pub start_hidden_at_login: bool,
    /// Reopen the main window where it was when Ember last quit
    /// (`window-state.json`). Off opens it the default way.
    #[serde(default = "default_true")]
    pub remember_window_position: bool,

    /// When the window gains focus with eD2K links on the clipboard, offer to
    /// add them. Off unless asked for: it reads the clipboard without a
    /// click, and only at that moment.
    #[serde(default)]
    pub watch_clipboard_links: bool,
    /// Warn once the download folder's drive has less than this much free
    /// space while downloads are running. 0 turns the warning off.
    #[serde(default = "default_low_disk_warning_mb")]
    pub low_disk_warning_mb: u32,

    /// Keys in `config.json` this build does not know, as read, so a save
    /// here does not drop what a later build stored. A key any field reads,
    /// alias included, never lands here.
    ///
    /// Not serialized: the webview neither sees nor sends it, and
    /// `update_settings` carries it over from the config in memory. Only
    /// `storage::config::settings_json` writes it, under the known fields,
    /// which win over a key of the same name.
    #[serde(flatten, skip_serializing)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

fn default_low_disk_warning_mb() -> u32 {
    1024
}

fn default_alt_max_upload_speed() -> u64 {
    50 * 1024
}

/// Largest daily upload quota Settings accepts, in GB: a terabyte a day, past
/// which a quota is not doing anything a home line could reach.
pub const MAX_UPLOAD_QUOTA_GB: u32 = 1000;

/// Slowest upload the quota may hold a connection to, bytes per second.
pub const MIN_UPLOAD_QUOTA_SPEED: u64 = 1024;

fn default_upload_quota_gb() -> u32 {
    50
}

fn default_upload_quota_speed() -> u64 {
    20 * 1024
}

fn default_alt_max_download_speed() -> u64 {
    200 * 1024
}

/// Live state of the features that act on their own between saves: the
/// bandwidth timetable and the sleep inhibitor.
///
/// Both change without anybody pressing anything — a window opens at 23:00, a
/// download finishes at 03:00 — so the UI could not derive either from
/// settings alone. Cached in `AppState` for first paint and re-emitted as
/// `ember:runtime-status` whenever it changes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RuntimeStatus {
    /// Caps actually in force, whatever their source. Equal to the manual
    /// settings unless `schedule`, `alt_speed` or `download_ratio_cap` is set.
    pub effective_upload_speed: u64,
    pub effective_download_speed: u64,
    /// The schedule rule in force, or `None` when the manual limits are.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<crate::bandwidth::schedule::ActiveScheduleRule>,
    /// The alternative limits are in force, overriding manual and schedule.
    pub alt_speed: bool,
    /// eMule's upload ratio is what holds `effective_download_speed` down.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_ratio_cap: Option<crate::bandwidth::ratio::DownloadRatioCap>,
    /// Whether this platform can hold a sleep inhibitor at all.
    pub sleep_inhibit_supported: bool,
    /// Whether one is held right now.
    pub sleep_inhibit_held: bool,
    /// Bytes uploaded since local midnight, in steps of 10 MB, for the daily
    /// upload quota's "uploaded today".
    pub uploaded_today: u64,
    /// The daily upload quota is reached and holds uploads to its speed.
    pub upload_quota_reached: bool,
}

/// Sanitized ed2k download limits derived from [`AppSettings`] (clamped for safety).
#[derive(Clone, Copy, Debug)]
pub struct Ed2kDownloadLimits {
    pub queue_wait_secs: u64,
    pub multisource_retry_rounds: u32,
    pub max_download_bytes: u64,
}

/// Follows the user's name where eD2K servers and eMule clients see it
/// ([`AppSettings::nickname_site_tag`]).
pub const NICKNAME_SITE_TAG: &str = "[https://emberp2p.org]";

/// The name eD2K servers and eMule clients are given: `nickname` and the site
/// tag, unless the tag is off or the name already names the site. An empty
/// name stays empty, so the callers that send no name for one still do.
pub fn ed2k_nickname(nickname: &str, site_tag: bool) -> String {
    let base = nickname.trim_end();
    if !site_tag || base.trim().is_empty() || base.to_ascii_lowercase().contains("emberp2p.org") {
        return nickname.to_string();
    }
    format!("{base} {NICKNAME_SITE_TAG}")
}

/// `name` without the site tag another Ember put after it for eMule. A name
/// that is nothing but the tag is left as it is.
pub fn without_nickname_site_tag(name: &str) -> &str {
    match name.trim_end().strip_suffix(NICKNAME_SITE_TAG) {
        Some(rest) if !rest.trim().is_empty() => rest.trim_end(),
        _ => name,
    }
}

impl AppSettings {
    /// [`ed2k_nickname`] for these settings.
    pub fn ed2k_nickname(&self) -> String {
        ed2k_nickname(&self.nickname, self.nickname_site_tag)
    }

    pub fn ed2k_download_limits(&self) -> Ed2kDownloadLimits {
        // Standard ED2K wire part counts are u16. The integer GiB setting is
        // capped at 593, then the exact byte ceiling closes the remaining
        // fractional-GiB gap so malformed settings cannot reintroduce wraps.
        let gib = self.max_download_file_size_gib.clamp(1, 593) as u128;
        let max_download_bytes = (gib.saturating_mul(1024 * 1024 * 1024))
            .min(crate::network::ed2k::messages::ED2K_MAX_FILE_SIZE_BYTES as u128)
            as u64;
        Ed2kDownloadLimits {
            queue_wait_secs: self.download_queue_wait_secs.clamp(60, 14400),
            multisource_retry_rounds: self.multisource_retry_rounds.clamp(1, 20),
            max_download_bytes,
        }
    }

    /// [`Self::channel_language`] as a registry code, or `None` for none or
    /// for a code this build does not list.
    pub fn channel_language_code(&self) -> Option<&'static str> {
        crate::network::ember::dht::publish::channel_language(self.channel_language.trim())
    }

    /// [`Self::channel_language_secondary`] as a registry code, alone; see
    /// [`Self::channel_languages`] for what is published.
    pub fn channel_language_secondary_code(&self) -> Option<&'static str> {
        crate::network::ember::dht::publish::channel_language(self.channel_language_secondary.trim())
    }

    /// The languages our presence publishes beside our username.
    pub fn channel_languages(&self) -> crate::network::ember::dht::publish::ChannelLanguages {
        crate::network::ember::dht::publish::ChannelLanguages::new(
            self.channel_language_code(),
            self.channel_language_secondary_code(),
        )
    }

    pub fn download_folders(&self) -> crate::storage::part_folders::DownloadFolders {
        let chosen = |folder: &String| {
            (!folder.trim().is_empty()).then(|| std::path::PathBuf::from(folder))
        };
        crate::storage::part_folders::DownloadFolders {
            temp: chosen(&self.temp_folder),
            completed: chosen(&self.completed_folder),
            previous_completed: self.previous_completed_folders.iter().filter_map(chosen).collect(),
            ..crate::storage::part_folders::DownloadFolders::new(
                &self.download_folder,
                &self.previous_download_folders,
            )
        }
    }

    /// Every folder a `.part` may be in, the one new ones go to first.
    pub fn download_roots(&self) -> Vec<String> {
        self.download_folders().roots()
    }

    /// The download folder and the earlier ones, in which `Feeds` is Ember's.
    /// Not the folder for unfinished files, where it is the user's own.
    pub fn feed_roots(&self) -> Vec<String> {
        std::iter::once(&self.download_folder)
            .chain(&self.previous_download_folders)
            .filter(|folder| !folder.is_empty())
            .cloned()
            .collect()
    }

    /// The roots the approved-root registry has to keep: the shared folders
    /// and every folder that holds downloads, unfinished or finished.
    pub fn configured_roots(&self) -> Vec<String> {
        let mut roots = self.shared_folders.clone();
        roots.extend(self.download_folders().file_roots());
        roots
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub ip: String,
    pub port: u16,
    pub name: String,
    pub description: String,
    pub user_count: u32,
    pub file_count: u32,
    pub max_users: u32,
    pub soft_files: u32,
    pub hard_files: u32,
    pub is_static: bool,
    /// Connection priority, as `"low"` / `"normal"` / `"high"`.
    ///
    /// Tracked and persisted (`server.met` tag `0x0E`) since the list was
    /// first written, but withheld from this struct — so the Servers tab
    /// could neither show it nor offer eMule's High/Normal/Low choice.
    #[serde(default = "default_server_priority")]
    pub priority: String,
    pub fail_count: u32,
    /// The IP filter blocks its address, so it is listed and not used.
    #[serde(default)]
    pub filtered: bool,
    #[serde(default)]
    pub client_id: u32,
    #[serde(default)]
    pub is_low_id: bool,
}

fn default_server_priority() -> String {
    "normal".to_string()
}

/// Snapshot of the AntiLeech filter for the Settings UI. Carries the
/// raw pattern list (so the user can edit it verbatim), the
/// enabled-flag, and the resolved on-disk file path so the UI can show
/// "the file you're editing lives at …" for users who want to manage
/// the list externally.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiLeechSnapshot {
    pub enabled: bool,
    pub patterns: Vec<String>,
    pub file_path: String,
    pub pattern_count: u32,
}

/// Result of `set_antileech_patterns`. The backend accepts the new
/// list as much as it can — patterns that fail to compile are
/// reported here per-row instead of failing the whole replacement, so
/// a user can fix typos one at a time without losing the rest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiLeechReplaceResult {
    pub snapshot: AntiLeechSnapshot,
    /// `(pattern, error_message)` pairs for any patterns the regex
    /// engine refused to compile.
    pub compile_errors: Vec<(String, String)>,
}

/// One row in the upload-pane "Queued" tab — a peer that has joined our
/// upload queue but doesn't currently hold a slot. Snapshot taken on
/// demand from `UploadQueueRef`; `wait_seconds` is computed at snapshot
/// time so the UI doesn't need access to monotonic `Instant`s.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadQueueClient {
    /// 32-char hex ed2k user hash, or empty when the peer didn't
    /// advertise one (queue identity falls back to IP in that case).
    pub user_hash: String,
    /// Best known address: the live socket, the identity when that is an
    /// address, or the last one seen. A queued peer is normally disconnected
    /// between re-asks, so the last-seen fallback is what makes this — and the
    /// country flag derived from it — present at all for most rows.
    pub peer_ip: String,
    /// The peer's advertised listen port, not the source port of any
    /// connection. Row identity for the UI rather than something it displays.
    pub peer_port: u16,
    pub file_hash: String,
    pub file_name: String,
    pub wait_seconds: u64,
    /// 1-based queue rank computed via the eMule scoring rules
    /// (`compute_queue_rank` in the upload module).
    ///
    /// Always known: it is derived from the whole queue, not from the peer.
    /// This was `Option<u32>`, withheld whenever the peer had no live socket
    /// — which is the normal state of a waiting peer — so the column showed
    /// `?` for every row.
    pub queue_rank: u32,
    /// Whether the peer currently holds a connection to us.
    ///
    /// A waiting peer is usually disconnected between re-asks, which is not a
    /// problem; it is still worth showing, and it is what the old `None` rank
    /// was trying (and failing) to convey.
    pub connected: bool,
    /// Peer's Hello nickname, empty when it advertised none.
    pub peer_name: String,
    /// Client software and version, e.g. `eMule 0.60a`.
    pub client_software: String,
    /// SecIdent credit ratio (1.0–10.0). 1.0 for first-time peers.
    pub credit_ratio: f64,
    /// Lifetime bytes we have uploaded TO this peer across all sessions.
    pub uploaded: u64,
    /// Lifetime bytes we have downloaded FROM this peer across all sessions.
    pub downloaded: u64,
    /// "Verified" | "Failed" | "Unknown" | "BadGuy" | "Needed"
    pub ident_state: String,
    /// ISO 3166-1 alpha-2 country code, geoip-resolved from `peer_ip`.
    pub country_code: Option<String>,
    pub is_friend: bool,
    /// Verified Ember hash of a friend row (32-char hex), so Browse can route
    /// mutual friends through Ember's friend-browse protocol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friend_hash: Option<String>,
    /// Whether this peer's Hello lets others view its shared files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browsable: Option<bool>,
    /// Raw eMule version byte (Hello CT_EMULE_VERSION). Surfaces in the UI
    /// as a tooltip / column for diagnosing legacy-client penalties.
    pub emule_version: u8,
}

/// Backs the downloads "File Details" window: eMule's chunk map, plus the
/// per-file counters that live on the part tracker rather than on the transfer
/// row.
///
/// Every bitmap uses the encoding `PartsBar.svelte` reads and the upload
/// direction already ships — byte index = `part / 8`, bit = `part % 8`,
/// LSB-first, lowercase hex — so the chunk map reuses the component that draws
/// the upload bar. All four are `part_count` bits wide.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DownloadFileDetails {
    /// `ceil(total_size / PARTSIZE)`. Zero when no tracker could be read, which
    /// is how the window knows to say so rather than draw an empty map.
    pub part_count: u32,
    /// Parts fully on disk.
    pub local_part_status: String,
    /// Parts at least one known source holds. Drawn behind `local_part_status`,
    /// so together they read as "what exists out there, and how much of it we
    /// have" — the question eMule's map answers.
    pub swarm_part_status: String,
    /// Parts whose MD4 has been checked, as a count rather than a bitmap: the
    /// map is drawn from the two above, and shipping a third and fourth bitmap
    /// that nothing draws would be paid for on every refresh.
    pub verified_parts: u32,
    /// Parts a source worker is fetching right now.
    pub in_progress_parts: u32,
    /// Holders of the scarcest part, across the sources that have sent a
    /// bitmap. Zero means some part is held by none of them, which is the one
    /// thing worth saying out loud: the download cannot finish from what we
    /// know of right now.
    ///
    /// A single number rather than the whole per-part frequency table. The
    /// table is `part_count` wide — tens of thousands of entries for a large
    /// file — and nothing draws it, so shipping it on every refresh of the
    /// window would be paid for in vain.
    pub rarest_part_sources: u16,
    /// Sources the frequency figures are drawn from. Lower than the transfer's
    /// source count, because a source that has not sent its bitmap yet cannot
    /// contribute to it.
    pub sources_with_bitmaps: u32,
    /// Unique bytes on disk.
    pub completed_bytes: u64,
    /// Bytes inside MD4-verified parts.
    pub verified_bytes: u64,
    /// Bytes still missing.
    pub remaining_bytes: u64,
    /// Wire bytes, which can exceed the file size once retries are counted.
    pub transferred: u64,
    /// False when the download has no registered part tracker — the
    /// single-source and callback paths do not register one — so the window can
    /// explain the absence instead of implying the file has no parts.
    pub tracked: bool,
}

/// Row counts for the two known-peer tabs, split the same way
/// [`KnownClient`] rows are split: a record with a bound Ember identity is an
/// Ember peer, everything else is an eD2K peer.
///
/// Exists so the tab labels can stay current without polling the full
/// snapshot — see `NetworkCommand::GetKnownClientCounts`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct KnownClientCounts {
    /// Rows each tab lists, after the per-tab trim to the most recently seen.
    pub ed2k: u32,
    pub ember: u32,
    /// Records the ledger holds for each tab before that trim. Above the
    /// listed count only when the tab is capped.
    pub ed2k_total: u32,
    pub ember_total: u32,
}

/// What the known-peer tabs fetch: the trimmed rows plus the counts that
/// describe them, so the labels can tell the ledger size apart from the
/// rows listed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnownClientsSnapshot {
    pub clients: Vec<KnownClient>,
    pub counts: KnownClientCounts,
}

/// One row in the upload-pane "Known Clients" tab — a SecIdent credit
/// record. These are persistent across sessions (clients.met) so the
/// list is the lifetime view of every peer we've ever traded credit
/// with, not just currently-connected peers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownClient {
    /// 32-char hex ed2k user hash.
    pub user_hash: String,
    /// Peer's Hello nickname, empty until it has told us one.
    ///
    /// Distinct from `nickname` below, which is an Ember *friend* name out of
    /// the friends database. This is what the eD2K client itself advertises,
    /// and it is what the eD2K tab could not show at all.
    pub peer_name: String,
    /// Client software and version, e.g. `eMule 0.60a`.
    pub client_software: String,
    /// Bytes WE downloaded from them across all sessions (eMule's
    /// `m_nDownloaded`). This is the value that buys us upload-queue
    /// priority on their side.
    pub downloaded: u64,
    /// Bytes WE uploaded to them across all sessions (`m_nUploaded`).
    pub uploaded: u64,
    /// Cached `get_score_ratio` for the IP we last identified them at.
    pub credit_ratio: f64,
    /// Unix epoch seconds; the freshest of the per-session timestamps.
    pub last_seen: i64,
    /// "Verified" | "Failed" | "Unknown" | "BadGuy" | "Needed"
    pub ident_state: String,
    /// Best-known peer IPv4/IPv6 string for display, or `None` when unknown.
    /// Prefer SecIdent `ident_ip` when present; otherwise the address of our
    /// last session with the peer (`CreditRecord::seen_ip`), and failing that
    /// the friends table (`last_ip`) for Ember friends. Only the first is
    /// SecIdent-proven.
    pub last_known_ip: Option<String>,
    /// ISO 3166-1 alpha-2, geoip-resolved from `last_known_ip`.
    pub country_code: Option<String>,
    /// True iff we have their RSA public key cached (a prerequisite for
    /// Verified state — useful for diagnosing why a record is stuck at
    /// Unknown after several connections).
    pub has_public_key: bool,
    /// Ember node id hex when known (from a verified hello binding).
    /// Decides the tab the row is on and the hash it shows.
    pub ember_hash: Option<String>,
    /// The Ember identity this row is known to be, which friends are
    /// recognised by: the friend-proven link, or the identity a session in
    /// the upload queue proved this run. `ember_hash` can also be a binding
    /// SecIdent vouched for, which shows only that the peer presented a key,
    /// and a friend's key is public.
    #[serde(default)]
    pub friend_hash: Option<String>,
    /// True when `friend_hash` is present in the local friends set.
    pub is_friend: bool,
    /// Friend nickname from the friends DB when this row's `friend_hash`
    /// matches a friends entry (empty otherwise). Surfaced so Known
    /// Clients can show a readable name even with no transfer history.
    #[serde(default)]
    pub nickname: String,
    /// Whether this peer's Hello this session lets others view its shared files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browsable: Option<bool>,
    /// Listening TCP port this peer advertised in its Hello this session, when
    /// known (`clients.met` only stores the IP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
}

/// Auto: as many upload slots as the upload rate can feed, by eMule's rule.
fn default_max_uploads() -> u32 {
    0
}

fn default_max_sources_per_file() -> u32 {
    400
}

/// Downloads a new profile runs at once. eMule has no such limit; most of a
/// download's life is spent waiting in other people's upload queues, so a low
/// one keeps files out of queues they could be moving up in.
pub const DEFAULT_MAX_DOWNLOADS: u32 = 50;
/// Every running download has a writer thread and an open part file, and the
/// starts one settings change causes must fit the network task's command queue.
pub const MAX_DOWNLOADS_CEILING: u32 = 500;

fn default_max_connections() -> u32 {
    500
}

fn default_max_connections_per_five_secs() -> u32 {
    20
}

fn default_download_queue_wait_secs() -> u64 {
    1800
}

fn default_multisource_retry_rounds() -> u32 {
    3
}

fn default_max_download_file_size_gib() -> u32 {
    593
}

fn default_search_timeout_secs() -> u64 {
    120
}

/// Anyone in the room may offer, because an offer is only ever a prompt.
pub const CHANNEL_FILE_OFFERS_EVERYONE: &str = "everyone";
pub const CHANNEL_FILE_OFFERS_FRIENDS: &str = "friends";
pub const CHANNEL_FILE_OFFERS_NOBODY: &str = "nobody";

fn default_channel_file_offers() -> String {
    CHANNEL_FILE_OFFERS_EVERYONE.to_string()
}

pub fn channel_file_offers_valid(offers: &str) -> bool {
    [CHANNEL_FILE_OFFERS_EVERYONE, CHANNEL_FILE_OFFERS_FRIENDS, CHANNEL_FILE_OFFERS_NOBODY]
        .contains(&offers)
}

/// Whether a stored `channel_file_offers` can be kept as read: one this build
/// offers, or a short lowercase word a later build may offer. Anything else
/// is damage, and is repaired to the default.
pub fn channel_file_offers_storable(offers: &str) -> bool {
    later_choice_storable(offers)
}

/// Who may offer files here under `offers`: itself when this build offers
/// it, and `"nobody"` for one it does not, so a later build's choice never
/// lets anyone further than the user chose there.
pub fn channel_file_offers_in_force(offers: &str) -> &'static str {
    match offers {
        CHANNEL_FILE_OFFERS_EVERYONE => CHANNEL_FILE_OFFERS_EVERYONE,
        CHANNEL_FILE_OFFERS_FRIENDS => CHANNEL_FILE_OFFERS_FRIENDS,
        _ => CHANNEL_FILE_OFFERS_NOBODY,
    }
}

pub const ROOM_DM_POLICY_ASK: &str = "ask";
pub const ROOM_DM_POLICY_ANYONE: &str = "anyone";
pub const ROOM_DM_POLICY_OFF: &str = "off";

fn default_room_dm_policy() -> String {
    ROOM_DM_POLICY_ASK.to_string()
}

pub fn room_dm_policy_valid(policy: &str) -> bool {
    [ROOM_DM_POLICY_ASK, ROOM_DM_POLICY_ANYONE, ROOM_DM_POLICY_OFF].contains(&policy)
}

/// Longest stored choice that may be a later build's.
const LATER_CHOICE_MAX_LEN: usize = 32;

/// Whether a stored choice this build may not offer still has the shape of
/// one a later build could: a short lowercase word.
fn later_choice_storable(choice: &str) -> bool {
    !choice.is_empty()
        && choice.len() <= LATER_CHOICE_MAX_LEN
        && choice
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Whether a stored `room_dm_policy` can be kept as read: one this build
/// offers, or a short lowercase word a later build may offer. Anything else
/// is damage, and is repaired to the default.
pub fn room_dm_policy_storable(policy: &str) -> bool {
    later_choice_storable(policy)
}

/// The policy `policy` acts as here: itself when this build offers it, and
/// `"ask"` for one it does not, so a later build's choice neither opens
/// private messages to anyone nor silently turns them off.
pub fn room_dm_policy_in_force(policy: &str) -> &'static str {
    match policy {
        ROOM_DM_POLICY_ANYONE => ROOM_DM_POLICY_ANYONE,
        ROOM_DM_POLICY_OFF => ROOM_DM_POLICY_OFF,
        _ => ROOM_DM_POLICY_ASK,
    }
}

/// A room member the user ignores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoredMember {
    /// Their member key, lowercase hex.
    pub pubkey: String,
    /// What they were called when ignored, for the list in Settings.
    #[serde(default)]
    pub name: String,
    /// The rooms they are ignored in; `None` for everywhere.
    #[serde(default)]
    pub rooms: Option<Vec<String>>,
}

impl IgnoredMember {
    /// Whether this entry ignores them in `channel_id`.
    pub fn covers(&self, channel_id: &str) -> bool {
        self.rooms
            .as_ref()
            .is_none_or(|rooms| rooms.iter().any(|room| room.eq_ignore_ascii_case(channel_id)))
    }
}

/// Absent or `null` stays `None`, the list not moved here yet. A list stays a
/// list, keeping the entries this build can read; anything else reads as
/// `None`, so the webview's own copy is moved here again.
fn deserialize_ignored_members<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<IgnoredMember>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(serde_json::Value::Array(raw)) = Option::<serde_json::Value>::deserialize(deserializer)?
    else {
        return Ok(None);
    };
    Ok(Some(
        raw.into_iter()
            .filter_map(|entry| serde_json::from_value(entry).ok())
            .collect(),
    ))
}

fn default_chat_attachment_auto_accept_mb() -> u64 {
    crate::network::ember::attach::ATTACH_AUTO_ACCEPT_DEFAULT_MB
}

/// Highest auto-accept ceiling the settings page may store, in megabytes.
/// Matches the attachment size cap, past which the value means nothing.
pub const CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB: u64 =
    crate::network::ember::attach::ATTACH_MAX_BYTES / (1024 * 1024);

/// The disappearing-message timers the app offers, in seconds: five minutes,
/// one hour, one day, one week and four weeks. Off is 0.
pub const CHAT_DISAPPEAR_CHOICES: [u32; 5] = [300, 3_600, 86_400, 604_800, 2_419_200];

/// Longest timer accepted from a friend. Their build may offer choices this
/// one does not, so anything up to a year is honoured as asked.
pub const CHAT_DISAPPEAR_PEER_MAX_SECS: u32 = 365 * 86_400;

/// Shortest timer accepted from a friend: the shortest one offered. Anything
/// less would remove a message before it could be read.
pub const CHAT_DISAPPEAR_PEER_MIN_SECS: u32 = CHAT_DISAPPEAR_CHOICES[0];

/// How recently a message or file card must have reached us for a friend's
/// timer to apply to it. The timer follows what it names within moments;
/// without a limit a friend could put one on anything they ever sent us and
/// have it gone at once.
pub const CHAT_DISAPPEAR_PEER_WINDOW_SECS: i64 = 120;

/// A stored timer held to the offered choices: 0 stays off, anything else
/// becomes the nearest choice, so a hand-edited value still means one of
/// the timers the UI can show.
pub fn normalize_chat_disappear_secs(secs: u32) -> u32 {
    if secs == 0 {
        return 0;
    }
    CHAT_DISAPPEAR_CHOICES
        .iter()
        .copied()
        .min_by_key(|choice| choice.abs_diff(secs))
        .unwrap_or(0)
}

/// The idle times, in minutes, after which friends see us Away. Off is 0.
pub const AUTO_AWAY_CHOICES: [u32; 5] = [5, 10, 15, 30, 60];

fn default_auto_away_minutes() -> u32 {
    10
}

/// A stored idle time held to the offered choices, as
/// [`normalize_chat_disappear_secs`] holds a timer: 0 stays off, anything
/// else becomes the nearest choice.
pub fn normalize_auto_away_minutes(minutes: u32) -> u32 {
    if minutes == 0 {
        return 0;
    }
    AUTO_AWAY_CHOICES
        .iter()
        .copied()
        .min_by_key(|choice| choice.abs_diff(minutes))
        .unwrap_or(0)
}

/// Friends kept at most. Fixed rather than a setting: a cap is only ever met
/// as something in the way of adding someone, and this one is far past any
/// real list while keeping the per-friend state bounded.
pub const MAX_FRIENDS: usize = 500;

/// Friends with overrides kept at most: past [`MAX_FRIENDS`], so a real list
/// always fits and a hand-edited file cannot grow the config without bound.
pub const MAX_FRIEND_OVERRIDES: usize = 1_000;

/// The warnings that offer "Don't show again", by the names
/// [`AppSettings::muted_notices`] keeps: the offer of the connection check,
/// UPnP not forwarding the ports (failed at start or lost later), and the UDP
/// port taken by something else.
pub const MUTABLE_NOTICES: &[&str] = &["doctor_offer", "upnp_failed", "udp_port_fallback"];

/// One friend's exceptions to the global friend settings. Every field left
/// `None` follows the global one. The friend's name is not here: it is the
/// nickname in the friends table, which the user already sets.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FriendOverrides {
    /// Chat with this friend, both ways. Off also refuses their files, as the
    /// global chat switch does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat: Option<bool>,
    /// Files this friend sends: in chat, and file offers. Unset follows
    /// `friend_files_disabled`, and nothing gets through while chat is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<bool>,
    /// Their files at or under this many megabytes are fetched without asking;
    /// `Some(0)` always asks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_accept_mb: Option<u64>,
    /// Let this friend browse our shared files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browse: Option<bool>,
    /// Read receipts with this friend, both ways.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_receipts: Option<bool>,
    /// Tell us when this friend comes online.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_online: Option<bool>,
    /// Tell us about this friend's messages and files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_messages: Option<bool>,
    /// Disappearing messages with this friend, in seconds; `Some(0)` is off
    /// whatever the default says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disappear_secs: Option<u32>,
}

impl FriendOverrides {
    /// Nothing differs from the global settings, so no entry is needed.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The same overrides with the ceiling held to
    /// [`CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB`], past which it means nothing.
    pub fn normalized(mut self) -> Self {
        self.auto_accept_mb = self
            .auto_accept_mb
            .map(|mb| mb.min(CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB));
        self.disappear_secs = self.disappear_secs.map(normalize_chat_disappear_secs);
        self
    }
}

/// What a friend shows while connected. Offline is not one of them: it is
/// what having no session means, and nothing a friend sends can claim it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FriendStatus {
    #[default]
    Online,
    Away,
    Busy,
}

impl FriendStatus {
    /// The byte `EMBER_EXT_STATUS` carries.
    pub fn wire(self) -> u8 {
        match self {
            Self::Online => 0,
            Self::Away => 1,
            Self::Busy => 2,
        }
    }

    /// A byte from a later build that this one has no name for is still a
    /// friend who is connected, so it reads as online.
    pub fn from_wire(byte: u8) -> Self {
        match byte {
            1 => Self::Away,
            2 => Self::Busy,
            _ => Self::Online,
        }
    }
}

/// Read leniently, so a status a later build wrote reads as online rather
/// than failing the whole config.
fn deserialize_friend_status<'de, D>(deserializer: D) -> Result<FriendStatus, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(raw).unwrap_or_default())
}

fn deserialize_friend_overrides<'de, D>(
    deserializer: D,
) -> Result<std::collections::BTreeMap<String, FriendOverrides>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let serde_json::Value::Object(raw) = serde_json::Value::deserialize(deserializer)? else {
        return Ok(std::collections::BTreeMap::new());
    };
    Ok(raw
        .into_iter()
        .filter_map(|(key, value)| Some((key, serde_json::from_value(value).ok()?)))
        .collect())
}

/// Whether `key` is the form [`AppSettings::friend_overrides`] is keyed by.
pub fn is_friend_override_key(key: &str) -> bool {
    key.len() == 32 && key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl AppSettings {
    fn overrides_for(&self, friend: &[u8; 16]) -> Option<&FriendOverrides> {
        if self.friend_overrides.is_empty() {
            return None;
        }
        self.friend_overrides.get(&hex::encode(friend))
    }

    /// Chat with `friend`, both ways.
    pub fn chat_allowed_with(&self, friend: &[u8; 16]) -> bool {
        self.overrides_for(friend)
            .and_then(|o| o.chat)
            .unwrap_or(!self.friend_chat_disabled)
    }

    /// Files from `friend`: chat attachments and file offers. Never while chat
    /// with them is off, whatever the files setting says.
    pub fn files_allowed_from(&self, friend: &[u8; 16]) -> bool {
        self.chat_allowed_with(friend)
            && self
                .overrides_for(friend)
                .and_then(|o| o.files)
                .unwrap_or(!self.friend_files_disabled)
    }

    /// The auto-accept ceiling for `friend`'s files, in megabytes.
    pub fn auto_accept_mb_for(&self, friend: &[u8; 16]) -> u64 {
        self.overrides_for(friend)
            .and_then(|o| o.auto_accept_mb)
            .unwrap_or(self.chat_attachment_auto_accept_mb)
            .min(CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB)
    }

    /// Whether `friend` may browse our shared files.
    pub fn browse_allowed_for(&self, friend: &[u8; 16]) -> bool {
        self.overrides_for(friend)
            .and_then(|o| o.browse)
            .unwrap_or(!self.friend_browse_disabled)
    }

    /// Read receipts with `friend`, both ways. Never while chat with them is
    /// off.
    pub fn read_receipts_with(&self, friend: &[u8; 16]) -> bool {
        self.chat_allowed_with(friend)
            && self
                .overrides_for(friend)
                .and_then(|o| o.read_receipts)
                .unwrap_or(self.friend_chat_read_receipts)
    }

    /// The disappearing-message timer for chat with `friend`, in seconds; 0
    /// is off.
    pub fn chat_disappear_secs_for(&self, friend: &[u8; 16]) -> u32 {
        normalize_chat_disappear_secs(
            self.overrides_for(friend)
                .and_then(|o| o.disappear_secs)
                .unwrap_or(self.chat_disappear_secs),
        )
    }
}

/// Default rendezvous server URL.
///
/// L13: trust model for the V1 default rendezvous host.
///
/// The rendezvous server's role is narrow: it stores
/// `(ember_id, ip, port, pubkey)` tuples that other Ember nodes
/// can look up to find each other when KAD doesn't know the peer.
/// It can NOT impersonate a friend on the data plane — every
/// friend session proves possession of the friend's key in its
/// secure-v2 handshake before accepting chat, browse, or files
/// (`friend_connect.rs`, `secure_stream.rs`). It can NOT silently rewrite a friend's
/// address to attacker infrastructure either: after C4 the client
/// signs the (id, port, ipv4, pubkey, ts) tuple with the node's
/// Ed25519 secret, the server pins the pubkey to the id on first
/// register, and the lookup endpoint refuses to hand back loopback,
/// link-local, private, or unspecified IPv4 addresses. The HTTPS
/// transport is also pinned by the client (`require_https` +
/// `https_only(true)` in `network/rendezvous.rs::client`), so a
/// network-position attacker between the user and the rendezvous
/// edge cannot rewrite responses without breaking TLS.
///
/// What the rendezvous operator CAN still do:
///   1. **Refuse to answer.** The lookup just returns "no peer found"
///      and the friend stays unreachable until KAD or a cached IP
///      bridges them. This is a denial-of-service, not a confidentiality
///      or integrity issue.
///   2. **Selectively delay queries** to give an attacker time to set
///      up infrastructure at a *new* IP that the real peer is about
///      to register from. The signature still has to verify, so this
///      requires the operator to also be the keypair holder — which
///      means the attacker is impersonating the friend, not the
///      rendezvous, and the user already has a problem the rendezvous
///      can't make worse.
///   3. **Decline future protocol changes** that would tighten the
///      contract further (e.g. signed lookup nonces in V2).
///
/// What it CANNOT do:
///   - Steer chat, browse, or file traffic to an attacker. Every data
///     channel does PoP after the dial.
///   - Impersonate the keypair holder. The pubkey-pin gate forces every
///     post-first registration to come from the same private key.
///   - Inflate or backdate `last_seen` in a way the friend's UI honours.
///     The UI sources liveness from the live session, not the lookup.
///
/// Operators who want to run their own rendezvous can change this URL
/// in Settings; the rest of the stack treats the URL as configuration,
/// not as a trust anchor. Mirror this string in
/// `rendezvous-server/README.md` if you change the default.
pub(crate) fn default_rendezvous_url() -> String {
    "https://ember-rendezvous.fly.dev".to_string()
}

fn default_spam_filter_profile() -> String {
    "balanced".to_string()
}

fn default_relay_for_peers() -> bool {
    true
}

/// Matches the relay manager's historical hard-coded ceiling, so an existing
/// install behaves identically until the user changes it.
fn default_max_relay_sessions() -> u32 {
    4
}

fn default_close_to_tray_behavior() -> String {
    "ask".to_string()
}

/// Fresh-install download root: `Downloads/Ember` under the user's known
/// downloads directory, or `~/Downloads/Ember` when that XDG path is unset.
///
/// Never fall back to `std::env::temp_dir()` directly. On Linux that is `/tmp`,
/// and on Windows it is typically under `AppData\Local\Temp` — both have a
/// basename in `SENSITIVE_DIR_NAMES`, so `validate_settings` would reject the
/// defaults and config load would reset in a loop. Linux CI and servers often
/// have no `xdg-user-dirs` setup, so `UserDirs::download_dir()` is `None` there.
///
/// The last resort is the data directory, not an empty string. With no base,
/// `AppSettings::default()` composes the *relative* path `Downloads`, which
/// resolves against whatever the process CWD happens to be — and because
/// `validate_settings` skipped its path-safety block on an empty value, that
/// relative path was accepted, never created, and never registered as an
/// approved root. Reaching this branch at all means no home directory could be
/// found, so the result may still be rejected downstream (`resolve_data_dir`
/// can land under `AppData` or `/tmp`); it is absolute and attributable, which
/// an empty string is not.
pub(crate) fn default_download_folder() -> String {
    if let Some(user_dirs) = directories::UserDirs::new() {
        if let Some(downloads) = user_dirs.download_dir() {
            return downloads.join("Ember").to_string_lossy().into_owned();
        }
        return user_dirs
            .home_dir()
            .join("Downloads")
            .join("Ember")
            .to_string_lossy()
            .into_owned();
    }
    let home = std::env::var_os(if cfg!(windows) {
        "USERPROFILE"
    } else {
        "HOME"
    })
    .filter(|value| !value.is_empty())
    .map(std::path::PathBuf::from);
    if let Some(home) = home {
        return home
            .join("Downloads")
            .join("Ember")
            .to_string_lossy()
            .into_owned();
    }
    crate::storage::paths::resolve_data_dir()
        .join("Downloads")
        .to_string_lossy()
        .into_owned()
}

impl Default for AppSettings {
    fn default() -> Self {
        let download_dir = default_download_folder();

        let completed_dir = std::path::PathBuf::from(&download_dir)
            .join("Downloads")
            .to_string_lossy()
            .to_string();

        Self {
            nickname: format!("Ember-{}", &uuid::Uuid::new_v4().to_string()[..8]),
            nickname_site_tag: true,
            channel_username: String::new(),
            channel_language: String::new(),
            channel_language_secondary: String::new(),
            shared_folders: vec![completed_dir],
            download_folder: download_dir,
            previous_download_folders: Vec::new(),
            completed_folder: String::new(),
            temp_folder: String::new(),
            previous_completed_folders: Vec::new(),
            max_upload_speed: 0,
            max_download_speed: 0,
            max_concurrent_downloads: DEFAULT_MAX_DOWNLOADS,
            // A fresh profile already has the new default.
            max_downloads_default_raised: true,
            max_concurrent_uploads: default_max_uploads(),
            tcp_port: DEFAULT_TCP_PORT,
            udp_port: DEFAULT_UDP_PORT,
            folder_priorities: std::collections::HashMap::new(),
            pending_share_states: std::collections::HashMap::new(),
            pending_file_priorities: std::collections::HashMap::new(),
            pending_friends_only: std::collections::HashSet::new(),
            pending_folder_allowlists: std::collections::HashMap::new(),
            withheld_folder_files: std::collections::HashMap::new(),
            shared_folder_scan_cursors: std::collections::HashMap::new(),
            nodes_dat_path: String::new(),
            upnp_enabled: true,
            bind_interface: String::new(),
            bind_interface_name: String::new(),
            stun_keepalive_enabled: true,
            obfuscation_enabled: true,
            ip_filter_enabled: true,
            ip_filter_auto_update: true,
            filter_incoming_connections: false,
            allow_shared_files_browse: false,
            web_services: default_web_services(),
            download_categories: Vec::new(),
            download_category_folders: std::collections::BTreeMap::new(),
            download_category_sharing: std::collections::BTreeMap::new(),
            block_private_ips: true,
            filter_servers_by_ip: true,
            add_servers_from_server: true,
            add_servers_from_clients: true,
            server_list_path: String::new(),
            // This used to default to `true` here while `#[serde(default)]`
            // (used once a settings.json already exists but predates this
            // field) fell back to `bool::default() == false` — two different
            // defaults for the same field depending on whether this is a
            // brand-new install or an upgrade. Both paths must agree, and
            // joining one operator's server is a disclosure KAD's distributed
            // lookup doesn't make, so "off" is the answer for both.
            auto_connect_server: false,
            max_sources_per_file: 400,
            max_connections: 500,
            max_connections_per_five_secs: 20,
            add_downloads_paused: false,
            open_transfers_on_download: false,
            remove_finished_downloads: false,
            share_completed_downloads: true,
            never_shared_extensions: String::new(),
            tag_completed_downloads: false,
            preview_priority_all: false,
            web_sources_enabled: true,
            copied_links_carry_mirrors: true,
            preview_player: String::new(),
            antileech_enabled: true,
            uss_enabled: false,
            filename_cleanups: default_filename_cleanups(),
            spam_filter_enabled: true,
            spam_filter_profile: default_spam_filter_profile(),
            download_queue_wait_secs: default_download_queue_wait_secs(),
            multisource_retry_rounds: default_multisource_retry_rounds(),
            max_download_file_size_gib: default_max_download_file_size_gib(),
            search_timeout_secs: default_search_timeout_secs(),
            save_search_history: true,
            confirm_close_search_tab: true,
            delete_permanently: false,
            setup_complete: false,
            default_shared_folder_seeded: false,
            settings_revision: 0,
            friend_require_approval: true,
            friend_chat_disabled: false,
            friend_chat_read_receipts: true,
            chat_disappear_secs: 0,
            chat_mailbox_enabled: true,
            friend_browse_disabled: false,
            friend_browse_shows_folders: false,
            friend_files_disabled: false,
            friend_session_encryption: true,
            channel_file_offers: default_channel_file_offers(),
            room_dm_policy: default_room_dm_policy(),
            ignored_members: None,
            chat_attachment_auto_accept_mb: default_chat_attachment_auto_accept_mb(),
            friend_overrides: std::collections::BTreeMap::new(),
            friend_status: FriendStatus::Online,
            auto_away_minutes: default_auto_away_minutes(),
            rendezvous_url: default_rendezvous_url(),
            ember_native_enabled: true,
            // A fresh profile already starts on, so there is nothing for the
            // upgrade migration to do.
            ember_default_on_migrated: true,
            relay_for_peers: default_relay_for_peers(),
            max_relay_sessions: default_max_relay_sessions(),
            quic_shares_udp_port: true,
            close_to_tray_behavior: default_close_to_tray_behavior(),
            minimize_to_tray: false,
            launch_maximized: false,
            silent_update_enabled: true,
            // On already, so there is nothing to offer.
            silent_update_offered: true,
            share_ember_installer: false,
            seed_ember_releases: false,
            ember_releases_folder: String::new(),
            feed_share_folders: Vec::new(),
            notifications_enabled: true,
            notifications_only_when_unfocused: true,
            notify_download_complete: true,
            notify_download_failed: true,
            notify_friend_online: true,
            notify_friend_message: true,
            notify_message_text: true,
            notify_friend_request: true,
            notify_shares_browsed: true,
            // See the field docs: a room is chatty enough that this is the one
            // notification a user has to ask for.
            notify_channel_message: false,
            notify_feed_update: true,
            popups_downloads: true,
            popups_search: true,
            popups_library: true,
            popups_friends: true,
            popups_channels: true,
            popups_feeds: true,
            popups_network: true,
            offer_download_undo: true,
            muted_notices: Vec::new(),
            prevent_sleep_while_active: true,
            bandwidth_schedule_enabled: false,
            bandwidth_schedule: Vec::new(),
            alt_speed_enabled: false,
            alt_max_upload_speed: default_alt_max_upload_speed(),
            alt_max_download_speed: default_alt_max_download_speed(),
            upload_quota_enabled: false,
            upload_quota_gb: default_upload_quota_gb(),
            upload_quota_speed: default_upload_quota_speed(),
            hash_low_priority: true,
            watch_shared_folders: true,
            share_cloud_files: None,
            unopened_shares: Vec::new(),
            launch_at_login: false,
            start_hidden_at_login: true,
            remember_window_position: true,
            watch_clipboard_links: false,
            low_disk_warning_mb: default_low_disk_warning_mb(),
            extra: serde_json::Map::new(),
        }
    }
}

// -------------------------------------------------------------------------
// Typed event payloads
//
// These mirror the shapes previously built ad-hoc with `serde_json::json!`
// for the very highest-frequency `app_handle.emit(...)` sites — per-block
// download and upload progress. `serde_json::json!` builds a tagged
// `serde_json::Value` tree (one Box/HashMap allocation per field, plus the
// string keys) which Tauri then re-serialises to JSON for the webview.
// With typed structs the JSON is emitted in a single serde pass and field
// keys are known statically, so these events allocate much less under load.
//
// Field names use `camelCase`-free snake_case to match the existing JSON
// keys on the frontend (see `src/lib/stores/transfers.ts`); renaming would
// be a behavioural change.
// -------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct TransferProgressPayload<'a> {
    pub id: &'a str,
    /// Download-direction wire bytes — cumulative, and may exceed
    /// [`total`](Self::total) once a corrupt part has been re-fetched. Symmetric
    /// with [`uploaded`](Self::uploaded) on the upload side.
    pub downloaded: u64,
    pub total: u64,
    pub progress: f64,
    pub speed: u64,
    /// Only populated for upload-direction events so existing frontend
    /// consumers (`payload.uploaded ?? payload.downloaded`) keep working.
    /// Session wire bytes; may exceed [`total`](Self::total) on uploads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uploaded: Option<u64>,
    /// The coverage figure for either direction: unique per-part coverage this
    /// session for uploads, gap-derived bytes on disk for downloads. This — never
    /// the wire counters above — is what [`progress`](Self::progress) and the
    /// remaining byte count are derived from, because only this one is bounded by
    /// the file size.
    ///
    /// For uploads it also drives the small-file progress fill (files with too few
    /// ED2K parts for the chunked bar); the chunked bar's overlay is
    /// served-parts / part-count, not this figure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_size: Option<u64>,
    /// `"upload"` for upload progress events; omitted for downloads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_time: Option<u64>,
    /// Upload-direction only: see [`Transfer::up_part_status`]. Carried
    /// on live progress events so the parts bar animates between polls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_part_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_part_count: Option<u32>,
    /// Upload-direction only: see [`Transfer::up_part_fill`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_part_fill: Option<String>,
    /// Upload-direction only: see [`Transfer::up_peer_part_status`]. Carried on
    /// live progress events so the dark peer-has shading stays in sync between
    /// the 3 s polls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_peer_part_status: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferSourcesPayload<'a> {
    pub id: &'a str,
    pub sources: u32,
    pub active_sources: u32,
    pub queued_sources: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// eMule users get the name and the site; a name that already names the
    /// site, an empty one, or the switch off leaves it as typed. Another
    /// Ember's tagged name reads back as the name alone.
    #[test]
    fn the_site_tag_follows_the_name_for_emule_and_comes_off_for_ember() {
        assert_eq!(ed2k_nickname("Brady", true), "Brady [https://emberp2p.org]");
        assert_eq!(ed2k_nickname("Brady  ", true), "Brady [https://emberp2p.org]");
        assert_eq!(ed2k_nickname("Brady", false), "Brady");
        assert_eq!(ed2k_nickname("", true), "", "no name is still sent as none");
        assert_eq!(ed2k_nickname("Brady @ EmberP2P.org", true), "Brady @ EmberP2P.org");
        assert_eq!(
            ed2k_nickname("Brady [https://emberp2p.org]", true),
            "Brady [https://emberp2p.org]",
            "never twice"
        );

        assert_eq!(without_nickname_site_tag("Brady [https://emberp2p.org]"), "Brady");
        assert_eq!(without_nickname_site_tag(&ed2k_nickname("Ana María", true)), "Ana María");
        assert_eq!(without_nickname_site_tag("Brady"), "Brady");
        assert_eq!(
            without_nickname_site_tag("[https://emberp2p.org]"),
            "[https://emberp2p.org]",
            "a name that is only the tag keeps it"
        );

        let mut written_before = serde_json::to_value(AppSettings {
            nickname_site_tag: false,
            ..AppSettings::default()
        })
        .unwrap();
        written_before.as_object_mut().unwrap().remove("nickname_site_tag");
        let old: AppSettings = serde_json::from_value(written_before).unwrap();
        assert!(old.nickname_site_tag, "on for a config written before the switch");
    }

    #[test]
    fn a_friend_override_wins_over_the_global_setting_and_only_for_that_friend() {
        let ana = [0xA1; 16];
        let ben = [0xB2; 16];
        let mut settings = AppSettings {
            friend_chat_disabled: true,
            friend_browse_disabled: false,
            friend_chat_read_receipts: true,
            chat_attachment_auto_accept_mb: 25,
            ..AppSettings::default()
        };
        assert!(!settings.chat_allowed_with(&ana));
        assert!(!settings.files_allowed_from(&ana));
        assert!(!settings.read_receipts_with(&ana));
        assert!(settings.browse_allowed_for(&ana));
        assert_eq!(settings.auto_accept_mb_for(&ana), 25);

        settings.friend_overrides.insert(
            hex::encode(ana),
            FriendOverrides {
                chat: Some(true),
                browse: Some(false),
                auto_accept_mb: Some(0),
                ..FriendOverrides::default()
            },
        );
        assert!(settings.chat_allowed_with(&ana));
        assert!(settings.files_allowed_from(&ana));
        assert!(settings.read_receipts_with(&ana));
        assert!(!settings.browse_allowed_for(&ana));
        assert_eq!(settings.auto_accept_mb_for(&ana), 0, "0 is always ask");
        assert!(!settings.chat_allowed_with(&ben));
        assert!(settings.browse_allowed_for(&ben));
        assert_eq!(settings.auto_accept_mb_for(&ben), 25);
    }

    #[test]
    fn files_and_read_receipts_never_outlive_chat_with_a_friend() {
        let ana = [0xA1; 16];
        let mut settings = AppSettings::default();
        settings.friend_overrides.insert(
            hex::encode(ana),
            FriendOverrides {
                chat: Some(false),
                files: Some(true),
                read_receipts: Some(true),
                ..FriendOverrides::default()
            },
        );
        assert!(!settings.files_allowed_from(&ana));
        assert!(!settings.read_receipts_with(&ana));

        settings.friend_overrides.insert(
            hex::encode(ana),
            FriendOverrides {
                files: Some(false),
                ..FriendOverrides::default()
            },
        );
        assert!(settings.chat_allowed_with(&ana));
        assert!(!settings.files_allowed_from(&ana));
    }

    #[test]
    fn the_disappearing_timer_follows_the_default_unless_a_friend_has_their_own() {
        let ana = [0xA1; 16];
        let ben = [0xB2; 16];
        let mut settings = AppSettings {
            chat_disappear_secs: 86_400,
            ..AppSettings::default()
        };
        assert_eq!(AppSettings::default().chat_disappear_secs, 0, "off by default");
        assert_eq!(settings.chat_disappear_secs_for(&ana), 86_400);

        settings.friend_overrides.insert(
            hex::encode(ana),
            FriendOverrides { disappear_secs: Some(0), ..FriendOverrides::default() },
        );
        assert_eq!(settings.chat_disappear_secs_for(&ana), 0, "off for them alone");
        assert_eq!(settings.chat_disappear_secs_for(&ben), 86_400);

        // A hand-edited value becomes the nearest timer the app offers.
        assert_eq!(normalize_chat_disappear_secs(0), 0);
        assert_eq!(normalize_chat_disappear_secs(1), 300);
        assert_eq!(normalize_chat_disappear_secs(90_000), 86_400);
        assert_eq!(normalize_chat_disappear_secs(u32::MAX), 2_419_200);
        let odd = FriendOverrides { disappear_secs: Some(4_000), ..FriendOverrides::default() };
        assert_eq!(odd.normalized().disappear_secs, Some(3_600));
    }

    #[test]
    fn the_global_files_switch_applies_unless_a_friend_overrides_it() {
        let ana = [0xA1; 16];
        let ben = [0xB2; 16];
        let mut settings = AppSettings {
            friend_files_disabled: true,
            ..AppSettings::default()
        };
        assert!(settings.chat_allowed_with(&ana));
        assert!(!settings.files_allowed_from(&ana));

        settings.friend_overrides.insert(
            hex::encode(ana),
            FriendOverrides {
                files: Some(true),
                ..FriendOverrides::default()
            },
        );
        assert!(settings.files_allowed_from(&ana));
        assert!(!settings.files_allowed_from(&ben));
    }

    #[test]
    fn a_friend_auto_accept_ceiling_is_held_to_the_global_maximum() {
        let ana = [0xA1; 16];
        let over = FriendOverrides {
            auto_accept_mb: Some(u64::MAX),
            ..FriendOverrides::default()
        };
        assert_eq!(
            over.clone().normalized().auto_accept_mb,
            Some(CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB)
        );
        let mut settings = AppSettings::default();
        settings.friend_overrides.insert(hex::encode(ana), over);
        assert_eq!(settings.auto_accept_mb_for(&ana), CHAT_ATTACHMENT_AUTO_ACCEPT_MAX_MB);
    }

    #[test]
    fn friend_overrides_leave_unset_fields_out_of_the_saved_config() {
        let only_chat = FriendOverrides {
            chat: Some(false),
            ..FriendOverrides::default()
        };
        assert_eq!(
            serde_json::to_value(&only_chat).unwrap(),
            serde_json::json!({ "chat": false })
        );
        let parsed: FriendOverrides = serde_json::from_str(r#"{"chat":false}"#).unwrap();
        assert_eq!(parsed, only_chat);
        assert!(FriendOverrides::default().is_empty());
        assert!(!only_chat.is_empty());
    }

    #[test]
    fn an_unreadable_friend_override_is_dropped_without_failing_the_config() {
        let ana = hex::encode([0xA1; 16]);
        let ben = hex::encode([0xB2; 16]);
        let mut value = serde_json::to_value(AppSettings::default()).unwrap();
        value["friend_overrides"] = serde_json::json!({
            ana.clone(): { "chat": false },
            ben.clone(): { "chat": "no" },
        });
        value["search_timeout_secs"] = serde_json::json!(123);
        let parsed: AppSettings = serde_json::from_str(&value.to_string()).expect("config still loads");
        assert_eq!(parsed.search_timeout_secs, 123, "fields after it still read");
        assert_eq!(parsed.friend_overrides.len(), 1);
        assert_eq!(parsed.friend_overrides[&ana].chat, Some(false));

        value["friend_overrides"] = serde_json::json!(5);
        let parsed: AppSettings = serde_json::from_str(&value.to_string()).expect("config still loads");
        assert!(parsed.friend_overrides.is_empty());
    }

    #[test]
    fn friend_override_keys_are_lowercase_friend_hashes() {
        assert!(is_friend_override_key(&hex::encode([0xAB; 16])));
        assert!(!is_friend_override_key(&hex::encode([0xAB; 16]).to_ascii_uppercase()));
        assert!(!is_friend_override_key("abc"));
        assert!(!is_friend_override_key(&"g".repeat(32)));
    }

    /// `as_wire` is what `transfer-source-detail` events carry and what the
    /// frontend's `SourceInfo['status']` union enumerates, while the
    /// `list_transfer_sources` snapshot carries the serde rendering of the same
    /// value. If the two ever disagree the UI silently shows "Unknown" for a
    /// live source, so pin them to each other rather than trusting them to be
    /// edited together.
    #[test]
    fn source_status_wire_strings_match_their_serialization() {
        let all = [
            SourceStatus::Connecting,
            SourceStatus::WaitCallback,
            SourceStatus::Queued,
            SourceStatus::QueueFull,
            SourceStatus::NoNeededParts,
            SourceStatus::Stalled,
            SourceStatus::Transferring,
            SourceStatus::Completed,
            SourceStatus::Failed,
            SourceStatus::FriendConnect,
            SourceStatus::Unreachable,
        ];
        for status in &all {
            let serialized = serde_json::to_value(status).expect("serializes");
            assert_eq!(
                serialized.as_str(),
                Some(status.as_wire()),
                "{status:?} serializes to something other than its wire string"
            );
        }
    }

    /// A fresh profile can answer "why will this download not finish?" without
    /// being set up first, which is the whole point of shipping the lookup
    /// configured. Pinned end to end — valid by the validator's rules, and
    /// producing a real URL for a real hash — because a default that exists but
    /// does not work would look identical from the settings page.
    #[test]
    fn a_fresh_profile_has_a_working_availability_lookup() {
        let services = AppSettings::default().web_services;
        assert_eq!(services.len(), 1, "exactly one, so no menu clutter");

        let service = crate::webservices::validate_service_template(
            &services[0].name,
            &services[0].url,
        )
        .expect("the shipped default must survive our own validation");

        let filled = crate::webservices::substitute_placeholders(
            &service.url,
            &crate::webservices::FileFacts {
                hash: "ffdd6a41a2b30f27a1c3858a433b9822",
                name: "some movie.avi",
                size: 700,
            },
        )
        .expect("the shipped default names its own site whatever the file");
        assert!(
            filled.ends_with("FFDD6A41A2B30F27A1C3858A433B9822"),
            "the hash has to reach the URL, upper-cased: {filled}"
        );
        assert!(!filled.contains('#'), "no placeholder left behind: {filled}");
    }

    /// A profile written before the field existed has no key for `serde` to
    /// read, so it inherits the default rather than an empty list. That is the
    /// only reason an upgrading user gets the feature at all.
    #[test]
    fn a_config_predating_web_services_inherits_the_default() {
        let mut value =
            serde_json::to_value(AppSettings::default()).expect("serialize default settings");
        // Simulate a config written before the field existed: the key is simply
        // absent, which is what makes `serde` fall back to the default rather
        // than to an empty list.
        value
            .as_object_mut()
            .expect("AppSettings serializes to a JSON object")
            .remove("web_services");
        let parsed: AppSettings =
            serde_json::from_value(value).expect("an older config still loads");
        assert_eq!(
            parsed.web_services.len(),
            1,
            "an upgrading profile picks up the lookup"
        );
    }

    /// Configs from a newer build may include unknown keys. Those must be
    /// ignored on downgrade rather than failing deserialize (which would
    /// wipe settings). This guards against reintroducing `deny_unknown_fields`.
    #[test]
    fn unknown_settings_keys_are_ignored() {
        let mut value =
            serde_json::to_value(AppSettings::default()).expect("serialize default settings");
        value
            .as_object_mut()
            .expect("AppSettings serializes to a JSON object")
            .insert(
                "future_setting_from_newer_build".to_string(),
                serde_json::json!(true),
            );
        let parsed: AppSettings = serde_json::from_value(value)
            .expect("unknown keys must not fail AppSettings deserialize");
        assert!(!parsed.nickname.is_empty());
        assert_eq!(
            parsed.extra.get("future_setting_from_newer_build"),
            Some(&serde_json::json!(true)),
            "kept to be written back"
        );
    }

    /// Only keys no field reads are kept aside, so a known one cannot be
    /// written twice, and an alias is read as its field rather than kept
    /// beside it. None of them reach the webview.
    #[test]
    fn only_keys_no_field_reads_are_kept_aside() {
        let mut value = serde_json::to_value(AppSettings::default()).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("launch_maximized");
        object.insert("launch_fullscreen".into(), serde_json::json!(true));
        object.insert("room_dm_policy".into(), serde_json::json!("off"));
        object.insert("later_build_list".into(), serde_json::json!([1, 2]));

        let parsed: AppSettings = serde_json::from_value(value).unwrap();
        assert!(parsed.launch_maximized);
        assert_eq!(parsed.room_dm_policy, "off");
        assert_eq!(
            parsed.extra.keys().collect::<Vec<_>>(),
            ["later_build_list"],
            "{:?}",
            parsed.extra
        );

        let sent = serde_json::to_value(&parsed).unwrap();
        assert!(sent.get("later_build_list").is_none());
        assert!(sent.get("extra").is_none());
    }

    /// One unreadable entry costs that entry, not every setting. Whether the
    /// list has been moved here yet survives reading.
    #[test]
    fn an_unreadable_ignored_member_is_dropped_without_failing_the_config() {
        let good = "ab".repeat(32);
        let mut value = serde_json::to_value(AppSettings {
            room_dm_policy: ROOM_DM_POLICY_OFF.into(),
            search_timeout_secs: 123,
            ..AppSettings::default()
        })
        .unwrap();
        value["ignored_members"] = serde_json::json!([
            { "pubkey": good, "name": "Spam" },
            { "name": "no key" },
            { "pubkey": 7 },
            "just a string",
            { "pubkey": "cd".repeat(32), "rooms": "not a list" },
            { "pubkey": "ef".repeat(32), "rooms": ["ab".repeat(16)], "later_field": 1 },
        ]);
        let parsed: AppSettings = serde_json::from_str(&value.to_string()).expect("config still loads");
        assert_eq!(parsed.search_timeout_secs, 123, "every other setting still reads");
        assert_eq!(parsed.room_dm_policy, ROOM_DM_POLICY_OFF);
        let kept = parsed.ignored_members.expect("still a list");
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].pubkey, good);
        assert_eq!(kept[0].name, "Spam");
        assert_eq!(kept[1].rooms, Some(vec!["ab".repeat(16)]));

        value["ignored_members"] = serde_json::json!([{ "name": "no key" }]);
        let parsed: AppSettings = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(parsed.ignored_members, Some(Vec::new()), "a list that lost every entry");

        for not_moved in [serde_json::Value::Null, serde_json::json!({ "a": 1 }), serde_json::json!(5)] {
            value["ignored_members"] = not_moved;
            let parsed: AppSettings = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(parsed.ignored_members, None);
        }
        value.as_object_mut().unwrap().remove("ignored_members");
        let parsed: AppSettings = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.ignored_members, None, "absent is not moved here yet");
    }

    /// A policy a later build offers acts as "ask": it neither opens private
    /// messages to anyone nor turns them off.
    #[test]
    fn a_room_dm_policy_this_build_does_not_offer_acts_as_ask() {
        assert_eq!(room_dm_policy_in_force(ROOM_DM_POLICY_OFF), ROOM_DM_POLICY_OFF);
        assert_eq!(room_dm_policy_in_force(ROOM_DM_POLICY_ANYONE), ROOM_DM_POLICY_ANYONE);
        assert_eq!(room_dm_policy_in_force(ROOM_DM_POLICY_ASK), ROOM_DM_POLICY_ASK);
        assert_eq!(room_dm_policy_in_force("friends"), ROOM_DM_POLICY_ASK);
        assert_eq!(room_dm_policy_in_force(""), ROOM_DM_POLICY_ASK);

        assert!(room_dm_policy_storable("friends_only"));
        assert!(room_dm_policy_storable(ROOM_DM_POLICY_OFF));
        assert!(!room_dm_policy_storable(""));
        assert!(!room_dm_policy_storable("Off"));
        assert!(!room_dm_policy_storable("no way"));
        assert!(!room_dm_policy_storable(&"a".repeat(33)));
    }

    /// A file-offer setting a later build offers lets nobody offer, rather
    /// than anyone a narrower later choice would have kept out.
    #[test]
    fn a_channel_file_offers_value_this_build_does_not_offer_acts_as_nobody() {
        for offered in [CHANNEL_FILE_OFFERS_EVERYONE, CHANNEL_FILE_OFFERS_FRIENDS, CHANNEL_FILE_OFFERS_NOBODY] {
            assert!(channel_file_offers_valid(offered));
            assert_eq!(channel_file_offers_in_force(offered), offered);
        }
        assert!(!channel_file_offers_valid("mutual_friends"));
        assert_eq!(channel_file_offers_in_force("mutual_friends"), CHANNEL_FILE_OFFERS_NOBODY);
        assert_eq!(channel_file_offers_in_force(""), CHANNEL_FILE_OFFERS_NOBODY);

        assert!(channel_file_offers_storable("mutual_friends"));
        assert!(channel_file_offers_storable(CHANNEL_FILE_OFFERS_EVERYONE));
        assert!(!channel_file_offers_storable(""));
        assert!(!channel_file_offers_storable("Friends"));
        assert!(!channel_file_offers_storable("no one"));
        assert!(!channel_file_offers_storable(&"a".repeat(33)));
    }

    /// A `config.json` written by the intermediate build stores the launch
    /// preference under the old key `launch_fullscreen`. The serde alias must
    /// map that key onto `launch_maximized` — otherwise the legacy key is
    /// ignored and the preference silently resets to the default. This guards
    /// the rename so the migration can't regress.
    #[test]
    fn legacy_launch_fullscreen_key_maps_to_launch_maximized() {
        let mut value =
            serde_json::to_value(AppSettings::default()).expect("serialize default settings");
        let obj = value
            .as_object_mut()
            .expect("AppSettings serializes to a JSON object");
        // Simulate an on-disk config from the intermediate build: the canonical
        // key is absent and the former key is present (set to true so the
        // assertion proves the value carries over, not just that it parses).
        obj.remove("launch_maximized");
        obj.insert("launch_fullscreen".to_string(), serde_json::json!(true));

        let parsed: AppSettings = serde_json::from_value(value)
            .expect("config using the legacy launch_fullscreen key must still deserialize");
        assert!(
            parsed.launch_maximized,
            "the legacy launch_fullscreen value should carry over to launch_maximized"
        );
    }

    /// Configs predating the setting entirely (neither key present) must also
    /// load, defaulting the preference to off.
    #[test]
    fn missing_launch_key_defaults_to_off() {
        let mut value =
            serde_json::to_value(AppSettings::default()).expect("serialize default settings");
        value
            .as_object_mut()
            .expect("AppSettings serializes to a JSON object")
            .remove("launch_maximized");

        let parsed: AppSettings =
            serde_json::from_value(value).expect("config without the launch key must deserialize");
        assert!(
            !parsed.launch_maximized,
            "launch_maximized should default to false when absent"
        );
    }

    /// `auto_connect_server` used to default to `true` in `impl Default`
    /// while `#[serde(default)]` (used when an existing settings.json
    /// predates the field) fell back to `bool::default() == false` — a
    /// fresh install and an upgrade disagreed on whether a server connects
    /// automatically on startup. Both paths must agree, and joining a
    /// specific operator's server is significant enough behavior that "off"
    /// is the only safe shared default. KAD is deliberately not like this —
    /// it always bootstraps — because it is distributed and the app cannot
    /// find anything without it.
    #[test]
    fn auto_connect_server_defaults_to_off_via_both_paths() {
        assert!(
            !AppSettings::default().auto_connect_server,
            "impl Default for AppSettings must default auto_connect_server to false"
        );

        let mut value =
            serde_json::to_value(AppSettings::default()).expect("serialize default settings");
        value
            .as_object_mut()
            .expect("AppSettings serializes to a JSON object")
            .remove("auto_connect_server");
        let parsed: AppSettings = serde_json::from_value(value)
            .expect("config without the auto_connect_server key must deserialize");
        assert!(
            !parsed.auto_connect_server,
            "auto_connect_server should default to false when absent from a saved config"
        );
    }

    /// Generalizes the `auto_connect_server` guard above to every field, so a
    /// field added later cannot reintroduce the same split. `impl Default` and
    /// `#[serde(default)]` are two hand-written lists of the same decisions,
    /// and only one of them runs on an upgrade.
    ///
    /// One field is exempt, and deliberately so. A **one-shot migration
    /// marker** means "has this migration already run against this profile?",
    /// and the honest answer differs by construction: a fresh install has
    /// nothing to migrate (`true`), while a config written before the field
    /// existed has not been migrated yet (`false`). Making those agree would
    /// either re-run the migration on every new profile or never run it on an
    /// old one. Any *preference* landing on this list is a bug; only a marker
    /// belongs here.
    #[test]
    fn every_field_defaults_the_same_whether_fresh_or_absent_from_a_saved_config() {
        const MIGRATION_MARKERS: &[&str] =
            &["ember_default_on_migrated", "max_downloads_default_raised", "silent_update_offered"];

        let defaults = AppSettings::default();
        let serialized =
            serde_json::to_value(&defaults).expect("default settings serialize to an object");
        let keys: Vec<String> = serialized
            .as_object()
            .expect("AppSettings serializes to a JSON object")
            .keys()
            .cloned()
            .collect();

        let mut checked = 0usize;
        for key in keys {
            if MIGRATION_MARKERS.contains(&key.as_str()) {
                continue;
            }
            let mut value = serialized.clone();
            value
                .as_object_mut()
                .expect("still an object")
                .remove(&key)
                .expect("key came from this object");
            // A field with no `#[serde(default)]` is required, and every config
            // on disk carries it — there is no "absent" case to disagree about,
            // so skip rather than assert. Only fields that *can* be missing are
            // exposed to the two-defaults hazard.
            let Ok(parsed) = serde_json::from_value::<AppSettings>(value) else {
                continue;
            };
            checked += 1;
            let round_tripped =
                serde_json::to_value(&parsed).expect("reparsed settings re-serialize");
            assert_eq!(
                round_tripped.get(&key),
                serialized.get(&key),
                "{key:?} defaults differently for a fresh install than for a config saved \
                 before the field existed"
            );
        }
        // Guards the loop itself: a change that made every field required (or
        // broke the serialization) would otherwise leave this passing vacuously.
        assert!(
            checked > 30,
            "expected most settings fields to be optional, only checked {checked}"
        );

        // And guards the exemption list: a marker that stops diverging (or is
        // removed) must come off it, or it silently permits a real split under
        // that name later.
        for marker in MIGRATION_MARKERS {
            let mut value = serialized.clone();
            let object = value.as_object_mut().expect("still an object");
            assert!(
                object.remove(*marker).is_some(),
                "{marker:?} is exempt but no longer exists"
            );
            let parsed: AppSettings =
                serde_json::from_value(value).expect("a marker field must be optional");
            let round_tripped =
                serde_json::to_value(&parsed).expect("reparsed settings re-serialize");
            assert_ne!(
                round_tripped.get(*marker),
                serialized.get(*marker),
                "{marker:?} no longer diverges, so it is an ordinary field — drop the exemption"
            );
        }
    }

    /// The notification defaults are a pair: telling an upgrading user about
    /// everything is only acceptable because it happens while they are not
    /// looking at the window. Flipping one without the other turns a quiet
    /// upgrade into a stream of interruptions.
    #[test]
    fn notifications_default_on_but_only_while_unfocused() {
        let defaults = AppSettings::default();
        assert!(defaults.notifications_enabled);
        assert!(defaults.notifications_only_when_unfocused);
        assert!(
            !defaults.notify_channel_message,
            "room chatter must be opt-in"
        );
    }

    /// Storing rules is harmless; applying them without being asked is not.
    #[test]
    fn the_bandwidth_schedule_starts_empty_and_switched_off() {
        let defaults = AppSettings::default();
        assert!(!defaults.bandwidth_schedule_enabled);
        assert!(defaults.bandwidth_schedule.is_empty());
    }

    /// UPnP starts on for a new profile only. `upnp_enabled` has no serde
    /// default, so every saved config carries the user's own answer and an
    /// upgrade must not turn it on for someone who forwards ports by hand.
    #[test]
    fn upnp_starts_on_for_new_profiles_and_a_saved_off_stays_off() {
        let defaults = AppSettings::default();
        assert!(defaults.upnp_enabled);
        let mut value = serde_json::to_value(&defaults).expect("serialize default settings");
        value["upnp_enabled"] = serde_json::json!(false);
        let parsed: AppSettings =
            serde_json::from_value(value).expect("a saved config still loads");
        assert!(!parsed.upnp_enabled);
    }
}
