use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::dead_sources::{
    DIRECT_CALLBACK_REASK_SECS, FILEREASKTIME_SECS, KAD_CALLBACK_REASK_SECS, MIN_REQUESTTIME_SECS,
    SOURCECLIENTREASKS_SECS as SOURCECLIENTREASKS_I64,
};
use super::messages::build_answer_sources1_versioned;
use super::transfer::is_filtered_source_ip;

const MAX_SOURCES_PER_FILE: usize = 500;
/// Lowest `max_sources_per_file` honoured; Settings and `validate_settings`
/// refuse anything below it.
pub const MIN_SOURCES_PER_FILE: u32 = 50;

/// The per-file source cap a `max_sources_per_file` setting stands for.
pub fn max_sources_per_file(setting: u32) -> usize {
    setting.max(MIN_SOURCES_PER_FILE) as usize
}

/// eMule `RARE_FILE` (`Opcodes.h:114`): at or below this many known sources a
/// file counts as rare, and source exchange is allowed to ask more often.
const RARE_FILE_SOURCES: usize = 50;
/// eMule `SOURCECLIENTREASKF` (`Opcodes.h:69`, `MIN2MS(5)`): the floor between
/// source-exchange requests for one *file*, whichever peer they go to.
const SOURCECLIENTREASKF_I64: i64 = 300;
/// eMule `MINCOMMONPENALTY` (`Opcodes.h:89`): multiplier applied to both
/// source-exchange intervals once a file is no longer rare.
const MINCOMMONPENALTY: i64 = 4;
const SOURCE_EXPIRY_SECS: i64 = 3600;
const MAX_SOURCES_IN_RESPONSE: usize = 500;
const MAX_TRACKED_FILES: usize = 500;
/// Ceiling on [`SourceManager::unregistered_sx_sent`]. Losing a stamp only
/// allows one early re-ask, so this is sized for memory, not precision.
const MAX_UNREGISTERED_SX_STAMPS: usize = 1024;

/// eMule: minimum gap between TCP connection attempts to the same source (20 min)
const MIN_TCP_RECONNECT_SECS: i64 = 1200;

/// How long after our `OP_CALLBACKREQUEST` a LowID source's connection to us
/// counts as its answer. The server relays the request at once, and the peer
/// dials straight back, well inside eMule's 40 s `CONNECTION_TIMEOUT`.
pub const SERVER_CALLBACK_ANSWER_WINDOW: Duration = Duration::from_secs(60);

/// Whether a stored source may be forwarded in an OP_ANSWERSOURCES(2) reply.
///
/// Matches eMule's `CreateSrcInfoPacket`, whose very first test is
/// `if (cur_src->HasLowID() || !cur_src->IsValidSource()) continue;`
/// (`PartFile.cpp:3696`) — and `CKnownFile::CreateSrcInfoPacket` opens the same
/// way (`KnownFile.cpp:1060`). LowID sources are skipped unconditionally by both.
///
/// Ember used to forward them, on the stated belief that eMule includes them so
/// the receiver can call back through a server. It does not, and the belief does
/// not survive contact with how callbacks work: a LowID peer is reachable only
/// through the *same* server it is logged into, so most of what we handed out was
/// dead weight that still consumed the recipient's per-file source allowance and
/// inflated its Sources column. Forwarding rows we had never contacted also made
/// us an amplifier — fabricated sources pushed into us over SX were re-advertised
/// to every peer that asked.
pub(crate) fn sx_answer_source_eligible(e: &SourceEntry, exclude_ip: Ipv4Addr, now: i64) -> bool {
    if now.saturating_sub(e.last_seen) >= SOURCE_EXPIRY_SECS {
        return false;
    }
    // Inbound callback / push-grant source ports are session-only — never
    // forward them in SX (peers cannot dial an ephemeral outbound port).
    if e.not_for_reconnect {
        return false;
    }
    if e.client_id != 0 {
        return false;
    }
    e.ip != exclude_ip && !is_filtered_source_ip(&e.ip)
}

/// The eMule "hybrid" (host-order) source ID to advertise for a source: the
/// LowID server-assigned client id for firewalled sources, otherwise the
/// host-order IP. Callers byte-swap this for SX versions < 3 (matching
/// `CreateSrcInfoPacket`'s `htonl`) and send it verbatim for v >= 3.
pub(crate) fn sx_answer_source_id(src: &SourceEntry) -> u32 {
    if src.client_id != 0 {
        src.client_id
    } else {
        u32::from(src.ip)
    }
}

// ---------------------------------------------------------------------------
// Per-file download source list  (eMule CPartFile::srclist equivalent)
// ---------------------------------------------------------------------------

/// Whether parking a row in `WaitCallbackKad` would break off what it is in the
/// middle of. A queued row is included: the active-download source search
/// re-reports a firewalled peer every few minutes, and each report used to
/// park the row and make its callback due at once, so a peer that had queued
/// us was sent a fresh `CallbackReq`, and then our file request, well inside
/// eMule's `MIN_REQUESTTIME`. That costs our place in its queue, and repeated,
/// counts toward eMule's request-flood ban. Such a row is reasked on its own
/// schedule instead.
fn callback_park_would_interrupt(state: &DownloadSourceState) -> bool {
    matches!(
        state,
        DownloadSourceState::Connecting
            | DownloadSourceState::Downloading
            | DownloadSourceState::OnQueue { .. }
            | DownloadSourceState::NoneNeededParts
    )
}

/// eMule download-source state machine (DS_* in DownloadClient.h).
#[derive(Debug, Clone)]
pub enum DownloadSourceState {
    /// Discovered but not yet contacted (DS_NONE).
    New,
    /// TCP connection in progress (DS_CONNECTING).
    Connecting,
    /// Waiting for an upload slot on the remote peer (DS_ONQUEUE).
    OnQueue { rank: Option<u32> },
    /// Actively receiving data (DS_DOWNLOADING).
    Downloading,
    /// Peer has no parts we still need (DS_NONEEDEDPARTS).
    NoneNeededParts,
    /// Transient failure (DS_ERROR). Reasked after FILEREASKTIME.
    Failed,
    /// Waiting for Low-ID callback via Kad buddy (DS_WAITCALLBACKKAD).
    WaitCallbackKad,
    /// Too many connections, retry later (DS_TOOMANYCONNS).
    TooManyConns,
    /// Both sides are Low-ID, cannot connect (DS_LOWTOLOWIP).
    LowToLowIp,
    /// Both sides are Low-ID, but Ember relay/hole-punch is being attempted.
    EmberRelay,
    /// This source is a friend we cannot dial, and we have asked them over
    /// their friend session to connect back to us instead
    /// (`OP_EMBER_XFER_REQ`). No relation to eD2K/KAD ID status: the request
    /// travels on the friend session and needs no server or buddy.
    ///
    /// Unlike [`Self::LowToLowIp`] this is not a dead end — the request has a
    /// bounded lifetime, after which the network loop returns the source to
    /// [`Self::Failed`] so ordinary retry resumes.
    FriendConnect,
    /// This source is a friend, but no transport exists to reach each other:
    /// we are firewalled behind a symmetric NAT, which re-maps per
    /// destination, so neither a connect-back nor a coordinated punch can be
    /// offered (see `friend_xfer_transport_choice`).
    ///
    /// Kept as a visible row rather than swept away as [`Self::Failed`],
    /// because the cause is a property of our own connectivity that the user
    /// can act on, and a vanishing row explains nothing. Reask timing matches
    /// `Failed`, so the source recovers by itself once our reachability
    /// changes — a forwarded port or a fresh STUN classification lets the next
    /// attempt escalate normally.
    Unreachable,
    /// Banned by remote peer (DS_BANNED).
    Banned,
}

/// States whose declared IP:port must not be handed to an outbound TCP dialer.
///
/// `WaitCallbackKad` waits for the firewalled peer to connect back (KAD
/// `CallbackReq` or Ember `CALLBACK_REQ`). The address on the row is often
/// an unverified NAT IP — especially Ember DHT firewalled records, which
/// skip the storer's anti-reflection bind. `LowToLowIp` / `EmberRelay` /
/// `FriendConnect` / `Banned` are the other never-dial parks.
/// Callback requests a `WaitCallbackKad` row may send before the route is
/// written off and the row returns to the dial pool. Six at the 90 s
/// [`KAD_CALLBACK_REASK_SECS`] cadence is roughly nine minutes — far longer
/// than a working buddy needs to relay one frame, and comfortably shorter than
/// the indefinite park this replaces.
///
/// Returning the row to the dial pool is gated on
/// [`DownloadSourceEntry::callback_addr_unverified_claim`]: this budget exists
/// for rows whose address we could already reach, not to make an unverified
/// publisher claim dialable.
const MAX_CALLBACK_REASKS: u32 = 6;

/// How long a [`DownloadSourceState::Banned`] row stays parked before it is
/// returned to ordinary retry.
///
/// `Banned` used to be terminal in every direction at once: `time_until_reask`
/// returned `u64::MAX`, `blocks_outbound_tcp` refused it, `needs_udp_reask` and
/// `dialable_sources` excluded it, and `set_banned` left `fail_count` untouched
/// so `purge_dead_sources` (`fail_count > 8`) could never reclaim the row
/// either. Nothing anywhere assigned it a different state.
///
/// Both things that set it are temporary. A remote peer banning us is one —
/// eMule's own ban lasts about an hour and it re-clears `DS_BANNED` once
/// `IsBanned()` goes false. Far more common is *our* ban of that IP: the
/// `SourceDetail{status:"failed"}` handler marks the row `Banned` whenever the
/// address is in `state.banned_ips`, which includes reputation bans that
/// `lift_expired_bans` expires on a timer. So a peer we blocked for an hour was
/// dead to this transfer for as long as the app stayed open.
///
/// Releasing the row is safe even if the ban is still in force: the dial path
/// filters every candidate through `is_source_admissible` / `banned_ips`, so a
/// still-banned peer is refused locally and no packet leaves.
const BANNED_PARK_SECS: u64 = 3600;

/// `fail_count` at which a `Failed` row is retired; see
/// [`PerFileSourceList::retire_failing_sources`]. Three plain connect
/// failures, or one permanent one.
const RETIRE_FAIL_COUNT: u32 = 3;

fn source_state_blocks_outbound_tcp(state: &DownloadSourceState) -> bool {
    matches!(
        state,
        DownloadSourceState::WaitCallbackKad
            | DownloadSourceState::LowToLowIp
            | DownloadSourceState::EmberRelay
            | DownloadSourceState::FriendConnect
            | DownloadSourceState::Banned
    )
}

/// How a firewalled peer that takes UDP is asked to connect to us: by
/// `OP_DIRECTCALLBACKREQ` to its own port, with no buddy between (KAD source
/// type 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectCallback {
    /// The KAD port its record named, which the port in its Hello need not be.
    pub udp_port: u16,
    pub connect_options: u8,
}

/// A single download source tracked across connection attempts.
#[derive(Debug, Clone)]
pub struct DownloadSourceEntry {
    pub ip: Ipv4Addr,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub state: DownloadSourceState,
    /// When we last sent a file request / reask to this source.
    pub last_asked: Instant,
    /// When we last sent a UDP `OP_REASKFILEPING` to this source. Tracked
    /// separately from `last_asked` so a UDP reask does NOT push out the
    /// `MIN_TCP_RECONNECT_SECS` (20 min) TCP-reconnect gate in
    /// `can_try_tcp_at` — previously `mark_udp_reask_sent` bumped
    /// `last_asked`, silently delaying the next TCP attempt by 20 minutes.
    pub last_udp_reask: Instant,
    /// When the state last changed (for timeout decisions).
    pub state_changed: Instant,
    /// Number of consecutive failures without a successful data transfer.
    pub fail_count: u32,
    /// KAD callback buddy IP (`TAG_SERVERIP` on type-3/5 source publishes).
    pub callback_buddy_ip: Option<Ipv4Addr>,
    /// KAD callback buddy UDP port (`TAG_SERVERPORT`).
    pub callback_buddy_port: Option<u16>,
    /// KAD callback verification token (`TAG_BUDDYHASH` = NOT LowID peer KAD id).
    pub callback_buddy_hash: Option<[u8; 16]>,
    /// Set on a peer that is asked to call back itself. A row has this or a
    /// buddy, not both.
    pub callback_direct: Option<DirectCallback>,
    /// Ember Noise pubkey of the HighID buddy named in a firewalled source
    /// record. When set, the consume path sends Ember `CALLBACK_REQ` instead
    /// of KAD `CallbackReq`.
    pub callback_ember_buddy_noise: Option<[u8; 32]>,
    /// DHT node ID of that buddy, derived from the identity key whose
    /// endorsement the ingest path verified. Carried so a reask can only aim at
    /// a buddy that really signed for this endpoint: a firewalled source record
    /// is exempt from the storer's sender-IP bind, so the address by itself is
    /// only the publisher's claim.
    pub callback_ember_buddy_id: Option<[u8; 16]>,
    /// Ember node ID of the firewalled publisher (`CALLBACK_REQ` target).
    pub callback_ember_publisher: Option<[u8; 16]>,
    /// Token from the signed Ember source trailer; reask copies it into
    /// `CALLBACK_REQ`.
    pub callback_ember_token: Option<[u8; 16]>,
    /// Whether this row's address is known *only* from an Ember firewalled DHT
    /// or EPX source record — that is, a publisher's unverified claim about its own
    /// address, which `SOURCE_FLAG_FIREWALLED` exempts from the storer's
    /// sender-IP bind.
    ///
    /// Such an address has no witness at all, so it must never reach an
    /// outbound TCP dialer even after the callback route is written off: see
    /// [`Self::blocks_outbound_tcp`]. Rows that already existed when the
    /// firewalled record arrived keep `false`, because those are the
    /// user-hash-dedup case [`Self::callback_route_exhausted`] was written for —
    /// a peer we could previously dial, reclassified by a later publish.
    pub callback_addr_unverified_claim: bool,
    /// Known only from another Ember user's list (EPX), and has yet to answer
    /// us. Anyone can send such a list, so these take only a share of ours, make
    /// way for any other source, and are not passed on.
    hearsay: bool,
    /// Another Ember user's list or the Ember Network is where we first had it
    /// from. Unlike `hearsay` it stays, for the "via Ember" figure.
    via_ember: bool,
    /// `endorsed_until` from the trailer whose endorsement admitted this row.
    ///
    /// Carried so a reask enforces the same expiry the initial dial did. The
    /// endorsement is the buddy's consent to receive `CALLBACK_REQ` at that
    /// endpoint, and consent that has lapsed is not consent — without this a
    /// row admitted one second before expiry kept sending for the rest of its
    /// six-attempt budget.
    pub callback_ember_endorsed_until: Option<i64>,
    /// Publisher's ED2K user hash from the KAD source record.
    pub source_user_hash: Option<[u8; 16]>,
    /// Callback requests sent since this row entered the callback route.
    /// Bounds how long `WaitCallbackKad` may hold the row out of the dial
    /// pool — see [`Self::callback_route_exhausted`].
    pub callback_reasks_sent: u32,
    /// Latest part availability bitmap learned from TCP file status or UDP
    /// OP_REASKACK. Used for NNP and complete-source accounting.
    pub available_parts: Vec<bool>,
    /// Set by a Pause on a source that was sending to us. The next start may
    /// ask it again at once rather than after its reask timer — see
    /// [`PerFileSourceList::grant_pause_redials`].
    pub sending_at_pause: bool,
    /// When a resume last used that allowance on this source.
    pub last_pause_redial: Option<Instant>,
    /// One-shot callback requested by the user clicking Browse on a
    /// firewalled source — even when the row is already `OnQueue` rather than
    /// `WaitCallbackKad`. Cleared as soon as the sweep sends the callback.
    pub browse_callback_requested: bool,
    /// When a running worker was last handed this row, until it reports a dial
    /// or lets the row go; see [`PerFileSourceList::claim_for_inject`].
    handed_over_at: Option<Instant>,
    /// The dial a `Connecting` row is on began from the peer's queue, where we
    /// keep our place until the peer says otherwise.
    dialled_from_queue: bool,
    /// `last_asked` as it was before that dial, for one that ends unasked.
    asked_before_dial: Option<Instant>,
    /// The peer answered a callback request of ours from this address and with
    /// this user hash, and said it is a LowID: it is firewalled, and the buddy
    /// on this row is its own. It is asked through that and never dialled.
    called_back: bool,
    /// The port its last such connection came from, which is what the worker
    /// that took the connection reports under.
    session_port: Option<u16>,
    /// Another route a record named for this peer: a buddy, while the one on
    /// the row had got through, or the peer itself, beside a buddy that is still
    /// being tried. See [`PerFileSourceList::recall_firewalled`].
    spare_buddy: Option<CallbackBuddy>,
}

/// The callback route fields of a [`DownloadSourceEntry`], as one.
#[derive(Debug, Clone, Default)]
struct CallbackBuddy {
    ip: Option<Ipv4Addr>,
    port: Option<u16>,
    hash: Option<[u8; 16]>,
    direct: Option<DirectCallback>,
    ember_noise: Option<[u8; 32]>,
    ember_id: Option<[u8; 16]>,
    ember_publisher: Option<[u8; 16]>,
    ember_token: Option<[u8; 16]>,
    ember_endorsed_until: Option<i64>,
}

impl CallbackBuddy {
    /// Whether both lead to the same peer through the same buddy. An Ember
    /// buddy is known by its key; its address and endorsement get renewed. With
    /// no buddy the route is the peer itself, whatever port it moved to.
    fn same_route(&self, other: &Self) -> bool {
        if self.direct.is_some() || other.direct.is_some() {
            return self.direct.is_some() == other.direct.is_some();
        }
        if self.ember_noise.is_some() || other.ember_noise.is_some() {
            return self.ember_noise == other.ember_noise && self.ember_publisher == other.ember_publisher;
        }
        (self.ip, self.port, self.hash) == (other.ip, other.port, other.hash)
    }
}

/// How often one source may be asked early because a resume found it was
/// sending when paused. eMule uploaders count a client that asks for the same
/// file again inside `MIN_REQUESTTIME` (590 s) and ban it after several, so one
/// early ask per window can never add up to a ban, however often the user
/// pauses and resumes.
const PAUSE_REDIAL_WINDOW_SECS: u64 = 600;

impl DownloadSourceEntry {
    pub fn new(ip: Ipv4Addr, tcp_port: u16) -> Self {
        let now = Instant::now();
        Self {
            ip,
            tcp_port,
            udp_port: 0,
            state: DownloadSourceState::New,
            last_asked: now,
            last_udp_reask: now,
            state_changed: now,
            fail_count: 0,
            callback_buddy_ip: None,
            callback_buddy_port: None,
            callback_buddy_hash: None,
            callback_direct: None,
            callback_ember_buddy_noise: None,
            callback_ember_buddy_id: None,
            callback_ember_publisher: None,
            callback_ember_token: None,
            callback_addr_unverified_claim: false,
            hearsay: false,
            via_ember: false,
            callback_ember_endorsed_until: None,
            source_user_hash: None,
            callback_reasks_sent: 0,
            available_parts: Vec::new(),
            sending_at_pause: false,
            last_pause_redial: None,
            browse_callback_requested: false,
            handed_over_at: None,
            dialled_from_queue: false,
            asked_before_dial: None,
            called_back: false,
            session_port: None,
            spare_buddy: None,
        }
    }

    /// Whether the peer is known to be firewalled; see
    /// [`PerFileSourceList::note_called_back`].
    pub fn is_called_back(&self) -> bool {
        self.called_back
    }

    /// Where the source comes among those we tell others of, the best first;
    /// `None` for one we keep to ourselves. See
    /// [`PerFileSourceList::sources_to_share`].
    fn share_rank(&self) -> Option<u8> {
        if self.hearsay
            || self.callback_addr_unverified_claim
            || self.called_back
            || self.tcp_port == 0
            || crate::security::is_special_use_v4(self.ip)
        {
            return None;
        }
        match self.state {
            DownloadSourceState::Downloading => Some(0),
            DownloadSourceState::OnQueue { .. } => Some(1),
            DownloadSourceState::NoneNeededParts => Some(2),
            DownloadSourceState::New
            | DownloadSourceState::Connecting
            | DownloadSourceState::TooManyConns => Some(3),
            _ => None,
        }
    }

    fn buddy(&self) -> CallbackBuddy {
        CallbackBuddy {
            ip: self.callback_buddy_ip,
            port: self.callback_buddy_port,
            hash: self.callback_buddy_hash,
            direct: self.callback_direct,
            ember_noise: self.callback_ember_buddy_noise,
            ember_id: self.callback_ember_buddy_id,
            ember_publisher: self.callback_ember_publisher,
            ember_token: self.callback_ember_token,
            ember_endorsed_until: self.callback_ember_endorsed_until,
        }
    }

    fn set_buddy(&mut self, buddy: CallbackBuddy) {
        self.callback_buddy_ip = buddy.ip;
        self.callback_buddy_port = buddy.port;
        self.callback_buddy_hash = buddy.hash;
        self.callback_direct = buddy.direct;
        self.callback_ember_buddy_noise = buddy.ember_noise;
        self.callback_ember_buddy_id = buddy.ember_id;
        self.callback_ember_publisher = buddy.ember_publisher;
        self.callback_ember_token = buddy.ember_token;
        self.callback_ember_endorsed_until = buddy.ember_endorsed_until;
    }

    /// Take a source record's buddy for a row whose own got through. Anybody
    /// can make such a record, so another buddy only becomes the spare, and
    /// only when the record names this very peer. Returns whether the record's
    /// buddy is the one to send a callback request to now.
    fn note_record_buddy(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        user_hash: Option<[u8; 16]>,
        buddy: CallbackBuddy,
    ) -> bool {
        if (self.ip, self.tcp_port, self.source_user_hash) != (ip, port, user_hash) {
            return false;
        }
        if !self.buddy().same_route(&buddy) {
            self.spare_buddy = Some(buddy);
            return false;
        }
        self.set_buddy(buddy);
        matches!(self.state, DownloadSourceState::WaitCallbackKad)
    }

    /// Whether the peer has us in its upload queue as far as we know: waiting
    /// there, or dialling it again from there. It may connect to us at any
    /// moment to grant the slot, and forgets us unless it is asked again.
    pub fn holds_queue_place(&self) -> bool {
        match self.state {
            DownloadSourceState::OnQueue { .. } => true,
            DownloadSourceState::Connecting => self.dialled_from_queue,
            _ => false,
        }
    }

    /// Whether a worker was handed this row and has yet to say what became of
    /// it. Lapses, since a worker may let a source go without a word.
    pub fn recently_handed_over(&self) -> bool {
        self.handed_over_at
            .is_some_and(|at| at.elapsed().as_secs() < Self::CONNECTING_WATCHDOG_SECS)
    }

    /// When a worker was last handed this row without dialling it since.
    pub fn last_handed_over(&self) -> Option<Instant> {
        self.handed_over_at
    }

    /// As if the last hand-over were long enough ago to have lapsed.
    #[cfg(test)]
    pub(crate) fn lapse_hand_over_for_test(&mut self) {
        self.handed_over_at = self
            .handed_over_at
            .and_then(|at| at.checked_sub(Duration::from_secs(Self::CONNECTING_WATCHDOG_SECS + 1)));
    }

    /// Shift `last_asked` so [`Self::time_until_reask`] returns 0 immediately.
    /// A fresh publish also restores the callback budget: new buddy info is a
    /// reason to believe the route works again.
    fn arm_callback_reask(&mut self) {
        self.last_asked = Instant::now()
            .checked_sub(Duration::from_secs(FILEREASKTIME_SECS as u64 + 1))
            .unwrap_or_else(Instant::now);
        self.callback_reasks_sent = 0;
    }

    /// Whether the callback route has had its allotted attempts.
    ///
    /// `WaitCallbackKad` parks a row indefinitely: it is excluded from the TCP
    /// dial pool and [`Self::time_until_reask`] reports `u64::MAX`. That is
    /// right for a peer that really is firewalled and really will connect
    /// back, but nothing transitions a row *out* of the state, so a row that
    /// got here by user-hash dedup — a previously dialable HighID peer that a
    /// firewalled publish for the same user hash reclassified — would never be
    /// dialed again for the life of the transfer. Bounding the attempts gives
    /// the callback a genuine chance (six tries at the 90 s
    /// [`KAD_CALLBACK_REASK_SECS`] cadence is ~9 minutes) and then hands the
    /// row back to the ordinary reask path.
    pub fn callback_route_exhausted(&self) -> bool {
        self.callback_reasks_sent >= MAX_CALLBACK_REASKS
    }

    /// Whether this row's address must not be handed to an outbound TCP
    /// dialer. Wraps [`source_state_blocks_outbound_tcp`] so the
    /// `WaitCallbackKad` park can expire; every other park is unconditional.
    ///
    /// The park expires only for a row whose address predates the firewalled
    /// record — the reclassified-HighID case the budget exists for. An address
    /// carried *only* by an Ember firewalled DHT claim keeps the park forever,
    /// because nothing whatsoever vouches for it: `SOURCE_FLAG_FIREWALLED`
    /// exempts the record from the storer's sender-IP bind, so letting the
    /// budget release it meant that after ~9 minutes every downloader of a
    /// chosen file hash TCP-dialled an address the publisher picked, including
    /// one the user had blocked in `ipfilter.dat`.
    ///
    /// A peer that called back is firewalled for certain, whatever state its
    /// row is in: it gets another callback request instead
    /// ([`PerFileSourceList::recall_firewalled`]).
    fn blocks_outbound_tcp(&self) -> bool {
        if self.called_back {
            return true;
        }
        if matches!(self.state, DownloadSourceState::WaitCallbackKad) {
            if self.callback_addr_unverified_claim {
                return true;
            }
            return !self.callback_route_exhausted();
        }
        // Same shape as the `WaitCallbackKad` override above: the state-only
        // helper carries the still-parked default, and the entry decides when
        // the park has expired. Must agree with `time_until_reask_at`.
        if matches!(self.state, DownloadSourceState::Banned) {
            return self.state_changed.elapsed().as_secs() < BANNED_PARK_SECS;
        }
        source_state_blocks_outbound_tcp(&self.state)
    }

    /// Whether a KAD `CallbackReq` should be (re)sent for this firewalled
    /// source. Uses the short [`KAD_CALLBACK_REASK_SECS`] cadence rather than
    /// the ~29-minute `FILEREASKTIME` used by [`Self::time_until_reask`] for
    /// other states, so a lost callback is retried promptly. Gated on having
    /// buddy info so we never spin on a source we can't actually call back.
    pub fn kad_callback_reask_due(&self) -> bool {
        let has_kad_buddy = self.callback_buddy_ip.is_some()
            && self.callback_buddy_hash.is_some()
            && self.callback_ember_buddy_noise.is_none();
        if !has_kad_buddy {
            return false;
        }
        if self.browse_callback_requested {
            return true;
        }
        matches!(self.state, DownloadSourceState::WaitCallbackKad)
            && !self.callback_route_exhausted()
            && self.last_asked.elapsed().as_secs() >= KAD_CALLBACK_REASK_SECS as u64
    }

    /// The same for a peer asked to call back itself, at the pace it accepts.
    pub fn direct_callback_reask_due(&self) -> bool {
        self.callback_direct.is_some()
            && matches!(self.state, DownloadSourceState::WaitCallbackKad)
            && !self.callback_route_exhausted()
            && self.last_asked.elapsed().as_secs() >= DIRECT_CALLBACK_REASK_SECS as u64
    }

    /// Whether there is a way to ask this peer to connect to us.
    fn has_callback_route(&self) -> bool {
        self.callback_direct.is_some()
            || (self.callback_buddy_ip.is_some()
                && (self.callback_buddy_hash.is_some() || self.callback_ember_buddy_noise.is_some()))
    }

    /// Ember `CALLBACK_REQ` reask: same cadence as KAD, but requires the
    /// buddy Noise key, the buddy node ID, and the publisher node ID from the
    /// signed source record.
    /// `now` is a unix timestamp, used only to enforce the endorsement expiry
    /// the initial dial checked. A row whose trailer has lapsed stops reasking
    /// rather than spending the rest of its budget on consent that has expired.
    pub fn ember_callback_reask_due(&self, now: i64) -> bool {
        let has_ember_buddy = self.callback_buddy_ip.is_some()
            && self.callback_ember_buddy_noise.is_some()
            && self.callback_ember_buddy_id.is_some()
            && self.callback_ember_publisher.is_some()
            && self.callback_ember_token.is_some()
            && self
                .callback_ember_endorsed_until
                .is_some_and(|until| until > now);
        if !has_ember_buddy {
            return false;
        }
        if self.browse_callback_requested {
            return true;
        }
        matches!(self.state, DownloadSourceState::WaitCallbackKad)
            && !self.callback_route_exhausted()
            && self.last_asked.elapsed().as_secs() >= KAD_CALLBACK_REASK_SECS as u64
    }

    /// D10: maximum wall time a source is allowed to sit in `Connecting`
    /// (or `Downloading`) before we consider the driving task dead and
    /// reconsider the source. A healthy TCP handshake plus hashset
    /// exchange is comfortably under a minute; anything longer is a
    /// stuck slot or an aborted task. 120 s gives generous slack.
    const CONNECTING_WATCHDOG_SECS: u64 = 120;

    /// eMule GetTimeUntilReask(): seconds until this source should be reasked.
    /// Returns 0 when the source is ready for a new connection attempt.
    pub fn time_until_reask(&self) -> u64 {
        self.time_until_reask_at(Instant::now())
    }

    fn time_until_reask_at(&self, now: Instant) -> u64 {
        let interval = match &self.state {
            DownloadSourceState::New => return 0,
            DownloadSourceState::NoneNeededParts => (FILEREASKTIME_SECS * 2) as u64,
            DownloadSourceState::Failed
            | DownloadSourceState::TooManyConns
            | DownloadSourceState::Unreachable => FILEREASKTIME_SECS as u64,
            DownloadSourceState::OnQueue { .. } => FILEREASKTIME_SECS as u64,
            DownloadSourceState::Connecting | DownloadSourceState::Downloading => {
                // Watchdog: if a source has been `Connecting` /
                // `Downloading` far longer than any legitimate handshake
                // or transfer gap, treat it as stuck and allow a fresh
                // reask. Without this, a panicked or killed driver task
                // leaves the source permanently "active" and the
                // scheduler can't pick it up again until the next full
                // list reset.
                if now.saturating_duration_since(self.state_changed).as_secs()
                    >= Self::CONNECTING_WATCHDOG_SECS
                {
                    return 0;
                }
                return u64::MAX;
            }
            // Parked until the firewalled peer connects back — but only while
            // the callback route still has attempts left. Once spent, fall
            // through to the ordinary interval so the row can be reasked and
            // dialed instead of sitting out the transfer.
            // Except when the address is the publisher's own unverified claim,
            // which stays parked permanently. This has to agree with
            // `blocks_outbound_tcp`, or the row would be scheduled for a reask
            // that aims UDP at an address nothing vouches for — the same
            // reflection primitive one protocol down.
            DownloadSourceState::WaitCallbackKad => {
                if self.callback_route_exhausted() && !self.callback_addr_unverified_claim {
                    FILEREASKTIME_SECS as u64
                } else {
                    return u64::MAX;
                }
            }
            // Bounded park rather than a permanent one — see
            // `BANNED_PARK_SECS`. Has to agree with `blocks_outbound_tcp`.
            DownloadSourceState::Banned => {
                if now.saturating_duration_since(self.state_changed).as_secs() >= BANNED_PARK_SECS {
                    FILEREASKTIME_SECS as u64
                } else {
                    return u64::MAX;
                }
            }
            DownloadSourceState::LowToLowIp
            | DownloadSourceState::EmberRelay
            // Dialing is exactly what failed, so don't re-dial while the
            // friend's connect-back is outstanding. The network loop clears
            // this state on ack-decline or attempt timeout.
            | DownloadSourceState::FriendConnect => return u64::MAX,
        };
        let elapsed = now.saturating_duration_since(self.last_asked).as_secs();
        interval.saturating_sub(elapsed)
    }

    /// Whether enough time has passed since the last TCP attempt.
    pub fn can_try_tcp(&self) -> bool {
        self.can_try_tcp_at(Instant::now())
    }

    fn can_try_tcp_at(&self, now: Instant) -> bool {
        if matches!(self.state, DownloadSourceState::New) {
            return true;
        }
        // A row stuck in `Connecting` / `Downloading` past the watchdog window
        // has no live driver task behind it, and `time_until_reask_at` already
        // returns 0 for exactly that case. Without this, the 20-minute
        // `MIN_TCP_RECONNECT_SECS` gate — measured from the `last_asked` that
        // `set_connecting` itself wrote — held the row for ten times the
        // watchdog window, so the watchdog could not do the one thing it exists
        // for. Every other state's reask interval already exceeds this gate, so
        // this is the only place it ever binds.
        if matches!(
            self.state,
            DownloadSourceState::Connecting | DownloadSourceState::Downloading
        ) && now.saturating_duration_since(self.state_changed).as_secs()
            >= Self::CONNECTING_WATCHDOG_SECS
        {
            return true;
        }
        now.saturating_duration_since(self.last_asked).as_secs() >= MIN_TCP_RECONNECT_SECS as u64
    }

    /// Whether this source should receive a UDP reask ping
    /// (27 min after last ask, i.e. 2 min before FILEREASKTIME).
    ///
    /// Only a source that has us queued: `CPartFile::Process` calls
    /// `UDPReaskForDownload` from its `DS_ONQUEUE` case alone. A failed source
    /// has no queue entry to keep, and is retried over TCP on its own timer.
    /// One we are dialling counts, for a dial that waits so long for a
    /// connection slot that our place would lapse meanwhile.
    ///
    /// Not gated on `udp_port`: rows from server answers, source exchange and
    /// A4AF are created without one, and the port the peer's Hello carried is
    /// recorded in the `SourceManager`, where the caller looks it up.
    pub fn needs_udp_reask(&self) -> bool {
        if self.ip.is_unspecified() {
            return false;
        }
        // Gate on the most recent ask of EITHER kind so we neither spam UDP
        // reasks nor reask right after a TCP ask, while keeping the TCP
        // reconnect gate (`can_try_tcp_at`) keyed only on `last_asked`.
        let last = self.last_asked.max(self.last_udp_reask);
        let elapsed = last.elapsed().as_secs();
        let threshold = (FILEREASKTIME_SECS - 120).max(0) as u64;
        self.holds_queue_place() && elapsed >= threshold
    }
}

/// Persistent source list for a single file download.
/// Mirrors eMule's `CPartFile::srclist`.
#[derive(Debug)]
pub struct PerFileSourceList {
    pub file_hash: [u8; 16],
    pub sources: Vec<DownloadSourceEntry>,
    /// The user's Max sources per file (eMule `GetMaxSources()`).
    max_sources: usize,
    /// The parts each source said it has when we connected to it, by the
    /// address it was connected at. Apart from the rows because a connected
    /// source need not have one. Read by [`Self::known_parts`] alone.
    reported_parts: HashMap<(Ipv4Addr, u16), Vec<bool>>,
}

impl PerFileSourceList {
    pub fn new(file_hash: [u8; 16], max_sources: usize) -> Self {
        Self {
            file_hash,
            sources: Vec::new(),
            max_sources,
            reported_parts: HashMap::new(),
        }
    }

    /// Keep the parts a connected source said it has.
    pub fn note_reported_parts(&mut self, ip: Ipv4Addr, port: u16, parts: Vec<bool>) {
        if self.reported_parts.len() < self.max_sources || self.reported_parts.contains_key(&(ip, port)) {
            self.reported_parts.insert((ip, port), parts);
        }
    }

    /// A source whose session failed no longer counts for what it has.
    pub fn forget_reported_parts(&mut self, ip: Ipv4Addr, port: u16) {
        self.reported_parts.remove(&(ip, port));
    }

    /// The parts of every source that has said which it has, one entry each,
    /// whether it said so on connecting or in answer to a UDP reask. A source
    /// that did both has the parts of either: it only ever gains them.
    pub fn known_parts(&self) -> Vec<Vec<bool>> {
        let mut known: Vec<Vec<bool>> = self.sources.iter().map(|s| s.available_parts.clone()).collect();
        for (&(ip, port), parts) in &self.reported_parts {
            let Some(row) = self.resolve_idx(ip, port, None) else {
                known.push(parts.clone());
                continue;
            };
            let merged = &mut known[row];
            if merged.len() < parts.len() {
                merged.resize(parts.len(), false);
            }
            for (has, &reported) in merged.iter_mut().zip(parts) {
                *has |= reported;
            }
        }
        known.retain(|parts| !parts.is_empty());
        known
    }

    /// Apply a changed Max sources per file. A lowered cap drops at once the
    /// rows a newcomer could evict; the rest leave as they fail or finish.
    pub fn set_max_sources(&mut self, max_sources: usize) {
        self.max_sources = max_sources;
        while self.sources.len() > self.max_sources {
            match self.evictable_parked_index() {
                Some(idx) => {
                    self.sources.remove(idx);
                }
                None => break,
            }
        }
    }

    pub fn has_source(&self, ip: Ipv4Addr, tcp_port: u16) -> bool {
        self.sources
            .iter()
            .any(|s| s.ip == ip && s.tcp_port == tcp_port)
    }

    /// Relocate an identified peer to a fresh dial endpoint and reset
    /// failure/cooldown state so active downloads can re-try promptly.
    /// Returns true when this peer was already listed (so callers can inject).
    pub fn relocate_user_hash(
        &mut self,
        user_hash: [u8; 16],
        new_ip: Ipv4Addr,
        new_port: u16,
    ) -> bool {
        if user_hash == [0u8; 16] || new_port == 0 || new_ip.is_unspecified() {
            return false;
        }
        // Moved before `add_source_with_identity` merges the endpoint: that
        // keeps a row it is talking to, or asked recently, where it is, but
        // this address comes from the peer's own session rather than from one
        // of two rival source reports.
        let Some(existing) = self
            .sources
            .iter_mut()
            .find(|s| s.source_user_hash == Some(user_hash))
        else {
            return false;
        };
        {
            // Only clear the brakes when the endpoint actually moved.
            //
            // Resetting `state`, `fail_count` and the reask timer is right for a
            // peer that genuinely relocated: the old address's failures say
            // nothing about the new one. Doing it unconditionally meant every
            // repeat friend hello or session reconnect for a peer already at
            // this address removed every limit on how fast we re-dial it —
            // `New` short-circuits `can_try_tcp`, `arm_callback_reask`
            // back-dates `last_asked` past FILEREASKTIME, and the caller goes on
            // to delete that endpoint's dead-source entries. That is the same
            // mechanism that earns a `MIN_REQUESTTIME` ban from eMule
            // uploaders, reached by a different path than the reask floor.
            let moved = existing.ip != new_ip || existing.tcp_port != new_port;
            existing.ip = new_ip;
            existing.tcp_port = new_port;
            if moved {
                existing.state = DownloadSourceState::New;
                existing.called_back = false;
                existing.session_port = None;
                existing.spare_buddy = None;
                existing.fail_count = 0;
                existing.state_changed = Instant::now();
                // Arm an immediate reask so the worker does not wait FILEREASKTIME.
                existing.arm_callback_reask();
            }
        }
        self.add_source_with_identity(new_ip, new_port, 0, Some(user_hash));
        true
    }

    pub fn add_source_full(&mut self, ip: Ipv4Addr, tcp_port: u16, udp_port: u16) -> bool {
        self.add_source_with_identity(ip, tcp_port, udp_port, None)
    }

    /// Record the UDP port of the row at `ip:tcp_port`, when there is one to
    /// record. `apply_udp_reask_ack` finds the row by it.
    pub fn learn_udp_port(&mut self, ip: Ipv4Addr, tcp_port: u16, udp_port: u16) {
        if udp_port == 0 || ip.is_unspecified() {
            return;
        }
        if let Some(s) = self.find_mut(ip, tcp_port, None) {
            s.udp_port = udp_port;
        }
    }

    /// The KAD buddy to send a reask for the row at `ip:tcp_port` through, as
    /// `(ip, UDP port, buddy id as KAD carries it)`. `None` for a row with no
    /// such buddy, or for a peer not known to be firewalled: eMule relays only
    /// to a LowID client, and a buddy can be left over from when it was one, or
    /// come from a record somebody else made.
    pub fn kad_reask_buddy(&self, ip: Ipv4Addr, tcp_port: u16) -> Option<(Ipv4Addr, u16, [u8; 16])> {
        let s = self.find(ip, tcp_port, None)?;
        if !s.called_back || s.callback_ember_buddy_noise.is_some() {
            return None;
        }
        let port = s.callback_buddy_port.filter(|port| *port != 0)?;
        Some((s.callback_buddy_ip?, port, s.callback_buddy_hash?))
    }

    /// Whether the row at `ip:tcp_port` is a peer known to be firewalled.
    pub fn is_called_back_at(&self, ip: Ipv4Addr, tcp_port: u16) -> bool {
        self.find(ip, tcp_port, None).is_some_and(|s| s.called_back)
    }

    /// Whether we are receiving data from the peer with `user_hash`, or from the
    /// one at `ip` where either hash is unknown.
    pub fn is_downloading_from(&self, user_hash: Option<[u8; 16]>, ip: Ipv4Addr) -> bool {
        self.sources.iter().any(|s| {
            matches!(s.state, DownloadSourceState::Downloading)
                && match (s.source_user_hash, user_hash) {
                    (Some(a), Some(b)) => a == b,
                    _ => s.ip == ip,
                }
        })
    }

    /// A worker took a connection the peer with `user_hash` made to us from
    /// `ip:session_port`. Ties it to the row we asked a buddy to call that peer
    /// for, as eMule keeps buddy, UDP port and queue state in one client: what
    /// the worker reports under the connection's port then lands on that row,
    /// which it did not know, and our place in the peer's queue is kept.
    ///
    /// Only the row at the address the peer came from. A record naming someone
    /// else's user hash is filed under another one, and its buddy must not
    /// become that peer's. A peer that turns out reachable is no longer taken
    /// for firewalled.
    ///
    /// With `session_live` the worker still has an earlier connection to the
    /// peer and will drop this one, so the row stays with the earlier port.
    pub fn note_called_back(
        &mut self,
        user_hash: [u8; 16],
        ip: Ipv4Addr,
        session_port: u16,
        udp_port: u16,
        firewalled: bool,
        session_live: bool,
    ) {
        if user_hash == [0u8; 16] || ip.is_unspecified() || session_port == 0 {
            return;
        }
        let Some(s) = self
            .sources
            .iter_mut()
            .find(|s| s.ip == ip && s.source_user_hash == Some(user_hash))
        else {
            return;
        };
        if !firewalled {
            s.called_back = false;
            s.session_port = None;
            s.spare_buddy = None;
            return;
        }
        if !s.has_callback_route() || !(s.called_back || s.callback_reasks_sent > 0) {
            return;
        }
        s.called_back = true;
        if !session_live {
            s.session_port = Some(session_port);
        }
        // The requests sent stay counted: a connection we had no use for must
        // not buy another run of them.
        if udp_port != 0 {
            s.udp_port = udp_port;
        }
    }

    /// [`Self::note_called_back`] where the connection went to another download,
    /// whose place at the peer it is for. This one is left as when its own
    /// worker took such a connection and asked nothing over it: due another run
    /// of requests in a minute, not once the one just answered runs out.
    pub fn note_called_back_for_another(
        &mut self,
        user_hash: [u8; 16],
        ip: Ipv4Addr,
        session_port: u16,
        udp_port: u16,
        firewalled: bool,
    ) {
        self.note_called_back(user_hash, ip, session_port, udp_port, firewalled, true);
        let waiting = self.sources.iter().find(|s| {
            s.ip == ip
                && s.source_user_hash == Some(user_hash)
                && s.called_back
                && matches!(s.state, DownloadSourceState::WaitCallbackKad)
        });
        if let Some(port) = waiting.map(|s| s.tcp_port) {
            self.set_connecting(ip, port, None);
            self.set_not_asked(ip, port, None);
        }
    }

    /// Put the firewalled peers that are due a reask back to waiting for a
    /// callback, where any other peer would be dialled: no reask went to them
    /// through the buddy, or none was answered. Each gets the usual run of
    /// requests ([`MAX_CALLBACK_REASKS`]) once per reask interval, and one that
    /// lets [`RETIRE_FAIL_COUNT`] of those pass is given up as a failed dial is.
    ///
    /// Half a run without an answer moves the rest of it to the spare buddy, if
    /// a record named one: the peer may have changed buddies. The old one
    /// becomes the spare, so a made-up record costs it half a run at most.
    ///
    /// One that has never called back moves to its spare route halfway too, once.
    ///
    /// Leaves alone a peer `has_session` finds connected, whatever its row says.
    pub fn recall_firewalled(&mut self, has_session: impl Fn(Option<[u8; 16]>, Ipv4Addr) -> bool) {
        const HALF_RUN_SECS: u64 = KAD_CALLBACK_REASK_SECS as u64 * (MAX_CALLBACK_REASKS as u64 / 2);
        for s in self.sources.iter_mut().filter(|s| {
            // By the clock, not by the requests sent: none go to a buddy that
            // is gone. The last one gets its time to be answered.
            !s.called_back
                && matches!(s.state, DownloadSourceState::WaitCallbackKad)
                && !s.callback_route_exhausted()
                && s.state_changed.elapsed().as_secs() >= HALF_RUN_SECS
                && s.last_asked.elapsed().as_secs() >= KAD_CALLBACK_REASK_SECS as u64
        }) {
            if let Some(spare) = s.spare_buddy.take() {
                s.set_buddy(spare);
            }
        }
        for s in self.sources.iter_mut().filter(|s| s.called_back) {
            if has_session(s.source_user_hash, s.ip) {
                continue;
            }
            match s.state {
                DownloadSourceState::WaitCallbackKad if !s.callback_route_exhausted() => {
                    if s.state_changed.elapsed().as_secs() >= HALF_RUN_SECS
                        && s.last_asked.elapsed().as_secs() >= KAD_CALLBACK_REASK_SECS as u64
                    {
                        if let Some(spare) = s.spare_buddy.take() {
                            s.spare_buddy = Some(s.buddy());
                            s.set_buddy(spare);
                            s.state_changed = Instant::now();
                        }
                    }
                    continue;
                }
                DownloadSourceState::WaitCallbackKad => {
                    if s.last_asked.elapsed().as_secs() < FILEREASKTIME_SECS as u64 {
                        continue;
                    }
                    s.fail_count = s.fail_count.saturating_add(1);
                    if s.fail_count >= RETIRE_FAIL_COUNT {
                        s.state = DownloadSourceState::Failed;
                    }
                }
                // Possibly a live session's, which ends them itself.
                DownloadSourceState::Connecting | DownloadSourceState::Downloading => continue,
                _ if s.time_until_reask() > 0 => continue,
                // The session's port stays: one still open may yet report.
                _ => s.state = DownloadSourceState::WaitCallbackKad,
            }
            s.callback_reasks_sent = 0;
            s.state_changed = Instant::now();
        }
    }

    /// Register a KAD callback source. Firewalled type 3/5 publishes omit
    /// `TAG_SOURCEIP`, so deduplicate by publisher user hash when present —
    /// then fall back to IP:port so the same peer reported by both KAD and
    /// the connected server (KAD with hash, server without) doesn't get
    /// double-inserted as two separate rows.
    pub fn add_source_with_identity(
        &mut self,
        ip: Ipv4Addr,
        tcp_port: u16,
        udp_port: u16,
        user_hash: Option<[u8; 16]>,
    ) -> bool {
        let uh_opt = user_hash.filter(|h| *h != [0u8; 16]);

        // Dedup by user hash first (catches type 3/5 publishes that omit
        // TAG_SOURCEIP — user hash is the only stable identity).
        if let Some(uh) = uh_opt {
            if let Some(idx) = self
                .sources
                .iter()
                .position(|s| s.source_user_hash == Some(uh))
            {
                {
                    let existing = &mut self.sources[idx];
                    if udp_port > 0 {
                        existing.udp_port = udp_port;
                    }
                    // HighID peers often change listen port across relaunch.
                    // When we already know who they are, move the dial target
                    // instead of freezing on the stale IP:port.
                    //
                    // A row we are talking to at its current address stays
                    // there, and a moved row is only made `New` (dialable at
                    // once) when we last asked the peer at least
                    // `MIN_REQUESTTIME` ago. That limit is on the peer's user
                    // hash, not its address, so two reports alternating
                    // between two addresses must not buy a redial each.
                    let moved = !ip.is_unspecified()
                        && (existing.ip.is_unspecified()
                            || existing.ip != ip
                            || existing.tcp_port != tcp_port);
                    let relocate = moved
                        && (existing.ip.is_unspecified()
                            || !callback_park_would_interrupt(&existing.state));
                    if relocate {
                        // A placeholder was never dialled anywhere, and a row
                        // only gets `last_asked` stamped at creation, so its
                        // clock says nothing about having asked the peer.
                        let placeholder = existing.ip.is_unspecified();
                        existing.ip = ip;
                        existing.tcp_port = tcp_port;
                        // Someone else reported this address: it is no longer
                        // only the claim a firewalled record made.
                        existing.callback_addr_unverified_claim = false;
                        existing.called_back = false;
                        existing.session_port = None;
                        existing.spare_buddy = None;
                        let asked_recently = existing.last_asked.elapsed().as_secs()
                            < MIN_REQUESTTIME_SECS as u64;
                        // A ban follows the user hash, and a friend connect
                        // ends on its own clock; neither is the address's.
                        let keeps_state = matches!(
                            existing.state,
                            DownloadSourceState::Banned | DownloadSourceState::FriendConnect
                        );
                        if !keeps_state
                            && (placeholder
                                || matches!(existing.state, DownloadSourceState::New)
                                || !asked_recently)
                        {
                            existing.state = DownloadSourceState::New;
                            existing.fail_count = 0;
                            existing.state_changed = Instant::now();
                        } else if matches!(
                            existing.state,
                            DownloadSourceState::WaitCallbackKad
                                | DownloadSourceState::LowToLowIp
                                | DownloadSourceState::EmberRelay
                        ) {
                            // Parked for the old route, which the new address
                            // does not need; `Failed` keeps the ask floor.
                            existing.state = DownloadSourceState::Failed;
                            existing.state_changed = Instant::now();
                        }
                    }
                }
                // Relocating onto an endpoint another row already holds left two
                // rows on one `(ip, tcp_port)`, because this branch returns
                // before the IP:port dedup below can merge them. `resolve_idx`
                // and `find_mut` both resolve a specified IP with `position` —
                // always the FIRST match — so the loser became unreachable by
                // every mutator: no state transition, no cooldown, no
                // `fail_count`, and therefore invisible to `purge_dead_sources`
                // too. Left in `New` by the relocation above it also reported
                // `time_until_reask() == 0` forever, so it was re-offered on
                // every pass and the address appeared twice in the dial list.
                if !ip.is_unspecified()
                    && self.sources[idx].ip == ip
                    && self.sources[idx].tcp_port == tcp_port
                {
                    if let Some(dup) = self
                        .sources
                        .iter()
                        .position(|s| s.ip == ip && s.tcp_port == tcp_port)
                        .filter(|&d| d != idx)
                    {
                        let (dup_udp, dup_hash) = {
                            let d = &self.sources[dup];
                            (d.udp_port, d.source_user_hash)
                        };
                        {
                            let keep = &mut self.sources[idx];
                            if keep.udp_port == 0 && dup_udp > 0 {
                                keep.udp_port = dup_udp;
                            }
                            if keep.source_user_hash.is_none() {
                                keep.source_user_hash = dup_hash;
                            }
                        }
                        self.sources.remove(dup);
                    }
                }
                return false;
            }
        }

        // Dedup by IP:port (only meaningful when IP is specified). Backfills
        // `source_user_hash` if we previously learned the peer without one.
        if !ip.is_unspecified() {
            if let Some(existing) = self
                .sources
                .iter_mut()
                .find(|s| s.ip == ip && s.tcp_port == tcp_port)
            {
                if udp_port > 0 {
                    existing.udp_port = udp_port;
                }
                if let Some(uh) = uh_opt {
                    if existing.source_user_hash.is_none() {
                        existing.source_user_hash = Some(uh);
                    }
                }
                return false;
            }
        }

        // Only a genuinely NEW peer is subject to the capacity cap; the dedup
        // branches above (which enrich an existing row's udp_port / IP / user
        // hash and return early) must run even at capacity, otherwise a full
        // list would freeze existing rows out of learning their identity.
        //
        // At capacity, make room by dropping a row that can never produce
        // bytes instead of refusing the newcomer. A plain refusal sealed the
        // list permanently: the only removal path is `purge_dead_sources`,
        // which keys on `fail_count > 8`, and the indefinite parks
        // (`LowToLowIp`, `EmberRelay`, and `WaitCallbackKad` on an unverified
        // publisher claim) are never dialed, so they never accumulate a single
        // failure. Ember DHT / EPX firewalled records create exactly those
        // rows and cost the publisher nothing, so a list full of them sealed a
        // file's source list for the rest of the session and every genuinely
        // dialable peer discovered afterwards was silently dropped.
        // `purge_dead_sources` also only runs for *pending* downloads, so an
        // active one never prunes at all.
        if self.sources.len() >= self.max_sources {
            match self.evictable_parked_index() {
                Some(idx) => {
                    self.sources.remove(idx);
                }
                None => return false,
            }
        }
        let mut entry = DownloadSourceEntry::new(ip, tcp_port);
        entry.udp_port = udp_port;
        entry.source_user_hash = uh_opt;
        self.sources.push(entry);
        true
    }

    /// Add a source another Ember user listed, if there is room for more of
    /// those: a quarter of the list for ones not tried yet, half in all, a few
    /// ports to an address. Past that, and in a full list, only in place of
    /// another that did not answer.
    /// Returns whether it is new.
    pub fn add_hearsay_source(&mut self, ip: Ipv4Addr, tcp_port: u16, udp_port: u16) -> bool {
        const MAX_PORTS_PER_IP: usize = 3;
        if self.has_source(ip, tcp_port) {
            return false;
        }
        // One put off for want of a free part is `Failed` too, but never tried.
        let failed = |s: &DownloadSourceEntry| {
            s.hearsay && s.fail_count > 0 && matches!(s.state, DownloadSourceState::Failed)
        };
        let hearsay = self.sources.iter().filter(|s| s.hearsay).count();
        let untried = self.sources.iter().filter(|s| s.hearsay && !failed(s)).count();
        let ports = self.sources.iter().filter(|s| s.hearsay && s.ip == ip).count();
        if untried >= (self.max_sources / 4).max(1) || ports >= MAX_PORTS_PER_IP {
            return false;
        }
        if hearsay >= (self.max_sources / 2).max(1) || self.sources.len() >= self.max_sources {
            let oldest = self
                .sources
                .iter()
                .enumerate()
                .filter(|(_, s)| failed(s))
                .min_by_key(|(_, s)| s.state_changed)
                .map(|(i, _)| i);
            match oldest {
                Some(idx) => self.sources.remove(idx),
                None => return false,
            };
        }
        if !self.add_source_full(ip, tcp_port, udp_port) {
            return false;
        }
        if let Some(s) = self.find_mut(ip, tcp_port, None) {
            s.hearsay = true;
            s.via_ember = true;
        }
        true
    }

    /// Note that the source at `(ip, port)`, just added, came through Ember. For
    /// firewalled ones, which the registry has no record of.
    pub fn mark_via_ember(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            s.via_ember = true;
        }
    }

    /// How many of the sources came to us through Ember: from another user's
    /// list, or `found` by our own lookups.
    pub fn count_via_ember(&self, found: impl Fn(Ipv4Addr, u16) -> bool) -> u32 {
        self.sources.iter().filter(|s| s.via_ember || found(s.ip, s.tcp_port)).count() as u32
    }

    /// Where the source at `(ip, port)` comes among those we tell others of, if
    /// it is one. A change of it changes what we share.
    pub fn share_rank(&self, ip: Ipv4Addr, port: u16) -> Option<u8> {
        self.find(ip, port, None).and_then(|s| s.share_rank())
    }

    /// Another network than EPX lists this source, as one that can be dialled.
    ///
    /// It is no longer only what somebody told us. And one we had set aside on
    /// a firewalled record's word goes back to be dialled: that park never
    /// comes due, so a source with an out-of-date record, or one made up about
    /// it, stayed unused for as long as the download ran. Returns whether that
    /// makes it one to tell others of.
    pub fn note_listed_reachable(&mut self, ip: Ipv4Addr, tcp_port: u16) -> bool {
        let Some(s) = self
            .sources
            .iter_mut()
            .find(|s| s.ip == ip && s.tcp_port == tcp_port && !ip.is_unspecified())
        else {
            return false;
        };
        let shared = s.share_rank().is_some();
        s.hearsay = false;
        if s.callback_addr_unverified_claim
            && !s.called_back
            && matches!(s.state, DownloadSourceState::LowToLowIp)
        {
            s.callback_addr_unverified_claim = false;
            s.state = DownloadSourceState::New;
            s.state_changed = Instant::now();
        }
        !shared && s.share_rank().is_some()
    }

    /// The sources worth telling another Ember user of, best first.
    ///
    /// Not the ones that failed or turned us away, nor any we know only from
    /// somebody's word: passed on, a made-up address would travel for ever.
    /// Nor firewalled ones: a list has no room to say how to reach them, and an
    /// address marked firewalled only got the source set aside.
    pub fn sources_to_share(&self) -> Vec<&DownloadSourceEntry> {
        let mut share: Vec<(u8, &DownloadSourceEntry)> =
            self.sources.iter().filter_map(|s| s.share_rank().map(|rank| (rank, s))).collect();
        share.sort_by_key(|(rank, _)| *rank);
        share.into_iter().map(|(_, s)| s).collect()
    }

    /// Index of a row worth evicting to admit a new source at capacity, or
    /// `None` when every row is still potentially useful.
    ///
    /// Prefers, in order: a permanently parked row that can never be dialed
    /// (an unverified publisher claim, a LowID↔LowID or relay park), then a
    /// row that has failed repeatedly. Within a tier the least-recently-seen
    /// row goes first. A row that is connecting, transferring, on a peer's
    /// queue, or awaiting a callback it might still receive is never chosen —
    /// so a newcomer cannot displace a source that is about to deliver bytes.
    fn evictable_parked_index(&self) -> Option<usize> {
        // Tier 0: parked with no route that can ever open.
        let permanently_parked = |s: &DownloadSourceEntry| match &s.state {
            DownloadSourceState::LowToLowIp | DownloadSourceState::EmberRelay => true,
            DownloadSourceState::WaitCallbackKad => s.callback_addr_unverified_claim,
            _ => false,
        };
        self.sources
            .iter()
            .enumerate()
            .filter(|(_, s)| permanently_parked(s))
            .min_by_key(|(_, s)| s.state_changed)
            .map(|(i, _)| i)
            // Tier 1: one somebody only told us of, that has not answered. A
            // list of made-up addresses is otherwise full of rows too new to
            // have failed enough for the next tier.
            .or_else(|| {
                self.sources
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| {
                        // A worker about to dial it would find no row for the
                        // answer.
                        s.hearsay
                            && !s.recently_handed_over()
                            && matches!(s.state, DownloadSourceState::New | DownloadSourceState::Failed)
                    })
                    .min_by_key(|(_, s)| s.state_changed)
                    .map(|(i, _)| i)
            })
            // Tier 2: nothing of either, so fall back to the
            // worst-performing row — but only one that has actually earned it.
            .or_else(|| {
                // The live states are excluded by state, not left to the
                // count: one Permanent failure adds 4 and a queue rank takes
                // back only 1, and a redial keeps the count, so a row near the
                // front of a peer's queue, or connecting, still qualified.
                let live = |s: &DownloadSourceEntry| {
                    matches!(
                        s.state,
                        DownloadSourceState::Connecting
                            | DownloadSourceState::OnQueue { .. }
                            | DownloadSourceState::Downloading
                            | DownloadSourceState::WaitCallbackKad
                            | DownloadSourceState::FriendConnect
                    )
                };
                self.sources
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.fail_count >= 3 && !live(s))
                    .max_by_key(|(_, s)| s.fail_count)
                    .map(|(i, _)| i)
            })
    }

    /// Mark a source as having started a connection attempt.
    ///
    /// `user_hash`, here and on every mutator below that takes it, is only
    /// consulted when `ip` is unspecified (see [`Self::resolve_idx`]) —
    /// callers that always have a real IP (the overwhelming majority) can
    /// pass `None` with no change in behaviour.
    pub fn set_connecting(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            s.dialled_from_queue = s.holds_queue_place();
            if matches!(s.state, DownloadSourceState::OnQueue { .. }) {
                s.asked_before_dial = Some(s.last_asked);
            } else if !s.dialled_from_queue {
                s.asked_before_dial = None;
            }
            s.handed_over_at = None;
            s.state = DownloadSourceState::Connecting;
            s.last_asked = Instant::now();
            s.state_changed = Instant::now();
        }
    }

    /// Hold a source just handed to a running worker, so rediscovery does not
    /// hand it over again before the worker dials it or lets it go.
    ///
    /// Unlike [`Self::set_connecting`] this does not stamp `last_asked`: the
    /// worker may never dial it, and a row reset from `Connecting` would then
    /// sit out a whole reask interval without having been asked. A row never
    /// asked at all is armed instead, since its creation stamp is not an ask.
    ///
    /// A row in the peer's queue stays there until the worker reports that it
    /// is dialling. Moved out on the hand-over, it was no longer recognised
    /// when the peer connected to grant the slot, nor reasked over UDP, for as
    /// long as the worker took to get to it.
    pub fn claim_for_inject(&mut self, ip: Ipv4Addr, port: u16) {
        if let Some(s) = self.find_mut(ip, port, None) {
            s.handed_over_at = Some(Instant::now());
            if s.holds_queue_place() {
                return;
            }
            s.dialled_from_queue = false;
            if matches!(s.state, DownloadSourceState::New) {
                s.last_asked = Instant::now()
                    .checked_sub(Duration::from_secs(FILEREASKTIME_SECS as u64 + 1))
                    .unwrap_or(s.last_asked);
            }
            s.state = DownloadSourceState::Connecting;
            s.state_changed = Instant::now();
        }
    }

    /// Mark a source as queued (received OP_QUEUERANKING).
    pub fn set_on_queue(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        rank: Option<u32>,
        user_hash: Option<[u8; 16]>,
    ) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            // Rotated out of its slot: the uploader queues us anew and counts
            // the hour it keeps us from now (`AddClientToQueue`), not from when
            // the session began.
            if matches!(s.state, DownloadSourceState::Downloading) {
                s.last_asked = Instant::now();
            }
            s.state = DownloadSourceState::OnQueue { rank };
            s.state_changed = Instant::now();
            s.fail_count = s.fail_count.saturating_sub(1);
            s.hearsay = false;
        }
    }

    /// A session that moved data has ended. The uploader has put us back in
    /// its queue (`OP_OUTOFPARTREQS`) or we ended it, so the source waits out
    /// a normal reask from now. Left `Downloading`, the stuck-task watchdog
    /// read it as due the moment the session closed and it was redialed.
    pub fn set_transfer_ended(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            let now = Instant::now();
            s.state = DownloadSourceState::OnQueue { rank: None };
            s.state_changed = now;
            s.last_asked = now;
            s.fail_count = 0;
        }
    }

    /// Mark a source as actively transferring.
    pub fn set_downloading(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            s.state = DownloadSourceState::Downloading;
            s.state_changed = Instant::now();
            s.fail_count = 0;
            s.hearsay = false;
        }
    }

    /// Record a weighted failure for a source. Queue progress and successful
    /// transfers will decay this score over time.
    pub fn set_failed_with_penalty(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        penalty: u32,
        user_hash: Option<[u8; 16]>,
    ) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            s.state = DownloadSourceState::Failed;
            s.state_changed = Instant::now();
            s.fail_count = s.fail_count.saturating_add(penalty.max(1));
        }
    }

    /// Clear Connecting/Downloading after a duplicate-route skip without
    /// bumping `fail_count` (another live source task owns this peer).
    pub fn clear_duplicate_route(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        const DUPLICATE_ROUTE_REASK_SECS: u64 = 60;
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            // Our place in its queue is untouched by a dial we did not make.
            if s.holds_queue_place() {
                if matches!(s.state, DownloadSourceState::Connecting) {
                    s.state = DownloadSourceState::OnQueue { rank: None };
                    s.state_changed = Instant::now();
                }
                return;
            }
            if matches!(
                s.state,
                DownloadSourceState::Connecting | DownloadSourceState::Downloading
            ) {
                s.state = DownloadSourceState::Failed;
                s.state_changed = Instant::now();
                // Arm a short retry, exactly as `set_parts_busy` does. This is
                // a local scheduling collision — another live task already owns
                // this peer — which is why no `fail_count` is charged. Leaving
                // `last_asked` at the value `set_connecting` just wrote also
                // benched a blameless peer for a full 29-minute FILEREASKTIME,
                // even when the route that won dropped a second later.
                s.last_asked = Instant::now()
                    .checked_sub(Duration::from_secs(
                        (FILEREASKTIME_SECS as u64).saturating_sub(DUPLICATE_ROUTE_REASK_SECS),
                    ))
                    .unwrap_or_else(Instant::now);
            }
        }
    }

    /// [`Self::clear_duplicate_route`] for a dial that ended before it asked
    /// the peer anything. A queued row goes back to when it was last asked:
    /// timed from the dial, its next ask came near an hour after the last, when
    /// eMule forgets a waiter. Not sooner than a minute from now, though, as
    /// whatever ended the dial may still stand.
    pub fn set_not_asked(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        const NOT_ASKED_REDIAL_SECS: u64 = 60;
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            if let (true, Some(asked)) = (s.holds_queue_place(), s.asked_before_dial.take()) {
                let in_a_minute = Instant::now()
                    .checked_sub(Duration::from_secs(FILEREASKTIME_SECS as u64 - NOT_ASKED_REDIAL_SECS));
                s.last_asked = in_a_minute.map_or(asked, |at| asked.max(at));
            }
        }
        self.clear_duplicate_route(ip, port, user_hash);
    }

    /// Mark a source as having no needed parts.
    pub fn set_none_needed_parts(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            s.state = DownloadSourceState::NoneNeededParts;
            s.state_changed = Instant::now();
            s.fail_count = s.fail_count.saturating_sub(1);
            s.hearsay = false;
        }
    }

    /// Soft-drop when the multi-source worker is not dialling a source it was
    /// handed: it could not assign a part yet (all parts in-progress/done), or
    /// may not ask the peer yet. Keeps the peer in the list but makes it
    /// eligible for re-inject after ~60s — not a peer fault, so no fail_count.
    ///
    /// Only for a row handed over, or never asked. Any other keeps its state
    /// and its timer: a task is on it, or it has settled since.
    pub fn set_parts_busy(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        const PARTS_BUSY_REASK_SECS: u64 = 60;
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            if s.handed_over_at.is_none() && !matches!(s.state, DownloadSourceState::New) {
                return;
            }
            // Its place in the peer's queue is untouched too. Offered again
            // once the hand-over lapses.
            if s.holds_queue_place() {
                if matches!(s.state, DownloadSourceState::Connecting) {
                    s.state = DownloadSourceState::OnQueue { rank: None };
                    s.state_changed = Instant::now();
                }
                s.handed_over_at = Some(Instant::now());
                return;
            }
            s.handed_over_at = None;
            s.state = DownloadSourceState::Failed;
            s.state_changed = Instant::now();
            // Arm so `time_until_reask` returns ~PARTS_BUSY_REASK_SECS, not
            // a full FILEREASKTIME wait from a stale `last_asked`.
            s.last_asked = Instant::now()
                .checked_sub(Duration::from_secs(
                    (FILEREASKTIME_SECS as u64).saturating_sub(PARTS_BUSY_REASK_SECS),
                ))
                .unwrap_or_else(Instant::now);
        }
    }

    /// True when a rediscovered peer should be re-injected into the active
    /// worker (PFS already knows it, but the worker may have soft-dropped it).
    pub fn is_eligible_for_reinject(&self, ip: Ipv4Addr, tcp_port: u16) -> bool {
        self.sources
            .iter()
            .find(|s| s.ip == ip && s.tcp_port == tcp_port)
            .is_some_and(|s| s.time_until_reask() == 0 && !s.called_back && !s.recently_handed_over())
    }

    /// Snapshot of dialable HighID sources for seeding a new worker (pause→resume).
    ///
    /// Callback / LowID / relay / friend-connect / banned rows stay out:
    /// their declared address is not a HighID we can TCP-dial.
    ///
    /// Ordered the way the drawer lists them — sources we were downloading
    /// from or queued on first (best known queue rank first), untried ones
    /// next, ones that had failed or had nothing for us last — because the
    /// worker hands out its connection permits in this order.
    pub fn dialable_sources(&self) -> Vec<(Ipv4Addr, u16, u16)> {
        let mut dialable: Vec<&DownloadSourceEntry> = self
            .sources
            .iter()
            .filter(|s| {
                !s.ip.is_unspecified()
                    && s.tcp_port != 0
                    && !s.blocks_outbound_tcp()
            })
            .collect();
        dialable.sort_by_key(|s| match s.state {
            DownloadSourceState::Downloading => (0, 0),
            DownloadSourceState::OnQueue { rank } => (1, rank.unwrap_or(u32::MAX)),
            DownloadSourceState::New | DownloadSourceState::Connecting => (2, 0),
            DownloadSourceState::Failed
            | DownloadSourceState::TooManyConns
            | DownloadSourceState::NoneNeededParts => (4, 0),
            _ => (3, 0),
        });
        dialable
            .into_iter()
            .map(|s| (s.ip, s.tcp_port, s.udp_port))
            .collect()
    }

    /// Let a starting worker ask the sources that were sending to us when the
    /// download was paused straight away, instead of holding them for their
    /// reask timer. A quick pause and resume would otherwise lose exactly the
    /// peers that were serving us, for up to 29 minutes.
    ///
    /// Bounded to one early ask per source per [`PAUSE_REDIAL_WINDOW_SECS`];
    /// past that a source waits its timer like any other. Every flag is spent
    /// here, used or not, so only the pause just before this start counts.
    pub fn grant_pause_redials(&mut self) {
        let now = Instant::now();
        let due = now
            .checked_sub(Duration::from_secs(FILEREASKTIME_SECS as u64 + 1))
            .unwrap_or(now);
        for s in &mut self.sources {
            if !std::mem::take(&mut s.sending_at_pause) {
                continue;
            }
            let allowed = s.last_pause_redial.is_none_or(|at| {
                now.saturating_duration_since(at).as_secs() >= PAUSE_REDIAL_WINDOW_SECS
            });
            if allowed && matches!(s.state, DownloadSourceState::OnQueue { .. }) {
                s.last_asked = s.last_asked.min(due);
                s.last_pause_redial = Some(now);
            }
        }
    }

    /// The [`Self::dialable_sources`] that are not due a reask yet, each with
    /// its queue rank when we are waiting in its queue (`Some(rank)`), else
    /// `None`. A starting worker leaves these alone until they fall due, as
    /// eMule's `GetTimeUntilReask` does after a resume: asking a peer again
    /// inside its reask window is what eMule uploaders count as aggressive.
    ///
    /// A row still `Connecting` or `Downloading` is never held: its
    /// `time_until_reask` reads "not yet" only because the state says a worker
    /// is on it, and the worker being replaced is that worker (or late events
    /// from it set the state after Pause reset it). The new worker takes it at
    /// once, and [`Self::held_source_due`] would drop it from the hold anyway.
    pub fn held_back_sources(&self) -> HashMap<(Ipv4Addr, u16), Option<Option<u32>>> {
        self.sources
            .iter()
            .filter(|s| {
                !s.ip.is_unspecified()
                    && s.tcp_port != 0
                    && !s.blocks_outbound_tcp()
                    && !matches!(
                        s.state,
                        DownloadSourceState::Connecting | DownloadSourceState::Downloading
                    )
                    && s.time_until_reask() > 0
            })
            .map(|s| {
                let queued = match s.state {
                    DownloadSourceState::OnQueue { rank } => Some(rank),
                    _ => None,
                };
                ((s.ip, s.tcp_port), queued)
            })
            .collect()
    }

    /// For a source [`Self::held_back_sources`] reported: `Some(true)` once it
    /// is due a reask, `Some(false)` while it is not, `None` when it is no
    /// longer one to hold — gone from the list, now undialable, or already
    /// connecting or transferring because something else reached it.
    pub fn held_source_due(&self, ip: Ipv4Addr, tcp_port: u16) -> Option<bool> {
        let s = self.sources.iter().find(|s| s.ip == ip && s.tcp_port == tcp_port)?;
        if s.blocks_outbound_tcp()
            || matches!(
                s.state,
                DownloadSourceState::Connecting | DownloadSourceState::Downloading
            )
        {
            return None;
        }
        Some(s.time_until_reask() == 0)
    }

    /// Record KAD callback buddy metadata and transition to `WaitCallbackKad`.
    /// When `is_new`, arms an immediate first `CallbackReq`; rediscoveries only
    /// update buddy fields without resetting the reask timer. `false` when the
    /// buddy was not taken, or only as the spare, and so is not to be asked now.
    pub fn set_kad_callback_buddy(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        buddy_ip: Ipv4Addr,
        buddy_port: u16,
        buddy_hash: [u8; 16],
        source_user_hash: Option<[u8; 16]>,
        is_new: bool,
    ) -> bool {
        let target_idx = self.resolve_idx(ip, port, source_user_hash);
        if let Some(idx) = target_idx {
            let s = &mut self.sources[idx];
            // One without an address was matched on the user hash alone, which
            // anybody can put in a record. It may not touch a peer whose
            // address we know.
            if ip.is_unspecified() && !s.ip.is_unspecified() {
                return false;
            }
            if s.called_back {
                let buddy = CallbackBuddy {
                    ip: Some(buddy_ip),
                    port: Some(buddy_port),
                    hash: Some(buddy_hash),
                    ..CallbackBuddy::default()
                };
                return s.note_record_buddy(ip, port, source_user_hash, buddy);
            }
            s.callback_buddy_ip = Some(buddy_ip);
            s.callback_buddy_port = Some(buddy_port);
            s.callback_buddy_hash = Some(buddy_hash);
            s.callback_direct = None;
            // The two callback routes share `callback_buddy_ip`/`_port` but
            // carry their own identity, so leaving the Ember fields set here
            // would describe the KAD buddy's address with the Ember buddy's
            // Noise key. `ember_callback_reask_due` would then win the
            // predicate race (`kad_callback_reask_due` requires no Noise key),
            // and every reask opened a handshake that can never complete —
            // while `WaitCallbackKad` kept the row out of the TCP dial pool.
            s.callback_ember_buddy_noise = None;
            s.callback_ember_buddy_id = None;
            s.callback_ember_publisher = None;
            s.callback_ember_token = None;
            s.callback_ember_endorsed_until = None;
            if source_user_hash.is_some() {
                s.source_user_hash = source_user_hash;
            }
            // Same guard, and same reasoning, as `set_ember_callback_buddy`
            // below: a row that is connecting, transferring or queued keeps its
            // state and only has its buddy fields refreshed.
            if !callback_park_would_interrupt(&s.state) {
                s.state = DownloadSourceState::WaitCallbackKad;
                s.state_changed = Instant::now();
            }
            if is_new {
                s.arm_callback_reask();
            }
        }
        target_idx.is_some()
    }

    /// [`Self::set_kad_callback_buddy`] for a peer that is asked to call back
    /// itself. Without a row its place in the peer's queue went unrecorded: the
    /// connection that granted the slot was taken for a stranger's, and the
    /// peer was asked again only when a KAD search next found it.
    pub fn set_direct_callback(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        direct: DirectCallback,
        source_user_hash: Option<[u8; 16]>,
        is_new: bool,
    ) -> bool {
        let Some(s) = self.find_mut(ip, port, source_user_hash) else {
            return false;
        };
        let route = CallbackBuddy { direct: Some(direct), ..CallbackBuddy::default() };
        if s.called_back {
            return s.note_record_buddy(ip, port, source_user_hash, route);
        }
        // One search can return the record of a peer that has a buddy now and an
        // older one from before. The buddy gets its half of the requests first.
        if s.has_callback_route() && !s.buddy().same_route(&route) && !s.callback_route_exhausted() {
            s.spare_buddy = Some(route);
            return false;
        }
        s.set_buddy(route);
        s.spare_buddy = None;
        if source_user_hash.is_some() {
            s.source_user_hash = source_user_hash;
        }
        // One that let a whole run of requests pass gets another when a search
        // finds it again, an hour or more later: it may have been offline. Not
        // held to the reask interval, which a dial made in between restarts.
        let mut ask = is_new;
        if !callback_park_would_interrupt(&s.state) {
            ask |= s.callback_route_exhausted()
                && s.last_asked.elapsed().as_secs() >= DIRECT_CALLBACK_REASK_SECS as u64;
            s.state = DownloadSourceState::WaitCallbackKad;
            s.state_changed = Instant::now();
        }
        if ask {
            s.arm_callback_reask();
        }
        true
    }

    /// Whether the row at `(ip, port)` should be sent an
    /// `OP_DIRECTCALLBACKREQ` now.
    pub fn direct_callback_due(&self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) -> bool {
        self.find(ip, port, user_hash).is_some_and(|s| s.direct_callback_reask_due())
    }

    /// Record Ember callback buddy metadata from a signed firewalled source
    /// record and transition to `WaitCallbackKad` (same parked-until-connect-back
    /// state the KAD path uses).
    #[allow(clippy::too_many_arguments)]
    pub fn set_ember_callback_buddy(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        buddy_ip: Ipv4Addr,
        buddy_port: u16,
        buddy_noise: [u8; 32],
        buddy_node_id: [u8; 16],
        publisher_id: [u8; 16],
        source_user_hash: Option<[u8; 16]>,
        callback_token: Option<[u8; 16]>,
        endorsed_until: i64,
        is_new: bool,
    ) {
        let target_idx = self.resolve_idx(ip, port, source_user_hash);
        if let Some(idx) = target_idx {
            let s = &mut self.sources[idx];
            if s.called_back {
                let buddy = CallbackBuddy {
                    ip: Some(buddy_ip),
                    port: Some(buddy_port),
                    hash: None,
                    direct: None,
                    ember_noise: Some(buddy_noise),
                    ember_id: Some(buddy_node_id).filter(|id| *id != [0u8; 16]),
                    ember_publisher: Some(publisher_id),
                    ember_token: callback_token.filter(|t| *t != [0u8; 16]),
                    ember_endorsed_until: Some(endorsed_until),
                };
                s.note_record_buddy(ip, port, source_user_hash, buddy);
                return;
            }
            s.callback_buddy_ip = Some(buddy_ip);
            s.callback_buddy_port = Some(buddy_port);
            s.callback_ember_buddy_noise = Some(buddy_noise);
            s.callback_ember_buddy_id = Some(buddy_node_id).filter(|id| *id != [0u8; 16]);
            s.callback_ember_publisher = Some(publisher_id);
            s.callback_ember_token = callback_token.filter(|t| *t != [0u8; 16]);
            s.callback_ember_endorsed_until = Some(endorsed_until);
            // Only a row this record *created* has an address with no witness
            // but the publisher's own claim. A pre-existing row got its address
            // from somewhere we could already reach it, so leave the flag clear
            // and let the callback budget hand it back to the dial pool.
            if is_new {
                s.callback_addr_unverified_claim = true;
            }
            // Mirror of `set_kad_callback_buddy`: the buddy address now
            // describes the Ember buddy, so a stale KAD buddy hash on the same
            // row would point the KAD route at the wrong host.
            s.callback_buddy_hash = None;
            s.callback_direct = None;
            if source_user_hash.is_some() {
                s.source_user_hash = source_user_hash;
            }
            // Never park a row that is mid-connection or mid-transfer — same
            // discipline as `clear_friend_connect`. A periodic KAD source
            // search re-reports firewalled records for peers we may already be
            // talking to, and flipping `Downloading` to `WaitCallbackKad`
            // dropped the row out of the dial pool, made `time_until_reask`
            // return `u64::MAX`, and started firing `CallbackReq` at a peer we
            // were connected to — and `reset_active_states` does not cover
            // `WaitCallbackKad`, so the row stayed parked afterwards.
            if !callback_park_would_interrupt(&s.state) {
                s.state = DownloadSourceState::WaitCallbackKad;
                s.state_changed = Instant::now();
            }
            if is_new {
                s.arm_callback_reask();
            }
        }
    }

    /// Record that the row at `(ip, port)` was created from a firewalled
    /// record's claim about its own address; see
    /// [`DownloadSourceEntry::callback_addr_unverified_claim`]. Without it, a
    /// row parked by EPX that a later callback record re-used (`is_new` false)
    /// was handed back to the dial pool once the callbacks ran out.
    pub fn mark_unverified_claim(&mut self, ip: Ipv4Addr, port: u16) {
        if let Some(s) = self.find_mut(ip, port, None) {
            s.callback_addr_unverified_claim = true;
        }
    }

    /// Whether the source at `(ip, port)` has nothing to lose by a try through a
    /// relay: it is set aside, did not answer, or waits for a callback.
    pub fn relay_may_help(&self, ip: Ipv4Addr, port: u16) -> bool {
        self.is_set_aside(ip, port)
            || self.find(ip, port, None).is_some_and(|s| {
                matches!(
                    s.state,
                    DownloadSourceState::Failed
                        | DownloadSourceState::Unreachable
                        | DownloadSourceState::WaitCallbackKad
                )
            })
    }

    /// Whether the row at `(ip, port)` is set aside as one neither side can
    /// dial.
    pub fn is_set_aside(&self, ip: Ipv4Addr, port: u16) -> bool {
        self.find(ip, port, None).is_some_and(|s| {
            matches!(s.state, DownloadSourceState::LowToLowIp | DownloadSourceState::EmberRelay)
        })
    }

    /// Whether the callback route of the row at `(ip, port)` has had all of
    /// its attempts.
    pub fn callback_route_exhausted_at(&self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) -> bool {
        self.find(ip, port, user_hash)
            .is_some_and(|s| s.callback_route_exhausted())
    }

    /// Whether a KAD callback `CallbackReq` should be sent now.
    pub fn callback_reask_due(&self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) -> bool {
        self.find(ip, port, user_hash)
            .map(|s| s.kad_callback_reask_due())
            .unwrap_or(false)
    }

    /// Whether the source at `ip:port` is a firewalled (LowID) peer, judged from
    /// the state its row is parked in.
    ///
    /// Selects the longer dead-source block time, which eMule keys on the
    /// *source's* `HasLowID()` (`DeadSourceList.cpp:121`). Every state here is one
    /// a peer only reaches because it cannot accept an inbound connection: it is
    /// waiting to call us back, or the two of us are both firewalled.
    #[allow(dead_code, reason = "used with `DeadSourceList::add_dead_source`")]
    pub fn source_is_firewalled(
        &self,
        ip: Ipv4Addr,
        port: u16,
        user_hash: Option<[u8; 16]>,
    ) -> bool {
        self.find(ip, port, user_hash).is_some_and(|s| {
            matches!(
                s.state,
                DownloadSourceState::WaitCallbackKad
                    | DownloadSourceState::LowToLowIp
                    | DownloadSourceState::EmberRelay
            ) || s.callback_buddy_ip.is_some()
                || s.callback_direct.is_some()
        })
    }

    /// Make a firewalled row's next callback request due now, for a browse
    /// the user just asked for, as eMule's "View Files" calls a LowID client
    /// back at once (`CUpDownClient::RequestSharedFileList`). Works even when
    /// the peer already queued us (`OnQueue`) and disconnected — the buddy is
    /// still on the row and the sweep sends one callback without disturbing
    /// the queue state, under the same per-buddy rate limit as any other.
    /// `false` when the row has no callback buddy to ask.
    pub fn hurry_callback(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        user_hash: Option<[u8; 16]>,
    ) -> bool {
        let idx = self.resolve_idx(ip, port, user_hash).or_else(|| {
            user_hash.and_then(|h| self.sources.iter().position(|s| s.source_user_hash == Some(h)))
        });
        let Some(s) = idx.map(|i| &mut self.sources[i]) else {
            return false;
        };
        let now = chrono::Utc::now().timestamp();
        let has_kad_buddy = s.callback_buddy_ip.is_some()
            && s.callback_buddy_hash.is_some()
            && s.callback_ember_buddy_noise.is_none();
        let has_ember_buddy = s.callback_buddy_ip.is_some()
            && s.callback_ember_buddy_noise.is_some()
            && s.callback_ember_buddy_id.is_some()
            && s.callback_ember_publisher.is_some()
            && s.callback_ember_token.is_some()
            && s.callback_ember_endorsed_until.is_some_and(|until| until > now);
        if !(has_kad_buddy || has_ember_buddy) {
            return false;
        }
        s.browse_callback_requested = true;
        if matches!(s.state, DownloadSourceState::WaitCallbackKad) {
            let due = Duration::from_secs(KAD_CALLBACK_REASK_SECS as u64);
            if s.last_asked.elapsed() < due {
                s.last_asked = Instant::now().checked_sub(due).unwrap_or(s.last_asked);
            }
        }
        true
    }

    /// Callback requests already sent for this row, so the caller can vary
    /// which candidate buddy port the next one targets.
    pub fn callback_attempts(&self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) -> u32 {
        self.find(ip, port, user_hash)
            .map(|s| s.callback_reasks_sent)
            .unwrap_or(0)
    }

    /// Bump the reask timer after a successful `CallbackReq` send.
    pub fn mark_callback_requested(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        user_hash: Option<[u8; 16]>,
    ) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            let was_browse_only =
                s.browse_callback_requested && !matches!(s.state, DownloadSourceState::WaitCallbackKad);
            s.browse_callback_requested = false;
            if !was_browse_only {
                s.last_asked = Instant::now();
                s.callback_reasks_sent = s.callback_reasks_sent.saturating_add(1);
            }
        }
    }

    /// Both sides are Low-ID; direct connection is impossible.
    ///
    /// Classic ed2k-server (and Source-Exchange) search results carry only
    /// an opaque LowID `client_id` for firewalled peers — never a real
    /// IP — so callers that discover such a source while we ourselves are
    /// also LowID/firewalled (meaning the standard `OP_CALLBACKREQUEST`
    /// relay can't help either, since it just asks the peer to dial an
    /// address that is itself unreachable) register it here with
    /// `ip = Ipv4Addr::UNSPECIFIED` and resolve it back by its ed2k user
    /// hash via `user_hash` rather than leaving it invisible. Because
    /// `add_source_with_identity` and `set_kad_callback_buddy` dedupe
    /// unspecified-IP rows by that same user hash, a later Kad
    /// firewalled-buddy publish for the same peer transparently upgrades
    /// this placeholder to `WaitCallbackKad` and lets the existing Ember
    /// hole-punch/relay broker path take over — rather than the source
    /// permanently sitting as a dead end.
    ///
    /// A row that is connecting, transferring or queued keeps its state, for
    /// the reasons on [`callback_park_would_interrupt`].
    pub fn set_low_to_low(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            if callback_park_would_interrupt(&s.state) {
                return;
            }
            s.state = DownloadSourceState::LowToLowIp;
            s.state_changed = Instant::now();
        }
    }

    /// The broker has run out of ways to reach this source, so it goes back to
    /// the `LowToLowIp` park.
    ///
    /// Only a row still waiting on the relay. One whose buddy was found while the
    /// broker was trying has moved to `WaitCallbackKad`, and parking it here
    /// would end the callback requests that are now its way in, or hand it a
    /// fresh budget of them when the park is released.
    ///
    /// One we knew as reachable goes back to its retries: the park never comes
    /// due, and nothing but our own becoming reachable would end it.
    pub fn set_relay_failed(&mut self, ip: Ipv4Addr, port: u16) {
        if let Some(s) = self.find_mut(ip, port, None) {
            if matches!(s.state, DownloadSourceState::EmberRelay) {
                let was_reachable = !s.callback_addr_unverified_claim
                    && !s.called_back
                    && !s.has_callback_route()
                    && s.fail_count > 0
                    && !s.ip.is_unspecified();
                s.state = if was_reachable {
                    DownloadSourceState::Failed
                } else {
                    DownloadSourceState::LowToLowIp
                };
                s.state_changed = Instant::now();
            }
        }
    }

    /// We can be called back now, so release every `LowToLowIp` park.
    ///
    /// The park never comes due, so otherwise only a fresh report of the peer
    /// ends it, and that can be hours away. A row with a callback buddy goes
    /// back to the callback route with a fresh budget; one with an address we
    /// may dial goes back to `New`. Returns how many moved.
    pub fn release_low_to_low_parks(&mut self) -> usize {
        let mut released = 0;
        for s in &mut self.sources {
            if !matches!(s.state, DownloadSourceState::LowToLowIp) {
                continue;
            }
            if s.has_callback_route() {
                s.state = DownloadSourceState::WaitCallbackKad;
                s.arm_callback_reask();
            } else if !s.ip.is_unspecified() && s.tcp_port != 0 && !s.callback_addr_unverified_claim
            {
                s.state = DownloadSourceState::New;
            } else {
                continue;
            }
            s.state_changed = Instant::now();
            released += 1;
        }
        released
    }

    /// Both sides are Low-ID but Ember relay/hole-punch is being attempted.
    ///
    /// A row in the middle of something keeps its state, as with
    /// [`Self::set_low_to_low`].
    pub fn set_ember_relay(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            if callback_park_would_interrupt(&s.state) {
                return;
            }
            s.state = DownloadSourceState::EmberRelay;
            s.state_changed = Instant::now();
        }
    }

    /// The peer identity recorded for the source at `(ip, port)` on *this*
    /// file, if we know one.
    ///
    /// Scoped deliberately to a single file's live source list. The
    /// `SourceManager`-wide `find_user_hash_by_addr` scans every tracked file
    /// and ignores entry expiry, so an address recycled from a departed peer can
    /// still resolve to that peer's identity — see the reasoning on
    /// `unique_user_hash_for_ip`. This list only holds sources the running
    /// download is actually tracking right now.
    pub fn source_user_hash_at(&self, ip: Ipv4Addr, port: u16) -> Option<[u8; 16]> {
        self.sources
            .iter()
            .find(|s| s.ip == ip && s.tcp_port == port)
            .and_then(|s| s.source_user_hash)
            .filter(|h| *h != [0u8; 16])
    }

    /// This source is a friend we asked to connect back to us over their
    /// friend session (`OP_EMBER_XFER_REQ`).
    pub fn set_friend_connect(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            s.state = DownloadSourceState::FriendConnect;
            s.state_changed = Instant::now();
        }
    }

    /// This source is a friend we have no way to reach, and who has no way to
    /// reach us. Unlike [`Self::set_friend_connect`] nothing is outstanding,
    /// so the source stays eligible for the ordinary reask cadence and will
    /// escalate normally the moment our reachability improves.
    pub fn set_unreachable(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            s.state = DownloadSourceState::Unreachable;
            s.state_changed = Instant::now();
        }
    }

    /// Release a source parked in [`DownloadSourceState::FriendConnect`] back
    /// to ordinary retry, because the friend declined or never dialed.
    /// A no-op for any other state so a source that meanwhile started
    /// transferring (the friend's connect-back landed) is left alone.
    pub fn clear_friend_connect(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            if matches!(s.state, DownloadSourceState::FriendConnect) {
                s.state = DownloadSourceState::Failed;
                s.state_changed = Instant::now();
            }
        }
    }

    /// Sources currently awaiting a friend connect-back, with how long they
    /// have been waiting. Drives the attempt-timeout sweep in the network
    /// loop.
    pub fn friend_connect_sources(&self, now: Instant) -> Vec<(Ipv4Addr, u16, u64)> {
        self.sources
            .iter()
            .filter(|s| matches!(s.state, DownloadSourceState::FriendConnect))
            .map(|s| {
                (
                    s.ip,
                    s.tcp_port,
                    now.saturating_duration_since(s.state_changed).as_secs(),
                )
            })
            .collect()
    }

    /// Remote peer has banned us.
    pub fn set_banned(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            s.state = DownloadSourceState::Banned;
            s.state_changed = Instant::now();
        }
    }

    /// The ban on `ip` was lifted by hand: its rows go back to the ordinary
    /// retry instead of sitting out [`BANNED_PARK_SECS`].
    pub fn release_banned(&mut self, ip: Ipv4Addr) {
        for s in self.sources.iter_mut().filter(|s| s.ip == ip) {
            if matches!(s.state, DownloadSourceState::Banned) {
                s.state = DownloadSourceState::Failed;
                s.state_changed = Instant::now();
            }
        }
    }

    /// Too many concurrent connections; retry later.
    pub fn set_too_many_conns(&mut self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) {
        if let Some(s) = self.find_mut(ip, port, user_hash) {
            s.state = DownloadSourceState::TooManyConns;
            s.state_changed = Instant::now();
        }
    }

    /// Sources ready for a new TCP connection attempt (reask timer expired).
    /// Sorted by quality: queued sources first (by rank), then by fail count
    /// so that reliable sources are tried before repeatedly-failing ones.
    ///
    /// **Important:** This does not filter against `DeadSourceList`. Callers MUST
    /// filter the returned sources through `DeadSourceList::is_dead_source_for_file`
    /// before initiating connections.
    #[cfg(test)]
    pub fn sources_ready_for_reask(&self) -> Vec<(Ipv4Addr, u16)> {
        self.sources_ready_for_reask_at(Instant::now())
    }

    #[cfg(test)]
    fn sources_ready_for_reask_at(&self, now: Instant) -> Vec<(Ipv4Addr, u16)> {
        let mut ready: Vec<&DownloadSourceEntry> = self
            .sources
            .iter()
            .filter(|s| {
                s.time_until_reask_at(now) == 0
                    && s.can_try_tcp_at(now)
                    && !s.blocks_outbound_tcp()
            })
            .collect();
        ready.sort_by(|a, b| {
            let rank_a = match &a.state {
                DownloadSourceState::OnQueue { rank } => rank.unwrap_or(u32::MAX),
                _ => u32::MAX,
            };
            let rank_b = match &b.state {
                DownloadSourceState::OnQueue { rank } => rank.unwrap_or(u32::MAX),
                _ => u32::MAX,
            };
            rank_a
                .cmp(&rank_b)
                .then_with(|| a.fail_count.cmp(&b.fail_count))
        });
        ready.into_iter().map(|s| (s.ip, s.tcp_port)).collect()
    }

    /// Like `sources_ready_for_reask` but factors in reputation scores
    /// and filters out reputation-banned peers.
    pub fn sources_ready_for_reask_with_reputation<F>(
        &self,
        is_banned: F,
        score_fn: impl Fn(Ipv4Addr, u16) -> i32,
    ) -> Vec<(Ipv4Addr, u16)>
    where
        F: Fn(Ipv4Addr, u16) -> bool,
    {
        // Precompute `(rank, fail_count, score)` once per ready source rather
        // than invoking `score_fn` inside `sort_by` (up to O(S log S) calls).
        let mut ready: Vec<(u32, u32, i32, Ipv4Addr, u16)> = self
            .sources
            .iter()
            .filter(|s| {
                s.time_until_reask() == 0
                    && s.can_try_tcp()
                    && !s.blocks_outbound_tcp()
                    && !is_banned(s.ip, s.tcp_port)
            })
            .map(|s| {
                let rank = match &s.state {
                    DownloadSourceState::OnQueue { rank } => rank.unwrap_or(u32::MAX),
                    _ => u32::MAX,
                };
                (rank, s.fail_count, score_fn(s.ip, s.tcp_port), s.ip, s.tcp_port)
            })
            .collect();
        ready.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| b.2.cmp(&a.2)));
        ready.into_iter().map(|(_, _, _, ip, port)| (ip, port)).collect()
    }

    /// Sources that need a UDP reask ping (~27 min after last ask).
    pub fn sources_needing_udp_reask(&self) -> Vec<(Ipv4Addr, u16, u16)> {
        self.sources
            .iter()
            .filter(|s| s.needs_udp_reask())
            .map(|s| (s.ip, s.tcp_port, s.udp_port))
            .collect()
    }

    /// Bump `last_asked` on the matching source so the next
    /// `needs_udp_reask()` call returns false until another full
    /// `FILEREASKTIME_SECS - 120` window elapses. Without this, the
    /// source stays "due" forever and the 5s reask timer in the
    /// network event loop emits a fresh `OP_REASKFILEPING` on every
    /// tick — peers throttle/ban the IP and we self-DoS our own
    /// upstream.
    pub fn mark_udp_reask_sent(&mut self, ip: Ipv4Addr, tcp_port: u16) {
        // UDP reask only ever targets rows with a real, dialable IP (see
        // `sources_needing_udp_reask`), so `ip` is never unspecified here —
        // no `user_hash` needed to disambiguate.
        if let Some(s) = self.find_mut(ip, tcp_port, None) {
            s.last_udp_reask = std::time::Instant::now();
        }
    }

    /// Count sources with a full availability bitmap (eMule: m_nCompleteSourcesCount).
    pub fn complete_source_count(&self) -> u16 {
        self.sources
            .iter()
            .filter(|s| !s.available_parts.is_empty() && s.available_parts.iter().all(|have| *have))
            .count()
            .min(u16::MAX as usize) as u16
    }

    pub fn apply_udp_reask_ack(
        &mut self,
        ip: Ipv4Addr,
        udp_port: u16,
        rank: Option<u16>,
        available_parts: Option<Vec<bool>>,
    ) {
        if let Some(s) = self
            .sources
            .iter_mut()
            .find(|s| s.ip == ip && s.udp_port == udp_port)
        {
            // A zero-length bitmap is "availability unknown" everywhere else in
            // the codebase (`chunk_selection`, the retry-round filter, the
            // download workers all read empty as "might have anything"), and
            // `parse_reask_ack` produces `Some(vec![])` for a `part_count == 0`
            // ack. Treating that as NoneNeededParts parked the source for
            // 2 × FILEREASKTIME on the strength of a packet that said nothing.
            if let Some(parts) = available_parts.filter(|p| !p.is_empty()) {
                s.available_parts = parts;
                if rank.is_some() {
                    s.state = DownloadSourceState::OnQueue {
                        rank: rank.map(u32::from),
                    };
                } else if !s.available_parts.iter().any(|have| *have) {
                    s.state = DownloadSourceState::NoneNeededParts;
                } else {
                    s.state = DownloadSourceState::OnQueue { rank: None };
                }
            } else {
                s.state = DownloadSourceState::OnQueue {
                    rank: rank.map(u32::from),
                };
            }
            let now = std::time::Instant::now();
            s.state_changed = now;
            // eMule's `UDPReaskACK` (`DownloadClient.cpp:1302-1307`) restarts
            // the reask clock, so a TCP reask only follows a UDP one that went
            // unanswered. Without this we redialed every FILEREASKTIME anyway.
            s.last_asked = now;
            s.fail_count = s.fail_count.saturating_sub(1);
        }
    }

    /// Remove persistently bad sources after repeated failures.
    pub fn purge_dead_sources(&mut self) {
        self.sources.retain(|s| s.fail_count <= 8);
    }

    /// Remove the sources whose attempts keep failing and return them as
    /// `(ip, tcp_port, is_firewalled)`, for the caller to block and forget.
    ///
    /// eMule drops a source whose connection fails and blocks it in the dead
    /// source list (`CDownloadQueue::RemoveSource`, `DeadSourceList.cpp`).
    /// Ember retries a failed row on its reask timer instead, and since a
    /// queue rank or a transfer pays the count back, a row reaching
    /// [`RETIRE_FAIL_COUNT`] in `Failed` has failed that often with nothing
    /// to show for it. Only `Failed` rows qualify: every other state either
    /// has a session behind it or was never dialed.
    pub fn retire_failing_sources(&mut self) -> Vec<(Ipv4Addr, u16, bool)> {
        let mut retired = Vec::new();
        self.sources.retain(|s| {
            let retire = matches!(s.state, DownloadSourceState::Failed)
                && s.fail_count >= RETIRE_FAIL_COUNT
                && !s.ip.is_unspecified();
            if retire {
                retired.push((s.ip, s.tcp_port, s.callback_buddy_ip.is_some() || s.callback_direct.is_some()));
            }
            !retire
        });
        retired
    }

    /// Keep a source A4AF has just moved to another file, cooled off for this
    /// one, as eMule keeps it in the file's A4AF list instead of deleting it.
    /// It is already queued for the other file, so this file leaves it alone
    /// for the no-needed-parts interval.
    pub fn cool_after_a4af_swap(&mut self, ip: Ipv4Addr, port: u16) {
        if let Some(s) = self.find_mut(ip, port, None) {
            let now = Instant::now();
            s.state = DownloadSourceState::NoneNeededParts;
            s.state_changed = now;
            s.last_asked = now;
        }
    }

    /// Reset sources stuck in Connecting/Downloading back to Failed so they
    /// become re-askable after the normal FILEREASKTIME cooldown.  Called when
    /// a download task ends (failure or pause) to prevent sources from being
    /// permanently unreachable on retry/resume.
    pub fn reset_active_states(&mut self) {
        for s in &mut self.sources {
            s.handed_over_at = None;
            if matches!(
                s.state,
                DownloadSourceState::Connecting | DownloadSourceState::Downloading
            ) {
                s.state = if s.holds_queue_place() {
                    DownloadSourceState::OnQueue { rank: None }
                } else {
                    DownloadSourceState::Failed
                };
                s.state_changed = std::time::Instant::now();
            }
        }
    }

    /// [`Self::reset_active_states`] for a user Pause. A source we were
    /// downloading from did nothing wrong — we hung up on it — so it goes back
    /// to waiting in its queue rather than to `Failed`, which keeps it at the
    /// front of [`Self::dialable_sources`] when the download is resumed.
    pub fn pause_active_states(&mut self) {
        let now = Instant::now();
        for s in &mut self.sources {
            s.handed_over_at = None;
            match s.state {
                DownloadSourceState::Connecting if s.dialled_from_queue => {
                    s.state = DownloadSourceState::OnQueue { rank: None };
                    s.state_changed = now;
                }
                DownloadSourceState::Downloading => {
                    s.state = DownloadSourceState::OnQueue { rank: None };
                    s.state_changed = now;
                    s.sending_at_pause = true;
                }
                DownloadSourceState::Connecting => {
                    s.state = DownloadSourceState::Failed;
                    s.state_changed = now;
                }
                _ => {}
            }
        }
    }

    /// Resolve the index of the source a caller means by `(ip, port[,
    /// user_hash])`. Classic ed2k-server / Source-Exchange results carry no
    /// real IP for firewalled LowID peers (`ip == UNSPECIFIED`, see
    /// [`Self::set_low_to_low`]'s doc comment), and it is common
    /// for many *different* such peers to share the same advertised TCP
    /// port (e.g. the eMule default 4662) — so matching an unspecified-IP
    /// row by `(ip, port)` alone is ambiguous and can silently mutate the
    /// wrong peer's row. When `ip` is unspecified, resolve by publisher user
    /// hash instead (the only stable identity these rows have) and nothing
    /// else — a `None`/unmatched hash intentionally resolves to no row
    /// rather than falling back to the ambiguous `(ip, port)` match.
    /// Otherwise (a real IP) match by `(ip, port)` as usual, then by the port a
    /// firewalled peer last connected to us from.
    fn resolve_idx(&self, ip: Ipv4Addr, port: u16, user_hash: Option<[u8; 16]>) -> Option<usize> {
        if ip.is_unspecified() {
            user_hash.and_then(|uh| {
                self.sources
                    .iter()
                    .position(|s| s.source_user_hash == Some(uh))
            })
        } else {
            self.sources
                .iter()
                .position(|s| s.ip == ip && s.tcp_port == port)
                .or_else(|| {
                    self.sources
                        .iter()
                        .position(|s| s.ip == ip && s.session_port == Some(port))
                })
        }
    }

    fn find(
        &self,
        ip: Ipv4Addr,
        port: u16,
        user_hash: Option<[u8; 16]>,
    ) -> Option<&DownloadSourceEntry> {
        self.resolve_idx(ip, port, user_hash)
            .map(|i| &self.sources[i])
    }

    fn find_mut(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        user_hash: Option<[u8; 16]>,
    ) -> Option<&mut DownloadSourceEntry> {
        self.resolve_idx(ip, port, user_hash)
            .map(move |i| &mut self.sources[i])
    }
}

#[derive(Debug, Clone)]
pub struct SourceEntry {
    pub ip: Ipv4Addr,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub server_ip: u32,
    pub server_port: u16,
    pub last_seen: i64,
    pub user_hash: [u8; 16],
    pub connect_options: u8,
    /// LowID server-assigned client ID (0 = HighID, connectable directly)
    pub client_id: u32,
    // The three request stamps below pace what we send, and are monotonic: on
    // the wall clock a step back held every reask, source request and callback
    // for the length of the step. None of them is persisted. `last_seen` is,
    // so it stays a wall time.
    /// When we last sent OP_REASKFILEPING to this source (`None` = never asked)
    pub last_asked: Option<Instant>,
    /// When we last sent OP_REQUESTSOURCES to this source (`None` = never)
    pub last_sx_sent: Option<Instant>,
    /// When we last sent OP_CALLBACKREQUEST for this LowID source (`None` = never)
    pub last_callback_at: Option<Instant>,
    /// When a connection last answered our callback request as this LowID
    /// source. It confirms `user_hash`, which otherwise may be whatever a
    /// source exchange said, and a later answer than `last_callback_at`
    /// means that request has had its one answer.
    pub callback_answered_at: Option<Instant>,
    /// For a LowID source, `user_hash` is only what another peer said: neither
    /// its server nor an answered callback has backed it.
    pub hash_from_gossip: bool,
    /// Inbound TCP source port from a callback / push-grant adoption — the
    /// peer's ephemeral outbound port for this session, not its listening
    /// port. Kept in-memory for live identity lookups (`get_user_hash_by_addr`)
    /// so UI coalescing still works, but never returned by `get_sources`,
    /// persisted to `sources.met`, or advertised via SX. Without this flag,
    /// each relaunch re-seeded every prior session's ephemeral ports and the
    /// per-download source total climbed by ~2 per close/reopen.
    pub not_for_reconnect: bool,
    /// Which network first told us about this source, for the UI's Origin
    /// column. Write-once: see [`crate::types::SourceOrigin`].
    ///
    /// Persisted in a trailing `EORG` section of `sources.met` so a restart
    /// does not blank the Origin column for every restored source. Version-1
    /// records are unchanged, so older builds still read the file (they just
    /// ignore the trailer).
    pub origin: Option<crate::types::SourceOrigin>,
}

impl SourceEntry {
    /// We asked this LowID source to call back within
    /// [`SERVER_CALLBACK_ANSWER_WINDOW`], and nothing has answered as it since.
    fn awaits_callback_answer(&self) -> bool {
        self.last_callback_at.is_some_and(|asked| {
            asked.elapsed() < SERVER_CALLBACK_ANSWER_WINDOW
                && self.callback_answered_at.is_none_or(|answered| answered < asked)
        })
    }

    /// We have tried to reach this source, or it has answered us. A LowID row
    /// is never UDP-asked, so its callback stamps are the only sign of it.
    fn contacted(&self) -> bool {
        self.last_asked.is_some()
            || self.last_callback_at.is_some()
            || self.callback_answered_at.is_some()
    }
}

/// Which entry to drop when a file's source list is already at capacity.
///
/// Prefer evicting never-contacted gossip entries (raw SX/EPX or server hints
/// we've never even tried to reach) over sources we've already attempted —
/// otherwise whoever can mint fresh (ip, port) or LowID rows fastest pushes out
/// legitimate, previously-verified sources purely by being newer than them. A
/// hostile server answering `OP_GLOBFOUNDSOURCES` with `max_per_file` distinct
/// LowID ids is enough. Falls back to the least-recently-seen entry when every
/// row has been contacted.
///
/// The test is [`SourceEntry::contacted`], whose stamps only *we* set, and deliberately not
/// `user_hash`: that arrives verbatim off the wire
/// (`entry.user_hash.unwrap_or([0u8; 16])` on every source-exchange path), so
/// requiring it to be zero handed the attacker the switch. Supplying a distinct
/// random hash per injected row made every one of them look identified, the
/// filter matched nothing, and the fallback then evicted the oldest genuine
/// source — the exact outcome this policy exists to prevent.
fn source_eviction_index(entries: &[SourceEntry]) -> usize {
    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| !e.contacted())
        .min_by_key(|(_, e)| e.last_seen)
        .map(|(i, _)| i)
        .unwrap_or_else(|| {
            entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_seen)
                .map(|(i, _)| i)
                .unwrap_or(0)
        })
}

/// Cut `entries` to `max`, dropping rows in the order repeated
/// [`source_eviction_index`] calls would.
fn trim_sources(entries: &mut Vec<SourceEntry>, max: usize) {
    let excess = entries.len().saturating_sub(max);
    if excess == 0 {
        return;
    }
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| (entries[i].contacted(), entries[i].last_seen));
    let mut drop = vec![false; entries.len()];
    for &i in &order[..excess] {
        drop[i] = true;
    }
    let mut idx = 0;
    entries.retain(|_| {
        let keep = !drop[idx];
        idx += 1;
        keep
    });
}

fn origin_to_persist_byte(origin: crate::types::SourceOrigin) -> u8 {
    match origin {
        crate::types::SourceOrigin::Server => 1,
        crate::types::SourceOrigin::Kad => 2,
        crate::types::SourceOrigin::Ember => 3,
        crate::types::SourceOrigin::Exchange => 4,
    }
}

fn origin_from_persist_byte(tag: u8) -> Option<crate::types::SourceOrigin> {
    match tag {
        1 => Some(crate::types::SourceOrigin::Server),
        2 => Some(crate::types::SourceOrigin::Kad),
        3 => Some(crate::types::SourceOrigin::Ember),
        4 => Some(crate::types::SourceOrigin::Exchange),
        _ => None,
    }
}

/// Tracks known sources (peers) per file hash for source exchange responses.
#[derive(Debug, Clone)]
pub struct SourceManager {
    sources: HashMap<[u8; 16], Vec<SourceEntry>>,
    max_per_file: usize,
    /// Secondary O(1) indexes over `(ip, tcp_port)` for `find_user_hash_by_addr`,
    /// `get_user_hash_by_addr`, and `get_connect_options_by_addr`. Maintained on
    /// insert and rebuilt on removal/eviction/load so hot retry ticks never
    /// linearly scan all tracked files.
    addr_hash_index: HashMap<(Ipv4Addr, u16), [u8; 16]>,
    addr_opts_index: HashMap<(Ipv4Addr, u16), u8>,
    /// Number of entries in `sources` at each `(ip, tcp_port)` so single-file
    /// evictions and removals drop from `addr_hash_index` / `addr_opts_index`
    /// in O(1) without scanning every tracked file.
    addr_ref_counts: HashMap<(Ipv4Addr, u16), u32>,
    /// `last_sx_sent` for a `(file, ip, port)` we asked for sources but hold no
    /// row for, so [`Self::can_request_sources_for`] can apply its intervals to
    /// it too. Runtime only, bounded by [`MAX_UNREGISTERED_SX_STAMPS`].
    unregistered_sx_sent: HashMap<([u8; 16], Ipv4Addr, u16), Instant>,
}

impl Default for SourceManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SourceManager {
    pub fn new() -> Self {
        Self {
            sources: HashMap::new(),
            max_per_file: MAX_SOURCES_PER_FILE,
            addr_hash_index: HashMap::new(),
            addr_opts_index: HashMap::new(),
            addr_ref_counts: HashMap::new(),
            unregistered_sx_sent: HashMap::new(),
        }
    }

    fn index_addr_new(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        user_hash: [u8; 16],
        connect_options: u8,
    ) {
        if ip.is_unspecified() || port == 0 {
            return;
        }
        *self.addr_ref_counts.entry((ip, port)).or_insert(0) += 1;
        if user_hash != [0u8; 16] {
            self.addr_hash_index.entry((ip, port)).or_insert(user_hash);
        }
        if connect_options != 0 {
            self.addr_opts_index.entry((ip, port)).or_insert(connect_options);
        }
    }

    fn index_addr_merge(
        &mut self,
        ip: Ipv4Addr,
        port: u16,
        user_hash: [u8; 16],
        connect_options: u8,
    ) {
        if ip.is_unspecified() || port == 0 {
            return;
        }
        if user_hash != [0u8; 16] {
            self.addr_hash_index.entry((ip, port)).or_insert(user_hash);
        }
        if connect_options != 0 {
            self.addr_opts_index.entry((ip, port)).or_insert(connect_options);
        }
    }

    /// Reconcile the secondary indexes after removing `removed_count` row(s)
    /// at `(ip, port)` from `self.sources`. O(1) when this was the last file
    /// tracking `(ip, port)`; only falls back to rescanning `(ip, port)` when
    /// another file still holds a row at the same address.
    fn unindex_addr(&mut self, ip: Ipv4Addr, port: u16, removed_count: u32) {
        if ip.is_unspecified() || port == 0 || removed_count == 0 {
            return;
        }
        let key = (ip, port);
        let remaining = match self.addr_ref_counts.get_mut(&key) {
            Some(c) if *c > removed_count => {
                *c -= removed_count;
                *c
            }
            _ => {
                self.addr_ref_counts.remove(&key);
                0
            }
        };
        if remaining == 0 {
            self.addr_hash_index.remove(&key);
            self.addr_opts_index.remove(&key);
            return;
        }
        let need_hash = self.addr_hash_index.contains_key(&key);
        let need_opts = self.addr_opts_index.contains_key(&key);
        if !need_hash && !need_opts {
            return;
        }
        let mut hash: Option<[u8; 16]> = None;
        let mut opts: Option<u8> = None;
        'scan: for entries in self.sources.values() {
            for e in entries {
                if e.ip == ip && e.tcp_port == port {
                    if need_hash && hash.is_none() && e.user_hash != [0u8; 16] {
                        hash = Some(e.user_hash);
                    }
                    if need_opts && opts.is_none() && e.connect_options != 0 {
                        opts = Some(e.connect_options);
                    }
                    if (!need_hash || hash.is_some()) && (!need_opts || opts.is_some()) {
                        break 'scan;
                    }
                }
            }
        }
        if need_hash {
            match hash {
                Some(h) => {
                    self.addr_hash_index.insert(key, h);
                }
                None => {
                    self.addr_hash_index.remove(&key);
                }
            }
        }
        if need_opts {
            match opts {
                Some(o) => {
                    self.addr_opts_index.insert(key, o);
                }
                None => {
                    self.addr_opts_index.remove(&key);
                }
            }
        }
    }

    fn rebuild_addr_index(&mut self) {
        self.addr_hash_index.clear();
        self.addr_opts_index.clear();
        self.addr_ref_counts.clear();
        for entries in self.sources.values() {
            for e in entries {
                if e.ip.is_unspecified() || e.tcp_port == 0 {
                    continue;
                }
                let key = (e.ip, e.tcp_port);
                *self.addr_ref_counts.entry(key).or_insert(0) += 1;
                if e.user_hash != [0u8; 16] {
                    self.addr_hash_index.entry(key).or_insert(e.user_hash);
                }
                if e.connect_options != 0 {
                    self.addr_opts_index.entry(key).or_insert(e.connect_options);
                }
            }
        }
    }

    /// Enforce `MAX_TRACKED_FILES`: first purge expired entries, then evict a
    /// 10% batch of least-recently-seen files if live files still exceed the
    /// cap — preventing both unbounded growth and an O(F*M) scan on every
    /// subsequent insert.
    fn enforce_file_cap(&mut self) {
        if self.sources.len() <= MAX_TRACKED_FILES {
            return;
        }
        self.cleanup_expired();
        if self.sources.len() <= MAX_TRACKED_FILES {
            return;
        }
        let target = MAX_TRACKED_FILES * 9 / 10;
        let drop_count = self.sources.len().saturating_sub(target);
        let mut by_age: Vec<([u8; 16], i64)> = self
            .sources
            .iter()
            .map(|(fh, entries)| {
                let newest = entries.iter().map(|e| e.last_seen).max().unwrap_or(0);
                (*fh, newest)
            })
            .collect();
        by_age.sort_unstable_by_key(|(_, newest)| *newest);
        for (fh, _) in by_age.into_iter().take(drop_count) {
            self.sources.remove(&fh);
            self.unregistered_sx_sent.retain(|(f, _, _), _| *f != fh);
        }
        self.rebuild_addr_index();
    }

    pub fn set_max_per_file(&mut self, max: u32) {
        self.max_per_file = max_sources_per_file(max);
        for entries in self.sources.values_mut() {
            trim_sources(entries, self.max_per_file);
        }
        self.rebuild_addr_index();
    }

    /// eMule `GetMaxSourcePerFileUDP()`: keep discovering (server UDP and TCP
    /// source requests, KAD and Ember DHT re-searches) until a file knows this
    /// many sources, then stop asking. eMule takes three quarters of the
    /// per-file cap and also caps that at 50; Ember drops the 50 to feed the
    /// "queue on many sources" model, where a popular file is queued on
    /// hundreds of peers kept by UDP reasks, so the pool must grow well past
    /// the held-connection count. The per-channel reask intervals (KAD
    /// backoff, 30-minute server UDP) stay the politeness gate, not this count.
    pub fn max_sources_for_udp(&self) -> usize {
        self.max_per_file * 3 / 4
    }

    /// Whether discovery should still look for sources of `file_hash`.
    ///
    /// Sources that other users passed on and we have never spoken to count for
    /// a quarter of the limit at most: anyone can make up a list of them, and
    /// one long enough stopped every search for real ones.
    pub fn wants_more_sources(&self, file_hash: &[u8; 16]) -> bool {
        let known = self.source_count(file_hash);
        let now = chrono::Utc::now().timestamp();
        let passed_on = self.sources.get(file_hash).map_or(0, |entries| {
            entries
                .iter()
                .filter(|e| {
                    now.saturating_sub(e.last_seen) < SOURCE_EXPIRY_SECS
                        && e.origin == Some(crate::types::SourceOrigin::Exchange)
                        && !e.contacted()
                })
                .count()
        });
        let discounted = passed_on.saturating_sub(self.max_per_file / 4);
        known.saturating_sub(discounted) < self.max_sources_for_udp()
    }

    /// Drop every remembered source for `file_hash` (friends-only retract).
    pub fn remove_file(&mut self, file_hash: &[u8; 16]) {
        if self.sources.remove(file_hash).is_some() {
            self.rebuild_addr_index();
        }
        self.unregistered_sx_sent.retain(|(fh, _, _), _| fh != file_hash);
    }

    /// `origin` says which network is telling us about this source, for the
    /// UI's Origin column. It is a required argument on every one of these
    /// entry points rather than an optional extra, so that a new discovery
    /// path cannot be added without someone deciding what it should report.
    /// `None` is the honest answer for a re-registration of a peer we already
    /// know — the first caller's value is kept either way.
    pub fn register_source(
        &mut self,
        file_hash: [u8; 16],
        ip: Ipv4Addr,
        tcp_port: u16,
        origin: Option<crate::types::SourceOrigin>,
    ) {
        self.register_source_with_hash(file_hash, ip, tcp_port, [0u8; 16], origin);
    }

    /// [`Self::register_source`] for a source a starting worker was seeded
    /// with, which leaves a row we already hold untouched.
    ///
    /// Re-registering refreshed `last_seen`, which is what says some network
    /// still reports the peer. Every worker start did it for every row it
    /// read, so peers nobody had mentioned in hours counted as live sources
    /// forever, and once enough had piled up `wants_more_sources` turned
    /// discovery off.
    pub fn register_source_if_absent(&mut self, file_hash: [u8; 16], ip: Ipv4Addr, tcp_port: u16) {
        let known = self
            .sources
            .get(&file_hash)
            .is_some_and(|entries| entries.iter().any(|e| e.ip == ip && e.tcp_port == tcp_port));
        if !known {
            self.register_source(file_hash, ip, tcp_port, None);
        }
    }

    pub fn register_source_with_hash(
        &mut self,
        file_hash: [u8; 16],
        ip: Ipv4Addr,
        tcp_port: u16,
        user_hash: [u8; 16],
        origin: Option<crate::types::SourceOrigin>,
    ) {
        self.register_source_full(file_hash, ip, tcp_port, 0, user_hash, origin);
    }

    pub fn register_source_full(
        &mut self,
        file_hash: [u8; 16],
        ip: Ipv4Addr,
        tcp_port: u16,
        udp_port: u16,
        user_hash: [u8; 16],
        origin: Option<crate::types::SourceOrigin>,
    ) {
        self.register_source_full_opts(file_hash, ip, tcp_port, udp_port, user_hash, 0, origin);
    }

    pub fn register_source_full_opts(
        &mut self,
        file_hash: [u8; 16],
        ip: Ipv4Addr,
        tcp_port: u16,
        udp_port: u16,
        user_hash: [u8; 16],
        connect_options: u8,
        origin: Option<crate::types::SourceOrigin>,
    ) {
        self.register_source_full_server(
            file_hash,
            ip,
            tcp_port,
            udp_port,
            0,
            0,
            user_hash,
            connect_options,
            origin,
        );
    }

    /// Register an inbound callback / push-grant connection's ephemeral TCP
    /// source port for live identity lookups only. The port is not dialable
    /// after this session ends — see `SourceEntry::not_for_reconnect`.
    ///
    /// `route_origin` is what the callback route itself knows about who found
    /// the peer (see `KadCallbackParts::origin`). A row for the same peer wins
    /// over it, as the earlier finder should.
    pub fn register_live_session_port(
        &mut self,
        file_hash: [u8; 16],
        ip: Ipv4Addr,
        tcp_port: u16,
        user_hash: [u8; 16],
        connect_options: u8,
        route_origin: Option<crate::types::SourceOrigin>,
    ) {
        // Carry the provenance of the row discovery created onto this one, so a
        // lookup by the live port still names the network that found the peer
        // (issue 121). Same-file only: see `get_source_origin`.
        let origin = self
            .origin_to_inherit(&file_hash, ip, user_hash)
            .or(route_origin);
        self.register_source_full_server_ex(
            file_hash,
            ip,
            tcp_port,
            0,
            0,
            0,
            user_hash,
            connect_options,
            true,
            origin,
        );
    }

    /// Register ports learned from an inbound callback / Path-B push-grant:
    /// always keep the ephemeral connection port as a live-session row, and
    /// when the peer is HighID also record its Hello listening port as the
    /// reconnectable address (so resume can dial it after a restart).
    pub fn register_inbound_callback_ports(
        &mut self,
        file_hash: [u8; 16],
        ip: Ipv4Addr,
        ephemeral_port: u16,
        listening_port: u16,
        user_hash: [u8; 16],
        connect_options: u8,
        peer_is_highid: bool,
        route_origin: Option<crate::types::SourceOrigin>,
    ) {
        if ephemeral_port > 0 {
            self.register_live_session_port(
                file_hash,
                ip,
                ephemeral_port,
                user_hash,
                connect_options,
                route_origin,
            );
        }
        // LowID peers are not directly dialable — their Hello listening port
        // must not become a HighID reconnect row or resume will waste slots
        // dialing a firewalled address. HighID push-grants need the listening
        // port or filtering ephemerals would leave zero dialable endpoints.
        // When Hello listening equals the inbound connection port (rare),
        // treat that single port as dialable for HighID rather than leaving
        // only a session-only row.
        if peer_is_highid && listening_port > 0 {
            if listening_port != ephemeral_port {
                // Same peer, second port — see `register_live_session_port`.
                let origin = self
                    .origin_to_inherit(&file_hash, ip, user_hash)
                    .or(route_origin);
                self.register_source_full_opts(
                    file_hash,
                    ip,
                    listening_port,
                    0,
                    user_hash,
                    connect_options,
                    origin,
                );
            } else if ephemeral_port > 0 {
                // Same port: clear the session flag by registering as
                // reconnectable (ordinary register does not clear sticky
                // session flags on merge, so replace via direct update).
                if let Some(entries) = self.sources.get_mut(&file_hash) {
                    if let Some(e) = entries
                        .iter_mut()
                        .find(|e| e.ip == ip && e.tcp_port == ephemeral_port)
                    {
                        e.not_for_reconnect = false;
                    }
                }
            }
        }
    }

    /// Register ports observed during an EmuleInfo exchange. Always refreshes
    /// the connection's TCP port (sticky `not_for_reconnect` if it was an
    /// inbound session port). When Hello advertised a distinct listening
    /// port and the peer is HighID (or this was an ordinary outbound dial),
    /// also attach the UDP/identity on the listening port so reconnect/UDP
    /// reask use the dialable endpoint. Never invents a HighID dialable row
    /// for a LowID peer — that undoes `register_inbound_callback_ports`.
    pub fn register_observed_peer_ports(
        &mut self,
        file_hash: [u8; 16],
        ip: Ipv4Addr,
        connection_port: u16,
        listening_port: u16,
        udp_port: u16,
        kad_port: u16,
        user_hash: [u8; 16],
        peer_is_highid: bool,
    ) {
        // Ports observed on a live connection, not a discovery answer, so
        // these assert no origin — see `register_live_session_port`.
        if connection_port > 0 {
            self.register_source_full(file_hash, ip, connection_port, udp_port, user_hash, None);
        }
        if peer_is_highid && listening_port > 0 && listening_port != connection_port {
            self.register_source_full(file_hash, ip, listening_port, udp_port, user_hash, None);
        }
        // Registering keeps a UDP port we have. This is the peer's own word for
        // it, which replaces what others told us, as eMule takes it from every
        // Hello: a wrong one from an EPX list left the peer never reasked.
        //
        // Except its KAD port. Behind a router that maps ports anew, `udp_port`
        // is the one inside, and that is the one outside, which KAD told us of.
        if udp_port > 0 {
            for e in self.sources.get_mut(&file_hash).into_iter().flatten() {
                if e.ip == ip
                    && (e.tcp_port == connection_port || (peer_is_highid && e.tcp_port == listening_port))
                    && (e.user_hash == user_hash || e.user_hash == [0u8; 16])
                    && (kad_port == 0 || e.udp_port != kad_port)
                {
                    e.udp_port = udp_port;
                }
            }
        }
    }

    pub fn register_source_full_server(
        &mut self,
        file_hash: [u8; 16],
        ip: Ipv4Addr,
        tcp_port: u16,
        udp_port: u16,
        server_ip: u32,
        server_port: u16,
        user_hash: [u8; 16],
        connect_options: u8,
        origin: Option<crate::types::SourceOrigin>,
    ) {
        self.register_source_full_server_ex(
            file_hash,
            ip,
            tcp_port,
            udp_port,
            server_ip,
            server_port,
            user_hash,
            connect_options,
            false,
            origin,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn register_source_full_server_ex(
        &mut self,
        file_hash: [u8; 16],
        ip: Ipv4Addr,
        tcp_port: u16,
        udp_port: u16,
        server_ip: u32,
        server_port: u16,
        user_hash: [u8; 16],
        connect_options: u8,
        not_for_reconnect: bool,
        origin: Option<crate::types::SourceOrigin>,
    ) {
        let now = chrono::Utc::now().timestamp();
        let entries = self.sources.entry(file_hash).or_default();

        if let Some(existing) = entries
            .iter_mut()
            .find(|e| e.ip == ip && e.tcp_port == tcp_port)
        {
            existing.last_seen = now;
            // Only fill in identity/crypt fields when we don't already have
            // a value for them — never let a later wire announcement for
            // the same (ip, port) *overwrite* an already-known identity.
            // Without this guard, a peer could re-announce a victim's
            // already-tracked IP:port via SX with a fabricated user_hash
            // and silently corrupt our record of who that source actually
            // is. Mirrors the same "only if currently unset" merge rule
            // `load_from_disk` already uses.
            if existing.user_hash == [0u8; 16] && user_hash != [0u8; 16] {
                existing.user_hash = user_hash;
            }
            if existing.udp_port == 0 && udp_port > 0 {
                existing.udp_port = udp_port;
            }
            if existing.server_ip == 0 && server_ip != 0 {
                existing.server_ip = server_ip;
            }
            if existing.server_port == 0 && server_port != 0 {
                existing.server_port = server_port;
            }
            if existing.connect_options == 0 && connect_options != 0 {
                existing.connect_options = connect_options;
            }
            // Write-once, like the identity fields above, but for a different
            // reason: a popular source is announced by several networks in
            // turn, so an origin that took the newest mention would drift to
            // whichever network gossips most rather than naming the one that
            // actually found the peer. eMule fixes `m_nSourceFrom` at
            // construction for the same reason.
            if existing.origin.is_none() {
                existing.origin = origin;
            }
            // Sticky: once a port is known to be an inbound session port,
            // never "promote" it to reconnectable via a later EmuleInfo /
            // SX register on the same (ip, port). The reverse (marking a
            // previously-dialable row as session-only) is allowed when the
            // inbound adopt path reuses a colliding key.
            if not_for_reconnect {
                existing.not_for_reconnect = true;
            }
            let merged_hash = existing.user_hash;
            let merged_opts = existing.connect_options;
            self.index_addr_merge(ip, tcp_port, merged_hash, merged_opts);
            return;
        }

        let evicted = if entries.len() >= self.max_per_file {
            let evict_idx = source_eviction_index(entries);
            let row = entries.remove(evict_idx);
            Some((row.ip, row.tcp_port))
        } else {
            None
        };

        entries.push(SourceEntry {
            ip,
            tcp_port,
            udp_port,
            server_ip,
            server_port,
            last_seen: now,
            user_hash,
            connect_options,
            client_id: 0,
            last_asked: None,
            last_sx_sent: None,
            last_callback_at: None,
            callback_answered_at: None,
            hash_from_gossip: false,
            not_for_reconnect,
            origin,
        });
        if let Some((ev_ip, ev_port)) = evicted {
            self.unindex_addr(ev_ip, ev_port, 1);
        }
        self.index_addr_new(ip, tcp_port, user_hash, connect_options);
        self.enforce_file_cap();
    }

    /// Look up the user_hash for a source by IP:port across all tracked files.
    pub fn find_user_hash_by_addr(&self, ip: Ipv4Addr, port: u16) -> Option<[u8; 16]> {
        self.addr_hash_index.get(&(ip, port)).copied()
    }

    /// Return the single eD2k user hash associated with `ip` across all tracked
    /// files, or `None` if the IP is unknown, has no hashed entry, or maps to
    /// *more than one* distinct identity (i.e. multiple peers behind the same
    /// NAT — we can't safely attribute a live connection to one of them by IP
    /// alone). Used to stamp a live source row with its peer identity even when
    /// the live connection landed on the peer's ephemeral outbound port
    /// (different from the listening port we tracked), so duplicate rows for
    /// the same peer can be coalesced (mirrors eMule keying a client by hash).
    ///
    /// Only *non-expired* entries are considered: a stale hash left over from a
    /// previous peer that held this IP (e.g. reloaded from `sources.met`, or an
    /// entry whose peer left and whose address was reassigned) must not be
    /// attributed to whoever holds the IP now, or we could mis-stamp a live
    /// connection and merge two distinct peers.
    pub fn unique_user_hash_for_ip(&self, ip: Ipv4Addr) -> Option<[u8; 16]> {
        let now = chrono::Utc::now().timestamp();
        let mut found: Option<[u8; 16]> = None;
        for entries in self.sources.values() {
            for e in entries {
                if e.ip == ip
                    && e.user_hash != [0u8; 16]
                    && now.saturating_sub(e.last_seen) < SOURCE_EXPIRY_SECS
                {
                    match found {
                        None => found = Some(e.user_hash),
                        Some(h) if h == e.user_hash => {}
                        Some(_) => return None,
                    }
                }
            }
        }
        found
    }

    /// Look up all known IPs for a given user_hash across all tracked files.
    pub fn find_ips_by_user_hash(&self, user_hash: &[u8; 16]) -> Vec<Ipv4Addr> {
        let mut ips = Vec::new();
        for entries in self.sources.values() {
            for e in entries {
                if &e.user_hash == user_hash && !ips.contains(&e.ip) {
                    ips.push(e.ip);
                }
            }
        }
        ips
    }

    /// Move every reconnectable source row for `user_hash` to `new_ip:new_port`.
    ///
    /// Returns `(file_hash, old_ip, old_port)` for each relocated row so callers
    /// can clear dead-source cooldowns and inject the new endpoint into active
    /// downloads. Session-only (`not_for_reconnect`) rows are left alone.
    pub fn relocate_user_hash(
        &mut self,
        user_hash: [u8; 16],
        new_ip: Ipv4Addr,
        new_port: u16,
    ) -> Vec<([u8; 16], Ipv4Addr, u16)> {
        if user_hash == [0u8; 16] || new_port == 0 || new_ip.is_unspecified() {
            return Vec::new();
        }
        let now = chrono::Utc::now().timestamp();
        let mut relocated = Vec::new();
        let file_hashes: Vec<[u8; 16]> = self.sources.keys().copied().collect();
        for file_hash in file_hashes {
            let mut saw_user = false;
            let mut old_endpoints = Vec::new();
            let mut connect_options = 0u8;
            let mut udp_port = 0u16;
            let mut origin: Option<crate::types::SourceOrigin> = None;
            // Scope the mutable borrow of `entries` so
            // `register_source_full_opts` can re-enter `self.sources`.
            let already_at_new = {
                let Some(entries) = self.sources.get_mut(&file_hash) else {
                    continue;
                };
                entries.retain(|e| {
                    if e.user_hash != user_hash || e.not_for_reconnect {
                        return true;
                    }
                    saw_user = true;
                    if connect_options == 0 {
                        connect_options = e.connect_options;
                    }
                    if udp_port == 0 {
                        udp_port = e.udp_port;
                    }
                    if origin.is_none() {
                        origin = e.origin;
                    }
                    if e.ip == new_ip && e.tcp_port == new_port {
                        return true;
                    }
                    old_endpoints.push((e.ip, e.tcp_port));
                    false
                });
                if !saw_user {
                    continue;
                }
                let at_new = entries
                    .iter()
                    .any(|e| e.ip == new_ip && e.tcp_port == new_port);
                if at_new {
                    if let Some(existing) = entries
                        .iter_mut()
                        .find(|e| e.ip == new_ip && e.tcp_port == new_port)
                    {
                        existing.last_seen = now;
                        if existing.user_hash == [0u8; 16] {
                            existing.user_hash = user_hash;
                        }
                        existing.not_for_reconnect = false;
                        if existing.udp_port == 0 && udp_port > 0 {
                            existing.udp_port = udp_port;
                        }
                        if existing.connect_options == 0 && connect_options != 0 {
                            existing.connect_options = connect_options;
                        }
                        if existing.origin.is_none() {
                            existing.origin = origin;
                        }
                    }
                }
                at_new
            };

            if !already_at_new {
                // The same source at a new address, not a new discovery: it
                // keeps the label of the rows just removed for it.
                self.register_source_full_opts(
                    file_hash,
                    new_ip,
                    new_port,
                    udp_port,
                    user_hash,
                    connect_options,
                    origin,
                );
            }
            if old_endpoints.is_empty() {
                relocated.push((file_hash, new_ip, new_port));
            } else {
                for (old_ip, old_port) in old_endpoints {
                    relocated.push((file_hash, old_ip, old_port));
                }
            }
        }
        if !relocated.is_empty() {
            self.rebuild_addr_index();
        }
        relocated
    }

    pub fn build_answer_sources2_versioned(
        &self,
        file_hash: &[u8; 16],
        exclude_ip: Ipv4Addr,
        requested_version: u8,
    ) -> Vec<u8> {
        let now = chrono::Utc::now().timestamp();
        let version: u8 = requested_version.clamp(1, 4);

        let mut sources: Vec<&SourceEntry> = self
            .sources
            .get(file_hash)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|e| sx_answer_source_eligible(e, exclude_ip, now))
                    .collect()
            })
            .unwrap_or_default();
        sources.sort_by_key(|s| std::cmp::Reverse(s.last_seen));
        sources.truncate(MAX_SOURCES_IN_RESPONSE);

        let entry_size = match version {
            1 => 12,
            2 | 3 => 28,
            _ => 29,
        };
        let mut resp = Vec::with_capacity(1 + 16 + 2 + sources.len() * entry_size);
        resp.push(version);
        resp.extend_from_slice(file_hash);
        resp.extend_from_slice(&(sources.len() as u16).to_le_bytes());
        for src in &sources {
            let id_value = sx_answer_source_id(src);
            if version >= 3 {
                resp.extend_from_slice(&id_value.to_le_bytes());
            } else {
                resp.extend_from_slice(&id_value.to_be_bytes());
            }
            resp.extend_from_slice(&src.tcp_port.to_le_bytes());
            resp.extend_from_slice(&src.server_ip.to_le_bytes());
            resp.extend_from_slice(&src.server_port.to_le_bytes());
            if version >= 2 {
                resp.extend_from_slice(&src.user_hash);
            }

            if version >= 4 {
                resp.push(src.connect_options);
            }
        }

        resp
    }

    /// Build a legacy OP_ANSWERSOURCES (v1) response.
    pub fn build_answer_sources1_versioned(
        &self,
        file_hash: &[u8; 16],
        exclude_ip: Ipv4Addr,
        requested_version: u8,
    ) -> Vec<u8> {
        let now = chrono::Utc::now().timestamp();
        let mut sources: Vec<SourceEntry> = self
            .sources
            .get(file_hash)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|e| sx_answer_source_eligible(e, exclude_ip, now))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        sources.sort_by_key(|s| std::cmp::Reverse(s.last_seen));
        sources.truncate(MAX_SOURCES_IN_RESPONSE);

        build_answer_sources1_versioned(&sources, file_hash, requested_version)
    }

    pub fn remove_source(&mut self, file_hash: &[u8; 16], ip: &Ipv4Addr, port: u16) {
        let removed = if let Some(entries) = self.sources.get_mut(file_hash) {
            let before = entries.len();
            entries.retain(|e| !(e.ip == *ip && e.tcp_port == port));
            before.saturating_sub(entries.len()) as u32
        } else {
            0
        };
        if removed > 0 {
            self.unindex_addr(*ip, port, removed);
        }
    }

    /// Drop rows no network has mentioned, and we have not reasked, within
    /// `SOURCE_EXPIRY_SECS`.
    ///
    /// The reask counts. A peer holding us in its queue is kept alive by
    /// `OP_REASKFILEPING` every ~29 minutes, which stamps `last_asked` and not
    /// `last_seen`, so an hour in a remote queue used to delete the row — and
    /// with it the origin, which nothing re-registered the peer with when it
    /// finally granted the slot.
    pub fn cleanup_expired(&mut self) {
        let now = chrono::Utc::now().timestamp();
        let expiry = Duration::from_secs(SOURCE_EXPIRY_SECS as u64);
        for entries in self.sources.values_mut() {
            entries.retain(|e| {
                now.saturating_sub(e.last_seen) < SOURCE_EXPIRY_SECS
                    || e.last_asked.is_some_and(|at| at.elapsed() < expiry)
            });
        }
        self.sources.retain(|_, v| !v.is_empty());
        self.rebuild_addr_index();
    }

    /// Number of **currently-known** sources for a file: entries whose
    /// `last_seen` is within `SOURCE_EXPIRY_SECS`. Expired entries are
    /// deliberately retained in the map (they still serve user-hash /
    /// connect-option lookups so we can obfuscate to crypt-required peers
    /// immediately after a restart — `save_to_disk` keeps them for 6×expiry),
    /// but they must NOT be counted as live sources. Counting raw `len()` made
    /// the UI's "known sources" figure climb every session — stale entries
    /// reloaded from `sources.met` accumulated on top of the live swarm and
    /// the per-download total latched monotonically — so the number grew on
    /// each close/reopen. Filtering by expiry here keeps the count honest and
    /// also stops discovery gates ([`Self::max_sources_for_udp`]) from tripping on
    /// stale entries.
    pub fn source_count(&self, file_hash: &[u8; 16]) -> usize {
        let now = chrono::Utc::now().timestamp();
        self.sources
            .get(file_hash)
            .map(|v| {
                // eMule keys a client by user hash (CUpDownClient::Compare):
                // two SourceEntries with the same hash are ONE source, not two
                // — e.g. a peer tracked at both its advertised listening port
                // and the ephemeral outbound port of an adopted callback/
                // push-grant connection. Count each distinct non-zero identity
                // once, plus each hash-less entry once. Only non-expired
                // entries count (stale entries linger for hash/crypt lookups).
                let mut seen: std::collections::HashSet<[u8; 16]> =
                    std::collections::HashSet::new();
                let mut count = 0usize;
                for e in v
                    .iter()
                    .filter(|e| now.saturating_sub(e.last_seen) < SOURCE_EXPIRY_SECS)
                {
                    if e.user_hash == [0u8; 16] || seen.insert(e.user_hash) {
                        count += 1;
                    }
                }
                count
            })
            .unwrap_or(0)
    }

    /// The sources of a file that the Ember Network was first to name.
    pub fn found_by_ember(&self, file_hash: &[u8; 16]) -> HashSet<(Ipv4Addr, u16)> {
        self.sources.get(file_hash).map_or_else(HashSet::new, |entries| {
            entries
                .iter()
                .filter(|e| e.origin == Some(crate::types::SourceOrigin::Ember))
                .map(|e| (e.ip, e.tcp_port))
                .collect()
        })
    }

    /// Return non-expired sources that have UDP ports (without reask gating).
    pub fn get_udp_sources(&self, file_hash: &[u8; 16]) -> Vec<(Ipv4Addr, u16, u16)> {
        let now = chrono::Utc::now().timestamp();
        self.sources
            .get(file_hash)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|e| {
                        now.saturating_sub(e.last_seen) < SOURCE_EXPIRY_SECS
                            && e.udp_port > 0
                            && !e.not_for_reconnect
                    })
                    .map(|e| (e.ip, e.tcp_port, e.udp_port))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Record an ask of either kind, a TCP file request or an
    /// `OP_REASKFILEPING`. What keeps a row we wait on from expiring, and what
    /// tells a contacted source from one never tried when the list is trimmed.
    pub fn mark_asked(&mut self, file_hash: &[u8; 16], ip: Ipv4Addr, port: u16) {
        if let Some(entries) = self.sources.get_mut(file_hash) {
            if let Some(entry) = entries
                .iter_mut()
                .find(|e| e.ip == ip && e.tcp_port == port)
            {
                entry.last_asked = Some(Instant::now());
            }
        }
    }

    /// Whether we may send `OP_REQUESTSOURCES` to this source for this file.
    ///
    /// eMule's `IsSourceRequestAllowed` (`DownloadClient.cpp:229-253`) applies
    /// five conditions; this used to apply one — the 40-minute per-source
    /// interval — and nothing else. The three that matter here are the soft
    /// source cap, a per-*file* floor, and a four-fold penalty once a file
    /// stops being rare:
    ///
    /// ```text
    /// GetMaxSourcePerFileSoft() > uSources
    /// && ( rare   && nTimePassedClient > SOURCECLIENTREASKS
    ///    || rarer && nTimePassedClient > SOURCECLIENTREASKS
    ///              && nTimePassedFile  > SOURCECLIENTREASKF
    ///    ||          nTimePassedClient > SOURCECLIENTREASKS * MINCOMMONPENALTY
    ///              && nTimePassedFile  > SOURCECLIENTREASKF  * MINCOMMONPENALTY )
    /// ```
    ///
    /// On a well-seeded file the difference is four-fold and unbounded: every
    /// source asked every 40 minutes with no ceiling, against eMule's 160
    /// minutes and a stop at the soft cap. The sources still arrive either way
    /// — eMule's *answering* side applies the same 160-minute rule
    /// (`ListenSocket.cpp:986-996`) and silently discards the earlier asks — so
    /// what this buys back is three wasted request packets per source per
    /// cycle, and not looking like a source-exchange flooder to the anti-leech
    /// mods that score exactly that.
    ///
    /// Both clocks come from the entries already held, so this stays a `&self`
    /// read: the per-file clock is the newest per-source stamp, which is when
    /// we last asked *anyone* about this file.
    ///
    /// One deliberate omission: eMule gates its two rare branches on
    /// `!m_bCompleteSource`, pushing a complete source onto the common branch
    /// even for a rare file. `SourceManager` does not know whether a peer holds
    /// the whole file, so that condition is dropped rather than guessed. It
    /// only loosens the rare case, where the source count is under fifty by
    /// definition and the traffic is correspondingly small.
    ///
    /// A source reached on an address with no row of its own is held to the
    /// same rules through [`Self::unregistered_sx_sent`]; answering yes for it
    /// unconditionally asked that peer again on every connection.
    pub fn can_request_sources_for(&self, file_hash: &[u8; 16], ip: Ipv4Addr, port: u16) -> bool {
        self.can_request_sources_for_at(file_hash, ip, port, Instant::now())
    }

    /// [`Self::can_request_sources_for`] as of `now`. Tests move `now` forward
    /// rather than stamps back, since an `Instant` cannot go earlier than boot.
    fn can_request_sources_for_at(
        &self,
        file_hash: &[u8; 16],
        ip: Ipv4Addr,
        port: u16,
        now: Instant,
    ) -> bool {
        let entries = self.sources.get(file_hash).map_or(&[][..], Vec::as_slice);
        let unregistered = self
            .unregistered_sx_sent
            .iter()
            .filter(|((fh, _, _), _)| fh == file_hash);

        // eMule: `GetMaxSourcePerFileSoft()` is `maxsourceperfile * 9 / 10`
        // (`PartFile.cpp:5359-5362`). Past it, a file has enough sources and
        // asking for more is pure overhead.
        //
        // Live sources, not `entries.len()`. The map deliberately keeps expired
        // rows for user-hash / crypt lookups and stores one peer twice when it
        // is known at both a listening and an ephemeral port, and nothing prunes
        // it on a timer — so the raw length climbs with dead rows on a
        // long-running download. Counting it here let those dead rows push the
        // file onto the common branch (asking each source 4x less often) and
        // eventually past the soft cap, switching source exchange off for a file
        // that may have almost no live peers. This is the same over-count
        // `source_count` was written to stop; see its doc comment.
        let known = self.source_count(file_hash);
        if known >= self.max_per_file.saturating_mul(9) / 10 {
            return false;
        }

        let elapsed_secs = |at: Instant| {
            i64::try_from(now.saturating_duration_since(at).as_secs()).unwrap_or(i64::MAX)
        };
        let source_stamp = entries
            .iter()
            .find(|e| e.ip == ip && e.tcp_port == port)
            .and_then(|e| e.last_sx_sent)
            .max(self.unregistered_sx_sent.get(&(*file_hash, ip, port)).copied());
        let since_source = source_stamp.map_or(i64::MAX, elapsed_secs);
        let since_file = entries
            .iter()
            .filter_map(|e| e.last_sx_sent)
            .chain(unregistered.map(|(_, stamp)| *stamp))
            .max()
            .map_or(i64::MAX, elapsed_secs);

        if known <= RARE_FILE_SOURCES {
            // Rare: the per-source interval alone, plus the per-file floor once
            // it is no longer *very* rare.
            since_source >= SOURCECLIENTREASKS_I64
                && (known <= RARE_FILE_SOURCES / 5 || since_file >= SOURCECLIENTREASKF_I64)
        } else {
            since_source >= SOURCECLIENTREASKS_I64.saturating_mul(MINCOMMONPENALTY)
                && since_file >= SOURCECLIENTREASKF_I64.saturating_mul(MINCOMMONPENALTY)
        }
    }

    /// Test seam for the source-exchange gates: set a source's last request,
    /// where it has one, so the intervals can be exercised against a later
    /// `now` without sleeping through forty minutes of them.
    #[cfg(test)]
    fn set_sx_stamp(&mut self, file_hash: &[u8; 16], ip: Ipv4Addr, port: u16, when: Instant) {
        if let Some(entries) = self.sources.get_mut(file_hash) {
            for entry in entries.iter_mut() {
                if entry.ip == ip && entry.tcp_port == port {
                    entry.last_sx_sent = Some(when);
                }
            }
        }
        if let Some(stamp) = self.unregistered_sx_sent.get_mut(&(*file_hash, ip, port)) {
            *stamp = when;
        }
    }

    /// Record that an SX request was sent to this source.
    pub fn mark_sx_sent(&mut self, file_hash: &[u8; 16], ip: Ipv4Addr, port: u16) {
        let now = Instant::now();
        if let Some(entry) = self
            .sources
            .get_mut(file_hash)
            .and_then(|entries| entries.iter_mut().find(|e| e.ip == ip && e.tcp_port == port))
        {
            entry.last_sx_sent = Some(now);
            self.unregistered_sx_sent.remove(&(*file_hash, ip, port));
            return;
        }
        let key = (*file_hash, ip, port);
        if !self.unregistered_sx_sent.contains_key(&key)
            && self.unregistered_sx_sent.len() >= MAX_UNREGISTERED_SX_STAMPS
        {
            // A stamp older than the longest interval gates nothing any more.
            let horizon = Duration::from_secs(
                SOURCECLIENTREASKS_I64.saturating_mul(MINCOMMONPENALTY).max(0) as u64,
            );
            self.unregistered_sx_sent
                .retain(|_, stamp| now.saturating_duration_since(*stamp) < horizon);
            if self.unregistered_sx_sent.len() >= MAX_UNREGISTERED_SX_STAMPS {
                if let Some(oldest) = self
                    .unregistered_sx_sent
                    .iter()
                    .min_by_key(|(_, stamp)| **stamp)
                    .map(|(k, _)| *k)
                {
                    self.unregistered_sx_sent.remove(&oldest);
                }
            }
        }
        self.unregistered_sx_sent.insert(key, now);
    }

    /// Return non-expired HighID sources for a file (directly connectable).
    ///
    /// Excludes inbound session ports (`not_for_reconnect`) and collapses
    /// multiple reconnectable rows that share a user hash to a single preferred
    /// endpoint (UDP-capable / newest `last_seen`). Matches eMule's
    /// `CUpDownClient::Compare` identity model so resume seeding cannot treat
    /// listening + ephemeral variants as distinct sources.
    pub fn get_sources(&self, file_hash: &[u8; 16]) -> Vec<(Ipv4Addr, u16)> {
        let now = chrono::Utc::now().timestamp();
        let Some(entries) = self.sources.get(file_hash) else {
            return Vec::new();
        };

        let mut best_by_hash: HashMap<[u8; 16], &SourceEntry> = HashMap::new();
        let mut anonymous: Vec<(Ipv4Addr, u16)> = Vec::new();

        for e in entries.iter().filter(|e| {
            now.saturating_sub(e.last_seen) < SOURCE_EXPIRY_SECS
                && e.client_id == 0
                && !e.ip.is_unspecified()
                && !e.not_for_reconnect
        }) {
            if e.user_hash == [0u8; 16] {
                anonymous.push((e.ip, e.tcp_port));
                continue;
            }
            match best_by_hash.get(&e.user_hash) {
                None => {
                    best_by_hash.insert(e.user_hash, e);
                }
                Some(prev) => {
                    if Self::prefer_reconnect_entry(e, prev) {
                        best_by_hash.insert(e.user_hash, e);
                    }
                }
            }
        }

        let mut out: Vec<(Ipv4Addr, u16)> =
            best_by_hash.values().map(|e| (e.ip, e.tcp_port)).collect();
        out.extend(anonymous);
        out
    }

    /// Return true when `(ip, port)` is an inbound session-only port that
    /// must not be re-seeded as a reconnectable dial target.
    pub fn is_session_only_port(&self, file_hash: &[u8; 16], ip: Ipv4Addr, port: u16) -> bool {
        self.sources
            .get(file_hash)
            .and_then(|entries| entries.iter().find(|e| e.ip == ip && e.tcp_port == port))
            .map(|e| e.not_for_reconnect)
            .unwrap_or(false)
    }

    /// Map a PFS dial/reask candidate to a reconnectable endpoint.
    ///
    /// Ordinary listening ports pass through unchanged. Inbound session-only
    /// (ephemeral callback) ports are remapped to the peer's preferred
    /// HighID dialable address when known; otherwise `None` so callers skip
    /// the undialable ephemeral instead of wasting a TCP slot.
    pub fn remap_dial_target(
        &self,
        file_hash: &[u8; 16],
        ip: Ipv4Addr,
        port: u16,
    ) -> Option<(Ipv4Addr, u16)> {
        if !self.is_session_only_port(file_hash, ip, port) {
            return Some((ip, port));
        }
        let user_hash = self
            .get_user_hash(file_hash, ip, port)
            .or_else(|| self.find_user_hash_by_addr(ip, port))?;
        if user_hash == [0u8; 16] {
            return None;
        }
        // Prefer the same hash-deduped dialable set resume uses.
        for (dip, dport) in self.get_sources(file_hash) {
            if self.get_user_hash(file_hash, dip, dport) == Some(user_hash) {
                return Some((dip, dport));
            }
        }
        None
    }

    /// Prefer the better dialable endpoint when two rows share a user hash.
    /// On the same IP with different ports (listening vs ephemeral leftover),
    /// prefer the non-ephemeral-range port (IANA dynamic/private ≥ 49152) so
    /// a legacy row that attached UDP to an inbound connection port doesn't
    /// beat the real listening port. Then prefer UDP-capable, then newer
    /// `last_seen`.
    fn prefer_reconnect_entry(candidate: &SourceEntry, current: &SourceEntry) -> bool {
        const EPHEMERAL_START: u16 = 49152;
        if candidate.ip == current.ip && candidate.tcp_port != current.tcp_port {
            let cand_eph = candidate.tcp_port >= EPHEMERAL_START;
            let cur_eph = current.tcp_port >= EPHEMERAL_START;
            match (cand_eph, cur_eph) {
                (false, true) => return true,
                (true, false) => return false,
                _ => {}
            }
        }
        let cand_udp = candidate.udp_port > 0;
        let cur_udp = current.udp_port > 0;
        match (cand_udp, cur_udp) {
            (true, false) => true,
            (false, true) => false,
            _ => candidate.last_seen >= current.last_seen,
        }
    }

    /// Look up a stored user hash for a specific source by IP:port.
    pub fn get_user_hash(&self, file_hash: &[u8; 16], ip: Ipv4Addr, port: u16) -> Option<[u8; 16]> {
        self.sources.get(file_hash).and_then(|entries| {
            entries
                .iter()
                .find(|e| e.ip == ip && e.tcp_port == port && e.user_hash != [0u8; 16])
                .map(|e| e.user_hash)
        })
    }

    pub fn get_connect_options(&self, file_hash: &[u8; 16], ip: Ipv4Addr, port: u16) -> Option<u8> {
        self.sources.get(file_hash).and_then(|entries| {
            entries
                .iter()
                .find(|e| e.ip == ip && e.tcp_port == port)
                .map(|e| e.connect_options)
        })
    }

    /// Look up a stored user hash for a peer by IP:port across ALL tracked
    /// files. eMule keys client identity globally (`clientlist`), so a hash
    /// learned for one file (via the KAD answer-ID, source exchange, or a prior
    /// handshake) can enable TCP obfuscation for the same peer on a different
    /// file — even when the eD2K server omitted the 0x80 user hash for that
    /// source. Without this, crypt-required server HighID sources stay
    /// plaintext and get reset (`os error 10054`).
    pub fn get_user_hash_by_addr(&self, ip: Ipv4Addr, port: u16) -> Option<[u8; 16]> {
        self.addr_hash_index.get(&(ip, port)).copied()
    }

    /// Which network first told us about the peer at `ip:port`, for the UI's
    /// Origin column.
    ///
    /// Scoped to one file, unlike the identity lookups above. Those are global
    /// because an eD2k identity *is* global — the same peer has one user hash
    /// whatever it is sharing. Provenance is not: the peer serving you one file
    /// because a server listed it may be serving you another because KAD did,
    /// and answering with whichever file happened to be scanned first would put
    /// a wrong label on a row roughly at random.
    pub fn get_source_origin(
        &self,
        file_hash: &[u8; 16],
        ip: Ipv4Addr,
        port: u16,
    ) -> Option<crate::types::SourceOrigin> {
        self.origin_in_file(file_hash, ip, port)
            // Last resort: the same listening endpoint on another file. A
            // source restored from disk, or one A4AF moved, may only have
            // provenance recorded against a different hash. Prefer a label
            // over a dash (issue 121). Never overrides a value this file
            // already has — that stays per-file, so a peer found via KAD
            // for one download and a server for another still shows both.
            //
            // Read-time only: the registration paths use `origin_to_inherit` so
            // this inference is never written onto a row (and from there into
            // `sources.met`), where write-once would freeze a guess in place of
            // the authoritative answer a later announcement carries.
            .or_else(|| {
                self.sources.iter().find_map(|(fh, other)| {
                    if fh == file_hash {
                        return None;
                    }
                    other
                        .iter()
                        .find(|e| e.ip == ip && e.tcp_port == port)
                        .and_then(|e| e.origin)
                })
            })
    }

    /// The per-file half of [`Self::get_source_origin`]: this file's answer for
    /// `ip:port`, or for another row in this file that may be the same peer.
    ///
    /// A callback/push-grant lands on the peer's ephemeral port, which is a
    /// different row from the one discovery created, so the exact row alone
    /// would blank the sources that are actually working. An IP is not an
    /// identity, though — a neighbour behind the same NAT has rows here too. A
    /// row with the same user hash is the same peer; a row with no hash may be
    /// (discovery rarely learns one); a row with a *different* hash is someone
    /// else and never lends its label.
    fn origin_in_file(
        &self,
        file_hash: &[u8; 16],
        ip: Ipv4Addr,
        port: u16,
    ) -> Option<crate::types::SourceOrigin> {
        let entries = self.sources.get(file_hash)?;
        let exact = entries.iter().find(|e| e.ip == ip && e.tcp_port == port);
        if let Some(origin) = exact.and_then(|e| e.origin) {
            return Some(origin);
        }
        let user_hash = exact.map_or([0u8; 16], |e| e.user_hash);
        Self::same_peer_origin(entries, ip, user_hash).or_else(|| {
            entries
                .iter()
                .find_map(|e| (e.ip == ip && e.user_hash == [0u8; 16]).then_some(e.origin)?)
        })
    }

    /// The origin a registration may copy onto a new row for the peer at `ip`
    /// with `user_hash`: only from a row that is provably the same peer.
    ///
    /// `origin` is write-once and persisted in `sources.met`, so a same-IP
    /// guess stored here would outrank the authoritative answer a later
    /// announcement carries, across restarts. The hash-less fallback in
    /// [`Self::origin_in_file`] stays read-time only.
    fn origin_to_inherit(
        &self,
        file_hash: &[u8; 16],
        ip: Ipv4Addr,
        user_hash: [u8; 16],
    ) -> Option<crate::types::SourceOrigin> {
        Self::same_peer_origin(self.sources.get(file_hash)?, ip, user_hash)
    }

    /// A LowID row counts at any IP. It is stored at `0.0.0.0` because a
    /// firewalled peer has no address we can dial, so when it calls back from
    /// its real IP the user hash — stamped by `link_lowid_callback_identity`, or
    /// supplied by the server — is the only key the two rows share. Requiring
    /// the IP to match left every server-relayed callback without an origin.
    fn same_peer_origin(
        entries: &[SourceEntry],
        ip: Ipv4Addr,
        user_hash: [u8; 16],
    ) -> Option<crate::types::SourceOrigin> {
        if user_hash == [0u8; 16] {
            return None;
        }
        entries.iter().find_map(|e| {
            let at_peer = e.ip == ip || (e.client_id > 0 && e.ip.is_unspecified());
            (at_peer && e.user_hash == user_hash).then_some(e.origin)?
        })
    }

    /// Look up stored connect/crypt options for a peer by IP:port across ALL
    /// tracked files (see [`get_user_hash_by_addr`]).
    pub fn get_connect_options_by_addr(&self, ip: Ipv4Addr, port: u16) -> Option<u8> {
        self.addr_opts_index.get(&(ip, port)).copied()
    }

    /// Persist the source cache to disk (eMule keeps source identities in its
    /// `clientlist`/part.met so it can obfuscate connections to crypt-required
    /// peers immediately after a restart instead of getting reset until it
    /// re-learns each hash). We only persist sources that carry a user hash —
    /// those are the ones that unlock obfuscation — newest first, capped per
    /// file. Returns the number of sources written.
    ///
    /// Wire format (`sources.met`): `b"ESRC"` magic, version `1`, then
    /// `u32` file count, and per file a 16-byte hash, `u16` source count and a
    /// fixed 43-byte record per source (4 ip + 2 tcp + 2 udp + 4 server ip +
    /// 2 server port + 16 user hash + 1 options + 4 client id + 8 last_seen).
    ///
    /// After the version-1 body, a trailing `EORG` / version `1` section may
    /// list one origin tag per persisted source (16 hash + 4 ip + 2 port +
    /// 1 tag). Older builds stop after the v1 records and ignore it.
    pub fn save_to_disk(&self, path: &std::path::Path) -> std::io::Result<usize> {
        const PERSIST_PER_FILE: usize = 200;
        let now = chrono::Utc::now().timestamp();
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(b"ESRC");
        buf.push(1u8);

        let mut file_records: Vec<(&[u8; 16], Vec<&SourceEntry>)> = Vec::new();
        for (fh, entries) in &self.sources {
            let mut keep: Vec<&SourceEntry> = entries
                .iter()
                .filter(|e| {
                    e.user_hash != [0u8; 16]
                        && !e.not_for_reconnect
                        && now.saturating_sub(e.last_seen) < SOURCE_EXPIRY_SECS * 6
                })
                .collect();
            if keep.is_empty() {
                continue;
            }
            // Defense-in-depth for older sessions that may still have
            // listening + ephemeral variants both marked reconnectable:
            // persist at most one dialable endpoint per user hash.
            keep.sort_by(|a, b| {
                b.last_seen
                    .cmp(&a.last_seen)
                    .then_with(|| (b.udp_port > 0).cmp(&(a.udp_port > 0)))
            });
            let mut seen_hash = std::collections::HashSet::new();
            keep.retain(|e| seen_hash.insert(e.user_hash));
            keep.truncate(PERSIST_PER_FILE);
            file_records.push((fh, keep));
        }

        buf.extend_from_slice(&(file_records.len() as u32).to_le_bytes());
        let mut total = 0usize;
        let mut origin_records: Vec<([u8; 16], Ipv4Addr, u16, u8)> = Vec::new();
        for (fh, entries) in &file_records {
            buf.extend_from_slice(*fh);
            buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            for e in entries {
                buf.extend_from_slice(&e.ip.octets());
                buf.extend_from_slice(&e.tcp_port.to_le_bytes());
                buf.extend_from_slice(&e.udp_port.to_le_bytes());
                buf.extend_from_slice(&e.server_ip.to_le_bytes());
                buf.extend_from_slice(&e.server_port.to_le_bytes());
                buf.extend_from_slice(&e.user_hash);
                buf.push(e.connect_options);
                buf.extend_from_slice(&e.client_id.to_le_bytes());
                buf.extend_from_slice(&e.last_seen.to_le_bytes());
                if let Some(origin) = e.origin {
                    origin_records.push((**fh, e.ip, e.tcp_port, origin_to_persist_byte(origin)));
                }
                total += 1;
            }
        }
        if !origin_records.is_empty() {
            buf.extend_from_slice(b"EORG");
            buf.push(1u8);
            buf.extend_from_slice(&(origin_records.len() as u32).to_le_bytes());
            for (fh, ip, port, tag) in origin_records {
                buf.extend_from_slice(&fh);
                buf.extend_from_slice(&ip.octets());
                buf.extend_from_slice(&port.to_le_bytes());
                buf.push(tag);
            }
        }

        let tmp = path.with_extension("met.tmp");
        std::fs::write(&tmp, &buf)?;
        std::fs::rename(&tmp, path)?;
        Ok(total)
    }

    /// Load the source cache written by [`save_to_disk`], merging the entries
    /// into the in-memory map. Entries already present (same file + IP:port)
    /// are not overwritten; only their hash/options are filled in if missing.
    /// Returns the number of sources loaded.
    pub fn load_from_disk(&mut self, path: &std::path::Path) -> std::io::Result<usize> {
        let data = std::fs::read(path)?;
        if data.len() < 9 || &data[0..4] != b"ESRC" || data[4] != 1 {
            return Ok(0);
        }
        let mut pos = 5usize;
        let read_u16 = |d: &[u8], p: usize| u16::from_le_bytes([d[p], d[p + 1]]);
        let read_u32 =
            |d: &[u8], p: usize| u32::from_le_bytes([d[p], d[p + 1], d[p + 2], d[p + 3]]);
        let read_i64 = |d: &[u8], p: usize| {
            i64::from_le_bytes([
                d[p],
                d[p + 1],
                d[p + 2],
                d[p + 3],
                d[p + 4],
                d[p + 5],
                d[p + 6],
                d[p + 7],
            ])
        };

        if pos + 4 > data.len() {
            return Ok(0);
        }
        let file_count = read_u32(&data, pos);
        pos += 4;
        // Cap how many *new* file entries this load can create. Each file
        // record needs only 18 bytes (hash + src_count) regardless of how
        // many sources it actually lists, so a crafted/corrupted
        // `sources.met` could otherwise cheaply inflate `self.sources` with
        // thousands of near-empty entries well past `MAX_TRACKED_FILES` —
        // a limit normal operation (`cleanup_expired`) never lets it
        // exceed. Files already tracked (e.g. an in-progress download)
        // don't count against this budget since we're merging into them,
        // not growing the map.
        let mut new_file_budget = MAX_TRACKED_FILES.saturating_sub(self.sources.len());
        let mut loaded = 0usize;
        for _ in 0..file_count {
            if pos + 18 > data.len() {
                break;
            }
            let mut fh = [0u8; 16];
            fh.copy_from_slice(&data[pos..pos + 16]);
            pos += 16;
            let src_count = read_u16(&data, pos);
            pos += 2;
            let is_new_file = !self.sources.contains_key(&fh);
            if is_new_file {
                if new_file_budget == 0 {
                    // Still advance `pos` past this file's source records
                    // so the rest of the file parses correctly; we just
                    // don't create a tracking entry for it.
                    let skip = (src_count as usize).saturating_mul(43);
                    pos = pos.saturating_add(skip).min(data.len());
                    continue;
                }
                new_file_budget -= 1;
            }
            let entries = self.sources.entry(fh).or_default();
            for _ in 0..src_count {
                // record = 4+2+2+4+2+16+1+4+8 = 43 bytes
                if pos + 43 > data.len() {
                    pos = data.len();
                    break;
                }
                let ip = Ipv4Addr::new(data[pos], data[pos + 1], data[pos + 2], data[pos + 3]);
                let tcp_port = read_u16(&data, pos + 4);
                let udp_port = read_u16(&data, pos + 6);
                let server_ip = read_u32(&data, pos + 8);
                let server_port = read_u16(&data, pos + 12);
                let mut user_hash = [0u8; 16];
                user_hash.copy_from_slice(&data[pos + 14..pos + 30]);
                let connect_options = data[pos + 30];
                let client_id = read_u32(&data, pos + 31);
                let last_seen = read_i64(&data, pos + 35);
                pos += 43;

                // Loopback/documentation/multicast/etc. addresses have no
                // business being cached as download sources — the same
                // filter wire-injected sources are held to before ever
                // reaching a `SourceManager` (see `mod.rs`'s injection
                // path). Without this, a crafted or tampered
                // `sources.met` could seed bogus special-use IPs that get
                // forwarded to other peers via SX.
                if client_id == 0 && is_filtered_source_ip(&ip) {
                    continue;
                }

                if let Some(existing) = entries
                    .iter_mut()
                    .find(|e| e.ip == ip && e.tcp_port == tcp_port)
                {
                    if existing.user_hash == [0u8; 16] && user_hash != [0u8; 16] {
                        existing.user_hash = user_hash;
                    }
                    if existing.connect_options == 0 {
                        existing.connect_options = connect_options;
                    }
                    continue;
                }
                if entries.len() >= self.max_per_file {
                    continue;
                }
                entries.push(SourceEntry {
                    ip,
                    tcp_port,
                    udp_port,
                    server_ip,
                    server_port,
                    last_seen,
                    user_hash,
                    connect_options,
                    client_id,
                    last_asked: None,
                    last_sx_sent: None,
                    last_callback_at: None,
                    callback_answered_at: None,
                    hash_from_gossip: false,
                    not_for_reconnect: false,
                    // Filled from the trailing `EORG` section after every v1
                    // record is in, so a v1-only file still loads.
                    origin: None,
                });
                loaded += 1;
            }
        }
        // Trailing origin section. Optional, so a v1 file written by an older
        // build still loads; tags only fill rows that have no origin yet.
        if pos + 9 <= data.len() && &data[pos..pos + 4] == b"EORG" && data[pos + 4] == 1 {
            pos += 5;
            let origin_count = read_u32(&data, pos);
            pos += 4;
            for _ in 0..origin_count {
                if pos + 23 > data.len() {
                    break;
                }
                let mut fh = [0u8; 16];
                fh.copy_from_slice(&data[pos..pos + 16]);
                let ip = Ipv4Addr::new(data[pos + 16], data[pos + 17], data[pos + 18], data[pos + 19]);
                let tcp_port = read_u16(&data, pos + 20);
                let tag = data[pos + 22];
                pos += 23;
                let Some(origin) = origin_from_persist_byte(tag) else {
                    continue;
                };
                if let Some(entries) = self.sources.get_mut(&fh) {
                    if let Some(existing) = entries
                        .iter_mut()
                        .find(|e| e.ip == ip && e.tcp_port == tcp_port)
                    {
                        if existing.origin.is_none() {
                            existing.origin = Some(origin);
                        }
                    }
                }
            }
        }
        // Collapse legacy dual-port rows that older builds persisted for the
        // same peer (listening + ephemeral both reconnectable). Keep the
        // preferred dialable endpoint; mark the rest session-only so they
        // age out and never re-seed resume.
        self.collapse_legacy_reconnect_duplicates();
        self.rebuild_addr_index();
        Ok(loaded)
    }

    /// After loading `sources.met`, mark surplus HighID rows that share a
    /// user hash as `not_for_reconnect` so resume cannot re-immortalize them.
    fn collapse_legacy_reconnect_duplicates(&mut self) {
        for entries in self.sources.values_mut() {
            let mut best_idx: HashMap<[u8; 16], usize> = HashMap::new();
            for (i, e) in entries.iter().enumerate() {
                if e.not_for_reconnect
                    || e.client_id != 0
                    || e.ip.is_unspecified()
                    || e.user_hash == [0u8; 16]
                {
                    continue;
                }
                match best_idx.get(&e.user_hash).copied() {
                    None => {
                        best_idx.insert(e.user_hash, i);
                    }
                    Some(prev_i) => {
                        let prefer_new = {
                            let cand = &entries[i];
                            let prev = &entries[prev_i];
                            Self::prefer_reconnect_entry(cand, prev)
                        };
                        if prefer_new {
                            best_idx.insert(e.user_hash, i);
                        }
                    }
                }
            }
            for (i, e) in entries.iter_mut().enumerate() {
                if e.not_for_reconnect
                    || e.client_id != 0
                    || e.ip.is_unspecified()
                    || e.user_hash == [0u8; 16]
                {
                    continue;
                }
                if best_idx.get(&e.user_hash).copied() != Some(i) {
                    e.not_for_reconnect = true;
                }
            }
        }
    }

    /// Register a LowID source (behind NAT, needs server callback to reach).
    ///
    /// `origin` is the caller's, not `Server`, even though every row here
    /// carries a server address. That address is how the peer is *reached* — a
    /// LowID peer is only reachable by asking a server to relay a callback —
    /// and says nothing about who *found* it. KAD source searches and source
    /// exchange both hand us LowID peers complete with the server they are
    /// registered on, and labelling those "Server" would be the same conflation
    /// that made the first version of this column unreliable.
    #[allow(clippy::too_many_arguments)]
    pub fn register_lowid_source(
        &mut self,
        file_hash: [u8; 16],
        client_id: u32,
        port: u16,
        server_ip: u32,
        server_port: u16,
        user_hash: [u8; 16],
        connect_options: u8,
        origin: Option<crate::types::SourceOrigin>,
    ) {
        // A zero LowID is not a source. It cannot be called back
        // (`get_lowid_sources_needing_callback` requires `client_id > 0`), it is
        // never returned by `get_sources` or advertised over SX because the row
        // carries `Ipv4Addr::UNSPECIFIED`, and it is the one value the dedup
        // below cannot match on — so accepting it meant an identical packet
        // pushed a fresh unusable row every time, evicting a real source once the
        // list was full. Callers classify LowID as `hybrid_id < 16_777_216`,
        // which includes zero, so the guard belongs here.
        if client_id == 0 {
            return;
        }

        let now = chrono::Utc::now().timestamp();
        let entries = self.sources.entry(file_hash).or_default();
        // The server that handed out the ID knows who holds it now; anyone
        // else only fills in what is missing. Taken at their word, one
        // source exchange could point a good row at another port or hash,
        // and the peer's callback was then not recognised.
        let gossip = matches!(
            origin,
            Some(
                crate::types::SourceOrigin::Exchange
                    | crate::types::SourceOrigin::Kad
                    | crate::types::SourceOrigin::Ember
            )
        );

        // A LowID `client_id` is only unique *within one server* — different
        // servers routinely hand out the same low IDs to different peers. Key
        // the dedup on `(client_id, server)` so a same-numbered LowID source
        // learned from another server can't silently overwrite (and thereby
        // lose the reachability of) an already-tracked peer.
        if let Some(existing) = entries.iter_mut().find(|e| {
            e.client_id == client_id
                && client_id > 0
                && e.server_ip == server_ip
                && e.server_port == server_port
        }) {
            if gossip
                && user_hash != [0u8; 16]
                && existing.user_hash != [0u8; 16]
                && existing.user_hash != user_hash
            {
                // About some other peer. It does not refresh the row either:
                // if the ID has changed hands, ours must be free to expire.
                return;
            }
            existing.last_seen = now;
            if !gossip || existing.tcp_port == 0 {
                existing.tcp_port = port;
            }
            existing.server_ip = server_ip;
            existing.server_port = server_port;
            if user_hash != [0u8; 16] {
                if existing.user_hash != user_hash {
                    existing.callback_answered_at = None;
                    existing.hash_from_gossip = gossip;
                } else if !gossip {
                    existing.hash_from_gossip = false;
                }
                existing.user_hash = user_hash;
            } else if !gossip && existing.hash_from_gossip {
                // Many server answers carry no hash, and each keeps the row
                // alive. A hash only gossip gave would then stand for good,
                // right or wrong; without one, the callback itself tells.
                existing.user_hash = [0u8; 16];
                existing.hash_from_gossip = false;
            }
            if connect_options != 0 && (!gossip || existing.connect_options == 0) {
                existing.connect_options = connect_options;
            }
            // Write-once, as in `register_source_full_server_ex`: whoever found
            // the peer keeps the label, and a row that has none yet can still
            // acquire one.
            if existing.origin.is_none() {
                existing.origin = origin;
            }
            return;
        }

        let evicted = if entries.len() >= self.max_per_file {
            // Same policy as the HighID path: dropping the plain oldest row
            // let a server hand us `max_per_file` distinct LowID ids and
            // evict a real, already-contacted source on every insert.
            let evict_idx = source_eviction_index(entries);
            let row = entries.remove(evict_idx);
            Some((row.ip, row.tcp_port))
        } else {
            None
        };

        entries.push(SourceEntry {
            ip: Ipv4Addr::UNSPECIFIED,
            tcp_port: port,
            udp_port: 0,
            server_ip,
            server_port,
            last_seen: now,
            user_hash,
            connect_options,
            client_id,
            last_asked: None,
            last_sx_sent: None,
            last_callback_at: None,
            callback_answered_at: None,
            hash_from_gossip: gossip && user_hash != [0u8; 16],
            not_for_reconnect: false,
            origin,
        });
        if let Some((ev_ip, ev_port)) = evicted {
            self.unindex_addr(ev_ip, ev_port, 1);
        }
        self.enforce_file_cap();
    }

    /// Return non-expired LowID sources that haven't had a callback requested
    /// within `min_interval_secs` (eMule: FILEREASKTIME ≈ 29 min).
    /// Only returns sources on the specified server.
    pub fn get_lowid_sources_needing_callback(
        &self,
        file_hash: &[u8; 16],
        server_ip: u32,
        server_port: u16,
        min_interval_secs: i64,
    ) -> Vec<u32> {
        let now = chrono::Utc::now().timestamp();
        let min_interval = Duration::from_secs(min_interval_secs.max(0) as u64);
        self.sources
            .get(file_hash)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|e| {
                        e.client_id > 0
                            && now.saturating_sub(e.last_seen) < SOURCE_EXPIRY_SECS
                            && e.server_ip == server_ip
                            && e.server_port == server_port
                            && e.last_callback_at.is_none_or(|at| at.elapsed() >= min_interval)
                    })
                    .map(|e| e.client_id)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// L-2 helper: return every (file_hash, client_id) pair eligible
    /// for a callback request through `(server_ip, server_port)` —
    /// across **all** files we know sources for. Called when we
    /// successfully (re)connect TCP to a server, so we can request
    /// callbacks for LowID sources that were learned earlier via UDP
    /// from that same server but couldn't be reached because we
    /// weren't TCP-connected to it at the time.
    ///
    /// Without this, UDP-discovered LowID sources from a non-current
    /// server were stored but never reachable — the original audit
    /// flagged this as an effectively-dead source population.
    pub fn get_lowid_sources_for_server(
        &self,
        server_ip: u32,
        server_port: u16,
        min_interval_secs: i64,
    ) -> Vec<([u8; 16], u32)> {
        let now = chrono::Utc::now().timestamp();
        let min_interval = Duration::from_secs(min_interval_secs.max(0) as u64);
        let mut out = Vec::new();
        for (file_hash, entries) in &self.sources {
            for e in entries {
                if e.client_id == 0 {
                    continue;
                }
                if e.server_ip != server_ip || e.server_port != server_port {
                    continue;
                }
                if now.saturating_sub(e.last_seen) >= SOURCE_EXPIRY_SECS {
                    continue;
                }
                if e.last_callback_at.is_some_and(|at| at.elapsed() < min_interval) {
                    continue;
                }
                out.push((*file_hash, e.client_id));
            }
        }
        out
    }

    /// Record that OP_CALLBACKREQUEST was sent for a LowID source. Now that
    /// `register_lowid_source` keeps one row per `(client_id, server)`, a file
    /// can legitimately hold several rows sharing a `client_id` (the same low ID
    /// handed out by different servers). We only hold a TCP link to one server
    /// at a time and request callbacks through it, but throttling *every* row
    /// with this `client_id` is the safe choice: it stops the per-cycle re-ask
    /// loop from re-sending immediately, and the rare over-throttle of a
    /// different server's identically-numbered row merely defers its callback by
    /// one `FILEREASKTIME` window — far better than a callback-spam loop.
    pub fn mark_callback_sent(&mut self, file_hash: &[u8; 16], client_id: u32) {
        let now = Instant::now();
        if let Some(entries) = self.sources.get_mut(file_hash) {
            for entry in entries.iter_mut().filter(|e| e.client_id == client_id) {
                entry.last_callback_at = Some(now);
            }
        }
    }

    /// Make the LowID source with `user_hash` due an `OP_CALLBACKREQUEST` on
    /// the next sweep, for a browse the user just asked for. Only a live
    /// (non-expired) row on the currently connected server whose identity an
    /// earlier answer confirmed — matching `get_lowid_sources_needing_callback`.
    pub fn hurry_lowid_callback(
        &mut self,
        file_hash: &[u8; 16],
        user_hash: [u8; 16],
        server_ip: u32,
        server_port: u16,
    ) -> bool {
        if user_hash == [0u8; 16] {
            return false;
        }
        let now = chrono::Utc::now().timestamp();
        let Some(entries) = self.sources.get_mut(file_hash) else {
            return false;
        };
        let mut hurried = false;
        for entry in entries.iter_mut().filter(|e| {
            e.client_id > 0
                && e.user_hash == user_hash
                && e.callback_answered_at.is_some()
                && e.server_ip == server_ip
                && e.server_port == server_port
                && now.saturating_sub(e.last_seen) < SOURCE_EXPIRY_SECS
        }) {
            entry.last_callback_at = None;
            hurried = true;
        }
        hurried
    }

    /// Same as [`Self::hurry_lowid_callback`] across the active/pending
    /// download files `active_files`, for a browse started outside a specific
    /// download (Uploads, Queue, Clients).
    pub fn hurry_lowid_callback_any(
        &mut self,
        active_files: &[[u8; 16]],
        user_hash: [u8; 16],
        server_ip: u32,
        server_port: u16,
    ) -> bool {
        if user_hash == [0u8; 16] {
            return false;
        }
        let mut hurried = false;
        for file_hash in active_files {
            if self.hurry_lowid_callback(file_hash, user_hash, server_ip, server_port) {
                hurried = true;
            }
        }
        hurried
    }

    /// Link a just-connected server-LowID callback to the LowID source row we
    /// already track for it, stamping the peer's now-known user hash so the
    /// swarm isn't double-counted.
    ///
    /// A LowID source is learned from a server source list as
    /// `(client_id, listening_port, server)` with an unknown user hash and no
    /// routable IP. When the peer answers our `OP_CALLBACKREQUEST` it connects
    /// from an *ephemeral* port, and that live connection is separately
    /// registered as an ordinary `(real_ip, ephemeral_port, hash)` row. Without
    /// linking the two, `source_count` (which de-dupes by user hash) counts the
    /// peer twice — once as the hash-less LowID row, once as the hashed live row.
    ///
    /// We match by `(server, listening_port)` because the peer's Hello carries
    /// its *listening* port, not the ephemeral source port of this connection.
    /// We only stamp the hash + refresh `last_seen`; the row stays LowID (its
    /// `client_id` and unspecified IP are untouched) so reconnects still go via
    /// a fresh server callback — a LowID peer is never directly dialable.
    ///
    /// Disambiguation is deliberately conservative: if a row already carries
    /// this exact hash we just refresh it, otherwise we stamp only when there is
    /// *exactly one* hash-less candidate. Two hash-less LowID peers from the
    /// same server that both advertise the same listening port (e.g. the 4662
    /// default) are indistinguishable here, so we leave them alone rather than
    /// risk pinning the wrong identity onto a peer. `listening_port == 0` or a
    /// zero `user_hash` matches nothing.
    ///
    /// Only for a connection [`Self::find_answered_callback_files`] took for a
    /// callback answer, and only rows it could have matched take part: a hash
    /// is stamped only onto a row still waiting for its answer, and a known
    /// hash counts only once confirmed or while waiting. The linked row's
    /// request is then answered.
    pub fn link_lowid_callback_identity(
        &mut self,
        server_ip: u32,
        server_port: u16,
        listening_port: u16,
        user_hash: [u8; 16],
    ) {
        if listening_port == 0 || user_hash == [0u8; 16] {
            return;
        }
        let now = chrono::Utc::now().timestamp();
        let answered_at = Instant::now();
        for entries in self.sources.values_mut() {
            let mut exact_idx: Option<usize> = None;
            let mut hashless_idx: Option<usize> = None;
            let mut hashless_count = 0usize;
            for (i, e) in entries.iter().enumerate() {
                if e.client_id > 0
                    && e.tcp_port == listening_port
                    && e.server_ip == server_ip
                    && e.server_port == server_port
                {
                    if e.user_hash == user_hash
                        && (e.callback_answered_at.is_some() || e.awaits_callback_answer())
                    {
                        exact_idx = Some(i);
                        break;
                    } else if e.user_hash == [0u8; 16] && e.awaits_callback_answer() {
                        hashless_count += 1;
                        hashless_idx = Some(i);
                    }
                }
            }
            let linked = exact_idx.or(hashless_idx.filter(|_| hashless_count == 1));
            if let Some(i) = linked {
                entries[i].user_hash = user_hash;
                entries[i].last_seen = now;
                entries[i].callback_answered_at = Some(answered_at);
                entries[i].hash_from_gossip = false;
            }
        }
    }

    /// Files with a LowID source on `(server_ip, server_port)` listening on
    /// `tcp_port` (0 = any) that could be the peer with `user_hash`.
    ///
    /// Rows carrying that hash win. Failing those, a row whose hash is still
    /// unknown matches only when it is the sole candidate; a row that already
    /// knows a different hash is another peer, whatever its port.
    pub fn find_lowid_files_by_port(
        &self,
        server_ip: u32,
        server_port: u16,
        tcp_port: u16,
        user_hash: Option<[u8; 16]>,
    ) -> Vec<[u8; 16]> {
        self.lowid_files_matching(server_ip, server_port, tcp_port, user_hash, false)
    }

    /// The files an inbound connection answers an `OP_CALLBACKREQUEST` of ours
    /// for: [`Self::find_lowid_files_by_port`], counting only rows still
    /// waiting for the answer to one we sent within
    /// [`SERVER_CALLBACK_ANSWER_WINDOW`]. A peer that merely listens on the
    /// same port as a LowID source — 4662 for most — is otherwise taken for
    /// it, and its upload request is never served.
    ///
    /// A row whose hash an earlier answer confirmed matches that hash at any
    /// time: a LowID uploader dials us when it grants the slot we queued for,
    /// long after the callback that queued us.
    pub fn find_answered_callback_files(
        &self,
        server_ip: u32,
        server_port: u16,
        tcp_port: u16,
        user_hash: Option<[u8; 16]>,
    ) -> Vec<[u8; 16]> {
        if tcp_port == 0 {
            return Vec::new();
        }
        self.lowid_files_matching(server_ip, server_port, tcp_port, user_hash, true)
    }

    /// When we asked the LowID source of `file` that is `user_hash` to call back,
    /// if it has yet to answer. For the files
    /// [`Self::find_answered_callback_files`] found by that hash.
    pub fn callback_awaited_since(
        &self,
        file: &[u8; 16],
        server_ip: u32,
        server_port: u16,
        tcp_port: u16,
        user_hash: [u8; 16],
    ) -> Option<Instant> {
        self.sources
            .get(file)?
            .iter()
            .filter(|e| {
                e.client_id > 0
                    && e.tcp_port == tcp_port
                    && e.server_ip == server_ip
                    && e.server_port == server_port
                    && e.user_hash == user_hash
                    && e.awaits_callback_answer()
            })
            .filter_map(|e| e.last_callback_at)
            .max()
    }

    fn lowid_files_matching(
        &self,
        server_ip: u32,
        server_port: u16,
        tcp_port: u16,
        user_hash: Option<[u8; 16]>,
        callback_answers_only: bool,
    ) -> Vec<[u8; 16]> {
        let now = chrono::Utc::now().timestamp();
        let files_where = |identity: &dyn Fn(&SourceEntry) -> bool| -> Vec<[u8; 16]> {
            self.sources
                .iter()
                .filter_map(|(file_hash, entries)| {
                    entries
                        .iter()
                        .any(|e| {
                            now.saturating_sub(e.last_seen) < SOURCE_EXPIRY_SECS
                                && e.client_id > 0
                                && (tcp_port == 0 || e.tcp_port == tcp_port)
                                && e.server_ip == server_ip
                                && e.server_port == server_port
                                && identity(e)
                        })
                        .then_some(*file_hash)
                })
                .collect()
        };
        let awaiting = |e: &SourceEntry| !callback_answers_only || e.awaits_callback_answer();

        let candidates = match user_hash.filter(|h| *h != [0u8; 16]) {
            Some(hash) => {
                let exact = files_where(&|e| {
                    e.user_hash == hash && (e.callback_answered_at.is_some() || awaiting(e))
                });
                if !exact.is_empty() {
                    return exact;
                }
                files_where(&|e| e.user_hash == [0u8; 16] && awaiting(e))
            }
            None => files_where(&awaiting),
        };
        if candidates.len() == 1 {
            candidates
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// eMule's source-exchange gates, which Ember applied one of. A file past
    /// `RARE_FILE` sources is asked on a four-fold interval, and one past the
    /// soft cap is not asked at all — the difference between 40 minutes with no
    /// ceiling and eMule's 160 with one.
    #[test]
    fn source_exchange_backs_off_once_a_file_stops_being_rare() {
        let hash = [0xA1u8; 16];
        let mut sm = SourceManager::new();
        let peer = Ipv4Addr::new(10, 0, 0, 1);

        let t0 = Instant::now();
        let after = |s: i64| t0 + Duration::from_secs(s as u64);

        // A rare file: one source, never asked. Always allowed.
        sm.register_source(hash, peer, 4662, None);
        assert!(sm.can_request_sources_for_at(&hash, peer, 4662, t0));

        // Asked recently — the per-source interval holds it off either way.
        sm.set_sx_stamp(&hash, peer, 4662, t0);
        assert!(!sm.can_request_sources_for_at(&hash, peer, 4662, after(60)));

        // Past the per-source interval, still rare, so it may ask again.
        assert!(
            sm.can_request_sources_for_at(&hash, peer, 4662, after(SOURCECLIENTREASKS_I64 + 1)),
            "a rare file may re-ask on the plain 40-minute interval"
        );

        // Now make the file common. The same elapsed time is no longer enough:
        // `MINCOMMONPENALTY` multiplies both clocks.
        for i in 0..RARE_FILE_SOURCES as u32 {
            sm.register_source(hash, Ipv4Addr::from(0x0B00_0000 + i), 4662, None);
        }
        assert!(
            !sm.can_request_sources_for_at(&hash, peer, 4662, after(SOURCECLIENTREASKS_I64 + 1)),
            "a common file must wait SOURCECLIENTREASKS * MINCOMMONPENALTY"
        );
        assert!(sm.can_request_sources_for_at(
            &hash,
            peer,
            4662,
            after(SOURCECLIENTREASKS_I64 * MINCOMMONPENALTY + 1),
        ));
    }

    /// The other half: past the soft cap a file has enough sources and asking
    /// for more is pure overhead, so the answer is no regardless of timing.
    #[test]
    fn source_exchange_stops_at_the_soft_cap() {
        let hash = [0xA2u8; 16];
        let mut sm = SourceManager::new();
        sm.set_max_per_file(400);
        let peer = Ipv4Addr::new(10, 0, 0, 1);
        sm.register_source(hash, peer, 4662, None);

        // Fill past `max_per_file * 9 / 10`.
        let soft_cap = 400usize * 9 / 10;
        for i in 0..soft_cap as u32 {
            sm.register_source(hash, Ipv4Addr::from(0x0C00_0000 + i), 4662, None);
        }
        assert!(
            !sm.can_request_sources_for(&hash, peer, 4662),
            "past the soft cap eMule stops asking entirely"
        );
    }

    /// A source reached on an address we hold no row for used to be asked on
    /// every connection: the gate answered yes before any check, and marking
    /// the request had nowhere to record it.
    #[test]
    fn source_exchange_gates_an_address_with_no_row() {
        let hash = [0xA3u8; 16];
        let mut sm = SourceManager::new();
        let stranger = Ipv4Addr::new(10, 0, 0, 7);

        assert!(sm.can_request_sources_for(&hash, stranger, 4662));
        sm.mark_sx_sent(&hash, stranger, 4662);
        assert!(
            !sm.can_request_sources_for(&hash, stranger, 4662),
            "the per-source interval applies without a row"
        );
        let t0 = Instant::now();
        sm.set_sx_stamp(&hash, stranger, 4662, t0);
        assert!(sm.can_request_sources_for_at(
            &hash,
            stranger,
            4662,
            t0 + Duration::from_secs(SOURCECLIENTREASKS_I64 as u64 + 1),
        ));

        // The stamp also feeds the per-file floor once the file is not very rare.
        for i in 0..(RARE_FILE_SOURCES / 5 + 1) as u32 {
            sm.register_source(hash, Ipv4Addr::from(0x0D00_0000 + i), 4662, None);
        }
        sm.mark_sx_sent(&hash, stranger, 4662);
        assert!(
            !sm.can_request_sources_for(&hash, Ipv4Addr::from(0x0D00_0000), 4662),
            "asking anyone about this file starts the per-file floor"
        );

        // And the soft cap holds for an address with no row.
        sm.set_max_per_file(400);
        for i in 0..(400u32 * 9 / 10) {
            sm.register_source(hash, Ipv4Addr::from(0x0E00_0000 + i), 4662, None);
        }
        assert!(!sm.can_request_sources_for(&hash, Ipv4Addr::new(10, 0, 0, 8), 4662));
    }

    #[test]
    fn unregistered_sx_stamps_are_bounded() {
        let hash = [0xA4u8; 16];
        let mut sm = SourceManager::new();
        for i in 0..(MAX_UNREGISTERED_SX_STAMPS as u32 + 10) {
            sm.mark_sx_sent(&hash, Ipv4Addr::from(0x0F00_0000 + i), 4662);
        }
        assert_eq!(sm.unregistered_sx_sent.len(), MAX_UNREGISTERED_SX_STAMPS);

        // Registering the address moves the stamp onto the row.
        let ip = Ipv4Addr::from(0x0F00_0000 + MAX_UNREGISTERED_SX_STAMPS as u32);
        sm.register_source(hash, ip, 4662, None);
        sm.mark_sx_sent(&hash, ip, 4662);
        assert!(!sm.unregistered_sx_sent.contains_key(&(hash, ip, 4662)));
        assert!(!sm.can_request_sources_for(&hash, ip, 4662));

        sm.remove_file(&hash);
        assert!(sm.unregistered_sx_sent.is_empty());
    }

    /// Fixed unix "now" for the reask-expiry checks, with an endorsement that
    /// outlives it by a wide margin so tests unrelated to expiry are unaffected.
    const TEST_NOW: i64 = 1_000_000;
    const TEST_ENDORSED_UNTIL: i64 = 4_000_000_000;

    #[test]
    fn failure_score_decays_after_queue_progress() {
        let hash = [0x11; 16];
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 4672));

        pfs.set_failed_with_penalty(ip, 4662, 4, None);
        assert_eq!(pfs.sources[0].fail_count, 4);

        pfs.set_on_queue(ip, 4662, Some(10), None);
        assert_eq!(pfs.sources[0].fail_count, 3);

        pfs.set_none_needed_parts(ip, 4662, None);
        assert_eq!(pfs.sources[0].fail_count, 2);
    }

    #[test]
    fn sources_ready_for_reask_prioritizes_queue_rank() {
        let hash = [0x22; 16];
        let a = Ipv4Addr::new(1, 1, 1, 1);
        let b = Ipv4Addr::new(2, 2, 2, 2);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(a, 4662, 4672));
        assert!(pfs.add_source_full(b, 4663, 4673));

        pfs.set_on_queue(a, 4662, Some(50), None);
        pfs.set_on_queue(b, 4663, Some(5), None);
        let now = Instant::now() + Duration::from_secs(2000);

        let ready = pfs.sources_ready_for_reask_at(now);
        assert_eq!(ready, vec![(b, 4663), (a, 4662)]);
    }

    #[test]
    fn purge_dead_sources_removes_only_heavily_penalized_entries() {
        let hash = [0x33; 16];
        let keep_ip = Ipv4Addr::new(3, 3, 3, 3);
        let drop_ip = Ipv4Addr::new(4, 4, 4, 4);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(keep_ip, 4662, 0));
        assert!(pfs.add_source_full(drop_ip, 4663, 0));

        pfs.set_failed_with_penalty(keep_ip, 4662, 3, None);
        pfs.set_failed_with_penalty(drop_ip, 4663, 9, None);
        pfs.purge_dead_sources();

        assert_eq!(pfs.sources.len(), 1);
        assert_eq!(pfs.sources[0].ip, keep_ip);
    }

    #[test]
    fn source_count_excludes_expired_but_keeps_them_stored() {
        // Regression: the per-download "known sources" figure climbed on every
        // close/reopen because `source_count` returned the raw vec length,
        // counting stale entries that `sources.met` retains (6×expiry) for
        // crypt/user-hash lookups and reloads on startup. The count must
        // reflect only live (non-expired) sources, while expired entries stay
        // in the map for their hash-lookup purpose.
        let hash = [0x55; 16];
        let mut sm = SourceManager::new();
        let live = Ipv4Addr::new(7, 7, 7, 7);
        let stale = Ipv4Addr::new(8, 8, 8, 8);
        sm.register_source(hash, live, 4662, None);
        sm.register_source(hash, stale, 4663, None);
        assert_eq!(sm.source_count(&hash), 2);

        let now = chrono::Utc::now().timestamp();
        for e in sm.sources.get_mut(&hash).unwrap().iter_mut() {
            if e.ip == stale {
                e.last_seen = now - (SOURCE_EXPIRY_SECS + 60);
            }
        }

        assert_eq!(
            sm.source_count(&hash),
            1,
            "expired source must not be counted"
        );
        assert_eq!(
            sm.sources.get(&hash).map(|v| v.len()),
            Some(2),
            "expired source must remain stored for crypt/user-hash lookups"
        );
    }

    #[test]
    fn kad_callback_reask_is_immediate_for_new_sources() {
        let hash = [0x44; 16];
        let ip = Ipv4Addr::new(5, 5, 5, 5);
        let buddy = Ipv4Addr::new(6, 6, 6, 6);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_kad_callback_buddy(ip, 4662, buddy, 4672, [0xAA; 16], Some([0xBB; 16]), true);
        assert!(pfs.callback_reask_due(ip, 4662, None));
        pfs.mark_callback_requested(ip, 4662, None);
        assert!(!pfs.callback_reask_due(ip, 4662, None));
    }

    /// A browse asked for a firewalled source makes its buddy callback due at
    /// once, without spending an attempt; a row with no callback route is
    /// left alone.
    #[test]
    fn a_browse_hurries_only_a_row_waiting_on_a_callback() {
        let hash = [0x45; 16];
        let ip = Ipv4Addr::new(5, 5, 5, 6);
        let user = [0xBC; 16];
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        assert!(!pfs.hurry_callback(ip, 4662, None), "no buddy, nothing to hurry");

        pfs.set_kad_callback_buddy(ip, 4662, Ipv4Addr::new(6, 6, 6, 7), 4672, [0xAA; 16], Some(user), true);
        pfs.mark_callback_requested(ip, 4662, None);
        assert!(!pfs.callback_reask_due(ip, 4662, None));
        let attempts = pfs.callback_attempts(ip, 4662, None);

        assert!(pfs.hurry_callback(Ipv4Addr::new(9, 9, 9, 9), 1, Some(user)), "found by user hash");
        assert!(pfs.callback_reask_due(ip, 4662, None));
        assert_eq!(pfs.callback_attempts(ip, 4662, None), attempts);

        // Once the source has called back and queued us, Browse can still send
        // one callback without disturbing the OnQueue state or spending attempts.
        pfs.mark_callback_requested(ip, 4662, None);
        pfs.set_on_queue(ip, 4662, Some(17), None);
        assert!(!pfs.callback_reask_due(ip, 4662, None));
        let queued_attempts = pfs.callback_attempts(ip, 4662, None);
        assert!(pfs.hurry_callback(ip, 4662, Some(user)));
        assert!(pfs.callback_reask_due(ip, 4662, None));
        pfs.mark_callback_requested(ip, 4662, None);
        assert!(!pfs.callback_reask_due(ip, 4662, None), "one-shot flag clears after send");
        assert_eq!(pfs.callback_attempts(ip, 4662, None), queued_attempts);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::OnQueue { rank: Some(17) }));
    }

    /// Only a LowID row whose identity a callback confirmed is hurried, and
    /// clearing its stamp puts it back among those needing a callback.
    #[test]
    fn a_browse_hurries_a_confirmed_lowid_callback() {
        let file = [0x46; 16];
        let inactive_file = [0x47; 16];
        let user = [0xCD; 16];
        let (server_ip, server_port) = (0x0102_0304, 4661);
        let (other_ip, other_port) = (0x0506_0708, 4661);
        let mut sm = SourceManager::new();
        sm.register_lowid_source(file, 1234, 4662, server_ip, server_port, user, 0, None);
        assert!(
            !sm.hurry_lowid_callback(&file, user, server_ip, server_port),
            "the hash was never confirmed"
        );

        sm.mark_callback_sent(&file, 1234);
        sm.link_lowid_callback_identity(server_ip, server_port, 4662, user);
        assert!(sm
            .get_lowid_sources_needing_callback(&file, server_ip, server_port, FILEREASKTIME_SECS)
            .is_empty());
        assert!(
            !sm.hurry_lowid_callback(&file, user, other_ip, other_port),
            "wrong server must not match"
        );
        assert!(
            !sm.hurry_lowid_callback_any(&[inactive_file], user, server_ip, server_port),
            "inactive download must not match"
        );
        assert!(sm.hurry_lowid_callback_any(&[inactive_file, file], user, server_ip, server_port));
        assert_eq!(
            sm.get_lowid_sources_needing_callback(&file, server_ip, server_port, FILEREASKTIME_SECS),
            vec![1234]
        );
        assert!(!sm.hurry_lowid_callback(&file, [0xEE; 16], server_ip, server_port));

        // Expired rows must not be hurried.
        sm.mark_callback_sent(&file, 1234);
        for e in sm.sources.get_mut(&file).unwrap().iter_mut() {
            e.last_seen -= SOURCE_EXPIRY_SECS + 60;
        }
        assert!(!sm.hurry_lowid_callback(&file, user, server_ip, server_port));
    }

    #[test]
    fn addr_indexes_stay_bounded_and_synchronized_across_eviction_removal_and_relocation() {
        let file = [0x91; 16];
        let mut sm = SourceManager::new();
        sm.set_max_per_file(50);

        // Flood 200 distinct peers into one file capped at 50: secondary
        // indexes must stay bounded by live entries and evicted rows must vanish.
        for i in 0..200u32 {
            let ip = Ipv4Addr::new(198, 51, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8);
            let mut hash = [0x10u8; 16];
            hash[0..4].copy_from_slice(&i.to_le_bytes());
            sm.register_source_full_opts(file, ip, 4662, 0, hash, 0x03, None);
        }
        assert!(
            sm.addr_hash_index.len() <= 50 && sm.addr_opts_index.len() <= 50,
            "secondary indexes must not grow past live entries on per-file eviction"
        );
        let evicted_ip = Ipv4Addr::new(198, 51, 0, 0);
        assert_eq!(sm.find_user_hash_by_addr(evicted_ip, 4662), None);
        assert_eq!(sm.get_connect_options_by_addr(evicted_ip, 4662), None);

        // Direct removal clears the secondary index too.
        let kept_ip = Ipv4Addr::new(198, 51, 0, 199);
        assert!(sm.find_user_hash_by_addr(kept_ip, 4662).is_some());
        sm.remove_source(&file, &kept_ip, 4662);
        assert_eq!(sm.find_user_hash_by_addr(kept_ip, 4662), None);
        assert_eq!(sm.get_connect_options_by_addr(kept_ip, 4662), None);

        // Relocation (including onto an existing hashless row) drops the old
        // endpoint and indexes the new one.
        let old_ip = Ipv4Addr::new(203, 0, 113, 10);
        let new_ip = Ipv4Addr::new(203, 0, 113, 20);
        let peer_hash = [0xAB; 16];
        sm.register_source_full_opts(file, old_ip, 4662, 0, peer_hash, 0x05, None);
        sm.register_source_full_opts(file, new_ip, 5662, 0, [0u8; 16], 0, None);
        assert_eq!(sm.find_user_hash_by_addr(new_ip, 5662), None);
        let moved = sm.relocate_user_hash(peer_hash, new_ip, 5662);
        assert!(!moved.is_empty());
        assert_eq!(sm.find_user_hash_by_addr(old_ip, 4662), None);
        assert_eq!(sm.get_connect_options_by_addr(old_ip, 4662), None);
        assert_eq!(sm.find_user_hash_by_addr(new_ip, 5662), Some(peer_hash));
        assert_eq!(sm.get_connect_options_by_addr(new_ip, 5662), Some(0x05));
    }

    /// The active-download source search re-reports a firewalled peer every
    /// few minutes. A row that already holds our place in that peer's queue
    /// keeps it: only the buddy route is refreshed, and no callback is due.
    #[test]
    fn a_callback_rediscovery_leaves_a_queued_row_alone() {
        let hash = [0x4B; 16];
        let ip = Ipv4Addr::new(5, 5, 5, 9);
        let buddy = Ipv4Addr::new(6, 6, 6, 9);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_on_queue(ip, 4662, Some(42), None);

        pfs.set_kad_callback_buddy(ip, 4662, buddy, 4672, [0xAA; 16], Some([0xBB; 16]), false);
        assert!(matches!(
            pfs.sources[0].state,
            DownloadSourceState::OnQueue { rank: Some(42) }
        ));
        assert_eq!(pfs.sources[0].callback_buddy_ip, Some(buddy));
        assert!(!pfs.callback_reask_due(ip, 4662, None));
        assert_eq!(pfs.kad_reask_buddy(ip, 4662), None, "it queued us at its own address");

        pfs.set_ember_callback_buddy(
            ip,
            4662,
            buddy,
            4672,
            [0xAAu8; 32],
            [0xB2u8; 16],
            [0xBBu8; 16],
            Some([0xCCu8; 16]),
            Some([0xDDu8; 16]),
            TEST_ENDORSED_UNTIL,
            false,
        );
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::OnQueue { .. }));
        assert!(!pfs.sources[0].ember_callback_reask_due(TEST_NOW));
        pfs.sources[0].called_back = true;
        assert_eq!(pfs.kad_reask_buddy(ip, 4662), None, "an Ember buddy is asked its own way");
    }

    const FIREWALLED: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 30);
    const FIREWALLED_USER: [u8; 16] = [0xC1; 16];
    const ITS_BUDDY: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 31);

    /// A firewalled peer KAD found, one callback request sent for it.
    fn awaiting_callback() -> PerFileSourceList {
        let mut pfs = PerFileSourceList::new([0x4C; 16], MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_with_identity(FIREWALLED, 4662, 0, Some(FIREWALLED_USER)));
        pfs.set_kad_callback_buddy(
            FIREWALLED, 4662, ITS_BUDDY, 4672, [0xAA; 16], Some(FIREWALLED_USER), true,
        );
        pfs.mark_callback_requested(FIREWALLED, 4662, Some(FIREWALLED_USER));
        pfs
    }

    fn ago(secs: i64) -> Instant {
        Instant::now().checked_sub(Duration::from_secs(secs as u64)).unwrap()
    }

    /// The worker reports a callback connection under the port it came from,
    /// which no row had: the queue place went unrecorded, no reask was ever
    /// due, and the firewalled peer was dialled in the end.
    #[test]
    fn a_peer_that_called_back_is_reasked_through_its_buddy_and_never_dialled() {
        let mut pfs = awaiting_callback();
        pfs.note_called_back(FIREWALLED_USER, FIREWALLED, 51_000, 4672, true, false);
        pfs.set_connecting(FIREWALLED, 51_000, None);
        pfs.set_on_queue(FIREWALLED, 51_000, Some(8), None);
        assert_eq!(pfs.sources.len(), 1);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::OnQueue { rank: Some(8) }));

        pfs.sources[0].last_asked = ago(FILEREASKTIME_SECS - 60);
        pfs.sources[0].last_udp_reask = pfs.sources[0].last_asked;
        assert_eq!(pfs.sources_needing_udp_reask(), vec![(FIREWALLED, 4662, 4672)]);
        assert_eq!(pfs.kad_reask_buddy(FIREWALLED, 4662), Some((ITS_BUDDY, 4672, [0xAA; 16])));
        pfs.recall_firewalled(|_, _| false);
        assert!(pfs.sources[0].holds_queue_place(), "the relayed reask may still be answered");

        // It was not: another callback, not a dial.
        pfs.sources[0].last_asked = ago(FILEREASKTIME_SECS + 1);
        assert_eq!(pfs.held_source_due(FIREWALLED, 4662), None);
        assert!(pfs.dialable_sources().is_empty());
        assert!(!pfs.is_eligible_for_reinject(FIREWALLED, 4662));
        pfs.recall_firewalled(|_, _| false);
        assert!(pfs.callback_reask_due(FIREWALLED, 4662, None));
        pfs.mark_callback_requested(FIREWALLED, 4662, None);
        assert!(!pfs.callback_reask_due(FIREWALLED, 4662, None), "at the callback's own pace");

        // Its next connection comes from another port.
        pfs.note_called_back(FIREWALLED_USER, FIREWALLED, 52_000, 0, true, false);
        pfs.set_connecting(FIREWALLED, 52_000, None);
        pfs.set_on_queue(FIREWALLED, 52_000, None, None);
        assert!(pfs.sources[0].holds_queue_place());
        assert_eq!(pfs.sources[0].udp_port, 4672, "kept when the Hello names none");
    }

    /// A peer with no buddy, asked by `OP_DIRECTCALLBACKREQ`, had no row at
    /// all. Its queue place was unknown, so the connection that granted us the
    /// slot was served as a stranger's and the slot was lost.
    #[test]
    fn a_peer_asked_directly_keeps_our_queue_place_and_is_asked_again() {
        let direct = DirectCallback { udp_port: 34_184, connect_options: 0x0B };
        let mut pfs = PerFileSourceList::new([0x4C; 16], MAX_SOURCES_PER_FILE);
        let record = |pfs: &mut PerFileSourceList| {
            let is_new = pfs.add_source_with_identity(FIREWALLED, 4662, 34_184, Some(FIREWALLED_USER));
            pfs.set_direct_callback(FIREWALLED, 4662, direct, Some(FIREWALLED_USER), is_new)
        };
        assert!(record(&mut pfs));
        assert!(pfs.direct_callback_due(FIREWALLED, 4662, None), "asked at once");
        assert!(!pfs.callback_reask_due(FIREWALLED, 4662, None), "there is no buddy to ask");
        assert!(pfs.dialable_sources().is_empty());
        pfs.mark_callback_requested(FIREWALLED, 4662, Some(FIREWALLED_USER));
        pfs.sources[0].last_asked = ago(KAD_CALLBACK_REASK_SECS);
        assert!(!pfs.direct_callback_due(FIREWALLED, 4662, None), "it would ignore one this soon");

        // It connects from another port, and queues us.
        pfs.note_called_back(FIREWALLED_USER, FIREWALLED, 8_738, 4672, true, false);
        pfs.set_connecting(FIREWALLED, 8_738, None);
        pfs.set_on_queue(FIREWALLED, 8_738, Some(3), None);
        assert_eq!(pfs.sources.len(), 1);
        assert!(pfs.sources[0].holds_queue_place(), "so its next connection is known for a grant");
        assert_eq!(pfs.sources[0].callback_direct, Some(direct), "still asked at the port KAD named");

        // Found again by a search meanwhile: the wait is not cut short.
        record(&mut pfs);
        assert!(pfs.sources[0].holds_queue_place());
        assert!(!pfs.direct_callback_due(FIREWALLED, 4662, None));

        // The reask interval is over: asked to call back, never dialled.
        pfs.sources[0].last_asked = ago(FILEREASKTIME_SECS + 1);
        assert!(pfs.dialable_sources().is_empty());
        pfs.recall_firewalled(|_, _| false);
        assert!(pfs.direct_callback_due(FIREWALLED, 4662, None));
    }

    /// Firewalled ourselves, nobody can call us back. Once we are reachable the
    /// peer is asked, not dialled.
    #[test]
    fn a_parked_direct_callback_peer_is_asked_once_we_are_reachable() {
        let mut pfs = PerFileSourceList::new([0x4C; 16], MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_with_identity(FIREWALLED, 4662, 34_184, Some(FIREWALLED_USER)));
        let direct = DirectCallback { udp_port: 34_184, connect_options: 0x0B };
        assert!(pfs.set_direct_callback(FIREWALLED, 4662, direct, Some(FIREWALLED_USER), true));
        pfs.set_low_to_low(FIREWALLED, 4662, None);
        assert!(!pfs.direct_callback_due(FIREWALLED, 4662, None));
        assert_eq!(pfs.release_low_to_low_parks(), 1);
        assert!(pfs.direct_callback_due(FIREWALLED, 4662, None));
        assert!(pfs.dialable_sources().is_empty());
    }

    /// Offline for a whole run of requests, then found by a later search.
    #[test]
    fn a_direct_callback_peer_that_never_answered_is_asked_again_when_found_later() {
        let direct = DirectCallback { udp_port: 34_184, connect_options: 0x0B };
        let mut pfs = PerFileSourceList::new([0x4C; 16], MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_with_identity(FIREWALLED, 4662, 34_184, Some(FIREWALLED_USER)));
        let found = |pfs: &mut PerFileSourceList, is_new| {
            assert!(pfs.set_direct_callback(FIREWALLED, 4662, direct, Some(FIREWALLED_USER), is_new));
            pfs.direct_callback_due(FIREWALLED, 4662, None)
        };
        assert!(found(&mut pfs, true));
        pfs.sources[0].callback_reasks_sent = MAX_CALLBACK_REASKS;
        pfs.sources[0].last_asked = ago(DIRECT_CALLBACK_REASK_SECS - 10);
        assert!(!found(&mut pfs, false), "it would ignore one this soon");

        // Its requests spent, it was dialled in vain before the next search.
        pfs.set_connecting(FIREWALLED, 4662, None);
        pfs.set_failed_with_penalty(FIREWALLED, 4662, 1, None);
        pfs.sources[0].last_asked = ago(14 * 60);
        assert!(found(&mut pfs, false));
        assert_eq!(pfs.sources[0].callback_reasks_sent, 0);
    }

    /// A search returned a peer's buddy record and one from when it had none.
    /// The second replaced the first, and every request went to a closed port.
    #[test]
    fn a_direct_route_waits_behind_a_buddy_still_being_tried() {
        let direct = DirectCallback { udp_port: 34_184, connect_options: 0x0B };
        let mut pfs = awaiting_callback();
        assert!(!pfs.set_direct_callback(FIREWALLED, 4662, direct, Some(FIREWALLED_USER), false));
        pfs.recall_firewalled(|_, _| false);
        assert_eq!(pfs.sources[0].callback_buddy_ip, Some(ITS_BUDDY));
        assert_eq!(pfs.sources[0].callback_direct, None);

        // The buddy had its half of the time, and nobody called. How many
        // requests it was sent does not matter: it may be gone.
        pfs.sources[0].state_changed = ago(KAD_CALLBACK_REASK_SECS * 3);
        pfs.sources[0].last_asked = ago(10);
        pfs.recall_firewalled(|_, _| false);
        assert_eq!(pfs.sources[0].callback_direct, None, "the last request may still be answered");
        pfs.sources[0].last_asked = ago(DIRECT_CALLBACK_REASK_SECS);
        pfs.recall_firewalled(|_, _| false);
        assert_eq!(pfs.sources[0].callback_buddy_ip, None);
        assert_eq!(pfs.sources[0].callback_direct, Some(direct));
        assert!(pfs.direct_callback_due(FIREWALLED, 4662, None));
        pfs.recall_firewalled(|_, _| false);
        assert_eq!(pfs.sources[0].callback_direct, Some(direct), "and keeps the rest");

        // A newer buddy takes over from it.
        pfs.set_kad_callback_buddy(
            FIREWALLED, 4662, ITS_BUDDY, 4672, [0xAA; 16], Some(FIREWALLED_USER), false,
        );
        assert_eq!(pfs.sources[0].callback_buddy_ip, Some(ITS_BUDDY));
        assert_eq!(pfs.sources[0].callback_direct, None);
    }

    #[test]
    fn a_firewalled_peer_that_stops_calling_back_is_given_up_not_dialled() {
        let mut pfs = awaiting_callback();
        pfs.note_called_back(FIREWALLED_USER, FIREWALLED, 51_000, 4672, true, false);
        pfs.set_on_queue(FIREWALLED, 51_000, None, None);
        pfs.sources[0].last_asked = ago(FILEREASKTIME_SECS + 1);
        pfs.recall_firewalled(|_, _| false);
        for run in 1..=RETIRE_FAIL_COUNT {
            assert!(pfs.sources[0].kad_callback_reask_due());
            pfs.sources[0].callback_reasks_sent = MAX_CALLBACK_REASKS;
            pfs.sources[0].last_asked = ago(FILEREASKTIME_SECS - 60);
            pfs.recall_firewalled(|_, _| false);
            assert!(!pfs.sources[0].kad_callback_reask_due(), "no new run before the interval is up");
            assert!(pfs.dialable_sources().is_empty());
            pfs.sources[0].last_asked = ago(FILEREASKTIME_SECS + 1);
            pfs.recall_firewalled(|_, _| false);
            assert_eq!(pfs.sources[0].fail_count, run);
        }
        assert_eq!(pfs.retire_failing_sources(), vec![(FIREWALLED, 4662, true)]);
    }

    /// Connections we had no use for do not extend a run of requests.
    #[test]
    fn a_callback_that_asked_nothing_keeps_the_requests_counted() {
        let mut pfs = awaiting_callback();
        pfs.note_called_back(FIREWALLED_USER, FIREWALLED, 51_000, 4672, true, false);
        pfs.set_parts_busy(FIREWALLED, 51_000, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::WaitCallbackKad));
        assert_eq!(pfs.sources[0].callback_reasks_sent, 1);
    }

    /// The callback one download asked for can go to another, whose place at the
    /// peer it is for. The peer did answer, and is asked again as if it had come.
    #[test]
    fn a_callback_that_went_to_another_download_is_an_answer_all_the_same() {
        let mut asked = awaiting_callback();
        asked.sources[0].callback_reasks_sent = MAX_CALLBACK_REASKS;
        let mut turned_away = awaiting_callback();
        turned_away.sources[0].callback_reasks_sent = MAX_CALLBACK_REASKS;
        turned_away.note_called_back(FIREWALLED_USER, FIREWALLED, 51_000, 4672, true, false);
        turned_away.set_connecting(FIREWALLED, 51_000, None);
        turned_away.set_not_asked(FIREWALLED, 51_000, None);
        asked.note_called_back_for_another(FIREWALLED_USER, FIREWALLED, 51_000, 4672, true);

        assert_eq!(asked.sources[0].session_port, None, "that connection is not its own");
        for pfs in [&mut asked, &mut turned_away] {
            assert!(pfs.sources[0].called_back);
            assert!(matches!(pfs.sources[0].state, DownloadSourceState::Failed));
            assert!((1..=60).contains(&pfs.sources[0].time_until_reask()));
            pfs.sources[0].last_asked = ago(FILEREASKTIME_SECS + 1);
            pfs.recall_firewalled(|_, _| false);
            assert!(pfs.sources[0].kad_callback_reask_due());
            assert_eq!((pfs.sources[0].fail_count, pfs.sources[0].callback_reasks_sent), (0, 0));
        }

        // One it has a place at, or is receiving from, stays as it is.
        asked.set_downloading(FIREWALLED, 4662, None);
        asked.note_called_back_for_another(FIREWALLED_USER, FIREWALLED, 52_000, 4672, true);
        assert!(matches!(asked.sources[0].state, DownloadSourceState::Downloading));
    }

    #[test]
    fn a_peer_is_downloaded_from_by_its_hash_or_else_its_address() {
        let mut pfs = awaiting_callback();
        assert!(!pfs.is_downloading_from(Some(FIREWALLED_USER), FIREWALLED), "only asked");
        pfs.set_downloading(FIREWALLED, 4662, None);
        assert!(pfs.is_downloading_from(Some(FIREWALLED_USER), ITS_BUDDY));
        assert!(pfs.is_downloading_from(None, FIREWALLED));
        assert!(!pfs.is_downloading_from(None, ITS_BUDDY));
        assert!(!pfs.is_downloading_from(Some([0xC2; 16]), FIREWALLED), "someone else there");
    }

    /// User hashes travel in the clear, and anyone can publish a record under
    /// one, buddy included.
    #[test]
    fn a_record_without_an_address_gives_a_known_peer_no_buddy() {
        let mut pfs = PerFileSourceList::new([0x4C; 16], MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_with_identity(FIREWALLED, 4662, 0, Some(FIREWALLED_USER)));
        pfs.set_kad_callback_buddy(
            Ipv4Addr::UNSPECIFIED, 4662, ITS_BUDDY, 4672, [0xBB; 16], Some(FIREWALLED_USER), false,
        );
        assert_eq!(pfs.sources[0].callback_buddy_ip, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::New));
    }

    /// The peer lost its buddy while we were in its queue. The record naming
    /// the new one was dropped, and every request went to the old one.
    #[test]
    fn a_new_buddy_is_used_once_the_old_one_stops_answering() {
        let new_buddy = Ipv4Addr::new(81, 2, 69, 33);
        let mut pfs = awaiting_callback();
        pfs.note_called_back(FIREWALLED_USER, FIREWALLED, 51_000, 4672, true, false);
        pfs.set_on_queue(FIREWALLED, 51_000, None, None);
        let record = |pfs: &mut PerFileSourceList, buddy, token, user| {
            pfs.set_kad_callback_buddy(FIREWALLED, 4662, buddy, 4672, token, Some(user), false)
        };
        assert!(!record(&mut pfs, new_buddy, [0xAA; 16], FIREWALLED_USER));
        // Neither another user's record nor an old one takes the spare's place.
        assert!(!record(&mut pfs, Ipv4Addr::new(81, 2, 69, 34), [0xBB; 16], [0xC2; 16]));
        assert!(!record(&mut pfs, ITS_BUDDY, [0xAA; 16], FIREWALLED_USER));
        assert_eq!(pfs.kad_reask_buddy(FIREWALLED, 4662), Some((ITS_BUDDY, 4672, [0xAA; 16])));

        pfs.sources[0].last_asked = ago(FILEREASKTIME_SECS + 1);
        pfs.recall_firewalled(|_, _| false);
        pfs.recall_firewalled(|_, _| false);
        assert_eq!(pfs.sources[0].callback_buddy_ip, Some(ITS_BUDDY), "it gets its half of the run first");

        let half_a_run_later = |pfs: &mut PerFileSourceList| {
            pfs.sources[0].state_changed = ago(KAD_CALLBACK_REASK_SECS * 3);
            pfs.sources[0].last_asked = ago(KAD_CALLBACK_REASK_SECS);
            pfs.recall_firewalled(|_, _| false);
        };
        half_a_run_later(&mut pfs);
        assert_eq!(pfs.sources[0].callback_buddy_ip, Some(new_buddy));
        assert!(pfs.callback_reask_due(FIREWALLED, 4662, None));
        pfs.recall_firewalled(|_, _| false);
        assert_eq!(pfs.sources[0].callback_buddy_ip, Some(new_buddy), "for as long");

        // Had that record been made up, the old one would get its turn again.
        half_a_run_later(&mut pfs);
        assert_eq!(pfs.sources[0].callback_buddy_ip, Some(ITS_BUDDY));
    }

    #[test]
    fn an_ember_peers_new_buddy_is_kept_as_the_spare() {
        let mut pfs = PerFileSourceList::new([0x4C; 16], MAX_SOURCES_PER_FILE);
        let record = |pfs: &mut PerFileSourceList, noise: u8, until: i64| {
            let is_new = pfs.add_source_with_identity(FIREWALLED, 4662, 4672, Some(FIREWALLED_USER));
            pfs.set_ember_callback_buddy(
                FIREWALLED, 4662, ITS_BUDDY, 4672, [noise; 32], [noise; 16], [0xBB; 16],
                Some(FIREWALLED_USER), Some([0xDD; 16]), until, is_new,
            );
        };
        record(&mut pfs, 0xA1, TEST_ENDORSED_UNTIL);
        pfs.mark_callback_requested(FIREWALLED, 4662, None);
        pfs.note_called_back(FIREWALLED_USER, FIREWALLED, 51_000, 4672, true, false);
        pfs.set_on_queue(FIREWALLED, 51_000, None, None);

        record(&mut pfs, 0xA1, TEST_ENDORSED_UNTIL + 60);
        assert_eq!(pfs.sources[0].callback_ember_endorsed_until, Some(TEST_ENDORSED_UNTIL + 60));
        record(&mut pfs, 0xA2, TEST_ENDORSED_UNTIL);
        assert_eq!(pfs.sources[0].callback_ember_buddy_noise, Some([0xA1; 32]));

        pfs.sources[0].last_asked = ago(FILEREASKTIME_SECS + 1);
        pfs.recall_firewalled(|_, _| false);
        pfs.sources[0].state_changed = ago(KAD_CALLBACK_REASK_SECS * 3);
        pfs.recall_firewalled(|_, _| false);
        assert_eq!(pfs.sources[0].callback_ember_buddy_noise, Some([0xA2; 32]));
        assert_eq!(pfs.sources[0].callback_ember_buddy_id, Some([0xA2; 16]));
    }

    /// Ember peers may hold several connections to us, so one that had sent to
    /// us for half an hour was called back the moment it rotated us out, and
    /// its row was lost to the second connection.
    #[test]
    fn a_connected_peer_is_not_called_back_and_keeps_its_row() {
        let mut pfs = awaiting_callback();
        pfs.note_called_back(FIREWALLED_USER, FIREWALLED, 51_000, 4672, true, false);
        pfs.set_connecting(FIREWALLED, 51_000, None);
        pfs.set_downloading(FIREWALLED, 51_000, None);
        pfs.sources[0].last_asked = ago(FILEREASKTIME_SECS + 1);
        pfs.set_on_queue(FIREWALLED, 51_000, None, None);
        assert!(pfs.sources[0].last_asked.elapsed().as_secs() < 60, "queued anew from now");
        assert!(!pfs.sources[0].needs_udp_reask());
        pfs.recall_firewalled(|_, _| false);
        assert!(pfs.sources[0].holds_queue_place());

        // Being queued again is no ask.
        let asked = ago(FILEREASKTIME_SECS + 1);
        pfs.sources[0].last_asked = asked;
        pfs.set_on_queue(FIREWALLED, 51_000, Some(3), None);
        assert_eq!(pfs.sources[0].last_asked, asked);
        pfs.recall_firewalled(|hash, ip| hash == Some(FIREWALLED_USER) && ip == FIREWALLED);
        assert!(pfs.sources[0].holds_queue_place(), "overdue, but connected");

        // A second connection, which the worker drops.
        pfs.note_called_back(FIREWALLED_USER, FIREWALLED, 52_000, 4672, true, true);
        pfs.clear_duplicate_route(FIREWALLED, 52_000, None);
        pfs.set_downloading(FIREWALLED, 51_000, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::Downloading));
    }

    #[test]
    fn a_record_with_somebody_elses_user_hash_gives_them_no_buddy() {
        let elsewhere = Ipv4Addr::new(81, 2, 69, 32);
        let mut pfs = awaiting_callback();
        pfs.note_called_back(FIREWALLED_USER, elsewhere, 51_000, 4672, true, false);
        assert!(!pfs.sources[0].is_called_back(), "the peer is not at the record's address");
        pfs.note_called_back([0xC2; 16], FIREWALLED, 51_000, 4672, true, false);
        assert!(!pfs.sources[0].is_called_back(), "nor is it another user at that address");

        // One proven keeps its buddy while it holds our place there.
        pfs.note_called_back(FIREWALLED_USER, FIREWALLED, 51_000, 4672, true, false);
        pfs.set_on_queue(FIREWALLED, 51_000, None, None);
        for (ip, user) in [(FIREWALLED, FIREWALLED_USER), (FIREWALLED, [0xC2; 16])] {
            pfs.set_kad_callback_buddy(ip, 4662, elsewhere, 4672, [0xBB; 16], Some(user), false);
        }
        pfs.set_kad_callback_buddy(
            Ipv4Addr::UNSPECIFIED, 4662, elsewhere, 4672, [0xBB; 16], Some(FIREWALLED_USER), false,
        );
        assert_eq!(pfs.kad_reask_buddy(FIREWALLED, 4662), Some((ITS_BUDDY, 4672, [0xAA; 16])));


        // Reachable after all: pinged and dialled like anyone.
        pfs.note_called_back(FIREWALLED_USER, FIREWALLED, 53_000, 4672, false, false);
        assert_eq!(pfs.kad_reask_buddy(FIREWALLED, 4662), None);
        assert!(!pfs.sources[0].is_called_back());
    }

    #[test]
    fn ember_callback_reask_is_immediate_for_new_sources() {
        let hash = [0x45; 16];
        let ip = Ipv4Addr::new(5, 5, 5, 5);
        let buddy = Ipv4Addr::new(6, 6, 6, 6);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_ember_callback_buddy(
            ip,
            4662,
            buddy,
            4672,
            [0xAAu8; 32],
            [0xB2u8; 16],
            [0xBBu8; 16],
            Some([0xCCu8; 16]),
            Some([0xDDu8; 16]),
            TEST_ENDORSED_UNTIL,
            true,
        );
        assert!(pfs.sources[0].ember_callback_reask_due(TEST_NOW));
        assert!(
            !pfs.sources[0].kad_callback_reask_due(),
            "Ember-buddy rows must not also fire the KAD CallbackReq path"
        );
        pfs.mark_callback_requested(ip, 4662, None);
        assert!(!pfs.sources[0].ember_callback_reask_due(TEST_NOW));
    }

    /// The endorsement is the buddy's consent to receive `CALLBACK_REQ` at that
    /// endpoint, and it carries an expiry. A row admitted just before the
    /// endorsement lapses used to keep spending its remaining budget for
    /// roughly another 54 minutes.
    #[test]
    fn a_lapsed_endorsement_stops_the_ember_callback_reask() {
        let hash = [0x4A; 16];
        let ip = Ipv4Addr::new(5, 5, 5, 7);
        let buddy = Ipv4Addr::new(6, 6, 6, 8);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_ember_callback_buddy(
            ip,
            4662,
            buddy,
            4672,
            [0xAAu8; 32],
            [0xB2u8; 16],
            [0xBBu8; 16],
            Some([0xCCu8; 16]),
            Some([0xDDu8; 16]),
            TEST_NOW + 60,
            true,
        );
        assert!(
            pfs.sources[0].ember_callback_reask_due(TEST_NOW),
            "live endorsement still reasks (positive control)"
        );
        assert!(
            !pfs.sources[0].ember_callback_reask_due(TEST_NOW + 60),
            "an endorsement is not valid at the instant it lapses"
        );
        assert!(!pfs.sources[0].ember_callback_reask_due(TEST_NOW + 61));
    }

    /// A record published before the trailer carried an endorsement has no
    /// identity key, so it reaches this row with a zero ID. The reask must not
    /// fire for it: nothing signed for that endpoint.
    #[test]
    fn an_ember_buddy_with_no_node_id_never_reasks() {
        let hash = [0x49; 16];
        let ip = Ipv4Addr::new(5, 5, 5, 6);
        let buddy = Ipv4Addr::new(6, 6, 6, 7);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_ember_callback_buddy(
            ip,
            4662,
            buddy,
            4672,
            [0xAAu8; 32],
            [0u8; 16],
            [0xBBu8; 16],
            Some([0xCCu8; 16]),
            Some([0xDDu8; 16]),
            TEST_ENDORSED_UNTIL,
            true,
        );
        assert!(pfs.sources[0].callback_ember_buddy_id.is_none());
        assert!(!pfs.sources[0].ember_callback_reask_due(TEST_NOW));
        assert!(
            !pfs.sources[0].kad_callback_reask_due(),
            "and it must not fall through to the KAD route either"
        );
    }

    /// A peer that publishes both an Ember firewalled source record and a KAD
    /// type-3 source resolves to one row (same user hash), so the second
    /// publish overwrites the shared buddy address. The identity fields have to
    /// follow it: a row holding the KAD buddy's address next to the Ember
    /// buddy's Noise key sends a handshake that can never complete, forever,
    /// while `WaitCallbackKad` keeps it out of the dial pool.
    #[test]
    fn a_later_callback_publish_replaces_the_other_transports_identity() {
        let hash = [0x47; 16];
        let peer = Ipv4Addr::new(10, 0, 0, 9);
        let ember_buddy = Ipv4Addr::new(8, 8, 8, 8);
        let kad_buddy = Ipv4Addr::new(9, 9, 9, 9);
        let user = [0xBBu8; 16];

        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_with_identity(peer, 4662, 0, Some(user)));

        pfs.set_ember_callback_buddy(
            peer,
            4662,
            ember_buddy,
            4672,
            [0xAAu8; 32],
            [0xB2u8; 16],
            [0xBBu8; 16],
            Some(user),
            Some([0xDDu8; 16]),
            TEST_ENDORSED_UNTIL,
            true,
        );
        assert!(pfs.sources[0].ember_callback_reask_due(TEST_NOW));
        assert!(
            pfs.sources[0].callback_buddy_hash.is_none(),
            "the Ember publish owns the buddy address, so no KAD hash may linger"
        );

        // Now the KAD publish for the same peer lands and takes the address.
        pfs.set_kad_callback_buddy(peer, 4662, kad_buddy, 4672, [0xEEu8; 16], Some(user), true);
        let s = &pfs.sources[0];
        assert_eq!(s.callback_buddy_ip, Some(kad_buddy));
        assert!(
            s.callback_ember_buddy_noise.is_none()
                && s.callback_ember_buddy_id.is_none()
                && s.callback_ember_publisher.is_none()
                && s.callback_ember_token.is_none()
                && s.callback_ember_endorsed_until.is_none(),
            "Ember identity must not survive next to a KAD buddy address"
        );
        assert!(
            s.kad_callback_reask_due(),
            "the KAD route must actually fire once it owns the row"
        );
        assert!(
            !s.ember_callback_reask_due(TEST_NOW),
            "and the Ember route must not aim at the KAD buddy"
        );
    }

    /// `WaitCallbackKad` used to be an indefinite park, so a row that reached
    /// it — including a previously dialable peer reclassified by user-hash
    /// dedup — was excluded from the dial pool for the whole transfer. The
    /// callback route now gets a bounded number of attempts and then hands the
    /// row back.
    #[test]
    fn an_unanswered_callback_route_returns_the_row_to_the_dial_pool() {
        let hash = [0x48; 16];
        let peer = Ipv4Addr::new(10, 0, 0, 9);
        let buddy = Ipv4Addr::new(8, 8, 8, 8);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(peer, 4662, 0));
        pfs.set_kad_callback_buddy(peer, 4662, buddy, 4672, [0xAA; 16], None, true);

        // While the route has attempts left the row stays parked.
        assert!(pfs.sources[0].kad_callback_reask_due());
        assert!(pfs.dialable_sources().is_empty());
        assert_eq!(pfs.sources[0].time_until_reask(), u64::MAX);

        // Spend the budget, as the network loop's reask cadence would.
        for _ in 0..MAX_CALLBACK_REASKS {
            pfs.sources[0].last_asked = Instant::now()
                .checked_sub(Duration::from_secs(KAD_CALLBACK_REASK_SECS as u64 + 1))
                .unwrap();
            assert!(pfs.sources[0].kad_callback_reask_due());
            pfs.mark_callback_requested(peer, 4662, None);
        }

        assert!(pfs.sources[0].callback_route_exhausted());
        assert!(
            !pfs.sources[0].kad_callback_reask_due(),
            "a written-off route must stop burning a UDP send every cycle"
        );
        assert_ne!(
            pfs.sources[0].time_until_reask(),
            u64::MAX,
            "the row must rejoin the ordinary reask schedule"
        );
        assert_eq!(
            pfs.dialable_sources(),
            vec![(peer, 4662, 0)],
            "and become dialable again rather than sitting out the transfer"
        );

        // A fresh publish is a reason to believe the route works again.
        pfs.set_kad_callback_buddy(peer, 4662, buddy, 4672, [0xAA; 16], None, true);
        assert!(!pfs.sources[0].callback_route_exhausted());
        assert!(pfs.dialable_sources().is_empty());
    }

    /// The callback budget must not turn an unverified publisher claim into a
    /// TCP dial. A firewalled Ember record is exempt from the storer's
    /// sender-IP bind, so its declared address has no witness; spending the
    /// budget used to hand exactly that address to the dialer, which let a
    /// publisher aim every downloader of a chosen hash at a third party.
    #[test]
    fn an_unverified_dht_claim_never_rejoins_the_dial_pool() {
        let hash = [0x4B; 16];
        // A routable address, so nothing but the provenance rule can refuse it.
        let claimed = Ipv4Addr::new(9, 9, 9, 9);
        let buddy = Ipv4Addr::new(8, 8, 8, 8);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);

        // The record itself creates the row: `add_source_with_identity` reports
        // `true`, which is what marks the address as claim-only.
        let is_new = pfs.add_source_with_identity(claimed, 4662, 4672, Some([0xCCu8; 16]));
        assert!(is_new);
        pfs.set_ember_callback_buddy(
            claimed,
            4662,
            buddy,
            4672,
            [0xAAu8; 32],
            [0xB2u8; 16],
            [0xBBu8; 16],
            Some([0xCCu8; 16]),
            Some([0xDDu8; 16]),
            TEST_ENDORSED_UNTIL,
            is_new,
        );
        assert!(pfs.sources[0].callback_addr_unverified_claim);
        assert!(pfs.dialable_sources().is_empty());

        for _ in 0..MAX_CALLBACK_REASKS {
            pfs.sources[0].last_asked = Instant::now()
                .checked_sub(Duration::from_secs(KAD_CALLBACK_REASK_SECS as u64 + 1))
                .unwrap();
            pfs.mark_callback_requested(claimed, 4662, Some([0xCCu8; 16]));
        }
        assert!(
            pfs.sources[0].callback_route_exhausted(),
            "the budget is still spent (positive control: the route is written off)"
        );
        assert!(
            pfs.dialable_sources().is_empty(),
            "but a claim-only address must stay parked rather than be dialled"
        );
        assert_eq!(pfs.sources[0].time_until_reask(), u64::MAX);

        // Positive control for the case the budget *was* written for: a row that
        // already existed when the firewalled record arrived does rejoin.
        let mut pfs2 = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        let peer = Ipv4Addr::new(7, 7, 7, 7);
        assert!(pfs2.add_source_with_identity(peer, 4662, 4672, Some([0xCCu8; 16])));
        let rediscovered =
            pfs2.add_source_with_identity(peer, 4662, 4672, Some([0xCCu8; 16]));
        assert!(!rediscovered, "second discovery of the same peer is not new");
        pfs2.set_ember_callback_buddy(
            peer,
            4662,
            buddy,
            4672,
            [0xAAu8; 32],
            [0xB2u8; 16],
            [0xBBu8; 16],
            Some([0xCCu8; 16]),
            Some([0xDDu8; 16]),
            TEST_ENDORSED_UNTIL,
            rediscovered,
        );
        assert!(!pfs2.sources[0].callback_addr_unverified_claim);
        for _ in 0..MAX_CALLBACK_REASKS {
            pfs2.sources[0].last_asked = Instant::now()
                .checked_sub(Duration::from_secs(KAD_CALLBACK_REASK_SECS as u64 + 1))
                .unwrap();
            pfs2.mark_callback_requested(peer, 4662, Some([0xCCu8; 16]));
        }
        assert_eq!(
            pfs2.dialable_sources(),
            vec![(peer, 4662, 4672)],
            "a previously reachable address still returns to the dial pool"
        );
    }

    /// A Pause hangs up on every source; Resume reseeds the worker from
    /// `dialable_sources`, whose order decides who gets a connection first.
    /// The peers that were sending to us or had us queued must come back
    /// first, and a pause must not file a sending peer under `Failed`.
    #[test]
    fn pause_keeps_sending_and_queued_sources_at_the_front_of_the_resume_seed() {
        let hash = [0x49; 16];
        let failed = Ipv4Addr::new(198, 51, 100, 1);
        let fresh = Ipv4Addr::new(198, 51, 100, 2);
        let queued_far = Ipv4Addr::new(198, 51, 100, 3);
        let queued_near = Ipv4Addr::new(198, 51, 100, 4);
        let sending = Ipv4Addr::new(198, 51, 100, 5);
        let dialing = Ipv4Addr::new(198, 51, 100, 6);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        for ip in [failed, fresh, queued_far, queued_near, sending, dialing] {
            assert!(pfs.add_source_full(ip, 4662, 0));
        }
        pfs.set_failed_with_penalty(failed, 4662, 1, None);
        pfs.set_on_queue(queued_far, 4662, Some(80), None);
        pfs.set_on_queue(queued_near, 4662, Some(3), None);
        pfs.sources[4].state = DownloadSourceState::Downloading;
        pfs.sources[5].state = DownloadSourceState::Connecting;

        pfs.pause_active_states();

        assert!(matches!(pfs.sources[4].state, DownloadSourceState::OnQueue { rank: None }));
        assert!(matches!(pfs.sources[5].state, DownloadSourceState::Failed));
        let order: Vec<Ipv4Addr> = pfs.dialable_sources().into_iter().map(|(ip, _, _)| ip).collect();
        assert_eq!(order, vec![queued_near, queued_far, sending, fresh, failed, dialing]);
    }

    /// eMule leaves each source to its own reask timer after a resume. A queue
    /// we asked moments ago is held (with its rank, for the drawer) and an
    /// untried source is not; the held one is released once its timer runs
    /// out, and stops being ours to hold once something reaches it.
    #[test]
    fn a_recently_asked_source_is_held_back_until_its_reask_falls_due() {
        let hash = [0x4A; 16];
        let queued = Ipv4Addr::new(198, 51, 100, 21);
        let fresh = Ipv4Addr::new(198, 51, 100, 22);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(queued, 4662, 0));
        assert!(pfs.add_source_full(fresh, 4662, 0));
        pfs.set_on_queue(queued, 4662, Some(7), None);
        pfs.sources[0].last_asked = Instant::now();

        let held = pfs.held_back_sources();
        assert_eq!(held.get(&(queued, 4662)), Some(&Some(Some(7))));
        assert!(!held.contains_key(&(fresh, 4662)), "never asked, so dialled at once");
        assert_eq!(pfs.held_source_due(queued, 4662), Some(false));

        pfs.sources[0].last_asked = Instant::now()
            .checked_sub(Duration::from_secs(FILEREASKTIME_SECS as u64 + 1))
            .unwrap();
        assert_eq!(pfs.held_source_due(queued, 4662), Some(true));
        assert!(pfs.held_back_sources().is_empty());

        pfs.set_connecting(queued, 4662, None);
        assert_eq!(pfs.held_source_due(queued, 4662), None);
        assert_eq!(pfs.held_source_due(Ipv4Addr::new(198, 51, 100, 99), 4662), None);
    }

    /// A quick pause and resume gets back the peers that were sending, once per
    /// window: the second quick resume holds them for their timer, so repeated
    /// pause/resume cannot stack early asks into an eMule aggression ban.
    #[test]
    fn a_peer_sending_at_pause_is_redialled_once_per_window() {
        let hash = [0x4D; 16];
        let sending = Ipv4Addr::new(198, 51, 100, 41);
        let queued = Ipv4Addr::new(198, 51, 100, 42);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(sending, 4662, 0));
        assert!(pfs.add_source_full(queued, 4662, 0));
        pfs.set_downloading(sending, 4662, None);
        pfs.set_on_queue(queued, 4662, Some(5), None);
        for s in &mut pfs.sources {
            s.last_asked = Instant::now();
        }

        pfs.pause_active_states();
        pfs.grant_pause_redials();
        let held = pfs.held_back_sources();
        assert!(!held.contains_key(&(sending, 4662)), "was serving us: asked again at once");
        assert!(held.contains_key(&(queued, 4662)), "only waiting in its queue: keeps its timer");

        // The worker asks it, it sends again, and the user pauses once more.
        pfs.set_downloading(sending, 4662, None);
        pfs.sources[0].last_asked = Instant::now();
        pfs.pause_active_states();
        pfs.grant_pause_redials();
        assert!(
            pfs.held_back_sources().contains_key(&(sending, 4662)),
            "a second early ask inside the window waits its timer"
        );
    }

    /// A row a worker was still on when the next start came — late events from
    /// the paused worker, or a worker replaced while running — must go to the
    /// new worker at once. Held, the release pass would read it as "reached
    /// some other way" and drop it, so the best sources were never dialled.
    #[test]
    fn a_source_still_marked_active_is_never_held_back() {
        let hash = [0x4C; 16];
        let sending = Ipv4Addr::new(198, 51, 100, 31);
        let dialing = Ipv4Addr::new(198, 51, 100, 32);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(sending, 4662, 0));
        assert!(pfs.add_source_full(dialing, 4662, 0));
        pfs.set_downloading(sending, 4662, None);
        pfs.set_connecting(dialing, 4662, None);
        for s in &mut pfs.sources {
            s.last_asked = Instant::now();
        }

        assert!(pfs.held_back_sources().is_empty());
        let dialable: Vec<Ipv4Addr> = pfs.dialable_sources().into_iter().map(|(ip, _, _)| ip).collect();
        assert_eq!(dialable, vec![sending, dialing]);
    }

    #[test]
    fn wait_callback_kad_is_never_offered_for_a_tcp_dial() {
        let hash = [0x46; 16];
        let highid = Ipv4Addr::new(7, 7, 7, 7);
        let ember_fw = Ipv4Addr::new(10, 0, 0, 9);
        let kad_fw = Ipv4Addr::new(10, 0, 0, 10);
        let parked = Ipv4Addr::new(8, 8, 8, 8);
        let buddy = Ipv4Addr::new(8, 8, 4, 4);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(highid, 4662, 0));
        assert!(pfs.add_source_full(ember_fw, 4662, 0));
        assert!(pfs.add_source_full(kad_fw, 4662, 0));
        assert!(pfs.add_source_full(parked, 4662, 0));

        pfs.set_ember_callback_buddy(
            ember_fw,
            4662,
            buddy,
            4672,
            [0xAAu8; 32],
            [0xB2u8; 16],
            [0xBBu8; 16],
            Some([0xCCu8; 16]),
            Some([0xDDu8; 16]),
            TEST_ENDORSED_UNTIL,
            true,
        );
        pfs.set_kad_callback_buddy(kad_fw, 4662, buddy, 4672, [0xAA; 16], Some([0xBB; 16]), true);
        pfs.set_low_to_low(parked, 4662, None);

        let later = Instant::now() + Duration::from_secs(2000);
        let ready = pfs.sources_ready_for_reask_at(later);
        assert_eq!(ready, vec![(highid, 4662)]);
        assert!(pfs
            .sources
            .iter()
            .any(|s| s.ember_callback_reask_due(TEST_NOW)));

        let dialable = pfs.dialable_sources();
        assert_eq!(dialable, vec![(highid, 4662, 0)]);
    }

    #[test]
    fn set_low_to_low_targets_correct_unspecified_ip_row_by_identity() {
        // Two different classic-ed2k-server LowID peers for the same file,
        // both stored with `ip = UNSPECIFIED` (no real address known) and
        // disambiguated only by user hash. Marking one low-to-low must not
        // affect the other, even though `find_mut(ip, port)` alone can't
        // tell them apart.
        let hash = [0x55; 16];
        let uh_a = [0xAA; 16];
        let uh_b = [0xBB; 16];
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_with_identity(Ipv4Addr::UNSPECIFIED, 0, 0, Some(uh_a)));
        assert!(pfs.add_source_with_identity(Ipv4Addr::UNSPECIFIED, 0, 0, Some(uh_b)));
        assert_eq!(pfs.sources.len(), 2);

        pfs.set_low_to_low(Ipv4Addr::UNSPECIFIED, 0, Some(uh_a));

        let row_a = pfs
            .sources
            .iter()
            .find(|s| s.source_user_hash == Some(uh_a))
            .unwrap();
        assert!(matches!(row_a.state, DownloadSourceState::LowToLowIp));

        let row_b = pfs
            .sources
            .iter()
            .find(|s| s.source_user_hash == Some(uh_b))
            .unwrap();
        assert!(!matches!(row_b.state, DownloadSourceState::LowToLowIp));

        // Re-adding the same peer later (e.g. a KAD firewalled-buddy
        // publish for the same user hash) must merge into this same row
        // rather than creating a duplicate — this is what lets the
        // existing `set_kad_callback_buddy` merge path upgrade a
        // placeholder low-to-low entry to `WaitCallbackKad` for free.
        assert!(!pfs.add_source_with_identity(Ipv4Addr::UNSPECIFIED, 0, 0, Some(uh_a)));
        assert_eq!(pfs.sources.len(), 2);
    }

    /// A friend we've asked to connect back must not be re-dialed while the
    /// request is outstanding — dialing is exactly what just failed — but it
    /// must also not become a permanent dead end like `LowToLowIp`: clearing
    /// the state returns it to the ordinary reask rotation.
    #[test]
    fn friend_connect_parks_source_then_releases_it_for_reask() {
        let hash = [0x57; 16];
        let ip = Ipv4Addr::new(8, 8, 8, 8);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));

        pfs.set_friend_connect(ip, 4662, None);
        assert!(matches!(
            pfs.sources[0].state,
            DownloadSourceState::FriendConnect
        ));
        let later = Instant::now() + Duration::from_secs(2000);
        assert!(
            pfs.sources_ready_for_reask_at(later).is_empty(),
            "a source awaiting a friend connect-back must not be re-dialed"
        );
        assert_eq!(
            pfs.friend_connect_sources(Instant::now())
                .into_iter()
                .map(|(ip, port, _)| (ip, port))
                .collect::<Vec<_>>(),
            vec![(ip, 4662)]
        );

        pfs.clear_friend_connect(ip, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::Failed));
        assert_eq!(pfs.sources_ready_for_reask_at(later), vec![(ip, 4662)]);
    }

    /// Friend transfer escalation resolves a failed source's identity through
    /// this accessor, so it must answer only for the exact address on this file
    /// and only when an identity was actually recorded — never guess.
    #[test]
    fn source_user_hash_at_matches_only_the_exact_address_on_this_file() {
        let hash = [0x59; 16];
        let known = Ipv4Addr::new(10, 0, 0, 1);
        let anonymous = Ipv4Addr::new(10, 0, 0, 2);
        let peer = [0xC3u8; 16];
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);

        assert!(pfs.add_source_with_identity(known, 4662, 0, Some(peer)));
        assert!(pfs.add_source_full(anonymous, 4663, 0));

        assert_eq!(pfs.source_user_hash_at(known, 4662), Some(peer));
        // A source we have no identity for must not borrow another row's.
        assert_eq!(pfs.source_user_hash_at(anonymous, 4663), None);
        // Right host, wrong port, and an address this file never tracked.
        assert_eq!(pfs.source_user_hash_at(known, 5555), None);
        assert_eq!(
            pfs.source_user_hash_at(Ipv4Addr::new(10, 0, 0, 9), 4662),
            None
        );
    }

    /// Clearing must only affect a source still waiting. If the friend's
    /// connect-back already landed and the source is transferring, a late
    /// decline or timeout sweep must not knock it back to `Failed`.
    /// A full source list used to be a sealed one: the only removal path keys on
    /// `fail_count`, and the indefinite parks are never dialed so they never earn
    /// a failure. 500 free-to-publish firewalled DHT claims could therefore lock
    /// out every dialable peer found afterwards for the rest of the session.
    #[test]
    fn a_full_source_list_evicts_a_permanent_park_to_admit_a_real_peer() {
        let hash = [0x5C; 16];
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);

        // Fill the list with rows parked on a route that can never open.
        for i in 0..MAX_SOURCES_PER_FILE {
            let ip = Ipv4Addr::new(10, (i / 256) as u8, (i % 256) as u8, 1);
            assert!(pfs.add_source_full(ip, 4662, 0));
            pfs.set_low_to_low(ip, 4662, None);
        }
        assert_eq!(pfs.sources.len(), MAX_SOURCES_PER_FILE);

        let newcomer = Ipv4Addr::new(203, 0, 113, 77);
        assert!(
            pfs.add_source_full(newcomer, 4662, 4672),
            "a dialable peer must displace a permanently parked row"
        );
        assert_eq!(pfs.sources.len(), MAX_SOURCES_PER_FILE);
        assert!(pfs.sources.iter().any(|s| s.ip == newcomer));
    }

    /// Eviction must never cost us a source that is about to deliver bytes, so a
    /// list of healthy rows refuses the newcomer instead.
    #[test]
    fn a_full_list_of_healthy_sources_refuses_rather_than_evicting_one() {
        let hash = [0x5D; 16];
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        for i in 0..MAX_SOURCES_PER_FILE {
            let ip = Ipv4Addr::new(10, (i / 256) as u8, (i % 256) as u8, 2);
            assert!(pfs.add_source_full(ip, 4662, 0));
            pfs.set_on_queue(ip, 4662, Some(5), None);
        }
        assert!(!pfs.add_source_full(Ipv4Addr::new(203, 0, 113, 78), 4662, 0));
        assert_eq!(pfs.sources.len(), MAX_SOURCES_PER_FILE);
    }

    /// Max sources per file caps a download's own list, not only the
    /// source-exchange cache, and lowering it drops at once only what a
    /// newcomer could have evicted.
    #[test]
    fn the_max_sources_setting_caps_and_trims_a_download_list() {
        let mut pfs = PerFileSourceList::new([0x5E; 16], 60);
        for i in 0..60u32 {
            let ip = Ipv4Addr::from(0x0A00_0000 + i);
            assert!(pfs.add_source_full(ip, 4662, 0));
            if i < 30 {
                pfs.set_low_to_low(ip, 4662, None);
            } else {
                pfs.set_on_queue(ip, 4662, Some(5), None);
            }
        }
        assert_eq!(pfs.sources.len(), 60);

        pfs.set_max_sources(50);
        assert_eq!(pfs.sources.len(), 50);
        pfs.set_max_sources(20);
        assert_eq!(pfs.sources.len(), 30, "rows on a peer's queue are kept");
        assert!(pfs
            .sources
            .iter()
            .all(|s| matches!(s.state, DownloadSourceState::OnQueue { .. })));
        assert!(!pfs.add_source_full(Ipv4Addr::new(203, 0, 113, 80), 4662, 0));
    }

    #[test]
    fn the_max_sources_setting_has_a_floor_and_sets_the_udp_target() {
        assert_eq!(max_sources_per_file(1), MIN_SOURCES_PER_FILE as usize);
        assert_eq!(max_sources_per_file(1200), 1200);
        let mut sm = SourceManager::new();
        sm.set_max_per_file(400);
        assert_eq!(sm.max_sources_for_udp(), 300);
        sm.set_max_per_file(2000);
        assert_eq!(sm.max_sources_for_udp(), 1500);
    }

    /// One small packet of made-up addresses filled a download's list, so that
    /// real sources found later were refused.
    #[test]
    fn made_up_sources_take_a_share_of_the_list_and_make_way() {
        let mut pfs = PerFileSourceList::new([0xA7; 16], 40);
        let ip = |i: u32| Ipv4Addr::from(0x5000_0000 + i * 256 + 1);
        let taken = (0..200).filter(|i| pfs.add_hearsay_source(ip(*i), 4662, 0)).count();
        assert_eq!(taken, 10, "a quarter");
        assert_eq!(pfs.sources.len(), 10);

        for i in 1000..1040 {
            assert!(pfs.add_source_full(ip(i), 4662, 0), "source {i} finds room");
        }
        assert_eq!(pfs.sources.len(), 40);
        assert!(pfs.sources.iter().all(|s| !s.hearsay), "they went first");
        assert!(!pfs.add_source_full(ip(2000), 4662, 0), "the rest are as good as any");
        assert!(!pfs.add_hearsay_source(ip(2001), 4662, 0));
    }

    /// The figure only ever grew, and was left at 0 for a download whose sources
    /// all came from Ember before it had a worker.
    #[test]
    fn the_sources_via_ember_are_those_on_the_list_now() {
        use crate::types::SourceOrigin::{Ember, Kad};
        let hash = [0xB3; 16];
        let ip = |i: u8| Ipv4Addr::new(80, 9, 3, i);
        let mut pfs = PerFileSourceList::new(hash, 12);
        let mut sm = SourceManager::new();
        assert!(pfs.add_hearsay_source(ip(1), 4662, 0));
        for (i, origin) in [(2, Ember), (3, Ember), (4, Kad)] {
            assert!(pfs.add_source_full(ip(i), 4662, 0));
            sm.register_source(hash, ip(i), 4662, Some(origin));
        }
        let count = |pfs: &PerFileSourceList, sm: &SourceManager| {
            let found = sm.found_by_ember(&hash);
            pfs.count_via_ember(|ip, port| found.contains(&(ip, port)))
        };
        assert_eq!(count(&pfs, &sm), 3);
        pfs.set_on_queue(ip(1), 4662, None, None);
        assert_eq!(count(&pfs, &sm), 3, "still where it came from once it answers");
        for _ in 0..RETIRE_FAIL_COUNT {
            pfs.set_failed_with_penalty(ip(2), 4662, 1, None);
        }
        pfs.retire_failing_sources();
        assert_eq!(count(&pfs, &sm), 2);
        assert!(pfs.add_source_full(ip(5), 4662, 0));
        pfs.mark_via_ember(ip(5), 4662, None);
        assert_eq!(count(&pfs, &sm), 3, "a firewalled one, known to the list alone");
    }

    /// Dead ones held their places for the hour it takes to give up on them, and
    /// kept out the good ones of everybody else.
    #[test]
    fn a_source_somebody_named_that_is_dead_makes_way_for_the_next() {
        let mut pfs = PerFileSourceList::new([0xAF; 16], 12);
        let ip = |i: u8| Ipv4Addr::new(80, 8, 8, i);
        for i in 1..=3 {
            assert!(pfs.add_hearsay_source(ip(i), 4662, 0));
        }
        assert!(!pfs.add_hearsay_source(ip(4), 4662, 0), "a quarter untried");
        for i in 1..=3 {
            pfs.set_failed_with_penalty(ip(i), 4662, 1, None);
        }
        assert!(!pfs.add_hearsay_source(ip(1), 4662, 0), "known, and not to be dialled anew");
        assert!(pfs.add_hearsay_source(ip(4), 4662, 0));
        assert_eq!(pfs.sources.len(), 4, "with room to spare they stay to be tried again");

        for i in 10..18 {
            assert!(pfs.add_source_full(ip(i), 4662, 0));
        }
        assert!(pfs.add_hearsay_source(ip(5), 4662, 0), "in a full list one of them goes");
        assert_eq!(pfs.sources.len(), 12);
        assert!((10..18).all(|i| pfs.has_source(ip(i), 4662)), "and nothing else does");
        assert!(pfs.has_source(ip(4), 4662));

        // One the worker had no part for has not failed.
        pfs.set_parts_busy(ip(4), 4662, None);
        pfs.set_parts_busy(ip(5), 4662, None);
        let dead = pfs.sources.iter().filter(|s| s.hearsay && s.fail_count > 0).count();
        for i in 20..30 {
            pfs.add_hearsay_source(ip(i), 4662, 0);
        }
        assert!(pfs.has_source(ip(4), 4662) && pfs.has_source(ip(5), 4662), "{dead} could go");
    }

    /// Batch after batch of them that fails must not take over the list either.
    #[test]
    fn sources_somebody_named_never_take_more_than_half_the_list() {
        let mut pfs = PerFileSourceList::new([0xB0; 16], 40);
        for i in 0..200u32 {
            let ip = Ipv4Addr::from(0x5300_0000 + i);
            assert!(pfs.add_hearsay_source(ip, 4662, 0));
            pfs.set_failed_with_penalty(ip, 4662, 1, None);
        }
        assert_eq!(pfs.sources.len(), 20);
    }

    /// One a worker was just handed is not dropped from under it.
    #[test]
    fn a_named_source_on_its_way_to_a_dial_keeps_its_row() {
        let mut pfs = PerFileSourceList::new([0xB1; 16], 4);
        let (handed, idle) = (Ipv4Addr::new(80, 9, 1, 1), Ipv4Addr::new(80, 9, 1, 2));
        assert!(pfs.add_hearsay_source(handed, 4662, 0));
        pfs.claim_for_inject(handed, 4662);
        for i in 3..6 {
            assert!(pfs.add_source_full(Ipv4Addr::new(80, 9, 1, i), 4662, 0));
        }
        assert!(!pfs.add_source_full(idle, 4662, 0));
        assert!(pfs.has_source(handed, 4662));
    }

    /// A source a server listed was set aside for good when a relay, tried
    /// because it did not answer, failed too.
    #[test]
    fn a_reachable_source_is_retried_after_a_relay_try_failed() {
        let mut pfs = PerFileSourceList::new([0xB2; 16], 40);
        let (listed, claimed) = (Ipv4Addr::new(80, 9, 2, 1), Ipv4Addr::new(80, 9, 2, 2));
        assert!(pfs.add_source_full(listed, 4662, 0));
        pfs.set_failed_with_penalty(listed, 4662, 1, None);
        assert!(pfs.add_source_full(claimed, 4662, 0));
        pfs.mark_unverified_claim(claimed, 4662);
        for ip in [listed, claimed] {
            pfs.set_ember_relay(ip, 4662, None);
            pfs.set_relay_failed(ip, 4662);
        }
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::Failed));
        assert!(pfs.is_set_aside(claimed, 4662));
    }

    /// A firewalled source that did not answer, or was not called back from, may
    /// still be reached through a relay.
    #[test]
    fn a_relay_is_tried_for_a_source_with_no_other_way_left() {
        let mut pfs = awaiting_callback();
        assert!(pfs.relay_may_help(FIREWALLED, 4662));
        assert!(!pfs.is_set_aside(FIREWALLED, 4662), "but it is not put aside for it");
        pfs.set_ember_relay(FIREWALLED, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::EmberRelay));
        assert!(pfs.relay_may_help(FIREWALLED, 4662));
        pfs.set_failed_with_penalty(FIREWALLED, 4662, 1, None);
        assert!(pfs.relay_may_help(FIREWALLED, 4662));
        pfs.set_on_queue(FIREWALLED, 4662, None, None);
        assert!(!pfs.relay_may_help(FIREWALLED, 4662));
    }

    /// One that has answered is a source like any other.
    #[test]
    fn a_source_somebody_named_is_kept_once_it_answers() {
        let mut pfs = PerFileSourceList::new([0xA8; 16], 8);
        let (queued, silent) = (Ipv4Addr::new(80, 1, 1, 1), Ipv4Addr::new(80, 1, 1, 2));
        assert!(pfs.add_hearsay_source(queued, 4662, 0));
        assert!(pfs.add_hearsay_source(silent, 4662, 0));
        assert!(pfs.sources_to_share().is_empty(), "nor passed on before that");
        pfs.set_connecting(queued, 4662, None);
        pfs.set_on_queue(queued, 4662, Some(3), None);
        pfs.set_failed_with_penalty(silent, 4662, 1, None);
        assert_eq!(pfs.sources_to_share().iter().map(|s| s.ip).collect::<Vec<_>>(), [queued]);

        for i in 0..7u8 {
            assert!(pfs.add_source_full(Ipv4Addr::new(80, 2, 2, i + 1), 4662, 0));
        }
        assert!(pfs.has_source(queued, 4662));
        assert!(!pfs.has_source(silent, 4662));
    }

    /// Many downloaders told of one address on hundreds of ports would all dial
    /// it.
    #[test]
    fn one_address_can_be_named_on_few_ports_only() {
        let mut pfs = PerFileSourceList::new([0xA9; 16], 400);
        let victim = Ipv4Addr::new(80, 3, 3, 3);
        assert_eq!((1..100).filter(|port| pfs.add_hearsay_source(victim, *port, 0)).count(), 3);
        assert!(pfs.add_source_full(victim, 4662, 0), "a server naming it is another matter");
    }

    /// A source set aside for being firewalled was never dialled again, though
    /// a server or KAD said it could be.
    #[test]
    fn a_source_set_aside_is_used_once_a_network_lists_it_as_reachable() {
        let mut pfs = PerFileSourceList::new([0xAA; 16], 400);
        let ip = Ipv4Addr::new(80, 4, 4, 4);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.mark_unverified_claim(ip, 4662);
        pfs.set_low_to_low(ip, 4662, None);
        assert!(!pfs.is_eligible_for_reinject(ip, 4662));
        assert!(pfs.sources_to_share().is_empty(), "nor is the claim passed on");

        pfs.note_listed_reachable(ip, 4662);
        assert!(pfs.is_eligible_for_reinject(ip, 4662));
        assert_eq!(pfs.dialable_sources().len(), 1);
        assert_eq!(pfs.sources_to_share().len(), 1);

        // A peer that called us back has shown that it is firewalled.
        pfs.mark_unverified_claim(ip, 4662);
        pfs.set_low_to_low(ip, 4662, None);
        pfs.sources[0].called_back = true;
        pfs.note_listed_reachable(ip, 4662);
        assert!(pfs.is_set_aside(ip, 4662));
    }

    #[test]
    fn a_relay_try_does_not_break_off_what_a_source_is_doing() {
        let mut pfs = PerFileSourceList::new([0xAB; 16], 400);
        let ip = Ipv4Addr::new(80, 5, 5, 5);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_on_queue(ip, 4662, Some(2), None);
        pfs.set_ember_relay(ip, 4662, None);
        assert!(pfs.sources[0].holds_queue_place());
        pfs.set_downloading(ip, 4662, None);
        pfs.set_ember_relay(ip, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::Downloading));
        assert!(!pfs.is_set_aside(ip, 4662));
    }

    #[test]
    fn the_sources_passed_on_are_the_working_ones_first() {
        let mut pfs = PerFileSourceList::new([0xAC; 16], 400);
        let ip = |i: u8| Ipv4Addr::new(80, 6, 6, i);
        for i in 1..=6 {
            assert!(pfs.add_source_full(ip(i), 4662, 0));
        }
        pfs.set_failed_with_penalty(ip(2), 4662, 1, None);
        pfs.set_banned(ip(3), 4662, None);
        pfs.set_on_queue(ip(4), 4662, None, None);
        pfs.set_low_to_low(ip(5), 4662, None);
        pfs.set_downloading(ip(6), 4662, None);
        assert!(pfs.add_source_full(Ipv4Addr::new(100, 64, 1, 1), 4662, 0));
        assert_eq!(pfs.sources_to_share().iter().map(|s| s.ip).collect::<Vec<_>>(), [ip(6), ip(4), ip(1)]);
    }

    /// Sources nobody has spoken to must not end the search for ones that work.
    #[test]
    fn untried_sources_from_others_do_not_end_the_search() {
        use crate::types::SourceOrigin::{Exchange, Kad};
        let hash = [0xAD; 16];
        let ip = |i: u32| Ipv4Addr::from(0x5100_0000 + i);
        let mut sm = SourceManager::new();
        sm.set_max_per_file(400);
        for i in 0..390 {
            sm.register_source(hash, ip(i), 4662, Some(Exchange));
        }
        assert!(sm.wants_more_sources(&hash));
        for i in 0..250 {
            sm.mark_asked(&hash, ip(i), 4662);
        }
        assert!(!sm.wants_more_sources(&hash), "ones we have spoken to count in full");

        let found = [0xAE; 16];
        for i in 0..300 {
            sm.register_source(found, ip(i), 4662, Some(Kad));
        }
        assert!(!sm.wants_more_sources(&found));
    }

    /// Lowering the setting shrinks the source-exchange cache too, dropping
    /// never-contacted rows before ones we have asked.
    #[test]
    fn lowering_max_sources_trims_the_source_cache() {
        let hash = [0xA6u8; 16];
        let mut sm = SourceManager::new();
        sm.set_max_per_file(400);
        for i in 0..400u32 {
            sm.register_source(hash, Ipv4Addr::from(0x0B00_0000 + i), 4662, None);
        }
        for i in 0..40u32 {
            sm.mark_asked(&hash, Ipv4Addr::from(0x0B00_0000 + i), 4662);
        }
        assert_eq!(sm.source_count(&hash), 400);
        assert!(!sm.wants_more_sources(&hash));

        sm.set_max_per_file(50);
        assert_eq!(sm.source_count(&hash), 50);
        let entries = &sm.sources[&hash];
        assert_eq!(entries.iter().filter(|e| e.last_asked.is_some()).count(), 40);
        assert!(!sm.wants_more_sources(&hash));
    }

    /// `Banned` was terminal in every direction at once — no reask, no dial, and
    /// no `fail_count` bump for `purge_dead_sources` to act on — so a source that
    /// our own expiring IP ban touched stayed dead for the rest of the session.
    #[test]
    fn a_banned_source_is_released_once_its_park_expires() {
        let hash = [0x5B; 16];
        let ip = Ipv4Addr::new(6, 6, 6, 6);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_banned(ip, 4662, None);

        assert_eq!(
            pfs.sources[0].time_until_reask(),
            u64::MAX,
            "a fresh ban must still park the row"
        );
        assert!(pfs.sources[0].blocks_outbound_tcp());

        pfs.sources[0].state_changed =
            Instant::now() - std::time::Duration::from_secs(BANNED_PARK_SECS + 1);
        assert_ne!(
            pfs.sources[0].time_until_reask(),
            u64::MAX,
            "an expired ban park must return the row to ordinary retry"
        );
        assert!(
            !pfs.sources[0].blocks_outbound_tcp(),
            "and must stop blocking the dial, or the reask has nothing to dial with"
        );
    }

    #[test]
    fn clear_friend_connect_leaves_other_states_alone() {
        let hash = [0x58; 16];
        let ip = Ipv4Addr::new(9, 8, 7, 6);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));

        pfs.set_downloading(ip, 4662, None);
        pfs.clear_friend_connect(ip, 4662, None);
        assert!(matches!(
            pfs.sources[0].state,
            DownloadSourceState::Downloading
        ));
        assert!(pfs.friend_connect_sources(Instant::now()).is_empty());
    }

    #[test]
    fn a_finished_transfer_waits_a_full_reask_instead_of_tripping_the_watchdog() {
        let ip = Ipv4Addr::new(7, 7, 7, 8);
        let mut pfs = PerFileSourceList::new([0x57; 16], MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_downloading(ip, 4662, None);
        let long_session = Instant::now() + Duration::from_secs(3600);
        assert_eq!(pfs.sources[0].time_until_reask_at(long_session), 0);

        pfs.set_transfer_ended(ip, 4662, None);
        let s = &pfs.sources[0];
        assert!(matches!(s.state, DownloadSourceState::OnQueue { rank: None }));
        let soon = Instant::now() + Duration::from_secs(300);
        assert!(s.time_until_reask_at(soon) > (FILEREASKTIME_SECS as u64) - 400);
    }

    #[test]
    fn set_low_to_low_targets_real_ip_when_specified() {
        let hash = [0x56; 16];
        let ip = Ipv4Addr::new(7, 7, 7, 7);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_low_to_low(ip, 4662, None);
        assert!(matches!(
            pfs.sources[0].state,
            DownloadSourceState::LowToLowIp
        ));
    }

    /// Parking must remove a source from the dial rotation while keeping the
    /// row. The Ember DHT/EPX ingest depends on exactly this pair of properties
    /// for a peer advertising `SOURCE_FLAG_FIREWALLED`: its declared address is
    /// the one `accept_record`'s anti-reflection bind deliberately exempts, so
    /// it must never be dialled, but it stays a visible, reseedable source that
    /// the punch/relay broker can still deliver as an established stream.
    #[test]
    fn a_parked_low_to_low_source_is_never_offered_for_a_dial() {
        let hash = [0x58; 16];
        let dialable = Ipv4Addr::new(7, 7, 7, 7);
        let parked = Ipv4Addr::new(8, 8, 8, 8);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(dialable, 4662, 0));
        assert!(pfs.add_source_full(parked, 4662, 0));

        pfs.set_low_to_low(parked, 4662, None);

        let ready = pfs.sources_ready_for_reask();
        assert!(
            ready.contains(&(dialable, 4662)),
            "an ordinary source stays dialable"
        );
        assert!(
            !ready.contains(&(parked, 4662)),
            "a parked firewalled source must not be dialled"
        );
        assert!(
            !pfs.dialable_sources()
                .iter()
                .any(|(ip, _, _)| *ip == parked),
            "pause/resume must not seed a parked firewalled IP either"
        );
        assert_eq!(
            pfs.sources.len(),
            2,
            "parking keeps the row rather than dropping the peer"
        );
    }

    #[test]
    fn link_lowid_callback_stamps_single_row_and_dedups_count() {
        // A LowID source learned from a server (hash unknown) plus the live
        // callback connection (registered at its ephemeral port with the peer's
        // hash) must collapse to ONE counted source once we link them by the
        // peer's advertised listening port.
        let hash = [0x91; 16];
        let srv_ip = u32::from_le_bytes([1, 2, 3, 4]);
        let srv_port = 4661u16;
        let peer_hash = [0xC7; 16];
        let real_ip = Ipv4Addr::new(9, 9, 9, 9);
        let listening_port = 4662u16;
        let ephemeral_port = 51000u16;

        let mut sm = SourceManager::new();
        // LowID row from the server source list: client_id set, hash unknown.
        sm.register_lowid_source(hash, 5, listening_port, srv_ip, srv_port, [0u8; 16], 0, None);
        // Live callback connection lands on the ephemeral port, hash known.
        sm.register_live_session_port(hash, real_ip, ephemeral_port, peer_hash, 0, None);
        assert_eq!(sm.source_count(&hash), 2, "before linking: counted twice");
        assert!(
            sm.get_sources(&hash).is_empty(),
            "ephemeral session port must not be dialable"
        );

        sm.mark_callback_sent(&hash, 5);
        sm.link_lowid_callback_identity(srv_ip, srv_port, listening_port, peer_hash);

        assert_eq!(
            sm.source_count(&hash),
            1,
            "after linking the LowID row carries the peer hash, so it de-dupes"
        );
        // The row stays LowID (client_id kept, IP still unspecified) so future
        // reconnects still go through a fresh server callback.
        let lowid_row = sm
            .sources
            .get(&hash)
            .unwrap()
            .iter()
            .find(|e| e.client_id == 5)
            .expect("LowID row still present");
        assert_eq!(
            lowid_row.user_hash, peer_hash,
            "hash stamped onto LowID row"
        );
        assert_eq!(
            lowid_row.ip,
            Ipv4Addr::UNSPECIFIED,
            "row stays LowID (no routable IP)"
        );
    }

    #[test]
    fn link_lowid_callback_skips_ambiguous_colisteners() {
        // Two different LowID peers from the same server both advertising the
        // default listening port are indistinguishable at callback time, so a
        // single callback must NOT pin its identity onto either of them.
        let hash = [0x92; 16];
        let srv_ip = u32::from_le_bytes([1, 2, 3, 4]);
        let srv_port = 4661u16;
        let peer_hash = [0xD3; 16];
        let listening_port = 4662u16;

        let mut sm = SourceManager::new();
        sm.register_lowid_source(hash, 5, listening_port, srv_ip, srv_port, [0u8; 16], 0, None);
        sm.register_lowid_source(hash, 7, listening_port, srv_ip, srv_port, [0u8; 16], 0, None);
        sm.mark_callback_sent(&hash, 5);
        sm.mark_callback_sent(&hash, 7);

        sm.link_lowid_callback_identity(srv_ip, srv_port, listening_port, peer_hash);

        for e in sm.sources.get(&hash).unwrap() {
            assert_eq!(
                e.user_hash, [0u8; 16],
                "ambiguous co-listeners must be left unstamped"
            );
        }
    }

    #[test]
    fn link_lowid_callback_refreshes_exact_hash_row_only() {
        // When a row already carries this exact identity (a reconnect), we only
        // refresh it — and we must not stamp a *different* co-listening peer.
        let hash = [0x93; 16];
        let srv_ip = u32::from_le_bytes([5, 6, 7, 8]);
        let srv_port = 4665u16;
        let known_hash = [0x1A; 16];
        let other_hash = [0u8; 16];
        let listening_port = 5000u16;

        let mut sm = SourceManager::new();
        // Known peer (already linked earlier) and a different hash-less peer,
        // both LowID on the same server but *different* listening ports so the
        // known one is matched unambiguously.
        sm.register_lowid_source(hash, 5, listening_port, srv_ip, srv_port, known_hash, 0, None);
        sm.register_lowid_source(hash, 7, 5001, srv_ip, srv_port, other_hash, 0, None);
        // Age the known row so we can observe the refresh.
        let stale = chrono::Utc::now().timestamp() - 100;
        for e in sm.sources.get_mut(&hash).unwrap().iter_mut() {
            e.last_seen = stale;
        }
        sm.mark_callback_sent(&hash, 5);
        sm.mark_callback_sent(&hash, 7);

        sm.link_lowid_callback_identity(srv_ip, srv_port, listening_port, known_hash);

        let rows = sm.sources.get(&hash).unwrap();
        let known = rows.iter().find(|e| e.client_id == 5).unwrap();
        let other = rows.iter().find(|e| e.client_id == 7).unwrap();
        assert!(known.last_seen > stale, "exact-hash row refreshed");
        assert_eq!(other.last_seen, stale, "unrelated row untouched");
        assert_eq!(other.user_hash, [0u8; 16], "unrelated row not stamped");
    }

    const CB_SRV_IP: u32 = u32::from_le_bytes([5, 6, 7, 8]);
    const CB_SRV_PORT: u16 = 4661;

    #[test]
    fn inbound_connection_is_no_callback_answer_unless_we_asked_for_one() {
        let file = [0xC1; 16];
        let peer = [0x11; 16];
        let mut sm = SourceManager::new();
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);

        assert!(
            sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, Some(peer)).is_empty(),
            "a peer on a LowID source's port is not its callback until we request one"
        );
        sm.mark_callback_sent(&file, 5);
        assert_eq!(
            sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, Some(peer)),
            vec![file]
        );
    }

    #[test]
    fn callback_request_older_than_the_answer_window_is_not_answered() {
        let file = [0xC2; 16];
        let mut sm = SourceManager::new();
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);
        let asked = Instant::now()
            .checked_sub(SERVER_CALLBACK_ANSWER_WINDOW + Duration::from_secs(1))
            .expect("monotonic clock is past the answer window");
        for e in sm.sources.get_mut(&file).unwrap().iter_mut() {
            e.last_callback_at = Some(asked);
        }

        assert!(sm
            .find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, Some([0x11; 16]))
            .is_empty());
    }

    #[test]
    fn port_match_with_another_peers_known_hash_is_not_a_callback_answer() {
        let file = [0xC3; 16];
        let mut sm = SourceManager::new();
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0xAA; 16], 0, None);
        sm.mark_callback_sent(&file, 5);

        let stranger = Some([0xBB; 16]);
        assert!(sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, stranger).is_empty());
        assert!(sm.find_lowid_files_by_port(CB_SRV_IP, CB_SRV_PORT, 4662, stranger).is_empty());
        assert_eq!(
            sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, Some([0xAA; 16])),
            vec![file]
        );
    }

    #[test]
    fn hashless_callback_rows_match_only_when_unambiguous() {
        let (first, second) = ([0xC4; 16], [0xC5; 16]);
        let peer = Some([0x11; 16]);
        let mut sm = SourceManager::new();
        sm.register_lowid_source(first, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);
        sm.register_lowid_source(second, 7, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);
        sm.mark_callback_sent(&first, 5);

        assert_eq!(
            sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, peer),
            vec![first],
            "only the row we asked a callback of is a candidate"
        );
        sm.mark_callback_sent(&second, 7);
        assert!(
            sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, peer).is_empty(),
            "two hash-less candidates on one port cannot be told apart"
        );
    }

    #[test]
    fn callback_answer_needs_the_hello_listening_port() {
        let file = [0xC6; 16];
        let mut sm = SourceManager::new();
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);
        sm.mark_callback_sent(&file, 5);

        assert!(sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 0, None).is_empty());
        assert!(sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4663, None).is_empty());
    }

    fn age_callback_stamps_past_the_answer_window(sm: &mut SourceManager, file: &[u8; 16]) {
        let long_ago = Instant::now()
            .checked_sub(SERVER_CALLBACK_ANSWER_WINDOW + Duration::from_secs(1))
            .expect("monotonic clock is past the answer window");
        for e in sm.sources.get_mut(file).unwrap().iter_mut() {
            e.last_callback_at = e.last_callback_at.map(|_| long_ago);
            e.callback_answered_at = e.callback_answered_at.map(|_| long_ago);
        }
    }

    #[test]
    fn confirmed_lowid_source_is_recognised_by_hash_after_the_answer_window() {
        let file = [0xC7; 16];
        let peer = [0x11; 16];
        let mut sm = SourceManager::new();
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);
        sm.mark_callback_sent(&file, 5);
        sm.link_lowid_callback_identity(CB_SRV_IP, CB_SRV_PORT, 4662, peer);
        age_callback_stamps_past_the_answer_window(&mut sm, &file);

        assert_eq!(
            sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, Some(peer)),
            vec![file],
            "a queued-on LowID uploader dialing us to grant the slot is still its source"
        );
        assert!(sm
            .find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, Some([0x22; 16]))
            .is_empty());
    }

    #[test]
    fn unconfirmed_known_hash_needs_a_pending_callback_request() {
        let file = [0xC8; 16];
        let peer = [0x11; 16];
        let mut sm = SourceManager::new();
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, peer, 0, None);

        assert!(
            sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, Some(peer)).is_empty(),
            "a hash only a source exchange vouched for is not matched unasked"
        );
        sm.mark_callback_sent(&file, 5);
        assert_eq!(
            sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, Some(peer)),
            vec![file]
        );
    }

    #[test]
    fn answered_callback_request_takes_no_second_hashless_answer() {
        let file = [0xC9; 16];
        let mut sm = SourceManager::new();
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);
        sm.mark_callback_sent(&file, 5);
        assert_eq!(
            sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, None),
            vec![file]
        );

        sm.link_lowid_callback_identity(CB_SRV_IP, CB_SRV_PORT, 4662, [0x11; 16]);

        assert!(sm.find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, None).is_empty());
    }

    #[test]
    fn identity_link_stamps_only_rows_waiting_for_a_callback_answer() {
        let (asked, unasked) = ([0xCA; 16], [0xCB; 16]);
        let peer = [0x11; 16];
        let mut sm = SourceManager::new();
        sm.register_lowid_source(asked, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);
        sm.register_lowid_source(unasked, 7, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);

        sm.link_lowid_callback_identity(CB_SRV_IP, CB_SRV_PORT, 4662, peer);
        assert!(
            sm.sources.values().flatten().all(|e| e.user_hash == [0u8; 16]),
            "nothing was waiting for an answer"
        );

        sm.mark_callback_sent(&asked, 5);
        sm.link_lowid_callback_identity(CB_SRV_IP, CB_SRV_PORT, 4662, peer);
        assert_eq!(sm.sources[&asked][0].user_hash, peer);
        assert_eq!(
            sm.sources[&unasked][0].user_hash,
            [0u8; 16],
            "a row sharing the port that we did not ask stays unclaimed"
        );
    }

    #[test]
    fn reannounced_hash_drops_the_callback_confirmation() {
        let file = [0xCC; 16];
        let (peer, reannounced) = ([0x11; 16], [0x33; 16]);
        let mut sm = SourceManager::new();
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);
        sm.mark_callback_sent(&file, 5);
        sm.link_lowid_callback_identity(CB_SRV_IP, CB_SRV_PORT, 4662, peer);
        age_callback_stamps_past_the_answer_window(&mut sm, &file);

        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, reannounced, 0, None);

        for hash in [peer, reannounced] {
            assert!(sm
                .find_answered_callback_files(CB_SRV_IP, CB_SRV_PORT, 4662, Some(hash))
                .is_empty());
        }
    }

    #[test]
    fn gossip_only_fills_what_a_lowid_row_is_missing() {
        use crate::types::SourceOrigin::{Exchange, Kad, Server};
        let file = [0xCD; 16];
        let (peer, spoofed) = ([0x11; 16], [0x33; 16]);
        let mut sm = SourceManager::new();
        let mut register = |port, hash, options, origin| {
            sm.register_lowid_source(
                file, 5, port, CB_SRV_IP, CB_SRV_PORT, hash, options, Some(origin),
            );
            let row = &sm.sources[&file][0];
            (row.tcp_port, row.user_hash, row.connect_options)
        };

        register(4662, [0u8; 16], 0, Server);
        assert_eq!(register(5000, peer, 1, Exchange), (4662, peer, 1), "unset values filled");
        assert_eq!(register(5000, spoofed, 2, Exchange), (4662, peer, 1));
        assert_eq!(register(5000, spoofed, 2, Kad), (4662, peer, 1));
        assert_eq!(register(5000, [0u8; 16], 2, Exchange), (4662, peer, 1));
        assert_eq!(register(5000, spoofed, 2, Server), (5000, spoofed, 2), "the server may");
        assert_eq!(register(5000, [0u8; 16], 0, Server).1, spoofed, "its own hash stands");
    }

    #[test]
    fn a_hash_only_gossip_gave_goes_when_the_server_names_none() {
        use crate::types::SourceOrigin::{Exchange, Server};
        let file = [0xCF; 16];
        let (wrong, peer) = ([0x33; 16], [0x11; 16]);
        let mut sm = SourceManager::new();
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, wrong, 0, Some(Exchange));
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, Some(Server));
        assert_eq!(sm.sources[&file][0].user_hash, [0u8; 16]);

        // The callback then says who it is, and that outlasts later answers.
        sm.mark_callback_sent(&file, 5);
        sm.link_lowid_callback_identity(CB_SRV_IP, CB_SRV_PORT, 4662, peer);
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, Some(Server));
        assert_eq!(sm.sources[&file][0].user_hash, peer);
    }

    #[test]
    fn eviction_keeps_a_lowid_source_we_asked_to_call_back() {
        let file = [0xCE; 16];
        let mut sm = SourceManager::new();
        sm.max_per_file = 2;
        sm.register_lowid_source(file, 5, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);
        sm.register_lowid_source(file, 6, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);
        sm.mark_callback_sent(&file, 5);
        // The older of the two, so age alone would evict it.
        sm.sources.get_mut(&file).unwrap()[0].last_seen -= 1000;

        sm.register_lowid_source(file, 7, 4662, CB_SRV_IP, CB_SRV_PORT, [0u8; 16], 0, None);

        let ids: Vec<u32> = sm.sources[&file].iter().map(|e| e.client_id).collect();
        assert_eq!(ids, vec![5, 7]);
    }

    #[test]
    fn register_source_does_not_overwrite_existing_identity() {
        // A peer re-announcing an already-tracked (ip, port) via SX with a
        // different user_hash must not corrupt our record of who that
        // source actually is — only the first identity we learn for a
        // given (ip, port) should stick.
        let hash = [0x60; 16];
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let real_hash = [0xAA; 16];
        let spoofed_hash = [0xBB; 16];

        let mut sm = SourceManager::new();
        sm.register_source_full_opts(hash, ip, 4662, 4672, real_hash, 1, None);
        sm.register_source_full_opts(hash, ip, 4662, 4673, spoofed_hash, 2, None);

        let entry = sm
            .sources
            .get(&hash)
            .unwrap()
            .iter()
            .find(|e| e.ip == ip && e.tcp_port == 4662)
            .unwrap();
        assert_eq!(
            entry.user_hash, real_hash,
            "later re-announcement must not overwrite an already-known identity"
        );
        assert_eq!(
            entry.connect_options, 1,
            "later re-announcement must not overwrite already-known crypt options"
        );
    }

    #[test]
    fn source_origin_records_the_network_that_found_the_peer_not_the_latest_one() {
        // The fact behind the UI's Origin column. A popular source gets
        // re-announced by one network after another, and the first version of
        // this feature derived the origin from `server_ip` — which this very
        // function back-fills — so a KAD peer later mentioned over source
        // exchange started reporting itself as an eD2K one. Whoever found it
        // first owns the label; nothing afterwards may revise it, including a
        // re-registration that names no origin at all.
        use crate::types::SourceOrigin;
        let hash = [0x61; 16];
        let ip = Ipv4Addr::new(10, 0, 0, 2);
        let mut sm = SourceManager::new();

        sm.register_source_full_opts(hash, ip, 4662, 0, [0u8; 16], 0, Some(SourceOrigin::Kad));
        assert_eq!(sm.get_source_origin(&hash, ip, 4662), Some(SourceOrigin::Kad));

        // Re-announced over source exchange, which also supplies a server IP.
        sm.register_source_full_server(
            hash,
            ip,
            4662,
            0,
            u32::from(Ipv4Addr::new(203, 0, 113, 9)),
            4661,
            [0u8; 16],
            0,
            Some(SourceOrigin::Exchange),
        );
        assert_eq!(
            sm.get_source_origin(&hash, ip, 4662),
            Some(SourceOrigin::Kad),
            "a later network's announcement must not relabel who found the peer"
        );

        // And a plain re-registration on the dial path erases nothing.
        sm.register_source(hash, ip, 4662, None);
        assert_eq!(sm.get_source_origin(&hash, ip, 4662), Some(SourceOrigin::Kad));
    }

    #[test]
    fn source_origin_is_scoped_per_file_and_reaches_the_ephemeral_callback_port() {
        use crate::types::SourceOrigin;
        let kad_file = [0x62; 16];
        let server_file = [0x63; 16];
        let ip = Ipv4Addr::new(10, 0, 0, 3);
        let mut sm = SourceManager::new();

        // The same peer, found for two files by two different networks. A
        // global lookup would answer with whichever file it scanned first.
        sm.register_source(kad_file, ip, 4662, Some(SourceOrigin::Kad));
        sm.register_source(server_file, ip, 4662, Some(SourceOrigin::Server));
        assert_eq!(sm.get_source_origin(&kad_file, ip, 4662), Some(SourceOrigin::Kad));
        assert_eq!(sm.get_source_origin(&server_file, ip, 4662), Some(SourceOrigin::Server));

        // A callback arrives on the peer's ephemeral port, which is its own
        // row. A lookup by the live port still names the network that found
        // the peer, via the hash-less discovery row at the same IP.
        sm.register_live_session_port(kad_file, ip, 51000, [0u8; 16], 0, None);
        assert_eq!(
            sm.get_source_origin(&kad_file, ip, 51000),
            Some(SourceOrigin::Kad),
            "the ephemeral session port should inherit the peer's provenance"
        );

        // A peer we have no row for at all is unknown, not defaulted.
        assert_eq!(sm.get_source_origin(&kad_file, Ipv4Addr::new(10, 0, 0, 9), 4662), None);
    }

    #[test]
    fn source_origin_falls_back_across_files_only_when_this_file_has_none() {
        use crate::types::SourceOrigin;
        let known = [0x71; 16];
        let unknown = [0x72; 16];
        let ip = Ipv4Addr::new(10, 0, 0, 11);
        let mut sm = SourceManager::new();
        sm.register_source(known, ip, 4662, Some(SourceOrigin::Kad));
        sm.register_source(unknown, ip, 4662, None);
        assert_eq!(
            sm.get_source_origin(&unknown, ip, 4662),
            Some(SourceOrigin::Kad),
            "a restored/A4AF row with no origin of its own should still label"
        );
        assert_eq!(
            sm.get_source_origin(&known, ip, 4662),
            Some(SourceOrigin::Kad),
            "a file that already has an origin must not pick up another file's"
        );

        let never_seen = [0x75; 16];
        assert_eq!(
            sm.get_source_origin(&never_seen, ip, 4662),
            Some(SourceOrigin::Kad),
            "a file with no source rows yet should still label from another file"
        );
    }

    /// The cross-file answer is a read-time guess, so it must not be written
    /// onto a row: `origin` is write-once *and* persisted, so a stored guess
    /// would outrank the authoritative answer a later announcement carries and
    /// would keep outranking it across every restart.
    #[test]
    fn a_cross_file_origin_guess_is_never_stored_on_the_row() {
        use crate::types::SourceOrigin;
        let other_file = [0x76; 16];
        let this_file = [0x77; 16];
        let ip = Ipv4Addr::new(9, 8, 7, 21);
        let mut sm = SourceManager::new();
        sm.register_source(other_file, ip, 4662, Some(SourceOrigin::Kad));
        sm.register_source(this_file, ip, 4662, None);

        // The column may borrow the other file's answer rather than show a dash.
        assert_eq!(
            sm.get_source_origin(&this_file, ip, 4662),
            Some(SourceOrigin::Kad),
            "a row with no provenance of its own should still label (issue 121)"
        );

        // A registration may not. This path looks an origin up to copy onto the
        // peer's listening port, and whatever it writes is what gets persisted.
        sm.register_inbound_callback_ports(this_file, ip, 51000, 4662, [0x12; 16], 0, true, None);
        let stored = sm.sources[&this_file]
            .iter()
            .find(|e| e.tcp_port == 4662)
            .expect("the listening row exists")
            .origin;
        assert_eq!(stored, None, "a read-time guess must not be stored as fact");

        // So the network that really found this peer for this file still wins.
        sm.register_source(this_file, ip, 4662, Some(SourceOrigin::Server));
        assert_eq!(
            sm.get_source_origin(&this_file, ip, 4662),
            Some(SourceOrigin::Server),
            "the authoritative per-file answer must outrank the borrowed one"
        );
    }

    /// Two peers behind one NAT share an IP. The neighbour's label must not be
    /// lent to our peer's live row, let alone stored on it: `origin` is
    /// write-once and persisted, so a wrong guess would stick across restarts.
    #[test]
    fn a_neighbour_behind_the_same_nat_does_not_lend_its_origin() {
        use crate::types::SourceOrigin;
        let hash = [0x78; 16];
        let ip = Ipv4Addr::new(9, 8, 7, 22);
        let mut sm = SourceManager::new();
        sm.register_source_with_hash(hash, ip, 4662, [0xAA; 16], Some(SourceOrigin::Kad));

        sm.register_inbound_callback_ports(hash, ip, 51000, 4663, [0xBB; 16], 0, true, None);
        for port in [51000, 4663] {
            let row = sm.sources[&hash].iter().find(|e| e.tcp_port == port).unwrap();
            assert_eq!(row.origin, None, "port {port} must not store the neighbour's label");
            assert_eq!(
                sm.get_source_origin(&hash, ip, port),
                None,
                "port {port} must not read the neighbour's label either"
            );
        }
    }

    #[test]
    fn the_same_peer_lends_its_origin_and_a_hashless_row_only_at_read_time() {
        use crate::types::SourceOrigin;
        let peer = [0xCC; 16];
        let ip = Ipv4Addr::new(9, 8, 7, 23);

        // Same user hash: provably the same peer, so the label is stored.
        let known = [0x79; 16];
        let mut sm = SourceManager::new();
        sm.register_source_with_hash(known, ip, 4662, peer, Some(SourceOrigin::Server));
        sm.register_live_session_port(known, ip, 51000, peer, 0, None);
        let row = sm.sources[&known].iter().find(|e| e.tcp_port == 51000).unwrap();
        assert_eq!(row.origin, Some(SourceOrigin::Server));

        // A discovery row with no hash may be the same peer: shown, not stored.
        let guessed = [0x7A; 16];
        sm.register_source(guessed, ip, 4662, Some(SourceOrigin::Kad));
        sm.register_live_session_port(guessed, ip, 51000, peer, 0, None);
        let row = sm.sources[&guessed].iter().find(|e| e.tcp_port == 51000).unwrap();
        assert_eq!(row.origin, None, "a same-IP guess must never be persisted");
        assert_eq!(sm.get_source_origin(&guessed, ip, 51000), Some(SourceOrigin::Kad));
    }

    #[test]
    fn source_origin_survives_sources_met_round_trip() {
        use crate::types::SourceOrigin;
        let dir = std::env::temp_dir().join(format!("ember_sources_origin_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sources_origin.met");

        let hash = [0x73; 16];
        let peer = [0x74; 16];
        // Public unicast — load_from_disk drops special-use IPs (TEST-NET
        // included), which would make the round-trip look like EORG failed.
        let ip = Ipv4Addr::new(9, 8, 7, 20);
        let mut sm = SourceManager::new();
        sm.register_source_full_opts(hash, ip, 4662, 4672, peer, 1, Some(SourceOrigin::Ember));

        sm.save_to_disk(&path).unwrap();
        let mut sm2 = SourceManager::new();
        sm2.load_from_disk(&path).unwrap();
        assert_eq!(
            sm2.get_source_origin(&hash, ip, 4662),
            Some(SourceOrigin::Ember),
            "Origin column must survive a restart"
        );

        // A v1-only file (no EORG trailer) still loads, origin stays unknown.
        let v1 = dir.join("sources_v1.met");
        {
            let mut buf = Vec::new();
            buf.extend_from_slice(b"ESRC");
            buf.push(1u8);
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.extend_from_slice(&hash);
            buf.extend_from_slice(&1u16.to_le_bytes());
            buf.extend_from_slice(&ip.octets());
            buf.extend_from_slice(&4662u16.to_le_bytes());
            buf.extend_from_slice(&4672u16.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&peer);
            buf.push(1u8);
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&chrono::Utc::now().timestamp().to_le_bytes());
            std::fs::write(&v1, buf).unwrap();
        }
        let mut sm3 = SourceManager::new();
        assert_eq!(sm3.load_from_disk(&v1).unwrap(), 1);
        assert_eq!(sm3.get_source_origin(&hash, ip, 4662), None);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&v1);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn a_lowid_source_reports_who_found_it_not_the_server_that_relays_to_it() {
        // Every LowID row carries a server address, because that is the only
        // way to reach a firewalled peer. It is not evidence the server found
        // it: KAD source searches and source exchange both hand us LowID peers
        // complete with the server they are registered on. Reading the relay as
        // the origin is precisely the conflation that made the removed version
        // of this column unreliable, so the caller states it instead.
        use crate::types::SourceOrigin;
        let hash = [0x64; 16];
        let srv_ip = u32::from(Ipv4Addr::new(203, 0, 113, 8));
        let mut sm = SourceManager::new();

        sm.register_lowid_source(hash, 5, 4662, srv_ip, 4661, [0u8; 16], 0, Some(SourceOrigin::Kad));
        sm.register_lowid_source(hash, 6, 4662, srv_ip, 4661, [0u8; 16], 0, Some(SourceOrigin::Exchange));
        sm.register_lowid_source(hash, 7, 4662, srv_ip, 4661, [0u8; 16], 0, Some(SourceOrigin::Server));

        let origins: Vec<_> = sm.sources[&hash]
            .iter()
            .map(|e| (e.client_id, e.origin))
            .collect();
        assert_eq!(
            origins,
            vec![
                (5, Some(SourceOrigin::Kad)),
                (6, Some(SourceOrigin::Exchange)),
                (7, Some(SourceOrigin::Server)),
            ],
            "a LowID row must report its finder, not the server relaying to it"
        );
    }

    /// The callback from a LowID peer arrives from its real IP, but its LowID
    /// row sits at `0.0.0.0`. Once `link_lowid_callback_identity` has stamped
    /// the hash onto that row, the live session row must find its origin
    /// through it — this is the path every server-relayed source takes.
    #[test]
    fn a_lowid_callback_reads_its_origin_from_the_lowid_row() {
        use crate::types::SourceOrigin;
        let hash = [0x65; 16];
        let peer = [0x66; 16];
        let srv_ip = u32::from(Ipv4Addr::new(203, 0, 113, 9));
        let real_ip = Ipv4Addr::new(9, 8, 7, 30);
        let mut sm = SourceManager::new();

        sm.register_lowid_source(hash, 5, 4662, srv_ip, 4661, [0u8; 16], 0, Some(SourceOrigin::Server));
        sm.mark_callback_sent(&hash, 5);
        sm.link_lowid_callback_identity(srv_ip, 4661, 4662, peer);
        sm.register_inbound_callback_ports(hash, real_ip, 51000, 4662, peer, 0, false, None);

        let live = sm.sources[&hash].iter().find(|e| e.tcp_port == 51000).unwrap();
        assert_eq!(live.origin, Some(SourceOrigin::Server), "same hash, so it is stored");
        assert_eq!(sm.get_source_origin(&hash, real_ip, 51000), Some(SourceOrigin::Server));

        // A different peer calling back from elsewhere gets nothing from it.
        let other_ip = Ipv4Addr::new(9, 8, 7, 31);
        sm.register_inbound_callback_ports(hash, other_ip, 51001, 4662, [0x67; 16], 0, false, None);
        assert_eq!(sm.get_source_origin(&hash, other_ip, 51001), None);
    }

    /// A KAD buddy-callback peer has no source row at all before it connects
    /// back, and arrives from an address it never published. The callback
    /// route is the only thing that knows who found it.
    #[test]
    fn a_buddy_callback_is_labelled_by_the_route_that_asked_for_it() {
        use crate::types::SourceOrigin;
        let hash = [0x6A; 16];
        let peer = [0x6B; 16];
        let ip = Ipv4Addr::new(9, 8, 7, 34);
        let mut sm = SourceManager::new();

        sm.register_inbound_callback_ports(hash, ip, 51000, 4662, peer, 0, false, Some(SourceOrigin::Kad));
        assert_eq!(sm.get_source_origin(&hash, ip, 51000), Some(SourceOrigin::Kad));

        // A row that already names the same peer keeps its earlier finder.
        let known = [0x6C; 16];
        sm.register_source_with_hash(known, ip, 4662, peer, Some(SourceOrigin::Server));
        sm.register_inbound_callback_ports(known, ip, 51001, 4662, peer, 0, true, Some(SourceOrigin::Kad));
        assert_eq!(sm.get_source_origin(&known, ip, 51001), Some(SourceOrigin::Server));
    }

    #[test]
    fn a_source_still_being_reasked_does_not_expire() {
        use crate::types::SourceOrigin;
        let hash = [0x6D; 16];
        let queued = Ipv4Addr::new(9, 8, 7, 35);
        let gone = Ipv4Addr::new(9, 8, 7, 36);
        let mut sm = SourceManager::new();
        sm.register_source(hash, queued, 4662, Some(SourceOrigin::Kad));
        sm.register_source(hash, gone, 4662, Some(SourceOrigin::Kad));
        let stale = chrono::Utc::now().timestamp() - (SOURCE_EXPIRY_SECS + 60);
        for e in sm.sources.get_mut(&hash).unwrap() {
            e.last_seen = stale;
        }
        sm.mark_asked(&hash, queued, 4662);

        sm.cleanup_expired();

        assert_eq!(sm.get_source_origin(&hash, queued, 4662), Some(SourceOrigin::Kad));
        assert!(sm.sources[&hash].iter().all(|e| e.ip != gone), "an idle row still expires");
    }

    #[test]
    fn a_relocated_source_keeps_its_origin() {
        use crate::types::SourceOrigin;
        let hash = [0x68; 16];
        let peer = [0x69; 16];
        let old_ip = Ipv4Addr::new(9, 8, 7, 32);
        let new_ip = Ipv4Addr::new(9, 8, 7, 33);
        let mut sm = SourceManager::new();
        sm.register_source_with_hash(hash, old_ip, 4662, peer, Some(SourceOrigin::Kad));

        sm.relocate_user_hash(peer, new_ip, 4662);

        assert_eq!(sm.get_source_origin(&hash, new_ip, 4662), Some(SourceOrigin::Kad));
        assert!(sm.sources[&hash].iter().all(|e| e.ip != old_ip), "the old row is gone");
    }

    #[test]
    fn register_source_eviction_prefers_anonymous_never_asked_entries() {
        // At capacity, a newly-seen anonymous source must not be able to
        // evict an older but already-identified/contacted source purely by
        // being newer — the least valuable entry (anonymous, never
        // attempted) should go first regardless of raw age.
        let hash = [0x61; 16];
        let identified_ip = Ipv4Addr::new(10, 0, 0, 2);
        let anon_ip = Ipv4Addr::new(10, 0, 0, 3);
        let newcomer_ip = Ipv4Addr::new(10, 0, 0, 4);

        // `set_max_per_file` clamps to a minimum of 50, so set the private
        // field directly to exercise eviction with a small capacity.
        let mut sm = SourceManager::new();
        sm.max_per_file = 2;

        sm.register_source_full_opts(hash, identified_ip, 4662, 0, [0xCC; 16], 0, None);
        sm.register_source_full_opts(hash, anon_ip, 4663, 0, [0u8; 16], 0, None);

        // Make the identified source the OLDER of the two by `last_seen`
        // (and mark it as having actually been contacted) so a naive
        // oldest-wins eviction would pick it over the younger anonymous
        // entry — the fix must still prefer evicting the anonymous one.
        {
            let entries = sm.sources.get_mut(&hash).unwrap();
            for e in entries.iter_mut() {
                if e.ip == identified_ip {
                    e.last_seen -= 1000;
                    e.last_asked = Some(Instant::now());
                }
            }
        }

        sm.register_source_full_opts(hash, newcomer_ip, 4664, 0, [0u8; 16], 0, None);

        let ips: Vec<_> = sm
            .sources
            .get(&hash)
            .unwrap()
            .iter()
            .map(|e| e.ip)
            .collect();
        assert!(
            ips.contains(&identified_ip),
            "older but identified/contacted source must survive eviction"
        );
        assert!(
            !ips.contains(&anon_ip),
            "anonymous never-contacted source must be evicted first"
        );
        assert!(ips.contains(&newcomer_ip));
    }

    /// The eviction policy must not key on `user_hash`, which arrives verbatim in
    /// a source-exchange packet. Keying on it let an attacker opt every injected
    /// row out of the "cheap to discard" set by inventing a hash per row, so the
    /// fallback then evicted the oldest *genuine* source instead.
    #[test]
    fn eviction_ignores_a_peer_supplied_user_hash() {
        let hash = [0x62; 16];
        let contacted_ip = Ipv4Addr::new(10, 0, 1, 2);
        let injected_ip = Ipv4Addr::new(10, 0, 1, 3);
        let newcomer_ip = Ipv4Addr::new(10, 0, 1, 4);

        let mut sm = SourceManager::new();
        sm.max_per_file = 2;

        // A real source we have actually reached.
        sm.register_source_full_opts(hash, contacted_ip, 4662, 0, [0xCC; 16], 0, None);
        // A gossip row we have never contacted, but which claims an identity —
        // exactly what a hostile SX answer supplies.
        sm.register_source_full_opts(hash, injected_ip, 4663, 0, [0xAB; 16], 0, None);

        // Make the genuine source the older of the two so a plain oldest-wins
        // eviction would take it.
        {
            let entries = sm.sources.get_mut(&hash).unwrap();
            for e in entries.iter_mut() {
                if e.ip == contacted_ip {
                    e.last_seen -= 1000;
                    e.last_asked = Some(Instant::now());
                }
            }
        }

        sm.register_source_full_opts(hash, newcomer_ip, 4664, 0, [0xCD; 16], 0, None);

        let ips: Vec<_> = sm
            .sources
            .get(&hash)
            .unwrap()
            .iter()
            .map(|e| e.ip)
            .collect();
        assert!(
            ips.contains(&contacted_ip),
            "a contacted source must outlive a never-contacted one that merely claims an identity"
        );
        assert!(
            !ips.contains(&injected_ip),
            "the never-contacted row must be evicted even though it supplied a user_hash"
        );
    }

    /// A zero LowID can never be called back and is the one value the dedup
    /// predicate cannot match, so replaying one packet used to push a fresh
    /// unusable row per send and evict a real source once at capacity.
    #[test]
    fn lowid_registration_rejects_a_zero_client_id() {
        let hash = [0x63; 16];
        let mut sm = SourceManager::new();

        for _ in 0..5 {
            sm.register_lowid_source(hash, 0, 4662, 0x0100_0001, 4661, [0xEE; 16], 0, None);
        }

        assert!(
            sm.sources.get(&hash).is_none_or(|e| e.is_empty()),
            "a zero LowID must never be tracked, however many times it is offered"
        );
    }

    #[test]
    fn load_from_disk_caps_new_file_entries_at_max_tracked_files() {
        // A crafted/corrupted sources.met with a huge file_count must not be
        // able to inflate `self.sources` past MAX_TRACKED_FILES, since each
        // file record costs only 18 bytes regardless of how many sources it
        // lists.
        let dir = std::env::temp_dir().join(format!("ember_sources_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sources_cap_test.met");

        let mut buf = Vec::new();
        buf.extend_from_slice(b"ESRC");
        buf.push(1);
        let file_count: u32 = (MAX_TRACKED_FILES as u32) + 50;
        buf.extend_from_slice(&file_count.to_le_bytes());
        for i in 0..file_count {
            let mut fh = [0u8; 16];
            fh[0..4].copy_from_slice(&i.to_le_bytes());
            buf.extend_from_slice(&fh);
            buf.extend_from_slice(&0u16.to_le_bytes()); // src_count = 0
        }
        std::fs::write(&path, &buf).unwrap();

        let mut sm = SourceManager::new();
        sm.load_from_disk(&path).unwrap();
        assert!(
            sm.sources.len() <= MAX_TRACKED_FILES,
            "load must not create more than MAX_TRACKED_FILES entries, got {}",
            sm.sources.len()
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn load_from_disk_skips_special_use_ips() {
        let dir = std::env::temp_dir().join(format!("ember_sources_test2_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sources_ipfilter_test.met");

        let mut buf = Vec::new();
        buf.extend_from_slice(b"ESRC");
        buf.push(1);
        buf.extend_from_slice(&1u32.to_le_bytes()); // file_count = 1
        let fh = [0x77u8; 16];
        buf.extend_from_slice(&fh);
        buf.extend_from_slice(&1u16.to_le_bytes()); // src_count = 1
                                                    // One 43-byte source record with a loopback IP (127.0.0.1).
        buf.extend_from_slice(&[127, 0, 0, 1]); // ip
        buf.extend_from_slice(&4662u16.to_le_bytes()); // tcp_port
        buf.extend_from_slice(&4672u16.to_le_bytes()); // udp_port
        buf.extend_from_slice(&0u32.to_le_bytes()); // server_ip
        buf.extend_from_slice(&0u16.to_le_bytes()); // server_port
        buf.extend_from_slice(&[0u8; 16]); // user_hash
        buf.push(0); // connect_options
        buf.extend_from_slice(&0u32.to_le_bytes()); // client_id (0 = HighID)
        buf.extend_from_slice(&0i64.to_le_bytes()); // last_seen
        std::fs::write(&path, &buf).unwrap();

        let mut sm = SourceManager::new();
        let loaded = sm.load_from_disk(&path).unwrap();
        assert_eq!(loaded, 0, "loopback source must be filtered out on load");

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn get_sources_skips_not_for_reconnect_and_dedupes_by_hash() {
        let hash = [0xA1; 16];
        let peer = [0xB2; 16];
        let ip = Ipv4Addr::new(9, 9, 9, 9);
        let mut sm = SourceManager::new();

        sm.register_source_full_opts(hash, ip, 4662, 4672, peer, 0, None);
        sm.register_live_session_port(hash, ip, 51000, peer, 0, None);
        // Legacy dual reconnectable rows (same hash, different ports) must
        // collapse to the UDP-capable listening port.
        sm.register_source_full_opts(hash, ip, 52000, 0, peer, 0, None);

        let dialable = sm.get_sources(&hash);
        assert_eq!(dialable, vec![(ip, 4662)]);
        assert_eq!(sm.source_count(&hash), 1);
    }

    #[test]
    fn relocate_user_hash_moves_endpoint_and_reports_old() {
        let file_hash = [0xE1; 16];
        let peer = [0xE2; 16];
        let old_ip = Ipv4Addr::new(10, 0, 0, 1);
        let new_ip = Ipv4Addr::new(10, 0, 0, 2);
        let mut sm = SourceManager::new();
        sm.register_source_full_opts(file_hash, old_ip, 4662, 4672, peer, 1, None);

        let relocated = sm.relocate_user_hash(peer, new_ip, 4663);
        assert_eq!(relocated, vec![(file_hash, old_ip, 4662)]);
        assert_eq!(sm.get_sources(&file_hash), vec![(new_ip, 4663)]);
        // Idempotent: already at new endpoint reports the current address.
        let again = sm.relocate_user_hash(peer, new_ip, 4663);
        assert_eq!(again, vec![(file_hash, new_ip, 4663)]);
    }

    #[test]
    fn save_to_disk_omits_ephemeral_session_ports() {
        let dir = std::env::temp_dir().join(format!("ember_sources_ephem_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sources_ephem.met");

        let hash = [0xC3; 16];
        let peer = [0xD4; 16];
        let ip = Ipv4Addr::new(11, 22, 33, 44);
        let mut sm = SourceManager::new();
        sm.register_source_full_opts(hash, ip, 4662, 4672, peer, 1, None);
        sm.register_live_session_port(hash, ip, 51000, peer, 1, None);

        let written = sm.save_to_disk(&path).unwrap();
        assert_eq!(written, 1, "only the listening port should be persisted");

        let mut sm2 = SourceManager::new();
        sm2.load_from_disk(&path).unwrap();
        assert_eq!(sm2.get_sources(&hash), vec![(ip, 4662)]);
        assert!(
            sm2.sources
                .get(&hash)
                .unwrap()
                .iter()
                .all(|e| e.tcp_port != 51000),
            "ephemeral port must not be reloaded"
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn register_inbound_callback_ports_highid_keeps_listening_dialable() {
        let hash = [0xE5; 16];
        let peer = [0xF6; 16];
        let ip = Ipv4Addr::new(55, 66, 77, 88);
        let mut sm = SourceManager::new();
        sm.register_inbound_callback_ports(hash, ip, 51000, 4662, peer, 0, true, None);

        assert_eq!(sm.get_sources(&hash), vec![(ip, 4662)]);
        let ephemeral = sm
            .sources
            .get(&hash)
            .unwrap()
            .iter()
            .find(|e| e.tcp_port == 51000)
            .unwrap();
        assert!(ephemeral.not_for_reconnect);
        assert_eq!(sm.source_count(&hash), 1);
    }

    #[test]
    fn register_inbound_callback_ports_lowid_does_not_invent_dialable() {
        let hash = [0x17; 16];
        let peer = [0x28; 16];
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        let mut sm = SourceManager::new();
        sm.register_inbound_callback_ports(hash, ip, 51000, 4662, peer, 0, false, None);

        assert!(
            sm.get_sources(&hash).is_empty(),
            "LowID listening port must not become a HighID reconnect row"
        );
    }

    #[test]
    fn emuleinfo_register_does_not_promote_session_port() {
        let hash = [0x39; 16];
        let peer = [0x4A; 16];
        let ip = Ipv4Addr::new(5, 6, 7, 8);
        let mut sm = SourceManager::new();
        sm.register_live_session_port(hash, ip, 51000, peer, 0, None);
        // EmuleInfo path historically called register_source_full on addr.port().
        sm.register_source_full(hash, ip, 51000, 4672, peer, None);

        let entry = sm
            .sources
            .get(&hash)
            .unwrap()
            .iter()
            .find(|e| e.tcp_port == 51000)
            .unwrap();
        assert!(
            entry.not_for_reconnect,
            "session flag must stay sticky across EmuleInfo register"
        );
        assert_eq!(entry.udp_port, 4672);
        assert!(sm.get_sources(&hash).is_empty());
    }

    #[test]
    fn observed_ports_lowid_does_not_invent_dialable_listening() {
        let hash = [0x39; 16];
        let peer = [0x4B; 16];
        let ip = Ipv4Addr::new(5, 6, 7, 9);
        let mut sm = SourceManager::new();
        sm.register_inbound_callback_ports(hash, ip, 51000, 4662, peer, 0, false, None);
        sm.register_observed_peer_ports(hash, ip, 51000, 4662, 4672, 4672, peer, false);
        assert!(
            sm.get_sources(&hash).is_empty(),
            "LowID EmuleInfo must not invent a HighID dialable listening port"
        );
    }

    #[test]
    fn observed_ports_highid_attaches_udp_to_listening() {
        let hash = [0x39; 16];
        let peer = [0x4C; 16];
        let ip = Ipv4Addr::new(5, 6, 7, 10);
        let mut sm = SourceManager::new();
        sm.register_inbound_callback_ports(hash, ip, 51000, 4662, peer, 0, true, None);
        sm.register_observed_peer_ports(hash, ip, 51000, 4662, 4672, 4672, peer, true);
        assert_eq!(sm.get_sources(&hash), vec![(ip, 4662)]);
        let listening = sm
            .sources
            .get(&hash)
            .unwrap()
            .iter()
            .find(|e| e.tcp_port == 4662)
            .unwrap();
        assert_eq!(listening.udp_port, 4672);
        assert!(!listening.not_for_reconnect);
    }

    /// Another user's list can name a wrong UDP port, which stayed for good.
    #[test]
    fn a_peers_own_udp_port_replaces_one_we_were_told() {
        let hash = [0x39; 16];
        let peer = [0x4C; 16];
        let ip = Ipv4Addr::new(5, 6, 7, 11);
        let port_of = |sm: &SourceManager| sm.sources[&hash].iter().find(|e| e.tcp_port == 4662).unwrap().udp_port;
        let mut sm = SourceManager::new();
        sm.register_source_full(hash, ip, 4662, 9, [0u8; 16], Some(crate::types::SourceOrigin::Exchange));
        sm.register_source_full(hash, ip, 4662, 10, [0u8; 16], None);
        assert_eq!(port_of(&sm), 9, "what others say does not replace it");
        sm.register_observed_peer_ports(hash, ip, 4662, 4662, 4672, 0, peer, true);
        assert_eq!(port_of(&sm), 4672);
        sm.register_observed_peer_ports(hash, ip, 4662, 4662, 0, 0, peer, true);
        assert_eq!(port_of(&sm), 4672, "a Hello that names none takes nothing away");
        sm.register_observed_peer_ports(hash, ip, 4662, 4662, 4673, 0, [0x4D; 16], true);
        assert_eq!(port_of(&sm), 4672, "nor does somebody else at that address");
    }

    /// KAD tells of the port a router maps, and the Hello of the one inside.
    #[test]
    fn a_mapped_udp_port_from_kad_outlasts_the_hello() {
        let hash = [0x39; 16];
        let peer = [0x4C; 16];
        let ip = Ipv4Addr::new(5, 6, 7, 12);
        let mut sm = SourceManager::new();
        sm.register_source_full(hash, ip, 4662, 51234, peer, Some(crate::types::SourceOrigin::Kad));
        sm.register_observed_peer_ports(hash, ip, 4662, 4662, 4672, 51234, peer, true);
        assert_eq!(sm.sources[&hash][0].udp_port, 51234);
    }

    /// eMule skips a LowID source outright when building a source-exchange
    /// answer, and both of its builders open with that test. Handing them out
    /// spends the recipient's per-file source allowance on peers it can only
    /// reach through the one server they happen to be logged into.
    #[test]
    fn sx_answer_skips_lowid_sources() {
        let hash = [0x5C; 16];
        let peer = [0x6D; 16];
        // Deliberately outside the special-use ranges `is_filtered_source_ip`
        // rejects, matching the sibling test above.
        let highid_ip = Ipv4Addr::new(9, 8, 7, 6);
        let server_ip = u32::from(Ipv4Addr::new(9, 8, 7, 1));
        let mut sm = SourceManager::new();

        // A LowID source carrying a perfectly usable server reference, which is
        // the case the old code deliberately forwarded.
        sm.register_lowid_source(hash, 16_777_000, 4662, server_ip, 4661, peer, 0, None);
        sm.register_source_full_opts(hash, highid_ip, 4662, 0, [0x7E; 16], 0, None);

        let now = chrono::Utc::now().timestamp();
        let other = Ipv4Addr::new(1, 1, 1, 1);
        let entries = sm.sources.get(&hash).unwrap();

        let lowid = entries.iter().find(|e| e.client_id != 0).unwrap();
        assert!(
            !sx_answer_source_eligible(lowid, other, now),
            "a LowID source must not be forwarded even with a usable server reference"
        );

        let highid = entries.iter().find(|e| e.ip == highid_ip).unwrap();
        assert!(
            sx_answer_source_eligible(highid, other, now),
            "HighID sources on the same list are still offered"
        );
    }

    #[test]
    fn sx_answer_excludes_ephemeral_session_ports() {
        let hash = [0x5B; 16];
        let peer = [0x6C; 16];
        let ip = Ipv4Addr::new(9, 8, 7, 6);
        let mut sm = SourceManager::new();
        sm.register_source_full_opts(hash, ip, 4662, 0, peer, 0, None);
        sm.register_live_session_port(hash, ip, 51000, peer, 0, None);

        let now = chrono::Utc::now().timestamp();
        let entries = sm.sources.get(&hash).unwrap();
        let ephemeral = entries.iter().find(|e| e.tcp_port == 51000).unwrap();
        let listening = entries.iter().find(|e| e.tcp_port == 4662).unwrap();
        assert!(!sx_answer_source_eligible(
            ephemeral,
            Ipv4Addr::new(1, 1, 1, 1),
            now
        ));
        assert!(sx_answer_source_eligible(
            listening,
            Ipv4Addr::new(1, 1, 1, 1),
            now
        ));
    }

    #[test]
    fn load_collapses_legacy_dual_reconnect_ports() {
        let dir = std::env::temp_dir().join(format!("ember_sources_dual_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sources_dual.met");

        let hash = [0x7D; 16];
        let peer = [0x8E; 16];
        let now = chrono::Utc::now().timestamp();

        // Hand-write a pre-fix sources.met with two reconnectable HighID
        // rows for the same peer (listening + ephemeral).
        let mut buf = Vec::new();
        buf.extend_from_slice(b"ESRC");
        buf.push(1);
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(&2u16.to_le_bytes());
        for (tcp, udp) in [(4662u16, 4672u16), (51000u16, 0u16)] {
            buf.extend_from_slice(&[20, 21, 22, 23]); // ip
            buf.extend_from_slice(&tcp.to_le_bytes());
            buf.extend_from_slice(&udp.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&peer);
            buf.push(0);
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&now.to_le_bytes());
        }
        std::fs::write(&path, &buf).unwrap();

        let mut sm = SourceManager::new();
        sm.load_from_disk(&path).unwrap();
        assert_eq!(
            sm.get_sources(&hash),
            vec![(Ipv4Addr::new(20, 21, 22, 23), 4662)]
        );
        let ephemeral = sm
            .sources
            .get(&hash)
            .unwrap()
            .iter()
            .find(|e| e.tcp_port == 51000)
            .expect("legacy ephemeral row retained for identity lookups");
        assert!(
            ephemeral.not_for_reconnect,
            "surplus legacy port marked session-only"
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn remap_dial_target_skips_lowid_session_and_rewrites_highid() {
        let hash = [0x22; 16];
        let peer = [0xAB; 16];
        let ip = Ipv4Addr::new(30, 31, 32, 33);
        let mut sm = SourceManager::new();

        // LowID: session ephemeral only → no dial target.
        sm.register_inbound_callback_ports(hash, ip, 51000, 4662, peer, 0, false, None);
        assert_eq!(sm.remap_dial_target(&hash, ip, 51000), None);
        assert_eq!(sm.remap_dial_target(&hash, ip, 4662), Some((ip, 4662))); // not session

        // HighID: ephemeral remaps to listening.
        let peer2 = [0xCD; 16];
        let ip2 = Ipv4Addr::new(40, 41, 42, 43);
        sm.register_inbound_callback_ports(hash, ip2, 52000, 4662, peer2, 0, true, None);
        assert_eq!(sm.remap_dial_target(&hash, ip2, 52000), Some((ip2, 4662)));
        assert_eq!(sm.remap_dial_target(&hash, ip2, 4662), Some((ip2, 4662)));
    }

    #[test]
    fn load_prefers_listening_over_ephemeral_even_when_ephemeral_has_udp() {
        // Legacy EmuleInfo attached UDP to the inbound connection port. Collapse
        // must still keep the listening port dialable.
        let dir =
            std::env::temp_dir().join(format!("ember_sources_udp_eph_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sources_udp_eph.met");

        let hash = [0x9F; 16];
        let peer = [0xA0; 16];
        let now = chrono::Utc::now().timestamp();

        let mut buf = Vec::new();
        buf.extend_from_slice(b"ESRC");
        buf.push(1);
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(&2u16.to_le_bytes());
        // listening without UDP, ephemeral WITH UDP (legacy shape)
        for (tcp, udp) in [(4662u16, 0u16), (51000u16, 4672u16)] {
            buf.extend_from_slice(&[20, 21, 22, 24]);
            buf.extend_from_slice(&tcp.to_le_bytes());
            buf.extend_from_slice(&udp.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&peer);
            buf.push(0);
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&now.to_le_bytes());
        }
        std::fs::write(&path, &buf).unwrap();

        let mut sm = SourceManager::new();
        sm.load_from_disk(&path).unwrap();
        assert_eq!(
            sm.get_sources(&hash),
            vec![(Ipv4Addr::new(20, 21, 22, 24), 4662)],
            "listening port must win even when ephemeral carried UDP"
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    /// Two source reports naming one user hash at two addresses used to
    /// reset the row to `New` on every flip, and `New` is dialable at once.
    #[test]
    fn alternating_user_hash_reports_do_not_buy_a_redial() {
        let hash = [0x71; 16];
        let peer = Some([0x72; 16]);
        let a = Ipv4Addr::new(198, 51, 100, 1);
        let b = Ipv4Addr::new(198, 51, 100, 2);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_with_identity(a, 4662, 4672, peer));
        pfs.set_failed_with_penalty(a, 4662, 1, None);
        pfs.sources[0].last_asked = Instant::now();

        for (ip, port) in [(b, 4663), (a, 4662), (b, 4663)] {
            pfs.add_source_with_identity(ip, port, 0, peer);
            let row = &pfs.sources[0];
            assert_eq!((row.ip, row.tcp_port), (ip, port), "the dial target still moves");
            assert!(matches!(row.state, DownloadSourceState::Failed));
            assert!(row.time_until_reask() > 0);
            assert!(!row.can_try_tcp());
        }
        assert_eq!(pfs.sources.len(), 1);

        pfs.sources[0].last_asked =
            Instant::now() - Duration::from_secs(MIN_REQUESTTIME_SECS as u64 + 1);
        pfs.add_source_with_identity(a, 4662, 0, peer);
        assert!(
            matches!(pfs.sources[0].state, DownloadSourceState::New),
            "a peer not asked within MIN_REQUESTTIME is retried at its new address"
        );
    }

    /// A row that cannot be dialled where it is must not stay parked once a
    /// report gives it an address that can: a placeholder was never asked at
    /// all, and a route park belonged to the old address.
    #[test]
    fn a_relocated_row_is_never_left_parked_on_its_old_route() {
        let hash = [0x75; 16];
        let a = Ipv4Addr::new(198, 51, 100, 5);
        let b = Ipv4Addr::new(198, 51, 100, 6);

        let mut placeholder = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(placeholder.add_source_with_identity(Ipv4Addr::UNSPECIFIED, 0, 0, Some([0x76; 16])));
        placeholder.sources[0].state = DownloadSourceState::LowToLowIp;
        placeholder.add_source_with_identity(a, 4662, 0, Some([0x76; 16]));
        assert_eq!(placeholder.sources[0].ip, a);
        assert!(matches!(placeholder.sources[0].state, DownloadSourceState::New));

        let mut parked = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(parked.add_source_with_identity(a, 4662, 0, Some([0x77; 16])));
        parked.set_kad_callback_buddy(a, 4662, b, 4672, [0xAA; 16], Some([0x77; 16]), true);
        parked.sources[0].callback_addr_unverified_claim = true;
        parked.sources[0].last_asked = Instant::now();
        parked.add_source_with_identity(b, 4663, 0, Some([0x77; 16]));
        let row = &parked.sources[0];
        assert!(matches!(row.state, DownloadSourceState::Failed), "unparked");
        assert!(!row.callback_addr_unverified_claim);
        assert!(row.time_until_reask() > 0, "but still held to the ask floor");

        let mut banned = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(banned.add_source_with_identity(a, 4662, 0, Some([0x78; 16])));
        banned.set_banned(a, 4662, None);
        banned.sources[0].last_asked =
            Instant::now() - Duration::from_secs(MIN_REQUESTTIME_SECS as u64 + 1);
        banned.add_source_with_identity(b, 4662, 0, Some([0x78; 16]));
        assert!(
            matches!(banned.sources[0].state, DownloadSourceState::Banned),
            "a new address does not lift a ban"
        );
    }

    /// A row we are talking to stays at the address we are talking to it on.
    #[test]
    fn a_queued_source_is_not_moved_by_a_report_elsewhere() {
        let hash = [0x73; 16];
        let peer = Some([0x74; 16]);
        let a = Ipv4Addr::new(198, 51, 100, 3);
        let b = Ipv4Addr::new(198, 51, 100, 4);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_with_identity(a, 4662, 4672, peer));
        pfs.set_on_queue(a, 4662, Some(12), None);

        pfs.add_source_with_identity(b, 4662, 0, peer);
        let row = &pfs.sources[0];
        assert_eq!((row.ip, row.tcp_port), (a, 4662));
        assert!(matches!(row.state, DownloadSourceState::OnQueue { rank: Some(12) }));
        assert_eq!(pfs.sources.len(), 1);
    }

    /// The peer's own session is authoritative, unlike a source report.
    #[test]
    fn a_friend_relocation_still_moves_a_queued_source() {
        let hash = [0x75; 16];
        let peer = [0x76; 16];
        let a = Ipv4Addr::new(198, 51, 100, 5);
        let b = Ipv4Addr::new(198, 51, 100, 6);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_with_identity(a, 4662, 4672, Some(peer)));
        pfs.set_on_queue(a, 4662, Some(12), None);

        assert!(pfs.relocate_user_hash(peer, b, 4663));
        let row = &pfs.sources[0];
        assert_eq!((row.ip, row.tcp_port), (b, 4663));
        assert!(matches!(row.state, DownloadSourceState::New));
    }

    /// eMule pings only queued sources over UDP; a failed one waits for its
    /// TCP reask.
    #[test]
    fn only_a_queued_source_gets_a_udp_reask() {
        let hash = [0x77; 16];
        let queued = Ipv4Addr::new(198, 51, 100, 7);
        let failed = Ipv4Addr::new(198, 51, 100, 8);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(queued, 4662, 4672));
        assert!(pfs.add_source_full(failed, 4662, 4672));
        pfs.set_on_queue(queued, 4662, Some(3), None);
        pfs.set_failed_with_penalty(failed, 4662, 1, None);
        let long_ago = Instant::now() - Duration::from_secs(FILEREASKTIME_SECS as u64);
        for row in &mut pfs.sources {
            row.last_asked = long_ago;
            row.last_udp_reask = long_ago;
        }

        assert_eq!(pfs.sources_needing_udp_reask(), vec![(queued, 4662, 4672)]);
    }

    /// A queued row found by a server, source exchange or A4AF has no UDP port
    /// of its own, and is still due; the port found elsewhere is kept on it.
    #[test]
    fn a_queued_source_without_a_udp_port_is_still_due() {
        let hash = [0x78; 16];
        let ip = Ipv4Addr::new(198, 51, 100, 9);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        assert!(pfs.add_source_with_identity(Ipv4Addr::UNSPECIFIED, 4662, 0, Some([0x79; 16])));
        for row in &mut pfs.sources {
            row.state = DownloadSourceState::OnQueue { rank: None };
            row.last_asked = Instant::now() - Duration::from_secs(FILEREASKTIME_SECS as u64);
            row.last_udp_reask = row.last_asked;
        }

        assert_eq!(pfs.sources_needing_udp_reask(), vec![(ip, 4662, 0)]);

        pfs.learn_udp_port(ip, 4662, 4672);
        pfs.learn_udp_port(ip, 4662, 0);
        assert_eq!(pfs.sources[0].udp_port, 4672, "a zero port never overwrites a known one");
        pfs.apply_udp_reask_ack(ip, 4672, Some(7), None);
        assert!(matches!(
            pfs.sources[0].state,
            DownloadSourceState::OnQueue { rank: Some(7) }
        ));
    }

    /// A connected source's parts count with or without a row of its own, and
    /// once however many ways it told us. They reached nobody before, so the
    /// part map said no source had named its parts while sources were sending.
    #[test]
    fn a_connected_sources_parts_are_known_once_with_or_without_a_row() {
        let ip = |last| Ipv4Addr::new(198, 51, 100, last);
        let mut pfs = PerFileSourceList::new([0x7B; 16], MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip(1), 4662, 4672));
        assert!(pfs.add_source_full(ip(2), 4662, 4672));
        assert!(pfs.known_parts().is_empty(), "neither has said");

        pfs.note_reported_parts(ip(1), 4662, vec![true, false, false]);
        assert_eq!(pfs.known_parts(), vec![vec![true, false, false]]);
        pfs.apply_udp_reask_ack(ip(1), 4672, Some(3), Some(vec![false, true, false]));
        assert_eq!(pfs.known_parts(), vec![vec![true, true, false]], "one source, not two");

        pfs.note_reported_parts(ip(3), 4662, vec![false, false, true]);
        assert_eq!(pfs.known_parts().len(), 2, "one without a row counts too");
        pfs.forget_reported_parts(ip(3), 4662);
        assert_eq!(pfs.known_parts().len(), 1);
    }

    /// The LowID-to-LowID park is a callback park too, and must not break off
    /// a session or a queue place any more than the others do.
    #[test]
    fn low_to_low_does_not_park_a_live_row() {
        let hash = [0x7A; 16];
        let ip = Ipv4Addr::new(198, 51, 100, 10);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_on_queue(ip, 4662, Some(4), None);
        pfs.set_low_to_low(ip, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::OnQueue { .. }));
        pfs.set_downloading(ip, 4662, None);
        pfs.set_low_to_low(ip, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::Downloading));
        pfs.set_failed_with_penalty(ip, 4662, 1, None);
        pfs.set_low_to_low(ip, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::LowToLowIp));
    }

    /// A relay attempt that fails parks the row it was for, unless the row has
    /// found its buddy meanwhile and is being called back.
    #[test]
    fn a_failed_relay_leaves_a_row_that_moved_to_its_buddy() {
        let ip = Ipv4Addr::new(198, 51, 100, 14);
        let mut pfs = PerFileSourceList::new([0x7E; 16], MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_ember_relay(ip, 4662, None);
        pfs.set_ember_callback_buddy(
            ip,
            4662,
            Ipv4Addr::new(203, 0, 113, 2),
            4672,
            [0xAA; 32],
            [0xB2; 16],
            [0xBB; 16],
            None,
            Some([0xDD; 16]),
            TEST_ENDORSED_UNTIL,
            false,
        );
        pfs.mark_callback_requested(ip, 4662, None);
        pfs.set_relay_failed(ip, 4662);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::WaitCallbackKad));
        assert_eq!(pfs.callback_attempts(ip, 4662, None), 1, "nor is its budget touched");

        pfs.set_ember_relay(ip, 4662, None);
        pfs.set_relay_failed(ip, 4662);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::LowToLowIp));
    }

    #[test]
    fn releasing_low_to_low_parks_restores_a_route() {
        let hash = [0x7B; 16];
        let buddied = Ipv4Addr::new(198, 51, 100, 11);
        let dialable = Ipv4Addr::new(198, 51, 100, 12);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(buddied, 4662, 0));
        assert!(pfs.add_source_full(dialable, 4662, 0));
        assert!(pfs.add_source_with_identity(Ipv4Addr::UNSPECIFIED, 0, 0, Some([0x7C; 16])));
        pfs.set_kad_callback_buddy(
            buddied,
            4662,
            Ipv4Addr::new(203, 0, 113, 1),
            4672,
            [0xAB; 16],
            None,
            true,
        );
        for _ in 0..MAX_CALLBACK_REASKS {
            pfs.mark_callback_requested(buddied, 4662, None);
        }
        for row in &mut pfs.sources {
            row.state = DownloadSourceState::LowToLowIp;
        }

        assert_eq!(pfs.release_low_to_low_parks(), 2);
        let row = &pfs.sources[0];
        assert!(matches!(row.state, DownloadSourceState::WaitCallbackKad));
        assert!(row.kad_callback_reask_due(), "a fresh callback budget, due at once");
        assert!(matches!(pfs.sources[1].state, DownloadSourceState::New));
        assert!(
            matches!(pfs.sources[2].state, DownloadSourceState::LowToLowIp),
            "no buddy and no address: nothing to retry it with"
        );
        assert_eq!(pfs.release_low_to_low_parks(), 0);
    }

    /// Handing a source to a worker is not asking it.
    #[test]
    fn an_inject_claim_does_not_count_as_an_ask() {
        let hash = [0x7D; 16];
        let failed = Ipv4Addr::new(198, 51, 100, 13);
        let fresh = Ipv4Addr::new(198, 51, 100, 14);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(failed, 4662, 0));
        assert!(pfs.add_source_full(fresh, 4662, 0));
        pfs.set_failed_with_penalty(failed, 4662, 1, None);
        let asked = Instant::now() - Duration::from_secs(FILEREASKTIME_SECS as u64 + 5);
        pfs.sources[0].last_asked = asked;

        pfs.claim_for_inject(failed, 4662);
        pfs.claim_for_inject(fresh, 4662);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::Connecting));
        assert_eq!(pfs.sources[0].last_asked, asked);

        // The worker let both go without dialing.
        pfs.reset_active_states();
        assert_eq!(pfs.sources[0].time_until_reask(), 0);
        assert_eq!(pfs.sources[1].time_until_reask(), 0, "never asked, so not benched");
        assert!(pfs.sources[1].can_try_tcp());
    }

    /// A queued source handed to a worker that is busy with others for hours
    /// read `Connecting` all that time: its reasks stopped, and the uploader
    /// forgot us.
    #[test]
    fn a_queued_source_keeps_its_place_until_and_while_it_is_dialled() {
        let ip = Ipv4Addr::new(198, 51, 100, 21);
        let mut pfs = PerFileSourceList::new([0x7F; 16], MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 4672));
        pfs.set_on_queue(ip, 4662, Some(9), None);
        let overdue = |pfs: &mut PerFileSourceList| {
            let at = Instant::now() - Duration::from_secs(FILEREASKTIME_SECS as u64 + 5);
            pfs.sources[0].last_asked = at;
            pfs.sources[0].last_udp_reask = at;
        };
        overdue(&mut pfs);
        assert!(pfs.is_eligible_for_reinject(ip, 4662));

        pfs.claim_for_inject(ip, 4662);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::OnQueue { rank: Some(9) }));
        assert!(pfs.sources[0].needs_udp_reask());
        assert!(!pfs.is_eligible_for_reinject(ip, 4662), "not handed over again at once");
        pfs.sources[0].handed_over_at =
            Some(Instant::now() - Duration::from_secs(DownloadSourceEntry::CONNECTING_WATCHDOG_SECS));
        assert!(pfs.is_eligible_for_reinject(ip, 4662), "a worker that said nothing");

        pfs.set_connecting(ip, 4662, None);
        assert!(pfs.sources[0].holds_queue_place());
        assert!(!pfs.sources[0].needs_udp_reask(), "being asked over TCP");
        assert!(!pfs.is_eligible_for_reinject(ip, 4662), "being dialled");
        overdue(&mut pfs);
        assert!(pfs.sources[0].needs_udp_reask(), "a dial still waiting for its slot");

        // A dial that was not made leaves it queued.
        pfs.clear_duplicate_route(ip, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::OnQueue { .. }));
        pfs.set_parts_busy(ip, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::OnQueue { .. }));
        pfs.set_connecting(ip, 4662, None);
        pfs.reset_active_states();
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::OnQueue { .. }));

        // One that was made and failed does not, and is not taken for queued
        // when it is dialled again.
        pfs.set_connecting(ip, 4662, None);
        pfs.set_failed_with_penalty(ip, 4662, 1, None);
        assert!(!pfs.sources[0].holds_queue_place());
        pfs.set_connecting(ip, 4662, None);
        assert!(!pfs.sources[0].holds_queue_place());
    }

    /// A dial given up before it asked anything counted as an ask, and put the
    /// next one off to about when eMule forgets a waiter.
    #[test]
    fn a_dial_that_asked_nothing_leaves_the_reask_timer_as_it_was() {
        let ip = Ipv4Addr::new(198, 51, 100, 23);
        let mut pfs = PerFileSourceList::new([0x81; 16], MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 4672));
        let ago = |secs: u64| Instant::now() - Duration::from_secs(secs);
        let full = FILEREASKTIME_SECS as u64;

        pfs.set_on_queue(ip, 4662, Some(3), None);
        pfs.sources[0].last_asked = ago(full + 30);
        pfs.set_connecting(ip, 4662, None);
        pfs.set_connecting(ip, 4662, None);
        pfs.set_not_asked(ip, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::OnQueue { .. }));
        assert!((1..=60).contains(&pfs.sources[0].time_until_reask()), "soon, but no reconnect loop");

        // Asked lately all the same: it waits its time out.
        let lately = ago(300);
        pfs.sources[0].last_asked = lately;
        pfs.set_connecting(ip, 4662, None);
        pfs.set_not_asked(ip, 4662, None);
        assert_eq!(pfs.sources[0].last_asked, lately);

        // Another route asked it: that is an ask.
        pfs.set_connecting(ip, 4662, None);
        pfs.clear_duplicate_route(ip, 4662, None);
        assert!(pfs.sources[0].time_until_reask() > full - 60);
    }

    /// A source the worker would not dial stayed `Connecting`, which nothing
    /// but a rediscovery takes up again.
    #[test]
    fn a_source_let_go_undialled_is_offered_again_in_a_minute() {
        let ip = Ipv4Addr::new(198, 51, 100, 22);
        let mut pfs = PerFileSourceList::new([0x80; 16], MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 0));
        pfs.set_failed_with_penalty(ip, 4662, 1, None);
        let overdue = Instant::now() - Duration::from_secs(FILEREASKTIME_SECS as u64 + 5);
        pfs.sources[0].last_asked = overdue;

        pfs.claim_for_inject(ip, 4662);
        assert_eq!(pfs.held_source_due(ip, 4662), None, "with the worker");
        pfs.set_parts_busy(ip, 4662, None);
        assert_eq!(pfs.held_source_due(ip, 4662), Some(false));
        assert!((1..=60).contains(&pfs.sources[0].time_until_reask()));
        assert!(pfs.sources[0].can_try_tcp());
        assert!(!pfs.sources[0].recently_handed_over());
        assert_eq!(pfs.sources[0].fail_count, 1, "no fault of the peer's");

        // Said of a row a task is on, or that waits out its timer, it changes
        // nothing.
        pfs.set_connecting(ip, 4662, None);
        pfs.set_parts_busy(ip, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::Connecting));
        pfs.set_none_needed_parts(ip, 4662, None);
        pfs.set_parts_busy(ip, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::NoneNeededParts));

        // A place in the peer's queue is kept, with its own reask timer.
        pfs.set_on_queue(ip, 4662, Some(4), None);
        pfs.sources[0].last_asked = overdue;
        pfs.claim_for_inject(ip, 4662);
        pfs.set_parts_busy(ip, 4662, None);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::OnQueue { rank: Some(4) }));
        assert_eq!(pfs.sources[0].last_asked, overdue);
        assert!(!pfs.is_eligible_for_reinject(ip, 4662), "not at once");
    }

    #[test]
    fn only_repeatedly_failed_rows_are_retired() {
        let hash = [0x7E; 16];
        let dead = Ipv4Addr::new(198, 51, 100, 15);
        let once = Ipv4Addr::new(198, 51, 100, 16);
        let queued = Ipv4Addr::new(198, 51, 100, 17);
        let firewalled = Ipv4Addr::new(198, 51, 100, 18);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        for ip in [dead, once, queued, firewalled] {
            assert!(pfs.add_source_full(ip, 4662, 0));
        }
        for _ in 0..RETIRE_FAIL_COUNT {
            pfs.set_failed_with_penalty(dead, 4662, 1, None);
        }
        pfs.set_failed_with_penalty(once, 4662, 1, None);
        pfs.set_failed_with_penalty(queued, 4662, 4, None);
        pfs.set_on_queue(queued, 4662, Some(9), None);
        pfs.set_kad_callback_buddy(
            firewalled,
            4662,
            Ipv4Addr::new(203, 0, 113, 2),
            4672,
            [0xCD; 16],
            None,
            false,
        );
        pfs.set_failed_with_penalty(firewalled, 4662, 4, None);

        let mut retired = pfs.retire_failing_sources();
        retired.sort();
        assert_eq!(retired, vec![(dead, 4662, false), (firewalled, 4662, true)]);
        let left: Vec<Ipv4Addr> = pfs.sources.iter().map(|s| s.ip).collect();
        assert_eq!(left, vec![once, queued]);
    }

    /// A4AF keeps the source on the file it moved away from, resting.
    #[test]
    fn an_a4af_swap_cools_the_old_row_instead_of_deleting_it() {
        let hash = [0x7F; 16];
        let ip = Ipv4Addr::new(198, 51, 100, 19);
        let mut pfs = PerFileSourceList::new(hash, MAX_SOURCES_PER_FILE);
        assert!(pfs.add_source_full(ip, 4662, 4672));
        pfs.set_none_needed_parts(ip, 4662, None);
        pfs.sources[0].last_asked = Instant::now() - Duration::from_secs(2 * FILEREASKTIME_SECS as u64);
        assert_eq!(pfs.sources[0].time_until_reask(), 0);

        pfs.cool_after_a4af_swap(ip, 4662);
        assert_eq!(pfs.sources.len(), 1);
        assert!(matches!(pfs.sources[0].state, DownloadSourceState::NoneNeededParts));
        assert!(pfs.sources[0].time_until_reask() > FILEREASKTIME_SECS as u64);
    }

    /// Seeding a worker must not pass for a fresh report of the peer.
    #[test]
    fn registering_a_seeded_source_leaves_a_known_row_alone() {
        let hash = [0x80; 16];
        let known = Ipv4Addr::new(198, 51, 100, 20);
        let new = Ipv4Addr::new(198, 51, 100, 21);
        let mut sm = SourceManager::new();
        sm.register_source(hash, known, 4662, None);
        let stale = chrono::Utc::now().timestamp() - SOURCE_EXPIRY_SECS - 60;
        sm.sources.get_mut(&hash).unwrap()[0].last_seen = stale;

        sm.register_source_if_absent(hash, known, 4662);
        sm.register_source_if_absent(hash, new, 4662);
        let entries = &sm.sources[&hash];
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].last_seen, stale);
        assert_eq!(sm.source_count(&hash), 1, "the stale row no longer counts");
    }
}
