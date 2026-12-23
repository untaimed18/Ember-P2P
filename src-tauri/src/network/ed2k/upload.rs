use std::collections::{HashMap, HashSet};
use std::io::{self, Read as _, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use flate2::write::ZlibEncoder;
use flate2::Compression;
use futures::FutureExt;
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

use crate::bandwidth::limiter::BandwidthLimiter;
use crate::network::ed2k::comments::CommentManager;
use crate::network::ed2k::credits::CreditManager;
use crate::network::ed2k::sources::SourceManager;
use crate::network::ed2k::tcp_obfuscation::{self, NegotiationResult, Rc4Reader, Rc4Writer};
use crate::search::index::LocalIndex;
use crate::sharing::manager::{TransferControl, TransferManager};
use crate::types::{TransferDirection, TransferStatus};

/// A live friend session's outbound packet sender, plus a liveness
/// timestamp (unix seconds of last confirmed inbound activity from the
/// peer) refreshed by whichever reader loop owns the session — inbound
/// (this file's `UploadHandler` connection handler) or outbound
/// (`friend_connect::run_friend_session_over_transport`).
///
/// The wire protocol has no ack on application packets, so a session
/// whose peer has gone silently unreachable (NAT mapping expired, box
/// powered off, etc.) can sit with its reader/writer tasks still
/// technically running — and its `mpsc::Sender` still open and willing to
/// accept sends — for several minutes before the session's own passive
/// stall-detector notices and tears it down (see `STALL_TIMEOUT` in
/// `friend_connect.rs`). Every call site that treats "an entry exists in
/// `EmberSessionMap`" as "this friend is reachable right now" must check
/// [`Self::is_fresh`] instead of just presence, and evict+ignore a stale
/// entry rather than trusting it — otherwise a single dead connection can
/// silently blackhole chat/browse sends, and block explicit user retries
/// and the periodic auto-retry sweep, for the entire stall-detector
/// window.
#[derive(Clone)]
pub struct EmberSessionHandle {
    pub tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    session_id: u64,
    last_activity: Arc<std::sync::atomic::AtomicI64>,
    shutdown: tokio::sync::watch::Sender<bool>,
    /// The peer's Ed25519 identity public key, as proven by the secure-v2
    /// handshake that gates creation of every `EmberSessionHandle` (see the
    /// inbound secure-v2 registration in the upload handler and
    /// `friend_connect::run_friend_session_over_transport`). Chat encryption
    /// (`ember::crypto::{encrypt,decrypt}_chat_*`) derives its AEAD key
    /// from this — reusing the same identity key already bound to
    /// `ember_hash` rather than negotiating or persisting a separate one.
    peer_ember_pubkey: [u8; 32],
    /// Registration in the process-wide v2 revocation index.  Every secure
    /// connection gets one, including authenticated duplicate connections
    /// that do not win the canonical outbound-routing slot.
    secure_registration: Option<Arc<SecureSessionRegistration>>,
    /// The session runs through a relay (the rendezvous server's WebSocket
    /// hop, or an Ember peer relay), so there is no direct address for the
    /// friend behind it. Chat attachments need one: their bytes go over a
    /// direct QUIC connection, never through the session.
    relayed: bool,
    /// Where the friend is connected from, when directly. Tells a chat
    /// attachment which of our QUIC ports to name: a friend on our own network
    /// cannot reach the public one the NAT maps.
    peer_addr: Option<std::net::SocketAddr>,
    /// The friend has shown, on this session, a build that keeps a file
    /// friends-only when told to: it sent `EMBER_EXT_BROWSE_SCOPE_AWARE` or
    /// `EMBER_EXT_MAILBOX_AWARE`, both newer than the offer's friends-only
    /// flag. Shared by every clone, so the reader's mark reaches the map's copy,
    /// and spread to the friend's other live secure sessions (see
    /// [`SecureSessionEntry`]).
    honours_friends_only: Arc<std::sync::atomic::AtomicBool>,
    /// The friend has sent `EMBER_EXT_ATTACH_WAITS` on this session: it will
    /// hold a file it offers us once we say we are keeping the offer for the
    /// user. Shared and spread exactly as `honours_friends_only` is.
    holds_offers: Arc<std::sync::atomic::AtomicBool>,
    /// The feature bits the friend announced on this session
    /// (`EMBER_EXT_FEATURES`); 0 from a build before 1.8.0. Shared and spread
    /// as `honours_friends_only` is.
    features: Arc<std::sync::atomic::AtomicU32>,
}

/// Kept beside a session's feature bits once the friend announced them, so a
/// session that announced none is told from one not yet heard. Ours alone,
/// never on the wire: the friend's word is only ever read through it.
const FEATURES_ANNOUNCED: u32 = 1 << 31;

static NEXT_EMBER_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// One live secure session in [`SECURE_REVOCATION_INDEX`].
struct SecureSessionEntry {
    shutdown: tokio::sync::watch::Sender<bool>,
    /// The session's [`EmberSessionHandle::honours_friends_only`] flag. Every
    /// live session of a friend is the same running build, so a mark on one
    /// is set on all of them: a frame the friend sent down a duplicate
    /// connection still counts on the one our session map holds.
    honours_friends_only: Arc<std::sync::atomic::AtomicBool>,
    /// The session's [`EmberSessionHandle::holds_offers`] flag, for the same
    /// reason.
    holds_offers: Arc<std::sync::atomic::AtomicBool>,
    /// The session's feature bits, likewise.
    features: Arc<std::sync::atomic::AtomicU32>,
}

type SecureRevocationIndex = std::sync::Mutex<HashMap<[u8; 16], HashMap<u64, SecureSessionEntry>>>;
static SECURE_REVOCATION_INDEX: std::sync::OnceLock<SecureRevocationIndex> =
    std::sync::OnceLock::new();

struct SecureSessionRegistration {
    ember_hash: [u8; 16],
    session_id: u64,
}

impl Drop for SecureSessionRegistration {
    fn drop(&mut self) {
        let Some(index) = SECURE_REVOCATION_INDEX.get() else {
            return;
        };
        let mut index = index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(sessions) = index.get_mut(&self.ember_hash) {
            sessions.remove(&self.session_id);
            if sessions.is_empty() {
                index.remove(&self.ember_hash);
            }
        }
    }
}

/// Close every authenticated v2 stream for a removed friend, including
/// non-canonical duplicates that were intentionally excluded from
/// [`EmberSessionMap`].  Returns the number of sessions signalled.
pub fn revoke_all_secure_sessions(ember_hash: [u8; 16]) -> usize {
    let Some(index) = SECURE_REVOCATION_INDEX.get() else {
        return 0;
    };
    let senders: Vec<_> = {
        let index = index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        index
            .get(&ember_hash)
            .map(|sessions| sessions.values().map(|entry| entry.shutdown.clone()).collect())
            .unwrap_or_default()
    };
    for sender in &senders {
        let _ = sender.send(true);
    }
    senders.len()
}

/// How stale a session's last confirmed inbound activity may be before
/// [`EmberSessionHandle::is_fresh`] stops trusting it. Deliberately well
/// under the ~4.5 min `STALL_TIMEOUT` a session's own reader loop uses to
/// detect and tear itself down (3x the 90s `KEEPALIVE_INTERVAL`): that
/// timeout has to tolerate a lost keepalive in each direction without
/// flapping a healthy connection, but a caller deciding whether to *trust
/// an existing session* for a fresh action (send a chat message, honor a
/// user's "retry" click, auto-retry an offline friend) can afford to be
/// more impatient — allowing one missed keepalive is enough margin
/// (2x `KEEPALIVE_INTERVAL` = 180s) without being trigger-happy.
const EMBER_SESSION_FRESH_SECS: i64 = 180;

impl EmberSessionHandle {
    pub fn new(tx: tokio::sync::mpsc::Sender<Vec<u8>>, peer_ember_pubkey: [u8; 32]) -> Self {
        let (shutdown, _) = tokio::sync::watch::channel(false);
        let session_id = NEXT_EMBER_SESSION_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            tx,
            session_id,
            last_activity: Arc::new(std::sync::atomic::AtomicI64::new(
                chrono::Utc::now().timestamp(),
            )),
            shutdown,
            peer_ember_pubkey,
            secure_registration: None,
            relayed: false,
            peer_addr: None,
            honours_friends_only: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            holds_offers: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            features: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        }
    }

    /// Take up the feature bits the friend announced, on this session and on
    /// every other live secure session of the same friend.
    pub fn mark_features(&self, features: u32) {
        let features = features | FEATURES_ANNOUNCED;
        self.features.store(features, Ordering::Relaxed);
        let (Some(registration), Some(index)) =
            (self.secure_registration.as_ref(), SECURE_REVOCATION_INDEX.get())
        else {
            return;
        };
        let index = index.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        for entry in index.get(&registration.ember_hash).into_iter().flat_map(|s| s.values()) {
            entry.features.store(features, Ordering::Relaxed);
        }
    }

    /// Whether the friend announced `feature` (`EMBER_FEATURE_*`).
    pub fn has_feature(&self, feature: u32) -> bool {
        self.features.load(Ordering::Relaxed) & feature != 0
    }

    /// Whether the friend has said what it reads, on this session or another
    /// live one: `EMBER_EXT_FEATURES` arrived, whatever its bits.
    pub fn features_announced(&self) -> bool {
        self.has_feature(FEATURES_ANNOUNCED)
    }

    /// Record that the friend's build honours friends-only markings, on this
    /// session and on every other live secure session of the same friend.
    pub fn mark_honours_friends_only(&self) {
        self.honours_friends_only.store(true, Ordering::Relaxed);
        let (Some(registration), Some(index)) =
            (self.secure_registration.as_ref(), SECURE_REVOCATION_INDEX.get())
        else {
            return;
        };
        let index = index.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        for entry in index.get(&registration.ember_hash).into_iter().flat_map(|s| s.values()) {
            entry.honours_friends_only.store(true, Ordering::Relaxed);
        }
    }

    /// Whether a friends-only file may be offered on this session: an older
    /// build would drop the flag and republish the file as public.
    pub fn honours_friends_only(&self) -> bool {
        self.honours_friends_only.load(Ordering::Relaxed)
    }

    /// Record that the friend's build holds the files it offers us while we
    /// keep them waiting, on this session and on every other live secure
    /// session of the same friend.
    pub fn mark_holds_offers(&self) {
        self.holds_offers.store(true, Ordering::Relaxed);
        let (Some(registration), Some(index)) =
            (self.secure_registration.as_ref(), SECURE_REVOCATION_INDEX.get())
        else {
            return;
        };
        let index = index.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        for entry in index.get(&registration.ember_hash).into_iter().flat_map(|s| s.values()) {
            entry.holds_offers.store(true, Ordering::Relaxed);
        }
    }

    /// Whether an offer from this friend may wait for our user past an
    /// offer's five minutes: an older build lapses it there whatever we say.
    pub fn holds_offers(&self) -> bool {
        self.holds_offers.load(Ordering::Relaxed)
    }

    pub fn via_relay(mut self, relayed: bool) -> Self {
        self.relayed = relayed;
        self
    }

    pub fn is_relayed(&self) -> bool {
        self.relayed
    }

    /// `None` for a relayed session, which has no direct address.
    pub fn with_peer_addr(mut self, peer_addr: Option<std::net::SocketAddr>) -> Self {
        self.peer_addr = peer_addr;
        self
    }

    pub fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.peer_addr
    }

    pub fn new_secure(
        tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        peer_ember_pubkey: [u8; 32],
        ember_hash: [u8; 16],
    ) -> Self {
        let mut handle = Self::new(tx, peer_ember_pubkey);
        let index = SECURE_REVOCATION_INDEX.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
        let mut index = index.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let sessions = index.entry(ember_hash).or_default();
        // A second connection while the first is still up is the same build:
        // it starts with what that one already showed.
        if sessions
            .values()
            .any(|entry| entry.honours_friends_only.load(Ordering::Relaxed))
        {
            handle.honours_friends_only.store(true, Ordering::Relaxed);
        }
        if sessions
            .values()
            .any(|entry| entry.holds_offers.load(Ordering::Relaxed))
        {
            handle.holds_offers.store(true, Ordering::Relaxed);
        }
        if let Some(features) = sessions
            .values()
            .map(|entry| entry.features.load(Ordering::Relaxed))
            .find(|&features| features != 0)
        {
            handle.features.store(features, Ordering::Relaxed);
        }
        sessions.insert(
            handle.session_id,
            SecureSessionEntry {
                shutdown: handle.shutdown.clone(),
                honours_friends_only: handle.honours_friends_only.clone(),
                holds_offers: handle.holds_offers.clone(),
                features: handle.features.clone(),
            },
        );
        drop(index);
        handle.secure_registration = Some(Arc::new(SecureSessionRegistration {
            ember_hash,
            session_id: handle.session_id,
        }));
        handle
    }

    pub fn is_secure_v2(&self) -> bool {
        self.secure_registration.is_some()
    }

    /// The peer's PoP-verified Ed25519 identity public key for this
    /// session. See the field doc for why this is trustworthy.
    pub fn peer_ember_pubkey(&self) -> [u8; 32] {
        self.peer_ember_pubkey
    }

    /// Opaque generation for binding request/response correlation to this
    /// exact TCP session. It is never sent over the wire.
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Tell the session owner to stop its reader/writer loop and drop the
    /// underlying socket. Removing this handle from `EmberSessionMap` alone
    /// is insufficient because the owner task retains its own sender clone.
    pub fn close(&self) {
        let _ = self.shutdown.send(true);
    }

    pub fn subscribe_shutdown(&self) -> tokio::sync::watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// Record confirmed inbound activity from the peer. Call this on
    /// *any* successfully received packet while this handle is the
    /// live Ember session for that peer — including ordinary eD2K
    /// file-serve traffic such as `OP_REQUESTPARTS`, not only Ember
    /// CHAT/BROWSE/KEEPALIVE. Without that, a friend who is only
    /// downloading from us looks stale after `EMBER_SESSION_FRESH_SECS`
    /// and the periodic sweep / chat reconnect path will `close()` the
    /// socket mid-upload.
    pub fn touch(&self) {
        self.last_activity.store(
            chrono::Utc::now().timestamp(),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// True if the peer has been heard from recently enough to trust this
    /// session for a new send/reuse decision. See `EMBER_SESSION_FRESH_SECS`.
    pub fn is_fresh(&self) -> bool {
        let last = self
            .last_activity
            .load(std::sync::atomic::Ordering::Relaxed);
        chrono::Utc::now().timestamp().saturating_sub(last) < EMBER_SESSION_FRESH_SECS
    }

    /// Test-only: force this handle's liveness timestamp into the past so
    /// `is_fresh()` reports `false`, simulating a session whose peer went
    /// silently unreachable without the reader loop's own stall-detector
    /// having torn it down yet.
    #[cfg(test)]
    pub fn backdate_for_test(&self, secs_ago: i64) {
        self.last_activity.store(
            chrono::Utc::now().timestamp() - secs_ago,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

pub type EmberSessionMap = Arc<RwLock<HashMap<[u8; 16], EmberSessionHandle>>>;

/// What the network loop hears when an upload-side session with `peer` ends:
/// the slot owner's end as [`UploadEventKind::EmberFriendDisconnected`], and
/// a friend's secure duplicate's as
/// [`UploadEventKind::EmberFriendSessionEnded`]. Either may have carried
/// chat attachment notes, since friend frames are read on both.
fn session_end_event(
    owns_slot: bool,
    is_friend: bool,
    peer: Option<[u8; 16]>,
    session: Option<&EmberSessionHandle>,
) -> Option<UploadEventKind> {
    let (ember_hash, session) = (peer?, session?);
    let session_id = session.session_id();
    if owns_slot {
        Some(UploadEventKind::EmberFriendDisconnected { ember_hash, session_id })
    } else if is_friend && session.is_secure_v2() {
        Some(UploadEventKind::EmberFriendSessionEnded { ember_hash, session_id })
    } else {
        None
    }
}

/// Friend chat/browse authorization on a live secure-v2 stream.
///
/// Deliberately **does not** require owning the canonical `ember_sessions`
/// outbound-routing slot: simultaneous mutual dials leave one connection as
/// the map winner and the other as a non-canonical inbound, and both must
/// still accept chat/browse.  Slot ownership only controls which `tx` Send
/// paths reuse for outbound packets.
///
/// Friend **upload-queue priority** uses [`live_secure_friend_member`] and is
/// likewise restricted to secure-v2 sessions — stock eMule file sockets cannot
/// be authenticated without restoring the retired legacy PoP signing oracle.
fn friend_privileges_allowed(secure_v2_authenticated: bool, live_friend_member: bool) -> bool {
    secure_v2_authenticated && live_friend_member
}

/// Whether an `OP_EMBER_HELLO`/`HELLOANSWER` tries to replace the Ember
/// identity already bound to this session. The first claimed hash and pubkey
/// stick for the life of the socket, authenticated or not; later HELLOs may
/// only repeat them (or fill in a pubkey that was never given).
pub(super) fn ember_hello_identity_changed(
    bound_hash: Option<[u8; 16]>,
    bound_pubkey: Option<[u8; 32]>,
    claimed_hash: [u8; 16],
    claimed_pubkey: Option<[u8; 32]>,
) -> bool {
    let hash_changed =
        claimed_hash != [0u8; 16] && bound_hash.is_some_and(|bound| bound != claimed_hash);
    let pubkey_changed = matches!(
        (bound_pubkey, claimed_pubkey),
        (Some(bound), Some(claimed)) if bound != claimed
    );
    hash_changed || pubkey_changed
}

/// True when this peer may receive friend-slot upload priority / verified
/// Ember scoring on **this** TCP session.
///
/// Requires secure friend-stream v2 on the session. Ordinary eMule download
/// connections from a known friend hash intentionally return `false`: there is
/// no cryptographically bound live proof on those sockets without re-enabling
/// legacy PoP, and an outbound file dial to an *anonymous* source learns the
/// peer Ember hash only after the TCP discriminator (too late for Noise IK).
/// A friend-transfer dial answering `OP_EMBER_XFER_REQ` is the one exception:
/// it knows which friend it is calling before connecting, so it negotiates
/// Noise IK up front (see [`ConnectServeRequest::secure_friend_ember_hash`])
/// and does qualify. UI copy documents that priority applies only to
/// authenticated Ember secure friend sessions.
async fn live_secure_friend_member(
    friend_hashes: &Arc<RwLock<std::collections::HashSet<[u8; 16]>>>,
    peer_ember_hash: Option<[u8; 16]>,
    secure_v2_authenticated: bool,
) -> bool {
    if !secure_v2_authenticated {
        return false;
    }
    match peer_ember_hash {
        Some(hash) => friend_hashes.read().await.contains(&hash),
        None => false,
    }
}

/// The event an edit or reaction frame from `ember_hash` stands for, or
/// `None` if it does not decrypt. Shared by the two friend-session readers,
/// as [`attach_event_from_ext`] is, after their friend-privilege gate.
pub(crate) fn chat_signal_event_from_ext(
    ember_hash: [u8; 16],
    sub_type: u8,
    body: &[u8],
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
) -> Option<UploadEventKind> {
    use crate::network::ember::crypto;
    match sub_type {
        super::messages::EMBER_EXT_CHAT_EDIT => {
            let (target, text) = crypto::decrypt_chat_edit(our_ed25519_seed, peer_ed25519_pubkey, body)?;
            Some(UploadEventKind::EmberChatEdit {
                ember_hash,
                target,
                text,
            })
        }
        super::messages::EMBER_EXT_CHAT_REACT => {
            let (target, reaction) = crypto::decrypt_chat_reaction(our_ed25519_seed, peer_ed25519_pubkey, body)?;
            Some(UploadEventKind::EmberChatReaction {
                ember_hash,
                target,
                reaction,
            })
        }
        _ => None,
    }
}

/// The requesting peer's authenticated identity on a single upload session,
/// as far as [`UploadHandler::resolve_upload_file`] needs it.
///
/// Passing this rather than a precomputed boolean keeps the mutual-friend
/// lookup lazy: it happens only when the resolved file is actually restricted,
/// so ordinary public serving takes no extra lock.
/// Turn an `OP_EMBER_EXT` attachment frame into the event the network loop acts
/// on, or `None` if it does not decode.
///
/// Shared by the two readers that carry friend sessions — the dedicated
/// outbound one in `friend_connect` and the inbound secure-v2 upload socket
/// here — so the two cannot disagree about what an attachment frame means. Both
/// call it only after their own friend-privilege gate.
pub(crate) fn attach_event_from_ext(
    ember_hash: [u8; 16],
    payload: &[u8],
    peer_addr: Option<std::net::SocketAddr>,
) -> Option<UploadEventKind> {
    use crate::network::ember::attach;
    let (sub_type, body) = super::messages::parse_ember_ext(payload)?;
    let kind = match sub_type {
        super::messages::EMBER_EXT_ATTACH_OFFER => UploadEventKind::EmberAttachOffer {
            ember_hash,
            offer: attach::decode_attach_offer(body)?,
            peer_addr,
        },
        super::messages::EMBER_EXT_ATTACH_REPLY => {
            let (xfer_id, reply, quic_port) = attach::decode_attach_reply(body)?;
            UploadEventKind::EmberAttachReply {
                ember_hash,
                xfer_id,
                reply,
                quic_port,
                peer_addr,
            }
        }
        super::messages::EMBER_EXT_ATTACH_CANCEL => {
            let (xfer_id, reason) = attach::decode_attach_cancel(body)?;
            UploadEventKind::EmberAttachCancel {
                ember_hash,
                xfer_id,
                reason,
            }
        }
        super::messages::EMBER_EXT_ATTACH_WAITS => UploadEventKind::EmberAttachHeld {
            ember_hash,
            xfer_id: if body.is_empty() {
                None
            } else {
                Some(attach::decode_attach_held(body)?)
            },
        },
        _ => return None,
    };
    Some(kind)
}

#[derive(Clone, Copy, Default)]
pub(crate) struct PeerFileAccess {
    /// Peer Ember hash, once proven. `None` until `OP_EMBER_HELLO` lands, and
    /// forever on plain eMule sockets.
    pub ember_hash: Option<[u8; 16]>,
    /// Whether this session completed the Noise IK secure friend handshake.
    pub secure_v2_authenticated: bool,
}

/// Log that a shared file could not be opened for upload: once per folder, the
/// first time the approval check refuses it.
///
/// The peer is only ever told the file is not available, so an unapproved
/// shared folder looked healthy — hashed, published and searchable — while
/// every upload from it failed, and nothing said so anywhere. Once per folder
/// per session, because a popular folder is asked for many times a minute.
fn note_upload_refusal(path: &std::path::Path, allowed_roots: &[String], error: &std::io::Error) {
    static WARNED: std::sync::OnceLock<std::sync::Mutex<HashSet<String>>> =
        std::sync::OnceLock::new();
    let path_text = path.to_string_lossy();
    if error.kind() != std::io::ErrorKind::PermissionDenied {
        tracing::debug!("Could not open {path_text} for upload: {error}");
        return;
    }
    let root = allowed_roots
        .iter()
        .find(|root| !root.is_empty() && crate::security::path_within_dir(&path_text, root))
        .cloned()
        .unwrap_or_else(|| path_text.to_string());
    let first = WARNED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(root.clone());
    if first {
        tracing::warn!(
            "Refusing uploads from {root}: {error}. Re-approve it in the Library if you \
             reconnected its drive."
        );
    } else {
        tracing::debug!("Refusing upload of {path_text}: {error}");
    }
}

/// True when this peer may reach **private** content on this session: friends
/// -only files and friend browse answers.
///
/// Stricter than [`live_secure_friend_member`] on purpose. Slot priority is a
/// courtesy we extend to anyone we listed, so a one-sided add earning it is
/// harmless. Private content is the opposite: honouring a one-sided add there
/// would let anyone who learns our Ember hash add us and read our friends-only
/// library. So this additionally requires that the peer added us back.
///
/// Membership of both sets is required: removal clears the two separately, so
/// a grant racing a removal can leave a stale mutual entry behind.
async fn mutual_friend_access(
    friend_hashes: &Arc<RwLock<std::collections::HashSet<[u8; 16]>>>,
    mutual_friend_hashes: &Arc<RwLock<std::collections::HashSet<[u8; 16]>>>,
    peer_ember_hash: Option<[u8; 16]>,
    secure_v2_authenticated: bool,
) -> bool {
    if !secure_v2_authenticated {
        return false;
    }
    match peer_ember_hash {
        Some(hash) => {
            // Separate statements, so neither guard is held while taking the other.
            let mutual = mutual_friend_hashes.read().await.contains(&hash);
            mutual && friend_hashes.read().await.contains(&hash)
        }
        None => false,
    }
}

/// Configured-server IPs may use reserved admission slots **only** for the
/// short HighID port-test protocol.  Long-lived upload/friend sessions that
/// entered via that reserve must be rejected once ordinary capacity is full.
fn allow_long_lived_session_under_admission(
    from_configured_server_ip: bool,
    total_connections: usize,
    ordinary_limit: usize,
) -> bool {
    !from_configured_server_ip || total_connections <= ordinary_limit
}

/// Remove `hash`'s entry from `sessions` if present but stale (see
/// [`EmberSessionHandle::is_fresh`]), returning `true` if it was evicted.
/// Centralizes the "is this friend actually reachable, not just
/// present-in-the-map" check for every site that gates a dial/send
/// decision on `EmberSessionMap` — see [`EmberSessionHandle`]'s doc
/// comment for why presence alone isn't enough. Takes a write lock
/// unconditionally (simpler than upgrading a read lock, and this is only
/// called from cold paths: explicit user actions and periodic sweeps, not
/// per-packet hot loops).
pub async fn evict_stale_ember_session(sessions: &EmberSessionMap, hash: &[u8; 16]) -> bool {
    let mut sessions = sessions.write().await;
    if let Some(handle) = sessions.get(hash) {
        if !handle.is_fresh() {
            handle.close();
            sessions.remove(hash);
            return true;
        }
    }
    false
}

use super::dead_sources::PENDING_KAD_CALLBACK_SECS;
use super::messages::*;
use crate::network::kad::buddy::PendingBuddySet;
use crate::network::kad::ip_filter::SharedIpFilter;
use crate::network::kad::types::cuint128_swap;

// Post-negotiation stream wrappers. Defined at module scope (rather than inline
// in `run_session`) so the outbound connect-and-serve path can build the same
// concrete reader/writer the inbound path uses and hand them to the shared
// session logic. An enum avoids dyn dispatch on the hot upload read/write path.
// `large_enum_variant` wants the obfuscated arm boxed. That would undo the
// line above: the variants differ because one carries the RC4 buffers inline,
// and a box puts a pointer chase back on every read. The enum is built once
// per connection and then read through in place, so the size difference is a
// single move at setup, not a per-packet cost.
#[allow(clippy::large_enum_variant)]
enum StreamReader {
    Plain(tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>),
    Obfuscated(
        tokio::io::BufReader<Rc4Reader<tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>>>,
    ),
    /// A pre-established, already-encrypted-at-the-transport-layer stream
    /// (QUIC hole-punch / peer-relay / server-relay) handed to us via
    /// [`ConnInit::InboundStream`]. Never obfuscation-negotiated: the far
    /// end sends plain eD2k framing directly, matching how the download
    /// side treats these same transports in `ember::broker` /
    /// `friend_connect::run_friend_session_over_transport`.
    Boxed(Box<dyn tokio::io::AsyncRead + Unpin + Send>),
}
#[allow(clippy::large_enum_variant)] // Same as `StreamReader` above.
enum StreamWriter {
    Plain(tokio::io::BufWriter<tokio::net::tcp::OwnedWriteHalf>),
    Obfuscated(
        tokio::io::BufWriter<Rc4Writer<tokio::io::BufWriter<tokio::net::tcp::OwnedWriteHalf>>>,
    ),
    Boxed(Box<dyn tokio::io::AsyncWrite + Unpin + Send>),
}

impl AsyncRead for StreamReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            StreamReader::Plain(r) => Pin::new(r).poll_read(cx, buf),
            StreamReader::Obfuscated(r) => Pin::new(r).poll_read(cx, buf),
            StreamReader::Boxed(r) => Pin::new(&mut **r).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for StreamWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            StreamWriter::Plain(w) => Pin::new(w).poll_write(cx, buf),
            StreamWriter::Obfuscated(w) => Pin::new(w).poll_write(cx, buf),
            StreamWriter::Boxed(w) => Pin::new(&mut **w).poll_write(cx, buf),
        }
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            StreamWriter::Plain(w) => Pin::new(w).poll_flush(cx),
            StreamWriter::Obfuscated(w) => Pin::new(w).poll_flush(cx),
            StreamWriter::Boxed(w) => Pin::new(&mut **w).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            StreamWriter::Plain(w) => Pin::new(w).poll_shutdown(cx),
            StreamWriter::Obfuscated(w) => Pin::new(w).poll_shutdown(cx),
            StreamWriter::Boxed(w) => Pin::new(&mut **w).poll_shutdown(cx),
        }
    }
}

/// How an upload session was initiated.
///
/// `Inbound` is a peer that dialed our listener (the classic path). `OutboundServe`
/// is a connection *we* dialed in response to a server/KAD callback so a
/// firewalled (LowID) node can still upload — mirroring eMule's
/// `OP_CALLBACKREQUESTED` → `TryToConnect` → unified-client-serve behaviour.
/// Both variants share the entire post-handshake serve loop in `run_session`;
/// only the handshake preamble differs (who sends `OP_HELLO` first, and
/// `negotiate_incoming_with_first_byte` vs `negotiate_outgoing`).
enum ConnInit {
    Inbound(TcpStream),
    OutboundServe(Box<OutboundServeState>),
    /// A pre-established bidirectional stream from Ember NAT traversal
    /// (QUIC hole-punch, peer relay, or rendezvous server relay) where we
    /// are the source/upload side despite not being a literal `TcpListener`
    /// acceptor. The far end still sends `OP_HELLO` first exactly like a
    /// normal inbound TCP dial, so this converges into the same
    /// server-role handshake as [`ConnInit::Inbound`] minus the TCP accept
    /// and obfuscation-negotiation steps (the transport is already secured
    /// end-to-end by QUIC/TLS, so no RC4 layer is negotiated on top).
    InboundStream {
        reader: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
        writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
        secure_peer: Option<super::secure_stream::SecurePeerIdentity>,
        relayed: bool,
        /// A duplicate handle on the TCP socket underneath, when there is one,
        /// so a file stream can set its own send buffer (see
        /// [`FILE_STREAM_SEND_BUFFER_BYTES`]). Dropped as soon as the stream has said what it is: while it
        /// is held, closing the stream's own halves does not close the socket.
        socket: Option<socket2::Socket>,
    },
}

/// Kernel send buffer for a chat attachment or room transfer served from the
/// upload listener, which leaves eD2K sockets to the OS's autotuning.
///
/// A file stream wants the full window from its first byte rather than after
/// autotuning has ramped up — the recipient says when it has every byte, so
/// nothing needs the buffer kept small. A buffer limits throughput to itself
/// over the round trip; this covers 40 MB/s at 100 ms. Linux holds any request
/// to `net.core.wmem_max`, so there it helps only as far as that allows.
const FILE_STREAM_SEND_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Request handed from the network task to the upload listener for a
/// pre-established stream (Ember QUIC hole-punch, peer relay, or
/// rendezvous server relay) that should be served as an upload session.
/// Flows network → upload, alongside [`ConnectServeRequest`] (which dials
/// out) and opposite [`KadCallbackParts`] (which flows upload → network for
/// the download-adoption path this is deliberately *not* used for — see
/// [`ConnInit::InboundStream`]).
pub struct InboundStreamRequest {
    pub peer_addr: SocketAddr,
    pub reader: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
    pub writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    /// When set, this stream came from a coordinated friend-transfer punch and
    /// we are the *uploader*: negotiate Noise IK as initiator against this
    /// Ember hash and take the eD2K serve role instead of the default inbound
    /// role. See [`UploadServer::serve_punched_friend`].
    ///
    /// `None` — every other punch, relay, and broker stream — keeps the
    /// historical inbound behaviour.
    pub serve_friend_ember_hash: Option<[u8; 16]>,
    /// The stream runs through a relay rather than straight to the peer, so
    /// `peer_addr` is not an address the peer can be dialled at.
    pub relayed: bool,
    /// A friend's session through the rendezvous relay, counted against
    /// [`MAX_FRIEND_RELAYED_SESSIONS`] rather than the eD2K relays' budget.
    pub friend_relay: bool,
}

/// A fully handshaked outbound connection produced by `connect_and_serve`, handed
/// to `run_session` so it converges straight into the shared serve loop without
/// re-running any inbound-only handshake steps.
struct OutboundServeState {
    reader: StreamReader,
    writer: StreamWriter,
    /// The peer's `OP_HELLOANSWER` payload. Parsed once into `hello_caps` before
    /// entering the serve loop; the inbound-only diversions that also read
    /// `hello_data` are skipped for outbound so its exact bytes don't matter
    /// past that parse.
    hello_data: Vec<u8>,
    peer_user_hash: [u8; 16],
    hello_caps: PeerCapabilities,
    /// A packet the peer sent *instead of* `OP_EMULEINFOANSWER` during the
    /// outbound handshake (e.g. it jumped straight to a file request). Rare —
    /// eMule answers EmuleInfo first — but when present it is fed to the serve
    /// loop as its first `deferred_packet` so nothing is dropped.
    first_packet: Option<(u8, u8, Vec<u8>)>,
    /// HighID push-grant file (AddUpNextClient). When set, the serve loop
    /// starts with this file and has already sent `OP_ACCEPTUPLOADREQ`.
    push_grant_file_hash: Option<[u8; 16]>,
    /// See [`ConnectServeRequest::push_grant_accepted`].
    push_grant_accepted: Option<Arc<PushGrantSignal>>,
    /// Set when this dial negotiated Noise IK for
    /// [`ConnectServeRequest::secure_friend_ember_hash`]. Unlike every other
    /// outbound dial — which learns the peer's Ember hash only from an
    /// in-stream `OP_EMBER_HELLO`, far too late to be privilege-bearing — a
    /// secure friend dial proves the peer's identity before any eD2K byte, so
    /// the serve loop may treat it as authenticated and grant friend-slot
    /// upload priority.
    secure_peer: Option<super::secure_stream::SecurePeerIdentity>,
    /// The connection is one our download side opened and has finished with
    /// (see [`super::peer_sessions::DownloadHandover`]). It already carried
    /// our `OP_EMBER_HELLO`, so the serve loop does not send another.
    handed_over: bool,
    handed_over_tap: Option<Arc<super::source_browse::Tap>>,
    handed_over_session: Option<super::peer_sessions::PeerSession>,
}

/// Request from the network task asking the upload listener to dial `peer_addr`
/// and serve it — the LowID callback-upload path. Flows network → upload,
/// opposite to [`KadCallbackParts`] (which flows upload → network for the
/// download-adoption path).
#[derive(Debug, Clone)]
pub struct ConnectServeRequest {
    pub peer_addr: SocketAddr,
    /// Peer crypt options from the callback (bit0 = supports, bit1 = requests,
    /// bit2 = requires). Drives whether we dial obfuscated, matching eMule's
    /// `SetConnectOptions` + `Connect` encryption decision.
    pub crypt_options: u8,
    /// Peer ED2K user hash from the callback when known. Required to seed the
    /// RC4 key for an obfuscated dial (eMule derives obfuscation from the user
    /// hash); `None`/zero forces a plain dial.
    pub user_hash: Option<[u8; 16]>,
    /// When `Some`, this is an eMule `AddUpNextClient` HighID push-grant: after
    /// handshake we send `OP_ACCEPTUPLOADREQ` and seed the file hash so the
    /// peer can start `OP_REQUESTPARTS` without another `STARTUPLOADREQ`.
    pub push_grant_file_hash: Option<[u8; 16]>,
    /// Marked accepted once `OP_ACCEPTUPLOADREQ` is sent for a push-grant so the
    /// caller can distinguish pre-grant dial failures (restore seniority) from
    /// post-grant session errors (do not restore).
    pub push_grant_accepted: Option<Arc<PushGrantSignal>>,
    /// When `Some(ember_hash)`, this dial answers a friend's
    /// `OP_EMBER_XFER_REQ`: negotiate a Noise IK secure stream against that
    /// expected identity instead of RC4 obfuscation, so the friend can route
    /// our connection into the right download by *proven* identity (see
    /// [`PendingKadCallbackKey::FriendEmber`]) and the transfer is encrypted
    /// end to end. There is deliberately no plain-TCP fallback: a friend
    /// transfer that silently downgraded would lose exactly the identity
    /// binding the routing depends on.
    pub secure_friend_ember_hash: Option<[u8; 16]>,
}

/// Grant outcome of an `AddUpNextClient` push-grant dial, shared by
/// `try_add_up_next_client` and the session it starts.
///
/// The dial's place under [`MAX_PUSH_GRANT_DIALS`] is given back as soon as the
/// dial is resolved: at `OP_ACCEPTUPLOADREQ`, or when the session ends without
/// one. `connect_and_serve` returns only when the whole session is over, so a
/// place held until then let three long uploads stop every other disconnected
/// HighID waiter from being dialed while slots stood free.
#[derive(Debug)]
pub struct PushGrantSignal {
    accepted: std::sync::atomic::AtomicBool,
    dial_released: std::sync::atomic::AtomicBool,
    dials: Arc<std::sync::atomic::AtomicUsize>,
    /// The waiter's user hash. The dialed address is remembered from its last
    /// contact and may belong to another client by now.
    waiter_user_hash: Option<[u8; 16]>,
}

impl PushGrantSignal {
    /// Takes over one place the caller has already added to `dials`.
    fn new(dials: Arc<std::sync::atomic::AtomicUsize>, waiter_user_hash: Option<[u8; 16]>) -> Self {
        Self {
            accepted: std::sync::atomic::AtomicBool::new(false),
            dial_released: std::sync::atomic::AtomicBool::new(false),
            dials,
            waiter_user_hash,
        }
    }

    fn answered_by_waiter(&self, peer_user_hash: &[u8; 16]) -> bool {
        self.waiter_user_hash.is_none_or(|h| h == *peer_user_hash)
    }

    fn mark_accepted(&self) {
        self.accepted.store(true, std::sync::atomic::Ordering::Relaxed);
        self.release_dial();
    }

    fn accepted(&self) -> bool {
        self.accepted.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn release_dial(&self) {
        if !self.dial_released.swap(true, std::sync::atomic::Ordering::AcqRel) {
            self.dials.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl Drop for PushGrantSignal {
    fn drop(&mut self) {
        self.release_dial();
    }
}

/// An identity's entry in `push_grant_in_flight`, removed when this drops —
/// including when the dial's session panics, which left the identity marked
/// in flight, and so never dialed again, for the rest of the run.
struct PushGrantInFlight {
    set: Arc<parking_lot::Mutex<HashSet<QueueIdentity>>>,
    identity: QueueIdentity,
}

impl PushGrantInFlight {
    /// `None` when the identity is already being dialed.
    fn claim(
        set: &Arc<parking_lot::Mutex<HashSet<QueueIdentity>>>,
        identity: QueueIdentity,
    ) -> Option<Self> {
        set.lock().insert(identity.clone()).then(|| Self {
            set: set.clone(),
            identity,
        })
    }
}

impl Drop for PushGrantInFlight {
    fn drop(&mut self) {
        self.set.lock().remove(&self.identity);
    }
}

/// One session's claim on the single friend slot that eMule's
/// `CheckForTimeOver` exempts from rotation (`UploadQueue.cpp:773`).
///
/// eMule clears every friend slot before granting one, so at most one friend
/// is ever exempt. The first verified friend holding an upload slot takes it;
/// it is given back when that slot ends, or with the session.
struct FriendSlotClaim {
    holder: Arc<parking_lot::Mutex<Option<u64>>>,
    id: u64,
}

impl FriendSlotClaim {
    fn new(holder: Arc<parking_lot::Mutex<Option<u64>>>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            holder,
            id: NEXT.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Take the friend slot if no other session has it.
    fn try_hold(&self) -> bool {
        let mut holder = self.holder.lock();
        match *holder {
            None => {
                *holder = Some(self.id);
                true
            }
            Some(id) => id == self.id,
        }
    }

    fn release(&self) {
        let mut holder = self.holder.lock();
        if *holder == Some(self.id) {
            *holder = None;
        }
    }
}

impl Drop for FriendSlotClaim {
    fn drop(&mut self) {
        self.release();
    }
}

struct UploadSlotGuard {
    active_count: Arc<std::sync::atomic::AtomicUsize>,
    slot_notify: Arc<tokio::sync::Notify>,
    /// Identities that currently hold an upload slot.
    ///
    /// eMule cannot give one client two slots: `AttachToAlreadyKnown` merges a
    /// second connection from a known peer into the existing `CUpDownClient`,
    /// so the slot belongs to the client, not the socket. Here admission was a
    /// bare `AtomicUsize`, and nothing keyed *granted* slots by identity — so a
    /// peer opening `MAX_CONNECTIONS_PER_IP` sockets, saying Hello with the same
    /// user hash on each, and sending `OP_STARTUPLOADREQ` on all of them while
    /// the waiting list was empty took every one of them down the
    /// `queue_empty → should_accept` path independently. With
    /// `ADMISSION_FLOOR_SLOTS` at 4 that is 3 of 4 slots to one peer.
    /// `queue_row_owned_by_session` and friends only ever policed the *waiting*
    /// row, never the grant.
    slot_holders: Arc<parking_lot::Mutex<HashSet<QueueIdentity>>>,
    /// The identity this guard admitted, so Drop can release it.
    held: Option<QueueIdentity>,
    /// Standard-order registry, so the slot this guard admits knows its
    /// seniority when it apportions the uplink.
    slot_order: Arc<SlotOrder>,
    slot_seq: Option<u64>,
    armed: bool,
}

/// Holds one connection's admission for as long as the session lives: its unit
/// of the machine-wide budget and its entry in the per-IP count. Both are
/// released together on drop, whichever way the session ends.
struct ConnectionAdmissionGuard {
    /// Dropped with the guard, returning the unit to the shared budget.
    _conn: super::multi_source::ListenerConnPermit,
    per_ip: Arc<parking_lot::Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl ConnectionAdmissionGuard {
    fn new(
        conn: super::multi_source::ListenerConnPermit,
        per_ip: Arc<parking_lot::Mutex<HashMap<IpAddr, usize>>>,
        ip: IpAddr,
    ) -> Self {
        Self {
            _conn: conn,
            per_ip,
            ip,
        }
    }
}

impl Drop for ConnectionAdmissionGuard {
    fn drop(&mut self) {
        let mut counts = self.per_ip.lock();
        if let Some(count) = counts.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

impl UploadSlotGuard {
    fn new(
        active_count: Arc<std::sync::atomic::AtomicUsize>,
        slot_notify: Arc<tokio::sync::Notify>,
        slot_holders: Arc<parking_lot::Mutex<HashSet<QueueIdentity>>>,
        slot_order: Arc<SlotOrder>,
    ) -> Self {
        Self {
            active_count,
            slot_notify,
            slot_holders,
            held: None,
            slot_order,
            slot_seq: None,
            armed: false,
        }
    }

    /// Atomically reserve a slot iff the live count is still below `limit`.
    /// Returns `true` if this guard now owns a slot. Unlike `activate()` (an
    /// unconditional `fetch_add`), this closes the check-then-activate race
    /// where several connection tasks each observe an open slot across their
    /// `.await` points and all increment past `limit`. Already-armed guards
    /// return `true` without double-counting.
    /// One slot per identity, enforced under the `slot_holders` lock so the
    /// identity check and the count increment cannot interleave with another
    /// connection from the same peer. See [`Self::slot_holders`].
    fn try_activate(&mut self, limit: usize, identity: &QueueIdentity) -> bool {
        if self.armed {
            return true;
        }
        let mut holders = self.slot_holders.lock();
        if holders.contains(identity) {
            return false;
        }
        let mut current = self.active_count.load(std::sync::atomic::Ordering::Relaxed);
        loop {
            if current >= limit {
                return false;
            }
            match self.active_count.compare_exchange_weak(
                current,
                current + 1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Relaxed,
            ) {
                Ok(_) => {
                    holders.insert(identity.clone());
                    self.held = Some(identity.clone());
                    self.slot_seq = Some(self.slot_order.register());
                    self.armed = true;
                    return true;
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// Release the identity's claim on a slot. Idempotent.
    fn release_identity(&mut self) {
        if let Some(id) = self.held.take() {
            self.slot_holders.lock().remove(&id);
        }
        if let Some(seq) = self.slot_seq.take() {
            self.slot_order.release(seq);
        }
    }

    /// This slot's standard-order sequence, or `None` before it is granted.
    fn slot_seq(&self) -> Option<u64> {
        self.slot_seq
    }

    fn is_active(&self) -> bool {
        self.armed
    }

    fn deactivate(&mut self) {
        if self.armed {
            self.active_count
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            self.armed = false;
            self.release_identity();
            self.slot_notify.notify_waiters();
        }
    }
}

impl Drop for UploadSlotGuard {
    fn drop(&mut self) {
        if self.armed {
            self.active_count
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            self.release_identity();
            self.slot_notify.notify_waiters();
        }
    }
}

/// Shared set of banned peer IPs (updated by network task on Ban/Unban commands)
pub type SharedBannedIps = Arc<std::sync::RwLock<std::collections::HashSet<std::net::Ipv4Addr>>>;

/// Shared set of banned user hashes for upload-only enforcement.
/// Checked after Hello handshake reveals the peer's identity.
pub type SharedBannedHashes = Arc<std::sync::RwLock<std::collections::HashSet<[u8; 16]>>>;

/// known.met `friends_only` hashes, snapshotted for the upload listener.
///
/// [`UploadHandler`] cannot read `KnownFileList` (it lives on the network
/// task). The share index already covers library rows, but a friends-only
/// flag that exists **only** in known.met — an in-progress download of a
/// previously restricted hash, or an unshared completed copy that fell
/// through to `.part` — is invisible there. This set is the missing half.
///
/// `ready` is false until known.met has been absorbed. An empty hash set
/// with `ready == false` must not be read as "nothing is restricted".
#[derive(Default)]
pub struct FriendsOnlySnapshot {
    ready: bool,
    hashes: std::collections::HashSet<[u8; 16]>,
    /// What the user has unshared. Apart from `hashes`, since it says nothing
    /// about a partial: downloading a file unshared once still shares it as it
    /// comes in. And nobody gets the complete file, friends included.
    unshared: Arc<crate::storage::share_intent::DeniedHashes>,
}

pub type SharedFriendsOnlyHashes = Arc<std::sync::RwLock<FriendsOnlySnapshot>>;

pub fn replace_friends_only_hashes(
    dest: &SharedFriendsOnlyHashes,
    hashes: impl IntoIterator<Item = [u8; 16]>,
) {
    let next: std::collections::HashSet<[u8; 16]> = hashes.into_iter().collect();
    match dest.write() {
        Ok(mut snap) => snap.hashes = next,
        Err(poisoned) => poisoned.into_inner().hashes = next,
    }
}

pub fn replace_unshared_hashes(
    dest: &SharedFriendsOnlyHashes,
    unshared: Arc<crate::storage::share_intent::DeniedHashes>,
) {
    dest.write().unwrap_or_else(|poisoned| poisoned.into_inner()).unshared = unshared;
}

pub(crate) fn unshared_snapshot_contains(set: &SharedFriendsOnlyHashes, hash: &[u8; 16]) -> bool {
    set.read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .unshared
        .contains(hash)
}

/// Whether the snapshot can tell the unshared files from the shared ones.
pub(crate) fn unshared_snapshot_is_settled(set: &SharedFriendsOnlyHashes) -> bool {
    !set.read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .unshared
        .is_everything()
}

/// Whether the Library offers the complete file of `row` to anyone. The row
/// alone does not say: it is changed before the unshare or share it shows has
/// been recorded, and put back if that is reported as failed.
fn row_is_offered(row: &crate::types::FileInfo, hash: &[u8; 16], set: &SharedFriendsOnlyHashes) -> bool {
    row.shared && !unshared_snapshot_contains(set, hash)
}

pub fn set_friends_only_snapshot_ready(dest: &SharedFriendsOnlyHashes, ready: bool) {
    match dest.write() {
        Ok(mut snap) => snap.ready = ready,
        Err(poisoned) => poisoned.into_inner().ready = ready,
    }
}

pub(crate) fn friends_only_snapshot_contains(set: &SharedFriendsOnlyHashes, hash: &[u8; 16]) -> bool {
    match set.read() {
        Ok(s) => s.hashes.contains(hash),
        Err(poisoned) => poisoned.into_inner().hashes.contains(hash),
    }
}

pub(crate) fn friends_only_snapshot_ready(set: &SharedFriendsOnlyHashes) -> bool {
    let ready = match set.read() {
        Ok(s) => s.ready,
        Err(poisoned) => poisoned.into_inner().ready,
    };
    snapshot_is_usable(ready, crate::storage::known_files::unread_at_startup())
}

/// The startup scan can find known.met unreadable after the network has read
/// it. Its rows then carry no restrictions, so what was ready no longer is.
fn snapshot_is_usable(ready: bool, unread_at_startup: bool) -> bool {
    ready && !unread_at_startup
}

/// known.met's records, snapshotted for the upload listener, which cannot read
/// `KnownFileList` for the same reason as [`SharedFriendsOnlyHashes`]. eMule
/// answers `OP_HASHSETREQ` from the `CKnownFile` in memory; without this a
/// complete file's hashset was a read of the whole file.
pub type SharedKnownRecords = Arc<std::sync::RwLock<crate::storage::known_files::KnownRecords>>;

pub fn publish_known_records(
    dest: &SharedKnownRecords,
    known_files: &crate::storage::known_files::KnownFileList,
) {
    let next = known_files.records();
    match dest.write() {
        Ok(mut records) => *records = next,
        Err(poisoned) => *poisoned.into_inner() = next,
    }
}

/// A complete file's MD4 part hashes, when they can be had without reading it.
///
/// A file under one part is its own single part hash. Otherwise the known.met
/// record is used only when its size matches and its hashes recombine to
/// `file_hash`: the record is keyed by hash alone, and a hashset that does not
/// describe exactly that content would fail every part the downloader checks.
///
/// And only while the file still has the time it was hashed at: one edited in
/// place since then, before a rescan, keeps its size, and its old hashset would
/// pass the downloader's check and then fail every part it fetched.
fn stored_md4_hashset(
    records: &SharedKnownRecords,
    file_hash: &[u8; 16],
    file_size: u64,
    on_disk_mtime: Option<i64>,
) -> Option<Vec<[u8; 16]>> {
    if file_size > 0 && file_size < PARTSIZE {
        return Some(vec![*file_hash]);
    }
    let on_disk_mtime = on_disk_mtime?;
    let mut part_hashes = {
        let records = records.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        let record = records.find_by_hash(file_hash).filter(|record| {
            record.file_size == file_size
                && crate::storage::known_files::recorded_mtime_matches(
                    record.modified_at,
                    on_disk_mtime,
                )
        })?;
        record.part_hashes.clone()
    };
    if !super::transfer::verify_hashset(file_hash, &part_hashes, file_size) {
        return None;
    }
    // One hash per part, like a freshly computed set: an exact multiple's
    // trailing entry is `wire_md4_hashset`'s to add, not the record's.
    part_hashes.truncate(ed2k_part_count_for_size(file_size));
    Some(part_hashes)
}

/// The file's modification time in whole seconds, as known.met records it.
async fn file_mtime_secs(path: &std::path::Path) -> Option<i64> {
    let modified = tokio::fs::metadata(path).await.ok()?.modified().ok()?;
    let secs = modified.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    i64::try_from(secs).ok()
}

/// Snapshot hit is always restricted. Until known.met has been absorbed,
/// fail closed even when the live index says public — hashing starts rows
/// with `friends_only: false`, and restoring that flag from known.met can
/// lag the first serve. After the snapshot is ready, the index row wins
/// when present and a miss is public.
fn friends_only_from_sources(
    snapshot_hit: bool,
    snapshot_ready: bool,
    index_friends_only: Option<bool>,
) -> bool {
    if snapshot_hit {
        return true;
    }
    if !snapshot_ready {
        return true;
    }
    index_friends_only.unwrap_or(false)
}

/// Whether a live download of `hash_hex` came from a friend who restricts it.
fn download_restricted_by_friend(mgr: &TransferManager, hash_hex: &str) -> bool {
    mgr.active
        .values()
        .chain(mgr.queue.iter())
        .any(|t| {
            t.friends_only
                && t.direction == TransferDirection::Download
                && t.file_hash.eq_ignore_ascii_case(hash_hex)
        })
}

#[cfg(test)]
mod friend_restricted_download_tests {
    use super::*;

    fn download(id: &str, hash_hex: &str, friends_only: bool) -> crate::types::Transfer {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "file_name": "f.bin",
            "file_hash": hash_hex,
            "peer_id": "",
            "peer_name": "",
            "direction": "download",
            "status": "active",
            "progress": 0.0,
            "speed": 0,
            "total_size": 10,
            "transferred": 0,
            "started_at": 0,
            "friends_only": friends_only,
        }))
        .unwrap()
    }

    #[test]
    fn only_a_flagged_live_download_restricts_its_hash() {
        let restricted = hex::encode([0x5A; 16]);
        let public = hex::encode([0x5B; 16]);
        let mut mgr = TransferManager::new(4);
        mgr.enqueue(download("a", &restricted, true));
        mgr.enqueue(download("b", &public, false));
        assert!(download_restricted_by_friend(&mgr, &restricted));
        assert!(download_restricted_by_friend(&mgr, &restricted.to_ascii_uppercase()));
        assert!(!download_restricted_by_friend(&mgr, &public));
        assert!(!download_restricted_by_friend(&mgr, &hex::encode([0x5C; 16])));
    }
}

#[cfg(test)]
mod skip_video_compression_tests {
    use super::*;

    #[test]
    fn a_video_still_downloading_is_recognised_by_its_name_not_its_part_file() {
        let part_file = format!("{}.part", uuid::Uuid::new_v4());
        assert!(
            !is_video_file_name(&part_file),
            "what is read from disk says nothing about what the file is"
        );
        assert!(is_video_file_name("Holiday 2026.MKV"));
        assert!(is_video_file_name("clip.webm"));
        assert!(!is_video_file_name("album.flac"));
        assert!(!is_video_file_name("no-extension"));
    }

    #[test]
    fn archives_are_recognised_whatever_the_case() {
        assert!(is_precompressed_file_name("Backup.ZIP"));
        assert!(is_precompressed_file_name("source.tar"));
        assert!(is_precompressed_file_name("comic.cbr"));
        assert!(!is_precompressed_file_name("notes.txt"));
        assert!(!is_precompressed_file_name("no-extension"));
    }
}

#[cfg(test)]
mod upload_cancel_tests {
    use super::*;

    /// The row can be added and cancelled between two of the session's checks,
    /// leaving nothing in the manager to say it was ever there. The control
    /// registered ahead of it is what still says so.
    #[test]
    fn a_cancel_reaches_a_control_registered_before_the_row() {
        let mut mgr = TransferManager::new(4);
        let control = TransferControl::new();
        mgr.register_control("up", control.clone());

        let row: crate::types::Transfer = serde_json::from_value(serde_json::json!({
            "id": "up",
            "file_name": "f.bin",
            "file_hash": hex::encode([0x5A; 16]),
            "peer_id": "8.8.8.8:4662",
            "peer_name": "",
            "direction": "upload",
            "status": "active",
            "progress": 0.0,
            "speed": 0,
            "total_size": 10,
            "transferred": 0,
            "started_at": 0,
        }))
        .unwrap();
        mgr.enqueue(row);
        mgr.cancel("up");

        assert!(!mgr.active.contains_key("up"));
        assert!(control.is_cancelled());
    }
}

/// Shared buddy info for including in Hello tags (updated by network task)
pub type SharedBuddyInfo = Arc<RwLock<Option<BuddyInfo>>>;

/// IPs we've sent KADEMLIA_FIREWALLED_REQ to; a TCP connect-back from one of
/// these proves our TCP port is reachable (not firewalled).
pub type FirewallProbeSet = Arc<std::sync::Mutex<std::collections::HashSet<std::net::Ipv4Addr>>>;

/// Per-slot smoothed upload rate registry: peer address -> bytes/sec (EWMA).
/// Updated by each upload task; read by `compute_dynamic_slot_count`.
pub(crate) type SlotRateRegistry = Arc<parking_lot::Mutex<HashMap<SocketAddr, u64>>>;

/// Recognized incoming buddy connection: (user_hash, reader, writer)
pub type BuddyConnectionParts = (
    [u8; 16],
    crate::network::kad::types::KadId,
    Box<dyn tokio::io::AsyncRead + Unpin + Send>,
    Box<dyn tokio::io::AsyncWrite + Unpin + Send + Sync>,
);

/// Callback connection from a firewalled source connecting back to us
/// (KAD buddy relay or server LowID callback).
pub struct KadCallbackParts {
    pub peer_ip: std::net::Ipv4Addr,
    pub peer_port: u16,
    /// The peer's *advertised listening* TCP port, parsed from its Hello
    /// (bytes 21-22). Distinct from `peer_port`, which is the ephemeral source
    /// port of this inbound connection. Used to link a server-LowID callback
    /// back to the LowID source row we stored at that listening port (keyed by
    /// `(server, listening_port)`), so the peer isn't double-counted. `0` when
    /// the Hello was too short to carry it.
    pub peer_hello_port: u16,
    pub peer_user_hash: [u8; 16],
    pub file_hash: [u8; 16],
    pub reader: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
    pub writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    /// True if EmuleInfo exchange was already done (obfuscated connections).
    pub emule_info_done: bool,
    /// Capabilities parsed from the peer's Hello so the adopting downloader
    /// formats its file request the way the peer expects (notably the
    /// extended-requests version that gates the OP_REQUESTFILENAME part
    /// bitmap — omitting it makes the peer short-read and FIN).
    pub peer_caps: PeerCapabilities,
    /// Set only when this connection answered our `OP_EMBER_XFER_REQ`, to the
    /// Ember hash the Noise IK handshake proved. Lets the adoption path retire
    /// exactly that friend request, instead of assuming any adopted callback
    /// for the same file was the friend connect-back it was waiting on (a
    /// genuine server/KAD LowID callback can arrive for the same download).
    pub friend_ember_hash: Option<[u8; 16]>,
    /// The network that found this peer, when the route that brought the
    /// connection knows it: the pending KAD or Ember callback it answered, or a
    /// friend connect-back. `None` for server-LowID callbacks and push-grants,
    /// whose peers already have a source row that records it.
    ///
    /// Carried because a buddy-callback peer has no such row. It is known only
    /// by the pending callback and a drawer placeholder, which is removed as
    /// the connection is adopted, so without this the live row had nothing to
    /// inherit a label from and showed a dash.
    pub origin: Option<crate::types::SourceOrigin>,
    /// Set only when this connection was taken for a LowID source's answer to
    /// our `OP_CALLBACKREQUEST`. Only such a connection may stamp its user
    /// hash onto that source's row: any other route's peer that shares the
    /// row's listening port would claim the row, and the real peer's
    /// callbacks would no longer match it.
    pub answers_server_callback: bool,
}

/// Path B (eMule queued-source model) inbound reconnect index.
///
/// Maps a queued-source peer's IPv4 → the set of `(file_hash, optional user
/// hash)` an *active download* is currently queued on that peer for. The
/// network loop rebuilds it every few seconds from `per_file_sources` (sources
/// in the `OnQueue` state of live downloads); the inbound `handle_connection`
/// reads it so an uploader that *connects back to us* to grant a slot (a HighID
/// push-grant — eMule reconnects to deep-queued HighID downloaders from
/// `CUploadQueue::AddUpNextClient` instead of waiting for the next re-ask) is
/// recognised and its freshly-handshaked stream is diverted straight into the
/// waiting download, via the same adoption channel a LowID/KAD callback uses,
/// rather than being mishandled as an upload request.
///
/// The map is empty whenever no download has queued sources, so the inbound
/// path is a no-op for ordinary peers. It is rebuilt wholesale (not mutated
/// incrementally) so stale entries self-heal: a source no longer `OnQueue`, or
/// a finished download, simply vanishes on the next rebuild, bounding a
/// mismatched divert to one rebuild interval (and even then the adoption side
/// safely drops a stream that has no matching active download).
pub type ReconnectIndex =
    std::collections::HashMap<std::net::Ipv4Addr, Vec<([u8; 16], Option<[u8; 16]>)>>;

/// Normalize a source user hash for Path B indexing: all-zero is treated as
/// unknown (`None`) so it never equality-matches a Hello of `[0;16]`.
pub fn reconnect_user_hash(uh: Option<[u8; 16]>) -> Option<[u8; 16]> {
    uh.filter(|h| *h != [0u8; 16])
}

/// Pick a file hash for Path B diversion from the reconnect index entries at
/// `peer_v4`. Prefers an exact non-zero user-hash match; falls back to
/// unknown-hash entries only when the peer hash is also unknown or there is
/// no conflicting known-hash entry for a different user at this IP.
pub(crate) fn path_b_divert_file(
    entries: &[([u8; 16], Option<[u8; 16]>)],
    peer_user_hash: [u8; 16],
) -> Option<[u8; 16]> {
    let peer_uh = reconnect_user_hash(Some(peer_user_hash));
    if let Some(puh) = peer_uh {
        if let Some((fh, _)) = entries.iter().find(|(_, uh)| *uh == Some(puh)) {
            return Some(*fh);
        }
        // Known peer identity but no matching entry — do not steal another
        // user's unknown-hash OnQueue row at the same NAT IP.
        let has_other_known = entries
            .iter()
            .any(|(_, uh)| matches!(uh, Some(h) if *h != puh));
        if has_other_known {
            return None;
        }
        return entries
            .iter()
            .find(|(_, uh)| uh.is_none())
            .map(|(fh, _)| *fh);
    }
    // Peer Hello hash unknown: only match unknown-hash entries.
    entries
        .iter()
        .find(|(_, uh)| uh.is_none())
        .map(|(fh, _)| *fh)
}

static RECONNECT_INDEX: std::sync::OnceLock<std::sync::Arc<std::sync::RwLock<ReconnectIndex>>> =
    std::sync::OnceLock::new();

/// Shared handle to the Path B reconnect index (lazily created on first use).
/// The network loop holds one clone and overwrites its contents each rebuild;
/// `handle_connection` reads it per inbound connection. The guard is cheap and
/// is never held across an `.await`.
pub fn reconnect_index() -> std::sync::Arc<std::sync::RwLock<ReconnectIndex>> {
    RECONNECT_INDEX
        .get_or_init(|| std::sync::Arc::new(std::sync::RwLock::new(ReconnectIndex::new())))
        .clone()
}

/// How eMule keys a firewalled KAD callback source before the peer connects.
/// Type 3/5 publishes buddy IP in `TAG_SERVERIP` but usually omits
/// `TAG_SOURCEIP`, so the publisher's ED2K user hash is the stable identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PendingKadCallbackKey {
    SourceIp(std::net::Ipv4Addr),
    SourceUserHash([u8; 16]),
    /// A friend we asked to connect back via `OP_EMBER_XFER_REQ`, keyed by
    /// the Ember hash the inbound Noise IK handshake *proves* they own.
    ///
    /// Unlike the two keys above — which match on self-reported or
    /// server-reported metadata and can collide with an unrelated peer — this
    /// key cannot be spoofed, so its diversion runs even for connections that
    /// otherwise `skip_diversions` (see `run_session`).
    FriendEmber([u8; 16]),
}

#[derive(Debug, Clone)]
pub struct PendingKadCallbackEntry {
    pub file_hash: [u8; 16],
    /// `TAG_SOURCEPORT` from the KAD publish (used for disambiguation).
    pub expected_tcp_port: u16,
    pub registered_at: i64,
    /// Which network's answer this callback was requested for, handed on to
    /// the adopted connection as [`KadCallbackParts::origin`].
    pub origin: Option<crate::types::SourceOrigin>,
}

/// Pending inbound KAD callbacks. Type 3/5 sources are keyed by user hash;
/// type 6 / direct-callback sources with a real `TAG_SOURCEIP` use IP.
pub type PendingKadCallbacks =
    Arc<tokio::sync::Mutex<HashMap<PendingKadCallbackKey, Vec<PendingKadCallbackEntry>>>>;

/// UI / placeholder row key for a KAD callback source before connect-back.
pub fn kad_callback_display_key(ip: std::net::Ipv4Addr, user_hash: Option<[u8; 16]>) -> String {
    if ip.is_unspecified() {
        user_hash
            .filter(|h| *h != [0u8; 16])
            .map(|h| format!("uh:{}", hex::encode(h)))
            .unwrap_or_else(|| "0.0.0.0".to_string())
    } else {
        ip.to_string()
    }
}

pub struct UdpFirewallCheckRequest {
    pub peer_ip: Ipv4Addr,
    pub internal_udp_port: u16,
    pub external_udp_port: u16,
    pub receiver_udp_key: u32,
}

const CLIENT_TIMEOUT_SECS: u64 = 120;

/// eMule `CONNECTION_TIMEOUT` (`Opcodes.h:63`): how long an inbound session
/// may stay silent after the handshake, through `OP_EMULEINFO`, until its
/// first file request.
const PRE_REQUEST_TIMEOUT_SECS: u64 = 40;

/// Whether a packet asks for a file, which ends the pre-request phase that
/// [`PRE_REQUEST_TIMEOUT_SECS`] bounds.
fn is_file_request_opcode(proto: u8, opcode: u8) -> bool {
    match proto {
        OP_EDONKEYHEADER => matches!(
            opcode,
            OP_SETREQFILEID | OP_REQUESTFILENAME | OP_STARTUPLOADREQ | OP_REQUESTPARTS
                | OP_HASHSETREQ
        ),
        OP_EMULEPROT => matches!(
            opcode,
            OP_MULTIPACKET
                | OP_MULTIPACKET_EXT
                | OP_MULTIPACKET_EXT2
                | OP_REQUESTPARTS_I64
                | OP_HASHSETREQUEST2
        ),
        _ => false,
    }
}

/// How long a peer that is only *waiting* in the queue may hold its TCP session
/// open without saying anything.
///
/// eMule drops such a socket after `CONNECTION_TIMEOUT` (40 s) in
/// `CClientReqSocket::CheckTimeOut` (`ListenSocket.cpp:136-153`). The
/// extensions there are for a client that is downloading, chatting or acting as
/// a KAD buddy; a plain waiter gets none of them.
///
/// The queue *row* is unaffected by the disconnect, in eMule and here alike:
/// eMule's waiting-list purge (`UploadQueue.cpp:119`) keys on
/// `GetLastUpRequest` and `MAX_PURGEQUEUETIME` (1 h) and never looks at the
/// socket, and the peer keeps its place by re-asking over UDP
/// `OP_REASKFILEPING`. Ember already matches both halves of that — the row
/// survives with `current_addr` cleared, `udp_queue_rank_for_peer` answers the
/// re-ask, and `AddUpNextClient` dials a HighID waiter back when a slot opens.
///
/// What Ember did *not* match is letting go of the socket. The queued branch
/// polled once a second and never closed, so every waiter pinned one of the
/// listener's connection slots for as long as it cared to stay connected. Once
/// those were full the accept loop dropped new peers before they could send
/// `OP_STARTUPLOADREQ`, which bounded the waiting list by the connection limit
/// rather than by `MAX_UPLOAD_QUEUE_SIZE` — reported as Ember plateauing around
/// 150 queued peers where aMule reached ~400 on the same share and server
/// (issue #111).
const QUEUED_SOCKET_IDLE_SECS: u64 = 40;

/// How often we send `OP_EMBER_KEEPALIVE` on an Ember friend session we own,
/// counted from our previous keepalive. Matches the dialling side's interval in
/// `friend_connect`, and is no more than half the secure stream's record timeout.
const FRIEND_SESSION_KEEPALIVE_SECS: u64 = 90;
/// One wall-clock budget covers transport discrimination, optional
/// obfuscation/secure-stream negotiation, and receipt of the first complete
/// eD2K frame.
const INBOUND_PREAUTH_DEADLINE_SECS: u64 = 15;
/// Per-step timeout for the *outbound* callback-serve handshake (TCP connect,
/// Hello/EmuleInfo round-trips). Much tighter than [`CLIENT_TIMEOUT_SECS`]:
/// a callback peer that doesn't answer promptly isn't worth a long stall on a
/// task we spawned proactively. Matches the peer-connect timeout the download
/// side uses.
const OUTBOUND_SERVE_HANDSHAKE_SECS: u64 = 15;
/// Minimum wall time between `UploadEventKind::Progress` events for a
/// single upload session. The OP_REQUESTPARTS handler naturally fires one
/// Progress per 180 KiB block sent; at 2 MiB/s that's ~11 events/sec per
/// slot, and with several active slots we can flood both the shared
/// mpsc channel (capacity 128) and the Tauri IPC pipe to the webview.
/// 200 ms gives an upper bound of 5 events/sec per session with no
/// perceptible UI stutter (ProgressBar already smooths via `transition:
/// width 0.3s`) while leaving plenty of headroom for the event consumer
/// even at full saturation.
const PROGRESS_EMIT_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);
/// How long we'll hold a granted upload slot for a peer that has gone
/// silent (no `OP_REQUESTPARTS` and no other activity) before closing
/// the session and rotating the slot to the next queued peer.
///
/// Tighter than `CLIENT_TIMEOUT_SECS` because an actively downloading
/// eMule client sends `OP_REQUESTPARTS` back-to-back — typically one
/// per completed ~540 KB batch, so at any sane rate there's something
/// on the wire every second or two. 60 s of total silence means the
/// peer has paused, crashed, or walked away; sitting on their slot
/// starves our queue. The full 120 s timeout is kept for pre-grant
/// (discovery / secident / handshake) states where long silences are
/// normal.
const SLOT_IDLE_TIMEOUT_SECS: u64 = 60;

/// How long after the last credited byte an `OP_REQUESTPARTS` naming only
/// already-delivered ranges still counts as activity.
///
/// Generous enough that a genuinely pipelined peer is never rotated for it —
/// padding accompanies a stream of real blocks, so the gap is milliseconds —
/// while bounding a peer that only re-asks to roughly this window rather than
/// to the hour-long `SESSIONMAXTIME_SECS`.
const PADDING_KEEPALIVE_WINDOW: std::time::Duration =
    std::time::Duration::from_secs(SLOT_IDLE_TIMEOUT_SECS * 2);

/// Diagnostic: cadence of the per-session "heartbeat" log emitted at the
/// top of the outer packet loop. Keeps log volume bounded (≤ 1 line per
/// session per interval) while still surfacing enough state to answer
/// "did the idle-rotation branch ever run?" in a field trace. Only
/// emitted when the session has moved at least one byte OR holds an
/// active slot — pre-grant sessions would otherwise spam the log.
const UPLOAD_HEARTBEAT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(20);

/// Diagnostic: wall-clock threshold beyond which a single `write_packet_async`
/// call is logged at info. Intended to catch TCP back-pressure stalls (peer
/// shrinking its RWND or refusing to read) that would otherwise go
/// invisible — we already have a 60 s hard stop inside `write_packet_async`,
/// but anything over a second for a ≤10 KiB packet means the peer is
/// nearly non-draining and explains why a session can appear stuck in
/// "Transferring" while we're in fact stranded inside an OP_REQUESTPARTS
/// serving loop.
const UPLOAD_SLOW_WRITE_THRESHOLD: std::time::Duration = std::time::Duration::from_millis(1000);

/// Max concurrent outbound HighID push-grant dials (AddUpNextClient).
const MAX_PUSH_GRANT_DIALS: usize = 3;
/// Backoff after a HighID push dial that did not end in a grant before
/// retrying the same peer.
const PUSH_GRANT_BACKOFF_SECS: u64 = 30;

/// Maximum concurrent TCP connections from a single IP address
const MAX_CONNECTIONS_PER_IP: usize = 3;
/// Maximum waiting-list entries permitted from a single IP address
/// (eMule `cSameIP` cap in `CUploadQueue::AddClientToQueue`). Unlike
/// [`MAX_CONNECTIONS_PER_IP`] this also counts disconnected but
/// still-queued entries (via [`QueueEntry::last_ip`]), so a peer cannot
/// churn connections with rotating user-hashes to dilute the queue.
pub(crate) const MAX_QUEUE_ENTRIES_PER_IP: usize = 3;
// The listener's connection ceiling is not a constant here. It is
// `AppSettings::max_connections` — eMule's `maxconnections`, gating accepts
// through `CListenSocket::TooManySockets` (`ListenSocket.cpp:2181`) — and it is
// shared with the download side, because eMule counts every client socket in
// one list whoever dialled it. See `multi_source::GLOBAL_CONN_LIMITER` and
// `multi_source::try_acquire_listener_conn`.
/// Extra accept slots reserved so the configured eD2K server can still complete
/// its short HighID port-test while ordinary capacity is saturated.  Long-lived
/// sessions from that IP that only fit because of this reserve are rejected in
/// [`allow_long_lived_session_under_admission`].
const RESERVED_PORT_TEST_CONNECTIONS: usize = 4;
/// Relayed upload sessions allowed at once. They are not held to
/// [`MAX_CONNECTIONS_PER_IP`], whose address would be the relay's, so this is
/// their bound instead.
const MAX_RELAYED_SESSIONS: usize = 8;
/// The `ip_connection_counts` key every relayed session is counted under for
/// [`MAX_RELAYED_SESSIONS`]. No session is ever recorded at `0.0.0.0` itself:
/// [`relayed_session_addr`] never returns it.
const RELAYED_SESSIONS_KEY: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
/// Friend sessions through the rendezvous relay allowed at once. Apart from
/// [`MAX_RELAYED_SESSIONS`], which eight brokered eD2K uploads could fill and
/// so turn away every friend who could only reach us that way.
const MAX_FRIEND_RELAYED_SESSIONS: usize = 8;
/// The `ip_connection_counts` key for [`MAX_FRIEND_RELAYED_SESSIONS`]. No
/// session is recorded at `::`: relayed ones get [`relayed_session_addr`]'s
/// IPv4 stand-ins, and a direct one at an unspecified address is refused.
const FRIEND_RELAYED_SESSIONS_KEY: IpAddr = IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);

/// A stand-in address, unique to one relayed session, that the session is
/// recorded under in place of the relay's.
///
/// A relayed stream arrives from the relay node, or from `0.0.0.0` for the
/// rendezvous server relay, so keying it there put every peer reached through
/// one relay under a single per-IP connection and queue cap, under one slot
/// rate entry, and in one abuse-tracker account that could auto-ban the relay
/// (or `0.0.0.0`). Addresses come from `0.0.0.0/8`, which never routes and is
/// never a push-grant target, and repeat only after 16M sessions.
fn relayed_session_addr() -> SocketAddr {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 0x00FF_FFFF + 1;
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(n)), 0)
}

fn is_relayed_session_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 0)
}

/// The peer relay each live relayed session came through, by its stand-in.
///
/// Any QUIC peer can open a stream as a relay, so the stand-in alone would
/// hand it a fresh identity on every stream. What has to outlast a reconnect,
/// the uncached-hash budget, is charged to the relay instead, and the relay's
/// address is held to [`MAX_CONNECTIONS_PER_IP`] as it was before stand-ins.
/// The rendezvous server relay arrives from `0.0.0.0` with a ticket for a
/// known friend, so it is in neither.
static RELAYED_VIA: parking_lot::RwLock<Option<HashMap<IpAddr, IpAddr>>> =
    parking_lot::RwLock::new(None);

/// A relayed session's place in its relay's per-address count and in
/// [`RELAYED_VIA`], given up with the session.
struct RelayedAdmission {
    per_ip: Arc<parking_lot::Mutex<HashMap<IpAddr, usize>>>,
    relay: IpAddr,
    stand_in: IpAddr,
}

impl RelayedAdmission {
    /// Admit one more session through `relay`, or `None` when the relay is
    /// already at [`MAX_CONNECTIONS_PER_IP`].
    fn admit(
        per_ip: &Arc<parking_lot::Mutex<HashMap<IpAddr, usize>>>,
        relay: IpAddr,
        stand_in: IpAddr,
    ) -> Option<Self> {
        {
            let mut counts = per_ip.lock();
            let count = counts.entry(relay).or_insert(0);
            if *count >= MAX_CONNECTIONS_PER_IP {
                return None;
            }
            *count += 1;
        }
        RELAYED_VIA
            .write()
            .get_or_insert_with(HashMap::new)
            .insert(stand_in, relay);
        Some(Self {
            per_ip: per_ip.clone(),
            relay,
            stand_in,
        })
    }
}

impl Drop for RelayedAdmission {
    fn drop(&mut self) {
        {
            let mut counts = self.per_ip.lock();
            if let Some(count) = counts.get_mut(&self.relay) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.remove(&self.relay);
                }
            }
        }
        if let Some(map) = RELAYED_VIA.write().as_mut() {
            map.remove(&self.stand_in);
        }
    }
}

/// The address budgets that must survive a reconnect are kept under: the
/// relay's for a session that came through a peer relay, its own otherwise.
fn budget_ip(ip: IpAddr) -> IpAddr {
    if !is_relayed_session_ip(ip) {
        return ip;
    }
    RELAYED_VIA
        .read()
        .as_ref()
        .and_then(|map| map.get(&ip).copied())
        .unwrap_or(ip)
}

/// Where an `AddRequestCount` ban lands. A relayed session's stand-in names
/// nobody, so there is no address to ban there; that session is only closed.
#[derive(Debug, PartialEq, Eq)]
enum RequestCountBan {
    Address(Ipv4Addr),
    SessionOnly,
}

fn request_count_ban(peer_addr: SocketAddr) -> RequestCountBan {
    match peer_addr.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
    .filter(|v4| !is_relayed_session_ip(IpAddr::V4(*v4)))
    .map_or(RequestCountBan::SessionOnly, RequestCountBan::Address)
}

/// The credit IP of a relayed session that has not proved the user hash it
/// claims. Not 0, which `get_current_ident_state` reads as "no address to
/// compare" and so hands over the stored state — a verified peer's ratio for
/// anyone who names its cleartext hash through a relay. 255.255.255.255 is no
/// session's address, so no pin is ever it: a verified identity reads BadGuy
/// against it, pinned or not.
const UNPROVEN_RELAYED_CREDIT_IP: u32 = u32::MAX;

/// Stand-ins of the relayed sessions that proved, on the session itself, the
/// user hash they claim (see [`relayed_session_proves_hash`]). Process-wide
/// because a session's queue row is scored by its address from every other
/// session too.
static PROVEN_RELAYED_SESSIONS: parking_lot::RwLock<Option<HashSet<IpAddr>>> =
    parking_lot::RwLock::new(None);

/// A relayed session's place in [`PROVEN_RELAYED_SESSIONS`], given up with
/// the session.
struct ProvenRelayedSession(IpAddr);

impl ProvenRelayedSession {
    fn register(stand_in: IpAddr) -> Self {
        PROVEN_RELAYED_SESSIONS
            .write()
            .get_or_insert_with(HashSet::new)
            .insert(stand_in);
        Self(stand_in)
    }
}

impl Drop for ProvenRelayedSession {
    fn drop(&mut self) {
        if let Some(set) = PROVEN_RELAYED_SESSIONS.write().as_mut() {
            set.remove(&self.0);
        }
    }
}

fn relayed_session_proven(stand_in: IpAddr) -> bool {
    PROVEN_RELAYED_SESSIONS
        .read()
        .as_ref()
        .is_some_and(|set| set.contains(&stand_in))
}

/// Whether a relayed session has proved the user hash it claims: SecIdent
/// verified on this session, or its Noise-proven Ember identity is the one the
/// credit record ties to that hash. Either lets it be judged without an
/// address. A pin from elsewhere, or a link a different identity holds, is
/// not proof.
fn relayed_session_proves_hash(
    cm: &CreditManager,
    user_hash: &[u8; 16],
    secident_verified_here: bool,
    noise_ember_hash: Option<[u8; 16]>,
) -> bool {
    secident_verified_here
        || noise_ember_hash.is_some_and(|eh| cm.ember_identity_proven_for(user_hash, &eh))
}

/// eMule's `cSameIP` cap (`CUploadQueue::AddClientToQueue`) for a new waiter
/// at `ip`. Each relayed session has an address of its own, so relayed rows
/// are held to one shared, larger bound instead.
fn queue_ip_cap_reached(queue: &[QueueEntry], identity: &QueueIdentity, ip: IpAddr) -> bool {
    let relayed = is_relayed_session_ip(ip);
    let same = queue
        .iter()
        .filter(|e| {
            e.identity != *identity
                && e.last_ip.is_some_and(|row_ip| {
                    if relayed {
                        is_relayed_session_ip(row_ip)
                    } else {
                        row_ip == ip
                    }
                })
        })
        .count();
    let cap = if relayed {
        MAX_RELAYED_SESSIONS * MAX_QUEUE_ENTRIES_PER_IP
    } else {
        MAX_QUEUE_ENTRIES_PER_IP
    };
    same >= cap
}

/// Maximum number of peers waiting in the upload queue — eMule's
/// `thePrefs.GetQueueSize()`, whose default is `QueueSizePref` 50 × 100
/// (`Preferences.cpp:2173-2174`).
///
/// This was 500, a tenth of eMule's, while [`HARD_UPLOAD_QUEUE_SIZE`] below
/// reproduced eMule's derivation faithfully — so a node sharing anything popular
/// began refusing peers at 500 waiters where eMule accepts 5000, and the
/// soft→hard scoring gate that exists to ration those last places was doing its
/// work an order of magnitude too early.
///
/// The cost of the larger list is the O(n) rank computation
/// ([`compute_queue_rank`], and the per-session snapshot that scores every
/// connected waiter): about a millisecond per pass at this size rather than a
/// tenth of one. eMule pays the same shape in `GetWaitingPosition` and
/// `CUploadQueue::Process`, and the per-IP cap plus the soft-zone gate still
/// bound who gets in.
pub(crate) const MAX_UPLOAD_QUEUE_SIZE: usize = 5000;

/// How close to [`MAX_UPLOAD_QUEUE_SIZE`] the waiting list has to be before a
/// UDP re-ask from a peer we have no row for is answered with `OP_QUEUEFULL`
/// rather than with silence.
///
/// eMule's figure, from the same comparison:
/// `GetWaitingUserCount() + 50 > GetQueueSize()` (`ClientUDPSocket.cpp:298`).
/// Below that it says nothing at all, because silence is what times the peer's
/// UDP ask out and sends it back to TCP where it can re-enter the queue.
pub(crate) const QUEUE_FULL_HEADROOM: usize = 50;

/// What the once-a-minute "Upload queue" log line reports, so a queue that
/// stays small can be explained from an ordinary log: the peer-level lines
/// behind these counts are debug-only.
static QUEUE_WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static QUEUE_REFUSED_AT_LIMIT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static QUEUE_DROPPED_UNSHARED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static QUEUE_REASK_NOT_FOUND: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Upload queue figures since the last call. `waiting` is a gauge taken by
/// the 30-second queue maintenance; the rest are counts, reset as they are read.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct QueueHealth {
    pub waiting: usize,
    /// Inbound connections turned away because the shared connection budget
    /// (`max_connections`) was full.
    pub refused_at_limit: u64,
    /// Waiters removed because the file they wanted is not in the shared index.
    pub dropped_unshared: u64,
    /// UDP re-asks answered "file not found", which makes the asker give up.
    pub reask_not_found: u64,
}

pub fn take_queue_health() -> QueueHealth {
    use std::sync::atomic::Ordering;
    QueueHealth {
        waiting: QUEUE_WAITING.load(Ordering::Relaxed),
        refused_at_limit: QUEUE_REFUSED_AT_LIMIT.swap(0, Ordering::Relaxed),
        dropped_unshared: QUEUE_DROPPED_UNSHARED.swap(0, Ordering::Relaxed),
        reask_not_found: QUEUE_REASK_NOT_FOUND.swap(0, Ordering::Relaxed),
    }
}

pub(crate) fn note_reask_file_not_found() {
    QUEUE_REASK_NOT_FOUND.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// eMule SESSIONMAXTRANS: max bytes uploaded per session before rotating slots (opcodes.h:97).
const SESSIONMAXTRANS: u64 = PARTSIZE + 20 * 1024;
/// eMule SESSIONMAXTIME: max duration of a single upload session (1 hour).
const SESSIONMAXTIME_SECS: u64 = 3600;
/// Most bytes a single `OP_REQUESTPARTS` may commit us to serving.
///
/// The block loop that serves a request runs to completion before any
/// rotation control is evaluated, so this is what bounds how long one peer can
/// hold a slot uninterrupted. Set to the session quantum: an eMule-family peer
/// asks for three `EMBLOCKSIZE` blocks per request, so nothing legitimate
/// comes close.
const MAX_REQUESTPARTS_BYTES: u64 = SESSIONMAXTRANS;

/// Hard ceiling on ranges served from one `OP_REQUESTPARTS`, after filtering.
///
/// The byte budget above bounds what one request can *commit to*, not how many
/// units it is split into — so without this a peer could ask for arbitrarily
/// many tiny ranges, each costing a blocking seek+read, a packet and a
/// `sent_blocks` entry, while consuming almost none of the budget.
const MAX_REQUESTED_RANGES: usize = 64;

/// Ceiling on the served-range set kept for one session.
///
/// It is cleared on slot grant, file switch, session rotation and session end —
/// but rotation needs both queue waiters and `SESSIONMAXTRANS` bytes first, and
/// with an empty queue a session never rotates at all, so a peer issuing many
/// small distinct ranges could grow this without bound. The set only exists to
/// recognise a repeat request, so forgetting the oldest entries costs at most a
/// re-send the peer asked for.
const MAX_SENT_BLOCKS: usize = 65_536;
/// eMule MIN_UP_CLIENTS_ALLOWED: minimum upload slots regardless of bandwidth
const MIN_UP_CLIENTS_ALLOWED: usize = 2;
/// Slots admitted before bandwidth is allowed to veto a new one.
///
/// eMule's `CUploadQueue::AcceptNewClient` waives its datarate veto below
/// `max(MIN_UP_CLIENTS_ALLOWED, 4)` (UploadQueue.cpp), so the constant alone is
/// not the floor — flooring at 2 served half as many peers as eMule would in
/// every regime where observed upload sits under the per-slot target, and it is
/// self-reinforcing because the slot count is derived from observed throughput.
const ADMISSION_FLOOR_SLOTS: usize = {
    if MIN_UP_CLIENTS_ALLOWED > 4 {
        MIN_UP_CLIENTS_ALLOWED
    } else {
        4
    }
};
/// eMule MAX_UP_CLIENTS_ALLOWED: maximum upload slots
const MAX_UP_CLIENTS_ALLOWED: usize = 100;
/// eMule UPLOAD_CLIENT_MAXDATARATE (opcodes.h:109): the assumed per-slot target
/// upload rate caps at 25 KiB/s. As the active slot count grows the per-slot
/// target grows by 1 KiB/s per slot up to this cap, which limits how many extra
/// slots the dynamic calculation opens. Matches CUploadQueue::GetTargetClientDataRate.
const UPLOAD_CLIENT_MAXDATARATE: u64 = 25 * 1024;

/// eMule's `minFragSize`, the smallest amount the throttler hands a slot when
/// it is that slot's turn (`UploadBandwidthThrottler.cpp:437-443`). Below
/// [`UPLOAD_SLOW_RATE_THRESHOLD`] eMule drops to one 536-byte packet at a time
/// for a smoother stream; above it, two 1300-byte fragments are sent together
/// so the pair can share one ACK.
const UPLOAD_MIN_FRAG_SIZE: u64 = 1300;
const UPLOAD_MIN_FRAG_SIZE_SLOW: u64 = 536;
const UPLOAD_SLOW_RATE_THRESHOLD: u64 = 6 * 1024;

/// A slot that has had nothing on the wire for this long becomes eligible for
/// the trickle pass (`UploadBandwidthThrottler.cpp:542`).
const TRICKLE_AFTER: std::time::Duration = std::time::Duration::from_secs(1);

/// Deadline the in-progress block is paced against when deciding how few bytes
/// will keep the peer from timing out (`EMSocket.cpp:872`). The peer's own read
/// timeout for a client it is downloading from is `CONNECTION_TIMEOUT` plus
/// `4 * CONNECTION_TIMEOUT` (`Opcodes.h:63`, `ListenSocket.cpp:136-142`) — 200 s
/// — so a block delivered inside this window never trips it.
const TRICKLE_BLOCK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(90);

/// Absolute keepalive floor: once this long has passed since any byte went out,
/// one byte is owed even when the block is comfortably ahead of schedule, so the
/// socket itself cannot time out (`EMSocket.cpp:884-887`).
const TRICKLE_KEEPALIVE_AFTER: std::time::Duration = std::time::Duration::from_secs(20);

/// How long a slot over its share sleeps before re-testing the trickle and
/// leftover escapes. Half the limiter's refill interval, so unclaimed budget is
/// noticed within a tick of appearing.
const SLOT_PACING_TICK: std::time::Duration = std::time::Duration::from_millis(50);
/// m7: Hard queue limit = soft + max(soft, 800) / 4.  Between soft and hard,
/// only clients with above-average score are admitted; above hard, all rejected.
const HARD_UPLOAD_QUEUE_SIZE: usize = MAX_UPLOAD_QUEUE_SIZE
    + (if MAX_UPLOAD_QUEUE_SIZE > 800 {
        MAX_UPLOAD_QUEUE_SIZE
    } else {
        800
    }) / 4;
/// eMule-style per-file request frequency tracker for detecting aggressive leechers.
/// `MIN_REQUESTTIME` (`opcodes.h:116`) is 600 seconds. After `BADCLIENTBAN`
/// infractions inside that window, ban the client.
///
/// Shared with the download side rather than re-declared: our own downloader
/// re-asking faster than this is exactly what this tracker bans, so the two
/// must not drift. A 60 s download-side reask floor against this ban threshold
/// is what got Ember banned by its own peers — and the fix for that left the
/// constant at 590, ten seconds inside the window it exists to clear, which is
/// the same bug at a scale small enough to go unnoticed.
const MIN_REQUESTTIME_SECS: u64 = super::dead_sources::MIN_REQUESTTIME_SECS as u64;
/// eMule `BADCLIENTBAN` (`Opcodes.h:115`): strikes inside
/// [`MIN_REQUESTTIME_SECS`] before a peer is banned.
///
/// This was 2, so Ember banned on half the evidence eMule requires — and the
/// resulting ban is per-IP and durable, where eMule's lapses in two hours and
/// is not persisted. Two mistimed re-asks an hour apart were enough.
const BADCLIENTBAN: u32 = 4;

struct FileRequestTracker {
    /// Maps (peer_identity, file_hash) -> (last_request_time, bad_request_count)
    ///
    /// Keyed on [`QueueIdentity`], not on the raw IP. eMule's
    /// `AddRequestCount` counts against a `CUpDownClient`, i.e. one client —
    /// and the queue code here already distinguishes clients per address
    /// (`MAX_CONNECTIONS_PER_IP` / `MAX_QUEUE_ENTRIES_PER_IP` both permit 3).
    /// With an IP key, every eMule behind one NAT/CGNAT/VPN egress shared a
    /// single counter and a single `last_time`, so ordinary interleaved
    /// requests from different people looked like one client re-asking inside
    /// `MIN_REQUESTTIME` and `BADCLIENTBAN` banned the whole address for
    /// seven days. Only a peer that sent no user hash falls back to its IP.
    ///
    /// The value also carries the address the strikes were earned from: the
    /// user hash travels in the clear and the ban lands on an IP, so strikes
    /// primed under a hash from one address must not count toward banning
    /// another.
    entries: HashMap<(QueueIdentity, [u8; 16]), (std::time::Instant, u32, IpAddr)>,
    /// When the 1h expiry sweep last ran. The sweep is driven from the
    /// `OP_STARTUPLOADREQ` path, which every uploading peer shares through one
    /// mutex, so running it per request made a full `retain` part of the cost
    /// of receiving a 22-byte packet.
    last_sweep: Option<std::time::Instant>,
}

/// Hard ceiling on tracked `(peer, file)` request pairs.
const MAX_FILE_REQUEST_ENTRIES: usize = 50_000;

/// What the cap trims *down* to. Trimming to exactly `MAX_FILE_REQUEST_ENTRIES`
/// left the map one insert over the bound again, so the very next request paid
/// the whole trim a second time — a peer cycling distinct file hashes could
/// pin every uploader behind that work indefinitely. Leaving 20% of headroom
/// means one trim buys 10,000 requests before another is possible.
const FILE_REQUEST_TRIM_TARGET: usize = 40_000;

/// Minimum gap between full expiry sweeps. Strikes expire after an hour, so
/// sweeping once a minute keeps the map within 1/60th of an hour of exact —
/// and the cap below, which is the actual memory bound, still runs every call.
const FILE_REQUEST_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

impl FileRequestTracker {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            last_sweep: None,
        }
    }

    /// Returns true if the client should be banned.
    ///
    /// The counter falls as well as rises, as eMule's `AddRequestCount` does.
    /// Without the decrement it only ever accumulated — and because
    /// `cleanup_stale` keys expiry on `last_time`, which every request
    /// refreshes, an actively downloading peer's entry never aged out either.
    /// Two well-separated infractions hours apart were therefore enough, and
    /// our own uploader manufactures them: it rotates a peer out with
    /// `OP_OUTOFPARTREQS` every `SESSIONMAXTRANS` whenever the queue has
    /// waiters, and our own downloader answers with a fresh
    /// `OP_STARTUPLOADREQ` on the same connection. Roughly 19 MB of honest
    /// seeding reached the threshold, and the result is a seven-day persisted
    /// IP ban — so an unattended node progressively banned its own swarm, at a
    /// rate any peer sitting in the queue could accelerate.
    ///
    /// `is_friend_slot` and `downloading_from_peer` reproduce the two exemptions
    /// in eMule's `AddRequestCount` (`UploadClient.cpp:604-605`): a friend
    /// holding a friend slot is never struck at all, and a peer we are currently
    /// downloading *from* does not accrue a strike even inside the window,
    /// because it is helping us. Ember had neither, so a peer feeding us a file
    /// could be banned for asking about one of ours.
    fn record_request(
        &mut self,
        identity: QueueIdentity,
        peer_ip: IpAddr,
        file_hash: [u8; 16],
        is_friend_slot: bool,
        downloading_from_peer: bool,
    ) -> bool {
        let now = std::time::Instant::now();
        let peer_ip = peer_ip.to_canonical();
        let key = (identity, file_hash);
        if let Some((last_time, bad_count, strike_ip)) = self.entries.get_mut(&key) {
            if *strike_ip != peer_ip {
                *strike_ip = peer_ip;
                *bad_count = 0;
                *last_time = now;
                return false;
            }
            if last_time.elapsed().as_secs() < MIN_REQUESTTIME_SECS && !is_friend_slot {
                // eMule adds `(GetDownloadState() != DS_DOWNLOADING)`, i.e. zero
                // while the peer is uploading to us, which still refreshes the
                // timestamp below without moving the counter.
                if !downloading_from_peer {
                    *bad_count += 1;
                }
                *last_time = now;
                return *bad_count >= BADCLIENTBAN;
            }
            // Waited the full window: credit that back rather than leaving the
            // strike on the record forever.
            *bad_count = bad_count.saturating_sub(1);
            *last_time = now;
            false
        } else {
            self.entries.insert(key, (now, 0, peer_ip));
            false
        }
    }

    /// Forget any strike recorded against `(ip, file_hash)`.
    ///
    /// Called when *we* asked the peer to re-request — after
    /// `OP_OUTOFPARTREQS` — so a rotation we initiated cannot be counted
    /// against the peer that complied with it.
    fn forgive_requeue(&mut self, identity: QueueIdentity, file_hash: [u8; 16]) {
        if let Some((_, bad_count, _)) = self.entries.get_mut(&(identity, file_hash)) {
            *bad_count = 0;
        }
    }

    fn cleanup_stale(&mut self) {
        let now = std::time::Instant::now();
        // Throttled: this is called from the inbound-request path, under the
        // mutex every upload connection shares.
        if self
            .last_sweep
            .is_none_or(|last| now.duration_since(last) >= FILE_REQUEST_SWEEP_INTERVAL)
        {
            self.last_sweep = Some(now);
            self.entries
                .retain(|_, (t, _, _)| t.elapsed().as_secs() < 3600);
        }
        // Hard cap: a peer rotating through millions of distinct file
        // hashes within the 1h window could otherwise grow this map
        // without bound (the sweep above only drops entries older than 1h).
        // When over the cap, keep the most-recently-active entries (those
        // closest to a ban decision) and drop the oldest — dropping an old
        // entry only resets a stale, near-expiry counter.
        if self.entries.len() > MAX_FILE_REQUEST_ENTRIES {
            // Partition on the cutoff timestamp rather than sorting the whole
            // map and building a `HashSet` of survivors: O(n) instead of
            // O(n log n), and no second allocation the size of the map.
            let mut times: Vec<std::time::Instant> =
                self.entries.values().map(|(t, _, _)| *t).collect();
            if FILE_REQUEST_TRIM_TARGET < times.len() {
                // Descending, so index `FILE_REQUEST_TRIM_TARGET` is the oldest
                // entry we still intend to keep.
                times.select_nth_unstable_by(FILE_REQUEST_TRIM_TARGET, |a, b| b.cmp(a));
                let cutoff = times[FILE_REQUEST_TRIM_TARGET];
                self.entries.retain(|_, (t, _, _)| *t > cutoff);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum QueueIdentity {
    UserHash([u8; 16]),
    Ip(IpAddr),
}

impl QueueIdentity {
    fn from_peer(peer_user_hash: [u8; 16], peer_addr: SocketAddr) -> Self {
        if peer_user_hash != [0u8; 16] {
            Self::UserHash(peer_user_hash)
        } else {
            Self::Ip(peer_addr.ip())
        }
    }
}

/// True when a queue row may be mutated, taken over, or removed by this session.
/// Unbound (`current_addr` is `None`) is a reconnect. A live bind is the same
/// client when the IP and Hello-advertised TCP port match — eMule
/// `AttachToAlreadyKnown` keys on `GetUserPort()`, not the ephemeral source
/// port — so a NAT rebind adopts the row. A different IP (or advertised port)
/// must not steal or delete a bound row.
fn queue_row_owned_by_session(
    current_addr: Option<SocketAddr>,
    row_tcp_port: u16,
    peer_addr: SocketAddr,
    session_tcp_port: u16,
) -> bool {
    match current_addr {
        None => true,
        Some(bound) => {
            bound == peer_addr
                || (bound.ip() == peer_addr.ip() && row_tcp_port == session_tcp_port)
        }
    }
}

/// True when this session may take a row over from whatever session holds it:
/// [`queue_row_owned_by_session`], or the session proved the Ember key the row
/// recorded.
///
/// The second half is for a relayed peer. Every relayed session has a
/// stand-in address of its own, so its new session never matches the bind its
/// old, half-open one left, and was refused its own row until that one timed
/// out. The proof is what makes it safe: only the key's holder can give it,
/// so a replayed user hash still cannot take a bound row.
///
/// Only for the sites where a new session claims the row. A session asking
/// whether it *still* holds one must use [`queue_row_owned_by_session`], or a
/// lingering session with the same key would go on acting on a row its
/// successor has rebound.
///
/// `proven_ember_pubkey` is [`proven_session_ember_pubkey`], never a key the
/// session merely claimed.
fn queue_row_reclaimable_by_session(
    entry: &QueueEntry,
    peer_addr: SocketAddr,
    session_tcp_port: u16,
    proven_ember_pubkey: Option<[u8; 32]>,
) -> bool {
    queue_row_owned_by_session(entry.current_addr, entry.tcp_port, peer_addr, session_tcp_port)
        || proven_key_matches_row(entry, proven_ember_pubkey)
}

/// The Ember key this session has proved it holds: on a secure-v2 session, the
/// one Noise IK authenticated. `hello_caps.ember_pubkey` carries it there, and
/// a later `OP_EMBER_HELLO` cannot re-key it (`ember_hello_identity_changed`).
/// On a plain session the key is only a claim; `OP_EMBER_AUTH`, which used to
/// prove it, is retired.
fn proven_session_ember_pubkey(
    secure_v2_authenticated: bool,
    hello_caps: &PeerCapabilities,
) -> Option<[u8; 32]> {
    hello_caps.ember_pubkey.filter(|_| secure_v2_authenticated)
}

/// The Ember identity to grant `entry` its slot to over a secure friend dial,
/// when its row was queued on a session that proved that identity and the
/// waiter said it adopts such a grant. A plain push-grant session is never
/// served a friends-only file, so without this a friend waiting for one lost
/// its row the moment its turn came. Whether the identity is a mutual friend
/// is the caller's to check.
fn secure_push_grant_target(entry: &QueueEntry) -> Option<[u8; 16]> {
    if !entry.ember_verified
        || entry.ember_features & super::messages::EMBER_FEATURE_SECURE_PUSH_GRANT == 0
    {
        return None;
    }
    crate::network::ember::crypto::node_id_from_ed25519_bytes(&entry.ember_pubkey?)
}

fn proven_key_matches_row(entry: &QueueEntry, proven_ember_pubkey: Option<[u8; 32]>) -> bool {
    matches!(
        (proven_ember_pubkey, entry.ember_pubkey),
        (Some(session_key), Some(row_key)) if session_key == row_key
    )
}

/// True when this session may inherit an existing row's accrued queue
/// seniority, rather than starting its wait over.
///
/// Ownership and seniority are deliberately separate questions.
/// [`queue_row_owned_by_session`] has to accept an unbound row, because a
/// genuine reconnect is exactly that — but identity for a non-Ember peer is the
/// user hash from `OP_HELLO`, which travels in the clear and which any peer that
/// has ever spoken to the victim (or watched a server's client list) can replay.
/// Inheriting `join_time` on identity alone therefore handed an attacker the
/// victim's accrued wait: `score_queue_entry` weighs wait time heavily and
/// breaks ties on the earlier `join_time`, so a hash presented after the real
/// peer dropped jumped the whole queue, while the victim's own reconnect found
/// the row rebound and had to start from zero.
///
/// Either of two things makes the claim credible: the reconnect comes from the
/// address the row was last seen on, or the peer has completed Ed25519
/// proof-of-possession for the key the row recorded — which a hash replay
/// cannot forge. Otherwise the row is still adopted (dropping it would let an
/// attacker evict waiters outright), but the clock restarts.
///
/// `proven_ember_pubkey` is [`proven_session_ember_pubkey`].
fn session_may_inherit_seniority(
    entry: &QueueEntry,
    peer_addr: SocketAddr,
    proven_ember_pubkey: Option<[u8; 32]>,
) -> bool {
    entry.last_ip == Some(peer_addr.ip()) || proven_key_matches_row(entry, proven_ember_pubkey)
}

/// After this identity has been granted a slot, keep its waiting-list row
/// only when a *different IP* still owns the bind (hash collision / spoof).
/// Same IP with a mismatched advertised port is a NAT rebind of the peer
/// that just got the slot — seniority must not sit beside the grant.
fn keep_queue_row_after_slot_grant(
    grant_identity: &QueueIdentity,
    grant_ip: IpAddr,
    entry: &QueueEntry,
) -> bool {
    entry.identity != *grant_identity
        || entry
            .current_addr
            .is_some_and(|bound| bound.ip() != grant_ip)
}

/// Drop every row of a banned user hash that no other live client holds.
/// The ban is on the hash itself, so a peer replaying someone's hash cannot
/// use this to evict anyone who is not banned already.
fn remove_banned_hash_queue_rows(
    queue: &mut Vec<QueueEntry>,
    user_hash: [u8; 16],
    peer_addr: SocketAddr,
    session_tcp_port: u16,
) {
    let identity = QueueIdentity::UserHash(user_hash);
    queue.retain(|e| {
        e.identity != identity
            || !queue_row_owned_by_session(e.current_addr, e.tcp_port, peer_addr, session_tcp_port)
    });
}

/// Drop the waiting-list row of a peer the session refused outright for what
/// it is (AntiLeech) or where it connects from (IP ban). Keeping it would
/// leave the peer holding rank, and a HighID row would be redialled by
/// `try_add_up_next_client` only to be refused again.
///
/// The refusal is about this session, but the row is keyed on the cleartext
/// `OP_HELLO` user hash. An unbound row therefore goes only when this session
/// could also have inherited its seniority ([`session_may_inherit_seniority`]):
/// otherwise a replayed hash plus a leech mod string would evict the real
/// waiter. Rows bound to a different client are left alone as well.
fn remove_refused_queue_row(
    queue: &mut Vec<QueueEntry>,
    identity: &QueueIdentity,
    peer_addr: SocketAddr,
    session_tcp_port: u16,
    proven_ember_pubkey: Option<[u8; 32]>,
) {
    queue.retain(|e| {
        if e.identity != *identity {
            return true;
        }
        let owned = if e.current_addr.is_some() {
            queue_row_owned_by_session(e.current_addr, e.tcp_port, peer_addr, session_tcp_port)
        } else {
            session_may_inherit_seniority(e, peer_addr, proven_ember_pubkey)
        };
        !owned
    });
}

/// Whether a remembered waiter address is one a push-grant may dial.
///
/// Special-use addresses are refused: private and CGNAT space is reachable
/// only from inside that network, `0.0.0.0/8` is what relayed sessions are
/// recorded under (see [`relayed_session_addr`]), and the rest never route.
/// A row that cannot be dialed must not be picked at all, or as the best
/// scorer it is chosen again on every slot tick and no one below it is tried.
fn push_grant_ip_dialable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !crate::security::is_special_use_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => !crate::security::is_special_use_v4(v4),
            None => !(v6.is_unspecified() || v6.is_loopback()),
        },
    }
}

/// Whether a disconnected waiter may be dialed for a HighID push-grant now.
fn push_grant_dialable(
    e: &QueueEntry,
    in_flight: &HashSet<QueueIdentity>,
    backoff: &HashMap<QueueIdentity, std::time::Instant>,
    is_banned: impl Fn(&[u8; 16], &SocketAddr) -> bool,
) -> bool {
    let Some(ip) = e.last_ip else {
        return false;
    };
    e.current_addr.is_none()
        && push_grant_ip_dialable(ip)
        && e.is_high_id
        && e.tcp_port != 0
        && e.file_hash != [0u8; 16]
        && !in_flight.contains(&e.identity)
        && !backoff.contains_key(&e.identity)
        && !is_banned(&e.user_hash, &SocketAddr::new(ip, e.tcp_port))
}

/// A push-grant dial that never reached the peer: its address is refused by
/// the IP filter, or the TCP connect failed or timed out. Kept apart from
/// every later failure, since only this says the waiter is not there.
#[derive(Debug)]
struct PeerNotReached(String);

impl std::fmt::Display for PeerNotReached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PeerNotReached {}

/// A connect error that is about our side — no network, no route out, no
/// local address or buffer to dial from — and so says nothing about the peer.
fn local_connect_failure(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    #[cfg(windows)]
    const NO_BUFFERS: i32 = 10055; // WSAENOBUFS
    #[cfg(target_os = "macos")]
    const NO_BUFFERS: i32 = 55;
    #[cfg(not(any(windows, target_os = "macos")))]
    const NO_BUFFERS: i32 = 105;
    matches!(
        e.kind(),
        ErrorKind::NetworkDown
            | ErrorKind::NetworkUnreachable
            | ErrorKind::AddrNotAvailable
            | ErrorKind::AddrInUse
    ) || e.raw_os_error() == Some(NO_BUFFERS)
}

/// Whether a dial's outcome was [`PeerNotReached`].
fn peer_not_reached(result: &anyhow::Result<()>) -> bool {
    result.as_ref().is_err_and(|e| e.downcast_ref::<PeerNotReached>().is_some())
}

/// Whether `e` is the waiter a push-grant dial started at `dialed_at` could
/// not reach, which eMule drops: still unbound, and not re-asked since. One
/// that re-asked meanwhile reached us another way and keeps its place.
fn dropped_after_unreached_dial(
    e: &QueueEntry,
    identity: &QueueIdentity,
    dialed_at: std::time::Instant,
) -> bool {
    e.identity == *identity && e.current_addr.is_none() && e.last_request <= dialed_at
}

/// The best-scoring queue row `competes` admits, the earlier join breaking a
/// tie to agree with [`compute_queue_rank`].
///
/// Rows whose identity already holds a slot are passed over. eMule's waiting
/// list never holds a client that is uploading, but here a second connection
/// under the same identity can wait while the first is served. `try_activate`
/// refuses that row, and every other waiter takes a slot only when it is the
/// pick, so choosing it would leave the free slot empty.
fn best_waiter<'q>(
    cm: &CreditManager,
    idx: &LocalIndex,
    queued: &QueuedPerFile<'_>,
    queue: &'q [QueueEntry],
    slot_holders: &HashSet<QueueIdentity>,
    competes: impl Fn(&QueueEntry) -> bool,
) -> Option<(&'q QueueEntry, f64)> {
    let mut best: Option<(&QueueEntry, f64)> = None;
    let mut prio_cache: HashMap<[u8; 16], f64> = HashMap::new();
    for e in queue {
        if slot_holders.contains(&e.identity) || !competes(e) {
            continue;
        }
        let file_prio = *prio_cache
            .entry(e.file_hash)
            .or_insert_with(|| file_priority_weight(idx, queued, e.file_hash));
        let score = score_queue_entry_with_prio(
            cm,
            file_prio,
            &e.user_hash,
            e.join_time.elapsed().as_secs(),
            e.credit_ip_now(),
            e.emule_version,
            e.is_friend_slot,
        );
        if best.is_none_or(|(b, bs)| score > bs || (score == bs && e.join_time < b.join_time)) {
            best = Some((e, score));
        }
    }
    best
}

/// Shared handle to the upload queue so non-upload subsystems (e.g. the UDP
/// OP_REASKFILEPING handler in `network/mod.rs`) can report an accurate
/// queue rank for their peers instead of a placeholder 0.
pub(crate) type UploadQueueRef = Arc<tokio::sync::Mutex<Vec<QueueEntry>>>;

/// Unbinds a session's queue row and slot-rate entry however the session ends.
///
/// `serve_peer` does this inline on its normal exits, but that is ordinary
/// imperative code and a panic inside the serve loop unwinds straight past it.
/// The accept site catches the unwind, so the task survives while the row keeps
/// `current_addr` pointing at a socket nobody is reading. Such a row still counts
/// as a *connected* waiter in `try_add_up_next_client`, where it inflates
/// `best_connected_score` and can stop a genuinely dialable HighID from being
/// dialed — while never being promotable itself, because there is no session
/// listening. `UploadSlotGuard` already covers the slot; this covers the two
/// pieces of bookkeeping beside it.
///
/// eMule needs no equivalent: `CUploadQueue::Process` sweeps every ~100 ms and
/// evicts clients whose socket has gone (`UploadQueue.cpp:300-303`), so no
/// per-client cleanup path is load-bearing there.
struct SessionRowGuard {
    upload_queue: UploadQueueRef,
    slot_rates: SlotRateRegistry,
    identity: QueueIdentity,
    peer_addr: SocketAddr,
    armed: bool,
}

impl SessionRowGuard {
    fn new(
        upload_queue: UploadQueueRef,
        slot_rates: SlotRateRegistry,
        identity: QueueIdentity,
        peer_addr: SocketAddr,
    ) -> Self {
        Self {
            upload_queue,
            slot_rates,
            identity,
            peer_addr,
            armed: true,
        }
    }

    /// The normal teardown ran, so there is nothing left to do.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SessionRowGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.slot_rates.lock().remove(&self.peer_addr);
        // The queue is behind an async mutex, so the unbind has to happen on a
        // detached task. It is idempotent — only a row still bound to *this*
        // address is touched — and the row itself is deliberately kept, exactly
        // as the normal path keeps it, so seniority and the `add_next_connect`
        // fast path survive a panic.
        let queue = self.upload_queue.clone();
        let identity = self.identity.clone();
        let peer_addr = self.peer_addr;
        tokio::spawn(async move {
            let mut queue = queue.lock().await;
            for entry in queue.iter_mut() {
                if entry.identity == identity && entry.current_addr == Some(peer_addr) {
                    entry.current_addr = None;
                }
            }
        });
    }
}

/// Record `[start, end)` as delivered in `coverage` (sorted, disjoint, merged
/// ranges) and return the pieces of it that were not delivered before.
///
/// `sent_blocks` only recognises an exact repeat, so a re-request that merely
/// overlaps an earlier block counted the overlap into [`mark_served_parts`]
/// again, and enough of them made unique coverage reach the file size and end
/// the session as complete while the peer still lacked bytes. Forgotten past
/// [`MAX_SENT_BLOCKS`] ranges, which only gives back the over-count.
fn add_served_coverage(coverage: &mut Vec<(u64, u64)>, start: u64, end: u64) -> Vec<(u64, u64)> {
    if start >= end {
        return Vec::new();
    }
    if coverage.len() >= MAX_SENT_BLOCKS {
        coverage.clear();
    }
    let first = coverage.partition_point(|&(_, e)| e < start);
    let last = coverage.partition_point(|&(s, _)| s <= end);
    let mut fresh = Vec::new();
    let mut cursor = start;
    for &(s, e) in &coverage[first..last] {
        if s > cursor {
            fresh.push((cursor, s.min(end)));
        }
        cursor = cursor.max(e);
    }
    if cursor < end {
        fresh.push((cursor, end));
    }
    let merged_start = coverage.get(first).filter(|_| first < last).map_or(start, |&(s, _)| s.min(start));
    let merged_end = if first < last { coverage[last - 1].1.max(end) } else { end };
    coverage.splice(first..last, std::iter::once((merged_start, merged_end)));
    fresh
}

/// eMule-style upload parts tracking. Records how many bytes of each
/// ED2K part (`PARTSIZE`, 9.28 MB) we have actually delivered to the
/// peer during the current session, so the UI can paint a per-chunk
/// "Up Status" bar — the analog of the green `m_DoneBlocks_list` fill in
/// eMule's `CUploadListCtrl::DrawUpStatusBar`. `offset`/`len` describe a
/// fully-delivered on-wire range; each part's tally is capped at
/// `PARTSIZE` so a peer re-requesting blocks can't push a part past
/// "complete".
fn mark_served_parts(served: &mut [u64], offset: u64, len: u64) {
    if served.is_empty() || len == 0 {
        return;
    }
    let mut pos = offset;
    let mut remaining = len;
    while remaining > 0 {
        let part = (pos / PARTSIZE) as usize;
        if part >= served.len() {
            break;
        }
        let part_end = (part as u64 + 1).saturating_mul(PARTSIZE);
        let in_this = part_end.saturating_sub(pos).min(remaining);
        if in_this == 0 {
            break;
        }
        served[part] = served[part].saturating_add(in_this).min(PARTSIZE);
        pos = pos.saturating_add(in_this);
        remaining -= in_this;
    }
}

/// Build the IPC representation of the served-parts tally: a hex bitmap
/// (byte index = `part / 8`, bit = `part % 8`, LSB-first within each
/// byte) where a set bit means that whole part has been delivered this
/// session, paired with the file's total part count. Returns
/// `(None, None)` only when the total size is unknown; otherwise the
/// bitmap is always emitted (all-zero early on) so the UI can render a
/// full-width grey bar immediately and fill it in as parts complete.
fn build_up_part_status(served: &[u64], total_size: u64) -> (Option<String>, Option<u32>) {
    use std::fmt::Write as _;
    if total_size == 0 {
        return (None, None);
    }
    let part_count = total_size.div_ceil(PARTSIZE).max(1) as usize;
    let mut bytes = vec![0u8; part_count.div_ceil(8)];
    // Only trust the tally when it matches the current file's part count.
    // During a mid-session file switch it can briefly still be sized for the
    // previous file; rather than paint stale parts we emit an all-grey bar
    // until the new file's blocks land and re-size the tally.
    if served.len() == part_count {
        for (i, &s) in served.iter().enumerate() {
            let part_size = if i + 1 < part_count {
                PARTSIZE
            } else {
                total_size.saturating_sub((part_count as u64 - 1) * PARTSIZE)
            };
            if part_size > 0 && s >= part_size {
                bytes[i / 8] |= 1u8 << (i % 8);
            }
        }
    }
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in &bytes {
        let _ = write!(hex, "{b:02x}");
    }
    (Some(hex), Some(part_count as u32))
}

/// How much of each part has been delivered this session, as hex, one byte per
/// part: 255 for a whole part, and for a partial one its share scaled to
/// 1..=254, so a part with bytes sent never reads as empty and one still short
/// never reads as done. Pairs with the bitmap from [`build_up_part_status`],
/// which only lights whole parts.
///
/// The bitmap alone drew nothing for a peer that pulls each part from several
/// sources: everything we sent it fell inside parts someone else finished, so
/// hundreds of megabytes went out under a bar at "0 parts". eMule's bar draws
/// delivered blocks (`m_DoneBlocks_list`), not whole parts, for this reason.
///
/// `None` only when the size is unknown. A tally sized for another file — the
/// bitmap's all-grey case — gives all zeros rather than `None`, because the row
/// and the UI both keep the last value when the field is absent, and that value
/// would be the previous file's parts.
fn build_up_part_fill(served: &[u64], total_size: u64) -> Option<String> {
    use std::fmt::Write as _;
    if total_size == 0 {
        return None;
    }
    let part_count = total_size.div_ceil(PARTSIZE).max(1) as usize;
    if served.len() != part_count {
        return Some("00".repeat(part_count));
    }
    let mut hex = String::with_capacity(part_count * 2);
    for (i, &s) in served.iter().enumerate() {
        let part_size = if i + 1 < part_count {
            PARTSIZE
        } else {
            total_size.saturating_sub((part_count as u64 - 1) * PARTSIZE)
        };
        let level = if part_size == 0 || s == 0 {
            0
        } else if s >= part_size {
            255
        } else {
            (s.saturating_mul(254) / part_size).clamp(1, 254) as u8
        };
        let _ = write!(hex, "{level:02x}");
    }
    Some(hex)
}

/// Decode a downloader's advertised ED2K part bitmap (from the
/// `OP_REQUESTFILENAME` extended-info block — see
/// [`MultiPacketRequest::req_part_status`]) into the IPC hex bitmap used by the
/// upload parts bar, the analog of eMule's `m_abyUpPartStatus`
/// (`CUpDownClient::ProcessExtendedInfo`). `advertised` is the peer's
/// `GetED2KPartCount()`-convention count and `bitmap` its raw LSB-first bytes
/// (bit `i` = part `i`).
///
/// Returns `None` — i.e. no dark "peer already has" shading, the graceful
/// fallback — when the size is unknown, the advertised count does not match
/// this file's wire part count, the bitmap is too short, or the peer has no
/// parts. This refuse-on-mismatch posture means a malformed or stale
/// advertisement from an untrusted peer can never paint garbage parts; a
/// matching peer's output is re-packed to the file's real part count so it
/// lines up bit-for-bit with the served bitmap from [`build_up_part_status`].
fn peer_part_status_hex(advertised: u16, bitmap: &[u8], total_size: u64) -> Option<String> {
    use std::fmt::Write as _;
    if total_size == 0 || advertised == 0 {
        return None;
    }
    let real_parts = ed2k_part_count_for_size(total_size);
    if real_parts == 0 || Some(advertised) != ed2k_wire_part_count_u16(total_size) {
        return None;
    }
    let need = (advertised as usize).div_ceil(8);
    if bitmap.len() < need {
        return None;
    }
    let mut out = vec![0u8; real_parts.div_ceil(8)];
    let mut any = false;
    for i in 0..real_parts {
        if (bitmap[i / 8] >> (i % 8)) & 1 != 0 {
            out[i / 8] |= 1u8 << (i % 8);
            any = true;
        }
    }
    if !any {
        return None;
    }
    let mut hex = String::with_capacity(out.len() * 2);
    for b in &out {
        let _ = write!(hex, "{b:02x}");
    }
    Some(hex)
}

#[derive(Debug, Clone)]
pub(crate) struct QueueEntry {
    pub(crate) identity: QueueIdentity,
    pub(crate) current_addr: Option<SocketAddr>,
    /// Last IP this entry was seen connecting from. Unlike
    /// `current_addr` (cleared to `None` only when the bound socket
    /// disconnects) this survives disconnects, so the per-IP queue cap
    /// (eMule `cSameIP`) still counts lingering waiting-list entries
    /// from a churning peer.
    pub(crate) last_ip: Option<std::net::IpAddr>,
    pub(crate) udp_port: u16,
    /// Peer's advertised TCP listen port from Hello — required to dial
    /// HighID push-grants (`AddUpNextClient`).
    pub(crate) tcp_port: u16,
    /// Crypt options byte (supports/requests/requires) for obfuscated dial.
    pub(crate) crypt_options: u8,
    /// True when the peer's Hello client_id is HighID (dialable when
    /// disconnected). LowID disconnected peers use `add_next_connect` instead.
    pub(crate) is_high_id: bool,
    pub(crate) user_hash: [u8; 16],
    pub(crate) file_hash: [u8; 16],
    /// When this peer's wait began — its seniority, and the input to
    /// `score_queue_entry`. Only reset when a seniority claim is refused.
    pub(crate) join_time: std::time::Instant,
    /// When this peer last asked us for the file, i.e. eMule's
    /// `m_dwLastUpRequest` (`UpdownClient.h:550`).
    ///
    /// Deliberately separate from `join_time`, because eMule purges the waiting
    /// list on this clock (`UploadQueue.cpp:119`) while accruing wait time on the
    /// other. Both used to be `join_time` here, so `MAX_PURGEQUEUETIME_SECS`
    /// evicted every waiter one hour after it arrived no matter how faithfully it
    /// re-asked — and a peer re-asks every `FILEREASKTIME` (~29 min) precisely to
    /// hold its place. The queue was therefore a rolling one-hour window in which
    /// no accrued wait or credit standing could ever mature into a turn, and a
    /// peer behind a long queue was guaranteed to be dropped before reaching the
    /// front. eMule refreshes this from all three re-ask paths: TCP
    /// `AddClientToQueue` (`UploadQueue.cpp:526`), UDP `OP_REASKFILEPING`
    /// (`ClientUDPSocket.cpp:255`) and `OP_REASKCALLBACKTCP`
    /// (`ListenSocket.cpp:1428`).
    pub(crate) last_request: std::time::Instant,
    /// eMule m_bAddNextConnect: Low-ID client that scored highest while
    /// disconnected; gets priority slot on reconnect.
    pub(crate) add_next_connect: bool,
    /// eMule m_byEmuleVersion from Hello, for legacy client penalty.
    pub(crate) emule_version: u8,
    /// True if this peer is a friend with an active friend slot.
    pub(crate) is_friend_slot: bool,
    /// Peer's advertised Ed25519 public key from `OP_EMBER_HELLO`.
    /// Snapshotted at queue-insertion time so `score_queue_entry`
    /// can route verified Ember peers through the enhanced
    /// decayed-ratio + reliability + speed scoring path (Phase 3).
    pub(crate) ember_pubkey: Option<[u8; 32]>,
    /// True iff the session that produced this queue entry is a secure-v2
    /// session, whose Noise handshake proved the peer's Ember key. A spoofer
    /// who merely claims a pubkey on the wire lands here as `false` and
    /// falls back to the legacy eMule credit-ratio scoring, so they can't
    /// ride a friend's Ember reputation into the queue. Snapshot at
    /// insertion/update time — re-evaluated each time the peer re-enters
    /// the queue (session-expired, queue-full rotation).
    pub(crate) ember_verified: bool,
    /// Peer's self-reported nickname from Hello (`CT_NAME`), empty when it
    /// advertised none.
    ///
    /// Snapshotted here for the same reason `emule_version` is: the Queue tab
    /// is built from these rows alone, and the session that carried the Hello
    /// is usually long gone by the time anyone looks — a queued peer hangs up
    /// and re-asks. Without it the tab could only show a truncated user hash,
    /// while the Uploading tab beside it showed the name.
    pub(crate) peer_name: String,
    /// Client software and version, as `client_software_from_caps` renders it
    /// for the Uploading tab (`eMule 0.60a`, `Ember`, …).
    pub(crate) client_software: String,
    /// The credit IP (as [`peer_ip_u32`] gives it) of the session that last
    /// bound this row, kept for scoring it once that session is gone — as
    /// eMule's `GetScore` judges a disconnected waiter by the IP it kept. It
    /// was 0, "no address to compare", so a waiter that queued under a
    /// verified peer's cleartext hash and hung up was scored with that peer's
    /// ratio. See [`Self::credit_ip_now`].
    pub(crate) credit_ip: u32,
    /// The Ember feature bits the session that last bound this row advertised,
    /// kept for the push-grant dial, which runs once that session is gone.
    pub(crate) ember_features: u32,
}

impl QueueEntry {
    /// The credit IP this row is scored with: its bound session's, which can
    /// change while it runs (a relayed session proving its hash), else the one
    /// its last session left in [`Self::credit_ip`].
    pub(crate) fn credit_ip_now(&self) -> u32 {
        match self.current_addr {
            Some(addr) => peer_ip_u32(Some(addr)),
            None => self.credit_ip,
        }
    }
}

/// Set the credit IP of the rows `peer_addr`'s session holds, once it changes
/// mid-session, so the rows keep it after the session ends.
fn rebind_queue_credit_ip(queue: &mut [QueueEntry], peer_addr: SocketAddr, credit_ip: u32) {
    for entry in queue.iter_mut().filter(|e| e.current_addr == Some(peer_addr)) {
        entry.credit_ip = credit_ip;
    }
}

/// Classify a peer as HighID for upload-queue dialability (`AddUpNextClient`).
///
/// When Hello reports a real client_id, trust HighID/LowID from that alone —
/// LowIDs almost always advertise a listen `tcp_port` that is not reachable,
/// so a port-based OR would incorrectly mark them dialable. The port heuristic
/// is only used when `client_id == 0` (omitted / unknown).
fn peer_is_high_id_for_queue(hello_caps: &PeerCapabilities, peer_addr: SocketAddr) -> bool {
    if hello_caps.client_id != 0 {
        return hello_caps.is_high_id();
    }
    hello_caps.tcp_port > 0
        && match peer_addr.ip() {
            IpAddr::V4(v4) => !crate::security::is_special_use_v4(v4),
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(|v4| !crate::security::is_special_use_v4(v4))
                .unwrap_or(false),
        }
}

/// eMule's two guards at the top of `SendRankingInfo`
/// (`UploadClient.cpp:561-565`).
///
/// `OP_QUEUERANKING` rides on `OP_EMULEPROT`, so a peer that never proved it
/// speaks the extended protocol has no case for the opcode: eMule returns
/// before building the packet rather than leaving the peer to decide what an
/// unknown extended opcode means. Ember sent it to everyone, which is a packet
/// a plain eDonkey client can only discard or disconnect over — and the
/// session-teardown path already carries a note about peers hanging up on "an
/// unexpected `OP_QUEUERANKING`".
///
/// Rank 0 is the other guard. It is what `GetWaitingPosition` returns for a
/// peer that is *not* on the waiting list, and a receiver reading it as a
/// position would be told it is ahead of everyone.
fn should_send_queue_ranking(hello_caps: &PeerCapabilities, rank: u16) -> bool {
    hello_caps.ext_protocol && rank != 0
}

/// eMule's friend-slot branch of `GetScore` (`UploadClient.cpp:197`):
/// `IsFriend() && GetFriendSlot() && !HasLowID()` returns `0x0FFFFFFF`.
///
/// Ember keeps the first half deliberately wider than eMule's: eMule's friend
/// slot is a manual, exclusive toggle (`RemoveAllFriendSlots()` runs before
/// each grant, so a user has at most one), where every verified friend gets
/// the override here. That is a product decision, not an oversight — friend
/// priority is the point — and it is invisible on the wire either way, since
/// queue scoring is entirely local policy.
///
/// The `!HasLowID()` half is not optional, though, and was missing. The
/// override is `268_435_455`, set high enough to dwarf any credit-ratio
/// differential, so it decides who gets the next free slot outright. Awarding
/// it to a peer we cannot dial parks the head of the queue on someone
/// unreachable: `AddUpNextClient` can only call out to HighID peers, so a
/// LowID friend has to arrive under its own steam anyway, and until it does
/// every peer behind it waits on a slot that will not be taken.
fn friend_slot_takes_priority(
    is_verified_friend: bool,
    hello_caps: &PeerCapabilities,
    peer_addr: SocketAddr,
) -> bool {
    is_verified_friend && peer_is_high_id_for_queue(hello_caps, peer_addr)
}

/// Build a queue entry snapshot from the current session Hello capabilities.
/// `credit_ip` is the session's credit IP (see [`QueueEntry::credit_ip`]).
#[allow(clippy::too_many_arguments)]
fn queue_entry_from_hello(
    identity: QueueIdentity,
    peer_addr: SocketAddr,
    peer_user_hash: [u8; 16],
    file_hash: [u8; 16],
    join_time: std::time::Instant,
    hello_caps: &PeerCapabilities,
    is_friend_slot: bool,
    ember_verified: bool,
    credit_ip: u32,
) -> QueueEntry {
    let is_high_id = peer_is_high_id_for_queue(hello_caps, peer_addr);
    QueueEntry {
        identity,
        current_addr: Some(peer_addr),
        last_ip: Some(peer_addr.ip()),
        udp_port: hello_caps.udp_port,
        tcp_port: hello_caps.tcp_port,
        crypt_options: hello_caps.crypt_options_byte(),
        is_high_id,
        user_hash: peer_user_hash,
        file_hash,
        join_time,
        last_request: std::time::Instant::now(),
        add_next_connect: false,
        emule_version: hello_caps.emule_version_byte,
        is_friend_slot,
        ember_pubkey: hello_caps.ember_pubkey,
        ember_verified,
        peer_name: hello_caps.peer_name.clone(),
        client_software: client_software_from_caps(hello_caps),
        credit_ip,
        ember_features: hello_caps.ember_features,
    }
}

/// `OP_FILEDESC` payload: rating, then the comment as eMule's
/// `WriteLongString(desc, GetUnicodeSupport())` writes it — UTF-8 to a peer
/// that supports Unicode, otherwise its ANSI code page, whose stand-in for a
/// character it cannot represent is `?`; ASCII is the subset every one shares.
fn encode_file_desc(rating: u8, comment: &str, unicode: bool) -> Vec<u8> {
    let bytes: std::borrow::Cow<'_, [u8]> = if unicode {
        comment.as_bytes().into()
    } else {
        comment
            .chars()
            .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
            .collect::<Vec<u8>>()
            .into()
    };
    let mut payload = Vec::with_capacity(5 + bytes.len());
    payload.push(rating);
    payload.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    payload.extend_from_slice(&bytes);
    payload
}

/// A session's parsed `.part.met`: path, tracker, when it was last checked,
/// `part_tracker::verification_epoch()` at parse time, sidecar fingerprint.
type CachedPartTracker = (
    PathBuf,
    super::part_tracker::PartTracker,
    std::time::Instant,
    u64,
    Option<(std::time::SystemTime, u64)>,
);

/// The session's parsed `.part.met` for `path`, re-read only when the cache
/// holds another file or has missed a withdrawn verification, or is older than
/// `refresh` and the sidecar has changed since. `OP_SETREQFILEID` and
/// MultiPacket parsed it afresh on every request, so a peer repeating either
/// had us read and parse the sidecar on the blocking pool at line rate.
async fn refresh_part_tracker<'c>(
    cache: &'c mut Option<CachedPartTracker>,
    path: &std::path::Path,
    size: u64,
    refresh: std::time::Duration,
) -> Option<&'c super::part_tracker::PartTracker> {
    let epoch = super::part_tracker::verification_epoch();
    let previous_fingerprint = match cache.as_ref() {
        Some((p, _, at, e, fingerprint)) if p == path && *e == epoch => {
            (at.elapsed() >= refresh).then_some(*fingerprint)
        }
        _ => Some(None),
    };
    if let Some(previous_fingerprint) = previous_fingerprint {
        let part_path = path.to_path_buf();
        let reparsed = tokio::task::spawn_blocking(move || {
            let fingerprint = super::part_tracker::part_met_fingerprint(&part_path);
            if fingerprint.is_some() && fingerprint == previous_fingerprint {
                return None;
            }
            Some((super::part_tracker::PartTracker::new(size, &part_path), fingerprint))
        })
        .await
        .unwrap_or_else(|e| {
            tracing::warn!("PartTracker load task failed: {e}");
            Some((super::part_tracker::PartTracker::new_empty(size, path), None))
        });
        match reparsed {
            Some((tracker, fingerprint)) => {
                *cache = Some((
                    path.to_path_buf(),
                    tracker,
                    std::time::Instant::now(),
                    epoch,
                    fingerprint,
                ));
            }
            None => {
                if let Some((_, _, at, _, _)) = cache.as_mut() {
                    *at = std::time::Instant::now();
                }
            }
        }
    }
    cache.as_ref().map(|(_, tracker, _, _, _)| tracker)
}

/// Whether "skip compression for video" applies to a file of this name
/// (eMule's `dontcompressavi`).
///
/// Judged from the name the file is shared under, never from the path being
/// read: a download still in progress is served from `Temp/<id>.part`.
fn is_video_file_name(name: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            matches!(
                e.to_ascii_lowercase().as_str(),
                "avi" | "mp4" | "mkv" | "wmv" | "mpg" | "mpeg" | "mov" | "flv" | "webm" | "m4v"
                    | "divx" | "ts" | "vob"
            )
        })
}

/// Whether a file of this name is an archive, which a block of will not
/// compress. eMule sends these with `OP_SENDINGPART` without trying
/// (`CUpDownClient::CreateNextBlockPackage`: zip, cbz, rar, cbr, ace, ogm,
/// tar, tgz, gz, bz2); the newer formats here are as incompressible. The
/// zlib pass would only be thrown away when it comes out no smaller, so
/// skipping it changes nothing on the wire, only what the CPU spends.
fn is_precompressed_file_name(name: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            matches!(
                e.to_ascii_lowercase().as_str(),
                "zip" | "cbz" | "rar" | "cbr" | "ace" | "ogm" | "tar" | "tgz" | "gz" | "bz2"
                    | "7z" | "xz" | "zst"
            )
        })
}

#[derive(Debug)]
struct ResolvedUploadFile {
    /// The name the file is shared under: the download's target name for a
    /// partial, whose `path` is its `.part`.
    name: String,
    path: PathBuf,
    opened: std::fs::File,
    allowed_roots: Vec<String>,
    size: u64,
    aich_hash_hex: String,
    is_partial: bool,
}

pub struct UploadEvent {
    pub transfer_id: String,
    pub kind: UploadEventKind,
}

/// Drop block ranges already delivered this session (exact start/end match).
///
/// eMule `CUpDownClient::AddReqBlock` refuses a request already on
/// `m_BlockRequests_queue` or `m_DoneBlocks_list`. aMule and other
/// non-eMule clients pad every `OP_REQUESTPARTS` with still-queued
/// in-flight blocks so the packet always names three ranges. Without
/// this filter we re-send those blocks and Transferred climbs to 2–3×
/// unique coverage while the parts bar barely moves.
/// Record a served range, dropping the whole set if it reaches
/// [`MAX_SENT_BLOCKS`].
///
/// The set is duplicate-suppression, not correctness state: losing it makes us
/// willing to re-send a range the peer asks for twice, which is what we did
/// before the filter existed. That is the right thing to trade away for a bound
/// — the session-scoped clears cannot be relied on, since a peer can hold a slot
/// indefinitely when no one else is queued.
fn remember_sent_block(sent: &mut HashSet<(u64, u64)>, start: u64, end: u64) {
    if sent.len() >= MAX_SENT_BLOCKS {
        debug!("Served-range set hit its ceiling; clearing duplicate suppression");
        sent.clear();
    }
    sent.insert((start, end));
}

fn filter_already_sent_ranges(
    offsets: Vec<(u64, u64)>,
    sent: &HashSet<(u64, u64)>,
) -> Vec<(u64, u64)> {
    if sent.is_empty() {
        return offsets;
    }
    offsets.into_iter().filter(|r| !sent.contains(r)).collect()
}

/// Whether this `OP_REQUESTPARTS` should reset `SLOT_IDLE_TIMEOUT`.
///
/// Bytes on the wire are always activity. Ranges we skipped because they
/// were already delivered this session (aMule padding in-flight blocks so
/// every packet names three ranges) also count: the peer is still in the
/// session. EOF / zero-length / unservable garbage must not (eMule Plus
/// 1.2.5 used to pin the slot forever by re-asking ranges we filter out).
///
/// Padding only counts while real bytes are still recent. A peer that pads a
/// full pipeline is by definition being served continuously, so
/// `since_last_credit` stays near zero; one that has stopped taking data and
/// only re-asks for ranges it already has looks identical to the pin-forever
/// case, and used to hold the slot until `SESSIONMAXTIME_SECS` — an hour, and
/// only then if anyone was queued behind it.
fn requestparts_resets_idle(
    credited_bytes: u64,
    skipped_already_sent: usize,
    since_last_credit: std::time::Duration,
) -> bool {
    credited_bytes > 0
        || (skipped_already_sent > 0 && since_last_credit < PADDING_KEEPALIVE_WINDOW)
}

/// Unique bytes delivered this session from the per-part served tally
/// (re-requests do not inflate past each part's size).
fn unique_served_bytes(served: &[u64], total_size: u64) -> u64 {
    if total_size == 0 || served.is_empty() {
        return 0;
    }
    let part_count = total_size.div_ceil(PARTSIZE).max(1) as usize;
    let mut sum = 0u64;
    for (i, &s) in served.iter().take(part_count).enumerate() {
        let part_size = if i + 1 < part_count {
            PARTSIZE
        } else {
            total_size.saturating_sub((part_count as u64 - 1) * PARTSIZE)
        };
        sum = sum.saturating_add(s.min(part_size));
    }
    sum
}

/// Progress tick for the upload row: session wire bytes (`uploaded`) plus
/// unique per-part coverage so the UI percentage tracks how much of the
/// file this peer has uniquely received, not re-requested wire bytes.
fn upload_progress_kind(
    uploaded: u64,
    uploaded_wire: u64,
    total_size: u64,
    served: &[u64],
    peer_part_status: Option<String>,
) -> UploadEventKind {
    let (part_status, part_count) = build_up_part_status(served, total_size);
    UploadEventKind::Progress {
        uploaded,
        uploaded_wire,
        unique_uploaded: unique_served_bytes(served, total_size),
        total: total_size,
        part_status,
        part_count,
        part_fill: build_up_part_fill(served, total_size),
        peer_part_status,
    }
}

/// Terminal upload kind for a session that moved at least one byte.
/// Statistics "Completed Uploads" only increments when unique coverage
/// reached the full file (not cumulative wire bytes, which re-requests inflate).
fn upload_session_completed(unique_uploaded: u64, total_size: u64) -> UploadEventKind {
    UploadEventKind::Completed {
        full_file: total_size > 0 && unique_uploaded >= total_size,
    }
}

/// The `Failed` text of a slot ended because its file could not be served,
/// whether the peer named one we lack or ours stopped resolving. Neutral for
/// the peer's reputation (`bans::is_neutral_upload_failure`).
const UNSERVABLE_FILE_SLOT_END: &str = "Peer asked for a file it cannot be served";

/// A session's per-slot tally, borrowed for [`end_upload_slot`].
struct SlotTally<'a> {
    uploaded: &'a mut u64,
    uploaded_wire: &'a mut u64,
    slot_payload: &'a mut u64,
    served_bytes_per_part: &'a mut Vec<u64>,
    served_coverage: &'a mut Vec<(u64, u64)>,
    sent_blocks: &'a mut HashSet<(u64, u64)>,
}

/// End the upload slot a session holds without ending the session: give up
/// the slot, and the friend slot with it, and zero the tally so the next turn
/// starts from nothing. Returns the final event for the slot's upload row —
/// once, since the row is taken with it. `nothing_sent` is the `Failed` text
/// when the slot moved no bytes.
fn end_upload_slot(
    slot_guard: &mut UploadSlotGuard,
    friend_slot_claim: &FriendSlotClaim,
    transfer_id: &mut Option<String>,
    tally: SlotTally<'_>,
    total_size: u64,
    nothing_sent: &str,
) -> Option<UploadEvent> {
    let event = transfer_id.take().map(|transfer_id| UploadEvent {
        transfer_id,
        kind: if *tally.uploaded > 0 {
            upload_session_completed(
                unique_served_bytes(tally.served_bytes_per_part, total_size),
                total_size,
            )
        } else {
            UploadEventKind::Failed {
                error: nothing_sent.to_string(),
            }
        },
    });
    slot_guard.deactivate();
    friend_slot_claim.release();
    *tally.uploaded = 0;
    *tally.uploaded_wire = 0;
    *tally.slot_payload = 0;
    tally.served_bytes_per_part.clear();
    tally.served_coverage.clear();
    tally.sent_blocks.clear();
    event
}

pub enum UploadEventKind {
    Started {
        file_name: String,
        file_hash: String,
        total_size: u64,
        peer_addr: String,
        peer_name: String,
        client_software: String,
        country_code: Option<String>,
        user_hash: Option<String>,
        /// Seconds this peer spent in the upload queue before the slot was
        /// granted (eMule "Waited" column). Surfaced as `Transfer.wait_time`.
        wait_seconds: u64,
        /// Ember identity when this peer completed `OP_EMBER_HELLO`. Friends
        /// are keyed by this, not the eD2K `user_hash`.
        ember_hash: Option<String>,
    },
    /// Fills Ember identity on an upload row that started before
    /// `OP_EMBER_HELLO`. Classic Ember file sockets learn the hash in the
    /// dispatcher, after [`Started`] may already have been emitted.
    Identity {
        ember_hash: Option<String>,
        client_software: String,
        peer_name: String,
    },
    Progress {
        /// Payload bytes this session has delivered: what the peer is credited
        /// for and what the all-time statistics count. On the compressed path
        /// this exceeds what was actually sent.
        uploaded: u64,
        /// File data written to the socket, compressed where it was sent so.
        /// The limiter is charged this plus each frame's headers, so it is the
        /// figure to compare against the configured cap or add up against the
        /// status-bar total. See issue 115.
        uploaded_wire: u64,
        /// Unique per-part coverage this session (`unique_served_bytes`).
        /// Drives the row's progress % and `completed_size`; `uploaded` is
        /// cumulative wire bytes and can exceed `total`.
        unique_uploaded: u64,
        total: u64,
        /// eMule-style served-parts bitmap and total part count, driving
        /// the chunked "Up Status" bar. See
        /// [`crate::types::Transfer::up_part_status`].
        part_status: Option<String>,
        part_count: Option<u32>,
        /// How much of each part has gone out, one byte per part. See
        /// [`crate::types::Transfer::up_part_fill`].
        part_fill: Option<String>,
        /// Hex bitmap of parts the downloader advertised it already has at
        /// request time (eMule `m_abyUpPartStatus`), shading the parts bar
        /// dark. Shares [`part_count`]. See
        /// [`crate::types::Transfer::up_peer_part_status`].
        peer_part_status: Option<String>,
    },
    /// Session ended after sending data (or after a full-file serve).
    /// `full_file` is true only when this peer received the entire file from
    /// us in this session — that alone increments Statistics "Completed
    /// Uploads", matching hash-verified download completion. Partial
    /// sessions still dismiss the transfer row and credit byte totals.
    Completed {
        full_file: bool,
    },
    Failed {
        error: String,
    },
    /// Per-file upload discovery stats (Library requests / accepted columns, known.met).
    ShareInterest {
        file_hash: String,
        inc_requests: u32,
        inc_accepted: u32,
    },
    /// An ed2k client asked for our shared-file list ("View Files"), either
    /// flat or as the directory list stock eMule sends. `allowed` is whether
    /// we answered it or sent the denial (`allow_shared_files_browse`). Sent
    /// once per list request, not per folder the peer then opens.
    SharesBrowsed {
        peer_addr: std::net::SocketAddr,
        /// The nickname the client announced in its hello; may be empty.
        peer_name: String,
        client_software: String,
        allowed: bool,
    },
    /// Sources discovered via Ember Peer Exchange from an incoming Ember peer.
    EmberSources {
        entries: Vec<([u8; 16], Vec<(std::net::Ipv4Addr, u16, u16, u8)>)>,
        aich_roots: Vec<([u8; 16], [u8; 20])>,
        ember_peers: Vec<(std::net::Ipv4Addr, u16)>,
        relay_attestations: Vec<crate::network::ember::RelayAttestation>,
        /// Ember identity of the peer that sent this exchange, when its HELLO
        /// bound one. See the matching field on `DownloadEvent::EmberSources`.
        from_ember_hash: Option<[u8; 16]>,
    },
    /// An Ember peer was detected (for peer discovery mesh bootstrap).
    ///
    /// `udp_port` is the peer's advertised eMule UDP port, or 0 when it never
    /// advertised one. Ember's Noise transport rides the UDP socket, so that —
    /// not `tcp_port` — is the address the DHT bridge can dial.
    EmberPeerDiscovered {
        ip: std::net::Ipv4Addr,
        tcp_port: u16,
        udp_port: u16,
    },
    /// Incoming friend request from an Ember peer. `verified` is true iff
    /// the request arrived on a secure-v2 session, whose handshake proved
    /// the peer's key (see `friends::process_inbound_friend_request`).
    EmberFriendRequest {
        ember_hash: [u8; 16],
        pubkey: Option<[u8; 32]>,
        nickname: String,
        peer_ip: String,
        peer_port: u16,
        verified: bool,
    },
    /// The peer is withdrawing a friend request it sent us and we have not
    /// answered. Only ever clears a queued request — never a friendship — so an
    /// accept that beat it to the punch simply makes this a no-op.
    EmberFriendRetract {
        ember_hash: [u8; 16],
    },
    /// The peer is refusing a friend request we sent them. Only ever clears a
    /// one-sided `friends` row we have not had accepted — never a friendship —
    /// so an accept that beat it to the punch makes this a no-op.
    EmberFriendDecline {
        ember_hash: [u8; 16],
    },
    /// The peer removed us from their friends. Only ever makes our side of
    /// the friendship one-sided; it removes no one.
    EmberFriendRemoved {
        ember_hash: [u8; 16],
    },
    /// The feature word a friend's session announced.
    EmberFriendFeatures {
        ember_hash: [u8; 16],
        features: u32,
    },
    /// The friend changed the text of a message they sent us.
    EmberChatEdit {
        ember_hash: [u8; 16],
        target: [u8; 16],
        text: String,
    },
    /// The friend's reaction to one of our messages, or 0 withdrawn.
    EmberChatReaction {
        ember_hash: [u8; 16],
        target: [u8; 16],
        reaction: u8,
    },
    /// An Ember friend was seen on an incoming connection (EmuleInfo exchange completed).
    /// `ip` is `None` for a relayed session, which has no address of the friend's.
    FriendSeen {
        ember_hash: [u8; 16],
        ip: Option<std::net::IpAddr>,
        port: u16,
    },
    /// Incoming Ember chat message from a peer.
    EmberChatMessage {
        ember_hash: [u8; 16],
        message: String,
        /// What the frame ahead of it said: an `EMBER_EXT_CHAT_META`, or an
        /// `EMBER_EXT_CHAT_ID` (an id alone) from a friend that also left it
        /// in the chat mailbox.
        meta: Option<crate::network::ember::crypto::ChatMeta>,
    },
    /// Whether the friend collects chat left in the rendezvous chat mailbox.
    EmberChatMailboxAware {
        ember_hash: [u8; 16],
        collects: bool,
    },
    /// Friend is composing (or just stopped) in our 1:1 chat. Live only.
    EmberChatTyping {
        ember_hash: [u8; 16],
        typing: bool,
    },
    /// Friend set the status they show while connected.
    EmberFriendStatus {
        ember_hash: [u8; 16],
        status: crate::types::FriendStatus,
    },
    /// Friend has read our chat up through the message with this body hash,
    /// and this message id when their Ember sent one.
    EmberChatRead {
        ember_hash: [u8; 16],
        body_hash: [u8; 16],
        msg_id: Option<[u8; 16]>,
    },
    /// Friend's disappearing-message timer for something they just sent us.
    EmberChatExpire {
        ember_hash: [u8; 16],
        target: crate::network::ember::crypto::ChatExpireTarget,
        ttl_secs: u32,
    },
    /// Incoming Ember browse request from a friend.
    EmberBrowseRequest {
        ember_hash: [u8; 16],
        session_id: u64,
        reply_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        supports_ebr1: bool,
        /// The session has sent `EMBER_EXT_BROWSE_SCOPE_AWARE`, so it will
        /// honour friends-only markings. Without it, none are listed.
        supports_scope: bool,
        /// An `EBR2` request's filter, applied before the answer's caps.
        filter: Option<super::multi_source::BrowseFilter>,
        /// The session announced `EMBER_FEATURE_BROWSE_DETAILS`, so the
        /// answer may carry its details section.
        supports_details: bool,
    },
    /// Incoming Ember browse response from a friend (outbound session).
    /// Each entry is `(ed2k_hash_hex, size, name, optional_aich_hash_hex, optional_ember_hex)`.
    EmberBrowseResponse {
        ember_hash: [u8; 16],
        session_id: u64,
        entries: Vec<(String, u64, String, Option<String>, Option<String>)>,
        /// One per entry when the answer carried a details section, else none.
        details: Vec<super::multi_source::BrowseDetail>,
    },
    /// A friend's `EMBER_EXT_BROWSE_SCOPE`: the friends-only hashes of the
    /// browse answer that follows on `session_id`. `body` is still encoded.
    EmberBrowseScope {
        ember_hash: [u8; 16],
        session_id: u64,
        body: Vec<u8>,
    },
    /// A friend's `EMBER_EXT_BROWSE_SUMMARY` for the browse answer that
    /// follows on `session_id`. `body` is still encoded.
    EmberBrowseSummary {
        ember_hash: [u8; 16],
        session_id: u64,
        body: Vec<u8>,
    },
    /// An on-demand browse dial established a new friend session. The network
    /// loop binds the opaque session ID to the queued request before sending
    /// the wire packet, so a reply from a retired session can never complete
    /// this request.
    EmberBrowseSessionReady {
        ember_hash: [u8; 16],
        request_id: String,
        session_id: u64,
        tx: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    /// The matching on-demand browse dial failed. Routed through the network
    /// loop to remove its placeholder request atomically with replying.
    EmberBrowseSessionFailed {
        ember_hash: [u8; 16],
        request_id: String,
        error: String,
        tx: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    /// A friend asked us to connect back so they can download `request.file_hash`
    /// from us (`OP_EMBER_XFER_REQ`). The friend-layer analogue of an inbound
    /// eD2K `OP_CALLBACKREQUESTED`, except the ask arrives over the
    /// already-authenticated friend session instead of via a server.
    EmberTransferRequest {
        ember_hash: [u8; 16],
        request: super::messages::EmberXferRequest,
        /// The friend session this arrived on, for the `OP_EMBER_XFER_ACK`.
        reply_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        /// The address the friend session is actually connected to. The
        /// connect-back dials *this* IP with the requested port, never an IP
        /// from the request payload — otherwise a friend could aim our dialer
        /// at an arbitrary third-party host.
        peer_addr: SocketAddr,
    },
    /// A friend answered our `OP_EMBER_XFER_REQ`. `nonce` is matched against
    /// the outstanding request before `status` is acted on.
    EmberTransferAck {
        ember_hash: [u8; 16],
        status: u8,
        nonce: [u8; 16],
    },
    /// A friend forwarded the relay attestations it knows about. Lets a pair
    /// with no swarm in common populate their brokers, which is otherwise
    /// impossible: attestations only ever arrive on EPX exchanges for files
    /// you are already trading, so an isolated pair starves.
    EmberRelayOffer {
        ember_hash: [u8; 16],
        attestations: Vec<crate::network::ember::RelayAttestation>,
    },
    /// A friend is asking for our Ember DHT contacts, so it can join the
    /// overlay through a session that already works rather than through a
    /// bridge `PING` its address may never allow. `target` is the asker's own
    /// node ID when it sent one, which only decides *which* of our contacts
    /// are closest and is therefore safe to take on its word.
    EmberDhtContactRequest {
        ember_hash: [u8; 16],
        target: Option<[u8; 16]>,
        /// The friend session this arrived on, so the answer goes back down the
        /// same socket rather than to whatever holds that hash's slot by the
        /// time the network loop gets here.
        reply_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    },
    /// A friend answered with its contacts. Carried as the raw wire list and
    /// decoded in the network loop, which owns the routing table that has to
    /// judge them — they are unverified leads, exactly like DHT gossip, and go
    /// through the same admission and probe path.
    EmberDhtContacts {
        ember_hash: [u8; 16],
        contacts: Vec<u8>,
    },
    /// A friend is `PING`ing our Ember UDP socket and asks us to `PING` its
    /// own (`EMBER_EXT_DHT_MEET`). Only raised for a direct session: the
    /// `PING` goes to `peer_ip`, the address that session is connected from,
    /// with the port the friend claimed, never to an address it named.
    EmberDhtMeet {
        ember_hash: [u8; 16],
        peer_ip: std::net::Ipv4Addr,
        udp_port: u16,
        /// This is the answer to a meet we asked for, so it is not answered.
        answer: bool,
        /// The friend's Noise static key, from a build that sends it, so the
        /// `PING` can be IK.
        noise_pub: Option<[u8; 32]>,
        /// The friend session this arrived on, for our own answer.
        reply_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    },
    /// A friend is offering to send us a file. Surfaced to the UI for an
    /// explicit accept — we never start a download because a peer asked us to.
    EmberFileOffer {
        ember_hash: [u8; 16],
        offer: super::messages::EmberFileOffer,
        /// The friend session this arrived on, for the offer ack.
        reply_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    },
    /// A friend is offering us a file in chat (`EMBER_EXT_ATTACH_OFFER`).
    ///
    /// Signalling only. Whether to take it is the network loop's decision —
    /// under the user's auto-accept ceiling it is fetched without asking, above
    /// it the user is asked — and the bytes come over QUIC, never this session.
    EmberAttachOffer {
        ember_hash: [u8; 16],
        offer: crate::network::ember::attach::AttachOffer,
        /// Where the friend session is connected. The recipient dials the
        /// sender's QUIC endpoint at this IP and the port the offer named, so a
        /// friend can steer the dial's port but not which host it goes to.
        /// `None` for a relayed session, which has no direct address to dial.
        peer_addr: Option<std::net::SocketAddr>,
    },
    /// A friend answered an attachment we offered them.
    EmberAttachReply {
        ember_hash: [u8; 16],
        xfer_id: [u8; 16],
        reply: crate::network::ember::attach::AttachReply,
        /// The recipient's public QUIC port, on an accept that sent one. With
        /// `peer_addr` it is what the sender punches toward.
        quic_port: Option<u16>,
        peer_addr: Option<std::net::SocketAddr>,
    },
    /// A friend gave up on an attachment in either direction.
    EmberAttachCancel {
        ember_hash: [u8; 16],
        xfer_id: [u8; 16],
        reason: crate::network::ember::attach::AttachCancel,
    },
    /// `EMBER_EXT_ATTACH_WAITS` from a friend. `None` for the empty form: a
    /// session came up, or the friend let go of offers it held, and wants to
    /// hear again which of its offers we keep. Otherwise the offer a note
    /// names: theirs we offered and they keep, or ours they offered and say
    /// they hold.
    EmberAttachHeld {
        ember_hash: [u8; 16],
        xfer_id: Option<[u8; 16]>,
    },
    /// A friend answered a file offer we sent them.
    EmberFileOfferAck {
        ember_hash: [u8; 16],
        status: u8,
        file_hash: [u8; 16],
    },
    EmberFriendDisconnected {
        ember_hash: [u8; 16],
        session_id: u64,
    },
    /// A secure session with a friend ended that never held the
    /// `ember_sessions` slot: a duplicate kept beside a fresh one, as each end
    /// of a crossed pair of dials holds. Unlike `EmberFriendDisconnected` it
    /// says nothing about whether the friend is online, and nothing dials
    /// them again; only the chat attachment holds that may have been agreed
    /// over it are let go (`chat_attach::on_session_ended`). It is not moved
    /// into the slot when the owner ends first: that end's reconnect claims
    /// it.
    EmberFriendSessionEnded {
        ember_hash: [u8; 16],
        session_id: u64,
    },
    /// A friend session was just established from the *outbound* dial side
    /// (`friend_connect::run_friend_session_over_transport`, the single
    /// choke point every `connect_friend_with_fallback` /
    /// `open_and_run_friend_session` caller funnels through). Inbound
    /// sessions and message/request activity already flip a friend online
    /// via `FriendSeen` / `EmberChatMessage` / `EmberBrowseResponse` /
    /// `EmberFriendRequest` — but a purely outbound session that hasn't
    /// exchanged any application traffic yet had no event that updated
    /// `state.online_friends`, only a UI-only `ember:friend-online` emit at
    /// each call site. That left the backend's own bookkeeping (which
    /// `GetOnlineFriends` and the auto-retry/dedup skip-checks read)
    /// silently stale for outbound-only sessions until *something* else
    /// happened to touch `online_friends` for that friend.
    EmberFriendConnected {
        ember_hash: [u8; 16],
        /// Peer's eD2K user hash from the session Hello (may be zero if
        /// unavailable). Used to bind Ember identity → download sources.
        peer_user_hash: [u8; 16],
        /// Dialable IPv4 for file-transfer reconnect (Hello listen port
        /// preferred over the ephemeral connection port).
        ip: std::net::Ipv4Addr,
        port: u16,
    },
    /// Fresh friend endpoint from rendezvous (before/without a full
    /// session). Used to relocate download sources when we already know
    /// the peer's eD2K user_hash from a prior HELLO binding.
    FriendEndpointDiscovered {
        ember_hash: [u8; 16],
        ip: std::net::Ipv4Addr,
        port: u16,
    },
    /// Outbound friend-search lookup failed *before* a session was
    /// ever established (rendezvous returned None / Err, or the
    /// initial dial failed). Used purely as an internal signal from
    /// `spawn_rendezvous_friend_lookup` and the chat / browse
    /// auto-connect spawns back into the network task so the
    /// `outbound_session_tasks` slot can be cleared without the
    /// side-effects of `EmberFriendDisconnected` — that variant
    /// fires `ember:friend-offline` + `ember:browse-error` and
    /// schedules a backoff-gated reconnect, all of which would be
    /// wrong for a peer that was never online from our point of
    /// view in the first place. The user-facing
    /// `ember:friend-search-failed` event is emitted by the spawn
    /// itself (with a finer-grained reason); this kind is
    /// state-mutation only and never reaches the UI.
    EmberFriendSearchFailed {
        ember_hash: [u8; 16],
        /// The `outbound_session_tasks` reservation this attempt was spawned
        /// under. A slower attempt finishing after a newer one reserved the
        /// slot must not release that one; `None` releases unconditionally.
        reserved_at: Option<std::time::Instant>,
    },
    /// The punch registration for a friend transfer they accepted could not
    /// be published, so the punch can never happen. Sent from the spawned
    /// registration back into the network task, which releases the source as
    /// a decline does. State-mutation only; never reaches the UI.
    FriendTransferPunchFailed {
        friend: [u8; 16],
        nonce: [u8; 16],
    },
    /// The upload listener auto-banned an IP (eMule-style
    /// AddRequestCount: a peer re-requesting the same file far too
    /// frequently). Routed back to the network task so the ban lands in
    /// the canonical `state.banned_ips` set — which is enforced on the
    /// UDP and download paths and is the set every `*shared =
    /// state.banned_ips.clone()` resync rebuilds from. Writing only to
    /// the shared upload set (as this path used to) left the ban
    /// invisible to those paths and made it vulnerable to being clobbered
    /// by the next resync. The network task also persists it.
    PeerAutoBanned {
        ip: std::net::Ipv4Addr,
        reason: String,
        /// When set, the IP is also recorded against this peer's DB record
        /// so a later manual `unban_peer` clears it (ban/unban symmetry).
        /// `None` for anonymous abuse auto-bans (AddRequestCount etc.), which
        /// have no manual unban path and instead self-heal on eMule's
        /// `CLIENTBANTIME` — see `AUTO_BAN_TTL_BEHAVIOUR_SECS`.
        user_hash: Option<[u8; 16]>,
    },
}

/// Handles incoming TCP connections from other peers requesting file uploads.
/// This is the peer-to-peer upload listener, NOT an eMule server connection.
struct UploadHandler {
    local_index: Arc<RwLock<LocalIndex>>,
    transfer_manager: Arc<RwLock<TransferManager>>,
    bandwidth_limiter: Arc<BandwidthLimiter>,
    shared_folders: Arc<RwLock<Vec<String>>>,
    download_folders: crate::storage::part_folders::SharedDownloadFolders,
    user_hash: [u8; 16],
    /// Live nickname — Settings can change it without restarting the
    /// upload listener. Read on every Hello / EmuleInfo build.
    nickname: Arc<tokio::sync::RwLock<String>>,
    /// Live-toggleable obfuscation preference. The Settings page can
    /// flip this at runtime; we read it on every Hello / EmuleInfo
    /// build so inbound and outbound advertise the same value as the
    /// rest of the network stack — without this the listener would be
    /// stuck on whatever value was active at process start.
    obfuscation_enabled: Arc<std::sync::atomic::AtomicBool>,
    /// Local bind port (process-lifetime).
    tcp_port: u16,
    /// Port advertised in Hello / shared-files answers. May differ from
    /// `tcp_port` when STUN discovers a remapped public TCP port.
    advertise_tcp_port: Arc<std::sync::atomic::AtomicU16>,
    udp_port: u16,
    advertise_udp_port: Arc<std::sync::atomic::AtomicU16>,
    active_count: Arc<std::sync::atomic::AtomicUsize>,
    max_concurrent_uploads: Arc<std::sync::atomic::AtomicUsize>,
    upload_event_tx: tokio::sync::mpsc::Sender<UploadEvent>,
    upload_queue: Arc<tokio::sync::Mutex<Vec<QueueEntry>>>,
    ip_connection_counts:
        Arc<parking_lot::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
    source_manager: Arc<RwLock<SourceManager>>,
    comment_manager: Arc<RwLock<CommentManager>>,
    credit_manager: Arc<RwLock<CreditManager>>,
    /// Active port test waiters (IP -> Sender)
    active_port_tests: Arc<tokio::sync::Mutex<HashMap<IpAddr, tokio::sync::mpsc::Sender<()>>>>,
    /// User hashes expected as incoming buddy connections
    pending_buddy_hashes: PendingBuddySet,
    /// Channel to send recognized buddy connections back to the network task
    buddy_conn_tx: tokio::sync::mpsc::Sender<BuddyConnectionParts>,
    /// Shared buddy info for Hello tags
    shared_buddy_info: SharedBuddyInfo,
    /// GeoIP reader for country lookups
    geoip: crate::geoip::GeoIpReader,
    /// Current ed2k server for Hello callback metadata
    shared_server_addr: Arc<RwLock<Option<SocketAddr>>>,
    /// Shared IP filter snapshot for blocking incoming connections
    shared_ip_filter: SharedIpFilter,
    /// Shared banned IPs set for rejecting banned peers on TCP
    banned_ips: SharedBannedIps,
    /// Shared banned user hashes for upload-only enforcement after Hello
    banned_hashes: SharedBannedHashes,
    /// known.met friends-only hashes (see [`SharedFriendsOnlyHashes`]).
    friends_only_hashes: SharedFriendsOnlyHashes,
    /// known.met records, for answering hashsets (see [`SharedKnownRecords`]).
    known_records: SharedKnownRecords,
    /// Anti-leech client-software pattern filter. Checked once per session
    /// after Hello/EmuleInfo, before any slot is granted or queue position
    /// is held. Hot-reloadable from disk via the Settings UI.
    antileech: crate::security::antileech::SharedAntiLeechFilter,
    /// Apply IP filter to incoming TCP connections (when false, only
    /// outbound is filtered). Live-toggleable; checked once per accept.
    filter_incoming_connections: Arc<std::sync::atomic::AtomicBool>,
    /// Answer vanilla `OP_ASKSHAREDFILES` ("View Files") requests from any
    /// ed2k-compatible peer with our real shared-file list. Live-toggleable
    /// from the Settings page; read on every inbound request rather than
    /// snapshotted at session start, so a mid-session toggle takes effect
    /// immediately. Off by default — see `AppSettings::allow_shared_files_browse`.
    share_browsing_enabled: Arc<std::sync::atomic::AtomicBool>,
    /// IPs we probed with FirewalledReq -- connect-back proves TCP is open
    firewall_probe_ips: FirewallProbeSet,
    /// Shared atomic: set to false when TCP is proven open
    firewalled_shared: Arc<std::sync::atomic::AtomicBool>,
    /// Set true on a KAD firewall-probe connect-back so the network loop can
    /// promote `tcp_status` without treating UPnP clears as proof.
    tcp_connect_back_shared: Arc<std::sync::atomic::AtomicBool>,
    /// Our current external IPv4 as a HighID-format little-endian u32, or
    /// `0` when we don't yet have a trusted public IP. The address peers see
    /// us at, for checking SecIdent signatures made over it; never the ID a
    /// Hello advertises, which is `hello_client_id()`. Kept in sync with
    /// `NetworkState::external_ip` via `set_external_ip`.
    external_ip_shared: Arc<std::sync::atomic::AtomicU32>,
    /// IPs expected as incoming KAD callback connections (source -> file_hash)
    pending_kad_callbacks: PendingKadCallbacks,
    /// Channel to forward recognized KAD callback connections to network task
    kad_callback_tx: tokio::sync::mpsc::Sender<KadCallbackParts>,
    /// Channel to request a KADEMLIA2_FIREWALLUDP response via the main UDP socket
    udp_fw_check_tx: tokio::sync::mpsc::Sender<UdpFirewallCheckRequest>,
    /// eMule-style abuse tracking: per-IP request counts for auto-ban
    abuse_tracker: Arc<tokio::sync::Mutex<AbuseTracker>>,
    /// In-memory AICH hash cache: file_hash_hex -> (AICHRecoveryHashSet, last_access)
    aich_cache: Arc<tokio::sync::Mutex<AichCache>>,
    /// In-memory MD4 part-hash cache for `OP_HASHSETREQ`: file_hash_hex ->
    /// (part hashes, last_access). See [`PartHashCache`].
    part_hash_cache: Arc<tokio::sync::Mutex<PartHashCache>>,
    /// Whole-file hash computations running now, across every peer. See
    /// [`MAX_CONCURRENT_UNCACHED_HASH_JOBS`].
    uncached_hash_jobs: Arc<tokio::sync::Semaphore>,
    /// Partial-file hashset answers read from `.part.met` running now. See
    /// [`MAX_CONCURRENT_PART_MET_HASH_JOBS`].
    part_met_hash_jobs: Arc<tokio::sync::Semaphore>,
    /// Our Ember identity hash, sent in EmuleInfo for friend identification
    ember_hash: [u8; 16],
    /// Our Ed25519 public key, advertised in `OP_EMBER_HELLO` so peers can
    /// verify our `ember_hash` is cryptographically bound to a key we
    /// actually control (`verify_ember_hash_binding`). Always the raw
    /// 32-byte little-endian public-key encoding, derived deterministically
    /// from `ed25519_secret_key` at identity-load time.
    ed25519_public_key: [u8; 32],
    /// Our Ed25519 secret key: the secure-v2 handshake, key-link proofs
    /// (`super::key_link`) and friend chat encryption all use it. Never
    /// serialized to the wire or to disk from here.
    ed25519_secret_key: [u8; 32],
    /// Live friend user-hash set for friend-slot priority boost
    friend_hashes: Arc<RwLock<std::collections::HashSet<[u8; 16]>>>,
    /// Subset of `friend_hashes` that added us back. Gates access to private
    /// content: friend browse answers and serving friends-only files. A
    /// one-sided add still earns slot priority but never reaches these.
    mutual_friend_hashes: Arc<RwLock<std::collections::HashSet<[u8; 16]>>>,
    /// Pre-built Ember Peer Exchange payload (shared, read-only).
    ember_payload: crate::network::ember::SharedEmberPayload,
    /// Generation counter for `ember_payload`; bumped each time the
    /// background timer rebuilds the shared payload. The per-connection
    /// resend logic compares its last-sent value against this so we only
    /// ship updated EPX over an open upload session when there's
    /// actually new data, not on every periodic check.
    ember_payload_generation: crate::network::ember::EmberPayloadGeneration,
    /// eMule-style per-file request frequency tracker (AddRequestCount)
    file_request_tracker: Arc<tokio::sync::Mutex<FileRequestTracker>>,
    /// Notify queued clients when a slot becomes available (fired by UploadSlotGuard
    /// on deactivate/drop, and by the proactive slot opener timer).
    slot_notify: Arc<tokio::sync::Notify>,
    /// Identities currently holding an upload slot, so one peer cannot occupy
    /// several. See [`UploadSlotGuard::slot_holders`].
    slot_holders: Arc<parking_lot::Mutex<HashSet<QueueIdentity>>>,
    /// Identities currently being dialed for HighID AddUpNextClient push-grants.
    /// Synchronous so [`PushGrantInFlight`] can release an entry from `Drop`.
    push_grant_in_flight: Arc<parking_lot::Mutex<HashSet<QueueIdentity>>>,
    /// Per-identity backoff after a HighID push dial that did not grant.
    push_grant_backoff: Arc<tokio::sync::Mutex<HashMap<QueueIdentity, std::time::Instant>>>,
    /// Count of concurrent outbound HighID push-grant dials.
    push_grant_dials: Arc<std::sync::atomic::AtomicUsize>,
    /// The session holding the one friend slot. See [`FriendSlotClaim`].
    friend_slot_holder: Arc<parking_lot::Mutex<Option<u64>>>,
    /// Per-client source-exchange answer timing. See [`SxAnswerLimiter`].
    sx_answers: Arc<parking_lot::Mutex<SxAnswerLimiter>>,
    /// Per-slot smoothed upload rates for dynamic slot decisions.
    slot_rates: SlotRateRegistry,
    /// Standard-order slot list backing the per-slot uplink apportionment.
    slot_order: Arc<SlotOrder>,
    /// Active Ember friend sessions: ember_hash -> outbound packet sender
    ember_sessions: EmberSessionMap,
    /// Set to true at shutdown; upload handlers check this to reject new file
    /// requests and terminate active sessions.
    halted_for_shutdown: Arc<std::sync::atomic::AtomicBool>,
    /// Lock-free counter the per-connection upload tasks bump on every
    /// inbound `OP_REQUESTSOURCES` and outbound `OP_ANSWERSOURCES`
    /// packet. Ember `OP_EMBER_SOURCEEXCHANGE` is counted on
    /// `epx_overhead`. Drained on the network loop's stats tick into
    /// `OverheadCategory::SourceExchange`.
    sx_overhead: crate::storage::statistics::SharedSxOverheadCounters,
    /// Ember Peer Exchange (`OP_EMBER_SOURCEEXCHANGE`) wire bytes.
    epx_overhead: crate::storage::statistics::SharedSxOverheadCounters,
    /// Grants for chat attachments and room transfers, for a secure stream
    /// that asks for one instead of opening an eD2K session.
    file_stream_serve: Option<crate::network::ember::relay::FileStreamServe>,
}

const MAX_AICH_CACHE_ENTRIES: usize = 50;
const MAX_PART_HASH_CACHE_ENTRIES: usize = 50;

/// Minimum spacing between full shared-file listings served to one connection.
/// A human clicking "View Files" asks once; anything faster is a loop.
const MIN_BROWSE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Directory listings one connection may be served before the stream is treated
/// as a loop.
///
/// `OP_ASKSHAREDFILESDIR` is deliberately not charged to `MIN_BROWSE_INTERVAL`:
/// one browse legitimately sends one of these per shared directory, back to
/// back, so spacing them a minute apart would break the feature. That left it
/// with no bound at all, and it is an independent match arm — a peer can send it
/// in a tight loop having never sent the `OP_ASKSHAREDDIRS` that supposedly
/// throttles it. Each answer walks the index under its read lock (the same lock
/// every scoring and admission path takes) and spends real upload tokens from the
/// shared bucket that feeds part sends. A per-session ceiling keeps the honest
/// burst free while stopping the loop. The directory list itself is capped at
/// the same figure (see [`DirBrowseListing::build`]) and the count restarts
/// with each answered `OP_ASKSHAREDDIRS`, so an honest browse never reaches it.
const MAX_DIR_BROWSE_ANSWERS_PER_SESSION: u32 = 256;

/// `(hash_hex, name, size, extension)`, the shape [`encode_shared_files_answer`] takes.
type BrowseEntry = (String, String, u64, String);

/// One directory browse: the list a peer was sent and the files behind each
/// entry, grouped once when the list is built.
///
/// eMule follows `OP_ASKSHAREDDIRSANS` with one `OP_ASKSHAREDFILESDIR` per
/// entry, back to back. Regrouping the index for each of those made a browse
/// cost folders × files under the index read lock; kept for the burst, each
/// answer is a lookup.
///
/// Keyed by the label exactly as this peer was sent it. A peer without
/// Unicode support was sent the folded form and echoes it back, so it matches
/// directly; a Unicode peer's exact request cannot land on a different folder
/// whose name merely folds onto the same ASCII.
struct DirBrowseListing {
    /// In the order they were advertised.
    labels: Vec<String>,
    groups: HashMap<String, Vec<BrowseEntry>>,
    built: std::time::Instant,
}

impl DirBrowseListing {
    /// How long a listing answers requests before it is rebuilt from the live
    /// index. It only has to outlast the burst that follows the list; bounded
    /// so a folder unshared since stops being browsable on a long-lived
    /// connection.
    const TTL: std::time::Duration = MIN_BROWSE_INTERVAL;

    /// Groups `files` by the label this peer will see, advertising at most
    /// `max_dirs` directories.
    ///
    /// eMule asks for every entry it is sent, so a list longer than
    /// [`MAX_DIR_BROWSE_ANSWERS_PER_SESSION`] would turn an honest browse into
    /// the loop that allowance exists to catch. Folders past the cap are merged
    /// into [`super::messages::OP_OTHER_SHARED_FILES`] rather than dropped, so
    /// their files stay reachable.
    fn build(
        files: Vec<(String, BrowseEntry)>,
        peer_supports_unicode: bool,
        max_dirs: usize,
    ) -> Self {
        let mut labels: Vec<String> = Vec::new();
        let mut groups: HashMap<String, Vec<BrowseEntry>> = HashMap::new();
        for (folder, entry) in files {
            let label = UploadHandler::name_for_peer(
                &UploadHandler::browse_dir_label(&folder),
                peer_supports_unicode,
            );
            match groups.entry(label) {
                std::collections::hash_map::Entry::Occupied(mut e) => e.get_mut().push(entry),
                std::collections::hash_map::Entry::Vacant(e) => {
                    labels.push(e.key().clone());
                    e.insert(vec![entry]);
                }
            }
        }
        if labels.len() > max_dirs {
            let other = super::messages::OP_OTHER_SHARED_FILES.to_string();
            let mut overflow = Vec::new();
            for label in labels.drain(max_dirs.saturating_sub(1)..) {
                if let Some(mut entries) = groups.remove(&label) {
                    overflow.append(&mut entries);
                }
            }
            if !groups.contains_key(&other) {
                labels.push(other.clone());
            }
            groups.entry(other).or_default().extend(overflow);
        }
        Self {
            labels,
            groups,
            built: std::time::Instant::now(),
        }
    }

    fn is_fresh(&self) -> bool {
        self.built.elapsed() < Self::TTL
    }

    /// `OP_ASKSHAREDDIRSANS`: `<count 4>(<string>)[count]`.
    ///
    /// Only directories that actually have something browsable in them.
    /// eMule sends every shared directory including empty ones and says so in
    /// a TODO; there is no reason to copy a listing entry that resolves to
    /// nothing.
    fn encode_dirs(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + self.labels.len() * 24);
        buf.extend_from_slice(&(self.labels.len() as u32).to_le_bytes());
        for label in &self.labels {
            super::messages::write_ed2k_string(&mut buf, label);
        }
        buf
    }

    /// The files behind one advertised label; empty for a name we never sent.
    fn files_in(&self, requested: &str) -> &[BrowseEntry] {
        self.groups.get(requested).map_or(&[], Vec::as_slice)
    }
}

/// Uncached whole-file hash computations one address may trigger per window.
///
/// `OP_HASHSETREQ`, `OP_HASHSETREQUEST2` and `OP_AICHREQUEST` each answer a
/// ~22-byte packet by reading an entire shared file, and they need no upload
/// slot, no queue position and no identity. The memos in front of them hold 50
/// entries each, so a peer that cycles requests across 51 or more shared hashes
/// misses every time — turning a trickle of small packets into continuous
/// full-disk reads and MD4/SHA1 over every shared byte.
///
/// Counted per address in [`AbuseTracker`], not per connection, since a budget
/// a reconnect refills bounds nothing. Scaled by [`MAX_CONNECTIONS_PER_IP`] for
/// the clients that may share an address, as [`MAX_REQUESTS_PER_WINDOW`] is.
/// Answers that read no file — memo hits, known.met hashsets, stored AICH sets
/// — are free and unmetered.
const MAX_UNCACHED_HASH_JOBS: u32 = 4 * MAX_CONNECTIONS_PER_IP as u32;
/// Window over which [`MAX_UNCACHED_HASH_JOBS`] is measured.
const UNCACHED_HASH_WINDOW_SECS: u64 = 300;
/// Uncached whole-file hash computations running at once across every peer.
///
/// The per-address budget does not bound a request flood spread over many
/// addresses; this does, at the disk. A request that finds every job busy for
/// [`UNCACHED_HASH_JOB_WAIT`] goes unanswered without spending its address's
/// budget, as a refusal the peer did nothing to earn.
const MAX_CONCURRENT_UNCACHED_HASH_JOBS: usize = 2;
const UNCACHED_HASH_JOB_WAIT: std::time::Duration = std::time::Duration::from_secs(20);
/// Partial-file hashset answers parsed from `.part.met` at once, across every
/// peer. Kept apart from [`MAX_CONCURRENT_UNCACHED_HASH_JOBS`]: two long
/// whole-file hashes held those places, so a `.part.met` answer — a
/// millisecond parse — stalled the asking session, slot holder included, for
/// the full [`UNCACHED_HASH_JOB_WAIT`] and then went unanswered. Never waited
/// for, for the same reason.
const MAX_CONCURRENT_PART_MET_HASH_JOBS: usize = 4;

/// MD4 part hashes for complete shared files, keyed by ed2k hash hex.
///
/// `OP_HASHSETREQ` / `OP_HASHSETREQUEST2` answer a ~22-byte request by reading
/// the whole file. Uncached, that meant every new downloader of a share cost a
/// full re-read — a popular 20 GB file re-hashed per downloader — and a peer
/// looping the request could pin a CPU core and the disk for as long as it
/// liked, because the handler needs no upload slot, no queue position and no
/// identity, and the abuse tracker only counts connections rather than
/// packets. The AICH computation one opcode away was already memoized exactly
/// like this.
struct PartHashCache {
    entries: HashMap<String, (Vec<[u8; 16]>, std::time::Instant)>,
}

impl PartHashCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, key: &str) -> Option<Vec<[u8; 16]>> {
        let entry = self.entries.get_mut(key)?;
        entry.1 = std::time::Instant::now();
        Some(entry.0.clone())
    }

    fn insert(&mut self, key: String, value: Vec<[u8; 16]>) {
        if self.entries.len() >= MAX_PART_HASH_CACHE_ENTRIES {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, (value, std::time::Instant::now()));
    }
}

struct AichCache {
    entries: HashMap<
        String,
        (
            crate::network::ed2k::aich::AICHRecoveryHashSet,
            std::time::Instant,
        ),
    >,
}

impl AichCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, key: &str) -> Option<crate::network::ed2k::aich::AICHRecoveryHashSet> {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.1 = std::time::Instant::now();
            Some(entry.0.clone())
        } else {
            None
        }
    }

    fn insert(&mut self, key: String, value: crate::network::ed2k::aich::AICHRecoveryHashSet) {
        if self.entries.len() >= MAX_AICH_CACHE_ENTRIES {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(key, (value, std::time::Instant::now()));
    }
}

/// eMule `CUploadQueue::GetTargetClientDataRate` (`UploadQueue.cpp:397-409`):
/// the per-slot rate the uplink is assumed to be able to feed. Three slots or
/// fewer are budgeted 3 KiB/s each; past that it grows 1 KiB/s per slot up to
/// [`UPLOAD_CLIENT_MAXDATARATE`]. `min_datarate` selects eMule's three-quarter
/// variant, which is what its slot-count and apportionment arithmetic divides by.
fn target_client_data_rate(open_slots: usize, min_datarate: bool) -> u64 {
    let full = if open_slots <= 3 {
        3 * 1024
    } else {
        (open_slots as u64 * 1024).min(UPLOAD_CLIENT_MAXDATARATE)
    };
    if min_datarate {
        full * 3 / 4
    } else {
        full
    }
}

/// eMule's `AcceptNewClient` slot arithmetic, plus the part eMule lacks.
///
/// `observed_rate` is the smoothed upload speed and `configured_rate` the
/// effective upload cap (0 = unlimited), both in bytes/s. `slot_rates` is each
/// open slot's smoothed rate, sorted ascending. `max_slots` is the user's fixed
/// maximum, or [`MAX_UP_CLIENTS_ALLOWED`] for Auto.
///
/// eMule bounds the slot count by two terms and refuses at whichever binds
/// first (`UploadQueue.cpp:388`):
///
/// ```text
/// observed throughput / GetTargetClientDataRate(true)   [target * 3/4]
/// configured cap      / GetTargetClientDataRate(false)  [target]
/// ```
///
/// The first divisor is three quarters of the target (`UploadQueue.cpp:408`);
/// the second is waived for an unlimited cap (`UploadQueue.cpp:391`).
///
/// The observed term is self-reinforcing: slow peers mean low throughput, which
/// computes few slots, which keeps throughput low. With a cap set, that left
/// the uplink mostly idle at the four-slot floor. So while the uplink has
/// headroom (under three quarters of the cap) and every open slot is already
/// moving data, one more slot is allowed at a time, up to the cap term. Waiting
/// for every slot to report a rate keeps a burst of arrivals from overshooting
/// before the throughput average has caught up.
///
/// Slots that are slow because the uplink is full should not be diluted
/// further, so the "median slot is starved" brake only applies when there is no
/// headroom (or no cap to measure headroom against). Slow peers on an idle
/// uplink are a reason to open more slots, not fewer.
fn dynamic_slot_target(
    active: usize,
    max_slots: usize,
    observed_rate: u64,
    configured_rate: u64,
    slot_rates: &[u64],
) -> usize {
    let effective_rate = if observed_rate > 0 || active > 0 {
        observed_rate
    } else {
        configured_rate
    };
    if effective_rate == 0 {
        return ADMISSION_FLOOR_SLOTS.min(max_slots);
    }

    let target_per_slot = target_client_data_rate(active, false);
    let min_target = target_client_data_rate(active, true).max(1);
    let from_observed = effective_rate / min_target;
    let from_configured = if configured_rate > 0 {
        configured_rate / target_per_slot
    } else {
        u64::MAX
    };
    let mut computed = from_observed
        .min(from_configured)
        .max(ADMISSION_FLOOR_SLOTS as u64);

    let has_headroom = configured_rate > 0 && observed_rate < configured_rate / 4 * 3;
    if has_headroom && slot_rates.len() >= active {
        computed = computed.max((active as u64 + 1).min(from_configured));
    }

    let computed = (computed.min(usize::MAX as u64) as usize)
        .min(MAX_UP_CLIENTS_ALLOWED)
        .min(max_slots);

    if active >= 2 && slot_rates.len() >= 2 && !has_headroom {
        let median = slot_rates[slot_rates.len() / 2];
        if median < target_per_slot / 2 && computed > active {
            return active;
        }
    }

    computed
}

/// eMule's `(minFragSize, doubleSendSize)` pair for a given uplink rate
/// (`UploadBandwidthThrottler.cpp:437-443`). `allowed_rate` must be a real rate;
/// callers handle "unlimited" before they get here.
fn upload_frag_sizes(allowed_rate: u64) -> (u64, u64) {
    if allowed_rate < UPLOAD_SLOW_RATE_THRESHOLD {
        (UPLOAD_MIN_FRAG_SIZE_SLOW, UPLOAD_MIN_FRAG_SIZE_SLOW)
    } else {
        (UPLOAD_MIN_FRAG_SIZE, UPLOAD_MIN_FRAG_SIZE * 2)
    }
}

/// eMule's `maxSlot` (`UploadBandwidthThrottler.cpp:561-562`): how many slots
/// the uplink can carry at the target per-slot rate, and therefore how many get
/// a share of it in the equal-share pass.
///
/// This is where eMule answers "what if the rate divided by the slot count falls
/// below the per-slot minimum" — it does not thin every slot's share, it feeds
/// fewer slots. The remainder stay open on the trickle and whatever the fed
/// slots leave behind.
fn fully_fed_slot_count(allowed_rate: u64, open_slots: usize) -> usize {
    let target = target_client_data_rate(open_slots, true).max(1);
    open_slots.min((allowed_rate / target) as usize)
}

/// The share of the uplink owed to the slot at `slot_index` in standard order,
/// in bytes per second, or `None` for a slot outside the equal-share pass.
///
/// Index 0 is the oldest slot: eMule appends new slots to the end of
/// `m_StandardOrder_list` (`UploadQueue.cpp:168`) and both the equal-share and
/// leftover passes walk it from the front, so seniority — not fairness — decides
/// who is fed when the uplink cannot cover everyone.
///
/// The shares sum to `allowed_rate`, which is what makes the pacing safe to
/// enforce: nothing is reserved for a slot that does not exist.
fn slot_share_per_sec(allowed_rate: u64, open_slots: usize, slot_index: usize) -> Option<u64> {
    let max_slot = fully_fed_slot_count(allowed_rate, open_slots);
    if slot_index >= max_slot {
        return None;
    }
    Some((allowed_rate / max_slot as u64).max(1))
}

/// eMule `CEMSocket::GetNeededBytes` (`EMSocket.cpp:852-895`): the fewest bytes
/// this slot must put on the wire now to keep its peer from timing out.
///
/// The schedule is per *packet*, not per block — `sizetotal` is the size of the
/// packet currently being written to the socket (`sendblen`, set from
/// `GetRealPacketSize` at `EMSocket.cpp:592`), and the clock restarts each time
/// one finishes (`EMSocket.cpp:677`). So this delivers one packet inside
/// [`TRICKLE_BLOCK_DEADLINE`], and a starved slot's whole allowance is that
/// packet size divided by the deadline.
///
/// Zero means the packet is ahead of schedule and the slot can be left alone —
/// which is what stops the trickle from becoming a second bandwidth allocator
/// running alongside the equal-share pass.
///
/// eMule's 45-second accelerated deadline applies when a control packet is
/// queued behind the block. Ember's session loop answers control packets between
/// blocks rather than queueing them alongside, so there is never one waiting and
/// the deadline is always the full 90 seconds.
fn trickle_needed_bytes(
    bytes_left: u64,
    bytes_total: u64,
    since_packet_start: std::time::Duration,
    since_last_send: std::time::Duration,
) -> u64 {
    if bytes_left == 0 || bytes_total == 0 {
        return 0;
    }
    let total_ms = TRICKLE_BLOCK_DEADLINE.as_millis();
    let elapsed_ms = since_packet_start.as_millis();
    if elapsed_ms >= total_ms {
        return bytes_left;
    }
    let left_ms = total_ms - elapsed_ms;
    if left_ms * u128::from(bytes_total) >= total_ms * u128::from(bytes_left) {
        return u64::from(since_last_send >= TRICKLE_KEEPALIVE_AFTER);
    }
    let decval = (left_ms * u128::from(bytes_total) / total_ms) as u64;
    if decval == 0 {
        return bytes_left;
    }
    if decval < bytes_left {
        // Round up, as eMule does.
        bytes_left - decval + 1
    } else {
        1
    }
}

/// Standard-order registry of the slots currently serving file data.
///
/// eMule's throttler owns one such list and walks it from a single thread;
/// Ember's slots are independent tasks, so the list is shared and each task
/// looks up its own position to work out what it is owed. Registration happens
/// at slot grant and release at slot drop, both inside [`UploadSlotGuard`], so
/// the order tracks `active_count` exactly.
#[derive(Default)]
struct SlotOrder {
    inner: parking_lot::Mutex<SlotOrderState>,
}

#[derive(Default)]
struct SlotOrderState {
    /// Slot sequence numbers, oldest first.
    order: Vec<u64>,
    next_seq: u64,
}

impl SlotOrder {
    fn register(&self) -> u64 {
        let mut state = self.inner.lock();
        let seq = state.next_seq;
        state.next_seq += 1;
        state.order.push(seq);
        seq
    }

    fn release(&self, seq: u64) {
        let mut state = self.inner.lock();
        if let Some(pos) = state.order.iter().position(|&s| s == seq) {
            state.order.remove(pos);
        }
    }

    /// This slot's `(index, slot count)` under one lock, so the share it
    /// computes cannot be derived from two different snapshots. `None` once the
    /// slot has been released.
    fn position(&self, seq: u64) -> Option<(usize, usize)> {
        let state = self.inner.lock();
        let index = state.order.iter().position(|&s| s == seq)?;
        Some((index, state.order.len()))
    }
}

/// Per-slot pacing state: this slot's end of the shared uplink.
///
/// Held by the session task and consulted by
/// [`UploadHandler::acquire_slot_bandwidth`] before every data packet. There is
/// no partially-sent-packet state to carry, because `write_packet_async` puts a
/// chunk on the wire whole or not at all — where eMule's socket can be left
/// mid-packet, which is what its `sendblen`/`sent` pair tracks.
struct SlotBandwidth {
    /// Virtual clock: the earliest instant this slot may put its next byte on
    /// the wire, advanced by `bytes / share` on every grant.
    send_by: std::time::Instant,
    last_send: std::time::Instant,
    /// The share `send_by` was last booked against.
    share: Option<u64>,
}

impl SlotBandwidth {
    fn new() -> Self {
        let now = std::time::Instant::now();
        Self {
            send_by: now,
            last_send: now,
            share: None,
        }
    }

    /// How long `bytes` takes at `share`; a slot with no share is held to the
    /// trickle's own rate, one packet per [`TRICKLE_BLOCK_DEADLINE`], which is
    /// all `GetNeededBytes` ever grants it.
    fn owed(bytes: u64, share: Option<u64>) -> std::time::Duration {
        match share {
            Some(share) => std::time::Duration::from_nanos(
                (u128::from(bytes) * 1_000_000_000 / u128::from(share.max(1)))
                    .min(u128::from(u64::MAX)) as u64,
            ),
            None => TRICKLE_BLOCK_DEADLINE,
        }
    }

    /// Debt booked at an old share — before promotion past `maxSlot`, a slot
    /// opening or closing, a new limit — is not owed at the new one: the slot
    /// waits at most one `bytes`-sized packet at the share it now has.
    ///
    /// Only a change of standing counts: gaining or losing a share, or one that
    /// moved by more than a tenth. USS retunes the rate about every second, and
    /// rebasing on each of those would forgive every slot its spare-token debt.
    fn rebase(&mut self, bytes: u64, share: Option<u64>) {
        let changed = match (self.share, share) {
            (Some(old), Some(new)) => old.abs_diff(new).saturating_mul(10) > old.max(1),
            (old, new) => old != new,
        };
        if !changed {
            return;
        }
        self.share = share;
        let cap = std::time::Instant::now() + Self::owed(bytes, share);
        self.send_by = self.send_by.min(cap);
    }

    /// Whether the trickle pass owes this slot the `bytes`-sized packet it is
    /// holding.
    ///
    /// eMule dribbles out the prefix `GetNeededBytes` asks for and leaves the
    /// rest of the packet in the socket buffer. An ed2k packet is atomic on
    /// Ember's wire, so the slot instead waits until the whole packet is what it
    /// is owed. That would put a starved slot at one packet per
    /// [`TRICKLE_BLOCK_DEADLINE`], long enough for a peer past its first
    /// `4 * CONNECTION_TIMEOUT` of downloading to hit the plain 40 s socket
    /// timeout it falls back to (`ListenSocket.cpp:136-147`) — so
    /// [`TRICKLE_KEEPALIVE_AFTER`], the point at which eMule will spend a byte
    /// purely to keep a socket alive, is the backstop.
    fn wants_trickle(&self, now: std::time::Instant, bytes: u64) -> bool {
        let since_last_send = now.duration_since(self.last_send);
        if since_last_send < TRICKLE_AFTER {
            return false;
        }
        if since_last_send >= TRICKLE_KEEPALIVE_AFTER {
            return true;
        }
        trickle_needed_bytes(bytes, bytes, since_last_send, since_last_send) >= bytes
    }

    /// Book `bytes` against this slot's share.
    ///
    /// `send_by` is floored at `now` so an idle slot banks no credit — eMule's
    /// budget is global and likewise carries nothing forward per slot. A slot
    /// with no share does not accumulate either: every packet it sends went
    /// out on the trickle or on spare tokens, never against a share it owes.
    fn charge(&mut self, bytes: u64, share: Option<u64>) {
        let now = std::time::Instant::now();
        self.last_send = now;
        self.share = share;
        let owed = Self::owed(bytes, share);
        self.send_by = match share {
            Some(_) => self.send_by.max(now) + owed,
            None => now + owed,
        };
    }
}

/// EWMA-based per-session upload rate tracker.
/// α = 0.3 gives roughly a 3-sample half-life, balancing responsiveness
/// and smoothness for the dynamic slot opener.
struct SessionRateTracker {
    last_send: std::time::Instant,
    smoothed_bps: f64,
    has_sample: bool,
}

impl SessionRateTracker {
    fn new() -> Self {
        Self {
            last_send: std::time::Instant::now(),
            smoothed_bps: 0.0,
            has_sample: false,
        }
    }

    fn record_send(&mut self, bytes: u64) {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_send).as_secs_f64();
        self.last_send = now;
        if elapsed > 0.001 {
            let instant_bps = bytes as f64 / elapsed;
            if self.has_sample {
                self.smoothed_bps = 0.3 * instant_bps + 0.7 * self.smoothed_bps;
            } else {
                self.smoothed_bps = instant_bps;
                self.has_sample = true;
            }
        }
    }

    fn smoothed_rate(&self) -> u64 {
        self.smoothed_bps as u64
    }
}

/// eMule-style automatic abusive-client detection (CBanList equivalent).
/// Tracks per-IP request rates and auto-bans IPs that exceed thresholds.
struct AbuseTracker {
    /// (request_count, first_request_time, last_request_time, banned_until)
    entries: HashMap<std::net::IpAddr, AbuseEntry>,
    last_cleanup: std::time::Instant,
}

struct AbuseEntry {
    request_count: u32,
    window_start: std::time::Instant,
    /// Distinct hashes this address asked for that we would not serve, in the
    /// current window. Distinct rather than a count because the honest way to
    /// produce a miss is to keep reasking one file we stopped sharing (or
    /// several clients behind one CGNAT address doing so); a hash prober
    /// needs many different hashes. Every unservable hash counts the same —
    /// unknown, unshared or friends-only — so the ban cannot become an oracle
    /// for which hashes we hold privately.
    fnf_hashes: Vec<[u8; 16]>,
    /// Independent window for hash-probe (file-not-found) counting so
    /// occasional missing-file asks over hours do not accumulate forever
    /// while `record_request` keeps `window_start` fresh.
    fnf_window_start: std::time::Instant,
    /// Whole-file hash computations in the current window; see
    /// [`MAX_UNCACHED_HASH_JOBS`].
    hash_jobs: u32,
    hash_window_start: std::time::Instant,
    banned_until: Option<std::time::Instant>,
}

impl AbuseEntry {
    fn new(now: std::time::Instant) -> Self {
        Self {
            request_count: 0,
            window_start: now,
            fnf_hashes: Vec::new(),
            fnf_window_start: now,
            hash_jobs: 0,
            hash_window_start: now,
            banned_until: None,
        }
    }
}

/// eMule: BAN_TIMEOUT = 2 hours. Shared with the persisted mirror
/// (`AUTO_BAN_TTL_BEHAVIOUR_SECS`) so a peer this tracker has forgiven is not
/// still blocked by the database.
pub(crate) const BAN_DURATION_SECS: u64 = 7200;
/// Max requests per 5-minute window before auto-ban, per address.
///
/// eMule has no connection-rate ban at all, so this is ours and it must err
/// heavily toward false negatives: the cost of missing a flood is small (the
/// concurrency caps already bound it) while the cost of a false positive is a
/// two-hour ban for *every* client behind the address — in memory here and, at
/// the same lifetime, in the database via `PeerAutoBanned`. `AbuseTracker` keys on the IP with no identity
/// component, and [`MAX_CONNECTIONS_PER_IP`] / [`MAX_QUEUE_ENTRIES_PER_IP`]
/// both deliberately allow several distinct clients per address — so a CGNAT,
/// campus or VPN egress hosting a handful of eD2K clients could trip a flat 40
/// (one admitted connection every 7.5 s) purely by being busy.
///
/// Scaled by the per-IP connection allowance for that reason. Hash probing,
/// which is the abuse actually worth banning, is caught far more precisely by
/// [`MAX_FILE_NOT_FOUND`] on a signal a legitimate downloader does not produce.
const MAX_REQUESTS_PER_WINDOW: u32 = 40 * MAX_CONNECTIONS_PER_IP as u32;
/// Window size for tracking request rate
const ABUSE_WINDOW_SECS: u64 = 300;
/// Max "file not found" hits before ban (prevents hash-probing)
const MAX_FILE_NOT_FOUND: u32 = 10;

impl AbuseTracker {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            last_cleanup: std::time::Instant::now(),
        }
    }

    /// Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to plain V4 for consistent keying.
    fn normalize_ip(ip: &std::net::IpAddr) -> std::net::IpAddr {
        match ip {
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => std::net::IpAddr::V4(v4),
                None => *ip,
            },
            other => *other,
        }
    }

    /// Count one packet-level abuse event against `ip`, returning true if that
    /// pushed it over the window limit.
    ///
    /// Distinct from [`Self::record_request`]'s connection-level accounting:
    /// some handlers are expensive per *packet*, so a single long-lived
    /// connection can be abusive without ever showing up in the connection
    /// count.
    fn record_abusive_request(&mut self, ip: std::net::IpAddr) -> bool {
        self.record_request(ip)
    }

    /// Check if an IP is currently banned. Returns true if banned.
    fn is_banned(&self, ip: &std::net::IpAddr) -> bool {
        let key = Self::normalize_ip(ip);
        if let Some(entry) = self.entries.get(&key) {
            if let Some(until) = entry.banned_until {
                return std::time::Instant::now() < until;
            }
        }
        false
    }

    /// Evict expired / lapsed entries at most once per 10 min. Shared by every
    /// entry-inserting path so the map stays bounded regardless of which one
    /// dominates — a firewalled LowID node that only ever dials out via
    /// callback-serve exercises `record_file_not_found` (a served peer asking
    /// for a file we don't have) without the inbound `record_request` that
    /// used to own cleanup, so eviction has to run from both.
    fn maybe_cleanup(&mut self, now: std::time::Instant) {
        if now.duration_since(self.last_cleanup).as_secs() > 600 {
            self.entries.retain(|_, e| match e.banned_until {
                Some(u) if now >= u => false,
                Some(_) => true,
                None => {
                    now.duration_since(e.window_start.max(e.hash_window_start)).as_secs()
                        < ABUSE_WINDOW_SECS * 2
                }
            });
            self.last_cleanup = now;
        }
    }

    /// `ip`'s entry, started afresh when its ban has run out. Left as it was,
    /// the lapsed `banned_until` made every counter return early until
    /// `maybe_cleanup` next ran, leaving the address unmetered for up to ten
    /// minutes.
    fn live_entry(
        entries: &mut HashMap<std::net::IpAddr, AbuseEntry>,
        ip: std::net::IpAddr,
        now: std::time::Instant,
    ) -> &mut AbuseEntry {
        const MAX_ABUSE_TRACKER_ENTRIES: usize = 50_000;
        if entries.len() >= MAX_ABUSE_TRACKER_ENTRIES && !entries.contains_key(&ip) {
            // First drop expired entries; if still over cap, evict oldest
            // non-banned entries (or oldest overall) so an IP-rotation flood
            // cannot grow memory without bound between 10-minute sweeps.
            entries.retain(|_, e| match e.banned_until {
                Some(u) if now >= u => false,
                Some(_) => true,
                None => {
                    now.duration_since(e.window_start.max(e.hash_window_start)).as_secs()
                        < ABUSE_WINDOW_SECS * 2
                }
            });
            if entries.len() >= MAX_ABUSE_TRACKER_ENTRIES {
                let mut non_banned: Vec<(std::net::IpAddr, std::time::Instant)> = entries
                    .iter()
                    .filter(|(_, e)| e.banned_until.is_none())
                    .map(|(&k, e)| (k, e.window_start.max(e.hash_window_start)))
                    .collect();
                if non_banned.is_empty() {
                    non_banned = entries
                        .iter()
                        .map(|(&k, e)| (k, e.window_start.max(e.hash_window_start)))
                        .collect();
                }
                non_banned.sort_unstable_by_key(|(_, at)| *at);
                let drop_n = (non_banned.len() / 4).max(1);
                for (k, _) in non_banned.into_iter().take(drop_n) {
                    entries.remove(&k);
                }
            }
        }
        let entry = entries.entry(ip).or_insert_with(|| AbuseEntry::new(now));
        if entry.banned_until.is_some_and(|until| now >= until) {
            *entry = AbuseEntry::new(now);
        }
        entry
    }

    /// Record a request from this IP. Returns true if the IP should be banned.
    fn record_request(&mut self, ip: std::net::IpAddr) -> bool {
        let ip = Self::normalize_ip(&ip);
        let now = std::time::Instant::now();
        self.maybe_cleanup(now);

        let entry = Self::live_entry(&mut self.entries, ip, now);

        if let Some(until) = entry.banned_until {
            return now < until;
        }

        // Reset window if expired
        if now.duration_since(entry.window_start).as_secs() > ABUSE_WINDOW_SECS {
            entry.request_count = 0;
            entry.window_start = now;
        }

        entry.request_count += 1;

        if entry.request_count > MAX_REQUESTS_PER_WINDOW {
            entry.banned_until = Some(now + std::time::Duration::from_secs(BAN_DURATION_SECS));
            tracing::warn!(
                "Auto-banned {ip}: {} requests in {}s window",
                entry.request_count,
                ABUSE_WINDOW_SECS
            );
            return true;
        }

        false
    }

    /// Record a "file not found" response for `file_hash` to this IP. Returns
    /// true if should ban.
    fn record_file_not_found(&mut self, ip: std::net::IpAddr, file_hash: [u8; 16]) -> bool {
        let ip = Self::normalize_ip(&ip);
        let now = std::time::Instant::now();
        self.maybe_cleanup(now);
        let entry = Self::live_entry(&mut self.entries, ip, now);

        if let Some(until) = entry.banned_until {
            return now < until;
        }

        // Window FNF the same way as request-rate so rare missing-file
        // asks over a long session cannot trip the probe ban.
        if now.duration_since(entry.fnf_window_start).as_secs() > ABUSE_WINDOW_SECS {
            entry.fnf_hashes.clear();
            entry.fnf_window_start = now;
        }

        if entry.fnf_hashes.contains(&file_hash) {
            return false;
        }
        entry.fnf_hashes.push(file_hash);

        if entry.fnf_hashes.len() > MAX_FILE_NOT_FOUND as usize {
            entry.banned_until = Some(now + std::time::Duration::from_secs(BAN_DURATION_SECS));
            tracing::warn!(
                "Auto-banned {ip}: {} distinct unservable file requests (hash probing)",
                entry.fnf_hashes.len()
            );
            return true;
        }

        false
    }

    /// Spend one of `ip`'s whole-file hash computations for the window,
    /// returning false when it has none left.
    fn try_spend_uncached_hash_job(&mut self, ip: std::net::IpAddr) -> bool {
        let ip = Self::normalize_ip(&ip);
        let now = std::time::Instant::now();
        self.maybe_cleanup(now);
        let entry = self.entries.entry(ip).or_insert_with(|| AbuseEntry::new(now));
        if now.duration_since(entry.hash_window_start).as_secs() >= UNCACHED_HASH_WINDOW_SECS {
            entry.hash_jobs = 0;
            entry.hash_window_start = now;
        }
        if entry.hash_jobs >= MAX_UNCACHED_HASH_JOBS {
            return false;
        }
        entry.hash_jobs += 1;
        true
    }
}

/// eMule `SOURCECLIENTREASKS` (`Opcodes.h`): the least time between two
/// source-exchange answers to one client for a rare file it is downloading.
const SOURCECLIENTREASKS: std::time::Duration = std::time::Duration::from_secs(40 * 60);
/// eMule `MINCOMMONPENALTY`: how many times longer a client waits between
/// answers for a common or complete file.
const MINCOMMONPENALTY: u32 = 4;
/// eMule `RARE_FILE`: at most this many known sources makes a file rare.
const RARE_FILE: usize = 50;
/// eMule `CONNECTION_LATENCY`, credited to the asker when timing a re-ask.
const CONNECTION_LATENCY: std::time::Duration = std::time::Duration::from_millis(22_050);
/// Askers [`SxAnswerLimiter`] remembers at once.
const MAX_SX_ANSWER_ASKERS: usize = 4096;

/// When each client was last answered a source-exchange request, eMule's
/// `GetLastSrcReqTime`, shared by `OP_REQUESTSOURCES`, `OP_REQUESTSOURCES2`
/// and their MultiPacket forms.
///
/// eMule answers a client at most once per [`SOURCECLIENTREASKS`] for a rare
/// part file and once per four of them otherwise (`ListenSocket.cpp`
/// `OP_REQUESTSOURCES`). Ember answered every request, so a peer could
/// re-ask in a loop and have our whole source list for a hash each time.
///
/// Keyed by the asker's identity together with its address ([`budget_ip`]):
/// the user hash is only claimed, so keyed by it alone, one request naming
/// someone else's hash started their wait.
struct SxAnswerLimiter {
    last_answered: HashMap<(QueueIdentity, IpAddr), std::time::Instant>,
}

impl SxAnswerLimiter {
    fn new() -> Self {
        Self {
            last_answered: HashMap::new(),
        }
    }

    /// Whether `asker` may be answered now, recording the answer if so. As in
    /// eMule the clock restarts even if the answer turns out to be empty.
    fn try_answer(
        &mut self,
        asker: &(QueueIdentity, IpAddr),
        now: std::time::Instant,
        is_partial: bool,
        source_count: usize,
    ) -> bool {
        if let Some(&last) = self.last_answered.get(asker) {
            let passed = now.saturating_duration_since(last) + CONNECTION_LATENCY;
            let rare = is_partial && source_count <= RARE_FILE;
            let due = (rare && passed > SOURCECLIENTREASKS)
                || passed > SOURCECLIENTREASKS * MINCOMMONPENALTY;
            if !due {
                return false;
            }
        } else if self.last_answered.len() >= MAX_SX_ANSWER_ASKERS {
            self.last_answered.retain(|_, last| {
                now.saturating_duration_since(*last) + CONNECTION_LATENCY
                    <= SOURCECLIENTREASKS * MINCOMMONPENALTY
            });
            if self.last_answered.len() >= MAX_SX_ANSWER_ASKERS {
                let oldest = self
                    .last_answered
                    .iter()
                    .min_by_key(|(_, last)| **last)
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    self.last_answered.remove(&oldest);
                }
            }
        }
        self.last_answered.insert(asker.clone(), now);
        true
    }
}

/// Which source-exchange answer a request asks for.
#[derive(Clone, Copy)]
enum SxAnswerKind {
    /// `OP_ANSWERSOURCES`, in the peer's Hello-advertised SX1 version.
    V1(u8),
    /// `OP_ANSWERSOURCES2`, in the version the request names.
    V2(u8),
}

/// The source count an `OP_ANSWERSOURCES` (`V1`) or `OP_ANSWERSOURCES2`
/// payload carries, read from where the builders write it.
fn sx_answer_source_count(kind: SxAnswerKind, payload: &[u8]) -> u16 {
    let at = match kind {
        SxAnswerKind::V1(_) => 16,
        SxAnswerKind::V2(_) => 17,
    };
    payload
        .get(at..at + 2)
        .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}

/// How many clients wait in the upload queue for each file, which is what an
/// Auto priority goes by. Counted on first use, so a queue whose files have
/// no Auto priority costs nothing.
pub(crate) struct QueuedPerFile<'q> {
    queue: &'q [QueueEntry],
    counts: std::cell::OnceCell<HashMap<[u8; 16], usize>>,
}

fn count_files(file_hashes: impl Iterator<Item = [u8; 16]>) -> HashMap<[u8; 16], usize> {
    let mut counts = HashMap::new();
    for file_hash in file_hashes {
        *counts.entry(file_hash).or_insert(0) += 1;
    }
    counts
}

impl QueuedPerFile<'static> {
    /// From the file of each queued row, for a caller holding a copy of the
    /// queue rather than the queue.
    pub(crate) fn of_files(file_hashes: impl Iterator<Item = [u8; 16]>) -> Self {
        let counts = std::cell::OnceCell::new();
        let _ = counts.set(count_files(file_hashes));
        Self { queue: &[], counts }
    }
}

impl<'q> QueuedPerFile<'q> {
    pub(crate) fn new(queue: &'q [QueueEntry]) -> Self {
        Self {
            queue,
            counts: std::cell::OnceCell::new(),
        }
    }

    fn count(&self, file_hash: &[u8; 16]) -> usize {
        self.counts().get(file_hash).copied().unwrap_or(0)
    }

    fn counts(&self) -> &HashMap<[u8; 16], usize> {
        self.counts
            .get_or_init(|| count_files(self.queue.iter().map(|entry| entry.file_hash)))
    }

    /// The priority a file of `priority` is scored at; see
    /// [`effective_priority`].
    fn resolve<'p>(&self, priority: &'p str, file_hash: &[u8; 16]) -> &'p str {
        if priority == "auto" {
            effective_priority(priority, self.count(file_hash))
        } else {
            priority
        }
    }
}

/// eMule's Auto upload priority (`CKnownFile::UpdateAutoUpPriority`): Low
/// with more than 20 clients queued for the file, Normal with more than one,
/// High otherwise, so a file few people want gets to them sooner. Scored as
/// Normal before, whatever its demand. Other priorities are as set.
pub(crate) fn effective_priority(priority: &str, queued: usize) -> &str {
    match priority {
        "auto" if queued > 20 => "low",
        "auto" if queued > 1 => "normal",
        "auto" => "high",
        other => other,
    }
}

/// eMule file priority to score multiplier, matching GetFilePrioAsNumber()/10.
pub(crate) fn priority_weight(priority: &str) -> f64 {
    match priority {
        "release" => 1.8, // maps to eMule VeryHigh (18/10)
        "high" => 0.9,    // maps to eMule High (9/10)
        "normal" => 0.7,  // maps to eMule Normal (7/10)
        "low" => 0.6,     // maps to eMule Low (6/10)
        "verylow" => 0.2, // maps to eMule VeryLow (2/10)
        _ => 0.7,
    }
}

/// eMule `CUpDownClient::GetFilePrioAsNumber` integer (used by soft-zone admission).
pub(crate) fn file_prio_as_number(priority: &str) -> i32 {
    match priority {
        "release" => 18,
        "high" => 9,
        "normal" => 7,
        "low" => 6,
        "verylow" => 2,
        _ => 7,
    }
}

/// Normalize a socket address to the IPv4 u32 used by credit scoring, 0 when
/// there is none. A relayed session's stand-in names nobody: it is 0 once the
/// session proved its user hash ([`ProvenRelayedSession`]), and
/// [`UNPROVEN_RELAYED_CREDIT_IP`] until then.
fn peer_ip_u32(current_addr: Option<SocketAddr>) -> u32 {
    match current_addr {
        None => 0,
        Some(addr) if is_relayed_session_ip(addr.ip()) => {
            if relayed_session_proven(addr.ip()) {
                0
            } else {
                UNPROVEN_RELAYED_CREDIT_IP
            }
        }
        Some(addr) => CreditManager::ident_ip_of(addr),
    }
}

/// The credit IP of a waiter known only by the address it was last seen at:
/// a row restored from the last session.
pub(crate) fn queue_row_credit_ip(last_ip: IpAddr) -> u32 {
    peer_ip_u32(Some(SocketAddr::new(last_ip, 0)))
}

/// eMule `GetCombinedFilePrioAndCredit` — wait-independent soft-zone ranking:
/// `10 * credit_ratio * GetFilePrioAsNumber()`. Friends with a verified friend
/// slot bypass soft-zone checks entirely (caller responsibility).
pub(crate) fn combined_file_prio_and_credit(
    cm: &CreditManager,
    idx: &LocalIndex,
    queued: &QueuedPerFile<'_>,
    user_hash: &[u8; 16],
    file_hash: [u8; 16],
    peer_ip: u32,
) -> f64 {
    let prio_num = idx
        .get_by_hash(&hex::encode(file_hash))
        .map(|f| file_prio_as_number(queued.resolve(&f.priority, &file_hash)))
        .unwrap_or(7) as f64;
    // BadGuy short-circuit via eMule path (same as score_queue_entry).
    if matches!(
        cm.get_current_ident_state(user_hash, peer_ip),
        crate::network::ed2k::credits::IdentState::BadGuy
    ) {
        return 0.0;
    }
    10.0 * cm.get_score_ratio(user_hash, peer_ip) * prio_num
}

/// Average `combined_file_prio_and_credit` across `queue`, memoizing
/// `file_prio_as_number` per distinct file hash instead of calling
/// `hex::encode` + `LocalIndex::get_by_hash` per row under three locks.
fn average_combined_prio_and_credit(
    cm: &CreditManager,
    idx: &LocalIndex,
    queued: &QueuedPerFile<'_>,
    queue: &[QueueEntry],
) -> f64 {
    if queue.is_empty() {
        return 0.0;
    }
    let mut prio_cache: HashMap<[u8; 16], f64> = HashMap::new();
    let total: f64 = queue
        .iter()
        .map(|e| {
            let prio_num = *prio_cache.entry(e.file_hash).or_insert_with(|| {
                idx.get_by_hash(&hex::encode(e.file_hash))
                    .map(|f| file_prio_as_number(queued.resolve(&f.priority, &e.file_hash)))
                    .unwrap_or(7) as f64
            });
            let peer_ip = e.credit_ip_now();
            if matches!(
                cm.get_current_ident_state(&e.user_hash, peer_ip),
                crate::network::ed2k::credits::IdentState::BadGuy
            ) {
                0.0
            } else {
                10.0 * cm.get_score_ratio(&e.user_hash, peer_ip) * prio_num
            }
        })
        .sum();
    total / queue.len() as f64
}

/// Soft-zone admit decision matching eMule `AddClientToQueue` soft→hard gate.
pub(crate) fn soft_zone_should_admit(
    is_verified_friend: bool,
    new_combined: f64,
    avg_combined: f64,
) -> bool {
    is_verified_friend || new_combined >= avg_combined
}

/// Consistent eMule-style queue score for a single entry.
/// All code paths that compare or rank queue entries MUST use this function
/// to avoid scoring asymmetry (eMule version penalty, friend slot).  `cm`
/// provides credit ratio; `idx` provides file priority, and `queued` the
/// demand an Auto priority resolves by.
///
/// Every peer is scored by eMule's formula, Ember peers included, so an eMule
/// user waiting beside an Ember one is ranked on the same terms. eMule's
/// `GetScore` (`UploadClient.cpp:180-235`) has no multiplier for a peer we are
/// downloading from: the credit ratio is what rewards it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn score_queue_entry(
    cm: &CreditManager,
    idx: &LocalIndex,
    queued: &QueuedPerFile<'_>,
    user_hash: &[u8; 16],
    file_hash: [u8; 16],
    wait_secs: u64,
    peer_ip: u32,
    emule_version: u8,
    is_friend_slot: bool,
) -> f64 {
    score_queue_entry_with_prio(
        cm,
        file_priority_weight(idx, queued, file_hash),
        user_hash,
        wait_secs,
        peer_ip,
        emule_version,
        is_friend_slot,
    )
}

/// The file-priority term of [`score_queue_entry`], resolved on its own.
///
/// Queue rows cluster on a handful of files, so [`compute_queue_rank`] — which
/// scores every row — resolves each distinct hash once and reuses the weight
/// rather than paying a `hex::encode` allocation and an index lookup per row.
pub(crate) fn file_priority_weight(
    idx: &LocalIndex,
    queued: &QueuedPerFile<'_>,
    file_hash: [u8; 16],
) -> f64 {
    idx.get_by_hash(&hex::encode(file_hash))
        .map(|f| priority_weight(queued.resolve(&f.priority, &file_hash)))
        .unwrap_or(0.7)
}

/// [`score_queue_entry`] with the file-priority lookup already done. See
/// [`file_priority_weight`] for why the split exists.
///
/// `peer_ip` is a credit IP: a session's [`peer_ip_u32`], or a queue row's
/// [`QueueEntry::credit_ip_now`].
pub(crate) fn score_queue_entry_with_prio(
    cm: &CreditManager,
    file_prio: f64,
    user_hash: &[u8; 16],
    wait_secs: u64,
    peer_ip: u32,
    emule_version: u8,
    is_friend_slot: bool,
) -> f64 {
    let mut score = cm.get_queue_score(user_hash, wait_secs, file_prio, peer_ip);
    if emule_version > 0 && emule_version <= 0x19 {
        score *= 0.5;
    }
    if is_friend_slot {
        score = 268_435_455.0;
    }
    score
}

/// Compute score-based queue rank: 1 + count of entries with strictly higher
/// score.  Ties are broken by earlier join_time (lower = better rank).
pub(crate) fn compute_queue_rank(
    cm: &CreditManager,
    idx: &LocalIndex,
    queue: &[QueueEntry],
    my_identity: &QueueIdentity,
    my_score: f64,
    my_join_time: std::time::Instant,
) -> u16 {
    let mut rank: u16 = 1;
    // One index lookup per distinct file rather than per row. At
    // `HARD_UPLOAD_QUEUE_SIZE` rows the per-row form was thousands of
    // `hex::encode` allocations for a single rank query, and a UDP re-ask
    // triggers one of those per datagram.
    let mut prio_cache: HashMap<[u8; 16], f64> = HashMap::new();
    let queued = QueuedPerFile::new(queue);
    for entry in queue.iter() {
        if entry.identity == *my_identity {
            continue;
        }
        let file_prio = *prio_cache
            .entry(entry.file_hash)
            .or_insert_with(|| file_priority_weight(idx, &queued, entry.file_hash));
        let es = score_queue_entry_with_prio(
            cm,
            file_prio,
            &entry.user_hash,
            entry.join_time.elapsed().as_secs(),
            entry.credit_ip_now(),
            entry.emule_version,
            entry.is_friend_slot,
        );
        if es > my_score || (es == my_score && entry.join_time < my_join_time) {
            rank = rank.saturating_add(1);
        }
    }
    rank
}

/// [`compute_queue_rank`] for every row at once, in `queue` order.
///
/// Calling that per row scores the whole queue for each one: some 39 million
/// scores at `HARD_UPLOAD_QUEUE_SIZE`, which the Queued tab's snapshot paid on
/// every poll. This scores each row once and sorts. Rows tied on both score
/// and join time share a rank, as they do there.
pub(crate) fn compute_queue_ranks(
    cm: &CreditManager,
    idx: &LocalIndex,
    queue: &[QueueEntry],
) -> Vec<u16> {
    let mut prio_cache: HashMap<[u8; 16], f64> = HashMap::new();
    let queued = QueuedPerFile::new(queue);
    let scores: Vec<f64> = queue
        .iter()
        .map(|entry| {
            let file_prio = *prio_cache
                .entry(entry.file_hash)
                .or_insert_with(|| file_priority_weight(idx, &queued, entry.file_hash));
            score_queue_entry_with_prio(
                cm,
                file_prio,
                &entry.user_hash,
                entry.join_time.elapsed().as_secs(),
                entry.credit_ip_now(),
                entry.emule_version,
                entry.is_friend_slot,
            )
        })
        .collect();
    let mut order: Vec<usize> = (0..queue.len()).collect();
    order.sort_by(|&a, &b| {
        scores[b]
            .total_cmp(&scores[a])
            .then(queue[a].join_time.cmp(&queue[b].join_time))
    });
    let mut ranks = vec![0u16; queue.len()];
    let mut group_start = 0;
    for pos in 0..order.len() {
        let (lead, row) = (order[group_start], order[pos]);
        if scores[row] != scores[lead] || queue[row].join_time != queue[lead].join_time {
            group_start = pos;
        }
        ranks[row] = u16::try_from(group_start + 1).unwrap_or(u16::MAX);
    }
    ranks
}

/// eMule MAX_PURGEQUEUETIME: 1 hour in seconds
pub(crate) const MAX_PURGEQUEUETIME_SECS: u64 = 3600;

/// Pure decision core of `UploadHandler::purge_unshared_queue_entries`, split
/// out so the eviction rule can be unit-tested without constructing a full
/// `UploadHandler` (which needs channels, sockets, a GeoIP reader, etc.).
///
/// Returns the set of queued file hashes to evict: those that are NOT the
/// all-zero placeholder (peer queued before naming a file), NOT still present
/// in the shared index, and NOT still backed by a download (so partial-file
/// seeding of a file we're actively downloading is never purged).
fn unshared_purge_hashes<'a>(
    queued_hashes: impl IntoIterator<Item = &'a [u8; 16]>,
    is_shared: impl Fn(&[u8; 16]) -> bool,
    is_downloading: impl Fn(&[u8; 16]) -> bool,
) -> std::collections::HashSet<[u8; 16]> {
    let mut out = std::collections::HashSet::new();
    for h in queued_hashes {
        if *h == [0u8; 16] || is_shared(h) || is_downloading(h) {
            continue;
        }
        out.insert(*h);
    }
    out
}

/// Whether the library offers `hash` as a completed file. An unshared file
/// keeps its index row for the Library explorer, and `resolve_upload_file`
/// refuses it.
pub(crate) fn index_offers_hash(index: &LocalIndex, hash: &[u8; 16]) -> bool {
    index
        .get_by_hash(&hex::encode(hash))
        .is_some_and(|file| file.shared)
}

/// Encode the `OP_ASKSHAREDFILESANSWER` payload for a set of shared files:
/// `<count 4>(<HASH 16><ID 4><PORT 2><1 Tag_set>)[count]`. Pure function
/// (no I/O, no `&self`) so it's directly unit-testable; the async
/// `UploadHandler::build_shared_files_answer` just gathers `(hash_hex, name,
/// size, extension)` tuples from the live index and hands them here.
///
/// Entries whose hash doesn't decode to at least 16 bytes are skipped rather
/// than aborting the whole answer — a single corrupt index row shouldn't
/// hide the rest of the user's shares from a legitimate browse request.
/// Our ID and port as a browse answer lists them beside each file. eMule's
/// `CreateOfferedFilePacket` names us only while `IsConnected() &&
/// !IsFirewalled()`, which is exactly a HighID from `GetID()`, and writes 0/0
/// otherwise.
fn browse_answer_owner(hello_client_id: u32, tcp_port: u16) -> (u32, u16) {
    if is_low_client_id(hello_client_id) {
        (0, 0)
    } else {
        (hello_client_id, tcp_port)
    }
}

fn encode_shared_files_answer(
    files: &[(String, String, u64, String)],
    client_id: u32,
    tcp_port: u16,
    peer_supports_large_files: bool,
) -> Vec<u8> {
    // Independent of the caller's `MAX_BROWSE_ANSWER_FILES` entry-count cap
    // (which alone still allows a multi-MB payload for a large library),
    // also bound total encoded bytes: `write_packet_async` has no outbound
    // size limit of its own, and our own inbound frame reader
    // (`read_packet_after_protocol`) rejects anything over 512 KiB
    // outright, so sending an answer this same client couldn't itself
    // receive back is never useful. A truncated-but-delivered answer is
    // strictly better than one that's fully built, sent, and then dropped
    // whole by the receiver's frame-size check.
    //
    // Sized to use the full headroom under that 512 KiB frame limit rather
    // than an arbitrarily low value, so large libraries browse as completely
    // as the single-packet eD2k `OP_ASKSHAREDFILESANSWER` format allows (it
    // has no pagination). 500 KiB of entries + the 4-byte count + framing
    // stays safely under 512 KiB (~12 KiB margin). This is the compatibility
    // ceiling: eMule sends the full list, but going past the receiver's frame
    // cap would lose the *entire* answer, not just the overflow.
    const MAX_ANSWER_BYTES: usize = 500 * 1024;

    let mut entries = Vec::with_capacity(files.len().saturating_mul(64).min(MAX_ANSWER_BYTES));
    let mut count: u32 = 0;
    for (hash_hex, name, size, extension) in files {
        if entries.len() >= MAX_ANSWER_BYTES {
            break;
        }
        // eMule omits a large file from the listing entirely for a peer that
        // cannot represent one — `(!pFile->IsLargeFile() || client->
        // SupportsLargeFiles())` (`ListenSocket.cpp:723`). Listing it anyway
        // would hand that peer `FT_FILESIZE` alone, and the low 32 bits of a
        // >4 GiB size read as a plausible small file: it would show a wrong
        // size and request ranges that do not exist. Omitting is the only
        // honest answer, since the tag that carries the rest is one the peer
        // has told us it does not understand.
        if !peer_supports_large_files && *size > OLD_MAX_EMULE_FILE_SIZE {
            continue;
        }
        let hash_bytes = match hex::decode(hash_hex) {
            Ok(b) if b.len() >= 16 => b,
            _ => continue,
        };
        entries.extend_from_slice(&hash_bytes[..16]);
        entries.extend_from_slice(&client_id.to_le_bytes());
        entries.extend_from_slice(&tcp_port.to_le_bytes());

        let mut tag_count: u32 = 0;
        let mut tags = Vec::new();
        write_ed2k_tag(&mut tags, 0x01, &Ed2kTagValue::String(name.clone())); // FT_FILENAME
        tag_count += 1;
        // Same OLD_MAX_EMULE_FILE_SIZE boundary as offer_files_chunk: files
        // above it also carry FT_FILESIZE_HI (0x3A) with the high 32 bits
        // so large-file sizes round-trip correctly.
        write_ed2k_tag(&mut tags, 0x02, &Ed2kTagValue::Uint32(*size as u32)); // FT_FILESIZE
        tag_count += 1;
        if *size > OLD_MAX_EMULE_FILE_SIZE {
            write_ed2k_tag(&mut tags, 0x3A, &Ed2kTagValue::Uint32((*size >> 32) as u32));
            tag_count += 1;
        }
        let file_type = crate::search::index::infer_file_type(extension);
        if !file_type.is_empty() {
            write_ed2k_tag(&mut tags, 0x03, &Ed2kTagValue::String(file_type)); // FT_FILETYPE
            tag_count += 1;
        }
        entries.extend_from_slice(&tag_count.to_le_bytes());
        entries.extend_from_slice(&tags);
        count += 1;
    }

    let mut payload = Vec::with_capacity(4 + entries.len());
    payload.extend_from_slice(&count.to_le_bytes());
    payload.extend_from_slice(&entries);
    payload
}

/// Whether `entry` is a waiter at `ip`, connected or not.
///
/// `last_ip` is what makes a disconnected waiter findable: every queued socket
/// is released after [`QUEUED_SOCKET_IDLE_SECS`], which clears `current_addr`,
/// and a waiter identified by user hash has nothing else that names an address.
fn queue_entry_is_at_ip(entry: &QueueEntry, ip: IpAddr) -> bool {
    let canonical = |ip: IpAddr| match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    let ip = canonical(ip);
    matches!(&entry.identity, QueueIdentity::Ip(own) if canonical(*own) == ip)
        || entry.current_addr.is_some_and(|a| canonical(a.ip()) == ip)
        || entry.last_ip.is_some_and(|last| canonical(last) == ip)
}

/// The waiting-list row a UDP `OP_REASKFILEPING` from `from_ip:from_udp_port`
/// about `file_hash` belongs to.
///
/// eMule's `CUploadQueue::GetWaitingClientByIP_UDP(ip, port, true)`: an exact
/// address-and-port match wins, and a port that differs is ignored when only
/// one waiter is at that address, since a NAT may have remapped it. Several
/// waiters behind one address need the port to tell them apart, and a
/// datagram whose address matches no waiter matches nothing — the UDP port
/// alone is not an identity, and eMule's default one is shared by thousands of
/// clients. Among exact matches the earliest join wins, so the rank reported
/// is stable when several peers share an address and port.
///
/// A row past [`MAX_PURGEQUEUETIME_SECS`] is gone in eMule, whose purge runs
/// every pass of the upload queue; here it waits for the next sweep, and a
/// re-ask must not revive it in the meantime.
fn find_udp_reasker(
    queue: &[QueueEntry],
    from_ip: IpAddr,
    from_udp_port: u16,
    file_hash: &[u8; 16],
) -> Option<usize> {
    let mut exact: Option<usize> = None;
    let mut only_at_ip: Option<usize> = None;
    let mut at_ip = 0usize;
    for (i, entry) in queue.iter().enumerate() {
        if entry.file_hash != *file_hash
            || !queue_entry_is_at_ip(entry, from_ip)
            || entry.last_request.elapsed().as_secs() >= MAX_PURGEQUEUETIME_SECS
        {
            continue;
        }
        at_ip += 1;
        only_at_ip = Some(i);
        if entry.udp_port != 0
            && entry.udp_port == from_udp_port
            && exact.is_none_or(|best| entry.join_time < queue[best].join_time)
        {
            exact = Some(i);
        }
    }
    exact.or(if at_ip == 1 { only_at_ip } else { None })
}

/// The banned user-hash set of the running upload server, for the UDP re-ask
/// path and the upload-queue restore, which are handed neither the server nor
/// the set.
static UDP_BANNED_HASHES: parking_lot::RwLock<Option<SharedBannedHashes>> =
    parking_lot::RwLock::new(None);

/// Make `banned_hashes` the set [`UDP_BANNED_HASHES`] consults. Called where the
/// set is created, not from [`start_upload_server`]: the UDP re-ask path runs
/// whether or not the TCP listener managed to bind.
pub fn register_udp_banned_hashes(banned_hashes: &SharedBannedHashes) {
    *UDP_BANNED_HASHES.write() = Some(banned_hashes.clone());
}

pub(super) fn udp_hash_is_banned(user_hash: &[u8; 16]) -> bool {
    *user_hash != [0u8; 16]
        && UDP_BANNED_HASHES
            .read()
            .as_ref()
            .is_some_and(|set| {
                set.read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(user_hash)
            })
}

/// Drop every waiting-list row of `user_hash`, however it is bound, returning
/// how many went. For a ban the user placed on the hash itself, which a
/// session only learns at its next Hello and the UDP re-ask path never sees.
pub(crate) async fn purge_queue_rows_for_banned_hash(
    upload_queue: &UploadQueueRef,
    user_hash: &[u8; 16],
) -> usize {
    if *user_hash == [0u8; 16] {
        return 0;
    }
    let mut queue = upload_queue.lock().await;
    let before = queue.len();
    queue.retain(|e| e.user_hash != *user_hash);
    before - queue.len()
}

/// What a UDP `OP_REASKFILEPING` found on the waiting list.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UdpReasker {
    /// Its row, at this 1-based rank. `user_hash` is the row's, when it has
    /// one, for keying an obfuscated reply.
    Queued { rank: u16, user_hash: Option<[u8; 16]> },
    /// A row whose user hash is banned. It has been dropped, and the peer gets
    /// no answer at all.
    Banned,
    /// No row: purged, refused, or never admitted.
    NotQueued,
}

/// Compute the rank of a queued peer reached over UDP (OP_REASKFILEPING),
/// matched by [`find_udp_reasker`], and refresh its purge clock.
///
/// The rank is 1-based, matching TCP `OP_QUEUERANKING` semantics.
pub(crate) async fn udp_queue_rank_for_peer(
    upload_queue: &UploadQueueRef,
    credit_manager: &Arc<tokio::sync::RwLock<CreditManager>>,
    local_index: &Arc<tokio::sync::RwLock<LocalIndex>>,
    from_ip: IpAddr,
    from_udp_port: u16,
    file_hash: &[u8; 16],
) -> UdpReasker {
    udp_queue_rank_with_bans(
        upload_queue,
        credit_manager,
        local_index,
        from_ip,
        from_udp_port,
        file_hash,
        udp_hash_is_banned,
    )
    .await
}

async fn udp_queue_rank_with_bans(
    upload_queue: &UploadQueueRef,
    credit_manager: &Arc<tokio::sync::RwLock<CreditManager>>,
    local_index: &Arc<tokio::sync::RwLock<LocalIndex>>,
    from_ip: IpAddr,
    from_udp_port: u16,
    file_hash: &[u8; 16],
    is_banned: impl Fn(&[u8; 16]) -> bool,
) -> UdpReasker {
    // Lock order is credit manager → index → queue, matching every other
    // ranking site in this file (see the `OP_QUEUERANKING` resend and the
    // Hello re-ask path in `serve_peer`, both of which hold all three).
    //
    // Taking them in that order up front is what lets this scan in place. The
    // previous shape cloned the whole queue so the queue lock would not be
    // held across the two `.await`s below it — but `QueueEntry` owns two
    // `String`s, so at `HARD_UPLOAD_QUEUE_SIZE` rows that was thousands of
    // allocations per inbound re-ask datagram, on the network event loop, and
    // the UDP arm drains a burst of them per pass. Nothing after this point
    // awaits, so the queue lock is still never held across a suspension point.
    let cm = credit_manager.read().await;
    let idx = local_index.read().await;
    let mut queue = upload_queue.lock().await;

    // A UDP re-ask is the peer holding its place, so it refreshes the purge
    // clock exactly as the TCP path does — eMule stamps `SetLastUpRequest` on
    // the matched sender here too (`ClientUDPSocket.cpp:255`).
    let Some(best) = find_udp_reasker(&queue, from_ip, from_udp_port, file_hash) else {
        return UdpReasker::NotQueued;
    };
    if is_banned(&queue[best].user_hash) {
        let banned = queue[best].user_hash;
        queue.retain(|e| e.user_hash != banned);
        return UdpReasker::Banned;
    }
    queue[best].last_request = std::time::Instant::now();

    let target = &queue[best];
    let my_score = score_queue_entry(
        &cm,
        &idx,
        &QueuedPerFile::new(&queue),
        &target.user_hash,
        target.file_hash,
        target.join_time.elapsed().as_secs(),
        target.credit_ip_now(),
        target.emule_version,
        target.is_friend_slot,
    );
    let rank = compute_queue_rank(
        &cm,
        &idx,
        &queue,
        &target.identity,
        my_score,
        target.join_time,
    );
    UdpReasker::Queued {
        rank,
        user_hash: (target.user_hash != [0u8; 16]).then_some(target.user_hash),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn start_upload_server(
    tcp_port: u16,
    advertise_tcp_port: Arc<std::sync::atomic::AtomicU16>,
    user_hash: [u8; 16],
    nickname: Arc<tokio::sync::RwLock<String>>,
    udp_port: u16,
    advertise_udp_port: Arc<std::sync::atomic::AtomicU16>,
    shared_folders: Arc<RwLock<Vec<String>>>,
    download_folders: crate::storage::part_folders::SharedDownloadFolders,
    local_index: Arc<RwLock<LocalIndex>>,
    transfer_manager: Arc<RwLock<TransferManager>>,
    bandwidth_limiter: Arc<BandwidthLimiter>,
    upload_event_tx: tokio::sync::mpsc::Sender<UploadEvent>,
    max_concurrent_uploads: Arc<std::sync::atomic::AtomicUsize>,
    source_manager: Arc<RwLock<SourceManager>>,
    comment_manager: Arc<RwLock<CommentManager>>,
    credit_manager: Arc<RwLock<CreditManager>>,
    active_port_tests: Arc<
        tokio::sync::Mutex<HashMap<std::net::IpAddr, tokio::sync::mpsc::Sender<()>>>,
    >,
    pending_buddy_hashes: PendingBuddySet,
    buddy_conn_tx: tokio::sync::mpsc::Sender<BuddyConnectionParts>,
    shared_buddy_info: SharedBuddyInfo,
    shared_ip_filter: SharedIpFilter,
    banned_ips: SharedBannedIps,
    banned_hashes: SharedBannedHashes,
    friends_only_hashes: SharedFriendsOnlyHashes,
    known_records: SharedKnownRecords,
    antileech: crate::security::antileech::SharedAntiLeechFilter,
    filter_incoming_connections: Arc<std::sync::atomic::AtomicBool>,
    share_browsing_enabled: Arc<std::sync::atomic::AtomicBool>,
    firewall_probe_ips: FirewallProbeSet,
    firewalled_shared: Arc<std::sync::atomic::AtomicBool>,
    // Set true when a firewall-probe IP connects back; network loop consumes it.
    tcp_connect_back_shared: Arc<std::sync::atomic::AtomicBool>,
    // Our current external IPv4 in ed2k HighID encoding (little-endian u32
    // of the four IP octets), or 0 when unknown. Kept in sync with
    // `NetworkState::external_ip` by `set_external_ip` so this listener
    // always reads the freshest value without taking a lock.
    external_ip_shared: Arc<std::sync::atomic::AtomicU32>,
    pending_kad_callbacks: PendingKadCallbacks,
    kad_callback_tx: tokio::sync::mpsc::Sender<KadCallbackParts>,
    udp_fw_check_tx: tokio::sync::mpsc::Sender<UdpFirewallCheckRequest>,
    obfuscation_enabled: Arc<std::sync::atomic::AtomicBool>,
    shared_server_addr: Arc<RwLock<Option<SocketAddr>>>,
    friend_hashes: Arc<RwLock<std::collections::HashSet<[u8; 16]>>>,
    // Subset of `friend_hashes` that added us back. Required for anything
    // that exposes private content: friend browse answers and serving a
    // friends-only file.
    mutual_friend_hashes: Arc<RwLock<std::collections::HashSet<[u8; 16]>>>,
    ember_payload: crate::network::ember::SharedEmberPayload,
    ember_payload_generation: crate::network::ember::EmberPayloadGeneration,
    geoip: crate::geoip::GeoIpReader,
    ember_sessions: EmberSessionMap,
    ember_hash: [u8; 16],
    ed25519_public_key: [u8; 32],
    ed25519_secret_key: [u8; 32],
    halted_for_shutdown: Arc<std::sync::atomic::AtomicBool>,
    // Queue handle created by the caller so other subsystems (UDP REASKACK
    // rank, diagnostics) can read the same shared queue state.
    upload_queue: UploadQueueRef,
    // Shared atomic counters for peer-to-peer Source Exchange overhead.
    // Each upload-side connection bumps these on inbound REQUESTSOURCES
    // and outbound ANSWERSOURCES bytes; the network-loop drains them
    // into the SourceExchange overhead row. Ember EPX uses `epx_overhead`.
    sx_overhead: crate::storage::statistics::SharedSxOverheadCounters,
    epx_overhead: crate::storage::statistics::SharedSxOverheadCounters,
    // Callback-serve requests from the network task (server `OP_CALLBACKREQUESTED`
    // and KAD buddy `OP_CALLBACK`): each asks us to dial a peer and serve it so a
    // firewalled LowID node can still upload. Drained in the accept `select!`.
    mut connect_serve_rx: tokio::sync::mpsc::Receiver<ConnectServeRequest>,
    // Pre-established, transport-encrypted streams from the network task: a
    // punch-responder's outbound QUIC dial to an initiator, or a relay-invite
    // websocket adopted for a download-broker `StartRelay` session. Both
    // arrive with no matching download (we're the source/upload side), so
    // they're served here rather than through `kad_callback_tx`. Drained in
    // the same accept `select!`.
    mut inbound_stream_rx: tokio::sync::mpsc::Receiver<InboundStreamRequest>,
    // Chat attachments and room transfers, served here to a peer that could
    // not reach our QUIC port. See `crate::network::ember::attach_tcp`.
    file_stream_serve: Option<crate::network::ember::relay::FileStreamServe>,
) -> anyhow::Result<()> {
    // SO_REUSEADDR so the NATMAP-style TCP mapping hold can bind the same
    // local port for outbound keep-alive connects without conflicting.
    let mut waited_for_interface = false;
    let listener = loop {
        let sock = match crate::net_bind::tcp_socket(tcp_port, true) {
            Ok(sock) => sock,
            // Not a port in use: the chosen interface went between the
            // network's wait for it and this bind. Without a listener the
            // session would have no inbound TCP at all.
            Err(e) if crate::net_bind::interface_away(&e) => {
                if halted_for_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(());
                }
                if !waited_for_interface {
                    warn!("TCP port {tcp_port}: the chosen network interface is not connected; listening once it is");
                    waited_for_interface = true;
                }
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                continue;
            }
            Err(e) => anyhow::bail!("TCP bind {tcp_port} failed: {e}"),
        };
        match sock.listen(1024) {
            Ok(l) => break l,
            Err(e) => {
                tracing::error!(
                    "TCP port {tcp_port} is already in use: {e}. Peer-to-peer uploads will not work."
                );
                anyhow::bail!("TCP port {tcp_port} is already in use: {e}");
            }
        }
    };
    let current_max = match max_concurrent_uploads.load(std::sync::atomic::Ordering::Relaxed) {
        0 => "auto".to_string(),
        n => n.to_string(),
    };
    info!(
        "Peer-to-peer upload listener started on TCP port {tcp_port} (max {current_max} uploads)"
    );

    let active_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let slot_notify = Arc::new(tokio::sync::Notify::new());
    let slot_rates: SlotRateRegistry = Arc::new(parking_lot::Mutex::new(HashMap::new()));
    let slot_order: Arc<SlotOrder> = Arc::new(SlotOrder::default());

    let server = Arc::new(UploadHandler {
        local_index,
        transfer_manager,
        bandwidth_limiter,
        shared_folders,
        download_folders,
        user_hash,
        nickname,
        obfuscation_enabled,
        tcp_port,
        advertise_tcp_port,
        udp_port,
        advertise_udp_port,
        active_count,
        max_concurrent_uploads,
        upload_event_tx,
        upload_queue,
        ip_connection_counts: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
        source_manager,
        comment_manager,
        credit_manager,
        active_port_tests,
        pending_buddy_hashes,
        buddy_conn_tx,
        shared_buddy_info,
        shared_server_addr,
        shared_ip_filter,
        banned_ips,
        banned_hashes,
        friends_only_hashes,
        known_records,
        antileech,
        filter_incoming_connections,
        share_browsing_enabled,
        firewall_probe_ips,
        firewalled_shared,
        tcp_connect_back_shared,
        external_ip_shared,
        pending_kad_callbacks,
        kad_callback_tx,
        udp_fw_check_tx,
        abuse_tracker: Arc::new(tokio::sync::Mutex::new(AbuseTracker::new())),
        aich_cache: Arc::new(tokio::sync::Mutex::new(AichCache::new())),
        part_hash_cache: Arc::new(tokio::sync::Mutex::new(PartHashCache::new())),
        uncached_hash_jobs: Arc::new(tokio::sync::Semaphore::new(
            MAX_CONCURRENT_UNCACHED_HASH_JOBS,
        )),
        part_met_hash_jobs: Arc::new(tokio::sync::Semaphore::new(
            MAX_CONCURRENT_PART_MET_HASH_JOBS,
        )),
        ember_hash,
        ed25519_public_key,
        ed25519_secret_key,
        friend_hashes,
        mutual_friend_hashes,
        ember_payload,
        ember_payload_generation,
        geoip,
        file_request_tracker: Arc::new(tokio::sync::Mutex::new(FileRequestTracker::new())),
        slot_notify,
        slot_holders: Arc::new(parking_lot::Mutex::new(HashSet::new())),
        push_grant_in_flight: Arc::new(parking_lot::Mutex::new(HashSet::new())),
        push_grant_backoff: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        push_grant_dials: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        friend_slot_holder: Arc::new(parking_lot::Mutex::new(None)),
        sx_answers: Arc::new(parking_lot::Mutex::new(SxAnswerLimiter::new())),
        slot_rates,
        slot_order,
        ember_sessions,
        halted_for_shutdown,
        sx_overhead,
        epx_overhead,
        file_stream_serve,
    });

    let mut slot_check_interval = tokio::time::interval(std::time::Duration::from_secs(1));
    slot_check_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Counts 1 s slot-check ticks so the heavier "file no longer offered" queue
    // purge runs on a coarser (~30 s) cadence than the proactive slot opener.
    let mut slot_check_ticks: u64 = 0;
    // Latches when the callback-serve sender is dropped so we stop polling that
    // `select!` branch (a closed channel's `recv()` returns `None` immediately
    // and would otherwise busy-spin the loop).
    let mut connect_serve_closed = false;
    // Same latch pattern for the punch/relay inbound-stream channel below.
    let mut inbound_stream_closed = false;
    let mut download_handover_rx = super::peer_sessions::accept_download_handovers();
    let mut download_handover_closed = false;

    loop {
        tokio::select! {
            // Fair (unbiased) polling across the three arms. A `biased;` order
            // here polled `accept()` first every iteration, so under sustained
            // inbound-connection pressure the slot-maintenance tick and the
            // LowID callback-serve arm could starve indefinitely — the tick
            // drives queue upkeep and the callback-serve arm is a firewalled
            // node's ONLY upload route. Random-order polling lets every ready
            // arm make progress; the OS backlog still buffers pending accepts.
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        let server = server.clone();

                        // Extract IPv4 from both native V4 and V6-mapped-V4 (::ffff:x.x.x.x).
                        // Reject pure IPv6 peers — ed2k is IPv4-only and we cannot
                        // filter/ban addresses we can't represent as Ipv4Addr.
                        let peer_ipv4 = match peer_addr.ip() {
                            std::net::IpAddr::V4(v4) => v4,
                            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                                Some(v4) => v4,
                                None => {
                                    debug!("Rejecting non-v4-mapped IPv6 connection from {peer_addr}");
                                    drop(stream);
                                    continue;
                                }
                            },
                        };

                        // Always reject truly-unroutable bogus IPs (loopback,
                        // multicast, documentation, class-E, …) even when
                        // "filter incoming" is off. That toggle only skips
                        // `ipfilter.dat` ranges and optional private/LAN
                        // blocking — VPN hosting ranges are never classified
                        // as bogus, so this does not reopen the VPN breakage
                        // that motivated the default-off policy.
                        if crate::security::is_bogus_v4(peer_ipv4) {
                            debug!("Rejecting incoming TCP from bogus IP {peer_addr}");
                            drop(stream);
                            continue;
                        }

                        // eD2K server HighID port-test: the connected/pending
                        // server dials our TCP port during login. Identified
                        // before the IP filter so a fail-closed empty-range
                        // window at startup cannot reject Sunrise and force
                        // LowID. Match by peer IP against `shared_server_addr`
                        // (preset at connect).
                        let is_server_port_test_ip = {
                            let server_addr = server.shared_server_addr.read().await;
                            server_addr
                                .map(|a| a.ip() == peer_addr.ip())
                                .unwrap_or(false)
                        };

                        if server.filter_incoming_connections.load(std::sync::atomic::Ordering::Relaxed) {
                            // Fail closed on poisoned lock: if we can't read
                            // the filter snapshot we refuse the connection
                            // rather than silently letting potentially-blocked
                            // peers through.
                            let (blocked, ranges_ready) = match server.shared_ip_filter.read() {
                                Ok(snap) => (snap.is_blocked(peer_ipv4), snap.ranges_ready),
                                Err(_poisoned) => {
                                    tracing::warn!(
                                        "IP filter lock poisoned while checking {peer_addr}; rejecting connection"
                                    );
                                    (true, true)
                                }
                            };
                            // While ranges are still loading, fail-closed
                            // blocks every public IP — including the eD2K
                            // server's HighID port-test. Exempt that peer.
                            if blocked && !(is_server_port_test_ip && !ranges_ready) {
                                info!("IP filter blocked incoming TCP from {peer_addr}");
                                drop(stream);
                                continue;
                            }
                        }

                        // Ban check: reject connections from banned IPs or auto-banned abusers.
                        // Same fail-closed policy: a poisoned lock rejects.
                        let banned_check = match server.banned_ips.read() {
                            Ok(banned) => banned.contains(&peer_ipv4),
                            Err(_poisoned) => {
                                tracing::warn!(
                                    "Banned-IP lock poisoned while checking {peer_addr}; rejecting connection"
                                );
                                true
                            }
                        };
                        if banned_check {
                            debug!("Rejecting TCP connection from banned IP {peer_addr}");
                            drop(stream);
                            continue;
                        }
                        {
                            let tracker = server.abuse_tracker.lock().await;
                            if tracker.is_banned(&peer_addr.ip()) {
                                debug!("Rejecting TCP connection from auto-banned IP {peer_addr}");
                                drop(stream);
                                continue;
                            }
                        }

                        // KAD firewall check: if this IP is one we probed, the TCP
                        // connect-back proves our port is reachable.
                        {
                            let is_probe = {
                                match server.firewall_probe_ips.lock() {
                                    Ok(mut probes) => probes.remove(&peer_ipv4),
                                    Err(e) => {
                                        tracing::warn!("firewall_probe_ips mutex poisoned: {e}");
                                        false
                                    }
                                }
                            };
                            if is_probe {
                                info!("TCP connect-back from {peer_addr} confirms port is open (firewall check passed)");
                                server.tcp_connect_back_shared.store(true, std::sync::atomic::Ordering::Relaxed);
                                server.firewalled_shared.store(false, std::sync::atomic::Ordering::Relaxed);
                                crate::network::kad::firewall::note_local_tcp_firewalled(false);
                                drop(stream);
                                continue;
                            }
                        }

                        // Refuse new connections once shutdown has begun, so no
                        // session is started against state the save sequence is
                        // about to tear down. Firewall probes and the eD2K
                        // server's HighID port-test still pass.
                        //
                        // Not raised by going offline: eMule's Disconnect leaves
                        // its listen socket alone, and Ember matches that — see
                        // `NetworkState::uploads_halted_for_shutdown`.
                        if server.halted_for_shutdown.load(std::sync::atomic::Ordering::Relaxed)
                            && !is_server_port_test_ip
                        {
                            debug!("Rejecting connection from {peer_addr}: shutting down");
                            drop(stream);
                            continue;
                        }

                        // Take one unit of the machine-wide budget, which the
                        // download side draws on too. The port-test headroom
                        // is the one thing allowed above the configured
                        // ceiling; see `RESERVED_PORT_TEST_CONNECTIONS`.
                        let headroom = if is_server_port_test_ip {
                            RESERVED_PORT_TEST_CONNECTIONS
                        } else {
                            0
                        };
                        let Some(conn_permit) =
                            super::multi_source::try_acquire_listener_conn(headroom)
                        else {
                            QUEUE_REFUSED_AT_LIMIT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            debug!("Rejecting connection from {peer_addr}: global connection limit reached");
                            drop(stream);
                            continue;
                        };

                        // Enforce per-IP connection limit. Dropping
                        // `conn_permit` on the reject path returns the unit.
                        {
                            let mut counts = server.ip_connection_counts.lock();
                            let count = counts.entry(peer_addr.ip()).or_insert(0);
                            let per_ip_limit = if is_server_port_test_ip {
                                MAX_CONNECTIONS_PER_IP + RESERVED_PORT_TEST_CONNECTIONS
                            } else {
                                MAX_CONNECTIONS_PER_IP
                            };
                            if *count >= per_ip_limit {
                                debug!("Rejecting connection from {peer_addr}: per-IP limit reached");
                                drop(counts);
                                drop(conn_permit);
                                drop(stream);
                                continue;
                            }
                            *count += 1;
                        }
                        let admission_guard = ConnectionAdmissionGuard::new(
                            conn_permit,
                            server.ip_connection_counts.clone(),
                            peer_addr.ip(),
                        );
                        // Counted toward "New Connections / 5s" but never
                        // refused by it: the peer has already crossed the
                        // router, so turning it away protects nothing. See
                        // `multi_source::NEW_CONNS_PER_FIVE`.
                        super::multi_source::note_inbound_connection();
                        let _ = stream.set_nodelay(true);
                        // No SO_SNDBUF here. Setting one turns off Windows'
                        // send autotuning, and a connection can then carry
                        // only that much per round trip: 256 KiB holds one
                        // upload to about 2 MB/s to Europe and 1 MB/s to Asia,
                        // whatever the uplink. Autotuning sizes each buffer to
                        // what its own connection drains in a round trip, so
                        // the `uploaded` counter, which advances when bytes
                        // reach the OS, still runs only about a round trip
                        // ahead of the peer, slow peers included.
                        debug!("Incoming ED2K connection from {peer_addr}");
                        tokio::spawn(async move {
                            let _admission_guard = admission_guard;
                            let result = std::panic::AssertUnwindSafe(
                                server.handle_connection(stream, peer_addr)
                            ).catch_unwind().await;
                            match result {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    let msg = e.to_string();
                                    if msg.contains("end of file") || msg.contains("Connection reset")
                                        || msg.contains("connection reset") || msg.contains("broken pipe")
                                    {
                                        debug!("Probe/short-lived connection from {peer_addr}: {msg}");
                                    } else {
                                        warn!("Connection from {peer_addr} ended: {e}");
                                    }
                                }
                                Err(_panic) => {
                                    error!("Connection handler panicked for {peer_addr}");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        warn!("TCP accept error: {e}");
                    }
                }
            }
            _ = slot_check_interval.tick() => {
                let active = server.active_count.load(std::sync::atomic::Ordering::Relaxed);
                let dynamic_slots = server.compute_dynamic_slot_count();
                if active < dynamic_slots {
                    let queue = server.upload_queue.lock().await;
                    let has_waiters = queue.iter().any(|e| e.current_addr.is_some());
                    let has_dialable_highid = queue.iter().any(|e| {
                        e.current_addr.is_none()
                            && e.is_high_id
                            && e.tcp_port > 0
                            && e.last_ip.is_some_and(push_grant_ip_dialable)
                    });
                    drop(queue);
                    if has_waiters {
                        debug!(
                            "Proactive slot opener: {active}/{dynamic_slots} active, signalling queued clients"
                        );
                        server.slot_notify.notify_waiters();
                    }
                    // eMule AddUpNextClient: dial disconnected HighID winners.
                    if has_dialable_highid {
                        let server = server.clone();
                        tokio::spawn(async move {
                            server.try_add_up_next_client().await;
                        });
                    }
                }

                // eMule Process()-loop maintenance: evict waiting peers whose
                // requested file we no longer share or download. Throttled to
                // ~30 s so the index / transfer-manager scan stays off the
                // per-connection admission path (which only does the cheap
                // age-based purge).
                slot_check_ticks = slot_check_ticks.wrapping_add(1);
                if slot_check_ticks.is_multiple_of(30) {
                    server.purge_unshared_queue_entries().await;
                }
            }
            // LowID callback-serve: the network task asks us to dial a peer and
            // serve it (server `OP_CALLBACKREQUESTED` / KAD buddy `OP_CALLBACK`).
            // Polled fairly with the accept/tick arms (no `biased;` above).
            maybe_req = connect_serve_rx.recv(), if !connect_serve_closed => {
                let req = match maybe_req {
                    Some(r) => r,
                    None => {
                        // Sender dropped (shutdown): stop polling this branch so
                        // the select! doesn't busy-spin on an always-ready None.
                        connect_serve_closed = true;
                        continue;
                    }
                };
                if server.halted_for_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                    debug!("Dropping callback-serve to {}: shutting down", req.peer_addr);
                    continue;
                }
                let peer_ip = req.peer_addr.ip();

                // Draw on the same machine-wide budget the inbound accept path
                // uses, so outbound callback serves can't push the process
                // past the configured connection limit.
                let Some(conn_permit) = super::multi_source::try_acquire_listener_conn(0) else {
                    debug!(
                        "Dropping callback-serve to {}: global connection limit reached",
                        req.peer_addr
                    );
                    continue;
                };
                {
                    let mut counts = server.ip_connection_counts.lock();
                    let count = counts.entry(peer_ip).or_insert(0);
                    if *count >= MAX_CONNECTIONS_PER_IP {
                        debug!(
                            "Dropping callback-serve to {}: per-IP limit reached",
                            req.peer_addr
                        );
                        drop(counts);
                        drop(conn_permit);
                        continue;
                    }
                    *count += 1;
                }
                let admission_guard = ConnectionAdmissionGuard::new(
                    conn_permit,
                    server.ip_connection_counts.clone(),
                    peer_ip,
                );

                let server = server.clone();
                tokio::spawn(async move {
                    let _admission_guard = admission_guard;
                    let result = std::panic::AssertUnwindSafe(server.connect_and_serve(req))
                        .catch_unwind()
                        .await;
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            let msg = e.to_string();
                            if msg.contains("end of file")
                                || msg.contains("Connection reset")
                                || msg.contains("connection reset")
                                || msg.contains("broken pipe")
                                || msg.contains("timed out")
                                || msg.contains("timeout")
                                || msg.contains("tcp connect")
                            {
                                debug!("Callback-serve to {peer_ip} ended: {msg}");
                            } else {
                                warn!("Callback-serve to {peer_ip} ended: {e}");
                            }
                        }
                        Err(_panic) => {
                            error!("Callback-serve handler panicked for {peer_ip}");
                        }
                    }
                });
            }
            // Punch/relay-adopted streams: the network task already completed
            // a QUIC hole-punch or relay-invite websocket connect on our
            // behalf. Same admission checks as a plain inbound accept —
            // including IP filter / ban for a direct stream's IPv4 (a relayed
            // one has none of its own). Bogus addresses are always rejected;
            // `ipfilter.dat` / private blocks honor the live
            // `filter_incoming_connections` toggle like TCP accept.
            maybe_stream = inbound_stream_rx.recv(), if !inbound_stream_closed => {
                let req = match maybe_stream {
                    Some(r) => r,
                    None => {
                        inbound_stream_closed = true;
                        continue;
                    }
                };
                let relayed = req.relayed;
                let peer_addr = if relayed {
                    let session_addr = relayed_session_addr();
                    debug!("Relayed stream via {} recorded as {session_addr}", req.peer_addr);
                    session_addr
                } else {
                    req.peer_addr
                };
                let peer_ip = peer_addr.ip();

                // Same gate as inbound TCP accept: no new upload sessions once
                // shutdown has begun.
                if server.halted_for_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                    debug!(
                        "Rejecting punch/relay-adopted stream from {peer_addr}: shutting down"
                    );
                    continue;
                }

                // A relayed stream is recorded under a stand-in, so neither
                // the filter nor an IP ban says anything about the peer; the
                // session still checks its user hash against the ban list. A
                // direct one always names its real address, so an unspecified
                // one is rejected as bogus rather than let past the filter.
                if let (false, std::net::IpAddr::V4(peer_ipv4)) = (relayed, peer_ip) {
                    if crate::security::is_bogus_v4(peer_ipv4) {
                        debug!("Rejecting punch/relay-adopted stream from bogus IP {peer_addr}");
                        continue;
                    }
                    if server
                        .filter_incoming_connections
                        .load(std::sync::atomic::Ordering::Relaxed)
                    {
                        let blocked = match server.shared_ip_filter.read() {
                            Ok(snap) => snap.is_blocked(peer_ipv4),
                            Err(_poisoned) => {
                                tracing::warn!(
                                    "IP filter lock poisoned while checking punch/relay {peer_addr}; rejecting"
                                );
                                true
                            }
                        };
                        if blocked {
                            info!("IP filter blocked punch/relay-adopted stream from {peer_addr}");
                            continue;
                        }
                    }
                    let banned_check = match server.banned_ips.read() {
                        Ok(banned) => banned.contains(&peer_ipv4),
                        Err(_poisoned) => {
                            tracing::warn!(
                                "Banned-IP lock poisoned while checking punch/relay {peer_addr}; rejecting"
                            );
                            true
                        }
                    };
                    if banned_check {
                        debug!("Rejecting punch/relay-adopted stream from banned IP {peer_addr}");
                        continue;
                    }
                    {
                        let tracker = server.abuse_tracker.lock().await;
                        if tracker.is_banned(&peer_ip) {
                            debug!(
                                "Rejecting punch/relay-adopted stream from auto-banned IP {peer_addr}"
                            );
                            continue;
                        }
                    }
                }

                let Some(conn_permit) = super::multi_source::try_acquire_listener_conn(0) else {
                    debug!(
                        "Dropping punch/relay-adopted stream from {peer_addr}: global connection limit reached"
                    );
                    continue;
                };
                let (count_key, limit) = if relayed && req.friend_relay {
                    (FRIEND_RELAYED_SESSIONS_KEY, MAX_FRIEND_RELAYED_SESSIONS)
                } else if relayed {
                    (RELAYED_SESSIONS_KEY, MAX_RELAYED_SESSIONS)
                } else {
                    (peer_ip, MAX_CONNECTIONS_PER_IP)
                };
                {
                    let mut counts = server.ip_connection_counts.lock();
                    let count = counts.entry(count_key).or_insert(0);
                    if *count >= limit {
                        debug!(
                            "Dropping punch/relay-adopted stream from {peer_addr}: per-IP or relayed-session limit reached"
                        );
                        drop(counts);
                        drop(conn_permit);
                        continue;
                    }
                    *count += 1;
                }
                let admission_guard = ConnectionAdmissionGuard::new(
                    conn_permit,
                    server.ip_connection_counts.clone(),
                    count_key,
                );
                let relay_ip = req.peer_addr.ip();
                let relayed_admission = if relayed && !relay_ip.is_unspecified() {
                    match RelayedAdmission::admit(
                        &server.ip_connection_counts,
                        relay_ip,
                        peer_ip,
                    ) {
                        Some(admission) => Some(admission),
                        None => {
                            debug!(
                                "Dropping relayed stream via {relay_ip}: that relay is at its per-address limit"
                            );
                            continue;
                        }
                    }
                } else {
                    None
                };

                let server = server.clone();
                tokio::spawn(async move {
                    let _admission_guard = admission_guard;
                    let _relayed_admission = relayed_admission;
                    // A coordinated friend-transfer punch makes us the eD2K
                    // initiator; every other adopted stream keeps the inbound
                    // role. Deciding here, rather than inside `run_session`,
                    // keeps the two roles' handshake preambles separate.
                    let result = match req.serve_friend_ember_hash {
                        Some(friend) => std::panic::AssertUnwindSafe(
                            server.serve_punched_friend(
                                peer_addr,
                                req.reader,
                                req.writer,
                                friend,
                            ),
                        )
                        .catch_unwind()
                        .await,
                        None => std::panic::AssertUnwindSafe(
                            server.handle_inbound_stream(
                                peer_addr,
                                req.reader,
                                req.writer,
                                req.relayed,
                            ),
                        )
                        .catch_unwind()
                        .await,
                    };
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            let msg = e.to_string();
                            if msg.contains("end of file") || msg.contains("Connection reset")
                                || msg.contains("connection reset") || msg.contains("broken pipe")
                            {
                                debug!("Punch/relay-adopted stream from {peer_addr}: {msg}");
                            } else {
                                warn!("Punch/relay-adopted stream from {peer_addr} ended: {e}");
                            }
                        }
                        Err(_panic) => {
                            error!("Punch/relay-adopted stream handler panicked for {peer_addr}");
                        }
                    }
                });
            }
            // A download connection whose peer asked us for files on it. The
            // download side is done with the socket; serve those requests
            // instead of letting it close under a peer still waiting.
            maybe_handover = download_handover_rx.recv(), if !download_handover_closed => {
                let Some(handover) = maybe_handover else {
                    download_handover_closed = true;
                    continue;
                };
                if server.halted_for_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                let peer_addr = handover.peer_addr;
                let peer_ip = peer_addr.ip();
                let banned = match (peer_ip, server.banned_ips.read()) {
                    (std::net::IpAddr::V4(v4), Ok(banned)) => banned.contains(&v4),
                    (_, Err(_poisoned)) => true,
                    _ => false,
                };
                if banned || server.abuse_tracker.lock().await.is_banned(&peer_ip) {
                    debug!("Not serving handed-over connection to banned {peer_addr}");
                    continue;
                }
                // One slot of headroom: the download side gives its own back
                // only after handing this over.
                let Some(conn_permit) = super::multi_source::try_acquire_listener_conn(1) else {
                    debug!(
                        "Dropping handed-over connection to {peer_addr}: global connection limit reached"
                    );
                    continue;
                };
                {
                    let mut counts = server.ip_connection_counts.lock();
                    let count = counts.entry(peer_ip).or_insert(0);
                    if *count >= MAX_CONNECTIONS_PER_IP {
                        debug!(
                            "Dropping handed-over connection to {peer_addr}: per-IP limit reached"
                        );
                        drop(counts);
                        drop(conn_permit);
                        continue;
                    }
                    *count += 1;
                }
                let admission_guard = ConnectionAdmissionGuard::new(
                    conn_permit,
                    server.ip_connection_counts.clone(),
                    peer_ip,
                );
                let server = server.clone();
                tokio::spawn(async move {
                    let _admission_guard = admission_guard;
                    let result = std::panic::AssertUnwindSafe(server.serve_handed_over(handover))
                        .catch_unwind()
                        .await;
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => debug!("Handed-over session with {peer_addr} ended: {e}"),
                        Err(_panic) => {
                            error!("Handed-over session handler panicked for {peer_addr}");
                        }
                    }
                });
            }
        }
    }
}

impl UploadHandler {
    /// A secure stream that asked for a chat attachment, a room transfer or a
    /// feed's file instead of an eD2K session: the fallback for a recipient
    /// that could not reach our QUIC port. `first` is the stream type it
    /// opened with.
    ///
    /// Never over a relay. A relay operator forwards sessions as a favour to
    /// friends, and a file would turn that into carrying gigabytes for them.
    async fn serve_file_stream(
        &self,
        first: u8,
        mut reader: Box<dyn AsyncRead + Unpin + Send>,
        mut writer: Box<dyn AsyncWrite + Unpin + Send>,
        peer: super::secure_stream::SecurePeerIdentity,
        relayed: bool,
        deadline: tokio::time::Instant,
    ) -> anyhow::Result<()> {
        use crate::network::ember::{attach, attach_tcp, relay};
        if relayed {
            debug!("Refusing a file stream over a relayed session");
            return Ok(());
        }
        let mut header = [0u8; 7];
        header[0] = first;
        if first == attach::FEED_STREAM_MSG_TYPE {
            // Anyone's: a feed is public, and the request's id is the grant.
            if !matches!(
                tokio::time::timeout_at(deadline, reader.read_exact(&mut header[1..])).await,
                Ok(Ok(_))
            ) {
                return Ok(());
            }
            let served = relay::serve_feed_stream(
                &mut reader,
                &mut writer,
                &header,
                Some(peer.ember_hash),
                &self.bandwidth_limiter,
                Some(&self.credit_manager),
                false,
            )
            .await;
            if let Ok(Some(xfer_id)) = served {
                if attach_tcp::tcp_stream_delivered(&mut reader, &mut writer).await {
                    crate::network::feed_direct::note_downloaded(&xfer_id, peer.ember_hash);
                }
            }
            return Ok(());
        }
        let Some(serve) = self.file_stream_serve.clone() else {
            return Ok(());
        };
        // Only friends are ever granted a chat attachment, and the secure
        // stream has already proven who this is. Refuse a stranger before
        // reading another byte from them.
        if first == attach::ATTACH_STREAM_MSG_TYPE
            && !self.friend_hashes.read().await.contains(&peer.ember_hash)
        {
            debug!("Refusing a chat attachment stream from a non-friend");
            return Ok(());
        }
        if !matches!(
            tokio::time::timeout_at(deadline, reader.read_exact(&mut header[1..])).await,
            Ok(Ok(_))
        ) {
            return Ok(());
        }
        if first == attach::ATTACH_STREAM_MSG_TYPE {
            let Some((served, progress)) = relay::serve_chat_attachment_stream(
                &serve.chat,
                &self.friend_hashes,
                peer.ember_hash,
                peer.ed25519_public_key,
                &mut reader,
                &mut writer,
                &header,
                &self.bandwidth_limiter,
                Some(&self.credit_manager),
            )
            .await
            else {
                return Ok(());
            };
            let delivered =
                served.is_ok() && attach_tcp::tcp_stream_delivered(&mut reader, &mut writer).await;
            progress.finish(&serve.chat.db, &serve.chat.app_handle, delivered);
        } else if first == attach::ROOM_XFER_STREAM_MSG_TYPE {
            let served = relay::serve_room_transfer_stream(
                &serve.room,
                peer.ed25519_public_key,
                &mut reader,
                &mut writer,
                &header,
                &self.bandwidth_limiter,
                Some(&self.credit_manager),
            )
            .await;
            // Completion reaches the event loop as the recipient's done frame;
            // this only holds the connection until the last bytes are read.
            if served.is_ok() {
                let _ = attach_tcp::tcp_stream_delivered(&mut reader, &mut writer).await;
            }
        }
        Ok(())
    }

    fn advertised_tcp_port(&self) -> u16 {
        let p = self
            .advertise_tcp_port
            .load(std::sync::atomic::Ordering::Relaxed);
        if p == 0 {
            self.tcp_port
        } else {
            p
        }
    }

    fn advertised_udp_port(&self) -> u16 {
        let p = self
            .advertise_udp_port
            .load(std::sync::atomic::Ordering::Relaxed);
        if p == 0 {
            self.udp_port
        } else {
            p
        }
    }

    async fn nickname_snapshot(&self) -> String {
        self.nickname.read().await.clone()
    }

    /// Keep the waiting-list entry's file hash in sync when a peer mid-slot
    /// switches files (`OP_SETREQFILEID` / `OP_REQUESTPARTS` / MultiPacket).
    /// Queue scoring and file-priority bonuses key off `QueueEntry::file_hash`.
    async fn sync_queue_file_hash(
        &self,
        identity: &QueueIdentity,
        file_hash: [u8; 16],
        peer_addr: SocketAddr,
        session_tcp_port: u16,
    ) {
        let mut queue = self.upload_queue.lock().await;
        if let Some(entry) = queue.iter_mut().find(|e| e.identity == *identity) {
            if queue_row_owned_by_session(
                entry.current_addr,
                entry.tcp_port,
                peer_addr,
                session_tcp_port,
            ) {
                entry.file_hash = file_hash;
            }
        }
    }

    /// Put a session whose upload slot just ended back on the waiting list so
    /// it gets another turn. `false` when it could not be: a different client
    /// holds its row, or the queue is full.
    #[allow(clippy::too_many_arguments)]
    async fn requeue_after_slot(
        &self,
        queue_identity: &QueueIdentity,
        peer_addr: SocketAddr,
        peer_user_hash: [u8; 16],
        hello_caps: &PeerCapabilities,
        peer_ember_hash: Option<[u8; 16]>,
        secure_v2_authenticated: bool,
        current_file_hash: Option<[u8; 16]>,
        queue_join_time: std::time::Instant,
        credit_peer_ip: u32,
    ) -> bool {
        // Same PoP gate as the initial queue-insertion
        // site: re-admitting after session-expire
        // uses the CURRENT verification state. If the
        // peer authenticated earlier on this session
        // and the flag is still true, they re-enter
        // with friend priority; if auth never
        // completed, they re-enter as a regular peer.
        let is_verified_friend =
            live_secure_friend_member(&self.friend_hashes, peer_ember_hash, secure_v2_authenticated)
                .await;
        // As at the insertion site: admission stays
        // on plain friendship, the score override does not.
        let friend_slot_priority =
            friend_slot_takes_priority(is_verified_friend, hello_caps, peer_addr);
        let cm = self.credit_manager.read().await;
        let idx_snap = self.local_index.read().await;
        let mut queue = self.upload_queue.lock().await;
        if let Some(entry) = queue.iter_mut().find(|e| e.identity == *queue_identity) {
            // Same live-session bind as the initial
            // queue-insertion site: while this session
            // was uploading its row was removed, so
            // another connection claiming this
            // `user_hash` may have inserted a fresh
            // row. Do not hijack a waiter's row bound
            // to a different IP or advertised port;
            // refuse and let the caller drop the session.
            // Same IP + Hello-advertised port takes
            // the row over. Preserve seniority only
            // when `current_addr` is `None` (reconnect).
            let bound_addr = entry.current_addr;
            if !queue_row_reclaimable_by_session(
                entry,
                peer_addr,
                hello_caps.tcp_port,
                proven_session_ember_pubkey(secure_v2_authenticated, hello_caps),
            ) {
                return false;
            }
            let same_session = bound_addr == Some(peer_addr);
            if !same_session {
                entry.is_friend_slot = false;
                entry.ember_verified = false;
            }
            entry.current_addr = Some(peer_addr);
            entry.last_ip = Some(peer_addr.ip());
            entry.credit_ip = credit_peer_ip;
            entry.udp_port = hello_caps.udp_port;
            entry.tcp_port = hello_caps.tcp_port;
            entry.crypt_options = hello_caps.crypt_options_byte();
            entry.is_high_id = peer_is_high_id_for_queue(hello_caps, peer_addr);
            entry.user_hash = peer_user_hash;
            entry.file_hash = current_file_hash.unwrap_or([0u8; 16]);
            entry.peer_name = hello_caps.peer_name.clone();
            entry.client_software = client_software_from_caps(hello_caps);
            entry.ember_features = hello_caps.ember_features;
            // The slot just spent was this peer's turn. A row it queued
            // meanwhile must not keep the older wait, or the peer outscores
            // every waiter and takes the slot straight back.
            entry.join_time = queue_join_time;
            if friend_slot_priority {
                entry.is_friend_slot = true;
            }
            // Re-entry after session end: refresh
            // the Ember verification snapshot. As
            // with `is_friend_slot` we only
            // upgrade here, never downgrade within
            // the same session — once a peer has
            // proved its key on a secure-v2 session
            // the queue entry keeps that fact through
            // re-admission (a session change
            // already reset it to `false` above).
            if secure_v2_authenticated {
                entry.ember_verified = true;
            }
            // A new session always re-learns the key; the
            // same session only fills one in if it had none.
            if !same_session || entry.ember_pubkey.is_none() {
                entry.ember_pubkey = hello_caps.ember_pubkey;
            }
            true
        } else if queue.len() < MAX_UPLOAD_QUEUE_SIZE {
            queue.push(queue_entry_from_hello(
                queue_identity.clone(),
                peer_addr,
                peer_user_hash,
                current_file_hash.unwrap_or([0u8; 16]),
                queue_join_time,
                hello_caps,
                friend_slot_priority,
                secure_v2_authenticated,
                credit_peer_ip,
            ));
            true
        } else if queue.len() < HARD_UPLOAD_QUEUE_SIZE {
            // eMule soft→hard: CombinedFilePrioAndCredit (no wait)
            let new_fh = current_file_hash.unwrap_or([0u8; 16]);
            let ember_verified = secure_v2_authenticated;
            let peer_ip = credit_peer_ip;
            let queued = QueuedPerFile::new(&queue);
            let new_combined = combined_file_prio_and_credit(
                &cm,
                &idx_snap,
                &queued,
                &peer_user_hash,
                new_fh,
                peer_ip,
            );
            let avg_combined =
                average_combined_prio_and_credit(&cm, &idx_snap, &queued, &queue);
            if soft_zone_should_admit(is_verified_friend, new_combined, avg_combined) {
                queue.push(queue_entry_from_hello(
                    queue_identity.clone(),
                    peer_addr,
                    peer_user_hash,
                    new_fh,
                    queue_join_time,
                    hello_caps,
                    friend_slot_priority,
                    ember_verified,
                    credit_peer_ip,
                ));
                true
            } else {
                false
            }
        } else {
            false
        }
    }

    /// True when the share index **or** the known.met snapshot marks this
    /// hash friends-only. Index covers live library rows; the snapshot covers
    /// flags that exist only in known.met (see [`SharedFriendsOnlyHashes`]).
    async fn hash_is_friends_only(&self, file_hash: &[u8; 16]) -> bool {
        let snapshot_hit = friends_only_snapshot_contains(&self.friends_only_hashes, file_hash);
        let snapshot_ready = friends_only_snapshot_ready(&self.friends_only_hashes);
        let index_friends_only = {
            let index = self.local_index.read().await;
            index
                .get_by_hash(&hex::encode(file_hash))
                .map(|f| f.friends_only)
        };
        friends_only_from_sources(snapshot_hit, snapshot_ready, index_friends_only)
    }

    /// Our in-progress copy of `file_hash`, when there is one, came from a
    /// friend who restricts it. Only the partial path may consult this: a
    /// complete copy in the library carries the user's own scope.
    async fn partial_restricted_by_friend(&self, file_hash: &[u8; 16]) -> bool {
        let mgr = self.transfer_manager.read().await;
        download_restricted_by_friend(&mgr, &hex::encode(file_hash))
    }

    /// `file_hash` cannot be served to this peer, and not because the
    /// friends-only catalog is still loading: until it lands every indexed
    /// file is refused to strangers alike, which passes. Gone means a
    /// download cancelled here, a file deleted or unshared, or one now
    /// restricted, which the peer is told alike.
    async fn upload_file_gone(&self, file_hash: &[u8; 16], peer: PeerFileAccess) -> bool {
        friends_only_snapshot_ready(&self.friends_only_hashes) && self.resolve_upload_file(file_hash, peer).await.is_none()
    }

    /// Charge a file request we could not serve — answered with
    /// `OP_FILEREQANSNOFIL`, or an `OP_REQUESTPARTS` switch to the file that
    /// ended the slot with `OP_OUTOFPARTREQS` — to the hash-probe counter
    /// (see `AbuseTracker::record_file_not_found`).
    /// Nothing is charged while the friends-only catalog is still loading:
    /// every indexed file is refused to strangers alike until it lands, so
    /// those misses say nothing about the asker.
    ///
    /// Nor for anything a mutual friend asks on a session that proved it
    /// (secure v2). The exemption has to cover every miss, not just
    /// restricted ones, or whether a ban follows would tell restricted from
    /// absent. A friend identity merely claimed in cleartext buys nothing:
    /// anyone can name a friend's user hash, and that made the counter, and
    /// the ban behind it, optional for a prober.
    async fn note_unservable_file_request(
        &self,
        peer_ip: std::net::IpAddr,
        peer: PeerFileAccess,
        file_hash: [u8; 16],
    ) {
        if !friends_only_snapshot_ready(&self.friends_only_hashes) {
            return;
        }
        if mutual_friend_access(
            &self.friend_hashes,
            &self.mutual_friend_hashes,
            peer.ember_hash,
            peer.secure_v2_authenticated,
        )
        .await
        {
            return;
        }
        let banned = self
            .abuse_tracker
            .lock()
            .await
            .record_file_not_found(peer_ip, file_hash);
        if banned {
            self.emit_auto_ban(peer_ip, "excessive file-not-found requests (hash probing)")
                .await;
        }
    }

    /// Resolve a requested hash to a servable file.
    ///
    /// `peer` carries the requester's authenticated identity on *this*
    /// session and is the sole key to friends-only files. Callers that have
    /// no cryptographic identity for the peer — plain eMule sockets, the UDP
    /// reask path, server-driven serves — pass [`PeerFileAccess::ANONYMOUS`]
    /// and can never reach restricted content.
    async fn resolve_upload_file(
        &self,
        file_hash: &[u8; 16],
        peer: PeerFileAccess,
    ) -> Option<ResolvedUploadFile> {
        let hash_hex = hex::encode(file_hash);
        if let Some(file) = {
            let index = self.local_index.read().await;
            index.get_by_hash(&hash_hex).cloned()
        } {
            'shared: {
                // Respect the user's "shared" toggle: unsharing a completed file
                // stops it from being offered/published (see
                // `build_shared_files_answer`'s `is_public_listable` filter),
                // but a peer that already learned the hash before the toggle (KAD
                // publish, source exchange, a friend's known-sources cache, …)
                // could otherwise still pull it straight from the index forever.
                // Break out (instead of returning) so an in-progress download of
                // the same hash can still fall through to the transfer-manager
                // branch below — `shared` only governs completed, indexed files.
                if !row_is_offered(&file, file_hash, &self.friends_only_hashes) {
                    tracing::debug!("Rejecting resolve for unshared file: {}", hash_hex);
                    break 'shared;
                }
                // A friends-only file is served only to an authenticated mutual
                // friend. Unlike the `shared` check above this returns outright
                // instead of breaking: `shared` governs whether the library
                // offers a completed file, so falling through to an in-progress
                // download of the same hash is reasonable, but friends-only is a
                // restriction on the *content*. Breaking here handed the bytes
                // to the transfer-manager branch below, which has no membership
                // check, so any anonymous peer holding the hash could pull a
                // restricted file for as long as a download of it was live.
                //
                // The membership lookup is deliberately inside this branch so
                // the overwhelmingly common public-file path never pays for
                // the lock.
                if self.hash_is_friends_only(file_hash).await
                    && !mutual_friend_access(
                        &self.friend_hashes,
                        &self.mutual_friend_hashes,
                        peer.ember_hash,
                        peer.secure_v2_authenticated,
                    )
                    .await
                {
                    tracing::debug!(
                        "Rejecting resolve for friends-only file from non-friend: {}",
                        hash_hex
                    );
                    return None;
                }
                let path = PathBuf::from(&file.path);
                let is_partial = path.extension().map(|e| e == "part").unwrap_or(false);
                // Always enforce containment, including for `.part` entries: the
                // served file must canonicalize to a location inside a shared
                // folder or a download root. Previously this check was skipped
                // when `shared_folders` was empty, which meant a stale index entry
                // could still be served after the user cleared all shares; it was
                // also skipped entirely for `.part` index entries, so a stale or
                // tampered index row pointing at an out-of-root partial could be
                // served. The indexer never indexes `*.part`, so a legitimate
                // partial inside a shared/download root still passes this check —
                // enforcing it for partials is pure hardening with no impact on
                // serving real in-root partials. Download partials served from the
                // transfer manager use the `Temp/{id}.part` path below.
                // Build the allowed-roots snapshot under the lock, then drop the
                // read guard *before* the blocking canonicalize below so the
                // `shared_folders` lock is never held across an `.await`.
                let allowed: Vec<String> = {
                    let folders = self.shared_folders.read().await;
                    let mut allowed: Vec<String> = folders.clone();
                    let download_folder = self.download_folders.read().current.clone();
                    allowed.push(download_folder.to_string_lossy().to_string());
                    allowed.push(download_folder.join("Downloads").to_string_lossy().to_string());
                    allowed
                };
                // `canonicalize` is a blocking filesystem syscall; run it (and the
                // pure containment check that consumes its result) on the blocking
                // pool so it never stalls a Tokio worker. Fail closed (reject) on a
                // join error.
                let path_for_check = path.clone();
                let allowed_for_open = allowed.clone();
                let opened = tokio::task::spawn_blocking(move || {
                    crate::security::filesystem::open_existing_approved(
                        &path_for_check,
                        &allowed_for_open,
                        false,
                    )
                })
                .await
                .ok()?;
                let (verified_path, opened) = match opened {
                    Ok(opened) => opened,
                    Err(error) => {
                        note_upload_refusal(&path, &allowed, &error);
                        return None;
                    }
                };
                return Some(ResolvedUploadFile {
                    name: file.name,
                    path: verified_path,
                    opened,
                    allowed_roots: allowed,
                    size: file.size,
                    aich_hash_hex: file.aich_hash,
                    is_partial,
                });
            }
        }

        // A feed's list: served to anyone, from the feeds folder alone, and
        // never in the index (see `sharing::feed_files`).
        if let Some(share) = crate::sharing::feed_files::hidden_share(file_hash) {
            let root = share.path.parent().map(|dir| dir.to_string_lossy().into_owned())?;
            let allowed = vec![root];
            let path = share.path.clone();
            let allowed_for_open = allowed.clone();
            let opened = tokio::task::spawn_blocking(move || {
                crate::security::filesystem::open_existing_approved(&path, &allowed_for_open, false)
            })
            .await
            .ok()?;
            return match opened {
                Ok((verified_path, opened)) => Some(ResolvedUploadFile {
                    name: share.name,
                    path: verified_path,
                    opened,
                    allowed_roots: allowed,
                    size: share.size,
                    aich_hash_hex: String::new(),
                    is_partial: false,
                }),
                Err(error) => {
                    note_upload_refusal(&share.path, &allowed, &error);
                    None
                }
            };
        }

        // Unshared index rows `break` into this `.part` branch, and hashes
        // that exist only in known.met never enter the index branch at all.
        // Either way, friends-only content must not leave for a stranger.
        if (self.hash_is_friends_only(file_hash).await
            || self.partial_restricted_by_friend(file_hash).await)
            && !mutual_friend_access(
                &self.friend_hashes,
                &self.mutual_friend_hashes,
                peer.ember_hash,
                peer.secure_v2_authenticated,
            )
            .await
        {
            tracing::debug!(
                "Rejecting resolve for friends-only partial from non-friend: {}",
                hash_hex
            );
            return None;
        }

        // A feed's download is private, its partial served to nobody (see
        // `sharing::feed_downloads`).
        let servable = |t: &&crate::types::Transfer| {
            t.direction == TransferDirection::Download
                && t.file_hash == hash_hex
                && !crate::sharing::feed_downloads::is_private(&t.id)
        };
        let transfer = {
            let mgr = self.transfer_manager.read().await;
            mgr.active
                .values()
                .find(servable)
                .cloned()
                .or_else(|| mgr.queue.iter().find(servable).cloned())
        }?;

        let folders = self.download_folders.read().clone();
        let transfer_id = transfer.id.clone();
        let (allowed, verified_part, opened) = tokio::task::spawn_blocking(move || {
            let part_folder = folders.part_folder_for(&transfer_id);
            let part_path = part_folder.join("Temp").join(format!("{transfer_id}.part"));
            if !part_path.exists() {
                return None;
            }
            let allowed = vec![part_folder.to_string_lossy().into_owned()];
            let (verified, opened) =
                crate::security::filesystem::open_existing_approved(&part_path, &allowed, false)
                    .ok()?;
            Some((allowed, verified, opened))
        })
        .await
        .ok()
        .flatten()?;

        Some(ResolvedUploadFile {
            name: transfer.file_name,
            path: verified_part,
            opened,
            allowed_roots: allowed,
            size: transfer.total_size,
            aich_hash_hex: String::new(),
            is_partial: true,
        })
    }

    /// The source-exchange answer for `file_hash`, if `asker` is due one and
    /// we know any sources. eMule sends nothing when `CreateSrcInfoPacket` has
    /// no sources to list, nor to a client asking again too soon (see
    /// [`SxAnswerLimiter`]). The caller has already checked the peer may learn
    /// this file's sources at all.
    async fn source_exchange_answer(
        &self,
        asker: &QueueIdentity,
        file_hash: &[u8; 16],
        peer_ip: IpAddr,
        kind: SxAnswerKind,
    ) -> Option<(u8, Vec<u8>)> {
        // The indexer never lists a `.part`, so a hash missing from the index
        // is one we are still downloading.
        let is_partial = self
            .local_index
            .read()
            .await
            .get_by_hash(&hex::encode(file_hash))
            .is_none();
        let exclude_ip = match peer_ip {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        };
        let sm = self.source_manager.read().await;
        let source_count = sm.source_count(file_hash);
        if !self.sx_answers.lock().try_answer(
            &(asker.clone(), budget_ip(peer_ip)),
            std::time::Instant::now(),
            is_partial,
            source_count,
        ) {
            return None;
        }
        let (opcode, resp) = match kind {
            SxAnswerKind::V1(version) => (
                OP_ANSWERSOURCES,
                sm.build_answer_sources1_versioned(file_hash, exclude_ip, version),
            ),
            SxAnswerKind::V2(version) => (
                OP_ANSWERSOURCES2,
                sm.build_answer_sources2_versioned(file_hash, exclude_ip, version),
            ),
        };
        (sx_answer_source_count(kind, &resp) > 0).then_some((opcode, resp))
    }

    /// Whether this peer may learn our source list for `file_hash`.
    ///
    /// Public-listable shares and in-progress public downloads: yes.
    /// Friends-only hashes: only an authenticated mutual friend.
    /// Arbitrary hashes we happen to have in SourceManager: no.
    ///
    /// Does not use [`Self::resolve_upload_file`]: an unshared friends-only
    /// index row `break`s into the in-progress `.part` branch there, which
    /// would treat "we are downloading it" as a public SX yes. known.met-only
    /// flags are read from [`Self::friends_only_hashes`], not the index.
    async fn may_answer_source_exchange(
        &self,
        file_hash: &[u8; 16],
        peer: PeerFileAccess,
    ) -> bool {
        let hash_hex = hex::encode(file_hash);
        let public_share = {
            let index = self.local_index.read().await;
            index
                .get_by_hash(&hash_hex)
                .is_some_and(|f| {
                    f.is_public_listable() && row_is_offered(f, file_hash, &self.friends_only_hashes)
                })
        };
        if self.hash_is_friends_only(file_hash).await {
            return mutual_friend_access(
                &self.friend_hashes,
                &self.mutual_friend_hashes,
                peer.ember_hash,
                peer.secure_v2_authenticated,
            )
            .await;
        }
        if public_share {
            return true;
        }
        let live_download = {
            let mgr = self.transfer_manager.read().await;
            mgr.active
                .values()
                .chain(mgr.queue.iter())
                // A feed's download is private: asking for its sources is
                // refused as for a file we do not have.
                .find(|t| {
                    t.direction == TransferDirection::Download
                        && t.file_hash == hash_hex
                        && !crate::sharing::feed_downloads::is_private(&t.id)
                        && !matches!(
                            t.status,
                            TransferStatus::Completed | TransferStatus::Failed
                        )
                })
                .map(|t| t.friends_only)
        };
        match live_download {
            Some(true) => {
                mutual_friend_access(
                    &self.friend_hashes,
                    &self.mutual_friend_hashes,
                    peer.ember_hash,
                    peer.secure_v2_authenticated,
                )
                .await
            }
            Some(false) => true,
            None => false,
        }
    }

    /// Build the `OP_ASKSHAREDFILESANSWER` payload: `<count 4>(<HASH
    /// 16><ID 4><PORT 2><1 Tag_set>)[count]` — the same per-file shape
    /// eMule's `SharedFileList.cpp` uses for `OP_OFFERFILES` (see
    /// `server::offer_files_chunk`), reusing the shared `write_ed2k_tag`
    /// encoder rather than a third copy of the tag-writing logic.
    ///
    /// Only files the user actively shares (`FileInfo::shared`) are
    /// included — this mirrors what the Settings/Library UI calls "shared",
    /// not in-progress downloads. Our ID and port are the real ones (not the
    /// server's magic compression IDs) when we are HighID; see
    /// [`browse_answer_owner`].
    async fn build_shared_files_answer(&self, peer_supports_large_files: bool) -> Vec<u8> {
        // Real libraries rarely exceed a few hundred thousand files; this
        // bounds the worst case (huge or pathological index) so a single
        // browse request can't force us to build and hold an unbounded
        // buffer in memory before it's flushed to a peer's socket.
        const MAX_BROWSE_ANSWER_FILES: usize = 50_000;

        // Browse is an *advertise* surface, so it owes the same fail-closed
        // friends-only rule as the serve path — `is_public_listable()` alone
        // trusts the live index row, and a share-scan that re-discovered a
        // restricted file before known.met was absorbed leaves that row
        // reading `friends_only: false`. `resolve_upload_file` already refuses
        // to hand out the bytes in that window, but listing the file still
        // disclosed its name, hash and size to an anonymous peer. Consulting
        // the snapshot here (rather than `hash_is_friends_only`, which takes
        // the index lock we are already holding) keeps every advertise and
        // serve path on one source of truth.
        let snapshot_ready = friends_only_snapshot_ready(&self.friends_only_hashes);
        let files: Vec<(String, String, u64, String)> = {
            let index = self.local_index.read().await;
            index
                .all_files()
                .iter()
                .filter(|f| {
                    if !f.is_friend_visible() {
                        return false;
                    }
                    let snapshot_hit = crate::network::parse_ed2k_hash16(&f.hash).is_some_and(|h| {
                        friends_only_snapshot_contains(&self.friends_only_hashes, &h)
                            || unshared_snapshot_contains(&self.friends_only_hashes, &h)
                    });
                    !friends_only_from_sources(snapshot_hit, snapshot_ready, Some(f.friends_only))
                })
                .take(MAX_BROWSE_ANSWER_FILES)
                .map(|f| (f.hash.clone(), f.name.clone(), f.size, f.extension.clone()))
                .collect()
        };

        let (client_id, tcp_port) =
            browse_answer_owner(hello_client_id(), self.advertised_tcp_port());
        encode_shared_files_answer(&files, client_id, tcp_port, peer_supports_large_files)
    }

    /// The browsable set, with the folder each file sits in.
    ///
    /// Shared with [`Self::build_shared_files_answer`]'s filter deliberately:
    /// the directory browse must disclose exactly what the flat browse already
    /// does and nothing more, so both derive from one predicate rather than two
    /// that could drift apart. A friends-only file that the flat answer hides
    /// must not become visible just because eMule asked the other way.
    async fn browsable_files_by_folder(&self) -> Vec<(String, (String, String, u64, String))> {
        const MAX_BROWSE_ANSWER_FILES: usize = 50_000;
        let snapshot_ready = friends_only_snapshot_ready(&self.friends_only_hashes);
        let index = self.local_index.read().await;
        index
            .all_files()
            .iter()
            .filter(|f| {
                if !f.is_friend_visible() {
                    return false;
                }
                let snapshot_hit = crate::network::parse_ed2k_hash16(&f.hash).is_some_and(|h| {
                    friends_only_snapshot_contains(&self.friends_only_hashes, &h)
                        || unshared_snapshot_contains(&self.friends_only_hashes, &h)
                });
                !friends_only_from_sources(snapshot_hit, snapshot_ready, Some(f.friends_only))
            })
            .take(MAX_BROWSE_ANSWER_FILES)
            .map(|f| {
                (
                    f.folder.clone(),
                    (f.hash.clone(), f.name.clone(), f.size, f.extension.clone()),
                )
            })
            .collect()
    }

    /// The directory name a peer sees for a file's folder.
    ///
    /// The *basename*, never the full path. eMule solves the same problem with
    /// a generated pseudonym and a lookup table (`GetPseudoDirName`), for the
    /// reason the table exists: the real path is `C:\Users\<name>\...` and
    /// handing it to an anonymous peer discloses the account name and the
    /// library's layout. A basename is recognisable to the person browsing and
    /// carries none of that.
    ///
    /// Stateless, where eMule's is not: two shared folders with the same
    /// basename collapse into one listing rather than being told apart. That is
    /// a cosmetic merge in a browse, and it buys away an entire table of
    /// per-connection state that would have to be reset, bounded and expired.
    fn browse_dir_label(folder: &str) -> String {
        std::path::Path::new(folder)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| super::messages::OP_OTHER_SHARED_FILES.to_string())
    }

    /// A directory label or file name as sent to a peer: unchanged for one that
    /// claimed Unicode support, folded to ASCII for one that did not.
    ///
    /// eMule picks the encoding per peer: `GetUnicodeSupport()` feeds
    /// `CFileDataIO::WriteString`, which writes raw UTF-8 only for a Unicode
    /// peer and the local ANSI codepage otherwise (`SafeFile.cpp:170-192`).
    /// Ember writes UTF-8 unconditionally, and copying eMule properly would mean
    /// picking a codepage for a peer whose locale we do not know — guess wrong
    /// and the name is corrupted for a peer that would otherwise have read it.
    ///
    /// ASCII sidesteps the question entirely, because it is a subset of every
    /// ANSI codepage: a folded label decodes to the same characters whatever the
    /// peer assumes it is reading. So a non-ASCII folder name is degraded rather
    /// than turned into mojibake, and only for a peer that told us it cannot
    /// read anything else. eMule's own ANSI conversion substitutes for an
    /// unmappable character in the same way.
    fn name_for_peer(label: &str, peer_supports_unicode: bool) -> String {
        if peer_supports_unicode || label.is_ascii() {
            return label.to_string();
        }
        label
            .chars()
            .map(|c| if c.is_ascii() { c } else { '_' })
            .collect()
    }

    async fn build_dir_browse_listing(&self, peer_supports_unicode: bool) -> DirBrowseListing {
        DirBrowseListing::build(
            self.browsable_files_by_folder().await,
            peer_supports_unicode,
            MAX_DIR_BROWSE_ANSWERS_PER_SESSION as usize,
        )
    }

    /// `OP_ASKSHAREDFILESDIRANS`: the requested directory echoed back, then the
    /// same body as the flat answer.
    fn build_shared_files_dir_answer(
        &self,
        requested: &str,
        files: &[BrowseEntry],
        peer_supports_large_files: bool,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        // Echoed verbatim, as eMule does with `strOrgReqDir` — the asker keys
        // its pending request on the exact string it sent.
        super::messages::write_ed2k_string(&mut buf, requested);
        let (client_id, tcp_port) =
            browse_answer_owner(hello_client_id(), self.advertised_tcp_port());
        buf.extend_from_slice(&encode_shared_files_answer(
            files,
            client_id,
            tcp_port,
            peer_supports_large_files,
        ));
        buf
    }

    /// Periodic eMule-style queue maintenance: evict waiting peers whose
    /// requested file we no longer offer.
    ///
    /// eMule's `FindBestClientInQueue` / `CheckForTimeOver` drop a queued client
    /// when `theApp.sharedfiles->GetFileByID(uploadfileid)` returns null (the
    /// file was un-shared or removed). We mirror that with a cheap, in-memory
    /// predicate — present in the shared index OR backed by a download (active
    /// or queued) in the transfer manager — deliberately avoiding the per-file
    /// `canonicalize`/`exists` work that `resolve_upload_file` does, so this can
    /// run on the slow maintenance timer instead of the hot admission path
    /// (which keeps doing only the cheap `MAX_PURGEQUEUETIME` age sweep). The
    /// test errs toward KEEPING an entry (membership only, no filesystem probe),
    /// so a file we're still sharing or downloading is never purged out from
    /// under a waiting peer; the serve path still does the authoritative
    /// resolution.
    ///
    /// Entries with the all-zero placeholder hash (peer queued before naming a
    /// file) are skipped — they have no file to compare against yet and are
    /// reaped by the age sweep instead.
    ///
    /// Lock discipline: holds at most ONE of `upload_queue`, `local_index`,
    /// `transfer_manager` at any moment (never nested), so it cannot deadlock
    /// against paths that take those locks in any order.
    async fn purge_unshared_queue_entries(&self) {
        // 1. Distinct, named file hashes currently in the queue.
        let hashes: Vec<[u8; 16]> = {
            let queue = self.upload_queue.lock().await;
            QUEUE_WAITING.store(queue.len(), std::sync::atomic::Ordering::Relaxed);
            if queue.is_empty() {
                return;
            }
            let mut set: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
            for e in queue.iter() {
                if e.file_hash != [0u8; 16] {
                    set.insert(e.file_hash);
                }
            }
            set.into_iter().collect()
        };
        if hashes.is_empty() {
            return;
        }

        // 2. Snapshot membership under each lock SEPARATELY (never nested, per
        //    the lock discipline noted above): which queued hashes are still in
        //    the shared index, then which are still backed by a download.
        let shared: std::collections::HashSet<[u8; 16]> = {
            let index = self.local_index.read().await;
            hashes
                .iter()
                .copied()
                .filter(|h| index_offers_hash(&index, h) || crate::sharing::feed_files::hidden_share(h).is_some())
                .collect()
        };
        // Short-circuit: if every queued file is still shared there is nothing
        // to purge, and we can skip taking the transfer-manager lock entirely.
        if shared.len() == hashes.len() {
            return;
        }
        let downloading: std::collections::HashSet<[u8; 16]> = {
            let mgr = self.transfer_manager.read().await;
            hashes
                .iter()
                .copied()
                .filter(|h| {
                    let hex_h = hex::encode(h);
                    mgr.active
                        .values()
                        .any(|t| t.direction == TransferDirection::Download && t.file_hash == hex_h)
                        || mgr.queue.iter().any(|t| {
                            t.direction == TransferDirection::Download && t.file_hash == hex_h
                        })
                })
                .collect()
        };

        let unserveable =
            unshared_purge_hashes(&hashes, |h| shared.contains(h), |h| downloading.contains(h));
        if unserveable.is_empty() {
            return;
        }

        // 3. Evict the orphaned waiters.
        let removed = {
            let mut queue = self.upload_queue.lock().await;
            let before = queue.len();
            queue.retain(|e| !unserveable.contains(&e.file_hash));
            QUEUE_WAITING.store(queue.len(), std::sync::atomic::Ordering::Relaxed);
            before - queue.len()
        };
        QUEUE_DROPPED_UNSHARED.fetch_add(removed as u64, std::sync::atomic::Ordering::Relaxed);
        if removed > 0 {
            debug!(
                "Upload queue: purged {removed} waiting peer(s) for {} file(s) no longer shared or downloading (eMule file-gone queue purge)",
                unserveable.len()
            );
        }
    }

    /// One "request" per file per incoming connection (eMule-style asked count).
    async fn record_share_request_once(&self, hash: &[u8; 16], recorded: &mut Option<[u8; 16]>) {
        if recorded.as_ref() == Some(hash) {
            return;
        }
        *recorded = Some(*hash);
        let _ = self
            .upload_event_tx
            .send(UploadEvent {
                transfer_id: String::new(),
                kind: UploadEventKind::ShareInterest {
                    file_hash: hex::encode(hash),
                    inc_requests: 1,
                    inc_accepted: 0,
                },
            })
            .await;
    }

    async fn record_share_accepted(&self, hash: &[u8; 16]) {
        let _ = self
            .upload_event_tx
            .send(UploadEvent {
                transfer_id: String::new(),
                kind: UploadEventKind::ShareInterest {
                    file_hash: hex::encode(hash),
                    inc_requests: 0,
                    inc_accepted: 1,
                },
            })
            .await;
    }

    /// A fresh upload row id, with the control Cancel reaches the session
    /// through. Registered before `Started` is sent: the row itself appears
    /// and disappears between the session's checks, so its absence cannot
    /// tell a cancel from a row the network loop has not added yet.
    async fn new_upload_row(&self) -> (String, Arc<TransferControl>) {
        let tid = uuid::Uuid::new_v4().to_string();
        let control = TransferControl::new();
        self.transfer_manager
            .write()
            .await
            .register_control(&tid, control.clone());
        (tid, control)
    }

    /// The identities holding a slot right now, for the selection sites that
    /// must pass them over (see [`best_waiter`]).
    fn slot_holder_snapshot(&self) -> HashSet<QueueIdentity> {
        self.slot_holders.lock().clone()
    }

    /// How many upload slots may be open right now. The arithmetic lives in
    /// [`dynamic_slot_target`]; this gathers its inputs. A configured max of 0
    /// is Auto: the bandwidth terms decide alone, up to eMule's slot ceiling.
    fn compute_dynamic_slot_count(&self) -> usize {
        let active = self.active_count.load(std::sync::atomic::Ordering::Relaxed);
        let max_slots = match self
            .max_concurrent_uploads
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            0 => MAX_UP_CLIENTS_ALLOWED,
            n => n,
        };
        let mut slot_rates: Vec<u64> = self.slot_rates.lock().values().copied().collect();
        slot_rates.sort_unstable();
        dynamic_slot_target(
            active,
            max_slots,
            self.bandwidth_limiter.smoothed_upload_speed(),
            self.bandwidth_limiter.effective_upload_rate(),
            &slot_rates,
        )
    }

    async fn hello_options(&self) -> HelloOptions {
        // Set while connecting too, for the port test; only a logged-in
        // server is one a peer can reach us through.
        let server = if super::server::server_session_up() {
            *self.shared_server_addr.read().await
        } else {
            None
        };
        let server_ip = server
            .and_then(|addr| match addr.ip() {
                IpAddr::V4(v4) => Some(u32::from_le_bytes(v4.octets())),
                _ => None,
            })
            .unwrap_or(0);
        let server_port = server.map(|addr| addr.port()).unwrap_or(0);
        HelloOptions {
            udp_port: self.advertised_udp_port(),
            kad_port: self.advertised_udp_port(),
            supports_crypt_layer: self
                .obfuscation_enabled
                .load(std::sync::atomic::Ordering::Relaxed),
            requests_crypt_layer: self
                .obfuscation_enabled
                .load(std::sync::atomic::Ordering::Relaxed),
            requires_crypt_layer: false,
            supports_direct_udp_callback: crate::network::kad::firewall::advertised_direct_udp_callback(),
            supports_captcha: false,
            server_ip,
            server_port,
            kad_version: 0x09,
        }
    }

    /// eMule `SendCommentInfo` (`UploadClient.cpp`): our rating and comment
    /// for the file, once per file the peer turns to (eMule's
    /// `m_bCommentDirty`, set when the upload file changes), and only to a
    /// peer that speaks the extended protocol and accepts comments.
    async fn send_comment_info<W: AsyncWriteExt + Unpin + ?Sized>(
        &self,
        writer: &mut W,
        file_hash: &[u8; 16],
        hello_caps: &PeerCapabilities,
        sent_for: &mut Option<[u8; 16]>,
    ) -> anyhow::Result<()> {
        if !hello_caps.ext_protocol || hello_caps.comments_ver < 1 || *sent_for == Some(*file_hash) {
            return Ok(());
        }
        *sent_for = Some(*file_hash);
        let hash_hex = hex::encode(file_hash);
        let (rating, comment) = {
            let cm = self.comment_manager.read().await;
            let (rating, comment) = cm.get_our_comment(&hash_hex);
            (rating, comment.to_string())
        };
        if rating == 0 && comment.is_empty() {
            return Ok(());
        }
        let payload = encode_file_desc(rating, &comment, hello_caps.supports_unicode);
        self.bandwidth_limiter.charge_upload((6 + payload.len()) as u64);
        write_packet_async(writer, OP_EMULEPROT, OP_FILEDESC, &payload).await?;
        Ok(())
    }

    /// Route an upload-listener auto-ban (abuse tracker: request
    /// flooding / hash probing) back to the network task so it lands in
    /// the canonical `state.banned_ips` set (UDP + download enforcement)
    /// and is persisted — mirroring the AddRequestCount path. ed2k is
    /// IPv4-only, so a pure-IPv6 peer (which can't be ban-set keyed) is
    /// dropped here; the abuse tracker's own per-connection enforcement
    /// still applies in that case.
    /// Tell the network loop an ed2k client asked for our shared-file list.
    ///
    /// Best effort: the peer's answer has already gone out, and a full event
    /// channel must not hold it up, so the notice is dropped rather than
    /// awaited.
    fn note_shares_browsed(
        &self,
        peer_addr: std::net::SocketAddr,
        peer_name: &str,
        client_software: &str,
        allowed: bool,
    ) {
        let _ = self.upload_event_tx.try_send(UploadEvent {
            transfer_id: String::new(),
            kind: UploadEventKind::SharesBrowsed {
                peer_addr,
                peer_name: peer_name.to_string(),
                client_software: client_software.to_string(),
                allowed,
            },
        });
    }

    /// Charge one packet-level abuse event to `ip` and ban it if that crossed
    /// the window limit.
    ///
    /// Used by handlers that are cheap to ask for and expensive to answer, so
    /// that a peer hammering them inside one connection is still accounted for
    /// — `AbuseTracker`'s ordinary counting is per connection.
    async fn note_abusive_request(&self, ip: std::net::IpAddr) {
        let banned = {
            let mut tracker = self.abuse_tracker.lock().await;
            tracker.record_abusive_request(ip)
        };
        if banned {
            self.emit_auto_ban(ip, "excessive hash/index requests").await;
        }
    }

    /// One of the [`MAX_CONCURRENT_UNCACHED_HASH_JOBS`] places, without
    /// spending `peer_addr`'s budget.
    async fn hash_job_permit(
        &self,
        peer_addr: SocketAddr,
        opcode: &str,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        // Waited for rather than refused outright: eMule asks for a slot only
        // once the hashset has arrived, so a dropped answer costs that peer
        // its place until its next reask. Only this session waits.
        let Ok(Ok(permit)) = tokio::time::timeout(
            UNCACHED_HASH_JOB_WAIT,
            self.uncached_hash_jobs.clone().acquire_owned(),
        )
        .await
        else {
            debug!("Every uncached hash job stayed busy; not answering {opcode} from {peer_addr}");
            return None;
        };
        Some(permit)
    }

    /// One of the [`MAX_CONCURRENT_PART_MET_HASH_JOBS`] places for a partial
    /// file's hashset, or `None` at once when they are all taken.
    fn part_met_job_permit(
        &self,
        peer_addr: SocketAddr,
        opcode: &str,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let permit = self.part_met_hash_jobs.clone().try_acquire_owned().ok();
        if permit.is_none() {
            debug!("Every partial hashset job is busy; not answering {opcode} from {peer_addr}");
        }
        permit
    }

    /// Admit one whole-file hash computation for `peer_addr`, or `None` when
    /// it must go unanswered. The permit has to be held until the blocking
    /// read finishes, which can outlive the session that asked.
    ///
    /// See [`MAX_CONCURRENT_UNCACHED_HASH_JOBS`] and [`MAX_UNCACHED_HASH_JOBS`].
    async fn admit_uncached_hash_job(
        &self,
        peer_addr: SocketAddr,
        opcode: &str,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let permit = self.hash_job_permit(peer_addr, opcode).await?;
        let within_budget = self
            .abuse_tracker
            .lock()
            .await
            .try_spend_uncached_hash_job(budget_ip(peer_addr.ip()));
        if !within_budget {
            warn!("Peer {peer_addr} exceeded its uncached hashset budget; refusing {opcode}");
            self.note_abusive_request(peer_addr.ip()).await;
            return None;
        }
        Some(permit)
    }

    async fn emit_auto_ban(&self, ip: std::net::IpAddr, reason: &str) {
        // A relayed session's stand-in address names nobody; banning it
        // would only persist a dead entry.
        if is_relayed_session_ip(ip) {
            return;
        }
        let v4 = match ip {
            std::net::IpAddr::V4(v4) => Some(v4),
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped(),
        };
        if let Some(v4) = v4 {
            let _ = self
                .upload_event_tx
                .send(UploadEvent {
                    transfer_id: String::new(),
                    kind: UploadEventKind::PeerAutoBanned {
                        ip: v4,
                        reason: reason.to_string(),
                        user_hash: None,
                    },
                })
                .await;
        }
    }

    /// Whether the peer in this session has been banned since it connected.
    ///
    /// The accept-loop ban check (banned IP) and the post-Hello check
    /// (`banned_hashes`) both run exactly once, so a peer that is banned
    /// *while actively downloading* would otherwise keep its in-progress
    /// upload until it completed or idled out. The session loop calls this
    /// each iteration, and the inner parts-send loop calls it per block, so a
    /// ban now tears the live transfer down promptly. Matches the accept
    /// loop's fail-closed policy: a poisoned lock is treated as "banned".
    fn peer_is_banned(&self, user_hash: &[u8; 16], peer_addr: &SocketAddr) -> bool {
        if *user_hash != [0u8; 16] {
            match self.banned_hashes.read() {
                Ok(set) => {
                    if set.contains(user_hash) {
                        return true;
                    }
                }
                Err(_poisoned) => return true,
            }
        }
        let ipv4 = match peer_addr.ip() {
            std::net::IpAddr::V4(v4) => Some(v4),
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped(),
        };
        if let Some(ipv4) = ipv4 {
            match self.banned_ips.read() {
                Ok(set) => {
                    if set.contains(&ipv4) {
                        return true;
                    }
                }
                Err(_poisoned) => return true,
            }
        }
        false
    }

    async fn handle_connection(
        &self,
        stream: TcpStream,
        peer_addr: SocketAddr,
    ) -> anyhow::Result<()> {
        self.run_session(
            peer_addr,
            ConnInit::Inbound(stream),
            Some(
                tokio::time::Instant::now()
                    + std::time::Duration::from_secs(INBOUND_PREAUTH_DEADLINE_SECS),
            ),
        )
        .await
    }

    /// Serve an already-established, transport-encrypted stream handed to us
    /// by the network task — a punch-responder QUIC dial-out or a friend/
    /// download-broker relay-invite websocket that succeeded. Neither case
    /// has a `TcpStream` to hand to `ConnInit::Inbound` (QUIC and the relay
    /// websocket are already end-to-end encrypted at the transport layer,
    /// so there's also no eMule obfuscation negotiation to perform), so this
    /// skips straight to the Hello/EmuleInfo exchange inside `run_session`.
    async fn handle_inbound_stream(
        &self,
        peer_addr: SocketAddr,
        reader: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
        writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
        relayed: bool,
    ) -> anyhow::Result<()> {
        self.run_session(
            peer_addr,
            ConnInit::InboundStream {
                reader,
                writer,
                secure_peer: None,
                relayed,
                socket: None,
            },
            Some(
                tokio::time::Instant::now()
                    + std::time::Duration::from_secs(INBOUND_PREAUTH_DEADLINE_SECS),
            ),
        )
        .await
    }

    /// eMule `AddUpNextClient` for disconnected HighID winners: dial the peer,
    /// handshake, send `OP_ACCEPTUPLOADREQ`, and serve. Called from the
    /// proactive slot opener when `active < dynamic_slots`.
    async fn try_add_up_next_client(self: &Arc<Self>) {
        if self
            .halted_for_shutdown
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        let active = self.active_count.load(std::sync::atomic::Ordering::Relaxed);
        let dynamic_slots = self.compute_dynamic_slot_count();
        if active >= dynamic_slots {
            return;
        }
        let in_flight_n = self
            .push_grant_dials
            .load(std::sync::atomic::Ordering::Relaxed);
        if in_flight_n >= MAX_PUSH_GRANT_DIALS {
            return;
        }

        let now = std::time::Instant::now();
        {
            let mut backoff = self.push_grant_backoff.lock().await;
            backoff.retain(|_, until| *until > now);
        }

        let candidate = {
            let in_flight = self.push_grant_in_flight.lock().clone();
            let cm = self.credit_manager.read().await;
            let idx = self.local_index.read().await;
            let backoff = self.push_grant_backoff.lock().await;
            let queue = self.upload_queue.lock().await;
            let slot_holders = self.slot_holder_snapshot();

            let queued = QueuedPerFile::new(&queue);
            let fresh =
                |e: &QueueEntry| e.last_request.elapsed().as_secs() < MAX_PURGEQUEUETIME_SECS;
            let best_connected = best_waiter(&cm, &idx, &queued, &queue, &slot_holders, |e| {
                fresh(e)
                    && e
                        .current_addr
                        .is_some_and(|bound| !self.peer_is_banned(&e.user_hash, &bound))
            });
            let best_dial = best_waiter(&cm, &idx, &queued, &queue, &slot_holders, |e| {
                fresh(e)
                    && push_grant_dialable(e, &in_flight, &backoff, |hash, addr| {
                        self.peer_is_banned(hash, addr)
                    })
            });

            // Only dial when this HighID outscores every connected waiter
            // (or there are no connected waiters) — same priority as
            // FindBestClientInQueue returning a disconnected HighID.
            match (best_dial, best_connected) {
                (Some((entry, score)), connected)
                    if connected.is_none_or(|(_, connected_score)| score > connected_score) =>
                {
                    Some(entry.clone())
                }
                _ => None,
            }
        };

        let Some(entry) = candidate else {
            return;
        };
        let back_off = |identity: QueueIdentity| async move {
            self.push_grant_backoff.lock().await.insert(
                identity,
                std::time::Instant::now() + std::time::Duration::from_secs(PUSH_GRANT_BACKOFF_SECS),
            );
        };
        // `push_grant_dialable` admitted the row only with a dialable address
        // and port.
        let Some(ip) = entry.last_ip else {
            return;
        };
        let peer_addr = SocketAddr::new(ip, entry.tcp_port);

        // Ticks run concurrently, so the place under the cap is reserved in
        // one step rather than checked above and taken here. Rust 1.99
        // deprecates `fetch_update` for `try_update`, which is newer than this
        // crate's `rust-version`.
        #[allow(deprecated)]
        let reserved = self
            .push_grant_dials
            .fetch_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Relaxed,
                |n| (n < MAX_PUSH_GRANT_DIALS).then_some(n + 1),
            )
            .is_ok();
        if !reserved {
            return;
        }
        // Owns the place just reserved from here on, so every way out of this
        // function — a cancelled tick included — gives it back.
        let waiter_user_hash = (entry.user_hash != [0u8; 16]).then_some(entry.user_hash);
        let grant_accepted = Arc::new(PushGrantSignal::new(
            self.push_grant_dials.clone(),
            waiter_user_hash,
        ));
        // Keep the waiting-list entry until grant succeeds so a concurrent
        // re-ask cannot replace it with a fresh join_time. in_flight blocks
        // a second dial of the same identity.
        let Some(in_flight_entry) =
            PushGrantInFlight::claim(&self.push_grant_in_flight, entry.identity.clone())
        else {
            return;
        };

        let identity = entry.identity.clone();
        let secure_friend = match secure_push_grant_target(&entry) {
            Some(hash)
                if self.mutual_friend_hashes.read().await.contains(&hash)
                    && self.friend_hashes.read().await.contains(&hash) =>
            {
                Some(hash)
            }
            _ => None,
        };
        let req = ConnectServeRequest {
            peer_addr,
            crypt_options: entry.crypt_options,
            user_hash: waiter_user_hash,
            push_grant_file_hash: Some(entry.file_hash),
            push_grant_accepted: Some(grant_accepted.clone()),
            secure_friend_ember_hash: secure_friend,
        };

        info!(
            "AddUpNextClient: dialing HighID push-grant to {peer_addr} for file {}{}",
            hex::encode(entry.file_hash),
            if secure_friend.is_some() { " over a secure friend dial" } else { "" }
        );

        // Granting a queued peer its slot is the one connection eMule refuses
        // to let the cap block: `CUploadQueue::AddUpNextClient` dials with
        // `TryToConnect(true)` (`UploadQueue.cpp:208`) where the download path
        // passes `false` (`DownloadClient.cpp:209`). Same intent here, but
        // bounded rather than unlimited: the pool runs at most
        // `MAX_PUSH_GRANT_DIALS` over its ceiling for these, however many
        // granted sessions are still holding their permits.
        let Some(conn_permit) =
            super::multi_source::try_acquire_listener_conn(MAX_PUSH_GRANT_DIALS)
        else {
            drop(in_flight_entry);
            debug!("AddUpNextClient: dropping dial to {peer_addr}: connection limit reached");
            back_off(identity).await;
            return;
        };
        let per_ip_reserved = {
            let mut counts = self.ip_connection_counts.lock();
            let count = counts.entry(ip).or_insert(0);
            if *count >= MAX_CONNECTIONS_PER_IP {
                false
            } else {
                *count += 1;
                true
            }
        };
        if !per_ip_reserved {
            drop(conn_permit);
            drop(in_flight_entry);
            debug!("AddUpNextClient: dropping dial to {peer_addr}: per-IP limit reached");
            back_off(identity).await;
            return;
        }
        let _admission_guard =
            ConnectionAdmissionGuard::new(conn_permit, self.ip_connection_counts.clone(), ip);

        let dialed_at = std::time::Instant::now();
        let result = self.connect_and_serve(req).await;
        grant_accepted.release_dial();

        // A grant's waiting row was dropped by `run_session` when it accepted.
        // `connect_and_serve` returns only once the whole session is over, so
        // any row of this identity now is a later one, such as the re-queue
        // after a slot rotation, and must stay.
        if !grant_accepted.accepted() {
            // A peer the dial never reached goes, as eMule drops a waiter whose
            // slot connection fails: one that went offline would otherwise be
            // redialled for the rest of its hour, and a few such rows above a
            // reachable waiter kept every dial busy. One still there queues
            // again when it next asks.
            let unreached = peer_not_reached(&result);
            match result {
                Err(e) => debug!("AddUpNextClient dial to {peer_addr} failed before grant: {e}"),
                Ok(()) => debug!("AddUpNextClient dial to {peer_addr} ended without a grant"),
            }
            if unreached {
                self.upload_queue
                    .lock()
                    .await
                    .retain(|e| !dropped_after_unreached_dial(e, &identity, dialed_at));
            }
            // Otherwise the session ended softly and the row keeps its
            // seniority; sessions that refuse the peer outright (ban /
            // AntiLeech) have already removed it. Back off either way: a row
            // that is still the top scorer would be redialled on every 1 s slot
            // tick and starve everyone below it.
            back_off(identity).await;
        }
        // Released only now, so a tick between the end of the dial and its
        // back-off cannot dial the same row again.
        drop(in_flight_entry);
    }

    /// Dial `peer_addr` and serve it as an upload peer — the LowID callback
    /// upload path. This mirrors eMule's `OP_CALLBACKREQUESTED` → `TryToConnect`
    /// → unified-client-serve behaviour: a firewalled node that a peer can only
    /// reach via a server/KAD callback can still upload by connecting *out* and
    /// then serving over that connection.
    ///
    /// We are the connection initiator, so (opposite of the inbound listener) we
    /// send `OP_HELLO` / `OP_EMULEINFO` first and read the peer's answers, then
    /// hand the fully-handshaked stream to [`run_session`], which converges into
    /// the exact same serve loop an inbound upload uses. Obfuscation follows
    /// eMule's `Connect()` encryption decision: dial obfuscated only when the
    /// peer's callback crypt options ask for it, we hold the peer's user hash to
    /// seed RC4, and our own obfuscation layer is enabled. A crypt-*required*
    /// peer that fails obfuscation is abandoned; otherwise we retry once plain.
    ///
    /// When `push_grant_file_hash` is set, this is also the HighID
    /// `AddUpNextClient` path: after handshake we send `OP_ACCEPTUPLOADREQ`.
    async fn connect_and_serve(&self, req: ConnectServeRequest) -> anyhow::Result<()> {
        let peer_addr = req.peer_addr;
        let push_grant_file_hash = req.push_grant_file_hash;
        let push_grant_accepted = req.push_grant_accepted;
        let peer_hash = req.user_hash.filter(|h| *h != [0u8; 16]);
        // A waiter was filtered when it connected in, but a push-grant dials an
        // address remembered since, possibly from the last session and before
        // the filter was updated. Fail closed as the inbound check does.
        if push_grant_file_hash.is_some()
            && self
                .filter_incoming_connections
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            if let std::net::IpAddr::V4(v4) = peer_addr.ip() {
                // A poisoned lock still refuses, but says nothing about the
                // peer, so it is not a reason to drop the waiter.
                let Ok(snap) = self.shared_ip_filter.read() else {
                    anyhow::bail!("connect_and_serve {peer_addr}: the IP filter cannot be read");
                };
                let blocked = snap.is_blocked(v4);
                drop(snap);
                if blocked {
                    return Err(PeerNotReached(format!(
                        "connect_and_serve {peer_addr}: blocked by the IP filter"
                    ))
                    .into());
                }
            }
        }
        // eMule would reuse a socket it already has with this peer; we cannot,
        // and a second one makes the peer close the first.
        let _peer_session = match peer_addr.ip() {
            std::net::IpAddr::V4(v4) => Some(
                super::peer_sessions::try_reserve(peer_hash, v4, peer_addr.port()).ok_or_else(
                    || {
                        anyhow::anyhow!(
                            "connect_and_serve {peer_addr}: a connection with this peer is already open"
                        )
                    },
                )?,
            ),
            std::net::IpAddr::V6(_) => None,
        };
        let obf_enabled = self
            .obfuscation_enabled
            .load(std::sync::atomic::Ordering::Relaxed);
        let peer_requires_crypt = (req.crypt_options & 0x04) != 0;
        // eMule: obfuscate when we have a hash to key RC4, our layer is enabled,
        // and the peer supports (bit0) or requests (bit1) crypt. A secure friend
        // dial supersedes this entirely — Noise IK already encrypts the stream,
        // so layering RC4 underneath would only cost CPU.
        let want_obf = req.secure_friend_ember_hash.is_none()
            && peer_hash.is_some()
            && obf_enabled
            && (req.crypt_options & 0x03) != 0;

        let mut try_obf = want_obf;
        let mut fallback_used = false;
        loop {
            let stream = match tokio::time::timeout(
                std::time::Duration::from_secs(OUTBOUND_SERVE_HANDSHAKE_SECS),
                crate::net_bind::tcp_connect(peer_addr),
            )
            .await
            {
                Ok(Ok(s)) => s,
                // The plain retry after a failed obfuscation reached the peer
                // once already, so only a first connect says it is not there.
                Ok(Err(e)) if !fallback_used && !local_connect_failure(&e) => {
                    return Err(PeerNotReached(format!("connect_and_serve {peer_addr}: tcp connect: {e}")).into())
                }
                Err(_) if !fallback_used => {
                    return Err(PeerNotReached(format!("connect_and_serve {peer_addr}: tcp connect timeout")).into())
                }
                Ok(Err(e)) => anyhow::bail!("connect_and_serve {peer_addr}: tcp connect: {e}"),
                Err(_) => anyhow::bail!("connect_and_serve {peer_addr}: tcp connect timeout"),
            };
            super::multi_source::tune_peer_stream(&stream);

            let (raw_r, raw_w) = stream.into_split();
            let mut buf_r = tokio::io::BufReader::new(raw_r);
            let mut buf_w = tokio::io::BufWriter::new(raw_w);

            let mut secure_peer: Option<super::secure_stream::SecurePeerIdentity> = None;
            let (reader, writer): (StreamReader, StreamWriter) = if let Some(expected_ember_hash) =
                req.secure_friend_ember_hash
            {
                let secure = super::secure_stream::initiate(
                    Box::new(buf_r),
                    Box::new(buf_w),
                    self.ember_hash,
                    expected_ember_hash,
                    self.ed25519_public_key,
                    self.ed25519_secret_key,
                )
                .await
                .map_err(|e| {
                    anyhow::anyhow!("connect_and_serve {peer_addr}: secure friend dial: {e}")
                })?;
                secure_peer = Some(secure.peer);
                (
                    StreamReader::Boxed(secure.reader),
                    StreamWriter::Boxed(secure.writer),
                )
            } else if try_obf {
                let hash = peer_hash.unwrap();
                match tcp_obfuscation::negotiate_outgoing(&mut buf_r, &mut buf_w, &hash).await {
                    Ok((recv_key, send_key)) => (
                        StreamReader::Obfuscated(tokio::io::BufReader::new(Rc4Reader::new(
                            buf_r, recv_key,
                        ))),
                        StreamWriter::Obfuscated(tokio::io::BufWriter::new(Rc4Writer::new(
                            buf_w, send_key,
                        ))),
                    ),
                    Err(e) => {
                        if peer_requires_crypt {
                            anyhow::bail!(
                                "connect_and_serve {peer_addr}: peer requires crypt but obfuscation failed: {e}"
                            );
                        }
                        if fallback_used {
                            anyhow::bail!("connect_and_serve {peer_addr}: obfuscation failed: {e}");
                        }
                        debug!(
                            "connect_and_serve {peer_addr}: obfuscation failed ({e}); retrying plain"
                        );
                        try_obf = false;
                        fallback_used = true;
                        continue;
                    }
                }
            } else {
                (StreamReader::Plain(buf_r), StreamWriter::Plain(buf_w))
            };

            return self
                .serve_after_transport(
                    peer_addr,
                    reader,
                    writer,
                    secure_peer,
                    obf_enabled,
                    push_grant_file_hash,
                    push_grant_accepted,
                )
                .await;
        }
    }

    /// Drive the outbound-serve handshake over an already-connected transport
    /// and hand the result to [`run_session`].
    ///
    /// Split out of [`connect_and_serve`] so the same handshake can run over a
    /// stream we did not dial: a coordinated friend-transfer hole-punch produces
    /// QUIC streams rather than a `TcpStream`, but the eD2K choreography from
    /// `OP_HELLO` onward is identical. We are the initiator either way, so we
    /// send Hello/EmuleInfo first and read the peer's answers.
    #[allow(clippy::too_many_arguments)]
    async fn serve_after_transport(
        &self,
        peer_addr: SocketAddr,
        mut reader: StreamReader,
        mut writer: StreamWriter,
        secure_peer: Option<super::secure_stream::SecurePeerIdentity>,
        obf_enabled: bool,
        push_grant_file_hash: Option<[u8; 16]>,
        push_grant_accepted: Option<Arc<PushGrantSignal>>,
    ) -> anyhow::Result<()> {
        {
            // Outbound Hello (we initiate: send OP_HELLO, expect OP_HELLOANSWER).
            let our_client_id = hello_client_id();
            let buddy = self.shared_buddy_info.read().await.clone();
            let hello_options = self.hello_options().await;
            let nickname = self.nickname_snapshot().await;
            let hello_payload = build_hello_with_buddy_opts(
                &self.user_hash,
                our_client_id,
                self.advertised_tcp_port(),
                &nickname,
                buddy,
                &hello_options,
            );
            if let Err(e) =
                write_packet_async(&mut writer, OP_EDONKEYHEADER, OP_HELLO, &hello_payload).await
            {
                anyhow::bail!("connect_and_serve {peer_addr}: send Hello: {e}");
            }

            let (hproto, hopcode, hello_data) = match tokio::time::timeout(
                std::time::Duration::from_secs(OUTBOUND_SERVE_HANDSHAKE_SECS),
                read_packet_async_inner(&mut reader),
            )
            .await
            {
                Ok(Ok(pkt)) => pkt,
                Ok(Err(e)) => {
                    anyhow::bail!("connect_and_serve {peer_addr}: read HelloAnswer: {e}")
                }
                Err(_) => anyhow::bail!("connect_and_serve {peer_addr}: HelloAnswer timed out"),
            };
            if hproto != OP_EDONKEYHEADER || hopcode != OP_HELLOANSWER {
                anyhow::bail!(
                    "connect_and_serve {peer_addr}: expected HelloAnswer, got proto=0x{hproto:02X} op=0x{hopcode:02X}"
                );
            }
            let (peer_user_hash, mut hello_caps) =
                parse_hello_answer(&hello_data).unwrap_or_else(|_| {
                    let mut puh = [0u8; 16];
                    if hello_data.len() >= 16 {
                        puh.copy_from_slice(&hello_data[..16]);
                    }
                    (puh, PeerCapabilities::default())
                });

            // Outbound EmuleInfo, only for the legacy peers eMule itself would
            // send it to: send ours, then read the peer's answer. A
            // non-EmuleInfo packet here (peer jumped straight to a file request)
            // is captured as `first_packet` and replayed by the serve loop.
            let mut first_packet: Option<(u8, u8, Vec<u8>)> = None;
            let emule_info_reply = if dialer_needs_mule_info(&peer_user_hash, &hello_caps) {
                let emule_payload = build_emule_info(
                    self.advertised_udp_port(),
                    obf_enabled,
                    Some(&self.ember_hash),
                    None,
                );
                write_packet_async(&mut writer, OP_EMULEPROT, OP_EMULEINFO, &emule_payload)
                    .await?;
                read_packet_if_started(
                    &mut reader,
                    std::time::Duration::from_secs(OUTBOUND_SERVE_HANDSHAKE_SECS),
                    std::time::Duration::from_secs(OUTBOUND_SERVE_HANDSHAKE_SECS),
                )
                .await
                .map_err(|e| {
                    anyhow::anyhow!("connect_and_serve {peer_addr}: read EmuleInfo: {e}")
                })?
            } else {
                None
            };
            if let Some((eproto, eopcode, epayload)) = emule_info_reply {
                if eproto == OP_EMULEPROT
                    && (eopcode == OP_EMULEINFOANSWER || eopcode == OP_EMULEINFO)
                {
                    merge_caps(&mut hello_caps, parse_emule_info(&epayload));
                    if eopcode == OP_EMULEINFO {
                        let answer = build_emule_info(
                            self.advertised_udp_port(),
                            obf_enabled,
                            Some(&self.ember_hash),
                            None,
                        );
                        let _ = write_packet_async(
                            &mut writer,
                            OP_EMULEPROT,
                            OP_EMULEINFOANSWER,
                            &answer,
                        )
                        .await;
                    }
                } else {
                    first_packet = Some((eproto, eopcode, epayload));
                }
            }

            let is_obf = matches!(reader, StreamReader::Obfuscated(_));
            info!(
                "Established outbound upload session to {peer_addr} (obf={is_obf}, secure_v2={}, user={})",
                secure_peer.is_some(),
                crate::security::short_hash(&peer_user_hash),
            );

            let state = OutboundServeState {
                reader,
                writer,
                hello_data,
                peer_user_hash,
                hello_caps,
                first_packet,
                push_grant_file_hash,
                push_grant_accepted,
                secure_peer,
                handed_over: false,
                handed_over_tap: None,
                handed_over_session: None,
            };
            self.run_session(peer_addr, ConnInit::OutboundServe(Box::new(state)), None)
                .await
        }
    }

    /// Serve a peer on a connection our download side opened to it and has
    /// finished with, answering the requests it sent over it meanwhile (they
    /// replay first from the reader). The peer is not dialed or greeted
    /// again: from its side this is the same session carrying on.
    async fn serve_handed_over(
        &self,
        handover: super::peer_sessions::DownloadHandover,
    ) -> anyhow::Result<()> {
        let super::peer_sessions::DownloadHandover {
            peer_addr,
            reader,
            writer,
            peer_user_hash,
            hello_caps,
            session,
            tap,
        } = handover;
        let state = OutboundServeState {
            reader: StreamReader::Boxed(reader),
            writer: StreamWriter::Boxed(writer),
            hello_data: Vec::new(),
            peer_user_hash,
            hello_caps,
            first_packet: None,
            push_grant_file_hash: None,
            push_grant_accepted: None,
            secure_peer: None,
            handed_over: true,
            handed_over_tap: tap,
            handed_over_session: session,
        };
        self.run_session(peer_addr, ConnInit::OutboundServe(Box::new(state)), None)
            .await
    }

    /// Serve a friend over a transport we did not dial — the responder half of a
    /// coordinated friend-transfer hole-punch.
    ///
    /// The friend asked us (over their friend session) to reach them via
    /// `OP_EMBER_XFER_REQ` with [`EmberXferMethod::Punch`], and the punch has
    /// now produced a bidirectional stream. We negotiate Noise IK as the
    /// *initiator* against their expected identity — which both encrypts the
    /// transfer and lets them route our stream into the right download by proven
    /// identity — and then take the eD2K serve role.
    ///
    /// Taking the serve role explicitly is the whole point: every other punched
    /// stream is handed to the inbound path, and if both peers did that for a
    /// transfer they would each sit waiting for the other's `OP_HELLO`.
    async fn serve_punched_friend(
        &self,
        peer_addr: SocketAddr,
        reader: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
        writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
        expected_ember_hash: [u8; 16],
    ) -> anyhow::Result<()> {
        let secure = super::secure_stream::initiate(
            reader,
            writer,
            self.ember_hash,
            expected_ember_hash,
            self.ed25519_public_key,
            self.ed25519_secret_key,
        )
        .await
        .map_err(|e| anyhow::anyhow!("punched friend serve {peer_addr}: secure handshake: {e}"))?;

        let obf_enabled = self
            .obfuscation_enabled
            .load(std::sync::atomic::Ordering::Relaxed);
        self.serve_after_transport(
            peer_addr,
            StreamReader::Boxed(secure.reader),
            StreamWriter::Boxed(secure.writer),
            Some(secure.peer),
            obf_enabled,
            None,
            None,
        )
        .await
    }

    /// Shared upload-session driver for both inbound connections (a peer dialed
    /// our listener) and outbound connect-and-serve connections (we dialed a
    /// peer in response to a server/KAD callback so a firewalled LowID node can
    /// still upload — eMule's `OP_CALLBACKREQUESTED` → `TryToConnect` behaviour).
    /// The handshake preamble differs by direction; everything from the EmuleInfo
    /// exchange through the serve loop and teardown is byte-for-byte identical,
    /// so both paths converge into the same code below.
    async fn run_session(
        &self,
        peer_addr: SocketAddr,
        init: ConnInit,
        preauth_deadline: Option<tokio::time::Instant>,
    ) -> anyhow::Result<()> {
        // Outbound callbacks are dialed by us for a known peer, so they skip the
        // inbound-only steps: the ban precheck, the buddy/KAD/server/Path-B
        // stream diversions, the abuse-request counter, and the inbound EmuleInfo
        // read (we complete EmuleInfo during the outbound handshake instead).
        let outbound = matches!(init, ConnInit::OutboundServe(_));
        // A punch/relay-adopted stream is inbound-like for banning/counting
        // purposes, but MUST skip the buddy/KAD-callback/server-callback/Path-B
        // diversions below: those match on `(peer_addr.ip(), peer_user_hash,
        // hello_port)` against pending *download*-side bookkeeping, and this
        // peer's identity can coincidentally collide with an unrelated pending
        // entry (e.g. we're also trying to download something else from them).
        // `StreamReader`/`StreamWriter::Boxed` have no TCP-typed counterpart,
        // so those diversions' exhaustive matches would otherwise silently
        // drop the connection via their `_ => return Ok(())` fallback instead
        // of continuing into the upload serve loop.
        let inbound_stream = matches!(init, ConnInit::InboundStream { .. });
        let skip_diversions = outbound || inbound_stream;
        let relayed = matches!(init, ConnInit::InboundStream { relayed: true, .. });
        let attach_addr = (!relayed).then_some(peer_addr);
        // Re-read once a relayed session proves its user hash; see `peer_ip_u32`.
        let mut credit_peer_ip = peer_ip_u32(Some(peer_addr));

        // Check if already banned (fast path), but don't count yet --
        // buddy/KAD callback connections are legitimate and shouldn't
        // inflate the request counter.
        if !outbound {
            let tracker = self.abuse_tracker.lock().await;
            if tracker.is_banned(&peer_addr.ip()) {
                anyhow::bail!("auto-banned for excessive requests");
            }
        }

        // Produce the post-Hello session state via whichever path initiated this
        // connection.
        // A packet handed over by the outbound handshake to replay as the serve
        // loop's first packet (see `OutboundServeState::first_packet`). Always
        // `None` for inbound.
        let mut outbound_first_packet: Option<(u8, u8, Vec<u8>)> = None;
        let mut push_grant_file_hash: Option<[u8; 16]> = None;
        let mut push_grant_accepted: Option<Arc<PushGrantSignal>> = None;
        let mut secure_v2_peer: Option<super::secure_stream::SecurePeerIdentity> = None;
        let mut handed_over = false;
        let mut handed_over_tap: Option<Arc<super::source_browse::Tap>> = None;
        let mut handed_over_session: Option<super::peer_sessions::PeerSession> = None;
        let (mut reader, mut writer, hello_data, peer_user_hash, mut hello_caps) = match init {
            ConnInit::OutboundServe(state) => {
                let OutboundServeState {
                    reader,
                    writer,
                    hello_data,
                    peer_user_hash,
                    hello_caps,
                    first_packet,
                    push_grant_file_hash: pg,
                    push_grant_accepted: pga,
                    secure_peer,
                    handed_over: ho,
                    handed_over_tap: ho_tap,
                    handed_over_session: ho_sess,
                } = *state;
                secure_v2_peer = secure_peer;
                handed_over = ho;
                handed_over_tap = ho_tap;
                handed_over_session = ho_sess;
                outbound_first_packet = first_packet;
                push_grant_file_hash = pg;
                push_grant_accepted = pga;
                (reader, writer, hello_data, peer_user_hash, hello_caps)
            }
            ConnInit::InboundStream {
                reader: mut boxed_reader,
                writer: boxed_writer,
                secure_peer: preauthenticated_peer,
                relayed,
                socket,
            } => {
                let (mut rd, mut wr, first_inner_byte) = if let Some(peer) = preauthenticated_peer {
                    secure_v2_peer = Some(peer);
                    let deadline = preauth_deadline.unwrap_or_else(|| {
                        tokio::time::Instant::now()
                            + std::time::Duration::from_secs(INBOUND_PREAUTH_DEADLINE_SECS)
                    });
                    let first = match tokio::time::timeout_at(deadline, boxed_reader.read_u8()).await {
                        Ok(Ok(byte)) => byte,
                        Ok(Err(e)) if is_connection_closed(&e) => {
                            info!("Secure connection from {peer_addr} closed immediately");
                            return Ok(());
                        }
                        Ok(Err(e)) => {
                            info!("Secure connection read failed from {peer_addr}: {e}");
                            return Ok(());
                        }
                        Err(_) => {
                            info!("Timeout waiting for the first packet from secure peer {peer_addr}");
                            return Ok(());
                        }
                    };
                    // eD2K framing opens with a protocol marker, so a file
                    // stream's type byte cannot be mistaken for a session.
                    if first == crate::network::ember::attach::ATTACH_STREAM_MSG_TYPE
                        || first == crate::network::ember::attach::ROOM_XFER_STREAM_MSG_TYPE
                        || first == crate::network::ember::attach::FEED_STREAM_MSG_TYPE
                    {
                        if let Some(socket) = socket {
                            let _ = socket.set_send_buffer_size(FILE_STREAM_SEND_BUFFER_BYTES);
                        }
                        return self
                            .serve_file_stream(
                                first,
                                boxed_reader,
                                boxed_writer,
                                peer,
                                relayed,
                                deadline,
                            )
                            .await;
                    }
                    drop(socket);
                    (
                        StreamReader::Boxed(boxed_reader),
                        StreamWriter::Boxed(boxed_writer),
                        Some(first),
                    )
                } else {
                    let first = match tokio::time::timeout_at(
                        preauth_deadline.expect("inbound streams have a pre-auth deadline"),
                        boxed_reader.read_u8(),
                    )
                    .await
                    {
                        Ok(Ok(byte)) => byte,
                        Ok(Err(e)) if is_connection_closed(&e) => {
                            info!("Punch/relay-adopted connection from {peer_addr} closed immediately");
                            return Ok(());
                        }
                        Ok(Err(e)) => {
                            info!(
                                "Punch/relay-adopted connection read failed from {peer_addr}: {e}"
                            );
                            return Ok(());
                        }
                        Err(_) => {
                            info!("Timeout waiting for stream preamble from punch/relay peer {peer_addr}");
                            return Ok(());
                        }
                    };
                    if super::secure_stream::is_preamble_first_byte(first) {
                        let secure = tokio::time::timeout_at(
                            preauth_deadline.expect("inbound streams have a pre-auth deadline"),
                            super::secure_stream::accept_after_first(
                                boxed_reader,
                                boxed_writer,
                                first,
                                self.ember_hash,
                                self.ed25519_public_key,
                                self.ed25519_secret_key,
                            ),
                        )
                        .await
                        .map_err(|_| anyhow::anyhow!("secure-stream negotiation timed out"))??;
                        // Continue as a stream secured before it got here, so
                        // the first inner byte is checked for a chat
                        // attachment or room transfer as it is there.
                        return Box::pin(self.run_session(
                            peer_addr,
                            ConnInit::InboundStream {
                                reader: secure.reader,
                                writer: secure.writer,
                                secure_peer: Some(secure.peer),
                                relayed,
                                socket,
                            },
                            preauth_deadline,
                        ))
                        .await;
                    } else {
                        (
                            StreamReader::Boxed(boxed_reader),
                            StreamWriter::Boxed(boxed_writer),
                            Some(first),
                        )
                    }
                };

                let (proto, opcode, hd) = match tokio::time::timeout_at(
                    preauth_deadline.expect("inbound streams have a pre-auth deadline"),
                    async {
                        if let Some(first) = first_inner_byte {
                            read_packet_after_protocol(&mut rd, first).await
                        } else {
                            read_packet_async_inner(&mut rd).await
                        }
                    },
                )
                .await
                {
                    Ok(Ok(pkt)) => pkt,
                    Ok(Err(e)) if is_connection_closed(&e) => {
                        info!("Punch/relay-adopted connection from {peer_addr} closed immediately");
                        return Ok(());
                    }
                    Ok(Err(e)) => {
                        info!("Punch/relay-adopted connection read failed from {peer_addr}: {e}");
                        return Ok(());
                    }
                    Err(_) => {
                        info!("Timeout waiting for Hello on punch/relay-adopted connection from {peer_addr}");
                        return Ok(());
                    }
                };

                if proto != OP_EDONKEYHEADER || opcode != OP_HELLO {
                    info!(
                        "Non-Hello packet on punch/relay-adopted connection from {peer_addr}: proto=0x{proto:02X} op=0x{opcode:02X}"
                    );
                    return Ok(());
                }

                let mut puh = [0u8; 16];
                if hd.len() >= 17 {
                    puh.copy_from_slice(&hd[1..17]);
                }
                debug!("Got Hello from punch/relay-adopted peer {peer_addr}");

                let buddy = self.shared_buddy_info.read().await.clone();
                let hello_options = self.hello_options().await;
                let our_client_id = hello_client_id();
                let nickname = self.nickname_snapshot().await;
                let hello_payload = build_hello_answer_with_buddy_opts(
                    &self.user_hash,
                    our_client_id,
                    self.advertised_tcp_port(),
                    &nickname,
                    buddy,
                    &hello_options,
                );
                write_packet_async(&mut wr, OP_EDONKEYHEADER, OP_HELLOANSWER, &hello_payload)
                    .await?;

                // Same rationale as the plain-TCP inbound branch below: send our
                // EmuleInfoAnswer unconditionally so the peer's client completes
                // a full eMule handshake (many mods/clients otherwise treat a
                // Hello-only reply as half-baked and silently FIN on the first
                // file request).
                let emule_payload = build_emule_info(
                    self.advertised_udp_port(),
                    self.obfuscation_enabled
                        .load(std::sync::atomic::Ordering::Relaxed),
                    Some(&self.ember_hash),
                    None,
                );
                write_packet_async(&mut wr, OP_EMULEPROT, OP_EMULEINFOANSWER, &emule_payload)
                    .await?;

                let (_, hello_caps) = parse_hello_packet(&hd)
                    .unwrap_or_else(|_| ([0u8; 16], PeerCapabilities::default()));
                (rd, wr, hd, puh, hello_caps)
            }
            ConnInit::Inbound(stream) => {
                let (reader, writer) = stream.into_split();
                let mut raw_reader = tokio::io::BufReader::new(reader);
                let mut raw_writer = tokio::io::BufWriter::new(writer);

                let first_byte = match tokio::time::timeout_at(
                    preauth_deadline.expect("inbound TCP has a pre-auth deadline"),
                    raw_reader.read_u8(),
                )
                .await
                {
                    Ok(Ok(byte)) => byte,
                    Ok(Err(e)) if is_connection_closed(&e) => {
                        info!("Probe connection from {peer_addr} (closed immediately)");
                        return Ok(());
                    }
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => {
                        info!("Timeout waiting for TCP stream discriminator from {peer_addr}");
                        return Ok(());
                    }
                };
                // `0x00` is a legal eMule obfuscation discriminator, so the
                // discriminator alone cannot tell a friend preamble from an
                // ordinary obfuscated dial. Peek the buffered magic before
                // committing; a mismatch falls through to the negotiator below
                // with the stream untouched.
                // The peek stays behind the cheap first-byte test so an ordinary
                // obfuscated dial never waits on it, and is bounded like every
                // other pre-auth read here: `read_u8` above emptied the buffer,
                // so it issues a socket read, and a peer that sends one `0x00`
                // and then nothing would otherwise park this task forever
                // holding an admission slot. A timeout falls through to the
                // eMule negotiator, which is bounded by the same deadline.
                let is_ember_preamble = super::secure_stream::is_preamble_first_byte(first_byte)
                    && matches!(
                        tokio::time::timeout_at(
                            preauth_deadline.expect("inbound TCP has a pre-auth deadline"),
                            super::secure_stream::buffered_magic_matches(&mut raw_reader),
                        )
                        .await,
                        Ok(true)
                    );
                if is_ember_preamble {
                    // Taken before the halves vanish into the secure layer.
                    let socket = socket2::SockRef::from(raw_reader.get_ref().as_ref())
                        .try_clone()
                        .ok();
                    let secure = tokio::time::timeout_at(
                        preauth_deadline.expect("inbound TCP has a pre-auth deadline"),
                        super::secure_stream::accept_after_first(
                            Box::new(raw_reader),
                            Box::new(raw_writer),
                            first_byte,
                            self.ember_hash,
                            self.ed25519_public_key,
                            self.ed25519_secret_key,
                        ),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("secure-stream negotiation timed out"))??;
                    return Box::pin(self.run_session(
                        peer_addr,
                        ConnInit::InboundStream {
                            reader: secure.reader,
                            writer: secure.writer,
                            secure_peer: Some(secure.peer),
                            relayed: false,
                            socket,
                        },
                        preauth_deadline,
                    ))
                    .await;
                }

                // Negotiate obfuscation with full handshake response.
                let negotiation = match tokio::time::timeout_at(
                    preauth_deadline.expect("inbound TCP has a pre-auth deadline"),
                    tcp_obfuscation::negotiate_incoming_with_first_byte(
                        &mut raw_reader,
                        &mut raw_writer,
                        &self.user_hash,
                        true,
                        first_byte,
                    ),
                )
                .await
                {
                    Ok(Ok(result)) => result,
                    Ok(Err(e)) if is_connection_closed(&e) => {
                        info!("Probe connection from {peer_addr} (closed immediately)");
                        return Ok(());
                    }
                    Ok(Err(e)) => {
                        info!("Obfuscation negotiation failed from {peer_addr}: {e}");
                        return Ok(());
                    }
                    Err(_) => {
                        info!("Timeout during negotiation from {peer_addr}");
                        return Ok(());
                    }
                };

                // Server port test detection: if this IP matches our connected/pending server,
                // the server is verifying our TCP port is reachable for HighID assignment.
                // Use a short timeout so we respond quickly without blocking the main login.
                let is_server_port_test = {
                    let server_addr = self.shared_server_addr.read().await;
                    server_addr
                        .map(|a| a.ip() == peer_addr.ip())
                        .unwrap_or(false)
                };

                let (reader, writer, hello_data, peer_user_hash) = match negotiation {
                    NegotiationResult::Obfuscated {
                        recv_key,
                        mut send_key,
                    } => {
                        info!("Obfuscated connection from {peer_addr}");
                        let mut obf_reader =
                            tokio::io::BufReader::new(Rc4Reader::new(raw_reader, recv_key));

                        let probe_timeout = if is_server_port_test {
                            info!("Server port test detected from {peer_addr}");
                            std::time::Duration::from_secs(3)
                        } else {
                            std::time::Duration::from_secs(15)
                        };
                        let first_frame_deadline = preauth_deadline
                            .expect("inbound TCP has a pre-auth deadline")
                            .min(tokio::time::Instant::now() + probe_timeout);
                        let first_pkt = tokio::time::timeout_at(
                            first_frame_deadline,
                            read_packet_async_inner(&mut obf_reader),
                        )
                        .await;

                        match first_pkt {
                            Ok(Ok((proto, opcode, payload)))
                                if proto == OP_EDONKEYHEADER && opcode == OP_HELLO =>
                            {
                                let mut puh = [0u8; 16];
                                if payload.len() >= 17 {
                                    puh.copy_from_slice(&payload[1..17]);
                                }

                                let buddy = self.shared_buddy_info.read().await.clone();
                                let hello_options = self.hello_options().await;
                                let our_client_id = hello_client_id();
                                let nickname = self.nickname_snapshot().await;
                                let hello_payload = build_hello_answer_with_buddy_opts(
                                    &self.user_hash,
                                    our_client_id,
                                    self.advertised_tcp_port(),
                                    &nickname,
                                    buddy,
                                    &hello_options,
                                );
                                let mut pkt = Vec::with_capacity(6 + hello_payload.len());
                                pkt.push(OP_EDONKEYHEADER);
                                pkt.extend_from_slice(
                                    &((1 + hello_payload.len()) as u32).to_le_bytes(),
                                );
                                pkt.push(OP_HELLOANSWER);
                                pkt.extend_from_slice(&hello_payload);
                                let mut enc = vec![0u8; pkt.len()];
                                send_key.process(&pkt, &mut enc);
                                raw_writer.write_all(&enc).await?;
                                raw_writer.flush().await?;

                                let emule_payload = build_emule_info(
                                    self.advertised_udp_port(),
                                    self.obfuscation_enabled
                                        .load(std::sync::atomic::Ordering::Relaxed),
                                    Some(&self.ember_hash),
                                    None,
                                );
                                let mut epkt = Vec::with_capacity(6 + emule_payload.len());
                                epkt.push(OP_EMULEPROT);
                                epkt.extend_from_slice(
                                    &((1 + emule_payload.len()) as u32).to_le_bytes(),
                                );
                                epkt.push(OP_EMULEINFOANSWER);
                                epkt.extend_from_slice(&emule_payload);
                                let mut eenc = vec![0u8; epkt.len()];
                                send_key.process(&epkt, &mut eenc);
                                raw_writer.write_all(&eenc).await?;
                                raw_writer.flush().await?;

                                if is_server_port_test {
                                    info!("Server port test from {peer_addr}: replied to Hello+EmuleInfo, port verified");
                                    // Same proof as a KAD TCP connect-back: inbound
                                    // reachability from a trusted endpoint.
                                    self.tcp_connect_back_shared
                                        .store(true, std::sync::atomic::Ordering::Relaxed);
                                    self.firewalled_shared
                                        .store(false, std::sync::atomic::Ordering::Relaxed);
                                    let mut discard = [0u8; 4096];
                                    let _ = tokio::time::timeout(
                                        std::time::Duration::from_secs(5),
                                        async {
                                            loop {
                                                match obf_reader.read(&mut discard).await {
                                                    Ok(0) | Err(_) => break,
                                                    Ok(_) => continue,
                                                }
                                            }
                                        },
                                    )
                                    .await;
                                    return Ok(());
                                }

                                // The peer's next packet is read by the shared
                                // EmuleInfo step below, which keeps anything
                                // else as the serve loop's first packet. A
                                // modern eMule sends OP_SECIDENTSTATE and its
                                // file request here, never OP_EMULEINFO
                                // (ListenSocket.cpp:212-229, :272-273).
                                let obf_writer =
                                    tokio::io::BufWriter::new(Rc4Writer::new(raw_writer, send_key));
                                (
                                    StreamReader::Obfuscated(obf_reader),
                                    StreamWriter::Obfuscated(obf_writer),
                                    payload,
                                    puh,
                                )
                            }
                            Ok(Ok((proto, opcode, _)))
                                if proto == OP_EMULEPROT && opcode == OP_PORTTEST =>
                            {
                                let mut pkt = Vec::with_capacity(8);
                                pkt.push(OP_EMULEPROT);
                                pkt.extend_from_slice(&2u32.to_le_bytes());
                                pkt.push(OP_PORTTEST);
                                pkt.push(0x12);
                                let mut enc = vec![0u8; pkt.len()];
                                send_key.process(&pkt, &mut enc);
                                raw_writer.write_all(&enc).await?;
                                raw_writer.flush().await?;
                                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                                return Ok(());
                            }
                            _ => {
                                if is_server_port_test {
                                    info!("Server port test from {peer_addr}: no Hello received, keeping alive briefly");
                                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                                }
                                return Ok(());
                            }
                        }
                    }
                    NegotiationResult::Plain { first_byte } => {
                        let mut rd = StreamReader::Plain(raw_reader);
                        let mut wr = StreamWriter::Plain(raw_writer);
                        let (proto, opcode, hd) = tokio::time::timeout_at(
                            preauth_deadline.expect("inbound TCP has a pre-auth deadline"),
                            read_packet_after_protocol(&mut rd, first_byte),
                        )
                        .await
                        .map_err(|_| anyhow::anyhow!("first eD2K frame timed out"))??;

                        if (proto == OP_EDONKEYHEADER || proto == OP_EMULEPROT)
                            && opcode == OP_PORTTEST
                        {
                            debug!("Received TCP Port Test from {peer_addr}");
                            let reply = [0x12u8];
                            write_packet_async(&mut wr, proto, OP_PORTTEST, &reply).await?;
                            let (tx, mut rx) = tokio::sync::mpsc::channel(1);
                            // A second test from the address while one waits
                            // gets the first reply only: replacing the waiter
                            // failed the first test, and the first one's
                            // cleanup then removed the second's.
                            let registered = {
                                let mut waiters = self.active_port_tests.lock().await;
                                match waiters.entry(peer_addr.ip()) {
                                    std::collections::hash_map::Entry::Occupied(mut e)
                                        if e.get().is_closed() =>
                                    {
                                        e.insert(tx.clone());
                                        true
                                    }
                                    std::collections::hash_map::Entry::Occupied(_) => false,
                                    std::collections::hash_map::Entry::Vacant(e) => {
                                        e.insert(tx.clone());
                                        true
                                    }
                                }
                            };
                            if !registered {
                                return Ok(());
                            }
                            let signal =
                                tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
                                    .await;
                            {
                                let mut waiters = self.active_port_tests.lock().await;
                                if waiters
                                    .get(&peer_addr.ip())
                                    .is_some_and(|waiter| waiter.same_channel(&tx))
                                {
                                    waiters.remove(&peer_addr.ip());
                                }
                            }
                            if let Ok(Some(_)) = signal {
                                write_packet_async(&mut wr, proto, OP_PORTTEST, &reply).await?;
                            }
                            return Ok(());
                        }

                        if proto != OP_EDONKEYHEADER || opcode != OP_HELLO {
                            info!(
                        "Non-Hello packet from {peer_addr}: proto=0x{proto:02X} op=0x{opcode:02X}"
                    );
                            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                            return Ok(());
                        }

                        let mut puh = [0u8; 16];
                        if hd.len() >= 17 {
                            puh.copy_from_slice(&hd[1..17]);
                        }
                        debug!("Got Hello from {peer_addr}");

                        let buddy = self.shared_buddy_info.read().await.clone();
                        let hello_options = self.hello_options().await;
                        let our_client_id = hello_client_id();
                        let nickname = self.nickname_snapshot().await;
                        let hello_payload = build_hello_answer_with_buddy_opts(
                            &self.user_hash,
                            our_client_id,
                            self.advertised_tcp_port(),
                            &nickname,
                            buddy,
                            &hello_options,
                        );
                        write_packet_async(
                            &mut wr,
                            OP_EDONKEYHEADER,
                            OP_HELLOANSWER,
                            &hello_payload,
                        )
                        .await?;

                        // Mirror eMule's ListenSocket::ProcessPacket OP_HELLO path
                        // (ListenSocket.cpp:273): after responding with OP_HELLOANSWER,
                        // send our OP_EMULEINFOANSWER so the peer gets a complete
                        // eMule handshake before we hand off to multi_source.
                        //
                        // Without this packet, the peer's CUpDownClient sees only
                        // OP_HELLOANSWER from us — its `m_byInfopacketsReceived`
                        // still flips to IP_BOTH via the eMule tags embedded in
                        // our HelloAnswer (`ProcessHelloTypePacket` bIsMule
                        // branch, BaseClient.cpp:661-664), so the SecIdent state
                        // machine *does* start — but many eMule mods and a
                        // surprising number of legitimate clients (anti-leecher
                        // heuristics in NeoMule/MorphXT/etc., plus older aMule
                        // 2.3.x builds that the log shows are common on this
                        // network) treat the absence of an explicit
                        // OP_EMULEINFO/OP_EMULEINFOANSWER round trip as a
                        // half-baked handshake. They accept the TCP connection,
                        // ACK our HelloAnswer, then silently FIN as soon as we
                        // send OP_REQUESTFILENAME — the exact symptom we hit in
                        // production for every KAD-callback source:
                        //
                        //   `stage:file_status_wait (round 0, got_filename=false,
                        //    early_accept=false): unexpected end of file`
                        //
                        // The obfuscated path above (line ~1602) already sends
                        // OP_EMULEINFOANSWER unconditionally for the same
                        // reason. KAD-callback sources connect back in
                        // plaintext by default (the firewalled peer doesn't
                        // know our user hash until they parse our HelloAnswer,
                        // so eMule's `Connect()` falls through to
                        // `SetConnectionEncryption(false, NULL, false)`), which
                        // is why this regression only ever bit callback flows.
                        let emule_payload = build_emule_info(
                            self.advertised_udp_port(),
                            self.obfuscation_enabled
                                .load(std::sync::atomic::Ordering::Relaxed),
                            Some(&self.ember_hash),
                            None,
                        );
                        write_packet_async(
                            &mut wr,
                            OP_EMULEPROT,
                            OP_EMULEINFOANSWER,
                            &emule_payload,
                        )
                        .await?;

                        if is_server_port_test {
                            info!("Server port test from {peer_addr}: replied to Hello+EmuleInfo, port verified");
                            self.tcp_connect_back_shared
                                .store(true, std::sync::atomic::Ordering::Relaxed);
                            self.firewalled_shared
                                .store(false, std::sync::atomic::Ordering::Relaxed);
                            return Ok(());
                        }

                        (rd, wr, hd, puh)
                    }
                };

                let (_, hello_caps) = parse_hello_packet(&hello_data)
                    .unwrap_or_else(|_| ([0u8; 16], PeerCapabilities::default()));
                (reader, writer, hello_data, peer_user_hash, hello_caps)
            }
        };
        // A connection the peer opened occupies its one eMule socket to us,
        // so our download side must not dial it until this ends. Outbound
        // serves hold their own reservation.
        let mut peer_session = if handed_over_session.is_some() {
            handed_over_session
        } else {
            match (outbound, attach_addr.map(|a| a.ip())) {
                (false, Some(std::net::IpAddr::V4(v4))) => Some(super::peer_sessions::register(
                    Some(peer_user_hash),
                    v4,
                    hello_caps.tcp_port,
                )),
                _ => None,
            }
        };

        let secure_v2_authenticated = secure_v2_peer.is_some();
        if let Some(peer) = secure_v2_peer {
            // Noise IK plus the v2 prologue is authoritative.  Inner eD2K
            // Hello/EmuleInfo fields remain byte-compatible metadata and may
            // not replace the authenticated Ember identity.
            hello_caps.is_ember = true;
            if let Some(session) = &peer_session {
                session.mark_ember();
            }
            hello_caps.ember_hash = Some(peer.ember_hash);
            hello_caps.ember_pubkey = Some(peer.ed25519_public_key);
        }
        let mut relayed_proof: Option<ProvenRelayedSession> = None;
        if relayed
            && relayed_session_proves_hash(
                &*self.credit_manager.read().await,
                &peer_user_hash,
                false,
                hello_caps.ember_hash.filter(|_| secure_v2_authenticated),
            )
        {
            relayed_proof = Some(ProvenRelayedSession::register(peer_addr.ip()));
            credit_peer_ip = peer_ip_u32(Some(peer_addr));
        }

        // Reserved admission for the configured eD2K server IP exists only so
        // the short HighID port-test can enter while ordinary capacity is full.
        // Any long-lived session (this point is past the port-test early return)
        // that only fit because of that reserve must be rejected.
        {
            let from_configured_server_ip = {
                let server_addr = self.shared_server_addr.read().await;
                server_addr
                    .map(|a| a.ip() == peer_addr.ip())
                    .unwrap_or(false)
            };
            let (total, ordinary_max) = super::multi_source::shared_conn_snapshot();
            if !allow_long_lived_session_under_admission(
                from_configured_server_ip,
                total,
                ordinary_max,
            ) {
                info!(
                    "Rejecting long-lived connection from configured server IP {peer_addr}: \
                     reserved capacity is only for the short HighID port-test protocol \
                     (connections={total}, ordinary_max={ordinary_max})"
                );
                return Ok(());
            }
        }

        let peer_secure_ident_level = hello_caps.secure_ident_level;
        let mut ul_peer_name = if hello_caps.peer_name.is_empty() {
            peer_addr.to_string()
        } else {
            hello_caps.peer_name.clone()
        };
        let mut ul_client_software = client_software_from_caps(&hello_caps);
        let ul_country_code = crate::geoip::lookup_country(&self.geoip, peer_addr.ip());

        if peer_user_hash != [0u8; 16] {
            let banned = self
                .banned_hashes
                .read()
                .is_ok_and(|set| set.contains(&peer_user_hash));
            if banned {
                info!(
                    "Rejecting upload session from banned user {} ({})",
                    crate::security::short_hash(&peer_user_hash),
                    peer_addr
                );
                remove_banned_hash_queue_rows(
                    &mut *self.upload_queue.lock().await,
                    peer_user_hash,
                    peer_addr,
                    hello_caps.tcp_port,
                );
                return Ok(());
            }
        }

        // Check if this is an incoming buddy connection.
        // Release the pending-buddy mutex before awaiting on the bounded
        // `buddy_conn_tx` channel: if the channel is at capacity, `.send().await`
        // parks until a receiver drains it, and anything in the network loop
        // that wanted to `lock().await` this mutex would deadlock.
        let buddy_callback = if skip_diversions {
            None
        } else {
            let mut pending = self.pending_buddy_hashes.lock().await;
            pending.remove(&peer_user_hash)
        };
        if let Some((callback_check, _)) = buddy_callback {
            info!("Recognized incoming buddy connection from {peer_addr}");
            let (tcp_reader, tcp_writer): (
                Box<dyn tokio::io::AsyncRead + Unpin + Send>,
                Box<dyn tokio::io::AsyncWrite + Unpin + Send + Sync>,
            ) = match (reader, writer) {
                (StreamReader::Plain(r), StreamWriter::Plain(w)) => (Box::new(r), Box::new(w)),
                (StreamReader::Obfuscated(r), StreamWriter::Obfuscated(w)) => {
                    (Box::new(r), Box::new(w))
                }
                _ => {
                    return Ok(());
                }
            };
            let _ = self
                .buddy_conn_tx
                .send((peer_user_hash, callback_check, tcp_reader, tcp_writer))
                .await;
            return Ok(());
        }

        // Friend-transfer connect-back diversion: a friend we sent
        // `OP_EMBER_XFER_REQ` to has dialed us so we can download from them
        // (the friend-layer analogue of an eD2K LowID callback, with no server
        // or KAD buddy involved).
        //
        // This deliberately runs even for connections `skip_diversions`
        // excludes from the metadata-keyed diversions below. Those match on
        // self-reported `(ip, user_hash, hello_port)` and can collide with an
        // unrelated pending entry; this one keys on the Ember hash Noise IK
        // *proved* the peer owns, which no other peer can claim. It also only
        // ever fires when we asked this specific friend for this specific
        // file, so there is no window for an unsolicited adoption.
        if !outbound {
            if let Some(peer) = secure_v2_peer {
                let key = PendingKadCallbackKey::FriendEmber(peer.ember_hash);
                // Membership is checked *before* consuming the expectation: a
                // friend removed between our request and their dial must leave
                // the entry for the sweep to expire, not silently burn it.
                let expecting_friend =
                    {
                        let cbs = self.pending_kad_callbacks.lock().await;
                        cbs.contains_key(&key)
                    } && self.friend_hashes.read().await.contains(&peer.ember_hash);
                let friend_callback_file = if expecting_friend {
                    let now = chrono::Utc::now().timestamp();
                    let mut cbs = self.pending_kad_callbacks.lock().await;
                    let mut matched = None;
                    if let Some(entries) = cbs.get_mut(&key) {
                        entries.retain(|e| now - e.registered_at < PENDING_KAD_CALLBACK_SECS);
                        // The requester allows only one outstanding
                        // `OP_EMBER_XFER_REQ` per friend at a time (see
                        // `request_friend_transfer`), so there is at most one
                        // entry here and no guessing about which file this
                        // connection was opened for. Were that invariant ever
                        // relaxed, this would need the request nonce echoed on
                        // the data connection to stay unambiguous.
                        matched = entries.pop().map(|e| e.file_hash);
                        if entries.is_empty() {
                            cbs.remove(&key);
                        }
                    }
                    matched
                } else {
                    None
                };
                if let Some(file_hash) = friend_callback_file {
                    let (dyn_reader, dyn_writer): (
                        Box<dyn tokio::io::AsyncRead + Unpin + Send>,
                        Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
                    ) = match (reader, writer) {
                        (StreamReader::Boxed(r), StreamWriter::Boxed(w)) => (r, w),
                        // Unreachable: a secure-v2 session is always Boxed on
                        // both halves. Bail rather than panic so a future
                        // transport that breaks the invariant degrades to a
                        // dropped connection and a retry.
                        _ => {
                            warn!(
                                "Friend transfer connect-back from {peer_addr} was not a boxed secure stream; dropping"
                            );
                            return Ok(());
                        }
                    };
                    info!(
                        "Recognized friend transfer connect-back from {} ({peer_addr}) for file {}",
                        hex::encode(peer.ember_hash),
                        hex::encode(file_hash)
                    );
                    let peer_v4 = match peer_addr.ip() {
                        std::net::IpAddr::V4(v4) => v4,
                        _ => std::net::Ipv4Addr::UNSPECIFIED,
                    };
                    let _ = self
                        .kad_callback_tx
                        .send(KadCallbackParts {
                            peer_ip: peer_v4,
                            peer_port: peer_addr.port(),
                            peer_hello_port: hello_caps.tcp_port,
                            peer_user_hash,
                            file_hash,
                            reader: dyn_reader,
                            writer: dyn_writer,
                            // The secure inbound branch already answered with
                            // our EmuleInfoAnswer, so the adopting downloader
                            // must not run the exchange again. A trailing
                            // `OP_EMULEINFO` from the friend's own outbound
                            // handshake is merged by the download loop's
                            // delayed-EmuleInfo arm.
                            emule_info_done: true,
                            peer_caps: hello_caps.clone(),
                            friend_ember_hash: Some(peer.ember_hash),
                            origin: Some(crate::types::SourceOrigin::Ember),
                            answers_server_callback: false,
                        })
                        .await;
                    return Ok(());
                }

                // A friend we are queued on, granting us its slot over a secure
                // dial (`EMBER_FEATURE_SECURE_PUSH_GRANT`): the Path B adoption
                // below, which cannot take a secure stream, matched as there on
                // the address and user hash, and only for a peer Noise proved is
                // a friend. A relayed stream's address is the relay's. Every
                // connection that friend opens matches that way, its friend
                // session included, so only the granter's `OP_ACCEPTUPLOADREQ`
                // diverts the stream.
                let mut secure_grant_file = match peer_addr.ip() {
                    std::net::IpAddr::V4(peer_v4)
                        if !relayed && self.friend_hashes.read().await.contains(&peer.ember_hash) =>
                    {
                        let idx = reconnect_index();
                        let guard = idx.read().unwrap_or_else(|e| e.into_inner());
                        guard
                            .get(&peer_v4)
                            .and_then(|entries| path_b_divert_file(entries, peer_user_hash))
                            .map(|file_hash| (peer_v4, file_hash))
                    }
                    _ => None,
                };
                if let (Some(_), StreamReader::Boxed(secure_reader)) =
                    (secure_grant_file, &mut reader)
                {
                    // Bounded like the first read after the Hello below.
                    let pre_request = std::time::Duration::from_secs(PRE_REQUEST_TIMEOUT_SECS);
                    let idle_until = tokio::time::Instant::now() + pre_request;
                    let deadline =
                        preauth_deadline.map_or(idle_until, |deadline| deadline.min(idle_until));
                    if !read_secure_slot_grant(secure_reader, deadline, pre_request).await? {
                        secure_grant_file = None;
                    }
                }
                if let Some((peer_v4, file_hash)) = secure_grant_file {
                    let (StreamReader::Boxed(dyn_reader), StreamWriter::Boxed(dyn_writer)) =
                        (reader, writer)
                    else {
                        warn!("Secure push-grant from {peer_addr} was not a boxed secure stream; dropping");
                        return Ok(());
                    };
                    info!(
                        "Friend {} ({peer_addr}) granted us its slot for file {} over a secure dial",
                        hex::encode(peer.ember_hash),
                        hex::encode(file_hash)
                    );
                    crate::network::ed2k::multi_source::note_push_grant_diversion();
                    let peer_hello_port = if hello_data.len() >= 23 {
                        u16::from_le_bytes([hello_data[21], hello_data[22]])
                    } else {
                        0
                    };
                    let _ = self
                        .kad_callback_tx
                        .send(KadCallbackParts {
                            peer_ip: peer_v4,
                            peer_port: peer_addr.port(),
                            peer_hello_port,
                            peer_user_hash,
                            file_hash,
                            reader: dyn_reader,
                            writer: dyn_writer,
                            // As for the connect-back above: the secure branch
                            // already answered with our EmuleInfoAnswer.
                            emule_info_done: true,
                            peer_caps: hello_caps.clone(),
                            friend_ember_hash: Some(peer.ember_hash),
                            origin: None,
                            answers_server_callback: false,
                        })
                        .await;
                    return Ok(());
                }
            }
        }

        // Inbound-only stream diversions (buddy handled above): match this
        // connection against pending KAD/server callbacks and Path-B queued
        // sources. None of these apply to an outbound dial we initiated, so a
        // `None` here (whenever `outbound`) cleanly skips all three blocks below
        // without re-indenting them.
        let diversion_ip: Option<std::net::Ipv4Addr> = if skip_diversions {
            None
        } else {
            match peer_addr.ip() {
                std::net::IpAddr::V4(v4) => Some(v4),
                _ => None,
            }
        };

        // Check if this is a KAD callback connection (firewalled source connecting back)
        if let Some(peer_v4) = diversion_ip {
            let peer_hello_port = if hello_data.len() >= 23 {
                u16::from_le_bytes([hello_data[21], hello_data[22]])
            } else {
                0
            };
            let callback_file = {
                let mut cbs = self.pending_kad_callbacks.lock().await;
                let now = chrono::Utc::now().timestamp();
                for entries in cbs.values_mut() {
                    entries.retain(|e| now - e.registered_at < PENDING_KAD_CALLBACK_SECS);
                }
                cbs.retain(|_, v| !v.is_empty());

                let mut lookup_keys: Vec<PendingKadCallbackKey> = Vec::new();
                if peer_user_hash != [0u8; 16] {
                    lookup_keys.push(PendingKadCallbackKey::SourceUserHash(peer_user_hash));
                    let swapped = cuint128_swap(&peer_user_hash);
                    if swapped != peer_user_hash {
                        lookup_keys.push(PendingKadCallbackKey::SourceUserHash(swapped));
                    }
                }
                if !peer_v4.is_unspecified() {
                    lookup_keys.push(PendingKadCallbackKey::SourceIp(peer_v4));
                }

                let mut matched: Option<([u8; 16], Option<crate::types::SourceOrigin>)> = None;
                'outer: for key in lookup_keys {
                    let Some(entries) = cbs.get_mut(&key) else {
                        continue;
                    };
                    let match_idx = if matches!(key, PendingKadCallbackKey::SourceUserHash(_)) {
                        if entries.len() == 1 {
                            Some(0)
                        } else {
                            // One firewalled source can serve several files.
                            // Prefer a matching advertised TCP port when present;
                            // otherwise attach the callback to the most recently
                            // registered request rather than arbitrary Vec[0].
                            let by_port = (peer_hello_port > 0).then(|| {
                                entries
                                    .iter()
                                    .enumerate()
                                    .filter(|(_, entry)| {
                                        entry.expected_tcp_port == 0
                                            || entry.expected_tcp_port == peer_hello_port
                                    })
                                    .max_by_key(|(_, entry)| entry.registered_at)
                                    .map(|(idx, _)| idx)
                            });
                            by_port.flatten().or_else(|| {
                                entries
                                    .iter()
                                    .enumerate()
                                    .max_by_key(|(_, entry)| entry.registered_at)
                                    .map(|(idx, _)| idx)
                            })
                        }
                    } else {
                        entries.iter().position(|e| {
                            peer_hello_port == 0
                                || e.expected_tcp_port == 0
                                || e.expected_tcp_port == peer_hello_port
                        })
                    };
                    if let Some(idx) = match_idx {
                        let entry = entries.remove(idx);
                        if entries.is_empty() {
                            cbs.remove(&key);
                        }
                        matched = Some((entry.file_hash, entry.origin));
                        break 'outer;
                    }
                }

                if matched.is_none() && !cbs.is_empty() {
                    // Diagnostic: an inbound connection arrived while we were
                    // expecting callbacks but it matched none of them. Dump
                    // the peer identity next to the pending keys so we can see
                    // whether a firewalled source actually connected back and
                    // we simply failed to recognise it (hash/port mismatch)
                    // vs. the buddy never relaying at all.
                    let pending_summary: Vec<String> = cbs
                        .keys()
                        .map(|k| match k {
                            PendingKadCallbackKey::SourceIp(ip) => format!("ip={ip}"),
                            PendingKadCallbackKey::SourceUserHash(h) => {
                                format!("uh={}", crate::security::short_hash(h))
                            }
                            PendingKadCallbackKey::FriendEmber(h) => {
                                format!("friend={}", crate::security::short_hash(h))
                            }
                        })
                        .collect();
                    info!(
                        "Inbound conn from {peer_addr} (user={}, hello_port={peer_hello_port}) \
                         did NOT match any of {} pending KAD callback(s): [{}]",
                        crate::security::short_hash(&peer_user_hash),
                        cbs.len(),
                        pending_summary.join(", "),
                    );
                }
                matched
            };
            if let Some((file_hash, callback_origin)) = callback_file {
                info!(
                    "Recognized KAD callback connection from {peer_addr} for file {}",
                    hex::encode(file_hash)
                );
                let (dyn_reader, dyn_writer, emule_done): (
                    Box<dyn tokio::io::AsyncRead + Unpin + Send>,
                    Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
                    bool,
                ) = match (reader, writer) {
                    (StreamReader::Plain(r), StreamWriter::Plain(w)) => {
                        (Box::new(r), Box::new(w), false)
                    }
                    (StreamReader::Obfuscated(r), StreamWriter::Obfuscated(w)) => {
                        (Box::new(r), Box::new(w), true)
                    }
                    _ => {
                        warn!("Mismatched reader/writer types for KAD callback");
                        return Ok(());
                    }
                };
                let parts = KadCallbackParts {
                    peer_ip: peer_v4,
                    peer_port: peer_addr.port(),
                    peer_hello_port,
                    peer_user_hash,
                    file_hash,
                    reader: dyn_reader,
                    writer: dyn_writer,
                    emule_info_done: emule_done,
                    peer_caps: hello_caps.clone(),
                    friend_ember_hash: None,
                    origin: callback_origin,
                    answers_server_callback: false,
                };
                let _ = self.kad_callback_tx.send(parts).await;
                return Ok(());
            }
        }

        // Check if this is a server callback connection (LowID source connecting
        // back after we sent OP_CALLBACKREQUEST). We match by the TCP port the
        // peer reports in its Hello packet against registered LowID sources for
        // our currently-connected server that we recently asked to call back,
        // or whose user hash an earlier callback confirmed.
        if let Some(peer_v4) = diversion_ip {
            let peer_hello_port = if hello_data.len() >= 23 {
                u16::from_le_bytes([hello_data[21], hello_data[22]])
            } else {
                0
            };
            {
                let server_callback_file = {
                    let server_addr = self.shared_server_addr.read().await;
                    if let Some(addr) = *server_addr {
                        if let std::net::IpAddr::V4(v4) = addr.ip() {
                            let sm = self.source_manager.read().await;
                            let matches = sm.find_answered_callback_files(
                                u32::from_le_bytes(v4.octets()),
                                addr.port(),
                                peer_hello_port,
                                Some(peer_user_hash),
                            );
                            matches.into_iter().next()
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(file_hash) = server_callback_file {
                    info!(
                        "Recognized server callback connection from {peer_addr} (port {peer_hello_port}) for file {}",
                        hex::encode(file_hash)
                    );
                    let (dyn_reader, dyn_writer, emule_done) = match (reader, writer) {
                        (StreamReader::Plain(r), StreamWriter::Plain(w)) => (
                            Box::new(r) as Box<dyn tokio::io::AsyncRead + Unpin + Send>,
                            Box::new(w) as Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
                            false,
                        ),
                        (StreamReader::Obfuscated(r), StreamWriter::Obfuscated(w)) => (
                            Box::new(r) as Box<dyn tokio::io::AsyncRead + Unpin + Send>,
                            Box::new(w) as Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
                            true,
                        ),
                        _ => {
                            warn!("Mismatched reader/writer types for server callback");
                            return Ok(());
                        }
                    };
                    let parts = KadCallbackParts {
                        peer_ip: peer_v4,
                        peer_port: peer_addr.port(),
                        peer_hello_port,
                        peer_user_hash,
                        file_hash,
                        reader: dyn_reader,
                        writer: dyn_writer,
                        emule_info_done: emule_done,
                        peer_caps: hello_caps.clone(),
                        friend_ember_hash: None,
                        origin: None,
                        answers_server_callback: true,
                    };
                    let _ = self.kad_callback_tx.send(parts).await;
                    return Ok(());
                }
            }
        }

        // Path B (eMule queued-source model): if this inbound connection comes
        // from a peer we are currently *queued on* for an active download, it
        // is the uploader connecting back to grant us a slot (a HighID
        // push-grant — eMule reconnects to deep-queued HighID downloaders from
        // `CUploadQueue::AddUpNextClient` rather than waiting for them to
        // re-ask). Divert the freshly-handshaked stream straight into the
        // waiting download via the same adoption channel the KAD/server
        // callbacks use above, instead of treating it as an upload request.
        //
        // Gated strictly on (peer IP [+ user hash when we know it]) matching a
        // source in our `OnQueue` set, so it is a no-op for ordinary
        // downloaders (the index is empty unless a download has queued
        // sources). Done BEFORE recording an upload request for abuse tracking
        // so a legitimate reconnect is never counted against the peer.
        if let Some(peer_v4) = diversion_ip {
            let divert_file: Option<[u8; 16]> = {
                let idx = reconnect_index();
                let guard = idx.read().unwrap_or_else(|e| e.into_inner());
                guard
                    .get(&peer_v4)
                    .and_then(|entries| path_b_divert_file(entries, peer_user_hash))
            };
            if let Some(file_hash) = divert_file {
                info!(
                    "Inbound reconnect from {peer_addr} (user={}) matches a queued source for file {} — diverting to active download (Path B push-grant)",
                    crate::security::short_hash(&peer_user_hash),
                    hex::encode(file_hash),
                );
                crate::network::ed2k::multi_source::note_push_grant_diversion();
                let (dyn_reader, dyn_writer, emule_done): (
                    Box<dyn tokio::io::AsyncRead + Unpin + Send>,
                    Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
                    bool,
                ) = match (reader, writer) {
                    (StreamReader::Plain(r), StreamWriter::Plain(w)) => {
                        (Box::new(r), Box::new(w), false)
                    }
                    (StreamReader::Obfuscated(r), StreamWriter::Obfuscated(w)) => {
                        (Box::new(r), Box::new(w), true)
                    }
                    _ => {
                        warn!("Mismatched reader/writer types for Path B reconnect diversion");
                        return Ok(());
                    }
                };
                // Path-B peers are HighID push-grants, not server-LowID
                // callbacks, so this listening port won't match a LowID row; we
                // still carry it to keep the struct consistently populated.
                let peer_hello_port = if hello_data.len() >= 23 {
                    u16::from_le_bytes([hello_data[21], hello_data[22]])
                } else {
                    0
                };
                let parts = KadCallbackParts {
                    peer_ip: peer_v4,
                    peer_port: peer_addr.port(),
                    peer_hello_port,
                    peer_user_hash,
                    file_hash,
                    reader: dyn_reader,
                    writer: dyn_writer,
                    emule_info_done: emule_done,
                    peer_caps: hello_caps.clone(),
                    friend_ember_hash: None,
                    origin: None,
                    answers_server_callback: false,
                };
                let _ = self.kad_callback_tx.send(parts).await;
                return Ok(());
            }
        }

        // Now that buddy/KAD/server callback connections have been dispatched,
        // count this as a real upload request for abuse tracking. Skipped for
        // outbound callback serves: we dialed this peer, so it never made an
        // inbound request that should count against a rate limit.
        if !outbound {
            let mut tracker = self.abuse_tracker.lock().await;
            let banned = tracker.record_request(peer_addr.ip());
            drop(tracker);
            if banned {
                self.emit_auto_ban(peer_addr.ip(), "excessive upload requests (rate limit)")
                    .await;
                anyhow::bail!("auto-banned for excessive requests");
            }
        }

        // SecureIdent per-session state.
        //
        // `pending_peer_challenge` = an incoming OP_SECIDENTSTATE from the
        // peer that arrived before we had their RSA public key. eMule
        // doesn't volunteer its public key — it ships OP_PUBLICKEY only
        // in response to our own OP_SECIDENTSTATE (see eMule's
        // ListenSocket.cpp OP_SECIDENTSTATE branch). If the peer's
        // challenge arrives before our challenge elicits their key, we
        // can't sign theirs yet (CreateSignature in eMule's
        // ClientCredits.cpp needs the verifier's pub key). Park the
        // `(challenge, state)` here and replay it from the OP_PUBLICKEY
        // handler once their key lands — mirrors eMule's own deferred
        // sign in CUpDownClient::ProcessPublicKeyPacket
        // (BaseClient.cpp:1907+), and is the standard way two peers
        // that have never seen each other complete the chicken-and-egg
        // handshake without deadlock. Without this, eMule's client
        // details dialog shows "Identification: Invalid" for our
        // session.
        //
        // `pending_secident_challenge` is declared AFTER the EmuleInfo
        // exchange below (it's initialised from our proactive
        // OP_SECIDENTSTATE kick-off, so declaring it later avoids a
        // dead-store warning for the initial `None`).
        let mut pending_peer_challenge: Option<(u32, u8)> = None;

        // Handle EmuleInfo exchange. Inbound: the peer sends its OP_EMULEINFO
        // here (or skips straight to file requests). Outbound callback serves
        // already completed the EmuleInfo round-trip inside `connect_and_serve`,
        // so we don't read again — `deferred_packet` stays `None` and the main
        // loop reads the peer's first real packet fresh.
        let mut deferred_packet: Option<(u8, u8, Vec<u8>)> = outbound_first_packet.take();
        let mut peer_ember_hash: Option<[u8; 16]> = hello_caps.ember_hash;
        let mut peer_secure_ident_level = peer_secure_ident_level;
        // The pre-auth deadline still runs here: a peer that sent Hello and
        // then nothing used to hold the session for two full client timeouts.
        // A late EmuleInfo is still answered by the main loop, which bounds
        // the rest of the wait with `PRE_REQUEST_TIMEOUT_SECS`.
        let first_after_hello = if outbound {
            None
        } else {
            let pre_request = std::time::Duration::from_secs(PRE_REQUEST_TIMEOUT_SECS);
            let idle = preauth_deadline.map_or(pre_request, |deadline| {
                deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .min(pre_request)
            });
            read_packet_if_started(&mut reader, idle, pre_request).await?
        };
        if let Some((proto2, opcode2, payload2)) = first_after_hello {
            if proto2 == OP_EMULEPROT && opcode2 == OP_EMULEINFO {
                let incoming_caps = parse_emule_info(&payload2);
                merge_caps(&mut hello_caps, incoming_caps);
                if let Some(peer) = secure_v2_peer {
                    hello_caps.is_ember = true;
                    hello_caps.ember_hash = Some(peer.ember_hash);
                    hello_caps.ember_pubkey = Some(peer.ed25519_public_key);
                }
                peer_ember_hash = hello_caps.ember_hash;
                peer_secure_ident_level = hello_caps.secure_ident_level;
                ul_client_software = client_software_from_caps(&hello_caps);
                if !hello_caps.peer_name.is_empty() {
                    ul_peer_name = hello_caps.peer_name.clone();
                }
                let emule_payload = build_emule_info(
                    self.advertised_udp_port(),
                    self.obfuscation_enabled
                        .load(std::sync::atomic::Ordering::Relaxed),
                    Some(&self.ember_hash),
                    None,
                );
                write_packet_async(
                    &mut writer,
                    OP_EMULEPROT,
                    OP_EMULEINFOANSWER,
                    &emule_payload,
                )
                .await?;
            } else {
                deferred_packet = Some((proto2, opcode2, payload2));
            }
        }

        // Session-scoped Ember identity-binding flag. Set when the
        // peer advertises an Ed25519 pubkey whose BLAKE3 prefix
        // matches their claimed `ember_hash`
        // (`verify_ember_hash_binding`). This is the OFFLINE binding
        // check; on its own it does NOT imply proof of possession
        // (a peer who has merely observed the victim's pubkey on
        // the wire could replay it). A secure-v2 session, whose Noise
        // handshake proved the key, is the proof of possession, which is
        // why it starts this flag set.
        let mut ember_hash_binding_verified = secure_v2_authenticated;
        // The Ember hash this session's binding check passed for, and whether
        // SecIdent verified this session: together they keep the binding for
        // the Known Ember Peers tab without an address to tie them (see
        // `CreditManager::note_session_bound_ember`).
        let mut session_bound_ember: Option<[u8; 16]> = None;
        let mut secident_verified_here = false;
        // Our key-link challenge to this peer, the ones we answer, and a
        // proof waiting for its user hash's first proven SecIdent key
        // (`super::key_link`). A verified proof ties the user hash to the
        // identity for Ember-stream credit (`key_link::link_proven_key`).
        let mut key_link = super::key_link::KeyLinkSession::default();
        let mut ul_sent_ember_hello = secure_v2_authenticated || handed_over;
        // Only to peers that speak the eMule extended protocol; see the
        // matching gate on the download side.
        if !ul_sent_ember_hello && hello_caps.ext_protocol {
            // Preserve the existing generic eMule byte stream exactly:
            // legacy Ember Hello remains an ignorable extension packet.
            // Its auth challenge/response opcodes are parsed and dropped
            // below, never signed and never consulted for privileges.
            let nickname = self.nickname_snapshot().await;
            let payload =
                build_ember_hello(&self.ember_hash, &nickname, Some(&self.ed25519_public_key));
            if write_packet_async(&mut writer, OP_EMULEPROT, OP_EMBER_HELLO, &payload)
                .await
                .is_ok()
            {
                ul_sent_ember_hello = true;
            }
        }

        // Anti-leech client-software filter. eMule's `AntiLeech.dat`
        // equivalent — match the rendered software label plus the
        // CT_MODVERSION / ET_MOD_VERSION tag against the user's pattern
        // list and close the connection at handshake time if anything
        // matches. Done HERE (after the optional EmuleInfo round-trip)
        // so we have the most complete `mod_version` string possible.
        // The eMule fast path (OP_SECIDENTSTATE instead of OP_EMULEINFO)
        // still leaves `mod_version` empty when the brand lives only in
        // EmuleInfo; the serve loop re-checks when that packet arrives.
        // Closing pre-slot-grant means a leech mod can't briefly claim a
        // slot, can't move bytes, and can't sit in the queue holding rank.
        let leech_haystack = crate::security::antileech::match_haystack(
            &ul_client_software,
            &hello_caps.mod_version,
        );
        let leech_match = self.antileech.read().check(&leech_haystack);
        if let Some(m) = leech_match {
            info!(
                "AntiLeech: rejecting upload session with {peer_addr} — \
                 client software {ul_client_software:?} mod {:?} matched pattern {:?}",
                hello_caps.mod_version, m.pattern,
            );
            // Dropped in silence. eMule refuses a queue admission by simply
            // returning, and a TCP reply here would be read as
            // `OP_MULTIPACKETANSWER` and cost us the source — see the
            // `OP_QUEUEFULL` note in `messages.rs`.
            remove_refused_queue_row(
                &mut *self.upload_queue.lock().await,
                &QueueIdentity::from_peer(peer_user_hash, peer_addr),
                peer_addr,
                hello_caps.tcp_port,
                proven_session_ember_pubkey(secure_v2_authenticated, &hello_caps),
            );
            return Ok(());
        }

        // Remember who this is for the Known eD2K Peers ledger, which is
        // built from credit records alone and so has no session to ask later.
        // Only now, past the ban, rate-limit and anti-leech gates: every new
        // user hash costs a credit record, and a Hello alone is unauthenticated.
        // `hello_caps.peer_name` rather than `ul_peer_name`: the latter falls
        // back to the peer's address for display, and an `IP:port` is not a
        // nickname worth persisting.
        if peer_user_hash != [0u8; 16] {
            self.credit_manager.write().await.note_client_identity(
                peer_user_hash,
                Some(peer_addr.ip()),
                &hello_caps.peer_name,
                &ul_client_software,
            );
            if !relayed {
                super::source_browse::note_peer(peer_user_hash, peer_addr, &hello_caps);
            }
        }

        // Let a user browse this peer over its active upload connection rather
        // than opening a second socket eMule would treat as a duplicate. Skip
        // secure-v2 friend sessions (friends browse over Ember's own protocol),
        // relayed sessions (synthetic `0.0.0.x` stand-in address), and
        // handed-over download connections (already tapped by `multi_source`).
        let _ul_browse_tap = if let Some(tap) = handed_over_tap {
            Some(tap)
        } else if !secure_v2_authenticated && !handed_over && !relayed && peer_user_hash != [0u8; 16]
        {
            let (tr, tw, tap) = super::source_browse::tap_connection(
                Box::new(reader),
                Box::new(writer),
                peer_addr,
                peer_user_hash,
                &hello_caps,
                false,
            );
            reader = StreamReader::Boxed(tr);
            writer = StreamWriter::Boxed(tw);
            Some(tap)
        } else {
            None
        };

        // Proactively challenge the peer's identity — fire this AFTER the
        // Hello+EmuleInfo exchange regardless of which branch ran above.
        //
        // A modern eMule connector treats our CT_EMULE_VERSION tag inside
        // the Hello payload as enough to set IP_EMULEPROTPACK directly in
        // `ProcessHelloTypePacket` (see BaseClient.cpp:659-664). That means
        // as soon as it processes our OP_HELLOANSWER, it flips
        // `m_byInfopacketsReceived == IP_BOTH`, invokes
        // `InfoPacketsReceived()` (BaseClient.cpp:2030-2039), and sends us
        // `OP_SECIDENTSTATE` **without** ever sending an `OP_EMULEINFO` —
        // the "fast path" new-eMule handshake. So in that case `proto2`
        // above is `OP_SECIDENTSTATE` and we hit the `else { defer }`
        // branch, previously skipping our own proactive challenge.
        //
        // That was the bug behind "Identification: Not supported or
        // disabled" on the peer side: without our OP_SECIDENTSTATE,
        // eMule never sends us their OP_PUBLICKEY (which is only ever
        // sent in response to our challenge, per ListenSocket.cpp:1138),
        // our OP_SECIDENTSTATE handler parks their challenge in
        // `pending_peer_challenge` waiting for a key that never arrives,
        // and our OP_PUBLICKEY + OP_SIGNATURE never go out — so eMule's
        // `CClientCredits::IdentState` stays at the default
        // `IS_NOTAVAILABLE` for our user hash.
        //
        // `maybe_send_secident_challenge` already guards against sending
        // when the peer doesn't advertise SecIdent (`peer_level == 0`)
        // or when we have no local RSA keypair, so it's safe to call
        // unconditionally here. `peer_secure_ident_level` is populated
        // from the Hello's MISCOPTIONS1 bits 16-19 (both Hello and
        // EmuleInfo advertise the same level on a stock eMule, and the
        // EMULEINFO branch above refreshes it if the peer chose to send
        // one).
        let mut pending_secident_challenge: Option<u32> =
            super::transfer::maybe_send_secident_challenge(
                &mut writer,
                Some(&self.credit_manager),
                peer_user_hash,
                peer_addr,
                peer_secure_ident_level,
            )
            .await?;

        // Ember Peer Exchange: send our source list to Ember peers.
        // Snapshot the generation we sent so the periodic resend loop
        // below only re-ships when the shared payload has actually been
        // rebuilt with new sources/peers, not on every timer tick.
        info!(
            "Peer {peer_addr}: is_ember={}, mod_version='{}', ember_hash={}, client='{}'",
            hello_caps.is_ember,
            hello_caps.mod_version,
            peer_ember_hash
                .map(hex::encode)
                .unwrap_or_else(|| "none".to_string()),
            ul_client_software
        );
        let mut last_epx_generation: u64 = self
            .ember_payload_generation
            .load(std::sync::atomic::Ordering::Relaxed);
        let mut last_epx_resend = std::time::Instant::now();
        // EPX/mesh identity unlocks after Ember HELLO binding. Friend
        // privileges still require secure_v2. HELLO usually arrives later
        // in the dispatcher; emission happens when binding flips true.
        let mut epx_sent_after_binding = false;
        let mut mesh_discovered_emitted = secure_v2_authenticated;
        if hello_caps.is_ember && secure_v2_authenticated {
            if let std::net::IpAddr::V4(v4) = peer_addr.ip() {
                if hello_caps.tcp_port > 0 && !crate::security::is_bogus_v4(v4) {
                    let _ = self
                        .upload_event_tx
                        .send(UploadEvent {
                            transfer_id: String::new(),
                            kind: UploadEventKind::EmberPeerDiscovered {
                                ip: v4,
                                tcp_port: hello_caps.tcp_port,
                                udp_port: hello_caps.udp_port,
                            },
                        })
                        .await;
                }
            }
        }

        // "Claimed friend": the peer's advertised ember_hash is in our
        // friend set. This is NOT sufficient to grant friend-slot
        // priority on its own — a spoofer who learned a friend's hash
        // on the wire can claim it. Privilege-granting sites below
        // (queue insertion, score_queue_entry) additionally gate on
        // `is_verified_friend` (`live_secure_friend_member`), which holds
        // only on a secure-v2 session, whose handshake proved the key.
        //
        // Mutable because Ember identity is exchanged out-of-band
        // from the public Hello/EmuleInfo (in `OP_EMBER_HELLO`, kept
        // private so anti-leecher mods don't queue-ban us). At this
        // point in the session `peer_ember_hash` is almost always
        // still `None` — the peer's `OP_EMBER_HELLO` is processed by
        // the dispatcher loop further down, where we re-evaluate
        // these flags and ship the deferred `OP_EMBER_FRIEND_REQ`.
        // Without that re-evaluation, a friend who initiates a
        // download from us would never receive our reciprocal
        // friend request: their upload session here sees `is_friend
        // = false` at this early gate and silently skips the send,
        // even though we know seconds later they're actually our
        // friend. (The downloader-side checks in `transfer.rs` /
        // `multi_source.rs` don't have this asymmetry because they
        // pre-block-read for OP_EMBER_HELLO before their friend
        // check.) The previously-`let`-only binding made every
        // `is_ember_friend`-gated arm below (CHAT_MSG, BROWSE_REQ,
        // BROWSE_RES, KEEPALIVE) and the `owns_ember_slot`
        // reservation permanently dead for these sessions too.
        //
        // Membership is only ever consulted on secure v2 sessions. On any
        // other socket the ember hash is an unauthenticated claim, and every
        // reaction to "that hash is a friend" (the reciprocal request, a
        // different packet sequence, even the lock round-trip) would let an
        // anonymous peer test candidate hashes against our friend list.
        let mut is_friend = match peer_ember_hash {
            Some(eh) if secure_v2_authenticated => self.friend_hashes.read().await.contains(&eh),
            _ => false,
        };

        // FriendSeen is deliberately NOT emitted on the friend claim
        // alone. The dispatcher promotes FriendSeen to
        // `update_friend_address` (overwriting the friend's last known IP
        // in the DB) and an `ember:friend-online` UI event; both are
        // user-facing facts about *that friend* and need proof of the key
        // on this session, so FriendSeen is sent only from the secure-v2
        // registration below.

        // Tracks whether we've already shipped our outbound
        // `OP_EMBER_FRIEND_REQ` on this session. Only a Noise-authenticated
        // session sends one: immediately below, after a HELLO, or when the
        // user adds the peer mid-session. A plain socket never does.
        let mut friend_request_sent = false;
        // Set once the friend sends `EMBER_EXT_BROWSE_SCOPE_AWARE`; until then
        // our browse answers on this session leave friends-only files out.
        let mut peer_scope_aware = false;
        // From an `EMBER_EXT_CHAT_META` or `EMBER_EXT_CHAT_ID`, for the chat
        // message that follows it.
        let mut pending_chat_meta: Option<crate::network::ember::crypto::ChatMeta> = None;
        let mut identity_emitted = false;
        if is_friend && !hello_caps.is_ember {
            info!("Peer {peer_addr} is a friend but is_ember=false, skipping friend request");
        }

        let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
        // Mutable for the same reason as `is_friend` above: the
        // OP_EMBER_HELLO arm below re-evaluates this once peer
        // identity is known so the `is_ember_friend`-gated chat /
        // browse / keepalive arms and the `owns_ember_slot` claim
        // all see the up-to-date answer.
        let mut is_ember_friend = is_friend && hello_caps.is_ember;
        // An inbound `ember_sessions` slot is reserved only for a secure-v2
        // session, whose handshake proved the peer's key. Reserving it on
        // the unauthenticated `is_friend && hello_caps.is_ember` claim would
        // let a spoofer who knew a friend's ember_hash grab the map entry
        // that `SendChatMessage` / `BrowseFriend` look up by hash, and
        // outbound chat/browse the local user composed for that friend
        // would then be written to the spoofer's TCP socket. A friend's own
        // chat and browse connections are always secure-v2, so they still
        // get the slot; a plain file socket from the same friend does not.
        let mut owns_ember_slot = false;
        // Set alongside `owns_ember_slot` when we claim the `ember_sessions`
        // slot below. Touched on *every* subsequent inbound packet (including
        // OP_REQUESTPARTS / ordinary eD2K file-serve traffic, not just Ember
        // CHAT/BROWSE/KEEPALIVE) so `EmberSessionHandle::is_fresh()` stays
        // true for as long as this TCP session is actually receiving traffic.
        // Without that, a friend who is only downloading from us would look
        // "stale" after `EMBER_SESSION_FRESH_SECS` and the periodic sweep /
        // SendChatMessage reconnect would `close()` the socket mid-upload.
        let mut ember_session_handle: Option<EmberSessionHandle> = None;
        // Becomes active only after this connection has proven ownership of a
        // friend slot. A caller that retires the slot (for example, cancelling
        // an in-flight browse) wakes the select below so this socket closes
        // immediately instead of waiting for the passive timeout.
        let mut ember_shutdown_rx: Option<tokio::sync::watch::Receiver<bool>> = None;

        if secure_v2_authenticated {
            if let (Some(eh), Some(pk)) = (peer_ember_hash, hello_caps.ember_pubkey) {
                // Register every authenticated v2 connection for immediate
                // revocation, even when another connection already owns the
                // canonical outbound-routing slot.  Chat/browse authorization
                // on this socket does not require owns_ember_slot.
                let handle = EmberSessionHandle::new_secure(outbound_tx.clone(), pk, eh)
                    .via_relay(relayed)
                    .with_peer_addr(attach_addr);
                ember_shutdown_rx = Some(handle.subscribe_shutdown());
                ember_session_handle = Some(handle.clone());

                if is_friend {
                    let mut sessions = self.ember_sessions.write().await;
                    match sessions.get(&eh) {
                        Some(existing)
                            if existing.is_fresh()
                                && existing.is_secure_v2()
                                && existing.peer_ember_pubkey() == pk =>
                        {
                            // Keep the existing canonical outbound router;
                            // this inbound remains authorized for chat/browse.
                            owns_ember_slot = false;
                        }
                        Some(stale_or_mismatched) => {
                            stale_or_mismatched.close();
                            sessions.insert(eh, handle);
                            owns_ember_slot = true;
                        }
                        None => {
                            sessions.insert(eh, handle);
                            owns_ember_slot = true;
                        }
                    }
                    drop(sessions);

                    // Prefer the Hello listen port over the ephemeral inbound
                    // socket port so this gets recorded as a dialable
                    // download-source endpoint (see the outbound-side
                    // counterpart in `friend_connect.rs`).
                    let friend_port = if hello_caps.tcp_port > 0 {
                        hello_caps.tcp_port
                    } else {
                        peer_addr.port()
                    };
                    let _ = self
                        .upload_event_tx
                        .send(UploadEvent {
                            transfer_id: String::new(),
                            kind: UploadEventKind::FriendSeen {
                                ember_hash: eh,
                                ip: attach_addr.map(|a| a.ip()),
                                port: friend_port,
                            },
                        })
                        .await;
                    let nickname = self.nickname_snapshot().await;
                    if write_packet_async(
                        &mut writer,
                        OP_EMULEPROT,
                        OP_EMBER_FRIEND_REQ,
                        super::friend_connect::friend_request_payload(&nickname),
                    )
                    .await
                    .is_ok()
                    {
                        friend_request_sent = true;
                    }
                }
            }
        }

        // Now handle file requests in a loop
        let mut current_file_hash: Option<[u8; 16]> = None;
        let mut uploaded: u64 = 0;
        // Payload sent in the current slot, across file switches: eMule's
        // `m_nCurQueueSessionPayloadUp`, which `SESSIONMAXTRANS` is measured
        // on. `uploaded` restarts with each file for the per-file row, so a
        // peer switching files mid-slot would otherwise never reach the cap.
        let mut slot_payload: u64 = 0;
        // Bytes actually written to the socket, as distinct from `uploaded`,
        // which counts the payload those bytes represent.
        //
        // The two differ by the compression ratio on the `OP_COMPRESSEDPART`
        // path, and eMule keeps them apart — but the split is not the obvious
        // one. `UpdateUploadingStatisticsData` (`UploadClient.cpp:433-441`)
        // gives the *wire* figure to `m_nTransferredUp`, to `credits->
        // AddUploaded` and to the datarate; the payload figure it reads
        // separately goes only to `m_nCurQueueSessionPayloadUp`, which drives
        // `SESSIONMAXTRANS`, and to the per-file statistics. So payload buys a
        // peer its session allowance, and wire is what it is charged for.
        //
        // Conflating them is issue 115. The bandwidth limiter is charged the
        // compressed frames, so the configured cap and the status-bar total are
        // both wire figures, while the row's speed was derived from the payload
        // counter — so every slot serving compressible data read high by the
        // compression ratio, the slots summed to more than a cap they had never
        // breached, and the total sat honestly below them.
        let mut uploaded_wire: u64 = 0;
        let mut transfer_id: Option<String> = None;
        let mut total_size: u64 = 0;
        // eMule-style served-parts tally backing the chunked "Up Status"
        // bar: per ED2K part, the number of bytes we've actually
        // delivered to this peer this session. Sized lazily the first
        // time we serve a block (once `total_size` is known).
        // `mark_served_parts` records each delivered range and
        // `build_up_part_status` packs the completed-part bitmap for IPC.
        let mut served_bytes_per_part: Vec<u64> = Vec::new();
        // What `served_bytes_per_part` has counted, as merged byte ranges, so
        // an overlapping re-send is counted once. Reset with the tally.
        let mut served_coverage: Vec<(u64, u64)> = Vec::new();
        // eMule `m_DoneBlocks_list` / `m_BlockRequests_queue`: exact
        // (start, end) ranges already served this session. Cleared on
        // slot grant, file switch, and session end along with the
        // served-parts tally.
        let mut sent_blocks: HashSet<(u64, u64)> = HashSet::new();
        // Per-session allowance for *answered* hash requests (hashset / AICH).
        // `admit_uncached_hash_job` meters whole-file reads; this meters the
        // answers themselves, which are orders of magnitude larger than the
        // requests that trigger them and can be served from a memo for free.
        //
        // Charging every answer to `note_abusive_request` would be wrong: AICH
        // is one request per part being repaired and a hashset is one per file,
        // so a downloader doing legitimate multi-part recovery would trip the
        // shared auto-ban window while behaving exactly as the protocol
        // expects. This allowance is set well above any honest use, so only a
        // peer looping requests reaches it.
        const MAX_HASH_ANSWERS_PER_SESSION: u32 = 64;
        let mut hash_answers_served: u32 = 0;
        // When this connection last received a full shared-file listing.
        let mut last_browse: Option<std::time::Instant> = None;
        // Per-directory listings served on this connection; see
        // `MAX_DIR_BROWSE_ANSWERS_PER_SESSION` for why these are counted rather
        // than spaced.
        let mut dir_browse_answers_served: u32 = 0;
        let mut dir_browse: Option<DirBrowseListing> = None;
        // eMule `m_abyUpPartStatus`: the parts the downloader told us it
        // already has, captured from the `OP_REQUESTFILENAME` extended-info
        // block and shaded dark on the parts bar. Keyed by file hash so a
        // mid-session file switch (A4AF) can never paint the previous file's
        // possession — at emit time we only use it when the hash still matches
        // `current_file_hash`, otherwise it falls back to no shading.
        let mut peer_part_status: Option<([u8; 16], String)> = None;
        // Rate-limit `UploadEventKind::Progress` emission to the shared
        // `ul_event_tx` channel. The hot path in `OP_REQUESTPARTS` fires one
        // Progress per ~180 KiB block (often 3 per request), which at
        // saturation across several slots can easily produce hundreds of
        // events per second funneling through a 128-slot mpsc channel and
        // then through Tauri's IPC to the webview. Under load that back-
        // pressures the session (the `.send().await` blocks on a full
        // channel) AND flooded the UI with redundant frames. Coalesce to
        // at most one emit per `PROGRESS_EMIT_MIN_INTERVAL`, always
        // emitting the first Progress (so the UI snaps out of "just
        // started") and the final byte-count at session end.
        let mut last_progress_emit: Option<std::time::Instant> = None;
        let mut last_progress_uploaded: u64 = 0;
        // Set when the transfer is cancelled mid-send via UI; the inner
        // parts-send loop breaks, then the outer session loop sees this
        // flag and terminates the connection, letting all the normal
        // cleanup (slot guard drop, queue retain, completion event) run.
        let mut user_cancelled = false;
        // The transfer id last seen in `transfer_manager.active`. `Started`
        // reaches the manager through the network loop, so a row missing
        // before it was ever seen is not registered yet, not cancelled.
        let mut registered_transfer_id: Option<String> = None;
        // The control registered with `transfer_id`; see `new_upload_row`.
        let mut upload_control: Option<Arc<TransferControl>> = None;
        // Wire bytes of the current OP_REQUESTPARTS batch not yet credited to
        // the peer. A `?` mid-batch skips the batch's flush, so the teardown
        // credits what is left here.
        let mut unflushed_credit_bytes: u64 = 0;
        let mut slot_guard = UploadSlotGuard::new(
            self.active_count.clone(),
            self.slot_notify.clone(),
            self.slot_holders.clone(),
            self.slot_order.clone(),
        );
        let friend_slot_claim = FriendSlotClaim::new(self.friend_slot_holder.clone());
        let mut session_start: Option<std::time::Instant> = None;
        let mut rate_tracker = SessionRateTracker::new();
        // This slot's end of the shared uplink; see `acquire_slot_bandwidth`.
        let mut slot_bw = SlotBandwidth::new();
        // (SecureIdent state `pending_secident_challenge` / `pending_peer_challenge`
        // declared above the EmuleInfo exchange block so the proactive
        // challenge there can populate `pending_secident_challenge`.)
        let queue_identity = QueueIdentity::from_peer(peer_user_hash, peer_addr);
        // Backstop for the teardown at the end of this function; see
        // `SessionRowGuard`. Disarmed there once it has run.
        let mut session_row_guard = SessionRowGuard::new(
            self.upload_queue.clone(),
            self.slot_rates.clone(),
            queue_identity.clone(),
            peer_addr,
        );
        let mut queued_identity: Option<QueueIdentity> = None;
        let mut queue_join_time: std::time::Instant = std::time::Instant::now();
        // Set while `queue_join_time` holds seniority taken over from an
        // existing row. Otherwise a row this session pushes starts its wait
        // then, not at the Hello that opened the session.
        let mut queue_join_inherited = false;
        let mut queue_wait_at_grant: u64 = 0;
        let mut last_rank_sent: Option<u16> = None;
        let mut last_rank_resend = std::time::Instant::now();
        // Deduplicate ShareInterest "request" per file hash on this TCP session.
        let mut recorded_share_request: Option<[u8; 16]> = None;
        // The file `OP_FILEDESC` was last sent for; see `send_comment_info`.
        let mut comment_sent_for: Option<[u8; 16]> = None;
        let mut file_request_seen = false;
        let mut epx_packets_received: u8 = 0;
        let mut last_part_request: std::time::Instant = std::time::Instant::now();
        // Last time this session actually credited bytes, so padding can be
        // told apart from a peer that has stopped taking data — see
        // `requestparts_resets_idle`.
        let mut last_credited_at: std::time::Instant = std::time::Instant::now();

        // HighID AddUpNextClient push-grant: we dialed this peer, so seed the
        // file hash, reserve a slot, and send OP_ACCEPTUPLOADREQ before the
        // packet loop (peer will follow with OP_REQUESTPARTS).
        if let Some(fh) = push_grant_file_hash {
            if push_grant_accepted
                .as_ref()
                .is_some_and(|signal| !signal.answered_by_waiter(&peer_user_hash))
            {
                anyhow::bail!(
                    "push-grant session {peer_addr}: answered by user {}, not the waiter dialed",
                    crate::security::short_hash(&peer_user_hash)
                );
            }
            // The waiter's file may have been unshared since it queued, or be
            // friends-only, which a plain session like this is never served.
            // eMule drops such a waiter rather than grant it a slot; kept, the
            // row would be redialled after every backoff.
            let Some(resolved) = self
                .resolve_upload_file(
                    &fh,
                    PeerFileAccess {
                        ember_hash: peer_ember_hash,
                        secure_v2_authenticated,
                    },
                )
                .await
            else {
                let mut queue = self.upload_queue.lock().await;
                queue.retain(|e| {
                    keep_queue_row_after_slot_grant(&queue_identity, peer_addr.ip(), e)
                });
                anyhow::bail!(
                    "push-grant session {peer_addr}: file {} is not served to this peer",
                    hex::encode(fh)
                );
            };
            let dynamic_slots = self.compute_dynamic_slot_count();
            if !slot_guard.try_activate(dynamic_slots, &queue_identity) {
                anyhow::bail!("push-grant session {peer_addr}: no free upload slot after dial");
            }
            current_file_hash = Some(fh);
            write_packet_async(&mut writer, OP_EDONKEYHEADER, OP_ACCEPTUPLOADREQ, &[]).await?;
            if let Some(signal) = push_grant_accepted.as_ref() {
                signal.mark_accepted();
            }
            // Drop waiting-list entry now that the slot is granted (eMule
            // RemoveFromWaitingQueue before/at AcceptUploadReq). A different
            // IP still bound to this identity keeps its row; a same-IP
            // advertised-port mismatch is this peer's NAT rebind.
            // The row's wait is what this dial granted, so it is read before
            // the row goes and shown as Waited like any other grant.
            let granted_join_time = {
                let mut queue = self.upload_queue.lock().await;
                let mut earliest: Option<std::time::Instant> = None;
                queue.retain(|e| {
                    let keep = keep_queue_row_after_slot_grant(&queue_identity, peer_addr.ip(), e);
                    if !keep {
                        earliest = Some(earliest.map_or(e.join_time, |t| t.min(e.join_time)));
                    }
                    keep
                });
                earliest
            };
            self.record_share_accepted(&fh).await;
            queue_wait_at_grant = granted_join_time.map_or(0, |t| t.elapsed().as_secs());
            session_start = Some(std::time::Instant::now());
            last_part_request = std::time::Instant::now();
            let (tid, control) = self.new_upload_row().await;
            transfer_id = Some(tid.clone());
            upload_control = Some(control);
            total_size = resolved.size;
            let _ = self
                .upload_event_tx
                .send(UploadEvent {
                    transfer_id: tid,
                    kind: UploadEventKind::Started {
                        file_name: resolved.name,
                        file_hash: hex::encode(fh),
                        total_size: resolved.size,
                        peer_addr: peer_addr.to_string(),
                        peer_name: ul_peer_name.clone(),
                        client_software: ul_client_software.clone(),
                        country_code: ul_country_code.clone(),
                        user_hash: if peer_user_hash != [0u8; 16] {
                            Some(hex::encode(peer_user_hash))
                        } else {
                            None
                        },
                        wait_seconds: queue_wait_at_grant,
                        ember_hash: peer_ember_hash.map(hex::encode),
                    },
                })
                .await;
            info!(
                "AddUpNextClient: push-grant session ready for {peer_addr} file {}",
                hex::encode(fh)
            );
        }

        // Time-of-last-useful-peer-activity gauge. The read-side
        // `tokio::time::timeout(SLOT_IDLE_TIMEOUT_SECS, pkt_rx.recv())`
        // resets on every packet, so a peer that holds a slot but
        // sends only chatter (mod-specific keepalives, OP_REASKFILEPING,
        // unknown opcodes) was able to pin the slot indefinitely while
        // never actually requesting more parts. This gauge is bumped
        // ONLY when the peer requests data (`OP_REQUESTPARTS` /
        // `_I64`); the per-loop gate below rotates the slot when no
        // such request has arrived in `SLOT_IDLE_TIMEOUT_SECS`,
        // independent of how chatty the peer is otherwise. Visible
        // symptom before this fix: an upload row that sat at a few
        // hundred KB transferred with status "Transferring" for many
        // minutes and only cleared when the app closed.

        // Diagnostic: when the last per-session heartbeat log was emitted,
        // and how many outer-loop iterations have run since the session
        // began. If a field trace shows the row stuck in "Transferring"
        // but the iteration counter is frozen at the same value across
        // multiple heartbeats, we're stranded inside an inner serving
        // loop (e.g. OP_REQUESTPARTS backpressure on a peer that barely
        // reads) rather than idling at the outer `tokio::time::timeout`.
        // Conversely, an iteration counter that climbs while
        // `last_part_request` ages past SLOT_IDLE_TIMEOUT_SECS points at
        // a gate logic bug. Either reading is decisive.
        let mut last_heartbeat_log: Option<std::time::Instant> = None;
        let mut outer_loop_iterations: u64 = 0;
        let session_open_at: std::time::Instant = std::time::Instant::now();
        // Last frame received from the peer, i.e. eMule's `timeout_timer` and
        // its `ResetTimeOutTimer()` on receive. Drives
        // [`QUEUED_SOCKET_IDLE_SECS`], which is the only thing that lets go of
        // a waiting peer's connection slot.
        let mut last_inbound: std::time::Instant = std::time::Instant::now();
        // Separate from `last_inbound`, which stays purely a receive clock.
        let mut last_friend_keepalive: std::time::Instant = std::time::Instant::now();

        // Session-local caches populated lazily on OP_REQUESTPARTS and reused
        // across batches / blocks so we don't re-open the serve file, re-read
        // the `.part.met`, or re-compute the video-extension flag for every
        // 180 KiB block.
        //
        // - `cached_serve_file`: persistent `std::fs::File` handle keyed on
        //   file path, moved in/out of `spawn_blocking` per read (tokio tasks
        //   need `'static` owned values). Under steady state this replaces
        //   `File::open + seek + read_exact + close` per block with just
        //   `seek + read_exact` per block, saving one open/close syscall and
        //   one FD allocation per ~180 KiB.
        // - `cached_part_tracker`: reused across batches on the same file.
        //   Rebuilt every `PART_TRACKER_REFRESH` so that newly-completed
        //   parts of a partial file (when we are both uploading and
        //   downloading it) become advertisable within a bounded delay.
        // - `cached_name_kind`: whether the file is a video and whether it is
        //   an archive, hoisted out of the per-block loop in OP_REQUESTPARTS.
        //
        // All three are keyed on `PathBuf` rather than `file_hash` so they
        // survive the `current_file_hash = Some(same_hash)` reassigns that
        // happen after every handshake opcode; they invalidate when the peer
        // switches to a different file path mid-session.
        let mut cached_serve_file: Option<(PathBuf, std::fs::File)> = None;
        // The epoch is when this was parsed or last had pending invalidations
        // applied: the time-based refresh below is only safe in the "newly
        // verified" direction, and losing a verified bit has to take effect
        // immediately. An unchanged sidecar is not re-parsed on the timed
        // refresh.
        let mut cached_part_tracker: Option<CachedPartTracker> = None;
        let mut cached_name_kind: Option<(PathBuf, bool, bool)> = None;
        // Keep the disk-backed cache short-lived so a just-verified part can
        // be seeded promptly. The unchanged is_range_safe_to_serve gate below
        // still requires both completeness and MD4 verification.
        const PART_TRACKER_REFRESH: std::time::Duration = std::time::Duration::from_millis(500);
        // One-shot INFO log per session the first time we serve verified bytes
        // out of a `.part` file (eMule-style partial-file sharing). Makes it
        // observable that we're seeding a file we're still downloading, without
        // spamming a line per block.
        let mut logged_partial_seed = false;

        // Dedicated reader task: ed2k framing requires four sequential awaits
        // (proto, length, opcode, payload). The main loop uses tokio::select!
        // to race the next packet against outbound writes, and select! cancels
        // the losing future. If it cancelled read_packet_async_inner mid-packet
        // we'd resume on the next iteration with the stream positioned in the
        // middle of a frame, causing desync and connection loss. Moving the
        // read into its own task keeps frame state private; the select! site
        // consumes whole packets from a channel and is trivially cancel-safe.
        // Depth 1, not 4. A frame can be up to 512 KiB (1 MiB after
        // `OP_PACKEDPROT` inflation), and the serve loop routinely blocks for
        // tens of seconds inside an `OP_REQUESTPARTS` batch (`WRITE_PACKET_TIMEOUT`
        // is 60 s), so a peer that stops reading our writes could park several
        // maximum-size frames per connection — heap it chooses and we never
        // look at, multiplied by `AppSettings::max_connections`. One in flight plus one
        // buffered is all the decoupling this needs: the reason the task exists
        // is frame-state isolation from `select!` cancellation, not throughput.
        const MAX_BUFFERED_PKT_BYTES: usize = 512 * 1024;
        let pkt_budget = Arc::new(tokio::sync::Semaphore::new(MAX_BUFFERED_PKT_BYTES));
        let pkt_budget_reader = pkt_budget.clone();
        let (stop_reader_tx, mut stop_reader_rx) = tokio::sync::watch::channel(false);
        let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<(
            std::io::Result<(u8, u8, Vec<u8>)>,
            tokio::sync::OwnedSemaphorePermit,
        )>(8);
        struct AbortReaderOnDrop(tokio::task::JoinHandle<StreamReader>);
        impl Drop for AbortReaderOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let mut reader_task = AbortReaderOnDrop(tokio::spawn(async move {
            loop {
                let res = tokio::select! {
                    biased;
                    _ = stop_reader_rx.changed() => break,
                    res = read_packet_async_inner(&mut reader) => res,
                };
                let was_err = res.is_err();
                let cost = match &res {
                    Ok((_, _, payload)) => payload.len().clamp(1, MAX_BUFFERED_PKT_BYTES) as u32,
                    Err(_) => 1,
                };
                let Ok(permit) = pkt_budget_reader.clone().acquire_many_owned(cost).await else {
                    break;
                };
                let sent = tokio::select! {
                    biased;
                    _ = stop_reader_rx.changed() => false,
                    r = pkt_tx.send((res, permit)) => r.is_ok(),
                };
                if !sent || was_err {
                    break;
                }
            }
            reader
        }));

        // Periodic EPX resend cadence inside the upload session. eMule peers
        // that download from us may stay connected for hours seeding/queueing,
        // and during that time our shared payload typically rebuilds many
        // times as we discover new sources/Ember peers. Without this loop,
        // the only EPX they ever see is the one snapshot at handshake. 5 min
        // matches the cadence used by `multi_source.rs` and `transfer.rs`
        // for the symmetric "we're downloading" direction.
        const EPX_RESEND_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

        // Wrap the outer packet loop in an `async { ... }.await` so that any
        // `.await?` inside propagates into `session_result` instead of
        // straight out of `handle_connection`. The cleanup block below
        // (slot_rates removal, Ember session record, terminal
        // `UploadEventKind::Completed`/`Failed` emit) used to be bypassed
        // whenever a nested `?` fired — leaving the row pinned in the UI
        // "Transferring" pane until the app restarted. The concrete
        // repro was aMule 2.3.3 peers that stop reading mid-transfer:
        // `write_packet_async` hits its 60 s `WRITE_PACKET_TIMEOUT`, the
        // `?` aborts the handler, and the frontend never gets the
        // `transfer-complete` event it needs to drop the row. With this
        // wrap the cleanup always runs; `session_result` is returned at
        // the end of the function so the accept-loop's
        // `warn!("Connection from ... ended: {e}")` still surfaces the
        // underlying cause.
        let session_result: anyhow::Result<()> = async {
        loop {
            // Secure v2 only, for the same reason as the `is_friend` seed:
            // promoting (and answering with `OP_EMBER_FRIEND_REQ`) on a
            // plain socket tells whoever claimed the hash that it is listed.
            if let (true, Some(eh)) = (secure_v2_authenticated, peer_ember_hash) {
                let live_member = self.friend_hashes.read().await.contains(&eh);
                if is_friend && !live_member {
                    // Membership is the live authorization source.  Do not
                    // let a session-local flag or queued priority snapshot
                    // survive friend removal.
                    info!("Friend {} removed; closing secure v2 stream", hex::encode(eh));
                    break;
                }
                if !is_friend && live_member {
                    // Add Friend from the uploads pane (or Friends page) can
                    // land while this downloader's socket is still open.
                    // Promote membership, then ship `OP_EMBER_FRIEND_REQ` on
                    // this live connection — FindFriendAndConnect cannot
                    // carry the request when the peer is firewalled.
                    is_friend = true;
                    is_ember_friend = hello_caps.is_ember;
                    if !owns_ember_slot {
                        if let Some(handle) = ember_session_handle.as_ref().cloned() {
                            let mut sessions = self.ember_sessions.write().await;
                            match sessions.get(&eh) {
                                Some(existing)
                                    if existing.is_fresh()
                                        && existing.is_secure_v2()
                                        && existing.peer_ember_pubkey()
                                            == handle.peer_ember_pubkey() =>
                                {
                                    owns_ember_slot = false;
                                }
                                Some(other) => {
                                    other.close();
                                    sessions.insert(eh, handle);
                                    owns_ember_slot = true;
                                }
                                None => {
                                    sessions.insert(eh, handle);
                                    owns_ember_slot = true;
                                }
                            }
                        }
                    }
                    if hello_caps.is_ember && !friend_request_sent {
                        info!(
                            "Sending friend request to Ember peer {peer_addr} (mid-session add)"
                        );
                        let nickname = self.nickname_snapshot().await;
                        if write_packet_async(
                            &mut writer,
                            OP_EMULEPROT,
                            OP_EMBER_FRIEND_REQ,
                            super::friend_connect::friend_request_payload(&nickname),
                        )
                        .await
                        .is_ok()
                        {
                            friend_request_sent = true;
                        }
                    }
                }
            }
            // eMule: terminate upload sessions when the network is disconnected.
            if self.halted_for_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                debug!("Terminating upload session with {peer_addr}: network disconnected");
                break;
            }
            // User cancelled this transfer via the UI. The inner parts-send
            // loop flips `user_cancelled` and breaks; this check makes sure
            // we also leave the outer packet loop so the connection closes
            // and all shared cleanup at function exit runs.
            if user_cancelled {
                break;
            }

            // Peer banned mid-session. The accept-loop / post-Hello ban
            // checks run only once, so without re-checking here a peer
            // banned while actively downloading would keep its upload until
            // completion. Breaking here closes the connection and runs the
            // normal cleanup at function exit (slot release, queue removal,
            // terminal transfer event).
            if self.peer_is_banned(&peer_user_hash, &peer_addr) {
                info!("Terminating upload session with {peer_addr}: peer banned");
                // Capture this live session's IP into the ban list. A peer
                // banned by user-hash while actively downloading may have an
                // IP that wasn't in the routing table or peer DB at ban time
                // (so `BanPeer` never learned it) — the hash check above is
                // then the *only* thing that caught them, and a reconnect
                // from the same IP would sail through the cheap accept-loop
                // IP gate. Route the IP through the same canonical + durable
                // path as the auto-ban (PeerAutoBanned -> apply_persistent_
                // ip_ban) so the UDP / download / accept-loop paths cover it
                // too and it survives a restart. Emit at most once (we break
                // immediately after, and only when the IP isn't already set).
                // A relayed session has no IP of the peer's to capture.
                let peer_v4 = match peer_addr.ip() {
                    std::net::IpAddr::V4(v4) => Some(v4),
                    std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped(),
                }
                .filter(|v4| !is_relayed_session_ip(IpAddr::V4(*v4)));
                if let Some(peer_v4) = peer_v4 {
                    let already = self
                        .banned_ips
                        .read()
                        .map(|s| s.contains(&peer_v4))
                        .unwrap_or(true);
                    if !already {
                        if let Ok(mut banned) = self.banned_ips.write() {
                            banned.insert(peer_v4);
                        }
                        let _ = self
                            .upload_event_tx
                            .send(UploadEvent {
                                transfer_id: String::new(),
                                kind: UploadEventKind::PeerAutoBanned {
                                    ip: peer_v4,
                                    reason: "manual peer ban (captured from live upload session)"
                                        .to_string(),
                                    // Associate with the banned peer so a later
                                    // unban_peer (which walks the peer's known
                                    // addresses) also clears this captured IP.
                                    user_hash: (peer_user_hash != [0u8; 16])
                                        .then_some(peer_user_hash),
                                },
                            })
                            .await;
                    }
                }
                remove_refused_queue_row(
                    &mut *self.upload_queue.lock().await,
                    &queue_identity,
                    peer_addr,
                    hello_caps.tcp_port,
                    proven_session_ember_pubkey(secure_v2_authenticated, &hello_caps),
                );
                break;
            }

            // No-useful-activity rotation gate. The read-side timeout
            // resets on every packet — even ones we ignore (mod-
            // specific opcodes, unrecognised keepalives, etc.). A
            // peer that holds a slot but never sends OP_REQUESTPARTS
            // would sit "Transferring" forever as long as it kept any
            // packet trickle alive.
            //
            // Two independent triggers:
            //
            //   * `slot_guard.is_active()` — peer holds a slot. We
            //     want to rotate after SLOT_IDLE_TIMEOUT_SECS of no
            //     useful activity even if the read side keeps getting
            //     bumped by chatter.
            //
            //   * `uploaded > 0` — we already moved bytes for this
            //     peer this session, so they exist in the UI's
            //     "Transferring" pane. If the slot deactivated for
            //     any reason (session limit, rotation)
            //     but the connection is still up because the peer
            //     keeps sending chatter, the row would otherwise
            //     stay pinned at its last `transferred` value
            //     until the much-coarser `CLIENT_TIMEOUT_SECS`
            //     expired. The eMule Plus 1.2.5 case in the field
            //     hit exactly this combination — slot dropped
            //     after a couple of blocks but the peer kept the
            //     socket alive with non-REQUESTPARTS traffic.
            if (slot_guard.is_active() || uploaded > 0)
                && last_part_request.elapsed().as_secs() >= SLOT_IDLE_TIMEOUT_SECS
            {
                info!(
                    "Upload to {peer_addr} idle >{SLOT_IDLE_TIMEOUT_SECS}s with no useful \
                     activity (slot_active={}, uploaded={uploaded}B, \
                     last_part_request={}s ago, iterations={outer_loop_iterations}) — closing",
                    slot_guard.is_active(),
                    last_part_request.elapsed().as_secs(),
                );
                break;
            }

            // Diagnostic heartbeat. Fires at most once per
            // UPLOAD_HEARTBEAT_INTERVAL per session, and only for
            // sessions that have either a granted slot or non-zero
            // uploaded bytes (i.e. the ones that could plausibly
            // appear in the UI as "Transferring"). The tuple logged
            // here is exactly the information needed to distinguish
            // "outer loop frozen inside an inner serving routine"
            // (iterations stop climbing) from "outer loop iterating
            // but gate logic failing to fire" (iterations climb but
            // last_part_request keeps aging past the threshold).
            outer_loop_iterations = outer_loop_iterations.saturating_add(1);
            if (slot_guard.is_active() || uploaded > 0)
                && last_heartbeat_log
                    .map(|t| t.elapsed() >= UPLOAD_HEARTBEAT_INTERVAL)
                    .unwrap_or(true)
            {
                last_heartbeat_log = Some(std::time::Instant::now());
                info!(
                    target: "ember::upload_diag",
                    "heartbeat {peer_addr} slot_active={} uploaded={uploaded}B \
                     last_part_req={}s session_age={}s iters={outer_loop_iterations} \
                     tid={}",
                    slot_guard.is_active(),
                    last_part_request.elapsed().as_secs(),
                    session_open_at.elapsed().as_secs(),
                    transfer_id.as_deref().unwrap_or("-"),
                );
            }

            // Re-share EPX with Ember peers when our shared payload has
            // been rebuilt since we last sent. Gated on HELLO binding.
            if hello_caps.is_ember
                && ember_hash_binding_verified
                && last_epx_resend.elapsed() >= EPX_RESEND_INTERVAL
            {
                let current_gen = self
                    .ember_payload_generation
                    .load(std::sync::atomic::Ordering::Relaxed);
                if current_gen != last_epx_generation {
                    let epx_data = self.ember_payload.read().await.clone();
                    if !epx_data.is_empty() {
                        debug!(
                            "Re-sending EPX to {peer_addr} (gen {}->{}, {} bytes)",
                            last_epx_generation, current_gen, epx_data.len()
                        );
                        self.bandwidth_limiter.charge_upload((6 + epx_data.len()) as u64);
                        if write_packet_async(
                                &mut writer,
                                OP_EMULEPROT,
                                OP_EMBER_SOURCEEXCHANGE,
                                &epx_data,
                            )
                            .await
                            .is_ok()
                        {
                            last_epx_generation = current_gen;
                            self.epx_overhead.record_upload((6 + epx_data.len()) as u64);
                        }
                    }
                }
                last_epx_resend = std::time::Instant::now();
            }

            let (proto, opcode, payload) = if let Some(pkt) = deferred_packet.take() {
                pkt
            } else {
                // Shorter timeout once a slot is actively granted — a
                // peer that stops requesting parts is almost certainly
                // gone, and holding their slot blocks the queue. See
                // `SLOT_IDLE_TIMEOUT_SECS` for the rationale. A non-Ember
                // peer that has not asked for a file yet gets eMule's
                // `PRE_REQUEST_TIMEOUT_SECS`, however far its hello /
                // secident exchange has got; the full `CLIENT_TIMEOUT_SECS`
                // is left for Ember peers before their first request and for
                // everyone after it. Plain queued peers are polled every 1s
                // to re-evaluate promotion / rank updates.
                let wait_secs = if queued_identity.is_some() {
                    1
                } else if owns_ember_slot {
                    // Due when our own last keepalive is, not 90s after the
                    // last inbound packet: the friend's keepalives would
                    // otherwise keep pushing ours back, and as neither side
                    // answers one, the friend's reader would starve.
                    FRIEND_SESSION_KEEPALIVE_SECS
                        .saturating_sub(last_friend_keepalive.elapsed().as_secs())
                        .max(1)
                } else if slot_guard.is_active() {
                    SLOT_IDLE_TIMEOUT_SECS
                } else if !file_request_seen && !hello_caps.is_ember {
                    // eMule closes a socket that has said nothing for
                    // `CONNECTION_TIMEOUT`; nothing here extends that until
                    // the peer has asked for a file.
                    PRE_REQUEST_TIMEOUT_SECS
                } else {
                    CLIENT_TIMEOUT_SECS
                };
                let timeout_dur = std::time::Duration::from_secs(wait_secs);
                let read_result = tokio::select! {
                    _ = async {
                        match ember_shutdown_rx.as_mut() {
                            Some(rx) => {
                                if !*rx.borrow() {
                                    let _ = rx.changed().await;
                                }
                            }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        info!("Closing retired Ember friend session from {peer_addr}");
                        break;
                    }
                    r = tokio::time::timeout(timeout_dur, pkt_rx.recv()) => {
                        r.map(|opt| opt.map(|(res, _permit)| res))
                    }
                    Some(outbound_data) = outbound_rx.recv() => {
                        let wrote = tokio::time::timeout(WRITE_PACKET_TIMEOUT, async {
                            writer.write_all(&outbound_data).await?;
                            writer.flush().await
                        })
                        .await;
                        match wrote {
                            Ok(Ok(())) => {
                                // Charged after the fact and never waited on:
                                // these frames are chat, browse and acks, which
                                // must not queue behind the slots' data.
                                self.bandwidth_limiter
                                    .charge_upload(outbound_data.len() as u64);
                                continue;
                            }
                            Ok(Err(e)) => {
                                info!("Ending session with {peer_addr}: outbound write failed: {e}");
                            }
                            Err(_) => {
                                info!(
                                    "Ending session with {peer_addr}: outbound write stalled > {}s",
                                    WRITE_PACKET_TIMEOUT.as_secs()
                                );
                            }
                        }
                        break;
                    }
                };

                match read_result {
                    Ok(Some(Ok(p))) => {
                        last_inbound = std::time::Instant::now();
                        // Also due here, not only on the read timeout: inbound
                        // packets less than the wait apart would postpone it
                        // for as long as they kept coming.
                        if owns_ember_slot
                            && last_friend_keepalive.elapsed().as_secs()
                                >= FRIEND_SESSION_KEEPALIVE_SECS
                        {
                            last_friend_keepalive = std::time::Instant::now();
                            if write_packet_async(&mut writer, OP_EMULEPROT, OP_EMBER_KEEPALIVE, &[])
                                .await
                                .is_err()
                            {
                                debug!("Friend keepalive failed, closing session");
                                break;
                            }
                        }
                        p
                    }
                    Ok(Some(Err(e))) => {
                        info!(
                            target: "ember::upload_diag",
                            "session_end {peer_addr} reason=peer_disconnected err={e} \
                             uploaded={uploaded}B last_part_req={}s \
                             session_age={}s iters={outer_loop_iterations}",
                            last_part_request.elapsed().as_secs(),
                            session_open_at.elapsed().as_secs(),
                        );
                        break;
                    }
                    Ok(None) => {
                        info!(
                            target: "ember::upload_diag",
                            "session_end {peer_addr} reason=reader_task_ended \
                             uploaded={uploaded}B last_part_req={}s \
                             session_age={}s iters={outer_loop_iterations}",
                            last_part_request.elapsed().as_secs(),
                            session_open_at.elapsed().as_secs(),
                        );
                        break;
                    }
                    Err(_) => {
                        if let Some(ref queued_key) = queued_identity {
                            let still_ours = {
                                let queue = self.upload_queue.lock().await;
                                queue.iter().any(|e| {
                                    e.identity == *queued_key
                                        && queue_row_owned_by_session(
                                            e.current_addr,
                                            e.tcp_port,
                                            peer_addr,
                                            hello_caps.tcp_port,
                                        )
                                })
                            };
                            if !still_ours {
                                queued_identity = None;
                                break;
                            }
                            let current_active = self
                                .active_count
                                .load(std::sync::atomic::Ordering::Relaxed);
                            let dynamic_slots = self.compute_dynamic_slot_count();

                            if current_active < dynamic_slots {
                                // Purge stale entries (eMule MAX_PURGEQUEUETIME) first so
                                // this periodic rank/grant path respects the same TTL as
                                // STARTUPLOADREQ; otherwise a peer that only holds the TCP
                                // session open can live in the queue past the 1-hour cap.
                                let best = {
                                    let cm = self.credit_manager.read().await;
                                    let idx_snap = self.local_index.read().await;
                                    let mut queue = self.upload_queue.lock().await;
                                    let slot_holders = self.slot_holder_snapshot();
                                    queue.retain(|e| {
                                        e.last_request.elapsed().as_secs() < MAX_PURGEQUEUETIME_SECS
                                    });
                                    best_waiter(
                                        &cm,
                                        &idx_snap,
                                        &QueuedPerFile::new(&queue),
                                        &queue,
                                        &slot_holders,
                                        |e| e.current_addr.is_some(),
                                    )
                                    .map(|(e, _)| (e.identity.clone(), e.file_hash))
                                };
                                let (best_identity, best_file) = best.unzip();

                                // Our turn, for a file that went while we
                                // waited: dropped rather than granted, as the
                                // push-grant dial drops such a waiter, and
                                // told so, so that it stops asking. Granted,
                                // its first part request would end the slot.
                                let waited_for_gone_file = match best_file {
                                    Some(file) if best_identity.as_ref() == Some(queued_key) => {
                                        self.upload_file_gone(&file, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated })
                                            .await
                                    }
                                    _ => false,
                                };
                                if let (true, Some(file)) = (waited_for_gone_file, best_file) {
                                    self.upload_queue.lock().await.retain(|e| {
                                        e.identity != *queued_key
                                            || !queue_row_owned_by_session(
                                                e.current_addr,
                                                e.tcp_port,
                                                peer_addr,
                                                hello_caps.tcp_port,
                                            )
                                    });
                                    write_packet_async(&mut writer, OP_EDONKEYHEADER, OP_FILEREQANSNOFIL, &file).await?;
                                    queued_identity = None;
                                    if current_file_hash == Some(file) {
                                        current_file_hash = None;
                                        total_size = 0;
                                    }
                                    continue;
                                }

                                if best_identity.is_some() {
                                    // Reserve the slot atomically BEFORE removing the
                                    // queue entry or sending OP_ACCEPTUPLOADREQ. The
                                    // `current_active < dynamic_slots` check above is
                                    // separated from the grant by `.await` points, so a
                                    // concurrent connection could have taken the slot.
                                    // `try_activate` only runs when we are the winner
                                    // (short-circuit) and only commits if a slot is free;
                                    // on a lost race we keep the queue entry and retry on
                                    // the next poll instead of over-granting.
                                    if best_identity.as_ref() == Some(queued_key)
                                        && slot_guard.try_activate(dynamic_slots, &queue_identity)
                                    {
                                        let mut queue = self.upload_queue.lock().await;
                                        // Remove by IDENTITY, not the snapshot index:
                                        // other connections may have purged/removed
                                        // entries since the snapshot, shifting indices.
                                        // An index-only removal could leave this peer's
                                        // entry as a ghost (slot granted, still queued)
                                        // or remove the wrong peer. Ownership is
                                        // re-checked here: a NAT rebind may have
                                        // rebound the row since the snapshot.
                                        let owned_pos = queue.iter().position(|e| {
                                            e.identity == *queued_key
                                                && queue_row_owned_by_session(
                                                    e.current_addr,
                                                    e.tcp_port,
                                                    peer_addr,
                                                    hello_caps.tcp_port,
                                                )
                                        });
                                        match owned_pos {
                                            Some(pos) => {
                                                queue.remove(pos);
                                            }
                                            None => {
                                                drop(queue);
                                                slot_guard.deactivate();
                                                queued_identity = None;
                                                break;
                                            }
                                        }
                                        drop(queue);

                                        write_packet_async(
                                            &mut writer,
                                            OP_EDONKEYHEADER,
                                            OP_ACCEPTUPLOADREQ,
                                            &[],
                                        )
                                        .await?;

                                        if let Some(h) = current_file_hash {
                                            self.record_share_accepted(&h).await;
                                        }

                                        // Slot already reserved atomically above.
                                        queued_identity = None;
                                        uploaded = 0;
                                        slot_payload = 0;
                                        uploaded_wire = 0;
                                        served_bytes_per_part.clear();
                                        sent_blocks.clear();
                                        queue_wait_at_grant = queue_join_time.elapsed().as_secs();
                                        session_start = Some(std::time::Instant::now());
                                        rate_tracker = SessionRateTracker::new();
                                        // Reset the useful-activity gauge on slot grant
                                        // so a freshly-promoted peer gets the full
                                        // SLOT_IDLE_TIMEOUT_SECS window to send their
                                        // first OP_REQUESTPARTS.
                                        last_part_request = std::time::Instant::now();

                                        if let Some(hash) = current_file_hash {
                                            let (tid, control) = self.new_upload_row().await;
                                            transfer_id = Some(tid.clone());
                                            upload_control = Some(control);
                                            // Reset the Progress throttle for this new
                                            // session so the first chunk we send always
                                            // produces an immediate UI update instead
                                            // of waiting for the 200 ms coalesce window
                                            // to elapse.
                                            last_progress_emit = None;
                                            last_progress_uploaded = 0;

                                            let hash_hex = hex::encode(hash);
                                            // Resolve the name through `resolve_upload_file` rather
                                            // than the shared index alone: files we serve from an
                                            // in-progress download live as a `.part` under Temp and
                                            // are NOT in the shared index, so an index-only lookup
                                            // returned None and the Uploading list showed a blank
                                            // File column for partial-file seeds.
                                            // `total_size` follows only OP_SETREQFILEID, so a
                                            // file named by OP_REQUESTFILENAME or
                                            // OP_STARTUPLOADREQ alone would keep the previous
                                            // file's size.
                                            let resolved = self
                                                .resolve_upload_file(&hash, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated })
                                                .await;
                                            if let Some(rf) = &resolved {
                                                total_size = rf.size;
                                            }
                                            let file_name = resolved.map(|rf| rf.name);

                                            let _ = self
                                                .upload_event_tx
                                                .send(UploadEvent {
                                                    transfer_id: tid,
                                                    kind: UploadEventKind::Started {
                                                        file_name: file_name.unwrap_or_default(),
                                                        file_hash: hash_hex,
                                                        total_size,
                                                        peer_addr: peer_addr.to_string(),
                                                        peer_name: ul_peer_name.clone(),
                                                        client_software: ul_client_software.clone(),
                                                        country_code: ul_country_code.clone(),
                                                        user_hash: if peer_user_hash != [0u8; 16] { Some(hex::encode(peer_user_hash)) } else { None },
                                                        wait_seconds: queue_wait_at_grant,
                                                        ember_hash: peer_ember_hash.map(hex::encode),
                                                    },
                                                })
                                                .await;
                                        }
                                        continue;
                                    }
                                }
                            }

                            // Re-send OP_QUEUERANKING if rank changed, rate-limited to
                            // once per 5 min — to Ember peers only. eMule sends a rank
                            // only in reply to a request, and its downloader counts
                            // three it did not ask for as a "QR flood" strike, the
                            // second strike a ban (DownloadClient.cpp:1993-2012).
                            if hello_caps.is_ember && last_rank_resend.elapsed().as_secs() >= 300 {
                                last_rank_resend = std::time::Instant::now();
                                let friend_slot_priority = friend_slot_takes_priority(
                                    live_secure_friend_member(
                                        &self.friend_hashes,
                                        peer_ember_hash,
                                        secure_v2_authenticated,
                                    )
                                    .await,
                                    &hello_caps,
                                    peer_addr,
                                );
                                let cm = self.credit_manager.read().await;
                                let idx_snap = self.local_index.read().await;
                                let queue = self.upload_queue.lock().await;
                                let my_score = score_queue_entry(
                                    &cm, &idx_snap, &QueuedPerFile::new(&queue), &peer_user_hash,
                                    current_file_hash.unwrap_or([0u8; 16]),
                                    queue_join_time.elapsed().as_secs(),
                                    credit_peer_ip, hello_caps.emule_version_byte,
                                    friend_slot_priority,
                                );
                                let rank = compute_queue_rank(
                                    &cm, &idx_snap, &queue,
                                    &queue_identity, my_score, queue_join_time,
                                );
                                drop(queue);
                                drop(idx_snap);
                                drop(cm);
                                if last_rank_sent != Some(rank)
                                    && should_send_queue_ranking(&hello_caps, rank)
                                {
                                    last_rank_sent = Some(rank);
                                    let mut qr_payload = Vec::with_capacity(12);
                                    qr_payload.extend_from_slice(&rank.to_le_bytes());
                                    qr_payload.resize(12, 0);
                                    let _ = write_packet_async(
                                        &mut writer, OP_EMULEPROT, OP_QUEUERANKING, &qr_payload,
                                    ).await;
                                }
                            }
                            // A peer can hold an Ember friend session *and* a
                            // queue place at once, and this branch runs first,
                            // so the `owns_ember_slot` keepalive below is
                            // unreachable for it. Such a session is not idle in
                            // the sense the check below means — it carries chat
                            // and browse, and dropping it would take the peer's
                            // `ember_sessions` routing entry with it every 40s.
                            // eMule extends its own timeout for exactly this
                            // case, a client whose chat state is live
                            // (`ListenSocket.cpp:143`). Paced off its own clock
                            // so this is one packet per idle window rather than
                            // one per 1s queued poll.
                            if owns_ember_slot {
                                if last_friend_keepalive.elapsed().as_secs()
                                    >= QUEUED_SOCKET_IDLE_SECS
                                {
                                    last_friend_keepalive = std::time::Instant::now();
                                    if write_packet_async(
                                        &mut writer, OP_EMULEPROT, OP_EMBER_KEEPALIVE, &[],
                                    ).await.is_err() {
                                        debug!("Friend keepalive failed, closing session");
                                        break;
                                    }
                                }
                                continue;
                            }
                            // Promotion has had its chance on this tick; if the
                            // peer is still only waiting and has been silent for
                            // longer than eMule would hold the socket, hand the
                            // connection slot back. The row stays — see
                            // `QUEUED_SOCKET_IDLE_SECS`.
                            if last_inbound.elapsed().as_secs() >= QUEUED_SOCKET_IDLE_SECS {
                                debug!(
                                    target: "ember::upload_diag",
                                    "session_end {peer_addr} reason=queued_socket_idle \
                                     idle={}s session_age={}s — queue row retained",
                                    last_inbound.elapsed().as_secs(),
                                    session_open_at.elapsed().as_secs(),
                                );
                                break;
                            }
                            continue;
                        }
                        if owns_ember_slot {
                            if last_friend_keepalive.elapsed().as_secs() >= FRIEND_SESSION_KEEPALIVE_SECS {
                                last_friend_keepalive = std::time::Instant::now();
                                if write_packet_async(&mut writer, OP_EMULEPROT, OP_EMBER_KEEPALIVE, &[]).await.is_err() {
                                    debug!("Friend keepalive failed, closing session");
                                    break;
                                }
                            }
                            continue;
                        }
                        // Distinguish the two cases for operators: an
                        // active-slot idle timeout means the peer stopped
                        // requesting blocks while holding a slot (we'll
                        // rotate to the next queued peer), while a
                        // pre-grant timeout means the peer never
                        // progressed through the handshake. Either way,
                        // the function-exit cleanup at the end of
                        // `handle_connection` emits the appropriate
                        // `Completed` / `Failed` UploadEvent.
                        if slot_guard.is_active() {
                            info!(
                                target: "ember::upload_diag",
                                "session_end {peer_addr} reason=slot_idle_timeout \
                                 uploaded={uploaded}B last_part_req={}s \
                                 session_age={}s iters={outer_loop_iterations}",
                                last_part_request.elapsed().as_secs(),
                                session_open_at.elapsed().as_secs(),
                            );
                        } else {
                            info!(
                                target: "ember::upload_diag",
                                "session_end {peer_addr} reason=pre_grant_timeout \
                                 uploaded={uploaded}B session_age={}s \
                                 iters={outer_loop_iterations}",
                                session_open_at.elapsed().as_secs(),
                            );
                        }
                        break;
                    }
                }
            };

            // Refresh friend-session liveness on any inbound packet while we
            // own the Ember slot. File-serve traffic (OP_REQUESTPARTS, etc.)
            // is the common case for a friend who is downloading from us and
            // must keep the handle fresh — see the `ember_session_handle`
            // comment above.
            if let Some(h) = &ember_session_handle {
                h.touch();
            }
            file_request_seen |= is_file_request_opcode(proto, opcode);

            match (proto, opcode) {
                (OP_EMULEPROT, OP_PUBLICKEY) if payload.len() >= 2 => {
                    // eMule's framing or nothing: a key once bound to a user
                    // hash is never replaced, so taking a misframed one would
                    // lock that hash out of its real key for good.
                    if let Some(key) = super::multi_source::public_key_from_packet(&payload) {
                        let mut cm = self.credit_manager.write().await;
                        // Only move the identity forward if the key was
                        // actually bound. A refused key must not reset a
                        // verified peer's state to `Needed` — that alone
                        // would let a stranger knock an established identity
                        // out of `Verified` on demand. The same goes for the
                        // key already bound, which is public: the peer hands
                        // it to anyone who asks, and once `Needed`, one bad
                        // signature makes the record `Failed`.
                        let was_verified = cm
                            .get_record(&peer_user_hash)
                            .is_some_and(|r| r.ident_state == super::credits::IdentState::Verified);
                        let key_bound = cm.set_public_key(peer_user_hash, key.to_vec());
                        if key_bound && !was_verified {
                            cm.set_ident_state(peer_user_hash, super::credits::IdentState::Needed);
                        }
                        drop(cm);

                        // Replay any SECIDENTSTATE the peer sent us before
                        // we had their key. Now that their key is stored,
                        // `respond_to_secident_challenge` can sign the
                        // challenge over `peer_pub_key || challenge` and
                        // ship the OP_SIGNATURE they've been waiting on —
                        // the piece that, when missing, leaves eMule
                        // stuck in IS_IDNEEDED / IS_IDFAILED and renders
                        // "Identification: Invalid".
                        if let Some((challenge, state)) = pending_peer_challenge.take() {
                            // eMule's `SendSignaturePacket` signs
                            // CRYPT_CIP_LOCALCLIENT over its own ID only
                            // when that ID is a HighID, and otherwise
                            // CRYPT_CIP_REMOTECLIENT over the peer's IP.
                            // The ID is the one our Hello advertised, so
                            // a LowID node never vouches for an address
                            // it told the peer it cannot be reached at.
                            let our_client_id = hello_client_id();
                            super::transfer::respond_to_secident_challenge(
                                &mut writer,
                                Some(&self.credit_manager),
                                state,
                                challenge,
                                peer_addr,
                                peer_user_hash,
                                peer_secure_ident_level,
                                our_client_id,
                            ).await?;
                            debug!("Replayed deferred SecIdent challenge response to {peer_addr}");
                        }

                        // Only challenge them for our own identity if we
                        // haven't already sent one (the proactive kick-off
                        // after EmuleInfoAnswer normally covers this) —
                        // otherwise a second OP_SECIDENTSTATE confuses the
                        // peer's state machine (eMule only tracks one
                        // outstanding `m_dwCryptRndChallengeFor`).
                        if pending_secident_challenge.is_none() {
                            pending_secident_challenge = super::transfer::maybe_send_secident_challenge(
                                &mut writer,
                                Some(&self.credit_manager),
                                peer_user_hash,
                                peer_addr,
                                peer_secure_ident_level,
                            ).await?;
                        }
                        debug!("Received public key from {peer_addr}");
                    }
                }

                (OP_EMULEPROT, OP_SECIDENTSTATE) if payload.len() >= 5 => {
                    let state = payload[0];
                    let challenge =
                        u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
                    // State 0 is eMule's `IS_UNAVAILABLE`: the peer wants
                    // nothing, and `SendSignaturePacket` sends nothing for it.
                    if !matches!(state, 1 | 2) {
                        continue;
                    }

                    // We can only sign the peer's challenge if we already
                    // have their RSA public key cached — our signature is
                    // over `peer_pub_key || challenge`, same as eMule's
                    // CClientCreditsList::CreateSignature. On a first-time
                    // connection we won't have their key yet (eMule ships
                    // OP_PUBLICKEY only in response to our own
                    // OP_SECIDENTSTATE). Park the challenge in
                    // `pending_peer_challenge` and let the OP_PUBLICKEY
                    // handler replay the signature once their key lands.
                    // Our own key, when they asked for it, goes now
                    // (`park_secident_challenge`): two peers that each held
                    // their key until they had the other's would never
                    // send either.
                    //
                    // Whatever the state: a state-1 challenge (the peer
                    // already holds our key) still needs theirs to sign, and
                    // answering it without one sends nothing, leaving us
                    // unidentified there for the session. eMule defers the
                    // same way (BaseClient.cpp:1851-1852, :1907-1910).
                    let missing_peer_key = {
                        let cm = self.credit_manager.read().await;
                        !cm.has_public_key(&peer_user_hash)
                    };
                    if missing_peer_key {
                        pending_peer_challenge = Some(
                            super::transfer::park_secident_challenge(
                                &mut writer,
                                Some(&self.credit_manager),
                                state,
                                challenge,
                                peer_addr,
                            )
                            .await?,
                        );
                        debug!(
                            "Deferred SecIdent challenge from {peer_addr} — awaiting their public key"
                        );
                    } else {
                        // Signed over our Hello ID, as in the
                        // OP_PUBLICKEY handler above.
                        let our_client_id = hello_client_id();
                        super::transfer::respond_to_secident_challenge(
                            &mut writer,
                            Some(&self.credit_manager),
                            state,
                            challenge,
                            peer_addr,
                            peer_user_hash,
                            peer_secure_ident_level,
                            our_client_id,
                        ).await?;
                        debug!("Responded to SecIdent challenge from {peer_addr}");
                    }
                }

                (OP_EMULEPROT, OP_SIGNATURE) if payload.len() >= 2 => {
                    // Reuse the shared verification helper instead of an
                    // inline copy. The previous inline path passed `0`
                    // as `local_ip_for_remoteclient`, which silently
                    // broke verification for any LowID peer that signed
                    // in CRYPT_CIP_REMOTECLIENT mode (their signature
                    // includes our public IP). Failed verification
                    // flips them to `IdentState::Failed`, which then
                    // blocks upload-credit accrual for the rest of the
                    // session even though the peer's signature was
                    // actually valid. The helper computes `local_ip`
                    // from what we pass the same way transfer.rs
                    // does for downloads.
                    //
                    // Our public IP, not our Hello ID: a REMOTECLIENT
                    // signature covers the address the peer sees us at,
                    // which is the public one even while we are LowID.
                    let our_public_ip = self
                        .external_ip_shared
                        .load(std::sync::atomic::Ordering::Relaxed);
                    let verified_here = super::transfer::handle_secident_signature(
                        Some(&self.credit_manager),
                        peer_user_hash,
                        &mut pending_secident_challenge,
                        peer_addr,
                        peer_secure_ident_level,
                        &payload,
                        our_public_ip,
                    ).await;
                    if verified_here {
                        secident_verified_here = true;
                        let proven_key = {
                            let mut cm = self.credit_manager.write().await;
                            if let Some(eh) = session_bound_ember {
                                cm.note_session_bound_ember(peer_user_hash, eh);
                            }
                            cm.proven_public_key(&peer_user_hash).map(<[u8]>::to_vec)
                        };
                        // A key-link proof that came before this user hash
                        // had a proven key is checked against it now.
                        if let Some(signer) = proven_key.and_then(|key| {
                            key_link.note_secident(&key, &peer_user_hash, &self.user_hash)
                        }) {
                            super::key_link::link_proven_key(
                                &self.credit_manager,
                                peer_user_hash,
                                &signer,
                                peer_addr,
                            )
                            .await;
                        }
                    }
                    if relayed
                        && relayed_proof.is_none()
                        && relayed_session_proves_hash(
                            &*self.credit_manager.read().await,
                            &peer_user_hash,
                            verified_here,
                            None,
                        )
                    {
                        relayed_proof = Some(ProvenRelayedSession::register(peer_addr.ip()));
                        credit_peer_ip = peer_ip_u32(Some(peer_addr));
                        rebind_queue_credit_ip(
                            &mut self.upload_queue.lock().await,
                            peer_addr,
                            credit_peer_ip,
                        );
                    }
                }

                (OP_EDONKEYHEADER, OP_SETREQFILEID) => {
                    if payload.len() >= 16 {
                        let mut hash = [0u8; 16];
                        hash.copy_from_slice(&payload[..16]);
                        // Mid-slot file switch: a peer that already holds an active
                        // transfer (transfer_id is Some) just asked us to serve a
                        // *different* file. The progress/UI row is keyed by the old
                        // transfer_id and file, so reporting the new file's bytes
                        // under that row mislabels it (wrong name/size) and, on
                        // session end, snaps the stale row to the OLD file's full
                        // size. Finalize the old row now; the next serve mints a
                        // fresh transfer_id for the new file. (Same-file re-queries
                        // and handshake-time SETREQFILEID — when transfer_id is None
                        // — are unaffected.)
                        if let Some(prev) = current_file_hash {
                            if prev != hash {
                                if let Some(tid) = transfer_id.take() {
                                    let kind = if uploaded > 0 {
                                        upload_session_completed(
                                            unique_served_bytes(&served_bytes_per_part, total_size),
                                            total_size,
                                        )
                                    } else {
                                        UploadEventKind::Failed {
                                            error: "Peer switched files before any data was sent".to_string(),
                                        }
                                    };
                                    let _ = self.upload_event_tx.send(UploadEvent {
                                        transfer_id: tid,
                                        kind,
                                    }).await;
                                }
                                // Coverage is per-file. Clear even when no UI row
                                // existed yet — otherwise a later REQUESTPARTS for
                                // the new hash reuses the old file's sent_blocks.
                                uploaded = 0;
                                uploaded_wire = 0;
                                served_bytes_per_part.clear();
                                sent_blocks.clear();
                                cached_part_tracker = None;
                            }
                        }
                        current_file_hash = Some(hash);

                        if let Some(file) = self.resolve_upload_file(&hash, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }).await {
                            // Adopt the peer-named hash into its queue row only
                            // after confirming we will actually serve that file
                            // to this peer — eMule likewise sets `reqfile` only
                            // once `GetFileByID` has succeeded. Writing it first
                            // let a *waiting* peer name our highest-priority
                            // share purely to multiply its queue score by
                            // `priority_weight` (1.8 for release against 0.7 for
                            // normal), win the slot, and then switch to the file
                            // it actually wanted: the mid-slot switch path
                            // re-resolves and resets the counters, so the
                            // transfer proceeded normally afterwards.
                            // `OP_REQUESTPARTS` follows the same rule, and syncs
                            // only for a slot holder.
                            self.sync_queue_file_hash(
                                &queue_identity,
                                hash,
                                peer_addr,
                                hello_caps.tcp_port,
                            )
                            .await;
                            self.record_share_request_once(&hash, &mut recorded_share_request)
                                .await;
                            let Some(ed2k_part_count) = ed2k_wire_part_count_u16(file.size) else {
                                warn!(
                                    "Refusing OP_FILESTATUS for {}: file exceeds standard ED2K wire part-count limit",
                                    file.name
                                );
                                continue;
                            };
                            let bitmap_bytes = ((ed2k_part_count as usize) + 7) / 8;
                            let mut status_payload = Vec::with_capacity(18 + bitmap_bytes);
                            status_payload.extend_from_slice(&hash);
                            status_payload.extend_from_slice(
                                &(if file.is_partial { ed2k_part_count } else { 0u16 }).to_le_bytes()
                            );

                            // Check if this is a partial download (.part file)
                            // and build an accurate bitmap from PartTracker.
                            //
                            // IMPORTANT: the bitmap must match our serving policy,
                            // not our download progress. We only serve bytes
                            // that pass `is_range_safe_to_serve`, which requires
                            // each part to be BOTH complete AND MD4-verified
                            // (see `part_tracker.rs:181`). Advertising a part
                            // that's complete-but-unverified creates a "dead
                            // upload" condition: the peer sees the bit set,
                            // requests blocks from that part, and every
                            // OP_REQUESTPARTS gets silently rejected at the
                            // serve gate. The UI row shows "Started" with no
                            // progress and the session sits open until the
                            // peer eventually disconnects — exactly the
                            // "uploads freeze in the UI" symptom. Gate the
                            // advertised bitmap on the same condition the
                            // serve path uses so the peer only ever asks for
                            // ranges we're willing to send.
                            if file.is_partial && file.size > 0 {
                                let tracker = refresh_part_tracker(
                                    &mut cached_part_tracker,
                                    &file.path,
                                    file.size,
                                    PART_TRACKER_REFRESH,
                                )
                                .await;
                                for byte_idx in 0..bitmap_bytes {
                                    let mut byte = 0u8;
                                    for bit in 0..8 {
                                        let part_idx = byte_idx * 8 + bit;
                                        if part_idx < ed2k_part_count as usize
                                            && tracker.is_some_and(|t| {
                                                t.is_part_complete(part_idx)
                                                    && t.is_part_verified(part_idx)
                                            })
                                        {
                                            byte |= 1 << bit;
                                        }
                                    }
                                    status_payload.push(byte);
                                }
                            } else if file.is_partial {
                                for i in 0..bitmap_bytes {
                                    let remaining_bits = ed2k_part_count as usize - i * 8;
                                    if remaining_bits >= 8 {
                                        status_payload.push(0xFF);
                                    } else {
                                        status_payload.push((1u8 << remaining_bits) - 1);
                                    }
                                }
                            }
                            self.bandwidth_limiter.charge_upload((6 + status_payload.len()) as u64);
                            write_packet_async(
                                &mut writer,
                                OP_EDONKEYHEADER,
                                OP_FILESTATUS,
                                &status_payload,
                            )
                            .await?;
                            let _ = self
                                .send_comment_info(&mut writer, &hash, &hello_caps, &mut comment_sent_for)
                                .await;

                            total_size = file.size;
                        } else {
                            write_packet_async(
                                &mut writer,
                                OP_EDONKEYHEADER,
                                OP_FILEREQANSNOFIL,
                                &hash,
                            )
                            .await?;
                            self.note_unservable_file_request(peer_addr.ip(), PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }, hash).await;
                            current_file_hash = None;
                            total_size = 0;
                        }
                    }
                }

                (OP_EDONKEYHEADER, OP_REQUESTFILENAME) => {
                    // The payload names the file, as in eMule's handler, even
                    // on a connection already used for another one: answering
                    // with the earlier file is "Wrong file ID" to the asker
                    // (DownloadClient.cpp:442-454) and costs us that source.
                    // A running slot keeps its file, though: retargeting it
                    // here skipped the switch bookkeeping that OP_REQUESTPARTS
                    // does, and reset the session's byte count on the next one.
                    let requested = if payload.len() >= 16 {
                        let mut hash = [0u8; 16];
                        hash.copy_from_slice(&payload[..16]);
                        Some(hash)
                    } else {
                        current_file_hash
                    };
                    if !slot_guard.is_active() {
                        current_file_hash = requested;
                    }
                    if let Some(hash) = requested {
                        if let Some(file) = self.resolve_upload_file(&hash, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }).await {
                            // eMule ProcessExtendedInfo: bytes after the 16-byte
                            // hash carry the downloader's advertised part status
                            // (ExtendedRequests v1+ — partcount u16 + bitmap).
                            // Capture it for the dark "peer already has" shading;
                            // a non-extended request is exactly 16 bytes so the
                            // length check naturally gates v0 peers out.
                            if payload.len() >= 18 {
                                let ext = &payload[16..];
                                let advertised = u16::from_le_bytes([ext[0], ext[1]]);
                                if let Some(hex) =
                                    peer_part_status_hex(advertised, &ext[2..], file.size)
                                {
                                    peer_part_status = Some((hash, hex));
                                }
                            }
                            let name = Self::name_for_peer(&file.name, hello_caps.supports_unicode);
                            let name_bytes = name.as_bytes();
                            let mut resp = Vec::with_capacity(16 + 2 + name_bytes.len());
                            resp.extend_from_slice(&hash);
                            resp.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
                            resp.extend_from_slice(name_bytes);
                            self.bandwidth_limiter.charge_upload((6 + resp.len()) as u64);
                            write_packet_async(
                                &mut writer,
                                OP_EDONKEYHEADER,
                                OP_REQFILENAMEANSWER,
                                &resp,
                            )
                            .await?;
                        } else {
                            write_packet_async(
                                &mut writer,
                                OP_EDONKEYHEADER,
                                OP_FILEREQANSNOFIL,
                                &hash,
                            )
                            .await?;
                            self.note_unservable_file_request(peer_addr.ip(), PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }, hash).await;
                            if !slot_guard.is_active() {
                                current_file_hash = None;
                                total_size = 0;
                            }
                        }
                    }
                }

                (OP_EDONKEYHEADER, OP_STARTUPLOADREQ) => {
                    // eMule takes the file from the payload whenever there is
                    // one (ListenSocket.cpp OP_STARTUPLOADREQ). A running slot
                    // keeps its file, as for OP_REQUESTFILENAME above.
                    let requested = if payload.len() >= 16 {
                        let mut hash = [0u8; 16];
                        hash.copy_from_slice(&payload[..16]);
                        Some(hash)
                    } else {
                        current_file_hash
                    };
                    if !slot_guard.is_active() {
                        current_file_hash = requested;
                    }

                    // Resolve before queue admission. An unresolvable hash —
                    // unknown, unshared, or friends-only for this peer — must
                    // not earn a queue row or slot, and all three must look
                    // identical on the wire (same silence, same probe counter,
                    // session kept open) or this opcode becomes an oracle
                    // for which hashes we hold privately. eMule says nothing
                    // to an `OP_STARTUPLOADREQ` for a file it lacks; the
                    // peer heard `OP_FILEREQANSNOFIL` for it already, from
                    // the file request that comes first.
                    let Some(h) = requested else {
                        continue;
                    };
                    if self
                        .resolve_upload_file(
                            &h,
                            PeerFileAccess {
                                ember_hash: peer_ember_hash,
                                secure_v2_authenticated,
                            },
                        )
                        .await
                        .is_none()
                    {
                        self.note_unservable_file_request(peer_addr.ip(), PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }, h).await;
                        if !slot_guard.is_active() {
                            current_file_hash = None;
                            total_size = 0;
                        }
                        continue;
                    }

                    // Duplicate OP_STARTUPLOADREQ on an already-granted session.
                    // eMule/Ember peers occasionally re-send STARTUPLOADREQ after
                    // they've already received OP_ACCEPTUPLOADREQ — e.g. in
                    // response to an unexpected QUEUERANKING, or as a soft
                    // retry during an early handshake race. The handler below
                    // reserves a slot, resets
                    // `uploaded = 0`, mints a fresh `transfer_id`, and fires a
                    // new `Started` event. That orphans the original
                    // transfer_id (the UI row never receives a terminal
                    // event), doubles up the row in the transfers window,
                    // and — combined with the OP_CANCELTRANSFER /
                    // OP_END_OF_DOWNLOAD path below — makes the stranded
                    // first row snap to "Complete" with the full file size
                    // even though zero bytes went out on it. Re-ack and keep
                    // the existing session intact instead. This holds after a
                    // mid-slot file switch as well, when `transfer_id` is None:
                    // scoring a slot holder could queue it while it keeps the
                    // slot, and the next OP_REQUESTPARTS mints the new row.
                    //
                    // It is still counted by AddRequestCount below first, as
                    // eMule's `AddClientToQueue` counts before its own
                    // `IsDownloading` return.
                    let slot_holder_repeat = slot_guard.is_active();

                    self.record_share_request_once(&h, &mut recorded_share_request)
                        .await;

                    // eMule AddRequestCount: check per-file request frequency
                    // before admitting, against the file this request names
                    // (a slot holder keeps serving its own meanwhile).
                    //
                    // eMule exempts a friend holding a friend slot, and a
                    // peer that is currently uploading to us. Friend
                    // status is re-evaluated here, as at every other
                    // friend-priority site, because proof-of-possession
                    // can land mid-session.
                    let is_friend_slot = live_secure_friend_member(
                        &self.friend_hashes,
                        peer_ember_hash,
                        secure_v2_authenticated,
                    )
                    .await;
                    let downloading_from_peer = self
                        .transfer_manager
                        .read()
                        .await
                        .is_downloading_from_ip(peer_addr.ip());
                    let should_ban = {
                        let mut tracker = self.file_request_tracker.lock().await;
                        tracker.cleanup_stale();
                        tracker.record_request(
                            QueueIdentity::from_peer(peer_user_hash, peer_addr),
                            peer_addr.ip(),
                            h,
                            is_friend_slot,
                            downloading_from_peer,
                        )
                    };
                    if should_ban {
                        super::upload_queue_store::note_asked(&queue_identity);
                        let RequestCountBan::Address(peer_v4) = request_count_ban(peer_addr) else {
                            warn!("Closing {peer_addr} for excessive file request frequency (AddRequestCount)");
                            break;
                        };
                        warn!("Banning {} for excessive file request frequency (AddRequestCount)", peer_addr);
                        // Immediate local effect for the shared upload set so
                        // any in-flight connection from this IP is rejected
                        // right away...
                        if let Ok(mut banned) = self.banned_ips.write() {
                            banned.insert(peer_v4);
                        }
                        // ...and route it to the network task so it becomes
                        // canonical (state.banned_ips, UDP + download
                        // enforcement) and gets persisted. Without this the
                        // direct write above is dropped by the next
                        // `*shared = state.banned_ips.clone()` resync.
                        let _ = self.upload_event_tx.send(UploadEvent {
                            transfer_id: String::new(),
                            kind: UploadEventKind::PeerAutoBanned {
                                ip: peer_v4,
                                reason: "excessive file request frequency (AddRequestCount)".to_string(),
                                user_hash: None,
                            },
                        }).await;
                        break;
                    }

                    if slot_holder_repeat {
                        super::upload_queue_store::note_asked(&queue_identity);
                        write_packet_async(
                            &mut writer,
                            OP_EDONKEYHEADER,
                            OP_ACCEPTUPLOADREQ,
                            &[],
                        )
                        .await?;
                        continue;
                    }

                    let current_active = self
                        .active_count
                        .load(std::sync::atomic::Ordering::Relaxed);

                    let dynamic_slots = self.compute_dynamic_slot_count();
                    let mut removed_queue_entry: Option<QueueEntry> = None;
                    let should_accept = if current_active >= dynamic_slots {
                        false
                    } else {
                        // Global scoring lock order: credit manager → local index
                        // → upload queue.
                        let cm = self.credit_manager.read().await;
                        let idx_snap = self.local_index.read().await;
                        let mut queue = self.upload_queue.lock().await;
                        let slot_holders = self.slot_holder_snapshot();
                        queue.retain(|e| e.last_request.elapsed().as_secs() < MAX_PURGEQUEUETIME_SECS);
                        let own_row = queue.iter().position(|e| e.identity == queue_identity);
                        // A live waiter bound to a different socket still owns the
                        // row — don't let a hash replay take its grant and delete it.
                        let mut take_own_row = |queue: &mut Vec<QueueEntry>| match own_row {
                            Some(pos) => {
                                if queue_row_reclaimable_by_session(
                                    &queue[pos],
                                    peer_addr,
                                    hello_caps.tcp_port,
                                    proven_session_ember_pubkey(secure_v2_authenticated, &hello_caps),
                                ) {
                                    removed_queue_entry = Some(queue.remove(pos));
                                    true
                                } else {
                                    false
                                }
                            }
                            None => true,
                        };
                        if queue.is_empty() {
                            true
                        } else if own_row.is_some_and(|pos| queue[pos].add_next_connect) {
                            // eMule m_bAddNextConnect: this reconnecting peer was flagged
                            // (it would have won while disconnected), so grant it the next
                            // slot ahead of normal scoring and drop its queue entry. The
                            // shared `slot_guard.try_activate` below still gates on a free
                            // slot, so this cannot over-grant.
                            take_own_row(&mut queue)
                        } else {
                            // eMule FindBestClientInQueue: connected peers OR dialable
                            // HighIDs compete for the slot; disconnected LowIDs only
                            // get m_bAddNextConnect.
                            let ready = |e: &QueueEntry| {
                                e.current_addr.is_some()
                                    || (e.is_high_id
                                        && e.tcp_port > 0
                                        && e.last_ip.is_some_and(push_grant_ip_dialable))
                            };
                            let queued = QueuedPerFile::new(&queue);
                            let best_ready =
                                best_waiter(&cm, &idx_snap, &queued, &queue, &slot_holders, ready)
                                    .map(|(e, score)| {
                                        (e.identity.clone(), score, e.current_addr.is_none())
                                    });
                            let best_low =
                                best_waiter(&cm, &idx_snap, &queued, &queue, &slot_holders, |e| {
                                    !ready(e) && !e.add_next_connect
                                })
                                .map(|(e, score)| (e.identity.clone(), score));
                            drop(queued);
                            if let Some((low_id, low_score)) = best_low {
                                let outscores_ready = best_ready
                                    .as_ref()
                                    .is_none_or(|(_, score, _)| low_score > *score);
                                if outscores_ready {
                                    if let Some(e) = queue.iter_mut().find(|e| e.identity == low_id)
                                    {
                                        e.add_next_connect = true;
                                    }
                                }
                            }
                            // Grant iff THIS peer is the best ready *connected* peer.
                            // A disconnected HighID that outscores everyone is left for
                            // the proactive AddUpNextClient dial (slot opener), matching
                            // eMule FindBestClient → TryToConnect rather than granting
                            // a lower-scoring connected peer.
                            match best_ready {
                                Some((bi, _, needs_dial)) if bi == queue_identity && !needs_dial => {
                                    take_own_row(&mut queue)
                                }
                                Some(_) => false,
                                None => true,
                            }
                        }
                    };

                    // Atomically reserve the slot to close the check-then-activate
                    // race: the slot-count check and the queue scoring above both
                    // contain `.await` points, so a concurrent connection could
                    // have taken the last slot in between. `try_activate` only
                    // succeeds while we are still under `dynamic_slots`; on a lost
                    // race we fall through to the queue path (which re-inserts the
                    // entry that the `should_accept` scoring may have removed).
                    let should_accept =
                        should_accept && slot_guard.try_activate(dynamic_slots, &queue_identity);
                    if let Some(removed) = removed_queue_entry {
                        if session_may_inherit_seniority(
                            &removed,
                            peer_addr,
                            proven_session_ember_pubkey(secure_v2_authenticated, &hello_caps),
                        ) {
                            queue_join_time = removed.join_time;
                            queue_join_inherited = true;
                        } else {
                            warn!(
                                "Queue row for {peer_addr} was claimed from a new address without \
                                 Ember verification; not inheriting its seniority"
                            );
                        }
                        if !should_accept {
                            let mut queue = self.upload_queue.lock().await;
                            if !queue.iter().any(|entry| entry.identity == removed.identity) {
                                queue.push(removed);
                            }
                        }
                    }

                    if !should_accept {
                        // Friend-slot priority requires proof-of-possession
                        // on THIS TCP session: a secure-v2 session, whose
                        // handshake proved the key. Merely claiming a
                        // friend's hash (`is_friend`) is not enough —
                        // otherwise a spoofer who observed the hash on the
                        // wire could ride friend priority. Evaluated fresh
                        // at every queue-insertion / scoring site, since
                        // friendship can change mid-session.
                        let is_verified_friend = live_secure_friend_member(
                            &self.friend_hashes,
                            peer_ember_hash,
                            secure_v2_authenticated,
                        )
                        .await;
                        // The admission gate below stays on plain friendship,
                        // matching eMule: only the score override carries the
                        // HighID requirement.
                        let friend_slot_priority =
                            friend_slot_takes_priority(is_verified_friend, &hello_caps, peer_addr);
                        // Global scoring lock order: credit manager → local
                        // index → upload queue. Every scoring path follows this
                        // order so concurrent rank/admission work cannot form an
                        // AB-BA deadlock.
                        let cm = self.credit_manager.read().await;
                        let idx_snap = self.local_index.read().await;
                        let mut queue = self.upload_queue.lock().await;
                        let rank = if let Some(pos) =
                            queue.iter().position(|e| e.identity == queue_identity)
                        {
                            // `queue_identity` is keyed on the peer's bare,
                            // wire-visible `user_hash` (unauthenticated —
                            // no cryptographic binding). If the row is
                            // already bound to a different IP or advertised
                            // TCP port, refuse the reclaim: overwriting
                            // `current_addr` would zero the victim's
                            // promotion score until they re-ask, and
                            // resetting session flags would strip
                            // friend-slot / Ember verification from the
                            // live waiter. Same IP + Hello-advertised port
                            // is the same client (eMule GetUserPort) and
                            // takes the row over. Preserve `join_time`
                            // (seniority) only for a genuine reconnect,
                            // when `current_addr` is `None`.
                            let bound_addr = queue[pos].current_addr;
                            if !queue_row_reclaimable_by_session(
                                &queue[pos],
                                peer_addr,
                                hello_caps.tcp_port,
                                proven_session_ember_pubkey(secure_v2_authenticated, &hello_caps),
                            ) {
                                drop(queue);
                                drop(idx_snap);
                                drop(cm);
                                break;
                            }
                            let same_session = bound_addr == Some(peer_addr);
                            if !same_session {
                                queue[pos].is_friend_slot = false;
                                queue[pos].ember_verified = false;
                            }
                            if !session_may_inherit_seniority(
                                &queue[pos],
                                peer_addr,
                                proven_session_ember_pubkey(secure_v2_authenticated, &hello_caps),
                            ) {
                                warn!(
                                    "Queue row reclaimed by {peer_addr} from a new address without \
                                     Ember verification; restarting its wait"
                                );
                                queue[pos].join_time = std::time::Instant::now();
                            }
                            queue_join_time = queue[pos].join_time;
                            queue_join_inherited = false;
                            // The peer just asked, which is what keeps it on the
                            // list — eMule stamps this in `AddClientToQueue`
                            // (`UploadQueue.cpp:526`) on every request, including
                            // one from a client already queued.
                            queue[pos].last_request = std::time::Instant::now();
                            queue[pos].current_addr = Some(peer_addr);
                            queue[pos].last_ip = Some(peer_addr.ip());
                            queue[pos].credit_ip = credit_peer_ip;
                            queue[pos].udp_port = hello_caps.udp_port;
                            queue[pos].tcp_port = hello_caps.tcp_port;
                            queue[pos].crypt_options = hello_caps.crypt_options_byte();
                            queue[pos].is_high_id =
                                peer_is_high_id_for_queue(&hello_caps, peer_addr);
                            queue[pos].user_hash = peer_user_hash;
                            queue[pos].file_hash = current_file_hash.unwrap_or([0u8; 16]);
                            // Refreshed with the rest of the Hello-derived
                            // fields, so a peer that only sent its name on a
                            // later handshake still names itself in the tab.
                            queue[pos].peer_name = hello_caps.peer_name.clone();
                            queue[pos].client_software = client_software_from_caps(&hello_caps);
                            queue[pos].ember_features = hello_caps.ember_features;
                            // If this session qualifies for friend priority,
                            // upgrade an existing queue entry's friend-slot
                            // flag (it may have been added before the peer
                            // was a friend). Never downgrade within the same
                            // session: if the entry is already marked
                            // is_friend_slot from a prior verified state on
                            // the same session, leave it — but a session
                            // change already reset it to `false` above, so
                            // this can only re-arm from this session's own
                            // live verification state.
                            if friend_slot_priority {
                                queue[pos].is_friend_slot = true;
                            }
                            let ember_verified = secure_v2_authenticated;
                            queue[pos].ember_verified |= ember_verified;
                            // A new session always re-learns the key; the same
                            // session only fills one in if it had none.
                            if !same_session || queue[pos].ember_pubkey.is_none() {
                                queue[pos].ember_pubkey = hello_caps.ember_pubkey;
                            }
                            let my_score = score_queue_entry(
                                &cm, &idx_snap, &QueuedPerFile::new(&queue), &peer_user_hash,
                                current_file_hash.unwrap_or([0u8; 16]),
                                queue[pos].join_time.elapsed().as_secs(),
                                credit_peer_ip, hello_caps.emule_version_byte,
                                friend_slot_priority,
                            );
                            
                            compute_queue_rank(
                                &cm, &idx_snap, &queue,
                                &queue_identity, my_score, queue[pos].join_time,
                            )
                        } else if queue_ip_cap_reached(&queue, &queue_identity, peer_addr.ip()) {
                            // eMule cSameIP cap (CUploadQueue::AddClientToQueue):
                            // never let one IP occupy more than a few
                            // waiting-list slots. `current_addr` is cleared on
                            // disconnect but `last_ip` is not, so this also
                            // bounds a peer that churns connections with
                            // rotating user-hashes to pile up lingering entries
                            // — which the concurrent MAX_CONNECTIONS_PER_IP cap
                            // alone does not prevent.
                            debug!(
                                "Per-IP upload-queue cap reached for {} (>= {} entries), rejecting {peer_addr}",
                                peer_addr.ip(),
                                MAX_QUEUE_ENTRIES_PER_IP,
                            );
                            drop(queue);
                            drop(idx_snap);
                            drop(cm);
                            break;
                        } else if queue.len() >= HARD_UPLOAD_QUEUE_SIZE {
                            debug!("Upload queue at hard limit ({HARD_UPLOAD_QUEUE_SIZE}), refusing {peer_addr}");
                            drop(queue);
                            drop(idx_snap);
                            drop(cm);
                            break;
                        } else if queue.len() >= MAX_UPLOAD_QUEUE_SIZE {
                            // eMule soft→hard zone: admit when CombinedFilePrioAndCredit
                            // is at/above the queue average (wait-independent), or the
                            // peer holds a verified friend slot. Scoring newcomers with
                            // wait=0 got almost everyone refused.
                            let new_fh = current_file_hash.unwrap_or([0u8; 16]);
                            let ember_verified = secure_v2_authenticated;
                            let peer_ip = credit_peer_ip;
                            let queued = QueuedPerFile::new(&queue);
                            let new_combined = combined_file_prio_and_credit(
                                &cm,
                                &idx_snap,
                                &queued,
                                &peer_user_hash,
                                new_fh,
                                peer_ip,
                            );
                            let avg_combined =
                                average_combined_prio_and_credit(&cm, &idx_snap, &queued, &queue);
                            if soft_zone_should_admit(is_verified_friend, new_combined, avg_combined)
                            {
                                if !std::mem::take(&mut queue_join_inherited) {
                                    queue_join_time = std::time::Instant::now();
                                }
                                let join_time = queue_join_time;
                                // Ranked as the queue it is joining, newcomer
                                // counted, so this first rank agrees with the
                                // ones its re-asks get.
                                let queued = QueuedPerFile::of_files(
                                    queue.iter().map(|e| e.file_hash).chain(std::iter::once(new_fh)),
                                );
                                let new_score = score_queue_entry(
                                    &cm,
                                    &idx_snap,
                                    &queued,
                                    &peer_user_hash,
                                    new_fh,
                                    join_time.elapsed().as_secs(),
                                    credit_peer_ip,
                                    hello_caps.emule_version_byte,
                                    friend_slot_priority,
                                );
                                let rank_val = compute_queue_rank(
                                    &cm,
                                    &idx_snap,
                                    &queue,
                                    &queue_identity,
                                    new_score,
                                    join_time,
                                );
                                queue.push(queue_entry_from_hello(
                                    queue_identity.clone(),
                                    peer_addr,
                                    peer_user_hash,
                                    new_fh,
                                    join_time,
                                    &hello_caps,
                                    friend_slot_priority,
                                    ember_verified,
                                    credit_peer_ip,
                                ));
                                rank_val
                            } else {
                                debug!(
                                    "Upload queue in soft-hard zone, peer combined {new_combined:.1} below avg {avg_combined:.1}, rejecting {peer_addr}"
                                );
                                drop(queue);
                                drop(idx_snap);
                                drop(cm);
                                break;
                            }
                        } else {
                            let new_fh = current_file_hash.unwrap_or([0u8; 16]);
                            if !std::mem::take(&mut queue_join_inherited) {
                                queue_join_time = std::time::Instant::now();
                            }
                            let join_time = queue_join_time;
                            let ember_verified = secure_v2_authenticated;
                            queue.push(queue_entry_from_hello(
                                queue_identity.clone(),
                                peer_addr,
                                peer_user_hash,
                                new_fh,
                                join_time,
                                &hello_caps,
                                friend_slot_priority,
                                ember_verified,
                                credit_peer_ip,
                            ));
                            let my_score = score_queue_entry(
                                &cm, &idx_snap, &QueuedPerFile::new(&queue), &peer_user_hash, new_fh,
                                join_time.elapsed().as_secs(), credit_peer_ip,
                                hello_caps.emule_version_byte, friend_slot_priority,
                            );
                            
                            compute_queue_rank(
                                &cm, &idx_snap, &queue,
                                &queue_identity, my_score, join_time,
                            )
                        };
                        drop(queue);
                        drop(idx_snap);
                        drop(cm);
                        super::upload_queue_store::note_asked(&queue_identity);
                        // eMule OP_QUEUERANKING (UploadClient.cpp:633): 12 bytes = rank(u16) + 10 zeros
                        //
                        // Only the packet is gated: the peer is on our queue
                        // either way, so `queued_identity` is still recorded
                        // below and it is still served in turn. It simply
                        // learns its position from the ordinary re-ask cycle
                        // rather than from an opcode it cannot read.
                        if should_send_queue_ranking(&hello_caps, rank) {
                            let mut qr_payload = Vec::with_capacity(12);
                            qr_payload.extend_from_slice(&rank.to_le_bytes());
                            qr_payload.resize(12, 0);
                            write_packet_async(
                                &mut writer,
                                OP_EMULEPROT,
                                OP_QUEUERANKING,
                                &qr_payload,
                            )
                            .await?;
                            last_rank_sent = Some(rank);
                        }
                        queued_identity = Some(queue_identity.clone());
                        continue;
                    }

                    // Accept the upload (guard against duplicate OP_STARTUPLOADREQ)
                    super::upload_queue_store::note_asked(&queue_identity);
                    write_packet_async(
                        &mut writer,
                        OP_EDONKEYHEADER,
                        OP_ACCEPTUPLOADREQ,
                        &[],
                    )
                    .await?;

                    if let Some(h) = current_file_hash {
                        self.record_share_accepted(&h).await;
                    }

                    // Slot already reserved atomically via `try_activate` above.
                    queued_identity = None;
                    uploaded = 0;
                    slot_payload = 0;
                    uploaded_wire = 0;
                    served_bytes_per_part.clear();
                    sent_blocks.clear();
                    queue_wait_at_grant = queue_join_time.elapsed().as_secs();
                    session_start = Some(std::time::Instant::now());
                    rate_tracker = SessionRateTracker::new();
                    // Reset the useful-activity gauge on slot grant — see
                    // sibling activate() above for rationale.
                    last_part_request = std::time::Instant::now();

                    if let Some(hash) = current_file_hash {
                        let (tid, control) = self.new_upload_row().await;
                        transfer_id = Some(tid.clone());
                        upload_control = Some(control);
                        // Reset the Progress throttle for this new session
                        // so the first chunk's Progress event is emitted
                        // immediately rather than coalesced.
                        last_progress_emit = None;
                        last_progress_uploaded = 0;

                        let hash_hex = hex::encode(hash);
                        // Resolve via `resolve_upload_file` (not the shared index alone) so
                        // files served from an in-progress download (a `.part` under Temp,
                        // absent from the shared index) report their name instead of a blank
                        // File column in the Uploading list.
                        // As at the queue promotion grant: `total_size` must be
                        // this file's, not one named earlier on the session.
                        let resolved = self
                            .resolve_upload_file(&hash, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated })
                            .await;
                        if let Some(rf) = &resolved {
                            total_size = rf.size;
                        }
                        let file_name = resolved.map(|rf| rf.name);

                        let _ = self.upload_event_tx.send(UploadEvent {
                            transfer_id: tid,
                            kind: UploadEventKind::Started {
                                file_name: file_name.unwrap_or_default(),
                                file_hash: hash_hex,
                                total_size,
                                peer_addr: peer_addr.to_string(),
                                peer_name: ul_peer_name.clone(),
                                client_software: ul_client_software.clone(),
                                country_code: ul_country_code.clone(),
                                user_hash: if peer_user_hash != [0u8; 16] { Some(hex::encode(peer_user_hash)) } else { None },
                                wait_seconds: queue_wait_at_grant,
                                ember_hash: peer_ember_hash.map(hex::encode),
                            },
                        }).await;
                    }
                }

                (OP_EMULEPROT, OP_REQUESTPARTS_I64) | (OP_EDONKEYHEADER, OP_REQUESTPARTS) => {
                    // The first 16 bytes of an OP_REQUESTPARTS payload are the
                    // requested file's ED2K hash. Honor it as authoritative for
                    // what to serve rather than blindly serving whatever
                    // `current_file_hash` happens to be: a peer that pipelines a
                    // request for a different file than the one negotiated on this
                    // slot must not receive the wrong file's bytes (which would
                    // corrupt their download under the other file's hash). On a
                    // genuine switch we finalize the previous UI row (mirroring the
                    // OP_SETREQFILEID path) and force a size re-resolve below.
                    //
                    // Only a slot holder may switch, and only to a file it may
                    // have: a waiting peer that named our release-priority (or
                    // an unshared, friends-only) hash here had it written to its
                    // queue row and scored on it.
                    let requested = (payload.len() >= 16).then(|| {
                        let mut requested = [0u8; 16];
                        requested.copy_from_slice(&payload[..16]);
                        requested
                    });
                    if requested.or(current_file_hash).is_none() {
                        continue;
                    }
                    if !slot_guard.is_active() {
                        debug!(
                            target: "ember::upload_diag",
                            "reqparts_rejected {peer_addr} slot_inactive uploaded={uploaded}B \
                             last_part_req={}s",
                            last_part_request.elapsed().as_secs(),
                        );
                        write_packet_async(
                            &mut writer,
                            OP_EDONKEYHEADER,
                            OP_OUTOFPARTREQS,
                            &[],
                        )
                        .await?;
                        continue;
                    }
                    let refused_switch = 'switch: {
                        if let Some(requested) = requested.filter(|r| current_file_hash != Some(*r)) {
                            let Some(switched_to) = self
                                .resolve_upload_file(
                                    &requested,
                                    PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated },
                                )
                                .await
                            else {
                                self.note_unservable_file_request(
                                    peer_addr.ip(),
                                    PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated },
                                    requested,
                                )
                                .await;
                                break 'switch true;
                            };
                            if current_file_hash.is_some() {
                                if let Some(tid) = transfer_id.take() {
                                    let kind = if uploaded > 0 {
                                        upload_session_completed(
                                            unique_served_bytes(&served_bytes_per_part, total_size),
                                            total_size,
                                        )
                                    } else {
                                        UploadEventKind::Failed {
                                            error: "Peer switched files before any data was sent".to_string(),
                                        }
                                    };
                                    let _ = self.upload_event_tx.send(UploadEvent {
                                        transfer_id: tid,
                                        kind,
                                    }).await;
                                }
                                uploaded = 0;
                                uploaded_wire = 0;
                                served_bytes_per_part.clear();
                                sent_blocks.clear();
                                cached_part_tracker = None;
                            }
                            current_file_hash = Some(requested);
                            total_size = switched_to.size;
                            self.sync_queue_file_hash(
                                &queue_identity,
                                requested,
                                peer_addr,
                                hello_caps.tcp_port,
                            )
                            .await;
                        }
                        false
                    };
                    let Some(hash) = current_file_hash else {
                        continue;
                    };
                    let resolved = if refused_switch {
                        None
                    } else {
                        self.resolve_upload_file(&hash, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }).await
                    };
                    let Some(resolved) = resolved else {
                        // eMule's `CreateNextBlockPackage` takes a client asking
                        // for a file it cannot be served out of upload at once.
                        // Absent and restricted files end the slot alike, so how
                        // it ends says nothing about which hashes we hold.
                        info!(
                            target: "ember::upload_diag",
                            "session_end {peer_addr} reason=unservable_file uploaded={uploaded}B \
                             sending OP_OUTOFPARTREQS",
                        );
                        // Our decision, as on rotation: the re-request it
                        // prompts is no infraction of the peer's.
                        let peer_v4 = match peer_addr.ip() {
                            std::net::IpAddr::V4(v4) => Some(v4),
                            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped(),
                        };
                        if let (Some(h), Some(_)) = (current_file_hash, peer_v4) {
                            self.file_request_tracker.lock().await.forgive_requeue(
                                QueueIdentity::from_peer(peer_user_hash, peer_addr),
                                h,
                            );
                        }
                        session_start = None;
                        write_packet_async(&mut writer, OP_EDONKEYHEADER, OP_OUTOFPARTREQS, &[])
                            .await?;
                        if let Some(event) = end_upload_slot(
                            &mut slot_guard,
                            &friend_slot_claim,
                            &mut transfer_id,
                            SlotTally {
                                uploaded: &mut uploaded,
                                uploaded_wire: &mut uploaded_wire,
                                slot_payload: &mut slot_payload,
                                served_bytes_per_part: &mut served_bytes_per_part,
                                served_coverage: &mut served_coverage,
                                sent_blocks: &mut sent_blocks,
                            },
                            total_size,
                            UNSERVABLE_FILE_SLOT_END,
                        ) {
                            let _ = self.upload_event_tx.send(event).await;
                        }
                        queue_join_time = std::time::Instant::now();
                        queue_join_inherited = false;
                        self.slot_rates.lock().remove(&peer_addr);
                        rate_tracker = SessionRateTracker::new();
                        // The slot's own file went, not a switch to one this
                        // peer may not have: it is told so, as a fresh request
                        // for it would be, and drops us as a source. Queued
                        // again it would win the next slot only to be refused
                        // again, a row flashing up in Uploads each time.
                        if !refused_switch
                            && self
                                .upload_file_gone(&hash, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated })
                                .await
                        {
                            write_packet_async(&mut writer, OP_EDONKEYHEADER, OP_FILEREQANSNOFIL, &hash).await?;
                            current_file_hash = None;
                            total_size = 0;
                            continue;
                        }
                        if self
                            .requeue_after_slot(
                                &queue_identity,
                                peer_addr,
                                peer_user_hash,
                                &hello_caps,
                                peer_ember_hash,
                                secure_v2_authenticated,
                                current_file_hash,
                                queue_join_time,
                                credit_peer_ip,
                            )
                            .await
                        {
                            queued_identity = Some(queue_identity.clone());
                        } else {
                            debug!("Upload queue full re-admitting {peer_addr} after its slot ended");
                            break;
                        }
                        continue;
                    };

                    // Diagnostic: time the whole batch so we can correlate
                    // "peer sent REQUESTPARTS but we never responded in
                    // reasonable time" with the slow-write log below.
                    let req_batch_start = std::time::Instant::now();

                    let offsets = if opcode == OP_REQUESTPARTS_I64 {
                        parse_request_parts_i64(&payload)?
                    } else {
                        parse_request_parts_32(&payload)?
                    };
                    let raw_offset_count = offsets.len();

                    // Backstop / UI-row (re)establishment. `total_size` is only
                    // set by OP_SETREQFILEID and the size-bearing MultiPacket, and
                    // `transfer_id` is minted at grant time. A peer can reach
                    // OP_REQUESTPARTS with either still unset:
                    //   * single-part (< PARTSIZE) files where our own downloader
                    //     omits OP_SETREQFILEID (multi_source.rs) leave total_size
                    //     == 0; without a resolved size the range filter below
                    //     drops every request and we serve nothing.
                    //   * a mid-slot file switch (handled in OP_SETREQFILEID /
                    //     MultiPacket / the hash check above) finalizes the prior
                    //     row and nulls transfer_id, so the newly-targeted file has
                    //     no UI row yet — Progress events are gated on a live
                    //     transfer_id and would be silently dropped.
                    // Both are repaired from the file resolved above.
                    if total_size == 0 {
                        total_size = resolved.size;
                    }
                    if transfer_id.is_none() {
                        let (tid, control) = self.new_upload_row().await;
                        transfer_id = Some(tid.clone());
                        upload_control = Some(control);
                        // Fresh row: emit the first Progress immediately
                        // rather than coalescing against the prior file's.
                        last_progress_emit = None;
                        last_progress_uploaded = 0;
                        let _ = self.upload_event_tx.send(UploadEvent {
                            transfer_id: tid,
                            kind: UploadEventKind::Started {
                                file_name: resolved.name.clone(),
                                file_hash: hex::encode(hash),
                                total_size,
                                peer_addr: peer_addr.to_string(),
                                peer_name: ul_peer_name.clone(),
                                client_software: ul_client_software.clone(),
                                country_code: ul_country_code.clone(),
                                user_hash: if peer_user_hash != [0u8; 16] { Some(hex::encode(peer_user_hash)) } else { None },
                                wait_seconds: queue_wait_at_grant,
                                ember_hash: peer_ember_hash.map(hex::encode),
                            },
                        }).await;
                    }

                    let mut offsets: Vec<(u64, u64)> = offsets
                        .into_iter()
                        .filter(|&(start, end)| {
                            if end > total_size {
                                debug!("Peer requested range past file end: {end} > {total_size}");
                                false
                            } else {
                                start < end
                            }
                        })
                        // Bound the *count* of ranges as well as the byte budget
                        // below. Requests are gap-driven, so a small range is
                        // perfectly legitimate — an interrupted compressed block
                        // leaves an arbitrarily short tail gap mid-file and the
                        // peer re-asks for exactly that — and refusing one would
                        // stall that peer's download permanently while it held a
                        // slot. What needed bounding was how many seek+reads,
                        // packets and `sent_blocks` entries a single request can
                        // cost, which is what this does. The wire format carries
                        // three, so this can only be reached by a peer that is
                        // not speaking the protocol.
                        .take(MAX_REQUESTED_RANGES)
                        .collect();

                    // Merge *overlapping* ranges before sending (not merely
                    // adjacent ones). eMule-family peers normally send 3
                    // disjoint EMBLOCKSIZE-sized block requests per
                    // OP_REQUESTPARTS, and those blocks are contiguous —
                    // e.g. (0, 180K) (180K, 360K) (360K, 540K). A buggy or
                    // malicious peer can re-request the same offset twice;
                    // without deduping we'd double-count bytes in the
                    // upload progress counter and the credit ledger,
                    // inflating the peer's credit ratio and the UI
                    // "transferred" stat. Use strict `<` so contiguous
                    // ranges stay as separate entries: fusing them lets a
                    // single OP_SENDINGPART cover all three blocks, and
                    // the downloader counts completed requested ranges
                    // (see `multi_source.rs` `blocks_received_in_current_req`).
                    // With the old `<=` the downloader's refill logic
                    // stalled after the first 540 KB and the outer
                    // per-part loop ran out of work, so the peer sent
                    // OP_END_OF_DOWNLOAD after ~one batch and the session
                    // ended far short of the file.
                    if offsets.len() > 1 {
                        offsets.sort_by_key(|&(s, _)| s);
                        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(offsets.len());
                        for (s, e) in offsets {
                            if let Some(last) = merged.last_mut() {
                                if s < last.1 {
                                    if e > last.1 { last.1 = e; }
                                    continue;
                                }
                            }
                            merged.push((s, e));
                        }
                        offsets = merged;
                    }

                    // Cap what one request can commit us to serving, *before*
                    // the per-block split below. Every rotation control —
                    // SESSIONMAXTRANS, SESSIONMAXTIME and the outer idle
                    // gate — lives after
                    // the block loop, so a single range covering the whole
                    // file (nothing rejected it: it is within EOF and
                    // correctly ordered) held one of the user's upload slots
                    // for the entire transfer while everyone else waited.
                    //
                    // Trimming after the split was too late to stop the other
                    // half of the problem: the split expands a range into one
                    // tuple per EMBLOCKSIZE first, so a 22-byte request naming
                    // one whole-file range on a 50 GB share allocated roughly
                    // 290k tuples — several megabytes — before anything looked
                    // at the budget, and the peer could repeat that at line
                    // rate. Capping the merged ranges bounds the split's output
                    // to `MAX_REQUESTPARTS_BYTES / EMBLOCKSIZE` pieces.
                    //
                    // Ranges are truncated rather than dropped so an oversized
                    // request still gets served up to the cap; the remainder is
                    // re-requested on the peer's next turn. eMule-family peers
                    // ask for three EMBLOCKSIZE blocks at a time, so nothing
                    // legitimate reaches this.
                    {
                        let before = offsets.len();
                        let offsets_total_before: u64 =
                            offsets.iter().map(|&(s, e)| e.saturating_sub(s)).sum();
                        let mut budget = MAX_REQUESTPARTS_BYTES;
                        let mut capped: Vec<(u64, u64)> = Vec::with_capacity(offsets.len());
                        for (s, e) in offsets {
                            if budget == 0 {
                                break;
                            }
                            let take = e.saturating_sub(s).min(budget);
                            if take == 0 {
                                continue;
                            }
                            capped.push((s, s + take));
                            budget -= take;
                        }
                        // `<` , not `==`: the sum test was meant to catch a
                        // request whose ranges were shortened to fit the cap, but
                        // equality both fired for an *untrimmed* request that
                        // happened to sum to exactly the cap and stayed silent
                        // for one trimmed below it. Log-only either way.
                        let trimmed = capped.len() != before
                            || capped.iter().map(|&(s, e)| e - s).sum::<u64>()
                                < offsets_total_before;
                        if trimmed {
                            debug!(
                                "Trimmed OP_REQUESTPARTS from {peer_addr}: {before} range(s) \
                                 exceeded the {MAX_REQUESTPARTS_BYTES}-byte per-request cap"
                            );
                        }
                        offsets = capped;
                    }

                    // Belt-and-suspenders: split any range larger than
                    // EMBLOCKSIZE back into per-block pieces before we
                    // serve it. Under normal peer behaviour the merge
                    // above is a no-op on a sorted list of EMBLOCKSIZE
                    // requests, but a peer that *does* legitimately ask
                    // for more than one block in a single range entry
                    // (or an attacker that sends overlapping ranges we
                    // had to collapse into one big range) would still
                    // go out as a single OP_SENDINGPART — and the
                    // downloader's block counter is per-packet, not
                    // per-byte. Emitting one packet per EMBLOCKSIZE
                    // keeps the downloader's pipeline-refill logic
                    // happy no matter what shape the request came in.
                    if offsets.iter().any(|&(s, e)| e - s > EMBLOCKSIZE) {
                        let mut split: Vec<(u64, u64)> = Vec::with_capacity(offsets.len() * 3);
                        for (s, e) in offsets {
                            let mut cur = s;
                            while cur < e {
                                let next = (cur + EMBLOCKSIZE).min(e);
                                split.push((cur, next));
                                cur = next;
                            }
                        }
                        offsets = split;
                    }

                    // eMule AddReqBlock: drop ranges already queued or already
                    // delivered this session. aMule and other non-eMule clients
                    // pad each OP_REQUESTPARTS with still-in-flight blocks so
                    // the packet always names three ranges; serving those again
                    // is what made Transferred climb to 2–3× unique coverage.
                    let after_split = offsets.len();
                    offsets = filter_already_sent_ranges(offsets, &sent_blocks);
                    let skipped_already_sent = after_split - offsets.len();
                    if skipped_already_sent > 0 {
                        debug!(
                            target: "ember::upload_diag",
                            "reqparts_skip_dup {peer_addr} skipped={skipped_already_sent} kept={}",
                            offsets.len(),
                        );
                    }

                    // Diagnostic: summarise the batch shape for this REQUESTPARTS
                    // before we touch the disk. A peer sending REQUESTPARTS with
                    // all ranges filtered away as garbage (past EOF, zero-length)
                    // lands here with `offsets.is_empty()` and no idle bump, so
                    // SLOT_IDLE_TIMEOUT will eventually fire. aMule padding that
                    // we skip as already-sent still resets the gauge below even
                    // when nothing new is served.
                    let total_bytes_requested: u64 =
                        offsets.iter().map(|&(s, e)| e.saturating_sub(s)).sum();
                    debug!(
                        target: "ember::upload_diag",
                        "reqparts_in {peer_addr} raw_offsets={raw_offset_count} \
                         after_filter_merge_split={} total_bytes={total_bytes_requested} \
                         uploaded={uploaded}B last_part_req={}s",
                        offsets.len(),
                        last_part_request.elapsed().as_secs(),
                    );

                    let file_path = resolved.path;
                    let resolved_allowed_roots = resolved.allowed_roots;
                    let mut resolved_opened = Some(resolved.opened);

                    // Refresh-or-reuse the cached `PartTracker` for the
                    // current file. Rebuilt after PART_TRACKER_REFRESH so
                    // newly-completed parts of a partial file we're
                    // simultaneously downloading become advertisable within
                    // a bounded delay. Outside of that window we reuse the
                    // parsed tracker across batches and blocks — the old
                    // code re-read `.part.met` on every OP_REQUESTPARTS.
                    let is_partial_serve = resolved.is_partial && total_size > 0;
                    if !is_partial_serve {
                        cached_part_tracker = None;
                    } else {
                        // Epoch read *before* any parse or overlay, not after:
                        // a clear that lands meanwhile must leave this entry
                        // stale rather than be swallowed by a newer epoch
                        // stamped onto older state.
                        let current_verification_epoch =
                            super::part_tracker::verification_epoch();
                        if let Some((p, tracker, _, epoch, _)) = cached_part_tracker.as_mut() {
                            if p == &file_path && *epoch != current_verification_epoch {
                                // Some tracker withdrew a verified bit. The
                                // sidecar may not carry that yet, so apply
                                // the in-memory record instead of re-reading.
                                tracker.apply_pending_invalidations();
                                *epoch = current_verification_epoch;
                            }
                        }
                        let previous_fingerprint = match cached_part_tracker.as_ref() {
                            Some((p, _, at, _, fingerprint)) if p == &file_path => {
                                if at.elapsed() >= PART_TRACKER_REFRESH {
                                    Some(*fingerprint)
                                } else {
                                    None
                                }
                            }
                            _ => Some(None),
                        };
                        if let Some(previous_fingerprint) = previous_fingerprint {
                            // `PartTracker::new` synchronously reads the
                            // `.part.met` from disk; run it on the blocking pool
                            // so it never stalls a Tokio worker on the serve hot
                            // path. (It's infallible — IO errors yield an empty
                            // tracker — so the only failure here is a join panic,
                            // in which case we fall back to the direct call.)
                            let fp = file_path.clone();
                            let ts = total_size;
                            let reparsed = tokio::task::spawn_blocking(move || {
                                let fingerprint =
                                    super::part_tracker::part_met_fingerprint(&fp);
                                if fingerprint.is_some() && fingerprint == previous_fingerprint {
                                    return None;
                                }
                                Some((super::part_tracker::PartTracker::new(ts, &fp), fingerprint))
                            })
                            .await
                            .unwrap_or_else(|_| {
                                Some((
                                    super::part_tracker::PartTracker::new(total_size, &file_path),
                                    None,
                                ))
                            });
                            match reparsed {
                                Some((tracker, fingerprint)) => {
                                    cached_part_tracker = Some((
                                        file_path.clone(),
                                        tracker,
                                        std::time::Instant::now(),
                                        current_verification_epoch,
                                        fingerprint,
                                    ));
                                }
                                None => {
                                    if let Some((_, _, at, _, _)) = cached_part_tracker.as_mut() {
                                        *at = std::time::Instant::now();
                                    }
                                }
                            }
                        }
                    }
                    // Hoisted out of the per-block loop: these are
                    // properties of the file, not the block.
                    if cached_name_kind.as_ref().map(|(p, _, _)| p != &file_path).unwrap_or(true) {
                        cached_name_kind = Some((
                            file_path.clone(),
                            is_video_file_name(&resolved.name),
                            is_precompressed_file_name(&resolved.name),
                        ));
                    }
                    let (is_video_ext, is_archive) = cached_name_kind
                        .as_ref()
                        .map(|(_, video, archive)| (*video, *archive))
                        .unwrap_or((false, false));

                    // Drop a stale cached File handle if the peer switched to
                    // a different file within this TCP session. We also
                    // DO NOT cache the handle for `.part` files: on Windows,
                    // holding a read handle open across a long-lived upload
                    // session would block the concurrent download side's
                    // `std::fs::rename(.part -> final)` when the file
                    // completes (see `ed2k::transfer::move_part_to_final`).
                    // Opening per block for partial-file seeds only loses a
                    // few microseconds on the hot path and keeps the classic
                    // race window (microseconds between close and the
                    // download's rename) unchanged.
                    if is_partial_serve {
                        cached_serve_file = None;
                    } else {
                        // Every request batch receives a newly policy-validated
                        // handle. Replace any older cached handle so a pathname
                        // replacement cannot keep an obsolete object serving
                        // after the next authorization check.
                        cached_serve_file =
                            resolved_opened.take().map(|file| (file_path.clone(), file));
                    }

                    // Batch credit and slot-rate accumulators. The old code
                    // took `credit_manager.write().await` (an async RwLock)
                    // and `slot_rates.lock()` (a std Mutex) per block — with
                    // K concurrent slots that's K lock acquires per block
                    // wire-time. One per OP_REQUESTPARTS batch is equivalent
                    // for scoring purposes (credits are a cumulative u64;
                    // slot_rate is a smoothed EWMA that doesn't need
                    // block-granular updates).
                    let mut batch_credited_bytes: u64 = 0;

                    // Diagnostic: per-batch back-pressure counters.
                    // Each individual OP_SENDINGPART / OP_COMPRESSEDPART
                    // packet has its own elapsed timer so we can
                    // distinguish "kernel SO_SNDBUF is backing up
                    // because peer stopped reading" (large `slowest_write`)
                    // from "we're CPU-bound compressing" (many packets,
                    // all fast). `write_packet_async` already has a
                    // 60 s hard stop — anything shorter but above
                    // UPLOAD_SLOW_WRITE_THRESHOLD is an early warning
                    // that the session is stalling even though bytes
                    // are technically still moving.
                    let mut slowest_write: std::time::Duration =
                        std::time::Duration::ZERO;
                    let mut slow_writes_this_batch: u32 = 0;
                    let mut packets_this_batch: u32 = 0;

                    for (start, end) in offsets {
                        if start >= end {
                            continue;
                        }

                        // A batch can span many blocks and slow writes, so a
                        // part un-verified meanwhile has to stop the next one.
                        if let Some((_, tracker, _, epoch, _)) = cached_part_tracker.as_mut() {
                            let current_verification_epoch =
                                super::part_tracker::verification_epoch();
                            if *epoch != current_verification_epoch {
                                tracker.apply_pending_invalidations();
                                *epoch = current_verification_epoch;
                            }
                        }
                        if let Some((_, tracker, _, _, _)) = cached_part_tracker.as_ref() {
                            // Only serve bytes that are BOTH complete AND
                            // MD4-verified. Serving unverified-but-complete
                            // bytes would let corrupt blocks (hashset not yet
                            // received, or bytes that happened to land on
                            // disk before their part's hash check) propagate
                            // back to peers. is_range_safe_to_serve covers
                            // both checks; the old gap-only check missed
                            // the verified-but-unchecked case.
                            if !tracker.is_range_safe_to_serve(start, end) {
                                debug!(
                                    "Rejected upload of incomplete or unverified range {}-{} for {}",
                                    start,
                                    end,
                                    file_path.display()
                                );
                                continue;
                            }
                            // First verified range we serve out of this `.part`
                            // file on this session: announce the partial-file
                            // seed once so it's visible that swarming is working.
                            if !logged_partial_seed {
                                logged_partial_seed = true;
                                info!(
                                    "Seeding partial file \"{}\" to {} — serving already-verified parts while still downloading it",
                                    file_path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("<unknown>"),
                                    peer_addr
                                );
                            }
                        }

                        // Check if the upload was cancelled by the user.
                        // Fall out of the entire session loop so the normal
                        // cleanup at function exit still runs: UploadSlotGuard
                        // drop decrements active_count, the queue entry is
                        // removed, Ember session state is cleaned up, and a
                        // final transfer-complete event fires. The prior
                        // `return Ok(())` leaked all of that and left zombie
                        // rows in the UI queue.
                        if let Some(tid) = &transfer_id {
                            let mgr = self.transfer_manager.read().await;
                            let present = mgr.active.contains_key(tid);
                            drop(mgr);
                            let seen = registered_transfer_id.as_deref() == Some(tid.as_str());
                            if present && !seen {
                                registered_transfer_id = Some(tid.clone());
                            }
                            let cancelled =
                                upload_control.as_ref().is_some_and(|c| c.is_cancelled());
                            if cancelled || (!present && seen) {
                                info!("Upload {tid} cancelled by user, ending session");
                                user_cancelled = true;
                                break;
                            }
                        }

                        // Terminate promptly when the network is disconnected,
                        // mid-batch. The outer session loop also checks this, but
                        // only between OP_REQUESTPARTS batches, so without this a
                        // large in-flight batch keeps streaming to the peer for
                        // several seconds after the user clicked Disconnect.
                        // Breaking returns to the outer loop, whose own
                        // network-disconnected check ends the session and runs
                        // the normal cleanup.
                        if self.halted_for_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                            info!("Upload to {peer_addr} ending: network disconnected mid-batch");
                            break;
                        }

                        // Stop serving blocks the moment the peer is banned so
                        // an in-flight transfer can't keep streaming through a
                        // multi-block OP_REQUESTPARTS. Breaking the block loop
                        // returns to the outer loop, whose ban check then ends
                        // the session (and runs the normal cleanup).
                        if self.peer_is_banned(&peer_user_hash, &peer_addr) {
                            info!("Upload to {peer_addr} aborted: peer banned mid-transfer");
                            break;
                        }

                        // `start < end` is already enforced upstream (range filter
                        // + per-offset skip), but use saturating_sub so a future
                        // refactor that drops a guard can't underflow on this
                        // peer-supplied range.
                        let len = (end.saturating_sub(start) as usize).min(PARTSIZE as usize);

                        // Move the session-cached `File` into `spawn_blocking`
                        // (a `&mut File` isn't `'static`, so we take-and-put
                        // it back via the task return value). This reuses a
                        // single open handle across every block in the
                        // session instead of `File::open` per block — saves
                        // one open + one close syscall + one FD cycle per
                        // ~180 KiB on the hot path.
                        let taken_file = if is_partial_serve {
                            resolved_opened.take()
                        } else {
                            cached_serve_file.take().map(|(_, f)| f)
                        };
                        let fp_for_task = file_path.clone();
                        let allowed_for_task = resolved_allowed_roots.clone();
                        let read_result = tokio::task::spawn_blocking(
                            move || -> anyhow::Result<(std::fs::File, Vec<u8>)> {
                                let f = match taken_file {
                                    Some(f) => f,
                                    None => {
                                        crate::security::filesystem::open_existing_approved(
                                            &fp_for_task,
                                            &allowed_for_task,
                                            false,
                                        )?
                                        .1
                                    }
                                };
                                read_upload_block(f, start, len)
                            },
                        )
                        .await?;

                        let data = match read_result {
                            Ok((f, d)) => {
                                // Only reuse the handle across blocks for
                                // complete (non-.part) files — see the
                                // comment where `cached_serve_file` is
                                // cleared above for the Windows rename-race
                                // rationale. For partial files we drop `f`
                                // here so the next block re-opens.
                                if !is_partial_serve {
                                    cached_serve_file = Some((file_path.clone(), f));
                                }
                                d
                            }
                            Err(e) => {
                                warn!("Failed to read file chunk: {e}");
                                // Handle is gone; next iteration will re-open.
                                break;
                            }
                        };

                        // Match eMule's wire convention for block delivery:
                        // a single OP_REQUESTPARTS block (up to EMBLOCKSIZE,
                        // ~180 KiB) is split into ~10 KiB on-wire packets in
                        // both the compressed and uncompressed paths. See
                        // UploadDiskIOThread::CreateStandardPackets and
                        // CreatePackedPackets in emulesource/. Splitting:
                        //   * keeps downloaders that count "blocks received"
                        //     per-packet (rather than per-byte) happy,
                        //   * lets `acquire_upload_bandwidth` throttle at
                        //     packet granularity instead of bursting a full
                        //     block then idling,
                        //   * makes the sender-side `uploaded` counter track
                        //     what reaches the OS within ~10 KiB instead of
                        //     ~180 KiB, which with the send buffer autotuned
                        //     to the connection keeps our progress close to
                        //     what the peer actually sees,
                        //   * is required for OP_COMPRESSEDPART compatibility
                        //     with older downloaders that enforce a max
                        //     packet size — eMule's format is a stream where
                        //     each packet carries the SAME start offset and
                        //     SAME total compressed size (`newsize`) and the
                        //     downloader accumulates `newsize` compressed
                        //     bytes across packets before decompressing.
                        //
                        // eMule's sizing rule (from CreateStandardPackets):
                        //   nPacketSize = (togo < 13000) ? togo : 10240
                        // i.e. if the remainder is < 13000 bytes, send it
                        // all in one packet; otherwise send exactly 10240.
                        const MAX_PACKET_DATA: usize = 10240;
                        const SMALL_PACKET_THRESHOLD: usize = 13000;

                        // Video is never compressed (eMule's dontcompressavi,
                        // always on): it is compressed already, so packing it
                        // again only costs CPU. eMule packs only for data
                        // compression version 1 (`m_byDataCompVer == 1`), the
                        // only one there is, read from Hello or a later
                        // EmuleInfo alike.
                        let use_compression = hello_caps.compression_ver == 1
                            && data.len() > 1024
                            && !is_archive
                            && !is_video_ext;
                        // Run the zlib pass off the async runtime: compressing a
                        // ~180 KiB block is CPU-bound and would otherwise pin a
                        // Tokio worker for the whole pass, competing with the
                        // reactor that also drives downloads, accepts, and KAD.
                        // The file read above is already offloaded the same way.
                        // `data` is moved into the blocking task and handed back
                        // so the uncompressed fallback below can reuse it with no
                        // extra copy.
                        let (data, compressed_opt): (Vec<u8>, Option<Vec<u8>>) =
                            if use_compression {
                                tokio::task::spawn_blocking(move || {
                                    // Level 1, as eMule uses, with eMule's
                                    // measurement behind it: for the ~10 KiB
                                    // blocks this path sends, "compressed size
                                    // difference is usually small enough (~4%
                                    // for .exe, .avi, .pdf and 12% for .c
                                    // text)" while "time was 1.5-2.5 better"
                                    // (`UploadDiskIOThread.cpp:422-427`).
                                    // `Compression::default()` is level 6 and
                                    // was paying that CPU on the serve hot path
                                    // for a few percent of a saving the
                                    // uplink — not the compressor — is the
                                    // bottleneck on anyway.
                                    let mut encoder =
                                        ZlibEncoder::new(Vec::new(), Compression::new(1));
                                    let compressed = match encoder.write_all(&data) {
                                        // Only keep the compressed copy if it
                                        // actually saves space.
                                        Ok(()) => {
                                            encoder.finish().ok().filter(|c| c.len() < data.len())
                                        }
                                        Err(_) => None,
                                    };
                                    (data, compressed)
                                })
                                .await?
                            } else {
                                (data, None)
                            };

                        let mut sent_compressed = false;
                        if let Some(compressed) = compressed_opt {
                            let use_i64 = end > u32::MAX as u64;
                            let newsize = compressed.len() as u32;
                            let header_len = if use_i64 { 28 } else { 24 };
                            let total_uncompressed = data.len() as u64;
                            let total_compressed = compressed.len() as u64;

                            let mut cursor = 0usize;
                            let mut uncompressed_accounted: u64 = 0;
                            while cursor < compressed.len() {
                                let remaining = compressed.len() - cursor;
                                let chunk_len = if remaining < SMALL_PACKET_THRESHOLD {
                                    remaining
                                } else {
                                    MAX_PACKET_DATA
                                };
                                let chunk = &compressed[cursor..cursor + chunk_len];

                                let mut part_payload =
                                    Vec::with_capacity(header_len + chunk_len);
                                part_payload.extend_from_slice(&hash);
                                if use_i64 {
                                    part_payload.extend_from_slice(&start.to_le_bytes());
                                } else {
                                    part_payload.extend_from_slice(&(start as u32).to_le_bytes());
                                }
                                // Every packet in the stream repeats the
                                // total compressed size — that's how the
                                // downloader knows when the block ends.
                                part_payload.extend_from_slice(&newsize.to_le_bytes());
                                part_payload.extend_from_slice(chunk);

                                // The whole frame goes on the wire, as for
                                // every control packet charged above.
                                self.acquire_slot_bandwidth(
                                    &mut slot_bw,
                                    slot_guard.slot_seq(),
                                    (6 + part_payload.len()) as u64,
                                )
                                .await?;
                                let write_start = std::time::Instant::now();
                                write_packet_async(
                                    &mut writer,
                                    OP_EMULEPROT,
                                    if use_i64 { OP_COMPRESSEDPART_I64 } else { OP_COMPRESSEDPART },
                                    &part_payload,
                                )
                                .await?;
                                let write_elapsed = write_start.elapsed();
                                packets_this_batch = packets_this_batch.saturating_add(1);
                                if write_elapsed > slowest_write {
                                    slowest_write = write_elapsed;
                                }
                                if write_elapsed >= UPLOAD_SLOW_WRITE_THRESHOLD {
                                    slow_writes_this_batch =
                                        slow_writes_this_batch.saturating_add(1);
                                    info!(
                                        target: "ember::upload_diag",
                                        "slow_write {peer_addr} kind=compressed \
                                         chunk_len={chunk_len} elapsed_ms={} \
                                         uploaded={uploaded}B — TCP back-pressure",
                                        write_elapsed.as_millis(),
                                    );
                                }

                                cursor += chunk_len;

                                // Attribute uncompressed-byte progress
                                // proportionally to this packet's share
                                // of the compressed stream. eMule does
                                // the same thing for its own payload
                                // accounting (see CreatePackedPackets:
                                //   payloadSize = togo ? nPacketSize*oldSize/newsize
                                //               : oldSize - totalPayloadSize).
                                // The final packet gets the remainder so
                                // the sum over the block equals exactly
                                // data.len() with no rounding drift.
                                let share = if cursor < compressed.len() {
                                    (chunk_len as u64)
                                        .saturating_mul(total_uncompressed)
                                        / total_compressed
                                } else {
                                    total_uncompressed
                                        .saturating_sub(uncompressed_accounted)
                                };
                                uncompressed_accounted += share;
                                uploaded += share;
                                slot_payload += share;
                                // The compressed length: what the cap and the
                                // status-bar total count. The limiter above was
                                // charged the whole frame, headers included.
                                uploaded_wire += chunk_len as u64;
                                // Credits and the slot's measured rate are both
                                // wire figures in eMule:
                                // `UpdateUploadingStatisticsData` sums the
                                // socket's sent-byte counters into
                                // `sentBytesFile` and hands *that* to
                                // `credits->AddUploaded` and `m_nTransferredUp`
                                // (`UploadClient.cpp:433-441`), while the
                                // payload figure it reads separately goes only
                                // to the session cap and per-file statistics.
                                // Crediting the payload instead charges a peer
                                // up to the compression ratio more than it
                                // received, which lowers its score ratio and
                                // sinks it in our own queue for the crime of
                                // taking compressible data.
                                rate_tracker.record_send(chunk_len as u64);
                                batch_credited_bytes =
                                    batch_credited_bytes.saturating_add(chunk_len as u64);
                                unflushed_credit_bytes =
                                    unflushed_credit_bytes.saturating_add(chunk_len as u64);

                                if let Some(tid) = &transfer_id {
                                    let should_emit = match last_progress_emit {
                                        None => true,
                                        Some(last) => {
                                            last.elapsed() >= PROGRESS_EMIT_MIN_INTERVAL
                                        }
                                    };
                                    if should_emit {
                                        last_progress_emit =
                                            Some(std::time::Instant::now());
                                        last_progress_uploaded = uploaded;
                                        let peer_part = peer_part_status
                                            .as_ref()
                                            .filter(|(h, _)| Some(*h) == current_file_hash)
                                            .map(|(_, s)| s.clone());
                                        let _ = self.upload_event_tx.send(UploadEvent {
                                            transfer_id: tid.clone(),
                                            kind: upload_progress_kind(
                                                uploaded,
                                                uploaded_wire,
                                                total_size,
                                                &served_bytes_per_part,
                                                peer_part,
                                            ),
                                        }).await;
                                    }
                                }
                            }
                            // Size (or re-size, after a mid-session file
                            // switch where `total_size` changed) the tally to
                            // the current file's part count before recording.
                            let want_parts =
                                total_size.div_ceil(PARTSIZE).max(1) as usize;
                            if total_size > 0 && served_bytes_per_part.len() != want_parts {
                                served_bytes_per_part = vec![0u64; want_parts];
                                served_coverage.clear();
                            }
                            for (s, e) in add_served_coverage(
                                &mut served_coverage,
                                start,
                                start + data.len() as u64,
                            ) {
                                mark_served_parts(&mut served_bytes_per_part, s, e - s);
                            }
                            remember_sent_block(&mut sent_blocks, start, end);
                            sent_compressed = true;
                        }
                        if sent_compressed {
                            continue;
                        }

                        // Uncompressed OP_SENDINGPART path: split into 10 KiB
                        // packets, each with its own start/end offset for the
                        // sub-range it carries. (eMule's
                        // CreateStandardPackets.)
                        let use_i64 = end > u32::MAX as u64;
                        let header_len = if use_i64 { 32 } else { 24 };
                        let proto =
                            if use_i64 { OP_EMULEPROT } else { OP_EDONKEYHEADER };
                        let op =
                            if use_i64 { OP_SENDINGPART_I64 } else { OP_SENDINGPART };

                        let mut cursor = 0usize;
                        while cursor < data.len() {
                            let remaining = data.len() - cursor;
                            let chunk_len = if remaining < SMALL_PACKET_THRESHOLD {
                                remaining
                            } else {
                                MAX_PACKET_DATA
                            };
                            let chunk = &data[cursor..cursor + chunk_len];
                            let chunk_start = start + cursor as u64;
                            let chunk_end = chunk_start + chunk_len as u64;

                            let mut part_payload =
                                Vec::with_capacity(header_len + chunk_len);
                            part_payload.extend_from_slice(&hash);
                            if use_i64 {
                                part_payload.extend_from_slice(&chunk_start.to_le_bytes());
                                part_payload.extend_from_slice(&chunk_end.to_le_bytes());
                            } else {
                                part_payload.extend_from_slice(&(chunk_start as u32).to_le_bytes());
                                part_payload.extend_from_slice(&(chunk_end as u32).to_le_bytes());
                            }
                            part_payload.extend_from_slice(chunk);

                            self.acquire_slot_bandwidth(
                                &mut slot_bw,
                                slot_guard.slot_seq(),
                                (6 + part_payload.len()) as u64,
                            )
                            .await?;
                            let write_start = std::time::Instant::now();
                            write_packet_async(&mut writer, proto, op, &part_payload).await?;
                            let write_elapsed = write_start.elapsed();
                            packets_this_batch = packets_this_batch.saturating_add(1);
                            if write_elapsed > slowest_write {
                                slowest_write = write_elapsed;
                            }
                            if write_elapsed >= UPLOAD_SLOW_WRITE_THRESHOLD {
                                slow_writes_this_batch =
                                    slow_writes_this_batch.saturating_add(1);
                                info!(
                                    target: "ember::upload_diag",
                                    "slow_write {peer_addr} kind=uncompressed \
                                     chunk_len={chunk_len} elapsed_ms={} \
                                     uploaded={uploaded}B — TCP back-pressure",
                                    write_elapsed.as_millis(),
                                );
                            }

                            uploaded += chunk_len as u64;
                            slot_payload += chunk_len as u64;
                            // Uncompressed: payload and wire are the same
                            // bytes, but both counters still have to move or a
                            // session that sends some blocks each way reports a
                            // rate for only part of what it sent.
                            uploaded_wire += chunk_len as u64;
                            rate_tracker.record_send(chunk_len as u64);
                            batch_credited_bytes =
                                batch_credited_bytes.saturating_add(chunk_len as u64);
                            unflushed_credit_bytes =
                                unflushed_credit_bytes.saturating_add(chunk_len as u64);

                            if let Some(tid) = &transfer_id {
                                let should_emit = match last_progress_emit {
                                    None => true,
                                    Some(last) => last.elapsed() >= PROGRESS_EMIT_MIN_INTERVAL,
                                };
                                if should_emit {
                                    last_progress_emit = Some(std::time::Instant::now());
                                    last_progress_uploaded = uploaded;
                                    let peer_part = peer_part_status
                                        .as_ref()
                                        .filter(|(h, _)| Some(*h) == current_file_hash)
                                        .map(|(_, s)| s.clone());
                                    let _ = self.upload_event_tx.send(UploadEvent {
                                        transfer_id: tid.clone(),
                                        kind: upload_progress_kind(
                                            uploaded,
                                            uploaded_wire,
                                            total_size,
                                            &served_bytes_per_part,
                                            peer_part,
                                        ),
                                    }).await;
                                }
                            }

                            cursor += chunk_len;
                        }
                        // Size (or re-size, after a mid-session file switch
                        // where `total_size` changed) the tally to the current
                        // file's part count before recording.
                        let want_parts = total_size.div_ceil(PARTSIZE).max(1) as usize;
                        if total_size > 0 && served_bytes_per_part.len() != want_parts {
                            served_bytes_per_part = vec![0u64; want_parts];
                            served_coverage.clear();
                        }
                        for (s, e) in add_served_coverage(&mut served_coverage, start, start + data.len() as u64) {
                            mark_served_parts(&mut served_bytes_per_part, s, e - s);
                        }
                        remember_sent_block(&mut sent_blocks, start, end);
                    }

                    // Diagnostic: batch-level summary. `credited_bytes == 0`
                    // with no already-sent skips means every range was garbage
                    // (past EOF, zero-length, or rejected by the part tracker)
                    // and `last_part_request` will NOT be bumped. Already-sent
                    // padding (aMule) still resets the idle gauge below.
                    debug!(
                        target: "ember::upload_diag",
                        "reqparts_out {peer_addr} credited={batch_credited_bytes}B \
                         packets={packets_this_batch} slow_writes={slow_writes_this_batch} \
                         slowest_ms={} batch_elapsed_ms={} uploaded_total={uploaded}B",
                        slowest_write.as_millis(),
                        req_batch_start.elapsed().as_millis(),
                    );

                    // Flush the batched credit + slot-rate updates once per
                    // OP_REQUESTPARTS batch. These used to be taken per block
                    // (see inside the loop above) and showed up as real
                    // contention under multi-slot uploads.
                    if batch_credited_bytes > 0 {
                        unflushed_credit_bytes = 0;
                        {
                            let mut cm = self.credit_manager.write().await;
                            cm.add_uploaded(
                                peer_user_hash,
                                credit_peer_ip,
                                batch_credited_bytes,
                            );
                        }
                        self.slot_rates
                            .lock()
                            .insert(peer_addr, rate_tracker.smoothed_rate());
                    }
                    // Idle gauge: bytes on the wire always count. aMule
                    // padding (ranges we already delivered this session)
                    // also counts so a pipeline-full re-ask does not lose
                    // the slot. EOF / zero-length / unservable garbage
                    // still does not — that is the eMule Plus 1.2.5
                    // pin-forever case this timer exists to break.
                    if requestparts_resets_idle(
                        batch_credited_bytes,
                        skipped_already_sent,
                        last_credited_at.elapsed(),
                    ) {
                        last_part_request = std::time::Instant::now();
                    }
                    if batch_credited_bytes > 0 {
                        last_credited_at = std::time::Instant::now();
                    }

                    // OP_REQUESTPARTS is the hot path. After the inner
                    // offset loop, `mark_served_parts` has run, so unique
                    // coverage and the parts bitmap finally include this
                    // batch. Mid-loop Progress ticks fire *before* that
                    // tally update (so speed/`uploaded` stay live) and set
                    // `last_progress_uploaded`, which used to skip this
                    // flush — leaving the UI on the previous batch's unique
                    // bytes (0% for a file sent in a single REQUESTPARTS).
                    // Emit whenever this batch credited bytes, even if the
                    // wire counter was already reported.
                    if let Some(tid) = &transfer_id {
                        if batch_credited_bytes > 0 {
                            last_progress_emit = Some(std::time::Instant::now());
                            last_progress_uploaded = uploaded;
                            let peer_part = peer_part_status
                                .as_ref()
                                .filter(|(h, _)| Some(*h) == current_file_hash)
                                .map(|(_, s)| s.clone());
                            let _ = self.upload_event_tx.send(UploadEvent {
                                transfer_id: tid.clone(),
                                kind: upload_progress_kind(
                                    uploaded,
                                    uploaded_wire,
                                    total_size,
                                    &served_bytes_per_part,
                                    peer_part,
                                ),
                            }).await;
                        }
                    }

                    // eMule's upload list has no terminal "Complete" row: a
                    // client occupies a slot only while it is actively being
                    // served and the row disappears the instant the session
                    // ends (CUploadQueue::RemoveFromUploadQueue). Once a peer
                    // has received the entire file from us this session there
                    // are no more parts it can legitimately request, so we
                    // finalize the transfer now and close the connection
                    // rather than letting the row linger at "Complete 100%"
                    // until the 60 s idle gate or an eventual peer disconnect
                    // fires. Cumulative upload totals live in StatsManager, so
                    // dropping the per-session row loses no history; a peer
                    // that wants another file just reconnects (cheap, and
                    // exactly how eMule clients pipeline multiple files).
                    // Use unique per-part coverage — cumulative `uploaded`
                    // counts re-requests after hash/AICH and would end the
                    // session early while the peer still needs bytes.
                    let unique_uploaded =
                        unique_served_bytes(&served_bytes_per_part, total_size);
                    if total_size > 0 && unique_uploaded >= total_size {
                        info!(
                            target: "ember::upload_diag",
                            "session_end {peer_addr} reason=file_complete \
                             uploaded={uploaded}B unique={unique_uploaded}B \
                             total={total_size}B \
                             session_age={}s iters={outer_loop_iterations} — \
                             dropping completed upload row",
                            session_open_at.elapsed().as_secs(),
                        );
                        if let Some(tid) = &transfer_id {
                            let _ = self
                                .upload_event_tx
                                .send(UploadEvent {
                                    transfer_id: tid.clone(),
                                    kind: UploadEventKind::Completed { full_file: true },
                                })
                                .await;
                        }
                        // Cleared so the shared teardown below does not emit a
                        // second terminal event for this transfer.
                        transfer_id = None;
                        break;
                    }

                    // Enforce eMule session limits.
                    // eMule CheckForTimeOver: don't rotate if nobody is waiting.
                    // eMule's condition is `!ForceNewClient()`
                    // (`UploadQueue.cpp:789`, `:798`), not "somebody is
                    // waiting". `ForceNewClient` (`:411-461`) is true only when
                    // the waiting list is non-empty *and* the bandwidth
                    // arithmetic says another slot can be opened — so when a
                    // slot is free eMule **adds** one rather than rotating, and
                    // the peer already downloading is left alone.
                    //
                    // Rotating on waiters alone meant that on an under-loaded
                    // node — one active slot, spare uplink, one waiter — a
                    // healthy transfer was interrupted with `OP_OUTOFPARTREQS`
                    // every 9.75 MB, forcing the peer to re-send
                    // `OP_STARTUPLOADREQ` and wait for a fresh
                    // `OP_ACCEPTUPLOADREQ` before data resumed. Ember was
                    // already treating the symptom: `forgive_requeue` below
                    // exists because these self-inflicted rotations were
                    // tripping our own leecher detector.
                    let queue_has_waiters = {
                        let q = self.upload_queue.lock().await;
                        let slot_holders = self.slot_holder_snapshot();
                        q.iter().any(|e| !slot_holders.contains(&e.identity))
                    };
                    let can_open_another_slot = self
                        .active_count
                        .load(std::sync::atomic::Ordering::Relaxed)
                        < self.compute_dynamic_slot_count();
                    // Note what this makes the real floor. `compute_dynamic_slot_count`
                    // never returns less than `ADMISSION_FLOOR_SLOTS` (4), so
                    // `can_open_another_slot` is unconditionally true below four
                    // active slots and the caps below cannot fire there no matter
                    // how deep the queue is. That is the intended polarity — with
                    // a slot available eMule adds one rather than rotating, and
                    // the waiter is served by `try_add_up_next_client` and the
                    // read-timeout promotion rather than by interrupting someone —
                    // but the reach is three slots against an arbitrarily deep
                    // queue, not the "one active slot, one waiter" case that
                    // motivated it.
                    let must_rotate_to_serve_waiter = queue_has_waiters && !can_open_another_slot;
                    // eMule CheckForTimeOver (UploadQueue.cpp:773) returns false
                    // for a friend slot: the friend holding it is never rotated
                    // out, neither by the per-session byte cap (SESSIONMAXTRANS)
                    // nor the max session time (SESSIONMAXTIME). Friend priority requires
                    // proof-of-possession on THIS session (merely claiming a
                    // friend's hash is not enough), matching the queue-insertion
                    // site. Without this exemption a friend's
                    // transfer was interrupted with OP_OUTOFPARTREQS every ~9.5 MB
                    // (re-queued, then immediately re-granted via their score, but
                    // with a needless stall) — eMule keeps the friend uploading
                    // continuously.
                    //
                    // eMule has one friend slot (`RemoveAllFriendSlots` before
                    // each grant), so only one friend at a time is exempt; any
                    // other friend rotates like everyone else.
                    let holds_friend_slot = slot_guard.is_active()
                        && live_secure_friend_member(
                            &self.friend_hashes,
                            peer_ember_hash,
                            secure_v2_authenticated,
                        )
                        .await
                        && friend_slot_claim.try_hold();
                    let session_expired = must_rotate_to_serve_waiter
                        && !holds_friend_slot
                        && (slot_payload >= SESSIONMAXTRANS
                            || session_start
                                .map(|t| t.elapsed().as_secs() >= SESSIONMAXTIME_SECS)
                                .unwrap_or(false));

                    // No score preemption. eMule ends a session by score only
                    // with `TransferFullChunks` off, and it defaults to on
                    // (`Preferences.cpp:2147`), so a holder keeps its slot until
                    // `SESSIONMAXTRANS` (`UploadQueue.cpp:773-805`): a part the
                    // peer can finish, hash and share, rather than a fragment.
                    // Ember also checked every 10 s whether a connected waiter
                    // outscored the holder twice over, and did so whether or not
                    // a slot was free — so a peer mid-chunk was cut off for a
                    // waiter that could simply have taken the empty slot.
                    if session_expired && slot_guard.is_active() {
                        let reason = "session limit";
                        // We are about to ask this peer to request again, so
                        // its re-request is ours, not evidence against it. The
                        // leecher detector counts any `OP_STARTUPLOADREQ` inside
                        // 590s as an infraction, and a well-behaved peer answers
                        // this rotation immediately — which is how honest
                        // downloaders were reaching a seven-day ban after about
                        // 19 MB of legitimate seeding.
                        if let Some(h) = current_file_hash {
                            let peer_v4 = match peer_addr.ip() {
                                std::net::IpAddr::V4(v4) => Some(v4),
                                std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped(),
                            };
                            if peer_v4.is_some() {
                                self.file_request_tracker.lock().await.forgive_requeue(
                                    QueueIdentity::from_peer(peer_user_hash, peer_addr),
                                    h,
                                );
                            }
                        }
                        let session_secs = session_start
                            .map(|t| t.elapsed().as_secs())
                            .unwrap_or(0);
                        info!(
                            target: "ember::upload_diag",
                            "session_end {peer_addr} reason={reason} uploaded={uploaded}B \
                             session_secs={session_secs} smoothed_bps={} \
                             sending OP_OUTOFPARTREQS",
                            rate_tracker.smoothed_rate(),
                        );
                        session_start = None;
                        write_packet_async(
                            &mut writer,
                            OP_EDONKEYHEADER,
                            OP_OUTOFPARTREQS,
                            &[],
                        )
                        .await?;

                        if let Some(tid) = &transfer_id {
                            // Terminal event for the rotated-out session. Use
                            // Completed only if we actually moved bytes; a slot
                            // that reached the time limit without sending any
                            // data emits Failed so the UI row is
                            // distinguishable from a real transfer.
                            // Statistics only count full-file serves as completed.
                            let kind = if uploaded > 0 {
                                upload_session_completed(
                                    unique_served_bytes(&served_bytes_per_part, total_size),
                                    total_size,
                                )
                            } else {
                                UploadEventKind::Failed {
                                    error: "Slot rotated before any data was sent".to_string(),
                                }
                            };
                            let _ = self.upload_event_tx.send(UploadEvent {
                                transfer_id: tid.clone(),
                                kind,
                            }).await;
                        }
                        transfer_id = None;

                        slot_guard.deactivate();
                        // The wait that won this slot is spent. Re-queued on the
                        // old join time, the peer outscores every waiter that
                        // joined after it and takes back the slot it just gave up.
                        queue_join_time = std::time::Instant::now();
                        queue_join_inherited = false;
                        // Reset the session byte counters, exactly as the
                        // cancel / end-of-download teardown below does. Left
                        // set, the outer idle gate (`slot_guard.is_active() ||
                        // uploaded > 0`) tripped 60 seconds later and closed
                        // the connection on a peer that was correctly waiting
                        // its next turn. That trigger exists to unpin a stale
                        // UI row, and `transfer_id` was just cleared, so there
                        // was no row left to unpin — it only cost the
                        // connection, and a firewalled peer could not be
                        // re-promoted until it dialled back in.
                        uploaded = 0;
                        slot_payload = 0;
                        friend_slot_claim.release();
                        uploaded_wire = 0;
                        served_bytes_per_part.clear();
                        sent_blocks.clear();
                        self.slot_rates.lock().remove(&peer_addr);
                        rate_tracker = SessionRateTracker::new();

                        // Re-add to upload queue so they can get another turn.
                        // `queued_identity` is only armed once we've confirmed a
                        // queue entry actually exists for this peer (`re_queued`
                        // below) — the periodic promotion poll uses a 1s timeout
                        // while `queued_identity.is_some()`, so arming it
                        // unconditionally here used to leave a peer stuck
                        // spinning that poll forever once the queue was full or
                        // their re-admission score lost the soft-hard-zone
                        // check: no queue entry existed for them, so the poll
                        // could never find and promote them, yet nothing ever
                        // told the peer to give up and reconnect later.
                        let re_queued = self
                            .requeue_after_slot(
                                &queue_identity,
                                peer_addr,
                                peer_user_hash,
                                &hello_caps,
                                peer_ember_hash,
                                secure_v2_authenticated,
                                current_file_hash,
                                queue_join_time,
                                credit_peer_ip,
                            )
                            .await;

                        if re_queued {
                            // Re-arm the promotion poller now that we've confirmed
                            // a queue entry exists to promote it from.
                            queued_identity = Some(queue_identity.clone());
                        } else {
                            debug!(
                                "Upload queue full on session-rotation re-admit, dropping {peer_addr}"
                            );
                            break;
                        }
                    }
                }

                (OP_EDONKEYHEADER, OP_CANCELTRANSFER) | (OP_EDONKEYHEADER, OP_END_OF_DOWNLOAD) => {
                    let cancel_kind = if opcode == OP_CANCELTRANSFER {
                        "peer_cancel"
                    } else {
                        "peer_end_of_download"
                    };
                    info!(
                        target: "ember::upload_diag",
                        "session_end {peer_addr} reason={cancel_kind} \
                         uploaded={uploaded}B last_part_req={}s \
                         session_age={}s iters={outer_loop_iterations}",
                        last_part_request.elapsed().as_secs(),
                        session_open_at.elapsed().as_secs(),
                    );
                    if let Some(tid) = &transfer_id {
                        // Mirror the connection-exit cleanup at the bottom of
                        // this function: only report a session as Completed
                        // when at least one byte actually went out. A peer
                        // that tears down a freshly-granted slot before we
                        // got a chance to serve anything (e.g. they saw an
                        // unexpected OP_QUEUERANKING echo and decided to
                        // bail, or their downloader's initial part_queue
                        // was empty so it went straight to
                        // OP_END_OF_DOWNLOAD) previously surfaced in the
                        // UI as "Complete, 586 MB transferred" because the
                        // front-end snaps `transferred` to `total_size` on
                        // every `transfer-complete`. Emit Failed instead so
                        // the zero-byte row is visibly distinguishable from
                        // a real upload.
                        let kind = if uploaded > 0 {
                            upload_session_completed(
                                unique_served_bytes(&served_bytes_per_part, total_size),
                                total_size,
                            )
                        } else {
                            UploadEventKind::Failed {
                                error: "Peer ended transfer before any data was sent".to_string(),
                            }
                        };
                        let _ = self.upload_event_tx.send(UploadEvent {
                            transfer_id: tid.clone(),
                            kind,
                        }).await;
                    }
                    slot_guard.deactivate();
                    // As on rotation: a later OP_STARTUPLOADREQ on this session
                    // queues from now, not from before the slot it just used.
                    queue_join_time = std::time::Instant::now();
                    queue_join_inherited = false;
                    transfer_id = None;
                    uploaded = 0;
                    slot_payload = 0;
                    friend_slot_claim.release();
                    uploaded_wire = 0;
                    served_bytes_per_part.clear();
                    sent_blocks.clear();
                    session_start = None;
                    self.slot_rates.lock().remove(&peer_addr);
                    rate_tracker = SessionRateTracker::new();
                    current_file_hash = None;
                    total_size = 0;
                }

                // Vanilla eDonkey/eMule "View Files" — works with any
                // ed2k-compatible client (eMule, aMule, MLDonkey, ...), not
                // just other instances of this app. Gated on a plain
                // Settings toggle rather than friendship/auth, matching
                // real eMule's "Show shared files to everybody" behavior.
                // When disabled we still answer — with an explicit denial
                // — rather than silently dropping the request, so the
                // asker's client shows "access denied" instead of hanging.
                (OP_EDONKEYHEADER, OP_ASKSHAREDFILES) => {
                    if self
                        .share_browsing_enabled
                        .load(std::sync::atomic::Ordering::Relaxed)
                    {
                        // One browse per connection per interval. The request is
                        // six bytes and needs no slot, queue position or
                        // identity, while the answer walks the entire index
                        // under its read lock and can reach 500 KiB — so an
                        // unthrottled loop was a bandwidth amplifier pointed at
                        // whatever address the connection came from, and held
                        // the index lock against the transfer paths that need
                        // it.
                        if last_browse.is_some_and(|t: std::time::Instant| {
                            t.elapsed() < MIN_BROWSE_INTERVAL
                        }) {
                            debug!("Ignoring repeat OP_ASKSHAREDFILES from {peer_addr}");
                            self.note_abusive_request(peer_addr.ip()).await;
                            continue;
                        }
                        last_browse = Some(std::time::Instant::now());
                        let resp = self
                            .build_shared_files_answer(hello_caps.supports_large_files)
                            .await;
                        // A full shared-file listing can reach ~500 KiB from a
                        // 6-byte request. `MIN_BROWSE_INTERVAL` bounds the rate
                        // per connection, but writing it unmetered still pushed
                        // those bytes outside the user's configured upload cap —
                        // across many connections, a meaningful share of it.
                        self.acquire_upload_bandwidth((6 + resp.len()) as u64)
                            .await?;
                        write_packet_async(
                            &mut writer,
                            OP_EDONKEYHEADER,
                            OP_ASKSHAREDFILESANSWER,
                            &resp,
                        )
                        .await?;
                        debug!("Answered OP_ASKSHAREDFILES from {peer_addr}");
                        self.note_shares_browsed(
                            peer_addr,
                            &hello_caps.peer_name,
                            &ul_client_software,
                            true,
                        );
                    } else {
                        write_packet_async(
                            &mut writer,
                            OP_EDONKEYHEADER,
                            OP_ASKSHAREDDENIEDANS,
                            &[],
                        )
                        .await?;
                        debug!("Denied OP_ASKSHAREDFILES from {peer_addr} (browsing disabled)");
                        self.note_shares_browsed(
                            peer_addr,
                            &hello_caps.peer_name,
                            &ul_client_software,
                            false,
                        );
                    }
                }

                // The directory browse, which is the one a stock eMule or aMule
                // actually sends — see `OP_ASKSHAREDDIRS` in `messages.rs` for
                // why the flat opcode above never reaches them. Same gate, same
                // throttle and the same polite denial, because it is the same
                // disclosure asked for in two packets instead of one.
                (OP_EDONKEYHEADER, OP_ASKSHAREDDIRS) => {
                    if self
                        .share_browsing_enabled
                        .load(std::sync::atomic::Ordering::Relaxed)
                    {
                        if last_browse.is_some_and(|t: std::time::Instant| {
                            t.elapsed() < MIN_BROWSE_INTERVAL
                        }) {
                            debug!("Ignoring repeat OP_ASKSHAREDDIRS from {peer_addr}");
                            self.note_abusive_request(peer_addr.ip()).await;
                            continue;
                        }
                        last_browse = Some(std::time::Instant::now());
                        let listing = self
                            .build_dir_browse_listing(hello_caps.supports_unicode)
                            .await;
                        let resp = listing.encode_dirs();
                        dir_browse = Some(listing);
                        dir_browse_answers_served = 0;
                        self.acquire_upload_bandwidth((6 + resp.len()) as u64)
                            .await?;
                        write_packet_async(
                            &mut writer,
                            OP_EDONKEYHEADER,
                            OP_ASKSHAREDDIRSANS,
                            &resp,
                        )
                        .await?;
                        debug!("Answered OP_ASKSHAREDDIRS from {peer_addr}");
                        self.note_shares_browsed(
                            peer_addr,
                            &hello_caps.peer_name,
                            &ul_client_software,
                            true,
                        );
                    } else {
                        write_packet_async(
                            &mut writer,
                            OP_EDONKEYHEADER,
                            OP_ASKSHAREDDENIEDANS,
                            &[],
                        )
                        .await?;
                        debug!("Denied OP_ASKSHAREDDIRS from {peer_addr} (browsing disabled)");
                        self.note_shares_browsed(
                            peer_addr,
                            &hello_caps.peer_name,
                            &ul_client_software,
                            false,
                        );
                    }
                }

                (OP_EDONKEYHEADER, OP_ASKSHAREDFILESDIR) => {
                    if !self
                        .share_browsing_enabled
                        .load(std::sync::atomic::Ordering::Relaxed)
                    {
                        write_packet_async(
                            &mut writer,
                            OP_EDONKEYHEADER,
                            OP_ASKSHAREDDENIEDANS,
                            &[],
                        )
                        .await?;
                        debug!(
                            "Denied OP_ASKSHAREDFILESDIR from {peer_addr} (browsing disabled)"
                        );
                        continue;
                    }
                    let Some(requested) = super::messages::read_ed2k_string(&payload) else {
                        debug!("Malformed OP_ASKSHAREDFILESDIR from {peer_addr}");
                        continue;
                    };
                    // Deliberately not charged to `last_browse`: the directory
                    // list the peer is working through is one browse, and it
                    // legitimately sends one of these per directory back to
                    // back. Counted instead, because nothing else bounds it —
                    // this arm is reachable without the `OP_ASKSHAREDDIRS` whose
                    // throttle it was assumed to inherit. Still metered against
                    // the upload cap. The list we advertise never exceeds the
                    // allowance, so only a peer asking past it is charged.
                    if dir_browse_answers_served >= MAX_DIR_BROWSE_ANSWERS_PER_SESSION {
                        debug!("Ignoring excess OP_ASKSHAREDFILESDIR from {peer_addr}");
                        self.note_abusive_request(peer_addr.ip()).await;
                        continue;
                    }
                    dir_browse_answers_served += 1;
                    if !dir_browse.as_ref().is_some_and(DirBrowseListing::is_fresh) {
                        dir_browse = Some(
                            self.build_dir_browse_listing(hello_caps.supports_unicode)
                                .await,
                        );
                    }
                    let files = dir_browse
                        .as_ref()
                        .map_or(&[][..], |listing| listing.files_in(&requested));
                    let resp = self.build_shared_files_dir_answer(
                        &requested,
                        files,
                        hello_caps.supports_large_files,
                    );
                    self.acquire_upload_bandwidth((6 + resp.len()) as u64)
                        .await?;
                    write_packet_async(
                        &mut writer,
                        OP_EDONKEYHEADER,
                        OP_ASKSHAREDFILESDIRANS,
                        &resp,
                    )
                    .await?;
                    debug!("Answered OP_ASKSHAREDFILESDIR({requested}) from {peer_addr}");
                }

                (OP_EDONKEYHEADER, OP_HASHSETREQ) if payload.len() >= 16 => {
                    let mut req_hash = [0u8; 16];
                    req_hash.copy_from_slice(&payload[..16]);
                    if let Some(file) = self.resolve_upload_file(&req_hash, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }).await {
                        let path = file.path.clone();
                        let file_name = file.name.clone();
                        let file_size = file.size;
                        let is_partial = file.is_partial;
                        let mut opened = file.opened;
                        // Complete files answer from known.met or the memo when
                        // we have it: this handler is otherwise a whole-file
                        // read for the price of a 22-byte packet, and every
                        // downloader of a share sends one.
                        let cache_key = hex::encode(req_hash);
                        let memoized = if is_partial {
                            None
                        } else if let Some(hashes) = stored_md4_hashset(
                            &self.known_records,
                            &req_hash,
                            file_size,
                            file_mtime_secs(&path).await,
                        ) {
                            Some(hashes)
                        } else {
                            self.part_hash_cache.lock().await.get(&cache_key)
                        };
                        let hashset_result = match memoized {
                            Some(hashes) => {
                                // A memo hit costs us no file read, so it spends
                                // no uncached-job budget — but the *answer*
                                // is still `16 + 2 + parts*16` bytes (~86 KB for
                                // a 50 GB share) for a 22-byte request, and
                                // nothing else bounded how often a peer could
                                // ask. See `MAX_HASH_ANSWERS_PER_SESSION`.
                                hash_answers_served += 1;
                                if hash_answers_served > MAX_HASH_ANSWERS_PER_SESSION {
                                    self.note_abusive_request(peer_addr.ip()).await;
                                }
                                Ok(Some(hashes))
                            }
                            None => {
                                // Partial files answer from `.part.met` without
                                // reading the file, so they are not what the
                                // budget meters — and charging them would spend
                                // it on work that can never populate the memo,
                                // then start counting an honest downloader's
                                // retries as abuse. The answer is as large as
                                // a memo hit's, though, and parsing `.part.met`
                                // is still work, so it counts as a memo hit
                                // does and holds a partial-job place while it
                                // runs.
                                let job = if is_partial {
                                    // Counted only once there is a place to answer
                                    // from: a refusal for want of one is ours.
                                    let Some(job) = self.part_met_job_permit(peer_addr, "OP_HASHSETREQ")
                                    else {
                                        continue;
                                    };
                                    hash_answers_served += 1;
                                    if hash_answers_served > MAX_HASH_ANSWERS_PER_SESSION {
                                        self.note_abusive_request(peer_addr.ip()).await;
                                    }
                                    Some(job)
                                } else {
                                    match self.admit_uncached_hash_job(peer_addr, "OP_HASHSETREQ").await {
                                        Some(job) => Some(job),
                                        None => continue,
                                    }
                                };
                                let computed = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<Vec<[u8; 16]>>> {
                                    let _job = job;
                                    if is_partial && file_size > 0 {
                                        let tracker = super::part_tracker::PartTracker::new(file_size, &path);
                                        let cached = tracker.part_hashes();
                                        if !cached.is_empty() {
                                            tracing::debug!("Using {} cached part hashes from tracker", cached.len());
                                            return Ok(Some(cached.to_vec()));
                                        }
                                        return Ok(None);
                                    }
                                    Ok(Some(compute_part_hashes(&mut opened)?))
                                })
                                .await?;
                                if let Ok(Some(ref hashes)) = computed {
                                    if !is_partial {
                                        self.part_hash_cache
                                            .lock()
                                            .await
                                            .insert(cache_key.clone(), hashes.clone());
                                    }
                                }
                                computed
                            }
                        };

                        match hashset_result {
                            Ok(Some(hashes)) => {
                                let hashes = wire_md4_hashset(hashes, file_size);
                                let Some(resp) =
                                    encode_legacy_hashset_response(&req_hash, &hashes)
                                else {
                                    warn!(
                                        "Refusing legacy HashSet for {}: {} hashes exceed u16 wire count",
                                        file_name,
                                        hashes.len()
                                    );
                                    continue;
                                };
                                // Charge the user's upload cap. A hashset answer
                                // is far larger than the request that triggered
                                // it, and writing it unmetered let this handler
                                // push bytes outside the configured limit.
                                self.acquire_upload_bandwidth((6 + resp.len()) as u64)
                                    .await?;
                                write_packet_async(
                                    &mut writer,
                                    OP_EDONKEYHEADER,
                                    OP_HASHSETANSWER,
                                    &resp,
                                )
                                .await?;
                            }
                            Ok(None) => {
                                debug!("Skipping legacy hashset response for partial file without cached hashes");
                            }
                            Err(e) => {
                                warn!("Failed to compute hashset: {e}");
                            }
                        }
                    }
                }

                (OP_EMULEPROT, OP_HASHSETREQUEST2) => {
                    let mut cursor = std::io::Cursor::new(&payload[..]);
                    if let Ok(file_ident) = FileIdentifier::read_identifier(&mut cursor) {
                        let options = byteorder::ReadBytesExt::read_u8(&mut cursor).unwrap_or(0);
                        if let Some(file) = self.resolve_upload_file(&file_ident.md4_hash, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }).await {
                            let local_ident = FileIdentifier {
                                md4_hash: file_ident.md4_hash,
                                file_size: Some(file.size),
                                aich_hash: parse_aich_root_hash(&file.aich_hash_hex),
                            };
                            if !local_ident.compare_relaxed(&file_ident) {
                                write_packet_async(
                                    &mut writer,
                                    OP_EDONKEYHEADER,
                                    OP_FILEREQANSNOFIL,
                                    &file_ident.md4_hash,
                                )
                                .await?;
                                continue;
                            }
                            let request_md4 = (options & 0x01) != 0;
                            let request_aich = (options & 0x02) != 0;
                            if request_md4 || request_aich {
                                let path = file.path.clone();
                                let file_name = file.name.clone();
                                let file_size = file.size;
                                let aich_root = local_ident.aich_hash;
                                let is_partial = file.is_partial;
                                let mut opened = file.opened;
                                // Same memo as `OP_HASHSETREQ` above: without
                                // it this re-reads the whole file per request.
                                let cache_key = hex::encode(file_ident.md4_hash);
                                let memoized_md4 = if is_partial || !request_md4 {
                                    None
                                } else if let Some(hashes) = stored_md4_hashset(
                                    &self.known_records,
                                    &file_ident.md4_hash,
                                    file_size,
                                    file_mtime_secs(&path).await,
                                ) {
                                    Some(hashes)
                                } else {
                                    self.part_hash_cache.lock().await.get(&cache_key)
                                };
                                let compute_md4 = request_md4 && memoized_md4.is_none();
                                // The AICH branch needs the same memo, and for the
                                // same reason: it reads the whole file and builds a
                                // SHA-1 tree over every 180 KiB block, on a request
                                // that needs no slot, no queue position and no
                                // identity, and the abuse tracker counts connections
                                // rather than packets. Uncached, one looped 20-byte
                                // packet pinned a core and the disk indefinitely.
                                // Shares `aich_cache` with `OP_AICHREQUEST` — that
                                // handler stores the same hash set, so warming
                                // either opcode now serves both.
                                let memoized_aich = if is_partial || !request_aich {
                                    None
                                } else {
                                    let cached = self.aich_cache.lock().await.get(&cache_key);
                                    match cached {
                                        Some(hs) => Some(hs),
                                        None => {
                                            let stored = stored_aich_set(aich_root, file_size).await;
                                            if let Some(hs) = &stored {
                                                self.aich_cache
                                                    .lock()
                                                    .await
                                                    .insert(cache_key.clone(), hs.clone());
                                            }
                                            stored
                                        }
                                    }
                                };
                                let compute_aich = request_aich && memoized_aich.is_none();
                                // Either branch below reads the whole file of a
                                // complete one that missed its memo; a partial
                                // file answers from `.part.met`, as in the legacy
                                // handler, holding a partial-job place but no
                                // budget.
                                let job = if !is_partial && (compute_md4 || compute_aich) {
                                    match self.admit_uncached_hash_job(peer_addr, "OP_HASHSETREQUEST2").await {
                                        Some(job) => Some(job),
                                        None => continue,
                                    }
                                } else if is_partial && compute_md4 {
                                    match self.part_met_job_permit(peer_addr, "OP_HASHSETREQUEST2") {
                                        Some(job) => Some(job),
                                        None => continue,
                                    }
                                } else {
                                    None
                                };
                                // A request answered entirely from the memos
                                // spends no budget (it reads no file), but the
                                // answer is still orders of magnitude larger
                                // than the request, so bound how often a peer
                                // may ask. See the legacy handler above.
                                // A partial file's answer comes from `.part.met`
                                // and is counted the same way, once it has the
                                // place to be answered from.
                                if is_partial || (!compute_md4 && !compute_aich) {
                                    hash_answers_served += 1;
                                    if hash_answers_served > MAX_HASH_ANSWERS_PER_SESSION {
                                        self.note_abusive_request(peer_addr.ip()).await;
                                    }
                                }
                                // A read failure (a range lock, a pulled drive, a
                                // truncated file) skips the answer, as the legacy
                                // and AICH handlers do, rather than ending the
                                // session and any slot it holds.
                                let hashed = tokio::task::spawn_blocking(move || {
                                    let _job = job;
                                    let md4 = if compute_md4 {
                                        if is_partial {
                                            let tracker = super::part_tracker::PartTracker::new(file_size, &path);
                                            let cached = tracker.part_hashes();
                                            if cached.is_empty() {
                                                None
                                            } else {
                                                Some(cached.to_vec())
                                            }
                                        } else {
                                            Some(compute_part_hashes(&mut opened)?)
                                        }
                                    } else {
                                        None
                                    };
                                    let aich = if compute_aich {
                                        if is_partial {
                                            None
                                        } else {
                                            Some(crate::network::ed2k::aich::AICHRecoveryHashSet::build_from_open_file(
                                                &mut opened,
                                            )?)
                                        }
                                    } else {
                                        None
                                    };
                                    Ok::<_, anyhow::Error>((md4, aich))
                                }).await?;
                                let (computed_md4, computed_aich) = match hashed {
                                    Ok(pair) => pair,
                                    Err(e) => {
                                        warn!("Failed to compute HashSet2 for {file_name}: {e}");
                                        continue;
                                    }
                                };
                                if let Some(ref hashes) = computed_md4 {
                                    if !is_partial {
                                        self.part_hash_cache
                                            .lock()
                                            .await
                                            .insert(cache_key.clone(), hashes.clone());
                                    }
                                }
                                if let Some(ref hs) = computed_aich {
                                    if !is_partial {
                                        self.aich_cache
                                            .lock()
                                            .await
                                            .insert(cache_key.clone(), hs.clone());
                                    }
                                }
                                let md4_hashes = memoized_md4
                                    .or(computed_md4)
                                    .map(|hashes| wire_md4_hashset(hashes, file_size));
                                let aich_hashes = memoized_aich
                                    .or(computed_aich)
                                    .map(|hs| hs.part_hashes());

                                let md4_section = md4_hashes
                                    .as_ref()
                                    .filter(|h| !h.is_empty());
                                let aich_section = match (aich_root, aich_hashes.as_ref()) {
                                    (Some(root), Some(hashes)) if !hashes.is_empty() => {
                                        Some((root, hashes))
                                    }
                                    _ => None,
                                };
                                let Some(resp) = encode_hashset2_response(
                                    &local_ident,
                                    md4_section.map(Vec::as_slice),
                                    aich_section.map(|(root, hashes)| (root, hashes.as_slice())),
                                ) else {
                                    warn!(
                                        "Refusing HashSet2 for {}: a requested hash section exceeds u16 wire count",
                                        file_name
                                    );
                                    continue;
                                };
                                // Same accounting as the legacy answer above.
                                self.acquire_upload_bandwidth((6 + resp.len()) as u64)
                                    .await?;
                                write_packet_async(
                                    &mut writer,
                                    OP_EMULEPROT,
                                    OP_HASHSETANSWER2,
                                    &resp,
                                )
                                .await?;
                            }
                        }
                    }
                }

                (OP_EMULEPROT, OP_MULTIPACKET)
                | (OP_EMULEPROT, OP_MULTIPACKET_EXT)
                | (OP_EMULEPROT, OP_MULTIPACKET_EXT2) => {
                    match parse_multipacket(
                        &payload,
                        opcode,
                        hello_caps.extended_requests_ver,
                    ) {
                        Ok(mpreq) => {
                            let hash_hex = hex::encode(mpreq.file_hash);
                            if let Some(file) = self.resolve_upload_file(&mpreq.file_hash, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }).await {
                            let local_ident = FileIdentifier {
                                md4_hash: mpreq.file_hash,
                                file_size: Some(file.size),
                                aich_hash: parse_aich_root_hash(&file.aich_hash_hex),
                            };
                            if let Some(ref req_ident) = mpreq.file_identifier {
                                if !local_ident.compare_relaxed(req_ident) {
                                    debug!("MultiPacket EXT2 identifier mismatch for {hash_hex}, sending FNF");
                                    write_packet_async(
                                        &mut writer,
                                        OP_EDONKEYHEADER,
                                        OP_FILEREQANSNOFIL,
                                        &mpreq.file_hash,
                                    )
                                    .await?;
                                    self.note_unservable_file_request(peer_addr.ip(), PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }, mpreq.file_hash).await;
                                    continue;
                                }
                            } else if let Some(req_size) = mpreq.file_size {
                                if req_size != 0 && req_size != file.size {
                                    debug!("MultiPacket size mismatch for {hash_hex}, sending FNF");
                                    write_packet_async(
                                        &mut writer,
                                        OP_EDONKEYHEADER,
                                        OP_FILEREQANSNOFIL,
                                        &mpreq.file_hash,
                                    )
                                    .await?;
                                    self.note_unservable_file_request(peer_addr.ip(), PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }, mpreq.file_hash).await;
                                    continue;
                                }
                                }
                            // Mid-slot file switch (see OP_SETREQFILEID): if this
                            // MultiPacket targets a different file than the one we're
                            // actively serving, finalize the old UI row so the new
                            // file's bytes aren't reported under the stale transfer.
                            if let Some(prev) = current_file_hash {
                                if prev != mpreq.file_hash {
                                    if let Some(tid) = transfer_id.take() {
                                        let kind = if uploaded > 0 {
                                            upload_session_completed(
                                                unique_served_bytes(&served_bytes_per_part, total_size),
                                                total_size,
                                            )
                                        } else {
                                            UploadEventKind::Failed {
                                                error: "Peer switched files before any data was sent".to_string(),
                                            }
                                        };
                                        let _ = self.upload_event_tx.send(UploadEvent {
                                            transfer_id: tid,
                                            kind,
                                        }).await;
                                    }
                                    uploaded = 0;
                                    uploaded_wire = 0;
                                    served_bytes_per_part.clear();
                                    sent_blocks.clear();
                                    cached_part_tracker = None;
                                }
                            }
                            current_file_hash = Some(mpreq.file_hash);
                            total_size = file.size;
                            self.sync_queue_file_hash(
                                &queue_identity,
                                mpreq.file_hash,
                                peer_addr,
                                hello_caps.tcp_port,
                            )
                            .await;

                                // eMule ProcessExtendedInfo over MultiPacket: the
                                // OP_REQUESTFILENAME sub-block carries the peer's
                                // advertised part status. `parse_multipacket`
                                // captured the raw bitmap; decode it for the dark
                                // "peer already has" shading.
                                if let Some((advertised, ref bitmap)) = mpreq.req_part_status {
                                    if let Some(hex) =
                                        peer_part_status_hex(advertised, bitmap, file.size)
                                    {
                                        peer_part_status = Some((mpreq.file_hash, hex));
                                    }
                                }

                                let partial_bitmap = if file.is_partial && file.size > 0 {
                                    let tracker = refresh_part_tracker(
                                        &mut cached_part_tracker,
                                        &file.path,
                                        file.size,
                                        PART_TRACKER_REFRESH,
                                    )
                                    .await;
                                    // Advertise only parts we will actually serve
                                    // (complete AND MD4-verified). Using bare
                                    // `completed_parts()` here advertised unverified
                                    // parts that the serve gate then rejected,
                                    // freezing partial-file seeds over MultiPacket.
                                    Some(tracker.map(|t| t.serveable_parts()).unwrap_or_default())
                                } else {
                                    None
                                };

                                let Some(answer) = build_multipacket_answer(
                                    &mpreq.file_hash,
                                    &Self::name_for_peer(&file.name, hello_caps.supports_unicode),
                                    file.size,
                                    !file.is_partial,
                                    partial_bitmap.as_deref(),
                                    parse_aich_root_hash(&file.aich_hash_hex),
                                    mpreq.is_ext2,
                                    &mpreq.sub_opcodes,
                                ) else {
                                    debug!(
                                        "Refusing MultiPacket response for {hash_hex}: file exceeds standard ED2K wire part-count limit"
                                    );
                                    write_packet_async(
                                        &mut writer,
                                        OP_EDONKEYHEADER,
                                        OP_FILEREQANSNOFIL,
                                        &mpreq.file_hash,
                                    )
                                    .await?;
                                    continue;
                                };

                                let resp_opcode = if mpreq.is_ext2 {
                                    OP_MULTIPACKETANSWER_EXT2
                                } else {
                                    OP_MULTIPACKETANSWER
                                };
                                self.bandwidth_limiter.charge_upload((6 + answer.len()) as u64);
                                write_packet_async(
                                    &mut writer,
                                    OP_EMULEPROT,
                                    resp_opcode,
                                    &answer,
                                )
                                .await?;
                                let _ = self
                                    .send_comment_info(
                                        &mut writer,
                                        &mpreq.file_hash,
                                        &hello_caps,
                                        &mut comment_sent_for,
                                    )
                                    .await;
                                self.record_share_request_once(
                                    &mpreq.file_hash,
                                    &mut recorded_share_request,
                                )
                                .await;
                                debug!("Sent MultiPacketAnswer for {hash_hex} to {peer_addr}");

                                for sub in &mpreq.sub_opcodes {
                                    let kind = match sub {
                                        MultiPacketSubReq::RequestSources
                                            if hello_caps.source_exchange_ver > 1 =>
                                        {
                                            SxAnswerKind::V1(hello_caps.source_exchange_ver)
                                        }
                                        MultiPacketSubReq::RequestSources2 { version, .. } => {
                                            SxAnswerKind::V2(*version)
                                        }
                                        _ => continue,
                                    };
                                    let peer = PeerFileAccess {
                                        ember_hash: peer_ember_hash,
                                        secure_v2_authenticated,
                                    };
                                    if !self.may_answer_source_exchange(&mpreq.file_hash, peer).await {
                                        continue;
                                    }
                                    if let Some((answer_op, resp)) = self
                                        .source_exchange_answer(
                                            &queue_identity,
                                            &mpreq.file_hash,
                                            peer_addr.ip(),
                                            kind,
                                        )
                                        .await
                                    {
                                        self.bandwidth_limiter.charge_upload((6 + resp.len()) as u64);
                                        write_packet_async(&mut writer, OP_EMULEPROT, answer_op, &resp)
                                            .await?;
                                        self.sx_overhead.record_upload((6 + resp.len()) as u64);
                                    }
                                }
                            } else {
                                write_packet_async(
                                    &mut writer,
                                    OP_EDONKEYHEADER,
                                    OP_FILEREQANSNOFIL,
                                    &mpreq.file_hash,
                                )
                                .await?;
                                self.note_unservable_file_request(peer_addr.ip(), PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }, mpreq.file_hash).await;
                            }
                        }
                        Err(e) => {
                            debug!("Failed to parse MultiPacket from {peer_addr}: {e}");
                        }
                    }
                }

                (OP_EMULEPROT, OP_REQUESTSOURCES) => {
                    // Inbound peer-to-peer Source Exchange request: count
                    // the wire bytes (6-byte ed2k header + payload) so the
                    // Statistics page sees real SX activity, not just the
                    // server-side source asking that the original SX
                    // overhead category covered. The obfuscation layer
                    // adds a few bytes when enabled; the unobfuscated
                    // size is a reasonable lower bound.
                    self.sx_overhead.record_download((6 + payload.len()) as u64);
                    // SX v1: Hash(16), answered with OP_ANSWERSOURCES (legacy v1
                    // format). eMule answers it only for SX1 version 2 and up.
                    if payload.len() >= 16 && hello_caps.source_exchange_ver > 1 {
                        let mut hash = [0u8; 16];
                        hash.copy_from_slice(&payload[..16]);
                        let peer = PeerFileAccess {
                            ember_hash: peer_ember_hash,
                            secure_v2_authenticated,
                        };
                        if !self.may_answer_source_exchange(&hash, peer).await {
                            self.note_unservable_file_request(peer_addr.ip(), peer, hash).await;
                            continue;
                        }
                        if let Some((answer_op, resp)) = self
                            .source_exchange_answer(
                                &queue_identity,
                                &hash,
                                peer_addr.ip(),
                                SxAnswerKind::V1(hello_caps.source_exchange_ver),
                            )
                            .await
                        {
                            self.bandwidth_limiter.charge_upload((6 + resp.len()) as u64);
                            write_packet_async(&mut writer, OP_EMULEPROT, answer_op, &resp).await?;
                            self.sx_overhead.record_upload((6 + resp.len()) as u64);
                        }
                    }
                }

                (OP_EMULEPROT, OP_REQUESTSOURCES2) => {
                    self.sx_overhead.record_download((6 + payload.len()) as u64);
                    // SX v2+: format is Version(1) + Options(2) + Hash(16) = 19 bytes
                    if payload.len() >= 19 {
                        let requested_version = payload[0];
                        let mut hash = [0u8; 16];
                        hash.copy_from_slice(&payload[3..19]);
                        let peer = PeerFileAccess {
                            ember_hash: peer_ember_hash,
                            secure_v2_authenticated,
                        };
                        if !self.may_answer_source_exchange(&hash, peer).await {
                            self.note_unservable_file_request(peer_addr.ip(), peer, hash).await;
                            continue;
                        }
                        if let Some((answer_op, resp)) = self
                            .source_exchange_answer(
                                &queue_identity,
                                &hash,
                                peer_addr.ip(),
                                SxAnswerKind::V2(requested_version),
                            )
                            .await
                        {
                            self.bandwidth_limiter.charge_upload((6 + resp.len()) as u64);
                            write_packet_async(&mut writer, OP_EMULEPROT, answer_op, &resp).await?;
                            self.sx_overhead.record_upload((6 + resp.len()) as u64);
                        }
                    }
                }

                (OP_EMULEPROT, OP_FWCHECKUDPREQ) if payload.len() >= 8 => {
                    let internal_udp_port = u16::from_le_bytes([payload[0], payload[1]]);
                    let external_udp_port = u16::from_le_bytes([payload[2], payload[3]]);
                    let receiver_udp_key = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    if let std::net::IpAddr::V4(peer_ip) = peer_addr.ip() {
                        let _ = self.udp_fw_check_tx.send(UdpFirewallCheckRequest {
                            peer_ip,
                            internal_udp_port,
                            external_udp_port,
                            receiver_udp_key,
                        }).await;
                    }
                }

                (OP_EMULEPROT, OP_AICHREQUEST) => {
                    if payload.len() >= 18 {
                        let mut req_hash = [0u8; 16];
                        req_hash.copy_from_slice(&payload[..16]);
                        let part_idx = u16::from_le_bytes([payload[16], payload[17]]) as usize;
                        let requested_root = if payload.len() >= 38 {
                            let mut root = [0u8; 20];
                            root.copy_from_slice(&payload[18..38]);
                            Some(root)
                        } else {
                            None
                        };

                        let hash_hex = hex::encode(req_hash);
                        if let Some(file) = self.resolve_upload_file(&req_hash, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }).await {
                            let cached = {
                                let mut cache = self.aich_cache.lock().await;
                                cache.get(&hash_hex)
                            };
                            let stored = if cached.is_none() && !file.is_partial {
                                stored_aich_set(parse_aich_root_hash(&file.aich_hash_hex), file.size)
                                    .await
                            } else {
                                None
                            };
                            let aich_result = if let Some(hs) = cached {
                                Ok(hs)
                            } else if file.is_partial {
                                Err(anyhow::anyhow!("AICH unavailable for partial file"))
                            } else if let Some(hs) = stored {
                                // A disk read of the stored leaves, not a hash of
                                // the file, so it spends none of the budget.
                                self.aich_cache.lock().await.insert(hash_hex.clone(), hs.clone());
                                Ok(hs)
                            } else {
                                let Some(job) =
                                    self.admit_uncached_hash_job(peer_addr, "OP_AICHREQUEST").await
                                else {
                                    continue;
                                };
                                // Hash the already-pinned upload handle. Reopening
                                // by path would allow a post-resolve symlink swap
                                // to poison the AICH cache under this MD4 key.
                                let mut opened = file.opened;
                                let res = tokio::task::spawn_blocking(move || {
                                    let _job = job;
                                    crate::network::ed2k::aich::AICHRecoveryHashSet::build_from_open_file(
                                        &mut opened,
                                    )
                                })
                                .await?;
                                if let Ok(ref hs) = res {
                                    let mut cache = self.aich_cache.lock().await;
                                    cache.insert(hash_hex.clone(), hs.clone());
                                }
                                res
                            };

                            match aich_result {
                                Ok(hs) => {
                                    if let Some(requested_root) = requested_root {
                                        if hs.root_hash != requested_root {
                                            debug!(
                                                "Refusing AICH request for {}: requested root {} does not match local {}",
                                                hash_hex,
                                                hex::encode(requested_root),
                                                hex::encode(hs.root_hash)
                                            );
                                            write_packet_async(
                                                &mut writer,
                                                OP_EMULEPROT,
                                                OP_AICHANSWER,
                                                &req_hash,
                                            )
                                            .await?;
                                            continue;
                                        }
                                    }
                                    // Create recovery data for the requested part
                                    // (PARTSIZE is constant 9.28MB).
                                    //
                                    // Off the async runtime: this walks every leaf
                                    // hash in the file through the Merkle tree, and
                                    // ran inline on this task while every
                                    // neighbouring whole-file hash path uses
                                    // `spawn_blocking`. A peer that warmed
                                    // `aich_cache` with one request could then loop
                                    // 20-byte `OP_AICHREQUEST` packets, and because
                                    // the memo-hit branch above spends no
                                    // uncached-job budget, each one pinned a
                                    // Tokio worker for the rebuild — starving
                                    // downloads, KAD and the accept loop, three
                                    // connections at a time per IP. The packet-level
                                    // abuse charge below is what eventually stops
                                    // the loop; this keeps it off the reactor
                                    // meanwhile. The charge is gated on the
                                    // per-session allowance so honest
                                    // multi-part recovery — one request per
                                    // part being repaired — is never penalised.
                                    hash_answers_served += 1;
                                    if hash_answers_served > MAX_HASH_ANSWERS_PER_SESSION {
                                        self.note_abusive_request(peer_addr.ip()).await;
                                    }
                                    let recovery_hs = hs.clone();
                                    let recovery_data = tokio::task::spawn_blocking(move || {
                                        recovery_hs
                                            .create_part_recovery_data(part_idx, PARTSIZE as usize)
                                    })
                                    .await
                                    .unwrap_or_default();

                                    let mut resp = Vec::with_capacity(16 + 2 + 20 + recovery_data.len());
                                    resp.extend_from_slice(&req_hash);
                                    resp.extend_from_slice(&(part_idx as u16).to_le_bytes());
                                    resp.extend_from_slice(&hs.root_hash);
                                    resp.extend_from_slice(&recovery_data);

                                    // Recovery data is ~180 KiB of tree hashes
                                    // for a 20-byte request; meter it like any
                                    // other upload.
                                    self.acquire_upload_bandwidth((6 + resp.len()) as u64)
                                        .await?;
                                    write_packet_async(
                                        &mut writer,
                                        OP_EMULEPROT,
                                        OP_AICHANSWER,
                                        &resp,
                                    )
                                    .await?;
                                }
                                Err(e) => {
                                    warn!("Failed to build AICH for request: {e}");
                                    write_packet_async(
                                        &mut writer,
                                        OP_EMULEPROT,
                                        OP_AICHANSWER,
                                        &req_hash,
                                    )
                                    .await?;
                                }
                            }
                        } else {
                            // eMule always answers, with the bare file hash
                            // when it has no recovery data
                            // (DownloadClient.cpp:2133-2137); silence leaves the
                            // asker's recovery of that part pending until it
                            // disconnects.
                            write_packet_async(&mut writer, OP_EMULEPROT, OP_AICHANSWER, &req_hash)
                                .await?;
                        }
                    }
                }

                (OP_EMULEPROT, OP_AICHFILEHASHREQ) if payload.len() >= 16 => {
                    let mut req_hash = [0u8; 16];
                    req_hash.copy_from_slice(&payload[..16]);
                    if let Some(file) = self.resolve_upload_file(&req_hash, PeerFileAccess { ember_hash: peer_ember_hash, secure_v2_authenticated }).await {
                        if let Some(aich_hash) = parse_aich_root_hash(&file.aich_hash_hex) {
                            let mut resp = Vec::with_capacity(16 + 20);
                            resp.extend_from_slice(&req_hash);
                            resp.extend_from_slice(&aich_hash);
                            write_packet_async(
                                &mut writer,
                                OP_EMULEPROT,
                                OP_AICHFILEHASHANS,
                                &resp,
                            )
                            .await?;
                        }
                    }
                }

                // eMule Public IP exchange: respond with the peer's IP
                (OP_EMULEPROT, OP_PUBLICIP_REQ) => {
                    write_packet_async(
                        &mut writer,
                        OP_EMULEPROT,
                        OP_PUBLICIP_ANSWER,
                        &public_ip_answer(peer_addr.ip()),
                    ).await?;
                    debug!("Sent OP_PUBLICIP_ANSWER ({}) to {peer_addr}", peer_addr.ip());
                }

                // Late OP_EMULEINFO: the inbound handshake only waits for the
                // *next* packet after Hello. Modern eMule often sends
                // OP_SECIDENTSTATE first (fast path), so ET_MOD_VERSION lands
                // here. Re-merge caps and re-run the anti-leech haystack so
                // VeryCD / easyMule are still caught if they skipped Hello's
                // CT_MODVERSION tag.
                (OP_EMULEPROT, OP_EMULEINFO) | (OP_EMULEPROT, OP_EMULEINFOANSWER) => {
                    merge_caps(&mut hello_caps, parse_emule_info(&payload));
                    ul_client_software = client_software_from_caps(&hello_caps);
                    if opcode == OP_EMULEINFO {
                        let emule_payload = build_emule_info(
                            self.advertised_udp_port(),
                            self.obfuscation_enabled
                                .load(std::sync::atomic::Ordering::Relaxed),
                            Some(&self.ember_hash),
                            None,
                        );
                        let _ = write_packet_async(
                            &mut writer,
                            OP_EMULEPROT,
                            OP_EMULEINFOANSWER,
                            &emule_payload,
                        )
                        .await;
                    }
                    let leech_haystack = crate::security::antileech::match_haystack(
                        &ul_client_software,
                        &hello_caps.mod_version,
                    );
                    let leech_match = self.antileech.read().check(&leech_haystack);
                    if let Some(m) = leech_match {
                        info!(
                            "AntiLeech: rejecting upload session with {peer_addr} after EmuleInfo — \
                             client software {ul_client_software:?} mod {:?} matched pattern {:?}",
                            hello_caps.mod_version,
                            m.pattern,
                        );
                        // Refused in silence, as above.
                        remove_refused_queue_row(
                            &mut *self.upload_queue.lock().await,
                            &queue_identity,
                            peer_addr,
                            hello_caps.tcp_port,
                            proven_session_ember_pubkey(secure_v2_authenticated, &hello_caps),
                        );
                        break;
                    }
                }

                // eMule Buddy keepalive: respond to ping with pong
                (OP_EMULEPROT, OP_BUDDYPING) => {
                    write_packet_async(&mut writer, OP_EMULEPROT, OP_BUDDYPONG, &[]).await?;
                    debug!("Received OP_BUDDYPING, sent pong to {peer_addr}");
                }

                (OP_EMULEPROT, OP_BUDDYPONG) => {
                    debug!("Received OP_BUDDYPONG from {peer_addr}");
                }

                // Authoritative Ember peer detection from the uploader side.
                // Mirrors the downloader path in `multi_source.rs` — a
                // peer that sends a parseable `OP_EMBER_HELLO` /
                // `OP_EMBER_HELLOANSWER` is, by construction, an Ember
                // client (vanilla eMule never emits these opcodes; they
                // sit in our private 0xF8/0xF9 range). We learn their
                // mod_version, ember_hash, and (optionally) ember_pubkey
                // here — all the fields we used to harvest from the
                // public Hello / EmuleInfo before the anti-leecher fix.
                // If the peer beat us to it, also send our HELLOANSWER
                // back so they learn our identity in the same round trip.
                (OP_EMULEPROT, OP_EMBER_HELLO) | (OP_EMULEPROT, OP_EMBER_HELLOANSWER) => {
                    if let Some(ident) = parse_ember_hello(&payload) {
                        // Identity lock: the peer's first claimed
                        // `(ember_pubkey, ember_hash)` pair is fixed for
                        // this TCP session. If they try to swap identity
                        // in a follow-up Ember-Hello (the pubkey or hash
                        // differs), refuse the change and log it. Without
                        // this, a peer whose secure-v2 handshake proved
                        // its own key could re-issue an Ember-Hello
                        // carrying a victim's (pubkey, hash) and have
                        // credit accounting / queue scoring attribute
                        // uploads to the victim, and a plain socket could
                        // cycle candidate hashes through repeated HELLOs.
                        // Mod_version/nickname keep updating because
                        // they're cosmetic.
                        let identity_changed = ember_hello_identity_changed(
                            hello_caps.ember_hash,
                            hello_caps.ember_pubkey,
                            ident.ember_hash,
                            ident.ed25519_pubkey,
                        );
                        if identity_changed {
                            tracing::warn!(
                                "Ember identity-swap rejected from {peer_addr}: ignoring re-keyed OP_EMBER_HELLO (secure_v2={secure_v2_authenticated}, old_hash={:?}, new_hash={})",
                                hello_caps.ember_hash.as_ref().map(hex::encode),
                                hex::encode(ident.ember_hash),
                            );
                        }
                        hello_caps.is_ember = true;
                        if let Some(session) = &peer_session {
                            session.mark_ember();
                        }
                        if !ident.mod_version.is_empty() {
                            hello_caps.mod_version = ident.mod_version.clone();
                        }
                        if !ident.nickname.is_empty() {
                            hello_caps.peer_name = ident.nickname.clone();
                            ul_peer_name = ident.nickname.clone();
                        }
                        if ident.ember_hash != [0u8; 16] && !identity_changed {
                            hello_caps.ember_hash = Some(ident.ember_hash);
                            peer_ember_hash = Some(ident.ember_hash);
                        }
                        if let Some(pk) = ident.ed25519_pubkey {
                            if !identity_changed {
                                hello_caps.ember_pubkey = Some(pk);
                            }
                        }
                        if !identity_changed {
                            hello_caps.ember_features = ident.features;
                        }
                        ul_client_software = client_software_from_caps(&hello_caps);
                        if peer_user_hash != [0u8; 16] {
                            self.credit_manager.write().await.note_client_identity(
                                peer_user_hash,
                                Some(peer_addr.ip()),
                                &hello_caps.peer_name,
                                &ul_client_software,
                            );
                        }
                        info!(
                            "Peer {peer_addr} identified as Ember via OP_EMBER_HELLO (mod='{}', nick='{}')",
                            ident.mod_version, ident.nickname,
                        );
                        if opcode == OP_EMBER_HELLO && !ul_sent_ember_hello {
                            // See above for why we advertise our pubkey here.
                            let nickname = self.nickname_snapshot().await;
                            let payload = build_ember_hello(&self.ember_hash, &nickname, Some(&self.ed25519_public_key));
                            let _ = write_packet_async(&mut writer, OP_EMULEPROT, OP_EMBER_HELLOANSWER, &payload).await;
                            ul_sent_ember_hello = true;
                        }
                        // Ask it to prove the key it advertised, once per
                        // session; only an Ember peer gets here.
                        if peer_ember_hash.is_some() && peer_user_hash != [0u8; 16] {
                            if let Some(challenge) = key_link.challenge_payload(hello_caps.is_ember) {
                                let _ = write_packet_async(
                                    &mut writer,
                                    OP_EMULEPROT,
                                    super::messages::OP_EMBER_EXT,
                                    &challenge,
                                )
                                .await;
                            }
                        }

                        // Offline identity-binding verification.
                        // Attackers who don't have the victim's pubkey
                        // fail this check; attackers who do (e.g. via
                        // passive wire-sniffing) still get caught when
                        // the user accepts the request and the friend
                        // session's secure-v2 handshake has to prove the
                        // key.
                        if !ember_hash_binding_verified {
                            if let (Some(ref peer_pk), Some(ref peer_eh)) = (hello_caps.ember_pubkey, hello_caps.ember_hash) {
                                if crate::network::ember::crypto::verify_ember_hash_binding(peer_pk, peer_eh) {
                                    ember_hash_binding_verified = true;
                                    session_bound_ember = Some(*peer_eh);
                                    info!("Ember binding: peer {peer_addr} pubkey matches advertised hash");
                                    if peer_user_hash != [0u8; 16] {
                                        let mut cm = self.credit_manager.write().await;
                                        cm.note_bound_ember_hash(
                                            peer_user_hash,
                                            *peer_eh,
                                            CreditManager::ident_ip_of(peer_addr),
                                        );
                                        if secident_verified_here {
                                            cm.note_session_bound_ember(peer_user_hash, *peer_eh);
                                        }
                                    }
                                    // Unlock mesh + first EPX once HELLO
                                    // binding succeeds (friend privileges
                                    // remain on secure_v2 / PoP).
                                    if hello_caps.is_ember && !mesh_discovered_emitted {
                                        if let std::net::IpAddr::V4(v4) = peer_addr.ip() {
                                            if hello_caps.tcp_port > 0
                                                && !crate::security::is_bogus_v4(v4)
                                            {
                                                let _ = self
                                                    .upload_event_tx
                                                    .send(UploadEvent {
                                                        transfer_id: String::new(),
                                                        kind: UploadEventKind::EmberPeerDiscovered {
                                                            ip: v4,
                                                            tcp_port: hello_caps.tcp_port,
                                                            udp_port: hello_caps.udp_port,
                                                        },
                                                    })
                                                    .await;
                                                mesh_discovered_emitted = true;
                                            }
                                        }
                                    }
                                    if hello_caps.is_ember && !epx_sent_after_binding {
                                        let epx_data = self.ember_payload.read().await.clone();
                                        if !epx_data.is_empty() {
                                            let gen = self
                                                .ember_payload_generation
                                                .load(std::sync::atomic::Ordering::Relaxed);
                                            info!(
                                                "Sending EPX to bound Ember peer {peer_addr} ({} bytes, gen {gen})",
                                                epx_data.len()
                                            );
                                            self.bandwidth_limiter.charge_upload((6 + epx_data.len()) as u64);
                                            if write_packet_async(
                                                    &mut writer,
                                                    OP_EMULEPROT,
                                                    OP_EMBER_SOURCEEXCHANGE,
                                                    &epx_data,
                                                )
                                                .await
                                                .is_ok()
                                            {
                                                last_epx_generation = gen;
                                                last_epx_resend = std::time::Instant::now();
                                                epx_sent_after_binding = true;
                                                self.epx_overhead
                                                    .record_upload((6 + epx_data.len()) as u64);
                                            }
                                        } else {
                                            epx_sent_after_binding = true;
                                            info!("EPX payload empty, skipping EPX send to {peer_addr}");
                                        }
                                    }
                                } else {
                                    tracing::warn!(
                                        "Ember binding: peer {peer_addr} advertised pubkey does not BLAKE3-bind to ember_hash={} (possible spoof)",
                                        hex::encode(peer_eh)
                                    );
                                }
                            }
                        }

                        // Classic Ember file sockets learn identity here,
                        // after `Started` may already have been emitted
                        // (AddUpNextClient push-grant). Patch the upload
                        // row so the UI's Add Friend action can use the
                        // Ember hash rather than the eD2K user hash.
                        if !identity_emitted {
                            if let (Some(tid), Some(eh)) =
                                (transfer_id.as_ref(), peer_ember_hash)
                            {
                                let _ = self
                                    .upload_event_tx
                                    .send(UploadEvent {
                                        transfer_id: tid.clone(),
                                        kind: UploadEventKind::Identity {
                                            ember_hash: Some(hex::encode(eh)),
                                            client_software: ul_client_software.clone(),
                                            peer_name: ul_peer_name.clone(),
                                        },
                                    })
                                    .await;
                                identity_emitted = true;
                            }
                        }

                        // Friend membership is never evaluated from a HELLO
                        // claim on a plain session (see the `is_friend` seed).
                        // Secure v2 sessions pin `peer_ember_hash` to the
                        // Noise identity, so this only catches a request the
                        // session-open send could not deliver.
                        if secure_v2_authenticated && !is_friend {
                            if let Some(eh) = peer_ember_hash {
                                if self.friend_hashes.read().await.contains(&eh) {
                                    is_friend = true;
                                    is_ember_friend = is_friend && hello_caps.is_ember;
                                }
                            }
                        }
                        if secure_v2_authenticated
                            && is_friend
                            && hello_caps.is_ember
                            && !friend_request_sent
                        {
                            info!(
                                "Sending friend request to Ember peer {peer_addr}"
                            );
                            let nickname = self.nickname_snapshot().await;
                            if write_packet_async(
                                &mut writer,
                                OP_EMULEPROT,
                                OP_EMBER_FRIEND_REQ,
                                super::friend_connect::friend_request_payload(&nickname),
                            )
                            .await
                            .is_ok()
                            {
                                friend_request_sent = true;
                            }
                        }
                    }
                }

                // Gated on HELLO + hash↔pubkey binding. Friend/chat still
                // require secure_v2; EPX is mesh/source identity only.
                (OP_EMULEPROT, OP_EMBER_SOURCEEXCHANGE)
                    if hello_caps.is_ember && ember_hash_binding_verified =>
                {
                    self.epx_overhead.record_download((6 + payload.len()) as u64);
                    if epx_packets_received >= crate::network::ember::MAX_EPX_PACKETS_PER_CONNECTION {
                        debug!("Ignoring excess EPX packet from uploading peer {peer_addr}");
                    } else {
                        epx_packets_received += 1;
                        match crate::network::ember::parse_exchange_payload(&payload) {
                            Ok(result)
                                if !result.files.is_empty()
                                    || !result.peers.is_empty()
                                    || !result.relay_attestations.is_empty() =>
                            {
                                info!("Received Ember Peer Exchange from uploading peer {peer_addr} ({} files, {} peers, {} relay attestations)", result.files.len(), result.peers.len(), result.relay_attestations.len());
                                let (epx_entries, aich_roots) = super::transfer::epx_result_to_entries(&result);
                                let relay_attestations = result.relay_attestations.clone();
                                let ember_peers = result.peers.into_iter().map(|p| (p.ip, p.tcp_port)).collect();
                                let _ = self.upload_event_tx.send(UploadEvent {
                                    transfer_id: transfer_id.clone().unwrap_or_default(),
                                    kind: UploadEventKind::EmberSources { entries: epx_entries, aich_roots, ember_peers, relay_attestations, from_ember_hash: peer_ember_hash },
                                }).await;
                            }
                            Ok(_) => {}
                            Err(e) => debug!("Failed to parse Ember exchange from {peer_addr}: {e}"),
                        }
                    }
                }

                // Key-link challenge and proof (`super::key_link`). Ahead of the
                // general `OP_EMBER_EXT` arm below, which requires friend
                // privileges: the link is for any Ember peer's credit, and the
                // frames grant nothing but that.
                (OP_EMULEPROT, super::messages::OP_EMBER_EXT)
                    if super::key_link::key_link_frame(proto, opcode, &payload).is_some() =>
                {
                    if let Some((sub_type, body)) =
                        super::key_link::key_link_frame(proto, opcode, &payload)
                    {
                        let our_key = ed25519_dalek::SigningKey::from_bytes(&self.ed25519_secret_key);
                        let step = {
                            let cm = self.credit_manager.read().await;
                            let peer = super::key_link::KeyLinkPeer {
                                is_ember: hello_caps.is_ember,
                                advertised_ember_hash: peer_ember_hash.as_ref(),
                                user_hash: &peer_user_hash,
                                proven_secident_key: cm.proven_public_key(&peer_user_hash),
                            };
                            let us = super::key_link::KeyLinkUs {
                                user_hash: &self.user_hash,
                                key: &our_key,
                                credits: &cm,
                            };
                            key_link.on_frame(sub_type, body, peer, us)
                        };
                        match step {
                            super::key_link::KeyLinkStep::Reply(proof) => {
                                let _ = write_packet_async(
                                    &mut writer,
                                    OP_EMULEPROT,
                                    super::messages::OP_EMBER_EXT,
                                    &proof,
                                )
                                .await;
                            }
                            super::key_link::KeyLinkStep::Proven(signer) => {
                                super::key_link::link_proven_key(
                                    &self.credit_manager,
                                    peer_user_hash,
                                    &signer,
                                    peer_addr,
                                )
                                .await;
                            }
                            super::key_link::KeyLinkStep::AwaitingSecIdent => {
                                debug!("Key link: proof from {peer_addr} waits for SecIdent");
                            }
                            super::key_link::KeyLinkStep::Ignored => {}
                        }
                    }
                }

                // Withdrawal of a request we have not answered. Deliberately
                // ahead of the general `OP_EMBER_EXT` arm below, which requires
                // friend privileges: the sender of a *pending* request is by
                // definition someone we have not added, so that arm would never
                // fire for them.
                //
                // Gated on proof of possession alone, exactly as the friend
                // request itself is. Binding would not be enough here: a peer
                // that replayed a public (pubkey, ember_hash) pair could
                // suppress requests it never sent.
                (OP_EMULEPROT, super::messages::OP_EMBER_EXT)
                    if secure_v2_authenticated
                        && matches!(
                            super::messages::parse_ember_ext(&payload),
                            Some((super::messages::EMBER_EXT_FRIEND_RETRACT, _))
                        ) =>
                {
                    if let Some(eh) = peer_ember_hash {
                        debug!("Peer {peer_addr} withdrew its friend request ({})", hex::encode(eh));
                        let _ = self
                            .upload_event_tx
                            .send(UploadEvent {
                                transfer_id: String::new(),
                                kind: UploadEventKind::EmberFriendRetract { ember_hash: eh },
                            })
                            .await;
                    }
                }

                // Refusal of a request we sent. Ahead of the general
                // `OP_EMBER_EXT` arm for the mirror of the reason above: the
                // peer refusing is someone we added and they did not, so they
                // hold no friend privileges here either.
                //
                // Proof of possession alone again. The handler only ever
                // deletes a one-sided row, so the worst a replay can do is
                // clear a request the user could send again — where binding
                // alone would let anyone who has seen a public key suppress
                // requests on that identity's behalf.
                (OP_EMULEPROT, super::messages::OP_EMBER_EXT)
                    if secure_v2_authenticated
                        && matches!(
                            super::messages::parse_ember_ext(&payload),
                            Some((super::messages::EMBER_EXT_FRIEND_DECLINE, _))
                        ) =>
                {
                    if let Some(eh) = peer_ember_hash {
                        debug!("Peer {peer_addr} declined our friend request ({})", hex::encode(eh));
                        let _ = self
                            .upload_event_tx
                            .send(UploadEvent {
                                transfer_id: String::new(),
                                kind: UploadEventKind::EmberFriendDecline { ember_hash: eh },
                            })
                            .await;
                    }
                }

                // A friend removed us. Ahead of the general arm for the same
                // reason as the two above: it arrives on a dial of its own,
                // whatever privileges the session has. Proof of possession
                // alone; the handler only ever makes our side one-sided.
                (OP_EMULEPROT, super::messages::OP_EMBER_EXT)
                    if secure_v2_authenticated
                        && matches!(
                            super::messages::parse_ember_ext(&payload),
                            Some((super::messages::EMBER_EXT_FRIEND_REMOVED, _))
                        ) =>
                {
                    if let Some(eh) = peer_ember_hash {
                        debug!("Peer {peer_addr} removed us as a friend ({})", hex::encode(eh));
                        let _ = self
                            .upload_event_tx
                            .send(UploadEvent {
                                transfer_id: String::new(),
                                kind: UploadEventKind::EmberFriendRemoved { ember_hash: eh },
                            })
                            .await;
                    }
                }

                (OP_EMULEPROT, OP_EMBER_FRIEND_REQ)
                    if hello_caps.is_ember || secure_v2_authenticated =>
                {
                    // L21: refuse a friend request whose claimed
                    // sender hash matches our own. PoP from a remote
                    // peer can never succeed for our own identity, so
                    // the row would always be unverified, but it
                    // would still flicker into the requests panel
                    // before being sanitised on refresh — confusing
                    // and unnecessary. We also reject any spoofer
                    // that pivots its hash to ours after seeing our
                    // pubkey on the wire.
                    if peer_ember_hash == Some(self.ember_hash) {
                        tracing::debug!(
                            "Ignoring self-addressed OP_EMBER_FRIEND_REQ from {peer_addr}"
                        );
                    } else if let Some(eh) = peer_ember_hash {
                        let nick = crate::security::normalize_inbound_friend_nickname(&payload);
                        // `verified` requires proof of the key on this
                        // session, which only a secure-v2 handshake
                        // gives. The earlier code also accepted
                        // `ember_hash_binding_verified` (the offline
                        // BLAKE3 hash check), but a peer can replay a
                        // friend's public (pubkey, ember_hash) pair
                        // and pass binding without holding the
                        // private key — which would let a spoofer
                        // re-issue an outgoing peer's request as
                        // "Verified" in the recipient's UI/DB.
                        // Binding is still tracked separately for the
                        // log line below.
                        let verified = secure_v2_authenticated;
                        debug!(
                            "Received friend request from {peer_addr} (nickname_chars={}, hash={}, verified={verified}, binding={ember_hash_binding_verified})",
                            nick.chars().count(), hex::encode(eh),
                        );
                        let _ = self.upload_event_tx.send(UploadEvent {
                            transfer_id: String::new(),
                            kind: UploadEventKind::EmberFriendRequest {
                                ember_hash: eh,
                                pubkey: hello_caps.ember_pubkey,
                                nickname: nick,
                                peer_ip: attach_addr.map(|a| a.ip().to_string()).unwrap_or_default(),
                                peer_port: crate::network::ed2k::advertised_listen_port(
                                    hello_caps.tcp_port,
                                    peer_addr.port(),
                                ),
                                verified,
                            },
                        }).await;
                    }
                }

                // The retired Ember v1 challenge-response. Older peers may
                // still send it; both opcodes are logged and dropped.
                (OP_EMULEPROT, OP_EMBER_AUTH_CHALLENGE) => {
                    // V1 signed attacker-selected nonces and was usable as a
                    // live cross-session signing oracle, so nothing signs or
                    // authorizes on this opcode; secure-stream v2 replaced it.
                    debug!("Ignoring retired Ember v1 auth challenge from {peer_addr}");
                }

                (OP_EMULEPROT, OP_EMBER_AUTH_RESPONSE) => {
                    debug!("Ignoring retired Ember v1 auth response from {peer_addr}");
                }

                // Privilege-bearing Ember friend opcodes (CHAT, BROWSE_*) are
                // gated on secure-v2 + live friend membership only.  Owning
                // the canonical ember_sessions outbound slot is intentionally
                // *not* required: simultaneous mutual dials leave one TCP
                // connection as the map winner and the peer's messages arrive
                // on the non-canonical inbound, which must still process them.
                //
                // `owns_ember_slot` remains meaningful for outbound routing
                // (which `tx` SendChatMessage / BrowseFriend reuse) and for
                // avoiding duplicate map insertions — not for decrypt/auth.
                (OP_EMULEPROT, OP_EMBER_CHAT_MSG)
                    if friend_privileges_allowed(secure_v2_authenticated, is_ember_friend) =>
                {
                    // Spent on this message even if it is dropped, so it
                    // cannot attach to the next.
                    let meta = pending_chat_meta.take();
                    if let Some(eh) = peer_ember_hash {
                        if !self.friend_hashes.read().await.contains(&eh) {
                            debug!("Ignoring chat from removed friend {}", hex::encode(eh));
                        } else if payload.len() > crate::network::ember::crypto::MAX_CHAT_WIRE_LEN {
                            // No ciphertext in logs.  A dedicated UploadEvent +
                            // UI toast requires a network/mod.rs match arm.
                            warn!(
                                "Friend {} chat payload oversized ({} bytes); dropping",
                                hex::encode(eh),
                                payload.len()
                            );
                        } else if let Some(pk) = hello_caps.ember_pubkey {
                            if let Some(msg) = crate::network::ember::crypto::decrypt_chat_payload(
                                &self.ed25519_secret_key,
                                &pk,
                                &payload,
                            ) {
                                let _ = self
                                    .upload_event_tx
                                    .send(UploadEvent {
                                        transfer_id: String::new(),
                                        kind: UploadEventKind::EmberChatMessage {
                                            ember_hash: eh,
                                            message: msg,
                                            meta,
                                        },
                                    })
                                    .await;
                            } else {
                                warn!(
                                    "Friend {} chat decrypt failed (len={}); dropping ciphertext",
                                    hex::encode(eh),
                                    payload.len()
                                );
                            }
                        }
                    }
                }

                (OP_EMULEPROT, OP_EMBER_BROWSE_REQ)
                    if friend_privileges_allowed(secure_v2_authenticated, is_ember_friend) =>
                {
                    if let (Some(eh), Some(session)) =
                        (peer_ember_hash, ember_session_handle.as_ref())
                    {
                        if !self.friend_hashes.read().await.contains(&eh) {
                            debug!("Ignoring browse request from removed friend {}", hex::encode(eh));
                        } else {
                            let _ = self.upload_event_tx.send(UploadEvent {
                                transfer_id: String::new(),
                                kind: UploadEventKind::EmberBrowseRequest {
                                    ember_hash: eh,
                                    session_id: session.session_id(),
                                    reply_tx: outbound_tx.clone(),
                                    supports_ebr1:
                                        super::multi_source::browse_request_supports_v1(&payload)
                                            || payload.starts_with(super::multi_source::BROWSE_REQUEST_V2_MAGIC),
                                    supports_scope: peer_scope_aware,
                                    filter: super::multi_source::browse_request_filter(&payload),
                                    supports_details: session
                                        .has_feature(super::messages::EMBER_FEATURE_BROWSE_DETAILS),
                                },
                            }).await;
                        }
                    }
                }

                (OP_EMULEPROT, OP_EMBER_BROWSE_RES)
                    if friend_privileges_allowed(secure_v2_authenticated, is_ember_friend) =>
                {
                    if let (Some(eh), Some(session)) = (peer_ember_hash, ember_session_handle.as_ref()) {
                        if !self.friend_hashes.read().await.contains(&eh) {
                            debug!("Ignoring browse response from removed friend {}", hex::encode(eh));
                        } else {
                            let (entries, details) =
                                super::multi_source::parse_browse_response_with_details(&payload);
                            let _ = self.upload_event_tx.send(UploadEvent {
                                transfer_id: String::new(),
                                kind: UploadEventKind::EmberBrowseResponse {
                                    ember_hash: eh,
                                    session_id: session.session_id(),
                                    entries,
                                    details,
                                },
                            }).await;
                        }
                    }
                }

                (OP_EMULEPROT, OP_EMBER_XFER_REQ)
                    if friend_privileges_allowed(secure_v2_authenticated, is_ember_friend) =>
                {
                    if let Some(eh) = peer_ember_hash {
                        if !self.friend_hashes.read().await.contains(&eh) {
                            debug!(
                                "Ignoring transfer request from removed friend {}",
                                hex::encode(eh)
                            );
                        } else if let Some(request) = parse_ember_xfer_req(&payload) {
                            let _ = self
                                .upload_event_tx
                                .send(UploadEvent {
                                    transfer_id: String::new(),
                                    kind: UploadEventKind::EmberTransferRequest {
                                        ember_hash: eh,
                                        request,
                                        reply_tx: outbound_tx.clone(),
                                        peer_addr,
                                    },
                                })
                                .await;
                        } else {
                            // Malformed, or a method this build predates. We
                            // cannot echo a nonce we failed to parse, so the
                            // requester falls back to its own attempt timeout.
                            debug!(
                                "Friend {} sent an unparseable OP_EMBER_XFER_REQ ({} bytes)",
                                hex::encode(eh),
                                payload.len()
                            );
                        }
                    }
                }

                (OP_EMULEPROT, OP_EMBER_XFER_ACK)
                    if friend_privileges_allowed(secure_v2_authenticated, is_ember_friend) =>
                {
                    if let Some(eh) = peer_ember_hash {
                        if let Some((status, nonce)) = parse_ember_xfer_ack(&payload) {
                            let _ = self
                                .upload_event_tx
                                .send(UploadEvent {
                                    transfer_id: String::new(),
                                    kind: UploadEventKind::EmberTransferAck {
                                        ember_hash: eh,
                                        status,
                                        nonce,
                                    },
                                })
                                .await;
                        }
                    }
                }

                (OP_EMULEPROT, super::messages::OP_EMBER_EXT)
                    if friend_privileges_allowed(secure_v2_authenticated, is_ember_friend) =>
                {
                    if let Some(eh) = peer_ember_hash {
                        match super::messages::parse_ember_ext(&payload) {
                            Some((super::messages::EMBER_EXT_RELAY_OFFER, body)) => {
                                // Parsed here but verified in the network loop,
                                // which owns the broker. Nothing is trusted at
                                // this point: a forwarded attestation is just
                                // bytes until its own signature checks out.
                                let attestations =
                                    crate::network::ember::parse_relay_attestation_block(body);
                                if !attestations.is_empty() {
                                    let _ = self
                                        .upload_event_tx
                                        .send(UploadEvent {
                                            transfer_id: String::new(),
                                            kind: UploadEventKind::EmberRelayOffer {
                                                ember_hash: eh,
                                                attestations,
                                            },
                                        })
                                        .await;
                                }
                            }
                            Some((super::messages::EMBER_EXT_CHAT_TYPING, body)) => {
                                if let Some(pk) = hello_caps.ember_pubkey {
                                    if let Some(typing) =
                                        crate::network::ember::crypto::decrypt_chat_typing(
                                            &self.ed25519_secret_key,
                                            &pk,
                                            body,
                                        )
                                    {
                                        let _ = self
                                            .upload_event_tx
                                            .send(UploadEvent {
                                                transfer_id: String::new(),
                                                kind: UploadEventKind::EmberChatTyping {
                                                    ember_hash: eh,
                                                    typing,
                                                },
                                            })
                                            .await;
                                    }
                                }
                            }
                            Some((super::messages::EMBER_EXT_FEED_HEAD, body)) => {
                                if let Some(pk) = hello_caps.ember_pubkey {
                                    if body.len() <= crate::network::ember::crypto::MAX_CHAT_WIRE_LEN {
                                        if let Some(blob) = crate::network::ember::crypto::decrypt_chat_from_peer(
                                            &self.ed25519_secret_key,
                                            &pk,
                                            body,
                                        ) {
                                            crate::sharing::feed_files::report_pushed_head(pk, blob);
                                        }
                                    }
                                }
                            }
                            Some((super::messages::EMBER_EXT_STATUS, body)) => {
                                if let Some(pk) = hello_caps.ember_pubkey {
                                    if let Some(byte) =
                                        crate::network::ember::crypto::decrypt_chat_status(
                                            &self.ed25519_secret_key,
                                            &pk,
                                            body,
                                        )
                                    {
                                        let _ = self
                                            .upload_event_tx
                                            .send(UploadEvent {
                                                transfer_id: String::new(),
                                                kind: UploadEventKind::EmberFriendStatus {
                                                    ember_hash: eh,
                                                    status: crate::types::FriendStatus::from_wire(
                                                        byte,
                                                    ),
                                                },
                                            })
                                            .await;
                                    }
                                }
                            }
                            Some((super::messages::EMBER_EXT_CHAT_READ, body)) => {
                                if let Some(pk) = hello_caps.ember_pubkey {
                                    if let Some((body_hash, msg_id)) =
                                        crate::network::ember::crypto::decrypt_chat_read(
                                            &self.ed25519_secret_key,
                                            &pk,
                                            body,
                                        )
                                    {
                                        let _ = self
                                            .upload_event_tx
                                            .send(UploadEvent {
                                                transfer_id: String::new(),
                                                kind: UploadEventKind::EmberChatRead {
                                                    ember_hash: eh,
                                                    body_hash,
                                                    msg_id,
                                                },
                                            })
                                            .await;
                                    }
                                }
                            }
                            Some((super::messages::EMBER_EXT_CHAT_EXPIRE, body)) => {
                                if let Some(pk) = hello_caps.ember_pubkey {
                                    if let Some((target, ttl_secs)) =
                                        crate::network::ember::crypto::decrypt_chat_expire(
                                            &self.ed25519_secret_key,
                                            &pk,
                                            body,
                                        )
                                    {
                                        let _ = self
                                            .upload_event_tx
                                            .send(UploadEvent {
                                                transfer_id: String::new(),
                                                kind: UploadEventKind::EmberChatExpire {
                                                    ember_hash: eh,
                                                    target,
                                                    ttl_secs,
                                                },
                                            })
                                            .await;
                                    }
                                }
                            }
                            Some((
                                super::messages::EMBER_EXT_DHT_CONTACT_REQ,
                                body,
                            )) => {
                                if let Some(reply_tx) =
                                    ember_session_handle.as_ref().map(|h| h.tx.clone())
                                {
                                    let _ = self
                                        .upload_event_tx
                                        .send(UploadEvent {
                                            transfer_id: String::new(),
                                            kind: UploadEventKind::EmberDhtContactRequest {
                                                ember_hash: eh,
                                                target: body.try_into().ok(),
                                                reply_tx,
                                            },
                                        })
                                        .await;
                                }
                            }
                            Some((super::messages::EMBER_EXT_DHT_CONTACTS, body)) => {
                                // Refused by length before it is carried any
                                // further: no contact list can be this large,
                                // whatever it would decode to.
                                if body.len()
                                    > crate::network::ember::dht::messages::MAX_CONTACT_LIST_BYTES
                                {
                                    debug!(
                                        "Friend {} sent an oversized Ember contact list ({} bytes)",
                                        hex::encode(eh),
                                        body.len()
                                    );
                                } else {
                                    let _ = self
                                        .upload_event_tx
                                        .send(UploadEvent {
                                            transfer_id: String::new(),
                                            kind: UploadEventKind::EmberDhtContacts {
                                                ember_hash: eh,
                                                contacts: body.to_vec(),
                                            },
                                        })
                                        .await;
                                }
                            }
                            Some((super::messages::EMBER_EXT_DHT_MEET, body)) => {
                                // A relayed session has no address of the
                                // friend's own to ping.
                                if let (
                                    Some(std::net::IpAddr::V4(peer_ip)),
                                    Some(meet),
                                    Some(reply_tx),
                                ) = (
                                    attach_addr.map(|a| a.ip()),
                                    super::messages::decode_dht_meet(body),
                                    ember_session_handle.as_ref().map(|h| h.tx.clone()),
                                ) {
                                    let _ = self
                                        .upload_event_tx
                                        .send(UploadEvent {
                                            transfer_id: String::new(),
                                            kind: UploadEventKind::EmberDhtMeet {
                                                ember_hash: eh,
                                                peer_ip,
                                                udp_port: meet.udp_port,
                                                answer: meet.answer,
                                                noise_pub: meet.noise_pub,
                                                reply_tx,
                                            },
                                        })
                                        .await;
                                }
                            }
                            Some((super::messages::EMBER_EXT_ATTACH_OFFER
                                | super::messages::EMBER_EXT_ATTACH_REPLY
                                | super::messages::EMBER_EXT_ATTACH_CANCEL, _)) => {
                                if let Some(kind) = attach_event_from_ext(eh, &payload, attach_addr) {
                                    let _ = self
                                        .upload_event_tx
                                        .send(UploadEvent {
                                            transfer_id: String::new(),
                                            kind,
                                        })
                                        .await;
                                }
                            }
                            // Either form says the build holds what it
                            // offers. Marked here, ahead of the offers that
                            // follow on this stream, so they are judged by it.
                            Some((super::messages::EMBER_EXT_ATTACH_WAITS, _)) => {
                                if let Some(session) = ember_session_handle.as_ref() {
                                    session.mark_holds_offers();
                                }
                                if let Some(kind) = attach_event_from_ext(eh, &payload, attach_addr) {
                                    let _ = self
                                        .upload_event_tx
                                        .send(UploadEvent {
                                            transfer_id: String::new(),
                                            kind,
                                        })
                                        .await;
                                }
                            }
                            Some((super::messages::EMBER_EXT_BROWSE_SCOPE, body)) => {
                                if let Some(session) = ember_session_handle.as_ref() {
                                    let _ = self
                                        .upload_event_tx
                                        .send(UploadEvent {
                                            transfer_id: String::new(),
                                            kind: UploadEventKind::EmberBrowseScope {
                                                ember_hash: eh,
                                                session_id: session.session_id(),
                                                body: body.to_vec(),
                                            },
                                        })
                                        .await;
                                }
                            }
                            Some((super::messages::EMBER_EXT_BROWSE_SUMMARY, body)) => {
                                if let Some(session) = ember_session_handle.as_ref() {
                                    let _ = self
                                        .upload_event_tx
                                        .send(UploadEvent {
                                            transfer_id: String::new(),
                                            kind: UploadEventKind::EmberBrowseSummary {
                                                ember_hash: eh,
                                                session_id: session.session_id(),
                                                body: body.to_vec(),
                                            },
                                        })
                                        .await;
                                }
                            }
                            Some((super::messages::EMBER_EXT_BROWSE_SCOPE_AWARE, _)) => {
                                peer_scope_aware = true;
                                if let Some(session) = ember_session_handle.as_ref() {
                                    session.mark_honours_friends_only();
                                }
                            }
                            Some((super::messages::EMBER_EXT_FEATURES, body)) => {
                                if let (Some(session), Some(word)) =
                                    (ember_session_handle.as_ref(), body.get(..4))
                                {
                                    let features = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
                                    session.mark_features(features);
                                    let _ = self
                                        .upload_event_tx
                                        .send(UploadEvent {
                                            transfer_id: String::new(),
                                            kind: UploadEventKind::EmberFriendFeatures {
                                                ember_hash: eh,
                                                features,
                                            },
                                        })
                                        .await;
                                }
                            }
                            Some((super::messages::EMBER_EXT_CHAT_ID, body)) => {
                                pending_chat_meta = hello_caps.ember_pubkey.and_then(|pk| {
                                    crate::network::ember::crypto::decrypt_chat_id(
                                        &self.ed25519_secret_key,
                                        &pk,
                                        body,
                                    )
                                    .map(crate::network::ember::crypto::ChatMeta::id_only)
                                });
                            }
                            Some((super::messages::EMBER_EXT_CHAT_META, body)) => {
                                pending_chat_meta = hello_caps.ember_pubkey.and_then(|pk| {
                                    crate::network::ember::crypto::decrypt_chat_meta(
                                        &self.ed25519_secret_key,
                                        &pk,
                                        body,
                                    )
                                });
                            }
                            Some((
                                sub_type @ (super::messages::EMBER_EXT_CHAT_EDIT
                                | super::messages::EMBER_EXT_CHAT_REACT),
                                body,
                            )) => {
                                if let Some(kind) = hello_caps.ember_pubkey.and_then(|pk| {
                                    chat_signal_event_from_ext(eh, sub_type, body, &self.ed25519_secret_key, &pk)
                                }) {
                                    let _ = self
                                        .upload_event_tx
                                        .send(UploadEvent {
                                            transfer_id: String::new(),
                                            kind,
                                        })
                                        .await;
                                }
                            }
                            Some((super::messages::EMBER_EXT_MAILBOX_AWARE, body)) => {
                                if let Some(session) = ember_session_handle.as_ref() {
                                    session.mark_honours_friends_only();
                                }
                                let _ = self
                                    .upload_event_tx
                                    .send(UploadEvent {
                                        transfer_id: String::new(),
                                        kind: UploadEventKind::EmberChatMailboxAware {
                                            ember_hash: eh,
                                            collects: body.first() == Some(&1),
                                        },
                                    })
                                    .await;
                            }
                            // A sub-type this build predates. Ignoring it is
                            // the whole point of the envelope.
                            Some((other, _)) => debug!(
                                "Friend {} sent unknown OP_EMBER_EXT sub-type {other:#04x}",
                                hex::encode(eh)
                            ),
                            None => debug!(
                                "Friend {} sent an empty OP_EMBER_EXT payload",
                                hex::encode(eh)
                            ),
                        }
                    }
                }

                (OP_EMULEPROT, OP_EMBER_FILE_OFFER)
                    if friend_privileges_allowed(secure_v2_authenticated, is_ember_friend) =>
                {
                    if let (Some(eh), Some(reply_tx)) =
                        (peer_ember_hash, ember_session_handle.as_ref().map(|h| h.tx.clone()))
                    {
                        if let Some(offer) =
                            super::messages::parse_ember_file_offer(&payload)
                        {
                            let _ = self
                                .upload_event_tx
                                .send(UploadEvent {
                                    transfer_id: String::new(),
                                    kind: UploadEventKind::EmberFileOffer {
                                        ember_hash: eh,
                                        offer,
                                        reply_tx,
                                    },
                                })
                                .await;
                        }
                    }
                }

                (OP_EMULEPROT, OP_EMBER_FILE_OFFER_ACK)
                    if friend_privileges_allowed(secure_v2_authenticated, is_ember_friend) =>
                {
                    if let Some(eh) = peer_ember_hash {
                        if let Some((status, file_hash)) =
                            super::messages::parse_ember_file_offer_ack(&payload)
                        {
                            let _ = self
                                .upload_event_tx
                                .send(UploadEvent {
                                    transfer_id: String::new(),
                                    kind: UploadEventKind::EmberFileOfferAck {
                                        ember_hash: eh,
                                        status,
                                        file_hash,
                                    },
                                })
                                .await;
                        }
                    }
                }

                (OP_EMULEPROT, OP_EMBER_KEEPALIVE) if is_ember_friend && secure_v2_authenticated => {}

                _ => {
                    debug!(
                        "Upload handler ignoring proto=0x{proto:02X} op=0x{opcode:02X} from {peer_addr}"
                    );
                }
            }
        }
        // Every `break` path above lands here with an implicit `()`;
        // return it as `Ok(())` so the async block's result type matches
        // the propagated `?` errors.
        Ok::<(), anyhow::Error>(())
        }.await;

        let linger_tap = session_result
            .is_ok()
            .then(|| _ul_browse_tap.as_ref().filter(|t| t.capturing()).cloned())
            .flatten();
        if let Some(tap) = linger_tap {
            let _ = stop_reader_tx.send(true);
            drop(pkt_rx);
            pkt_budget.close();
            if let (Ok(StreamReader::Boxed(dyn_reader)), StreamWriter::Boxed(dyn_writer)) =
                ((&mut reader_task.0).await, writer)
            {
                super::source_browse::linger(tap, dyn_reader, dyn_writer, peer_session.take());
            }
        } else {
            reader_task.0.abort();
            let _ = (&mut reader_task.0).await;
        }

        if let (true, Some(eh), Some(session)) = (
            owns_ember_slot,
            peer_ember_hash,
            ember_session_handle.as_ref(),
        ) {
            let mut sessions = self.ember_sessions.write().await;
            let remove_current = sessions
                .get(&eh)
                .is_some_and(|current| current.tx.same_channel(&session.tx));
            if remove_current {
                sessions.remove(&eh);
            }
        }
        if let Some(kind) = session_end_event(
            owns_ember_slot,
            is_friend,
            peer_ember_hash,
            ember_session_handle.as_ref(),
        ) {
            let _ = self
                .upload_event_tx
                .send(UploadEvent {
                    transfer_id: String::new(),
                    kind,
                })
                .await;
        }

        // Keep queued peers on disconnect, but mark them disconnected
        // only when this socket is the one bound to the row. Matching on
        // identity alone would let a hash-spoofer connect and hang up,
        // clearing a still-connected victim's `current_addr`. eMule
        // preserves LowID/disconnected queue entries until the normal
        // purge window; immediate removal destroys seniority and makes
        // the `add_next_connect` fast path unreachable. The queue's
        // 1-hour purge cap bounds stale entries.
        {
            let mut queue = self.upload_queue.lock().await;
            queue.retain_mut(|e| {
                if e.identity != queue_identity {
                    return true;
                }
                if e.current_addr == Some(peer_addr) {
                    e.current_addr = None;
                }
                true
            });
        }

        self.slot_rates.lock().remove(&peer_addr);
        session_row_guard.disarm();

        if unflushed_credit_bytes > 0 {
            let mut cm = self.credit_manager.write().await;
            cm.add_uploaded(
                peer_user_hash,
                credit_peer_ip,
                unflushed_credit_bytes,
            );
        }

        // slot_guard Drop handles upload slot release automatically

        // Emit completion/failure for any tracked upload. This is the
        // single bottleneck through which every upload session
        // terminates — the `transfer-complete` / `transfer-failed`
        // event emitted here is what drops the row from the frontend
        // uploads pane. If a field trace shows a "Transferring" row
        // persisting without a matching `session_final` log line,
        // the connection handler hasn't actually returned yet, which
        // is the only way a row could sit beyond
        // CLIENT_TIMEOUT_SECS. Emitting this as `info!` (not debug)
        // makes every session termination visible by default.
        let session_age = session_open_at.elapsed().as_secs();
        if let Some(tid) = &transfer_id {
            // Hybrid terminal-event semantics:
            //   * uploaded > 0  → Completed. The row vanishes quietly,
            //     matching eMule's "session ended, cumulative totals live
            //     in stats" UX. This holds even if the session ended via
            //     an error path (e.g. 60 s write stall): we still served
            //     real bytes to the peer, so from the user's POV this
            //     was a successful session that happened to end.
            //   * uploaded == 0 AND session_result is Err → surface the
            //     real error. The old hardcoded
            //     "Peer disconnected before any data transferred" hid
            //     genuinely useful diagnostics (write timeouts, TLS
            //     errors, malformed handshakes) behind a generic
            //     message, which made zero-byte failures in the
            //     Completed/Failed pane indistinguishable.
            //   * uploaded == 0 AND Ok(()) → clean handshake-only exit,
            //     keep the legacy message.
            let kind_label = if uploaded > 0 {
                "completed"
            } else if session_result.is_err() {
                "failed_with_error"
            } else {
                "failed_zero_bytes"
            };
            let err_label = session_result
                .as_ref()
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "none".to_string());
            info!(
                target: "ember::upload_diag",
                "session_final {peer_addr} kind={kind_label} uploaded={uploaded}B \
                 last_part_req={}s session_age={session_age}s \
                 iters={outer_loop_iterations} tid={tid} err=\"{err_label}\"",
                last_part_request.elapsed().as_secs(),
            );
            let kind = if uploaded > 0 {
                upload_session_completed(
                    unique_served_bytes(&served_bytes_per_part, total_size),
                    total_size,
                )
            } else if let Err(e) = &session_result {
                UploadEventKind::Failed {
                    error: zero_byte_session_failure(e),
                }
            } else {
                UploadEventKind::Failed {
                    error: "Peer disconnected before any data transferred".to_string(),
                }
            };
            let _ = self
                .upload_event_tx
                .send(UploadEvent {
                    transfer_id: tid.clone(),
                    kind,
                })
                .await;
        } else {
            let err_label = session_result
                .as_ref()
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "none".to_string());
            info!(
                target: "ember::upload_diag",
                "session_final {peer_addr} kind=no_transfer_id uploaded={uploaded}B \
                 session_age={session_age}s iters={outer_loop_iterations} \
                 err=\"{err_label}\"",
            );
        }

        session_result
    }

    /// Put `bytes` of file data on the wire for one upload slot, waiting until
    /// the slot's share of the uplink covers them.
    ///
    /// eMule apportions the uplink from a single thread that walks its slot list
    /// three times per loop (`UploadBandwidthThrottler.cpp:537-602`): a trickle
    /// pass, an equal-share pass over the first `maxSlot` slots, and a leftover
    /// pass that spends whatever the first two did not. Ember's slots are
    /// independent tasks with no such loop, so each one paces itself against the
    /// same three rules, in the same order:
    ///
    /// * Under its share, it goes straight through — the equal-share pass.
    /// * Over its share, it is still let through when the block has fallen behind
    ///   the delivery schedule its peer times out on — the trickle pass, and the
    ///   only thing feeding a slot that `maxSlot` has excluded entirely.
    /// * Otherwise it is let through when the shared bucket is holding unclaimed
    ///   budget, rather than leave the uplink idle — the leftover pass.
    ///
    /// Only file data is paced. Control packets keep using
    /// [`Self::acquire_upload_bandwidth`] directly, matching eMule's throttler,
    /// which drains its control queues before any of the three passes runs
    /// (`UploadBandwidthThrottler.cpp:516-535`).
    ///
    /// Where eMule must overshoot its budget to trickle — its loop is synchronous
    /// and cannot wait, so it borrows against later loops up to
    /// `(slots + 1) * minFragSize` (`UploadBandwidthThrottler.cpp:607-609`) — a
    /// trickling task here simply waits for tokens like any other. Pacing the
    /// slots that do have a share is what makes those tokens available.
    async fn acquire_slot_bandwidth(
        &self,
        slot: &mut SlotBandwidth,
        slot_seq: Option<u64>,
        bytes: u64,
    ) -> anyhow::Result<()> {
        let allowed = self.bandwidth_limiter.effective_upload_rate();
        // Unlimited (0 here, `_UI32_MAX` in eMule) leaves nothing to divide, and
        // eMule's own `maxSlot` degenerates to the whole slot list. A session
        // still without a standard-order entry is not holding a slot to pace.
        let Some((index, open_slots)) = slot_seq
            .filter(|_| allowed > 0)
            .and_then(|seq| self.slot_order.position(seq))
        else {
            return self.acquire_upload_bandwidth(bytes).await;
        };

        let share = slot_share_per_sec(allowed, open_slots, index);
        slot.rebase(bytes, share);
        // eMule's leftover pass will spend down to its last fragment rather than
        // let the uplink idle (`max(bytesToSpend - spentBytes, doubleSendSize)`,
        // `UploadBandwidthThrottler.cpp:593`), so surplus counts from one
        // fragment up — not from a whole packet, which at rates under about
        // 5 KiB/s exceeds everything the bucket can even hold.
        let (_, double_send) = upload_frag_sizes(allowed);
        let surplus = bytes.min(double_send);
        loop {
            let now = std::time::Instant::now();
            if now >= slot.send_by {
                break;
            }
            if slot.wants_trickle(now, bytes) {
                break;
            }
            if self.bandwidth_limiter.available_upload_tokens() >= surplus {
                break;
            }
            tokio::time::sleep(slot.send_by.duration_since(now).min(SLOT_PACING_TICK)).await;
            if self
                .halted_for_shutdown
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                return Err(FaultlessSessionEnd::NetworkStopped.into());
            }
        }

        let result = self.acquire_upload_bandwidth(bytes).await;
        if result.is_ok() {
            slot.charge(bytes, share);
        }
        result
    }

    /// Acquire upload tokens, aborting promptly if the network disconnects
    /// while parked in the token bucket (tight limits can otherwise stall
    /// teardown for many seconds after Disconnect).
    async fn acquire_upload_bandwidth(&self, bytes: u64) -> anyhow::Result<()> {
        if self
            .halted_for_shutdown
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(FaultlessSessionEnd::NetworkStopped.into());
        }
        tokio::select! {
            ok = self.bandwidth_limiter.acquire_upload(bytes) => {
                if ok {
                    Ok(())
                } else {
                    Err(FaultlessSessionEnd::LimiterStopped.into())
                }
            }
            _ = async {
                loop {
                    if self.halted_for_shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            } => {
                Err(FaultlessSessionEnd::NetworkStopped.into())
            }
        }
    }
}

fn parse_request_parts_i64(payload: &[u8]) -> anyhow::Result<Vec<(u64, u64)>> {
    if payload.len() < 16 + 48 {
        anyhow::bail!("RequestParts_I64 too short");
    }
    // Skip 16-byte file hash
    let mut offsets = Vec::new();
    let starts_offset = 16;
    let ends_offset = 16 + 24; // 3 * 8 bytes

    for i in 0..3 {
        let start = u64::from_le_bytes(
            payload[starts_offset + i * 8..starts_offset + i * 8 + 8].try_into()?,
        );
        let end =
            u64::from_le_bytes(payload[ends_offset + i * 8..ends_offset + i * 8 + 8].try_into()?);
        if start > 0 || end > 0 {
            offsets.push((start, end));
        }
    }
    Ok(offsets)
}

/// `OP_PUBLICIP_ANSWER`'s payload: the octets in order, as eMule writes its
/// network-order address. Zero for a peer with no IPv4 address.
fn public_ip_answer(ip: IpAddr) -> [u8; 4] {
    match ip {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(_) => [0; 4],
    }
}

fn parse_aich_root_hash(hex_str: &str) -> Option<[u8; 20]> {
    let bytes = hex::decode(hex_str).ok()?;
    if bytes.len() != 20 {
        return None;
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// The file's recovery set as `known2_64.met` holds it, verified against its
/// AICH master, instead of one rebuilt by hashing the whole file. `None` when
/// the file has no known master or the store has no matching set.
async fn stored_aich_set(
    aich_root: Option<[u8; 20]>,
    file_size: u64,
) -> Option<crate::network::ed2k::aich::AICHRecoveryHashSet> {
    let root = aich_root?;
    tokio::task::spawn_blocking(move || crate::network::ed2k::aich::known2_load_set(&root, file_size))
        .await
        .ok()
        .flatten()
}

fn encode_legacy_hashset_response(file_hash: &[u8; 16], hashes: &[[u8; 16]]) -> Option<Vec<u8>> {
    let count = u16::try_from(hashes.len()).ok()?;
    let mut response = Vec::with_capacity(16 + 2 + hashes.len() * 16);
    response.extend_from_slice(file_hash);
    response.extend_from_slice(&count.to_le_bytes());
    for hash in hashes {
        response.extend_from_slice(hash);
    }
    Some(response)
}

fn encode_hashset2_response(
    identifier: &FileIdentifier,
    md4_hashes: Option<&[[u8; 16]]>,
    aich_section: Option<([u8; 20], &[[u8; 20]])>,
) -> Option<Vec<u8>> {
    // Reject the full answer when a requested section cannot be represented:
    // omitting it silently would make a peer treat the reply as complete,
    // while serializing `as u16` would wrap the count and corrupt framing.
    let md4_count = match md4_hashes {
        Some(hashes) => Some(u16::try_from(hashes.len()).ok()?),
        None => None,
    };
    let aich_count = match aich_section.as_ref() {
        Some((_, hashes)) => Some(u16::try_from(hashes.len()).ok()?),
        None => None,
    };

    let mut response = Vec::new();
    identifier.write_identifier(&mut response);
    let mut options = 0u8;
    if md4_count.is_some() {
        options |= 0x01;
    }
    if aich_count.is_some() {
        options |= 0x02;
    }
    response.push(options);
    if let (Some(hashes), Some(count)) = (md4_hashes, md4_count) {
        response.extend_from_slice(&identifier.md4_hash);
        response.extend_from_slice(&count.to_le_bytes());
        for hash in hashes {
            response.extend_from_slice(hash);
        }
    }
    if let (Some((root, hashes)), Some(count)) = (aich_section, aich_count) {
        response.extend_from_slice(&root);
        response.extend_from_slice(&count.to_le_bytes());
        for hash in hashes {
            response.extend_from_slice(hash);
        }
    }
    Some(response)
}

fn read_upload_block(
    mut file: std::fs::File,
    start: u64,
    len: usize,
) -> anyhow::Result<(std::fs::File, Vec<u8>)> {
    file.seek(SeekFrom::Start(start))?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf)?;
    Ok((file, buf))
}

fn parse_request_parts_32(payload: &[u8]) -> anyhow::Result<Vec<(u64, u64)>> {
    if payload.len() < 16 + 24 {
        anyhow::bail!("RequestParts too short");
    }
    let mut offsets = Vec::new();
    let starts_offset = 16;
    let ends_offset = 16 + 12; // 3 * 4 bytes

    for i in 0..3 {
        let start = u32::from_le_bytes(
            payload[starts_offset + i * 4..starts_offset + i * 4 + 4].try_into()?,
        ) as u64;
        let end =
            u32::from_le_bytes(payload[ends_offset + i * 4..ends_offset + i * 4 + 4].try_into()?)
                as u64;
        if start > 0 || end > 0 {
            offsets.push((start, end));
        }
    }
    Ok(offsets)
}

fn compute_part_hashes(file: &mut std::fs::File) -> anyhow::Result<Vec<[u8; 16]>> {
    use digest::Digest;
    use md4::Md4;

    file.seek(SeekFrom::Start(0))?;
    let file_size = file.metadata()?.len();
    // `div_ceil`, not `(size + PARTSIZE - 1) / PARTSIZE`: the release profile
    // sets `overflow-checks`, so that addition panics rather than wraps. A size
    // this close to `u64::MAX` cannot come from a real file's metadata, but the
    // part tracker shares this arithmetic and is reachable from a truncated
    // `.part.met`, so the two should not differ on which sizes are survivable.
    let num_parts = file_size.div_ceil(PARTSIZE) as usize;

    let mut hashes = Vec::with_capacity(num_parts + 1);
    let mut buf = vec![0u8; super::hash::HASH_BUF_SIZE];
    let mut remaining = file_size;

    for _ in 0..num_parts {
        let part_size = remaining.min(PARTSIZE);
        let mut hasher = Md4::new();
        let mut part_remaining = part_size;

        while part_remaining > 0 {
            let to_read = (part_remaining as usize).min(buf.len());
            let n = file.read(&mut buf[..to_read])?;
            if n == 0 {
                anyhow::bail!(
                    "unexpected EOF while hashing part (expected {} more bytes)",
                    part_remaining
                );
            }
            hasher.update(&buf[..n]);
            part_remaining -= n as u64;
        }

        let hash = hasher.finalize();
        let mut h = [0u8; 16];
        h.copy_from_slice(&hash);
        hashes.push(h);
        remaining -= part_size;
    }

    // One hash per part; `wire_md4_hashset` adds eMule's trailing MD4("")
    // when the set goes on the wire.

    Ok(hashes)
}

/// Part hashes as eMule puts them in `OP_HASHSETANSWER`/`OP_HASHSETANSWER2`.
///
/// For a size that is an exact multiple of PARTSIZE eMule hashes one more,
/// empty part (`KnownFile.cpp:412-416`) and its reader insists on
/// `size / PARTSIZE + 1` hashes (`GetTheoreticalMD4PartHashCount`,
/// `FileIdentifier.cpp:187, :226-234`), throwing "bad hashset" otherwise —
/// which sets `DS_ERROR` and dead-sources us for that file.
///
/// The trailing entry is always our own `MD4("")`, whether the input carried
/// one or not: a stored n+1 set (a known.met or part.met written by eMule)
/// passes `verify_hashset` whatever its last entry holds, and serving that
/// entry on would fail eMule's own check of the set.
fn wire_md4_hashset(mut hashes: Vec<[u8; 16]>, file_size: u64) -> Vec<[u8; 16]> {
    use digest::Digest;
    if file_size > 0 && file_size.is_multiple_of(PARTSIZE) {
        let parts = (file_size / PARTSIZE) as usize;
        if hashes.len() == parts || hashes.len() == parts + 1 {
            hashes.truncate(parts);
            hashes.push(md4::Md4::digest(b"").into());
        }
    }
    hashes
}

/// Wait up to `idle` for the peer to start another frame, then read that
/// frame whole. `Ok(None)` means nothing arrived and the stream is still on a
/// frame boundary, so the caller may keep using it.
///
/// A plain `timeout(read_packet_async_inner(..))` cannot be continued from:
/// the timeout can fire after the header or part of the payload was consumed,
/// leaving the next read mid-frame (and, on an obfuscated socket, the RC4
/// keystream past bytes nobody decoded as a frame). Here the only point the
/// timeout can cancel is the single-byte read, which is atomic; once a frame
/// has begun, exceeding `frame` is an error the caller must treat as fatal.
async fn read_packet_if_started<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    idle: std::time::Duration,
    frame: std::time::Duration,
) -> std::io::Result<Option<(u8, u8, Vec<u8>)>> {
    let first = match tokio::time::timeout(idle, reader.read_u8()).await {
        Ok(byte) => byte?,
        Err(_) => return Ok(None),
    };
    tokio::time::timeout(frame, read_packet_after_protocol(reader, first))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "frame read timed out"))?
        .map(Some)
}

/// What `run_session` may send a waiter between the Hello and the
/// `OP_ACCEPTUPLOADREQ` that opens a push-grant's serve loop: its SecIdent
/// challenge, and on a secure friend dial its friend request.
fn sent_ahead_of_slot_grant(proto: u8, opcode: u8) -> bool {
    proto == OP_EMULEPROT && matches!(opcode, OP_SECIDENTSTATE | OP_EMBER_FRIEND_REQ)
}

/// Read a friend's secure connection past its Hello up to the
/// `OP_ACCEPTUPLOADREQ` of a slot grant, or to the first packet that rules
/// one out, and say whether it was a grant. Either way `reader` is rewound:
/// the bytes read here come out of it again first.
///
/// Only what a granter sends ahead of its accept is read past, and only until
/// `deadline`, so a connection that is no grant waits no longer than its own
/// first read would: a friend session opens with `OP_EMULEINFO`, which ends
/// the read at once.
async fn read_secure_slot_grant(
    reader: &mut Box<dyn AsyncRead + Unpin + Send>,
    deadline: tokio::time::Instant,
    frame: std::time::Duration,
) -> io::Result<bool> {
    let mut recording = RecordingReader {
        inner: std::mem::replace(reader, Box::new(tokio::io::empty())),
        seen: Vec::new(),
    };
    // A granter sends each of those once at most: more is no grant, and is
    // not held here as it comes.
    let mut ahead = 0;
    let granted = loop {
        let idle = deadline.saturating_duration_since(tokio::time::Instant::now());
        match read_packet_if_started(&mut recording, idle, frame).await {
            Ok(Some((OP_EDONKEYHEADER, OP_ACCEPTUPLOADREQ, _))) => break Ok(true),
            Ok(Some((proto, opcode, _))) if sent_ahead_of_slot_grant(proto, opcode) && ahead < 2 => ahead += 1,
            Ok(_) => break Ok(false),
            Err(e) => break Err(e),
        }
    };
    let RecordingReader { inner, seen } = recording;
    *reader = Box::new(AsyncReadExt::chain(std::io::Cursor::new(seen), inner));
    granted
}

/// Keeps every byte read through it, so they can be read again.
struct RecordingReader<R> {
    inner: R,
    seen: Vec<u8>,
}

impl<R: AsyncRead + Unpin> AsyncRead for RecordingReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        this.seen.extend_from_slice(&buf.filled()[before..]);
        polled
    }
}

async fn read_packet_async_inner<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> std::io::Result<(u8, u8, Vec<u8>)> {
    let protocol = reader.read_u8().await?;
    read_packet_after_protocol(reader, protocol).await
}

/// Rest of [`read_packet_async_inner`] once the protocol byte is consumed,
/// including `OP_PACKEDPROT` inflation.
async fn read_packet_after_protocol<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    protocol: u8,
) -> std::io::Result<(u8, u8, Vec<u8>)> {
    use std::io::Read as StdRead;
    const OP_PACKEDPROT: u8 = 0xD4;
    let length = reader.read_u32_le().await? as usize;
    if length == 0 || length > 512 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid packet length",
        ));
    }
    let opcode = reader.read_u8().await?;
    let payload_len = length - 1;
    let mut payload = Vec::new();
    if payload_len > 0 {
        // Grow as bytes arrive instead of eagerly allocating the full declared
        // length (up to 512 KiB) so a slow/hostile peer can't pin that memory
        // per upload slot before sending anything.
        payload.reserve(payload_len.min(64 * 1024));
        let mut remaining = payload_len;
        let mut chunk = [0u8; 32 * 1024];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            reader.read_exact(&mut chunk[..want]).await?;
            payload.extend_from_slice(&chunk[..want]);
            remaining -= want;
        }
    }
    if protocol == OP_PACKEDPROT {
        let mut decoder = flate2::read::ZlibDecoder::new(&payload[..]);
        let mut unpacked = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = decoder.read(&mut buf).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("packed decode failed: {e}"),
                )
            })?;
            if n == 0 {
                break;
            }
            unpacked.extend_from_slice(&buf[..n]);
            if unpacked.len() > 1024 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "packed packet decompressed size exceeds limit",
                ));
            }
        }
        return Ok((OP_EMULEPROT, opcode, unpacked));
    }
    Ok((protocol, opcode, payload))
}

/// Maximum wall time we allow a single packet write (including flush) to
/// take before giving up. A slow-reading peer can otherwise wedge the
/// writer side on a TCP send buffer that never drains and permanently
/// occupy an upload slot. 60s is generous even on a saturated uplink
/// for our largest single-chunk packet (~180 KiB).
const WRITE_PACKET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

async fn write_packet_async<W: AsyncWriteExt + Unpin + ?Sized>(
    writer: &mut W,
    protocol: u8,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let fut = async {
        writer.write_u8(protocol).await?;
        writer.write_u32_le((1 + payload.len()) as u32).await?;
        writer.write_u8(opcode).await?;
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok::<_, std::io::Error>(())
    };
    match tokio::time::timeout(WRITE_PACKET_TIMEOUT, fut).await {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            FaultlessSessionEnd::WriteStalled,
        )),
    }
}

/// A session ending that is no evidence against the peer: a write that
/// stalled — the peer stopped reading, or our uplink could not drain, and
/// eMule penalises neither — or the bandwidth limiter or the network stopping
/// under the session. Carried as a typed error (inside the `io::Error` for
/// the write stall) so [`session_ended_without_fault`] reads it off the error
/// chain rather than off its wording.
#[derive(Debug)]
enum FaultlessSessionEnd {
    WriteStalled,
    LimiterStopped,
    NetworkStopped,
}

impl std::fmt::Display for FaultlessSessionEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::WriteStalled => "peer is not reading — write stalled > 60s (slow-loris protection)",
            Self::LimiterStopped => "bandwidth limiter stopped",
            Self::NetworkStopped => "network disconnected",
        })
    }
}

impl std::error::Error for FaultlessSessionEnd {}

/// Whether a session that ended in `error` did so through no fault of the
/// peer's: a [`FaultlessSessionEnd`], or a task of ours the session awaited
/// failing. Every task a session awaits with `?` is its own `spawn_blocking`
/// work — a disk read, a hash, a compression pass — so a `JoinError` is one
/// of those panicking or being cancelled. Such an ending must not count
/// against the peer as a failed chunk.
fn session_ended_without_fault(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<FaultlessSessionEnd>()
            || cause.is::<tokio::task::JoinError>()
            || cause
                .downcast_ref::<std::io::Error>()
                .and_then(|io| io.get_ref())
                .is_some_and(|inner| inner.is::<FaultlessSessionEnd>())
    })
}

/// The `Failed` text for a session that sent nothing and ended in `error`.
/// One that ended through no fault of the peer's says so, which keeps it out
/// of the peer's reputation (`bans::is_neutral_upload_failure`).
fn zero_byte_session_failure(error: &anyhow::Error) -> String {
    if session_ended_without_fault(error) {
        format!("Session ended without fault: {error}")
    } else {
        format!("Session ended: {error}")
    }
}

fn is_connection_closed(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

#[cfg(test)]
mod public_ip_answer_tests {
    use super::*;

    #[test]
    fn the_public_ip_answer_keeps_the_octets_in_order() {
        assert_eq!(public_ip_answer(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))), [203, 0, 113, 7]);
        assert_eq!(public_ip_answer(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)), [0; 4]);
    }
}

#[cfg(test)]
mod unique_served_tests {
    use super::*;

    #[test]
    fn unique_served_bytes_caps_each_part_so_rerequests_do_not_fill_the_file() {
        let total = PARTSIZE + 1_000;
        // First part served twice; last part only half-done.
        let served = vec![PARTSIZE.saturating_mul(2), 500u64];
        assert_eq!(unique_served_bytes(&served, total), PARTSIZE + 500);
        assert!(
            unique_served_bytes(&served, total) < total,
            "re-requests must not make unique coverage look complete"
        );
    }

    /// Parts we sent some of draw as partly filled even though no part was sent
    /// whole — the peer that finishes them from other sources. A partial part
    /// never reads as empty or done, and the short last part is scaled to its
    /// own size.
    #[test]
    fn the_part_fill_shows_parts_sent_in_part() {
        let total = PARTSIZE * 2 + PARTSIZE / 2;
        let served = vec![PARTSIZE / 2, 1, PARTSIZE / 2];
        let (bitmap, count) = build_up_part_status(&served, total);
        assert_eq!(count, Some(3));
        assert_eq!(bitmap.as_deref(), Some("04"), "only the short last part is whole");
        let fill = build_up_part_fill(&served, total).unwrap();
        assert_eq!(fill.len(), 6, "one byte per part");
        let level = |i: usize| u8::from_str_radix(&fill[i * 2..i * 2 + 2], 16).unwrap();
        assert_eq!(level(0), 127, "half a part");
        assert_eq!(level(1), 1, "a single byte still shows");
        assert_eq!(level(2), 255, "the last part, sent whole at its own size");

        assert_eq!(build_up_part_fill(&[PARTSIZE - 1], PARTSIZE).as_deref(), Some("fd"), "short of whole is not whole");
        assert_eq!(build_up_part_fill(&[0, 0], PARTSIZE * 2).as_deref(), Some("0000"));
        assert_eq!(build_up_part_fill(&[PARTSIZE], 0), None, "unknown size");
        assert_eq!(
            build_up_part_fill(&[PARTSIZE], PARTSIZE * 2).as_deref(),
            Some("0000"),
            "a tally for another file clears the bar rather than leaving the last one"
        );
        assert_eq!(build_up_part_fill(&[], PARTSIZE * 2).as_deref(), Some("0000"), "nothing sent yet");
    }

    #[test]
    fn unique_served_bytes_empty_or_unknown_size_is_zero() {
        assert_eq!(unique_served_bytes(&[PARTSIZE], 0), 0);
        assert_eq!(unique_served_bytes(&[], PARTSIZE), 0);
    }

    /// Issue 115. A compressed block credits the peer with the payload it
    /// represents while the socket, and therefore the bandwidth limiter, only
    /// carries the compressed bytes. Both figures have to reach the consumer
    /// intact and unswapped: the row's speed is compared against the configured
    /// cap and added up against the status-bar total, which are wire figures,
    /// while credits and the all-time statistics want the payload.
    ///
    /// Deliberately asymmetric values — passing the same counter twice, which
    /// is what the bug was, cannot satisfy this.
    #[test]
    fn a_progress_event_keeps_payload_and_wire_bytes_apart() {
        let payload: u64 = 1_000_000;
        let wire: u64 = 400_000;
        let kind = upload_progress_kind(payload, wire, PARTSIZE, &[payload], None);

        let UploadEventKind::Progress {
            uploaded,
            uploaded_wire,
            ..
        } = kind
        else {
            panic!("upload_progress_kind must build a Progress event");
        };
        assert_eq!(uploaded, payload, "credits and statistics want the payload");
        assert_eq!(
            uploaded_wire, wire,
            "the displayed rate must come from what the limiter was charged"
        );
        assert!(
            uploaded_wire < uploaded,
            "a compressed block sends fewer bytes than it delivers — if these \
             are ever equal the caller has passed one counter twice, which is \
             the bug this pins"
        );
    }

    /// A peer that never claimed Unicode support gets a label it can actually
    /// decode, and the request it echoes back still resolves to the folder.
    ///
    /// The round trip is the point: the label we send is the only string the
    /// peer has to ask with, so folding the answer without also accepting the
    /// folded form in `OP_ASKSHAREDFILESDIR` would leave the directory visible
    /// and permanently un-openable.
    #[test]
    fn a_non_unicode_peer_gets_a_label_it_can_decode() {
        type Server = UploadHandler;
        let folder = "Música";

        let unicode = Server::name_for_peer(folder, true);
        assert_eq!(unicode, folder, "a Unicode peer gets the name unchanged");

        let folded = Server::name_for_peer(folder, false);
        assert!(folded.is_ascii(), "ASCII decodes the same in every codepage");
        assert_eq!(folded, "M_sica");
        assert_eq!(
            folded.chars().count(),
            folder.chars().count(),
            "one substitute per character, as eMule's ANSI conversion does"
        );

        // Folding is applied to the label, not the path, so it is the same
        // string on both sides of the exchange.
        assert_eq!(
            Server::name_for_peer(&folded, false),
            folded,
            "already-ASCII labels are left alone, so the match is stable"
        );

        // An ASCII folder is untouched either way — the common case pays nothing.
        assert_eq!(Server::name_for_peer("Videos", false), "Videos");
        assert_eq!(Server::name_for_peer("Videos", true), "Videos");
    }

    fn browse_entry(folder: &str, name: &str) -> (String, BrowseEntry) {
        (
            folder.to_string(),
            ("00".repeat(16), name.to_string(), 1, String::new()),
        )
    }

    /// A shared folder in this platform's own form (`C:\A\Music`, `/c/A/Music`),
    /// since the label is its last component as the OS splits it.
    fn share_path(drive: char, parts: &[&str]) -> String {
        let mut path = if cfg!(windows) {
            std::path::PathBuf::from(format!("{drive}:\\"))
        } else {
            std::path::PathBuf::from(format!("/{}", drive.to_ascii_lowercase()))
        };
        path.extend(parts);
        path.to_string_lossy().into_owned()
    }

    fn decode_dir_labels(buf: &[u8]) -> Vec<String> {
        let count = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
        let mut rest = &buf[4..];
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let len = u16::from_le_bytes(rest[..2].try_into().unwrap()) as usize;
            out.push(String::from_utf8(rest[2..2 + len].to_vec()).unwrap());
            rest = &rest[2 + len..];
        }
        assert!(rest.is_empty());
        out
    }

    /// eMule asks for every directory it is sent, so the list must never be
    /// longer than the per-session answer allowance — otherwise an honest
    /// browse of a large library runs past it and is charged as abuse.
    #[test]
    fn dir_browse_list_is_capped_and_overflow_stays_reachable() {
        let max = MAX_DIR_BROWSE_ANSWERS_PER_SESSION as usize;
        let files: Vec<_> = (0..max + 50)
            .map(|i| browse_entry(&share_path('C', &["Share", &format!("dir{i}")]), &format!("f{i}")))
            .collect();
        let listing = DirBrowseListing::build(files, true, max);

        let labels = decode_dir_labels(&listing.encode_dirs());
        assert_eq!(labels.len(), max);
        assert_eq!(labels[0], "dir0", "advertised in index order");
        assert_eq!(
            labels.last().map(String::as_str),
            Some(super::super::messages::OP_OTHER_SHARED_FILES)
        );
        assert!(!labels.contains(&format!("dir{}", max - 1)));

        let other = listing.files_in(super::super::messages::OP_OTHER_SHARED_FILES);
        assert_eq!(other.len(), 51, "every overflow folder's files are kept");
        assert_eq!(listing.files_in("dir0").len(), 1);
        assert!(listing.files_in(&format!("dir{}", max + 10)).is_empty());
        assert!(listing.files_in("never-sent").is_empty());
    }

    #[test]
    fn dir_browse_list_under_cap_is_one_entry_per_label() {
        let files = vec![
            browse_entry(&share_path('C', &["A", "Music"]), "a"),
            browse_entry(&share_path('D', &["B", "Music"]), "b"),
            browse_entry(&share_path('C', &["Videos"]), "c"),
            browse_entry(&share_path('C', &["A", "Music"]), "d"),
        ];
        let listing = DirBrowseListing::build(files, true, 256);
        assert_eq!(decode_dir_labels(&listing.encode_dirs()), ["Music", "Videos"]);
        let names: Vec<_> = listing.files_in("Music").iter().map(|e| e.1.as_str()).collect();
        assert_eq!(names, ["a", "b", "d"]);
    }

    /// The listing is keyed by the label as sent, so the folded name a
    /// non-Unicode peer echoes back resolves, and a Unicode peer's exact
    /// request never lands on a different folder that folds onto it.
    #[test]
    fn dir_browse_lookup_matches_the_label_the_peer_was_sent() {
        let files = vec![
            browse_entry(&share_path('C', &["Música"]), "x"),
            browse_entry(&share_path('C', &["M_sica"]), "y"),
        ];

        let folded = DirBrowseListing::build(files.clone(), false, 256);
        assert_eq!(decode_dir_labels(&folded.encode_dirs()), ["M_sica"]);
        assert_eq!(folded.files_in("M_sica").len(), 2);

        let unicode = DirBrowseListing::build(files, true, 256);
        assert_eq!(unicode.files_in("Música").len(), 1);
        assert_eq!(unicode.files_in("M_sica")[0].1, "y");
    }

    #[test]
    fn already_sent_ranges_are_dropped_on_exact_match_only() {
        let sent = HashSet::from([(0, EMBLOCKSIZE), (EMBLOCKSIZE, EMBLOCKSIZE * 2)]);
        let offsets = vec![
            (0, EMBLOCKSIZE),
            (EMBLOCKSIZE * 2, EMBLOCKSIZE * 3),
            (EMBLOCKSIZE, EMBLOCKSIZE * 2),
            (0, EMBLOCKSIZE + 1),
        ];
        assert_eq!(
            filter_already_sent_ranges(offsets, &sent),
            vec![(EMBLOCKSIZE * 2, EMBLOCKSIZE * 3), (0, EMBLOCKSIZE + 1)]
        );
    }

    #[test]
    fn already_sent_filter_is_noop_when_nothing_has_been_sent() {
        let sent = HashSet::new();
        let offsets = vec![(0, 100), (100, 200)];
        assert_eq!(filter_already_sent_ranges(offsets.clone(), &sent), offsets);
    }

    #[test]
    fn padding_only_requestparts_still_reset_idle_but_garbage_does_not() {
        let fresh = std::time::Duration::from_secs(1);
        assert!(requestparts_resets_idle(1, 0, fresh));
        assert!(requestparts_resets_idle(0, 3, fresh));
        assert!(requestparts_resets_idle(180 * 1024, 2, fresh));
        assert!(!requestparts_resets_idle(0, 0, fresh));
    }

    /// Padding keeps a pipelined peer's slot, but must not keep the slot of a
    /// peer that stopped taking data: re-asking for ranges it already has was
    /// enough to defeat `SLOT_IDLE_TIMEOUT_SECS` entirely, leaving the hour-long
    /// session cap as the only limit — and that only applies with a queue.
    #[test]
    fn padding_stops_holding_the_slot_once_real_bytes_go_stale() {
        let stale = PADDING_KEEPALIVE_WINDOW + std::time::Duration::from_secs(1);
        assert!(
            !requestparts_resets_idle(0, 3, stale),
            "padding alone must not renew a slot that has moved no bytes for the whole window"
        );
        // Real bytes in the same batch still count, however old the last ones were.
        assert!(requestparts_resets_idle(180 * 1024, 3, stale));
        // And a peer being served continuously is never affected.
        assert!(requestparts_resets_idle(
            0,
            3,
            PADDING_KEEPALIVE_WINDOW - std::time::Duration::from_secs(1)
        ));
    }
}

#[cfg(test)]
mod friends_only_snapshot_tests {
    use super::*;

    #[test]
    fn known_met_hash_is_visible_after_replace_and_gone_after_clear() {
        let set: SharedFriendsOnlyHashes = Arc::new(std::sync::RwLock::new(Default::default()));
        let hash = [0xABu8; 16];
        assert!(
            !friends_only_snapshot_contains(&set, &hash),
            "empty snapshot must not restrict a hash"
        );
        assert!(
            !friends_only_snapshot_ready(&set),
            "snapshot must stay unread until known.met is absorbed"
        );
        replace_friends_only_hashes(&set, [hash]);
        assert!(
            friends_only_snapshot_contains(&set, &hash),
            "upload listener must see a known.met friends-only hash"
        );
        assert!(
            !friends_only_snapshot_ready(&set),
            "replacing hashes must not imply the catalog has been absorbed"
        );
        assert!(
            !friends_only_snapshot_contains(&set, &[0xCD; 16]),
            "unrelated hashes stay unrestricted"
        );
        set_friends_only_snapshot_ready(&set, true);
        assert!(friends_only_snapshot_ready(&set));
        replace_friends_only_hashes(&set, std::iter::empty());
        assert!(
            !friends_only_snapshot_contains(&set, &hash),
            "clearing friends-only must lift the upload restriction"
        );
        assert!(
            friends_only_snapshot_ready(&set),
            "clearing hashes must not un-ready the snapshot"
        );
    }

    #[test]
    fn a_catalog_found_unreadable_at_startup_unreadies_the_snapshot() {
        assert!(snapshot_is_usable(true, false));
        assert!(!snapshot_is_usable(true, true));
        assert!(!snapshot_is_usable(false, false));
    }

    #[test]
    fn an_unshared_file_is_offered_to_nobody_and_its_partial_is_not_restricted() {
        let set: SharedFriendsOnlyHashes = Arc::new(std::sync::RwLock::new(Default::default()));
        set_friends_only_snapshot_ready(&set, true);
        let hash = [0xB1u8; 16];
        let row: crate::types::FileInfo = serde_json::from_value(serde_json::json!({
            "id": "row", "name": "a.bin", "path": "/a.bin", "size": 1,
            "hash": hex::encode(hash), "extension": "bin", "modified_at": 0,
        }))
        .unwrap();
        assert!(row.shared && row_is_offered(&row, &hash, &set));

        replace_unshared_hashes(&set, crate::storage::share_intent::DeniedHashes::of(&[hash]));
        assert!(!row_is_offered(&row, &hash, &set), "the row still says shared");
        assert!(!friends_only_snapshot_contains(&set, &hash), "or a new download would be held back");

        replace_unshared_hashes(&set, Default::default());
        assert!(row_is_offered(&row, &hash, &set), "shared again");
    }

    #[test]
    fn index_miss_is_restricted_until_snapshot_is_ready() {
        assert!(
            friends_only_from_sources(false, false, None),
            "known.met-only hashes must not be treated as public before absorb"
        );
        assert!(
            !friends_only_from_sources(false, true, None),
            "after absorb, an index miss that is not in the snapshot is public"
        );
        assert!(friends_only_from_sources(true, false, Some(false)));
        assert!(
            friends_only_from_sources(false, false, Some(false)),
            "index false is not trusted until the snapshot is ready"
        );
        assert!(friends_only_from_sources(false, true, Some(true)));
        assert!(
            !friends_only_from_sources(false, true, Some(false)),
            "after absorb, a public index row is public"
        );
    }
}

#[cfg(test)]
mod scoring_tests {
    //! `score_queue_entry` against eMule's `GetScore`: the same formula for
    //! every peer, the friend-slot override and the BadGuy short-circuit.
    //! The credit-ratio formula itself is covered in `credits.rs`.
    use super::*;
    use crate::network::ed2k::credits::{CreditManager, IdentState};
    use crate::search::index::LocalIndex;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn addr() -> Option<SocketAddr> {
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            4662,
        ))
    }

    #[test]
    fn hashset_encoders_refuse_counts_that_do_not_fit_u16() {
        let md4_hashes = vec![[0x11; 16]; u16::MAX as usize + 1];
        let aich_hashes = vec![[0x22; 20]; u16::MAX as usize + 1];
        let file_hash = [0x33; 16];
        let identifier = FileIdentifier {
            md4_hash: file_hash,
            file_size: Some(1),
            aich_hash: None,
        };

        assert!(encode_legacy_hashset_response(&file_hash, &md4_hashes).is_none());
        assert!(
            encode_hashset2_response(&identifier, Some(&md4_hashes), None).is_none(),
            "HashSet2 MD4 section must not wrap its count"
        );
        assert!(
            encode_hashset2_response(&identifier, None, Some(([0x44; 20], &aich_hashes))).is_none(),
            "HashSet2 AICH section must not wrap its count"
        );
    }

    /// `unshared_purge_hashes` is the decision core of the periodic
    /// "file no longer offered" queue sweep (eMule's file-gone purge). It must
    /// evict a waiting peer only when the requested file is gone from BOTH the
    /// shared index and the download set — never while we're still sharing it
    /// or partial-seeding it mid-download — and must always leave the all-zero
    /// placeholder hash (peer queued before naming a file) alone.
    #[test]
    fn unshared_purge_keeps_shared_and_downloading_drops_orphans() {
        let shared_hash = [0x11u8; 16];
        let downloading_hash = [0x22u8; 16];
        let orphan_hash = [0x33u8; 16];
        let placeholder = [0u8; 16];

        let queued = [shared_hash, downloading_hash, orphan_hash, placeholder];
        let shared: std::collections::HashSet<[u8; 16]> = [shared_hash].into_iter().collect();
        let downloading: std::collections::HashSet<[u8; 16]> =
            [downloading_hash].into_iter().collect();

        let evict = unshared_purge_hashes(
            queued.iter(),
            |h| shared.contains(h),
            |h| downloading.contains(h),
        );

        assert_eq!(evict.len(), 1, "only the orphan should be evicted");
        assert!(evict.contains(&orphan_hash), "orphaned file must be purged");
        assert!(!evict.contains(&shared_hash), "shared file must be kept");
        assert!(
            !evict.contains(&downloading_hash),
            "partial-seeded download must be kept"
        );
        assert!(
            !evict.contains(&placeholder),
            "all-zero placeholder hash must never be purged"
        );
    }

    /// When every queued file is still accounted for (shared or downloading)
    /// the sweep evicts nothing.
    #[test]
    fn unshared_purge_empty_when_all_accounted_for() {
        let a = [0xAAu8; 16];
        let b = [0xBBu8; 16];
        let queued = [a, b];
        let shared: std::collections::HashSet<[u8; 16]> = [a].into_iter().collect();
        let downloading: std::collections::HashSet<[u8; 16]> = [b].into_iter().collect();

        let evict = unshared_purge_hashes(
            queued.iter(),
            |h| shared.contains(h),
            |h| downloading.contains(h),
        );

        assert!(evict.is_empty(), "nothing orphaned -> nothing purged");
    }

    /// Unsharing a file keeps its row in the index, so membership alone kept
    /// its waiters queued and push-granted for a file we refuse to serve.
    #[test]
    fn an_unshared_library_row_does_not_keep_its_waiters() {
        let file = |hash: [u8; 16], shared: bool| crate::types::FileInfo {
            id: hex::encode(hash),
            name: format!("{}.bin", hash[0]),
            path: format!("A/{}.bin", hash[0]),
            size: 1,
            hash: hex::encode(hash),
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            extension: "bin".to_string(),
            modified_at: 0,
            priority: "normal".to_string(),
            requests: 0,
            accepted: 0,
            bytes_transferred: 0,
            alltime_requests: 0,
            alltime_accepted: 0,
            alltime_transferred: 0,
            complete_sources: 0,
            folder: "A".to_string(),
            shared,
            friends_only: false,
            shared_kad: false,
            shared_ed2k: false,
            shared_ember: false,
        };
        let mut index = LocalIndex::new();
        index.add_files(vec![file([0x11; 16], true), file([0x22; 16], false)]);
        assert!(index_offers_hash(&index, &[0x11; 16]));
        assert!(!index_offers_hash(&index, &[0x22; 16]), "indexed, but unshared");
        assert!(!index_offers_hash(&index, &[0x33; 16]));
    }

    /// A peer that has uploaded to us, so its credit ratio rises above 1,
    /// verified from 10.0.0.1 — the address the scoring tests present.
    fn seed_emule_credits(cm: &mut CreditManager, user_hash: [u8; 16]) {
        let record = cm.get_or_create(user_hash);
        record.uploaded = 1_000_000;
        record.downloaded = 5_000_000;
        record.ident_state = IdentState::Verified;
        record.ident_ip = 0x0A00_0001;
    }

    /// eMule's `GetScore` is wait × credit ratio × file priority, with no
    /// multiplier for a peer we download from and nothing read from any
    /// other ledger — so an Ember peer scores exactly what an eMule peer with
    /// the same `user_hash` history does.
    #[test]
    fn every_peer_is_scored_by_emules_formula_alone() {
        let mut cm = CreditManager::new();
        let idx = LocalIndex::new();
        let user_hash = [0xEEu8; 16];
        seed_emule_credits(&mut cm, user_hash);

        let score = score_queue_entry(
            &cm,
            &idx,
            &QueuedPerFile::new(&[]),
            &user_hash,
            [0u8; 16],
            300,
            peer_ip_u32(addr()),
            /* emule_version */ 0x42,
            /* is_friend_slot */ false,
        );
        let ratio = cm.get_score_ratio(&user_hash, 0x0A00_0001);
        assert!(ratio > 1.0, "the fixture must earn credit, got {ratio}");
        // No file in the index scores as Normal priority (7 / 10).
        let expected = 300.0 * ratio * 0.7;
        assert!(
            (score - expected).abs() < 1e-9,
            "score {score} must be wait × ratio × priority ({expected})",
        );
    }

    #[test]
    fn friend_slot_override_dwarfs_any_credit_history() {
        let mut cm = CreditManager::new();
        let idx = LocalIndex::new();
        let user_hash = [0xEEu8; 16];
        seed_emule_credits(&mut cm, user_hash);

        let score = score_queue_entry(
            &cm,
            &idx,
            &QueuedPerFile::new(&[]),
            &user_hash,
            [0u8; 16],
            300,
            peer_ip_u32(addr()),
            0x42,
            /* is_friend_slot */ true,
        );
        assert_eq!(score, 268_435_455.0, "eMule's friend-slot score, 0x0FFFFFFF");
    }

    #[test]
    fn a_badguy_ip_scores_zero() {
        // A user_hash verified on one IP and presented from another is
        // eMule's IS_IDBADGUY, which `GetScore` returns 0 for.
        let mut cm = CreditManager::new();
        let idx = LocalIndex::new();
        let user_hash = [0xEEu8; 16];
        seed_emule_credits(&mut cm, user_hash);
        cm.check_identity_ip(user_hash, 0x0A000001); // 10.0.0.1 pinned

        let bad_addr = Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            4662,
        ));
        let score = score_queue_entry(
            &cm,
            &idx,
            &QueuedPerFile::new(&[]),
            &user_hash,
            [0u8; 16],
            300,
            peer_ip_u32(bad_addr),
            /* emule_version */ 0,
            false,
        );
        assert_eq!(score, 0.0);
    }

    #[test]
    fn soft_zone_admits_high_combined_without_wait() {
        // Newcomers scored with wait=0 must still enter soft-zone when their
        // CombinedFilePrioAndCredit beats the average (eMule AddClientToQueue).
        assert!(soft_zone_should_admit(false, 100.0, 50.0));
        assert!(!soft_zone_should_admit(false, 10.0, 50.0));
        assert!(
            soft_zone_should_admit(true, 0.0, 999.0),
            "verified friend bypasses soft zone"
        );
        assert!(
            soft_zone_should_admit(false, 50.0, 50.0),
            "equal combined is admitted"
        );
    }

    #[test]
    fn combined_prio_ignores_wait_and_scales_with_ratio() {
        let mut cm = CreditManager::new();
        let idx = LocalIndex::new();
        let user = [0xABu8; 16];
        seed_emule_credits(&mut cm, user);
        let peer_ip = u32::from_be_bytes([10, 0, 0, 1]);
        let low = combined_file_prio_and_credit(
            &cm,
            &idx,
            &QueuedPerFile::new(&[]),
            &user,
            [0u8; 16],
            peer_ip,
        );
        // Unknown file → prio 7 → combined = 10 * ratio * 7
        assert!(
            low > 0.0,
            "combined must be wait-independent and non-zero for credited peers"
        );
        let ratio = cm.get_score_ratio(&user, peer_ip);
        let expected = 10.0 * ratio * 7.0;
        assert!(
            (low - expected).abs() < 0.01,
            "got {low}, expected ~{expected}"
        );
    }

    #[test]
    fn path_b_divert_prefers_exact_hash_and_rejects_zero_hash_collision() {
        let file_a = [0x11u8; 16];
        let file_b = [0x22u8; 16];
        let user_a = [0xAAu8; 16];
        let user_b = [0xBBu8; 16];
        // Index rebuild stores zero hashes as None via reconnect_user_hash.
        let normalized = vec![
            (file_a, reconnect_user_hash(Some(user_a))),
            (file_b, reconnect_user_hash(Some([0u8; 16]))),
        ];
        assert_eq!(normalized[1].1, None);
        assert_eq!(path_b_divert_file(&normalized, user_a), Some(file_a));
        // Unknown peer Hello may match unknown-hash OnQueue rows only.
        assert_eq!(path_b_divert_file(&normalized, [0u8; 16]), Some(file_b));
        // Different known user must not steal via the unknown-hash fallback
        // while another known-hash entry exists at this IP.
        assert_eq!(path_b_divert_file(&normalized, user_b), None);
        let unknown_only = vec![(file_b, None)];
        assert_eq!(path_b_divert_file(&unknown_only, [0u8; 16]), Some(file_b));
    }

    #[test]
    fn peer_high_id_classification_trusts_client_id() {
        let addr: SocketAddr = "8.8.8.8:4662".parse().unwrap();
        let mut caps = PeerCapabilities {
            tcp_port: 4662,
            // Real LowID must NOT become dialable just because tcp_port is set.
            client_id: 12345, // < LOWID_THRESHOLD
            ..PeerCapabilities::default()
        };
        assert!(!peer_is_high_id_for_queue(&caps, addr));

        caps.client_id = crate::network::ed2k::server::LOWID_THRESHOLD;
        assert!(peer_is_high_id_for_queue(&caps, addr));

        // Omitted client_id: port + public IP heuristic.
        caps.client_id = 0;
        assert!(peer_is_high_id_for_queue(&caps, addr));

        let lan: SocketAddr = "192.168.1.2:4662".parse().unwrap();
        assert!(!peer_is_high_id_for_queue(&caps, lan));
    }

    /// eMule's friend-slot override is `IsFriend() && GetFriendSlot() &&
    /// !HasLowID()` (`UploadClient.cpp:197`). Ember had the first part and not
    /// the third, so a LowID friend took the head of the queue and held it:
    /// the override outranks every credit ratio, and a LowID peer cannot be
    /// dialled when the slot it is first in line for comes free.
    #[test]
    fn a_low_id_friend_does_not_take_the_head_of_the_queue() {
        let addr: SocketAddr = "8.8.8.8:4662".parse().unwrap();
        let high_id = PeerCapabilities {
            tcp_port: 4662,
            client_id: crate::network::ed2k::server::LOWID_THRESHOLD,
            ..PeerCapabilities::default()
        };
        let low_id = PeerCapabilities {
            tcp_port: 4662,
            client_id: 12345,
            ..PeerCapabilities::default()
        };

        assert!(friend_slot_takes_priority(true, &high_id, addr));
        assert!(
            !friend_slot_takes_priority(true, &low_id, addr),
            "a friend we cannot dial must not be handed the override"
        );
        // Friendship is still the first term: a HighID stranger gets nothing.
        assert!(!friend_slot_takes_priority(false, &high_id, addr));

        // And the override is what is actually at stake — the constant dwarfs
        // any credit differential, so this is the whole queue order.
        let cm = CreditManager::new();
        let idx = LocalIndex::new();
        let scored = |friend_slot| {
            score_queue_entry(
                &cm,
                &idx,
                &QueuedPerFile::new(&[]),
                &[0xEEu8; 16],
                [1u8; 16],
                0,
                peer_ip_u32(Some(addr)),
                0,
                friend_slot,
            )
        };
        assert_eq!(scored(true), 268_435_455.0);
        assert!(scored(false) < 268_435_455.0);
    }

    /// eMule's `UpdateAutoUpPriority`: an Auto file is scored High while at
    /// most one client waits for it, Normal up to 20, Low past that. It was
    /// scored Normal whatever its demand.
    #[test]
    fn an_auto_priority_follows_how_many_wait_for_the_file() {
        for (queued, expected) in [(0, "high"), (1, "high"), (2, "normal"), (20, "normal"), (21, "low")] {
            assert_eq!(effective_priority("auto", queued), expected, "{queued} queued");
        }
        assert_eq!(effective_priority("release", 50), "release", "only Auto moves");

        let auto_hash = [7u8; 16];
        let mut index = LocalIndex::new();
        index.add_files(vec![crate::types::FileInfo {
            id: hex::encode(auto_hash),
            name: "auto.bin".to_string(),
            path: "A/auto.bin".to_string(),
            size: 1,
            hash: hex::encode(auto_hash),
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            extension: "bin".to_string(),
            modified_at: 0,
            priority: "auto".to_string(),
            requests: 0,
            accepted: 0,
            bytes_transferred: 0,
            alltime_requests: 0,
            alltime_accepted: 0,
            alltime_transferred: 0,
            complete_sources: 0,
            folder: "A".to_string(),
            shared: true,
            friends_only: false,
            shared_kad: false,
            shared_ed2k: false,
            shared_ember: false,
        }]);
        let caps = PeerCapabilities {
            tcp_port: 4662,
            ..PeerCapabilities::default()
        };
        let queue_of = |waiting: u8| -> Vec<QueueEntry> {
            (0..waiting)
                .map(|n| {
                    let addr: SocketAddr = format!("8.8.{n}.1:4662").parse().unwrap();
                    queue_entry_from_hello(
                        QueueIdentity::UserHash([n; 16]),
                        addr,
                        [n; 16],
                        auto_hash,
                        std::time::Instant::now(),
                        &caps,
                        false,
                        false,
                        peer_ip_u32(Some(addr)),
                    )
                })
                .collect()
        };
        for (waiting, weight) in [(1u8, 0.9), (2, 0.7), (21, 0.6)] {
            let queue = queue_of(waiting);
            let queued = QueuedPerFile::new(&queue);
            assert_eq!(file_priority_weight(&index, &queued, auto_hash), weight, "{waiting} waiting");
            let copied = QueuedPerFile::of_files(queue.iter().map(|entry| entry.file_hash));
            assert_eq!(file_priority_weight(&index, &copied, auto_hash), weight, "copy, {waiting} waiting");
        }
    }

    #[test]
    fn batch_queue_ranks_match_the_per_row_rank() {
        use std::time::Duration;

        let cm = CreditManager::new();
        let idx = LocalIndex::new();
        let caps = PeerCapabilities {
            tcp_port: 4662,
            ..PeerCapabilities::default()
        };
        let now = std::time::Instant::now();
        let tied_join = now - Duration::from_secs(600);
        let rows: Vec<(u8, u64, bool)> = vec![
            (1, 120, false),
            (2, 3_000, false),
            (3, 600, false),
            (4, 600, false),
            (5, 0, true),
            (6, 45, false),
        ];
        let queue: Vec<QueueEntry> = rows
            .iter()
            .map(|&(n, waited, friend)| {
                let addr: SocketAddr = format!("8.8.8.{n}:4662").parse().unwrap();
                let join = if waited == 600 { tied_join } else { now - Duration::from_secs(waited) };
                queue_entry_from_hello(
                    QueueIdentity::UserHash([n; 16]),
                    addr,
                    [n; 16],
                    [7u8; 16],
                    join,
                    &caps,
                    friend,
                    false,
                    peer_ip_u32(Some(addr)),
                )
            })
            .collect();

        let ranks = compute_queue_ranks(&cm, &idx, &queue);
        for (entry, &rank) in queue.iter().zip(&ranks) {
            let score = score_queue_entry(
                &cm,
                &idx,
                &QueuedPerFile::new(&queue),
                &entry.user_hash,
                entry.file_hash,
                entry.join_time.elapsed().as_secs(),
                entry.credit_ip_now(),
                entry.emule_version,
                entry.is_friend_slot,
            );
            let one = compute_queue_rank(&cm, &idx, &queue, &entry.identity, score, entry.join_time);
            assert_eq!(rank, one, "row {:?}", entry.identity);
        }
        assert_eq!(ranks[4], 1, "the friend slot leads");
        assert_eq!(ranks[2], ranks[3], "an exact tie shares its rank");
    }

    /// eMule refuses to send `OP_QUEUERANKING` to a client that never proved it
    /// speaks the extended protocol, and refuses to send rank 0 at all
    /// (`UploadClient.cpp:561-565`). Ember sent both to everyone.
    #[test]
    fn queue_ranking_is_withheld_from_clients_that_cannot_read_it() {
        let mule = PeerCapabilities {
            ext_protocol: true,
            ..PeerCapabilities::default()
        };
        let donkey = PeerCapabilities::default();

        assert!(should_send_queue_ranking(&mule, 1));
        assert!(
            !should_send_queue_ranking(&donkey, 1),
            "OP_QUEUERANKING rides on OP_EMULEPROT; a plain eDonkey client has no case for it"
        );
        assert!(
            !should_send_queue_ranking(&mule, 0),
            "rank 0 is eMule's 'not on the waiting list', not a position"
        );
    }
}

#[cfg(test)]
mod browse_answer_tests {
    //! Wire-format tests for `OP_ASKSHAREDFILESANSWER` (native eMule/ed2k
    //! "View Files" browse). These lock down the exact byte layout so a
    //! future refactor can't silently break interop with real eMule/aMule
    //! clients without a failing test.
    use super::*;

    /// One small file must produce exactly: count=1, then
    /// `<hash 16><id 4><port 2>`, then `tag_count=2` covering FT_FILENAME
    /// (string) and FT_FILESIZE (uint32) — no FT_FILESIZE_HI since the file
    /// is well under the large-file boundary, and no FT_FILETYPE since the
    /// extension is unrecognized.
    #[test]
    fn encodes_single_small_file_with_expected_tags() {
        let hash_hex = "00112233445566778899aabbccddeeff".to_string(); // 16 bytes
        let files = vec![(
            hash_hex.clone(),
            "movie.unknownext".to_string(),
            12345u64,
            "unknownext".to_string(),
        )];

        let payload =
            encode_shared_files_answer(&files, 0x0100A8C0 /* 192.168.0.1 LE */, 4662, true);

        let mut pos = 0usize;
        let count = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap());
        pos += 4;
        assert_eq!(count, 1, "one shared file should yield count=1");

        let hash_bytes = hex::decode(&hash_hex).unwrap();
        assert_eq!(
            &payload[pos..pos + 16],
            &hash_bytes[..16],
            "hash must round-trip byte-for-byte"
        );
        pos += 16;

        let id = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap());
        assert_eq!(
            id, 0x0100A8C0,
            "client id must be our real id, not a magic compression id"
        );
        pos += 4;

        let port = u16::from_le_bytes(payload[pos..pos + 2].try_into().unwrap());
        assert_eq!(port, 4662);
        pos += 2;

        let tag_count = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap());
        assert_eq!(tag_count, 2, "expected FT_FILENAME + FT_FILESIZE only");
        pos += 4;

        // FT_FILENAME: type=0x02 (string), name_len=1, name_id=0x01, then u16 len + bytes.
        assert_eq!(payload[pos], 0x02);
        pos += 1;
        assert_eq!(
            u16::from_le_bytes(payload[pos..pos + 2].try_into().unwrap()),
            1
        );
        pos += 2;
        assert_eq!(payload[pos], 0x01);
        pos += 1;
        let name_len = u16::from_le_bytes(payload[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        assert_eq!(&payload[pos..pos + name_len], b"movie.unknownext");
        pos += name_len;

        // FT_FILESIZE: type=0x03 (uint32), name_len=1, name_id=0x02, u32 value.
        assert_eq!(payload[pos], 0x03);
        pos += 1;
        assert_eq!(
            u16::from_le_bytes(payload[pos..pos + 2].try_into().unwrap()),
            1
        );
        pos += 2;
        assert_eq!(payload[pos], 0x02);
        pos += 1;
        let size = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap());
        assert_eq!(size, 12345);
        pos += 4;

        assert_eq!(pos, payload.len(), "no trailing/missing bytes");
    }

    /// Files above `OLD_MAX_EMULE_FILE_SIZE` must carry an extra
    /// FT_FILESIZE_HI (0x3A) tag with the high 32 bits, matching
    /// `offer_files_chunk`'s large-file handling exactly.
    #[test]
    fn large_file_gets_filesize_hi_tag() {
        let hash_hex = "11".repeat(16);
        let big_size = OLD_MAX_EMULE_FILE_SIZE + (5u64 << 32) + 42;
        let files = vec![(hash_hex, "big.iso".to_string(), big_size, "iso".to_string())];

        let payload = encode_shared_files_answer(&files, 0, 4662, true);

        // count(4) + hash(16) + id(4) + port(2) + tag_count(4)
        let tag_count = u32::from_le_bytes(payload[26..30].try_into().unwrap());
        // FT_FILENAME + FT_FILESIZE + FT_FILESIZE_HI + FT_FILETYPE (iso -> "Iso")
        assert_eq!(tag_count, 4);

        // A peer that never told us it understands large files is not sent the
        // file at all, the way eMule filters it out of the listing. The low 32
        // bits on their own would read as a plausible small file and have it
        // ask for ranges that do not exist.
        let small_only = encode_shared_files_answer(&files, 0, 4662, false);
        assert_eq!(
            u32::from_le_bytes(small_only[0..4].try_into().unwrap()),
            0,
            "a large file must be omitted for a peer without large-file support"
        );
        assert_eq!(small_only.len(), 4, "omitted means no entry, not a stub");

        // FT_FILESIZE_HI tag header: type=0x03 (uint32), name_len=1 (LE u16:
        // 0x01, 0x00), name_id=0x3A — scan for that exact 4-byte header
        // followed by the expected high-32-bits value (5).
        let hi_value = 5u32.to_le_bytes();
        let hi_tag_present = payload
            .windows(8)
            .any(|w| w[0..4] == [0x03, 0x01, 0x00, 0x3A] && w[4..8] == hi_value);
        assert!(
            hi_tag_present,
            "expected an FT_FILESIZE_HI (0x3A) uint32 tag with value 5 for a >4GB file"
        );
    }

    /// An unshared / non-decodable hash must be skipped without aborting
    /// the whole answer — one bad index row shouldn't hide every other
    /// legitimately shared file from the requester.
    #[test]
    fn skips_entries_with_invalid_hash() {
        let good_hash = "aa".repeat(16);
        let files = vec![
            (
                "not-hex".to_string(),
                "bad.txt".to_string(),
                10,
                "txt".to_string(),
            ),
            (
                good_hash.clone(),
                "good.txt".to_string(),
                10,
                "txt".to_string(),
            ),
        ];

        let payload = encode_shared_files_answer(&files, 0, 4662, true);
        let count = u32::from_le_bytes(payload[0..4].try_into().unwrap());
        assert_eq!(
            count, 1,
            "the invalid-hash entry must be skipped, not counted"
        );
        assert_eq!(
            &payload[4..20],
            &hex::decode(good_hash).unwrap()[..],
            "surviving entry must be the good one"
        );
    }

    /// No shared files -> a well-formed empty answer (count=0), matching
    /// real eMule's behavior of answering with an empty list rather than
    /// treating "nothing shared" as a denial.
    #[test]
    fn empty_share_list_encodes_zero_count() {
        let payload = encode_shared_files_answer(&[], 0, 4662, true);
        assert_eq!(payload.len(), 4);
        assert_eq!(u32::from_le_bytes(payload[..4].try_into().unwrap()), 0);
    }

    /// A pathologically large shared library must not produce a payload
    /// that can never be delivered: our own inbound frame reader
    /// (`read_packet_after_protocol`) rejects any packet over 512 KiB
    /// outright, so `encode_shared_files_answer`'s internal byte budget
    /// must keep the *encoded* payload comfortably under that regardless
    /// of how many files are passed in — and it must still emit a
    /// well-formed, fully-decodable prefix (truncated count matches the
    /// number of entries actually written) rather than a partial/corrupt
    /// tail.
    #[test]
    fn huge_share_list_is_truncated_under_frame_size_limit() {
        let files: Vec<_> = (0..50_000u32)
            .map(|i| {
                (
                    format!("{i:032x}"),
                    format!("a-reasonably-long-file-name-{i}.mkv"),
                    123_456_789u64,
                    "mkv".to_string(),
                )
            })
            .collect();

        let payload = encode_shared_files_answer(&files, 0, 4662, true);

        assert!(
            payload.len() < 512 * 1024,
            "encoded answer must stay under the 512 KiB inbound frame cap, got {} bytes",
            payload.len()
        );

        let count = u32::from_le_bytes(payload[0..4].try_into().unwrap());
        assert!(
            (count as usize) < files.len(),
            "50,000 files with long names must be truncated, not all included"
        );
        assert!(count > 0, "truncation must still leave at least one entry");

        // The declared count must match how many entries are actually
        // decodable from the payload — i.e. truncation happened at an
        // entry boundary, not mid-entry. Tag layout per `write_ed2k_tag`:
        // type(1) + name_len(2, always 1) + name_id(1) + value, where
        // value is a u16-prefixed string for type 0x02 or a raw u32 for
        // type 0x03 (the only two tag types this encoder emits).
        let mut pos = 4usize;
        let mut decoded = 0u32;
        while pos < payload.len() {
            pos += 16 + 4 + 2; // hash + client_id + port
            let tag_count = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap());
            pos += 4;
            for _ in 0..tag_count {
                let tag_type = payload[pos];
                pos += 3; // type(1) + name_len(2, unused: always 1)
                pos += 1; // name_id(1)
                match tag_type {
                    0x02 => {
                        let str_len =
                            u16::from_le_bytes(payload[pos..pos + 2].try_into().unwrap()) as usize;
                        pos += 2 + str_len;
                    }
                    0x03 => pos += 4,
                    other => panic!("unexpected tag type {other} in test payload"),
                }
            }
            decoded += 1;
        }
        assert_eq!(
            decoded, count,
            "declared count must match the number of fully-decodable entries"
        );
    }
}

#[cfg(test)]
mod ember_session_handle_tests {
    //! Regression coverage for `med-ember-sessions-stale`: a session whose
    //! peer went silently unreachable must stop being trusted by
    //! `is_fresh()` well before the ~4.5 min `STALL_TIMEOUT` in
    //! `friend_connect.rs` finally tears it down, and `evict_stale_ember_session`
    //! must reclaim exactly (and only) such entries.
    use super::*;

    #[tokio::test]
    async fn fresh_handle_reports_fresh_until_backdated() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let handle = EmberSessionHandle::new(tx, [0u8; 32]);
        assert!(handle.is_fresh(), "a just-created handle must be fresh");

        handle.backdate_for_test(EMBER_SESSION_FRESH_SECS + 1);
        assert!(
            !handle.is_fresh(),
            "a handle with no activity in > EMBER_SESSION_FRESH_SECS must be stale"
        );
    }

    #[tokio::test]
    async fn touch_refreshes_a_backdated_handle() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let handle = EmberSessionHandle::new(tx, [0u8; 32]);
        handle.backdate_for_test(EMBER_SESSION_FRESH_SECS + 1);
        assert!(!handle.is_fresh());

        handle.touch();
        assert!(handle.is_fresh(), "touch() must reset staleness");
    }

    /// Regression for friend uploads lasting longer than
    /// `EMBER_SESSION_FRESH_SECS`: if `touch()` is only called on Ember
    /// chat/browse/keepalive (and never on OP_REQUESTPARTS), the periodic
    /// stale sweep would `close()` an otherwise healthy upload session.
    /// The upload reader now touches on every inbound packet; this test
    /// locks in that repeated file-serve-style activity keeps the handle
    /// fresh indefinitely.
    #[tokio::test]
    async fn repeated_touches_keep_handle_fresh_across_freshness_window() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let handle = EmberSessionHandle::new(tx, [0u8; 32]);

        // Simulate several "OP_REQUESTPARTS arrived" events spaced just
        // under the freshness window — the same pattern a sustained
        // friend download produces on our upload socket.
        for _ in 0..3 {
            handle.backdate_for_test(EMBER_SESSION_FRESH_SECS - 1);
            assert!(
                handle.is_fresh(),
                "activity just inside the freshness window must still count"
            );
            handle.touch();
        }
        assert!(
            handle.is_fresh(),
            "sustained inbound file-serve traffic must keep the Ember session fresh"
        );
    }

    #[tokio::test]
    async fn close_notifies_the_session_owner() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let handle = EmberSessionHandle::new(tx, [0u8; 32]);
        let mut shutdown = handle.subscribe_shutdown();

        handle.close();
        shutdown
            .changed()
            .await
            .expect("shutdown sender stays alive");
        assert!(*shutdown.borrow());
    }

    #[tokio::test]
    async fn evict_stale_ember_session_removes_only_stale_entries() {
        let sessions: EmberSessionMap = Arc::new(RwLock::new(HashMap::new()));
        let stale_hash = [0xAA; 16];
        let fresh_hash = [0xBB; 16];

        let (stale_tx, _stale_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let stale_handle = EmberSessionHandle::new(stale_tx, [0u8; 32]);
        stale_handle.backdate_for_test(EMBER_SESSION_FRESH_SECS + 1);

        let (fresh_tx, _fresh_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        let fresh_handle = EmberSessionHandle::new(fresh_tx, [0u8; 32]);

        {
            let mut map = sessions.write().await;
            map.insert(stale_hash, stale_handle);
            map.insert(fresh_hash, fresh_handle);
        }

        let evicted_stale = evict_stale_ember_session(&sessions, &stale_hash).await;
        let evicted_fresh = evict_stale_ember_session(&sessions, &fresh_hash).await;

        assert!(evicted_stale, "stale entry must be evicted");
        assert!(!evicted_fresh, "fresh entry must be left alone");

        let map = sessions.read().await;
        assert!(
            !map.contains_key(&stale_hash),
            "stale hash must no longer be present after eviction"
        );
        assert!(
            map.contains_key(&fresh_hash),
            "fresh hash must still be present"
        );
    }

    #[tokio::test]
    async fn evict_stale_ember_session_is_noop_when_absent() {
        let sessions: EmberSessionMap = Arc::new(RwLock::new(HashMap::new()));
        let evicted = evict_stale_ember_session(&sessions, &[0xCC; 16]).await;
        assert!(
            !evicted,
            "evicting an absent hash must report false, not panic"
        );
    }

    #[test]
    fn two_v1_sessions_or_nonmembers_never_gain_friend_privileges() {
        // A legacy session, even one replaying an old PoP transcript, never
        // supplies the v2-authenticated bit consumed by authorization.
        assert!(!friend_privileges_allowed(false, true));
        assert!(!friend_privileges_allowed(true, false));
        // Canonical outbound-slot ownership is not part of chat/browse auth.
        assert!(friend_privileges_allowed(true, true));
    }

    #[test]
    fn friend_priority_requires_secure_v2_not_hash_claim_alone() {
        // Document the intentional architecture: stock eMule file sockets
        // never set secure_v2_authenticated, so live_secure_friend_member
        // (and thus friend-slot priority) stays false without restoring
        // legacy PoP.
        assert!(
            !friend_privileges_allowed(false, true),
            "hash membership without secure-v2 must not authorize friend privileges"
        );
    }

    #[test]
    fn reserved_port_test_admission_rejects_long_lived_over_capacity() {
        const LIMIT: usize = 500;
        assert!(allow_long_lived_session_under_admission(
            false,
            LIMIT + RESERVED_PORT_TEST_CONNECTIONS,
            LIMIT
        ));
        assert!(allow_long_lived_session_under_admission(true, LIMIT, LIMIT));
        assert!(!allow_long_lived_session_under_admission(
            true,
            LIMIT + 1,
            LIMIT
        ));
    }

    #[tokio::test]
    async fn friend_removal_revokes_every_matching_secure_session() {
        let hash = [0xD7; 16];
        let (tx_a, _rx_a) = tokio::sync::mpsc::channel(1);
        let (tx_b, _rx_b) = tokio::sync::mpsc::channel(1);
        let a = EmberSessionHandle::new_secure(tx_a, [1; 32], hash);
        let b = EmberSessionHandle::new_secure(tx_b, [1; 32], hash);
        let mut shutdown_a = a.subscribe_shutdown();
        let mut shutdown_b = b.subscribe_shutdown();

        assert!(revoke_all_secure_sessions(hash) >= 2);
        shutdown_a.changed().await.unwrap();
        shutdown_b.changed().await.unwrap();
        assert!(*shutdown_a.borrow());
        assert!(*shutdown_b.borrow());
    }

    /// A friend's frame down one connection counts on the other one our map
    /// holds, and a connection opened while one is marked starts marked; a
    /// different friend, and a session once every earlier one is gone, do not.
    #[test]
    fn a_friends_only_mark_reaches_every_live_session_of_that_friend() {
        let hash = [0xE3; 16];
        let other = [0xE4; 16];
        let channel = || tokio::sync::mpsc::channel::<Vec<u8>>(1).0;
        let a = EmberSessionHandle::new_secure(channel(), [2; 32], hash);
        let b = EmberSessionHandle::new_secure(channel(), [2; 32], hash);
        let stranger = EmberSessionHandle::new_secure(channel(), [3; 32], other);
        assert!(!a.honours_friends_only() && !b.honours_friends_only());

        a.mark_honours_friends_only();
        assert!(b.clone().honours_friends_only(), "the duplicate is marked too");
        assert!(!stranger.honours_friends_only());

        let later = EmberSessionHandle::new_secure(channel(), [2; 32], hash);
        assert!(later.honours_friends_only(), "opened while one was marked");

        drop((a, b, later));
        let fresh = EmberSessionHandle::new_secure(channel(), [2; 32], hash);
        assert!(!fresh.honours_friends_only(), "nothing live to learn it from");

        // A pre-v2 handle has no registration; marking it stays local.
        let legacy = EmberSessionHandle::new(channel(), [2; 32]);
        legacy.mark_honours_friends_only();
        assert!(legacy.honours_friends_only());
    }

    /// The friend's `EMBER_EXT_ATTACH_WAITS` may arrive down a duplicate
    /// connection; the offers it describes are judged on the one our map
    /// holds. It is a mark of its own, not the friends-only one.
    #[test]
    fn a_holds_offers_mark_reaches_every_live_session_of_that_friend() {
        let hash = [0xE5; 16];
        let channel = || tokio::sync::mpsc::channel::<Vec<u8>>(1).0;
        let a = EmberSessionHandle::new_secure(channel(), [2; 32], hash);
        let b = EmberSessionHandle::new_secure(channel(), [2; 32], hash);
        let stranger = EmberSessionHandle::new_secure(channel(), [3; 32], [0xE6; 16]);
        assert!(!a.holds_offers() && !b.holds_offers());

        a.mark_holds_offers();
        assert!(b.holds_offers(), "the duplicate is marked too");
        assert!(!a.honours_friends_only(), "the other mark is left alone");
        assert!(!stranger.holds_offers());
        assert!(EmberSessionHandle::new_secure(channel(), [2; 32], hash).holds_offers());

        drop((a, b));
        assert!(!EmberSessionHandle::new_secure(channel(), [2; 32], hash).holds_offers());
    }

    /// Feature bits a friend announced on one session hold on its duplicates
    /// and on one opened while either is up, and on nobody else's.
    #[test]
    fn announced_features_spread_like_the_other_marks() {
        let hash = [0xE9; 16];
        let channel = || tokio::sync::mpsc::channel::<Vec<u8>>(1).0;
        let a = EmberSessionHandle::new_secure(channel(), [2; 32], hash);
        let b = EmberSessionHandle::new_secure(channel(), [2; 32], hash);
        let stranger = EmberSessionHandle::new_secure(channel(), [3; 32], [0xEA; 16]);
        let browse = super::super::messages::EMBER_FEATURE_FILTERED_BROWSE;
        assert!(!a.has_feature(browse));

        a.mark_features(super::super::messages::EMBER_FEATURES);
        assert!(b.has_feature(browse) && !stranger.has_feature(browse));
        assert!(EmberSessionHandle::new_secure(channel(), [2; 32], hash).has_feature(browse));
        drop((a, b));
        assert!(!EmberSessionHandle::new_secure(channel(), [2; 32], hash).has_feature(browse));
    }

    /// Each end of a crossed pair of dials routes through its own and reads
    /// the friend's frames on the other, so holds can be agreed over a
    /// session that never held the slot. Its end reaches the loop too, as an
    /// end of its own that neither marks the friend offline nor redials.
    #[test]
    fn a_duplicate_secure_sessions_end_reaches_the_loop() {
        let hash = [0xE7; 16];
        let channel = || tokio::sync::mpsc::channel::<Vec<u8>>(1).0;
        let duplicate = EmberSessionHandle::new_secure(channel(), [2; 32], hash);
        let id = duplicate.session_id();
        assert!(matches!(
            session_end_event(false, true, Some(hash), Some(&duplicate)),
            Some(UploadEventKind::EmberFriendSessionEnded { ember_hash, session_id })
                if ember_hash == hash && session_id == id
        ));
        assert!(matches!(
            session_end_event(true, true, Some(hash), Some(&duplicate)),
            Some(UploadEventKind::EmberFriendDisconnected { ember_hash, session_id })
                if ember_hash == hash && session_id == id
        ));
        assert!(session_end_event(false, false, Some(hash), Some(&duplicate)).is_none(), "not a friend");
        assert!(session_end_event(false, true, Some(hash), None).is_none(), "never authenticated");
        let legacy = EmberSessionHandle::new(channel(), [2; 32]);
        assert!(session_end_event(false, true, Some(hash), Some(&legacy)).is_none(), "not secure");
    }

    /// The guard owns both halves of an admission — the unit of the
    /// machine-wide budget and the per-IP count — and must release them
    /// together however the session ends.
    #[test]
    fn connection_admission_guard_releases_all_counters() {
        let per_ip = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let ip: IpAddr = "203.0.113.20".parse().unwrap();
        per_ip.lock().insert(ip, 1);
        let before = super::super::multi_source::shared_conn_snapshot().0;
        {
            let permit = super::super::multi_source::try_acquire_listener_conn(0)
                .expect("budget has room in a test process");
            assert_eq!(
                super::super::multi_source::shared_conn_snapshot().0,
                before + 1
            );
            let _guard = ConnectionAdmissionGuard::new(permit, per_ip.clone(), ip);
        }
        assert_eq!(
            super::super::multi_source::shared_conn_snapshot().0,
            before,
            "the budget unit must go back when the session ends"
        );
        assert!(!per_ip.lock().contains_key(&ip));
    }

    #[test]
    fn port_test_reserve_does_not_expand_ordinary_capacity() {
        // The listener's ceiling is `AppSettings::max_connections`, shared with
        // the download side; only the reserve on top of it is fixed here.
        const _: () = assert!(RESERVED_PORT_TEST_CONNECTIONS > 0);
        const _: () = assert!(INBOUND_PREAUTH_DEADLINE_SECS < CLIENT_TIMEOUT_SECS);
    }

    /// A waiting peer must not be able to hold a connection slot forever; that
    /// is what bounded the queue by the connection limit instead of by
    /// `MAX_UPLOAD_QUEUE_SIZE`. eMule drops the socket after
    /// `CONNECTION_TIMEOUT` and keeps the row for `MAX_PURGEQUEUETIME`.
    #[test]
    fn a_queued_socket_is_released_long_before_its_queue_row_expires() {
        // Releasing the socket must not also drop the peer's place in the queue.
        const _: () = assert!(QUEUED_SOCKET_IDLE_SECS < MAX_PURGEQUEUETIME_SECS);
        // eMule's CONNECTION_TIMEOUT (Opcodes.h:63) is 40s, and a plain waiter
        // gets none of the extensions in CClientReqSocket::CheckTimeOut.
        assert_eq!(QUEUED_SOCKET_IDLE_SECS, 40);
    }

    #[tokio::test]
    async fn emule_port_test_frame_remains_wire_compatible() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(&[OP_EMULEPROT]).await.unwrap();
        writer.write_all(&2u32.to_le_bytes()).await.unwrap();
        writer.write_all(&[OP_PORTTEST, 0x12]).await.unwrap();
        let (protocol, opcode, payload) = read_packet_async_inner(&mut reader).await.unwrap();
        assert_eq!(protocol, OP_EMULEPROT);
        assert_eq!(opcode, OP_PORTTEST);
        assert_eq!(payload, [0x12]);
    }

    #[test]
    fn upload_read_uses_pinned_handle_after_name_replacement() {
        let _registry_guard = crate::security::filesystem::test_registry_lock();
        let base = std::env::temp_dir().join(format!(
            "ember-upload-pinned-read-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let root = base.join("root");
        let data = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let shared = root.join("shared.bin");
        let moved = root.join("shared-original.bin");
        std::fs::write(&shared, b"verified").unwrap();
        let root_string = root.to_string_lossy().into_owned();
        crate::security::filesystem::initialize_approved_roots(
            &data,
            std::slice::from_ref(&root_string),
        )
        .unwrap();
        let (_, opened) = crate::security::filesystem::open_existing_approved(
            &shared,
            std::slice::from_ref(&root_string),
            false,
        )
        .unwrap();
        std::fs::rename(&shared, &moved).unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(base.join("private.bin"), &shared).unwrap();
        #[cfg(not(unix))]
        std::fs::write(&shared, b"attacker").unwrap();

        let (_, bytes) = read_upload_block(opened, 0, 8).unwrap();
        assert_eq!(bytes, b"verified");
        let _ = std::fs::remove_dir_all(base);
    }
}

#[cfg(test)]
mod handshake_read_and_identity_tests {
    use super::*;
    use std::time::Duration;

    fn emule_info_frame() -> Vec<u8> {
        let mut frame = vec![OP_EMULEPROT];
        frame.extend_from_slice(&3u32.to_le_bytes());
        frame.extend_from_slice(&[OP_EMULEINFO, 0xAB, 0xCD]);
        frame
    }

    #[tokio::test]
    async fn idle_timeout_leaves_the_stream_on_a_frame_boundary() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let idle = read_packet_if_started(
            &mut reader,
            Duration::from_millis(30),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(idle.is_none());

        writer.write_all(&emule_info_frame()).await.unwrap();
        let (protocol, opcode, payload) = read_packet_if_started(
            &mut reader,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .expect("frame after an idle timeout parses from its first byte");
        assert_eq!((protocol, opcode), (OP_EMULEPROT, OP_EMULEINFO));
        assert_eq!(payload, [0xAB, 0xCD]);
    }

    fn frame(protocol: u8, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![protocol];
        frame.extend_from_slice(&(1 + payload.len() as u32).to_le_bytes());
        frame.push(opcode);
        frame.extend_from_slice(payload);
        frame
    }

    async fn read_bytes(reader: &mut Box<dyn AsyncRead + Unpin + Send>, len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        reader.read_exact(&mut bytes).await.unwrap();
        bytes
    }

    /// A friend we are queued on matches the reconnect index on every
    /// connection it opens, so its friend session, which opens as
    /// `run_friend_session_over_transport` does, must not be taken for a slot
    /// grant, and must keep every byte for the session that serves it.
    #[tokio::test]
    async fn a_friend_session_from_a_friend_we_queue_on_is_not_a_slot_grant() {
        let file_hash = [0x5A; 16];
        let friend_user_hash = [0x17; 16];
        assert_eq!(
            path_b_divert_file(&[(file_hash, Some(friend_user_hash))], friend_user_hash),
            Some(file_hash)
        );

        let opening = [
            frame(OP_EMULEPROT, OP_EMULEINFO, &[0xAB, 0xCD]),
            frame(OP_EMULEPROT, OP_EMBER_FRIEND_REQ, b"nick"),
        ]
        .concat();
        let (mut peer, ours) = tokio::io::duplex(1024);
        peer.write_all(&opening).await.unwrap();
        let mut reader: Box<dyn AsyncRead + Unpin + Send> = Box::new(ours);
        let granted = tokio::time::timeout(
            Duration::from_secs(5),
            read_secure_slot_grant(
                &mut reader,
                tokio::time::Instant::now() + Duration::from_secs(60),
                Duration::from_secs(5),
            ),
        )
        .await
        .expect("the first packet settles it")
        .unwrap();
        assert!(!granted);
        assert_eq!(read_bytes(&mut reader, opening.len()).await, opening);
    }

    /// A secure push-grant's serve loop opens with the accept, behind what
    /// `run_session` sends first; the download worker reads it all as sent.
    #[tokio::test]
    async fn a_secure_slot_grant_is_taken_at_its_accept_and_loses_nothing() {
        let sent = [
            frame(OP_EMULEPROT, OP_SECIDENTSTATE, &[2, 1, 2, 3, 4]),
            frame(OP_EMULEPROT, OP_EMBER_FRIEND_REQ, b"nick"),
            frame(OP_EDONKEYHEADER, OP_ACCEPTUPLOADREQ, &[]),
        ]
        .concat();
        let (mut peer, ours) = tokio::io::duplex(1024);
        peer.write_all(&sent).await.unwrap();
        let mut reader: Box<dyn AsyncRead + Unpin + Send> = Box::new(ours);
        assert!(read_secure_slot_grant(
            &mut reader,
            tokio::time::Instant::now() + Duration::from_secs(60),
            Duration::from_secs(5),
        )
        .await
        .unwrap());
        assert_eq!(read_bytes(&mut reader, sent.len()).await, sent);
    }

    /// More than a granter ever sends ahead of its accept is no grant, and
    /// reading stops there rather than holding every packet that comes.
    #[tokio::test]
    async fn packets_past_what_a_granter_sends_first_are_not_a_slot_grant() {
        let challenge = frame(OP_EMULEPROT, OP_SECIDENTSTATE, &[2, 1, 2, 3, 4]);
        let sent = [
            challenge.clone(),
            challenge.clone(),
            challenge,
            frame(OP_EDONKEYHEADER, OP_ACCEPTUPLOADREQ, &[]),
        ]
        .concat();
        let (mut peer, ours) = tokio::io::duplex(1024);
        peer.write_all(&sent).await.unwrap();
        let mut reader: Box<dyn AsyncRead + Unpin + Send> = Box::new(ours);
        assert!(!read_secure_slot_grant(
            &mut reader,
            tokio::time::Instant::now() + Duration::from_secs(60),
            Duration::from_secs(5),
        )
        .await
        .unwrap());
        assert_eq!(read_bytes(&mut reader, sent.len()).await, sent, "nothing lost");
    }

    /// A peer that waits for us to speak is waited on only until the deadline,
    /// and what it sent and sends next still parses from the start.
    #[tokio::test]
    async fn a_peer_that_goes_quiet_is_not_a_slot_grant_once_the_deadline_passes() {
        let challenge = frame(OP_EMULEPROT, OP_SECIDENTSTATE, &[2, 1, 2, 3, 4]);
        let (mut peer, ours) = tokio::io::duplex(1024);
        peer.write_all(&challenge).await.unwrap();
        let mut reader: Box<dyn AsyncRead + Unpin + Send> = Box::new(ours);
        let granted = tokio::time::timeout(
            Duration::from_secs(5),
            read_secure_slot_grant(
                &mut reader,
                tokio::time::Instant::now() + Duration::from_millis(30),
                Duration::from_secs(5),
            ),
        )
        .await
        .expect("bounded by the deadline")
        .unwrap();
        assert!(!granted);

        peer.write_all(&emule_info_frame()).await.unwrap();
        assert_eq!(read_bytes(&mut reader, challenge.len()).await, challenge);
        let (protocol, opcode, payload) = read_packet_async_inner(&mut reader).await.unwrap();
        assert_eq!((protocol, opcode), (OP_EMULEPROT, OP_EMULEINFO));
        assert_eq!(payload, [0xAB, 0xCD]);
    }

    #[tokio::test]
    async fn a_frame_that_stalls_midway_is_an_error_not_an_idle_timeout() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let frame = emule_info_frame();
        writer.write_all(&frame[..3]).await.unwrap();
        let err = read_packet_if_started(
            &mut reader,
            Duration::from_secs(5),
            Duration::from_millis(30),
        )
        .await
        .expect_err("partially consumed frame must not report Ok(None)");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn first_claimed_ember_identity_is_locked_for_the_session() {
        let a = [0xA1; 16];
        let b = [0xB2; 16];
        let pk_a = [0x11; 32];
        let pk_b = [0x22; 32];

        assert!(!ember_hello_identity_changed(None, None, a, None));
        assert!(!ember_hello_identity_changed(Some(a), None, a, None));
        assert!(!ember_hello_identity_changed(Some(a), None, [0u8; 16], None));
        assert!(!ember_hello_identity_changed(Some(a), None, a, Some(pk_a)));
        assert!(!ember_hello_identity_changed(Some(a), Some(pk_a), a, Some(pk_a)));

        assert!(ember_hello_identity_changed(Some(a), None, b, None));
        assert!(ember_hello_identity_changed(Some(a), Some(pk_a), a, Some(pk_b)));
        assert!(ember_hello_identity_changed(Some(a), Some(pk_a), b, Some(pk_a)));
    }
}

#[cfg(test)]
mod abuse_and_seniority_tests {
    //! Regression coverage for the upload-side defences that were either
    //! missing a bound or punishing honest peers.
    use super::*;

    /// Repeated asks for one file we will not serve are one probe, not many;
    /// only distinct hashes approach the ban.
    #[test]
    fn file_not_found_ban_counts_distinct_hashes() {
        let mut tracker = AbuseTracker::new();
        let ip: std::net::IpAddr = "198.51.100.7".parse().unwrap();
        for _ in 0..50 {
            assert!(!tracker.record_file_not_found(ip, [0x11; 16]));
        }
        for n in 0..(MAX_FILE_NOT_FOUND as u8 - 1) {
            assert!(!tracker.record_file_not_found(ip, [n + 0x20; 16]));
        }
        assert!(tracker.record_file_not_found(ip, [0xEE; 16]), "the 11th distinct hash bans");
    }

    /// A lapsed ban used to stop every counter until the ten-minute cleanup.
    #[test]
    fn an_address_is_metered_again_as_soon_as_its_ban_runs_out() {
        let mut tracker = AbuseTracker::new();
        let ip: std::net::IpAddr = "198.51.100.8".parse().unwrap();
        for n in 0..=MAX_FILE_NOT_FOUND as u8 {
            tracker.record_file_not_found(ip, [n; 16]);
        }
        assert!(tracker.is_banned(&ip));
        tracker.entries.get_mut(&ip).unwrap().banned_until =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(1));
        assert!(!tracker.is_banned(&ip));

        assert!(!tracker.record_file_not_found(ip, [0xA0; 16]));
        assert_eq!(tracker.entries[&ip].fnf_hashes.len(), 1, "counting restarts");
        assert!(!tracker.record_request(ip));
        assert_eq!(tracker.entries[&ip].request_count, 1);
    }

    /// eMule's reader wants `size / PARTSIZE + 1` hashes for an exact
    /// multiple, the last being MD4 of the empty trailing part.
    #[test]
    fn wire_hashset_adds_the_empty_part_for_exact_multiples() {
        use digest::Digest;
        let empty: [u8; 16] = md4::Md4::digest(b"").into();
        let two = vec![[1u8; 16], [2u8; 16]];
        assert_eq!(
            wire_md4_hashset(two.clone(), PARTSIZE * 2),
            vec![[1u8; 16], [2u8; 16], empty]
        );
        assert_eq!(wire_md4_hashset(two.clone(), PARTSIZE * 2 - 1), two);
        let already = vec![[1u8; 16], [2u8; 16], empty];
        assert_eq!(wire_md4_hashset(already.clone(), PARTSIZE * 2), already);
    }

    /// A stored n+1 set passes `verify_hashset` whatever its last entry is;
    /// what goes on the wire must still end in MD4("").
    #[test]
    fn wire_hashset_replaces_a_stray_trailing_entry_with_the_empty_part() {
        use digest::Digest;
        let empty: [u8; 16] = md4::Md4::digest(b"").into();
        let stray = vec![[1u8; 16], [2u8; 16], [0xEE; 16]];
        assert_eq!(
            wire_md4_hashset(stray, PARTSIZE * 2),
            vec![[1u8; 16], [2u8; 16], empty]
        );
        let one_part_stray = vec![[1u8; 16], [0xEE; 16]];
        assert_eq!(
            wire_md4_hashset(one_part_stray, PARTSIZE),
            vec![[1u8; 16], empty]
        );
    }

    /// eMule lists our address beside each browsed file only when it is one a
    /// peer can dial.
    #[test]
    fn browse_answer_names_us_only_as_a_highid() {
        let high = u32::from_le_bytes([203, 0, 113, 7]);
        assert_eq!(browse_answer_owner(high, 4662), (high, 4662));
        assert_eq!(browse_answer_owner(0x0012_3456, 4662), (0, 0));
        assert_eq!(browse_answer_owner(1, 4662), (0, 0));
        assert_eq!(browse_answer_owner(0, 4662), (0, 0));
    }

    /// The purge clock has to be the last *request*, not the join time, or a peer
    /// that re-asks exactly as the protocol tells it to is still evicted an hour
    /// after it arrived — and a peer behind a long queue can then never reach the
    /// front, because the list turns over faster than its wait matures.
    #[test]
    fn a_re_asking_peer_survives_the_purge_while_a_silent_one_does_not() {
        let hour = std::time::Duration::from_secs(MAX_PURGEQUEUETIME_SECS + 60);
        let long_ago = std::time::Instant::now() - hour;

        // Both joined over an hour ago. One has just re-asked.
        let mut faithful = queue_entry(None, None);
        faithful.join_time = long_ago;
        faithful.last_request = std::time::Instant::now();

        let mut silent = queue_entry(None, None);
        silent.join_time = long_ago;
        silent.last_request = long_ago;

        let purged = |e: &QueueEntry| e.last_request.elapsed().as_secs() >= MAX_PURGEQUEUETIME_SECS;
        assert!(
            !purged(&faithful),
            "a peer that re-asked keeps its place, and keeps its accrued seniority"
        );
        assert!(purged(&silent), "one that has gone quiet is dropped");

        // Seniority is still the join time, so re-asking must not reset the wait
        // that decides the peer's rank.
        assert!(faithful.join_time.elapsed().as_secs() >= MAX_PURGEQUEUETIME_SECS);
    }

    /// `GetTargetClientDataRate` (`UploadQueue.cpp:397-409`) is the divisor the
    /// whole apportionment rests on, and both the slot-count formula and the
    /// per-slot share read it — so its table has to be exact.
    #[test]
    fn the_per_slot_target_rate_matches_emules_table() {
        // Three slots or fewer are flat at 3 KiB/s.
        for open in 0..=3 {
            assert_eq!(target_client_data_rate(open, false), 3 * 1024);
            assert_eq!(target_client_data_rate(open, true), 2304);
        }
        // Past that, 1 KiB/s per slot...
        assert_eq!(target_client_data_rate(4, false), 4 * 1024);
        assert_eq!(target_client_data_rate(10, false), 10 * 1024);
        // ...capped at UPLOAD_CLIENT_MAXDATARATE.
        assert_eq!(target_client_data_rate(25, false), UPLOAD_CLIENT_MAXDATARATE);
        assert_eq!(target_client_data_rate(40, false), UPLOAD_CLIENT_MAXDATARATE);
        // The `true` variant is three quarters of it (`UploadQueue.cpp:408`).
        assert_eq!(target_client_data_rate(10, true), 10 * 1024 * 3 / 4);
    }

    /// eMule drops to one 536-byte packet at a time below 6 KiB/s for a smoother
    /// stream, and above it pairs two 1300-byte fragments so they share an ACK
    /// (`UploadBandwidthThrottler.cpp:437-443`).
    #[test]
    fn fragment_sizes_shrink_on_a_slow_uplink() {
        assert_eq!(upload_frag_sizes(1024), (536, 536));
        assert_eq!(upload_frag_sizes(6 * 1024 - 1), (536, 536));
        assert_eq!(upload_frag_sizes(6 * 1024), (1300, 2600));
        assert_eq!(upload_frag_sizes(1024 * 1024), (1300, 2600));
    }

    /// The shares handed to the fed slots must sum to the whole uplink: less
    /// wastes it, more oversubscribes it and the pacing stops meaning anything.
    #[test]
    fn the_slot_shares_add_up_to_the_whole_uplink() {
        for &(rate, open) in &[
            (1024u64 * 1024, 4usize),
            (20 * 1024, 6),
            (64 * 1024, 12),
            (256 * 1024, 30),
        ] {
            let fed = fully_fed_slot_count(rate, open);
            let total: u64 = (0..open)
                .filter_map(|i| slot_share_per_sec(rate, open, i))
                .sum();
            assert_eq!(
                total,
                rate / fed as u64 * fed as u64,
                "rate {rate} across {open} slots ({fed} fed) must apportion the whole uplink"
            );
            assert!(total <= rate, "shares must not oversubscribe {rate}");
        }
    }

    /// eMule's answer to "the rate divided by the slot count is below the
    /// per-slot minimum" is to feed *fewer slots*, not to thin every share:
    /// `maxSlot = min(listSize, allowedDataRate / targetDataRate)`
    /// (`UploadBandwidthThrottler.cpp:561-562`). The slots it leaves out stay
    /// open on the trickle.
    #[test]
    fn a_tight_uplink_feeds_fewer_slots_rather_than_thinning_every_share() {
        // 20 KiB/s over six slots: the minimum target at six slots is 4608 B/s,
        // so only four of them can be fed.
        assert_eq!(target_client_data_rate(6, true), 4608);
        assert_eq!(fully_fed_slot_count(20 * 1024, 6), 4);
        for index in 0..4 {
            assert_eq!(
                slot_share_per_sec(20 * 1024, 6, index),
                Some(5120),
                "slot {index} is inside maxSlot and owed an equal share"
            );
        }
        for index in 4..6 {
            assert_eq!(
                slot_share_per_sec(20 * 1024, 6, index),
                None,
                "slot {index} is past maxSlot and lives on the trickle"
            );
        }

        // A comfortable uplink feeds everyone.
        assert_eq!(fully_fed_slot_count(1024 * 1024, 4), 4);
        // One too thin to cover even a single slot at target feeds nobody an
        // equal share — eMule's equal-share loop simply does not execute.
        assert_eq!(fully_fed_slot_count(2000, 4), 0);
        assert_eq!(slot_share_per_sec(2000, 4, 0), None);
    }

    /// eMule appends each new slot to the end of `m_StandardOrder_list`
    /// (`UploadQueue.cpp:168`) and feeds it from index 0, so seniority — not
    /// fairness — decides who goes without when the uplink cannot cover
    /// everyone. The newest slot is the one that starves.
    #[test]
    fn slot_seniority_decides_who_goes_hungry() {
        let order = SlotOrder::default();
        let oldest = order.register();
        let middle = order.register();
        let newest = order.register();

        assert_eq!(order.position(oldest), Some((0, 3)));
        assert_eq!(order.position(middle), Some((1, 3)));
        assert_eq!(order.position(newest), Some((2, 3)));

        // 8 KiB/s over three slots: minimum target is 2304 B/s, so three slots
        // fit and all three are fed.
        assert_eq!(fully_fed_slot_count(8 * 1024, 3), 3);
        // Halve the uplink and the newest slot is the one dropped.
        assert_eq!(fully_fed_slot_count(4 * 1024, 3), 1);
        assert!(slot_share_per_sec(4 * 1024, 3, 0).is_some());
        assert!(slot_share_per_sec(4 * 1024, 3, 2).is_none());

        // Ranks close up when an older slot goes, promoting the survivors.
        order.release(oldest);
        assert_eq!(order.position(middle), Some((0, 2)));
        assert_eq!(order.position(newest), Some((1, 2)));
        assert_eq!(order.position(oldest), None);
    }

    /// `GetNeededBytes` (`EMSocket.cpp:852-895`) paces the block against a
    /// 90-second delivery deadline. A block that is keeping up needs nothing —
    /// which is what stops the trickle from becoming a second bandwidth
    /// allocator running alongside the equal-share pass.
    #[test]
    fn a_block_ahead_of_schedule_is_not_trickled() {
        use std::time::Duration;
        let block = 184_320;
        assert_eq!(
            trickle_needed_bytes(block, block, Duration::ZERO, Duration::ZERO),
            0,
            "a block that has only just started owes nothing"
        );
        assert_eq!(
            trickle_needed_bytes(
                block / 2,
                block,
                Duration::from_secs(10),
                Duration::from_secs(2)
            ),
            0,
            "half delivered in a ninth of the window is well ahead"
        );
    }

    /// The trickle threshold: a slot with nothing on the wire for a second
    /// (`UploadBandwidthThrottler.cpp:542`) is owed exactly enough to get back
    /// on the delivery schedule, rounded up.
    #[test]
    fn a_block_that_has_fallen_behind_is_trickled_enough_to_catch_up() {
        use std::time::Duration;
        // Nothing sent, halfway through the 90 s window: the schedule allows
        // 45 000 of the 90 000 bytes to still be outstanding, so it owes the
        // difference plus eMule's round-up.
        assert_eq!(
            trickle_needed_bytes(
                90_000,
                90_000,
                Duration::from_secs(45),
                Duration::from_secs(2)
            ),
            45_001
        );
        // Past the deadline, everything left is owed at once.
        assert_eq!(
            trickle_needed_bytes(
                90_000,
                90_000,
                TRICKLE_BLOCK_DEADLINE + Duration::from_secs(1),
                Duration::from_secs(2)
            ),
            90_000
        );
        // A finished or absent block is never trickled.
        assert_eq!(
            trickle_needed_bytes(0, 90_000, Duration::from_secs(60), Duration::from_secs(30)),
            0
        );
        assert_eq!(
            trickle_needed_bytes(0, 0, Duration::from_secs(60), Duration::from_secs(30)),
            0
        );
    }

    /// eMule owes an on-schedule slot a single byte once 20 seconds have passed
    /// since any send, so the socket itself cannot time out while it waits
    /// (`EMSocket.cpp:884-887`). Ember's peers apply `CONNECTION_TIMEOUT` — 40 s
    /// (`Opcodes.h:63`) — so the keepalive has to land well inside it.
    #[test]
    fn a_silent_slot_is_owed_one_byte_after_twenty_seconds() {
        use std::time::Duration;
        let block = 184_320;
        // On schedule, so the only reason to send is the socket itself.
        assert_eq!(
            trickle_needed_bytes(
                block,
                block,
                Duration::ZERO,
                TRICKLE_KEEPALIVE_AFTER - Duration::from_secs(1)
            ),
            0
        );
        assert_eq!(
            trickle_needed_bytes(block, block, Duration::ZERO, TRICKLE_KEEPALIVE_AFTER),
            1
        );
        assert!(TRICKLE_KEEPALIVE_AFTER < Duration::from_secs(40));
    }

    /// A slot only escapes its pacing on the trickle once it has been quiet for
    /// [`TRICKLE_AFTER`] *and* the packet it is holding is what eMule would now
    /// push out. Being over its share is not on its own a reason to send —
    /// otherwise the trickle would quietly become a second allocator handing
    /// every paced slot a full packet a second.
    #[test]
    fn a_slow_slot_still_receives_its_minimum_share() {
        use std::time::Duration;
        let slot = SlotBandwidth::new();
        let start = slot.last_send;
        let chunk = 10_240;

        assert!(
            !slot.wants_trickle(start, chunk),
            "a slot that just sent is not trickled"
        );
        assert!(
            !slot.wants_trickle(start + Duration::from_secs(2), chunk),
            "quiet two seconds: eMule would spend a couple of hundred bytes here, \
             far short of a whole packet"
        );
        assert!(
            !slot.wants_trickle(
                start + TRICKLE_KEEPALIVE_AFTER - Duration::from_secs(1),
                chunk
            ),
            "still inside the keepalive window"
        );
        assert!(
            slot.wants_trickle(start + TRICKLE_KEEPALIVE_AFTER, chunk),
            "a starved slot must be fed before its peer's socket timeout"
        );
        assert!(
            slot.wants_trickle(start + TRICKLE_BLOCK_DEADLINE, chunk),
            "past the packet deadline everything owed is owed at once"
        );
    }

    /// Pacing charges each grant against the slot's share, and a slot with no
    /// share at all (past `maxSlot`) is held to the trickle's own rate — one
    /// packet per delivery deadline, which is all `GetNeededBytes` grants it. An
    /// idle slot must bank no credit: eMule's budget is global and carries
    /// nothing forward per slot.
    #[test]
    fn a_slot_over_its_share_waits_in_proportion_to_what_it_sent() {
        use std::time::Duration;
        let mut slot = SlotBandwidth::new();

        // 10 240 bytes at 5 120 B/s is two seconds of debt.
        let before = std::time::Instant::now();
        slot.charge(10_240, Some(5_120));
        let owed = slot.send_by.duration_since(before);
        assert!(
            owed >= Duration::from_secs(2) && owed < Duration::from_millis(2_100),
            "expected ~2s of pacing debt, got {owed:?}"
        );

        // A share-less slot is held to the trickle rate instead.
        let mut outside = SlotBandwidth::new();
        let before = std::time::Instant::now();
        outside.charge(10_240, None);
        assert!(outside.send_by.duration_since(before) >= TRICKLE_BLOCK_DEADLINE);

        // Debt is floored at the present, so sitting idle earns nothing.
        let mut idle = SlotBandwidth::new();
        idle.send_by = std::time::Instant::now() - Duration::from_secs(30);
        let before = std::time::Instant::now();
        idle.charge(1_024, Some(1_024));
        let owed = idle.send_by.duration_since(before);
        assert!(
            owed >= Duration::from_secs(1) && owed < Duration::from_millis(1_100),
            "an idle slot must not bank credit, got {owed:?}"
        );
    }

    #[test]
    fn a_shareless_slot_builds_no_debt_and_promotion_caps_what_it_owes() {
        use std::time::Duration;
        let mut slot = SlotBandwidth::new();
        for _ in 0..100 {
            slot.charge(10_240, None);
        }
        let owed = slot.send_by.duration_since(std::time::Instant::now());
        assert!(
            owed <= TRICKLE_BLOCK_DEADLINE,
            "packets sent on spare tokens must not stack debt, got {owed:?}"
        );

        // Promoted into `maxSlot`: one packet at the new share is all it waits.
        slot.rebase(10_240, Some(10_240));
        let owed = slot.send_by.duration_since(std::time::Instant::now());
        assert!(owed <= Duration::from_secs(1), "promotion left {owed:?} of debt");

        // Debt booked at the share it still has is kept.
        slot.charge(10_240, Some(10_240));
        slot.charge(10_240, Some(10_240));
        let before = slot.send_by;
        slot.rebase(10_240, Some(10_240));
        assert_eq!(slot.send_by, before);
    }

    /// The hard limit is derived from the soft one, so the pair has to stay in
    /// eMule's relationship: `soft + max(soft, 800) / 4` (`UploadQueue.cpp:621`).
    #[test]
    fn queue_limits_match_emules_defaults() {
        assert_eq!(MAX_UPLOAD_QUEUE_SIZE, 5000, "eMule QueueSizePref 50 * 100");
        assert_eq!(HARD_UPLOAD_QUEUE_SIZE, 6250);
        assert_eq!(
            HARD_UPLOAD_QUEUE_SIZE,
            MAX_UPLOAD_QUEUE_SIZE + MAX_UPLOAD_QUEUE_SIZE.max(800) / 4
        );
    }

    fn queue_entry(last_ip: Option<IpAddr>, ember_pubkey: Option<[u8; 32]>) -> QueueEntry {
        QueueEntry {
            identity: QueueIdentity::UserHash([7u8; 16]),
            current_addr: None,
            last_ip,
            udp_port: 0,
            tcp_port: 4662,
            crypt_options: 0,
            is_high_id: true,
            user_hash: [7u8; 16],
            file_hash: [1u8; 16],
            join_time: std::time::Instant::now(),
            last_request: std::time::Instant::now(),
            add_next_connect: false,
            emule_version: 0,
            is_friend_slot: false,
            ember_pubkey,
            ember_verified: ember_pubkey.is_some(),
            peer_name: String::new(),
            client_software: String::new(),
            credit_ip: last_ip.map_or(0, queue_row_credit_ip),
            ember_features: 0,
        }
    }

    fn addr(ip: &str) -> SocketAddr {
        format!("{ip}:4662").parse().unwrap()
    }

    fn waiter(ip: &str, udp_port: u16) -> QueueEntry {
        let mut entry = queue_entry(Some(ip.parse().unwrap()), None);
        entry.udp_port = udp_port;
        entry
    }

    #[test]
    fn only_a_proven_waiter_that_adopts_secure_grants_is_dialled_securely() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
            .verifying_key()
            .to_bytes();
        let ember_hash = crate::network::ember::crypto::node_id_from_ed25519_bytes(&key).unwrap();
        let mut entry = queue_entry(Some("8.8.8.8".parse().unwrap()), Some(key));
        // A 1.7 waiter: proven, but it would not know what to do with the grant.
        assert_eq!(secure_push_grant_target(&entry), None);

        entry.ember_features = super::super::messages::EMBER_FEATURE_SECURE_PUSH_GRANT;
        assert_eq!(secure_push_grant_target(&entry), Some(ember_hash));

        // A key claimed on a plain session proves nothing.
        entry.ember_verified = false;
        assert_eq!(secure_push_grant_target(&entry), None);
    }

    /// The key a session reclaims with is the one its own state proves: on a
    /// secure-v2 session the Noise-authenticated key `run_session` copies into
    /// `hello_caps`, which a later `OP_EMBER_HELLO` cannot replace. The same
    /// key on a plain session is a claim anyone can make.
    #[test]
    fn a_relayed_peer_reclaims_its_row_only_by_proving_the_rows_key() {
        let key = [0x31u8; 32];
        let other_key = [0x32u8; 32];
        let ember_hash = [0x33u8; 16];
        let old = relayed_session_addr();
        let new = relayed_session_addr();
        let mut row = queue_entry(Some(old.ip()), Some(key));
        row.current_addr = Some(old);
        row.tcp_port = 0;
        let caps = PeerCapabilities {
            ember_hash: Some(ember_hash),
            ember_pubkey: Some(key),
            ..PeerCapabilities::default()
        };
        assert!(
            ember_hello_identity_changed(caps.ember_hash, caps.ember_pubkey, ember_hash, Some(other_key)),
            "a re-keying OP_EMBER_HELLO is refused, so the proven key stays put"
        );

        let secure_v2 = proven_session_ember_pubkey(true, &caps);
        let plain = proven_session_ember_pubkey(false, &caps);
        assert!(
            !queue_row_owned_by_session(row.current_addr, row.tcp_port, new, 0),
            "asking whether it still holds the row stays address-only"
        );
        assert!(
            queue_row_reclaimable_by_session(&row, new, 0, secure_v2),
            "the key's holder takes its row from its own lingering session"
        );
        assert!(session_may_inherit_seniority(&row, new, secure_v2));
        assert!(
            !queue_row_reclaimable_by_session(&row, new, 0, plain),
            "a claimed key proves nothing"
        );
        assert!(!session_may_inherit_seniority(&row, new, plain));

        let other = PeerCapabilities { ember_pubkey: Some(other_key), ..caps.clone() };
        assert!(
            !queue_row_reclaimable_by_session(&row, new, 0, proven_session_ember_pubkey(true, &other)),
            "nor does proof of another key"
        );
        row.ember_pubkey = None;
        assert!(!queue_row_reclaimable_by_session(&row, new, 0, secure_v2));
    }

    /// Anyone reaching us through a relay can name a verified peer's
    /// cleartext user hash. Until the session proves it, the claim must read
    /// as from a wrong address — BadGuy, no score, no credit — and proving it
    /// on the relayed session must restore all of that without moving the pin.
    #[tokio::test]
    async fn a_relayed_session_is_trusted_with_a_verified_hash_only_once_it_proves_it() {
        use super::super::credits::IdentState;
        use super::super::transfer::handle_secident_signature;
        let us = Arc::new(tokio::sync::RwLock::new(CreditManager::with_generated_keys()));
        let mut peer = CreditManager::with_generated_keys();
        let peer_hash = [0x61u8; 16];
        let our_hash = [0x62u8; 16];
        let direct: SocketAddr = "81.2.69.7:4662".parse().unwrap();
        let pin = CreditManager::ident_ip_of(direct);
        assert!(peer.set_public_key(our_hash, us.read().await.our_public_key().to_vec()));
        assert!(us.write().await.set_public_key(peer_hash, peer.our_public_key().to_vec()));
        let signed = |challenge: u32| {
            let sig = peer.create_signature_for_peer(&our_hash, challenge, 0, None);
            let mut payload = vec![sig.len() as u8];
            payload.extend_from_slice(&sig);
            payload
        };
        let score = |cm: &CreditManager, addr: SocketAddr| {
            score_queue_entry_with_prio(cm, 1.0, &peer_hash, 600, peer_ip_u32(Some(addr)), 0, false)
        };

        let mut pending = Some(7);
        assert!(handle_secident_signature(Some(&us), peer_hash, &mut pending, direct, 1, &signed(7), 0).await);
        assert_eq!(us.read().await.get_record(&peer_hash).unwrap().ident_ip, pin);

        // A stranger's relayed session claiming the hash, no SecIdent.
        let impostor = relayed_session_addr();
        assert!(!relayed_session_proves_hash(&*us.read().await, &peer_hash, false, None));
        {
            let mut cm = us.write().await;
            assert_eq!(
                cm.get_current_ident_state(&peer_hash, peer_ip_u32(Some(impostor))),
                IdentState::BadGuy
            );
            assert_eq!(score(&cm, impostor), 0.0);
            assert!(!cm.add_uploaded(peer_hash, peer_ip_u32(Some(impostor)), 4096));
            assert_eq!(cm.get_record(&peer_hash).unwrap().uploaded, 0);
        }

        // The peer itself, relayed, answering SecIdent on this session.
        let relayed = relayed_session_addr();
        let mut pending = Some(9);
        let verified_here =
            handle_secident_signature(Some(&us), peer_hash, &mut pending, relayed, 1, &signed(9), 0)
                .await;
        assert!(relayed_session_proves_hash(&*us.read().await, &peer_hash, verified_here, None));
        let proof = ProvenRelayedSession::register(relayed.ip());
        {
            let mut cm = us.write().await;
            assert_eq!(peer_ip_u32(Some(relayed)), 0);
            assert!(score(&cm, relayed) > 0.0);
            assert!(cm.add_uploaded(peer_hash, peer_ip_u32(Some(relayed)), 4096));
            assert_eq!(cm.get_record(&peer_hash).unwrap().ident_ip, pin, "the direct pin stays");
            assert_eq!(cm.get_current_ident_state(&peer_hash, pin), IdentState::Verified);
            assert_eq!(score(&cm, impostor), 0.0, "one session's proof is not another's");
        }
        drop(proof);
        assert_eq!(peer_ip_u32(Some(relayed)), UNPROVEN_RELAYED_CREDIT_IP);
    }

    /// A hash verified over a relay has no pin. Read as `Verified` from any
    /// address, it handed its credit to a direct session that only named it;
    /// only a session that proves it may have it, and the first direct proof
    /// pins the address.
    #[tokio::test]
    async fn a_hash_verified_without_a_pin_is_trusted_only_by_a_session_that_proves_it() {
        use super::super::credits::IdentState;
        use super::super::transfer::handle_secident_signature;
        let us = Arc::new(tokio::sync::RwLock::new(CreditManager::with_generated_keys()));
        let mut peer = CreditManager::with_generated_keys();
        let peer_hash = [0x81u8; 16];
        let our_hash = [0x82u8; 16];
        let direct: SocketAddr = "81.2.69.9:4662".parse().unwrap();
        let stranger: SocketAddr = "198.51.100.7:4662".parse().unwrap();
        assert!(peer.set_public_key(our_hash, us.read().await.our_public_key().to_vec()));
        assert!(us.write().await.set_public_key(peer_hash, peer.our_public_key().to_vec()));
        let signed = |challenge: u32| {
            let sig = peer.create_signature_for_peer(&our_hash, challenge, 0, None);
            let mut payload = vec![sig.len() as u8];
            payload.extend_from_slice(&sig);
            payload
        };

        let relayed = relayed_session_addr();
        let mut pending = Some(3);
        assert!(handle_secident_signature(Some(&us), peer_hash, &mut pending, relayed, 1, &signed(3), 0).await);
        assert_eq!(us.read().await.get_record(&peer_hash).unwrap().ident_ip, 0, "nothing to pin");

        {
            let mut cm = us.write().await;
            let stranger_ip = peer_ip_u32(Some(stranger));
            assert_eq!(cm.get_current_ident_state(&peer_hash, stranger_ip), IdentState::BadGuy);
            assert!(!cm.add_uploaded(peer_hash, stranger_ip, 4096));
            assert!(
                cm.secident_request_state(&peer_hash, stranger_ip, 1).is_some(),
                "a session at an unpinned address is still challenged"
            );
        }
        let proof = ProvenRelayedSession::register(relayed.ip());
        assert!(
            us.write().await.add_uploaded(peer_hash, peer_ip_u32(Some(relayed)), 4096),
            "the relayed session that proved it keeps its credit"
        );
        drop(proof);

        let mut pending = Some(5);
        assert!(handle_secident_signature(Some(&us), peer_hash, &mut pending, direct, 1, &signed(5), 0).await);
        let mut cm = us.write().await;
        assert_eq!(cm.get_record(&peer_hash).unwrap().ident_ip, CreditManager::ident_ip_of(direct));
        assert!(cm.add_uploaded(peer_hash, peer_ip_u32(Some(direct)), 4096));
        assert_eq!(
            cm.get_current_ident_state(&peer_hash, peer_ip_u32(Some(stranger))),
            IdentState::BadGuy
        );
        assert_eq!(cm.get_record(&peer_hash).unwrap().uploaded, 8192);
    }

    #[test]
    fn a_noise_identity_proves_a_relayed_hash_only_where_secident_tied_them() {
        use super::super::credits::IdentState;
        let user_hash = [0x71u8; 16];
        let ember = [0x72u8; 16];
        let other = [0x73u8; 16];
        let mut cm = CreditManager::new();
        cm.set_ident_state(user_hash, IdentState::Verified);
        assert!(!relayed_session_proves_hash(&cm, &user_hash, false, Some(ember)));

        cm.restore_proven_ember_hash(user_hash, ember);
        assert!(relayed_session_proves_hash(&cm, &user_hash, false, Some(ember)));
        assert!(!relayed_session_proves_hash(&cm, &user_hash, false, Some(other)));
        assert!(
            !relayed_session_proves_hash(&cm, &user_hash, false, None),
            "a plain session has no Noise identity to offer"
        );

        cm.set_ember_hash(user_hash, other);
        assert!(
            !relayed_session_proves_hash(&cm, &user_hash, false, Some(ember)),
            "not while another identity holds the friend link"
        );
    }

    /// A waiter that queued under a verified peer's cleartext hash and hung up
    /// was scored with IP 0, "nothing to compare", and so with the victim's
    /// ratio. It is judged by the address its session left, as eMule judges a
    /// disconnected client by the IP it kept.
    #[test]
    fn a_disconnected_row_is_scored_by_the_credit_ip_its_session_left() {
        use super::super::credits::IdentState;
        let victim = [0xA7u8; 16];
        let pin: IpAddr = "81.2.69.7".parse().unwrap();
        let mut cm = CreditManager::new();
        {
            let record = cm.get_or_create(victim);
            record.uploaded = 1_000_000;
            record.downloaded = 5_000_000;
            record.ident_state = IdentState::Verified;
            record.ident_ip = queue_row_credit_ip(pin);
        }
        let idx = LocalIndex::new();
        let waited = std::time::Instant::now() - std::time::Duration::from_secs(600);
        let row = |user_hash: [u8; 16], ip: &str| {
            let mut e = queue_entry(Some(ip.parse().unwrap()), None);
            e.identity = QueueIdentity::UserHash(user_hash);
            e.user_hash = user_hash;
            e.join_time = waited;
            e
        };
        let score = |e: &QueueEntry| {
            score_queue_entry(
                &cm,
                &idx,
                &QueuedPerFile::new(&[]),
                &e.user_hash,
                e.file_hash,
                600,
                e.credit_ip_now(),
                e.emule_version,
                e.is_friend_slot,
            )
        };

        let impostor = row(victim, "198.51.100.9");
        let stranger = row([0xB8; 16], "198.51.100.10");
        assert_eq!(impostor.current_addr, None, "the impostor has hung up");
        assert_eq!(score(&impostor), 0.0, "scored as the BadGuy it is");
        let queue = vec![impostor.clone(), stranger.clone()];
        let (best, _) =
            best_waiter(&cm, &idx, &QueuedPerFile::new(&queue), &queue, &HashSet::new(), |_| true)
                .unwrap();
        assert_eq!(best.identity, stranger.identity, "the victim's ratio buys the impostor nothing");
        assert_eq!(compute_queue_ranks(&cm, &idx, &queue), vec![2, 1]);

        let real = row(victim, "81.2.69.7");
        assert!(score(&real) > score(&stranger), "the real peer's row keeps its credit");

        let mut friend = impostor.clone();
        friend.is_friend_slot = true;
        assert_eq!(score(&friend), 268_435_455.0, "a friend slot still overrides");

        // A relayed session that proved the hash leaves 0 on its row.
        let stand_in = relayed_session_addr();
        let mut relayed = row(victim, "198.51.100.11");
        relayed.current_addr = Some(stand_in);
        relayed.credit_ip = peer_ip_u32(Some(stand_in));
        assert_eq!(score(&relayed), 0.0, "unproven, it reads as BadGuy");
        let proof = ProvenRelayedSession::register(stand_in.ip());
        let mut queue = vec![relayed];
        rebind_queue_credit_ip(&mut queue, stand_in, peer_ip_u32(Some(stand_in)));
        let mut relayed = queue.pop().unwrap();
        relayed.current_addr = None;
        drop(proof);
        assert!(score(&relayed) > 0.0, "and keeps its credit after it hangs up");

        // A row restored from the last session is judged by its last address.
        assert_eq!(queue_row_credit_ip(pin), CreditManager::ident_ip_of(SocketAddr::new(pin, 0)));
        assert_eq!(
            queue_row_credit_ip(stand_in.ip()),
            UNPROVEN_RELAYED_CREDIT_IP,
            "a stand-in from no live session proves nothing"
        );
    }

    /// Ending a slot for an unservable file gives up the slot and the friend
    /// slot, zeroes the tally and coverage, and reports the row's end once.
    #[test]
    fn ending_a_slot_tears_it_down_and_reports_the_row_once() {
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let holders = Arc::new(parking_lot::Mutex::new(HashSet::new()));
        let mut guard = UploadSlotGuard::new(
            active.clone(),
            Arc::new(tokio::sync::Notify::new()),
            holders.clone(),
            Arc::new(SlotOrder::default()),
        );
        let identity = QueueIdentity::UserHash([0x91; 16]);
        assert!(guard.try_activate(4, &identity));
        let friend_slot = Arc::new(parking_lot::Mutex::new(None));
        let claim = FriendSlotClaim::new(friend_slot.clone());
        assert!(claim.try_hold());

        let mut transfer_id = Some("row".to_string());
        let (mut uploaded, mut wire, mut payload) = (0u64, 0u64, 0u64);
        let mut served = vec![0u64; 2];
        let mut coverage = vec![(0, 10)];
        let mut sent: HashSet<(u64, u64)> = [(0, 10)].into_iter().collect();
        let mut end = |transfer_id: &mut Option<String>, guard: &mut UploadSlotGuard| {
            end_upload_slot(
                guard,
                &claim,
                transfer_id,
                SlotTally {
                    uploaded: &mut uploaded,
                    uploaded_wire: &mut wire,
                    slot_payload: &mut payload,
                    served_bytes_per_part: &mut served,
                    served_coverage: &mut coverage,
                    sent_blocks: &mut sent,
                },
                PARTSIZE * 2,
                UNSERVABLE_FILE_SLOT_END,
            )
        };
        let first = end(&mut transfer_id, &mut guard).expect("the row gets its end");
        assert_eq!(first.transfer_id, "row");
        assert!(matches!(
            &first.kind,
            UploadEventKind::Failed { error } if error == UNSERVABLE_FILE_SLOT_END
        ));
        assert!(end(&mut transfer_id, &mut guard).is_none(), "and only once");

        assert!(!guard.is_active());
        assert_eq!(active.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert!(!holders.lock().contains(&identity));
        assert!(friend_slot.lock().is_none(), "the friend slot goes with the slot");
        assert_eq!((uploaded, wire, payload), (0, 0, 0));
        assert!(served.is_empty() && coverage.is_empty() && sent.is_empty());
    }

    /// A slot that did move bytes before its file stopped resolving reports
    /// what it served, not a failure.
    #[test]
    fn a_slot_that_served_bytes_ends_as_a_completed_row() {
        let mut guard = UploadSlotGuard::new(
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(parking_lot::Mutex::new(HashSet::new())),
            Arc::new(SlotOrder::default()),
        );
        let claim = FriendSlotClaim::new(Arc::new(parking_lot::Mutex::new(None)));
        let mut transfer_id = Some("row".to_string());
        let (mut uploaded, mut wire, mut payload) = (4096u64, 4096u64, 4096u64);
        let mut served = vec![4096u64];
        let event = end_upload_slot(
            &mut guard,
            &claim,
            &mut transfer_id,
            SlotTally {
                uploaded: &mut uploaded,
                uploaded_wire: &mut wire,
                slot_payload: &mut payload,
                served_bytes_per_part: &mut served,
                served_coverage: &mut Vec::new(),
                sent_blocks: &mut HashSet::new(),
            },
            PARTSIZE,
            UNSERVABLE_FILE_SLOT_END,
        )
        .unwrap();
        assert!(matches!(event.kind, UploadEventKind::Completed { full_file: false }));
    }

    #[test]
    fn a_relayed_session_over_its_request_count_is_closed_not_banned() {
        assert_eq!(request_count_ban(relayed_session_addr()), RequestCountBan::SessionOnly);
        assert_eq!(
            request_count_ban("81.2.69.7:4662".parse().unwrap()),
            RequestCountBan::Address(Ipv4Addr::new(81, 2, 69, 7))
        );
        assert_eq!(
            request_count_ban("[::ffff:81.2.69.7]:4662".parse().unwrap()),
            RequestCountBan::Address(Ipv4Addr::new(81, 2, 69, 7))
        );

        // The count itself runs on the relayed session as on any other.
        let stand_in = relayed_session_addr();
        let mut tracker = FileRequestTracker::new();
        let id = QueueIdentity::from_peer([0x92; 16], stand_in);
        let hash = [0x93u8; 16];
        tracker.record_request(id.clone(), stand_in.ip(), hash, false, false);
        let mut banned = false;
        for _ in 0..BADCLIENTBAN {
            backdate(&mut tracker, &id, hash, 1);
            banned |= tracker.record_request(id.clone(), stand_in.ip(), hash, false, false);
        }
        assert!(banned, "a relayed session's repeat requests still add up");
    }

    #[tokio::test]
    async fn a_session_that_ended_without_fault_is_told_from_the_peers_fault() {
        let stalled: anyhow::Error =
            std::io::Error::new(std::io::ErrorKind::TimedOut, FaultlessSessionEnd::WriteStalled)
                .into();
        let limiter =
            anyhow::Error::from(FaultlessSessionEnd::LimiterStopped).context("serving a block");
        let panicked: anyhow::Error = tokio::spawn(async { panic!("disk read") })
            .await
            .unwrap_err()
            .into();
        for ours in [&stalled, &limiter, &panicked] {
            assert!(session_ended_without_fault(ours), "{ours:#}");
            assert!(crate::network::bans::is_neutral_upload_failure(&zero_byte_session_failure(
                ours
            )));
        }

        let reset: anyhow::Error =
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset by peer").into();
        let malformed = anyhow::anyhow!("RequestParts too short");
        for theirs in [&reset, &malformed] {
            assert!(!session_ended_without_fault(theirs), "{theirs:#}");
            assert!(!crate::network::bans::is_neutral_upload_failure(&zero_byte_session_failure(
                theirs
            )));
        }
    }

    #[test]
    fn a_push_grant_in_flight_entry_is_released_even_by_a_panic() {
        let set: Arc<parking_lot::Mutex<HashSet<QueueIdentity>>> = Default::default();
        let identity = QueueIdentity::UserHash([9u8; 16]);
        let claim = PushGrantInFlight::claim(&set, identity.clone()).unwrap();
        assert!(
            PushGrantInFlight::claim(&set, identity.clone()).is_none(),
            "one dial per identity"
        );
        drop(claim);
        assert!(set.lock().is_empty());

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _claim = PushGrantInFlight::claim(&set, identity.clone()).unwrap();
            panic!("connect_and_serve panicked");
        }));
        assert!(panicked.is_err());
        assert!(set.lock().is_empty(), "the identity can be dialed again");
    }

    #[test]
    fn push_grant_picker_skips_banned_backed_off_and_in_flight_rows() {
        let e = waiter("81.2.69.7", 4672);
        let none = HashSet::new();
        let no_backoff = HashMap::new();
        let never = |_: &[u8; 16], _: &SocketAddr| false;
        assert!(push_grant_dialable(&e, &none, &no_backoff, never));

        let banned_hash = |h: &[u8; 16], _: &SocketAddr| *h == [7u8; 16];
        assert!(!push_grant_dialable(&e, &none, &no_backoff, banned_hash));
        let banned_ip = |_: &[u8; 16], a: &SocketAddr| *a == addr("81.2.69.7");
        assert!(!push_grant_dialable(&e, &none, &no_backoff, banned_ip));

        let mut backoff = HashMap::new();
        backoff.insert(
            e.identity.clone(),
            std::time::Instant::now() + std::time::Duration::from_secs(PUSH_GRANT_BACKOFF_SECS),
        );
        assert!(!push_grant_dialable(&e, &none, &backoff, never));

        let in_flight: HashSet<QueueIdentity> = [e.identity.clone()].into_iter().collect();
        assert!(!push_grant_dialable(&e, &in_flight, &no_backoff, never));

        let mut connected = e.clone();
        connected.current_addr = Some(addr("81.2.69.7"));
        assert!(!push_grant_dialable(&connected, &none, &no_backoff, never));
    }

    /// Only a dial that never reached the peer drops its waiter, and only the
    /// row it dialled, still unbound and not re-asked since the dial began.
    #[test]
    fn an_unreached_push_grant_dial_drops_only_the_silent_waiter() {
        let reached: anyhow::Result<()> = Err(anyhow::anyhow!("push-grant session: no free upload slot"));
        let unreached: anyhow::Result<()> = Err(PeerNotReached("tcp connect timeout".into()).into());
        assert!(!peer_not_reached(&Ok(())));
        assert!(!peer_not_reached(&reached));
        assert!(peer_not_reached(&unreached));
        assert!(peer_not_reached(&unreached.map_err(|e| e.context("dialing"))));

        let dialed_at = std::time::Instant::now();
        let mut silent = waiter("81.2.69.7", 4672);
        silent.last_request = dialed_at
            .checked_sub(std::time::Duration::from_secs(60))
            .expect("clock far enough along");
        assert!(dropped_after_unreached_dial(&silent, &silent.identity, dialed_at));

        let mut asked_again = silent.clone();
        asked_again.last_request = dialed_at + std::time::Duration::from_secs(1);
        assert!(!dropped_after_unreached_dial(&asked_again, &silent.identity, dialed_at));

        let mut connected = silent.clone();
        connected.current_addr = Some(addr("81.2.69.7"));
        assert!(!dropped_after_unreached_dial(&connected, &silent.identity, dialed_at));

        let mut someone_else = silent.clone();
        someone_else.identity = QueueIdentity::UserHash([0x42; 16]);
        assert!(!dropped_after_unreached_dial(&someone_else, &silent.identity, dialed_at));
    }

    /// A connect that fails on our side, with no network or nothing to dial
    /// from, says nothing about the waiter; one the peer's side refused does.
    #[test]
    fn only_a_peer_side_connect_failure_counts_as_not_reached() {
        use std::io::{Error, ErrorKind};
        for ours in [ErrorKind::NetworkDown, ErrorKind::NetworkUnreachable, ErrorKind::AddrNotAvailable] {
            assert!(local_connect_failure(&Error::from(ours)), "{ours:?}");
        }
        for theirs in [ErrorKind::ConnectionRefused, ErrorKind::HostUnreachable, ErrorKind::TimedOut] {
            assert!(!local_connect_failure(&Error::from(theirs)), "{theirs:?}");
        }
    }

    #[test]
    fn push_grant_picker_skips_rows_at_undialable_addresses() {
        let none = HashSet::new();
        let no_backoff = HashMap::new();
        let never = |_: &[u8; 16], _: &SocketAddr| false;
        for ip in ["192.168.1.5", "10.0.0.2", "100.64.3.4", "0.0.0.0", "0.0.0.9", "127.0.0.1"] {
            let e = waiter(ip, 4672);
            assert!(!push_grant_dialable(&e, &none, &no_backoff, never), "{ip}");
        }
        assert!(!push_grant_ip_dialable("::ffff:192.168.1.5".parse().unwrap()));
        assert!(push_grant_ip_dialable("81.2.69.7".parse().unwrap()));
    }

    #[test]
    fn a_refused_peer_loses_its_row_but_not_someone_elses() {
        let refused = waiter("203.0.113.7", 4672);
        let mut other = waiter("198.51.100.9", 4672);
        other.identity = QueueIdentity::UserHash([9u8; 16]);
        other.user_hash = [9u8; 16];
        let mut queue = vec![refused.clone(), other.clone()];
        remove_refused_queue_row(&mut queue, &refused.identity, addr("203.0.113.7"), 4662, None);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].identity, other.identity);

        // A row bound live from another address is a different client using
        // (or spoofing) the same identity; refusing this one must not evict it.
        let mut bound_elsewhere = refused.clone();
        bound_elsewhere.current_addr = Some(addr("192.0.2.1"));
        let mut queue = vec![bound_elsewhere];
        remove_refused_queue_row(&mut queue, &refused.identity, addr("203.0.113.7"), 4662, None);
        assert_eq!(queue.len(), 1);
    }

    /// The row's identity is the cleartext Hello hash. A peer replaying a
    /// waiter's hash from its own address, with a mod string AntiLeech refuses,
    /// must not take the real waiter's disconnected row down with it.
    #[test]
    fn a_replayed_hash_refused_elsewhere_keeps_the_real_waiters_row() {
        let victim = waiter("203.0.113.7", 4672);
        let attacker = addr("198.51.100.66");
        let mut queue = vec![victim.clone()];
        remove_refused_queue_row(&mut queue, &victim.identity, attacker, 4662, None);
        assert_eq!(queue.len(), 1, "an unverified claim from a new address evicts nothing");

        // An unverified claim naming the row's key is still only a claim.
        let key = [0x42u8; 32];
        let mut ember_victim = queue_entry(Some("203.0.113.7".parse().unwrap()), Some(key));
        ember_victim.udp_port = 4672;
        let caps = PeerCapabilities { ember_pubkey: Some(key), ..PeerCapabilities::default() };
        let mut queue = vec![ember_victim.clone()];
        remove_refused_queue_row(
            &mut queue,
            &ember_victim.identity,
            attacker,
            4662,
            proven_session_ember_pubkey(false, &caps),
        );
        assert_eq!(queue.len(), 1);

        // Proof of possession for the row's key is the same peer on a new address.
        remove_refused_queue_row(
            &mut queue,
            &ember_victim.identity,
            attacker,
            4662,
            proven_session_ember_pubkey(true, &caps),
        );
        assert!(queue.is_empty());
    }

    /// A banned hash is refused for the hash itself, so every unbound row it
    /// holds goes wherever the refused session connects from.
    #[test]
    fn a_banned_hash_loses_its_row_from_any_address() {
        let banned = waiter("203.0.113.7", 4672);
        let mut queue = vec![banned.clone()];
        remove_banned_hash_queue_rows(&mut queue, banned.user_hash, addr("198.51.100.66"), 4662);
        assert!(queue.is_empty());
    }

    /// Every queued socket is released after `QUEUED_SOCKET_IDLE_SECS`, so a
    /// waiter known by user hash is disconnected nearly all the time it waits.
    /// Its UDP re-asks used to match nothing that refreshed its purge clock,
    /// so each waiter fell off the list an hour after its last TCP visit while
    /// still re-asking every 29 minutes — capping the queue at about an hour of
    /// arrivals, well below aMule on the same share.
    #[test]
    fn a_disconnected_waiter_is_found_by_its_last_address() {
        let queue = vec![waiter("203.0.113.7", 4672)];
        assert!(queue[0].current_addr.is_none());
        let from: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(find_udp_reasker(&queue, from, 4672, &[1u8; 16]), Some(0));
        // A NAT may remap the UDP port; alone at its address, it still matches.
        assert_eq!(find_udp_reasker(&queue, from, 50_000, &[1u8; 16]), Some(0));
    }

    #[test]
    fn the_udp_port_alone_is_not_an_identity() {
        // eMule's default UDP port is shared by countless clients, so a
        // stranger re-asking from it must not inherit someone else's place.
        let queue = vec![waiter("203.0.113.7", 4672)];
        let stranger: IpAddr = "198.51.100.9".parse().unwrap();
        assert_eq!(find_udp_reasker(&queue, stranger, 4672, &[1u8; 16]), None);
    }

    #[test]
    fn waiters_behind_one_address_are_told_apart_by_port() {
        let queue = vec![waiter("203.0.113.7", 4672), waiter("203.0.113.7", 4673)];
        let from: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(find_udp_reasker(&queue, from, 4673, &[1u8; 16]), Some(1));
        assert_eq!(find_udp_reasker(&queue, from, 4672, &[1u8; 16]), Some(0));
        // Neither port: ambiguous, so neither is claimed.
        assert_eq!(find_udp_reasker(&queue, from, 9_999, &[1u8; 16]), None);
    }

    #[test]
    fn udp_reask_matching_ignores_ipv4_mapping_and_other_files() {
        let queue = vec![waiter("203.0.113.7", 4672)];
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        assert_eq!(find_udp_reasker(&queue, mapped, 4672, &[1u8; 16]), Some(0));
        let from: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(find_udp_reasker(&queue, from, 4672, &[2u8; 16]), None);
    }

    #[test]
    fn a_udp_reask_does_not_revive_a_row_past_its_purge_time() {
        let mut stale = waiter("203.0.113.7", 4672);
        stale.last_request = std::time::Instant::now()
            - std::time::Duration::from_secs(MAX_PURGEQUEUETIME_SECS + 1);
        let from: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(find_udp_reasker(&[stale], from, 4672, &[1u8; 16]), None);
    }

    fn udp_rank_inputs(
        queue: Vec<QueueEntry>,
    ) -> (
        UploadQueueRef,
        Arc<tokio::sync::RwLock<CreditManager>>,
        Arc<tokio::sync::RwLock<LocalIndex>>,
    ) {
        (
            Arc::new(tokio::sync::Mutex::new(queue)),
            Arc::new(tokio::sync::RwLock::new(CreditManager::new())),
            Arc::new(tokio::sync::RwLock::new(LocalIndex::new())),
        )
    }

    #[tokio::test]
    async fn a_banned_hash_reasking_over_udp_loses_its_row_and_gets_no_rank() {
        let mut other = waiter("198.51.100.9", 4672);
        other.identity = QueueIdentity::UserHash([9u8; 16]);
        other.user_hash = [9u8; 16];
        let (queue, cm, idx) = udp_rank_inputs(vec![waiter("203.0.113.7", 4672), other]);
        let from: IpAddr = "203.0.113.7".parse().unwrap();
        let banned = |h: &[u8; 16]| *h == [7u8; 16];

        let found = udp_queue_rank_with_bans(&queue, &cm, &idx, from, 4672, &[1u8; 16], banned).await;
        assert_eq!(found, UdpReasker::Banned);
        let left = queue.lock().await;
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].user_hash, [9u8; 16]);
    }

    #[tokio::test]
    async fn a_queued_udp_reasker_gets_its_rank_and_user_hash() {
        let (queue, cm, idx) = udp_rank_inputs(vec![waiter("203.0.113.7", 4672)]);
        let from: IpAddr = "203.0.113.7".parse().unwrap();
        let found =
            udp_queue_rank_with_bans(&queue, &cm, &idx, from, 4672, &[1u8; 16], |_| false).await;
        assert_eq!(found, UdpReasker::Queued { rank: 1, user_hash: Some([7u8; 16]) });
        let stranger: IpAddr = "198.51.100.1".parse().unwrap();
        let found =
            udp_queue_rank_with_bans(&queue, &cm, &idx, stranger, 4672, &[1u8; 16], |_| false)
                .await;
        assert_eq!(found, UdpReasker::NotQueued);
    }

    #[tokio::test]
    async fn purging_a_banned_hash_drops_its_rows_however_bound() {
        let mut bound = waiter("203.0.113.7", 4672);
        bound.current_addr = Some(addr("203.0.113.7"));
        let mut other = waiter("198.51.100.9", 4672);
        other.user_hash = [9u8; 16];
        let (queue, _, _) = udp_rank_inputs(vec![bound, waiter("198.51.100.5", 4672), other]);
        assert_eq!(purge_queue_rows_for_banned_hash(&queue, &[7u8; 16]).await, 2);
        assert_eq!(queue.lock().await.len(), 1);
        assert_eq!(purge_queue_rows_for_banned_hash(&queue, &[0u8; 16]).await, 0);
    }

    #[test]
    fn relayed_sessions_get_their_own_undialable_addresses() {
        let a = relayed_session_addr();
        let b = relayed_session_addr();
        assert_ne!(a, b);
        for addr in [a, b] {
            assert!(is_relayed_session_ip(addr.ip()));
            assert_ne!(addr.ip(), RELAYED_SESSIONS_KEY);
            assert!(!push_grant_ip_dialable(addr.ip()));
        }
        assert!(!is_relayed_session_ip("81.2.69.7".parse().unwrap()));
    }

    /// Anyone can open a stream as a peer relay, so its address keeps the cap
    /// it had before stand-ins, and a reconnect through it does not refill the
    /// uncached-hash budget.
    #[test]
    fn a_peer_relay_is_held_to_the_per_address_cap_and_carries_the_budget() {
        let per_ip = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let relay: IpAddr = "81.2.69.9".parse().unwrap();
        let held: Vec<RelayedAdmission> = (0..MAX_CONNECTIONS_PER_IP)
            .map(|_| {
                RelayedAdmission::admit(&per_ip, relay, relayed_session_addr().ip())
                    .expect("under the cap")
            })
            .collect();
        assert!(
            RelayedAdmission::admit(&per_ip, relay, relayed_session_addr().ip()).is_none(),
            "one relay address cannot take every relayed slot"
        );
        let first = held[0].stand_in;
        assert_eq!(budget_ip(first), relay, "the budget is the relay's");
        let other: IpAddr = "81.2.69.10".parse().unwrap();
        let elsewhere = RelayedAdmission::admit(&per_ip, other, relayed_session_addr().ip());
        assert!(elsewhere.is_some(), "another relay has its own");

        drop(held);
        assert!(!per_ip.lock().contains_key(&relay), "ending the sessions frees the relay");
        assert_eq!(budget_ip(first), first, "and forgets the stand-in");
        let direct: IpAddr = "81.2.69.7".parse().unwrap();
        assert_eq!(budget_ip(direct), direct);
    }

    #[test]
    fn relayed_waiters_share_one_wider_queue_cap_instead_of_the_relays_ip() {
        let relayed_row = |n: u8| {
            let mut e = queue_entry(Some(relayed_session_addr().ip()), None);
            e.identity = QueueIdentity::UserHash([n; 16]);
            e.user_hash = [n; 16];
            e
        };
        let newcomer = QueueIdentity::UserHash([200u8; 16]);
        let ip = relayed_session_addr().ip();
        let mut queue: Vec<QueueEntry> = (0..MAX_QUEUE_ENTRIES_PER_IP as u8).map(relayed_row).collect();
        assert!(!queue_ip_cap_reached(&queue, &newcomer, ip), "three relayed friends are not one IP");
        queue = (0..(MAX_RELAYED_SESSIONS * MAX_QUEUE_ENTRIES_PER_IP) as u8)
            .map(relayed_row)
            .collect();
        assert!(queue_ip_cap_reached(&queue, &newcomer, ip));

        let direct: Vec<QueueEntry> = (0..MAX_QUEUE_ENTRIES_PER_IP as u8)
            .map(|n| {
                let mut e = waiter("81.2.69.7", 4672);
                e.identity = QueueIdentity::UserHash([n; 16]);
                e
            })
            .collect();
        assert!(queue_ip_cap_reached(&direct, &newcomer, "81.2.69.7".parse().unwrap()));
        assert!(!queue_ip_cap_reached(&direct, &newcomer, "81.2.69.8".parse().unwrap()));
    }

    #[test]
    fn only_one_session_at_a_time_holds_the_friend_slot() {
        let holder = Arc::new(parking_lot::Mutex::new(None));
        let first = FriendSlotClaim::new(holder.clone());
        let second = FriendSlotClaim::new(holder.clone());
        assert!(first.try_hold());
        assert!(first.try_hold(), "holding it again is idempotent");
        assert!(!second.try_hold());
        first.release();
        assert!(second.try_hold());
        drop(second);
        assert!(first.try_hold(), "a dropped claim gives the slot back");
    }

    #[test]
    fn source_exchange_answers_follow_emules_rare_and_common_intervals() {
        let mut limiter = SxAnswerLimiter::new();
        let from: IpAddr = "81.2.69.20".parse().unwrap();
        let asker = (QueueIdentity::UserHash([3u8; 16]), from);
        let t0 = std::time::Instant::now();
        let at = |secs: u64| t0 + std::time::Duration::from_secs(secs);
        assert!(limiter.try_answer(&asker, t0, true, 10));
        assert!(!limiter.try_answer(&asker, at(60), true, 10), "a re-ask a minute later");
        // Rare part file: once per 40 min, less the latency allowance.
        assert!(limiter.try_answer(&asker, at(40 * 60), true, RARE_FILE));
        // Common, or complete: four times as long.
        assert!(!limiter.try_answer(&asker, at(40 * 60 + 41 * 60), true, RARE_FILE + 1));
        assert!(!limiter.try_answer(&asker, at(40 * 60 + 41 * 60), false, 1));
        assert!(limiter.try_answer(&asker, at(40 * 60 + 160 * 60), false, 1));
        // Another asker has its own clock.
        assert!(limiter.try_answer(
            &(QueueIdentity::UserHash([4u8; 16]), from),
            at(40 * 60 + 160 * 60),
            false,
            1
        ));
        // As does someone elsewhere naming the same hash, so claiming a
        // hash cannot start its owner's wait.
        let spoofer: IpAddr = "81.2.69.21".parse().unwrap();
        assert!(limiter.try_answer(&(asker.0.clone(), spoofer), at(40 * 60 + 160 * 60), false, 1));
        assert!(!limiter.try_answer(&asker, at(40 * 60 + 160 * 60 + 60), false, 1));
    }

    #[test]
    fn source_exchange_limiter_stays_bounded() {
        let mut limiter = SxAnswerLimiter::new();
        let now = std::time::Instant::now();
        for n in 0..(MAX_SX_ANSWER_ASKERS as u32 + 10) {
            let ip = IpAddr::V4(Ipv4Addr::from(0x5100_0000 + n));
            assert!(limiter.try_answer(&(QueueIdentity::Ip(ip), ip), now, false, 0));
        }
        assert!(limiter.last_answered.len() <= MAX_SX_ANSWER_ASKERS);
    }

    #[test]
    fn an_empty_source_answer_is_recognised_in_either_format() {
        let mut v1 = vec![0u8; 16];
        v1.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(sx_answer_source_count(SxAnswerKind::V1(4), &v1), 0);
        let mut v2 = vec![4u8];
        v2.extend_from_slice(&[0u8; 16]);
        v2.extend_from_slice(&3u16.to_le_bytes());
        assert_eq!(sx_answer_source_count(SxAnswerKind::V2(4), &v2), 3);
        assert_eq!(sx_answer_source_count(SxAnswerKind::V2(4), &[4u8; 3]), 0);
    }

    #[test]
    fn file_desc_is_utf8_only_for_a_unicode_peer() {
        let unicode = encode_file_desc(4, "naïve", true);
        assert_eq!(unicode[0], 4);
        assert_eq!(&unicode[1..5], &6u32.to_le_bytes());
        assert_eq!(&unicode[5..], "naïve".as_bytes());
        let ansi = encode_file_desc(4, "naïve", false);
        assert_eq!(&ansi[1..5], &5u32.to_le_bytes());
        assert_eq!(&ansi[5..], b"na?ve");
    }

    #[test]
    fn file_requests_end_the_pre_request_phase_and_handshake_packets_do_not() {
        assert!(is_file_request_opcode(OP_EDONKEYHEADER, OP_SETREQFILEID));
        assert!(is_file_request_opcode(OP_EDONKEYHEADER, OP_STARTUPLOADREQ));
        assert!(is_file_request_opcode(OP_EMULEPROT, OP_MULTIPACKET_EXT2));
        assert!(!is_file_request_opcode(OP_EMULEPROT, OP_EMULEINFO));
        assert!(!is_file_request_opcode(OP_EMULEPROT, OP_SECIDENTSTATE));
        assert!(!is_file_request_opcode(OP_EDONKEYHEADER, OP_HELLO));
    }

    #[test]
    fn overlapping_resends_count_each_byte_once() {
        let mut coverage = Vec::new();
        assert_eq!(add_served_coverage(&mut coverage, 0, 100), vec![(0, 100)]);
        assert_eq!(add_served_coverage(&mut coverage, 50, 150), vec![(100, 150)]);
        assert_eq!(add_served_coverage(&mut coverage, 0, 150), Vec::<(u64, u64)>::new());
        assert_eq!(add_served_coverage(&mut coverage, 200, 300), vec![(200, 300)]);
        assert_eq!(
            add_served_coverage(&mut coverage, 120, 260),
            vec![(150, 200)],
            "a range spanning a gap fills only the gap"
        );
        assert_eq!(coverage, vec![(0, 300)]);

        let total = PARTSIZE;
        let mut served = vec![0u64; 1];
        let mut coverage = Vec::new();
        for start in (0..total).step_by(90 * 1024) {
            let end = (start + 180 * 1024).min(total);
            for (s, e) in add_served_coverage(&mut coverage, start, end) {
                mark_served_parts(&mut served, s, e - s);
            }
            if end >= total / 2 {
                break;
            }
        }
        assert!(unique_served_bytes(&served, total) < total, "half a part is not the whole");
    }

    fn backdate(
        tracker: &mut FileRequestTracker,
        id: &QueueIdentity,
        hash: [u8; 16],
        secs: u64,
    ) {
        tracker.entries.get_mut(&(id.clone(), hash)).unwrap().0 =
            std::time::Instant::now() - std::time::Duration::from_secs(secs);
    }

    fn ident(ip: &str) -> QueueIdentity {
        QueueIdentity::Ip(ip.parse().unwrap())
    }

    const STRIKE_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 1));

    /// Two eMules behind one NAT are two clients, and eMule's own
    /// `AddRequestCount` counts per client. Sharing one counter meant their
    /// ordinary interleaved requests looked like a single peer re-asking
    /// inside `MIN_REQUESTTIME`, and `BADCLIENTBAN` then banned the whole
    /// address — everyone behind it — for seven days.
    #[test]
    fn two_clients_behind_one_address_do_not_share_a_strike_counter() {
        let mut tracker = FileRequestTracker::new();
        let hash = [7u8; 16];
        let a = QueueIdentity::UserHash([0xAA; 16]);
        let b = QueueIdentity::UserHash([0xBB; 16]);

        // Both clients ask, then each re-asks immediately. Per-identity that
        // is one strike each, nowhere near BADCLIENTBAN.
        assert!(!tracker.record_request(a.clone(), STRIKE_IP, hash, false, false));
        assert!(!tracker.record_request(b.clone(), STRIKE_IP, hash, false, false));
        backdate(&mut tracker, &a, hash, 1);
        backdate(&mut tracker, &b, hash, 1);
        assert!(!tracker.record_request(a.clone(), STRIKE_IP, hash, false, false));
        assert!(
            !tracker.record_request(b.clone(), STRIKE_IP, hash, false, false),
            "one client's re-ask must not push another client toward a ban"
        );
        assert_eq!(tracker.entries[&(a, hash)].1, 1);
        assert_eq!(tracker.entries[&(b, hash)].1, 1);
    }

    /// `bad_count` only ever rose, and `cleanup_stale` keyed expiry on a
    /// timestamp every request refreshed — so two infractions an arbitrary
    /// distance apart earned a seven-day ban.
    /// eMule cannot hand one client two slots: `AttachToAlreadyKnown` merges a
    /// second connection from a known peer into the existing `CUpDownClient`,
    /// so the slot belongs to the client. Admission here was a bare counter with
    /// no identity component, so one peer opening `MAX_CONNECTIONS_PER_IP`
    /// sockets and saying Hello with the same user hash on each could take a
    /// slot per socket while the waiting list was empty.
    #[test]
    fn one_identity_cannot_hold_two_upload_slots() {
        use std::sync::atomic::Ordering;
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let notify = Arc::new(tokio::sync::Notify::new());
        let holders = Arc::new(parking_lot::Mutex::new(HashSet::new()));
        let peer = QueueIdentity::UserHash([0xA1; 16]);
        let other = QueueIdentity::UserHash([0xB2; 16]);

        let order = Arc::new(SlotOrder::default());
        let mut first = UploadSlotGuard::new(
            active.clone(),
            notify.clone(),
            holders.clone(),
            order.clone(),
        );
        let mut second = UploadSlotGuard::new(
            active.clone(),
            notify.clone(),
            holders.clone(),
            order.clone(),
        );
        let mut third = UploadSlotGuard::new(
            active.clone(),
            notify.clone(),
            holders.clone(),
            order.clone(),
        );

        assert!(first.try_activate(4, &peer));
        assert!(
            !second.try_activate(4, &peer),
            "a second connection from the same client must not take another slot"
        );
        assert!(
            third.try_activate(4, &other),
            "a different client must be unaffected"
        );
        assert_eq!(active.load(Ordering::Relaxed), 2);

        // Releasing frees the identity for a later session.
        first.deactivate();
        assert_eq!(active.load(Ordering::Relaxed), 1);
        assert!(
            second.try_activate(4, &peer),
            "the identity is claimable again once its slot is released"
        );
        assert_eq!(active.load(Ordering::Relaxed), 2);
    }

    /// A second connection under a slot holder's identity can wait for another
    /// file while the first is served. Picking it for the next slot granted
    /// nothing — `try_activate` refuses it and every other waiter defers to the
    /// pick — so one peer could keep every free slot empty.
    #[test]
    fn a_top_waiter_that_already_holds_a_slot_yields_the_free_slot_to_the_next_waiter() {
        let cm = CreditManager::new();
        let idx = LocalIndex::new();

        let holder_hash = [0xA1; 16];
        let mut holder_row = waiter("203.0.113.7", 4672);
        holder_row.identity = QueueIdentity::UserHash(holder_hash);
        holder_row.user_hash = holder_hash;
        holder_row.file_hash = [2u8; 16];
        holder_row.current_addr = Some(addr("203.0.113.7"));
        holder_row.join_time = std::time::Instant::now() - std::time::Duration::from_secs(600);

        let mut next = waiter("198.51.100.9", 4672);
        next.identity = QueueIdentity::UserHash([0xB2; 16]);
        next.user_hash = [0xB2; 16];
        next.current_addr = Some(addr("198.51.100.9"));
        next.join_time = std::time::Instant::now() - std::time::Duration::from_secs(60);

        let queue = vec![next.clone(), holder_row.clone()];
        let queued = QueuedPerFile::new(&queue);
        let pick = |slot_holders: &HashSet<QueueIdentity>| {
            best_waiter(&cm, &idx, &queued, &queue, slot_holders, |e| e.current_addr.is_some())
                .map(|(e, _)| e.identity.clone())
        };
        assert_eq!(
            pick(&HashSet::new()),
            Some(holder_row.identity.clone()),
            "the longer wait is the top scorer"
        );

        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let notify = Arc::new(tokio::sync::Notify::new());
        let holders = Arc::new(parking_lot::Mutex::new(HashSet::new()));
        let order = Arc::new(SlotOrder::default());
        let guard = || {
            UploadSlotGuard::new(active.clone(), notify.clone(), holders.clone(), order.clone())
        };
        let mut serving = guard();
        assert!(serving.try_activate(4, &holder_row.identity));

        let picked = pick(&holders.lock().clone());
        assert_eq!(picked, Some(next.identity.clone()));
        let mut granted = guard();
        assert!(
            granted.try_activate(4, &picked.unwrap()),
            "the free slot must go to the next waiter"
        );
        assert_eq!(active.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[test]
    fn a_well_spaced_request_pays_down_an_earlier_strike() {
        let mut tracker = FileRequestTracker::new();
        let id = ident("203.0.113.9");
        let hash = [3u8; 16];

        tracker.record_request(id.clone(), STRIKE_IP, hash, false, false);
        backdate(&mut tracker, &id, hash, 1);
        assert!(!tracker.record_request(id.clone(), STRIKE_IP, hash, false, false));
        assert_eq!(tracker.entries[&(id.clone(), hash)].1, 1);

        backdate(&mut tracker, &id, hash, MIN_REQUESTTIME_SECS + 1);
        assert!(!tracker.record_request(id.clone(), STRIKE_IP, hash, false, false));
        assert_eq!(
            tracker.entries[&(id, hash)].1,
            0,
            "waiting out the window must clear the strike, not leave it on the record"
        );
    }

    /// Our own uploader rotates a peer out with `OP_OUTOFPARTREQS` roughly
    /// every 9.3 MB, so the peer that answers must not be charged for the
    /// re-request we asked it to send.
    #[test]
    fn a_requeue_we_asked_for_is_not_held_against_the_peer() {
        let mut tracker = FileRequestTracker::new();
        let id = ident("203.0.113.10");
        let hash = [4u8; 16];

        tracker.record_request(id.clone(), STRIKE_IP, hash, false, false);
        backdate(&mut tracker, &id, hash, 1);
        assert!(!tracker.record_request(id.clone(), STRIKE_IP, hash, false, false));

        tracker.forgive_requeue(id.clone(), hash);
        backdate(&mut tracker, &id, hash, 1);
        assert!(
            !tracker.record_request(id, STRIKE_IP, hash, false, false),
            "a forgiven rotation must not leave the peer one request from a ban"
        );
    }

    #[test]
    fn back_to_back_requests_inside_the_window_still_ban() {
        let mut tracker = FileRequestTracker::new();
        let id = ident("203.0.113.11");
        let hash = [5u8; 16];

        tracker.record_request(id.clone(), STRIKE_IP, hash, false, false);
        let mut banned = false;
        for _ in 0..BADCLIENTBAN {
            backdate(&mut tracker, &id, hash, 1);
            banned |= tracker.record_request(id.clone(), STRIKE_IP, hash, false, false);
        }
        assert!(banned, "the ban must stay reachable for a genuinely abusive peer");
    }

    #[test]
    fn strikes_primed_under_a_user_hash_do_not_ban_another_address() {
        let mut tracker = FileRequestTracker::new();
        let id = QueueIdentity::UserHash([0xCC; 16]);
        let hash = [8u8; 16];
        let primer: IpAddr = "198.51.100.30".parse().unwrap();
        let victim: IpAddr = "198.51.100.31".parse().unwrap();

        tracker.record_request(id.clone(), primer, hash, false, false);
        for _ in 0..BADCLIENTBAN - 1 {
            backdate(&mut tracker, &id, hash, 1);
            assert!(!tracker.record_request(id.clone(), primer, hash, false, false));
        }
        backdate(&mut tracker, &id, hash, 1);
        assert!(
            !tracker.record_request(id.clone(), victim, hash, false, false),
            "the request that would cross BADCLIENTBAN came from a different address"
        );
        assert_eq!(tracker.entries[&(id.clone(), hash)].1, 0);

        let mapped: IpAddr = "::ffff:198.51.100.31".parse().unwrap();
        backdate(&mut tracker, &id, hash, 1);
        tracker.record_request(id.clone(), mapped, hash, false, false);
        assert_eq!(
            tracker.entries[&(id, hash)].1,
            1,
            "the IPv4-mapped form is the same address"
        );
    }

    /// eMule never strikes a friend holding a friend slot, and adds nothing while
    /// the peer is uploading to us (`UploadClient.cpp:604-605`). Ember had
    /// neither exemption, so a peer feeding us a file could be banned — for a
    /// week, per IP — for asking about one of ours.
    #[test]
    fn a_friend_or_a_peer_feeding_us_is_never_struck() {
        let hash = [6u8; 16];

        for (label, is_friend, downloading) in [
            ("a friend with a friend slot", true, false),
            ("a peer currently uploading to us", false, true),
        ] {
            let mut tracker = FileRequestTracker::new();
            let id = ident("203.0.113.12");
            tracker.record_request(id.clone(), STRIKE_IP, hash, is_friend, downloading);
            for _ in 0..(BADCLIENTBAN * 3) {
                backdate(&mut tracker, &id, hash, 1);
                assert!(
                    !tracker.record_request(id.clone(), STRIKE_IP, hash, is_friend, downloading),
                    "{label} must never be banned by the request-frequency counter"
                );
            }
            assert_eq!(
                tracker.entries[&(id, hash)].1, 0,
                "{label} must not even accrue a strike"
            );
        }
    }

    #[test]
    fn a_reconnect_from_the_same_address_keeps_its_place_in_the_queue() {
        let entry = queue_entry(Some(addr("198.51.100.4").ip()), None);
        assert!(session_may_inherit_seniority(&entry, addr("198.51.100.4"), None));
    }

    /// The user hash travels in the clear, so identity alone must not transfer
    /// an unbound row's accrued wait to whoever replays it.
    #[test]
    fn a_replayed_user_hash_from_a_new_address_does_not_inherit_the_wait() {
        let entry = queue_entry(Some(addr("198.51.100.4").ip()), None);
        assert!(!session_may_inherit_seniority(&entry, addr("198.51.100.5"), None));
    }

    /// A verified Ember peer proved possession of the key the row recorded, so
    /// a genuine address change keeps its seniority — but merely claiming the
    /// key does not.
    #[test]
    fn only_a_proven_ember_key_carries_seniority_to_a_new_address() {
        let key = [9u8; 32];
        let entry = queue_entry(Some(addr("198.51.100.4").ip()), Some(key));
        let caps = PeerCapabilities { ember_pubkey: Some(key), ..PeerCapabilities::default() };
        assert!(session_may_inherit_seniority(
            &entry,
            addr("198.51.100.5"),
            proven_session_ember_pubkey(true, &caps),
        ));
        assert!(!session_may_inherit_seniority(
            &entry,
            addr("198.51.100.5"),
            proven_session_ember_pubkey(false, &caps),
        ));
    }

    #[test]
    fn the_uncached_hash_budget_refuses_a_loop_and_refills_after_the_window() {
        let mut tracker = AbuseTracker::new();
        let ip: IpAddr = "198.51.100.20".parse().unwrap();
        for _ in 0..MAX_UNCACHED_HASH_JOBS {
            assert!(tracker.try_spend_uncached_hash_job(ip));
        }
        assert!(!tracker.try_spend_uncached_hash_job(ip), "a looping peer must be cut off");

        tracker.entries.get_mut(&ip).unwrap().hash_window_start =
            std::time::Instant::now() - std::time::Duration::from_secs(UNCACHED_HASH_WINDOW_SECS);
        assert!(
            tracker.try_spend_uncached_hash_job(ip),
            "the budget must refill so an honest peer is not cut off for the whole session"
        );
    }

    /// The budget lived in the session, so every reconnect refilled it and a
    /// peer could read the whole share by reconnecting every fourth request.
    #[test]
    fn the_uncached_hash_budget_is_per_address_and_survives_a_reconnect() {
        let mut tracker = AbuseTracker::new();
        let ip: IpAddr = "198.51.100.21".parse().unwrap();
        for _ in 0..MAX_UNCACHED_HASH_JOBS {
            assert!(tracker.try_spend_uncached_hash_job(ip));
        }
        assert!(
            !tracker.record_request(ip),
            "a reconnect is well inside the connection limit"
        );
        let mapped: IpAddr = "::ffff:198.51.100.21".parse().unwrap();
        assert!(
            !tracker.try_spend_uncached_hash_job(mapped),
            "a new connection from the same address must not get a fresh budget"
        );
        assert!(
            tracker.try_spend_uncached_hash_job("198.51.100.22".parse().unwrap()),
            "another address has its own"
        );
    }

    fn known_record(
        file_hash: [u8; 16],
        file_size: u64,
        part_hashes: Vec<[u8; 16]>,
    ) -> crate::storage::known_files::KnownFileRecord {
        crate::storage::known_files::KnownFileRecord {
            file_hash,
            part_hashes,
            file_name: format!("{}.bin", hex::encode(file_hash)),
            file_size,
            file_path: format!("/library/{}.bin", hex::encode(file_hash)),
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            modified_at: 0,
            all_time_transferred: 0,
            all_time_requested: 0,
            all_time_accepted: 0,
            upload_priority: 0,
            last_publish_src: 0,
            last_shared: 0,
            is_shared: true,
            friends_only: false,
            complete_sources: 0,
            last_ember_source_publish: 0,
            last_ember_keyword_publish: 0,
            media: None,
            media_scanned: false,
        }
    }

    /// eMule answers a hashset from the `CKnownFile` in memory, so a complete
    /// file's must come from known.met rather than a read of the file — but
    /// only one that is provably the hashset of the content asked for.
    #[test]
    fn a_complete_files_hashset_is_answered_from_known_met_only_when_it_matches() {
        use digest::Digest;
        let parts = vec![[0x11u8; 16], [0x22u8; 16]];
        let file_size = PARTSIZE + 1000;
        let file_hash: [u8; 16] = md4::Md4::digest(parts.concat()).into();
        let other_hash = [0x77u8; 16];

        let mut known = crate::storage::known_files::KnownFileList::new();
        known.add_or_update(known_record(file_hash, file_size, parts.clone()));
        known.add_or_update(known_record(other_hash, file_size, parts.clone()));
        let records: SharedKnownRecords = Default::default();
        assert_eq!(
            stored_md4_hashset(&records, &file_hash, file_size, Some(0)),
            None,
            "nothing published yet"
        );

        publish_known_records(&records, &known);
        assert_eq!(
            stored_md4_hashset(&records, &file_hash, file_size, Some(0)),
            Some(parts.clone())
        );
        assert_eq!(
            stored_md4_hashset(&records, &file_hash, file_size, Some(60)),
            None,
            "edited in place since it was hashed: same size, other bytes"
        );
        assert_eq!(
            stored_md4_hashset(&records, &file_hash, file_size, None),
            None,
            "a file whose time cannot be read is not vouched for"
        );
        assert_eq!(
            stored_md4_hashset(&records, &file_hash, file_size + 1, Some(0)),
            None,
            "a record of another size is other content"
        );
        assert_eq!(
            stored_md4_hashset(&records, &other_hash, file_size, Some(0)),
            None,
            "hashes that do not recombine to the file hash are not its hashset"
        );
        assert_eq!(
            stored_md4_hashset(&records, &[0x55; 16], 4096, Some(0)),
            Some(vec![[0x55; 16]]),
            "a file under one part is its own part hash"
        );
    }

    /// eMule's known.met keeps n+1 hashes for an exact multiple of PARTSIZE.
    /// The stored extra entry, whatever it holds, is never what we serve.
    #[test]
    fn an_exact_multiples_stored_extra_hash_is_replaced_on_the_wire() {
        use digest::Digest;
        let empty: [u8; 16] = md4::Md4::digest(b"").into();
        let parts = vec![[0x11u8; 16], [0x22u8; 16]];
        let file_size = PARTSIZE * 2;
        let file_hash: [u8; 16] = md4::Md4::digest([parts.concat(), empty.to_vec()].concat()).into();
        let canonical = vec![[0x11u8; 16], [0x22u8; 16], empty];

        let served = |stored: Vec<[u8; 16]>| {
            let mut known = crate::storage::known_files::KnownFileList::new();
            known.add_or_update(known_record(file_hash, file_size, stored));
            let records: SharedKnownRecords = Default::default();
            publish_known_records(&records, &known);
            stored_md4_hashset(&records, &file_hash, file_size, Some(0))
        };
        for stored in [parts.clone(), canonical.clone()] {
            let hashes = served(stored.clone());
            assert_eq!(hashes.as_ref(), Some(&parts), "stored {stored:02x?}");
            assert_eq!(wire_md4_hashset(hashes.unwrap(), file_size), canonical);
        }
        // Either refused (the file is hashed instead) or served canonically.
        if let Some(hashes) = served(vec![[0x11u8; 16], [0x22u8; 16], [0xEE; 16]]) {
            assert_eq!(wire_md4_hashset(hashes, file_size), canonical);
        }
    }

    /// Block requests are gap-driven, so a short mid-file range is normal —
    /// an interrupted compressed block leaves an arbitrarily small tail gap.
    /// Refusing one would stall that peer permanently while it held a slot.
    #[test]
    fn a_sub_block_range_in_the_middle_of_a_file_is_still_served() {
        let total_size = 1_000_000u64;
        let offsets: Vec<(u64, u64)> = vec![(500_000, 500_040), (0, 180_000)]
            .into_iter()
            .filter(|&(start, end)| end <= total_size && start < end)
            .take(MAX_REQUESTED_RANGES)
            .collect();
        assert_eq!(
            offsets.len(),
            2,
            "a 40-byte mid-file gap must still be served"
        );
    }

    #[test]
    fn one_request_cannot_expand_into_an_unbounded_number_of_ranges() {
        let total_size = 1_000_000u64;
        let offsets: Vec<(u64, u64)> = (0..500u64)
            .map(|i| (i * 2, i * 2 + 1))
            .filter(|&(start, end)| end <= total_size && start < end)
            .take(MAX_REQUESTED_RANGES)
            .collect();
        assert_eq!(offsets.len(), MAX_REQUESTED_RANGES);
    }

    #[test]
    fn the_served_range_set_stays_bounded() {
        let mut sent: HashSet<(u64, u64)> = HashSet::new();
        for i in 0..(MAX_SENT_BLOCKS as u64 + 10) {
            remember_sent_block(&mut sent, i, i + 1);
        }
        assert!(sent.len() <= MAX_SENT_BLOCKS);
    }
}

#[cfg(test)]
mod dynamic_slot_tests {
    //! `dynamic_slot_target`: eMule's slot arithmetic plus headroom probing.
    use super::*;

    const KIB: u64 = 1024;

    #[test]
    fn nothing_flowing_stays_at_the_floor() {
        assert_eq!(dynamic_slot_target(3, MAX_UP_CLIENTS_ALLOWED, 0, 100 * KIB, &[]), ADMISSION_FLOOR_SLOTS);
        assert_eq!(dynamic_slot_target(2, 2, 0, 100 * KIB, &[]), 2);
    }

    #[test]
    fn a_fixed_maximum_is_never_exceeded() {
        let rates = vec![30 * KIB; 8];
        assert!(dynamic_slot_target(8, 6, 240 * KIB, 0, &rates) <= 6);
    }

    #[test]
    fn auto_grows_one_slot_at_a_time_while_the_uplink_has_headroom() {
        // 100 KiB/s cap, four slow peers (2 KiB/s each) using 8% of it.
        let rates = vec![2 * KIB; 4];
        assert_eq!(dynamic_slot_target(4, MAX_UP_CLIENTS_ALLOWED, 8 * KIB, 100 * KIB, &rates), 5);
    }

    #[test]
    fn auto_waits_for_a_new_slot_to_report_before_opening_another() {
        // Five slots open but only four have moved data yet.
        let rates = vec![2 * KIB; 4];
        assert_eq!(dynamic_slot_target(5, MAX_UP_CLIENTS_ALLOWED, 8 * KIB, 100 * KIB, &rates), ADMISSION_FLOOR_SLOTS);
    }

    #[test]
    fn auto_stops_at_what_the_cap_can_feed() {
        // 100 KiB/s cap at 10 slots: target is 10 KiB/s each, so 10 is the limit.
        let rates = vec![2 * KIB; 10];
        assert_eq!(dynamic_slot_target(10, MAX_UP_CLIENTS_ALLOWED, 20 * KIB, 100 * KIB, &rates), 10);
    }

    #[test]
    fn auto_stops_opening_once_the_uplink_is_busy() {
        // 76% of the cap in use and slots starved: no probing, the brake holds.
        let rates = vec![KIB; 6];
        assert_eq!(dynamic_slot_target(6, MAX_UP_CLIENTS_ALLOWED, 76 * KIB, 100 * KIB, &rates), 6);
    }

    #[test]
    fn slow_peers_on_an_idle_uplink_do_not_trip_the_starvation_brake() {
        // 25% of the cap in use by slots well under target: more slots, not fewer.
        let rates = vec![KIB; 6];
        assert_eq!(dynamic_slot_target(6, MAX_UP_CLIENTS_ALLOWED, 25 * KIB, 100 * KIB, &rates), 7);
    }

    #[test]
    fn a_fast_unlimited_uplink_is_fed_by_its_throughput() {
        let rates = vec![40 * KIB; 4];
        let slots = dynamic_slot_target(4, MAX_UP_CLIENTS_ALLOWED, 160 * KIB, 0, &rates);
        assert!(slots > 4, "{slots}");
    }

    #[test]
    fn unlimited_never_probes_blindly() {
        let rates = vec![KIB; 4];
        assert_eq!(dynamic_slot_target(4, MAX_UP_CLIENTS_ALLOWED, 4 * KIB, 0, &rates), 4);
    }
}
