//! Reaching a feed's publisher when no source record names them.
//!
//! A follower fetches a feed's list from whoever has a source record for it.
//! A firewalled publisher with no buddy places none, while its head and
//! listing still go out, so its feed is found and never loads. Each publisher
//! therefore also registers its newest feeds on the rendezvous server, under
//! a capability only holders of a feed's link can compute
//! ([`derive_feed_presence_capability`]), and a follower whose fetch finds no
//! source reaches the publisher through it: directly at the address it
//! registered, by a hole punch, or over the server's relay. Whichever
//! connects carries the feed stream, which serves the list by its id (see
//! `feed_direct`), checked chunk by chunk against the BLAKE3 the signed head
//! names.
//!
//! The server relay carries lists only. Items are arbitrary files and often
//! large, and relaying them would make the server a distributor of whatever
//! strangers publish; they come over a direct or punched path, or from any
//! other source for their hash.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info};

use crate::network::ember::attach::{
    feed_stream_capability, feed_stream_id, AttachStreamStatus, ATTACH_CHUNK_SIZE, ATTACH_CLOSE_ABANDONED,
    ATTACH_CLOSE_RECEIVED, ATTACH_REQUEST_TAIL_LEN, FEED_STREAM_MSG_TYPE,
};
use crate::network::ember::crypto::{
    derive_feed_presence_capability, derive_pairwise_presence_capability, node_id_from_ed25519_bytes,
    pairwise_capability_epoch,
};
use crate::network::ed2k::friend_connect::{member_dial_refusal, serve_punch_refusal};
use crate::network::ed2k::upload::ServeDialRefusal;
use crate::network::ember::{attach_stream, attach_tcp, relay};
use crate::network::rendezvous;

/// How many of our feeds are registered: the newest published.
pub const MAX_REGISTERED_FEEDS: usize = 16;

/// How long a registration counts as standing: past the server's entry TTL
/// with a missed heartbeat's slack.
const REGISTERED_FRESH: Duration = Duration::from_secs(10 * 60);
/// How long a feed of ours may go unregistered before it counts as refused:
/// several heartbeats, for the first after a start or a publish to carry it.
const REGISTRATION_WAIT: Duration = Duration::from_secs(10 * 60);

/// Feed punches from followers answered per minute. Each costs a reciprocal
/// registration and a dial, and anyone with a feed's link can ask.
const FEED_PUNCHES_PER_MINUTE: usize = 6;

/// Lists served over the server relay at once.
const MAX_FEED_RELAY_SESSIONS: usize = 2;

/// How long a relayed list session may run in all.
const FEED_RELAY_SESSION_MAX: Duration = Duration::from_secs(120);

/// How long a follower on the relay may keep us waiting: to join it, finish
/// the handshake and ask; to take any of what it is sent; or to say it has
/// the list. It joins after us, on its next look at the ticket.
const FEED_RELAY_STALL: Duration = Duration::from_secs(25);

/// How long it may while another follower waits for its place. A slow honest
/// one is a second from its next look at the ticket, and then some ten round
/// trips from having asked.
const FEED_RELAY_STALL_WANTED: Duration = Duration::from_secs(12);

/// How long a follower given a place on the relay counts as served lately,
/// and is given another only while one stays free for somebody else. The
/// relay does not say where a follower is, so this is by identity alone.
const FEED_RELAY_LATELY: Duration = Duration::from_secs(5 * 60);

/// Followers remembered as served lately; past it the first go.
const MAX_RELAY_LATELY: usize = 256;

/// How long the publisher's answer to a request may take.
const STATUS_WAIT: Duration = Duration::from_secs(60);

/// How long a follower waits for the publisher's reciprocal punch. The
/// publisher polls every 20 s while idle.
const PUNCH_WAIT: Duration = Duration::from_secs(45);
const PUNCH_POLL_EVERY: Duration = Duration::from_secs(2);

/// How long a follower waits for the publisher to accept a relay ticket.
const RELAY_ACCEPT_WAIT: Duration = rendezvous::FRIEND_RELAY_TICKET_INITIATOR_WAIT;

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a list is asked for again while its publisher says it is busy,
/// from the start of the fetch: short of the time its caller gives the whole
/// of it, so the last answer is still read.
const BUSY_FOR: Duration = Duration::from_secs(3 * 60);
/// The same over the relay, where one try can take over a minute before the
/// publisher answers.
const BUSY_FOR_RELAY: Duration = Duration::from_secs(150);
/// The pause after the first busy answer, doubled after each up to
/// [`BUSY_PAUSE_MAX`], which a punched NAT mapping outlasts.
const BUSY_PAUSE: Duration = Duration::from_secs(5);
const BUSY_PAUSE_MAX: Duration = Duration::from_secs(20);

// ── Publisher ────────────────────────────────────────────────────────────

fn own_feed_salts() -> &'static parking_lot::RwLock<Vec<[u8; 16]>> {
    static OWN: std::sync::OnceLock<parking_lot::RwLock<Vec<[u8; 16]>>> = std::sync::OnceLock::new();
    OWN.get_or_init(Default::default)
}

/// Our published feeds, newest first; past [`MAX_REGISTERED_FEEDS`] the rest
/// are not registered.
pub fn set_own_feeds(mut salts: Vec<[u8; 16]>) {
    salts.truncate(MAX_REGISTERED_FEEDS);
    {
        let mut since = own_since().lock();
        let before = since.take().unwrap_or_default();
        let now = Instant::now();
        *since = Some(salts.iter().map(|salt| (*salt, before.get(salt).copied().unwrap_or(now))).collect());
    }
    *own_feed_salts().write() = salts;
}

/// Since when each of our feeds has been one to register; `None` before they
/// have been read.
fn own_since() -> &'static parking_lot::Mutex<Option<HashMap<[u8; 16], Instant>>> {
    static SINCE: std::sync::OnceLock<parking_lot::Mutex<Option<HashMap<[u8; 16], Instant>>>> = std::sync::OnceLock::new();
    SINCE.get_or_init(Default::default)
}

/// The feeds to register, newest first.
pub fn own_feeds() -> Vec<[u8; 16]> {
    own_feed_salts().read().clone()
}

/// The feed of ours whose presence capability at `epoch` is `capability`.
pub fn own_feed_for_capability(our_pubkey: &[u8; 32], epoch: i64, capability: &[u8; 32]) -> Option<[u8; 16]> {
    own_feed_salts()
        .read()
        .iter()
        .copied()
        .find(|salt| derive_feed_presence_capability(our_pubkey, salt, epoch).0 == *capability)
}

struct Registered {
    at: Instant,
    /// Those it tried to register.
    asked: HashSet<[u8; 16]>,
    salts: HashSet<[u8; 16]>,
}

fn registered() -> &'static parking_lot::Mutex<Option<Registered>> {
    static REGISTERED: std::sync::OnceLock<parking_lot::Mutex<Option<Registered>>> = std::sync::OnceLock::new();
    REGISTERED.get_or_init(Default::default)
}

/// The feeds a heartbeat `asked` to register and those it did, replacing those
/// of the last.
pub fn note_registered(asked: Vec<[u8; 16]>, salts: Vec<[u8; 16]>) {
    *registered().lock() =
        Some(Registered { at: Instant::now(), asked: asked.into_iter().collect(), salts: salts.into_iter().collect() });
}

/// Whether no heartbeat has had the chance to register our feed `salt` yet, so
/// that it is not registered says nothing: Ember has just started, or the feed
/// has just been published.
fn awaits_registration(salt: &[u8; 16]) -> bool {
    if registered().lock().as_ref().is_some_and(|held| held.asked.contains(salt)) {
        return false;
    }
    match &*own_since().lock() {
        None => true,
        Some(since) => since.get(salt).is_some_and(|at| at.elapsed() < REGISTRATION_WAIT),
    }
}

fn is_registered(salt: &[u8; 16]) -> bool {
    registered()
        .lock()
        .as_ref()
        .is_some_and(|held| held.at.elapsed() < REGISTERED_FRESH && held.salts.contains(salt))
}

/// Whether we can place source records: 0 not known yet, 1 yes, 2 no.
static SOURCE_PUBLISHING: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// What the source publisher found this pass: whether it may place records,
/// which a firewalled node with no buddy, or one with no known address,
/// may not. Logged when it changes.
pub fn note_source_publishing(can: bool) {
    let now = if can { 1 } else { 2 };
    let was = SOURCE_PUBLISHING.swap(now, std::sync::atomic::Ordering::Relaxed);
    if was != now {
        if can {
            info!("Feeds: followers can find our feeds' lists through source records again");
        } else {
            info!("Feeds: no source records can be placed now (no buddy relays for us); followers must reach our feeds through the rendezvous server");
        }
    }
}

fn source_publishing() -> Option<bool> {
    match SOURCE_PUBLISHING.load(std::sync::atomic::Ordering::Relaxed) {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    }
}

/// How followers can fetch a feed of ours now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// Not known yet.
    Unknown,
    /// Through source records, as any file.
    Direct,
    /// Only through the rendezvous server: no source record can be placed,
    /// so followers on Ember 1.7.5 or older cannot fetch it.
    Server,
    /// Not at all until a buddy relays for us or the server takes our
    /// registration.
    None,
}

/// How followers can fetch our feed `salt` now.
pub fn reach(salt: &[u8; 16]) -> Reach {
    match source_publishing() {
        None => Reach::Unknown,
        Some(true) => Reach::Direct,
        Some(false) if is_registered(salt) => Reach::Server,
        Some(false) if awaits_registration(salt) => Reach::Unknown,
        Some(false) => Reach::None,
    }
}

/// Whether followers can fetch our feed `salt` at all now, for the flag its
/// Discover listing carries: `false` only when known not to.
pub fn can_share(salt: &[u8; 16]) -> bool {
    reach(salt) != Reach::None
}

/// Of the [`FEED_PUNCHES_PER_MINUTE`], how many one follower may have: one
/// asking over and over would otherwise take them all.
const FEED_PUNCHES_PER_FOLLOWER_PER_MINUTE: usize = 2;

/// A feed punch from `follower` may be answered now: at most
/// [`FEED_PUNCHES_PER_MINUTE`] in all, [`FEED_PUNCHES_PER_FOLLOWER_PER_MINUTE`]
/// from one follower.
fn take_punch_slot(follower: [u8; 16]) -> bool {
    type Answered = Vec<(Instant, [u8; 16])>;
    static ANSWERED: std::sync::OnceLock<parking_lot::Mutex<Answered>> = std::sync::OnceLock::new();
    let mut answered = ANSWERED.get_or_init(Default::default).lock();
    answered.retain(|(at, _)| at.elapsed() < Duration::from_secs(60));
    let theirs = answered.iter().filter(|(_, by)| *by == follower).count();
    if answered.len() >= FEED_PUNCHES_PER_MINUTE || theirs >= FEED_PUNCHES_PER_FOLLOWER_PER_MINUTE {
        return false;
    }
    answered.push((Instant::now(), follower));
    true
}

/// What a relayed session waits on its follower for.
#[derive(Debug, Clone, Copy)]
enum Waiting {
    /// Nothing: we are still joining the relay ourselves.
    Nothing,
    /// Its request, or its word that it has the list, since then, whatever
    /// bytes come meanwhile.
    Answer(Instant),
    /// To take what it is sent, since then if it is taking nothing now.
    Taking(Option<Instant>),
}

/// One follower served over the relay.
struct RelaySession {
    /// By hashed id.
    follower: String,
    waiting: parking_lot::Mutex<Waiting>,
    /// Its place went to another follower.
    displaced: tokio::sync::Notify,
}

impl RelaySession {
    fn await_answer(&self) {
        *self.waiting.lock() = Waiting::Answer(Instant::now());
    }

    fn asked(&self) {
        *self.waiting.lock() = Waiting::Taking(None);
    }

    /// A write to the follower was held up, or went through.
    fn note_write(&self, held_up: bool) {
        if let Waiting::Taking(since) = &mut *self.waiting.lock() {
            if held_up {
                since.get_or_insert_with(Instant::now);
            } else {
                *since = None;
            }
        }
    }

    /// How long the follower has kept us waiting.
    fn waited(&self, now: Instant) -> Duration {
        match *self.waiting.lock() {
            Waiting::Answer(since) | Waiting::Taking(Some(since)) => now.saturating_duration_since(since),
            Waiting::Nothing | Waiting::Taking(None) => Duration::ZERO,
        }
    }
}

/// The followers being served over the relay now, and those given a place
/// within [`FEED_RELAY_LATELY`], by hashed id and oldest first.
struct RelayPlaces {
    held: Vec<std::sync::Arc<RelaySession>>,
    lately: Vec<(String, Instant)>,
}

impl RelayPlaces {
    const fn new() -> Self {
        Self { held: Vec::new(), lately: Vec::new() }
    }

    fn take(&mut self, follower: &str, now: Instant) -> Option<std::sync::Arc<RelaySession>> {
        let follower = follower.to_ascii_lowercase();
        if self.held.iter().any(|held| held.follower == follower) {
            return None;
        }
        self.lately.retain(|(_, at)| now.saturating_duration_since(*at) < FEED_RELAY_LATELY);
        let again = self.lately.iter().any(|(served, _)| *served == follower);
        if again && self.held.len() + 1 >= MAX_FEED_RELAY_SESSIONS {
            return None;
        }
        if self.held.len() >= MAX_FEED_RELAY_SESSIONS {
            let (idlest, _) = self
                .held
                .iter()
                .enumerate()
                .map(|(at, held)| (at, held.waited(now)))
                .filter(|(_, waited)| *waited >= FEED_RELAY_STALL_WANTED)
                .max_by_key(|(_, waited)| *waited)?;
            self.held.remove(idlest).displaced.notify_one();
        }
        self.lately.retain(|(served, _)| *served != follower);
        if self.lately.len() >= MAX_RELAY_LATELY {
            self.lately.remove(0);
        }
        self.lately.push((follower.clone(), now));
        let session = std::sync::Arc::new(RelaySession {
            follower,
            waiting: parking_lot::Mutex::new(Waiting::Nothing),
            displaced: tokio::sync::Notify::new(),
        });
        self.held.push(session.clone());
        Some(session)
    }

    fn give_back(&mut self, session: &std::sync::Arc<RelaySession>) {
        self.held.retain(|held| !std::sync::Arc::ptr_eq(held, session));
    }
}

static RELAY_PLACES: parking_lot::Mutex<RelayPlaces> = parking_lot::Mutex::new(RelayPlaces::new());

/// One of the [`MAX_FEED_RELAY_SESSIONS`], while held, unless its follower
/// kept us waiting and it went to another.
pub struct RelaySlot(std::sync::Arc<RelaySession>);

impl Drop for RelaySlot {
    fn drop(&mut self) {
        RELAY_PLACES.lock().give_back(&self.0);
    }
}

/// A slot to serve `follower` (the hashed id its ticket is signed under) a
/// relayed list in, or `None` when there is none for it now; its ticket is
/// seen again a second later. One follower holds one at a time, one served
/// lately leaves the last free one to others, and with none free, the slot of
/// a follower that has kept us waiting for [`FEED_RELAY_STALL_WANTED`] is
/// taken from it.
pub fn relay_slot(follower: &str) -> Option<RelaySlot> {
    RELAY_PLACES.lock().take(follower, Instant::now()).map(RelaySlot)
}

/// The publisher's writes to the relay, noting when the follower takes none.
struct NotedWrite<W> {
    inner: W,
    session: std::sync::Arc<RelaySession>,
}

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for NotedWrite<W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        self.session.note_write(polled.is_pending());
        polled
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_flush(cx);
        self.session.note_write(polled.is_pending());
        polled
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// What the punch responder needs to answer a follower's feed punch.
pub struct PunchResponder {
    pub rendezvous_url: String,
    pub endpoint: std::sync::Arc<quinn::Endpoint>,
    pub our_hash: [u8; 16],
    pub our_secret: [u8; 32],
    /// Our QUIC port as followers should dial it.
    pub quic_port: u16,
    pub nat_type: u8,
    pub external_ip: Option<IpAddr>,
    /// `AppSettings::filter_incoming_connections`, which the follower's own
    /// connection to us is judged by.
    pub filter_incoming: bool,
}

/// Answer `info`, a punch whose capability is the presence of our feed: a
/// follower who found no source for its list. Verified, rate-limited and
/// acknowledged; then registered back, so the follower learns where to dial,
/// and dialled toward, which opens our NAT to its dial. Its connection lands
/// in the QUIC accept loop, which serves the feed stream to anyone.
///
/// `false` for one left unacknowledged, to be answered from the next poll: its
/// address cannot be judged while the IP filter is being read.
pub async fn answer_feed_punch(responder: PunchResponder, info: relay::PunchInfo) -> bool {
    let ack = |info: &relay::PunchInfo| {
        let info = info.clone();
        let (url, hash, secret) = (responder.rendezvous_url.clone(), responder.our_hash, responder.our_secret);
        async move {
            if let Err(e) = relay::ack_punch(&url, &hash, &info.punch_id, &info.capability, info.epoch, &secret).await {
                debug!("Feed punch: ack failed: {e}");
            }
        }
    };
    let protocol = match rendezvous::negotiate_protocol(&responder.rendezvous_url).await {
        Ok(protocol) => protocol,
        Err(e) => {
            debug!("Feed punch: protocol probe failed: {e}");
            return true;
        }
    };
    // The follower's key comes from its signed registration, which only an
    // IP-bound one carries.
    if protocol != rendezvous::RendezvousProtocol::IpBoundV4
        || relay::verify_punch_register_proof(&info, protocol).is_err()
    {
        ack(&info).await;
        return true;
    }
    let Some(follower) = node_id_from_ed25519_bytes(&info.from_pubkey) else {
        ack(&info).await;
        return true;
    };
    let Ok(ip) = info.ip.parse::<IpAddr>() else {
        ack(&info).await;
        return true;
    };
    let routable = match ip {
        IpAddr::V4(v4) => !crate::security::is_special_use_v4(v4),
        IpAddr::V6(_) => false,
    };
    let our_pubkey = ed25519_dalek::SigningKey::from_bytes(&responder.our_secret).verifying_key().to_bytes();
    let ours = own_feed_for_capability(&our_pubkey, info.epoch, &info.capability).is_some();
    let follower_addr = SocketAddr::new(ip, info.port);
    // By the listener's rule: the follower's own connection is what is served.
    let refusal = serve_punch_refusal(follower_addr, responder.filter_incoming);
    if ours && routable && info.port != 0 && matches!(refusal, Some(ServeDialRefusal::NotNow(_))) {
        debug!("Feed punch: {follower_addr} waits for the next poll: {refusal:?}");
        return false;
    }
    if !ours || !routable || info.port == 0 || refusal.is_some() || !take_punch_slot(follower) {
        ack(&info).await;
        return true;
    }
    ack(&info).await;
    debug!("Feed punch: answering a follower at {follower_addr}");
    let reciprocate = async {
        let Some(external_ip) = responder.external_ip else {
            return;
        };
        if let Err(e) = relay::register_punch_with_ip(
            &responder.rendezvous_url,
            &responder.our_hash,
            &follower,
            responder.quic_port,
            responder.nat_type,
            external_ip,
            &responder.our_secret,
            &responder.our_hash,
        )
        .await
        {
            debug!("Feed punch: reciprocal register failed: {e}");
        }
    };
    let dial = async {
        let Ok((cert, key)) = crate::network::ember::quic::generate_self_signed_cert(&responder.our_secret) else {
            return;
        };
        let dialled = tokio::time::timeout(
            Duration::from_secs(4),
            crate::network::ember::quic::connect_pinned(
                &responder.endpoint,
                follower_addr,
                "ember",
                Some((&cert, &key, follower)),
            ),
        )
        .await;
        // Only opens the mapping: the follower's own dial carries the stream.
        if let Ok(Ok(conn)) = dialled {
            conn.close(0u32.into(), b"feed punch");
        }
    };
    tokio::join!(reciprocate, dial);
    true
}

/// Serve the list a follower asks for over a relayed `ws`, as the feed's
/// publisher: the secure handshake a direct TCP stream runs, then the feed
/// stream, for lists only. Ends once the follower keeps it waiting for
/// [`FEED_RELAY_STALL`], or `slot` goes to another.
pub async fn serve_relayed_list(
    ws: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    slot: RelaySlot,
    our_hash: [u8; 16],
    our_pubkey: [u8; 32],
    our_secret: [u8; 32],
    limiter: std::sync::Arc<crate::bandwidth::limiter::BandwidthLimiter>,
) {
    let held = &slot.0;
    held.await_answer();
    let session = async {
        let (reader, writer) = tokio::io::split(ws);
        let writer = NotedWrite { inner: writer, session: held.clone() };
        let mut reader = tokio::io::BufReader::new(reader);
        let first = reader.read_u8().await?;
        let mut parts = crate::network::ed2k::secure_stream::accept_after_first(
            Box::new(reader),
            Box::new(writer),
            first,
            our_hash,
            our_pubkey,
            our_secret,
        )
        .await?;
        let mut header = [0u8; 7];
        parts.reader.read_exact(&mut header).await?;
        if header[0] != FEED_STREAM_MSG_TYPE {
            anyhow::bail!("a relayed feed session asked for something other than a feed stream");
        }
        // The whole of it, so one that stops halfway is still being waited
        // on for its request.
        let mut rest = [0u8; ATTACH_REQUEST_TAIL_LEN];
        parts.reader.read_exact(&mut rest).await?;
        held.asked();
        let served = relay::serve_feed_stream(
            &mut std::io::Cursor::new(rest),
            &mut parts.writer,
            &header,
            Some(parts.peer.ember_hash),
            &limiter,
            None,
            true,
        )
        .await?;
        held.await_answer();
        if served.is_some() {
            attach_tcp::tcp_stream_delivered(&mut parts.reader, &mut parts.writer).await;
        }
        let _ = parts.writer.shutdown().await;
        anyhow::Ok(())
    };
    let dropped = async {
        loop {
            tokio::select! {
                () = held.displaced.notified() => return "its place went to another follower",
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            if held.waited(Instant::now()) >= FEED_RELAY_STALL {
                return "the follower kept it waiting";
            }
        }
    };
    tokio::select! {
        ended = tokio::time::timeout(FEED_RELAY_SESSION_MAX, session) => match ended {
            Ok(Ok(())) => debug!("Feed relay: served a list"),
            Ok(Err(e)) => debug!("Feed relay: session ended: {e}"),
            Err(_) => debug!("Feed relay: session ran out of time"),
        },
        why = dropped => debug!("Feed relay: session dropped: {why}"),
    }
}

// ── Follower ─────────────────────────────────────────────────────────────

/// What the network task holds that a follower needs to reach a publisher.
pub struct NetworkReach {
    pub rendezvous_url: String,
    pub external_ip: Option<Ipv4Addr>,
    /// Our TCP port, registered for the publisher to punch back to.
    pub tcp_port: u16,
    pub nat: crate::network::ember::nat::SharedFriendNatContext,
}

impl std::fmt::Debug for NetworkReach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkReach").field("tcp_port", &self.tcp_port).finish_non_exhaustive()
    }
}

/// What a follower needs to reach a publisher.
pub struct ReachContext {
    pub rendezvous_url: String,
    pub our_hash: [u8; 16],
    pub our_pubkey: [u8; 32],
    pub our_secret: [u8; 32],
    pub external_ip: Option<Ipv4Addr>,
    /// Our TCP port, registered for the publisher to punch back to.
    pub tcp_port: u16,
    pub nat: crate::network::ember::nat::SharedFriendNatContext,
}

impl ReachContext {
    pub fn new(network: NetworkReach, our_hash: [u8; 16], our_pubkey: [u8; 32], our_secret: [u8; 32]) -> Self {
        Self {
            rendezvous_url: network.rendezvous_url,
            our_hash,
            our_pubkey,
            our_secret,
            external_ip: network.external_ip,
            tcp_port: network.tcp_port,
            nat: network.nat,
        }
    }
}

/// The list a feed's head names.
#[derive(Debug, Clone)]
pub struct ListTarget {
    pub publisher: [u8; 32],
    pub salt: [u8; 16],
    pub ed2k: [u8; 16],
    pub blake3: [u8; 32],
    pub size: u64,
}

/// How a list was fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachedBy {
    Direct,
    Punch,
    Relay,
}

/// Fetch `target`'s list from its publisher through the rendezvous server:
/// at the address it registered, then by a hole punch, then over the
/// server's relay. A publisher that answers that it is busy is asked again
/// the same way, for [`BUSY_FOR`] at most, as it would be busy by the others
/// too. The bytes are checked against the head's BLAKE3 chunk by chunk; the
/// caller checks them against the head again before taking them.
pub async fn fetch_list(ctx: &ReachContext, target: &ListTarget) -> Result<(Vec<u8>, ReachedBy), String> {
    let publisher_hash =
        node_id_from_ed25519_bytes(&target.publisher).ok_or_else(|| "the feed's publisher key is invalid".to_string())?;
    let started = Instant::now();
    let give_up = started + BUSY_FOR;
    let found = rendezvous::lookup_feed_presence(
        &ctx.rendezvous_url,
        &ctx.our_hash,
        &ctx.our_pubkey,
        &ctx.our_secret,
        &target.publisher,
        &target.salt,
    )
    .await?;
    let Some((ip, port)) = found else {
        return Err("the publisher is not on the rendezvous server".to_string());
    };
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    match while_busy(give_up, BUSY_PAUSE, || direct(ctx, target, publisher_hash, addr)).await {
        Ok(bytes) => return Ok((bytes, ReachedBy::Direct)),
        Err(Miss::Busy) => return Err(Miss::Busy.to_string()),
        Err(e) => debug!("Feed list: direct connection failed: {e}"),
    }
    match punch(ctx, target, publisher_hash, give_up).await {
        Ok(bytes) => return Ok((bytes, ReachedBy::Punch)),
        Err(Miss::Busy) => return Err(Miss::Busy.to_string()),
        Err(e) => debug!("Feed list: hole punch failed: {e}"),
    }
    while_busy(started + BUSY_FOR_RELAY, BUSY_PAUSE, || relayed(ctx, target, publisher_hash))
        .await
        .map(|bytes| (bytes, ReachedBy::Relay))
        .map_err(|e| e.to_string())
}

/// Why one way of fetching a list from its publisher came to nothing.
#[derive(Debug, PartialEq, Eq)]
enum Miss {
    /// The publisher answered, and has no room for us now.
    Busy,
    Failed(String),
}

impl std::fmt::Display for Miss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Miss::Busy => f.write_str("the publisher is busy"),
            Miss::Failed(why) => f.write_str(why),
        }
    }
}

impl From<String> for Miss {
    fn from(why: String) -> Self {
        Miss::Failed(why)
    }
}

impl From<attach_stream::FetchError> for Miss {
    fn from(error: attach_stream::FetchError) -> Self {
        match error {
            attach_stream::FetchError::Refused(AttachStreamStatus::Busy) => Miss::Busy,
            error => Miss::Failed(error.to_string()),
        }
    }
}

/// `fetch`, tried again after a pause (`pause` at first) while the publisher
/// is busy, until the next try would start past `give_up`.
async fn while_busy<F, Fut>(give_up: Instant, mut pause: Duration, mut fetch: F) -> Result<Vec<u8>, Miss>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>, Miss>>,
{
    loop {
        match fetch().await {
            Err(Miss::Busy) if Instant::now() + pause < give_up => {
                debug!("Feed list: the publisher is busy; asking again in {}s", pause.as_secs());
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(BUSY_PAUSE_MAX);
            }
            fetched => return fetched,
        }
    }
}

/// Refuse a publisher's address the IP filter or the ban list has, as the
/// downloads of its items do.
fn check_publisher_dial(addr: SocketAddr) -> Result<(), String> {
    match member_dial_refusal(addr) {
        Some(reason) => Err(format!("not dialling the publisher: {reason}")),
        None => Ok(()),
    }
}

async fn direct(ctx: &ReachContext, target: &ListTarget, publisher_hash: [u8; 16], addr: SocketAddr) -> Result<Vec<u8>, Miss> {
    check_publisher_dial(addr)?;
    let mut parts = tokio::time::timeout(
        DIAL_TIMEOUT,
        attach_tcp::dial_secure(addr, ctx.our_hash, ctx.our_pubkey, ctx.our_secret, publisher_hash),
    )
    .await
    .map_err(|_| "timed out".to_string())?
    .map_err(|e| e.to_string())?;
    fetch_over(&mut parts.reader, &mut parts.writer, target, true).await
}

async fn punch(ctx: &ReachContext, target: &ListTarget, publisher_hash: [u8; 16], give_up: Instant) -> Result<Vec<u8>, Miss> {
    let (conn, addr, endpoint) = punch_publisher(ctx, &target.publisher, &target.salt, publisher_hash).await?;
    let mut punched = Some(conn);
    let endpoint = &endpoint;
    // The publisher hears one request to a connection. The way stays open
    // for the next, with no punch of its own.
    while_busy(give_up, BUSY_PAUSE, || {
        let punched = punched.take();
        async move {
            let conn = match punched {
                Some(conn) => conn,
                None => dial_punched(ctx, endpoint, addr, publisher_hash).await?,
            };
            fetch_on(&conn, target).await
        }
    })
    .await
}

/// Fetch `target`'s list over `conn`, a QUIC connection to its publisher, and
/// close it.
async fn fetch_on(conn: &quinn::Connection, target: &ListTarget) -> Result<Vec<u8>, Miss> {
    let fetched = match conn.open_bi().await {
        Ok((mut send, mut recv)) => {
            let fetched = fetch_over(&mut recv, &mut send, target, false).await;
            let _ = send.finish();
            fetched
        }
        Err(e) => Err(Miss::Failed(e.to_string())),
    };
    // Closed unheard, with too many connections of ours open there already.
    let no_room = matches!(fetched, Err(Miss::Failed(_))) && relay::closed_for_capacity(conn);
    conn.close(0u32.into(), if fetched.is_ok() { ATTACH_CLOSE_RECEIVED } else { ATTACH_CLOSE_ABANDONED });
    if no_room { Err(Miss::Busy) } else { fetched }
}

/// Dial a publisher at `addr`, where a hole punch reaches it, pinned to its
/// identity.
async fn dial_punched(
    ctx: &ReachContext,
    endpoint: &quinn::Endpoint,
    addr: SocketAddr,
    publisher_hash: [u8; 16],
) -> Result<quinn::Connection, Miss> {
    check_publisher_dial(addr)?;
    let (cert, key) = crate::network::ember::quic::generate_self_signed_cert(&ctx.our_secret).map_err(|e| e.to_string())?;
    let dialled = tokio::time::timeout(
        DIAL_TIMEOUT,
        crate::network::ember::quic::connect_pinned(endpoint, addr, "ember", Some((&cert, &key, publisher_hash))),
    )
    .await
    .map_err(|_| "QUIC dial timed out".to_string())?;
    dialled.map_err(|e| if relay::handshake_refused(&e) { Miss::Busy } else { Miss::Failed(e.to_string()) })
}

/// How long a punched connection is kept open for the item downloads that
/// dial the publisher after it, so its NAT keeps the way open meanwhile.
const PUNCH_HOLD_OPEN: Duration = Duration::from_secs(60);

/// Reach the publisher of the feed `salt` by a hole punch for its items, as
/// its list is reached: where it can be dialled, and through which endpoint
/// of ours. The connection stays open a minute for the downloads that dial
/// it next.
pub async fn punch_for_items(
    ctx: &ReachContext,
    publisher: &[u8; 32],
    salt: &[u8; 16],
) -> Result<(SocketAddr, std::sync::Arc<quinn::Endpoint>), String> {
    let publisher_hash =
        node_id_from_ed25519_bytes(publisher).ok_or_else(|| "the feed's publisher key is invalid".to_string())?;
    let (conn, addr, endpoint) = punch_publisher(ctx, publisher, salt, publisher_hash).await?;
    tokio::spawn(async move {
        tokio::time::sleep(PUNCH_HOLD_OPEN).await;
        conn.close(0u32.into(), b"feed punch");
    });
    Ok((addr, endpoint))
}

/// A QUIC connection to the publisher of the feed `salt`, pinned to its
/// identity, by a hole punch under the feed's presence capability.
async fn punch_publisher(
    ctx: &ReachContext,
    publisher: &[u8; 32],
    salt: &[u8; 16],
    publisher_hash: [u8; 16],
) -> Result<(quinn::Connection, SocketAddr, std::sync::Arc<quinn::Endpoint>), String> {
    let (nat_type, external_addr, endpoint, quic_port) = {
        let nat = ctx.nat.read().unwrap_or_else(|p| p.into_inner());
        (nat.nat_type, nat.external_addr, nat.quic_endpoint.clone(), nat.quic_public_port())
    };
    let endpoint = endpoint.ok_or_else(|| "no QUIC endpoint".to_string())?;
    let external_addr = external_addr.ok_or_else(|| "our address is not known yet".to_string())?;
    let external_ip = ctx.external_ip.ok_or_else(|| "our address is not known yet".to_string())?;
    if nat_type == crate::network::ember::nat::NatType::Symmetric {
        return Err("a symmetric NAT cannot be punched".to_string());
    }
    // The publisher's reply is registered under the pairwise capability our
    // two keys share, which the server takes only while we hold an entry
    // for it; a friend has one from the heartbeat, a publisher does not.
    rendezvous::register_peer_presence(
        &ctx.rendezvous_url,
        &ctx.our_pubkey,
        &ctx.our_secret,
        publisher,
        ctx.tcp_port,
        external_ip,
    )
    .await?;
    let advertise_port = quic_port
        .filter(|port| *port != 0)
        .or_else(|| endpoint.local_addr().map(|a| a.port()).ok())
        .unwrap_or_else(|| external_addr.port());
    let publisher_id = rendezvous::hashed_id(&publisher_hash);
    let _awaiting = relay::await_punch_from(publisher_id.clone());
    let epoch = pairwise_capability_epoch(rendezvous::current_timestamp());
    let mut registered = false;
    for epoch in [epoch, epoch - 1] {
        let (capability, _) = derive_feed_presence_capability(publisher, salt, epoch);
        match relay::register_punch_status(
            &ctx.rendezvous_url,
            &ctx.our_hash,
            &publisher_hash,
            capability,
            epoch,
            advertise_port,
            nat_type.as_u8(),
            external_addr.ip(),
            &ctx.our_secret,
        )
        .await?
        {
            status if status.is_success() => {
                registered = true;
                break;
            }
            reqwest::StatusCode::FORBIDDEN => {}
            status => return Err(format!("punch register: status {status}")),
        }
    }
    if !registered {
        return Err("punch register: status 403 Forbidden".to_string());
    }
    let deadline = tokio::time::Instant::now() + PUNCH_WAIT;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(PUNCH_POLL_EVERY).await;
        let polled = tokio::time::timeout_at(deadline, relay::poll_punch(&ctx.rendezvous_url, &ctx.our_hash, &ctx.our_secret)).await;
        let info = match polled {
            Ok(Ok(Some(info))) if info.from_id == publisher_id => info,
            Ok(Ok(_)) => continue,
            Ok(Err(e)) => {
                debug!("Feed punch poll: {e}");
                continue;
            }
            Err(_) => break,
        };
        // Only their reply is ours to take. They may be asking for a feed of
        // ours at the same time, or be a neighbour in a room: taken here, such
        // a request was never answered.
        if derive_pairwise_presence_capability(&ctx.our_secret, publisher, &ctx.our_pubkey, info.epoch) != Some(info.capability) {
            continue;
        }
        let ack = relay::ack_punch(&ctx.rendezvous_url, &ctx.our_hash, &info.punch_id, &info.capability, info.epoch, &ctx.our_secret);
        let addr = info
            .ip
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| matches!(ip, IpAddr::V4(v4) if !crate::security::is_special_use_v4(*v4)))
            .filter(|_| info.port != 0)
            .map(|ip| SocketAddr::new(ip, info.port));
        let _ = ack.await;
        let Some(addr) = addr else {
            continue;
        };
        let conn = dial_punched(ctx, &endpoint, addr, publisher_hash).await.map_err(|e| e.to_string())?;
        return Ok((conn, addr, endpoint));
    }
    Err("no reciprocal punch from the publisher".to_string())
}

async fn relayed(ctx: &ReachContext, target: &ListTarget, publisher_hash: [u8; 16]) -> Result<Vec<u8>, Miss> {
    let offer = tokio::time::timeout(
        Duration::from_secs(20),
        rendezvous::offer_feed_relay_ticket(
            &ctx.rendezvous_url,
            &ctx.our_hash,
            &publisher_hash,
            &ctx.our_pubkey,
            &ctx.our_secret,
            &target.salt,
        ),
    )
    .await
    .map_err(|_| "relay offer timed out".to_string())??;
    let deadline = tokio::time::Instant::now() + RELAY_ACCEPT_WAIT;
    let mut accepted = false;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_secs(1)).await;
        match tokio::time::timeout(
            rendezvous::FRIEND_RELAY_TICKET_ACTION_TIMEOUT,
            rendezvous::friend_relay_ticket_accepted(&ctx.rendezvous_url, &ctx.our_hash, &offer.ticket_id, &ctx.our_secret),
        )
        .await
        {
            Ok(Ok(true)) => {
                accepted = true;
                break;
            }
            Ok(Ok(false)) => {}
            Ok(Err(e)) if rendezvous::is_transient_relay_ticket_read_error(&e) => {}
            Ok(Err(e)) => return Err(Miss::Failed(format!("relay ticket status failed: {e}"))),
            Err(_) => {}
        }
    }
    if !accepted {
        return Err(Miss::Failed("the publisher did not take the relay".to_string()));
    }
    let ws = tokio::time::timeout(
        DIAL_TIMEOUT,
        relay::connect_server_relay(&ctx.rendezvous_url, &offer.ticket_id, &offer.initiator_token),
    )
    .await
    .map_err(|_| "relay connect timed out".to_string())??;
    let (reader, writer) = tokio::io::split(ws);
    let mut parts = crate::network::ed2k::secure_stream::initiate(
        Box::new(reader),
        Box::new(writer),
        ctx.our_hash,
        publisher_hash,
        ctx.our_pubkey,
        ctx.our_secret,
    )
    .await
    .map_err(|e| e.to_string())?;
    let fetched = fetch_over(&mut parts.reader, &mut parts.writer, target, true).await;
    let _ = parts.writer.shutdown().await;
    fetched
}

/// Ask for `target`'s list on a connected feed stream and read it whole,
/// each chunk checked against the list's BLAKE3 tree.
async fn fetch_over<R, W>(recv: &mut R, send: &mut W, target: &ListTarget, tcp: bool) -> Result<Vec<u8>, Miss>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let xfer_id = feed_stream_id(&target.publisher, &target.salt, &target.ed2k);
    let capability = feed_stream_capability(&target.publisher, &target.salt, &target.ed2k);
    let info = attach_stream::request_chunks(FEED_STREAM_MSG_TYPE, recv, send, &xfer_id, &capability, target.size, 0, STATUS_WAIT).await?;
    if crate::network::ember::feed::root_of_chunk_values(&info.chunk_hashes) != Some(target.blake3) {
        return Err(Miss::Failed("the publisher's chunk list is not the list its head names".to_string()));
    }
    let mut buf = vec![0u8; ATTACH_CHUNK_SIZE];
    let mut bytes = Vec::with_capacity(usize::try_from(target.size).unwrap_or(0));
    for index in 0..info.chunk_count() {
        let len = attach_stream::read_verified_feed_chunk(recv, &info, index, &mut buf).await?;
        bytes.extend_from_slice(&buf[..len]);
    }
    if bytes.len() as u64 != target.size {
        return Err(Miss::Failed("the list came short".to_string()));
    }
    if tcp {
        let _ = send.write_all(&[attach_tcp::TCP_STREAM_RECEIVED]).await;
        let _ = send.flush().await;
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One test, as the table is shared by the whole process.
    #[test]
    fn our_feeds_are_found_by_capability_and_only_the_newest_registered() {
        let publisher = [7u8; 32];
        let (a, b) = ([1u8; 16], [2u8; 16]);
        set_own_feeds(vec![a, b]);
        let (capability, _) = derive_feed_presence_capability(&publisher, &b, 100);
        assert_eq!(own_feed_for_capability(&publisher, 100, &capability), Some(b));
        assert_eq!(own_feed_for_capability(&publisher, 101, &capability), None, "another epoch");
        assert_eq!(own_feed_for_capability(&[8u8; 32], 100, &capability), None, "another publisher");

        set_own_feeds((0..40u8).map(|i| [i; 16]).collect());
        assert_eq!(own_feeds().len(), MAX_REGISTERED_FEEDS);
        assert_eq!(own_feeds()[0], [0u8; 16]);

        set_own_feeds(Vec::new());
        assert_eq!(own_feed_for_capability(&publisher, 100, &capability), None, "no longer ours");
    }

    /// After a start, no source record can be placed before the first heartbeat
    /// has registered the feed, which said its files could not be had.
    #[test]
    fn a_feed_awaits_registration_until_a_heartbeat_has_asked_for_it() {
        let salt = [0xA7; 16];
        *own_since().lock() = Some(HashMap::from([(salt, Instant::now())]));
        assert!(awaits_registration(&salt), "no heartbeat has carried it");
        assert!(!awaits_registration(&[0xA8; 16]), "past the most that are registered");
        note_registered(vec![salt], Vec::new());
        assert!(!awaits_registration(&salt), "refused");
        assert!(!is_registered(&salt));
        note_registered(vec![salt], vec![salt]);
        assert!(is_registered(&salt));
    }

    /// A feed's list was fetched from wherever the publisher was registered,
    /// whatever the filter and the ban list said of it.
    #[tokio::test]
    async fn a_publisher_at_a_banned_address_is_not_dialled() {
        use crate::network::ed2k::friend_connect::test_dial_policy;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx = ReachContext {
            rendezvous_url: String::new(),
            our_hash: [1; 16],
            our_pubkey: [2; 32],
            our_secret: [3; 32],
            external_ip: None,
            tcp_port: 0,
            nat: crate::network::ember::nat::new_shared_friend_nat_context(),
        };
        let target = ListTarget { publisher: [4; 32], salt: [5; 16], ed2k: [6; 16], blake3: [7; 32], size: 1 };
        let _policy = test_dial_policy::ban(&[Ipv4Addr::LOCALHOST]);
        assert!(direct(&ctx, &target, [8; 16], addr).await.unwrap_err().to_string().contains("banned"));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept()).await.is_err(),
            "never dialled"
        );
    }

    #[test]
    fn a_feed_capability_is_none_of_the_intro_capabilities() {
        let publisher = [9u8; 32];
        let (feed, _) = derive_feed_presence_capability(&publisher, &[0u8; 16], 5);
        assert_ne!(feed, crate::network::ember::crypto::derive_legacy_intro_presence_capability(&publisher, 5));
        assert_ne!(feed, crate::network::ember::crypto::derive_sealed_intro_presence_capability(&publisher, &[0u8; 16], 5).0);
        assert_ne!(feed, derive_feed_presence_capability(&publisher, &[0u8; 16], 6).0);
    }

    #[test]
    fn feed_punches_are_capped_in_all_and_per_follower() {
        assert!(take_punch_slot([1; 16]) && take_punch_slot([1; 16]));
        assert!(!take_punch_slot([1; 16]), "one follower has had their share");
        for follower in 2..=5u8 {
            assert!(take_punch_slot([follower; 16]));
        }
        assert!(!take_punch_slot([9; 16]), "the minute's punches are spent");
    }

    #[test]
    fn relay_sessions_are_capped_and_given_back() {
        let now = Instant::now();
        let mut places = RelayPlaces::new();
        let first = places.take("ab", now).expect("room");
        assert!(places.take("AB", now).is_none(), "one follower, one place");
        for n in 1..MAX_FEED_RELAY_SESSIONS {
            assert!(places.take(&n.to_string(), now).is_some());
        }
        assert!(places.take("cd", now).is_none(), "all taken");
        places.give_back(&first);
        assert!(places.take("cd", now).is_some());
    }

    /// Identities are free, so a few that take a place and say nothing would
    /// otherwise keep everybody else out.
    #[tokio::test]
    async fn a_silent_relay_session_gives_way_to_one_that_waits() {
        let now = Instant::now();
        let mut places = RelayPlaces::new();
        let silent = places.take("silent", now).expect("room");
        let served = places.take("served", now).expect("room");
        assert!(places.take("new", now + FEED_RELAY_STALL).is_none(), "neither has kept us waiting: we are joining still");
        silent.await_answer();
        served.asked();
        assert!(places.take("new", now).is_none(), "it is given time to ask");
        let later = Instant::now() + FEED_RELAY_STALL_WANTED;
        assert!(places.take("new", later).is_some());
        tokio::time::timeout(Duration::from_secs(1), silent.displaced.notified()).await.expect("told so");
        places.give_back(&silent);
        assert_eq!(places.held.len(), MAX_FEED_RELAY_SESSIONS, "the place is the newcomer's now");

        // One being served is let finish while it takes what it is sent.
        served.note_write(true);
        served.note_write(false);
        assert_eq!(served.waited(later), Duration::ZERO);
        served.note_write(true);
        assert!(served.waited(Instant::now() + FEED_RELAY_STALL) >= FEED_RELAY_STALL);
    }

    #[test]
    fn a_follower_served_lately_leaves_the_last_place_to_others() {
        let now = Instant::now();
        let mut places = RelayPlaces::new();
        let first = places.take("ab", now).expect("room");
        places.give_back(&first);
        let again = places.take("ab", now).expect("nobody else is served");
        places.give_back(&again);
        for n in 1..MAX_FEED_RELAY_SESSIONS {
            assert!(places.take(&n.to_string(), now).is_some());
        }
        assert!(places.take("ab", now).is_none(), "the last place is kept for somebody else");
        assert!(places.take("ab", now + FEED_RELAY_LATELY).is_some(), "until it was a while ago");
    }

    /// A session whose place went to another ends at once, whatever its
    /// follower does.
    #[tokio::test]
    async fn a_displaced_relay_session_ends() {
        let slot = relay_slot("displaced-test").expect("room");
        let session = slot.0.clone();
        let (_follower, ours) = tokio::io::duplex(1024);
        let limiter = std::sync::Arc::new(crate::bandwidth::limiter::BandwidthLimiter::new(0, 0));
        session.displaced.notify_one();
        tokio::time::timeout(
            Duration::from_secs(5),
            serve_relayed_list(ours, slot, [1; 16], [2; 32], [3; 32], limiter),
        )
        .await
        .expect("ended");
        assert!(!RELAY_PLACES.lock().held.iter().any(|held| std::sync::Arc::ptr_eq(held, &session)));
    }

    #[tokio::test]
    async fn a_busy_publisher_is_asked_again_and_a_failure_is_not() {
        let pause = Duration::from_millis(1);
        let far = Instant::now() + Duration::from_secs(60);
        let mut asked = 0;
        let fetched = while_busy(far, pause, || {
            asked += 1;
            let answer = if asked < 3 { Err(Miss::Busy) } else { Ok(vec![7]) };
            async move { answer }
        })
        .await;
        assert_eq!((fetched, asked), (Ok(vec![7]), 3));

        let mut asked = 0;
        let failed = while_busy(far, pause, || {
            asked += 1;
            async { Err(Miss::Failed("gone".into())) }
        })
        .await;
        assert_eq!((failed, asked), (Err(Miss::Failed("gone".into())), 1));

        let mut asked = 0;
        let out_of_time = while_busy(Instant::now(), pause, || {
            asked += 1;
            async { Err(Miss::Busy) }
        })
        .await;
        assert_eq!((out_of_time, asked), (Err(Miss::Busy), 1));
    }

    /// The busy answer is told from every other refusal.
    #[tokio::test]
    async fn a_list_refused_as_busy_is_a_busy_miss() {
        let target = ListTarget { publisher: [4; 32], salt: [5; 16], ed2k: [6; 16], blake3: [7; 32], size: 100 };
        for (status, busy) in [(AttachStreamStatus::Busy, true), (AttachStreamStatus::Unknown, false)] {
            let (mut asked, _publisher_reads) = tokio::io::duplex(1024);
            let answer = [status.to_byte()];
            let missed = fetch_over(&mut answer.as_slice(), &mut asked, &target, true).await.expect_err("refused");
            assert_eq!(missed == Miss::Busy, busy, "{missed}");
        }
    }
}
