//! Ember Transfer: file offers, block exchange, and completion for channel
//! and friend transfers.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;
use crate::commands::errors::{coded, coded_ctx};

/// Free space an accepted room transfer must leave beyond its own size, so
/// taking it up does not run the volume to its last byte.
const XFER_DISK_HEADROOM: u64 = 64 * 1024 * 1024;

/// Data-block budget, deliberately separate from the chat one.
///
/// The withdrawn attachment path spent `CHANNEL_GOSSIP_OUT_PER_SEC` on file
/// chunks, which had two consequences: a transfer silenced the room's chat
/// while it ran, and it abandoned itself the moment the shared allowance ran
/// out — a few kilobytes in, with no way to resume. Blocks get their own
/// allowance; the small control frames keep using the chat one, where they
/// belong.
pub(super) fn xfer_block_rate_ok(state: &mut NetworkState) -> bool {
    ember::channel::rate_window_allow(
        &mut state.xfer_block_times,
        std::time::Instant::now(),
        CHANNEL_GOSSIP_RATE_WINDOW,
        ember::channel::XFER_BLOCKS_OUT_PER_SEC,
    )
}

/// Whether the user's upload cap has `bytes` to spare for a transfer block.
///
/// Takes what the limiter will give without waiting and banks it, spending only
/// once a whole block is covered. Under an unlimited cap the limiter grants
/// everything, so this is a straight pass-through; under a cap smaller than one
/// block it fills up over several ticks instead of never being satisfiable.
pub(super) fn xfer_upload_allowance_ok(
    state: &mut NetworkState,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    bytes: u64,
) -> bool {
    if state.xfer_upload_credit < bytes {
        let wanted = bytes - state.xfer_upload_credit;
        state.xfer_upload_credit += bandwidth_limiter.try_take_upload(wanted);
    }
    if state.xfer_upload_credit < bytes {
        return false;
    }
    state.xfer_upload_credit -= bytes;
    true
}

/// Seal one transfer frame and send it to a single member.
///
/// Direct Noise session first, then the channel WebSocket relay, then the
/// overlay — the same ladder chat uses, so two firewalled members can still
/// move a file. Never fans out: a transfer is nobody's business but the two
/// ends', and broadcasting it is exactly what made the old path unusable.
pub(super) async fn send_xfer_frame(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    channel_id: [u8; 16],
    peer: [u8; 32],
    plain: &[u8],
) -> bool {
    let Some(view) = cached_channel_view(state, db, channel_id) else {
        return false;
    };
    // `content_keys` is newest-epoch-first, so the head is what
    // `channel_content_key` would have returned.
    let Some(key) = view.content_keys.into_iter().next() else {
        return false;
    };
    // TTL 1: addressed, so no one should ever relay it onward as gossip.
    let gossip = ember::channel::ChannelGossip::new_plaintext(
        channel_id,
        &key,
        chrono::Utc::now().timestamp().max(0) as u64,
        plain,
        1,
    );
    let body = gossip.encode();
    // Remember our own id: a relay can loop the frame back, and the dedup set
    // is what stops us reading our own block as an inbound one.
    remember_originated_gossip(state, &gossip);
    let node_id = ember::dht::EmberNodeId(ember::channel::channel_id_from_pubkey(&peer));
    if let Some(contact) = state.ember_dht.routing().get_contact(&node_id).cloned() {
        if ember_has_live_session(state, &contact) {
            let (_rid, frame) = state.ember_dht.build_channel_msg(body.clone());
            if send_ember_dht_frame_established(socket, state, &contact, &frame).await {
                return true;
            }
        }
    }
    if let Some((_, tx)) = state.channel_relay_outboxes.get(&peer) {
        if tx.try_send(body.clone()).is_ok() {
            state.ember_dht_overhead.record_upload(body.len() as u64);
            return true;
        }
    }
    let roster = channel_member_pubkeys_cached(state, db, channel_id);
    let (hops, via_members) = overlay_channel_hops(state, &channel_id, &[peer], &roster);
    overlay_send_channel_gossip(socket, state, &channel_id, &body, &[peer], &hops, via_members).await
}

// --- QUIC streams ------------------------------------------------------------
//
// A transfer both ends can reach directly moves over one QUIC stream: the
// sender names its port after the offer, the recipient dials it on accept, and
// the bytes arrive in 256 KiB chunks each checked against the offered root.
// QUIC brings the congestion control and loss recovery the block protocol does
// not have, so the block protocol stays only as the fallback — for a peer on an
// older build, one reachable only through a relay, or a stream that failed.

/// Dials a stream fetch makes before handing the transfer to the block
/// protocol. The second one is the one the sender's punch is for.
const STREAM_FETCH_ATTEMPTS: u32 = 2;

/// How long one dial may take. Short, because a failure here only means the
/// transfer goes the slow way, and the user is watching it not move.
const STREAM_DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6);

/// How long the first stream waits for the sender's status byte, which comes
/// after the sender has the file's hash tree. Under the stall timeout, so a
/// sender that never answers is fallen back from rather than timed out.
const STREAM_STATUS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);

/// Stream ports kept for offers that have not been matched to their offer yet.
const STREAM_PORTS_MAX: usize = 64;

/// How long a stream port waits for an offer it arrived ahead of.
const STREAM_PORT_ORPHAN_SECS: u64 = 30;

/// How long a stream that stopped short is given to finish the write it left
/// behind, before the block protocol takes over the file. See
/// [`settle_stream_tail`].
const STREAM_SETTLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A receive running over a QUIC stream.
pub(super) struct StreamFetch {
    handle: tokio::task::JoinHandle<()>,
    /// Shared with the fetch's outcome, which is how one is matched to the
    /// fetch it came from.
    progress: Arc<StreamFetchProgress>,
    part_path: std::path::PathBuf,
    /// Keeps the part file's name from being used again while the fetch may
    /// still be writing it.
    claim: Option<Arc<ember::xfer::PartClaim>>,
}

/// How far a stream fetch has got, absolute, written by its task and read by
/// the event loop.
#[derive(Default)]
struct StreamFetchProgress {
    /// Bytes that have arrived, the chunk still being read included. For the
    /// progress bar and the stall timer only.
    arrived: std::sync::atomic::AtomicU64,
    /// Bytes in whole chunks that verified and were written: what the block
    /// protocol takes over from.
    verified: std::sync::atomic::AtomicU64,
}

impl StreamFetchProgress {
    fn note(&self, progress: ember::attach_stream::FetchProgress) {
        use std::sync::atomic::Ordering;
        self.arrived.fetch_max(progress.received, Ordering::Relaxed);
        self.verified.store(progress.verified, Ordering::Relaxed);
    }

    fn verified(&self) -> u64 {
        self.verified.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// How a stream fetch ended, posted back to the event loop.
pub(super) struct StreamFetchOutcome {
    xfer_id: [u8; 16],
    progress: Arc<StreamFetchProgress>,
    result: StreamFetchResult,
}

enum StreamFetchResult {
    /// Every chunk arrived and verified.
    Complete,
    /// The stream could not be used, or stopped short. The block protocol
    /// takes over from `verified`.
    FallBack { verified: u64 },
    /// The sender's file no longer matches the offer. The block protocol would
    /// fail the same check at the end, so the transfer stops here.
    SourceGone,
    /// A chunk failed its hash.
    Corrupt,
}

/// A file to offer one member, already hashed by the caller so the network
/// task never blocks on reading it.
pub(super) struct OutgoingXferOffer {
    pub(super) channel_id: [u8; 16],
    pub(super) peer: [u8; 32],
    pub(super) xfer_id: [u8; 16],
    pub(super) path: std::path::PathBuf,
    pub(super) name: String,
    pub(super) size: u64,
    pub(super) root: [u8; 32],
    /// The file as it was hashed, which the block path checks before it serves
    /// a byte.
    pub(super) stamp: ember::xfer::SourceStamp,
}

/// Offer a file to one member: register the send and put the sealed offer on
/// the wire. `reply` hears how that went before the QUIC port follows, so the
/// caller is not kept waiting on it.
pub(super) async fn start_xfer_offer(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    offer: OutgoingXferOffer,
    reply: oneshot::Sender<Result<(), String>>,
) -> Result<Vec<u8>, String> {
    let OutgoingXferOffer { channel_id, peer, xfer_id, path, name, size, root, stamp } = offer;
    let fail = |reply: oneshot::Sender<Result<(), String>>, error: String| {
        let _ = reply.send(Err(error.clone()));
        Err(error)
    };
    // Per peer *and* overall. Without the second bound, offering to
    // one member each across many rooms would grow `xfer_send` — and
    // the open file handle each entry holds — without limit.
    let to_peer = state
        .xfer_send
        .values()
        .filter(|send| send.peer == peer)
        .count();
    if to_peer >= ember::channel::XFER_MAX_ACTIVE
        || state.xfer_send.len() >= ember::channel::XFER_MAX_ACTIVE * 4
    {
        return fail(
            reply,
            coded("channels_xfer_busy", "Too many transfers already running with this member"),
        );
    }
    let Some(key) = ember::channel::derive_xfer_key(&state.local_ed25519_seed, &peer, &channel_id, &xfer_id)
    else {
        // Only reachable if the member's key is not a usable Ed25519
        // point, which membership records should already have caught.
        return fail(reply, coded("channels_member_invalid", "Invalid member key"));
    };
    let wire_offer = ember::channel::XferOffer {
        sender: state.local_ed25519_pubkey,
        target: peer,
        xfer_id,
        size,
        root,
        name: name.clone(),
    };
    // Sealed only, so the members it is forwarded through cannot read
    // the file's name and size. A recipient on v1.6.x cannot read it
    // either: from 1.7.1 to 1.7.8 the plain offer was kept for one not
    // known to read sealed offers, and the user asked about it if that
    // recipient stayed silent.
    if stamp.size() != size {
        return fail(
            reply,
            coded(
                "channels_xfer_source_changed",
                "The file changed or was moved before it could be offered",
            ),
        );
    }
    let send = ember::xfer::SendState::new(channel_id, peer, key, name.clone(), size, path.clone())
        .with_source_stamp(stamp);
    state.xfer_send.insert(xfer_id, send);
    let sealed = ember::channel::encode_xfer_offer_sealed(&key, &wire_offer);
    let sent = send_xfer_frame(socket, state, db, channel_id, peer, &sealed).await;
    if !sent {
        state.xfer_send.remove(&xfer_id);
        return fail(
            reply,
            coded("channels_xfer_unreachable", "Could not reach that member right now"),
        );
    }
    emit_xfer_update(app_handle, &xfer_id, &channel_id, &peer, "send", &name, size, 0, "offered");
    let _ = reply.send(Ok(()));
    // After the offer, so the recipient has the offer before the port
    // it belongs to.
    offer_xfer_stream(socket, state, db, channel_id, peer, xfer_id, key, path, size, root).await;
    Ok(sealed)
}

/// A member's address, when we hold a live direct session with them. A member
/// reached only through a relay or the overlay has none worth dialling.
fn member_direct_addr(state: &NetworkState, member: &[u8; 32]) -> Option<SocketAddr> {
    let node_id = ember::dht::EmberNodeId(ember::channel::channel_id_from_pubkey(member));
    let contact = state.ember_dht.routing().get_contact(&node_id)?;
    ember_has_live_session(state, contact).then_some(contact.addr)
}

/// After an offer: make the transfer servable as a stream and tell the
/// recipient where to fetch it. Quietly does nothing when either end lacks a
/// direct path; the block protocol carries it then, exactly as before.
#[allow(clippy::too_many_arguments)]
pub(super) async fn offer_xfer_stream(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    channel_id: [u8; 16],
    peer: [u8; 32],
    xfer_id: [u8; 16],
    key: [u8; 32],
    path: std::path::PathBuf,
    size: u64,
    root: [u8; 32],
) {
    let xfer_hex = hex::encode(xfer_id);
    if chat_attach::quic_endpoint(state).is_none() {
        info!("Ember Transfer: {xfer_hex} uses the block protocol: no QUIC endpoint yet");
        return;
    }
    // A direct session picks the right ports for how the member reaches us (a
    // LAN member dials our local ones). Without one — most members, who are
    // reached through the room relay — the public ports and our public address
    // are what they can dial.
    let peer_addr = member_direct_addr(state, &peer);
    let public_ip = state.external_ip.filter(|ip| !crate::security::is_special_use_v4(*ip));
    if peer_addr.is_none() && public_ip.is_none() {
        info!(
            "Ember Transfer: {xfer_hex} uses the block protocol: no direct session to the \
             member and no public address to give them"
        );
        return;
    }
    let Some(port) = chat_attach::quic_port_for(state, peer_addr) else {
        info!("Ember Transfer: {xfer_hex} uses the block protocol: no QUIC port to name");
        return;
    };
    let tcp = match peer_addr {
        Some(addr) => tcp_port_for(state, addr),
        None => Some(advertised_tcp_port(state)).filter(|p| *p != 0),
    };
    let Some(capability) = ember::channel::derive_xfer_stream_capability(
        &state.local_ed25519_seed,
        &peer,
        &channel_id,
        &xfer_id,
    ) else {
        return;
    };
    // The stream's hash tree is already cached: the offer command built it
    // through `hash_for_serving`.
    state.xfer_grants.lock().insert(
        xfer_id,
        ember::xfer::StreamGrant {
            peer,
            path,
            size,
            root,
            capability,
            progress: Default::default(),
        },
    );
    let plain = ember::channel::encode_xfer_stream(
        &key,
        &state.local_ed25519_pubkey,
        &peer,
        &xfer_id,
        ember::channel::XferStreamRole::Serve,
        ember::channel::XferStreamPorts {
            quic: port,
            tcp,
            public_ip,
        },
    );
    info!(
        "Ember Transfer: offering {xfer_hex} as a direct stream (QUIC {port}, TCP {}{})",
        tcp.map_or_else(|| "none".to_string(), |p| p.to_string()),
        if peer_addr.is_some() { ", direct session" } else { ", via public address" }
    );
    send_xfer_frame(socket, state, db, channel_id, peer, &plain).await;
}

/// Our upload listener's port as a member at `peer` reaches it: the local one
/// across a LAN, the advertised one otherwise. It is the fallback for a member
/// whose QUIC dial cannot get through — often the only port a setup forwards.
fn tcp_port_for(state: &NetworkState, peer: SocketAddr) -> Option<u16> {
    let port = if chat_attach::reached_directly(peer.ip()) {
        state.tcp_port
    } else {
        advertised_tcp_port(state)
    };
    (port != 0).then_some(port)
}

/// A stream frame from the other end of a transfer.
pub(super) fn apply_xfer_stream(
    state: &mut NetworkState,
    xfer_id: [u8; 16],
    sender: [u8; 32],
    role: ember::channel::XferStreamRole,
    ports: ember::channel::XferStreamPorts,
) {
    match role {
        ember::channel::XferStreamRole::Serve => {
            // Kept for the accept. It may arrive ahead of its offer, so an
            // unmatched one is held briefly rather than refused; one matched
            // to a different sender is someone else's transfer id.
            if let Some(offer) = state.xfer_pending.get(&xfer_id) {
                if offer.peer != sender {
                    return;
                }
            } else if state.xfer_recv.contains_key(&xfer_id)
                || state.xfer_stream_ports.len() >= STREAM_PORTS_MAX
            {
                return;
            }
            state
                .xfer_stream_ports
                .insert(xfer_id, (sender, ports, std::time::Instant::now()));
        }
        ember::channel::XferStreamRole::Fetch => {
            // The recipient is dialling us. Dial them back for a moment so a
            // NAT in front of us has a mapping their dial can come in on: at
            // the session's address when we hold one, else at the public one
            // the recipient named — only a publicly routable one, and only once.
            let Some(send) = state.xfer_send.get(&xfer_id) else {
                return;
            };
            if send.peer != sender {
                return;
            }
            let Some(endpoint) = chat_attach::quic_endpoint(state) else {
                return;
            };
            let Some(ip) = member_direct_addr(state, &sender).map(|a| a.ip()).or_else(|| {
                ports
                    .public_ip
                    .filter(|ip| !crate::security::is_special_use_v4(*ip))
                    .map(std::net::IpAddr::V4)
            }) else {
                return;
            };
            // Before the one punch this transfer gets is spent.
            let Some(target) = member_dial_target(ip, ports.quic) else {
                return;
            };
            let first = state.xfer_grants.lock().get(&xfer_id).is_some_and(|grant| {
                !grant
                    .progress
                    .punched
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
            });
            if !first {
                return;
            }
            chat_attach::spawn_punch(
                endpoint,
                state.local_ed25519_seed,
                ember::channel::channel_id_from_pubkey(&sender),
                target,
            );
        }
    }
}

/// Where to dial a room member for a transfer: [`chat_attach::dial_target`],
/// unless the IP filter or the ban list has the address. With `None` the block
/// protocol carries the transfer, as for a member with no direct path.
fn member_dial_target(ip: std::net::IpAddr, port: u16) -> Option<SocketAddr> {
    let target = chat_attach::dial_target(ip, port)?;
    if let Some(reason) = ed2k::friend_connect::member_dial_refusal(target) {
        debug!("Ember Transfer: not dialling {target}: {reason}");
        return None;
    }
    Some(target)
}

/// After accepting: fetch the transfer over a stream if the sender offered
/// one and we can reach it. Returns whether a fetch started; when it did not,
/// the block protocol runs as it always has.
pub(super) async fn start_xfer_stream_fetch(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    xfer_id: [u8; 16],
) -> bool {
    let xfer_hex = hex::encode(xfer_id);
    let Some((sender, ports, _)) = state.xfer_stream_ports.remove(&xfer_id) else {
        info!(
            "Ember Transfer: {xfer_hex} uses the block protocol: the sender offered no direct \
             stream (an older build, or no address to give)"
        );
        return false;
    };
    let Some((channel_id, peer, key, size, root)) = state
        .xfer_recv
        .get(&xfer_id)
        .map(|r| (r.channel_id, r.peer, r.key, r.size, r.root))
    else {
        return false;
    };
    if peer != sender {
        return false;
    }
    let Some(endpoint) = chat_attach::quic_endpoint(state) else {
        info!("Ember Transfer: {xfer_hex} uses the block protocol: no QUIC endpoint yet");
        return false;
    };
    // The session's address when we hold one; otherwise the public address the
    // sender named, and only a publicly routable one — a room member must not
    // be able to point our dial at something on our own network.
    let peer_addr = member_direct_addr(state, &peer);
    let Some(peer_ip) = peer_addr.map(|a| a.ip()).or_else(|| {
        ports
            .public_ip
            .filter(|ip| !crate::security::is_special_use_v4(*ip))
            .map(std::net::IpAddr::V4)
    }) else {
        info!(
            "Ember Transfer: {xfer_hex} uses the block protocol: no direct session to the \
             sender and no public address from it"
        );
        return false;
    };
    let Some(target) = member_dial_target(peer_ip, ports.quic) else {
        info!(
            "Ember Transfer: {xfer_hex} uses the block protocol: the sender's address cannot be \
             dialled, or the IP filter or a ban refuses it"
        );
        return false;
    };
    let Some(capability) = ember::channel::derive_xfer_stream_capability(
        &state.local_ed25519_seed,
        &peer,
        &channel_id,
        &xfer_id,
    ) else {
        return false;
    };
    // The sender's upload listener, when it named one. Room members are not
    // friends, but the secure stream admits any Ember identity that proves its
    // key; the grant is what limits the stream to this transfer.
    let tcp = ports
        .tcp
        .and_then(|port| member_dial_target(peer_ip, port))
        .and_then(|addr| {
            Some(RoomTcpFallback {
                addr,
                our_hash: ember::crypto::node_id_from_ed25519_bytes(&state.local_ed25519_pubkey)?,
                our_pubkey: state.local_ed25519_pubkey,
                seed: state.local_ed25519_seed,
                peer_hash: ember::crypto::node_id_from_ed25519_bytes(&peer)?,
            })
        });
    let Some(recv) = state.xfer_recv.get_mut(&xfer_id) else {
        return false;
    };
    let handover = recv.hand_to_stream();
    let part_path = recv.part_path.clone();
    let claim = recv.part_claim();

    // Our own port, so the sender can punch toward us while we dial — and,
    // with no session between us, our public address to punch at. Sent before
    // the dial starts; without a port we still dial, just unpunched.
    let our_public_ip = peer_addr
        .is_none()
        .then_some(state.external_ip)
        .flatten()
        .filter(|ip| !crate::security::is_special_use_v4(*ip));
    if let Some(our_port) = chat_attach::quic_port_for(state, peer_addr) {
        let plain = ember::channel::encode_xfer_stream(
            &key,
            &state.local_ed25519_pubkey,
            &peer,
            &xfer_id,
            ember::channel::XferStreamRole::Fetch,
            ember::channel::XferStreamPorts {
                quic: our_port,
                tcp: None,
                public_ip: our_public_ip,
            },
        );
        send_xfer_frame(socket, state, db, channel_id, peer, &plain).await;
    }
    info!(
        "Ember Transfer: fetching {xfer_hex} as a direct stream{}",
        if peer_addr.is_some() { "" } else { " at the sender's public address" }
    );

    let progress = Arc::new(StreamFetchProgress::default());
    let task_progress = progress.clone();
    let limiter = state.bandwidth_limiter.clone();
    let tx = state.xfer_stream_tx.clone();
    let seed = state.local_ed25519_seed;
    let node_id = ember::channel::channel_id_from_pubkey(&peer);
    let handle = tokio::spawn(async move {
        // Comes once every block already taken in is written, so nothing else
        // is using the file when the stream starts.
        let result = match handover.await {
            Ok(Ok(part)) => {
                let part = Arc::new(part);
                let fetched = run_xfer_stream_fetch(
                    endpoint,
                    seed,
                    node_id,
                    target,
                    tcp,
                    xfer_id,
                    capability,
                    size,
                    root,
                    &part,
                    task_progress.clone(),
                    &limiter,
                )
                .await;
                match fetched {
                    StreamFetchResult::FallBack { verified } => StreamFetchResult::FallBack {
                        verified: settle_stream_tail(&part, verified).await,
                    },
                    ended => ended,
                }
            }
            Ok(Err(e)) => {
                debug!("Ember Transfer: no handle for a stream, using blocks: {e}");
                StreamFetchResult::FallBack { verified: 0 }
            }
            Err(_) => StreamFetchResult::FallBack { verified: 0 },
        };
        let _ = tx.send(StreamFetchOutcome { xfer_id, progress: task_progress, result });
    });
    state.xfer_streams.insert(
        xfer_id,
        StreamFetch {
            handle,
            progress,
            part_path,
            claim,
        },
    );
    true
}

/// Wait for the write a stopped stream may have left on the blocking pool, and
/// return how much of `verified` is in the file.
///
/// The stream counts a chunk as soon as its write is issued, and dropping it
/// does not wait for that write. It uses the cursor the block protocol is about
/// to, so the two would overwrite each other. A stream only ever appends, so
/// the file being `verified` long is that write having landed; one that never
/// lands failed, and its chunk is fetched again.
async fn settle_stream_tail(part: &Arc<std::fs::File>, verified: u64) -> u64 {
    let deadline = tokio::time::Instant::now() + STREAM_SETTLE_TIMEOUT;
    loop {
        let probe = part.clone();
        let written = tokio::task::spawn_blocking(move || probe.metadata().map(|meta| meta.len()))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(0);
        if written >= verified {
            return verified;
        }
        if tokio::time::Instant::now() >= deadline {
            return written - written % ember::attach::ATTACH_CHUNK_SIZE as u64;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_xfer_stream_fetch(
    endpoint: Arc<quinn::Endpoint>,
    seed: [u8; 32],
    node_id: [u8; 16],
    target: SocketAddr,
    tcp: Option<RoomTcpFallback>,
    xfer_id: [u8; 16],
    capability: [u8; 32],
    size: u64,
    root: [u8; 32],
    part: &std::fs::File,
    progress: Arc<StreamFetchProgress>,
    limiter: &BandwidthLimiter,
) -> StreamFetchResult {
    let fall_back = |progress: &StreamFetchProgress| StreamFetchResult::FallBack {
        verified: progress.verified(),
    };
    let Ok((cert, key)) = ember::quic::generate_self_signed_cert(&seed) else {
        return fall_back(&progress);
    };
    let mut status_waited = std::time::Duration::ZERO;
    let mut quic_connected = false;
    let mut tcp_tried = false;
    for attempt in 0..STREAM_FETCH_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        // Asked again for each dial: a ban may have come since the last.
        if let Some(reason) = ed2k::friend_connect::member_dial_refusal(target) {
            debug!("Ember Transfer: not dialling {target}: {reason}");
            return fall_back(&progress);
        }
        let quic = async {
            tokio::time::timeout(
                STREAM_DIAL_TIMEOUT,
                // Pinned: the certificate that answers must be the member we
                // accepted from, so nobody else can serve this transfer.
                ember::quic::connect_pinned(&endpoint, target, "ember", Some((&cert, &key, node_id))),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or(())
        };
        // The sender's upload listener is often the one port its setup
        // forwards. It is dialled beside the first QUIC dial once that has had
        // a head start, rather than after it has timed out, and only once.
        let dialled = match tcp.as_ref().filter(|_| !quic_connected && !tcp_tried) {
            Some(tcp) => {
                tcp_tried = true;
                ember::attach_tcp::dial_quic_or_tcp(quic, || dial_room_tcp(tcp)).await
            }
            None => match quic.await {
                Ok(conn) => ember::attach_tcp::Dialled::Quic(conn),
                Err(()) => ember::attach_tcp::Dialled::Neither(()),
            },
        };
        let conn = match dialled {
            ember::attach_tcp::Dialled::Quic(conn) => conn,
            ember::attach_tcp::Dialled::Tcp((tcp, parts)) => {
                return fetch_room_over_tcp(
                    tcp,
                    parts,
                    &xfer_id,
                    &capability,
                    size,
                    &root,
                    part,
                    &progress,
                    &mut status_waited,
                    limiter,
                )
                .await;
            }
            ember::attach_tcp::Dialled::Neither(()) => {
                debug!(
                    "Ember Transfer: stream dial {}/{STREAM_FETCH_ATTEMPTS} did not connect",
                    attempt + 1
                );
                continue;
            }
        };
        quic_connected = true;
        let Ok((mut send, mut recv)) = conn.open_bi().await else {
            continue;
        };
        let Ok(handle) = part.try_clone() else {
            return fall_back(&progress);
        };
        let status_wait = STREAM_STATUS_TIMEOUT
            .saturating_sub(status_waited)
            .max(ember::attach_stream::ATTACH_RETRY_STATUS_TIMEOUT);
        let fetched = ember::attach_stream::fetch_stream_waiting(
            ember::attach::ROOM_XFER_STREAM_MSG_TYPE,
            &mut recv,
            &mut send,
            &xfer_id,
            &capability,
            size,
            &root,
            handle,
            |at| progress.note(at),
            status_wait,
            &mut status_waited,
            Some(limiter),
        )
        .await;
        let _ = send.finish();
        let complete = matches!(&fetched, Ok(outcome) if outcome.complete);
        conn.close(
            0u32.into(),
            if complete {
                ember::attach::ATTACH_CLOSE_RECEIVED
            } else {
                ember::attach::ATTACH_CLOSE_ABANDONED
            },
        );
        if let Some(result) = settle_stream_fetch(fetched, &progress) {
            return result;
        }
    }
    fall_back(&progress)
}

/// The sender's upload listener, over the secure stream.
async fn dial_room_tcp(
    tcp: &RoomTcpFallback,
) -> Option<(&RoomTcpFallback, crate::network::ed2k::secure_stream::SecureStreamParts)> {
    if let Some(reason) = ed2k::friend_connect::member_dial_refusal(tcp.addr) {
        debug!("Ember Transfer: not dialling {}: {reason}", tcp.addr);
        return None;
    }
    match ember::attach_tcp::dial_secure(tcp.addr, tcp.our_hash, tcp.our_pubkey, tcp.seed, tcp.peer_hash)
        .await
    {
        Ok(parts) => Some((tcp, parts)),
        Err(e) => {
            debug!("Ember Transfer: TCP fallback did not connect: {e}");
            None
        }
    }
}

/// Where a room transfer's sender can be reached over TCP when its QUIC port
/// cannot, and who we must prove we are to its upload listener.
struct RoomTcpFallback {
    addr: SocketAddr,
    our_hash: [u8; 16],
    our_pubkey: [u8; 32],
    seed: [u8; 32],
    peer_hash: [u8; 16],
}

/// What one stream attempt means for the fetch: `Some` ends it, `None` is a
/// drop worth another try.
fn settle_stream_fetch(
    fetched: Result<ember::attach_stream::FetchOutcome, ember::attach_stream::FetchError>,
    progress: &StreamFetchProgress,
) -> Option<StreamFetchResult> {
    use ember::attach_stream::FetchError;
    match fetched {
        Ok(outcome) if outcome.complete => Some(StreamFetchResult::Complete),
        Ok(_) => None,
        Err(FetchError::Corrupt(detail)) => {
            warn!("Ember Transfer: stream content did not verify: {detail}");
            Some(StreamFetchResult::Corrupt)
        }
        Err(FetchError::Refused(ember::attach::AttachStreamStatus::SourceGone)) => {
            Some(StreamFetchResult::SourceGone)
        }
        // Anything else refused — a grant the sender has not recorded yet,
        // say — is for the block protocol to settle, not worth a redial.
        Err(FetchError::Refused(_)) => Some(StreamFetchResult::FallBack {
            verified: progress.verified(),
        }),
        Err(FetchError::Transient(e)) => {
            debug!("Ember Transfer: stream dropped: {e}");
            None
        }
    }
}

/// The TCP fallback for a room transfer, starting on the stream `parts` that
/// is already connected to the sender's listener. How the fetch ended, the
/// block protocol taking over from a stream that kept dropping.
#[allow(clippy::too_many_arguments)]
async fn fetch_room_over_tcp(
    tcp: &RoomTcpFallback,
    mut parts: crate::network::ed2k::secure_stream::SecureStreamParts,
    xfer_id: &[u8; 16],
    capability: &[u8; 32],
    size: u64,
    root: &[u8; 32],
    part: &std::fs::File,
    progress: &StreamFetchProgress,
    status_waited: &mut std::time::Duration,
    limiter: &BandwidthLimiter,
) -> StreamFetchResult {
    info!("Ember Transfer: fetching over TCP; the sender's QUIC port did not answer in time");
    for attempt in 0..STREAM_FETCH_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            match dial_room_tcp(tcp).await {
                Some((_, again)) => parts = again,
                None => break,
            }
        }
        let Ok(handle) = part.try_clone() else {
            break;
        };
        let status_wait = STREAM_STATUS_TIMEOUT
            .saturating_sub(*status_waited)
            .max(ember::attach_stream::ATTACH_RETRY_STATUS_TIMEOUT);
        let fetched = ember::attach_tcp::fetch_over_tcp(
            &mut parts,
            ember::attach::ROOM_XFER_STREAM_MSG_TYPE,
            xfer_id,
            capability,
            size,
            root,
            handle,
            |at| progress.note(at),
            status_wait,
            status_waited,
            Some(limiter),
        )
        .await;
        if let Some(result) = settle_stream_fetch(fetched, progress) {
            return result;
        }
    }
    StreamFetchResult::FallBack {
        verified: progress.verified(),
    }
}

/// Keep the stream side of every transfer in step with the event loop's view
/// of it: grants follow `xfer_send`, progress flows back into the send and
/// receive states, finished fetches are settled, and a fetch whose transfer
/// ended is stopped.
async fn sync_xfer_streams(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
) {
    use std::sync::atomic::Ordering;

    // Sender: a grant outlives its transfer by at most one tick.
    let served: Vec<([u8; 16], u64)> = {
        let mut grants = state.xfer_grants.lock();
        grants.retain(|id, grant| {
            state
                .xfer_send
                .get(id)
                .is_some_and(|send| send.peer == grant.peer)
        });
        grants
            .iter()
            .filter(|(_, g)| g.progress.opened.load(Ordering::Relaxed))
            .map(|(id, g)| (*id, g.progress.position.load(Ordering::Relaxed)))
            .collect()
    };
    for (xfer_id, position) in served {
        let Some(send) = state.xfer_send.get_mut(&xfer_id) else {
            continue;
        };
        send.note_streamed(position);
        if send.progress_step().is_some() {
            let (channel_id, peer, name, size, sent) =
                (send.channel_id, send.peer, send.name.clone(), send.size, send.bytes_sent());
            emit_xfer_update(app_handle, &xfer_id, &channel_id, &peer, "send", &name, size, sent, "active");
        }
    }

    // Receiver: stop fetches whose transfer ended some other way — a cancel, a
    // ban, the stall shed — and clear what they left on disk once their handle
    // on it is closed, which the abort alone does not wait for.
    let orphaned: Vec<[u8; 16]> = state
        .xfer_streams
        .keys()
        .filter(|id| !state.xfer_recv.contains_key(*id))
        .copied()
        .collect();
    for xfer_id in orphaned {
        if let Some(fetch) = state.xfer_streams.remove(&xfer_id) {
            fetch.handle.abort();
            let StreamFetch { handle, part_path, claim, .. } = fetch;
            tokio::spawn(async move {
                let _ = handle.await;
                discard_part_file(part_path);
                drop(claim);
            });
        }
    }

    // Receiver: progress.
    let running: Vec<([u8; 16], u64, bool)> = state
        .xfer_streams
        .iter()
        .map(|(id, f)| (*id, f.progress.arrived.load(Ordering::Relaxed), !f.handle.is_finished()))
        .collect();
    for (xfer_id, arrived, alive) in running {
        let Some(recv) = state.xfer_recv.get_mut(&xfer_id) else {
            continue;
        };
        recv.note_streamed(arrived);
        if alive {
            recv.note_stream_alive();
        }
        if recv.progress_step().is_some() && arrived < recv.size {
            let (channel_id, peer, name, size) =
                (recv.channel_id, recv.peer, recv.name.clone(), recv.size);
            emit_xfer_update(app_handle, &xfer_id, &channel_id, &peer, "receive", &name, size, arrived, "active");
        }
    }

    // Receiver: fetches that ended.
    while let Ok(outcome) = state.xfer_stream_rx.try_recv() {
        let xfer_id = outcome.xfer_id;
        // One from a fetch given up on says nothing about a transfer started
        // since under the same id.
        if !state
            .xfer_streams
            .get(&xfer_id)
            .is_some_and(|fetch| Arc::ptr_eq(&fetch.progress, &outcome.progress))
        {
            continue;
        }
        // Removed before anything else looks at the transfer, so the orphan
        // sweep above can never take a finished part file for an abandoned one.
        state.xfer_streams.remove(&xfer_id);
        let Some(recv) = state.xfer_recv.get_mut(&xfer_id) else {
            continue;
        };
        recv.set_streaming(false);
        let reason = match outcome.result {
            StreamFetchResult::Complete => {
                info!("Ember Transfer: {} arrived over a direct stream", recv.name);
                recv.note_streamed(recv.size);
                recv.stream_verified = true;
                finish_xfer_recv(state, xfer_id);
                continue;
            }
            StreamFetchResult::FallBack { verified } => {
                info!(
                    "Ember Transfer: {} continues over the block protocol from {verified} bytes",
                    recv.name
                );
                recv.adopt_verified_prefix(verified);
                if recv.is_complete() {
                    finish_xfer_recv(state, xfer_id);
                }
                continue;
            }
            StreamFetchResult::SourceGone => ember::channel::XferCancel::SourceGone,
            StreamFetchResult::Corrupt => ember::channel::XferCancel::User,
        };
        let Some(recv) = state.xfer_recv.remove(&xfer_id) else {
            continue;
        };
        discard_part_file(recv.part_path.clone());
        let plain = ember::channel::encode_xfer_cancel(
            &recv.key,
            &state.local_ed25519_pubkey,
            &recv.peer,
            &xfer_id,
            reason,
        );
        send_xfer_frame(socket, state, db, recv.channel_id, recv.peer, &plain).await;
        let status = if reason == ember::channel::XferCancel::SourceGone {
            "source_gone"
        } else {
            "failed"
        };
        emit_xfer_update(
            app_handle,
            &xfer_id,
            &recv.channel_id,
            &recv.peer,
            "receive",
            &recv.name,
            recv.size,
            0,
            status,
        );
    }

    // Ports for offers that never came, or were answered without a stream.
    let now = std::time::Instant::now();
    state.xfer_stream_ports.retain(|id, (_, _, at)| {
        state.xfer_pending.contains_key(id)
            || now.saturating_duration_since(*at).as_secs() < STREAM_PORT_ORPHAN_SECS
    });
}

/// Drop the transfers tied to one room, optionally only those with one member.
///
/// A ban has to reach the transfer engine, not just the roster. Without this an
/// accepted download kept pulling blocks from somebody the room had just
/// evicted, a pending offer of theirs stayed answerable, and an upload of ours
/// kept feeding them — none of it stopping until the stall shed noticed ninety
/// seconds later, and not even then while blocks were still arriving.
///
/// `member` of `None` means every transfer in the room, which is what leaving it
/// wants.
pub(super) fn drop_channel_transfers_for(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    channel_id: [u8; 16],
    member: Option<[u8; 32]>,
    status: &str,
) {
    let matches = |room: &[u8; 16], peer: &[u8; 32]| {
        *room == channel_id && member.is_none_or(|wanted| wanted == *peer)
    };
    let mut ended: Vec<([u8; 16], [u8; 32], String, u64, &'static str)> = Vec::new();
    state.xfer_pending.retain(|xfer_id, offer| {
        if matches(&offer.channel_id, &offer.peer) {
            ended.push((*xfer_id, offer.peer, offer.name.clone(), offer.size, "receive"));
            return false;
        }
        true
    });
    state.xfer_recv.retain(|xfer_id, recv| {
        if matches(&recv.channel_id, &recv.peer) {
            // Half a file is not a file.
            discard_part_file(recv.part_path.clone());
            ended.push((*xfer_id, recv.peer, recv.name.clone(), recv.size, "receive"));
            return false;
        }
        true
    });
    state.xfer_send.retain(|xfer_id, send| {
        if matches(&send.channel_id, &send.peer) {
            ended.push((*xfer_id, send.peer, send.name.clone(), send.size, "send"));
            return false;
        }
        true
    });
    for (xfer_id, finishing) in &state.xfer_finishing {
        if matches(&finishing.channel_id, &finishing.peer)
            && !finishing
                .abandoned
                .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            ended.push((*xfer_id, finishing.peer, finishing.name.clone(), finishing.size, "receive"));
        }
    }
    for (xfer_id, peer, name, size, direction) in ended {
        emit_xfer_update(
            app_handle,
            &xfer_id,
            &channel_id,
            &peer,
            direction,
            &name,
            size,
            0,
            status,
        );
    }
    super::room_library::drop_pulls_for(state, app_handle, channel_id, member, status);
    // The same two moments end the room's relay sessions.
    release_channel_relays(state, channel_id, member);
}

/// Hold "no transfer with a banned member" after a room's ban list changes.
///
/// The owner's signed snapshot is how a device usually learns of an owner's ban,
/// and it arrives nowhere near the moderator-gossip path that ends these — so a
/// download from somebody the owner had just evicted carried on regardless, and
/// so did an upload of ours to them.
///
/// Reads the roster rather than diffing it, because the invariant is about who
/// is banned now and not about which row moved. Looping the ban list is fine at
/// this size: it is bounded by `CHANNEL_BAN_LIST_MAX`, the transfer maps hold a
/// handful of entries, and this only runs when a snapshot actually changed
/// something.
pub(super) fn drop_banned_channel_transfers(
    state: &mut NetworkState,
    db: &Database,
    app_handle: &crate::host::AppHandle,
    channel_id: [u8; 16],
) {
    let channel_id_hex = hex::encode(channel_id);
    // Banned ourselves means none of the room's traffic is ours to carry, in
    // either direction, and their rows name us as the peer rather than
    // themselves — so a member-scoped sweep would find nothing.
    if db
        .channel_member_is_banned(&channel_id_hex, &hex::encode(state.local_ed25519_pubkey))
        .unwrap_or(false)
    {
        drop_channel_transfers_for(state, app_handle, channel_id, None, "not_allowed");
        return;
    }
    for peer in db
        .list_banned_channel_pubkeys(&channel_id_hex)
        .unwrap_or_default()
    {
        drop_channel_transfers_for(state, app_handle, channel_id, Some(peer), "not_allowed");
    }
}

pub(super) fn emit_xfer_update(
    app_handle: &crate::host::AppHandle,
    xfer_id: &[u8; 16],
    channel_id: &[u8; 16],
    peer: &[u8; 32],
    direction: &str,
    name: &str,
    size: u64,
    transferred: u64,
    status: &str,
) {
    let _ = app_handle.emit(
        "ember:xfer-update",
        xfer_update_payload(xfer_id, channel_id, peer, direction, name, size, transferred, status),
    );
}

#[allow(clippy::too_many_arguments)]
fn xfer_update_payload(
    xfer_id: &[u8; 16],
    channel_id: &[u8; 16],
    peer: &[u8; 32],
    direction: &str,
    name: &str,
    size: u64,
    transferred: u64,
    status: &str,
) -> serde_json::Value {
    serde_json::json!({
        "xfer_id": hex::encode(xfer_id),
        "channel_id": hex::encode(channel_id),
        "peer_pubkey": hex::encode(peer),
        "direction": direction,
        "name": name,
        "size": size,
        "transferred": transferred,
        "status": status,
        "risky": crate::security::is_dangerous_extension(name),
    })
}

/// Whether `peer` is allowed to put an offer in front of the user.
///
/// This gates the *prompt*, not the transfer — accepting is always a separate,
/// explicit act. So the permissive default costs at most a dialog you dismiss,
/// and the stricter settings exist for people who do not want even that.
pub(super) async fn xfer_offer_allowed(state: &NetworkState, peer: &[u8; 32]) -> bool {
    match state.xfer_offer_policy {
        crate::types::CHANNEL_FILE_OFFERS_EVERYONE => true,
        crate::types::CHANNEL_FILE_OFFERS_FRIENDS => {
            // Channel members and friends are the same identity keyed two
            // ways: a friend's Ember hash is BLAKE3 of this same pubkey.
            let hash = ember::channel::channel_id_from_pubkey(peer);
            state.xfer_friend_hashes.read().await.contains(&hash)
        }
        _ => false,
    }
}

/// Offers one member may have waiting on the user at once, across every room.
/// The sending side lets one member run this many transfers to one peer
/// (`OfferChannelTransfer`), so anything lower refuses a second file sent back
/// to back.
pub(super) const XFER_PENDING_PER_SENDER: usize = ember::channel::XFER_MAX_ACTIVE;

/// Offers waiting on the user at once, across every member and room.
pub(super) const XFER_PENDING_MAX: usize = ember::channel::XFER_MAX_ACTIVE * 2;

/// How long an offer is on screen before anything may displace it.
pub(super) const XFER_PENDING_MIN_DISPLAY: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum XferOfferAdmission {
    Admit,
    /// Admit, after dropping this pending offer to stay under the total.
    Evict([u8; 16]),
    Busy,
}

/// One pending offer, as [`xfer_offer_admission`] weighs it.
#[derive(Clone, Copy, Debug)]
pub(super) struct PendingOfferView {
    pub(super) xfer_id: [u8; 16],
    pub(super) peer: [u8; 32],
    pub(super) received_at: std::time::Instant,
    /// A sender whose identity cost something: a friend, a room's owner or
    /// moderator, or any member of a private room, where joining takes the key.
    pub(super) protected: bool,
}

/// Whether a new offer from `sender` fits beside the ones already pending.
///
/// A full table is settled in the newcomer's disfavour unless one of two
/// things is true, and even then only against an offer that has been on screen
/// for [`XFER_PENDING_MIN_DISPLAY`]:
/// - some other member holds at least two more offers than the newcomer
///   would, in which case their oldest goes — they keep the rest, so one
///   member cannot hold the table, but nobody is reduced to nothing; or
/// - the newcomer is protected and an unprotected offer is waiting, in which
///   case the oldest of those goes.
///
/// Identities in a public room are free, and beacons admit several a beat, so
/// anything looser let a stream of throwaway members evict every offer the
/// user was actually waiting on.
pub(super) fn xfer_offer_admission(
    pending: &[PendingOfferView],
    receiving: usize,
    sender: &[u8; 32],
    sender_protected: bool,
    now: std::time::Instant,
) -> XferOfferAdmission {
    if receiving >= ember::channel::XFER_MAX_ACTIVE {
        return XferOfferAdmission::Busy;
    }
    let mut held: HashMap<[u8; 32], usize> = HashMap::new();
    for offer in pending {
        *held.entry(offer.peer).or_default() += 1;
    }
    let ours = held.get(sender).copied().unwrap_or(0);
    if ours >= XFER_PENDING_PER_SENDER {
        return XferOfferAdmission::Busy;
    }
    if pending.len() < XFER_PENDING_MAX {
        return XferOfferAdmission::Admit;
    }
    let displayed =
        |offer: &PendingOfferView| now.saturating_duration_since(offer.received_at) >= XFER_PENDING_MIN_DISPLAY;
    let oldest = |candidates: &mut dyn Iterator<Item = &PendingOfferView>| {
        candidates
            .filter(|offer| displayed(offer))
            .min_by_key(|offer| (offer.received_at, offer.xfer_id))
            .map(|offer| offer.xfer_id)
    };
    let busiest = held
        .iter()
        .filter(|(peer, count)| *peer != sender && **count >= ours + 2)
        .map(|(_, count)| *count)
        .max();
    if let Some(most) = busiest {
        let mut theirs = pending
            .iter()
            .filter(|offer| offer.peer != *sender && held.get(&offer.peer) == Some(&most));
        if let Some(victim) = oldest(&mut theirs) {
            return XferOfferAdmission::Evict(victim);
        }
    }
    if sender_protected {
        let mut exposed = pending.iter().filter(|offer| !offer.protected);
        if let Some(victim) = oldest(&mut exposed) {
            return XferOfferAdmission::Evict(victim);
        }
    }
    XferOfferAdmission::Busy
}

/// Whether offers from `peer` in this room come from an identity that cost
/// something. See [`PendingOfferView::protected`].
fn xfer_sender_protected(
    state: &mut NetworkState,
    db: &Database,
    friends: &HashSet<[u8; 16]>,
    channel_id: [u8; 16],
    peer: &[u8; 32],
) -> bool {
    if friends.contains(&ember::channel::channel_id_from_pubkey(peer)) {
        return true;
    }
    let Some(view) = cached_channel_view(state, db, channel_id) else {
        return false;
    };
    view.row.visibility == ember::channel::CHANNEL_KIND_PRIVATE
        || view.row.owner_pubkey.eq_ignore_ascii_case(&hex::encode(peer))
        || channel_roster_snapshot(state, db, channel_id).is_moderator(peer)
}

/// What becomes of an authenticated offer before anything about the file is
/// looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum XferOfferGate {
    /// From a banned member, or one the room does not show: dropped.
    Refused,
    /// Over the sender's rate: dropped, and its gossip id let go.
    Shed,
    /// Taken further, with "seen" sent back first when it was sealed.
    Admitted { send_seen: bool },
}

/// Ban, then roster, then rate, each asked only once the one before passed, so
/// a refused offer spends none of its sender's allowance. "Seen" is owed only
/// past all three: any earlier, it would answer a banned or absent member, or
/// be an echo anyone over their rate could draw for free.
pub(super) fn xfer_offer_gate<S>(
    ctx: &mut S,
    sealed: bool,
    banned: impl FnOnce(&mut S) -> bool,
    on_roster: impl FnOnce(&mut S) -> bool,
    rate_ok: impl FnOnce(&mut S) -> bool,
) -> XferOfferGate {
    if banned(ctx) || !on_roster(ctx) {
        return XferOfferGate::Refused;
    }
    if !rate_ok(ctx) {
        return XferOfferGate::Shed;
    }
    XferOfferGate::Admitted { send_seen: sealed }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_xfer_offer(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    ch: &crate::storage::database::StoredChannel,
    gossip: &ember::channel::ChannelGossip,
    offer: ember::channel::XferOffer,
    key: [u8; 32],
    sealed: bool,
    dedup_key: [u8; 16],
) {
    let sender_hex = hex::encode(offer.sender);
    let channel_id = gossip.channel_id;
    // A file we fetched from a room library arrives under the id we gave
    // the fetch, minted when it was queued: freshness is ours to know, and
    // the fetch is consumed by the first offer, so a replay finds nothing.
    match super::room_library::claim_offer(state, channel_id, &offer) {
        super::room_library::OfferClaim::Pull(pull) => {
            super::room_library::accept_pulled_offer(socket, state, db, app_handle, channel_id, offer, key, sealed, pull)
                .await;
            return;
        }
        super::room_library::OfferClaim::Cancelled => {
            let plain = ember::channel::encode_xfer_reply(
                &key,
                &state.local_ed25519_pubkey,
                &offer.sender,
                &offer.xfer_id,
                ember::channel::XferReply::Decline,
            );
            send_xfer_frame(socket, state, db, channel_id, offer.sender, &plain).await;
            // The fetch is forgotten by now, and the offer can come again: it
            // would be prompted for.
            remember_declined_xfer(offer.xfer_id, channel_id, offer.sender, plain);
            return;
        }
        super::room_library::OfferClaim::None => {}
    }
    if !ember::channel::xfer_offer_fresh(&offer.xfer_id, chrono::Utc::now().timestamp()) {
        debug!(
            "Ember channel xfer: dropping an offer from {sender_hex} stamped outside the offer window \
             (transfer {})",
            hex::encode(offer.xfer_id)
        );
        return;
    }
    let gate = xfer_offer_gate(
        state,
        sealed,
        |state| channel_member_banned(state, db, channel_id, &offer.sender),
        // Only someone we can see in the room may offer. Without this a member
        // who left, or was never here, could still put a dialog on screen.
        |state| channel_member_pubkeys_cached(state, db, channel_id).contains(&offer.sender),
        // An offer costs the recipient a prompt, so it is rate-limited exactly
        // like a chat line from the same author.
        |state| channel_author_gossip_ok(state, channel_id, &offer.sender),
    );
    match gate {
        XferOfferGate::Refused => return,
        XferOfferGate::Shed => {
            forget_channel_gossip(state, &dedup_key);
            return;
        }
        // At once, and ahead of the checks below: a sender on 1.7.1 to 1.7.8
        // only needs to know it need not ask about the plain offer, whatever
        // becomes of this one.
        XferOfferGate::Admitted { send_seen: true } => {
            let seen = ember::channel::encode_xfer_seen(
                &key,
                &state.local_ed25519_pubkey,
                &offer.sender,
                &offer.xfer_id,
            );
            send_xfer_frame(socket, state, db, channel_id, offer.sender, &seen).await;
        }
        XferOfferGate::Admitted { send_seen: false } => {}
    }
    let name = crate::security::sanitize_filename(&offer.name);
    if name.is_empty() {
        return;
    }
    // First offer under a transfer id wins. The pairwise key is derived from the
    // id and not from the name, size or root, so the same sender could send a
    // second valid offer under an id already on screen: the prompt would then
    // describe one file while Accept fetched whichever one landed last, and a
    // reused id could park a pending offer beside a transfer already running.
    // Including a receive still being verified: its part file is named by
    // the id alone, and accepting a second offer under it would truncate the
    // file mid-check.
    if state.xfer_pending.contains_key(&offer.xfer_id)
        || state.xfer_recv.contains_key(&offer.xfer_id)
        || state.xfer_send.contains_key(&offer.xfer_id)
        || state.xfer_finishing.contains_key(&offer.xfer_id)
    {
        debug!(
            "Ember channel xfer: ignoring a repeated offer for transfer {}",
            hex::encode(offer.xfer_id)
        );
        return;
    }

    let admission = {
        let friends_lock = state.xfer_friend_hashes.clone();
        let friends = friends_lock.read().await;
        let entries: Vec<([u8; 16], [u8; 16], [u8; 32], std::time::Instant)> = state
            .xfer_pending
            .iter()
            .map(|(id, p)| (*id, p.channel_id, p.peer, p.received_at))
            .collect();
        let pending: Vec<PendingOfferView> = entries
            .into_iter()
            .map(|(xfer_id, channel_id, peer, received_at)| PendingOfferView {
                xfer_id,
                peer,
                received_at,
                protected: xfer_sender_protected(state, db, &friends, channel_id, &peer),
            })
            .collect();
        let sender_protected =
            xfer_sender_protected(state, db, &friends, gossip.channel_id, &offer.sender);
        xfer_offer_admission(
            &pending,
            state.xfer_recv.len(),
            &offer.sender,
            sender_protected,
            std::time::Instant::now(),
        )
    };
    let refusal = if !xfer_offer_allowed(state, &offer.sender).await {
        Some(ember::channel::XferReply::NotAllowed)
    } else if offer.size > ember::channel::XFER_MAX_BYTES {
        Some(ember::channel::XferReply::TooLarge)
    } else if admission == XferOfferAdmission::Busy {
        Some(ember::channel::XferReply::Busy)
    } else {
        None
    };
    if let Some(reply) = refusal {
        let plain = ember::channel::encode_xfer_reply(
            &key,
            &state.local_ed25519_pubkey,
            &offer.sender,
            &offer.xfer_id,
            reply,
        );
        send_xfer_frame(socket, state, db, gossip.channel_id, offer.sender, &plain).await;
        return;
    }
    if let XferOfferAdmission::Evict(victim_id) = admission {
        if let Some(victim) = state.xfer_pending.remove(&victim_id) {
            // Told, so their side ends now rather than waiting out the stall
            // shed on an offer this device no longer holds.
            let plain = ember::channel::encode_xfer_reply(
                &victim.key,
                &state.local_ed25519_pubkey,
                &victim.peer,
                &victim_id,
                ember::channel::XferReply::Busy,
            );
            send_xfer_frame(socket, state, db, victim.channel_id, victim.peer, &plain).await;
            emit_xfer_update(
                app_handle,
                &victim_id,
                &victim.channel_id,
                &victim.peer,
                "receive",
                &victim.name,
                victim.size,
                0,
                "expired",
            );
        }
    }

    state.xfer_pending.insert(
        offer.xfer_id,
        ember::xfer::PendingOffer {
            channel_id: gossip.channel_id,
            peer: offer.sender,
            key,
            name: name.clone(),
            size: offer.size,
            root: offer.root,
            received_at: std::time::Instant::now(),
        },
    );
    let _ = app_handle.emit(
        "ember:xfer-offer",
        serde_json::json!({
            "xfer_id": hex::encode(offer.xfer_id),
            "channel_id": ch.channel_id,
            "peer_pubkey": sender_hex,
            "risky": crate::security::is_dangerous_extension(&name),
            "name": name,
            "size": offer.size,
        }),
    );
}

pub(super) async fn apply_xfer_reply(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    xfer_id: [u8; 16],
    sender: [u8; 32],
    reply: ember::channel::XferReply,
) {
    let Some(send) = state.xfer_send.get_mut(&xfer_id) else {
        return;
    };
    // Only the member we offered it to gets to answer.
    if send.peer != sender {
        return;
    }
    // An offer is answered once. Without this a second reply — a duplicate
    // that took the relay's slower path, or one forged by another member —
    // could tear down a transfer that is already running.
    if send.accepted {
        return;
    }
    if reply == ember::channel::XferReply::Accept {
        send.accepted = true;
        send.updated_at = std::time::Instant::now();
        emit_xfer_update(
            app_handle,
            &xfer_id,
            &send.channel_id,
            &send.peer,
            "send",
            &send.name,
            send.size,
            0,
            "accepted",
        );
        return;
    }
    let (channel_id, peer, name, size) = (send.channel_id, send.peer, send.name.clone(), send.size);
    state.xfer_send.remove(&xfer_id);
    emit_xfer_update(
        app_handle,
        &xfer_id,
        &channel_id,
        &peer,
        "send",
        &name,
        size,
        0,
        reply.as_str(),
    );
}

/// Delete a receive's `.part` file without waiting for it. On Windows,
/// removing a large file whose handle was just released blocks on the
/// antivirus filter driver, and on the network task that stalls every peer
/// and timer. Nothing that calls this depends on the delete landing.
///
/// Call it before dropping the receive: the delete then follows whatever write
/// is still out, and comes before the name can be opened again. See
/// [`ember::xfer::PartClaim`].
pub(super) fn discard_part_file(path: std::path::PathBuf) {
    ember::xfer::discard_part(path);
}

/// A room transfer's part file, readied off the event loop for an accept.
pub(super) struct PreparedXferPart {
    part_path: std::path::PathBuf,
    done_dir: std::path::PathBuf,
    identity: crate::security::filesystem::ObjectIdentity,
    file: std::fs::File,
    claim: Arc<ember::xfer::PartClaim>,
}

pub(super) enum XferPrepareError {
    NoSpace,
    Failed(String),
}

/// An accept's disk work, posted back through `NetworkState::xfer_accept_tx`
/// and finished by [`apply_xfer_accept_prepared`].
pub(super) struct XferAcceptPrepared {
    xfer_id: [u8; 16],
    offer: ember::xfer::PendingOffer,
    download_folder: std::path::PathBuf,
    tx: oneshot::Sender<Result<(), String>>,
    prepared: Result<PreparedXferPart, XferPrepareError>,
}

enum XferAcceptRefusal {
    /// The receive cap is full. The offer stays answerable.
    Busy,
    /// The room or the sender's standing changed. The offer is dropped.
    NotAllowed,
}

/// Whether an accept may go ahead. Asked when the user answers, and again
/// once the part file is ready, since the loop has run in between.
fn xfer_accept_refusal(
    state: &mut NetworkState,
    db: &Database,
    offer: &ember::xfer::PendingOffer,
) -> Option<XferAcceptRefusal> {
    // The cap the offer was measured against, re-checked at the moment it is
    // taken up. An offer only counted itself against `xfer_pending`, so four
    // queued prompts on top of an already busy receiver could all be accepted
    // and land as seven concurrent downloads — each holding an open file
    // handle and a request window the tick budget was never sized for.
    // Accepts still readying their part file are about to become receives,
    // and library fetches already asked for hold one for the offer they wait
    // on. A fetch's own accept is not among those: claiming its offer took
    // the fetch off that list.
    let held = state.xfer_recv.len() + state.xfer_accepting.len() + state.room_library.held_receives();
    if held >= ember::channel::XFER_MAX_ACTIVE {
        return Some(XferAcceptRefusal::Busy);
    }
    // No longer in the room it came from — left, deleted, or walked out when
    // the directory listed it gone. Its frames are dropped from here on, so
    // the transfer could never finish.
    if !cached_channel_view(state, db, offer.channel_id).is_some_and(|view| view.row.in_room_now())
    {
        return Some(XferAcceptRefusal::NotAllowed);
    }
    // Banned since the prompt appeared. The offer path refuses a banned sender
    // outright, and nothing re-read that decision afterwards — so a member
    // evicted while their dialog sat on screen could still be let in by the
    // click that answered it. Declining stays available either way: that is
    // cleanup.
    if db
        .channel_member_is_banned(&hex::encode(offer.channel_id), &hex::encode(offer.peer))
        .unwrap_or(false)
    {
        return Some(XferAcceptRefusal::NotAllowed);
    }
    None
}

fn refuse_xfer_accept(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    xfer_id: [u8; 16],
    offer: &ember::xfer::PendingOffer,
    refusal: XferAcceptRefusal,
    tx: oneshot::Sender<Result<(), String>>,
) {
    match refusal {
        XferAcceptRefusal::Busy => {
            let _ = tx.send(Err(coded(
                "channels_xfer_busy",
                "Too many transfers are already running",
            )));
        }
        XferAcceptRefusal::NotAllowed => {
            state.xfer_pending.remove(&xfer_id);
            emit_xfer_update(
                app_handle,
                &xfer_id,
                &offer.channel_id,
                &offer.peer,
                "receive",
                &offer.name,
                offer.size,
                0,
                "not_allowed",
            );
            let _ = tx.send(Err(coded(
                "channels_xfer_no_member",
                "That member is not in this room",
            )));
        }
    }
}

/// Take up a waiting offer: check it may go ahead, then ready its part file
/// off the event loop. The download folder can be a network share or a
/// spinning disk behind a virus scanner, where that is hundreds of
/// milliseconds, and the loop also drives UDP receive, every timer and every
/// IPC snapshot. [`apply_xfer_accept_prepared`] finishes the accept.
pub(super) fn begin_xfer_accept(
    state: &mut NetworkState,
    db: &Database,
    app_handle: &crate::host::AppHandle,
    xfer_id: [u8; 16],
    offer: ember::xfer::PendingOffer,
    download_folder: std::path::PathBuf,
    tx: oneshot::Sender<Result<(), String>>,
) {
    // An earlier accept of this offer is still readying its file, and it is
    // the one that reports how the accept ends.
    if state.xfer_accepting.contains_key(&xfer_id) {
        let _ = tx.send(Ok(()));
        return;
    }
    if let Some(refusal) = xfer_accept_refusal(state, db, &offer) {
        refuse_xfer_accept(state, app_handle, xfer_id, &offer, refusal, tx);
        return;
    }
    // Room for the whole file before a byte is asked for. The sender picks
    // the size, and the content is only checked against its hash as it
    // arrives, so without this a large offer filled the disk and then failed.
    // Receives already running grow their part files as data arrives, and
    // accepts still readying theirs are about to, so what they owe is spoken
    // for too.
    let owed: u64 = state
        .xfer_recv
        .values()
        .map(|recv| recv.size.saturating_sub(recv.bytes_received()))
        .chain(state.xfer_accepting.values().copied())
        .fold(0, u64::saturating_add);
    let needed = offer.size.saturating_add(XFER_DISK_HEADROOM).saturating_add(owed);
    crate::storage::part_folders::note_part_owner(&format!("ember-xfer-{}", hex::encode(xfer_id)));
    let part_name = format!("ember-xfer-{}.part", hex::encode(xfer_id));
    state.xfer_accepting.insert(xfer_id, offer.size);
    let report = state.xfer_accept_tx.clone();
    tokio::spawn(async move {
        // Waits out an earlier transfer under this id that was cancelled with
        // a write still going: its part file has this name.
        let claim = ember::xfer::PartClaim::acquire(part_name.clone()).await;
        let root = download_folder.clone();
        let prepared =
            tokio::task::spawn_blocking(move || prepare_xfer_part(&root, &part_name, needed, claim))
                .await
                .unwrap_or_else(|e| Err(XferPrepareError::Failed(e.to_string())));
        let _ = report.send(XferAcceptPrepared {
            xfer_id,
            offer,
            download_folder,
            tx,
            prepared,
        });
    });
}

/// The disk half of an accept, on the blocking pool.
///
/// A volume that cannot report its free space is let through, as eD2K
/// downloads do; a full disk still fails the write safely. The offer stays
/// answerable after `NoSpace`: the user can free space and accept again.
///
/// Part files sit beside the ones eD2K downloads use, so a half-received
/// transfer never appears in the finished folder, and go through the
/// approved-root layer exactly as the eD2K download path does. The `.part`
/// name is derived from `xfer_id`, which is decoded straight off the wire, so
/// the path a receive writes to is chosen by the *sending* peer: with bare
/// `std::fs` a symlink planted there was followed and truncated, and a
/// junction at `Downloads` traversed on completion. `prepare_approved_subdir`
/// creates handle-relative and refuses a reparse point;
/// `open_or_create_approved` refuses a path that resolves outside the
/// approved root. Both also re-pin the root, so a download folder whose
/// approval has been revoked is refused here rather than silently written to.
fn prepare_xfer_part(
    root: &std::path::Path,
    part_name: &str,
    needed: u64,
    claim: Arc<ember::xfer::PartClaim>,
) -> Result<PreparedXferPart, XferPrepareError> {
    if fs2::available_space(root).is_ok_and(|free| free < needed) {
        return Err(XferPrepareError::NoSpace);
    }
    let allowed = vec![root.to_string_lossy().into_owned()];
    (|| -> std::io::Result<PreparedXferPart> {
        let temp_dir =
            crate::security::filesystem::prepare_approved_subdir(root, "Temp", &allowed)?;
        let done_dir = crate::security::filesystem::prepare_approved_subdir(
            root,
            ember::xfer::CHANNEL_FILES_DIR,
            &allowed,
        )?;
        let (part_path, file) = crate::security::filesystem::open_or_create_approved(
            &temp_dir.join(part_name),
            &allowed,
            true,
        )?;
        // Recorded now so completion can refuse a `.part` that was swapped
        // underneath the transfer.
        let identity = crate::security::filesystem::object_identity_from_file(&file)?;
        Ok(PreparedXferPart {
            part_path,
            done_dir,
            identity,
            file,
            claim,
        })
    })()
    .map_err(|e| XferPrepareError::Failed(e.to_string()))
}

/// Finish an accept whose part file is ready. The offer is checked again
/// first: while the disk work ran it may have been declined, cancelled,
/// expired or dropped by a ban or a leave, or the room may have changed.
pub(super) async fn apply_xfer_accept_prepared(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    done: XferAcceptPrepared,
) {
    let XferAcceptPrepared {
        xfer_id,
        offer,
        download_folder,
        tx,
        prepared,
    } = done;
    state.xfer_accepting.remove(&xfer_id);
    let part = match prepared {
        Ok(part) => part,
        Err(XferPrepareError::NoSpace) => {
            let _ = tx.send(Err(coded(
                "channels_xfer_no_space",
                "Not enough free disk space for this file",
            )));
            return;
        }
        Err(XferPrepareError::Failed(e)) => {
            let _ = tx.send(Err(coded_ctx(
                "channels_xfer_failed",
                "Could not open a place to save the file",
                e,
            )));
            return;
        }
    };
    let PreparedXferPart {
        part_path,
        done_dir,
        identity,
        file,
        claim,
    } = part;
    let still_waiting = state.xfer_pending.get(&xfer_id).is_some_and(|now| {
        now.channel_id == offer.channel_id
            && now.peer == offer.peer
            && now.root == offer.root
            && now.size == offer.size
    });
    if !still_waiting {
        drop(file);
        discard_part_file(part_path);
        let _ = tx.send(Err(coded(
            "channels_xfer_not_found",
            "That transfer is no longer waiting",
        )));
        return;
    }
    if let Some(refusal) = xfer_accept_refusal(state, db, &offer) {
        drop(file);
        discard_part_file(part_path);
        refuse_xfer_accept(state, app_handle, xfer_id, &offer, refusal, tx);
        return;
    }
    state.xfer_recv.insert(
        xfer_id,
        ember::xfer::RecvState::new(
            offer.channel_id,
            offer.peer,
            offer.key,
            offer.name.clone(),
            offer.size,
            offer.root,
            part_path,
            done_dir.join(&offer.name),
            download_folder,
            identity,
            file,
        )
        .with_claim(claim),
    );
    answer_xfer_offer(socket, state, db, app_handle, xfer_id, offer, true, tx).await;
}

/// Send the user's answer to a waiting offer and settle it. An accept
/// arrives here with its receive already in `xfer_recv`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn answer_xfer_offer(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    xfer_id: [u8; 16],
    offer: ember::xfer::PendingOffer,
    accept: bool,
    tx: oneshot::Sender<Result<(), String>>,
) {
    let reply = if accept {
        ember::channel::XferReply::Accept
    } else {
        ember::channel::XferReply::Decline
    };
    let plain = ember::channel::encode_xfer_reply(
        &offer.key,
        &state.local_ed25519_pubkey,
        &offer.peer,
        &xfer_id,
        reply,
    );
    // Rolled back on a reply that never left, exactly as the offer side does.
    // Marking the transfer active regardless held a receive slot and an open
    // file for a sender who was never told to start, and the offer had already
    // been consumed so there was nothing left to answer — the user's only
    // recourse was to wait out the timeout.
    if !send_xfer_frame(socket, state, db, offer.channel_id, offer.peer, &plain).await {
        if let Some(recv) = state.xfer_recv.remove(&xfer_id) {
            discard_part_file(recv.part_path.clone());
        }
        let _ = tx.send(Err(coded(
            "channels_xfer_unreachable",
            "Could not reach that member right now",
        )));
        return;
    }
    state.xfer_pending.remove(&xfer_id);
    if !accept {
        remember_declined_xfer(xfer_id, offer.channel_id, offer.peer, plain);
    }
    emit_xfer_update(
        app_handle,
        &xfer_id,
        &offer.channel_id,
        &offer.peer,
        "receive",
        &offer.name,
        offer.size,
        0,
        if accept { "active" } else { "declined" },
    );
    let _ = tx.send(Ok(()));
    if accept {
        start_xfer_stream_fetch(socket, state, db, xfer_id).await;
    } else {
        state.xfer_stream_ports.remove(&xfer_id);
    }
}

pub(super) fn apply_xfer_block_request(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    xfer_id: [u8; 16],
    sender: [u8; 32],
    offset: u64,
    count: u16,
) {
    let Some(send) = state.xfer_send.get_mut(&xfer_id) else {
        return;
    };
    if send.peer != sender {
        return;
    }
    let accepts = send.take_request(offset, count);
    // Started now so the blocks are in memory by the next tick, which sends them.
    send.pump_reads();
    if accepts {
        emit_xfer_update(
            app_handle,
            &xfer_id,
            &send.channel_id,
            &send.peer,
            "send",
            &send.name,
            send.size,
            0,
            "accepted",
        );
    }
}

/// End a receive whose part file could not be written.
fn fail_xfer_recv_write(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    xfer_id: [u8; 16],
    error: &std::io::Error,
) {
    tracing::warn!(error = %error, "Ember Transfer: could not write an incoming block");
    let Some(dead) = state.xfer_recv.remove(&xfer_id) else {
        return;
    };
    // Half a file helps nobody, and leaving it behind means the
    // download folder collects `.part` files nothing will finish.
    discard_part_file(dead.part_path.clone());
    emit_xfer_update(
        app_handle,
        &xfer_id,
        &dead.channel_id,
        &dead.peer,
        "receive",
        &dead.name,
        dead.size,
        0,
        "failed",
    );
}

pub(super) fn apply_xfer_block_data(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    xfer_id: [u8; 16],
    sender: [u8; 32],
    offset: u64,
    data: &[u8],
) {
    let Some(recv) = state.xfer_recv.get_mut(&xfer_id) else {
        return;
    };
    if recv.peer != sender {
        return;
    }
    match recv.write_block(offset, data) {
        // Billed only when new, so a member cannot slow our other downloads
        // by sending the same block again.
        Ok(true) => {
            state.bandwidth_limiter.charge_download(data.len() as u64);
            state.ember_dht_overhead.exclude_download(data.len() as u64);
        }
        Ok(false) => {}
        Err(e) => {
            fail_xfer_recv_write(state, app_handle, xfer_id, &e);
            return;
        }
    }
    if let Some(_pct) = recv.progress_step() {
        let (channel_id, peer, name, size, done) = (
            recv.channel_id,
            recv.peer,
            recv.name.clone(),
            recv.size,
            recv.bytes_received(),
        );
        emit_xfer_update(
            app_handle,
            &xfer_id,
            &channel_id,
            &peer,
            "receive",
            &name,
            size,
            done,
            "active",
        );
    }
    if recv.is_complete() {
        finish_xfer_recv(state, xfer_id);
    }
}

/// `path`, or `name (2).ext` beside it if something is already there.
///
/// Two people sending you `photo.jpg` should give you two files, not one
/// overwritten one. Gives up after a bounded number of tries and returns the
/// last candidate, letting the rename fail rather than spinning.
pub(super) fn unique_download_path(path: &std::path::Path) -> std::path::PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    let mut candidate = path.to_path_buf();
    for n in 2..1000u32 {
        let name = if ext.is_empty() {
            format!("{stem} ({n})")
        } else {
            format!("{stem} ({n}).{ext}")
        };
        candidate = parent.join(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    candidate
}

/// Verify a finished download and move it into place.
///
/// The root is recomputed with the same [`ember::transfer::HashTree`] the
/// sender used, so "the file I have" and "the file you offered" are compared
/// by the same function rather than by two that merely agree today.
///
/// Verification reads and hashes the entire file — `XFER_MAX_BYTES` is 2 GiB —
/// so it runs on the blocking pool and reports back through
/// `NetworkState::xfer_finish_tx`. Done inline it froze the network task for
/// the length of a whole-file read: every peer connection, DHT tick and
/// datagram the loop owns stalled behind one completing transfer, and on a cold
/// or spinning disk that is seconds, long enough to lose UDP to receive-buffer
/// overrun across every unrelated peer.
///
/// The `RecvState` is taken out of `xfer_recv` before the hash starts, so the
/// stall sweep in `drive_channel_transfers` cannot also retire it and a
/// duplicate final block cannot start a second verification of the same file.
pub(super) fn finish_xfer_recv(state: &mut NetworkState, xfer_id: [u8; 16]) {
    let Some(mut recv) = state.xfer_recv.remove(&xfer_id) else {
        return;
    };
    let abandoned = Arc::new(std::sync::atomic::AtomicBool::new(false));
    state.xfer_finishing.insert(
        xfer_id,
        XferFinishing {
            channel_id: recv.channel_id,
            peer: recv.peer,
            key: recv.key,
            name: recv.name.clone(),
            size: recv.size,
            abandoned: abandoned.clone(),
        },
    );
    let tx = state.xfer_finish_tx.clone();
    state.xfer_finish_in_flight += 1;
    tokio::task::spawn_blocking(move || {
        let mut final_path = None;
        let outcome = (|| -> std::io::Result<bool> {
            recv.finish()?;
            if recv.stream_verified {
                // Each chunk was checked against the chunk list as it landed,
                // and the list against the offered root before the first one,
                // so reading up to 2 GiB back to hash it again proves nothing
                // new. The length still has to be the offer's.
                if std::fs::metadata(&recv.part_path)?.len() != recv.size {
                    return Ok(false);
                }
            } else {
                let file = std::fs::File::open(&recv.part_path)?;
                let tree =
                    ember::transfer::HashTree::from_reader(std::io::BufReader::new(file))?;
                if tree.root_hash != recv.root {
                    return Ok(false);
                }
            }
            // Through the approved-root layer, like the eD2K completion path.
            // This used to be `create_dir_all` plus a `rename`, both by
            // pathname: a junction swapped in at `Downloads` was traversed, and
            // the peer's bytes landed wherever it pointed under a name the peer
            // also chose. `move_part_to_final_approved` re-pins the root, and
            // the recorded identity refuses a `.part` swapped underneath the
            // transfer.
            if abandoned.load(std::sync::atomic::Ordering::Acquire) {
                return Err(std::io::Error::other("cancelled while it was being verified"));
            }
            // Tagged like an eD2K download when the user asked for that.
            let wanted = match recv.final_path.file_name().and_then(|name| name.to_str()) {
                Some(name) => recv
                    .final_path
                    .with_file_name(crate::sharing::name_tag::completed_download_name(name)),
                None => recv.final_path.clone(),
            };
            let target = unique_download_path(&wanted);
            let landed = ed2k::transfer::move_part_to_final_approved(
                &recv.part_path,
                &target,
                &recv.download_root,
                &recv.part_identity,
            )
            .map_err(|e| std::io::Error::other(e.to_string()))?;
            ember::xfer::mark_received_from_internet(&landed);
            final_path = Some(landed);
            Ok(true)
        })();
        let status = match outcome {
            Ok(true) => "complete",
            Ok(false) => {
                // Content did not match what was offered. Keep nothing.
                let _ = std::fs::remove_file(&recv.part_path);
                tracing::warn!(
                    "Ember Transfer: {} failed its hash check and was discarded",
                    recv.name
                );
                "failed"
            }
            Err(e) => {
                let _ = std::fs::remove_file(&recv.part_path);
                tracing::warn!(error = %e, "Ember Transfer: could not finalise {}", recv.name);
                "failed"
            }
        };
        let _ = tx.send(XferFinishResult {
            xfer_id,
            channel_id: recv.channel_id,
            peer: recv.peer,
            key: recv.key,
            name: recv.name,
            size: recv.size,
            status,
            final_path,
        });
    });
}

/// A receive handed to [`finish_xfer_recv`], until its verdict is applied.
pub(super) struct XferFinishing {
    pub(super) channel_id: [u8; 16],
    pub(super) peer: [u8; 32],
    pub(super) key: [u8; 32],
    pub(super) name: String,
    pub(super) size: u64,
    /// Set by a cancel, a leave or a ban that caught the transfer here. The
    /// finish then keeps nothing, and the verdict is not announced again.
    pub(super) abandoned: Arc<std::sync::atomic::AtomicBool>,
}

/// Mark a finishing receive abandoned. Whoever calls this reports the end to
/// the UI and the sender; [`apply_xfer_finish`] only cleans up after it.
pub(super) fn abandon_xfer_finishing(
    state: &NetworkState,
    xfer_id: &[u8; 16],
) -> Option<([u8; 16], [u8; 32], [u8; 32], String, u64)> {
    let finishing = state.xfer_finishing.get(xfer_id)?;
    if finishing.abandoned.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return None;
    }
    Some((
        finishing.channel_id,
        finishing.peer,
        finishing.key,
        finishing.name.clone(),
        finishing.size,
    ))
}

/// Take a finish job's result off the books. `Some` is one to announce;
/// `None` is one abandoned while it ran, already reported as ended to the UI
/// and to the sender.
///
/// An abandoned file whose move won the race still has to be taken back out,
/// which can stall on a slow disk. That runs on the blocking pool and posts
/// the result again without its file. Until then the transfer stays counted
/// and listed as finishing, so shutdown waits for the delete as it does for a
/// verification, and its id is not taken up again.
fn settle_xfer_finish(
    finishing: &mut HashMap<[u8; 16], XferFinishing>,
    in_flight: &mut usize,
    tx: &mpsc::UnboundedSender<XferFinishResult>,
    mut result: XferFinishResult,
) -> Option<XferFinishResult> {
    let abandoned = finishing
        .get(&result.xfer_id)
        .is_some_and(|f| f.abandoned.load(std::sync::atomic::Ordering::Acquire));
    if abandoned {
        if let Some(path) = result.final_path.take() {
            let tx = tx.clone();
            tokio::task::spawn_blocking(move || {
                if let Err(e) = std::fs::remove_file(&path) {
                    warn!("Ember Transfer: could not delete a cancelled transfer's file: {e}");
                }
                let _ = tx.send(result);
            });
            return None;
        }
    }
    finishing.remove(&result.xfer_id);
    *in_flight = in_flight.saturating_sub(1);
    (!abandoned).then_some(result)
}

/// Tell the sender how a transfer ended and update the UI.
///
/// Split from [`finish_xfer_recv`] because the verification between them runs
/// off the event loop; this half needs the socket and the channel row, so it
/// runs in the loop's `xfer_finish_rx` arm once the verdict is in.
pub(super) async fn apply_xfer_finish(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    credit_manager: &Arc<RwLock<CreditManager>>,
    result: XferFinishResult,
) {
    let Some(result) = settle_xfer_finish(
        &mut state.xfer_finishing,
        &mut state.xfer_finish_in_flight,
        &state.xfer_finish_tx,
        result,
    ) else {
        return;
    };
    let complete = result.status == "complete";
    if complete {
        // Every block came sealed from the member under this transfer's key,
        // and the file matched the offered root.
        if let Some(sender) = ember::crypto::node_id_from_ed25519_bytes(&result.peer) {
            credit_manager.write().await.add_downloaded_over_ember(&sender, result.size);
        }
        #[cfg(feature = "server")]
        if let Some(landed) = result.final_path.clone() {
            note_landed_receive(&result, landed);
        }
    }
    // Tell the sender how it ended either way. It has no other way to find
    // out: it answers requests and then hears nothing, so without this its
    // own stall timer would eventually report a finished transfer as failed.
    let plain = if complete {
        ember::channel::encode_xfer_done(
            &result.key,
            &state.local_ed25519_pubkey,
            &result.peer,
            &result.xfer_id,
        )
    } else {
        ember::channel::encode_xfer_cancel(
            &result.key,
            &state.local_ed25519_pubkey,
            &result.peer,
            &result.xfer_id,
            ember::channel::XferCancel::User,
        )
    };
    send_xfer_frame(socket, state, db, result.channel_id, result.peer, &plain).await;
    finished_xfers().lock().record(
        result.xfer_id,
        result.channel_id,
        result.peer,
        plain,
        std::time::Instant::now(),
    );
    let done = if complete { result.size } else { 0 };
    emit_xfer_update(
        app_handle,
        &result.xfer_id,
        &result.channel_id,
        &result.peer,
        "receive",
        &result.name,
        result.size,
        done,
        result.status,
    );
}

/// Remember an offer declined here like a receive that ended, so a later
/// copy of it (the plain offer a 1.7.x sender falls back to, or a retransmit) gets
/// the decline again instead of a second prompt.
pub(super) fn remember_declined_xfer(
    xfer_id: [u8; 16],
    channel_id: [u8; 16],
    peer: [u8; 32],
    reply: Vec<u8>,
) {
    finished_xfers()
        .lock()
        .record(xfer_id, channel_id, peer, reply, std::time::Instant::now());
}

/// Receives completed this session, newest last, and where each landed.
/// emberd's "Save to this device" (`commands::channels::save_channel_transfer`)
/// reads it; nothing records the path anywhere else. Its web page lists them
/// from here too, until dismissed: it has no folder to open them from, and a
/// row kept only by the page was gone with a reload.
#[cfg(feature = "server")]
const LANDED_RECEIVES_KEPT: usize = 1024;

#[cfg(feature = "server")]
struct LandedReceive {
    xfer_id: [u8; 16],
    path: std::path::PathBuf,
    row: ChannelTransferSnapshot,
}

#[cfg(feature = "server")]
fn landed_receives() -> &'static parking_lot::Mutex<std::collections::VecDeque<LandedReceive>> {
    static LANDED: std::sync::OnceLock<parking_lot::Mutex<std::collections::VecDeque<LandedReceive>>> =
        std::sync::OnceLock::new();
    LANDED.get_or_init(Default::default)
}

#[cfg(feature = "server")]
fn note_landed_receive(result: &XferFinishResult, landed: std::path::PathBuf) {
    let row = ChannelTransferSnapshot {
        xfer_id: hex::encode(result.xfer_id),
        channel_id: hex::encode(result.channel_id),
        peer_pubkey: hex::encode(result.peer),
        direction: "receive".into(),
        name: result.name.clone(),
        size: result.size,
        transferred: result.size,
        status: "complete".into(),
        risky: crate::security::is_dangerous_extension(&result.name),
    };
    let mut landed_receives = landed_receives().lock();
    landed_receives.retain(|kept| kept.xfer_id != result.xfer_id);
    if landed_receives.len() >= LANDED_RECEIVES_KEPT {
        landed_receives.pop_front();
    }
    landed_receives.push_back(LandedReceive { xfer_id: result.xfer_id, path: landed, row });
}

/// Where the receive `xfer_id` landed, if it completed this session.
#[cfg(feature = "server")]
pub(crate) fn landed_receive(xfer_id: &[u8; 16]) -> Option<std::path::PathBuf> {
    landed_receives()
        .lock()
        .iter()
        .find(|kept| kept.xfer_id == *xfer_id)
        .map(|kept| kept.path.clone())
}

/// The receives completed this session and not dismissed, as rows for the
/// room's transfers list.
#[cfg(feature = "server")]
pub(crate) fn landed_receive_rows() -> Vec<ChannelTransferSnapshot> {
    landed_receives().lock().iter().map(|kept| kept.row.clone()).collect()
}

/// Take `xfer_id` off that list. The file stays where it landed.
#[cfg(feature = "server")]
pub(crate) fn dismiss_landed_receive(xfer_id: &[u8; 16]) {
    landed_receives().lock().retain(|kept| kept.xfer_id != *xfer_id);
}

/// Receives that have ended here, with the verdict their sender was sent.
/// Beside the event loop's state rather than in it because only the transfer
/// handlers read it.
fn finished_xfers() -> &'static parking_lot::Mutex<ember::xfer::FinishedXfers> {
    static FINISHED: std::sync::OnceLock<parking_lot::Mutex<ember::xfer::FinishedXfers>> =
        std::sync::OnceLock::new();
    FINISHED.get_or_init(Default::default)
}

/// Answer a verified frame about a receive that has already ended by sending
/// its verdict again. True when `xfer_id` is one of those, in which case the
/// frame has nothing else to act on.
///
/// The frame that matters is the stall cancel: a sender whose "done" was lost
/// sends one and then waits a little for exactly this answer.
pub(super) async fn answer_finished_xfer(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    xfer_id: [u8; 16],
    sender: [u8; 32],
) -> bool {
    let now = std::time::Instant::now();
    let answer = {
        let mut finished = finished_xfers().lock();
        match finished.answer(&xfer_id, &sender, now) {
            Some(answer) => answer,
            None => return finished.remembers(&xfer_id, &sender, now),
        }
    };
    let (channel_id, verdict) = answer;
    send_xfer_frame(socket, state, db, channel_id, sender, &verdict).await;
    true
}

/// The recipient has the whole file and it matched. Retire the send side.
pub(super) fn apply_xfer_done(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    xfer_id: [u8; 16],
    sender: [u8; 32],
) {
    let Some(send) = state.xfer_send.get(&xfer_id) else {
        return;
    };
    if send.peer != sender {
        return;
    }
    let send = state.xfer_send.remove(&xfer_id).expect("just checked");
    // What went as blocks counts against the member like an upload; what went
    // over a stream was counted where it was served. Read from the grant, as
    // the stream's last stretch may have landed since the tick synced it.
    let stream_position = state.xfer_grants.lock().get(&xfer_id).map_or(0, |grant| {
        grant.progress.position.load(std::sync::atomic::Ordering::Relaxed)
    });
    let blocks = send.block_bytes_to_count(stream_position);
    if let (Some(member), true) = (ember::crypto::node_id_from_ed25519_bytes(&send.peer), blocks > 0) {
        state.xfer_block_uploads.push((member, blocks));
    }
    emit_xfer_update(
        app_handle,
        &xfer_id,
        &send.channel_id,
        &send.peer,
        "send",
        &send.name,
        send.size,
        send.size,
        "complete",
    );
}

pub(super) fn apply_xfer_cancel(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    xfer_id: [u8; 16],
    sender: [u8; 32],
    reason: ember::channel::XferCancel,
) {
    if let Some(pending) = state.xfer_pending.get(&xfer_id) {
        if pending.peer == sender {
            let pending = state.xfer_pending.remove(&xfer_id).expect("just checked");
            emit_xfer_update(
                app_handle,
                &xfer_id,
                &pending.channel_id,
                &pending.peer,
                "receive",
                &pending.name,
                pending.size,
                0,
                reason.as_str(),
            );
        }
        return;
    }
    if let Some(recv) = state.xfer_recv.get(&xfer_id) {
        if recv.peer != sender {
            return;
        }
        let recv = state.xfer_recv.remove(&xfer_id).expect("just checked");
        // Half a file is not a file. Nothing is left in the download folder.
        discard_part_file(recv.part_path.clone());
        emit_xfer_update(
            app_handle,
            &xfer_id,
            &recv.channel_id,
            &recv.peer,
            "receive",
            &recv.name,
            recv.size,
            0,
            reason.as_str(),
        );
        return;
    }
    if let Some(send) = state.xfer_send.get(&xfer_id) {
        if send.peer != sender {
            return;
        }
        let send = state.xfer_send.remove(&xfer_id).expect("just checked");
        emit_xfer_update(
            app_handle,
            &xfer_id,
            &send.channel_id,
            &send.peer,
            "send",
            &send.name,
            send.size,
            0,
            reason.as_str(),
        );
    }
}

/// One pass of the transfer engine: answer block requests, top up the
/// receivers' request windows, and shed anything that has gone quiet.
pub(super) async fn drive_channel_transfers(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
) {
    // Ahead of the early return: a fetch can end, and a grant can need
    // retiring, after the last transfer has gone — and a verdict is repeated
    // after its receive has.
    sync_xfer_streams(socket, state, db, app_handle).await;
    let repeats = finished_xfers().lock().due(std::time::Instant::now());
    for (channel_id, peer, verdict) in repeats {
        send_xfer_frame(socket, state, db, channel_id, peer, &verdict).await;
    }
    if state.xfer_send.is_empty() && state.xfer_recv.is_empty() && state.xfer_pending.is_empty() {
        return;
    }
    let now = std::time::Instant::now();
    let me = state.local_ed25519_pubkey;

    // Offers nobody answered. Dropping them keeps a stale dialog from
    // accepting into a transfer the other side has long forgotten.
    let lapsed: Vec<[u8; 16]> = state
        .xfer_pending
        .iter()
        .filter(|(_, offer)| {
            now.saturating_duration_since(offer.received_at)
                > std::time::Duration::from_secs(ember::channel::XFER_OFFER_TTL_SECS as u64)
        })
        .map(|(id, _)| *id)
        .collect();
    for xfer_id in lapsed {
        if let Some(offer) = state.xfer_pending.remove(&xfer_id) {
            emit_xfer_update(
                app_handle,
                &xfer_id,
                &offer.channel_id,
                &offer.peer,
                "receive",
                &offer.name,
                offer.size,
                0,
                "expired",
            );
        }
    }

    // Answer whatever the far ends have asked for, within this tick's budget.
    let senders: Vec<[u8; 16]> = state
        .xfer_send
        .iter()
        .filter(|(_, send)| send.has_work())
        .map(|(id, _)| *id)
        .collect();
    // Labelled so running out of send budget breaks out to the receive side
    // below rather than returning. A node doing both at once would otherwise
    // stop asking for its own blocks whenever it was busy answering someone
    // else's, and the two transfers would take turns stalling each other.
    for &xfer_id in &senders {
        // Reads happen off the loop: what was asked for and is not in memory
        // yet waits its turn.
        let Some(send) = state.xfer_send.get_mut(&xfer_id) else {
            continue;
        };
        send.pump_reads();
        if let Some(e) = send.take_source_error() {
            debug!("Ember Transfer: an offered file can no longer be read: {e}");
            // The file moved or became unreadable mid-transfer. Say so
            // rather than letting the other end time out guessing.
            let (channel_id, peer) = (send.channel_id, send.peer);
            let plain = ember::channel::encode_xfer_cancel(
                &send.key,
                &me,
                &peer,
                &xfer_id,
                ember::channel::XferCancel::SourceGone,
            );
            send_xfer_frame(socket, state, db, channel_id, peer, &plain).await;
            if let Some(send) = state.xfer_send.remove(&xfer_id) {
                emit_xfer_update(
                    app_handle,
                    &xfer_id,
                    &channel_id,
                    &peer,
                    "send",
                    &send.name,
                    send.size,
                    0,
                    "source_gone",
                );
            }
            continue;
        }
    }
    let mut turns = ember::xfer::SendTurns::new(senders.clone(), state.xfer_send_last);
    'sending: {
        while let Some(xfer_id) = turns.next(|id| state.xfer_send.get(id).is_some_and(|send| send.next_ready().is_some())) {
            // Everything the block needs is copied out while the borrow is live,
            // so the body below is free to touch `state` again for the send.
            let Some((block, channel_id, peer, key, size)) = state.xfer_send.get(&xfer_id).and_then(|send| {
                let block = send.next_ready()?;
                Some((block, send.channel_id, send.peer, send.key, send.size))
            }) else {
                turns.drop_current();
                continue;
            };
            if !xfer_block_rate_ok(state) {
                // Out of budget for this tick. The block is still queued, so
                // the next tick picks it up rather than dropping it on the
                // floor — the old path abandoned the rest of the file here,
                // which is precisely why attachments never finished.
                break 'sending;
            }
            let offset = block * ember::channel::XFER_BLOCK_SIZE as u64;
            let want = ((size - offset) as usize).min(ember::channel::XFER_BLOCK_SIZE);
            // Room transfers spend the user's upload cap like eD2K uploads do.
            // Only the protocol's own block-rate window used to bound them, so a
            // configured limit did nothing here and an attachment could saturate
            // a connection the user had explicitly throttled.
            //
            // Allowance is accumulated rather than waited for: this runs on the
            // network event loop, so parking on the limiter would stall KAD, IPC
            // and the DHT with it. Carrying the shortfall between ticks is also
            // what lets a cap below one frame pace instead of deadlock.
            if !xfer_upload_allowance_ok(state, bandwidth_limiter, want as u64) {
                break 'sending;
            }
            let Some(buf) = state
                .xfer_send
                .get_mut(&xfer_id)
                .and_then(|send| send.take_ready(block))
            else {
                turns.drop_current();
                continue;
            };
            let Some(plain) =
                ember::channel::encode_xfer_block_data(&key, &me, &peer, &xfer_id, offset, &buf)
            else {
                turns.drop_current();
                continue;
            };
            if send_xfer_frame(socket, state, db, channel_id, peer, &plain).await {
                state.ember_dht_overhead.exclude_upload(want as u64);
            } else {
                // Nobody took it: what was paid, and counted, for this block
                // goes to the next.
                state.xfer_upload_credit += want as u64;
            }
            state.xfer_send_last = Some(xfer_id);
            if let Some(send) = state.xfer_send.get_mut(&xfer_id) {
                send.note_sent();
                if let Some(_pct) = send.progress_step() {
                    let (name, sent) = (send.name.clone(), send.bytes_sent());
                    emit_xfer_update(
                        app_handle,
                        &xfer_id,
                        &channel_id,
                        &peer,
                        "send",
                        &name,
                        size,
                        sent,
                        "active",
                    );
                }
            }
        }
    }
    // What was just sent may have made room for the next window.
    for xfer_id in &senders {
        if let Some(send) = state.xfer_send.get_mut(xfer_id) {
            send.pump_reads();
        }
    }

    // Take in finished writes, then top up each receiver's window.
    let receivers: Vec<[u8; 16]> = state.xfer_recv.keys().copied().collect();
    for xfer_id in receivers {
        let Some(recv) = state.xfer_recv.get_mut(&xfer_id) else {
            continue;
        };
        if let Err(e) = recv.poll_writes() {
            fail_xfer_recv_write(state, app_handle, xfer_id, &e);
            continue;
        }
        let (channel_id, peer, key) = (recv.channel_id, recv.peer, recv.key);
        let runs = recv.next_requests(now);
        if recv.accept_again(!runs.is_empty(), now) {
            let plain =
                ember::channel::encode_xfer_reply(&key, &me, &peer, &xfer_id, ember::channel::XferReply::Accept);
            send_xfer_frame(socket, state, db, channel_id, peer, &plain).await;
        }
        for (start, count) in runs {
            let plain =
                ember::channel::encode_xfer_block_request(&key, &me, &peer, &xfer_id, start, count);
            send_xfer_frame(socket, state, db, channel_id, peer, &plain).await;
        }
    }

    // Shed transfers that have gone quiet in either direction.
    let stalled_send: Vec<[u8; 16]> = state
        .xfer_send
        .iter()
        .filter(|(_, send)| send.is_stalled(now))
        .map(|(id, _)| *id)
        .collect();
    for xfer_id in stalled_send {
        let Some(send) = state.xfer_send.get_mut(&xfer_id) else {
            continue;
        };
        match send.stall_verdict(now) {
            ember::xfer::SendStall::AskFirst => {
                let (channel_id, peer) = (send.channel_id, send.peer);
                let plain = ember::channel::encode_xfer_cancel(
                    &send.key,
                    &me,
                    &peer,
                    &xfer_id,
                    ember::channel::XferCancel::Stalled,
                );
                send_xfer_frame(socket, state, db, channel_id, peer, &plain).await;
                continue;
            }
            ember::xfer::SendStall::Waiting => continue,
            ember::xfer::SendStall::GiveUp => {}
        }
        if let Some(send) = state.xfer_send.remove(&xfer_id) {
            let plain = ember::channel::encode_xfer_cancel(
                &send.key,
                &me,
                &send.peer,
                &xfer_id,
                ember::channel::XferCancel::Stalled,
            );
            send_xfer_frame(socket, state, db, send.channel_id, send.peer, &plain).await;
            emit_xfer_update(
                app_handle,
                &xfer_id,
                &send.channel_id,
                &send.peer,
                "send",
                &send.name,
                send.size,
                send.bytes_sent(),
                // Nobody ever answered, versus a transfer that started and
                // then went quiet. The two read very differently to whoever
                // offered the file.
                if send.accepted { "stalled" } else { "expired" },
            );
        }
    }
    let stalled_recv: Vec<[u8; 16]> = state
        .xfer_recv
        .iter()
        .filter(|(_, recv)| recv.is_stalled(now))
        .map(|(id, _)| *id)
        .collect();
    for xfer_id in stalled_recv {
        if let Some(recv) = state.xfer_recv.remove(&xfer_id) {
            discard_part_file(recv.part_path.clone());
            let plain = ember::channel::encode_xfer_cancel(
                &recv.key,
                &me,
                &recv.peer,
                &xfer_id,
                ember::channel::XferCancel::Stalled,
            );
            send_xfer_frame(socket, state, db, recv.channel_id, recv.peer, &plain).await;
            emit_xfer_update(
                app_handle,
                &xfer_id,
                &recv.channel_id,
                &recv.peer,
                "receive",
                &recv.name,
                recv.size,
                0,
                "stalled",
            );
        }
    }
}

/// emberd lists each file received this session, saved from where it landed,
/// until the page dismisses it.
#[cfg(all(test, feature = "server"))]
mod landed_receive_tests {
    use super::*;

    #[test]
    fn a_received_file_is_listed_until_dismissed() {
        let xfer_id = rand::random::<[u8; 16]>();
        let landed = std::path::PathBuf::from("Channel Files").join("report.pdf");
        let result = XferFinishResult {
            xfer_id,
            channel_id: [1; 16],
            peer: [2; 32],
            key: [3; 32],
            name: "report.pdf".into(),
            size: 42,
            status: "complete",
            final_path: Some(landed.clone()),
        };
        note_landed_receive(&result, landed.clone());
        let id = hex::encode(xfer_id);
        let row = landed_receive_rows().into_iter().find(|row| row.xfer_id == id).expect("listed");
        assert_eq!((row.status.as_str(), row.direction.as_str(), row.transferred), ("complete", "receive", 42));
        assert_eq!(row.channel_id, hex::encode([1u8; 16]));
        assert_eq!(landed_receive(&xfer_id), Some(landed));

        dismiss_landed_receive(&xfer_id);
        assert!(landed_receive_rows().iter().all(|row| row.xfer_id != id));
        assert_eq!(landed_receive(&xfer_id), None, "dismissed, it can no longer be saved from here");
    }
}

#[cfg(test)]
mod member_dial_tests {
    use super::*;
    use crate::network::ed2k::friend_connect::{friend_dial_refusal, test_dial_policy};

    /// A room member is a stranger: the filter, the bans and "Block private
    /// IPs" all hold for them, where a friend on the LAN is let past the last.
    #[test]
    fn a_member_is_dialled_only_where_a_stranger_may_be() {
        let at = |ip: &str| member_dial_target(ip.parse().unwrap(), 41330);
        let v4 = |ip: &str| ip.parse::<Ipv4Addr>().unwrap();
        let range = Some((v4("8.8.8.0"), v4("8.8.8.255")));

        let policy = test_dial_policy::install(&[v4("9.9.9.9")], range, true);
        assert_eq!(at("1.1.1.1"), Some("1.1.1.1:41330".parse().unwrap()));
        assert_eq!(at("9.9.9.9"), None, "banned");
        assert_eq!(at("::ffff:9.9.9.9"), None, "banned, mapped");
        assert_eq!(at("8.8.8.8"), None, "filtered");
        assert_eq!(at("192.168.1.20"), None);
        assert_eq!(at("100.64.0.9"), None);
        assert_eq!(friend_dial_refusal("192.168.1.20:41330".parse().unwrap()), None);
        drop(policy);

        let _policy = test_dial_policy::install(&[v4("192.168.1.21")], range, false);
        assert!(at("192.168.1.20").is_some(), "a LAN room, with private addresses allowed");
        assert_eq!(at("192.168.1.21"), None, "where a ban still holds");
    }

    /// A refusal while the fetch is running, a ban since it started say, hands
    /// the transfer to the block protocol without dialling either port.
    #[tokio::test]
    async fn a_refused_member_falls_back_to_blocks_undialled() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tcp = || RoomTcpFallback {
            addr,
            our_hash: [1; 16],
            our_pubkey: [2; 32],
            seed: [3; 32],
            peer_hash: [4; 16],
        };
        let _policy = test_dial_policy::ban(&[Ipv4Addr::LOCALHOST]);
        assert!(dial_room_tcp(&tcp()).await.is_none());

        let endpoint = Arc::new(quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap());
        // Never written to: the fetch ends before it has anything to write.
        let part = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let progress = Arc::new(StreamFetchProgress::default());
        progress.verified.store(4096, std::sync::atomic::Ordering::Relaxed);
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_xfer_stream_fetch(
                endpoint,
                [3; 32],
                [4; 16],
                addr,
                Some(tcp()),
                [5; 16],
                [6; 32],
                10_000,
                [7; 32],
                &part,
                progress,
                &BandwidthLimiter::new(0, 0),
            ),
        )
        .await
        .expect("ends at once");
        assert!(matches!(result, StreamFetchResult::FallBack { verified: 4096 }), "keeping what it had");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept()).await.is_err(),
            "never dialled"
        );
    }
}

#[cfg(test)]
mod xfer_finish_tests {
    use super::*;

    fn finished(abandoned: bool, landed: std::path::PathBuf) -> (HashMap<[u8; 16], XferFinishing>, XferFinishResult) {
        let finishing = XferFinishing {
            channel_id: [1; 16],
            peer: [2; 32],
            key: [3; 32],
            name: "a.bin".into(),
            size: 4,
            abandoned: Arc::new(std::sync::atomic::AtomicBool::new(abandoned)),
        };
        let result = XferFinishResult {
            xfer_id: [9; 16],
            channel_id: [1; 16],
            peer: [2; 32],
            key: [3; 32],
            name: "a.bin".into(),
            size: 4,
            status: "complete",
            final_path: Some(landed),
        };
        (HashMap::from([([9; 16], finishing)]), result)
    }

    /// Cancelled after its file was moved into place, a transfer stays counted
    /// until the file is gone, which is what shutdown waits on, and is never
    /// announced.
    #[tokio::test]
    async fn an_abandoned_file_is_deleted_before_its_finish_is_settled() {
        let landed = std::env::temp_dir().join(format!("ember-xfer-landed-{}", rand::random::<u64>()));
        std::fs::write(&landed, b"data").unwrap();
        let (mut finishing, result) = finished(true, landed.clone());
        let mut in_flight = 1;
        let (tx, mut rx) = mpsc::unbounded_channel();

        assert!(settle_xfer_finish(&mut finishing, &mut in_flight, &tx, result).is_none());
        assert_eq!(in_flight, 1, "the delete is still owed");
        assert!(finishing.contains_key(&[9; 16]), "its id is still taken");

        let again = tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
            .await
            .expect("the delete reports back")
            .unwrap();
        assert!(!landed.exists());
        assert!(settle_xfer_finish(&mut finishing, &mut in_flight, &tx, again).is_none());
        assert_eq!(in_flight, 0);
        assert!(finishing.is_empty());
    }

    #[test]
    fn a_finish_nobody_abandoned_is_announced_with_its_file() {
        let landed = std::path::PathBuf::from("a.bin");
        let (mut finishing, result) = finished(false, landed.clone());
        let mut in_flight = 1;
        let (tx, _rx) = mpsc::unbounded_channel();
        let result = settle_xfer_finish(&mut finishing, &mut in_flight, &tx, result).expect("announced");
        assert_eq!(result.final_path, Some(landed));
        assert_eq!(in_flight, 0);
        assert!(finishing.is_empty());
    }
}

#[cfg(test)]
mod xfer_offer_admission_tests {
    use super::{
        xfer_offer_admission, PendingOfferView, XferOfferAdmission, XFER_PENDING_MAX,
        XFER_PENDING_MIN_DISPLAY, XFER_PENDING_PER_SENDER,
    };
    use crate::network::ember::channel::XFER_MAX_ACTIVE;
    use std::time::{Duration, Instant};

    fn member(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn id(n: u8) -> [u8; 16] {
        [n; 16]
    }

    fn offer(n: u8, peer: u8, received_at: Instant, protected: bool) -> PendingOfferView {
        PendingOfferView {
            xfer_id: id(n),
            peer: member(peer),
            received_at,
            protected,
        }
    }

    /// Long enough ago that nothing is still inside its minimum display time.
    fn shown(now: Instant, extra_secs: u64) -> Instant {
        now - XFER_PENDING_MIN_DISPLAY - Duration::from_secs(extra_secs)
    }

    /// The sender allows `XFER_MAX_ACTIVE` transfers to one peer, so a second
    /// file sent right after the first must not come back busy.
    #[test]
    fn back_to_back_offers_from_one_member_are_admitted_up_to_the_sender_cap() {
        const _: () = assert!(XFER_PENDING_PER_SENDER >= 2);
        let now = Instant::now();
        let mut pending = Vec::new();
        for i in 0..XFER_PENDING_PER_SENDER as u8 {
            assert_eq!(
                xfer_offer_admission(&pending, 0, &member(1), false, now),
                XferOfferAdmission::Admit
            );
            pending.push(offer(i, 1, now, false));
        }
        assert_eq!(
            xfer_offer_admission(&pending, 0, &member(1), false, now),
            XferOfferAdmission::Busy
        );
    }

    fn full_of_singletons(now: Instant, protected: bool) -> Vec<PendingOfferView> {
        (0..XFER_PENDING_MAX as u8)
            .map(|i| offer(i, 10 + i, shown(now, u64::from(XFER_PENDING_MAX as u8 - i)), protected))
            .collect()
    }

    /// Cheap identities cannot clear the table: a newcomer who is not
    /// protected is refused rather than displacing anybody's only offer.
    #[test]
    fn an_unprotected_newcomer_is_refused_rather_than_evicting() {
        let now = Instant::now();
        let pending = full_of_singletons(now, false);
        assert_eq!(
            xfer_offer_admission(&pending, 0, &member(99), false, now),
            XferOfferAdmission::Busy
        );
    }

    #[test]
    fn a_protected_newcomer_displaces_the_oldest_unprotected_offer() {
        let now = Instant::now();
        let mut pending = full_of_singletons(now, false);
        pending[0].protected = true;
        assert_eq!(
            xfer_offer_admission(&pending, 0, &member(99), true, now),
            XferOfferAdmission::Evict(id(1)),
            "the oldest offer is protected, so the next oldest goes"
        );
    }

    #[test]
    fn protected_offers_are_never_evicted_for_anybody() {
        let now = Instant::now();
        let pending = full_of_singletons(now, true);
        assert_eq!(
            xfer_offer_admission(&pending, 0, &member(99), true, now),
            XferOfferAdmission::Busy
        );
    }

    /// Nothing is displaced before it has been on screen for the minimum.
    #[test]
    fn a_fresh_offer_is_not_evicted() {
        let now = Instant::now();
        let pending: Vec<_> = (0..XFER_PENDING_MAX as u8)
            .map(|i| offer(i, 10 + i, now, false))
            .collect();
        assert_eq!(
            xfer_offer_admission(&pending, 0, &member(99), true, now),
            XferOfferAdmission::Busy
        );
    }

    /// One member holding the table gives way, protected or not, but only
    /// down to where they still hold more than the newcomer.
    #[test]
    fn a_member_holding_the_most_gives_up_their_oldest() {
        let now = Instant::now();
        let mut pending = Vec::new();
        let mut n = 0u8;
        for peer in [1u8, 2] {
            for i in 0..XFER_PENDING_PER_SENDER as u64 {
                pending.push(offer(n, peer, shown(now, 100 - i - u64::from(peer) * 10), true));
                n += 1;
            }
        }
        assert_eq!(pending.len(), XFER_PENDING_MAX);
        // Both hold the most, so the oldest of their offers goes — member 1's
        // first, which carries the largest age offset.
        assert_eq!(
            xfer_offer_admission(&pending, 0, &member(3), false, now),
            XferOfferAdmission::Evict(id(0))
        );
        // A member holding only one fewer than the busiest gains nothing by
        // evicting: they would end up level with the member they displaced.
        let mut close = pending.clone();
        close.retain(|o| o.peer == member(1));
        for i in 0..(XFER_PENDING_MAX - XFER_PENDING_PER_SENDER - (XFER_PENDING_PER_SENDER - 1)) as u8 {
            close.push(offer(200 + i, 50 + i, shown(now, 0), false));
        }
        for i in 0..(XFER_PENDING_PER_SENDER - 1) as u8 {
            close.push(offer(220 + i, 3, shown(now, 0), false));
        }
        assert_eq!(close.len(), XFER_PENDING_MAX);
        assert_eq!(
            xfer_offer_admission(&close, 0, &member(3), false, now),
            XferOfferAdmission::Busy
        );
    }

    #[test]
    fn active_receives_still_bound_new_offers() {
        assert_eq!(
            xfer_offer_admission(&[], XFER_MAX_ACTIVE, &member(1), true, Instant::now()),
            XferOfferAdmission::Busy
        );
    }
}

#[cfg(test)]
mod xfer_offer_gate_tests {
    use super::{xfer_offer_gate, XferOfferGate};

    /// Which checks ran, in order.
    #[derive(Default)]
    struct Asked(Vec<&'static str>);

    fn gate(sealed: bool, banned: bool, on_roster: bool, rate_ok: bool) -> (XferOfferGate, Vec<&'static str>) {
        let mut asked = Asked::default();
        let verdict = xfer_offer_gate(
            &mut asked,
            sealed,
            |a| {
                a.0.push("ban");
                banned
            },
            |a| {
                a.0.push("roster");
                on_roster
            },
            |a| {
                a.0.push("rate");
                rate_ok
            },
        );
        (verdict, asked.0)
    }

    /// "Seen" goes back only for a sealed offer, and only once the ban, roster
    /// and rate checks have all passed.
    #[test]
    fn seen_is_owed_only_for_a_sealed_offer_past_every_check() {
        assert_eq!(
            gate(true, false, true, true),
            (XferOfferGate::Admitted { send_seen: true }, vec!["ban", "roster", "rate"])
        );
        assert_eq!(gate(false, false, true, true).0, XferOfferGate::Admitted { send_seen: false });
        assert_eq!(gate(true, true, true, true), (XferOfferGate::Refused, vec!["ban"]));
        assert_eq!(gate(true, false, false, true), (XferOfferGate::Refused, vec!["ban", "roster"]));
        assert_eq!(gate(true, false, true, false).0, XferOfferGate::Shed);
    }

    /// A refused offer does not spend its sender's rate allowance.
    #[test]
    fn a_refused_offer_is_never_rate_counted() {
        for (banned, on_roster) in [(true, true), (true, false), (false, false)] {
            let (_, asked) = gate(true, banned, on_roster, true);
            assert!(!asked.contains(&"rate"), "{asked:?}");
        }
    }
}

