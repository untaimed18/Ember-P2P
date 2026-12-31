//! Channel gossip: dedupe and rate limits, fan-out and inbound handling,
//! edits, reactions, handoff messages, and history sync.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;
use crate::storage::database::ChannelHandoffCommitOutcome;

pub(super) const CHANNEL_GOSSIP_RATE_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);

/// Mark a frame we originated as seen, by envelope id and by body, so its echo
/// from a neighbor is dropped at dedup. The id alone would let the echo in as
/// a variant, to be applied and passed on a second time.
/// The pairwise key a transfer frame from `sender` is checked under.
///
/// Deriving it is a static X25519 exchange, and every inbound frame of a
/// transfer paid one — a block stream most of all. Each transfer this device
/// holds kept the key it derived at setup from these same inputs, so it is
/// reused whenever the room and peer match; only a frame for a transfer not
/// held yet, such as the offer that starts it, derives one.
fn xfer_frame_key(
    state: &NetworkState,
    channel_id: &[u8; 16],
    sender: &[u8; 32],
    xfer_id: &[u8; 16],
) -> Option<[u8; 32]> {
    let held = state
        .xfer_recv
        .get(xfer_id)
        .map(|recv| (recv.channel_id, recv.peer, recv.key))
        .or_else(|| state.xfer_send.get(xfer_id).map(|send| (send.channel_id, send.peer, send.key)))
        .or_else(|| {
            state
                .xfer_pending
                .get(xfer_id)
                .map(|offer| (offer.channel_id, offer.peer, offer.key))
        });
    match held {
        Some((held_channel, held_peer, key)) if &held_channel == channel_id && &held_peer == sender => {
            Some(key)
        }
        _ => ember::channel::derive_xfer_key(&state.local_ed25519_seed, sender, channel_id, xfer_id),
    }
}

pub(super) fn remember_originated_gossip(state: &mut NetworkState, gossip: &ember::channel::ChannelGossip) {
    let _ = remember_channel_gossip(state, gossip.msg_id);
    let _ = remember_channel_gossip(state, ember::channel::gossip_body_key(gossip));
}

pub(super) fn remember_channel_gossip(state: &mut NetworkState, msg_id: [u8; 16]) -> bool {
    ember::channel::remember_gossip_id(
        &mut state.channel_gossip_seen,
        &mut state.channel_gossip_seen_order,
        ember::channel::CHANNEL_GOSSIP_SEEN_CAP,
        msg_id,
        std::time::Instant::now(),
    )
}

pub(super) fn channel_author_gossip_ok(
    state: &mut NetworkState,
    channel_id: [u8; 16],
    author: &[u8; 32],
) -> bool {
    ember::channel::author_gossip_allow(
        &mut state.channel_gossip_author_times,
        channel_id,
        author,
        std::time::Instant::now(),
    )
}

/// [`channel_author_gossip_ok`] for one form of a chat line or revision, so
/// the legacy frame and the v2 frame of it count once. `revision` is 0 for a
/// line and the revision's time for an edit; `signed_at` is the time both
/// forms sign, the line's send time or the revision's.
pub(super) fn channel_chat_author_ok(
    state: &mut NetworkState,
    channel_id: [u8; 16],
    author: &[u8; 32],
    line_id: &[u8; 16],
    revision: i64,
    signed_at: i64,
    form: ember::channel::ChatForm,
) -> bool {
    ember::channel::chat_author_allow(
        &mut state.channel_gossip_author_times,
        &mut chat_twin_credits().lock(),
        channel_id,
        author,
        line_id,
        revision,
        signed_at,
        form,
        std::time::Instant::now(),
    )
}

/// Whether a line or revision is refused for its room's budget for senders not
/// on the roster ([`ember::channel::stranger_line_allow`]), which it is charged
/// to otherwise. Never ours, a member's or the owner's.
#[allow(clippy::too_many_arguments)]
fn stranger_line_refused(
    state: &mut NetworkState,
    db: &Database,
    channel_id: [u8; 16],
    author: &[u8; 32],
    line_id: &[u8; 16],
    revision: i64,
    signed_at: i64,
    form: ember::channel::ChatForm,
) -> bool {
    type Spent = (HashMap<[u8; 16], std::collections::VecDeque<std::time::Instant>>, ember::channel::ChatTwinCredits);
    static SPENT: std::sync::OnceLock<parking_lot::Mutex<Spent>> = std::sync::OnceLock::new();
    if *author == state.local_ed25519_pubkey || channel_member_on_roster(state, db, channel_id, author) {
        return false;
    }
    let owner = cached_channel_view(state, db, channel_id).map(|view| view.row.owner_pubkey);
    if owner.is_some_and(|owner| owner.eq_ignore_ascii_case(&hex::encode(author))) {
        return false;
    }
    let now = std::time::Instant::now();
    let mut spent = SPENT.get_or_init(Default::default).lock();
    let (rooms, credits) = &mut *spent;
    // Only rooms this device is in get this far.
    ember::channel::prune_rate_windows(rooms, now, ember::channel::STRANGER_LINES_WINDOW);
    let times = rooms.entry(channel_id).or_default();
    !ember::channel::stranger_line_allow(times, credits, channel_id, author, line_id, revision, signed_at, form, now)
}

fn chat_twin_credits() -> &'static parking_lot::Mutex<ember::channel::ChatTwinCredits> {
    static CREDITS: std::sync::OnceLock<parking_lot::Mutex<ember::channel::ChatTwinCredits>> =
        std::sync::OnceLock::new();
    CREDITS.get_or_init(Default::default)
}

pub(super) fn channel_history_sync_ok(
    state: &mut NetworkState,
    channel_id: [u8; 16],
    author: &[u8; 32],
) -> bool {
    ember::channel::history_sync_allow(
        &mut state.channel_history_sync_times,
        channel_id,
        author,
        std::time::Instant::now(),
    )
}

pub(super) fn forget_channel_gossip(state: &mut NetworkState, msg_id: &[u8; 16]) {
    ember::channel::forget_gossip_id(
        &mut state.channel_gossip_seen,
        &mut state.channel_gossip_seen_order,
        msg_id,
    );
}

/// Whether the roster already holds this member, unbanned.
///
/// What a frame opened under a retired key needs before anything in it is
/// kept: such a frame can refresh a member, never introduce one.
pub(super) fn channel_member_on_roster(
    state: &mut NetworkState,
    db: &Database,
    channel_id: [u8; 16],
    member: &[u8; 32],
) -> bool {
    channel_member_status_cached(state, db, channel_id, member) == Some(false)
}

pub(super) fn channel_member_banned(
    state: &mut NetworkState,
    db: &Database,
    channel_id: [u8; 16],
    member: &[u8; 32],
) -> bool {
    channel_member_status_cached(state, db, channel_id, member) == Some(true)
}

/// Most delivery verdicts held between ticks.
///
/// The drain runs once a second, so this only fills if something is
/// originating faster than the tick. A full buffer is flushed on the spot
/// rather than trimmed: nothing refreshes a verdict once it is dropped, so a
/// line that had reached the room stayed queued and the next start's sweep
/// marked it failed — inviting the user to send it a second time.
pub(super) const CHANNEL_DELIVERY_NOTE_CAP: usize = 256;

/// Note what became of an originated line, for the tick to persist and emit.
///
/// Buffered rather than written here because the fanout path holds neither the
/// `AppHandle` the event needs nor a place to await a blocking write — and
/// threading both through every caller of `fanout_channel_gossip_retry` to
/// record one integer would be a far larger change than the fact deserves.
pub(super) fn note_channel_delivery(
    state: &mut NetworkState,
    channel_id: [u8; 16],
    msg_id: [u8; 16],
    delivery: i64,
) {
    if state.channel_delivery_notes.len() >= CHANNEL_DELIVERY_NOTE_CAP {
        let (db, app_handle) = state.channel_delivery_sink.clone();
        let notes: Vec<([u8; 16], [u8; 16], i64)> =
            std::mem::take(&mut state.channel_delivery_notes).into();
        tokio::spawn(async move {
            write_channel_delivery_notes(notes, &db, &app_handle).await;
        });
    }
    state
        .channel_delivery_notes
        .push_back((channel_id, msg_id, delivery));
}

/// Persist buffered delivery verdicts and tell the UI about the ones that moved.
pub(super) async fn flush_channel_delivery_notes(
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
) {
    if state.channel_delivery_notes.is_empty() {
        return;
    }
    let notes: Vec<([u8; 16], [u8; 16], i64)> =
        std::mem::take(&mut state.channel_delivery_notes).into();
    write_channel_delivery_notes(notes, db, app_handle).await;
}

pub(super) async fn write_channel_delivery_notes(
    notes: Vec<([u8; 16], [u8; 16], i64)>,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
) {
    let db_write = db.clone();
    let written = tokio::task::spawn_blocking(move || {
        let mut moved = Vec::new();
        for (channel_id, msg_id, delivery) in notes {
            let channel_hex = hex::encode(channel_id);
            match db_write.set_channel_delivery(&channel_hex, &hex::encode(msg_id), delivery) {
                // `None` is the ordinary case for a line already in that
                // state, or one the user has since removed locally.
                Ok(Some(row_id)) => moved.push((channel_hex, row_id, delivery)),
                Ok(None) => {}
                Err(e) => warn!("Could not record channel delivery in {channel_hex}: {e}"),
            }
        }
        moved
    })
    .await
    .unwrap_or_default();
    for (channel_id, id, delivery) in written {
        let label = crate::storage::database::Database::delivery_label(delivery);
        let _ = app_handle.emit(
            "ember:channel-delivery",
            serde_json::json!({
                "channel_id": channel_id,
                "id": id,
                "delivery": label,
            }),
        );
    }
}

pub(super) fn queue_channel_origin_retry(
    state: &mut NetworkState,
    body: Vec<u8>,
    queued_at: std::time::Instant,
) {
    while state.channel_origin_retry.len() >= ember::channel::CHANNEL_ORIGIN_RETRY_CAP {
        // Evicted means never retried, so say so rather than leave the row
        // reading "sending" until the next start's sweep.
        let Some((_, evicted)) = state.channel_origin_retry.pop_front() else {
            break;
        };
        if let Some(gossip) = ember::channel::ChannelGossip::decode(&evicted) {
            note_channel_delivery(
                state,
                gossip.channel_id,
                gossip.msg_id,
                crate::storage::database::CHAT_FAILED,
            );
        }
    }
    state
        .channel_origin_retry
        .push_back((queued_at, body));
}

pub(super) async fn drain_channel_origin_retry(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
) {
    if state.channel_origin_retry.is_empty() {
        return;
    }
    let pending = std::mem::take(&mut state.channel_origin_retry);
    let now = std::time::Instant::now();
    let ttl = std::time::Duration::from_secs(ember::channel::CHANNEL_ORIGIN_RETRY_SECS);
    // Decided once per room per pass. What a queue is almost always waiting
    // on is a room with nobody else in it, and every body queued there would
    // otherwise walk the whole fanout to learn that again, once a second for
    // up to ten minutes.
    let mut alone: HashMap<[u8; 16], bool> = HashMap::new();
    {
        let queued: HashSet<[u8; 16]> = pending
            .iter()
            .filter_map(|(_, body)| ember::channel::ChannelGossip::decode(body).map(|g| g.msg_id))
            .collect();
        origin_retry_attempts().lock().retain(|id, _| queued.contains(id));
    }
    for (queued_at, body) in pending {
        let gossip = ember::channel::ChannelGossip::decode(&body);
        // Paced by age rather than every tick: a line nobody can take yet is
        // tried every second at first, then less often, so a room whose
        // members are all away is not sent dozens of envelopes a second for
        // ten minutes.
        if let Some(gossip) = gossip.as_ref() {
            let age = now.saturating_duration_since(queued_at);
            let due = {
                let mut tried = origin_retry_attempts().lock();
                let due = tried
                    .get(&gossip.msg_id)
                    .is_none_or(|last| now.saturating_duration_since(*last) >= origin_retry_backoff(age));
                if due {
                    tried.insert(gossip.msg_id, now);
                }
                due
            };
            if !due && age < ttl {
                queue_channel_origin_retry(state, body, queued_at);
                continue;
            }
        }
        if now.saturating_duration_since(queued_at) >= ttl {
            // Ten minutes of finding nobody. This is the state that used to
            // vanish silently, leaving the sender a line their room never had.
            if let Some(gossip) = gossip {
                note_channel_delivery(
                    state,
                    gossip.channel_id,
                    gossip.msg_id,
                    crate::storage::database::CHAT_FAILED,
                );
            }
            continue;
        }
        if let Some(gossip) = gossip {
            let room_alone = match alone.get(&gossip.channel_id) {
                Some(known) => *known,
                None => {
                    let known = channel_room_is_empty_but_us(state, db, gossip.channel_id);
                    alone.insert(gossip.channel_id, known);
                    known
                }
            };
            if room_alone {
                queue_channel_origin_retry(state, body, queued_at);
                continue;
            }
        }
        fanout_channel_gossip_retry(socket, state, db, body, None, Some(queued_at)).await;
    }
}

/// When each queued origination was last tried, by envelope id. Beside the
/// queue rather than in it; pruned to what is still queued on every drain.
fn origin_retry_attempts() -> &'static parking_lot::Mutex<HashMap<[u8; 16], std::time::Instant>> {
    static TRIED: std::sync::OnceLock<parking_lot::Mutex<HashMap<[u8; 16], std::time::Instant>>> =
        std::sync::OnceLock::new();
    TRIED.get_or_init(Default::default)
}

/// How long a queued line waits between tries, given how long it has been
/// queued: a quarter of its age, between one second and thirty.
fn origin_retry_backoff(age: std::time::Duration) -> std::time::Duration {
    (age / 4).clamp(std::time::Duration::from_secs(1), std::time::Duration::from_secs(30))
}

/// A room we are in whose fresh roster names nobody but us — the case in which
/// the fanout would only queue the frame again. Anything else, including a
/// room we have left, is for the fanout to settle.
fn channel_room_is_empty_but_us(state: &mut NetworkState, db: &Database, channel_id: [u8; 16]) -> bool {
    let in_room = cached_channel_view(state, db, channel_id).is_some_and(|view| view.row.in_room_now());
    if !in_room {
        return false;
    }
    let local = state.local_ed25519_pubkey;
    channel_member_pubkeys_cached(state, db, channel_id)
        .iter()
        .all(|pk| *pk == local)
}

/// Admit one outbound fanout, against the bucket that fits where it came from.
///
/// A relay is charged the shared allowance, which is what stops this node
/// amplifying a flood. Something the user typed is charged its own, so a room
/// busy enough to spend the relay budget cannot silently swallow their message.
/// Failed origination is queued and retried; unbounded sending would still
/// turn a send loop into an outbound flood with no ceiling at all.
pub(super) fn channel_gossip_rate_ok(state: &mut NetworkState, local_origin: bool) -> bool {
    let (times, limit) = if local_origin {
        (
            &mut state.channel_gossip_local_times,
            ember::channel::CHANNEL_GOSSIP_LOCAL_PER_SEC,
        )
    } else {
        (
            &mut state.channel_gossip_sent_times,
            ember::channel::CHANNEL_GOSSIP_OUT_PER_SEC,
        )
    };
    ember::channel::rate_window_allow(
        times,
        std::time::Instant::now(),
        CHANNEL_GOSSIP_RATE_WINDOW,
        limit,
    )
}

/// Whether the per-hop admission bucket has already been charged for this
/// datagram further up the call chain.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum HopMetering {
    /// First time this node has handled the frame — charge the hop.
    Charge,
    /// The relay envelope carrying it was charged to the same hop already.
    /// Charging the inner frame too bills one datagram twice, which halved
    /// what a firewalled member — the whole reason the relay path exists —
    /// was allowed to receive.
    AlreadyCharged,
}

/// How a hop's Ember Transfer allowance is attributed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum XferAttribution {
    /// The hop speaks for itself — a direct Noise session, or a per-peer
    /// WebSocket relay whose outbox is already keyed by the peer. Only a
    /// transfer running with *them* earns the allowance.
    Hop,
    /// The hop is forwarding for somebody else. The inner frame is sealed, so
    /// the real sender cannot be known here; any live transfer earns the
    /// allowance, because a relayed one necessarily arrives from a hop that is
    /// not its peer. Still bounded — `XFER_MAX_ACTIVE` transfers per direction,
    /// each flow-controlled by the receiver's own outstanding window.
    Relayed,
}

/// True when an Ember Transfer is live with the peer behind this hop, or with
/// anyone at all when the hop is only forwarding.
///
/// Bounded by `XFER_MAX_ACTIVE` per direction, so this walks at most a handful
/// of entries.
pub(super) fn channel_xfer_active_with(
    state: &NetworkState,
    from_id: &ember::dht::EmberNodeId,
    attribution: XferAttribution,
) -> bool {
    let is_peer = |peer: &[u8; 32]| {
        attribution == XferAttribution::Relayed
            || ember::channel::channel_id_from_pubkey(peer) == from_id.0
    };
    state.xfer_recv.values().any(|s| is_peer(&s.peer))
        || state.xfer_send.values().any(|s| is_peer(&s.peer))
}

/// Admit one inbound channel frame from a DHT hop, or shed it.
///
/// Shedding here is deliberately **not** scored against the peer. Tripping our
/// own bucket is not evidence of misbehaviour — most often it is the far end
/// doing exactly what the protocol told it to — and scoring it meant a
/// `ProtocolViolation` (-20) per refused frame against a -200 ban threshold,
/// so ten shed frames earned an honest neighbor a 24-hour ban. Reputation is
/// for frames that are malformed or forged, which the decode and signature
/// checks downstream already catch.
pub(super) fn channel_gossip_inbound_ok(
    state: &mut NetworkState,
    from_id: &ember::dht::EmberNodeId,
    attribution: XferAttribution,
) -> bool {
    let now = std::time::Instant::now();
    // Full, it makes room rather than refusing: a few hundred throwaway
    // sessions would otherwise shut out every neighbor not already tracked.
    ember::channel::make_room_in_rate_map(
        &mut state.channel_gossip_from_times,
        &from_id.0,
        ember::channel::CHANNEL_GOSSIP_IN_PEER_CAP,
    );
    // A hop carrying a transfer is answering block requests this node sent out
    // by name, so it gets the transfer rate on top of the base allowance.
    // Every other hop keeps the tight budget.
    let limit = ember::channel::CHANNEL_GOSSIP_IN_PER_PEER_PER_SEC
        + if channel_xfer_active_with(state, from_id, attribution) {
            ember::channel::CHANNEL_XFER_IN_PER_PEER_PER_SEC
        } else {
            0
        };
    let times = state
        .channel_gossip_from_times
        .entry(from_id.0)
        .or_default();
    ember::channel::rate_window_allow(times, now, CHANNEL_GOSSIP_RATE_WINDOW, limit)
}

/// Seal and send only if a Noise session for this identity already exists.
/// Does not start a handshake — `prepare_outgoing` is not called unless
/// [`ember_has_live_session`] is true, so CHANNEL_RELAY cannot re-seal an
/// attacker body under our identity.
pub(super) async fn send_ember_dht_frame_established(
    socket: &UdpSocket,
    state: &mut NetworkState,
    contact: &ember::dht::EmberContact,
    frame: &[u8],
) -> bool {
    if !ember_has_live_session(state, contact) {
        return false;
    }
    if channel_address_refused(state, contact) {
        return false;
    }
    match state
        .ember_transport
        .prepare_outgoing(contact.addr, Some(&contact.noise_pub), frame)
    {
        ember::transport::OutgoingResult::Ready { packet } => {
            send_ember_udp(socket, &packet, contact.addr, &state.ember_dht_overhead)
                .await
                .is_ok()
        }
        _ => false,
    }
}

pub(super) async fn fanout_channel_gossip_body(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    body: Vec<u8>,
    exclude: Option<ember::dht::EmberNodeId>,
) {
    fanout_channel_gossip_retry(socket, state, db, body, exclude, None).await;
}

pub(super) async fn fanout_channel_gossip_retry(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    body: Vec<u8>,
    exclude: Option<ember::dht::EmberNodeId>,
    origin_queued_at: Option<std::time::Instant>,
) {
    // `exclude` names the hop a frame arrived from, so its absence is what
    // marks this as something we originated rather than are passing on.
    let local_origin = exclude.is_none();
    let retry_at = origin_queued_at.unwrap_or_else(std::time::Instant::now);
    let Some(gossip) = ember::channel::ChannelGossip::decode(&body) else {
        return;
    };
    let mut in_room = cached_channel_view(state, db, gossip.channel_id)
        .is_some_and(|view| view.row.in_room_now());
    if !in_room && local_origin {
        state.channel_roster_cache = None;
        state.channel_view_cache.remove(&gossip.channel_id);
        in_room = cached_channel_view(state, db, gossip.channel_id)
            .is_some_and(|view| view.row.in_room_now());
    }
    if !in_room {
        // Dropped with no retry entry, so nothing downstream will ever settle
        // it — a line written queued and then abandoned here would read as
        // sending for the rest of the session. Leaving the room is a definite
        // answer, not a pending one.
        if local_origin {
            note_channel_delivery(
                state,
                gossip.channel_id,
                gossip.msg_id,
                crate::storage::database::CHAT_FAILED,
            );
        }
        return;
    }
    let members = channel_member_pubkeys_cached(state, db, gossip.channel_id);
    let others: Vec<[u8; 32]> = members
        .iter()
        .copied()
        .filter(|pk| pk != &state.local_ed25519_pubkey)
        .collect();
    if local_origin && others.is_empty() {
        // Alone in the roster: keep the frame until presence names someone.
        // Relays of other people's frames do not wait.
        queue_channel_origin_retry(state, body, retry_at);
        return;
    }
    // Charged only once the frame is known to be one we can actually fan out.
    // Above the decode and the roster checks, an undecodable body or a room we
    // have left spent relay allowance for nothing, and every pass of
    // `drain_channel_origin_retry` burned a local token for a message that was
    // only ever waiting on a neighbor to appear.
    if !channel_gossip_rate_ok(state, local_origin) {
        if local_origin {
            queue_channel_origin_retry(state, body, retry_at);
        }
        return;
    }
    // Not to members who have closed Ember, unless there is nobody else.
    let awake = channel_presence::awake_members(&gossip.channel_id, &members, &state.local_ed25519_pubkey);
    let neighbors = ember::channel::gossip_neighbors(
        &state.local_ed25519_pubkey,
        &awake,
        ember::channel::CHANNEL_NEIGHBOR_COUNT,
    );
    let mut direct = Vec::new();
    let mut missing = Vec::new();
    for pk in &neighbors {
        let node_id = ember::dht::EmberNodeId(ember::channel::channel_id_from_pubkey(pk));
        if exclude == Some(node_id) {
            continue;
        }
        if let Some(contact) = state.ember_dht.routing().get_contact(&node_id).cloned() {
            if ember::channel::channel_fanout_uses_direct_session(ember_has_live_session(
                state, &contact,
            )) {
                direct.push((*pk, contact));
                continue;
            }
        }
        missing.push(*pk);
    }
    if direct.len() + missing.len() < ember::channel::CHANNEL_NEIGHBOR_COUNT {
        for pk in &awake {
            if direct.len() + missing.len() >= ember::channel::CHANNEL_NEIGHBOR_COUNT {
                break;
            }
            let node_id = ember::dht::EmberNodeId(ember::channel::channel_id_from_pubkey(pk));
            if exclude == Some(node_id)
                || *pk == state.local_ed25519_pubkey
                || direct.iter().any(|(p, _)| p == pk)
                || missing.contains(pk)
            {
                continue;
            }
            if let Some(contact) = state.ember_dht.routing().get_contact(&node_id).cloned() {
                if ember::channel::channel_fanout_uses_direct_session(ember_has_live_session(
                    state, &contact,
                )) {
                    direct.push((*pk, contact));
                    continue;
                }
            }
            missing.push(*pk);
        }
    }
    // Whether any rung actually handed the frame to somebody. A line the user
    // typed is stored and on screen before this runs, so one that reaches
    // nobody has to come back here rather than be counted as sent.
    let mut delivered = false;
    // One frame for them all: it names no recipient, and its signature binds
    // it to our own session key, which every neighbour checks it against alike.
    let frame = if direct.is_empty() {
        Vec::new()
    } else {
        state.ember_dht.build_channel_msg(body.clone()).1
    };
    let mut tunnelled = Vec::new();
    for (pk, contact) in direct {
        if send_ember_dht_frame_established(socket, state, &contact, &frame).await {
            delivered = true;
            // One whose filter refuses our address opens a tunnel to us, and
            // drops what comes direct without a word. The line goes both ways.
            if state.channel_relay_outboxes.contains_key(&pk) {
                tunnelled.push(pk);
            }
        } else {
            missing.push(pk);
        }
    }
    // Every unreachable neighbor is tried over the overlay, which is UDP
    // between members, before the rendezvous tunnel, which is a TCP WebSocket
    // through a server. The tunnel is not skipped for the peers that hold one:
    // an overlay hop only forwards to a target it already has a contact for and
    // says nothing when it cannot, so overlay delivery is best-effort and
    // indistinguishable from silence. Dropping a working tunnel on the strength
    // of an attempt that reports nothing would trade a delivery for a hope.
    //
    // Sending both is close to free. Receivers deduplicate on `msg_id`, so a
    // line that arrives twice is stored and forwarded once, and only neighbors
    // we could not reach directly cost anything at all.
    if !missing.is_empty()
        && overlay_forward_channel_gossip(
            socket,
            state,
            &gossip.channel_id,
            &body,
            &missing,
            &members,
        )
        .await
    {
        delivered = true;
    }
    for pk in missing.iter().chain(&tunnelled) {
        if let Some((_, tx)) = state.channel_relay_outboxes.get(pk) {
            if tx.try_send(body.clone()).is_ok() {
                state.ember_dht_overhead.record_upload(body.len() as u64);
                delivered = true;
            }
        }
    }
    // Nothing took it. Every rung's result used to be discarded, so a roster
    // whose members were all momentarily unreachable — no live session, no
    // tunnel, no overlay hop that knew them — produced a completely silent
    // drop: the line sat in the sender's own history looking delivered and
    // nobody ever received it. Relays of other people's frames still do not
    // wait; the mesh will carry those again from somewhere else.
    if local_origin && !delivered {
        queue_channel_origin_retry(state, body, retry_at);
    } else if local_origin {
        // Somebody took it, so the line is as sent as this node can make it.
        // The row was written queued; this is what settles it.
        note_channel_delivery(
            state,
            gossip.channel_id,
            gossip.msg_id,
            crate::storage::database::CHAT_DELIVERED,
        );
    }
}

pub(super) async fn overlay_forward_channel_gossip(
    socket: &UdpSocket,
    state: &mut NetworkState,
    channel_id: &[u8; 16],
    body: &[u8],
    missing: &[[u8; 32]],
    roster: &[[u8; 32]],
) -> bool {
    let (hops, via_members) = overlay_channel_hops(state, channel_id, missing, roster);
    overlay_send_channel_gossip(socket, state, channel_id, body, missing, &hops, via_members).await
}

/// Whether room frames neither go to nor come from this contact's address, as
/// it is on the user's list or banned (`ember_non_dht_ip_filtered`). They reach
/// the member through another one, or a tunnel (`channel_relay`).
pub(super) fn channel_address_refused(state: &NetworkState, contact: &ember::dht::EmberContact) -> bool {
    match contact.addr.ip().to_canonical() {
        IpAddr::V4(ip) => is_public_address_refused(state, ip, state.ip_filter.ranges_ready()),
        IpAddr::V6(_) => false,
    }
}

/// Live-session hops an overlay relay for `missing` could go through, and
/// whether they are room members rather than the non-member fallback.
///
/// Not one who has closed Ember: their session outlives them here by a while,
/// and a frame handed to it counted as sent though nobody was there to pass it
/// on.
pub(super) fn overlay_channel_hops(
    state: &NetworkState,
    channel_id: &[u8; 16],
    missing: &[[u8; 32]],
    roster: &[[u8; 32]],
) -> (Vec<ember::dht::EmberContact>, bool) {
    // After inbound CHANNEL_RELAY refuses hops that are not in this room,
    // random routing-table contacts drop the envelope. Prefer other members
    // we already have a live session with.
    let local = state.local_ed25519_pubkey;
    let hops: Vec<ember::dht::EmberContact> = channel_presence::not_signed_off(channel_id, roster)
        .iter()
        .filter(|pk| **pk != local && !missing.iter().any(|m| m == *pk))
        .filter_map(|pk| {
            let node_id = ember::dht::EmberNodeId(ember::channel::channel_id_from_pubkey(pk));
            state.ember_dht.routing().get_contact(&node_id).cloned()
        })
        .filter(|c| ember_has_live_session(state, c) && !channel_address_refused(state, c))
        .take(3)
        .collect();
    // No non-member fallback. Current builds refuse to forward for a room they
    // are not in, so it delivered nothing, while each envelope told a random
    // contact the room's id and which member we were looking for.
    let via_members = !hops.is_empty();
    (hops, via_members)
}

pub(super) async fn overlay_send_channel_gossip(
    socket: &UdpSocket,
    state: &mut NetworkState,
    channel_id: &[u8; 16],
    body: &[u8],
    missing: &[[u8; 32]],
    hops: &[ember::dht::EmberContact],
    via_members: bool,
) -> bool {
    if hops.is_empty() {
        return false;
    }
    let mut sent = false;
    for pk in missing {
        let target = ember::channel::channel_id_from_pubkey(pk);
        let envelope = ember::channel::encode_channel_relay_envelope(channel_id, &target, body);
        let (_rid, frame) = state.ember_dht.build_channel_relay(envelope);
        for hop in hops {
            if send_ember_dht_frame_established(socket, state, hop, &frame).await {
                sent = true;
            }
        }
    }
    sent && via_members
}

/// Room, envelope source and version already noted this session, so a member
/// still sending them costs a set lookup rather than a database write. It
/// also keeps a dismissed notice put away until Ember restarts, rather than
/// raising it again with the member's next frame.
static NOTED_NEWER_ENVELOPES: std::sync::Mutex<Option<HashSet<([u8; 16], &'static str, u8)>>> =
    std::sync::Mutex::new(None);

/// A frame for a room we hold came in an envelope version this build cannot
/// read, so whatever it carried never reaches the room here. Say so with the
/// room's "needs a newer Ember" banner, as for a line of an unknown kind.
///
/// The version byte is outside any seal, so only a hop on the room's roster
/// counts: anyone else could raise the banner in every room whose id they
/// have seen in a gossip header. A relay hop that is not a member goes
/// unreported, which costs a banner, never a message.
async fn note_unread_channel_envelope(
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    from_id: ember::dht::EmberNodeId,
    source: &'static str,
    version: u8,
    channel_id: [u8; 16],
) {
    if !cached_channel_view(state, db, channel_id).is_some_and(|view| view.row.in_room_now()) {
        return;
    }
    let from_member = channel_member_pubkeys_cached(state, db, channel_id)
        .iter()
        .any(|pk| ember::dht::EmberNodeId(ember::channel::channel_id_from_pubkey(pk)) == from_id);
    if !from_member {
        return;
    }
    let first_this_session = NOTED_NEWER_ENVELOPES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashSet::new)
        .insert((channel_id, source, version));
    if !first_this_session {
        return;
    }
    let channel_id_hex = hex::encode(channel_id);
    let (db, channel, seen_at) = (db.clone(), channel_id_hex.clone(), chrono::Utc::now().timestamp());
    let noted = tokio::task::spawn_blocking(move || {
        db.note_channel_newer_envelope(&channel, source, version, seen_at)
    })
    .await;
    if !matches!(noted, Ok(Ok(_))) {
        // Not written, so the next frame may try again.
        if let Some(set) = NOTED_NEWER_ENVELOPES.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            set.remove(&(channel_id, source, version));
        }
    }
    match noted {
        Ok(Ok(true)) => {
            info!(
                "Ember channel {channel_id_hex}: a member sent a {source} envelope of version \
                 {version}, which needs a newer Ember"
            );
            let _ = app_handle.emit(
                "ember:channel-newer",
                serde_json::json!({ "channel_id": channel_id_hex }),
            );
        }
        Ok(Ok(false)) => {}
        Ok(Err(e)) => debug!("Ember channel: could not note a newer envelope: {e}"),
        Err(e) => debug!("Ember channel: newer-envelope task failed: {e}"),
    }
}

pub(super) async fn handle_inbound_channel_relay(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    body: Vec<u8>,
    from_id: ember::dht::EmberNodeId,
) {
    let decoded = ember::channel::decode_channel_relay_envelope(&body);
    // Charged before anything is looked up: noting an unread version reads the
    // room, and a miss is a database query nobody caches.
    if decoded.is_none()
        && ember::channel::unread_envelope_room(&body, ember::channel::relay_envelope_version_supported)
            .is_none()
    {
        return;
    }
    if !channel_gossip_inbound_ok(state, &from_id, XferAttribution::Relayed) {
        debug!("Ember channel relay: shed a frame from {from_id} over the per-hop budget");
        return;
    }
    let Some((channel_id, target_id, inner)) = decoded else {
        if let Some((version, channel_id)) = ember::channel::unread_envelope_room(
            &body,
            ember::channel::relay_envelope_version_supported,
        ) {
            note_unread_channel_envelope(state, db, app_handle, from_id, "relay", version, channel_id)
                .await;
        }
        return;
    };
    let local = state.ember_dht.local_id();
    if target_id == local.0 {
        handle_inbound_channel_gossip(
            socket,
            state,
            db,
            app_handle,
            inner.to_vec(),
            from_id,
            HopMetering::AlreadyCharged,
        )
        .await;
        return;
    }
    // Only a frame of the room the envelope names, which is the room the
    // gates below are about. Unchecked, any hop could have us carry its frames
    // for some other room to members of ours.
    let Some(frame) = ember::channel::ChannelGossip::decode(inner).filter(|frame| frame.channel_id == channel_id)
    else {
        return;
    };
    let view = cached_channel_view(state, db, channel_id);
    let in_room = view.as_ref().is_some_and(|view| view.row.in_room_now());
    // A real frame of the room, and each one carried once. We are a member, so
    // opening it is cheap; without this any hop with a session could have us
    // repeat junk to a member, spending the relay allowance every room shares.
    // Not while we are behind the room's key: right after a rotation the frame
    // may be under the epoch we have yet to fetch, and the sender has already
    // counted us as the member who carries it.
    if in_room
        && view.as_ref().is_some_and(|view| {
            view.row.key_epoch_wanted <= view.row.key_epoch
                && ember::channel::open_with_content_keys(&view.content_keys, |key| frame.decrypt(key))
                    .is_none()
        })
    {
        debug!(
            "Ember channel relay: not forwarding a frame for {} that does not open",
            hex::encode(channel_id)
        );
        return;
    }
    let roster = if in_room {
        channel_member_pubkeys_cached(state, db, channel_id)
    } else {
        Vec::new()
    };
    let target_on_roster = if roster.is_empty() {
        None
    } else {
        Some(
            roster
                .iter()
                .any(|pk| ember::channel::channel_id_from_pubkey(pk) == target_id),
        )
    };
    let Some(contact) = state
        .ember_dht
        .routing()
        .get_contact(&ember::dht::EmberNodeId(target_id))
        .cloned()
    else {
        return;
    };
    let live = ember_has_live_session(state, &contact);
    if !ember::channel::inbound_channel_relay_may_forward(in_room, target_on_roster, live) {
        return;
    }
    // Each frame carried to a member once, however many times a hop asks —
    // checked before the allowance, so a repeat costs nothing.
    let forward_key = {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ember-channel-relay-forward\0");
        hasher.update(&ember::channel::gossip_body_key(&frame));
        hasher.update(&target_id);
        let mut key = [0u8; 16];
        key.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
        key
    };
    if !remember_channel_gossip(state, forward_key) {
        return;
    }
    // A forward is a relay like any other, so it spends the same allowance.
    // Refused for rate, it may be asked for again once the second rolls over.
    if !channel_gossip_rate_ok(state, false) {
        forget_channel_gossip(state, &forward_key);
        debug!("Ember channel relay: forward for {from_id} over the relay budget");
        return;
    }
    let (_rid, dht_frame) = state.ember_dht.build_channel_msg(inner.to_vec());
    send_ember_dht_frame_established(socket, state, &contact, &dht_frame).await;
}

pub(super) async fn handle_inbound_channel_gossip(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    body: Vec<u8>,
    from_id: ember::dht::EmberNodeId,
    metering: HopMetering,
) {
    let decoded = ember::channel::ChannelGossip::decode(&body);
    let unread_outer = match decoded {
        Some(_) => None,
        None => match ember::channel::unread_envelope_room(
            &body,
            ember::channel::gossip_envelope_version_supported,
        ) {
            Some(unread) => Some(unread),
            None => return,
        },
    };
    // Every caller that charges here is talking to the hop directly — a UDP
    // `CHANNEL_MSG`, or a WebSocket relay outbox already keyed by the peer —
    // so the transfer allowance is attributed to that hop. Frames arriving
    // inside a relay envelope were charged by the relay handler instead.
    // Ahead of the unread-version note too, which reads the room.
    if metering == HopMetering::Charge
        && !channel_gossip_inbound_ok(state, &from_id, XferAttribution::Hop)
    {
        debug!("Ember channel gossip: shed a frame from {from_id} over the per-hop budget");
        return;
    }
    let Some(gossip) = decoded else {
        if let Some((version, channel_id)) = unread_outer {
            note_unread_channel_envelope(state, db, app_handle, from_id, "envelope", version, channel_id)
                .await;
        }
        return;
    };
    // A header this build reads around a sealed body it does not: the body's
    // own version byte comes first, outside the seal.
    if let Some(&version) = gossip.ciphertext.first() {
        if !ember::channel::gossip_envelope_version_supported(version) {
            note_unread_channel_envelope(
                state,
                db,
                app_handle,
                from_id,
                "envelope",
                version,
                gossip.channel_id,
            )
            .await;
        }
    }
    let body_key = ember::channel::gossip_body_key(&gossip);
    let admission = ember::channel::admit_gossip(
        &mut state.channel_gossip_seen,
        &mut state.channel_gossip_seen_order,
        ember::channel::CHANNEL_GOSSIP_SEEN_CAP,
        gossip.msg_id,
        body_key,
        std::time::Instant::now(),
    );
    let variant = match admission {
        ember::channel::GossipAdmission::Fresh => false,
        ember::channel::GossipAdmission::Variant => true,
        ember::channel::GossipAdmission::Duplicate => return,
    };
    // Releasing the id for a variant would re-admit the frame that claimed it.
    let dedup_key = if variant { body_key } else { gossip.msg_id };
    // Before the frame opens, nothing about it is known to be real, so a
    // refusal here leaves no trace in the seen-set: the body key held on would
    // let anyone with no room at all fill the set with junk and push out the
    // ids that stop replays.
    let forget_unopened = |state: &mut NetworkState| {
        forget_channel_gossip(state, &body_key);
        if !variant {
            forget_channel_gossip(state, &gossip.msg_id);
        }
    };
    if !ember::channel::gossip_timestamp_ok(
        gossip.timestamp,
        chrono::Utc::now().timestamp(),
    ) {
        forget_unopened(state);
        return;
    }
    if db.chat_locked() {
        forget_unopened(state);
        return;
    }
    let channel_id_hex = hex::encode(gossip.channel_id);
    let Some(view) = cached_channel_view(state, db, gossip.channel_id) else {
        forget_unopened(state);
        return;
    };
    let ch = view.row;
    if !ch.in_room_now() {
        forget_unopened(state);
        return;
    }
    // Decrypt may succeed under an older epoch; that key is only used to
    // *read*. Replies (history sync) are sealed under the current epoch so a
    // banned member who still holds a retired key cannot be handed new chat.
    //
    // Which key it was decides the rest. An evicted member keeps every retired
    // key and can mint a fresh identity the ban list has never heard of, so a
    // frame opened under one is read-only: it may be shown, and may refresh a
    // member the roster already holds, but it admits nobody, is not served
    // history, cannot offer a transfer, and moves no moderation. Otherwise the
    // owner's next key republish would seal the new epoch to that identity.
    let Some((plain, opened)) =
        ember::channel::open_with_content_keys(&view.content_keys, |candidate| {
            gossip.decrypt(candidate)
        })
    else {
        debug!("Ember channel gossip: decrypt failed for {channel_id_hex}");
        forget_unopened(state);
        return;
    };
    if variant {
        if ember::channel::is_chat_plain(&plain) {
            if ember::channel::decode_channel_chat_plain(
                &plain,
                &gossip.channel_id,
                &gossip.msg_id,
                gossip.timestamp,
            )
            .is_none()
            {
                return;
            }
        } else if gossip_plain_proven(&gossip.msg_id, &plain) {
            // The same frame again under a new seal: a retry or a replay,
            // nothing it did not already say. See `note_gossip_proven`. A
            // catch-up reply re-serves v2 lines exactly so, and still carries
            // its neighbor forward: without that, a page of lines first heard
            // live would be asked for again and again.
            if let Some((progress, banned)) =
                held_v2_reserve_progress(state, db, &gossip, &channel_id_hex, &plain, &from_id)
            {
                if banned {
                    note_catch_up_past_banned(state, Some(progress));
                } else {
                    note_catch_up_progress(progress, false);
                }
            }
            return;
        }
    }
    // Ember Transfer frames are addressed to one member and never relayed on,
    // so they are matched before the gossip types and always return.
    //
    // One gate for all of them: the frame has to name us, and its
    // authenticator has to check out under the key only we and the claimed
    // sender can derive. Everything past this point can treat `sender` as the
    // member it says it is, which the room's shared content key alone would
    // not establish.
    if let Some((sender, target, xfer_id)) = ember::channel::xfer_frame_peek(&plain) {
        if target != state.local_ed25519_pubkey {
            return;
        }
        let Some(key) = xfer_frame_key(state, &gossip.channel_id, &sender, &xfer_id) else {
            return;
        };
        let Some(body) = ember::channel::xfer_verify(&key, &plain) else {
            debug!(
                "Ember Transfer: dropped a frame in {channel_id_hex} whose authenticator did not \
                 match the member it named"
            );
            return;
        };
        note_gossip_proven(&gossip.msg_id, &plain);
        // The pairwise key that just authenticated this frame can be derived
        // only by us and the member it names, so a transfer in flight is proof
        // of presence every bit as good as a beacon — and it was already on the
        // wire. A member moving a file through the room could still be shown
        // offline while doing it.
        note_channel_member_alive(
            state,
            gossip.channel_id,
            &sender,
            chrono::Utc::now().timestamp(),
            // The pairwise authenticator covers no time, so a frame moved into
            // a new envelope must not undo a sign-off.
            0,
        );
        if answer_finished_xfer(socket, state, db, xfer_id, sender).await {
            return;
        }
        if let Some((_, _, _, offset, data)) = ember::channel::decode_xfer_block_data(&key, body) {
            apply_xfer_block_data(state, app_handle, xfer_id, sender, offset, &data);
        } else if let Some((_, _, _, offset, count)) =
            ember::channel::decode_xfer_block_request(body)
        {
            apply_xfer_block_request(state, app_handle, xfer_id, sender, offset, count);
        } else if let Some((offer, sealed)) = ember::channel::decode_xfer_offer(body)
            .map(|offer| (offer, false))
            .or_else(|| ember::channel::decode_xfer_offer_sealed(&key, body).map(|offer| (offer, true)))
        {
            // The pairwise key already names the sender; under a retired key
            // they must also be somebody the roster holds, since that is what
            // an evicted member's fresh identity is not.
            if opened == ember::channel::OpenedUnder::Current
                || channel_member_on_roster(state, db, gossip.channel_id, &sender)
            {
                apply_xfer_offer(socket, state, db, app_handle, &ch, &gossip, offer, key, sealed, dedup_key)
                    .await;
            } else {
                debug!("Ember Transfer: ignored an offer in {channel_id_hex} under a retired key");
            }
        } else if ember::channel::decode_xfer_seen(body).is_some() {
            // Ends the repeats of an offer made out of our library. Of the
            // rest only a sender holding a plain offer back, 1.7.1 to 1.7.8,
            // acts on it.
            super::room_library::offer_heard(state, &xfer_id, &sender);
            debug!(
                "Ember Transfer: the recipient of {} read its sealed offer",
                hex::encode(xfer_id)
            );
        } else if let Some((_, _, _, reply)) = ember::channel::decode_xfer_reply(body) {
            apply_xfer_reply(state, app_handle, xfer_id, sender, reply).await;
        } else if let Some((_, _, _, reason)) = ember::channel::decode_xfer_cancel(body) {
            apply_xfer_cancel(state, app_handle, xfer_id, sender, reason);
        } else if ember::channel::decode_xfer_done(body).is_some() {
            apply_xfer_done(state, app_handle, xfer_id, sender);
        } else if let Some((_, _, _, role, ports)) = ember::channel::decode_xfer_stream(&key, body) {
            apply_xfer_stream(state, xfer_id, sender, role, ports);
        }
        return;
    }
    // Room library frames are addressed and never relayed on, like transfer
    // frames, and sealed to the pair they are between.
    if super::room_library::on_library_frame(socket, state, db, app_handle, &ch, gossip.channel_id, &plain, opened)
        .await
    {
        return;
    }
    // Ahead of the rest because it is the frame this room sends most often once
    // nobody is talking, and every decoder below it would otherwise be tried
    // against each one first.
    if let Some(beacons) = ember::channel::decode_channel_presence_beacons(
        &plain,
        &gossip.channel_id,
        ch.key_epoch,
        chrono::Utc::now().timestamp(),
    ) {
        // The decoder keeps only the beacons whose signatures check out.
        if !beacons.is_empty() {
            note_gossip_proven(&gossip.msg_id, &plain);
        }
        // Only a private room needs the proof: a public room's key is derived
        // from its pubkey, so proving it would prove nothing.
        let admission_key = (ch.visibility == ember::channel::CHANNEL_KIND_PRIVATE)
            .then(|| view.content_keys.first().copied())
            .flatten();
        apply_channel_presence_beacons(
            socket,
            state,
            db,
            app_handle,
            &ch,
            &gossip,
            beacons,
            from_id,
            admission_key,
        )
        .await;
        return;
    }
    if let Some((member, typing)) = ember::channel::decode_channel_typing(
        &plain,
        &gossip.channel_id,
        &gossip.msg_id,
        gossip.timestamp,
    ) {
        note_gossip_proven(&gossip.msg_id, &plain);
        apply_channel_typing(
            state,
            db,
            app_handle,
            gossip.channel_id,
            gossip.timestamp,
            member,
            typing,
        );
        return;
    }
    if let Some((sender_pk, tag)) = ember::channel::decode_room_friend_request(
        &plain,
        &gossip.channel_id,
        &gossip.msg_id,
        gossip.timestamp,
    ) {
        note_gossip_proven(&gossip.msg_id, &plain);
        apply_room_friend_request(
            socket, state, db, app_handle, &gossip, from_id, opened, sender_pk, tag, dedup_key,
        )
        .await;
        return;
    }
    // Handoff frames are not gated on `opened` for relaying. Each carries its
    // own authority — the room's signature on an offer, and on a ready the
    // signature of the member that offer named — so the key that sealed it
    // adds nothing to whether it is genuine. What it does say is whether the
    // nominee had caught up with the room when it answered, which the owner
    // asks before committing; see `apply_channel_handoff_ready`.
    let channel_pk = hex::decode(&ch.pubkey)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok());
    if let Some((sender_pk, target_pk, version)) = channel_pk.and_then(|pk| {
        ember::channel::decode_channel_handoff_offer(&plain, &gossip.channel_id, &pk)
    }) {
        note_gossip_proven(&gossip.msg_id, &plain);
        apply_channel_handoff_offer(
            socket,
            state,
            db,
            app_handle,
            &ch,
            &gossip,
            from_id,
            sender_pk,
            target_pk,
            version,
        )
        .await;
        return;
    }
    let ready = ember::channel::decode_channel_handoff_ready_proven(&plain, &gossip.channel_id)
        .map(|ready| (ready, true))
        .or_else(|| {
            ember::channel::decode_channel_handoff_ready(&plain, &gossip.channel_id)
                .map(|ready| (ready, false))
        });
    if let Some(((sender_pk, successor_pk, version), proven)) = ready {
        note_gossip_proven(&gossip.msg_id, &plain);
        apply_channel_handoff_ready(
            socket,
            state,
            db,
            app_handle,
            &ch,
            &gossip,
            from_id,
            opened,
            sender_pk,
            successor_pk,
            version,
            proven,
            dedup_key,
        )
        .await;
        return;
    }
    if let Some((sender_pk, since_ts)) = ember::channel::decode_channel_sync_request(
        &plain,
        &gossip.channel_id,
        &gossip.msg_id,
        gossip.timestamp,
    ) {
        note_gossip_proven(&gossip.msg_id, &plain);
        if channel_member_banned(state, db, gossip.channel_id, &sender_pk) {
            return;
        }
        // Signature-verified above, so asking for catch-up is itself evidence
        // the asker is here — and a member who has just come back online and is
        // filling in what they missed is exactly the one a roster should not be
        // calling offline.
        note_channel_member_alive(
            state,
            gossip.channel_id,
            &sender_pk,
            chrono::Utc::now().timestamp(),
            gossip.timestamp,
        );
        // Nothing we could send back would help: a reply is sealed under our
        // current key, which a member still on a retired one cannot open, and
        // the one asker who holds only retired keys by design is the member a
        // rotation evicted.
        if opened == ember::channel::OpenedUnder::Retired {
            return;
        }
        // Its own budget, and the tightest one here. Every other branch costs
        // the sender roughly what it costs us; this one answers a single small
        // request with up to `CHANNEL_HISTORY_SYNC_MAX` separately sealed
        // unicasts, so without a ceiling any content-key holder — which in a
        // public room is anyone, the key comes from the room's own pubkey —
        // turns each packet they send into thirty-two that we send.
        if !channel_history_sync_ok(state, gossip.channel_id, &sender_pk) {
            // Refused for rate, not validity, so the dedup slot goes back and a
            // genuine retry once the window rolls off is still admissible.
            forget_channel_gossip(state, &dedup_key);
            debug!("Ember channel gossip: rate-limited history sync in {channel_id_hex}");
            return;
        }
        // And a ceiling per room whoever asks. The budget above is keyed on a
        // key the asker picks, so a stream of fresh keys each got a full one,
        // and every answer is up to forty frames charged to the relay
        // allowance all of our rooms share. Any other member can answer the
        // same request, so one refused here is not left without history.
        if !channel_history_replies_ok(gossip.channel_id) {
            forget_channel_gossip(state, &dedup_key);
            debug!("Ember channel gossip: history sync replies for {channel_id_hex} at the room ceiling");
            return;
        }
        reply_channel_history_sync(
            socket,
            state,
            db,
            &ch,
            sender_pk,
            since_ts,
        )
        .await;
        return;
    }
    if let Some((sender_pk, target_pk, banned)) = ember::channel::decode_channel_mod_action(
        &plain,
        &gossip.channel_id,
        &gossip.msg_id,
        gossip.timestamp,
    ) {
        // Not gated on `opened`: the action is signed by its moderator, and the
        // moderator list comes from the owner's own signed snapshot, so a
        // moderator still on the previous epoch is exactly as trustworthy as
        // one on the current — and an evicted member's fresh identity is on
        // neither list.
        note_gossip_proven(&gossip.msg_id, &plain);
        let sender_hex = hex::encode(sender_pk);
        if channel_member_banned(state, db, gossip.channel_id, &sender_pk) {
            return;
        }
        if !db
            .channel_member_is_moderator(&channel_id_hex, &sender_hex)
            .unwrap_or(false)
        {
            return;
        }
        // As of when they signed it: a member can pass on one kept from while we
        // were away, whose moderator may have left long ago.
        note_channel_member_alive(
            state,
            gossip.channel_id,
            &sender_pk,
            gossip.timestamp.min(chrono::Utc::now().timestamp()),
            gossip.timestamp,
        );
        // Same author budget as chat: a moderator spraying ban/unban actions
        // rewrites every peer's member list as fast as they can send. A stale
        // action is a replay, not something they are sending now.
        let fresh = ember::channel::gossip_fresh_for_relay(
            gossip.timestamp,
            chrono::Utc::now().timestamp(),
        );
        if fresh && !channel_author_gossip_ok(state, gossip.channel_id, &sender_pk) {
            forget_channel_gossip(state, &dedup_key);
            debug!("Ember channel gossip: rate-limited mod action in {channel_id_hex}");
            return;
        }
        // A moderator cannot ban the room owner, on anyone's device.
        //
        // `ch.owner_pubkey` comes from the owner's signed moderation record, so
        // every member can apply this rule rather than only the owner's own
        // machine — which was the hole: elsewhere the ban landed and the
        // owner's messages were silently dropped by every peer. The `is_owner`
        // arm still covers us before we have ingested our own record. Not
        // relayed either, to stop it spreading further. An unban still applies:
        // that direction only ever clears a bad row.
        let target_hex_lower = hex::encode(target_pk);
        let targets_owner = ch.owner_pubkey.eq_ignore_ascii_case(&target_hex_lower)
            || (ch.is_owner && target_pk == state.local_ed25519_pubkey);
        if banned && targets_owner {
            debug!("Ember channel gossip: refused a moderator ban on the owner of {channel_id_hex}");
            return;
        }
        let target_hex = hex::encode(target_pk);
        // Moderators answer to the owner, not to each other: one may not ban
        // or unban another, nor lift a ban the owner signed. Otherwise the
        // owner's device adopts the change into its next snapshot, and in a
        // private room rotates the key away from the moderator banned.
        if !ch.owner_pubkey.eq_ignore_ascii_case(&sender_hex)
            && db
                .channel_ban_target_protected(&channel_id_hex, &target_hex)
                .unwrap_or(true)
        {
            debug!("Ember channel gossip: refused a moderator action on a protected member in {channel_id_hex}");
            return;
        }
        let applied = match db.apply_channel_ban_action(&channel_id_hex, &target_hex, banned, gossip.timestamp) {
            Ok(applied) => applied,
            Err(e) => {
                debug!("Ember channel gossip: could not save a moderator action in {channel_id_hex}: {e}");
                forget_unsaved_gossip(state, &dedup_key, &gossip.msg_id, &plain);
                return;
            }
        };
        // Every moderator holds it for the owner, not only the one who acted,
        // who may be gone by the time the owner is back.
        if applied
            && !ch.is_owner
            && channel_roster_snapshot(state, db, gossip.channel_id).is_moderator(&state.local_ed25519_pubkey)
        {
            if let Err(e) =
                db.keep_channel_mod_action(&channel_id_hex, &target_hex, banned, &gossip.msg_id, gossip.timestamp, &plain)
            {
                debug!("Ember channel gossip: could not keep a moderator action for the owner: {e}");
            }
        }
        if banned {
            // A moderator cannot rotate the room key — the epoch record is
            // signed by the room identity, and only the owner holds its seed —
            // so in a private room we own, their ban was a label the evicted
            // member could read straight through. Queue it for the owner-record
            // loop, which holds the seed and publishes the snapshot that has to
            // announce the new epoch, and bring that pass forward.
            //
            // On disk, so closing the app before that pass runs postpones the
            // rotation rather than losing it.
            if applied && ch.is_owner && ch.visibility == ember::channel::CHANNEL_KIND_PRIVATE {
                let _ = db.mark_channel_rotate_pending(&channel_id_hex);
                state
                    .channel_moderation_publish_at
                    .remove(&gossip.channel_id);
            }
            // Ours to stop as well when we are the one evicted: their entries
            // name us as the peer, not themselves, so a member-scoped sweep
            // would find nothing.
            let scope = if target_pk == state.local_ed25519_pubkey {
                None
            } else {
                Some(target_pk)
            };
            drop_channel_transfers_for(
                state,
                app_handle,
                gossip.channel_id,
                scope,
                "not_allowed",
            );
        }
        let _ = app_handle.emit(
            "ember:channel-moderation",
            serde_json::json!({ "channel_id": channel_id_hex }),
        );
        // Only an action that changed something here goes on: an identical
        // replay re-applies nothing, and passing it on would spend the
        // moderator's budget across the room.
        if let Some(next) = gossip.decremented_ttl().filter(|_| applied && fresh) {
            fanout_channel_gossip_body(socket, state, db, next.encode(), Some(from_id)).await;
        }
        return;
    }
    if let Some(edit) = ember::channel::decode_channel_chat_edit(&plain, &gossip.channel_id) {
        note_gossip_proven(&gossip.msg_id, &plain);
        handle_inbound_channel_edit(
            socket,
            state,
            db,
            app_handle,
            &gossip,
            &channel_id_hex,
            edit,
            None,
            from_id,
            opened,
            dedup_key,
            &plain,
        )
        .await;
        return;
    }
    if let Some(entries) = ember::channel::decode_channel_reactions(&plain, &gossip.channel_id) {
        // Like beacons, only the entries whose signatures check out are kept.
        let signed = !entries.is_empty();
        let taken = handle_inbound_channel_reactions(
            socket,
            state,
            db,
            app_handle,
            &gossip,
            &channel_id_hex,
            entries,
            from_id,
            opened,
        )
        .await;
        if !taken {
            // Shed for the room's budget, not for anything wrong with it: a
            // retransmit once the second rolls over must still get in.
            forget_channel_gossip(state, &dedup_key);
        } else if signed {
            note_gossip_proven(&gossip.msg_id, &plain);
        }
        return;
    }
    if plain.first().is_some_and(|kind| *kind >= ember::channel::EXT_KIND_MIN) {
        match ember::channel::decode_channel_ext_frame(
            &plain,
            &gossip.channel_id,
            &gossip.msg_id,
            gossip.timestamp,
        ) {
            Some(ext) if ext.kind == ember::channel::EXT_KIND_CHAT_LINE => {
                note_gossip_proven(&gossip.msg_id, &plain);
                let Some(line) = chat_line_from_v2(&gossip, &channel_id_hex, ext) else {
                    return;
                };
                handle_inbound_channel_chat(
                    socket,
                    state,
                    db,
                    app_handle,
                    &ch,
                    &gossip,
                    &channel_id_hex,
                    line,
                    from_id,
                    opened,
                    variant,
                    dedup_key,
                    &plain,
                )
                .await;
            }
            Some(ext) if ext.kind == ember::channel::EXT_KIND_CHAT_EDIT => {
                note_gossip_proven(&gossip.msg_id, &plain);
                let Some((edit, frame)) = chat_edit_from_v2(&gossip, &channel_id_hex, ext) else {
                    return;
                };
                handle_inbound_channel_edit(
                    socket,
                    state,
                    db,
                    app_handle,
                    &gossip,
                    &channel_id_hex,
                    edit,
                    Some(frame),
                    from_id,
                    opened,
                    dedup_key,
                    &plain,
                )
                .await;
            }
            Some(ext) => {
                note_gossip_proven(&gossip.msg_id, &plain);
                // Relayed under the same rules as any extension frame first:
                // whether it is to us must make no difference to that.
                let private = (ext.kind == ember::channel::EXT_KIND_PRIVATE_MESSAGE).then(|| ext.clone());
                let library = (ext.kind == ember::channel::EXT_KIND_ROOM_LIBRARY).then(|| ext.clone());
                let passed = handle_inbound_channel_ext(
                    socket,
                    state,
                    db,
                    app_handle,
                    &gossip,
                    &channel_id_hex,
                    ext,
                    from_id,
                    opened,
                    dedup_key,
                )
                .await;
                if let Some(ext) = private.filter(|_| passed) {
                    super::room_dm::on_private_message(
                        state,
                        db,
                        app_handle,
                        &gossip,
                        &channel_id_hex,
                        &ext,
                        opened,
                    )
                    .await;
                }
                if let Some(ext) = library.filter(|_| passed) {
                    super::room_library::on_library_status(state, db, app_handle, &ch, &gossip, &ext, opened);
                }
            }
            None => debug!(
                "Ember channel gossip: dropped an extension frame in {channel_id_hex} that did \
                 not carry a signature from the member it named"
            ),
        }
        return;
    }
    let Some((sender_pk, text, author_sig)) = ember::channel::decode_channel_chat_plain(
        &plain,
        &gossip.channel_id,
        &gossip.msg_id,
        gossip.timestamp,
    ) else {
        debug!(
            "Ember channel gossip: dropped a chat line in {channel_id_hex} that did not carry a \
             signature from the member it named"
        );
        return;
    };
    let line = InboundChatLine {
        sender: sender_pk,
        line_id: gossip.msg_id,
        text,
        form: InboundChatForm::Legacy(author_sig),
    };
    handle_inbound_channel_chat(
        socket,
        state,
        db,
        app_handle,
        &ch,
        &gossip,
        &channel_id_hex,
        line,
        from_id,
        opened,
        variant,
        dedup_key,
        &plain,
    )
    .await;
}

/// A chat line as it arrived, in either form.
struct InboundChatLine {
    sender: [u8; 32],
    /// The legacy frame's `msg_id`, or the id a v2 frame names.
    line_id: [u8; 16],
    /// As signed: the legacy text, or the v2 body with its trailer.
    text: String,
    form: InboundChatForm,
}

enum InboundChatForm {
    /// Chat line 15 and the author's signature over `text`.
    Legacy([u8; 64]),
    /// Kind 64, as it would be kept.
    V2(ember::channel::ChatV2Frame),
}

/// A kind 64 frame as the line it carries, or nothing if its body is
/// malformed or names a line its author did not write at its time.
///
/// The line id has to bind the author and the frame's signed time
/// ([`ember::channel::chat_msg_id_binds`]); every build that sends this kind
/// mints ids that do. So a v2 frame can name only its own author's line, and
/// only the one sent at its own time, whether or not that line is held here.
fn chat_line_from_v2(
    gossip: &ember::channel::ChannelGossip,
    channel_id_hex: &str,
    ext: ember::channel::ChannelExtFrame,
) -> Option<InboundChatLine> {
    let Some(body) = ember::channel::decode_chat_v2_body(ext.kind, &ext.body) else {
        debug!("Ember channel gossip: dropped a v2 chat line in {channel_id_hex} with a malformed body");
        return None;
    };
    if !ember::channel::chat_msg_id_binds(&gossip.channel_id, &body.line_id, &ext.sender, gossip.timestamp) {
        debug!(
            "Ember channel gossip: dropped a v2 chat line in {channel_id_hex} naming a line its \
             author did not write"
        );
        return None;
    }
    Some(InboundChatLine {
        sender: ext.sender,
        line_id: body.line_id,
        text: body.stored_text(),
        form: InboundChatForm::V2(ember::channel::ChatV2Frame {
            kind: ext.kind,
            flags: ext.flags,
            frame_id: gossip.msg_id,
            signed_at: gossip.timestamp,
            signature: ext.signature,
            body: ext.body,
        }),
    })
}

/// A kind 65 frame as the revision it carries and the frame to keep, or
/// nothing if its body is malformed. Its revision time is the frame's signed
/// time; who may revise the line is settled where the edit frame's is.
fn chat_edit_from_v2(
    gossip: &ember::channel::ChannelGossip,
    channel_id_hex: &str,
    ext: ember::channel::ChannelExtFrame,
) -> Option<(ember::channel::ChannelChatEdit, ember::channel::ChatV2Frame)> {
    let Some(body) = ember::channel::decode_chat_v2_body(ext.kind, &ext.body) else {
        debug!("Ember channel edit: dropped a v2 revision in {channel_id_hex} with a malformed body");
        return None;
    };
    let edit = ember::channel::ChannelChatEdit {
        sender: ext.sender,
        target_msg_id: body.line_id,
        original_timestamp: body.original_timestamp?,
        edited_at: gossip.timestamp,
        text: body.stored_text(),
        signature: ext.signature,
    };
    let frame = ember::channel::ChatV2Frame {
        kind: ext.kind,
        flags: ext.flags,
        frame_id: gossip.msg_id,
        signed_at: gossip.timestamp,
        signature: ext.signature,
        body: ext.body,
    };
    Some((edit, frame))
}

/// What about a room decides whether a chat line in it can add its author to
/// the roster, taken from the room's row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChatRosterRoom {
    private: bool,
    own_room: bool,
}

impl ChatRosterRoom {
    fn of(ch: &crate::storage::database::StoredChannel) -> Self {
        Self {
            private: ch.visibility == ember::channel::CHANNEL_KIND_PRIVATE,
            own_room: ch.is_owner,
        }
    }
}

/// Whether a chat line just stored adds its author to the roster: the one
/// place in the gossip handlers a chat line can. A private room holds it to
/// its admission rule ([`super::channel_membership::private_room_admission`]);
/// a public room never admits by chat. Blocking: a member's private room
/// reads the settings record it holds.
fn chat_line_admits_author(
    db: &Database,
    channel_id_hex: &str,
    room: ChatRosterRoom,
    opened: ember::channel::OpenedUnder,
    ttl: u8,
    signed_at: i64,
    received_at: i64,
) -> bool {
    let admission = if room.private {
        super::channel_membership::private_room_admission(db, channel_id_hex, room.own_room)
    } else {
        ember::channel::RosterAdmission::Open
    };
    ember::channel::chat_author_joins_gossip_roster(room.private, admission, opened, ttl, signed_at, received_at)
}

/// Store a chat line, in either form, and pass it on.
///
/// Both forms of a line are one line here: stored under the line's id, and
/// charged once against the author's rate whichever arrives first
/// ([`channel_chat_author_ok`]). The second to arrive keeps what the first did
/// not have, the v2 text or the legacy signature, and changes nothing else;
/// one that does not pair with the first is neither kept nor passed on.
#[allow(clippy::too_many_arguments)]
async fn handle_inbound_channel_chat(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    ch: &crate::storage::database::StoredChannel,
    gossip: &ember::channel::ChannelGossip,
    channel_id_hex: &str,
    line: InboundChatLine,
    from_id: ember::dht::EmberNodeId,
    opened: ember::channel::OpenedUnder,
    variant: bool,
    dedup_key: [u8; 16],
    plain: &[u8],
) {
    let channel_id_hex = channel_id_hex.to_string();
    let InboundChatLine {
        sender: sender_pk,
        line_id,
        text,
        form,
    } = line;
    let chat_form = match form {
        InboundChatForm::Legacy(_) => ember::channel::ChatForm::Legacy,
        InboundChatForm::V2(_) => ember::channel::ChatForm::V2,
    };
    let sender_hex = hex::encode(sender_pk);
    let msg_id_hex = hex::encode(line_id);
    let catch_up = catch_up_progress(
        state,
        gossip.channel_id,
        &from_id,
        gossip.ttl,
        line_id,
        gossip.timestamp,
        gossip.timestamp,
    );
    // Ahead of the rate charge: our own lines echo back as variants, and a line
    // we already hold says nothing new to us or to the mesh. A catch-up
    // re-serve of a line held from earlier this session lands here too — its
    // id is still in the seen-set — and still carries that neighbor forward.
    // A legacy line only: a v2 frame's envelope id is its own, so holding the
    // line says nothing about this frame, which may be the genuine one behind
    // a frame squatting on its id. Its ingest settles it, and a variant it
    // finds held is not passed on.
    if variant
        && chat_form == ember::channel::ChatForm::Legacy
        && db
            .channel_message_known(&channel_id_hex, &msg_id_hex, &sender_hex, gossip.timestamp)
            .unwrap_or(true)
    {
        if let Some(progress) = catch_up {
            note_catch_up_progress(progress, false);
        }
        return;
    }
    // A stale line is a catch-up re-serve or a replay, not something its
    // author is sending now: it is neither charged to them nor relayed.
    let fresh = ember::channel::gossip_fresh_for_relay(
        gossip.timestamp,
        chrono::Utc::now().timestamp(),
    );
    // Ahead of any DB work, and ahead of the relay below: a member flooding a
    // room must not be forwarded on by us, or the mesh amplifies it. Lines a
    // neighbor sends because we asked are not their author flooding: a reply
    // brings several minutes of one person's lines at once, and refusing the
    // fifth left it out for good, the frontier having moved past it.
    let asked_for = answers_our_catch_up_ask(state, gossip, &from_id);
    let again = gossip_unsaved_before(state, &gossip.msg_id, plain);
    if fresh
        && !asked_for
        && !again
        && !channel_chat_author_ok(
            state,
            gossip.channel_id,
            &sender_pk,
            &line_id,
            0,
            gossip.timestamp,
            chat_form,
        )
    {
        // Release the dedup slot: this was refused for rate, not validity, so a
        // retransmit once the window rolls off has to still be admissible.
        forget_channel_gossip(state, &dedup_key);
        debug!("Ember channel gossip: rate-limited author in {channel_id_hex}");
        return;
    }
    if channel_member_banned(state, db, gossip.channel_id, &sender_pk) {
        // Not kept, but passed: a page of nothing but these would otherwise
        // be asked for again every round, and all that followed never reached.
        note_catch_up_past_banned(state, catch_up);
        return;
    }
    // Whatever its date: an old one is charged to nobody above, and is stored
    // all the same.
    if !asked_for
        && stranger_line_refused(
            state,
            db,
            gossip.channel_id,
            &sender_pk,
            &line_id,
            0,
            gossip.timestamp,
            chat_form,
        )
    {
        forget_channel_gossip(state, &dedup_key);
        debug!("Ember channel gossip: {channel_id_hex} is over its budget for senders not on its roster");
        return;
    }
    // A member already on the roster who is still on the previous epoch keeps
    // talking while the rotation propagates. Anyone else under a retired key is
    // indistinguishable from the member it evicted under a new name.
    if opened == ember::channel::OpenedUnder::Retired
        && !channel_member_on_roster(state, db, gossip.channel_id, &sender_pk)
    {
        // The same line may still arrive under the current key — a catch-up
        // re-serve keeps its id — so it must not be burned as seen.
        forget_channel_gossip(state, &dedup_key);
        debug!(
            "Ember channel gossip: dropped a line in {channel_id_hex} from an unknown author \
             under a retired key"
        );
        return;
    }
    // Tolerant of emoji joiners a sender may keep, so such a line is still
    // stored as signed and can be re-served.
    let Some(cleaned) = crate::security::sanitize_message_text(&text) else {
        return;
    };
    if cleaned.is_empty() || cleaned.len() > ember::channel::CHAT_TEXT_MAX_BYTES {
        return;
    }
    let now = gossip.timestamp;
    let Some(kept) = kept_chat_form(form, cleaned == text) else {
        debug!("Ember channel gossip: v2 chat line in {channel_id_hex} did not survive sanitising");
        return;
    };
    let roster_room = ChatRosterRoom::of(ch);
    let (ttl, received_at) = (gossip.ttl, chrono::Utc::now().timestamp());
    let room_id = gossip.channel_id;
    // Ours, sent from another device: not news to whoever wrote it.
    let own = sender_pk == state.local_ed25519_pubkey;
    // The same derivation `insert_channel_message` stores, so the event and the
    // row agree on what this line answers.
    let reply_to = ember::channel::chat_reply_parent_hex(&cleaned, &msg_id_hex);
    // Awaited, not detached: the dedup verdict, the stored row and the roster
    // write decide what this frame does next, and the next frame for the same
    // line has to see this one's row. What moves is the blocking itself — the
    // three statements now run on the blocking pool rather than pinning the
    // runtime worker that carries the network `select!`.
    let ingest = {
        let db = db.clone();
        let channel_id_hex = channel_id_hex.clone();
        let sender_hex = sender_hex.clone();
        let msg_id_hex = msg_id_hex.clone();
        let cleaned = cleaned.clone();
        let local_hex = hex::encode(state.local_ed25519_pubkey);
        let reply_to = reply_to.clone();
        tokio::task::spawn_blocking(move || {
            // Either we already hold the line, or we held it and were told to
            // forget it. Both mean do not store it again; both still pass it
            // on, because forgetting a line here is a local decision and not a
            // claim about the room. Holding only the id is not holding the
            // line: a row that cannot prove the id is its own gives way to this
            // one inside `insert_channel_message`.
            let stored = match &kept {
                KeptChatForm::Legacy(stored_sig) => {
                    if db
                        .channel_message_known(&channel_id_hex, &msg_id_hex, &sender_hex, now)
                        .unwrap_or(false)
                    {
                        // Held from its v2 twin: the signature is what lets
                        // this device re-serve the line to older builds.
                        use crate::storage::database::ChannelLegacyTwinOutcome;
                        return match db.adopt_channel_line_signature(
                            &channel_id_hex,
                            &msg_id_hex,
                            &sender_hex,
                            now,
                            &cleaned,
                            stored_sig,
                        ) {
                            Ok(ChannelLegacyTwinOutcome::Unpaired) => ChatLineIngest::Unpaired,
                            _ => ChatLineIngest::Known,
                        };
                    }
                    db.insert_channel_message(
                        &channel_id_hex,
                        &sender_hex,
                        "received",
                        &cleaned,
                        &msg_id_hex,
                        now,
                        stored_sig,
                        own,
                    )
                }
                KeptChatForm::V2(frame) => {
                    use crate::storage::database::ChannelV2LineOutcome;
                    match db.ingest_channel_chat_v2_line(
                        &channel_id_hex,
                        &sender_hex,
                        &msg_id_hex,
                        now,
                        &cleaned,
                        frame,
                    ) {
                        Ok(ChannelV2LineOutcome::Created(row_id)) => {
                            if own {
                                let _ = db.mark_channel_line_read(row_id);
                            }
                            Ok(row_id)
                        }
                        Ok(ChannelV2LineOutcome::Paired { id, text_changed }) => {
                            return ChatLineIngest::Paired {
                                row_id: id,
                                text_changed,
                            };
                        }
                        Ok(ChannelV2LineOutcome::Known | ChannelV2LineOutcome::Forgotten) => {
                            return ChatLineIngest::Known;
                        }
                        Ok(ChannelV2LineOutcome::Unpaired) => return ChatLineIngest::Unpaired,
                        Ok(ChannelV2LineOutcome::NotAuthor) => return ChatLineIngest::NotAuthor,
                        Err(e) => Err(e),
                    }
                }
            };
            match stored {
                Ok(row_id) => {
                    let joins_roster = chat_line_admits_author(
                        &db,
                        &channel_id_hex,
                        roster_room,
                        opened,
                        ttl,
                        now,
                        received_at,
                    ) && !super::channel_presence::marks()
                        .lock()
                        // Said before they left, and here after the notice.
                        .left_since(&room_id, &sender_pk, now);
                    ChatLineIngest::Stored {
                        row_id,
                        // A parent that fails to read is a quote drawn as
                        // unavailable, not a line lost.
                        reply: reply_to
                            .as_deref()
                            .and_then(|parent| db.channel_reply_lookup(&channel_id_hex, parent).ok())
                            .unwrap_or_default(),
                        // First line from someone this device did not already
                        // hold: the roster has to grow, and XOR-neighbors may
                        // have changed, so do not wait for the next presence
                        // walk or the friend heartbeat.
                        member: joins_roster.then(|| {
                            db.upsert_channel_member(
                                &channel_id_hex,
                                &sender_hex,
                                "",
                                now,
                                Some(&local_hex),
                            )
                            .ok()
                        }),
                    }
                }
                Err(e) => ChatLineIngest::Failed(e.to_string()),
            }
        })
        .await
        .unwrap_or_else(|e| ChatLineIngest::Failed(e.to_string()))
    };
    // Catch-up has carried that neighbor through this line once it is held
    // here, by this frame or before it — never ahead of storing it.
    if let Some(progress) = catch_up
        .filter(|_| !matches!(ingest, ChatLineIngest::Failed(_) | ChatLineIngest::NotAuthor))
    {
        note_catch_up_progress(progress, matches!(ingest, ChatLineIngest::Stored { .. }));
    }
    let relay = ingest.relays(variant) && !again;
    match ingest {
        ChatLineIngest::Known => {}
        ChatLineIngest::Unpaired => {
            debug!(
                "Ember channel gossip: a chat line in {channel_id_hex} did not pair with the form \
                 held; the first stands"
            );
        }
        ChatLineIngest::NotAuthor => {
            debug!(
                "Ember channel gossip: dropped a v2 chat line in {channel_id_hex} naming another \
                 member's line"
            );
        }
        ChatLineIngest::Paired {
            row_id,
            text_changed,
        } => {
            // The line is on screen already; only its words moved, joiners
            // back in, and the row is no more edited than it was.
            if text_changed {
                let _ = app_handle.emit(
                    "ember:channel-message-edited",
                    serde_json::json!({
                        "channel_id": channel_id_hex,
                        "id": row_id,
                        "msg_id": msg_id_hex,
                        "message": ember::channel::chat_display_text(&cleaned),
                        "edited_at": 0,
                    }),
                );
            }
        }
        ChatLineIngest::Stored {
            row_id,
            reply,
            member,
        } => {
            note_channel_sync_ingest(state, gossip.channel_id, gossip.ttl);
            if let Some(member) = member {
                if member.is_some_and(|write| write != ChannelMemberWrite::Refused) {
                    note_channel_member_heard(state, gossip.channel_id, &sender_pk, now, gossip.timestamp);
                }
                match member {
                    Some(ChannelMemberWrite::Inserted) => {
                        state.rendezvous_last_register = None;
                        let _ = app_handle.emit(
                            "ember:channel-members",
                            serde_json::json!({ "channel_id": channel_id_hex }),
                        );
                    }
                    // Chat carries no nickname, so `Updated` is unreachable
                    // here; both are folded in anyway so a future caller that
                    // does pass one cannot silently stop refreshing the row.
                    Some(ChannelMemberWrite::Touched) => {
                        mark_channel_presence_dirty(state, gossip.channel_id, &sender_pk, now);
                    }
                    Some(ChannelMemberWrite::Updated) => {
                        let _ = app_handle.emit(
                            "ember:channel-members",
                            serde_json::json!({ "channel_id": channel_id_hex }),
                        );
                    }
                    _ => {}
                }
            } else {
                // Public rooms do not INSERT strangers from chat (anti-eclipse),
                // no room does on a seal that is not the author's own under the
                // current key, and a private room whose owner states the
                // key-proven rule does not at all. A line from someone already
                // on the roster still refreshes last_seen so they do not age out
                // while visibly talking. Never later than our own clock: the
                // line's time is the author's, and may run minutes ahead.
                note_channel_member_alive(
                    state,
                    gossip.channel_id,
                    &sender_pk,
                    now.min(chrono::Utc::now().timestamp()),
                    gossip.timestamp,
                );
            }
            let reply_to_me =
                reply_parent_is_ours(reply.parent.as_ref(), &state.local_ed25519_pubkey);
            let _ = app_handle.emit(
                "ember:channel-message",
                serde_json::json!({
                    "id": row_id,
                    "channel_id": channel_id_hex,
                    "sender_pubkey": sender_hex,
                    "direction": "received",
                    "own": own,
                    // The body. The stored copy keeps the signed trailer.
                    "message": ember::channel::chat_display_text(&cleaned),
                    // The author's signed send time (`now` above is
                    // `gossip.timestamp`), not when it reached us: catch-up
                    // serves old lines through this same event, and this is how
                    // the UI tells them from live ones and keeps them quiet.
                    "timestamp": now,
                    // Carried so a line that arrives live can be reacted to
                    // straight away. Reactions name a message by its wire id, and
                    // without this the bubble held no way to be addressed until
                    // the room was next read from disk.
                    "msg_id": msg_id_hex,
                    "reply_to": reply_to,
                    // Someone answering one of our lines, which notifications
                    // treat the way they treat a mention.
                    "reply_to_me": reply_to_me,
                    "reply_parent": reply.parent,
                    "reply_parent_deleted": reply.deleted,
                }),
            );
        }
        ChatLineIngest::Failed(e) => {
            debug!("Ember channel gossip: persist failed for {channel_id_hex}: {e}");
            forget_unsaved_gossip(state, &dedup_key, &gossip.msg_id, plain);
        }
    }
    if let Some(next) = gossip.decremented_ttl().filter(|_| fresh && relay) {
        fanout_channel_gossip_body(socket, state, db, next.encode(), Some(from_id)).await;
    }
}

/// The first wait before a moderator action is sent to the owner again; each
/// further one doubles it, up to [`MOD_RESEND_MAX_WAIT`].
const MOD_RESEND_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
const MOD_RESEND_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(60 * 60);
/// One moderator's actions sent to the owner in one go. Recent ones are charged
/// to that moderator there, [`ember::channel::CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC`]
/// of them, and the rest refused.
const MOD_RESEND_PER_AUTHOR: usize = ember::channel::CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC - 1;
/// Between two goes, long enough that they do not share a second there.
const MOD_RESEND_NEXT: std::time::Duration = std::time::Duration::from_millis(1_200);
/// Before trying again an owner no path reached, and how long to go on: they
/// were just heard, and the way to them may take a moment to form.
const MOD_RESEND_NO_PATH: std::time::Duration = std::time::Duration::from_secs(5);
const MOD_RESEND_FOR: std::time::Duration = std::time::Duration::from_secs(60);

/// When each kept moderator action last went to the owner, and how often, and
/// the rooms whose owner still has some coming.
#[derive(Default)]
struct ModResends {
    sent: HashMap<([u8; 16], [u8; 16]), (u32, std::time::Instant)>,
    unfinished: HashMap<[u8; 16], UnfinishedModResend>,
}

#[derive(Clone, Copy)]
struct UnfinishedModResend {
    owner: [u8; 32],
    next: std::time::Instant,
    until: std::time::Instant,
}

/// How one go at sending a room's kept actions ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModResendGo {
    Done,
    /// More are due than one go may send.
    More,
    /// No path to the owner, or nothing left of this second's allowance.
    Unreached,
}

impl ModResends {
    /// Those of `owed` to send in this go, and whether more are due after it.
    fn this_go(
        &self,
        channel_id: [u8; 16],
        owed: Vec<crate::storage::database::KeptModAction>,
        now: std::time::Instant,
    ) -> (Vec<crate::storage::database::KeptModAction>, bool) {
        let mut by_author: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut more = false;
        let go = owed
            .into_iter()
            .filter(|action| self.due(channel_id, action.msg_id, now))
            .filter(|action| {
                // The moderator's key, which their frame starts with.
                let author = action.plain.get(1..33).unwrap_or_default().to_vec();
                let count = by_author.entry(author).or_insert(0);
                *count += 1;
                let may = *count <= MOD_RESEND_PER_AUTHOR;
                more |= !may;
                may
            })
            .collect();
        (go, more)
    }

    /// Note how a go ended: a room with more to send comes round again.
    fn ended(&mut self, channel_id: [u8; 16], owner: [u8; 32], go: ModResendGo, now: std::time::Instant) {
        let wait = match go {
            ModResendGo::Done => {
                self.unfinished.remove(&channel_id);
                return;
            }
            ModResendGo::More => MOD_RESEND_NEXT,
            ModResendGo::Unreached => MOD_RESEND_NO_PATH,
        };
        let entry = self.unfinished.entry(channel_id).or_insert(UnfinishedModResend {
            owner,
            next: now,
            until: now + MOD_RESEND_FOR,
        });
        entry.owner = owner;
        entry.next = now + wait;
    }

    /// The rooms whose next go is due now, those out of time dropped.
    fn rooms_due(&mut self, now: std::time::Instant) -> Vec<([u8; 16], [u8; 32])> {
        self.unfinished.retain(|_, room| now < room.until);
        self.unfinished
            .iter()
            .filter(|(_, room)| room.next <= now)
            .map(|(id, room)| (*id, room.owner))
            .collect()
    }

    fn due(&self, channel_id: [u8; 16], msg_id: [u8; 16], now: std::time::Instant) -> bool {
        self.sent.get(&(channel_id, msg_id)).is_none_or(|(sent, at)| {
            let wait = MOD_RESEND_WAIT
                .saturating_mul(1 << sent.saturating_sub(1).min(16))
                .min(MOD_RESEND_MAX_WAIT);
            now.saturating_duration_since(*at) >= wait
        })
    }

    fn sent(&mut self, channel_id: [u8; 16], msg_id: [u8; 16], now: std::time::Instant) {
        self.sent
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < MOD_RESEND_MAX_WAIT * 2);
        let (sent, at) = self.sent.entry((channel_id, msg_id)).or_insert((0, now));
        *sent = sent.saturating_add(1);
        *at = now;
    }

    /// The owner of this room is back after being away, so all of it is due.
    fn owner_returned(&mut self, channel_id: [u8; 16]) {
        self.sent.retain(|(room, _), _| *room != channel_id);
        self.unfinished.remove(&channel_id);
    }
}

fn mod_resends() -> &'static parking_lot::Mutex<ModResends> {
    static RESENDS: std::sync::OnceLock<parking_lot::Mutex<ModResends>> = std::sync::OnceLock::new();
    RESENDS.get_or_init(Default::default)
}

/// The room's owner was just heard: send them the moderator actions their
/// snapshot does not yet cover, exactly as their moderators signed them.
///
/// A moderator's ban is flooded once. An owner who was away never heard it,
/// and the snapshot they sign on coming back, a whole state newer than the
/// ban, lifted it for everybody. It is only taken when it gets there before
/// that snapshot is signed, so this goes out on the owner's first beacon, and
/// what one go cannot send follows on the next ticks
/// ([`finish_mod_resends`]). Kept until a snapshot newer than the action is
/// applied here, which carried it or was the owner's word against it.
pub(super) async fn resend_mod_actions_to_owner(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    ch: &crate::storage::database::StoredChannel,
    channel_id: [u8; 16],
    owner: [u8; 32],
    returned: bool,
) {
    if ch.is_owner
        || !ch.in_room_now()
        || !channel_roster_snapshot(state, db, channel_id).is_moderator(&state.local_ed25519_pubkey)
    {
        return;
    }
    if returned {
        mod_resends().lock().owner_returned(channel_id);
    }
    let ended = send_kept_mod_actions(socket, state, db, ch, channel_id, owner).await;
    mod_resends().lock().ended(channel_id, owner, ended, std::time::Instant::now());
}

/// The rooms whose owner still has moderator actions coming, a go each. Run
/// every second; nothing to do in all but a few of them.
pub(super) async fn finish_mod_resends(socket: &UdpSocket, state: &mut NetworkState, db: &Arc<Database>) {
    let due = mod_resends().lock().rooms_due(std::time::Instant::now());
    for (channel_id, owner) in due {
        let ended = match cached_channel_view(state, db, channel_id) {
            Some(view) if view.row.in_room_now() && !view.row.is_owner && !db.chat_locked() => {
                send_kept_mod_actions(socket, state, db, &view.row, channel_id, owner).await
            }
            _ => ModResendGo::Done,
        };
        mod_resends().lock().ended(channel_id, owner, ended, std::time::Instant::now());
    }
}

async fn send_kept_mod_actions(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    ch: &crate::storage::database::StoredChannel,
    channel_id: [u8; 16],
    owner: [u8; 32],
) -> ModResendGo {
    let owed = db.channel_mod_actions_owed(&ch.channel_id).unwrap_or_default();
    let now = std::time::Instant::now();
    let (go, more) = mod_resends().lock().this_go(channel_id, owed, now);
    if go.is_empty() {
        return ModResendGo::Done;
    }
    let Some(key) = channel_content_key(db, ch) else {
        return ModResendGo::Done;
    };
    for action in go {
        // Under its own id and time, which its signature covers.
        let gossip = ember::channel::ChannelGossip::sealed(
            channel_id,
            action.msg_id,
            &key,
            action.signed_at.max(0) as u64,
            &action.plain,
            1,
            action.signed_at,
        );
        if send_channel_gossip_unicast(socket, state, db, channel_id, owner, gossip.encode()).await
            != ChannelUnicast::Sent
        {
            // The rest would meet the same.
            return ModResendGo::Unreached;
        }
        mod_resends().lock().sent(channel_id, action.msg_id, now);
    }
    if more {
        ModResendGo::More
    } else {
        ModResendGo::Done
    }
}

/// What a chat line keeps of the form it arrived in.
enum KeptChatForm {
    /// The legacy signature, hex, or empty when sanitising changed the text.
    Legacy(String),
    /// The v2 frame.
    V2(ember::channel::ChatV2Frame),
}

/// What to keep of a line's form, given whether sanitising left its text
/// `unchanged`; nothing for a v2 frame it changed.
///
/// The signature covers what the author wrote; if sanitising changed it, the
/// two no longer agree, and storing the signature anyway would produce a
/// re-serve that every recipient rejects. A legacy line stays readable here
/// with no signature and simply is not re-served. A v2 frame is dropped, as a
/// revision is: a row made from it would hold neither form's signature and
/// could never take its legacy twin's, which is left to make the row instead.
fn kept_chat_form(form: InboundChatForm, unchanged: bool) -> Option<KeptChatForm> {
    match form {
        InboundChatForm::Legacy(author_sig) => Some(KeptChatForm::Legacy(if unchanged {
            hex::encode(author_sig)
        } else {
            String::new()
        })),
        InboundChatForm::V2(frame) => unchanged.then_some(KeptChatForm::V2(frame)),
    }
}

/// What the blocking half of a chat line's ingest found.
enum ChatLineIngest {
    /// Already held, or held and forgotten: do not store; relay unless a
    /// variant.
    Known,
    /// The author's row under the line's id does not pair with this form:
    /// another time, or other words. Not stored, not relayed.
    Unpaired,
    /// A v2 frame kept beside its author's legacy line; relay.
    Paired { row_id: i64, text_changed: bool },
    /// A v2 frame naming somebody else's line: dropped, not relayed.
    NotAuthor,
    /// `member` is the roster write, when the line was one that may grow it;
    /// its inner `None` is a write that failed.
    Stored {
        row_id: i64,
        reply: crate::storage::database::ChannelReplyLookup,
        member: Option<Option<ChannelMemberWrite>>,
    },
    Failed(String),
}

impl ChatLineIngest {
    /// Whether the frame goes on, when it is fresh and has hops left. A
    /// variant found held is the originator's own echo or a re-seal, and
    /// passing it on would flood it again.
    fn relays(&self, variant: bool) -> bool {
        match self {
            Self::Known => !variant,
            Self::Unpaired | Self::NotAuthor => false,
            Self::Paired { .. } | Self::Stored { .. } | Self::Failed(_) => true,
        }
    }
}

/// Whether a reply's parent was written by this device's identity.
///
/// Compared by key, not by the parent row's `direction`: our own line can come
/// back to us as `received` — restored from a catch-up after this device lost
/// its copy — and is still ours.
fn reply_parent_is_ours(
    parent: Option<&crate::storage::database::ChannelReplyParent>,
    local_pubkey: &[u8; 32],
) -> bool {
    parent.is_some_and(|parent| {
        parent
            .sender_pubkey
            .eq_ignore_ascii_case(&hex::encode(local_pubkey))
    })
}

pub(super) async fn apply_channel_handoff_offer(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    ch: &crate::storage::database::StoredChannel,
    gossip: &ember::channel::ChannelGossip,
    from_id: ember::dht::EmberNodeId,
    _sender_pk: [u8; 32],
    target_pk: [u8; 32],
    version: u64,
) {
    // A lapsed offer is a replay: the owner will not accept a ready for it, and
    // answering would only mint a seed over the one a live offer may need.
    // Nobody passes it on, either.
    let now = chrono::Utc::now().timestamp();
    if !ember::channel::handoff_offer_live_at_target(version, now) {
        debug!("Ember channel handoff: ignored a lapsed offer for {}", ch.channel_id);
        return;
    }
    handoff_offers_seen()
        .lock()
        .note(gossip.channel_id, target_pk, version, now);
    // The offer's signature does not cover the envelope it travels in, so one
    // captured offer can be re-sealed without limit for the hour it stays
    // live. Each copy used to be relayed room-wide and, on the nominee, to
    // re-mint and flood both readies as the nominee's own traffic. Once a
    // minute per offer is plenty for an owner repeating one whose ready was
    // lost, and no use to a replay.
    if !handoff_offer_echo_due(gossip.channel_id, version, now) {
        debug!("Ember channel handoff: offer v{version} for {} already answered", ch.channel_id);
        return;
    }
    // Behind the room's newest key, we are behind the snapshot that announced
    // it too — the one carrying the ban that rotated it. The successor starts
    // from our copy of the ban list, so answering now could carry into it the
    // very member the owner just removed. The epoch fetch catches us up within
    // a minute or so, and the owner may offer again.
    let behind = ch.visibility == ember::channel::CHANNEL_KIND_PRIVATE
        && ch.key_epoch < ch.key_epoch_wanted;
    if behind && target_pk == state.local_ed25519_pubkey {
        debug!(
            "Ember channel handoff: not answering the offer for {} until epoch {} is fetched",
            ch.channel_id, ch.key_epoch_wanted
        );
    }
    if target_pk == state.local_ed25519_pubkey && !behind {
        // Never answer with a successor key that is not on disk: the owner
        // publishes whatever pubkey the ready names, and a seed held only in
        // memory is a room nobody can ever sign for again.
        let ident = match db.load_handoff_pending_row(&ch.channel_id) {
            Ok(Some((_pk, ver, seed))) if ver == version => {
                Some(ember::channel::ChannelIdentity::from_seed(&seed))
            }
            Ok(Some((_pk, ver, _seed))) if ver > version => {
                debug!(
                    "Ember channel handoff: ignored offer v{version} for {} behind held v{ver}",
                    ch.channel_id
                );
                None
            }
            _ => {
                // Ours from the moment the owner commits, so made the way a room
                // we create is, and found again from our identity if we lose it.
                let (ident, _) = mint_owned_room_identity(db, &state.local_ed25519_seed);
                match db.store_handoff_pending_seed(
                    &ch.channel_id,
                    version,
                    &hex::encode(ident.pubkey),
                    &ident.seed(),
                ) {
                    Ok(true) => Some(ident),
                    Ok(false) => None,
                    Err(e) => {
                        debug!(
                            "Ember channel handoff: could not hold the successor seed for {}: {e}",
                            ch.channel_id
                        );
                        None
                    }
                }
            }
        };
        if let (Some(ident), Some(key)) = (ident, channel_content_key(db, ch)) {
            let signing = ember::crypto::signing_key_from_bytes(&state.local_ed25519_seed);
            // Proven first, then the legacy frame owners on older builds read.
            // An owner that reads both commits on whichever lands first; the
            // two name the same key, so the second finds it already held.
            let proven = ember::channel::encode_channel_handoff_ready_proven(
                &signing,
                &ident.signing_key,
                &gossip.channel_id,
                &state.local_ed25519_pubkey,
                version,
            );
            let legacy = ember::channel::encode_channel_handoff_ready(
                &signing,
                &gossip.channel_id,
                &state.local_ed25519_pubkey,
                &ident.pubkey,
                version,
            );
            for plain in [proven, legacy] {
                let reply = ember::channel::ChannelGossip::new_plaintext(
                    gossip.channel_id,
                    &key,
                    version,
                    &plain,
                    ember::channel::CHANNEL_MSG_TTL_DEFAULT,
                );
                remember_originated_gossip(state, &reply);
                fanout_channel_gossip_body(socket, state, db, reply.encode(), None).await;
            }
            let _ = app_handle.emit(
                "ember:channel-handoff",
                serde_json::json!({
                    "channel_id": ch.channel_id,
                    "phase": "ready",
                }),
            );
        }
    }
    if let Some(next) = gossip.decremented_ttl() {
        fanout_channel_gossip_body(socket, state, db, next.encode(), Some(from_id)).await;
    }
}

/// A friend request that crossed a room: take it if it is ours, and pass it
/// on either way.
///
/// Held to the sender's ban and chat rate first, since every member carries
/// it. Taken only from a member the roster holds and has seen here — a public
/// room carries anyone's key, and one that has never shown up in the room has
/// no business asking its members anything. Passed on by the recipient too,
/// under the current key like chat: a member that swallowed the requests
/// addressed to it would be the one member that could be told apart.
async fn apply_room_friend_request(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    gossip: &ember::channel::ChannelGossip,
    from_id: ember::dht::EmberNodeId,
    opened: ember::channel::OpenedUnder,
    sender_pk: [u8; 32],
    tag: [u8; 16],
    dedup_key: [u8; 16],
) {
    let channel_id = gossip.channel_id;
    let now = chrono::Utc::now().timestamp();
    if sender_pk == state.local_ed25519_pubkey
        || !ember::channel::room_friend_request_fresh(gossip.timestamp, now)
        || channel_member_banned(state, db, channel_id, &sender_pk)
    {
        return;
    }
    if opened == ember::channel::OpenedUnder::Retired
        && !channel_member_on_roster(state, db, channel_id, &sender_pk)
    {
        return;
    }
    if !channel_author_gossip_ok(state, channel_id, &sender_pk) {
        forget_channel_gossip(state, &dedup_key);
        return;
    }
    let for_us = ember::channel::room_friend_request_is_for(
        &state.local_ed25519_seed,
        &sender_pk,
        &channel_id,
        &gossip.msg_id,
        &tag,
    );
    // Forwarded before our own copy is looked at, so neither whether we pass
    // it on nor how long we take to shows whether it was ours.
    if opened == ember::channel::OpenedUnder::Current {
        if let Some(next) = gossip.decremented_ttl() {
            fanout_channel_gossip_body(socket, state, db, next.encode(), Some(from_id)).await;
        }
    }
    if for_us {
        let sender_hex = hex::encode(sender_pk);
        let seen_here = db
            .list_channel_members(&hex::encode(channel_id))
            .ok()
            .and_then(|members| {
                members
                    .into_iter()
                    .find(|m| m.member_pubkey.eq_ignore_ascii_case(&sender_hex))
            })
            .filter(|m| !m.banned && m.last_seen > 0);
        match seen_here {
            Some(member) => {
                note_channel_member_alive(state, channel_id, &sender_pk, now, gossip.timestamp);
                process_room_friend_request(
                    db,
                    app_handle,
                    sender_pk,
                    &member.nickname,
                    channel_id,
                    gossip.timestamp,
                )
                .await;
            }
            None => debug!(
                "Ember channel gossip: ignored a friend request in {} from a key this room's \
                 roster has not seen",
                hex::encode(channel_id)
            ),
        }
    }
}

/// Live ownership offers seen flooding each room, for deciding which readies
/// to relay. Held beside the event loop's state rather than in it because only
/// the handoff handlers read it.
/// Frames proven genuine here, keyed by envelope id and plaintext together.
///
/// A ban, handoff, edit, reaction or beacon travels under a random id its own
/// signature does not cover, and the id is in the clear. Deduplication runs on
/// that id before anything is authenticated, so whoever saw a frame go past
/// could send anything decryptable under its id first — junk, or a valid frame
/// of their own — and every node that copy reached would drop the real one as
/// a variant. A variant is therefore let through unless this exact plaintext
/// already proved itself under the id: a re-sealed replay of the same frame
/// is still refused, a different genuine frame is not.
const PROVEN_GOSSIP_CAP: usize = 8192;

fn proven_gossip() -> &'static parking_lot::Mutex<(HashSet<[u8; 16]>, std::collections::VecDeque<[u8; 16]>)> {
    static PROVEN: std::sync::OnceLock<
        parking_lot::Mutex<(HashSet<[u8; 16]>, std::collections::VecDeque<[u8; 16]>)>,
    > = std::sync::OnceLock::new();
    PROVEN.get_or_init(Default::default)
}

fn proven_gossip_key(msg_id: &[u8; 16], plain: &[u8]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ember-channel-proven-gossip\0");
    hasher.update(msg_id);
    hasher.update(plain);
    let mut key = [0u8; 16];
    key.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    key
}

/// Whether this plaintext already proved genuine under `msg_id` here.
fn gossip_plain_proven(msg_id: &[u8; 16], plain: &[u8]) -> bool {
    proven_gossip().lock().0.contains(&proven_gossip_key(msg_id, plain))
}

/// Record a frame that proved genuine: its signature checked out under the
/// member it names. Called by every branch that gets that far.
fn note_gossip_proven(msg_id: &[u8; 16], plain: &[u8]) {
    let key = proven_gossip_key(msg_id, plain);
    let mut guard = proven_gossip().lock();
    let (keys, order) = &mut *guard;
    if !keys.insert(key) {
        return;
    }
    order.push_back(key);
    while order.len() > PROVEN_GOSSIP_CAP {
        if let Some(old) = order.pop_front() {
            keys.remove(&old);
        }
    }
}

/// What a frame that could not be saved is remembered under, apart from the
/// ids it was let go under.
fn unsaved_gossip_key(msg_id: &[u8; 16], plain: &[u8]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ember-channel-unsaved-gossip\0");
    hasher.update(msg_id);
    hasher.update(plain);
    let mut key = [0u8; 16];
    key.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    key
}

/// Whether a copy of this frame came before and could not be saved. It was
/// charged to its author and passed on then, and is neither again: every
/// neighbour sends one, and a full disk would have spent the author's rate on
/// each.
fn gossip_unsaved_before(state: &NetworkState, msg_id: &[u8; 16], plain: &[u8]) -> bool {
    state.channel_gossip_seen.contains_key(&unsaved_gossip_key(msg_id, plain))
}

/// Let a frame in again whose contents could not be saved: a full disk or a
/// busy database passes, and left as seen, no copy of it was taken until
/// Ember restarted.
fn forget_unsaved_gossip(state: &mut NetworkState, dedup_key: &[u8; 16], msg_id: &[u8; 16], plain: &[u8]) {
    let _ = remember_channel_gossip(state, unsaved_gossip_key(msg_id, plain));
    forget_channel_gossip(state, dedup_key);
    let key = proven_gossip_key(msg_id, plain);
    let mut guard = proven_gossip().lock();
    let (keys, order) = &mut *guard;
    if keys.remove(&key) {
        order.retain(|held| *held != key);
    }
}

/// Catch-up requests one room may have answered by this node per minute, from
/// all askers together. Honest catch-up is one request per member every few
/// minutes, so this is only reached by a burst of rejoins or by a flood.
const CHANNEL_HISTORY_REPLIES_PER_ROOM_PER_MIN: usize = 12;

fn channel_history_replies_ok(channel_id: [u8; 16]) -> bool {
    static REPLIES: std::sync::OnceLock<
        parking_lot::Mutex<HashMap<[u8; 16], std::collections::VecDeque<std::time::Instant>>>,
    > = std::sync::OnceLock::new();
    let mut replies = REPLIES.get_or_init(Default::default).lock();
    let now = std::time::Instant::now();
    // Only rooms this device is in get this far, so the map is as small as the
    // room list; the sweep just stops it keeping rooms long since quiet.
    replies.retain(|_, times| {
        times
            .back()
            .is_some_and(|last| now.saturating_duration_since(*last) < std::time::Duration::from_secs(120))
    });
    ember::channel::rate_window_allow(
        replies.entry(channel_id).or_default(),
        now,
        std::time::Duration::from_secs(60),
        CHANNEL_HISTORY_REPLIES_PER_ROOM_PER_MIN,
    )
}

/// Reaction entries one room may have applied by this node per second, from
/// every member together. A busy room's honest reactions are a few a second;
/// each entry is a database write, so this is what keeps a flood of minted
/// identities from stalling the network loop.
const CHANNEL_REACTION_ENTRIES_PER_ROOM_PER_SEC: usize = 64;

/// Whether `count` more reaction entries fit this second's budget for
/// `channel_id`; charges them if so.
fn channel_reaction_entries_ok(channel_id: [u8; 16], count: usize) -> bool {
    static SPENT: std::sync::OnceLock<parking_lot::Mutex<HashMap<[u8; 16], (std::time::Instant, usize)>>> =
        std::sync::OnceLock::new();
    let mut spent = SPENT.get_or_init(Default::default).lock();
    let now = std::time::Instant::now();
    let second = std::time::Duration::from_secs(1);
    // Only rooms this device is in get this far, so this is as small as the
    // room list; the sweep drops rooms gone quiet.
    spent.retain(|_, (start, _)| now.saturating_duration_since(*start) < second * 60);
    let (start, used) = spent.entry(channel_id).or_insert((now, 0));
    if now.saturating_duration_since(*start) >= second {
        *start = now;
        *used = 0;
    }
    if *used + count > CHANNEL_REACTION_ENTRIES_PER_ROOM_PER_SEC {
        return false;
    }
    *used += count;
    true
}

/// Reaction entries one catch-up ask may bring in outside the room's budget:
/// the most a whole reply can carry.
const CATCH_UP_REACTION_ENTRIES_PER_ASK: usize =
    ember::channel::CHANNEL_HISTORY_SYNC_FRAME_MAX * ember::channel::CHANNEL_REACTION_MAX_PER_FRAME;

/// Whether `count` more entries fit what the ask sent to `peer` at `asked_at`
/// may bring in; charges them if so.
fn catch_up_reaction_entries_ok(
    channel_id: [u8; 16],
    peer: [u8; 32],
    asked_at: std::time::Instant,
    count: usize,
) -> bool {
    static SPENT: std::sync::OnceLock<parking_lot::Mutex<SpentPerAsk>> = std::sync::OnceLock::new();
    let mut spent = SPENT.get_or_init(Default::default).lock();
    charge_catch_up_ask(&mut spent, (channel_id, peer), asked_at, count, CATCH_UP_REACTION_ENTRIES_PER_ASK)
}

/// Whether one more chat line or revision fits what the ask sent to `peer` at
/// `asked_at` may bring in without its author being charged for it: as many
/// frames as a reply has. Charges it if so.
fn catch_up_line_ok(channel_id: [u8; 16], peer: [u8; 32], asked_at: std::time::Instant) -> bool {
    static SPENT: std::sync::OnceLock<parking_lot::Mutex<SpentPerAsk>> = std::sync::OnceLock::new();
    let mut spent = SPENT.get_or_init(Default::default).lock();
    charge_catch_up_ask(
        &mut spent,
        (channel_id, peer),
        asked_at,
        1,
        ember::channel::CHANNEL_HISTORY_SYNC_FRAME_MAX,
    )
}

/// What each catch-up ask, by room and neighbor, has brought in so far.
type SpentPerAsk = HashMap<([u8; 16], [u8; 32]), (std::time::Instant, usize)>;

fn charge_catch_up_ask(
    spent: &mut SpentPerAsk,
    ask: ([u8; 16], [u8; 32]),
    asked_at: std::time::Instant,
    count: usize,
    cap: usize,
) -> bool {
    let now = std::time::Instant::now();
    // Past the reply window nothing is taken for a reply, so nothing is charged.
    spent.retain(|_, (asked, _)| now.saturating_duration_since(*asked) < CATCH_UP_REPLY_WINDOW);
    let (asked, used) = spent.entry(ask).or_insert((asked_at, 0));
    if *asked != asked_at {
        *asked = asked_at;
        *used = 0;
    }
    if *used + count > cap {
        return false;
    }
    *used += count;
    true
}

/// Least time between two copies of one offer that this node acts on.
const HANDOFF_OFFER_ECHO_SECS: i64 = 60;
/// Offers tracked at once; past it the one acted on longest ago goes.
const HANDOFF_OFFER_ECHO_CAP: usize = 256;

/// Whether a copy of the offer for `version` in `channel_id` should be acted
/// on now: the first, or the first a minute after the last. Records it if so.
fn handoff_offer_echo_due(channel_id: [u8; 16], version: u64, now: i64) -> bool {
    static ECHOES: std::sync::OnceLock<parking_lot::Mutex<HashMap<([u8; 16], u64), i64>>> =
        std::sync::OnceLock::new();
    let mut echoes = ECHOES.get_or_init(Default::default).lock();
    let key = (channel_id, version);
    if let Some(last) = echoes.get(&key) {
        if now.saturating_sub(*last) < HANDOFF_OFFER_ECHO_SECS {
            return false;
        }
    } else if echoes.len() >= HANDOFF_OFFER_ECHO_CAP {
        echoes.retain(|_, last| now.saturating_sub(*last) < ember::channel::HANDOFF_PENDING_TTL_SECS);
        if echoes.len() >= HANDOFF_OFFER_ECHO_CAP {
            if let Some(oldest) = echoes.iter().min_by_key(|(_, last)| **last).map(|(k, _)| *k) {
                echoes.remove(&oldest);
            }
        }
    }
    echoes.insert(key, now);
    true
}

fn handoff_offers_seen() -> &'static parking_lot::Mutex<ember::channel::HandoffOffersSeen> {
    static SEEN: std::sync::OnceLock<parking_lot::Mutex<ember::channel::HandoffOffersSeen>> =
        std::sync::OnceLock::new();
    SEEN.get_or_init(Default::default)
}

pub(super) async fn apply_channel_handoff_ready(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    ch: &crate::storage::database::StoredChannel,
    gossip: &ember::channel::ChannelGossip,
    from_id: ember::dht::EmberNodeId,
    opened: ember::channel::OpenedUnder,
    sender_pk: [u8; 32],
    successor_pk: [u8; 32],
    version: u64,
    proven: bool,
    dedup_key: [u8; 16],
) {
    let mut offer_known = handoff_offers_seen()
        .lock()
        .names(&gossip.channel_id, &sender_pk, version);
    if ch.is_owner {
        if let Ok(Some((pending, pending_ver))) = db.channel_pending_handoff(&ch.channel_id) {
            let sender_hex = hex::encode(sender_pk);
            let answers_ours = pending.eq_ignore_ascii_case(&sender_hex) && pending_ver == version;
            offer_known |= answers_ours;
            // The pending mark only gates offering to somebody else, so it can
            // outlive both the offer's window and the target's standing in the
            // room. Completing on either would hand the room to someone the
            // owner no longer meant it for.
            //
            // A ready sealed under a key we have since rotated past comes from
            // a nominee who had not seen the snapshot announcing it, nor the
            // ban in it, and the successor inherits their ban list. And the key
            // a ready names has to be one a room could have: a real point, and
            // not this room's own. A proven ready has also shown the nominee
            // holds it; a legacy one, which nominees on older builds send
            // alone, cannot.
            let acceptable = answers_ours
                && ember::channel::handoff_offer_live(version, chrono::Utc::now().timestamp())
                && !db
                    .channel_member_is_banned(&ch.channel_id, &sender_hex)
                    .unwrap_or(true)
                && !(ch.visibility == ember::channel::CHANNEL_KIND_PRIVATE
                    && opened == ember::channel::OpenedUnder::Retired)
                && ember::channel::handoff_successor_fits(&gossip.channel_id, &successor_pk);
            if answers_ours && !acceptable {
                debug!(
                    "Ember channel handoff: not committing {} to the ready for v{version} \
                     (lapsed, banned, behind the room's key, or an unfit successor; proven: {proven})",
                    ch.channel_id
                );
            }
            if acceptable {
                // Committed before anything is published: from the first
                // publish on, the record may be stored without our hearing so,
                // and a second handoff beside it would split the room.
                let now = chrono::Utc::now().timestamp();
                match db.commit_channel_handoff(
                    &ch.channel_id,
                    &sender_hex,
                    version,
                    &hex::encode(successor_pk),
                    now,
                ) {
                    Ok(ChannelHandoffCommitOutcome::Committed(commit)) => {
                        publish_committed_channel_handoff(
                            socket,
                            state,
                            db,
                            app_handle,
                            ch,
                            gossip.channel_id,
                            &commit,
                        )
                        .await;
                    }
                    Ok(ChannelHandoffCommitOutcome::Held(commit)) => {
                        if commit.confirmed {
                            spawn_owned_channel_handoff_completion(
                                state,
                                db,
                                app_handle.clone(),
                                gossip.channel_id,
                            );
                        } else if !channel_handoff_publish_in_flight(state, gossip.channel_id) {
                            // The nominee answering again re-drives a publish
                            // that ran out of attempts.
                            let _ = db.restart_channel_handoff_commit(&ch.channel_id, now);
                            publish_committed_channel_handoff(
                                socket,
                                state,
                                db,
                                app_handle,
                                ch,
                                gossip.channel_id,
                                &commit,
                            )
                            .await;
                        }
                    }
                    Ok(ChannelHandoffCommitOutcome::Conflict) => {
                        debug!(
                            "Ember channel handoff: ignored a ready for v{version} of {}; \
                             committed to another",
                            ch.channel_id
                        );
                    }
                    Ok(ChannelHandoffCommitOutcome::NotPending) => {}
                    Ok(ChannelHandoffCommitOutcome::Unfit) => {
                        debug!(
                            "Ember channel handoff: refused v{version} of {}: the successor it \
                             names is a room this device already holds",
                            ch.channel_id
                        );
                    }
                    Err(e) => {
                        debug!(
                            "Ember channel handoff: could not commit {} to its successor: {e}",
                            ch.channel_id
                        );
                    }
                }
            }
        }
    }
    let Some(next) = gossip.decremented_ttl() else {
        return;
    };
    let relay = ember::channel::handoff_ready_may_relay(
        channel_member_banned(state, db, gossip.channel_id, &sender_pk),
        offer_known,
        version,
        chrono::Utc::now().timestamp(),
    );
    // Rate last, so a ready that is not ours to carry spends nothing of the
    // nominee's budget.
    if !(relay && channel_author_gossip_ok(state, gossip.channel_id, &sender_pk)) {
        // Released unless it is the ready itself that is refused: the offer it
        // answers may be a flood behind it, or have crossed this node before a
        // restart, and a copy arriving once we have seen it must still pass.
        if !offer_known || relay {
            forget_channel_gossip(state, &dedup_key);
        }
        debug!(
            "Ember channel handoff: not relaying a ready in {} (banned sender, unknown or \
             lapsed offer, or over its rate)",
            ch.channel_id
        );
        return;
    }
    fanout_channel_gossip_body(socket, state, db, next.encode(), Some(from_id)).await;
}

/// Whether a publish of this room's handoff record is still out.
pub(super) fn channel_handoff_publish_in_flight(state: &mut NetworkState, channel_id: [u8; 16]) -> bool {
    let Some(publish_id) = state
        .channel_handoff_publishes
        .get(&channel_id)
        .and_then(|(publish_id, _)| *publish_id)
    else {
        return false;
    };
    state.ember_publish.get_mut(publish_id).is_some()
}

/// Publish the handoff record a room we own is committed to.
///
/// Ownership is given up only once some node is known to hold the record:
/// applying the handoff drops our seed, and a record stored nowhere tells
/// nobody the room moved, which would leave it with no owner at all. Until
/// then [`maybe_drive_channel_handoffs`] keeps republishing on its own
/// schedule.
pub(super) async fn publish_committed_channel_handoff(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    ch: &crate::storage::database::StoredChannel,
    channel_id: [u8; 16],
    commit: &crate::storage::database::ChannelHandoffCommit,
) {
    let now = chrono::Utc::now().timestamp();
    // Stamped before anything can fail, so a publish that cannot even start
    // still waits out the schedule rather than being retried every tick.
    state.channel_handoff_publishes.insert(channel_id, (None, now));
    let Ok(Some(seed)) = db.load_channel_owner_seed(&ch.channel_id) else {
        return;
    };
    let Some(successor_pk) = hex::decode(&commit.successor_pubkey)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
    else {
        return;
    };
    let ident = ember::channel::ChannelIdentity::from_seed(&seed);
    let record = ember::dht::publish::SignedRecord::channel_handoff(
        commit.version,
        successor_pk,
        channel_id,
        ident.pubkey,
        ch.visibility == ember::channel::CHANNEL_KIND_PRIVATE,
        &ident.signing_key,
    );
    let Some(publish_id) = start_own_channel_publish(state, record) else {
        debug!(
            "Ember channel handoff: could not start publishing {}; still its owner",
            ch.channel_id
        );
        return;
    };
    state
        .channel_handoff_publishes
        .insert(channel_id, (Some(publish_id), now));
    let (tx, rx) = oneshot::channel();
    state.ember_dht_pending_publishes.insert(publish_id, tx);
    let finish_db = db.clone();
    let finish_app = app_handle.clone();
    let registry_url = (!state.rendezvous_url.is_empty()).then(|| state.rendezvous_url.clone());
    let completing = state.channel_handoff_completing.clone();
    let channel_hex = ch.channel_id.clone();
    let version = commit.version;
    let successor_hex = commit.successor_pubkey.clone();
    tokio::spawn(async move {
        // A dropped sender is a publish that went away without a verdict,
        // which is not evidence it landed either.
        if !rx.await.is_ok_and(|result| result.stored_on > 0) {
            tracing::debug!(
                channel_id = %channel_hex,
                "handoff record stored on nobody yet; keeping ownership"
            );
            return;
        }
        let confirm_db = finish_db.clone();
        let confirmed = tokio::task::spawn_blocking(move || {
            confirm_db.confirm_channel_handoff(
                &channel_hex,
                version,
                &successor_hex,
                chrono::Utc::now().timestamp(),
                false,
            )
        })
        .await
        .is_ok_and(|result| result.unwrap_or(false));
        if confirmed {
            complete_owned_channel_handoff(finish_db, finish_app, registry_url, completing, channel_id)
                .await;
        }
    });
    drive_ember_publish(socket, state, publish_id).await;
}

pub(super) fn spawn_owned_channel_handoff_completion(
    state: &NetworkState,
    db: &Arc<Database>,
    app_handle: crate::host::AppHandle,
    channel_id: [u8; 16],
) {
    let registry_url = (!state.rendezvous_url.is_empty()).then(|| state.rendezvous_url.clone());
    tokio::spawn(complete_owned_channel_handoff(
        db.clone(),
        app_handle,
        registry_url,
        state.channel_handoff_completing.clone(),
        channel_id,
    ));
}

/// Finish a handoff whose record is known to be stored: hand the registry name
/// over, then give the room up.
///
/// In that order, and from whichever path learned of the record first — the
/// publish's own acknowledgement or our handoff fetch finding it. The name can
/// only be signed over with the seed the apply deletes, so doing it after, or
/// letting a path that knows nothing of the name apply first, cost the room its
/// name for good. With the seed still on disk until the apply, a crash between
/// the two only means the next pass signs the name over again, which the
/// registry answers the same way.
async fn complete_owned_channel_handoff(
    db: Arc<Database>,
    app_handle: crate::host::AppHandle,
    registry_url: Option<String>,
    completing: Arc<std::sync::Mutex<HashSet<[u8; 16]>>>,
    channel_id: [u8; 16],
) {
    struct Completing(Arc<std::sync::Mutex<HashSet<[u8; 16]>>>, [u8; 16]);
    impl Drop for Completing {
        fn drop(&mut self) {
            if let Ok(mut set) = self.0.lock() {
                set.remove(&self.1);
            }
        }
    }
    {
        let Ok(mut set) = completing.lock() else {
            return;
        };
        if !set.insert(channel_id) {
            return;
        }
    }
    let _completing = Completing(completing.clone(), channel_id);
    let channel_hex = hex::encode(channel_id);
    let prepare_db = db.clone();
    let prepare_hex = channel_hex.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        let commit = prepare_db
            .completable_channel_handoff_commit(&prepare_hex)
            .ok()
            .flatten()?;
        prepare_db
            .get_channel_lite(&prepare_hex)
            .ok()
            .flatten()
            .filter(|row| row.is_owner && !row.deleted && row.successor_id.is_empty())?;
        let seed = prepare_db.load_channel_owner_seed(&prepare_hex).ok().flatten()?;
        Some((commit, seed))
    })
    .await
    .ok()
    .flatten();
    let Some((commit, seed)) = prepared else {
        return;
    };
    let Some(successor_pk) = hex::decode(&commit.successor_pubkey)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
    else {
        return;
    };
    let successor_id = ember::channel::channel_id_from_pubkey(&successor_pk);
    if let Some(url) = registry_url {
        let old_pk = ember::channel::ChannelIdentity::from_seed(&seed).pubkey;
        hand_over_channel_name(&url, channel_id, successor_id, successor_pk, old_pk, seed).await;
    }
    let apply_db = db.clone();
    let apply_hex = channel_hex.clone();
    let applied = match tokio::task::spawn_blocking(move || {
        apply_db.apply_owned_channel_handoff(&apply_hex)
    })
    .await
    {
        Ok(Ok(applied)) => applied,
        Ok(Err(error)) => {
            tracing::warn!(
                channel_id = %channel_hex,
                %error,
                "could not apply a handoff whose record is published"
            );
            false
        }
        Err(_) => false,
    };
    if applied {
        let _ = app_handle.emit(
            "ember:channel-handoff",
            serde_json::json!({
                "channel_id": channel_hex,
                "successor_id": hex::encode(successor_id),
                "phase": "published",
            }),
        );
    }
}

/// Keep every committed handoff moving: finish the confirmed ones, republish
/// the rest on [`ember::channel::handoff_republish_due`]'s schedule, and tell
/// the owner once when one has run out of attempts.
pub(super) async fn maybe_drive_channel_handoffs(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
) {
    let Ok(commits) = db.list_channel_handoff_commits() else {
        return;
    };
    if commits.is_empty() {
        state.channel_handoff_publishes.clear();
        state.channel_handoff_failure_noted.clear();
        state.channel_handoff_absent_at.clear();
        return;
    }
    let now = chrono::Utc::now().timestamp();
    let app_handle = state.channel_delivery_sink.1.clone();
    let mut live: HashSet<[u8; 16]> = HashSet::new();
    for (channel_hex, commit) in commits {
        let Some(channel_id) = hex::decode(&channel_hex)
            .ok()
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
        else {
            continue;
        };
        let Ok(Some(ch)) = db.get_channel_lite(&channel_hex) else {
            let _ = db.drop_channel_handoff_commit(&channel_hex);
            continue;
        };
        if !ch.is_owner || ch.deleted || !ch.successor_id.is_empty() {
            let _ = db.drop_channel_handoff_commit(&channel_hex);
            continue;
        }
        live.insert(channel_id);
        if commit.confirmed {
            spawn_owned_channel_handoff_completion(state, db, app_handle.clone(), channel_id);
            continue;
        }
        if channel_handoff_publish_in_flight(state, channel_id) {
            continue;
        }
        let last = state
            .channel_handoff_publishes
            .get(&channel_id)
            .map(|(_, at)| *at)
            .unwrap_or(0);
        // Banned since we committed — by a moderator's gossip, or by us while
        // following their claim. Nothing more goes out for them, and once a
        // fetch begun well after the last publish finds nothing of ours, the
        // commitment goes too. A record that did land after all is found and
        // adopted like any other, since the members follow it either way.
        if !commit.nominee.is_empty()
            && db
                .channel_member_is_banned(&channel_hex, &commit.nominee)
                .unwrap_or(false)
        {
            let unstored = state
                .channel_handoff_absent_at
                .get(&channel_id)
                .is_some_and(|at| *at >= last.saturating_add(ember::channel::HANDOFF_REPUBLISH_SECS));
            if unstored
                && db
                    .drop_banned_channel_handoff_commit(&channel_hex, &commit, now)
                    .unwrap_or(false)
            {
                live.remove(&channel_id);
                let _ = app_handle.emit(
                    "ember:channel-handoff",
                    serde_json::json!({
                        "channel_id": channel_hex,
                        "phase": "withdrawn",
                    }),
                );
            }
            continue;
        }
        // Following our nominee's claim: there is no offer to lapse, and
        // nothing to give up on, since the members are already leaving.
        if commit.claimed || commit.nominee.is_empty() {
            if ember::channel::schedule_due(last, now, ember::channel::HANDOFF_CLAIMED_REPUBLISH_SECS) {
                publish_committed_channel_handoff(
                    socket,
                    state,
                    db,
                    &app_handle,
                    &ch,
                    channel_id,
                    &commit,
                )
                .await;
            }
            continue;
        }
        match ember::channel::handoff_republish_due(commit.version, commit.committed_at, last, now) {
            ember::channel::HandoffRepublish::Publish => {
                state.channel_handoff_failure_noted.remove(&channel_id);
                publish_committed_channel_handoff(
                    socket,
                    state,
                    db,
                    &app_handle,
                    &ch,
                    channel_id,
                    &commit,
                )
                .await;
            }
            ember::channel::HandoffRepublish::Wait => {
                state.channel_handoff_failure_noted.remove(&channel_id);
            }
            ember::channel::HandoffRepublish::GiveUp => {
                if state.channel_handoff_failure_noted.insert(channel_id) {
                    let _ = app_handle.emit(
                        "ember:channel-handoff",
                        serde_json::json!({
                            "channel_id": channel_hex,
                            "phase": "failed",
                        }),
                    );
                }
            }
        }
    }
    state.channel_handoff_publishes.retain(|id, _| live.contains(id));
    state.channel_handoff_failure_noted.retain(|id| live.contains(id));
    state.channel_handoff_absent_at.retain(|id, _| live.contains(id));
}

/// Republish the records of moves this device signed, for the members who were
/// away when they happened.
///
/// Each is signed afresh, because a storer dates a record's life from its
/// signed creation time and storers on older builds keep this kind only a day.
/// The old room's seed, set aside when the handoff was applied, signs nothing
/// else; a claim is signed with our user key, as it was the first time.
pub(super) async fn maybe_republish_retired_channel_handoffs(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
) {
    static CHECKED_AT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    let now = chrono::Utc::now().timestamp();
    let checked_at = CHECKED_AT.load(std::sync::atomic::Ordering::Relaxed);
    if !ember::channel::schedule_due(checked_at, now, ember::channel::HANDOFF_FETCH_SECS) {
        return;
    }
    CHECKED_AT.store(now, std::sync::atomic::Ordering::Relaxed);
    let Ok(retired) = db.retired_channel_handoffs(now) else {
        return;
    };
    for row in retired {
        if !ember::channel::schedule_due(
            row.published_at,
            now,
            ember::channel::HANDOFF_RETIRED_REPUBLISH_SECS,
        ) {
            continue;
        }
        let channel_id = hex::decode(&row.channel_id)
            .ok()
            .and_then(|b| <[u8; 16]>::try_from(b).ok());
        let channel_pk = hex::decode(&row.channel_pubkey)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        let successor_pk = hex::decode(&row.successor_pubkey)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        let (Some(channel_id), Some(channel_pk), Some(successor_pk)) =
            (channel_id, channel_pk, successor_pk)
        else {
            continue;
        };
        let record = match row.owner_seed {
            Some(seed) => {
                let ident = ember::channel::ChannelIdentity::from_seed(&seed);
                if ident.channel_id != channel_id {
                    continue;
                }
                ember::dht::publish::SignedRecord::channel_handoff(
                    row.version,
                    successor_pk,
                    channel_id,
                    ident.pubkey,
                    row.private,
                    &ident.signing_key,
                )
            }
            None => ember::dht::publish::SignedRecord::channel_succession_claim(
                channel_id,
                channel_pk,
                &successor_pk,
                i64::try_from(row.version).unwrap_or(i64::MAX),
                row.private,
                &ember::crypto::signing_key_from_bytes(&state.local_ed25519_seed),
            ),
        };
        let Some(publish_id) = start_own_channel_publish(state, record) else {
            continue;
        };
        drive_ember_publish(socket, state, publish_id).await;
        let _ = db.note_retired_channel_handoff_published(&row.channel_id, now);
    }
}

/// Move the room's registry name to the successor, signing with the old seed.
///
/// The successor's key has never held our name, and the new owner cannot sign
/// for one that is still ours, so this is the name's only way across.
///
/// Being the only chance, a blip does not get to cost the room its name for a
/// year: retry while the registry is merely unreachable, and give up at once on
/// a refusal, which retrying cannot change.
async fn hand_over_channel_name(
    url: &str,
    old_id: [u8; 16],
    successor_id: [u8; 16],
    successor_pk: [u8; 32],
    old_pk: [u8; 32],
    old_seed: [u8; 32],
) {
    for backoff_secs in [0u64, 3, 12, 45] {
        if backoff_secs > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
        }
        match crate::network::rendezvous::handover_channel_name(
            url,
            &old_id,
            &successor_id,
            &successor_pk,
            &old_pk,
            &old_seed,
        )
        .await
        {
            Ok(()) => return,
            Err(error @ crate::network::rendezvous::ChannelRegistryError::Unavailable) => {
                tracing::debug!(?error, "name handover to the successor did not land; retrying");
            }
            Err(error) => {
                tracing::debug!(?error, "the registry refused to hand the channel name over");
                return;
            }
        }
    }
}

pub(super) async fn send_channel_gossip_unicast(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    channel_id: [u8; 16],
    peer: [u8; 32],
    body: Vec<u8>,
) -> ChannelUnicast {
    send_channel_unicast_on(socket, state, db, channel_id, peer, body, UnicastAllowance::Shared).await
}

/// Which allowance a unicast is charged to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UnicastAllowance {
    /// The relay allowance every room's chat runs on.
    Shared,
    /// Frames answering a catch-up request. Their own, so one reply cannot
    /// spend a second of relaying for every room this node is in, and sized
    /// to a whole reply so the reactions that ride behind its lines go too.
    CatchUp,
}

/// Catch-up reply frames this node sends per second, all rooms together.
const CHANNEL_CATCH_UP_OUT_PER_SEC: usize = ember::channel::CHANNEL_HISTORY_SYNC_FRAME_MAX;

fn channel_unicast_allowed(state: &mut NetworkState, allowance: UnicastAllowance) -> bool {
    match allowance {
        UnicastAllowance::Shared => channel_gossip_rate_ok(state, false),
        UnicastAllowance::CatchUp => {
            static SENT: std::sync::OnceLock<parking_lot::Mutex<std::collections::VecDeque<std::time::Instant>>> =
                std::sync::OnceLock::new();
            ember::channel::rate_window_allow(
                &mut SENT.get_or_init(Default::default).lock(),
                std::time::Instant::now(),
                std::time::Duration::from_secs(1),
                CHANNEL_CATCH_UP_OUT_PER_SEC,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_channel_unicast_on(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    channel_id: [u8; 16],
    peer: [u8; 32],
    body: Vec<u8>,
    allowance: UnicastAllowance,
) -> ChannelUnicast {
    // History catch-up, in both directions: automated mesh traffic rather than
    // anything the user typed, and it retries on its own timer, so it belongs
    // on the shared allowance and not the one reserved for a line that gets no
    // second attempt.
    //
    // Charged once, and only when some rung has a live path to try: this is
    // the allowance relaying the room's chat runs on, and a catch-up aimed at
    // an unreachable neighbor must not spend it on frames that never leave
    // this machine.
    let mut charged = false;
    // Same ladder as `send_xfer_frame`: a routing-table hit (including the
    // unverified replacement cache) is not a live path. History catch-up used
    // to return here after `get_contact`, which skipped overlay and the
    // WebSocket relay for every peer we merely had a lead for.
    let node_id = ember::dht::EmberNodeId(ember::channel::channel_id_from_pubkey(&peer));
    if let Some(contact) = state.ember_dht.routing().get_contact(&node_id).cloned() {
        if ember_has_live_session(state, &contact) {
            if !channel_unicast_allowed(state, allowance) {
                return ChannelUnicast::RateLimited;
            }
            charged = true;
            let (_rid, frame) = state.ember_dht.build_channel_msg(body.clone());
            if send_ember_dht_frame_established(socket, state, &contact, &frame).await {
                // Through a tunnel as well, as in the fanout: they may refuse
                // what comes from our address.
                if let Some((_, tx)) = state.channel_relay_outboxes.get(&peer) {
                    if tx.try_send(body.clone()).is_ok() {
                        state.ember_dht_overhead.record_upload(body.len() as u64);
                    }
                }
                return ChannelUnicast::Sent;
            }
        }
    }
    if state.channel_relay_outboxes.contains_key(&peer) {
        if !charged && !channel_unicast_allowed(state, allowance) {
            return ChannelUnicast::RateLimited;
        }
        charged = true;
        if let Some((_, tx)) = state.channel_relay_outboxes.get(&peer) {
            if tx.try_send(body.clone()).is_ok() {
                state.ember_dht_overhead.record_upload(body.len() as u64);
                return ChannelUnicast::Sent;
            }
        }
    }
    // Member hops only. The non-member fallback the fanout keeps is a frame to
    // a node that current builds make drop it, so here it would be charged to
    // the relay allowance and counted as a path for nothing.
    let roster = channel_member_pubkeys_cached(state, db, channel_id);
    let (hops, via_members) = overlay_channel_hops(state, &channel_id, &[peer], &roster);
    if hops.is_empty() || !via_members {
        return ChannelUnicast::NoPath;
    }
    if !charged && !channel_unicast_allowed(state, allowance) {
        return ChannelUnicast::RateLimited;
    }
    if overlay_send_channel_gossip(socket, state, &channel_id, &body, &[peer], &hops, via_members)
        .await
    {
        ChannelUnicast::Sent
    } else {
        ChannelUnicast::NoPath
    }
}

/// What became of one [`send_channel_gossip_unicast`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ChannelUnicast {
    Sent,
    /// No live session, relay tunnel or member hop reaches the peer.
    NoPath,
    /// A path exists but the shared relay allowance is spent for this second.
    /// Says nothing about the peer, so it must not count against them.
    RateLimited,
}

// --- Ember Transfer -------------------------------------------------------

/// Show a member's verified typing signal, or drop it.
///
/// The whole of what one does here: no storage, no presence touch, no relay,
/// and no dedup slot released on refusal, since nobody retransmits a typing
/// frame. Anything that entered the database would be something catch-up
/// could serve, and a signal is only true for the few seconds after it left.
pub(super) fn apply_channel_typing(
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    channel_id: [u8; 16],
    timestamp: i64,
    member: [u8; 32],
    typing: bool,
) {
    let local = state.local_ed25519_pubkey;
    let roster_status = channel_member_status_cached(state, db, channel_id, &member);
    let verdict = ember::channel::admit_channel_typing(
        &member,
        &local,
        roster_status,
        timestamp,
        chrono::Utc::now().timestamp(),
        || {
            ember::channel::typing_recv_allow(
                &mut state.channel_typing_recv_times,
                channel_id,
                &member,
                std::time::Instant::now(),
            )
        },
    );
    if let Err(reason) = verdict {
        debug!(
            "Ember channel gossip: dropped a typing signal in {} ({reason:?})",
            hex::encode(channel_id)
        );
        return;
    }
    let _ = app_handle.emit(
        "ember:channel-typing",
        serde_json::json!({
            "channel_id": hex::encode(channel_id),
            "member_pubkey": hex::encode(member),
            "typing": typing,
        }),
    );
}

/// Tell the members we hold a live session with that we are (or have stopped)
/// composing in `channel_id`. Fire-and-forget: nothing is queued or retried,
/// because a late typing signal is a wrong one.
pub(super) async fn send_channel_typing(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    channel_id: [u8; 16],
    typing: bool,
) {
    if db.chat_locked() {
        return;
    }
    let Some(view) = cached_channel_view(state, db, channel_id) else {
        return;
    };
    if !view.row.in_room_now() {
        return;
    }
    let local = state.local_ed25519_pubkey;
    // A banned member's frames are dropped by everyone, so sending would only
    // spend datagrams; the UI hides the composer in that state regardless.
    if channel_member_banned(state, db, channel_id, &local) {
        return;
    }
    let Some(key) = view.content_keys.first().copied() else {
        return;
    };
    let present = channel_member_pubkeys_cached(state, db, channel_id);
    let mut contacts: HashMap<[u8; 32], ember::dht::EmberContact> = HashMap::new();
    let Some(recipients) = ember::channel::typing_recipients(&local, &present, |pk| {
        let node_id = ember::dht::EmberNodeId(ember::channel::channel_id_from_pubkey(pk));
        let Some(contact) = state.ember_dht.routing().get_contact(&node_id).cloned() else {
            return false;
        };
        if !ember_has_live_session(state, &contact) {
            return false;
        }
        contacts.insert(*pk, contact);
        true
    }) else {
        return;
    };
    if recipients.is_empty() {
        return;
    }
    // Charged only once there is somebody to send to, so a room with nobody
    // reachable does not use up the allowance a moment later needs.
    if !ember::channel::typing_send_allow(
        &mut state.channel_typing_sent_times,
        channel_id,
        std::time::Instant::now(),
    ) {
        return;
    }
    let ts = chrono::Utc::now().timestamp();
    let mut msg_id = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut msg_id);
    let signing = ember::crypto::signing_key_from_bytes(&state.local_ed25519_seed);
    let plain =
        ember::channel::encode_channel_typing(&signing, &local, &channel_id, &msg_id, ts, typing);
    let sealed = ember::channel::ChannelGossip::sealed(
        channel_id,
        msg_id,
        &key,
        ts.max(0) as u64,
        &plain,
        ember::channel::CHANNEL_TYPING_TTL,
        ts,
    );
    // Seen before it leaves, so a peer echoing it back is dropped at dedup.
    remember_originated_gossip(state, &sealed);
    // One frame for every recipient, as in `fanout_channel_gossip_retry`.
    let (_rid, frame) = state.ember_dht.build_channel_msg(sealed.encode());
    for pk in recipients {
        let Some(contact) = contacts.get(&pk) else {
            continue;
        };
        send_ember_dht_frame_established(socket, state, contact, &frame).await;
    }
}

/// Apply a member's revision of their own line and pass it on.
///
/// Every check that decides whether the revision is legitimate is in
/// `apply_channel_message_edit`, so this path and a catch-up cannot disagree
/// about it. Relayed on the same terms as chat: refused for rate or for a banned
/// author, forwarded otherwise, and forwarded even when *we* refuse to apply it —
/// our window closing is a fact about this device's clock, not about the frame,
/// and a neighbour who was away may still legitimately accept it. Not forwarded
/// when it is forged or a revision we already hold.
///
/// Both forms of a revision come through here: the edit frame (19) with `v2`
/// `None`, and a v2 revision (65) with its frame in `v2` and its body and
/// trailer as `edit.text`. They pair as a line's two forms do, and count once
/// against the author.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_inbound_channel_edit(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    gossip: &ember::channel::ChannelGossip,
    channel_id_hex: &str,
    edit: ember::channel::ChannelChatEdit,
    v2: Option<ember::channel::ChatV2Frame>,
    from_id: ember::dht::EmberNodeId,
    opened: ember::channel::OpenedUnder,
    dedup_key: [u8; 16],
    plain: &[u8],
) {
    let form = if v2.is_some() {
        ember::channel::ChatForm::V2
    } else {
        ember::channel::ChatForm::Legacy
    };
    // A stale revision is a catch-up re-serve or a replay: neither charged to
    // its author nor passed on.
    let fresh = ember::channel::gossip_fresh_for_relay(edit.edited_at, chrono::Utc::now().timestamp());
    // Dated by the revision: a live edit of an older line is no reply either.
    let catch_up = catch_up_progress(
        state,
        gossip.channel_id,
        &from_id,
        gossip.ttl,
        edit.target_msg_id,
        edit.original_timestamp,
        edit.original_timestamp.max(edit.edited_at),
    );
    let asked_for = answers_our_catch_up_ask(state, gossip, &from_id);
    let again = gossip_unsaved_before(state, &gossip.msg_id, plain);
    if fresh
        && !asked_for
        && !again
        && !channel_chat_author_ok(
            state,
            gossip.channel_id,
            &edit.sender,
            &edit.target_msg_id,
            edit.edited_at,
            edit.edited_at,
            form,
        )
    {
        forget_channel_gossip(state, &dedup_key);
        debug!("Ember channel edit: rate-limited author in {channel_id_hex}");
        return;
    }
    let sender_hex = hex::encode(edit.sender);
    let own = edit.sender == state.local_ed25519_pubkey;
    if channel_member_banned(state, db, gossip.channel_id, &edit.sender) {
        // As for a chat line.
        note_catch_up_past_banned(state, catch_up);
        return;
    }
    // A revision can create the line it revises, so it is held to the same
    // budget as a chat line, and the same rule under a retired key.
    if !asked_for
        && stranger_line_refused(
            state,
            db,
            gossip.channel_id,
            &edit.sender,
            &edit.target_msg_id,
            edit.edited_at,
            edit.edited_at,
            form,
        )
    {
        forget_channel_gossip(state, &dedup_key);
        debug!("Ember channel edit: {channel_id_hex} is over its budget for senders not on its roster");
        return;
    }
    if opened == ember::channel::OpenedUnder::Retired
        && !channel_member_on_roster(state, db, gossip.channel_id, &edit.sender)
    {
        forget_channel_gossip(state, &dedup_key);
        return;
    }
    let Some(cleaned) = crate::security::sanitize_message_text(&edit.text) else {
        return;
    };
    if cleaned.is_empty() || cleaned.len() > 4096 {
        return;
    }
    // Only the text the author signed may be stored, so a body that does not
    // survive sanitising unchanged is dropped rather than silently altered — a
    // stored line that differs from its signature could never be re-served.
    if cleaned != edit.text {
        debug!("Ember channel edit: body in {channel_id_hex} did not survive sanitising");
        return;
    }
    let target_hex = hex::encode(edit.target_msg_id);
    let now = chrono::Utc::now().timestamp();
    // Passed on unless the frame is no news to anyone: a revision we already
    // hold is a replay (the signature does not cover the envelope id, so one
    // captured edit can be re-sealed without limit, each copy spending its
    // author's budget on every hop), and one its author did not sign is
    // forged. Our own clock or our own delete refusing it is still no reason
    // to keep it from a neighbour.
    let mut relay = !again;
    let edit_sig = if v2.is_some() {
        String::new()
    } else {
        hex::encode(edit.signature)
    };
    // Awaited on the blocking pool, as a chat line's ingest is: a revision
    // decrypts, encrypts and seals inside its transaction, and the reply
    // lookup for a line it creates is another query.
    let (outcome, created_reply) = {
        let db = db.clone();
        let channel_id_hex = channel_id_hex.to_string();
        let target_hex = target_hex.clone();
        let sender_hex = sender_hex.clone();
        let cleaned = cleaned.clone();
        let (original_timestamp, edited_at) = (edit.original_timestamp, edit.edited_at);
        tokio::task::spawn_blocking(move || {
            let outcome = db.apply_channel_message_edit_with(
                &channel_id_hex,
                &target_hex,
                &sender_hex,
                original_timestamp,
                edited_at,
                &cleaned,
                &edit_sig,
                now,
                v2.as_ref(),
            );
            if let (true, Ok(crate::storage::database::ChannelEditOutcome::Created(id))) = (own, &outcome) {
                let _ = db.mark_channel_line_read(*id);
            }
            let reply = matches!(outcome, Ok(crate::storage::database::ChannelEditOutcome::Created(_)))
                .then(|| ember::channel::chat_reply_parent_hex(&cleaned, &target_hex))
                .flatten()
                .and_then(|parent| db.channel_reply_lookup(&channel_id_hex, &parent).ok())
                .unwrap_or_default();
            (outcome, reply)
        })
        .await
        .unwrap_or_else(|e| (Err(anyhow::anyhow!(e.to_string())), Default::default()))
    };
    // Catch-up serves a revised line as its revision, so the room's catch-up
    // mark moves past the line once it is held here, by this frame or before.
    let held = matches!(
        outcome,
        Ok(crate::storage::database::ChannelEditOutcome::Applied(_)
            | crate::storage::database::ChannelEditOutcome::Created(_)
            | crate::storage::database::ChannelEditOutcome::NotNewer
            | crate::storage::database::ChannelEditOutcome::Paired { .. })
    );
    if let Some(progress) = catch_up.filter(|_| held) {
        let new = matches!(
            outcome,
            Ok(crate::storage::database::ChannelEditOutcome::Applied(_)
                | crate::storage::database::ChannelEditOutcome::Created(_))
        );
        note_catch_up_progress(progress, new);
    }
    match outcome {
        Ok(crate::storage::database::ChannelEditOutcome::Applied(id)) => {
            let _ = app_handle.emit(
                "ember:channel-message-edited",
                serde_json::json!({
                    "channel_id": channel_id_hex,
                    "id": id,
                    "msg_id": target_hex,
                    "message": ember::channel::chat_display_text(&cleaned),
                    "edited_at": edit.edited_at,
                }),
            );
        }
        Ok(crate::storage::database::ChannelEditOutcome::Created(id)) => {
            note_channel_sync_ingest(state, gossip.channel_id, gossip.ttl);
            // Catch-up serves a revised line as the revision alone, so this is
            // the first time the room has seen it at all. An edit event only
            // patches a bubble that is already on screen, which left the row
            // stored-but-invisible until the conversation was next remounted —
            // and stored unread, so the sidebar could light up for the room the
            // user was looking at. It is a new line here, so announce it as one
            // and let the live path append it and settle its unread state.
            let reply_to = ember::channel::chat_reply_parent_hex(&cleaned, &target_hex);
            let reply = created_reply;
            let _ = app_handle.emit(
                "ember:channel-message",
                serde_json::json!({
                    "id": id,
                    "channel_id": channel_id_hex,
                    "sender_pubkey": sender_hex,
                    "direction": "received",
                    "own": own,
                    "message": ember::channel::chat_display_text(&cleaned),
                    "timestamp": edit.original_timestamp,
                    "msg_id": target_hex,
                    "edited_at": edit.edited_at,
                    "reply_to": reply_to,
                    "reply_to_me": reply_parent_is_ours(
                        reply.parent.as_ref(),
                        &state.local_ed25519_pubkey,
                    ),
                    "reply_parent": reply.parent,
                    "reply_parent_deleted": reply.deleted,
                }),
            );
        }
        // The other form of a revision held already. Passed on all the same:
        // builds before 1.7.5 read only the edit frame, and builds after 1.8.0
        // only the v2 one.
        Ok(crate::storage::database::ChannelEditOutcome::Paired { id, text_changed }) => {
            if text_changed {
                let _ = app_handle.emit(
                    "ember:channel-message-edited",
                    serde_json::json!({
                        "channel_id": channel_id_hex,
                        "id": id,
                        "msg_id": target_hex,
                        "message": ember::channel::chat_display_text(&cleaned),
                        "edited_at": edit.edited_at,
                    }),
                );
            }
        }
        Ok(outcome) => {
            relay &= !matches!(
                outcome,
                crate::storage::database::ChannelEditOutcome::NotNewer
                    | crate::storage::database::ChannelEditOutcome::NotAuthor
            );
            debug!("Ember channel edit in {channel_id_hex} not applied: {outcome:?}");
        }
        Err(error) => {
            debug!("Ember channel edit in {channel_id_hex} failed: {error}");
            forget_unsaved_gossip(state, &dedup_key, &gossip.msg_id, plain);
        }
    }
    if !relay {
        return;
    }
    if let Some(next) = gossip.decremented_ttl().filter(|_| fresh) {
        fanout_channel_gossip_body(socket, state, db, next.encode(), Some(from_id)).await;
    }
}

/// Record a batch of reactions and pass it on.
///
/// Rate is charged per *distinct member named in the batch*, not once for the
/// frame. Charging the frame to a single author would shed a member's own
/// reactions the moment somebody else's arrived beside them, which a catch-up
/// reply does by design; charging nothing at all would leave the per-hop budget
/// as the only bound, and at a full batch per frame that is over a thousand
/// database writes a second from one peer. Per member, a flood costs the flooder
/// their own allowance and nobody else's. Only a recent reaction is charged: an
/// old one is catch-up or a replay, bounded by the room's entry budget instead.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_inbound_channel_reactions(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    gossip: &ember::channel::ChannelGossip,
    channel_id_hex: &str,
    entries: Vec<ember::channel::ChannelReaction>,
    from_id: ember::dht::EmberNodeId,
    opened: ember::channel::OpenedUnder,
) -> bool {
    let now = chrono::Utc::now().timestamp();
    // The per-member charge below cannot bound a room on its own: fresh keys
    // are free, so a batch naming 32 new members always passes it. A reply to
    // a catch-up we asked for has a budget of its own: its lines move the
    // frontier, so the reactions riding behind them would never be served
    // again. The batch is sealed as it is served, so its envelope's date says
    // nothing about whether it is a reply.
    let asked_for = catch_up_neighbor(state, gossip.channel_id, &from_id, gossip.ttl)
        .is_some_and(|(peer, asked_at)| {
            catch_up_reaction_entries_ok(gossip.channel_id, peer, asked_at, entries.len())
        });
    if !asked_for && !channel_reaction_entries_ok(gossip.channel_id, entries.len()) {
        debug!("Ember channel reactions: room budget spent in {channel_id_hex}");
        return false;
    }
    // Charged once per member per frame — a batch legitimately carries several of
    // one member's reactions, and that is one round of work rather than one per
    // entry. The refused set is what makes the decision stick: keyed only on
    // "have we charged this member yet", a member who failed the check would have
    // every *later* entry of theirs in the same batch sail through.
    let mut allowed: HashSet<[u8; 32]> = HashSet::new();
    let mut refused: HashSet<[u8; 32]> = HashSet::new();
    let mut accepted: Vec<(String, String, u8, i64, String)> = Vec::with_capacity(entries.len());
    for entry in entries {
        // A reaction dated in the future would pin itself against every later
        // claim under the newer-wins rule, which is the same trick
        // `gossip_timestamp_ok` exists to refuse for envelopes.
        if !ember::channel::gossip_timestamp_ok(entry.reacted_at, now) {
            continue;
        }
        if refused.contains(&entry.member) {
            continue;
        }
        // Only a reaction its member is making now is charged to them. The
        // signature does not cover the envelope, so an old one can be sent
        // again under any number of fresh ones; charged, each copy would spend
        // the member's allowance on every node it reached and silence their
        // chat there. Old ones are what catch-up serves, and the room budget
        // above still bounds them.
        if ember::channel::gossip_fresh_for_relay(entry.reacted_at, now) && !allowed.contains(&entry.member) {
            if channel_author_gossip_ok(state, gossip.channel_id, &entry.member) {
                allowed.insert(entry.member);
            } else {
                refused.insert(entry.member);
                debug!("Ember channel reactions: rate-limited member in {channel_id_hex}");
                continue;
            }
        }
        let member_hex = hex::encode(entry.member);
        if channel_member_banned(state, db, gossip.channel_id, &entry.member) {
            continue;
        }
        if opened == ember::channel::OpenedUnder::Retired
            && !channel_member_on_roster(state, db, gossip.channel_id, &entry.member)
        {
            continue;
        }
        accepted.push((
            hex::encode(entry.target_msg_id),
            member_hex,
            entry.reaction,
            entry.reacted_at,
            hex::encode(entry.signature),
        ));
    }
    // One transaction for the frame, on the blocking pool: a write per entry
    // on the network loop was a disk sync each, up to 32 per frame.
    let changed = !accepted.is_empty() && {
        let db = db.clone();
        let channel = channel_id_hex.to_string();
        let local_hex = hex::encode(state.local_ed25519_pubkey);
        match tokio::task::spawn_blocking(move || {
            db.apply_channel_reactions_batch(&channel, &accepted, &local_hex)
        })
        .await
        {
            Ok(Ok(moved)) => !moved.is_empty(),
            Ok(Err(error)) => {
                debug!("Ember channel reactions in {channel_id_hex} failed: {error}");
                false
            }
            Err(error) => {
                debug!("Ember channel reactions task failed: {error}");
                false
            }
        }
    };
    // One event for the batch: the UI re-reads the room's tallies rather than
    // patching a count per entry, so telling it once per frame is enough.
    if changed {
        let _ = app_handle.emit(
            "ember:channel-reactions",
            serde_json::json!({ "channel_id": channel_id_hex }),
        );
        // Passed on only when it told us something. The decoder drops entries
        // whose signature fails and still returns the batch, so relaying
        // regardless let a frame of garbage, needing no key at all in a public
        // room, spread room-wide and use up every node's relay allowance; and a
        // reaction captured and re-sealed under a fresh envelope id travelled as
        // far as the original did. Whoever sent us a real one has already
        // reached the rest of the room with it.
        if let Some(next) = gossip.decremented_ttl() {
            fanout_channel_gossip_body(socket, state, db, next.encode(), Some(from_id)).await;
        }
    }
    true
}

/// An extension frame, its author already proved.
///
/// Held to what a chat line is held to before it goes any further: not from a
/// banned member, not from someone new under a retired key, inside the author's
/// rate. Then passed on whatever its kind, so a kind this build has never heard
/// of still reaches the members who read it — the reason extension frames have
/// one layout. A kind this build does read is handled ahead of this, by the
/// code that gives it a meaning: the v2 chat line and revision
/// ([`handle_inbound_channel_chat`], [`handle_inbound_channel_edit`]).
///
/// A displayable frame of a kind this build cannot read is noted against the
/// room, so it can tell its user something there needs a newer Ember.
///
/// Returns whether the frame met those rules, which a kind this build reads
/// alongside, a private message ([`super::room_dm`]), has to as well.
#[allow(clippy::too_many_arguments)]
async fn handle_inbound_channel_ext(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    gossip: &ember::channel::ChannelGossip,
    channel_id_hex: &str,
    ext: ember::channel::ChannelExtFrame,
    from_id: ember::dht::EmberNodeId,
    opened: ember::channel::OpenedUnder,
    dedup_key: [u8; 16],
) -> bool {
    if channel_member_banned(state, db, gossip.channel_id, &ext.sender) {
        return false;
    }
    if opened == ember::channel::OpenedUnder::Retired
        && !channel_member_on_roster(state, db, gossip.channel_id, &ext.sender)
    {
        // As for chat: the same frame may yet arrive under the current key.
        forget_channel_gossip(state, &dedup_key);
        return false;
    }
    // Ahead of the relay, so a member flooding a kind nobody here reads is not
    // carried on by us any more than a member flooding chat is. A stale frame
    // is a replay: neither charged to its author nor passed on.
    let fresh = ember::channel::gossip_fresh_for_relay(
        gossip.timestamp,
        chrono::Utc::now().timestamp(),
    );
    if fresh && !channel_author_gossip_ok(state, gossip.channel_id, &ext.sender) {
        forget_channel_gossip(state, &dedup_key);
        debug!("Ember channel gossip: rate-limited extension frame in {channel_id_hex}");
        return false;
    }
    note_channel_member_alive(
        state,
        gossip.channel_id,
        &ext.sender,
        chrono::Utc::now().timestamp(),
        gossip.timestamp,
    );
    if ext.displayable()
        && !ember::channel::ext_kind_understood(ext.kind)
        && ext.sender != state.local_ed25519_pubkey
    {
        let db = db.clone();
        let channel = channel_id_hex.to_string();
        let msg_id = hex::encode(gossip.msg_id);
        let sender = hex::encode(ext.sender);
        // When it reached us, not the time its sender wrote on it: the newest
        // rows are the ones the cap keeps, and that is not the sender's call.
        let (kind, seen_at) = (ext.kind, chrono::Utc::now().timestamp());
        let noted = tokio::task::spawn_blocking(move || {
            db.note_channel_newer_line(&channel, &msg_id, &sender, kind, seen_at)
        })
        .await;
        match noted {
            Ok(Ok(true)) => {
                let _ = app_handle.emit(
                    "ember:channel-newer",
                    serde_json::json!({ "channel_id": channel_id_hex }),
                );
            }
            Ok(Ok(false)) => {}
            Ok(Err(e)) => debug!("Ember channel gossip: could not note a newer frame: {e}"),
            Err(e) => debug!("Ember channel gossip: newer-frame task failed: {e}"),
        }
    }
    if let Some(next) = gossip.decremented_ttl().filter(|_| fresh) {
        fanout_channel_gossip_body(socket, state, db, next.encode(), Some(from_id)).await;
    }
    true
}

pub(super) async fn reply_channel_history_sync(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    ch: &crate::storage::database::StoredChannel,
    to: [u8; 32],
    since_ts: i64,
) {
    let Some(key) = channel_content_key(db, ch) else {
        return;
    };
    let Ok(mut rows) = db.list_channel_messages_for_sync(
        &ch.channel_id,
        since_ts.max(0),
        ember::channel::CHANNEL_HISTORY_SYNC_MAX as i64,
    ) else {
        return;
    };
    // Serve in author order whichever way the rows were selected. A cold room is
    // answered with the *newest* lines, and sending those newest-first would give
    // the requester row ids that run backwards against their timestamps — the
    // transcript is paged by id, so its first screen would come out reversed.
    rows.sort_by_key(|row| (row.timestamp, row.msg_id.clone()));
    let Ok(id_bytes) = hex::decode(&ch.channel_id) else {
        return;
    };
    let Ok(channel_id) = <[u8; 16]>::try_from(id_bytes) else {
        return;
    };
    // Frames, not rows. A reply used to be one frame per line, so the message cap
    // was the whole budget; now a line may go out as a revision and the room's
    // reactions ride along behind, and the receiver sheds anything past
    // `CHANNEL_GOSSIP_IN_PER_PEER_PER_SEC` from one hop. Shedding is self-healing
    // — the requester's watermark does not advance past what it stored, so the
    // next round asks again — but spending the budget on lines first and
    // reactions with what is left is the order that makes a room readable
    // soonest.
    let mut budget = CATCH_UP_LINE_FRAMES;
    let mut served: Vec<String> = Vec::with_capacity(rows.len());
    let page_full = rows.len() >= ember::channel::CHANNEL_HISTORY_SYNC_MAX;
    let mut served_through = since_ts;
    let mut cut_short = false;
    for row in rows {
        if budget == 0 {
            break;
        }
        let Ok(msg_id_bytes) = hex::decode(&row.msg_id) else {
            continue;
        };
        let Ok(msg_id) = <[u8; 16]>::try_from(msg_id_bytes) else {
            continue;
        };
        let Ok(sender_bytes) = hex::decode(&row.sender_pubkey) else {
            continue;
        };
        let Ok(sender_pk) = <[u8; 32]>::try_from(sender_bytes) else {
            continue;
        };
        // Replaying the author's own signature, never one of ours. This loop
        // re-serves lines other members wrote, so signing here would let any
        // node answer a catch-up with a conversation that never happened.
        //
        // A revised line goes out as the revision alone. The edit frame carries
        // the original's timestamp so it stands on its own, and serving the
        // superseded text as well would put words back on the wire that their
        // author has already replaced.
        //
        // A revision also needs a *fresh* envelope id, where a plain re-serve
        // must keep the original's. The two signatures differ on purpose: a
        // chat signature covers the envelope id, so replaying one under a new
        // id would not verify — and a peer who already holds that line is right
        // to drop the repeat. An edit signature covers only the line it
        // revises, and every peer worth serving already has the original, so
        // reusing that id here put the revision behind their duplicate filter
        // and the edit never arrived.
        //
        // Both forms go out when both are held, the legacy one first, which
        // is all builds before 1.7.5 read; either goes alone when it is all
        // there is. The v2 frame keeps its own envelope id and signed time,
        // both of which its signature binds.
        let mut frames: Vec<([u8; 16], i64, Vec<u8>)> = Vec::with_capacity(2);
        let signature = |hex_sig: &str| <[u8; 64]>::try_from(hex::decode(hex_sig).ok()?).ok();
        if row.edited_at > 0 {
            if let Some(edit_sig) = signature(&row.edit_sig) {
                let mut envelope_id = [0u8; 16];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut envelope_id);
                frames.push((
                    envelope_id,
                    row.timestamp,
                    ember::channel::encode_channel_chat_edit_presigned(
                        &sender_pk,
                        &msg_id,
                        row.timestamp,
                        row.edited_at,
                        &edit_sig,
                        &row.legacy_message,
                    ),
                ));
            }
        } else if let Some(author_sig) = signature(&row.author_sig) {
            frames.push((
                msg_id,
                row.timestamp,
                ember::channel::encode_channel_chat_plain_presigned(
                    &sender_pk,
                    &author_sig,
                    &row.legacy_message,
                ),
            ));
        }
        if let Some(v2) = &row.v2 {
            frames.push((v2.frame_id, v2.signed_at, v2.plain(&sender_pk)));
        }
        if frames.is_empty() {
            continue;
        }
        // Every later frame would meet the same missing path or spent budget.
        let mut stopped = false;
        for (envelope_id, signed_at, plain) in frames {
            if budget == 0 {
                break;
            }
            let gossip = ember::channel::ChannelGossip::sealed(
                channel_id,
                envelope_id,
                &key,
                signed_at.max(0) as u64,
                &plain,
                1,
                signed_at,
            );
            if send_channel_unicast_on(
                socket,
                state,
                db,
                channel_id,
                to,
                gossip.encode(),
                UnicastAllowance::CatchUp,
            )
            .await
                != ChannelUnicast::Sent
            {
                stopped = true;
                break;
            }
            budget -= 1;
        }
        if stopped {
            cut_short = true;
            break;
        }
        served_through = served_through.max(row.timestamp);
        served.push(row.msg_id);
    }
    if cut_short {
        return;
    }
    let more_lines = page_full || budget == 0;
    budget += CATCH_UP_REACTION_FRAMES;
    if !served.is_empty() {
        // One is left for those on other lines, below.
        let others = usize::from(since_ts > 0);
        let frames = budget - others;
        let want = frames.saturating_mul(ember::channel::CHANNEL_REACTION_MAX_PER_FRAME);
        let Ok(on_served) = db.list_channel_reactions_for_sync(&ch.channel_id, &served, want as i64) else {
            return;
        };
        let Some(left) = send_channel_reactions(socket, state, db, to, channel_id, &key, on_served, frames).await else {
            return;
        };
        budget = left + others;
    }
    // Then what was said since of lines they hold already, which no page of
    // lines brings: a reaction to one from before they left was never sent.
    let frames = budget.min(CATCH_UP_WINDOW_REACTION_FRAMES);
    if since_ts > 0 && frames > 0 {
        let through = reaction_window_end(more_lines, served_through);
        let want = frames.saturating_mul(ember::channel::CHANNEL_REACTION_MAX_PER_FRAME);
        let Ok(mut since) =
            db.list_channel_reactions_between(&ch.channel_id, since_ts, through, &served, want as i64)
        else {
            return;
        };
        // A recent one is charged to its member once a frame, so a member's
        // are kept together.
        since.sort_by(|a, b| a.1.cmp(&b.1).then(a.3.cmp(&b.3)));
        send_channel_reactions(socket, state, db, to, channel_id, &key, since, frames).await;
    }
}

/// Frames of a catch-up reply kept for reactions. Lines held in both forms take
/// two each, and a page of them left none: the next page's reactions start
/// where it ended, so those of its own stretch never went.
const CATCH_UP_REACTION_FRAMES: usize = 2;

/// The most frames of a reply its lines take. A neighbor on 1.9.2 or earlier
/// may use all of them.
const CATCH_UP_LINE_FRAMES: usize = ember::channel::CHANNEL_HISTORY_SYNC_FRAME_MAX - CATCH_UP_REACTION_FRAMES;

const _: () = assert!(
    ember::channel::CHANNEL_HISTORY_SYNC_MAX <= CATCH_UP_LINE_FRAMES,
    "a page of lines held in one form must fit"
);

/// Frames of a catch-up reply that reactions to lines outside it may take: a
/// quiet room is answered with the same ones every few minutes.
const CATCH_UP_WINDOW_REACTION_FRAMES: usize = 4;

/// The last time a reply's reactions to other lines are taken from. While
/// more lines follow, the last one it served, so that each page brings the
/// reactions of its own stretch and the next goes on from there.
fn reaction_window_end(more_lines: bool, served_through: i64) -> i64 {
    if more_lines {
        served_through
    } else {
        i64::MAX
    }
}

/// Hand a catching-up member `rows` of reactions, in at most `budget` frames.
/// Returns how many are left, or `None` once one did not go out.
///
/// Batched hard, because one datagram per reaction would exhaust the receiver's
/// per-hop allowance on a busy room before any of them landed. Cleared reactions
/// travel too: a member who missed both a reaction and its withdrawal needs the
/// withdrawal, or they show a thumb its owner has taken back.
#[allow(clippy::too_many_arguments)]
async fn send_channel_reactions(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    to: [u8; 32],
    channel_id: [u8; 16],
    key: &[u8; 32],
    rows: Vec<(String, String, u8, i64, String)>,
    mut budget: usize,
) -> Option<usize> {
    let mut batch: Vec<ember::channel::ChannelReaction> = Vec::new();
    let mut flush_at = ember::channel::CHANNEL_REACTION_MAX_PER_FRAME;
    for (msg_id_hex, member_hex, reaction, reacted_at, sig_hex) in rows {
        let Ok(target) = hex::decode(&msg_id_hex).and_then(|b| {
            <[u8; 16]>::try_from(b).map_err(|_| hex::FromHexError::InvalidStringLength)
        }) else {
            continue;
        };
        let Ok(member) = hex::decode(&member_hex).and_then(|b| {
            <[u8; 32]>::try_from(b).map_err(|_| hex::FromHexError::InvalidStringLength)
        }) else {
            continue;
        };
        let Ok(signature) = hex::decode(&sig_hex).and_then(|b| {
            <[u8; 64]>::try_from(b).map_err(|_| hex::FromHexError::InvalidStringLength)
        }) else {
            continue;
        };
        batch.push(ember::channel::ChannelReaction {
            target_msg_id: target,
            member,
            reaction,
            reacted_at,
            signature,
        });
        if batch.len() >= flush_at {
            if !send_channel_reaction_batch(socket, state, db, channel_id, to, key, &batch).await {
                return None;
            }
            batch.clear();
            budget -= 1;
            if budget == 0 {
                return Some(0);
            }
            flush_at = ember::channel::CHANNEL_REACTION_MAX_PER_FRAME;
        }
    }
    if !batch.is_empty() && budget > 0 {
        if !send_channel_reaction_batch(socket, state, db, channel_id, to, key, &batch).await {
            return None;
        }
        budget -= 1;
    }
    Some(budget)
}

/// Seal and unicast one reaction batch. Returns whether it went out.
pub(super) async fn send_channel_reaction_batch(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    channel_id: [u8; 16],
    to: [u8; 32],
    key: &[u8; 32],
    batch: &[ember::channel::ChannelReaction],
) -> bool {
    let plain = ember::channel::encode_channel_reactions(batch);
    let now = chrono::Utc::now().timestamp();
    let mut envelope_id = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut envelope_id);
    let gossip = ember::channel::ChannelGossip::sealed(
        channel_id,
        envelope_id,
        key,
        now.max(0) as u64,
        &plain,
        1,
        now,
    );
    send_channel_unicast_on(
        socket,
        state,
        db,
        channel_id,
        to,
        gossip.encode(),
        UnicastAllowance::CatchUp,
    )
    .await
        == ChannelUnicast::Sent
}

/// How long this neighbor's last ask holds before we may ask again.
///
/// The short walk interval while catch-up lines have landed since we asked
/// them — a backlog is being fed to us and the next batch is waiting — or while
/// a stretch asked for again waits to be settled, and the idle interval
/// otherwise. Falling back to `interval` when no mark is
/// recorded keeps a fresh stamp behaving exactly as it did before.
///
/// A neighbor whose last attempts found no path at all is on its own backoff
/// instead: short at first, since a session may be moments from coming up,
/// and doubling until it is no more often than an idle neighbor.
pub(super) fn history_sync_gate(
    state: &NetworkState,
    channel_id: [u8; 16],
    peer: &[u8; 32],
    interval: std::time::Duration,
    walk: std::time::Duration,
) -> std::time::Duration {
    if let Some(failures) = state
        .channel_history_sync_failures
        .get(&(channel_id, *peer))
        .copied()
        .filter(|failures| *failures > 0)
    {
        return std::time::Duration::from_secs(ember::channel::history_sync_retry_secs(failures))
            .min(interval);
    }
    let ingested = state
        .channel_history_sync_ingested
        .get(&channel_id)
        .copied()
        .unwrap_or(0);
    let mark = state.channel_history_sync_mark.get(&(channel_id, *peer)).copied();
    if ember::channel::history_sync_walking(mark, ingested) || catch_up_goes_on(&channel_id, peer) {
        walk
    } else {
        interval
    }
}

/// How long after asking a neighbor for catch-up its reply frames are taken
/// as moving the room's catch-up mark.
const CATCH_UP_REPLY_WINDOW: std::time::Duration = std::time::Duration::from_secs(120);

/// Catch-up progress for one frame: the neighbor whose reply it is, and how
/// far it carries that neighbor's frontier.
#[derive(Clone, Copy)]
struct CatchUpProgress {
    channel_id: [u8; 16],
    peer: [u8; 32],
    through: i64,
    /// The line the frame carries, in either form.
    line_id: [u8; 16],
}

/// The catch-up progress a frame is, when it is part of a reply from a
/// neighbor we asked recently and reached us from that neighbor directly.
///
/// Credited to that neighbor alone. Each neighbor serves from what it holds,
/// so one with a gap answers further ahead than another; a single room-wide
/// maximum let it carry everyone's mark past lines the others still had to
/// send. A reply carried by some other hop cannot be told from a member's own
/// TTL-1 line, so it moves nothing: that neighbor is simply asked the same
/// range again.
///
/// `dated` is when what the frame carries was last written: the line's own
/// time, or a revision's. A live line a flood brings here on its last hop has
/// a reply's shape as well, so one no older than the ask moves nothing: taken
/// for a reply, it carried the frontier to now, past a backlog not yet served.
/// See [`catch_up_predates_ask`].
fn catch_up_progress(
    state: &NetworkState,
    channel_id: [u8; 16],
    from_id: &ember::dht::EmberNodeId,
    ttl: u8,
    line_id: [u8; 16],
    timestamp: i64,
    dated: i64,
) -> Option<CatchUpProgress> {
    let (peer, asked_at) = catch_up_neighbor(state, channel_id, from_id, ttl)?;
    let now = chrono::Utc::now().timestamp();
    let asked = now.saturating_sub(i64::try_from(asked_at.elapsed().as_secs()).unwrap_or(i64::MAX));
    catch_up_predates_ask(dated, asked).then_some(CatchUpProgress {
        channel_id,
        peer,
        through: timestamp.min(now),
        line_id,
    })
}

/// [`catch_up_progress`] for a v2 line or revision served again whose frame
/// already proved genuine here, and whether its author is banned. Only for a
/// line held here, or one a ban keeps out: any other refused when it first
/// came is still missing. Changes nothing itself.
fn held_v2_reserve_progress(
    state: &mut NetworkState,
    db: &Database,
    gossip: &ember::channel::ChannelGossip,
    channel_id_hex: &str,
    plain: &[u8],
    from_id: &ember::dht::EmberNodeId,
) -> Option<(CatchUpProgress, bool)> {
    // Ahead of the signature check and the query: most repeats are no reply.
    catch_up_neighbor(state, gossip.channel_id, from_id, gossip.ttl)?;
    if plain.first().is_none_or(|kind| *kind < ember::channel::EXT_KIND_MIN) {
        return None;
    }
    let ext = ember::channel::decode_channel_ext_frame(
        plain,
        &gossip.channel_id,
        &gossip.msg_id,
        gossip.timestamp,
    )?;
    let (sender, line_id, timestamp, dated) = if ext.kind == ember::channel::EXT_KIND_CHAT_LINE {
        let line = chat_line_from_v2(gossip, channel_id_hex, ext)?;
        (line.sender, line.line_id, gossip.timestamp, gossip.timestamp)
    } else if ext.kind == ember::channel::EXT_KIND_CHAT_EDIT {
        let (edit, _) = chat_edit_from_v2(gossip, channel_id_hex, ext)?;
        let dated = edit.original_timestamp.max(edit.edited_at);
        (edit.sender, edit.target_msg_id, edit.original_timestamp, dated)
    } else {
        return None;
    };
    let banned = channel_member_banned(state, db, gossip.channel_id, &sender);
    let settled = banned
        || db
            .channel_message_known(channel_id_hex, &hex::encode(line_id), &hex::encode(sender), timestamp)
            .unwrap_or(false);
    if !settled {
        return None;
    }
    catch_up_progress(state, gossip.channel_id, from_id, gossip.ttl, line_id, timestamp, dated)
        .map(|progress| (progress, banned))
}

/// The neighbor a reply-shaped frame came from directly, and when we last
/// asked it, if that was recent enough for the frame to be its reply.
fn catch_up_neighbor(
    state: &NetworkState,
    channel_id: [u8; 16],
    from_id: &ember::dht::EmberNodeId,
    ttl: u8,
) -> Option<([u8; 32], std::time::Instant)> {
    if !ember::channel::gossip_is_catch_up_shaped(ttl) {
        return None;
    }
    let now = std::time::Instant::now();
    state.channel_history_sync_at.iter().find_map(|((room, peer), at)| {
        (*room == channel_id
            && now.saturating_duration_since(*at) < CATCH_UP_REPLY_WINDOW
            && ember::channel::channel_id_from_pubkey(peer) == from_id.0)
            .then_some((*peer, *at))
    })
}

/// How far behind ours an author's clock may run, and how long a flood may
/// take to get here, before a live line passes for one written before the ask.
const CATCH_UP_CLOCK_SLACK_SECS: i64 = 2 * 60;

/// Whether something dated `dated` is old enough to be what an ask sent at
/// `asked` was for. What is too new to tell is served again on a later round,
/// by when it is older than that round's ask, so the frontier still follows
/// the present, this much behind it.
fn catch_up_predates_ask(dated: i64, asked: i64) -> bool {
    dated < asked.saturating_sub(CATCH_UP_CLOCK_SLACK_SECS)
}

const MAX_CATCH_UP_ROOMS: usize = 256;
const MAX_CATCH_UP_NEIGHBORS_PER_ROOM: usize = 128;

/// How often one stretch is asked for again before going on without what it
/// may have lacked.
const CATCH_UP_REPEATS: u8 = 3;

/// One neighbor's catch-up in one room, this run.
///
/// A reply is up to forty datagrams, oldest line first, and any of them can be
/// lost. Going on from the newest that arrived left one lost before it out for
/// good, since nothing before that was asked for again. So a stretch is asked
/// for once more when its reply brought something new and was not a whole one,
/// and only a reply that adds nothing to it, or a whole one, moves on.
#[derive(Debug)]
struct NeighborWalk {
    /// Where it is asked from: all before is settled.
    since: i64,
    /// The newest and oldest line heard since that ask.
    reached: i64,
    lowest: i64,
    /// Whether any of them was new here.
    stored: bool,
    /// The lines heard since that ask, and the frames they came in.
    lines: Vec<[u8; 16]>,
    frames: usize,
    /// How often this stretch has been asked for again.
    repeats: u8,
    /// Whether it ever answered.
    heard: bool,
    at: std::time::Instant,
}

impl NeighborWalk {
    fn from(since: i64, now: std::time::Instant) -> Self {
        Self {
            since,
            reached: since,
            lowest: i64::MAX,
            stored: false,
            lines: Vec::new(),
            frames: 0,
            repeats: 0,
            heard: false,
            at: now,
        }
    }

    /// Take in one frame of its reply. Returns whether it reached further than
    /// the ones before.
    fn note(&mut self, line_id: [u8; 16], through: i64, stored: bool, now: std::time::Instant) -> bool {
        self.heard = true;
        self.at = now;
        self.frames += 1;
        self.stored |= stored;
        self.lowest = self.lowest.min(through);
        if self.lines.len() < ember::channel::CHANNEL_HISTORY_SYNC_MAX && !self.lines.contains(&line_id) {
            self.lines.push(line_id);
        }
        let further = through > self.reached;
        self.reached = self.reached.max(through);
        further
    }

    /// Whether the next ask is known to go on from here: a stretch asked for
    /// again was answered. That answer mostly holds nothing new, which is what
    /// settles it, and counted as a neighbor with nothing more to send.
    fn goes_on(&self) -> bool {
        self.repeats > 0 && self.reached > self.since
    }

    /// Where to ask from next, given what the last ask brought. No answer
    /// changes nothing.
    fn next_since(&mut self) -> i64 {
        let whole =
            self.lines.len() >= ember::channel::CHANNEL_HISTORY_SYNC_MAX || self.frames >= CATCH_UP_LINE_FRAMES;
        if whole && self.reached == self.since && self.since > 0 {
            // A whole reply of one second's lines: asked from there again, the
            // same would come every time. A responder steps past such a second
            // itself, but counts its lines and not the frames they take.
            self.since = self.since.saturating_add(1);
            self.repeats = 0;
        } else if self.reached > self.since {
            if !self.stored || whole || self.repeats >= CATCH_UP_REPEATS {
                self.since = self.reached;
                self.repeats = 0;
            } else {
                self.repeats += 1;
                // Asked from nothing it is the newest lines that come, others
                // by now: from the oldest of these it is the same stretch.
                if self.since == 0 {
                    self.since = self.lowest;
                }
            }
        }
        self.reached = self.since;
        self.lowest = i64::MAX;
        self.stored = false;
        self.lines.clear();
        self.frames = 0;
        self.since
    }
}

type CatchUpWalks = HashMap<[u8; 16], HashMap<[u8; 32], NeighborWalk>>;

/// How far catch-up has carried us with each neighbor, this run, keyed by room
/// so per-message updates stay O(room_neighbors) and bounded in memory.
fn catch_up_frontiers() -> &'static parking_lot::Mutex<CatchUpWalks> {
    static FRONTIERS: std::sync::OnceLock<parking_lot::Mutex<CatchUpWalks>> = std::sync::OnceLock::new();
    FRONTIERS.get_or_init(Default::default)
}

pub(crate) fn forget_catch_up_frontiers(channel_id: &[u8; 16]) {
    catch_up_frontiers().lock().remove(channel_id);
    rooms_from_nothing().lock().remove(channel_id);
}

/// [`NeighborWalk::goes_on`] of `peer`'s walk in a room.
fn catch_up_goes_on(channel_id: &[u8; 16], peer: &[u8; 32]) -> bool {
    catch_up_frontiers().lock().get(channel_id).and_then(|room| room.get(peer)).is_some_and(NeighborWalk::goes_on)
}

/// How long a neighbor may go without answering before the room's stored mark
/// stops waiting for it: three idle asks. One that left early in a long session
/// held the mark there, and the next run went over everything since at the idle
/// pace, all of it held, before it came to what was missed.
const CATCH_UP_MARK_WAITS: std::time::Duration =
    std::time::Duration::from_secs(3 * ember::channel::CHANNEL_HISTORY_SYNC_SECS);

/// How far every neighbor heard from lately has settled.
fn settled_mark(room: &HashMap<[u8; 32], NeighborWalk>, now: std::time::Instant) -> Option<i64> {
    room.values()
        .filter(|walk| walk.heard && walk.since > 0)
        .filter(|walk| now.saturating_duration_since(walk.at) < CATCH_UP_MARK_WAITS)
        .map(|walk| walk.since)
        .min()
}

/// Rooms that this run began to catch up on with none of their history held.
///
/// The first neighbor to reply sets the room's mark, and may itself have come
/// only a minute before us: asked from its mark, those who have been there for
/// weeks were never asked for what came before it. So each is asked from
/// nothing the first time. For this run only: a mark from an earlier one is
/// where we left off, and asking past it from nothing would bring the newest
/// lines alone and leave a gap behind them.
///
/// Each with when that was, in Unix seconds: it goes for [`ROOM_IS_NEW_SECS`].
/// In a run of days, the neighbor asked first after a night's sleep would be
/// asked from nothing too, with the same gap.
fn rooms_from_nothing() -> &'static parking_lot::Mutex<HashMap<[u8; 16], i64>> {
    static ROOMS: std::sync::OnceLock<parking_lot::Mutex<HashMap<[u8; 16], i64>>> = std::sync::OnceLock::new();
    ROOMS.get_or_init(Default::default)
}

/// How long a room joined counts as new, its neighbors asked for its latest
/// lines first.
const ROOM_IS_NEW_SECS: i64 = 3600;

/// Since when a room joined is new: the last hour, and not before this run,
/// which is what `run_started` fixes when the network starts.
fn new_rooms_since(now: i64) -> i64 {
    run_started().max(now.saturating_sub(ROOM_IS_NEW_SECS))
}

/// When this run of Ember began, in Unix seconds.
pub(super) fn run_started() -> i64 {
    static STARTED: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *STARTED.get_or_init(|| chrono::Utc::now().timestamp())
}

/// Where to ask `peer` for catch-up from now: on from its own walk
/// ([`NeighborWalk::next_since`]), or for one not asked yet this run from
/// [`first_catch_up_since`].
///
/// The stored mark, which only seeds the next run, is the furthest that every
/// neighbor heard from lately has settled ([`settled_mark`]), so it never runs
/// ahead of one still walking a backlog.
async fn next_catch_up_since(db: &Arc<Database>, channel_id: [u8; 16], peer: [u8; 32], start: i64) -> i64 {
    let walked = {
        let mut walks = catch_up_frontiers().lock();
        walks.get_mut(&channel_id).and_then(|room| {
            let walk = room.get_mut(&peer)?;
            let before = walk.since;
            let since = walk.next_since();
            let mark = (since != before).then(|| settled_mark(room, std::time::Instant::now())).flatten();
            Some((since, mark))
        })
    };
    let Some((since, mark)) = walked else {
        let since = first_catch_up_since(db, channel_id, start);
        begin_catch_up_walk(channel_id, peer, since);
        return since;
    };
    if let Some(mark) = mark {
        let db = db.clone();
        let channel = hex::encode(channel_id);
        let _ = tokio::task::spawn_blocking(move || db.advance_channel_history_synced_through(&channel, mark)).await;
    }
    since
}

/// Where a neighbor not asked yet this run is asked from: nothing in a room of
/// [`rooms_from_nothing`], or else the room's stored mark, or else `start`
/// ([`Database::channel_catch_up_start`]).
fn first_catch_up_since(db: &Database, channel_id: [u8; 16], start: i64) -> i64 {
    let now = chrono::Utc::now().timestamp();
    let since = rooms_from_nothing().lock().get(&channel_id).copied();
    if since.is_some_and(|since| (0..ROOM_IS_NEW_SECS).contains(&now.saturating_sub(since))) {
        return 0;
    }
    match db.channel_history_synced_through(&hex::encode(channel_id)) {
        Ok(Some(mark)) => mark,
        Ok(None) if start == 0 => {
            rooms_from_nothing().lock().insert(channel_id, now);
            0
        }
        _ => start,
    }
}

/// Start `peer`'s walk in a room, making room for it among those kept.
fn begin_catch_up_walk(channel_id: [u8; 16], peer: [u8; 32], since: i64) {
    let mut walks = catch_up_frontiers().lock();
    if walks.len() >= MAX_CATCH_UP_ROOMS && !walks.contains_key(&channel_id) {
        let stalest = walks
            .iter()
            .min_by_key(|(_, peers)| peers.values().map(|walk| walk.at).max())
            .map(|(id, _)| *id);
        if let Some(stalest) = stalest {
            walks.remove(&stalest);
        }
    }
    let room = walks.entry(channel_id).or_default();
    if room.len() >= MAX_CATCH_UP_NEIGHBORS_PER_ROOM && !room.contains_key(&peer) {
        if let Some(stalest) = room.iter().min_by_key(|(_, walk)| walk.at).map(|(pk, _)| *pk) {
            room.remove(&stalest);
        }
    }
    room.insert(peer, NeighborWalk::from(since, std::time::Instant::now()));
}

/// Record that a line of a neighbor's reply is held here, `stored` when it was
/// not before, and return whether it reached further than those before it.
fn note_catch_up_progress(progress: CatchUpProgress, stored: bool) -> bool {
    catch_up_frontiers()
        .lock()
        .get_mut(&progress.channel_id)
        .and_then(|room| room.get_mut(&progress.peer))
        .is_some_and(|walk| walk.note(progress.line_id, progress.through, stored, std::time::Instant::now()))
}

/// [`note_catch_up_progress`] for a line not kept because its author is
/// banned. Counts as backlog arriving while it reaches further, so the next
/// page is asked for soon rather than an idle interval on; the last line of a
/// backlog is served again every round and reaches nowhere.
fn note_catch_up_past_banned(state: &mut NetworkState, progress: Option<CatchUpProgress>) {
    let Some(progress) = progress else {
        return;
    };
    if note_catch_up_progress(progress, false) {
        let count = state.channel_history_sync_ingested.entry(progress.channel_id).or_insert(0);
        *count = count.saturating_add(1);
    }
}

/// Whether a chat line or revision is part of a reply to a catch-up request of
/// ours, and within what one reply can hold. Charges it to that ask if so.
fn answers_our_catch_up_ask(
    state: &NetworkState,
    gossip: &ember::channel::ChannelGossip,
    from_id: &ember::dht::EmberNodeId,
) -> bool {
    catch_up_neighbor(state, gossip.channel_id, from_id, gossip.ttl)
        .is_some_and(|(peer, asked_at)| catch_up_line_ok(gossip.channel_id, peer, asked_at))
}

/// Count a stored line toward the room's catch-up progress when it arrived
/// the way a catch-up reply sends it.
pub(super) fn note_channel_sync_ingest(state: &mut NetworkState, channel_id: [u8; 16], ttl: u8) {
    if ember::channel::gossip_is_catch_up_shaped(ttl) {
        let count = state.channel_history_sync_ingested.entry(channel_id).or_insert(0);
        *count = count.saturating_add(1);
    }
}

pub(super) async fn maybe_sync_channel_history(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    settings: &AppSettings,
) {
    if !settings.ember_native_enabled || db.chat_locked() {
        return;
    }
    let Some(channels) = channels_lite_cached(state, db) else {
        return;
    };
    let now = std::time::Instant::now();
    let interval = std::time::Duration::from_secs(ember::channel::CHANNEL_HISTORY_SYNC_SECS);
    let walk = std::time::Duration::from_secs(ember::channel::CHANNEL_HISTORY_WALK_SECS);
    let our_pk = state.local_ed25519_pubkey;
    let focused_hex = state.channel_focused.map(hex::encode);
    let mut rooms: Vec<&crate::storage::database::StoredChannel> = channels
        .iter()
        .filter(|ch| ch.in_room_now())
        .collect();
    rooms.sort_by_key(|ch| {
        if focused_hex
            .as_ref()
            .is_some_and(|id| ch.channel_id.eq_ignore_ascii_case(id))
        {
            0
        } else {
            1
        }
    });
    prune_channel_history_sync_stamps(state, &rooms, now, interval);
    let mut attempts = 0usize;
    'rooms: for ch in rooms {
        if attempts >= ember::channel::CHANNEL_HISTORY_SYNC_ATTEMPTS_PER_TICK {
            break;
        }
        let Ok(id_bytes) = hex::decode(&ch.channel_id) else {
            continue;
        };
        let Ok(channel_id) = <[u8; 16]>::try_from(id_bytes) else {
            continue;
        };
        // Cheap per-room gate: if every neighbor slot was asked recently,
        // skip loading the roster. A room with fewer stamps may have grown
        // new XOR-neighbors and still needs the member list. A slot that has
        // had catch-up lines land since the ask is not "recent" for this
        // purpose — that neighbor is mid-walk and gets the shorter interval.
        // Ahead of every query: this runs each second for every joined room.
        let recent_stamps = state
            .channel_history_sync_at
            .iter()
            .filter(|((cid, pk), at)| {
                if *cid != channel_id {
                    return false;
                }
                let gate = history_sync_gate(state, channel_id, pk, interval, walk);
                now.saturating_duration_since(**at) < gate
            })
            .count();
        if recent_stamps >= ember::channel::CHANNEL_NEIGHBOR_COUNT {
            continue;
        }
        let members = channel_member_pubkeys_cached(state, db, channel_id);
        // Same set the fanout uses, so catch-up reaches across the id space
        // instead of asking the same local cluster the flood already covered.
        let neighbors = ember::channel::gossip_neighbors(
            &our_pk,
            &channel_presence::awake_members(&channel_id, &members, &our_pk),
            ember::channel::CHANNEL_NEIGHBOR_COUNT,
        );
        let due: Vec<[u8; 32]> = neighbors
            .into_iter()
            .filter(|pk| {
                let stamp_key = (channel_id, *pk);
                let gate = history_sync_gate(state, channel_id, pk, interval, walk);
                !state
                    .channel_history_sync_at
                    .get(&stamp_key)
                    .is_some_and(|at| now.saturating_duration_since(*at) < gate)
            })
            .collect();
        if due.is_empty() {
            continue;
        }
        let Some(key) = channel_content_key(db, ch) else {
            continue;
        };
        let wall = chrono::Utc::now().timestamp();
        let start = db
            .channel_catch_up_start(&ch.channel_id, new_rooms_since(wall))
            .unwrap_or(0)
            .min(wall)
            .max(0);
        let ingested = state
            .channel_history_sync_ingested
            .get(&channel_id)
            .copied()
            .unwrap_or(0);
        // Ask from the frontier, not from a window behind it. Asking for the
        // last six hours got the same newest 32 lines back every round: the
        // watermark is `MAX(timestamp)`, so storing that batch advanced it past
        // everything still missing underneath, and a gap wider than 32 lines
        // was never recoverable. A responder serves oldest-first for any
        // non-zero watermark, so each round now walks the hole forward instead.
        //
        // The frontier is what catch-up has carried us through with each
        // neighbor, not the newest line held: one live line arriving after time
        // away would otherwise put the whole backlog behind it, never to be
        // asked for. A room with no mark yet starts from the newest line when
        // it holds any of its history. When all it holds was said since we
        // joined, from nothing if that was just now, and else from the oldest of
        // it. See `next_catch_up_since`.
        let signing = ember::crypto::signing_key_from_bytes(&state.local_ed25519_seed);
        for pk in due {
            if attempts >= ember::channel::CHANNEL_HISTORY_SYNC_ATTEMPTS_PER_TICK {
                break;
            }
            let since = next_catch_up_since(db, channel_id, pk, start).await.clamp(0, wall);
            let stamp_key = (channel_id, pk);
            let ts = chrono::Utc::now().timestamp();
            let mut msg_id = [0u8; 16];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut msg_id);
            let plain = ember::channel::encode_channel_sync_request(
                &signing,
                &our_pk,
                &channel_id,
                &msg_id,
                ts,
                since,
            );
            let gossip = ember::channel::ChannelGossip::sealed(
                channel_id,
                msg_id,
                &key,
                ts.max(0) as u64,
                &plain,
                1,
                ts,
            );
            // Stamped on the attempt, not the send: this runs every second, and
            // an unreachable neighbor must wait out its backoff rather than be
            // due again on the next tick.
            attempts += 1;
            let previous = state.channel_history_sync_at.insert(stamp_key, now);
            match send_channel_gossip_unicast(socket, state, db, channel_id, pk, gossip.encode())
                .await
            {
                ChannelUnicast::Sent => {
                    state.channel_history_sync_failures.remove(&stamp_key);
                    // Catch-up progress as it stood when we asked. If more has
                    // landed by the next pass, a reply brought lines and the
                    // walk interval applies instead of the idle one.
                    state.channel_history_sync_mark.insert(stamp_key, ingested);
                }
                ChannelUnicast::NoPath => {
                    let failures = state
                        .channel_history_sync_failures
                        .entry(stamp_key)
                        .or_insert(0);
                    *failures = failures.saturating_add(1);
                }
                // Our budget, not their reachability: the ask never happened,
                // so it stays due, and nothing else this tick will fare better.
                ChannelUnicast::RateLimited => {
                    match previous {
                        Some(at) => state.channel_history_sync_at.insert(stamp_key, at),
                        None => state.channel_history_sync_at.remove(&stamp_key),
                    };
                    break 'rooms;
                }
            }
        }
    }
}

/// Drop catch-up bookkeeping that can no longer gate anything.
///
/// A stamp past `interval` is due under every gate, so it only still matters
/// while it carries a failure count — that is what keeps a neighbor that
/// stays unreachable at the top of its backoff rather than starting over.
/// Twice the interval covers that, since an attempt at the capped backoff
/// re-stamps it well before then. Rooms we have left go at once. The walk
/// marks and failure counts mean nothing without their stamp.
pub(super) fn prune_channel_history_sync_stamps(
    state: &mut NetworkState,
    rooms: &[&crate::storage::database::StoredChannel],
    now: std::time::Instant,
    interval: std::time::Duration,
) {
    if state.channel_history_sync_at.is_empty()
        && state.channel_history_sync_mark.is_empty()
        && state.channel_history_sync_failures.is_empty()
    {
        return;
    }
    let joined: HashSet<[u8; 16]> = rooms
        .iter()
        .filter_map(|ch| {
            hex::decode(&ch.channel_id)
                .ok()
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
        })
        .collect();
    let failures = &state.channel_history_sync_failures;
    state.channel_history_sync_at.retain(|key, at| {
        let keep_for = if failures.get(key).is_some_and(|n| *n > 0) {
            interval.saturating_mul(2)
        } else {
            interval
        };
        joined.contains(&key.0) && now.saturating_duration_since(*at) < keep_for
    });
    let stamps = &state.channel_history_sync_at;
    state
        .channel_history_sync_mark
        .retain(|key, _| stamps.contains_key(key));
    state
        .channel_history_sync_failures
        .retain(|key, _| stamps.contains_key(key));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A live line arriving after the ask does not pass for its reply, and one
    /// too new to tell this round is taken on the next.
    #[test]
    fn only_what_predates_the_ask_moves_the_catch_up_frontier() {
        let asked = 1_700_000_000;
        assert!(catch_up_predates_ask(asked - 3_600, asked), "backlog");
        assert!(!catch_up_predates_ask(asked, asked));
        assert!(!catch_up_predates_ask(asked + 30, asked), "a live line");
        assert!(!catch_up_predates_ask(asked - 30, asked), "a live line from a slow clock");
        let next = asked + ember::channel::CHANNEL_HISTORY_SYNC_SECS as i64;
        assert!(catch_up_predates_ask(asked + 30, next), "served again, it counts");
    }

    /// One ask admits a full reply's reactions and no more; the next ask
    /// starts afresh, and another neighbor's is its own.
    #[test]
    fn a_catch_up_ask_brings_in_a_bounded_number_of_reactions() {
        let (room, peer) = ([0xC2u8; 16], [0xC3u8; 32]);
        let asked = std::time::Instant::now();
        assert!(catch_up_reaction_entries_ok(room, peer, asked, CATCH_UP_REACTION_ENTRIES_PER_ASK));
        assert!(!catch_up_reaction_entries_ok(room, peer, asked, 1));
        assert!(catch_up_reaction_entries_ok(room, [0xC4u8; 32], asked, 1));
        let again = asked + std::time::Duration::from_secs(1);
        assert!(catch_up_reaction_entries_ok(room, peer, again, 1));
    }

    /// A whole reply's lines come in on one ask without charging their
    /// author, and no more than that; the next ask starts afresh.
    #[test]
    fn a_catch_up_ask_brings_in_one_replys_worth_of_lines() {
        let (room, peer) = ([0xD2u8; 16], [0xD3u8; 32]);
        let asked = std::time::Instant::now();
        for _ in 0..ember::channel::CHANNEL_HISTORY_SYNC_FRAME_MAX {
            assert!(catch_up_line_ok(room, peer, asked));
        }
        assert!(!catch_up_line_ok(room, peer, asked));
        assert!(catch_up_line_ok(room, [0xD4u8; 32], asked), "another neighbor's ask is its own");
        assert!(catch_up_line_ok(room, peer, asked + std::time::Duration::from_secs(1)));
    }

    /// A neighbor holding `held` lines, one a second from 1, answering as
    /// every build since 1.7.0 does. `lost` says which frames never arrive.
    /// Returns the lines that did, and the asks it took to go quiet. While
    /// lines are missing, the next ask must not wait for the idle interval.
    fn walk_with(start: i64, held: i64, mut lost: impl FnMut() -> bool) -> (HashSet<i64>, usize) {
        let page = ember::channel::CHANNEL_HISTORY_SYNC_MAX as i64;
        let mut walk = NeighborWalk::from(start, std::time::Instant::now());
        let mut kept = HashSet::new();
        let (mut asks, mut quiet) = (0, 0);
        while quiet < 2 {
            let since = walk.next_since();
            asks += 1;
            assert!(asks < 1_000, "never settles");
            let first = if since > 0 { since } else { (held - page + 1).max(1) };
            let mut new = false;
            for at in first..(first + page).min(held + 1) {
                if !lost() {
                    let stored = kept.insert(at);
                    new |= stored;
                    walk.note([at as u8; 16], at, stored, std::time::Instant::now());
                }
            }
            quiet = if new { 0 } else { quiet + 1 };
            let all = start == 0 || kept.len() as i64 == held - start + 1;
            assert!(all || new || walk.goes_on(), "ask {asks} left the next page to the idle interval");
        }
        (kept, asks)
    }

    /// A reply with a frame missing is asked for again, so every line arrives,
    /// for few asks more than when none is lost.
    #[test]
    fn a_line_lost_from_a_catch_up_reply_is_asked_for_again() {
        let all: HashSet<i64> = (1..=300).collect();
        let (kept, clean) = walk_with(1, 300, || false);
        assert_eq!(kept, all);
        assert!(clean <= 13, "about one ask a page: {clean}");

        // The tenth of every forty.
        let mut n = 0;
        let (kept, asks) = walk_with(1, 300, || {
            n += 1;
            n % 40 == 10
        });
        assert_eq!(kept, all);
        assert!(asks <= clean * 3, "{asks} asks");

        // Another frame of each page lost from its repeat, which so adds what
        // the first lacked and is short itself.
        let mut n = 0;
        let (kept, _) = walk_with(1, 300, || {
            n += 1;
            n % 33 == 7
        });
        assert_eq!(kept, all);

        // One in the first page only, and nobody else to fill it.
        let mut n = 0;
        let (kept, _) = walk_with(1, 60, || {
            n += 1;
            n == 10
        });
        assert_eq!(kept, (1..=60).collect());

        // From nothing it is the newest page that comes, whole in the end.
        let mut n = 0;
        let (kept, _) = walk_with(0, 300, || {
            n += 1;
            n == 20
        });
        assert_eq!(kept, (269..=300).collect());
    }

    /// Silence, a whole reply, one that adds nothing, and a stretch that is
    /// never complete each settle it as they should.
    #[test]
    fn a_neighbors_walk_moves_on_only_from_what_is_settled() {
        let now = std::time::Instant::now();
        let mut walk = NeighborWalk::from(100, now);
        assert_eq!(walk.next_since(), 100);
        assert_eq!(walk.next_since(), 100, "no answer changes nothing");

        assert!(walk.note([1; 16], 150, true, now));
        assert!(!walk.note([1; 16], 150, false, now), "its other form reaches no further");
        assert_eq!(walk.next_since(), 100, "short, and brought something: once more");
        walk.note([1; 16], 150, false, now);
        assert_eq!(walk.next_since(), 150, "nothing added");
        assert!(!walk.note([1; 16], 150, false, now), "the last line again");
        assert_eq!(walk.next_since(), 150);

        for n in 0..ember::channel::CHANNEL_HISTORY_SYNC_MAX as i64 {
            walk.note([n as u8; 16], 200 + n, true, now);
        }
        assert_eq!(walk.next_since(), 231, "a whole reply lacks nothing");

        for n in 0..CATCH_UP_REPEATS {
            walk.note([n; 16], 300, true, now);
            assert_eq!(walk.next_since(), 231);
        }
        walk.note([9; 16], 300, true, now);
        assert_eq!(walk.next_since(), 300, "asked for often enough");

        // One second's lines, in both forms, fill a reply that gets nowhere.
        for n in 0..CATCH_UP_LINE_FRAMES {
            assert_eq!(walk.since, 300);
            walk.note([n as u8 / 2; 16], 300, true, now);
        }
        assert!(!walk.goes_on());
        assert_eq!(walk.next_since(), 301, "past it");
    }

    /// The stored mark waits for a neighbor still walking, not for one that has
    /// not been heard from in a while.
    #[test]
    fn a_neighbor_that_left_does_not_hold_the_catch_up_mark() {
        let now = std::time::Instant::now();
        let later = now + CATCH_UP_MARK_WAITS;
        let mut room = HashMap::new();
        for (peer, since, at) in [(1u8, 100, now), (2, 900, later), (3, 0, later)] {
            let mut walk = NeighborWalk::from(since, now);
            walk.note([peer; 16], since, false, at);
            room.insert([peer; 32], walk);
        }
        room.insert([4; 32], NeighborWalk::from(50, later));
        assert_eq!(settled_mark(&room, now), Some(100), "never answered, or from nothing: not counted");
        assert_eq!(settled_mark(&room, later), Some(900));
    }

    /// In a room joined with nothing held, a neighbor not asked yet is asked
    /// from nothing even once another newcomer's reply has set the room's
    /// mark, and in a later run the mark is where we left off. The mark waits
    /// for what is settled.
    #[tokio::test]
    async fn every_neighbor_of_a_new_member_is_asked_from_nothing_first() {
        let path = std::env::temp_dir().join(format!(
            "ember-catch-up-nothing-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let db = Arc::new(Database::open_at(&path).expect("open db"));
        let channel_id: [u8; 16] = rand::random();
        let channel = hex::encode(channel_id);
        db.insert_channel(&channel, &"ee".repeat(32), "Room", "public", false, None, None).unwrap();
        let mark = || db.channel_history_synced_through(&channel).unwrap();
        let (newcomer, regular) = ([1u8; 32], [2u8; 32]);
        let start = db.channel_catch_up_start(&channel, 0).unwrap();
        assert_eq!(next_catch_up_since(&db, channel_id, newcomer, start).await, 0);
        let told = |through: i64| CatchUpProgress { channel_id, peer: newcomer, through, line_id: [through as u8; 16] };
        assert!(note_catch_up_progress(told(5_000), true));
        assert!(note_catch_up_progress(told(5_010), true));
        assert_eq!(mark(), None, "nothing settled yet");
        assert_eq!(next_catch_up_since(&db, channel_id, newcomer, start).await, 5_000, "the same lines once more");
        note_catch_up_progress(told(5_000), false);
        note_catch_up_progress(told(5_010), false);
        assert_eq!(next_catch_up_since(&db, channel_id, newcomer, start).await, 5_010);
        assert_eq!(mark(), Some(5_010));
        assert_eq!(next_catch_up_since(&db, channel_id, regular, start).await, 0);
        // Hours on in the same run, one not asked yet is asked from the mark.
        let hours_ago = chrono::Utc::now().timestamp() - ROOM_IS_NEW_SECS;
        rooms_from_nothing().lock().insert(channel_id, hours_ago);
        assert_eq!(next_catch_up_since(&db, channel_id, [3u8; 32], start).await, 5_010);

        // As after a restart.
        forget_catch_up_frontiers(&channel_id);
        assert_eq!(next_catch_up_since(&db, channel_id, regular, start).await, 5_010);
        forget_catch_up_frontiers(&channel_id);
        let other: [u8; 16] = rand::random();
        assert_eq!(next_catch_up_since(&db, other, regular, 700).await, 700, "holds history, has no mark");
        forget_catch_up_frontiers(&other);
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    /// A page that more lines follow brings the reactions of its own stretch,
    /// and the last page all that came after.
    #[test]
    fn a_replys_reactions_go_as_far_as_its_lines() {
        assert_eq!(reaction_window_end(true, 700), 700);
        assert_eq!(reaction_window_end(false, 700), i64::MAX);
    }

    /// However many actions are kept, each goes in its turn, no moderator's
    /// faster than the owner takes them.
    #[test]
    fn kept_moderator_actions_all_go_a_few_of_each_moderators_at_a_time() {
        let action = |author: u8, n: u8| crate::storage::database::KeptModAction {
            msg_id: [n; 16],
            signed_at: i64::from(n),
            plain: [&[2u8][..], &[author; 32][..], &[1u8; 97][..]].concat(),
        };
        let owed: Vec<_> = (0..20).map(|n| action(1, n)).chain((20..24).map(|n| action(2, n))).collect();
        let (room, owner) = ([4u8; 16], [5u8; 32]);
        let mut resends = ModResends::default();
        let mut now = std::time::Instant::now();
        let mut sent = Vec::new();
        for _ in 0..7 {
            let (go, more) = resends.this_go(room, owed.clone(), now);
            for author in [1u8, 2] {
                let count = go.iter().filter(|action| action.plain[1] == author).count();
                assert!(count < ember::channel::CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC);
            }
            for action in &go {
                resends.sent(room, action.msg_id, now);
                sent.push(action.msg_id);
            }
            let ended = if more { ModResendGo::More } else { ModResendGo::Done };
            resends.ended(room, owner, ended, now);
            assert!(resends.rooms_due(now).is_empty(), "not again within the same second");
            now += MOD_RESEND_NEXT;
            assert_eq!(resends.rooms_due(now), if more { vec![(room, owner)] } else { Vec::new() });
        }
        assert_eq!(sent.len(), owed.len(), "each once");
        assert!(resends.unfinished.is_empty());
    }

    /// An owner no path reaches yet is tried again for a while, not for good.
    #[test]
    fn an_owner_not_reached_is_tried_again_for_a_minute() {
        let (room, owner) = ([6u8; 16], [7u8; 32]);
        let mut resends = ModResends::default();
        let start = std::time::Instant::now();
        let mut now = start;
        let mut tries = 0;
        resends.ended(room, owner, ModResendGo::Unreached, now);
        while !resends.unfinished.is_empty() {
            now += std::time::Duration::from_secs(1);
            if !resends.rooms_due(now).is_empty() {
                tries += 1;
                resends.ended(room, owner, ModResendGo::Unreached, now);
            }
        }
        assert_eq!(now - start, MOD_RESEND_FOR);
        assert_eq!(tries, 11);
    }

    /// A kept moderator action goes to the owner at once, then less and less
    /// often while they stay, and at once again when they come back.
    #[test]
    fn a_kept_moderator_action_is_resent_with_growing_waits() {
        let mut resends = ModResends::default();
        let (room, other, action) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        let start = std::time::Instant::now();
        assert!(resends.due(room, action, start));
        resends.sent(room, action, start);
        assert!(!resends.due(room, action, start + MOD_RESEND_WAIT / 2));
        let second = start + MOD_RESEND_WAIT;
        assert!(resends.due(room, action, second));
        resends.sent(room, action, second);
        assert!(!resends.due(room, action, second + MOD_RESEND_WAIT));
        assert!(resends.due(room, action, second + MOD_RESEND_WAIT * 2));
        let mut at = second;
        for _ in 0..40 {
            at += MOD_RESEND_MAX_WAIT;
            assert!(resends.due(room, action, at), "never longer than the longest wait");
            resends.sent(room, action, at);
        }
        resends.sent(other, action, at);
        resends.owner_returned(room);
        assert!(resends.due(room, action, at));
        assert!(!resends.due(other, action, at), "only the room they came back to");
    }

    /// A decoy sent first under a frame's id — junk, or a genuine frame of
    /// its own — cannot shut the real frame out; only the same plaintext
    /// proven before is refused as a replay.
    #[test]
    fn only_a_proven_plaintext_is_refused_under_its_id() {
        let id = [0x5Eu8; 16];
        let ban = b"ban: genuine moderator action";
        let decoy = b"reaction: the squatter's own valid frame";
        assert!(!gossip_plain_proven(&id, ban), "junk under the id proves nothing");
        note_gossip_proven(&id, decoy);
        assert!(!gossip_plain_proven(&id, ban), "a different genuine frame still gets through");
        note_gossip_proven(&id, ban);
        assert!(gossip_plain_proven(&id, ban), "its re-sealed replay does not");
        assert!(!gossip_plain_proven(&[0x5Fu8; 16], ban), "keyed to the id as well");
    }

    /// A v2 line whose text sanitising changed is dropped, so its legacy twin
    /// makes the row and the row keeps that signature; a legacy line in the
    /// same case is kept without one.
    #[test]
    fn a_v2_line_changed_by_sanitising_is_left_to_its_legacy_twin() {
        let frame = || ember::channel::ChatV2Frame {
            kind: ember::channel::EXT_KIND_CHAT_LINE,
            flags: 0,
            frame_id: [0x61; 16],
            signed_at: 1_800_000_000,
            signature: [0x62; 64],
            body: vec![1],
        };
        assert!(kept_chat_form(InboundChatForm::V2(frame()), false).is_none());
        assert!(matches!(
            kept_chat_form(InboundChatForm::V2(frame()), true),
            Some(KeptChatForm::V2(kept)) if kept == frame()
        ));
        assert!(matches!(
            kept_chat_form(InboundChatForm::Legacy([0x63; 64]), false),
            Some(KeptChatForm::Legacy(sig)) if sig.is_empty()
        ));
        assert!(matches!(
            kept_chat_form(InboundChatForm::Legacy([0x63; 64]), true),
            Some(KeptChatForm::Legacy(sig)) if sig == hex::encode([0x63; 64])
        ));
    }

    /// Only a frame that says something new goes on: a second form that does
    /// not pair with the first, or names another's line, never; a variant
    /// found held never, since it is an echo or a re-seal. A variant that
    /// pairs or makes the row does, which is the genuine v2 frame arriving
    /// behind one squatting on its envelope id.
    #[test]
    fn a_chat_frame_is_relayed_only_when_it_says_something_new() {
        let stored = || ChatLineIngest::Stored {
            row_id: 1,
            reply: Default::default(),
            member: None,
        };
        let paired = || ChatLineIngest::Paired {
            row_id: 1,
            text_changed: true,
        };
        for variant in [false, true] {
            assert!(!ChatLineIngest::Unpaired.relays(variant));
            assert!(!ChatLineIngest::NotAuthor.relays(variant));
            assert!(paired().relays(variant));
            assert!(stored().relays(variant));
        }
        assert!(ChatLineIngest::Known.relays(false));
        assert!(!ChatLineIngest::Known.relays(true));
    }

    /// The chat handler's admission reads the room's own flags from its row:
    /// a room this device owns applies the owner's strict rule with nothing
    /// held, a member's private room applies the settings record it holds, and
    /// a public room never admits by chat.
    #[test]
    fn a_chat_line_admits_its_author_only_where_the_room_allows_it() {
        use crate::network::ember::channel::{ChannelIdentity, OpenedUnder, CHANNEL_MSG_TTL_DEFAULT};
        use crate::storage::database::{Database, HeldChannelSettings};
        let path = std::env::temp_dir().join(format!(
            "ember-chat-admission-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&path);
        let db = Database::open_at(&path).expect("open db");
        let room = |visibility: &str, owner: bool| {
            let ident = ChannelIdentity::generate();
            let id_hex = hex::encode(ident.channel_id);
            db.insert_channel(
                &id_hex,
                &hex::encode(ident.pubkey),
                "Den",
                visibility,
                owner,
                owner.then_some(&[4u8; 32]),
                (visibility == "private").then_some(&[5u8; 32]),
            )
            .expect("insert channel");
            id_hex
        };
        let owned = room("private", true);
        let open = room("private", false);
        let strict = room("private", false);
        let public = room("public", false);
        assert!(db
            .ingest_channel_settings(
                &strict,
                &HeldChannelSettings {
                    signed_at: 10,
                    signature: [1; 64],
                    key_commitments: Vec::new(),
                    admission: 1,
                },
            )
            .unwrap());
        let of = |id: &str| ChatRosterRoom::of(&db.get_channel(id).unwrap().unwrap());
        assert_eq!(of(&owned), ChatRosterRoom { private: true, own_room: true });
        assert_eq!(of(&open), ChatRosterRoom { private: true, own_room: false });
        assert_eq!(of(&public), ChatRosterRoom { private: false, own_room: false });

        let now = 1_800_000_000;
        let admits = |id: &str, opened, ttl| chat_line_admits_author(&db, id, of(id), opened, ttl, now, now);
        assert!(admits(&open, OpenedUnder::Current, CHANNEL_MSG_TTL_DEFAULT), "nothing held: as before 1.7.5");
        assert!(!admits(&open, OpenedUnder::Current, 1), "a catch-up re-serve never admits");
        assert!(!admits(&open, OpenedUnder::Retired, CHANNEL_MSG_TTL_DEFAULT));
        assert!(!admits(&strict, OpenedUnder::Current, CHANNEL_MSG_TTL_DEFAULT), "the owner's tag 2 closes it");
        assert!(!admits(&owned, OpenedUnder::Current, CHANNEL_MSG_TTL_DEFAULT), "the owner applies its own");
        assert!(!admits(&public, OpenedUnder::Current, CHANNEL_MSG_TTL_DEFAULT));

        drop(db);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    /// The gossip handlers add a chat author to a roster in one place, behind
    /// [`chat_line_admits_author`]'s verdict, which the test above holds to
    /// the room's rule.
    #[test]
    fn chat_authors_reach_the_roster_through_one_admission_site() {
        let source = include_str!("channel_gossip.rs");
        let handlers = &source[..source.find(concat!("#[cfg(", "test)]")).expect("test module")];
        assert_eq!(handlers.matches(concat!("upsert_channel_member", "(")).count(), 1);
        assert_eq!(handlers.matches(concat!("chat_author_joins_gossip_roster", "(")).count(), 1);
        assert_eq!(
            handlers.matches(concat!("chat_line_admits_author", "(")).count(),
            2,
            "its definition and the chat handler"
        );
        let upsert = handlers.find(concat!("upsert_channel_member", "(")).unwrap();
        let gate = handlers[..upsert].rfind("joins_roster.then(").expect("gated on the verdict");
        assert!(upsert - gate < 160, "the upsert sits inside the verdict's gate");
    }
}
