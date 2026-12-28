//! The punch mailbox responder: answers hole-punch requests from the rendezvous
//! server, polling every tick while a transfer punch is in flight.

use super::*;

/// Idle cadence for the same poll, when no transfer punch is pending, so an
/// idle client does not poll every 3 s.
///
/// Under the server's `PUNCH_TTL` (30 s): a friend's chat or browse punch
/// toward us registers one entry and waits, and at 60 s most of those expired
/// before we ever looked, leaving the pair on the relay. Three polls a minute
/// is still a small share of the 60-a-minute general budget it is charged to.
const PUNCH_POLL_IDLE_SECS: u64 = 20;

/// Polls one idle tick makes while each returns a request: the most the
/// server holds for one identity. One a tick left all but the first of
/// several waiting requests to expire. Each costs a poll and an
/// acknowledgement of the general budget, so only a tick that finds requests
/// spends it.
const PUNCH_DRAIN_POLLS: usize = 8;

/// Requests from strangers, for a feed of ours, after which a tick stops
/// polling. The server queues two of those at once and serves the oldest
/// first, so past them any friend who was waiting has been served, and
/// strangers who ask again and again cannot keep us polling. A room
/// neighbour's, which the server does not count so, is not one of these.
const PUNCH_DRAIN_STRANGERS: usize = 3;

/// No further poll starts this long into a tick's, so requests kept back
/// until they end are not held up by a slow server.
const PUNCH_DRAIN_TIME: std::time::Duration = std::time::Duration::from_secs(5);

/// Budget for the responder's own dial toward the initiator.
///
/// Without one the only bound was quinn's 120 s idle timeout, while the poll
/// fires every 3 s. The dial mostly exists to open our NAT mapping toward the
/// initiator; the initiator's connect into our accept loop is what usually
/// lands, so a few seconds of handshake retransmits is all it needs.
const PUNCH_RESPOND_DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

/// How long a finished punch id keeps being skipped. The server re-serves an
/// entry until it is acked, so an ack that failed would otherwise have us
/// re-verify and re-dial the same request on every poll until it expires.
const PUNCH_HANDLED_LINGER: std::time::Duration = std::time::Duration::from_secs(60);

/// Bounds the in-flight table: a hostile mailbox handing out fresh ids cannot
/// grow it without limit.
const PUNCH_HANDLED_MAX: usize = 256;

/// Which punch requests this process is already answering, and whether a poll
/// is outstanding.
///
/// The server's re-poll hands back an entry still leased to us rather than
/// 404ing, so an unguarded 3 s poll answered one request with a fresh verify,
/// reciprocal register and QUIC dial on every tick it stayed in the mailbox.
#[derive(Default)]
struct PunchResponderGate {
    poll_in_flight: std::sync::atomic::AtomicBool,
    /// `None` while being handled, `Some(finished_at)` while lingering.
    punches: std::sync::Mutex<HashMap<String, Option<std::time::Instant>>>,
}

struct PunchPollGuard<'a>(&'a PunchResponderGate);

impl Drop for PunchPollGuard<'_> {
    fn drop(&mut self) {
        self.0
            .poll_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
    }
}

struct PunchClaim<'a> {
    gate: &'a PunchResponderGate,
    punch_id: String,
    /// Left for the next poll rather than finished.
    retry: bool,
}

impl PunchClaim<'_> {
    /// Let the next poll handle this request, which is not acknowledged. That
    /// ends with the server dropping the entry, half a minute after it was
    /// registered.
    fn leave_for_next_poll(mut self) {
        self.retry = true;
    }
}

impl Drop for PunchClaim<'_> {
    fn drop(&mut self) {
        let mut punches = self.gate.punches.lock().unwrap_or_else(|p| p.into_inner());
        if self.retry {
            punches.remove(&self.punch_id);
            return;
        }
        punches.insert(
            std::mem::take(&mut self.punch_id),
            Some(std::time::Instant::now()),
        );
    }
}

impl PunchResponderGate {
    fn try_begin_poll(&self) -> Option<PunchPollGuard<'_>> {
        self.poll_in_flight
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .ok()
            .map(|_| PunchPollGuard(self))
    }

    /// Take `punch_id` for handling, or `None` if it is already being handled
    /// or was finished within [`PUNCH_HANDLED_LINGER`].
    fn claim(&self, punch_id: &str) -> Option<PunchClaim<'_>> {
        let key = punch_id.to_ascii_lowercase();
        let mut punches = self.punches.lock().unwrap_or_else(|p| p.into_inner());
        punches.retain(|_, finished| {
            finished.is_none_or(|at| at.elapsed() < PUNCH_HANDLED_LINGER)
        });
        if punches.contains_key(&key) {
            return None;
        }
        if punches.len() >= PUNCH_HANDLED_MAX {
            // Evict a lingering entry, never one still in flight.
            let oldest = punches
                .iter()
                .filter_map(|(id, finished)| finished.map(|at| (at, id.clone())))
                .min()
                .map(|(_, id)| id);
            punches.remove(&oldest?);
        }
        punches.insert(key.clone(), None);
        Some(PunchClaim {
            gate: self,
            punch_id: key,
            retry: false,
        })
    }
}

fn punch_responder_gate() -> &'static PunchResponderGate {
    static GATE: std::sync::OnceLock<PunchResponderGate> = std::sync::OnceLock::new();
    GATE.get_or_init(PunchResponderGate::default)
}

/// Who a punch request is from, for the order they are answered in.
enum PunchFrom {
    /// Someone another task of ours waits on, or soon will, which answers it.
    Awaited,
    Friend([u8; 16]),
    Stranger,
}

/// Who a request is from: `for_feed` when it names a feed of ours, `awaited`
/// when another task waits on its sender, `room` when they are a neighbour in a
/// room, `friend` when they are one.
///
/// A neighbour's is left where it is: they may ask before our own room punch
/// starts waiting on them, and taken off the server here as a stranger's, it was
/// gone when that did.
///
/// A feed request is nobody's reply, so no other task answers it: a friend who
/// follows a feed of ours and asked for it was taken for one, or checked as a
/// friend's own request, which it does not match, and dropped.
fn punch_from(for_feed: bool, awaited: bool, room: bool, friend: Option<[u8; 16]>) -> PunchFrom {
    if !for_feed && (awaited || (room && friend.is_none())) {
        return PunchFrom::Awaited;
    }
    friend.map_or(PunchFrom::Stranger, PunchFrom::Friend)
}

/// Poll until no new request comes, `most` times at most. Each friend's is
/// handed to `on_friend` as it comes; strangers' are returned, to be answered
/// once the friends' are all under way.
async fn drain_punches<P, F>(
    most: usize,
    mut poll: P,
    from: impl Fn(&ember::relay::PunchInfo) -> PunchFrom,
    mut on_friend: impl FnMut(ember::relay::PunchInfo, [u8; 16]),
) -> Vec<ember::relay::PunchInfo>
where
    P: FnMut() -> F,
    F: std::future::Future<Output = Result<Option<ember::relay::PunchInfo>, String>>,
{
    let started = tokio::time::Instant::now();
    let mut seen = HashSet::new();
    let mut strangers = Vec::new();
    for _ in 0..most {
        let info = match poll().await {
            Ok(Some(info)) => info,
            Ok(None) => break,
            Err(e) => {
                tracing::trace!("Punch responder poll: {e}");
                break;
            }
        };
        // The server serves one again only when it has none it has not.
        if !seen.insert(info.punch_id.to_ascii_lowercase()) {
            break;
        }
        match from(&info) {
            PunchFrom::Awaited => {}
            PunchFrom::Friend(hash) => on_friend(info, hash),
            PunchFrom::Stranger => strangers.push(info),
        }
        if strangers.len() >= PUNCH_DRAIN_STRANGERS || started.elapsed() >= PUNCH_DRAIN_TIME {
            break;
        }
    }
    strangers
}

/// Tell the server this request is taken so it stops re-serving it.
async fn ack_taken(
    rv_url: &str,
    our_punch_hash: &[u8; 16],
    info: &ember::relay::PunchInfo,
    punch_secret: &[u8; 32],
) {
    if let Err(e) = ember::relay::ack_punch(
        rv_url,
        our_punch_hash,
        &info.punch_id,
        &info.capability,
        info.epoch,
        punch_secret,
    )
    .await
    {
        tracing::debug!("Punch responder: ack failed: {e}");
    }
}

pub(in crate::network) async fn on_punch_poll_tick(
    state: &NetworkState,
    settings: &AppSettings,
    friend_hashes: &crate::app_state::SharedFriendHashes,
    ember_hash: [u8; 16],
    ed25519_secret_key: [u8; 32],
    inbound_stream_tx: &mpsc::Sender<upload_server::InboundStreamRequest>,
    last_punch_poll: &mut Option<tokio::time::Instant>,
) {
    // Adaptive gate: poll every tick while a transfer punch is in
    // flight in either direction, otherwise fall back to the
    // historical idle cadence.
    //
    // Both roles need the fast cadence. The uploader polls to learn
    // where to dial; the downloader polls to find the uploader's
    // reciprocal registration and dial *out* itself, which is what
    // opens its own NAT mapping toward the uploader — without that
    // outbound packet the uploader's stream would be dropped by the
    // downloader's NAT.
    let now = tokio::time::Instant::now();
    // The TTL is honoured here, not only by the 5-minute cleanup tick: an
    // entry past it would hand a later social punch from that friend the
    // serve role, and keep this fast poll running for nothing.
    let live_punch_serve = || {
        state.friend_xfer_punch_serve.iter().filter(|(_, accepted)| {
            accepted.elapsed().as_secs()
                < crate::network::friend_transfer::FRIEND_XFER_PUNCH_SERVE_TTL_SECS
        })
    };
    let owe_serve_punch = live_punch_serve().next().is_some();
    let awaiting_punch = state.friend_xfer_attempts.values().any(|attempt| {
        matches!(attempt.transport, FriendXferTransport::Punch { .. })
            && now
                .duration_since(tokio::time::Instant::from_std(attempt.sent_at))
                .as_secs()
                < FRIEND_XFER_ATTEMPT_TIMEOUT_SECS
    });
    let idle_due = last_punch_poll.is_none_or(|last| {
        now.duration_since(last) >= std::time::Duration::from_secs(PUNCH_POLL_IDLE_SECS)
    });
    if !owe_serve_punch && !awaiting_punch && !idle_due {
        return;
    }

    // Poll signed v2 punch requests addressed to our registered
    // Ember identity. Only known friends are accepted; anonymous
    // LowID sources bypass punch and use relay.
    if !state.rendezvous_registered {
        return;
    }
    let (Some(_ext_ip), Some(broker)) = (state.external_ip, state.connection_broker.as_ref())
    else {
        return;
    };
    let Some(endpoint) = broker.quic_endpoint().cloned() else {
        return;
    };
    let gate = punch_responder_gate();
    // One poll at a time: a slow rendezvous must not have every 3 s tick
    // stack another request on top of the last.
    let Some(poll_guard) = gate.try_begin_poll() else {
        return;
    };
    *last_punch_poll = Some(now);

    // Friends we owe an uploader-role punch, keyed by the
    // same hashed rendezvous id the mailbox reports, so
    // the task can match without re-deriving.
    let punch_serve_friends: HashMap<String, [u8; 16]> = live_punch_serve()
        .map(|(hash, _)| (rendezvous::hashed_id(hash), *hash))
        .collect();
    let known_punch_friends: HashMap<String, [u8; 16]> = friend_hashes
        .read()
        .await
        .iter()
        .map(|hash| (rendezvous::hashed_id(hash), *hash))
        .collect();
    let our_punch_hash = ember_hash;
    let punch_secret = ed25519_secret_key;
    // The port we ask the initiator to dial back on IS
    // the QUIC port (opposite of the id above): this is
    // the payload value carried in the signed v2 punch record,
    // not the lookup key, and the initiator's
    // `punch_quic` call connects over QUIC — so it must
    // land on our actual QUIC socket, not the
    // NAT-probed KAD UDP port `nat_info.external_addr`
    // reflects. Behind a re-mapping NAT the bound port
    // isn't reachable either, hence the public one.
    let advertised_quic_port = advertised_quic_port(state).unwrap_or(state.tcp_port);
    let answering = Arc::new(PunchAnswering {
        rv_url: settings.rendezvous_url.clone(),
        endpoint,
        our_punch_hash,
        punch_secret,
        advertised_quic_port,
        our_nat_type: state.nat_info.nat_type,
        our_ext_addr: state.nat_info.external_addr,
        filter_incoming: settings.filter_incoming_connections,
        punch_serve_friends,
        room_neighbors: state
            .channel_neighbor_lookup_at
            .keys()
            .map(|pubkey| rendezvous::hashed_id(&ember::channel::channel_id_from_pubkey(pubkey)))
            .collect(),
        punch_cb_tx: inbound_stream_tx.clone(),
    });
    // The fast cadence polls again in three seconds as it is, and has a third
    // of the server's budget spent on it already.
    let polls = if owe_serve_punch || awaiting_punch { 1 } else { PUNCH_DRAIN_POLLS };
    tokio::spawn(async move {
        let strangers = drain_punches(
            polls,
            || ember::relay::poll_punch(&answering.rv_url, &our_punch_hash, &punch_secret),
            // A friend connect waiting on this friend's reply, or a room punch
            // on this neighbour, owns the entry: taking it here as a fresh
            // request answered a reply with another punch and left the waiting
            // side on its relay, and acknowledging a room entry deleted it
            // unseen.
            |info| {
                punch_from(
                    answering.is_for_feed(info),
                    ember::relay::punch_sender_awaited(&info.from_id),
                    answering.room_neighbors.contains(&info.from_id),
                    known_punch_friends.get(&info.from_id).copied(),
                )
            },
            // Each in a task of its own, so handling one (verify, reciprocal
            // register, dial) does not hold off the next poll.
            |info, friend_hash| {
                let Some(claim) = claim_punch(gate, &info) else { return };
                if answering.is_for_feed(&info) {
                    tokio::spawn(answering.clone().answer_follower(info, claim));
                } else {
                    tokio::spawn(answering.clone().answer_friend(info, friend_hash, claim));
                }
            },
        )
        .await;
        drop(poll_guard);
        for info in strangers {
            if let Some(claim) = claim_punch(gate, &info) {
                tokio::spawn(answering.clone().answer_follower(info, claim));
            }
        }
    });
}

/// `info` for handling, unless it is being handled or was just now.
fn claim_punch(
    gate: &'static PunchResponderGate,
    info: &ember::relay::PunchInfo,
) -> Option<PunchClaim<'static>> {
    let claim = gate.claim(&info.punch_id);
    if claim.is_none() {
        tracing::trace!("Punch responder: {} already being handled", info.punch_id);
    }
    claim
}

/// What answering the punch requests of one tick takes.
struct PunchAnswering {
    rv_url: String,
    endpoint: Arc<quinn::Endpoint>,
    our_punch_hash: [u8; 16],
    punch_secret: [u8; 32],
    advertised_quic_port: u16,
    our_nat_type: ember::nat::NatType,
    our_ext_addr: Option<SocketAddr>,
    filter_incoming: bool,
    /// Friends we owe an uploader-role punch, by the hashed id the mailbox
    /// reports.
    punch_serve_friends: HashMap<String, [u8; 16]>,
    /// Members we dial in the rooms we are in, by hashed id.
    room_neighbors: HashSet<String>,
    punch_cb_tx: mpsc::Sender<upload_server::InboundStreamRequest>,
}

/// The key of the friend `friend_hash`, from their request itself, whose
/// signature by it was checked as it was read. Looking it up as well cost a
/// call of the server's budget for each, and a request was dropped when that
/// was spent. `None` for an older server's, which carries none.
fn proven_key(info: &ember::relay::PunchInfo, friend_hash: &[u8; 16]) -> Option<[u8; 32]> {
    (info.proof_version == 4)
        .then_some(info.from_pubkey)
        .filter(|key| ember::crypto::node_id_from_ed25519_bytes(key) == Some(*friend_hash))
}

impl PunchAnswering {
    /// Whether `info` asks for a feed of ours.
    fn is_for_feed(&self, info: &ember::relay::PunchInfo) -> bool {
        let our_pubkey = ed25519_dalek::SigningKey::from_bytes(&self.punch_secret)
            .verifying_key()
            .to_bytes();
        crate::network::feed_reach::own_feed_for_capability(&our_pubkey, info.epoch, &info.capability).is_some()
    }

    /// A follower of a feed of ours who found no source for its list, a friend
    /// or not; or nobody we know, whose request is only taken off the server.
    async fn answer_follower(self: Arc<Self>, info: ember::relay::PunchInfo, claim: PunchClaim<'static>) {
        if !self.is_for_feed(&info) {
            ack_taken(&self.rv_url, &self.our_punch_hash, &info, &self.punch_secret).await;
            return;
        }
        let responder = crate::network::feed_reach::PunchResponder {
            rendezvous_url: self.rv_url.clone(),
            endpoint: self.endpoint.clone(),
            our_hash: self.our_punch_hash,
            our_secret: self.punch_secret,
            quic_port: self.advertised_quic_port,
            nat_type: self.our_nat_type.as_u8(),
            external_ip: self.our_ext_addr.map(|addr| addr.ip()),
            filter_incoming: self.filter_incoming,
        };
        if !crate::network::feed_reach::answer_feed_punch(responder, info).await {
            claim.leave_for_next_poll();
        }
    }

    /// A friend's chat, browse or transfer punch.
    async fn answer_friend(
        self: Arc<Self>,
        info: ember::relay::PunchInfo,
        friend_hash: [u8; 16],
        claim: PunchClaim<'static>,
    ) {
        let rv_url = self.rv_url.clone();
        let Self { our_punch_hash, punch_secret, advertised_quic_port, our_nat_type, our_ext_addr, .. } = *self;
        let pubkey = match proven_key(&info, &friend_hash) {
            Some(key) => Some(key),
            None => rendezvous::fetch_identity_pubkey_authenticated(
                &rv_url,
                &friend_hash,
                &our_punch_hash,
                &ed25519_dalek::SigningKey::from_bytes(&punch_secret)
                    .verifying_key()
                    .to_bytes(),
                &punch_secret,
            )
            .await
            .ok()
            .flatten(),
        };
        let expected_capability = match pubkey {
            Some(pubkey) => {
                let owner_pubkey = ed25519_dalek::SigningKey::from_bytes(&punch_secret)
                    .verifying_key()
                    .to_bytes();
                ember::crypto::derive_pairwise_presence_capability(
                    &punch_secret,
                    &pubkey,
                    &owner_pubkey,
                    info.epoch,
                )
            }
            _ => None,
        };
        if expected_capability != Some(info.capability) {
            // For a room we are both in: that punch's to take, as a neighbour's is.
            if self.room_neighbors.contains(&info.from_id) {
                claim.leave_for_next_poll();
                return;
            }
            ack_taken(&rv_url, &our_punch_hash, &info, &punch_secret).await;
            return;
        }
        let Ok(ip) = info.ip.parse::<std::net::IpAddr>() else {
            ack_taken(&rv_url, &our_punch_hash, &info, &punch_secret).await;
            return;
        };
        let routable = match ip {
            std::net::IpAddr::V4(v4) => !crate::security::is_special_use_v4(v4),
            std::net::IpAddr::V6(_) => !crate::security::is_private_ip(ip),
        };
        if !routable || info.port == 0 {
            tracing::debug!(
                "Punch responder: ignoring non-routable initiator {ip}:{}",
                info.port
            );
            ack_taken(&rv_url, &our_punch_hash, &info, &punch_secret).await;
            return;
        }
        let initiator_addr = SocketAddr::new(ip, info.port);
        // The listener's rule, as the friend asked for this and their own
        // connect into our accept loop is judged by it: a ban always holds,
        // the filter when it applies to incoming connections. The strict rule
        // for dials we start refused here what we had agreed to serve.
        match crate::network::ed2k::friend_connect::serve_punch_refusal(initiator_addr, self.filter_incoming) {
            None => {}
            Some(upload_server::ServeDialRefusal::Address(reason)) => {
                tracing::debug!("Punch responder: not dialling {initiator_addr}: {reason}");
                ack_taken(&rv_url, &our_punch_hash, &info, &punch_secret).await;
                return;
            }
            Some(upload_server::ServeDialRefusal::NotNow(reason)) => {
                tracing::debug!("Punch responder: {initiator_addr} waits for the next poll: {reason}");
                claim.leave_for_next_poll();
                return;
            }
        }
        tracing::info!(
            "Punch responder: reciprocating for initiator {} at {initiator_addr}",
            &info.from_id[..8.min(info.from_id.len())]
        );

        // Run beside the dial below rather than ahead of it: the initiator is
        // dialling us already, and two round-trips to the server before our
        // own packets opened the mapping used up its punch window. Its own
        // task, so a punched stream is not held back for them either.
        let reciprocate = {
            let rv_url = rv_url.clone();
            let info = info.clone();
            async move {
                // Ack means "taken", not "succeeded": the entry leaves the
                // mailbox now instead of being re-leased to us every 5 s while
                // we dial. A dial that then fails is not retried from here
                // either way — the initiator's own connect into our accept loop
                // is the other half of the punch.
                ack_taken(&rv_url, &our_punch_hash, &info, &punch_secret).await;
                // Reciprocate so the initiator's own `poll_punch`
                // (keyed on its own id) finds us and learns our
                // real external address to dial. The registered
                // port is our QUIC port, not `our_addr.port()`
                // (the KAD UDP NAT mapping) — the initiator
                // dials this port over QUIC, not UDP/KAD.
                if let Some(ext_addr) = our_ext_addr {
                    if let Err(e) = ember::relay::register_punch_with_ip(
                        &rv_url,
                        &our_punch_hash,
                        &friend_hash,
                        advertised_quic_port,
                        our_nat_type.as_u8(),
                        ext_addr.ip(),
                        &punch_secret,
                        &our_punch_hash,
                    )
                    .await
                    {
                        tracing::debug!("Punch responder: reciprocal register failed: {e}");
                    }
                } else {
                    tracing::debug!(
                        "Punch responder: no external address known yet, skipping reciprocal register"
                    );
                }
            }
        };
        tokio::spawn(reciprocate);

        // Also dial out ourselves. If this succeeds, treat
        // it as a normal inbound connection — we remain the
        // upload/server role at the eD2K protocol level
        // (the initiator sends OP_HELLO first regardless
        // of which side's transport-level `connect()` won
        // the race), so hand the punched stream to the
        // upload listener's inbound-stream path rather
        // than the download-adoption `kad_callback_tx`
        // (which has no consumer for a connection with no
        // matching active download / zero file hash). If
        // it fails, that's fine: the initiator's own
        // connect attempt may still land in our
        // already-running QUIC accept loop.
        //
        // The one exception is a punch we ourselves
        // agreed to as the *uploader* of a friend
        // transfer: there the friend is the downloader
        // and is waiting for OUR Hello, so this stream
        // must take the serve role instead. Without
        // this both sides would wait on each other.
        // There is a single punch mailbox per identity,
        // so this decision has to be made here rather
        // than by a second poller competing for the
        // same entries.
        let serve_friend = self.punch_serve_friends.get(&info.from_id).copied();
        // Pin to the initiator's node id: `friend_hash`
        // came from `known_punch_friends` keyed on
        // `info.from_id`, and the pairwise presence
        // capability was verified above, so the peer's
        // identity is established from a signed source
        // before we dial back.
        let dialed = tokio::time::timeout(
            PUNCH_RESPOND_DIAL_TIMEOUT,
            ember::broker::punch_quic_pinned(&self.endpoint, initiator_addr, &punch_secret, friend_hash),
        )
        .await
        .unwrap_or_else(|_| {
            Err(format!(
                "timed out after {}s",
                PUNCH_RESPOND_DIAL_TIMEOUT.as_secs()
            ))
        });
        match dialed {
            Ok((send, recv)) => {
                if serve_friend.is_some() {
                    tracing::info!(
                        "Punch responder: taking the serve role for friend transfer with {}",
                        &info.from_id[..8.min(info.from_id.len())]
                    );
                }
                let req = crate::network::ed2k::upload::InboundStreamRequest {
                    peer_addr: initiator_addr,
                    reader: Box::new(recv),
                    writer: Box::new(send),
                    serve_friend_ember_hash: serve_friend,
                    relayed: false,
                    friend_relay: false,
                };
                if let Err(e) = self.punch_cb_tx.try_send(req) {
                    tracing::debug!("Punch responder: dropping punched stream: {e}");
                }
            }
            Err(e) => {
                tracing::debug!(
                    "Punch responder: outbound punch to {initiator_addr} failed (initiator's own connect may still land): {e}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: &str, from: &str) -> ember::relay::PunchInfo {
        ember::relay::PunchInfo {
            punch_id: id.to_string(),
            from_id: from.to_string(),
            ip: "203.0.113.7".to_string(),
            port: 4672,
            nat_type: 0,
            capability: [0; 32],
            epoch: 0,
            proof_version: 4,
            register_ts: 0,
            register_nonce: [0; 16],
            register_sig: [0; 64],
            from_pubkey: [0; 32],
            target_id_raw_hex: String::new(),
        }
    }

    /// Drain a server that answers with `queue` in turn and then with
    /// nothing: the friends answered, the strangers kept, and the polls made.
    async fn drain(most: usize, queue: &[(&str, &str)]) -> (Vec<String>, Vec<String>, usize) {
        let (mut polls, mut friends) = (0usize, Vec::new());
        let strangers = drain_punches(
            most,
            || {
                let next = queue.get(polls).map(|(id, from)| request(id, from));
                polls += 1;
                async move { Ok(next) }
            },
            |info| match info.from_id.as_str() {
                "friend" => PunchFrom::Friend([1; 16]),
                "awaited" => PunchFrom::Awaited,
                _ => PunchFrom::Stranger,
            },
            |info, _| friends.push(info.punch_id),
        )
        .await;
        (friends, strangers.into_iter().map(|info| info.punch_id).collect(), polls)
    }

    #[tokio::test]
    async fn a_tick_polls_until_no_request_is_left() {
        let queue = [("a", "stranger"), ("b", "awaited"), ("c", "friend"), ("d", "friend")];
        let (friends, strangers, polls) = drain(PUNCH_DRAIN_POLLS, &queue).await;
        assert_eq!(friends, ["c", "d"], "answered as they come");
        assert_eq!(strangers, ["a"], "kept until the friends' are under way");
        assert_eq!(polls, 5, "until the server has none");

        assert_eq!(drain(PUNCH_DRAIN_POLLS, &[]).await.2, 1, "an idle tick polls once");
        assert_eq!(drain(1, &queue).await.2, 1, "and one on the fast cadence");
    }

    /// A friend who follows a feed of ours and asks for it is answered, ahead
    /// of strangers, even while something else waits on a reply of theirs.
    #[test]
    fn a_friends_feed_request_is_neither_a_reply_nor_a_strangers() {
        let friend = Some([1; 16]);
        for room in [false, true] {
            assert!(matches!(punch_from(true, false, room, friend), PunchFrom::Friend(_)));
            assert!(matches!(punch_from(true, true, room, friend), PunchFrom::Friend(_)));
            assert!(matches!(punch_from(false, true, room, friend), PunchFrom::Awaited), "the reply itself");
            assert!(matches!(punch_from(false, false, room, friend), PunchFrom::Friend(_)));
            assert!(matches!(punch_from(true, true, room, None), PunchFrom::Stranger), "for a feed of ours");
        }
        assert!(matches!(punch_from(false, false, false, None), PunchFrom::Stranger));
    }

    /// Neighbours who ask before our room punch waits on them are left for it,
    /// and do not use up the strangers' share before a friend is reached.
    #[tokio::test]
    async fn room_neighbours_are_left_and_do_not_end_the_polling() {
        let queue = ["r1", "r2", "r3", "r4", "friend"];
        let (mut polls, mut friends) = (0usize, 0);
        let strangers = drain_punches(
            PUNCH_DRAIN_POLLS,
            || {
                let next = queue.get(polls).map(|from| request(from, from));
                polls += 1;
                async move { Ok(next) }
            },
            |info| punch_from(false, false, info.from_id.starts_with('r'), (info.from_id == "friend").then_some([1; 16])),
            |_, _| friends += 1,
        )
        .await;
        assert_eq!((strangers.len(), friends, polls), (0, 1, 6));
    }

    #[test]
    fn a_friends_key_is_taken_from_their_request_only_when_it_is_theirs() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
        let friend = ember::crypto::node_id_from_ed25519_bytes(&key).unwrap();
        let info = ember::relay::PunchInfo { from_pubkey: key, ..request("a", "friend") };
        assert_eq!(proven_key(&info, &friend), Some(key));
        assert_eq!(proven_key(&info, &[9; 16]), None, "someone else's");
        assert_eq!(proven_key(&ember::relay::PunchInfo { proof_version: 3, ..info }, &friend), None, "none was proven");
    }

    #[tokio::test]
    async fn a_tick_stops_at_a_request_served_again() {
        let (_, strangers, polls) = drain(PUNCH_DRAIN_POLLS, &[("a", "stranger"), ("A", "stranger"), ("b", "friend")]).await;
        assert_eq!((strangers.len(), polls), (1, 2));
    }

    #[tokio::test]
    async fn strangers_and_a_full_queue_do_not_keep_a_tick_polling() {
        let ids: Vec<String> = (0..20).map(|n| n.to_string()).collect();
        let from = |who| ids.iter().map(|id| (id.as_str(), who)).collect::<Vec<_>>();
        let (_, strangers, polls) = drain(PUNCH_DRAIN_POLLS, &from("stranger")).await;
        assert_eq!((strangers.len(), polls), (PUNCH_DRAIN_STRANGERS, PUNCH_DRAIN_STRANGERS));
        let (friends, _, polls) = drain(PUNCH_DRAIN_POLLS, &from("friend")).await;
        assert_eq!((friends.len(), polls), (PUNCH_DRAIN_POLLS, PUNCH_DRAIN_POLLS));
    }

    #[test]
    fn only_one_poll_runs_at_a_time() {
        let gate = PunchResponderGate::default();
        let first = gate.try_begin_poll().expect("first poll");
        assert!(gate.try_begin_poll().is_none(), "second poll must wait");
        drop(first);
        assert!(gate.try_begin_poll().is_some(), "released on drop");
    }

    #[test]
    fn a_punch_being_handled_is_not_handled_again() {
        let gate = PunchResponderGate::default();
        let claim = gate.claim("AB12").expect("first claim");
        assert!(gate.claim("ab12").is_none(), "same id, any case, while in flight");
        assert!(gate.claim("cd34").is_some(), "other ids are independent");
        drop(claim);
        assert!(
            gate.claim("ab12").is_none(),
            "a just-finished id lingers so an unacked re-serve is skipped"
        );
    }

    /// One left for later is not taken for finished when the server serves it
    /// again.
    #[test]
    fn a_punch_left_for_the_next_poll_is_handled_then() {
        let gate = PunchResponderGate::default();
        gate.claim("ab12").expect("first claim").leave_for_next_poll();
        let again = gate.claim("ab12").expect("the next poll takes it");
        drop(again);
        assert!(gate.claim("ab12").is_none(), "and finishes it");
    }

    #[test]
    fn the_table_is_bounded_and_never_evicts_in_flight_work() {
        let gate = PunchResponderGate::default();
        let mut held = Vec::new();
        for i in 0..PUNCH_HANDLED_MAX {
            held.push(gate.claim(&format!("{i:x}")).expect("room left"));
        }
        assert!(gate.claim("fresh").is_none(), "full of in-flight work");
        held.pop();
        assert!(gate.claim("fresh").is_some(), "a lingering entry makes room");
        assert_eq!(gate.punches.lock().unwrap().len(), PUNCH_HANDLED_MAX);
    }
}
