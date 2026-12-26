//! Ember native UDP ingress: filtering, dispatch, and control messages.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;

/// IP-filter verdict for the Ember traffic the filter still covers: room
/// frames and EPX source exchange (see [`ember_non_dht_ip_filtered`]).
///
/// Fail-closed (`enabled && !ranges_ready`) is for *strangers*. Contacts we
/// already hold, just dialled, or introduced over a live session keep their
/// traffic while `ipfilter.dat` parses. Once ranges are ready, only a LAN/CGNAT
/// session introduction may bypass a real block.
///
/// `known_peer` and `session_introduced` read the routing table and the
/// session maps, so they are only asked when the verdict turns on them.
pub(super) fn ember_udp_ip_filter_allows(
    blocked: bool,
    fail_closed: bool,
    known_peer: impl FnOnce() -> bool,
    lan_or_cgnat: bool,
    session_introduced: impl FnOnce() -> bool,
) -> bool {
    if fail_closed {
        return known_peer() || session_introduced();
    }
    if blocked {
        return lan_or_cgnat && session_introduced();
    }
    true
}

/// The node ID of the verified contact behind the Noise session `session_key`
/// at `from`, if we hold one. An unverified gossip entry at the address names
/// whatever node ID its introducer chose, so crediting it would let a peer
/// charge its frames to someone else.
pub(super) fn verified_session_node_id(
    routing: &ember::dht::routing::RoutingTable,
    from: SocketAddr,
    session_key: &[u8; 32],
) -> Option<[u8; 16]> {
    routing
        .contact_at(from)
        .filter(|c| c.is_verified() && c.noise_pub == *session_key)
        .map(|c| c.node_id.0)
}

/// Security gate for inbound Ember-native UDP: unroutable sources, LAN/CGNAT
/// under `block_private_ips` (unless introduced over a live session), the ban
/// list and a per-IP rate limit. The event loop's Ember fast-path dispatches
/// *above* `handle_udp_packet` (so Ember keeps working while KAD is
/// disconnected), so without running these checks here a peer could drive
/// unbounded Noise handshakes — pure CPU for us — straight past flood
/// protection.
///
/// The user's IP filter is deliberately not applied here: this gate sees DHT
/// traffic, and the DHT does not use the filter (see
/// [`ember::dht::routing::RoutingTable::admits_addr`]). Room frames and EPX,
/// which share the transport, are filtered after decryption instead.
///
/// Returns `true` if the packet may be processed, `false` if it should be
/// dropped. Takes `&mut NetworkState` because the rate limiter records the
/// hit. The ban list is an IPv4 structure: it's enforced for any v4 /
/// v4-mapped source, while a genuinely v6-only Ember peer skips it but is
/// still rate-limited.
pub(super) fn ember_udp_recv_allowed(state: &mut NetworkState, from: SocketAddr) -> bool {
    if let Some(v4) = match from.ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    } {
        if crate::security::is_bogus_v4(v4) {
            debug!("Dropping Ember UDP from blocked IP {from}");
            return false;
        }
        if state.ip_filter.blocks_private()
            && crate::security::is_lan_or_cgnat_v4(v4)
            && !ember_session_introduced(state, v4, from.port())
        {
            debug!("Dropping Ember UDP from private IP {from} (block_private_ips)");
            return false;
        }
        if state.banned_ips.contains(&v4) {
            debug!("Dropping Ember UDP from banned peer {from}");
            state.ember_diagnostics.ember_udp_dropped_banned =
                state.ember_diagnostics.ember_udp_dropped_banned.saturating_add(1);
            return false;
        }
    }

    // Per-IP UDP rate limit on Ember's own window. Ember rides the KAD
    // socket, and while the two shared one counter an ordinary KAD exchange
    // with a dual-stack peer could spend the budget Ember needed to finish a
    // Noise handshake with that same peer, so it never became a DHT contact.
    // A peer either protocol has proven, or that we sent a request lately, is
    // "known" and gets the higher steady-state budget. One we only answered is
    // not: a forged KAD HELLO_REQ draws an answer too.
    let known_peer = kad_flood_known_peer(&state.routing_table, &state.flood_protection, from.ip())
        || ember_udp_is_known_peer(state, from);
    if ember_udp_over_rate(&mut state.flood_protection, &state.ember_transport, from, known_peer) {
        debug!("Rate limit exceeded for Ember UDP from {from}, dropping packet");
        state.ember_diagnostics.ember_udp_dropped_rate_limited =
            state.ember_diagnostics.ember_udp_dropped_rate_limited.saturating_add(1);
        return false;
    }
    true
}

/// Whether a datagram from `from` is over the rate its address is allowed.
///
/// One from a socket address holding a proven session is counted on the wider
/// budget a room transfer over that session needs. Everyone else, others behind
/// the same address included, is held to the ordinary ones.
fn ember_udp_over_rate(
    flood: &mut FloodProtection,
    transport: &ember::transport::EmberTransport,
    from: SocketAddr,
    known_peer: bool,
) -> bool {
    if transport.has_proven_session_at(&from) {
        flood.check_ember_session_rate_limit(from.ip())
    } else {
        flood.check_ember_rate_limit(from.ip(), known_peer)
    }
}

/// Whether the user's IP filter refuses the Ember traffic from `from` that is
/// not the DHT: room frames, which carry room file transfers, and EPX source
/// exchange. Both share the DHT's Noise transport, so they can only be told
/// apart after decryption; they keep the filter the DHT itself does without.
pub(super) fn ember_non_dht_ip_filtered(state: &NetworkState, from: SocketAddr) -> bool {
    let Some(v4) = (match from.ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }) else {
        return false;
    };
    let fail_closed = state.ip_filter.is_enabled() && !state.ip_filter.ranges_ready();
    let blocked = !fail_closed && state.ip_filter.is_blocked_readonly(v4);
    !ember_udp_ip_filter_allows(
        blocked,
        fail_closed,
        || ember_udp_is_known_peer(state, from),
        crate::security::is_lan_or_cgnat_v4(v4),
        || ember_session_introduced(state, v4, from.port()),
    )
}

/// Drive `EmberTransport` for an inbound Ember-magic UDP packet,
/// send any side-effect packets back over the same socket, and
/// update diagnostics + the pending-ping registry. Pure transport
/// state-machine work lives in `EmberTransport::dispatch_incoming`
/// so it can be exercised by `cargo test` over loopback UDP without
/// constructing a `NetworkState`.
/// Panic-isolating wrapper around [`handle_ember_native_udp_inner`]. A panic
/// while processing one packet must never tear down the whole network event
/// loop (which would be a remote DoS), so we catch it, log it, and let the
/// loop continue with the next event.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_ember_native_udp(
    socket: &UdpSocket,
    data: &[u8],
    from: SocketAddr,
    state: &mut NetworkState,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    local_index: &Arc<RwLock<LocalIndex>>,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
) {
    if let Err(p) = std::panic::AssertUnwindSafe(handle_ember_native_udp_inner(
        socket,
        data,
        from,
        state,
        transfer_manager,
        source_manager,
        local_index,
        db,
        app_handle,
        bandwidth_limiter,
    ))
    .catch_unwind()
    .await
    {
        error!(
            "Ember UDP handler panicked (recovered, network loop continues): {}",
            describe_panic(&*p)
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_ember_native_udp_inner(
    socket: &UdpSocket,
    data: &[u8],
    from: SocketAddr,
    state: &mut NetworkState,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    local_index: &Arc<RwLock<LocalIndex>>,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
) {
    let outcome = state.ember_transport.dispatch_incoming(data, from);

    if outcome.rejected {
        debug!("Ember transport rejected UDP packet from {from}");
        return;
    }

    // Classify the datagram after decrypt so EPX Exchange* does not land
    // in the Ember DHT row (and vice versa). Handshake-only packets and
    // transport Ping/Pong have no EPX control and no DHT app payload —
    // they are the cost of the Ember DHT channel, so they count as DHT.
    // A mixed datagram (DHT app + EPX control) is counted as DHT so the
    // same UDP packet is never billed twice.
    let is_epx = outcome.controls.iter().any(|c| {
        matches!(
            c,
            ember::transport::EmberControlMessage::ExchangeRequest
                | ember::transport::EmberControlMessage::ExchangeData { .. }
        )
    });
    if is_epx && outcome.app_payloads.is_empty() {
        state.epx_overhead.record_download(data.len() as u64);
    } else {
        state.ember_dht_overhead.record_download(data.len() as u64);
    }

    let reply_overhead = if is_epx && outcome.app_payloads.is_empty() {
        state.epx_overhead.clone()
    } else {
        state.ember_dht_overhead.clone()
    };
    for pkt in &outcome.responses {
        if let Err(e) = send_ember_udp(socket, pkt, from, &reply_overhead).await {
            debug!("Ember transport: failed to send packet to {from}: {e}");
        }
    }

    // DHT (and future Ember-native) frames ride the same Noise session
    // as the control Ping/Pong but are larger than the 10-byte control
    // frame, so the transport surfaces them here as `app_payloads` with
    // the peer's Noise key attached for the reply path.
    //
    // Plural because one datagram can yield more than one: an IK_INIT's
    // embedded request is withheld until the source address proves
    // routable, so it is released alongside whatever frame proved it.
    // Order is preserved within each list, but app payloads are drained
    // ahead of controls, so a deferred control released by a DHT frame is
    // handled after it. Nothing here depends on the relative order of the
    // two kinds.
    // Asked at most once per datagram, and only if it carries a room frame or
    // EPX; DHT frames never consult the filter.
    let mut non_dht_filtered = None;
    let mut refuse_non_dht = |state: &mut NetworkState| {
        let refused =
            *non_dht_filtered.get_or_insert_with(|| ember_non_dht_ip_filtered(state, from));
        if refused {
            debug!("Dropping Ember room/EPX frame from IP-filtered {from}");
            state.ember_diagnostics.ember_udp_dropped_filtered =
                state.ember_diagnostics.ember_udp_dropped_filtered.saturating_add(1);
        }
        refused
    };

    if let Some(remote_noise_pub) = outcome.remote_noise_pub {
        for payload in &outcome.app_payloads {
            let is_room_frame = matches!(
                payload.get(1).copied(),
                Some(ember::dht::messages::MSG_CHANNEL_MSG | ember::dht::messages::MSG_CHANNEL_RELAY)
            );
            if is_room_frame && refuse_non_dht(state) {
                continue;
            }
            handle_ember_dht_message(
                socket,
                payload,
                from,
                remote_noise_pub,
                state,
                db,
                app_handle,
                bandwidth_limiter,
            )
            .await;
        }
    }

    for control in outcome.controls {
        let is_epx = matches!(
            control,
            ember::transport::EmberControlMessage::ExchangeRequest
                | ember::transport::EmberControlMessage::ExchangeData { .. }
        );
        if is_epx && refuse_non_dht(state) {
            continue;
        }
        handle_ember_control_message(
            socket,
            control,
            from,
            outcome.remote_noise_pub,
            state,
            transfer_manager,
            source_manager,
            local_index,
        )
        .await;
    }
}

/// Handle one decoded Ember control frame.
///
/// Split out of `handle_ember_native_udp_inner` because a single datagram can
/// carry more than one: the frame that proves a source address routable also
/// releases whatever the peer's `IK_INIT` was holding. An early return has to
/// abandon just that frame, not the rest of the batch.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_ember_control_message(
    socket: &UdpSocket,
    control: ember::transport::EmberControlMessage,
    from: SocketAddr,
    // Static key of the session that decrypted this frame. Always `Some` for a
    // decoded control frame: `dispatch_incoming` only produces controls from
    // `Message` / `HandshakeComplete`, both of which set it.
    remote_noise_pub: Option<[u8; 32]>,
    state: &mut NetworkState,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    local_index: &Arc<RwLock<LocalIndex>>,
) {
    use ember::transport::EmberControlMessage;

    match control {
        EmberControlMessage::Ping { .. } => {
            state.ember_diagnostics.ember_pings_received = state
                .ember_diagnostics
                .ember_pings_received
                .saturating_add(1);
        }
        EmberControlMessage::Pong { nonce } => {
            state.ember_diagnostics.ember_pongs_received = state
                .ember_diagnostics
                .ember_pongs_received
                .saturating_add(1);

            if let Some((sent_at, tx)) = state.ember_pending_pings.remove(&nonce) {
                let _ = tx.send(sent_at.elapsed());
            } else {
                debug!(
                    "Ember transport: Pong nonce {nonce} from {from} did not match a pending ping"
                );
            }
        }
        EmberControlMessage::ExchangeRequest => {
            // Scope both the authentication check and the reply to the session
            // that actually decrypted this request. Sessions are keyed by
            // `(addr, static key)` and several identities can hold slots at one
            // address, so the address-scoped check would let an XX peer borrow a
            // neighbour's IK, and an unkeyed `prepare_outgoing` would seal the
            // answer to whichever session sorts highest — not the asker.
            let Some(session_key) = remote_noise_pub else {
                debug!("ember-udp: EPX exchange request from {from} carried no session key");
                return;
            };
            if !state
                .ember_transport
                .session_is_ik_authenticated(&from, &session_key)
            {
                debug!(
                    "ember-udp: refusing EPX exchange request from unauthenticated XX session {from}"
                );
                return;
            }
            if !check_and_record_udp_epx_rate(&mut state.ember_udp_epx_req_rate, from) {
                debug!(
                    "ember-udp: rate-limiting EPX ExchangeRequest from {from} ({} per {:?} window)",
                    ember::MAX_EPX_PACKETS_PER_CONNECTION,
                    EPX_UDP_RATE_WINDOW,
                );
                return;
            }
            state.ember_diagnostics.ember_exchange_requests_received = state
                .ember_diagnostics
                .ember_exchange_requests_received
                .saturating_add(1);

            // Answer with the datagram-sized build of our EPX payload, not
            // the TCP one: `MAX_EPX_PAYLOAD` (64KB) assumes a stream, and a
            // UDP reply over that budget is dropped by the receiver before
            // decryption — which looks like a successful send here and like
            // silence there. `build_udp_exchange_payload` packs the same
            // entries to `MAX_EPX_UDP_PAYLOAD` instead, so a busy node sends
            // fewer files rather than nothing at all.
            let payload_arc = state.ember_udp_payload.clone();
            // The builder honours the budget, so this is a backstop against a
            // future change to the framing overhead rather than an expected
            // path. Counted, because silently skipping is exactly the failure
            // mode this replaced.
            if payload_arc.len() > ember::MAX_EPX_UDP_PAYLOAD {
                state.ember_diagnostics.epx_udp_oversized_skipped = state
                    .ember_diagnostics
                    .epx_udp_oversized_skipped
                    .saturating_add(1);
                debug!(
                    "ember-udp: EPX payload unexpectedly over the datagram budget ({} bytes > {} budget); skipping ExchangeData reply to {from}",
                    payload_arc.len(),
                    ember::MAX_EPX_UDP_PAYLOAD,
                );
                return;
            }
            if payload_arc.is_empty() {
                debug!(
                    "ember-udp: no EPX payload built yet; skipping ExchangeData reply to {from}"
                );
                return;
            }
            let msg = EmberControlMessage::ExchangeData {
                payload: (*payload_arc).clone(),
            }
            .encode();
            match state
                .ember_transport
                .prepare_outgoing(from, Some(&session_key), &msg)
            {
                ember::transport::OutgoingResult::Ready { packet } => {
                    if let Err(e) = send_ember_udp(socket, &packet, from, &state.epx_overhead).await
                    {
                        debug!("ember-udp: failed to send ExchangeData reply to {from}: {e}");
                    } else {
                        state.ember_diagnostics.ember_exchange_sent = state
                            .ember_diagnostics
                            .ember_exchange_sent
                            .saturating_add(1);
                    }
                }
                // The session is established (we just decrypted the
                // request), so anything other than Ready is unexpected —
                // log and drop rather than queue a stale reply.
                _ => {
                    debug!("ember-udp: no ready session to answer ExchangeRequest from {from}");
                }
            }
        }
        EmberControlMessage::ExchangeData { payload } => {
            // Session-scoped for the same reason as `ExchangeRequest`: the
            // sources in this payload are trusted as far as the sender's
            // authentication goes, so it must be the sender's own.
            let Some(session_key) = remote_noise_pub else {
                debug!("ember-udp: EPX ExchangeData from {from} carried no session key");
                return;
            };
            if !state
                .ember_transport
                .session_is_ik_authenticated(&from, &session_key)
            {
                debug!(
                    "ember-udp: refusing EPX ExchangeData from unauthenticated XX session {from}"
                );
                return;
            }
            if !check_and_record_udp_epx_rate(&mut state.ember_udp_epx_rate, from) {
                debug!(
                    "ember-udp: rate-limiting EPX ExchangeData from {from} ({} per {:?} window)",
                    ember::MAX_EPX_PACKETS_PER_CONNECTION,
                    EPX_UDP_RATE_WINDOW,
                );
                return;
            }
            state.ember_diagnostics.ember_exchange_received = state
                .ember_diagnostics
                .ember_exchange_received
                .saturating_add(1);

            // Reuse the exact eD2K-TCP EPX ingestion path so UDP-delivered
            // source/peer hints get the same validation, dedup, AICH
            // pinning, relay-attestation verification and mesh learning.
            match ember::parse_exchange_payload(&payload) {
                Ok(result)
                    if !result.files.is_empty()
                        || !result.peers.is_empty()
                        || !result.relay_attestations.is_empty() =>
                {
                    let (entries, aich_roots) = ed2k::transfer::epx_result_to_entries(&result);
                    let ember_peers: Vec<(Ipv4Addr, u16)> =
                        result.peers.iter().map(|p| (p.ip, p.tcp_port)).collect();
                    // The Noise session proves who we are talking to but
                    // carries no Ember identity, so any relay attestations are
                    // charged against the routing table's binding for this
                    // address. A peer we hold no contact for stays uncharged,
                    // bounded by the global relay-pool cap alone.
                    let from_ember_hash =
                        verified_session_node_id(state.ember_dht.routing(), from, &session_key);
                    let we_are_unreachable = ember_tcp_firewalled(state);
                    let injected = handle_epx_sources(
                        state,
                        transfer_manager,
                        source_manager,
                        local_index,
                        &entries,
                        &aich_roots,
                        &ember_peers,
                        &result.relay_attestations,
                        from_ember_hash,
                        "ember-udp",
                        false,
                        we_are_unreachable,
                        &HashMap::new(),
                    )
                    .await;
                    debug!("ember-udp: ingested EPX from {from} ({injected} sources injected)");
                }
                Ok(_) => {
                    // Well-formed but empty (peer had nothing to share).
                }
                Err(e) => {
                    debug!("ember-udp: failed to parse EPX payload from {from}: {e}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ember::transport::{EmberTransport, OutgoingResult};

    fn transport(seed: u8) -> (EmberTransport, [u8; 32]) {
        let key = x25519_dalek::StaticSecret::from([seed; 32]);
        let public = x25519_dalek::PublicKey::from(&key).to_bytes();
        (EmberTransport::new(key.to_bytes(), public), public)
    }

    /// A room transfer's window arrives in one burst, and has to get past the
    /// gate ahead of the decrypt as well as the budget behind it. Only a proven
    /// session earns that: until it is one, and for others at the same address,
    /// the stranger's cap stands.
    #[test]
    fn a_transfer_window_passes_the_outer_gate_on_a_proven_session_only() {
        let (mut us, our_key) = transport(1);
        let (mut peer, _) = transport(2);
        let our_addr: SocketAddr = "80.1.1.1:4672".parse().unwrap();
        let peer_addr: SocketAddr = "80.2.2.2:4672".parse().unwrap();
        let window = ember::channel::XFER_WINDOW_BLOCKS;

        let OutgoingResult::HandshakeStarted { packet } = peer.prepare_outgoing(our_addr, Some(&our_key), b"hi") else {
            panic!("a first contact starts a handshake");
        };
        let answer = us.dispatch_incoming(&packet, peer_addr);
        let mut flood = FloodProtection::new();
        assert!(
            (0..window).any(|_| ember_udp_over_rate(&mut flood, &us, peer_addr, false)),
            "a handshake alone earns nothing: its address may be forged"
        );

        let mut proof = Vec::new();
        for reply in &answer.responses {
            proof.extend(peer.dispatch_incoming(reply, our_addr).responses);
        }
        for frame in &proof {
            us.dispatch_incoming(frame, peer_addr);
        }
        let mut flood = FloodProtection::new();
        let mut frames = ember::dht::protection::DhtProtection::new();
        for block in 0..window {
            assert!(!ember_udp_over_rate(&mut flood, &us, peer_addr, true), "block {block} at the gate");
            assert!(frames.allow_channel_frame(peer_addr.ip()), "block {block} behind it");
        }

        // Another socket behind the same address is still a stranger, with its
        // own allowance unspent.
        let neighbour = SocketAddr::new(peer_addr.ip(), 5000);
        assert!(!ember_udp_over_rate(&mut flood, &us, neighbour, false));
        assert!((0..window).any(|_| ember_udp_over_rate(&mut flood, &us, neighbour, false)));
        // And the session itself is capped too.
        assert!((0..1_000).any(|_| ember_udp_over_rate(&mut flood, &us, peer_addr, true)));
    }
}
