//! The Ember search tick: cold-join rendezvous lookups, driving Ember DHT
//! searches, publishes and maintenance pings, turning their results into
//! sources and search rows, and channel moderation and origin retries.

use super::*;

/// Whether a search query is past its time: its deadline, or, behind a
/// handshake, the handshake's own deadline with no session from it yet.
fn search_query_expired(
    request: &EmberSearchRequest,
    now: std::time::Instant,
    has_live_session: impl Fn(&std::net::SocketAddr, &[u8; 32]) -> bool,
) -> bool {
    now >= request.deadline
        || (request.handshake_deadline.is_some_and(|due| now >= due)
            && request
                .handshake_to
                .is_some_and(|(addr, key)| !has_live_session(&addr, &key)))
}

/// Whether `request` has outlived its node's own round-trip budget and is not
/// yet stalled. It still has until its fixed deadline to be answered.
fn lookup_query_due_to_stall(request: &EmberSearchRequest, now: std::time::Instant) -> bool {
    !request.stalled && request.stall_at.is_some_and(|due| now >= due) && now < request.deadline
}

#[allow(clippy::too_many_arguments)]
pub(in crate::network) async fn on_ember_search_tick(
    udp_socket: &Arc<UdpSocket>,
    state: &mut NetworkState,
    local_index: &Arc<RwLock<LocalIndex>>,
    settings: &AppSettings,
    dl_event_tx: &mpsc::Sender<DownloadEvent>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    credit_manager: &Arc<RwLock<CreditManager>>,
    stats_manager: &StatsManager,
    shared_banned_ips: &upload_server::SharedBannedIps,
    shared_ember_payload: &ember::SharedEmberPayload,
    ember_payload_generation: &ember::EmberPayloadGeneration,
    geoip: &crate::geoip::GeoIpReader,
    friend_hashes: &crate::app_state::SharedFriendHashes,
    ember_hash: [u8; 16],
    ed25519_pubkey: [u8; 32],
    ed25519_secret_key: [u8; 32],
    comment_manager: &Arc<RwLock<CommentManager>>,
    connect_serve_tx: &mpsc::Sender<upload_server::ConnectServeRequest>,
    identity: &Arc<crate::storage::identity::NodeIdentity>,
    pending_kad_callbacks: &upload_server::PendingKadCallbacks,
    spam_filter: &Arc<RwLock<crate::search::spam::SpamFilter>>,
) {

    // Cold join, and deliberately ahead of the idle guard below: a
    // node that cannot reach anyone has nothing in flight, so it
    // takes the early return every tick. The 60-second maintenance
    // tick owns this gate in steady state, but it evaluates first at
    // t≈0 — before KAD has decoded a single packet, so
    // `kad_has_fresh_contact` is false — and not again for a full
    // minute. That left the one cold-join path unused for the first
    // minute of every launch, and unused entirely by any session
    // shorter than that.
    //
    // Self-limiting: `looked_up_at` is only non-zero once a lookup
    // has actually started, after which this stops re-checking for
    // the rest of the session and the maintenance tick takes over.
    if state.ember_rendezvous_looked_up_at == 0 {
        maybe_start_ember_rendezvous_lookup(
            state,
            app_handle,
            settings.ember_native_enabled,
        );
    }

    // And dial what that lookup finds, for the same reason. The
    // bridge belongs to the 60-second maintenance tick, but the
    // lookup feeding it completes mid-interval, so a node that had
    // just learned the only peers it could reach waited out the rest
    // of the minute before trying them — 46s of a measured cold
    // start. Restricted to the starved case so a healthy node keeps
    // bridging on the maintenance cadence, and to its own small
    // budget and spacing so shortening the *latency* does not also
    // multiply the ping *rate* — see `EMBER_BRIDGE_FAST_MAX_PINGS`.
    // Gates are ordered cheapest first because this runs every
    // second; `verified_len` walks the table, so it goes last.
    if settings.ember_native_enabled
        && (!state.ember_noise_keys.is_empty()
            || !state.ember_keyless_peers.is_empty())
        && state
            .ember_bridge_fast_at
            .is_none_or(|at| at.elapsed() >= EMBER_BRIDGE_FAST_INTERVAL)
        && ember_dht_starved(state)
    {
        state.ember_bridge_fast_at = Some(std::time::Instant::now());
        run_ember_kad_bridge(
            udp_socket,
            state,
            false,
            EMBER_BRIDGE_FAST_MAX_PINGS,
        )
        .await;
    }

    // Message 1s our own handshakes still wait on, sent again (see
    // `MSG1_RESEND_AFTER`). Ahead of the idle guard: a handshake in
    // flight is not one of the maps it reads.
    for (addr, packet) in state.ember_transport.due_msg1_resends(std::time::Instant::now()) {
        if let Err(e) = send_ember_udp(udp_socket, &packet, addr, &state.ember_dht_overhead).await {
            debug!("Ember: resending handshake message 1 to {addr} failed: {e}");
        }
    }
    // And what a crossed dial held for a session that never proved itself,
    // over a fresh dial (see `CROSSING_HOLD`).
    for (addr, packet) in state.ember_transport.due_crossing_redials(std::time::Instant::now()) {
        if let Err(e) = send_ember_udp(udp_socket, &packet, addr, &state.ember_dht_overhead).await {
            debug!("Ember: redialling a crossed dial to {addr} failed: {e}");
        }
    }

    // Sessions in doubt since our address changed, a few a second. Not booked
    // as liveness pings: silence here may be ours and must not strike a contact.
    const SUSPECT_REDIALS_PER_TICK: usize = 8;
    for (addr, key) in state.ember_transport.take_suspects(std::time::Instant::now(), SUSPECT_REDIALS_PER_TICK) {
        if !ember_addr_ip_verdict(state, addr).refuses() {
            ping_ember_udp_peer(udp_socket, state, addr, Some(&key)).await;
        }
    }

    // Ahead of the idle guard: a queued lookup is not one of the maps it reads.
    top_up_awaited_target_lookups(udp_socket, state).await;

    // And a room left a moment ago, whose notice the maintenance tick would
    // only publish within the minute.
    if std::mem::take(&mut state.channel_departures_now) {
        publish_channel_departures(udp_socket, state, db, settings, identity).await;
    }

    // Key-epoch records whose target lookup has landed (see
    // `hold_key_record_in`); nothing to do while none has.
    if !state.ember_key_records_ready.is_empty() {
        publish_ready_key_records(udp_socket, state).await;
    }

    // Cheap when idle: the maps are empty unless an iterative
    // lookup, a publish, or a maintenance liveness ping is in
    // flight.
    if state.ember_dht_search_requests.is_empty()
        && state.ember_search.active_count() == 0
        && state.ember_dht_publish_requests.is_empty()
        && state.ember_publish.active_count() == 0
        && state.ember_dht_maint_pings.is_empty()
        && state.ember_pending_source_injections.is_empty()
        && state.ember_buddy_lookups.is_idle()
        && state.ember_pending_callback_connects.is_empty()
        && state.pending_direct_callbacks.is_empty()
        && state.ember_pending_proxy_overlay.is_empty()
        && state.ember_pending_keyword_results.is_empty()
        && state.ember_pending_channel_presence.is_empty()
        && state.ember_channel_presence_buffer.is_empty()
        && state.ember_pending_channel_moderation.is_empty()
        && state.ember_pending_channel_settings.is_empty()
        && state.ember_pending_channel_handoff.is_empty()
        && state.ember_pending_channel_epoch.is_empty()
        && state.ember_pending_channel_claim.is_empty()
        && state.ember_channel_ingest.is_none()
        // The batch publisher is on an entirely separate path from
        // the maps above — `flush_ember_batch_publish` only ever
        // writes `in_flight` — and `expire()` below is its only
        // reaper. Leaving it out of the guard meant that whenever
        // unacked batches were the only outstanding work (an idle
        // window with a warm table), abandoned batches piled up
        // with no ceiling and `ember_dht_stores_failed` never
        // moved, so acks and failures permanently disagreed.
        && state.ember_batch_publish.in_flight.is_empty()
    {
        return;
    }

    let now = std::time::Instant::now();

    // 1) Expire search queries unanswered too long, marking
    //    their shortlist entry failed: past their deadline, or, behind a
    //    handshake the peer has not answered, past the handshake's own.
    let transport = &state.ember_transport;
    let stale: Vec<u32> = state
        .ember_dht_search_requests
        .iter()
        .filter(|(_, r)| search_query_expired(r, now, |addr, key| transport.has_live_session(addr, key)))
        .map(|(wire_id, _)| *wire_id)
        .collect();

    let mut touched: HashSet<u32> = HashSet::new();

    // 0) Stall queries past their node's own round trips: the query goes out
    //    once more, the search asks someone else now, and the answer is still
    //    taken until the fixed deadline, so a slow node loses nothing it would
    //    have had before. Each stall backs the node's budget off; an answer in
    //    time resets it.
    let stalling: Vec<u32> = state
        .ember_dht_search_requests
        .iter()
        .filter(|(_, r)| lookup_query_due_to_stall(r, now))
        .map(|(wire_id, _)| *wire_id)
        .collect();
    for wire_id in stalling {
        let Some(req) = state.ember_dht_search_requests.get_mut(&wire_id) else {
            continue;
        };
        req.stalled = true;
        let frame = std::mem::take(&mut req.frame);
        let (search_id, per_search_req_id, addr, sent_at) =
            (req.search_id, req.per_search_req_id, req.sent_to, req.sent_at);
        let noise_pub = req.noise_pub;
        state.ember_lookup_rtt.note_cut_short(addr);
        let Some(search) = state.ember_search.get_mut(search_id) else {
            continue;
        };
        if !search.mark_stalled(per_search_req_id) {
            continue;
        }
        touched.insert(search_id);
        if frame.is_empty() || !search.note_resent(per_search_req_id) {
            continue;
        }
        if let Some(req) = state.ember_dht_search_requests.get_mut(&wire_id) {
            req.resent = true;
        }
        state.ember_transport.redial_if_silent(&addr, &noise_pub, sent_at);
        match state.ember_transport.prepare_outgoing(addr, Some(&noise_pub), &frame) {
            ember::transport::OutgoingResult::Ready { packet }
            | ember::transport::OutgoingResult::HandshakeStarted { packet } => {
                if let Err(e) = send_ember_udp(udp_socket, &packet, addr, &state.ember_dht_overhead).await {
                    debug!("Ember DHT search {search_id}: asking {addr} again failed: {e}");
                }
            }
            ember::transport::OutgoingResult::Queued => {}
            ember::transport::OutgoingResult::Error(e) => {
                debug!("Ember DHT search {search_id}: transport error asking {addr} again: {e}");
            }
        }
    }

    for wire_id in stale {
        if let Some(req) = state.ember_dht_search_requests.remove(&wire_id) {
            let failure = match req.handshake_to {
                Some((addr, key)) if !state.ember_transport.has_live_session(&addr, &key) => {
                    let query = state
                        .ember_search
                        .get(req.search_id)
                        .and_then(|s| s.pending_query(req.per_search_req_id));
                    // Judged against the table, at the address and key the
                    // query was sent to: the shortlist's copy of a contact
                    // learned from a `FOUND_NODE` never reads as verified, and
                    // that answer's sender chose the address it gave.
                    let verified = query
                        .and_then(|(node, _)| state.ember_dht.contact_for(&node))
                        .is_some_and(|c| c.is_verified() && c.addr == addr && c.noise_pub == key);
                    let is_page = query.is_some_and(|(_, is_page)| is_page);
                    if verified || is_page {
                        // A page's retry, or the next lookup to ask a contact we
                        // hold, would otherwise queue behind the same handshake
                        // until the transport's own sweep.
                        state
                            .ember_transport
                            .abandon_stalled_handshake(&addr, &key, req.sent_at);
                    } else if state.ember_last_inbound.is_some_and(|at| at >= req.sent_unix) {
                        // Only while somebody else is heard from: our own
                        // connection dropping says nothing about the address.
                        state.ember_contact_silence.rest(addr, key, now);
                    }
                    ember::dht::search::QueryFailure::HandshakeNeverCompleted
                }
                _ => ember::dht::search::QueryFailure::TimedOut,
            };
            let queried = state
                .ember_search
                .get(req.search_id)
                .and_then(|search| search.queried_contact(req.per_search_req_id));
            // Sent on a session we held, so its silence counts against the
            // session: a peer that restarted has lost its half of it.
            if let (None, Some(contact)) = (req.handshake_to, &queried) {
                state
                    .ember_transport
                    .note_unanswered(&contact.addr, &contact.noise_pub, req.sent_at);
            }
            let failed = state
                .ember_search
                .get_mut(req.search_id)
                .and_then(|search| search.mark_failed_with(req.per_search_req_id, failure));
            // Also hold it against the table, or the same dead lead
            // seeds the next lookup and stalls that one too — but
            // only when the peer has actually gone quiet. A lookup
            // answer can arrive under a request id this sweep is
            // not watching, and a busy peer often replies to
            // something else first.
            if let (Some(node_id), Some(queried)) = (failed, queried) {
                let last_seen =
                    state.ember_dht.contact_for(&node_id).map(|c| c.last_seen);
                if ember_ping_timeout_is_a_fault(last_seen, req.sent_unix) {
                    fault_ember_search_contact(state, &queried, req.sent_unix);
                }
            }
            touched.insert(req.search_id);
        }
    }

    // 2) Drive every search that had a timeout (send the next
    //    batch and/or resolve it if it has now converged).
    for search_id in touched {
        drive_ember_search(udp_socket, state, search_id).await;
    }

    // 2b) Retire searches that have converged or run past
    //     `SEARCH_TIMEOUT_SECS` without a wire event to notice it.
    //     Completion was only ever re-evaluated on a response, an
    //     expired query, or a dispatched batch, so a walk with
    //     nothing outstanding — every send in its first batch
    //     failed, or its last answer completed it — kept its search
    //     slot until the 120 s backstop below, twice the timeout it
    //     is backstopping. The slot is the scarce part: the cap
    //     counts held searches, not active ones, and background
    //     walkers alone (channel presence starts one a second, plus
    //     source lookups and bucket refreshes) can hold all 64 while
    //     most are already done, which then refuses the user's own
    //     search. Placed before the backstop so a reaped search is
    //     still streamed and emitted by steps 7 and 8 in this tick.
    //
    //     A walk with work left and nothing outstanding is driven
    //     instead: the driver gives up after a run of batches it
    //     could not dial, and with no query on the wire nothing else
    //     would ask the rest of its shortlist before the timeout.
    for search_id in state.ember_search.active_ids() {
        if state
            .ember_search
            .get(search_id)
            .is_some_and(|search| search.stalled())
        {
            drive_ember_search(udp_socket, state, search_id).await;
        } else {
            maybe_finish_ember_search(state, search_id);
        }
    }

    // 3) Backstop: reap searches the SearchManager considers
    //    long-expired and fail their still-waiting callers so
    //    no Tauri command hangs past the overall timeout. A
    //    given id is either a node- or value-lookup; draining
    //    both maps resolves whichever waiter exists.
    for search in state.ember_search.cleanup_expired() {
        record_ember_find_value_quality(&mut state.ember_diagnostics, &search);
        release_ember_search_state(state, app_handle, search.id);
    }

    // 4) Same lifecycle for publishes: expire unanswered
    //    STOREs (mark the target failed), drive the affected
    //    publishes, then backstop-reap long-expired ones.
    let stale_pubs: Vec<u32> = state
        .ember_dht_publish_requests
        .iter()
        .filter(|(_, r)| now >= r.deadline)
        .map(|(wire_id, _)| *wire_id)
        .collect();

    let mut touched_pubs: HashSet<u32> = HashSet::new();
    for wire_id in stale_pubs {
        if let Some(req) = state.ember_dht_publish_requests.remove(&wire_id) {
            if let Some(op) = state.ember_publish.get_mut(req.publish_id) {
                op.mark_failed(req.per_pub_req_id);
            }
            touched_pubs.insert(req.publish_id);
        }
    }

    for publish_id in touched_pubs {
        maybe_finish_ember_publish(state, publish_id);
    }

    for op in state.ember_publish.cleanup_expired() {
        let result = ember_publish_result(&op);
        crate::network::channel_membership::note_owner_snapshot_finished(state, op.id, result.stored_on);
        if let Some(tx) = state.ember_dht_pending_publishes.remove(&op.id) {
            let _ = tx.send(result);
        }
        state
            .ember_dht_publish_requests
            .retain(|_, r| r.publish_id != op.id);
    }

    // 5) Maintenance liveness pings: a PONG would have cleared
    //    the pending entry, so anything left past its deadline is
    //    an unanswered query. Count a failure against the
    //    contact and evict it once it has missed
    //    `MAX_FAILED_QUERIES` in a row.
    let expired: Vec<(u32, ember::dht::EmberNodeId, i64)> = state
        .ember_dht_maint_pings
        .iter()
        .filter(|(_, ping)| now > ping.deadline)
        .map(|(wire_id, ping)| (*wire_id, ping.node_id, ping.sent_unix))
        .collect();

    for (wire_id, node_id, sent_unix) in expired {
        state.ember_dht_maint_pings.remove(&wire_id);
        // Silence is also the answer to "was this lead real?", so
        // it is charged to whoever named it. Asked before the fault
        // gate, which only concerns contacts the table still holds:
        // a lead the table refused or has since dropped was probed
        // all the same. A lead that answered from the address it
        // was named at already settled its claim where the frame
        // arrived, so this is a no-op for it.
        state.ember_gossip_reputation.note_silent(&node_id);
        // A missing PONG is not evidence of a dead peer if the
        // peer has spoken to us since we asked. Every signed frame
        // refreshes `last_seen`, so a contact answering our
        // FIND_NODE, storing a record, or gossiping a PEER_LIST is
        // demonstrably alive — and only the PONG's own request id
        // clears this entry, so its reply arriving under any other
        // message type left the entry to expire and charged a
        // strike against a live contact. Three of those evict it.
        let last_seen = state.ember_dht.contact_for(&node_id).map(|c| c.last_seen);
        if !ember_ping_timeout_is_a_fault(last_seen, sent_unix) {
            continue;
        }
        // Silence a lookup has already been held against it for is not a
        // second strike, but the session is no better for that.
        // Nor is silence while nobody at all is heard.
        if ember_silence_counts(state, &node_id, sent_unix)
            && state
                .ember_contact_silence
                .take_strike(&node_id, sent_unix, chrono::Utc::now().timestamp())
        {
            fault_ember_contact(state, &node_id, "unresponsive");
        } else {
            drop_ember_contact_session(state, &node_id);
        }
    }

    // Batches whose ack never arrived: forget them so the map
    // stays bounded. The files they carried were never marked
    // published, so the next tick retries them — but count the
    // records, or the acked/failed pair on the diagnostics page
    // would show acks with no matching failures.
    //
    // This is also the only place a publish is *known* to have
    // reached the wire and failed, so it is where the backoff is
    // charged. Charging at selection instead penalised files whose
    // records the flush had discarded before sending.
    let lapsed: Vec<(bool, bool)> = state
        .ember_batch_publish
        .in_flight
        .values()
        .filter(|batch| now >= batch.deadline)
        .map(|batch| {
            (
                batch.carries_replication(),
                state.ember_dht.peer_answers_store_offers(&batch.node_id),
            )
        })
        .collect();
    for (replicated, takes_offers) in lapsed {
        state.ember_publish_pass.note_batch(replicated, takes_offers, false);
    }
    // Nor was anything heard of these on the session they went out on; see
    // `EmberTransport::note_unanswered`.
    for (node, sent_at) in state.ember_batch_publish.unheard(now) {
        if let Some(contact) = state.ember_dht.contact_for(&node) {
            state
                .ember_transport
                .note_unanswered(&contact.addr, &contact.noise_pub, sent_at);
        }
    }
    let abandoned = state.ember_batch_publish.expire(now);
    // A frame over a storer's budget is refused without an ack, so a batch that
    // went unanswered is paced at the default until the storer restates its
    // budget on its next ack or `PONG`.
    for node in state.ember_batch_publish.take_unanswered_peers() {
        state.ember_dht.forget_peer_store_budget(&node);
    }
    if !abandoned.is_empty() {
        state.ember_diagnostics.ember_dht_stores_failed = state
            .ember_diagnostics
            .ember_dht_stores_failed
            .saturating_add(abandoned.len() as u32);
        state.ember_diagnostics.ember_dht_replica_stores_failed = state
            .ember_diagnostics
            .ember_dht_replica_stores_failed
            .saturating_add(ember_replicated_count(&abandoned));
        let charge = !state.ember_batch_publish.nobody_heard(chrono::Utc::now().timestamp());
        for reference in abandoned {
            note_ember_store_attempt_failed(state, reference, None, now, charge);
        }
    }

    // Buddies we had to look up: sources whose buddy has answered since are
    // queued for the injection below, which now asks it for the callback.
    drive_buddy_lookups(udp_socket, state).await;

    // 6) Inject sources discovered by completed download source
    //    lookups (slice 9). Completion is detected synchronously
    //    in `maybe_finish_ember_search`, which buffers the parsed
    //    sources here for the async injection below.
    if !state.ember_pending_source_injections.is_empty() {
        let entries = std::mem::take(&mut state.ember_pending_source_injections);
        let we_are_unreachable = ember_tcp_firewalled(state);
        // Publishers refuse to connect back to a well-known port, so on one
        // the callback path is closed to us as surely as when firewalled.
        let no_connect_back =
            we_are_unreachable || !ember_callback_port_accepted(advertised_tcp_port(state));

        // Firewalled records that name a usable buddy, when we can
        // accept a TCP connect-back, take the Ember CALLBACK_REQ
        // path instead of being parked as LowToLowIp. An unusable
        // or unendorsed buddy falls through to the park path rather
        // than dropping the source — FIREWALLED exempts the record
        // from the storer's sender-IP bind, so an endpoint the
        // buddy did not sign for is a reflection target, not a
        // route.
        let mut epx_entries: Vec<([u8; 16], Vec<(Ipv4Addr, u16, u16, u8)>)> =
            Vec::new();
        let mut callback_jobs: Vec<([u8; 16], ember::dht::publish::DiscoveredSource)> =
            Vec::new();
        let mut relay_targets: HashMap<(Ipv4Addr, u16), ember::broker::RelayTarget> =
            HashMap::new();
        // Whether the target held for an address came from a record whose
        // buddy we could corroborate.
        let mut relay_target_trusted: HashMap<(Ipv4Addr, u16), bool> = HashMap::new();
        let now_ts = chrono::Utc::now().timestamp();
        for (fh, sources) in &entries {
            let mut rest = Vec::new();
            for src in sources {
                let buddy_blocked_or_banned = src.buddy.is_some_and(|b| {
                    state.banned_ips.contains(&b.ip)
                        || state.ip_filter.is_blocked(b.ip)
                });
                // The endorsement is signed under a key the
                // publisher supplies, so it names nobody on its
                // own. Require a node we have actually heard
                // from to hold this address and these keys.
                let buddy_corroborated = src
                    .buddy
                    .is_some_and(|b| state.ember_dht.buddy_endpoint_corroborated(&b));
                if ember_source_uses_callback(
                    src,
                    no_connect_back,
                    buddy_blocked_or_banned,
                    buddy_corroborated,
                    now_ts,
                ) {
                    callback_jobs.push((*fh, *src));
                } else {
                    if src.buddy.is_some_and(|b| {
                        !b.endorsement_covers(&src.publisher_id, now_ts)
                    }) {
                        state.ember_diagnostics.ember_dht_buddy_unendorsed = state
                            .ember_diagnostics
                            .ember_dht_buddy_unendorsed
                            .saturating_add(1);
                    } else if !buddy_corroborated && src.buddy.is_some() {
                        // Endorsement is well-formed but the named
                        // identity is not one we have met at that
                        // endpoint. It is looked up by its node
                        // id, and the source comes back through
                        // here once it answers; the relay path
                        // below is taken meanwhile.
                        state.ember_diagnostics.ember_dht_buddy_uncorroborated = state
                            .ember_diagnostics
                            .ember_dht_buddy_uncorroborated
                            .saturating_add(1);
                        if let Some(buddy) =
                            unmet_buddy_of(state, src, no_connect_back, buddy_blocked_or_banned, now_ts)
                        {
                            state.ember_buddy_lookups.want(buddy, *fh, Some(*src), now);
                        }
                    }
                    if src.flags & ember::SOURCE_FLAG_FIREWALLED != 0 {
                        // The node id is the record's signer, so a relay
                        // pinned to it reaches that publisher or nobody. A
                        // firewalled record is not bound to its sender's
                        // address, so anyone can sign one naming this one:
                        // a record whose buddy we corroborated wins, and two
                        // that disagree at the same trust pin nothing, which
                        // dials the address as an unpinned relay always has.
                        let key = (src.ip, src.tcp_port);
                        let target = ember::broker::RelayTarget {
                            quic_port: src.quic_port,
                            node_id: (src.publisher_id != [0u8; 16]).then_some(src.publisher_id),
                        };
                        let trusted = buddy_corroborated
                            && src
                                .buddy
                                .is_some_and(|b| b.endorsement_covers(&src.publisher_id, now_ts));
                        match relay_target_trusted.get(&key).copied() {
                            None => {
                                relay_targets.insert(key, target);
                                relay_target_trusted.insert(key, trusted);
                            }
                            Some(false) if trusted => {
                                relay_targets.insert(key, target);
                                relay_target_trusted.insert(key, true);
                            }
                            Some(held_trusted) if held_trusted == trusted => {
                                if relay_targets.get(&key) != Some(&target) {
                                    relay_targets.insert(key, ember::broker::RelayTarget::default());
                                }
                            }
                            Some(_) => {}
                        }
                    }
                    rest.push((src.ip, src.tcp_port, src.udp_port, src.flags));
                }
            }
            if !rest.is_empty() {
                epx_entries.push((*fh, rest));
            }
        }

        // (a) Record every discovered source in the source manager.
        //     This is what lets a *pending* no-seed download (started
        //     purely by ed2k hash) get promoted below — there is no
        //     server/KAD here to drive promotion — and it stores the
        //     connect options so the eventual c2c dial can obfuscate
        //     when the source advertised it. An honest storer bound
        //     the record's IP to its publisher's sender address, but a
        //     responder need not be honest, so `parse_ember_source_records`
        //     caps what one responder can name; the filter and ban
        //     checks below still apply to every address.
        {
            let mut sm = source_manager.write().await;
            for (fh, sources) in &entries {
                for src in sources {
                    if state.ip_filter.is_blocked(src.ip)
                        || state.banned_ips.contains(&src.ip)
                    {
                        continue;
                    }
                    // Firewalled records are reached by CALLBACK_REQ
                    // or parked as LowToLowIp. SourceManager has no
                    // firewalled bit, so registering the claimed NAT
                    // IP would let pending promotion TCP-dial it.
                    if !ember_source_is_sm_dialable(src) {
                        continue;
                    }
                    let connect_options =
                        if src.flags & ember::SOURCE_FLAG_OBFUSCATION != 0 {
                            0x02
                        } else {
                            0
                        };
                    sm.register_source_full_opts(
                        *fh,
                        src.ip,
                        src.tcp_port,
                        src.udp_port,
                        src.user_hash.unwrap_or([0u8; 16]),
                        connect_options,
                        Some(crate::types::SourceOrigin::Ember),
                    );
                }
            }
        }

        // (b) Inject HighID / uncallable-firewalled sources into
        //     already-active transfers. Reuses the EPX/KAD ingest.
        if !epx_entries.is_empty() {
            handle_epx_sources(
                state,
                transfer_manager,
                source_manager,
                &epx_entries,
                &[],
                // Our own DHT lookup results, not a peer's forward.
                None,
                "ember-dht",
                ember::ingest::SourceTeller::OwnLookup,
                we_are_unreachable,
                &relay_targets,
            )
            .await;
        }

        // (b2) Firewalled sources with a signed buddy: park as
        //      WaitCallbackKad and send CALLBACK_REQ.
        if !callback_jobs.is_empty() {
            let crypt_options = if settings.obfuscation_enabled {
                0x03
            } else {
                0
            };
            let searcher_tcp = advertised_tcp_port(state);
            let searcher_uh = state.user_hash;
            let mut callback_tids: Vec<String> = Vec::new();
            for (fh, src) in callback_jobs {
                let Some(buddy) = src.buddy else {
                    continue;
                };
                if buddy.udp_port == 0
                    || state.ip_filter.is_blocked(buddy.ip)
                    || state.banned_ips.contains(&buddy.ip)
                    || crate::security::is_special_use_v4(buddy.ip)
                {
                    continue;
                }
                // Same defence-in-depth as the address checks
                // above: the selection loop already required it,
                // but nothing may open a handshake to an endpoint
                // its owner did not sign for. Both halves are
                // re-checked — the endorsement proves the trailer
                // was not tampered with after signing, and the
                // corroboration proves the signing key belongs to
                // a node we have actually reached at this address
                // rather than one the publisher minted.
                if !buddy.endorsement_covers(&src.publisher_id, now_ts)
                    || !state.ember_dht.buddy_endpoint_corroborated(&buddy)
                {
                    continue;
                }
                // Infallible once the endorsement verified — the
                // key had to decompress for that.
                let Some(buddy_id) = buddy.node_id() else {
                    continue;
                };
                if src.publisher_id == [0u8; 16] {
                    continue;
                }
                let Some(token) = src.callback_token.filter(|t| *t != [0u8; 16]) else {
                    continue;
                };
                let matching_ids = {
                    let mgr = transfer_manager.read().await;
                    let hash_hex = hex::encode(fh);
                    let mut ids = matching_active_transfer_ids_for_hash(
                        state, &mgr, &hash_hex,
                    );
                    for (tid, pd) in &state.pending_downloads {
                        if pd.file_hash == hash_hex && !ids.contains(tid) {
                            ids.push(tid.clone());
                        }
                    }
                    ids
                };
                for tid in &matching_ids {
                    let pfs = state.per_file_sources.entry(tid.clone()).or_insert_with(
                        || ed2k::sources::PerFileSourceList::new(fh, state.max_sources_per_file),
                    );
                    let added = pfs.add_source_with_identity(
                        src.ip,
                        src.tcp_port,
                        src.udp_port,
                        src.user_hash,
                    );
                    if added {
                        pfs.mark_via_ember(src.ip, src.tcp_port, src.user_hash);
                    }
                    let relaying = pfs.sources.iter().any(|s| {
                        s.ip == src.ip
                            && s.tcp_port == src.tcp_port
                            && matches!(s.state, ed2k::sources::DownloadSourceState::EmberRelay)
                    });
                    pfs.set_ember_callback_buddy(
                        src.ip,
                        src.tcp_port,
                        buddy.ip,
                        buddy.udp_port,
                        buddy.noise_pub,
                        buddy_id,
                        src.publisher_id,
                        src.user_hash,
                        src.callback_token,
                        buddy.endorsed_until,
                        added,
                    );
                    // A rediscovered record does not restore the budget, so
                    // an unverified row whose callbacks ran out stayed parked
                    // for good. The buddy vouched for this publisher, so the
                    // relay may be pinned to it.
                    if pfs.callback_route_exhausted_at(src.ip, src.tcp_port, src.user_hash)
                        && ember_firewalled_source_should_broker(src.flags, src.ip, src.tcp_port)
                    {
                        let target = ember::broker::RelayTarget {
                            quic_port: src.quic_port,
                            node_id: Some(src.publisher_id),
                        };
                        if relaying
                            || start_ember_low_to_low_broker(state, tid, fh, src.ip, src.tcp_port, target).await
                        {
                            if let Some(pfs) = state.per_file_sources.get_mut(tid) {
                                pfs.set_ember_relay(src.ip, src.tcp_port, src.user_hash);
                            }
                        }
                    }
                }
                // Also when every download it is for has the peer connected.
                if matching_ids
                    .iter()
                    .all(|tid| ed2k::multi_source::has_live_session(tid, src.user_hash, src.ip))
                {
                    continue;
                }
                {
                    let mut mgr = transfer_manager.write().await;
                    for tid in &matching_ids {
                        let ip_s = upload_server::kad_callback_display_key(
                            src.ip,
                            src.user_hash,
                        );
                        if !mgr.has_source_detail_for_ip(tid, &ip_s) {
                            mgr.update_source_detail(
                                tid,
                                crate::types::SourceInfo {
                                    ip: ip_s.clone(),
                                    port: src.tcp_port,
                                    status: crate::types::SourceStatus::WaitCallback,
                                    queue_rank: None,
                                    speed: 0,
                                    transferred: 0,
                                    client_software: String::new(),
                                    peer_name: String::new(),
                                    available_parts: None,
                                    total_parts: None,
                                    country_code: crate::geoip::lookup_country(
                                        geoip,
                                        std::net::IpAddr::V4(src.ip),
                                    ),
                                    user_hash: src.user_hash,
                                    origin: Some(crate::types::SourceOrigin::Ember),
                                    placeholder: true,
                                    browsable: None,
                                    friend_hash: None,
                                },
                            );
                        }
                        state.callback_row_pending_since.insert(
                            (tid.clone(), ip_s, src.tcp_port),
                            std::time::Instant::now(),
                        );
                        if !callback_tids.contains(tid) {
                            callback_tids.push(tid.clone());
                        }
                    }
                }
                if send_ember_callback_req(
                    udp_socket,
                    state,
                    buddy.ip,
                    buddy.udp_port,
                    buddy.noise_pub,
                    buddy_id,
                    ember::dht::EmberNodeId(src.publisher_id),
                    fh,
                    searcher_tcp,
                    crypt_options,
                    searcher_uh,
                    token,
                )
                .await
                {
                    for tid in &matching_ids {
                        if let Some(pfs) = state.per_file_sources.get_mut(tid) {
                            pfs.mark_callback_requested(
                                src.ip,
                                src.tcp_port,
                                src.user_hash,
                            );
                        }
                    }
                    register_or_refresh_pending_kad_callback(
                        pending_kad_callbacks,
                        src.ip,
                        src.tcp_port,
                        fh,
                        src.user_hash,
                        crate::types::SourceOrigin::Ember,
                    )
                    .await;
                    info!(
                        "Sent Ember CALLBACK_REQ to buddy {}:{} for source {}:{} file {}",
                        buddy.ip,
                        buddy.udp_port,
                        src.ip,
                        src.tcp_port,
                        hex::encode(fh),
                    );
                }
            }
            for tid in callback_tids {
                let _ = app_handle.emit(
                    "transfer:sources-updated",
                    serde_json::json!({ "transfer_id": tid }),
                );
            }
        }

        // (c) Promote any pending no-seed download for these hashes
        //     now that a live source exists for it.
        let pending_tids: Vec<String> = {
            let mut tids: Vec<String> = Vec::new();
            for (fh, _) in &entries {
                let hash_hex = hex::encode(fh);
                for (tid, pd) in &state.pending_downloads {
                    if pd.file_hash == hash_hex && !tids.contains(tid) {
                        tids.push(tid.clone());
                    }
                }
            }
            tids
        };
        for tid in pending_tids {
            let _ = try_start_pending_download_from_known_sources(
                state,
                &tid,
                transfer_manager,
                source_manager,
                credit_manager,
                bandwidth_limiter,
                dl_event_tx,
                app_handle,
                settings,
                shared_ember_payload,
                ember_payload_generation,
                shared_banned_ips,
                geoip,
                friend_hashes,
                ember_hash,
                ed25519_pubkey,
                ed25519_secret_key,
                &stats_manager.sx_counters,
                &stats_manager.epx_counters,
            )
            .await;
        }
    }

    drain_ember_callback_connects(state, connect_serve_tx).await;

    // 7) Stream keyword hits out of lookups that are still walking.
    //    A lookup on a cold table can run most of the 60-second cap
    //    before its neighbourhood settles, and buffering until then
    //    would leave KAD rows on screen with nothing from Ember.
    //    Cadence matches the KAD path: a rebuild on the first record,
    //    then every 20, or what has gathered once two seconds pass.
    if !state.ember_keyword_searches.is_empty() {
        let search_ids: Vec<u32> =
            state.ember_keyword_searches.keys().copied().collect();
        for search_id in search_ids {
            // The walks feeding a search stream with it: their records join
            // the search's only when they finish, and the rows of their keys
            // should not wait for that.
            let feeding = ember_feeding_walks(&state.ember_search, search_id);
            let Some((gathered, nodes_contacted)) = state.ember_search.get(search_id).map(|s| {
                feeding
                    .iter()
                    .filter_map(|walk| state.ember_search.get(*walk))
                    .fold((s.results.len(), s.queried_count()), |(records, nodes), w| {
                        (records + w.results.len(), nodes + w.queried_count())
                    })
            }) else {
                continue;
            };
            let Some(cursor) = state
                .ember_keyword_searches
                .get(&search_id)
                .map(|kw| kw.last_streamed_count)
            else {
                continue;
            };
            // Progress first, and on every tick rather than only
            // when a batch is due: an Ember-only search on a cold
            // table can walk most of the 60-second cap before its
            // first record, and the search page's spinner has
            // nothing else to say during it. KAD reports this from
            // its own sweep, so Ember-only searches were the one
            // case that showed a bare spinner. Only for those: beside a KAD
            // leg the two counts took turns on the same line.
            let kad_reporting = |request_id: u64| {
                state
                    .pending_keyword_searches
                    .values()
                    .any(|pending| pending.request_id == request_id)
            };
            if let Some(kw) = state
                .ember_keyword_searches
                .get(&search_id)
                .filter(|kw| !kad_reporting(kw.request_id))
            {
                let _ = app_handle.emit(
                    "search-progress",
                    SearchProgressEvent {
                        request_id: kw.request_id,
                        nodes_contacted,
                        results_so_far: kw.streamed_files.len(),
                        // The same two labels KAD's phases carry, so
                        // the page's existing strings cover this
                        // without a phase vocabulary of its own.
                        // Ember runs one combined walk, so the
                        // distinction is "has anything come back
                        // yet" rather than a state machine.
                        phase: if gathered == 0 { "Lookup" } else { "Fetch" }
                            .to_string(),
                    },
                );
            }
            // A row held back for the next rebuild (see `ember_stream_rows`)
            // gets it on the next tick, whether or not new records are due.
            let Some(kw) = state.ember_keyword_searches.get_mut(&search_id) else {
                continue;
            };
            let due = super::search_poll_tick::kad_keyword_batch_due(
                cursor,
                gathered,
                kw.last_streamed_at.elapsed(),
            );
            if !due && !ember_rows_held(&kw.streamed_publishers) {
                continue;
            }
            // Advanced even when the rows below all fail the query
            // filter: those records have been considered, and not
            // moving the cursor would re-examine them every tick.
            kw.last_streamed_count = gathered;
            kw.last_streamed_at = std::time::Instant::now();
            // Every slice is a rebuild over all the walk has gathered: a
            // row's count is the publishers agreeing with its plurality
            // digest, which only the whole set can say, so each batch is a
            // total. Each record is read once, and the rows folded from the
            // readings.
            let walks: Vec<u32> = std::iter::once(search_id).chain(feeding.iter().copied()).collect();
            let reader = EmberRecordReader::new(&kw.keywords, kw.query_expr.as_ref());
            for walk in &walks {
                if let Some(search) = state.ember_search.get_mut(*walk) {
                    read_ember_keyword_records(search, &reader);
                }
            }
            let built = fold_ember_keyword_rows(ember::dht::search::within_shares(
                walks
                    .iter()
                    .filter_map(|walk| state.ember_search.get(*walk))
                    .flat_map(ember_keyword_readings),
            ));
            let results = ember_stream_rows(&mut kw.streamed_publishers, built);
            // Streamed pages deliberately do not seed the enforced
            // digest map. A rebuild part-way through the walk can find
            // two early publishers "agreeing" on a digest the finished
            // walk may well contradict — and the closing batch below
            // re-derives every plurality across *all* records anyway.
            // Pinning here only risked enforcing the partial answer,
            // which fails completion for good.
            let batch = EmberKeywordResultBatch {
                request_id: kw.request_id,
                results,
                keywords: kw.keywords.clone(),
                file_type_filter: kw.file_type_filter.clone(),
                min_size: kw.min_size,
                max_size: kw.max_size,
                file_extension: kw.file_extension.clone(),
                min_availability: kw.min_availability,
                final_batch: false,
            };
            if batch.results.is_empty() {
                continue;
            }
            state.ember_pending_keyword_results.push(batch);
        }
    }

    // 8) Emit keyword search results gathered by Ember DHT keyword
    //    lookups (slice 10) — the streamed batches queued above and
    //    the closing one queued by `maybe_finish_ember_search`.
    //    Emitting needs the async enrich pipeline + app_handle, so
    //    batches are buffered and drained here. Only the final
    //    batch clears its request's `ember_pending` and re-checks
    //    `search-complete`, so results always precede completion.
    if !state.ember_pending_keyword_results.is_empty() {
        let batches = std::mem::take(&mut state.ember_pending_keyword_results);
        for batch in batches {
            let EmberKeywordResultBatch {
                request_id,
                keywords,
                file_type_filter,
                min_size,
                max_size,
                file_extension,
                min_availability,
                mut results,
                final_batch,
            } = batch;
            // A hash KAD or a server already streamed arrives as an
            // availability update rather than a second row for the
            // same file.
            let resights = dedup_streamed_batch(
                &mut state.active_search_request,
                request_id,
                &mut results,
            );
            // Every Ember batch, streamed or closing, is rebuilt from
            // every record the walk has gathered (see step 7 and
            // `maybe_finish_ember_search`), so each is the total rather
            // than an addition to it.
            let batch_kind = DhtBatchKind::Cumulative;
            let mut emitted = Vec::new();
            if !results.is_empty() {
                let mut batch_spam = take_search_batch_spam(state, request_id);
                emitted = enrich_and_emit_search_results(
                    app_handle,
                    spam_filter,
                    comment_manager,
                    local_index,
                    settings,
                    request_id,
                    results,
                    &file_type_filter,
                    min_size,
                    max_size,
                    file_extension.as_deref(),
                    min_availability,
                    &keywords,
                    None,
                    Some(&mut batch_spam),
                )
                .await;
                store_search_batch_spam(state, request_id, batch_spam);
                if let Some(active) = state.active_search_request.as_mut() {
                    if active.request_id == request_id {
                        mark_streamed_hashes(active, &emitted);
                        note_dht_availability(active, &mut emitted, batch_kind);
                    }
                }
            }
            note_ember_rows_shown(&mut state.ember_keyword_searches, request_id, &emitted, &resights);
            if !resights.is_empty() {
                if let Some(active) = state.active_search_request.as_mut() {
                    if active.request_id == request_id {
                        let mut resights = resights;
                        note_dht_availability(active, &mut resights, batch_kind);
                        // Ember origins never advance the ed2k stop
                        // counter, so nothing is skipped here.
                        let no_skip = HashSet::new();
                        emit_search_resight_updates(
                            app_handle,
                            request_id,
                            resights,
                            active,
                            &no_skip,
                        );
                    }
                }
            }
            if final_batch {
                if let Some(active) = state.active_search_request.as_mut() {
                    if active.request_id == request_id {
                        active.ember_pending = false;
                    }
                }
                maybe_finish_active_search(state, app_handle, request_id);
            }
        }
    }
    if state
        .ember_channel_ingest
        .as_ref()
        .is_some_and(|job| job.is_finished())
    {
        if let Some(job) = state.ember_channel_ingest.take() {
            let read = std::mem::take(&mut state.ember_channel_ingest_moderation);
            match job.await {
                Ok(results) => {
                    let now = chrono::Utc::now().timestamp();
                    for (channel_id, answered) in read {
                        crate::network::channel_membership::note_channel_moderation_read(channel_id, answered, now);
                    }
                    // A newer look at one of them, queued meanwhile, is still
                    // to be written.
                    for (channel_id, _, _) in &state.ember_pending_channel_moderation {
                        crate::network::channel_membership::note_channel_moderation_unwritten(*channel_id);
                    }
                    apply_channel_ingest_results(udp_socket, state, db, app_handle, results)
                        .await
                }
                Err(e) => {
                    // Nothing it read was written, so no look stands for it.
                    let now = chrono::Utc::now().timestamp();
                    for channel_id in read.keys() {
                        state.channel_moderation_looked_at.remove(channel_id);
                        crate::network::channel_membership::note_channel_moderation_read(*channel_id, false, now);
                    }
                    tracing::warn!("channel lookup ingest failed: {e}");
                }
            }
        }
    }
    if state.ember_channel_ingest.is_none() {
        if let Some(batch) = ChannelIngestBatch::take(state) {
            for (channel_id, _, _) in &batch.moderation {
                let read = state.channel_moderation_look_read.remove(channel_id).unwrap_or(false);
                *state.ember_channel_ingest_moderation.entry(*channel_id).or_default() |= read;
            }
            let db = db.clone();
            let identity = identity.clone();
            state.ember_channel_ingest = Some(tokio::task::spawn_blocking(move || {
                run_channel_ingest(&db, &identity, &ed25519_pubkey, batch)
            }));
        }
    }
}

/// Act on what a [`run_channel_ingest`] job wrote: roster emits, re-dialling
/// new neighbours, and dropping a banned room's transfers.
async fn apply_channel_ingest_results(
    udp_socket: &Arc<UdpSocket>,
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    results: ChannelIngestResults,
) {
    if !results.presence.is_empty() {
        let mut any_new = false;
        let mut updated_ids = HashSet::new();
        for (channel_id, ingest) in results.presence {
            ingest.apply(state, channel_id);
            if ingest.new_neighbors {
                any_new = true;
                // Members we did not know a moment ago, who
                // therefore do not know us either. Clearing the
                // stamp beats at them on the next tick instead of
                // leaving both sides to wait out the interval —
                // which is the whole of the join case, since a
                // joiner has nobody to announce to until this walk
                // tells them who is there.
                state.channel_beacon_beat_at.remove(&channel_id);
            }
            if ingest.roster_changed {
                updated_ids.insert(hex::encode(channel_id));
            }
        }
        if any_new {
            // New XOR neighbors: re-register channel capabilities
            // without waiting out the friend heartbeat.
            state.rendezvous_last_register = None;
            drain_channel_origin_retry(udp_socket, state, db).await;
        }
        for channel_id in updated_ids {
            let _ = app_handle.emit(
                "ember:channel-members",
                serde_json::json!({ "channel_id": channel_id }),
            );
        }
    }
    for channel_id in results.moderated {
        // The snapshot carries the owner's whole ban list, so this is where
        // most bans actually land on a member's device — and a ban has to
        // reach the transfer engine and not just the roster.
        drop_banned_channel_transfers(state, db, app_handle, channel_id);
        let _ = app_handle.emit(
            "ember:channel-moderation",
            serde_json::json!({ "channel_id": hex::encode(channel_id) }),
        );
    }
    state.channel_settings_fetch_owed.extend(results.settings_owed);
    // The key this device holds may have reached a member the other device
    // banned, so the owner pass makes the rotation it owes now, not at its
    // next republish hours away. One that fetched back the newest key another
    // device of ours minted re-seals it on that pass to the members it knows.
    for channel_id in results.rotation_owed.into_iter().chain(results.owner_caught_up) {
        state.channel_moderation_publish_at.remove(&channel_id);
    }
    // An older epoch is passed over for a while after this; the current one
    // is asked for again at the usual interval.
    let missed_at = chrono::Utc::now().timestamp();
    for missed in results.epoch_missed {
        state.channel_epoch_missed.insert(missed, missed_at);
    }
    for (channel_id, successor_id) in results.claimed {
        let _ = app_handle.emit(
            "ember:channel-handoff",
            serde_json::json!({
                "channel_id": hex::encode(channel_id),
                "successor_id": hex::encode(successor_id),
                "phase": "claimed",
            }),
        );
    }
    // The room's keys changed, so the list's badges and the composer state
    // want refreshing.
    for channel_id in results.rekeyed {
        // Looked for under the old key, its members were not to be found.
        state.channel_presence_empty_looks.remove(&channel_id);
        // A member behind by more than one epoch fetches one epoch per pass,
        // newest missing first, so the next is due on the next maintenance
        // tick rather than possibly the one after: the tick and the fetch
        // interval are both a minute. So is a key dropped because the owner's
        // commitments contradict it.
        state.channel_epoch_fetch_at.remove(&channel_id);
        let _ = app_handle.emit(
            "ember:channel-moderation",
            serde_json::json!({ "channel_id": hex::encode(channel_id) }),
        );
    }
    for channel_id in results.needs_newer {
        let _ = app_handle.emit(
            "ember:channel-newer",
            serde_json::json!({ "channel_id": hex::encode(channel_id) }),
        );
    }
    for (channel_id, successor_id) in results.followed {
        let _ = app_handle.emit(
            "ember:channel-handoff",
            serde_json::json!({
                "channel_id": hex::encode(channel_id),
                "successor_id": hex::encode(successor_id),
                "phase": "followed",
            }),
        );
    }
    // A record of ours we had withdrawn, or whose nominee has been banned
    // since, turned out to be stored. The members are following it, so we are
    // too, and the owner should hear why the room is moving.
    for (channel_id, successor_id) in results.adopted {
        let _ = app_handle.emit(
            "ember:channel-handoff",
            serde_json::json!({
                "channel_id": hex::encode(channel_id),
                "successor_id": hex::encode(successor_id),
                "phase": "adopted",
            }),
        );
    }
    for channel_id in results.handoff_absent {
        if let Some(started) = state.channel_handoff_fetch_at.get(&channel_id).copied() {
            state.channel_handoff_absent_at.insert(channel_id, started);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(sent: std::time::Instant, behind_handshake: bool) -> EmberSearchRequest {
        let addr: std::net::SocketAddr = "203.0.113.9:4672".parse().unwrap();
        EmberSearchRequest {
            search_id: 1,
            per_search_req_id: 1,
            deadline: sent
                + if behind_handshake {
                    EMBER_SEARCH_QUEUED_QUERY_TIMEOUT
                } else {
                    EMBER_SEARCH_QUERY_TIMEOUT
                },
            sent_at: sent,
            stall_at: None,
            stalled: false,
            frame: Vec::new(),
            resent: false,
            noise_pub: [7u8; 32],
            sent_unix: 0,
            handshake_to: behind_handshake.then_some((addr, [7u8; 32])),
            handshake_deadline: behind_handshake.then(|| sent + EMBER_SEARCH_HANDSHAKE_TIMEOUT),
            sent_to: addr,
        }
    }

    #[test]
    fn a_first_contact_that_never_answers_the_handshake_fails_at_the_handshake_deadline() {
        let sent = std::time::Instant::now();
        let queued = request(sent, true);
        let no_session = |_: &std::net::SocketAddr, _: &[u8; 32]| false;
        let session = |_: &std::net::SocketAddr, _: &[u8; 32]| true;
        let just_before = sent + EMBER_SEARCH_HANDSHAKE_TIMEOUT - std::time::Duration::from_millis(1);
        assert!(!search_query_expired(&queued, just_before, no_session));
        assert!(
            search_query_expired(&queued, sent + EMBER_SEARCH_HANDSHAKE_TIMEOUT, no_session),
            "silent: given up at 6 seconds, not 12"
        );
        assert!(
            !search_query_expired(&queued, sent + EMBER_SEARCH_HANDSHAKE_TIMEOUT, session),
            "the handshake completed: the query keeps the rest of its budget"
        );
        assert!(search_query_expired(&queued, sent + EMBER_SEARCH_QUEUED_QUERY_TIMEOUT, session));
        assert!(EMBER_SEARCH_HANDSHAKE_TIMEOUT < EMBER_SEARCH_QUEUED_QUERY_TIMEOUT);
    }

    #[test]
    fn a_query_on_a_live_session_keeps_its_own_deadline() {
        let sent = std::time::Instant::now();
        let live = request(sent, false);
        let no_session = |_: &std::net::SocketAddr, _: &[u8; 32]| false;
        assert!(!search_query_expired(&live, sent + EMBER_SEARCH_QUERY_TIMEOUT - std::time::Duration::from_millis(1), no_session));
        assert!(search_query_expired(&live, sent + EMBER_SEARCH_QUERY_TIMEOUT, no_session));
    }

    /// A query past its node's own round trips is stalled once, and is not
    /// expired by it: it keeps the fixed deadline every query used to have.
    #[test]
    fn a_query_past_its_nodes_round_trips_stalls_but_keeps_its_deadline() {
        let sent = std::time::Instant::now();
        let mut live = request(sent, false);
        live.stall_at = Some(sent + EMBER_LOOKUP_MIN_TIMEOUT);
        let no_session = |_: &std::net::SocketAddr, _: &[u8; 32]| false;

        assert!(!lookup_query_due_to_stall(&live, sent));
        assert!(lookup_query_due_to_stall(&live, sent + EMBER_LOOKUP_MIN_TIMEOUT));
        assert!(
            !search_query_expired(&live, sent + EMBER_LOOKUP_MIN_TIMEOUT, no_session),
            "stalled, not failed"
        );
        live.stalled = true;
        assert!(!lookup_query_due_to_stall(&live, sent + EMBER_LOOKUP_MIN_TIMEOUT), "only once");
        assert!(search_query_expired(&live, sent + EMBER_SEARCH_QUERY_TIMEOUT, no_session));

        let unknown_node = request(sent, false);
        assert!(!lookup_query_due_to_stall(&unknown_node, sent + EMBER_SEARCH_HANDSHAKE_TIMEOUT));
    }
}
