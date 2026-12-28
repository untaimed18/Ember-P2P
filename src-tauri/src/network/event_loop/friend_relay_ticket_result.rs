//! Answering the friend relay tickets a background rendezvous poll returned:
//! filtering offers to real friends and channel members, and starting a
//! bounded number of relay join sessions.

use super::*;

/// Everyone blocked, as relay offers name them.
async fn blocked_ids(db: &Arc<Database>) -> HashSet<String> {
    let db = db.clone();
    let rows = tokio::task::spawn_blocking(move || db.get_blocked_friends()).await.ok().and_then(Result::ok);
    rows.unwrap_or_default()
        .iter()
        .filter_map(|(hash, ..)| <[u8; 16]>::try_from(hex::decode(hash).ok()?).ok())
        .map(|hash| rendezvous::hashed_id(&hash).to_ascii_lowercase())
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(in crate::network) async fn on_friend_relay_ticket_poll_result(
    result: FriendRelayTicketPollResult,
    state: &mut NetworkState,
    settings: &AppSettings,
    db: &Arc<Database>,
    friend_hashes: &crate::app_state::SharedFriendHashes,
    ember_hash: [u8; 16],
    ed25519_secret_key: [u8; 32],
    channel_relay_event_tx: &mpsc::UnboundedSender<ChannelRelayEvent>,
    friend_relay_ticket_poll_not_before: &mut tokio::time::Instant,
    friend_relay_ticket_poll_retry_delay: &mut std::time::Duration,
    friend_relay_ticket_poll_round_started_at: &mut Option<tokio::time::Instant>,
    friend_relay_ticket_poll_timer: &mut tokio::time::Interval,
    friend_relay_ticket_polls_in_flight: &mut usize,
    friend_relay_ticket_session_done_tx: &mpsc::UnboundedSender<String>,
    friend_relay_ticket_sessions_in_flight: &mut HashSet<String>,
    inbound_stream_tx: &mpsc::Sender<upload_server::InboundStreamRequest>,
    bandwidth_limiter: &Arc<crate::bandwidth::limiter::BandwidthLimiter>,
) {
    *friend_relay_ticket_polls_in_flight =
        friend_relay_ticket_polls_in_flight.saturating_sub(1);
    let page = match result.result {
        Ok(page) => page,
        Err(e) => {
            tracing::trace!("Friend relay ticket poll: {e}");
            if rendezvous::is_transient_relay_ticket_read_error(&e)
                || e.contains("timed out")
            {
                *friend_relay_ticket_poll_not_before =
                    tokio::time::Instant::now()
                        + *friend_relay_ticket_poll_retry_delay;
                *friend_relay_ticket_poll_retry_delay =
                    (*friend_relay_ticket_poll_retry_delay * 2)
                        .min(std::time::Duration::from_secs(5));
            } else {
                // Refused, as by a server that restarted and has yet to hear from
                // us: asking every second would not change that.
                *friend_relay_ticket_poll_not_before =
                    tokio::time::Instant::now() + rendezvous::relay_poll_interval(None);
            }
            return;
        }
    };
    *friend_relay_ticket_poll_retry_delay = std::time::Duration::from_secs(1);
    if !page.tickets.is_empty() {
        state.relay_offer_last = Some(std::time::Instant::now());
    }
    if *friend_relay_ticket_polls_in_flight == 0 {
        let now = tokio::time::Instant::now();
        let interval = rendezvous::relay_poll_interval(state.relay_offer_last.map(|at| at.elapsed()));
        let delay = friend_relay_ticket_poll_round_started_at
            .take()
            .map(|started_at| relay_ticket_next_round_delay(started_at, now, interval))
            .unwrap_or(interval);
        // Reset to the scheduled cadence boundary, not
        // immediately: fast responses must never create a
        // tight poll loop, while a completion just after a
        // missed tick can still begin the next round now.
        *friend_relay_ticket_poll_not_before = now + delay;
        friend_relay_ticket_poll_timer.reset_after(delay);
    }
    let offers = page.tickets;

    // The server only sees identities, not local friend
    // relationships. Filter offers locally, then keep at most the
    // accepted-ticket capacity worth of join/session tasks alive.
    //
    // Rosters are read at most once per room per response. A peer
    // that can enqueue many tickets for one room used to turn a
    // single poll into one `list_channel_members` query per
    // ticket, each taking the global connection lock on the
    // network loop.
    let mut rosters: HashMap<[u8; 16], Vec<[u8; 32]>> = HashMap::new();
    let mut blocked: Option<HashSet<String>> = None;
    for offer in offers {
        // A follower of a feed of ours, for its list: the envelope named the
        // feed's own presence capability, so whoever it is holds its link.
        if offer.feed_salt.is_some() {
            let Some(slot) = crate::network::feed_reach::relay_slot(&offer.initiator_id) else {
                tracing::debug!("Ignoring a feed relay ticket: no feed relay slot for its follower");
                continue;
            };
            let ticket_id = offer.ticket_id;
            if !friend_relay_ticket_sessions_in_flight.insert(ticket_id.clone()) {
                continue;
            }
            let rv_url = settings.rendezvous_url.clone();
            let done_tx = friend_relay_ticket_session_done_tx.clone();
            let limiter = bandwidth_limiter.clone();
            let our_pubkey = ed25519_dalek::SigningKey::from_bytes(&ed25519_secret_key)
                .verifying_key()
                .to_bytes();
            tokio::spawn(async move {
                let token = tokio::time::timeout(
                    rendezvous::FRIEND_RELAY_TICKET_ACTION_TIMEOUT,
                    rendezvous::accept_friend_relay_ticket(&rv_url, &ember_hash, &ticket_id, &ed25519_secret_key),
                )
                .await;
                let ws = match token {
                    Ok(Ok(token)) => ember::relay::connect_server_relay(&rv_url, &ticket_id, &token).await,
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err("timed out".to_string()),
                };
                let _ = done_tx.send(ticket_id);
                match ws {
                    Ok(ws) => {
                        crate::network::feed_reach::serve_relayed_list(
                            ws,
                            slot,
                            ember_hash,
                            our_pubkey,
                            ed25519_secret_key,
                            limiter,
                        )
                        .await;
                    }
                    Err(e) => tracing::debug!("Feed relay ticket join failed: {e}"),
                }
            });
            continue;
        }
        if let Some(channel_id) = offer.channel_id {
            if channel_relay_slots_full(&state.channel_relay_rooms, &channel_id) {
                continue;
            }
            let members = rosters.entry(channel_id).or_insert_with(|| {
                channel_member_pubkeys(db, &hex::encode(channel_id))
            });
            let Some(peer_pubkey) = members.iter().copied().find(|pk| {
                let hash = ember::channel::channel_id_from_pubkey(pk);
                rendezvous::hashed_id(&hash)
                    .eq_ignore_ascii_case(&offer.initiator_id)
            }) else {
                tracing::debug!(
                    "Ignoring channel relay ticket from an unknown member"
                );
                continue;
            };
            // Keyed by peer, not only by `ticket_id`. The in-flight
            // set below is per ticket, so it never stopped a second
            // session to the *same peer* from a different ticket —
            // which is exactly what a mutual simultaneous offer
            // produces, since this side's own outbound offer is in
            // negotiation at the same time.
            if state.channel_relay_outboxes.contains_key(&peer_pubkey)
                || state.channel_relay_pending.contains(&peer_pubkey)
            {
                continue;
            }
            let ticket_id = offer.ticket_id;
            if !friend_relay_ticket_sessions_in_flight.insert(ticket_id.clone()) {
                continue;
            }
            let session_id = next_channel_relay_session_id();
            state.channel_relay_pending.insert(peer_pubkey);
            state.channel_relay_rooms.insert(peer_pubkey, (session_id, channel_id));
            let rv_url = settings.rendezvous_url.clone();
            let done_tx = friend_relay_ticket_session_done_tx.clone();
            let event_tx = channel_relay_event_tx.clone();
            let fc_our_ember_hash = ember_hash;
            tokio::spawn(async move {
                // Clears `channel_relay_pending` however this task
                // ends, including the accept failures below.
                let _session = ChannelRelaySessionGuard {
                    event_tx: event_tx.clone(),
                    peer_pubkey,
                    session_id,
                };
                let responder_token = match tokio::time::timeout(
                    rendezvous::FRIEND_RELAY_TICKET_ACTION_TIMEOUT,
                    rendezvous::accept_friend_relay_ticket(
                        &rv_url,
                        &fc_our_ember_hash,
                        &ticket_id,
                        &ed25519_secret_key,
                    ),
                )
                .await
                {
                    Ok(Ok(token)) => token,
                    Ok(Err(e)) => {
                        tracing::debug!("Channel relay ticket accept failed: {e}");
                        let _ = done_tx.send(ticket_id);
                        return;
                    }
                    Err(_) => {
                        tracing::debug!("Channel relay ticket accept timed out");
                        let _ = done_tx.send(ticket_id);
                        return;
                    }
                };
                match ember::relay::connect_server_relay(
                    &rv_url,
                    &ticket_id,
                    &responder_token,
                )
                .await
                {
                    Ok(ws) => {
                        // The ticket is spent once joined, and the session's
                        // own lifetime is bounded by `channel_relay_pending` /
                        // `channel_relay_outboxes` against
                        // `MAX_CHANNEL_RELAY_SESSIONS`. Held until the session
                        // ended (up to the server's 30-minute cap), room
                        // sessions filled the slots friend tickets count
                        // against, and two friends behind NAT could not meet.
                        let _ = done_tx.send(ticket_id);
                        run_channel_relay_session(
                            ws, peer_pubkey, session_id, event_tx,
                        )
                        .await;
                    }
                    Err(e) => {
                        tracing::debug!("Channel relay ticket join failed: {e}");
                        let _ = done_tx.send(ticket_id);
                    }
                }
            });
            continue;
        }

        if friend_relay_ticket_sessions_in_flight.len()
            >= MAX_FRIEND_RELAY_TICKET_SESSIONS
        {
            break;
        }
        let peer_ember_hash = {
            let friends = friend_hashes.read().await;
            friends.iter().copied().find(|hash| {
                rendezvous::hashed_id(hash)
                    .eq_ignore_ascii_case(&offer.initiator_id)
            })
        };
        // Not a friend, but with our Friend Code and unable to reach us any
        // other way: let in for long enough to hand us a request.
        let ticket_id = offer.ticket_id;
        if friend_relay_ticket_sessions_in_flight.contains(&ticket_id) {
            continue;
        }
        let introduction = if peer_ember_hash.is_some() {
            None
        } else {
            if offer.introduction && blocked.is_none() {
                blocked = Some(blocked_ids(db).await);
            }
            let refused = blocked.as_ref().is_none_or(|ids| ids.contains(&offer.initiator_id.to_ascii_lowercase()));
            let admitted = (offer.introduction && !refused)
                .then(|| crate::network::friends::admit_introduction(&offer.initiator_id))
                .flatten();
            if admitted.is_none() {
                tracing::debug!("Ignoring relay ticket from a non-friend identity");
                continue;
            }
            admitted
        };
        let peer = peer_ember_hash.map_or_else(|| "someone with our Friend Code".to_string(), hex::encode);
        friend_relay_ticket_sessions_in_flight.insert(ticket_id.clone());

        let rv_url = settings.rendezvous_url.clone();
        let done_tx = friend_relay_ticket_session_done_tx.clone();
        let fc_our_ember_hash = ember_hash;
        let relay_inbound_tx = inbound_stream_tx.clone();

        tokio::spawn(async move {
            let responder_token = match tokio::time::timeout(
                rendezvous::FRIEND_RELAY_TICKET_ACTION_TIMEOUT,
                rendezvous::accept_friend_relay_ticket(
                    &rv_url,
                    &fc_our_ember_hash,
                    &ticket_id,
                    &ed25519_secret_key,
                ),
            )
            .await
            {
                Ok(Ok(token)) => token,
                Ok(Err(e)) => {
                    tracing::debug!("Friend relay ticket accept failed: {e}");
                    if let Some(introduction) = introduction {
                        introduction.never_was();
                    }
                    let _ = done_tx.send(ticket_id);
                    return;
                }
                Err(_) => {
                    tracing::debug!("Friend relay ticket accept timed out");
                    if let Some(introduction) = introduction {
                        introduction.never_was();
                    }
                    let _ = done_tx.send(ticket_id);
                    return;
                }
            };

            match ember::relay::connect_server_relay(
                &rv_url,
                &ticket_id,
                &responder_token,
            )
            .await
            {
                Ok(mut ws) => {
                    type Half<T> = Box<T>;
                    let (reader, writer): (
                        Half<dyn tokio::io::AsyncRead + Unpin + Send>,
                        Half<dyn tokio::io::AsyncWrite + Unpin + Send>,
                    ) = if let Some(introduction) = introduction {
                        // Cut off from here, so the session ends as any does
                        // whose peer hangs up.
                        let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
                        tokio::spawn(async move {
                            let _place = introduction;
                            let _ = tokio::time::timeout(
                                crate::network::friends::INTRODUCTION_SESSION_MAX,
                                tokio::io::copy_bidirectional(&mut ws, &mut theirs),
                            )
                            .await;
                        });
                        let (reader, writer) = tokio::io::split(ours);
                        (Box::new(reader), Box::new(writer))
                    } else {
                        let (reader, writer) = tokio::io::split(ws);
                        (Box::new(reader), Box::new(writer))
                    };
                    let addr = SocketAddr::new(
                        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                        0,
                    );
                    if let Err(e) = relay_inbound_tx
                        .send(upload_server::InboundStreamRequest {
                            peer_addr: addr,
                            reader,
                            writer,
                            // Social relay session: the friend that
                            // opened it sends Hello first.
                            serve_friend_ember_hash: None,
                            relayed: true,
                            friend_relay: true,
                        })
                        .await
                    {
                        tracing::debug!(
                            "Friend relay responder handoff failed for {peer}: {e}",
                        );
                    }
                }
                Err(e) => {
                    tracing::debug!("Friend relay ticket join failed: {e}");
                    if let Some(introduction) = introduction {
                        introduction.never_was();
                    }
                }
            }
            let _ = done_tx.send(ticket_id);
        });
    }
}
