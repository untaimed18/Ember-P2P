//! What one source may take of what everyone shares: IPv6 blocks, relay queues
//! and frames, strangers' relay offers, slow readers, and names handed over
//! without being asked for.

use super::relay_ticket_tests::test_state;
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An address in 2001:db8:`site`::/48, in its `customer`th /56 and that one's
/// `net`th /64.
fn v6(site: u16, customer: u8, net: u8) -> IpAddr {
    let fourth = u16::from_be_bytes([customer, net]);
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, site, fourth, 0, 0, 0, 1))
}

fn key(seed: u8) -> (SigningKey, [u8; 32]) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let public = key.verifying_key().to_bytes();
    (key, public)
}

fn room_id(pubkey: &[u8; 32]) -> [u8; 16] {
    blake3::hash(pubkey).as_bytes()[..16].try_into().unwrap()
}

async fn register_identity(state: &AppState, pubkey: [u8; 32]) -> String {
    let id = id_from_pubkey(&pubkey);
    let entry = PresenceEntry { expires_at: Instant::now() + ENTRY_TTL, pubkey, instances: Vec::new() };
    state.store.write().await.insert(id.clone(), entry);
    id
}

#[test]
fn v6_usage_counts_a_customer_and_its_site() {
    assert_eq!(v6_blocks("203.0.113.7".parse().unwrap()), None);
    assert_eq!(v6_blocks("::ffff:203.0.113.7".parse().unwrap()), None);
    let caps = BlockCaps { customer: 2, site: 3 };
    let mut usage = V6Usage::default();
    // The first /56 of a /48 starts at the same address as the /48.
    let (first, second) = (v6_blocks(v6(1, 0, 0)), v6_blocks(v6(1, 1, 0)));
    usage.add(first, 2);
    assert!(usage.over(first, 1, caps, false), "the customer cap always holds");
    assert!(!usage.over(second, 2, caps, false), "the site cap only under pressure");
    assert!(usage.over(second, 2, caps, true));
    assert!(!usage.over(second, 1, caps, true));
    assert!(!usage.over(v6_blocks(v6(2, 0, 0)), 2, caps, true));
    assert!(!usage.over(None, 1_000, caps, true), "IPv4 is not counted");
    usage.release(first, 2);
    assert!(usage.held.is_empty());
}

/// A /48 used to have six creations an hour for each of its 65,536 /64s.
#[tokio::test]
async fn channel_creations_are_pooled_over_a_customer_and_a_site() {
    let state = test_state();
    let mut from_first = 0;
    for net in 0..=255 {
        while check_channel_create_rate_limit(&state, v6(1, 0, net)).await {
            from_first += 1;
        }
    }
    assert_eq!(from_first, MAX_CHANNEL_CREATES_PER_V6_CUSTOMER_PER_HOUR);
    assert!(
        check_channel_create_rate_limit(&state, v6(1, 1, 0)).await,
        "another customer of the same /48 is not locked out by it"
    );
    let mut from_site = from_first + 1;
    for customer in 1..=255 {
        for net in 0..8 {
            while check_channel_create_rate_limit(&state, v6(1, customer, net)).await {
                from_site += 1;
            }
        }
    }
    assert_eq!(from_site, MAX_CHANNEL_CREATES_PER_V6_SITE_PER_HOUR);
    assert!(check_channel_create_rate_limit(&state, v6(2, 0, 0)).await, "nor another /48");
}

#[tokio::test]
async fn a_creation_flood_leaves_room_for_newcomers_until_the_total() {
    let state = test_state();
    let address = |net: u64, host: u64| -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(20, (net >> 8) as u8, net as u8, host as u8))
    };
    let mut made = 0;
    let mut net = 0;
    while made * 2 < MAX_CHANNEL_CREATES_PER_HOUR_TOTAL {
        assert!(check_channel_create_rate_limit(&state, address(net, made % 200)).await);
        made += 1;
        if made % 20 == 0 {
            net += 1;
        }
    }
    assert!(
        !check_channel_create_rate_limit(&state, address(0, 250)).await,
        "past half the total, a network that made twenty gets no more"
    );
    while made < MAX_CHANNEL_CREATES_PER_HOUR_TOTAL {
        net += 1;
        assert!(check_channel_create_rate_limit(&state, address(net, 1)).await, "a newcomer still does");
        made += 1;
    }
    assert!(!check_channel_create_rate_limit(&state, address(net + 1, 1)).await, "nobody past the total");
}

/// An owner can destroy a room whatever has become of the budgets.
#[tokio::test]
async fn deleting_a_named_room_needs_no_creation_budget() {
    let state = test_state();
    let address: SocketAddr = "9.9.9.9:1000".parse().unwrap();
    let (named, named_pk) = key(1);
    let (unnamed, unnamed_pk) = key(2);
    assert!(state
        .channels_registry
        .write()
        .await
        .claim_channel_name(&hex::encode(room_id(&named_pk)), &hex::encode(named_pk), "Lobby", false)
        .is_ok());
    while check_channel_create_rate_limit(&state, address.ip()).await {}
    let delete = |key: SigningKey, pubkey: [u8; 32]| {
        let state = state.clone();
        async move {
            let ts = now_unix_secs();
            let signed = build_channel_delete_v4_msg(&room_id(&pubkey), &pubkey, ts);
            let body = ChannelDeleteRequest {
                channel_id: hex::encode(room_id(&pubkey)),
                pubkey: hex::encode(pubkey),
                ts,
                sig: hex::encode(key.sign(&signed).to_bytes()),
            };
            delete_channel_v4(State(state), ConnectInfo(address), HeaderMap::new(), Json(body)).await
        }
    };
    assert_eq!(delete(named, named_pk).await, StatusCode::OK);
    assert_eq!(delete(unnamed, unnamed_pk).await, StatusCode::TOO_MANY_REQUESTS);
}

#[test]
fn connections_are_capped_per_customer_and_site() {
    let limiter = NetworkConnectionLimiter::default();
    let take = |ip: IpAddr| limiter.try_acquire(ip, MAX_HTTP_CONNECTIONS_PER_NETWORK);
    let mut held = Vec::new();
    for net in 0..=255 {
        while let Some(slot) = take(v6(1, 0, net)) {
            held.push(slot);
        }
    }
    assert_eq!(held.len(), CONNECTION_BLOCK_CAPS.customer);
    // The rest of the /48 goes on until half the pool is used, then stops.
    for customer in 1..=255 {
        held.extend(take(v6(1, customer, 0)));
    }
    assert_eq!(held.len(), (MAX_HTTP_CONNECTIONS - RESERVED_HEALTH_CONNECTIONS) / 2);
    assert!(take(v6(2, 0, 0)).is_some(), "other sites are served");
    assert!(take("203.0.113.1".parse().unwrap()).is_some());
    held.clear();
    assert!(limiter.counts.lock().unwrap().is_empty());
}

fn ticket(initiator: &str, responder: &str, via_open_intro: bool, bytes: usize, origin: IpAddr) -> RelayTicket {
    RelayTicket {
        initiator_id: initiator.to_owned(),
        responder_id: responder.to_owned(),
        capability: [0; 32],
        epoch: 0,
        mailbox_envelope: vec![0; bytes],
        initiator_token_hash: [0; 32],
        responder_token_hash: [0; 32],
        initiator_joined: false,
        responder_joined: false,
        initiator_reservation: None,
        responder_reservation: None,
        accepted: false,
        via_open_intro,
        origin: v6_blocks(origin),
        network: offer_network(origin),
        served: false,
        expires_at: Instant::now() + RELAY_TICKET_TTL,
    }
}

/// Offer to `responder` as [`relay_mailbox_offer`] does once the rest is
/// checked. Says which offer gave way.
fn offer_intro(store: &mut RelayTicketStore, responder: &str, id: &str, from: IpAddr) -> Option<String> {
    let full = store.intro_offers_pending(responder) >= MAX_INTRO_TICKETS_PER_RESPONDER;
    let gone = full.then(|| store.crowded_out_intro_offer(responder, offer_network(from)).unwrap());
    if let Some(gone) = &gone {
        store.remove(gone);
    }
    store.insert(id.to_owned(), ticket(id, responder, true, 400, from));
    assert!(store.intro_offers_pending(responder) <= MAX_INTRO_TICKETS_PER_RESPONDER);
    gone
}

/// Sixteen free identities used to hold every slot a feed's publisher has for
/// followers, and a wide IPv6 block or a few addresses must not either.
#[test]
fn a_flood_of_intro_offers_displaces_only_itself() {
    let v4 = |net: u8, host: u8| IpAddr::V4(Ipv4Addr::new(20, 0, net, host));
    let floods: [Box<dyn Fn(u8) -> IpAddr>; 4] = [
        Box::new(|_| "20.0.0.1".parse().unwrap()),
        Box::new(move |index| v4(0, index)),
        // Every offer from another /56, so another /64 too.
        Box::new(|index| v6(1, index, index)),
        // Five addresses in as many networks.
        Box::new(move |index| v4(index % 5, 1)),
    ];
    let responder = "ab".repeat(32);
    for (kind, from) in floods.iter().enumerate() {
        let mut store = RelayTicketStore::default();
        for index in 0..40 {
            offer_intro(&mut store, &responder, &format!("bad{index}"), from(index));
        }
        let gone = offer_intro(&mut store, &responder, "follower", "8.8.8.8".parse().unwrap());
        assert!(gone.unwrap().starts_with("bad"), "flood {kind}");
        for index in 40..140 {
            let gone = offer_intro(&mut store, &responder, &format!("bad{index}"), from(index));
            assert!(gone.unwrap().starts_with("bad"), "flood {kind}, offer {index}");
        }
        assert!(store.tickets.contains_key("follower"), "flood {kind}");
        assert_eq!(store.tickets.len(), MAX_INTRO_TICKETS_PER_RESPONDER);
    }
}

/// Followers behind one address push out one another's answered-for offers
/// first, so each is put before the publisher, a flood among them or not.
#[test]
fn followers_sharing_an_address_rotate() {
    let shared: IpAddr = "8.8.8.8".parse().unwrap();
    let responder = "ab".repeat(32);
    let mut store = RelayTicketStore::default();
    let now = Instant::now();
    for index in 0..MAX_INTRO_TICKETS_PER_RESPONDER {
        assert_eq!(offer_intro(&mut store, &responder, &format!("a{index:02}"), shared), None);
    }
    let page: HashSet<String> = store.mailbox_page_ids(&responder, now).into_iter().collect();
    assert!(!page.is_empty() && page.len() < MAX_INTRO_TICKETS_PER_RESPONDER);
    for index in 0..page.len() {
        let gone = offer_intro(&mut store, &responder, &format!("b{index:02}"), shared).unwrap();
        assert!(page.contains(&gone), "{gone} has not been handed over yet");
    }
    let mut seen = HashSet::new();
    for _ in 0..MAX_INTRO_TICKETS_PER_RESPONDER {
        seen.extend(store.mailbox_page_ids(&responder, now));
    }
    assert_eq!(seen.len(), MAX_INTRO_TICKETS_PER_RESPONDER);
    assert!(seen.contains("b00"));
}

#[tokio::test]
async fn relay_sockets_are_capped_per_customer() {
    let state = test_state();
    let mut joined = 0;
    for index in 0..MAX_GLOBAL_RELAY_SOCKETS {
        let ticket_id = format!("{index:064x}");
        let token = issue_relay_role_token(&state, &ticket_id, RelayRole::Initiator);
        let mut offered = ticket(&format!("{index:064x}"), &"22".repeat(32), false, 1, v6(9, 0, 0));
        offered.accepted = true;
        offered.initiator_token_hash = relay_token_hash(&token);
        state.relay_tickets.write().await.insert(ticket_id.clone(), offered);
        // Sixteen to a /64, so only the customer cap can stop them.
        let result = admit_relay_ticket_join(&state, &ticket_id, &token, v6(1, 0, (index / 16) as u8)).await;
        if index < RELAY_BLOCK_CAPS.customer {
            assert_eq!(result, Ok(RelayRole::Initiator));
            joined += 1;
        } else {
            assert_eq!(result, Err(StatusCode::TOO_MANY_REQUESTS));
        }
    }
    let counts = state.relay_network_counts.read().await;
    assert_eq!(counts.values().sum::<usize>(), joined);
    assert!(counts.values().all(|count| *count > 0), "a refusal leaves no empty count behind");
}

#[test]
fn ticket_shares_follow_every_ticket_in_and_out() {
    let mut store = RelayTicketStore::default();
    let home = v6(1, 0, 0);
    let responder = "ab".repeat(32);
    let full = TICKET_BYTES_BLOCK_CAPS.customer / 2048;
    for index in 0..full {
        assert!(!store.over_block_share(v6_blocks(home), 2048), "{index}");
        store.insert(format!("{index:064x}"), ticket(&format!("i{index}"), &responder, false, 2048, home));
    }
    assert!(store.over_block_share(v6_blocks(v6(1, 0, 200)), 2048));
    assert!(!store.over_block_share(v6_blocks(v6(1, 1, 0)), 2048));
    assert!(!store.over_block_share(None, 2048));
    // Replaced under one id, then removed or expired: nothing stays counted.
    store.insert(format!("{:064x}", 0), ticket("i0", &responder, false, 100, v6(2, 0, 0)));
    assert!(!store.over_block_share(v6_blocks(home), 2048));
    store.remove(&format!("{:064x}", 0));
    store.prune_expired(Instant::now() + RELAY_TICKET_TTL * 2);
    assert!(store.tickets.is_empty());
    assert_eq!(store.envelope_bytes, 0);
    assert!(store.block_tickets.held.is_empty() && store.block_bytes.held.is_empty());
}

/// Anyone with a friend code can offer, so those offers wait behind friends'.
#[test]
fn a_mailbox_page_serves_friends_before_strangers() {
    let mut store = RelayTicketStore::default();
    let responder = "ab".repeat(32);
    let home: IpAddr = "8.8.8.8".parse().unwrap();
    let now = Instant::now();
    for index in 0..MAX_INTRO_TICKETS_PER_RESPONDER {
        // Named to sort first, and as large as an offer may be.
        store.insert(format!("s{index:02}"), ticket(&format!("0{index:02}"), &responder, true, 2048, home));
    }
    assert_eq!(store.intro_offers_pending(&responder), MAX_INTRO_TICKETS_PER_RESPONDER);
    assert_eq!(store.mailbox_page_ids(&responder, now).len(), 1, "a large offer fills a page");
    store.insert("f0".into(), ticket("zz", &responder, false, 400, home));
    assert_eq!(store.mailbox_peek_page_ids(&responder, now)[0], "f0");
    assert_eq!(store.mailbox_page_ids(&responder, now)[0], "f0", "a friend is first, however late");
    assert!(store.mark_accepted("f0"));

    let mut seen = HashSet::new();
    for _ in 0..MAX_INTRO_TICKETS_PER_RESPONDER {
        seen.extend(store.mailbox_page_ids(&responder, now));
    }
    assert_eq!(seen.len(), MAX_INTRO_TICKETS_PER_RESPONDER, "every stranger gets a turn");
    assert!(store.mark_accepted("s00"));
    assert_eq!(store.intro_offers_pending(&responder), MAX_INTRO_TICKETS_PER_RESPONDER - 1);
    for id in store.tickets.keys().cloned().collect::<Vec<_>>() {
        store.remove(&id);
    }
    assert!(store.intro_pending_by_responder.is_empty() && store.pending_by_responder.is_empty());
    assert!(store.intro_mailbox_cursors.is_empty() && store.mailbox_cursors.is_empty());
}

#[tokio::test]
async fn strangers_offers_are_capped_and_friends_are_not() {
    let state = test_state();
    let address: SocketAddr = "8.8.8.8:1000".parse().unwrap();
    let (_, responder_pk) = key(200);
    let responder = register_identity(&state, responder_pk).await;
    let (open, pairwise) = ([0xA0; 32], [0xB0; 32]);
    let (friend, friend_pk) = key(201);
    for (capability, peer_pubkey, open_intro) in [(open, responder_pk, true), (pairwise, friend_pk, false)] {
        state.capability_store.write().await.insert(
            hex::encode(capability),
            PairwisePresenceEntry {
                ip: "8.8.4.4".parse().unwrap(),
                port: 4662,
                expires_at: Instant::now() + ENTRY_TTL,
                peer_pubkey,
                open_intro,
                pubkey: responder_pk,
                epoch: 7,
                legacy_proof: None,
                v4_proof: None,
                origin: None,
            },
        );
    }
    let offer = |key: SigningKey, pubkey: [u8; 32], capability: [u8; 32], ticket_id: [u8; 32], nonce: u8| {
        let (state, responder) = (state.clone(), responder.clone());
        async move {
            let initiator = register_identity(&state, pubkey).await;
            let (ts, nonce, envelope) = (now_unix_secs(), [nonce; 16], [1u8; 64]);
            let raw = |id: &str| decode_hex_id(id).unwrap();
            let signed = build_relay_mailbox_offer_msg(
                &raw(&initiator),
                &raw(&responder),
                &capability,
                7,
                &ticket_id,
                &envelope,
                &nonce,
                ts,
            );
            let body = RelayMailboxOfferRequest {
                initiator_id: initiator,
                responder_id: responder,
                capability: hex::encode(capability),
                epoch: 7,
                ticket_id: hex::encode(ticket_id),
                envelope: hex::encode(envelope),
                ts,
                nonce: hex::encode(nonce),
                sig: hex::encode(key.sign(&signed).to_bytes()),
            };
            match relay_mailbox_offer(State(state), ConnectInfo(address), HeaderMap::new(), Json(body)).await {
                Ok(_) => StatusCode::OK,
                Err(status) => status,
            }
        }
    };
    let cap = MAX_INTRO_TICKETS_PER_RESPONDER as u8;
    for seed in 1..=cap {
        let (stranger, pubkey) = key(seed);
        assert_eq!(offer(stranger, pubkey, open, [seed; 32], 1).await, StatusCode::OK);
    }
    let (late, late_pk) = key(cap + 1);
    let held = |id: [u8; 32]| {
        let state = state.clone();
        async move { state.relay_tickets.read().await.tickets.contains_key(&hex::encode(id)) }
    };
    assert_eq!(offer(late, late_pk, open, [cap + 1; 32], 1).await, StatusCode::OK, "never turned away");
    assert!(!held([1; 32]).await, "the oldest gave way");
    let (second, second_pk) = key(2);
    assert_eq!(offer(second, second_pk, open, [0xC0; 32], 2).await, StatusCode::OK);
    assert!(!held([2; 32]).await && held([3; 32]).await, "a retry takes its own place and no one else's");
    assert_eq!(offer(friend, friend_pk, pairwise, [0xF0; 32], 1).await, StatusCode::OK);
    let (another, another_pk) = key(cap + 2);
    assert_eq!(offer(another, another_pk, open, [cap + 2; 32], 1).await, StatusCode::OK);
    assert!(held([0xF0; 32]).await, "strangers never displace a friend");
    assert_eq!(state.relay_tickets.read().await.intro_offers_pending(&responder), usize::from(cap));
}

/// Few keys with many marks each used to fill the pool from one block.
#[test]
fn replay_marks_are_shared_between_blocks() {
    const T: i64 = 1_000_000;
    // Shares of a pool of 160: ten to a customer, twenty to a site.
    let mut guard = ReplayGuard::with_limits(1_000, 160, 64);
    let send = |guard: &mut ReplayGuard, from: IpAddr, key: u8, scope: u64, now: i64| {
        guard.admit_from(v6_blocks(from), [key; 32], scope, now, u128::from(scope), ReplayMode::OneTime, ReplayNow::at(now))
    };
    for scope in 0..10 {
        assert_eq!(send(&mut guard, v6(1, 0, 0), 1, scope, T + scope as i64), ReplayAdmission::Accepted);
    }
    assert_eq!(
        send(&mut guard, v6(1, 0, 9), 1, 10, T + 10),
        ReplayAdmission::Accepted,
        "a key past the share makes do with its own marks"
    );
    assert_eq!(guard.marks, 10);
    assert_eq!(send(&mut guard, v6(1, 0, 1), 2, 0, T + 10), ReplayAdmission::Full);
    assert_eq!(send(&mut guard, v6(1, 1, 0), 3, 0, T + 10), ReplayAdmission::Accepted);
    assert_eq!(send(&mut guard, "8.8.8.8".parse().unwrap(), 4, 0, T + 10), ReplayAdmission::Accepted);
    assert_eq!(guard.raise_floor([3; 32], T + 20, ReplayNow::at(T + 20)), ReplayAdmission::Accepted);
    guard.prune(ReplayNow::at(T + 10_000));
    assert_eq!(guard.marks, 0);
    assert!(guard.block_marks.held.is_empty(), "nothing stays counted once dropped");
}

#[tokio::test]
async fn a_block_past_its_share_registers_no_new_capabilities() {
    let state = test_state();
    let (owner, owner_pk) = key(5);
    register_identity(&state, owner_pk).await;
    let epoch = now_unix_secs().div_euclid(15 * 60);
    let register = |capability: [u8; 32], from: IpAddr, port: u16, ts: i64| {
        let state = state.clone();
        let ip: IpAddr = "8.8.4.4".parse().unwrap();
        let signed = build_capability_register_v4_msg(
            &capability,
            epoch,
            port,
            &encode_signed_ip(ip),
            &owner_pk,
            &owner_pk,
            ts,
        );
        let body = CapabilityRegisterRequest {
            capability: hex::encode(capability),
            epoch,
            port,
            ip: ip.to_string(),
            pubkey: hex::encode(owner_pk),
            peer_pubkey: hex::encode(owner_pk),
            ts,
            sig: hex::encode(owner.sign(&signed).to_bytes()),
            intro: false,
            legacy_sig: None,
            intro_key: None,
        };
        async move {
            capability_register_v4(State(state), ConnectInfo(SocketAddr::new(from, 1)), HeaderMap::new(), Json(body)).await
        }
    };
    let (home, ts) = (v6(1, 0, 0), now_unix_secs());
    assert_eq!(register([1; 32], home, 4662, ts).await, StatusCode::OK);
    let one = |state: &AppState| state.capability_blocks.lock().unwrap().held.values().copied().collect::<Vec<_>>();
    assert_eq!(one(&state), vec![1, 1]);
    assert_eq!(register([1; 32], home, 4663, ts + 1).await, StatusCode::OK);
    assert_eq!(one(&state), vec![1, 1], "an address change is not another entry");

    state.capability_blocks.lock().unwrap().add(v6_blocks(home), CAPABILITY_BLOCK_CAPS.customer - 1);
    assert_eq!(register([2; 32], home, 4662, ts).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(register([1; 32], home, 4664, ts + 2).await, StatusCode::OK, "what it has it keeps");
    assert_eq!(register([2; 32], v6(1, 1, 0), 4662, ts).await, StatusCode::OK);
}

/// Consent is checked when sent and not yet asked for.
#[tokio::test]
async fn a_handover_may_carry_the_successors_consent() {
    let address: SocketAddr = "8.8.8.8:1000".parse().unwrap();
    let ((old, old_pk), (new, new_pk)) = (key(1), key(2));
    let (old_id, new_id) = (room_id(&old_pk), room_id(&new_pk));
    let ts = now_unix_secs();
    let handover = build_channel_handover_v4_msg(&old_id, &new_id, &new_pk, &old_pk, ts);
    let consent = build_channel_handover_consent_v4_msg(&old_id, &new_id, &new_pk, &old_pk, ts);
    assert_ne!(handover, consent);
    let send = |new_sig: Option<String>| {
        let sig = hex::encode(old.sign(&handover).to_bytes());
        async move {
            let state = test_state();
            assert!(state
                .channels_registry
                .write()
                .await
                .claim_channel_name(&hex::encode(old_id), &hex::encode(old_pk), "Lobby", false)
                .is_ok());
            let body = ChannelHandoverRequest {
                old_channel_id: hex::encode(old_id),
                new_channel_id: hex::encode(new_id),
                new_pubkey: hex::encode(new_pk),
                signer: hex::encode(old_pk),
                ts,
                sig,
                new_sig,
            };
            handover_channel_name_v4(State(state), ConnectInfo(address), HeaderMap::new(), Json(body)).await
        }
    };
    let signed = |key: &SigningKey, message: &[u8]| Some(hex::encode(key.sign(message).to_bytes()));
    assert_eq!(send(None).await, StatusCode::OK, "every released client");
    assert_eq!(send(signed(&new, &consent)).await, StatusCode::OK);
    assert_eq!(send(signed(&old, &consent)).await, StatusCode::FORBIDDEN);
    assert_eq!(send(signed(&new, &handover)).await, StatusCode::FORBIDDEN);
    assert_eq!(send(Some("zz".into())).await, StatusCode::BAD_REQUEST);

    // The field is new, so a body without it has to parse.
    let old_body = serde_json::json!({
        "old_channel_id": "", "new_channel_id": "", "new_pubkey": "", "signer": "", "ts": 1, "sig": "",
    });
    assert!(serde_json::from_value::<ChannelHandoverRequest>(old_body).unwrap().new_sig.is_none());
}

#[test]
fn a_frame_that_carries_nothing_is_still_charged() {
    let pacer = RelayPacer { bandwidth: Default::default(), totals: Default::default(), network: client_network("8.8.8.8".parse().unwrap()) };
    let free = RELAY_NETWORK_BURST_BYTES as usize / RELAY_MIN_FRAME_CHARGE;
    for frame in 0..free {
        assert!(pacer.charge(0).is_none(), "{frame}");
    }
    assert!((0..100).any(|_| pacer.charge(0).is_some()));
    assert_eq!(relay_message_len(&Message::Text("four".into())), 4);
    assert_eq!(relay_message_len(&Message::Ping(vec![0; 9].into())), 9);
}

/// Serve `app` as `main` does, giving each connection `lifetime`.
async fn serve(app: Router, lifetime: Duration) -> SocketAddr {
    use tower::ServiceExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let app = app.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    let app = app.clone();
                    async move {
                        let mut request = request.map(axum::body::Body::new);
                        request.extensions_mut().insert(ConnectInfo(peer));
                        app.oneshot(request).await
                    }
                });
                let _ = serve_http_connection(stream, service, lifetime).await;
            });
        }
    });
    address
}

#[tokio::test]
async fn a_reader_that_takes_its_time_is_cut_off() {
    // Never ends, so only the lifetime can end it.
    let endless = || async {
        let chunk = || Ok::<_, std::convert::Infallible>(axum::body::Bytes::from_static(&[0; 4096]));
        axum::body::Body::from_stream(futures_util::stream::repeat_with(chunk))
    };
    let app = Router::new().route("/", get(endless));
    let address = serve(app, Duration::from_millis(400)).await;
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let started = Instant::now();
    let mut buffer = [0u8; 64];
    // Each read is progress, which is all the idle timeout asks for.
    while started.elapsed() < Duration::from_millis(600) {
        client.read_exact(&mut buffer).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut rest = Vec::new();
    // What was in flight, then the end: a reset or an end of stream.
    let _ = tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut rest))
        .await
        .expect("the connection has ended");
}

async fn join_relay(address: SocketAddr, ticket_id: &str, token: &str) -> tokio::net::TcpStream {
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!(
        "GET /v2/relay/{ticket_id} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Authorization: Bearer {token}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
    stream
}

/// A client's frame of under 64 KiB, masked with zeros.
fn client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x80 | opcode, 0x80 | 126];
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&[0; 4]);
    frame.extend_from_slice(payload);
    frame
}

/// The next data frame from the server, or `None` once it has closed.
async fn server_frame(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<Vec<u8>> {
    loop {
        let opcode = stream.read_u8().await.ok()? & 0x0F;
        let len = match stream.read_u8().await.ok()? {
            126 => usize::from(stream.read_u16().await.ok()?),
            127 => usize::try_from(stream.read_u64().await.ok()?).ok()?,
            short => usize::from(short),
        };
        let mut payload = vec![0; len];
        stream.read_exact(&mut payload).await.ok()?;
        match opcode {
            0x2 => return Some(payload),
            0x8 => return None,
            _ => {}
        }
    }
}

/// Both ends send far more than the relay queues, at full speed, to a reader
/// that starts late. Every frame arrives, in order, in both directions, and the
/// relay outlives the time its HTTP connections were given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_slows_a_fast_sender_down_in_both_directions() {
    const FRAMES: u16 = 110;
    let state = test_state();
    let ticket_id = "ab".repeat(32);
    let tokens = [RelayRole::Initiator, RelayRole::Responder]
        .map(|role| issue_relay_role_token(&state, &ticket_id, role));
    let mut offered = ticket(&"11".repeat(32), &"22".repeat(32), false, 1, "8.8.8.8".parse().unwrap());
    offered.accepted = true;
    offered.initiator_token_hash = relay_token_hash(&tokens[0]);
    offered.responder_token_hash = relay_token_hash(&tokens[1]);
    state.relay_tickets.write().await.insert(ticket_id.clone(), offered);
    let address = serve(build_router(state.clone()), Duration::from_millis(500)).await;

    let mut ends = Vec::new();
    for token in &tokens {
        let (mut reader, mut writer) = join_relay(address, &ticket_id, token).await.into_split();
        let writing = tokio::spawn(async move {
            // Ignored by the relay, and not passed on.
            writer.write_all(&client_frame(0x1, b"text")).await.unwrap();
            writer.write_all(&client_frame(0x2, b"")).await.unwrap();
            for index in 0..FRAMES {
                let mut payload = vec![0u8; MAX_RELAY_FRAME_BYTES];
                payload[..2].copy_from_slice(&index.to_be_bytes());
                writer.write_all(&client_frame(0x2, &payload)).await.unwrap();
            }
            writer
        });
        let reading = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(800)).await;
            for index in 0..FRAMES {
                let frame = server_frame(&mut reader).await.expect("the relay is still up");
                assert_eq!(frame.len(), MAX_RELAY_FRAME_BYTES);
                assert_eq!(frame[..2], index.to_be_bytes());
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            reader
        });
        ends.push((writing, reading));
    }
    for (writing, reading) in ends {
        let both = async { (writing.await.unwrap(), reading.await.unwrap()) };
        tokio::time::timeout(Duration::from_secs(30), both).await.expect("no deadlock");
    }
}
