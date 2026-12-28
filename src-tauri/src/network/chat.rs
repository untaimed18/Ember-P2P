//! Friend chat delivery: the outbox, persistence, and read receipts.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;

/// Tell the UI about outbound chat the age ceiling just abandoned.
///
/// The `failed` bubble state already exists in the frontend, but nothing used
/// to reach it live: the sweep wrote `CHAT_FAILED` straight to SQLite, so an
/// open conversation kept showing the message as "queued" until it was
/// reloaded. Mirrors the `delivered` emit in `mark_chat_delivered`.
pub(super) fn emit_chat_delivery_failed(app_handle: &crate::host::AppHandle, expired: &[(i64, String)]) {
    for (id, friend_hash) in expired {
        let _ = app_handle.emit(
            "ember:chat-delivery",
            serde_json::json!({
                "user_hash": friend_hash,
                "id": id,
                "delivery": "failed",
            }),
        );
    }
}

/// Flushes a schedule gets before what is left waits for the next session.
const CHAT_FLUSH_TRIES: u32 = 6;
/// The first retry of a message that could not go out live.
pub(super) const CHAT_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(2);

/// Flush `friend`'s queued chat from the loop again after `after`, while
/// their session stays up. For a message that stays queued with the session
/// live (its queue was full, or an older message is still queued ahead of
/// it): nothing else sends it before the next session, and messages typed
/// meanwhile would go out live ahead of it.
pub(super) fn schedule_chat_flush(state: &mut NetworkState, friend: [u8; 16], after: std::time::Duration) {
    let at = std::time::Instant::now() + after;
    state
        .chat_flush_due
        .entry(friend)
        .and_modify(|(due, _)| *due = (*due).min(at))
        .or_insert((at, 0));
}

/// How long after a session starts a read receipt may be the one the friend
/// re-sends as it starts, about a line read before.
const RECEIPT_RESEND_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);

/// Note what the flush at a friend's session start delivered.
pub(super) fn note_session_flush(state: &mut NetworkState, friend: [u8; 16], delivered: Vec<i64>) {
    if delivered.is_empty() {
        state.chat_session_flushed.remove(&friend);
    } else {
        state
            .chat_session_flushed
            .insert(friend, (std::time::Instant::now(), delivered));
    }
}

/// Add what a later flush in the same session start delivered, which the
/// friend's re-sent receipt may name just as well.
pub(super) fn note_later_session_flush(state: &mut NetworkState, friend: [u8; 16], delivered: Vec<i64>) {
    match state.chat_session_flushed.get_mut(&friend) {
        Some((_, ids)) => ids.extend(delivered),
        None => note_session_flush(state, friend, delivered),
    }
}

/// Whether queued chat to `friend` should wait for their session to say what
/// it reads, which it has not yet. Sent ahead of that word, a reply would lose
/// its quote and a timer would be matched by text; and a session that never
/// says it, as the one a friend's Ember opens only to deliver a removal, would
/// take the queue into a sink and leave it marked delivered. The word comes as
/// each session starts, and a later retry ([`flush_due_chat`]) sends without
/// it to an Ember too old to send one.
pub(super) async fn chat_flush_awaits_features(
    ember_sessions: &ed2k::upload::EmberSessionMap,
    friend: [u8; 16],
) -> bool {
    ember_sessions
        .read()
        .await
        .get(&friend)
        .is_some_and(|h| !h.features_announced())
}

/// Sent rows a read receipt from `friend` should not resolve to first.
///
/// A receipt names a line by its text, and the friend re-sends their last one
/// as each session starts, about a line read in an earlier one. If that
/// session's flush just delivered another line with the same text ("ok"
/// twice), the receipt would resolve to the new copy and mark it, and all
/// before it, seen although the friend has not read it. So soon after a
/// session starts, the lines that flush delivered are passed over when an
/// older line matches; one with no older match is the one they read.
pub(super) fn receipt_excludes(state: &mut NetworkState, friend: &[u8; 16]) -> Vec<i64> {
    match state.chat_session_flushed.get(friend) {
        Some((at, ids)) if at.elapsed() < RECEIPT_RESEND_WINDOW => ids.clone(),
        Some(_) => {
            state.chat_session_flushed.remove(friend);
            Vec::new()
        }
        None => Vec::new(),
    }
}

/// Run the flushes [`schedule_chat_flush`] made due. A friend whose session
/// is gone is dropped: the next session flushes everything anyway.
pub(super) async fn flush_due_chat(
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    settings: &AppSettings,
    ed25519_secret_key: &[u8; 32],
) {
    if state.chat_flush_due.is_empty() {
        return;
    }
    let now = std::time::Instant::now();
    let due: Vec<([u8; 16], u32)> = state
        .chat_flush_due
        .iter()
        .filter(|(_, (at, _))| *at <= now)
        .map(|(friend, (_, tries))| (*friend, *tries))
        .collect();
    for (friend, tries) in due {
        state.chat_flush_due.remove(&friend);
        let live = state
            .ember_sessions
            .read()
            .await
            .get(&friend)
            .is_some_and(|h| h.is_fresh() && h.is_secure_v2());
        if !live || !settings.chat_allowed_with(&friend) {
            continue;
        }
        // A send made before the session said what it reads waits once more
        // for the word, which a current Ember gives within a round trip.
        if tries == 0 && chat_flush_awaits_features(&state.ember_sessions, friend).await {
            state.chat_flush_due.insert(friend, (std::time::Instant::now() + CHAT_RETRY_AFTER, 1));
            continue;
        }
        flush_pending_chat(db, app_handle, &state.ember_sessions, ed25519_secret_key, friend).await;
        let (db_left, hash_hex) = (db.clone(), hex::encode(friend));
        let left = tokio::task::spawn_blocking(move || db_left.pending_chat_messages(&hash_hex, 1))
            .await
            .ok()
            .and_then(Result::ok)
            .is_some_and(|rows| !rows.is_empty());
        if left && tries + 1 < CHAT_FLUSH_TRIES {
            let backoff = std::time::Duration::from_secs(2u64 << tries.min(4));
            state
                .chat_flush_due
                .insert(friend, (std::time::Instant::now() + backoff, tries + 1));
        }
    }
}

/// Replay outbound chat that was queued while a friend was unreachable.
///
/// Called whenever a session to `friend` becomes live. Messages go out oldest
/// first so a conversation replays in the order it was typed, and each row is
/// only marked delivered after its packet is accepted by the session channel —
/// a mid-flush disconnect leaves the remainder queued for the next attempt.
///
/// Nothing goes to a friend who has yet to accept: their Ember would drop it.
/// It goes once they have.
///
/// Best-effort by design: a failure here simply leaves rows queued, so it
/// never propagates into the session-establishment path that called it.
/// Returns the ids it delivered.
pub(super) async fn flush_pending_chat(
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    ember_sessions: &ed2k::upload::EmberSessionMap,
    ed25519_secret_key: &[u8; 32],
    friend: [u8; 16],
) -> Vec<i64> {
    // Bounded so a friend who was offline for a very long time cannot stall
    // the network task; the rest flush on the next reconnect.
    const MAX_FLUSH_PER_SESSION: i64 = 200;

    let hash_hex = hex::encode(friend);
    let db_read = db.clone();
    let hash_for_read = hash_hex.clone();
    let pending = tokio::task::spawn_blocking(move || {
        // Abandon anything past the age ceiling before reading, in the same
        // blocking hop. The periodic sweep runs only hourly, and a reconnect can
        // land inside that window — so relying on it alone would deliver text
        // typed over a week ago, which is precisely what the ceiling exists to
        // prevent. Expiring here keeps one writer for the state while making the
        // flush self-consistent whenever it happens to run.
        // Logged rather than discarded, and deliberately not fatal: a failure
        // here means the age ceiling goes unenforced for this flush, so some
        // over-age messages may still go out — but refusing to flush at all
        // would hold back every legitimate queued message over a transient
        // database error, which is the worse outcome of the two.
        let expired = match db_read.expire_stale_queued_chat() {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(
                    "Could not expire over-age queued chat before flushing to \
                     {hash_for_read}; the age limit is unenforced this round: {e}"
                );
                Vec::new()
            }
        };
        let accepted = matches!(db_read.friend_mutual(&hash_for_read), Ok(Some(true)));
        let pending = if accepted {
            db_read.pending_chat_messages(&hash_for_read, MAX_FLUSH_PER_SESSION)
        } else {
            Ok(Vec::new())
        };
        // Each one's disappearing timer, to follow it out. A failed lookup
        // sends them without one rather than not at all.
        let ids: Vec<i64> = pending
            .as_ref()
            .map(|rows| rows.iter().map(|(id, _, _)| *id).collect())
            .unwrap_or_default();
        let ttls = db_read.chat_ttls(&hash_for_read, &ids).unwrap_or_default();
        // Mailbox ids for a friend who collects, sent ahead of each message
        // so the friend shows it once even if a round leaves a copy too. A
        // failed lookup sends them without, which can only show one twice.
        let mailbox_ids = db_read
            .assign_chat_mailbox_ids(&hash_for_read, &ids)
            .unwrap_or_default();
        // Each row's id and the message it answers, for a friend who reads
        // them. A failed lookup sends the rows the older way.
        let metas = db_read.chat_row_meta(&hash_for_read, &ids).unwrap_or_default();
        (expired, pending, ttls, mailbox_ids, metas)
    })
    .await
    .ok()
    .map(|(expired, pending, ttls, mailbox_ids, metas)| {
        emit_chat_delivery_failed(app_handle, &expired);
        pending.map(|rows| (rows, ttls, mailbox_ids, metas))
    })
    .and_then(|r| r.ok());
    let Some((pending, ttls, mailbox_ids, metas)) = pending else {
        return Vec::new();
    };

    if pending.is_empty() {
        return Vec::new();
    }
    info!(
        "Flushing {} queued chat message(s) to friend {hash_hex}",
        pending.len()
    );

    let mut sent: Vec<i64> = Vec::with_capacity(pending.len());
    {
        let sessions = ember_sessions.read().await;
        for (id, message, _stored_at) in pending {
            let Some(sender) = sessions.get(&friend).filter(|h| h.is_fresh() && h.is_secure_v2()) else {
                // No usable session. Everything from here stays queued.
                break;
            };
            // Without its timer the message stays queued: sent bare, it would
            // expire here and stay with the friend.
            let Some(frames) = chat_row_frames(
                ed25519_secret_key,
                &sender.peer_ember_pubkey(),
                sender.has_feature(ed2k::messages::EMBER_FEATURE_CHAT_V2),
                &message,
                metas.get(&id).copied(),
                mailbox_ids.get(&id).map(|(msg_id, _)| *msg_id),
                ttls.get(&id).copied(),
            ) else {
                debug!("Queued chat {id} to {hash_hex} stays queued: a frame for it could not be sealed");
                break;
            };
            if try_send_frames_together(&sender.tx, frames).is_err() {
                break;
            }
            // Only a friend who tells a message by its id would not show one
            // sent again twice.
            if mailbox_ids.contains_key(&id)
                || (sender.has_feature(ed2k::messages::EMBER_FEATURE_CHAT_V2) && metas.contains_key(&id))
            {
                super::unconfirmed_chat::note(
                    friend,
                    sender.session_id(),
                    super::unconfirmed_chat::Sent::Message(id),
                );
            }
            sent.push(id);
        }
    }
    if sent.is_empty() {
        return Vec::new();
    }

    // One transaction for the whole flush rather than a commit per row: under
    // `synchronous=FULL` each was its own fsync, awaited in turn by the network
    // task that called this, up to 200 times over.
    let db_mark = db.clone();
    let ids = sent.clone();
    let hash_for_mark = hash_hex.clone();
    let marked = tokio::task::spawn_blocking(move || {
        let matched =
            db_mark.set_chat_delivery_many(&ids, crate::storage::database::CHAT_DELIVERED)?;
        let expiries: std::collections::HashMap<i64, i64> = db_mark
            .chat_expiries(&hash_for_mark, &ids)
            .unwrap_or_default()
            .into_iter()
            .collect();
        Ok::<_, anyhow::Error>((matched, expiries))
    })
    .await;
    // A mark that silently failed left the row queued, so the next session
    // with this friend sent the same message again and they saw it twice.
    // We cannot un-send it, so log loudly rather than discarding the result.
    let (matched, expiries) = match marked {
        Ok(Ok(marked)) => marked,
        Ok(Err(e)) => {
            tracing::warn!(
                "{} chat message(s) to {hash_hex} were sent but could not be marked \
                 delivered ({e}); they may be re-sent on the next session",
                sent.len()
            );
            return Vec::new();
        }
        Err(e) => {
            tracing::warn!(
                "{} chat message(s) to {hash_hex} were sent but the marking task failed \
                 ({e}); they may be re-sent on the next session",
                sent.len()
            );
            return Vec::new();
        }
    };
    let mut delivered = Vec::with_capacity(sent.len());
    for (id, matched) in sent.into_iter().zip(matched) {
        if !matched {
            // Only a deleted row misses: the user withdrew it in the moment
            // it was going out. It reached them, and is gone here.
            tracing::warn!(
                "Chat message {id} to {hash_hex} was deleted while it was being sent; \
                 the friend has it"
            );
            continue;
        }
        delivered.push(id);
        let _ = app_handle.emit(
            "ember:chat-delivery",
            serde_json::json!({
                "user_hash": hash_hex,
                "id": id,
                "delivery": "delivered",
                "expires_at": expiries.get(&id),
                "msg_id": metas.get(&id).map(|(msg_id, _)| hex::encode(msg_id)),
            }),
        );
    }
    delivered
}

/// Hand a typing or read-receipt signal to a live friend session. Returns
/// false when there is no fresh session or the writer queue is full — the
/// caller decides whether to retry (receipts) or drop (typing).
pub(super) async fn send_encrypted_chat_ext(
    ember_sessions: &ed2k::upload::EmberSessionMap,
    ed25519_secret_key: &[u8; 32],
    friend: [u8; 16],
    ext_type: u8,
    plaintext: &[u8],
) -> bool {
    let Some((session_tx, envelope)) = ({
        let sessions = ember_sessions.read().await;
        sessions
            .get(&friend)
            .filter(|h| h.is_fresh() && h.is_secure_v2())
            .and_then(|sender| {
                let peer_pubkey = sender.peer_ember_pubkey();
                let envelope = match ext_type {
                    ed2k::messages::EMBER_EXT_CHAT_TYPING => {
                        crate::network::ember::crypto::encrypt_chat_typing(
                            ed25519_secret_key,
                            &peer_pubkey,
                            plaintext.first().copied().unwrap_or(0) != 0,
                        )
                    }
                    ed2k::messages::EMBER_EXT_STATUS => {
                        crate::network::ember::crypto::encrypt_chat_status(
                            ed25519_secret_key,
                            &peer_pubkey,
                            plaintext.first().copied().unwrap_or(0),
                        )
                    }
                    // `body_hash`, or `body_hash || msg_id`; the id goes only
                    // to a friend whose Ember reads it, as an older one
                    // refuses the longer receipt.
                    ed2k::messages::EMBER_EXT_CHAT_READ => {
                        let body_hash: Option<[u8; crate::network::ember::crypto::CHAT_BODY_HASH_LEN]> =
                            plaintext.get(..crate::network::ember::crypto::CHAT_BODY_HASH_LEN).and_then(|h| h.try_into().ok());
                        let msg_id: Option<[u8; 16]> = plaintext
                            .get(crate::network::ember::crypto::CHAT_BODY_HASH_LEN..)
                            .and_then(|id| id.try_into().ok())
                            .filter(|_| sender.has_feature(ed2k::messages::EMBER_FEATURE_CHAT_V2));
                        body_hash.and_then(|body_hash| match msg_id {
                            Some(msg_id) => crate::network::ember::crypto::encrypt_chat_read_with_id(
                                ed25519_secret_key,
                                &peer_pubkey,
                                &body_hash,
                                &msg_id,
                            ),
                            None => crate::network::ember::crypto::encrypt_chat_read(
                                ed25519_secret_key,
                                &peer_pubkey,
                                &body_hash,
                            ),
                        })
                    }
                    _ => crate::network::ember::crypto::encrypt_chat_for_peer(
                        ed25519_secret_key,
                        &peer_pubkey,
                        plaintext,
                    ),
                };
                envelope.map(|envelope| (sender.tx.clone(), envelope))
            })
    }) else {
        return false;
    };
    session_tx
        .try_send(ed2k::messages::build_ember_ext_frame(ext_type, &envelope))
        .is_ok()
}

/// The frame that follows something we sent a friend with our disappearing
/// timer for it. `None` only if the peer's key cannot produce an envelope.
pub(super) fn chat_expire_frame(
    ed25519_secret_key: &[u8; 32],
    peer_pubkey: &[u8; 32],
    target: crate::network::ember::crypto::ChatExpireTarget,
    ttl_secs: u32,
) -> Option<Vec<u8>> {
    let envelope = crate::network::ember::crypto::encrypt_chat_expire(
        ed25519_secret_key,
        peer_pubkey,
        target,
        ttl_secs,
    )?;
    Some(ed2k::messages::build_ember_ext_frame(
        ed2k::messages::EMBER_EXT_CHAT_EXPIRE,
        &envelope,
    ))
}

/// The frames that carry one of our chat rows to a friend's live session, in
/// order. A friend whose Ember reads message ids gets an
/// `EMBER_EXT_CHAT_META` ahead of the text, with the row's id, the message it
/// answers and its timer. Anyone else, and a row queued before it had an id,
/// gets the mailbox id ahead of it when the row has one and the timer after,
/// as before. `None` when a frame cannot be sealed: the row stays queued
/// rather than go out without its timer.
#[allow(clippy::too_many_arguments)]
pub(super) fn chat_row_frames(
    ed25519_secret_key: &[u8; 32],
    peer_pubkey: &[u8; 32],
    reads_v2: bool,
    message: &str,
    row_meta: Option<([u8; 16], Option<[u8; 16]>)>,
    mailbox_id: Option<[u8; 16]>,
    ttl_secs: Option<u32>,
) -> Option<Vec<Vec<u8>>> {
    use crate::network::ember::crypto;
    let envelope = crypto::encrypt_chat_for_peer(ed25519_secret_key, peer_pubkey, message.as_bytes())?;
    let mut text = Vec::with_capacity(6 + envelope.len());
    text.push(OP_EMULEPROT);
    text.extend_from_slice(&((1 + envelope.len()) as u32).to_le_bytes());
    text.push(ed2k::messages::OP_EMBER_CHAT_MSG);
    text.extend_from_slice(&envelope);
    let ttl_secs = ttl_secs.filter(|ttl| *ttl > 0);
    if let (true, Some((msg_id, reply_to))) = (reads_v2, row_meta) {
        let meta = crypto::encrypt_chat_meta(
            ed25519_secret_key,
            peer_pubkey,
            &crypto::ChatMeta {
                msg_id,
                reply_to,
                ttl_secs,
            },
        )?;
        return Some(vec![
            ed2k::messages::build_ember_ext_frame(ed2k::messages::EMBER_EXT_CHAT_META, &meta),
            text,
        ]);
    }
    let mut frames = Vec::with_capacity(3);
    if let Some(msg_id) = mailbox_id {
        let sealed = crypto::encrypt_chat_id(ed25519_secret_key, peer_pubkey, &msg_id)?;
        frames.push(ed2k::messages::build_ember_ext_frame(
            ed2k::messages::EMBER_EXT_CHAT_ID,
            &sealed,
        ));
    }
    frames.push(text);
    if let Some(ttl) = ttl_secs {
        let target = crypto::ChatExpireTarget::Message(crypto::chat_body_hash(message));
        frames.push(chat_expire_frame(ed25519_secret_key, peer_pubkey, target, ttl)?);
    }
    Some(frames)
}

/// Queue `frames` on a friend's session all together or not at all. A chat
/// message whose timer frame did not fit would expire on our side and stay on
/// theirs.
pub(super) fn try_send_frames_together(
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    frames: Vec<Vec<u8>>,
) -> Result<(), tokio::sync::mpsc::error::TrySendError<()>> {
    let permits = tx.try_reserve_many(frames.len())?;
    for (permit, frame) in permits.zip(frames) {
        permit.send(frame);
    }
    Ok(())
}

/// How long a timer that arrived ahead of its message is held for it.
pub(super) const CHAT_EXPIRE_HOLD_SECS: i64 = 120;

/// Timers held at once, across friends. A friend cannot grow it past this by
/// naming messages that never come.
pub(super) const MAX_HELD_CHAT_EXPIRES: usize = 256;

/// Timers held at once for one friend, so one naming messages that never come
/// cannot crowd out everyone else's.
pub(super) const MAX_HELD_CHAT_EXPIRES_PER_FRIEND: usize = 32;

/// Apply the disappearing timer `friend` named for something they sent us,
/// or hold it until that arrives.
///
/// Held rather than dropped because the timer can overtake its message on the
/// way to the database, and a dropped one leaves our copy without the expiry
/// the sender asked for. Clamped to [`crate::types::CHAT_DISAPPEAR_PEER_MAX_SECS`]:
/// a longer timer still deletes, just sooner than a sender on a future build
/// might have asked, which never keeps anything longer than it wanted. And
/// raised to [`crate::types::CHAT_DISAPPEAR_PEER_MIN_SECS`], so what it names
/// can still be read.
pub(super) async fn apply_peer_chat_expire(
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    friend: [u8; 16],
    target: crate::network::ember::crypto::ChatExpireTarget,
    ttl_secs: u32,
) {
    if ttl_secs == 0 {
        return;
    }
    let ttl_secs = ttl_secs.clamp(
        crate::types::CHAT_DISAPPEAR_PEER_MIN_SECS,
        crate::types::CHAT_DISAPPEAR_PEER_MAX_SECS,
    );
    let friend_hex = hex::encode(friend);
    let db_apply = db.clone();
    let hash_for_db = friend_hex.clone();
    let applied = tokio::task::spawn_blocking(move || match target {
        crate::network::ember::crypto::ChatExpireTarget::Message(body_hash) => db_apply
            .apply_peer_chat_ttl(&hash_for_db, &hex::encode(body_hash), ttl_secs)
            .map(|row| row.map(|(id, at)| at.map(|at| (id, at)))),
        crate::network::ember::crypto::ChatExpireTarget::Attachment(xfer_id) => db_apply
            .set_received_chat_attachment_ttl(&hash_for_db, &hex::encode(xfer_id), ttl_secs)
            .map(|matched| matched.then_some(None)),
    })
    .await;
    match applied {
        Ok(Ok(Some(started))) => {
            if let Some(item) = started {
                emit_chat_expiry(app_handle, &friend_hex, &[item]);
            }
        }
        Ok(Ok(None)) => {
            let now = chrono::Utc::now().timestamp();
            state
                .held_chat_expires
                .retain(|_, (_, at)| now.saturating_sub(*at) < CHAT_EXPIRE_HOLD_SECS);
            let from_friend = state
                .held_chat_expires
                .keys()
                .filter(|(held_from, _)| *held_from == friend)
                .count();
            if state.held_chat_expires.len() < MAX_HELD_CHAT_EXPIRES
                && from_friend < MAX_HELD_CHAT_EXPIRES_PER_FRIEND
            {
                state.held_chat_expires.insert((friend, target), (ttl_secs, now));
            }
        }
        Ok(Err(e)) => warn!("Failed to apply a disappearing timer from {friend_hex}: {e}"),
        Err(e) => warn!("Disappearing-timer task failed for {friend_hex}: {e}"),
    }
}

/// Put the timer `friend` named to a message of theirs still waiting for the
/// disk, which is stored with it: whether there is one. The newest that says
/// that, as the timer follows its message.
pub(super) fn time_unsaved_chat(
    state: &mut NetworkState,
    friend: [u8; 16],
    target: &crate::network::ember::crypto::ChatExpireTarget,
    ttl_secs: u32,
) -> bool {
    let crate::network::ember::crypto::ChatExpireTarget::Message(body_hash) = target else {
        return false;
    };
    let waiting = state.unsaved_chat.iter_mut().rev().find(|held| {
        held.friend == friend && crate::network::ember::crypto::chat_body_hash(&held.text) == *body_hash
    });
    let Some(held) = waiting.filter(|_| ttl_secs > 0) else {
        return false;
    };
    held.peer_ttl = Some(ttl_secs.clamp(
        crate::types::CHAT_DISAPPEAR_PEER_MIN_SECS,
        crate::types::CHAT_DISAPPEAR_PEER_MAX_SECS,
    ));
    true
}

/// The timer held for `target` from `friend`, if one arrived ahead of it.
pub(super) fn take_held_chat_expire(
    state: &mut NetworkState,
    friend: [u8; 16],
    target: crate::network::ember::crypto::ChatExpireTarget,
) -> Option<u32> {
    let (ttl, at) = state.held_chat_expires.remove(&(friend, target))?;
    (chrono::Utc::now().timestamp().saturating_sub(at) < CHAT_EXPIRE_HOLD_SECS).then_some(ttl)
}

/// Tell an open conversation when these messages now disappear.
pub(super) fn emit_chat_expiry(app_handle: &crate::host::AppHandle, friend_hash: &str, items: &[(i64, i64)]) {
    if items.is_empty() {
        return;
    }
    let _ = app_handle.emit(
        "ember:chat-expiry",
        serde_json::json!({
            "user_hash": friend_hash,
            "items": items
                .iter()
                .map(|(id, at)| serde_json::json!({ "id": id, "expires_at": at }))
                .collect::<Vec<_>>(),
        }),
    );
}

/// Tell open conversations what just disappeared or was deleted.
pub(super) fn emit_chat_removed(
    app_handle: &crate::host::AppHandle,
    friend_hash: &str,
    ids: &[i64],
    xfer_ids: &[String],
) {
    if ids.is_empty() && xfer_ids.is_empty() {
        return;
    }
    let _ = app_handle.emit(
        "ember:chat-removed",
        serde_json::json!({
            "user_hash": friend_hash,
            "ids": ids,
            "xfer_ids": xfer_ids,
        }),
    );
}

pub(super) async fn flush_pending_read_receipt(
    db: &Arc<Database>,
    ember_sessions: &ed2k::upload::EmberSessionMap,
    ed25519_secret_key: &[u8; 32],
    friend: [u8; 16],
) {
    let hash_hex = hex::encode(friend);
    let db_read = db.clone();
    let Ok(Ok(Some(hash_hex_str))) =
        tokio::task::spawn_blocking(move || db_read.latest_read_received_hash(&hash_hex)).await
    else {
        return;
    };
    let Ok(bytes) = hex::decode(&hash_hex_str) else {
        return;
    };
    let Ok(body_hash) = <[u8; 16]>::try_from(bytes.as_slice()) else {
        return;
    };
    let db_id = db.clone();
    let friend_hex = hex::encode(friend);
    let msg_id = tokio::task::spawn_blocking(move || db_id.latest_read_received_msg_id(&friend_hex))
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    let mut receipt = body_hash.to_vec();
    if let Some(msg_id) = msg_id {
        receipt.extend_from_slice(&msg_id);
    }
    let _ = send_encrypted_chat_ext(
        ember_sessions,
        ed25519_secret_key,
        friend,
        ed2k::messages::EMBER_EXT_CHAT_READ,
        &receipt,
    )
    .await;
}

/// Messages, edits and reactions one friend may send at once, and how many a
/// second after that. A queue of a week goes out at up to 200 a session, and
/// nobody types faster than the second; a hostile friend's Ember could write
/// thousands, slowing ours down and pushing the conversation out of the history.
const INBOUND_CHAT_BURST: f64 = 300.0;
const INBOUND_CHAT_PER_SEC: f64 = 1.0;
/// And how many in a day, before one every half minute: at one a second, the
/// 5,000 kept of a conversation were replaced in some eighty minutes. No slower,
/// as a session that is not the one in use ends after forty seconds of silence.
const INBOUND_CHAT_PER_DAY: f64 = 2_000.0;
const INBOUND_CHAT_PAST_DAY_PER_SEC: f64 = 1.0 / 30.0;
/// The longest one connection waits, for the same reason.
const INBOUND_CHAT_MAX_WAIT_SECS: f64 = 35.0;

/// What a friend may still send, at once and today.
struct FriendChatPace {
    burst: ChatAllowance,
    day: ChatAllowance,
}

impl FriendChatPace {
    fn new(now: std::time::Instant) -> Self {
        Self {
            burst: ChatAllowance { left: INBOUND_CHAT_BURST, at: now, most: INBOUND_CHAT_BURST, per_sec: INBOUND_CHAT_PER_SEC },
            day: ChatAllowance {
                left: INBOUND_CHAT_PER_DAY,
                at: now,
                most: INBOUND_CHAT_PER_DAY,
                per_sec: INBOUND_CHAT_PAST_DAY_PER_SEC,
            },
        }
    }

    fn spend(&mut self, now: std::time::Instant) -> std::time::Duration {
        self.burst.spend(now).max(self.day.spend(now))
    }
}

/// What is left of an allowance of `most` that fills by `per_sec`, and when that
/// was so.
#[derive(Clone, Copy)]
struct ChatAllowance {
    left: f64,
    at: std::time::Instant,
    most: f64,
    per_sec: f64,
}

impl ChatAllowance {
    /// Spend one; how long the connection it came on is to wait before the next
    /// is read.
    fn spend(&mut self, now: std::time::Instant) -> std::time::Duration {
        let gained = now.saturating_duration_since(self.at).as_secs_f64() * self.per_sec;
        self.left = (self.left + gained).min(self.most) - 1.0;
        self.at = now;
        if self.left >= 0.0 {
            return std::time::Duration::ZERO;
        }
        // Owed by the friend and not the connection, so that several do not each
        // get the whole of it; and no more than can be waited for.
        self.left = self.left.max(-(INBOUND_CHAT_MAX_WAIT_SECS * self.per_sec).max(1.0));
        std::time::Duration::from_secs_f64((-self.left / self.per_sec).min(INBOUND_CHAT_MAX_WAIT_SECS))
    }
}

/// Read chat from `friend` no faster than they may send it: when the next may be
/// read off the connection this came over. Nothing is dropped, and what goes to
/// them over it does not wait.
pub(crate) fn pace_inbound_chat(friend: [u8; 16]) -> tokio::time::Instant {
    static ALLOWANCES: std::sync::LazyLock<parking_lot::Mutex<HashMap<[u8; 16], FriendChatPace>>> =
        std::sync::LazyLock::new(Default::default);
    let now = std::time::Instant::now();
    let wait = ALLOWANCES
        .lock()
        .entry(friend)
        .or_insert_with(|| FriendChatPace::new(now))
        .spend(now);
    tokio::time::Instant::now() + wait
}

#[cfg(test)]
mod inbound_chat_tests {
    use super::*;

    #[test]
    fn a_burst_passes_and_a_flood_is_read_slowly() {
        let start = std::time::Instant::now();
        let mut allowance = FriendChatPace::new(start);
        assert!((0..300).all(|_| allowance.spend(start).is_zero()));
        // Each wait is waited out before the next is read.
        let mut now = start;
        for _ in 0..50 {
            let wait = allowance.spend(now);
            assert_eq!(wait, std::time::Duration::from_secs(1));
            now += wait;
        }
        now += std::time::Duration::from_secs(600);
        assert!((0..300).all(|_| allowance.spend(now).is_zero()), "quiet for a while, all of it is back");

        // Two connections share it: what each reads next waits for both.
        let mut shared = FriendChatPace::new(start);
        assert!((0..300).all(|_| shared.spend(start).is_zero()));
        assert_eq!([shared.spend(start), shared.spend(start)].map(|wait| wait.as_secs()), [1, 2]);
        assert!((0..100).map(|_| shared.spend(start)).all(|wait| wait.as_secs() <= 35));

        // Kept up all day, it slows to what a day allows.
        let mut read = 0;
        while now < start + std::time::Duration::from_secs(86_400) {
            now += allowance.spend(now);
            read += 1;
        }
        assert!((4_000..5_000).contains(&read), "{read}");
    }
}

/// A friend's message on its way into the history.
#[derive(Clone, Debug)]
pub(super) struct InboundChat {
    pub friend: [u8; 16],
    pub text: String,
    pub msg_id: Option<[u8; 16]>,
    pub reply_to: Option<[u8; 16]>,
    /// Our own disappearing timer for this chat, and the sender's.
    pub own_ttl: u32,
    pub peer_ttl: Option<u32>,
}

/// Messages held for a disk that will not take them. Past it the oldest go.
const MAX_UNSAVED_CHAT: usize = 1_000;

/// Store a friend's message and show it, or do nothing when it was before.
async fn keep_inbound_chat(
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    chat: &InboundChat,
) -> Result<(), String> {
    let hash_hex = hex::encode(chat.friend);
    let now = chrono::Utc::now().timestamp();
    let id = match chat.msg_id {
        // The direct copy of a message the friend may also have left in the
        // chat mailbox: shown once, whichever copy arrives first, with the id
        // noted in the same transaction as the row.
        Some(msg_id) => {
            let (db, hex, chat) = (db.clone(), hash_hex.clone(), chat.clone());
            let stored = tokio::task::spawn_blocking(move || {
                db.insert_received_chat_once(
                    &hex, &chat.text, chat.own_ttl, &msg_id, now, chat.peer_ttl, chat.reply_to,
                )
            })
            .await
            .map_err(|e| format!("Chat history persistence task failed: {e}"))?
            .map_err(|e| format!("Failed to persist chat history: {e}"))?;
            let Some((row, expiry)) = stored else {
                return Ok(());
            };
            if let Some(item) = expiry {
                emit_chat_expiry(app_handle, &hash_hex, &[item]);
            }
            row
        }
        None => {
            persist_chat_history_message(db.clone(), hash_hex.clone(), "received", chat.text.clone(), chat.own_ttl)
                .await?
        }
    };
    state.recent_ember_chat.insert(chat.friend, (chat.text.clone(), now));
    let target =
        crate::network::ember::crypto::ChatExpireTarget::Message(crate::network::ember::crypto::chat_body_hash(&chat.text));
    // Stored without the sender's timer when it came without an id.
    let held_ttl = take_held_chat_expire(state, chat.friend, target)
        .or(chat.peer_ttl.filter(|_| chat.msg_id.is_none()));
    let _ = app_handle.emit(
        "ember:chat-message",
        serde_json::json!({
            "user_hash": hash_hex,
            "id": id,
            "message": chat.text,
            "direction": "received",
            "timestamp": now,
            "msg_id": chat.msg_id.map(hex::encode),
            "reply_to": chat.reply_to.map(hex::encode),
            "disappearing": chat.own_ttl > 0 || chat.peer_ttl.is_some() || held_ttl.is_some(),
        }),
    );
    if let Some(ttl) = held_ttl {
        apply_peer_chat_expire(state, db, app_handle, chat.friend, target, ttl).await;
    }
    Ok(())
}

/// [`keep_inbound_chat`], holding a message the disk will not take until it
/// does. The friend's Ember has it as delivered, so dropped here it was lost to
/// both of them without a word.
pub(super) async fn take_inbound_chat(
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    chat: InboundChat,
) {
    // Behind one of theirs already waiting, or it would be shown before it.
    if !state.unsaved_chat.iter().any(|held| held.friend == chat.friend) {
        match keep_inbound_chat(state, db, app_handle, &chat).await {
            Ok(()) => return,
            Err(error) => warn!("Holding a chat message that could not be stored: {error}"),
        }
    }
    if state.unsaved_chat.is_empty() {
        let _ = app_handle.emit(
            "ember:chat-unsaved",
            serde_json::json!({ "user_hash": hex::encode(chat.friend), "reason": "storage" }),
        );
    }
    if state.unsaved_chat.len() >= MAX_UNSAVED_CHAT {
        state.unsaved_chat.pop_front();
    }
    state.unsaved_chat.push_back(chat);
}

/// Try again to store the messages held by [`take_inbound_chat`], in the order
/// they came. Those of someone no longer a friend go.
pub(super) async fn retry_unsaved_chat(
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    friend_hashes: &crate::app_state::SharedFriendHashes,
) {
    while let Some(chat) = state.unsaved_chat.pop_front() {
        if !friend_hashes.read().await.contains(&chat.friend) {
            continue;
        }
        if keep_inbound_chat(state, db, app_handle, &chat).await.is_err() {
            state.unsaved_chat.push_front(chat);
            return;
        }
    }
}

/// Persist a chat-history row before it is exposed as delivered to the UI.
///
/// Wire delivery and SQLite durability are distinct operations, but claiming
/// a message is delivered before the latter succeeds creates history entries
/// that vanish after reload. Callers therefore await this helper before
/// emitting their corresponding chat event or acknowledging the IPC request.
pub(super) async fn persist_chat_history_message(
    db: Arc<Database>,
    user_hash: String,
    direction: &'static str,
    message: String,
    ttl_secs: u32,
) -> Result<i64, String> {
    tokio::task::spawn_blocking(move || {
        db.insert_chat_message_ttl(
            &user_hash,
            direction,
            &message,
            crate::storage::database::CHAT_DELIVERED,
            ttl_secs,
        )
    })
        .await
        .map_err(|error| format!("Chat history persistence task failed: {error}"))?
        .map_err(|error| format!("Failed to persist chat history: {error}"))
}

/// Ceiling on marking a chat outbox row delivered, measured from the network
/// task.
///
/// Bounded because the loop should not wait indefinitely on `Database`'s
/// `Mutex<Connection>` — the insert itself is sub-millisecond, but a library
/// scan or statistics flush already inside that mutex holds the loop for as
/// long as it takes. Safe to bound here specifically because a timeout is
/// reported as `ChatAlreadyQueued`, the packet has already been handed to the
/// session writer, and the abandoned write marking the row delivered later is
/// the outcome we wanted anyway.
pub(super) const CHAT_OUTBOX_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Create a durable outbox row before handing a chat packet to a session
/// writer. The row makes a failed writer handoff recoverable on the next
/// session instead of leaving a peer-visible message with no local history.
///
/// Deliberately *not* bounded by [`CHAT_OUTBOX_WRITE_TIMEOUT`], unlike its
/// sibling. `spawn_blocking` cannot be cancelled, so a timeout here would
/// abandon an insert that then lands anyway — while the error it returns sends
/// `send_chat_message` down its "could not reach them right now" path, which
/// inserts a pending row of its own. Two rows for one message means the next
/// session flush delivers it twice. The write therefore stays unbounded: this
/// is one insert, ordered before the handoff on purpose, and a duplicate
/// message the user never typed is a worse failure than a loop that waits out
/// whatever else is holding the connection.
pub(super) async fn queue_outbound_chat_message(
    db: Arc<Database>,
    user_hash: String,
    message: String,
    ttl_secs: u32,
    meta: crate::storage::database::ChatRowMeta,
) -> Result<crate::storage::database::OutboundChatRow, String> {
    tokio::task::spawn_blocking(move || db.queue_outbound_chat_once(&user_hash, &message, ttl_secs, meta))
        .await
        .map_err(|error| format!("Chat outbox persistence task failed: {error}"))?
        .map_err(|error| format!("Failed to persist chat outbox row: {error}"))
}

/// Mark an outbox row delivered only after its packet was accepted by the
/// current live session's writer queue. Returns when it disappears, if it
/// carries a timer — delivery is what starts it.
pub(super) async fn mark_outbound_chat_delivered(
    db: Arc<Database>,
    friend_hash: String,
    message_id: i64,
) -> Result<Option<i64>, String> {
    let write = tokio::task::spawn_blocking(move || {
        db.set_chat_delivery(message_id, crate::storage::database::CHAT_DELIVERED)?;
        Ok::<_, anyhow::Error>(
            db.chat_expiries(&friend_hash, &[message_id])?
                .first()
                .map(|(_, at)| *at),
        )
    });
    // Same reasoning as `CHAT_OUTBOX_WRITE_TIMEOUT`. A timeout here leaves the
    // row pending, which the caller surfaces as "already queued" — the message
    // is on the wire either way, and the flush path treats a pending row as
    // something to retry rather than as loss.
    tokio::time::timeout(CHAT_OUTBOX_WRITE_TIMEOUT, write)
        .await
        .map_err(|_| "Chat delivery write did not complete in time".to_string())?
        .map_err(|error| format!("Chat delivery persistence task failed: {error}"))?
        .map_err(|error| format!("Failed to mark chat delivered: {error}"))
}

/// Window for suppressing an exact-text repeat of a friend's chat message
/// arriving via a second connection (see `NetworkState::recent_ember_chat`).
/// Short enough that a friend deliberately re-sending the same text twice
/// in a real conversation is very unlikely to be swallowed, long enough to
/// cover the realistic skew between two TCP connections both delivering
/// the same peer-side send.
pub(super) const EMBER_CHAT_DEDUP_WINDOW_SECS: i64 = 5;

/// How long after a message arrives its sender's edit is taken: the week an
/// edit may wait in their outbox for us, and a day for clocks and the window
/// they had to make it.
pub(super) const CHAT_EDIT_ACCEPT_SECS: i64 = 8 * 24 * 60 * 60;

/// Put back in the queue what a session with `friend` that is over, or was
/// taken over from, was handed and they were not heard from after, as when it
/// had died without our knowing. Whether there was any.
pub(super) async fn requeue_unconfirmed(
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    friend: [u8; 16],
    unconfirmed: Vec<super::unconfirmed_chat::Sent>,
) -> bool {
    use super::unconfirmed_chat::Sent;
    if unconfirmed.is_empty() {
        return false;
    }
    let hash_hex = hex::encode(friend);
    let (db_write, hex_write) = (db.clone(), hash_hex.clone());
    let kept = unconfirmed.clone();
    let requeued = tokio::task::spawn_blocking(move || {
        // Removed by them or by us meanwhile: nothing more goes to them.
        if db_write.friend_mutual(&hex_write)? != Some(true) {
            return Ok((Vec::new(), false));
        }
        let mut messages = Vec::new();
        let mut signals = false;
        for sent in unconfirmed {
            match sent {
                Sent::Message(id) => messages.push(id),
                Sent::Signal { kind, message_id } => {
                    db_write.owe_chat_signal(&hex_write, kind, message_id)?;
                    signals = true;
                }
            }
        }
        Ok::<_, anyhow::Error>((db_write.requeue_chat_messages(&hex_write, &messages)?, signals))
    })
    .await;
    let (messages, signals) = match requeued {
        Ok(Ok(requeued)) => requeued,
        Ok(Err(e)) => {
            warn!("Could not queue again what a lost session to {hash_hex} took: {e}");
            super::unconfirmed_chat::hold_over(friend, kept);
            return false;
        }
        Err(e) => {
            warn!("Queueing again what a lost session to {hash_hex} took failed: {e}");
            super::unconfirmed_chat::hold_over(friend, kept);
            return false;
        }
    };
    if !messages.is_empty() {
        info!("{} chat message(s) to {hash_hex} may not have arrived; queued again", messages.len());
    }
    for id in &messages {
        let _ = app_handle.emit(
            "ember:chat-delivery",
            serde_json::json!({ "user_hash": hash_hex, "id": id, "delivery": "queued" }),
        );
    }
    signals || !messages.is_empty()
}

/// Queue again what [`requeue_unconfirmed`] could not, once the disk takes it.
pub(super) async fn retry_held_over(state: &mut NetworkState, db: &Arc<Database>, app_handle: &crate::host::AppHandle) {
    for (friend, sent) in super::unconfirmed_chat::take_held_over() {
        if requeue_unconfirmed(db, app_handle, friend, sent).await {
            schedule_chat_flush(state, friend, std::time::Duration::ZERO);
        }
    }
}

/// Send `friend` the edits and reactions they are owed, oldest first, once
/// their session is up and reads them. Each says what the row says now: the
/// text as last edited, our reaction as it stands (0 when withdrawn). What
/// goes is forgotten; what cannot waits for the next session.
pub(super) async fn flush_chat_signals(
    db: &Arc<Database>,
    ember_sessions: &ed2k::upload::EmberSessionMap,
    ed25519_secret_key: &[u8; 32],
    friend: [u8; 16],
) {
    use crate::network::ember::crypto;
    let Some((session_tx, peer_pubkey, session_id)) = ember_sessions
        .read()
        .await
        .get(&friend)
        .filter(|h| h.is_fresh() && h.is_secure_v2() && h.has_feature(ed2k::messages::EMBER_FEATURE_CHAT_V2))
        .map(|h| (h.tx.clone(), h.peer_ember_pubkey(), h.session_id()))
    else {
        return;
    };
    // With the history locked an edit's text cannot be read; what is owed
    // waits for it.
    if db.chat_locked() {
        return;
    }
    let hash_hex = hex::encode(friend);
    let db_read = db.clone();
    let hex_read = hash_hex.clone();
    // Each owed signal with the frame body it needs, read in one hop.
    type Owed = Vec<(u8, i64, i64, [u8; 16], Option<String>, u8)>;
    let Ok(Ok(owed)) = tokio::task::spawn_blocking(move || {
        // Their Ember would drop one from us until they accept.
        if db_read.friend_mutual(&hex_read)? != Some(true) {
            return Ok(Vec::new());
        }
        let signals = db_read.owed_chat_signals(&hex_read)?;
        let ids: Vec<i64> = signals.iter().map(|(_, id, _)| *id).collect();
        let metas = db_read.chat_row_meta(&hex_read, &ids)?;
        let reactions = db_read.chat_reactions(&ids)?;
        let mut owed: Owed = Vec::with_capacity(signals.len());
        for (kind, id, version) in signals {
            let Some((msg_id, _)) = metas.get(&id) else {
                continue;
            };
            let text = match kind {
                ed2k::messages::EMBER_EXT_CHAT_EDIT => db_read.chat_row_text(&hex_read, id)?,
                _ => None,
            };
            let mine = reactions.get(&id).and_then(|(mine, _)| *mine).unwrap_or(0);
            owed.push((kind, id, version, *msg_id, text, mine));
        }
        Ok::<_, anyhow::Error>(owed)
    })
    .await
    else {
        return;
    };
    for (kind, id, version, target, text, mine) in owed {
        let envelope = match (kind, text) {
            (ed2k::messages::EMBER_EXT_CHAT_EDIT, Some(text)) => {
                crypto::encrypt_chat_edit(ed25519_secret_key, &peer_pubkey, &target, &text)
            }
            // Text that could not be opened stays owed, rather than the
            // placeholder shown for it going out as the edit.
            (ed2k::messages::EMBER_EXT_CHAT_EDIT, None) => continue,
            (ed2k::messages::EMBER_EXT_CHAT_REACT, _) => {
                crypto::encrypt_chat_reaction(ed25519_secret_key, &peer_pubkey, &target, mine)
            }
            _ => None,
        };
        // One that cannot be sealed never will be.
        if let Some(envelope) = envelope {
            if session_tx
                .try_send(ed2k::messages::build_ember_ext_frame(kind, &envelope))
                .is_err()
            {
                return;
            }
            super::unconfirmed_chat::note(
                friend,
                session_id,
                super::unconfirmed_chat::Sent::Signal { kind, message_id: id },
            );
        }
        let db_settle = db.clone();
        let hex_settle = hash_hex.clone();
        let _ = tokio::task::spawn_blocking(move || db_settle.settle_chat_signal(&hex_settle, kind, id, version))
            .await;
    }
}

/// Take `friend`'s edit of a message they sent us, named by its id.
pub(super) async fn apply_friend_chat_edit(
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    friend: [u8; 16],
    target: [u8; 16],
    text: &str,
) {
    let cleaned = crate::security::sanitize_chat_text(text);
    if cleaned.trim().is_empty() {
        return;
    }
    // Still waiting for the disk: it is stored as it now reads.
    if let Some(held) =
        state.unsaved_chat.iter_mut().find(|held| held.friend == friend && held.msg_id == Some(target))
    {
        held.text = cleaned;
        return;
    }
    let hash_hex = hex::encode(friend);
    let db_edit = db.clone();
    let hex_edit = hash_hex.clone();
    let message = cleaned.clone();
    let now = chrono::Utc::now().timestamp();
    let edited = tokio::task::spawn_blocking(move || {
        let Some((id, stored_at)) = db_edit.chat_row_by_msg_id(&hex_edit, &target, "received")? else {
            return Ok(None);
        };
        if now.saturating_sub(stored_at) > CHAT_EDIT_ACCEPT_SECS {
            return Ok(None);
        }
        Ok::<_, anyhow::Error>(db_edit.edit_chat_message(&hex_edit, id, &message, now)?.then_some(id))
    })
    .await;
    match edited {
        Ok(Ok(Some(id))) => {
            let _ = app_handle.emit(
                "ember:chat-edited",
                serde_json::json!({
                    "user_hash": hash_hex,
                    "id": id,
                    "message": cleaned,
                    "edited_at": now,
                }),
            );
        }
        Ok(Ok(None)) => debug!("Edit from {hash_hex} names no message of theirs we keep"),
        Ok(Err(e)) => warn!("Failed to apply a chat edit from {hash_hex}: {e}"),
        Err(e) => warn!("Chat edit task failed for {hash_hex}: {e}"),
    }
}

/// Take `friend`'s reaction to one of our messages, named by its id.
pub(super) async fn apply_friend_chat_reaction(
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    friend: [u8; 16],
    target: [u8; 16],
    reaction: u8,
) {
    if reaction > crate::network::ember::channel::REACTION_CURATED_MAX {
        return;
    }
    let hash_hex = hex::encode(friend);
    let db_react = db.clone();
    let hex_react = hash_hex.clone();
    let now = chrono::Utc::now().timestamp();
    let applied = tokio::task::spawn_blocking(move || {
        let Some((id, _)) = db_react.chat_row_by_msg_id(&hex_react, &target, "sent")? else {
            return Ok(None);
        };
        db_react.set_chat_reaction(id, false, reaction, now)?;
        let (mine, theirs) = db_react.chat_reactions(&[id])?.get(&id).copied().unwrap_or_default();
        Ok::<_, anyhow::Error>(Some((id, mine, theirs)))
    })
    .await;
    match applied {
        Ok(Ok(Some((id, mine, theirs)))) => emit_chat_reactions(app_handle, &hash_hex, id, mine, theirs),
        Ok(Ok(None)) => debug!("Reaction from {hash_hex} names no message of ours we keep"),
        Ok(Err(e)) => warn!("Failed to apply a chat reaction from {hash_hex}: {e}"),
        Err(e) => warn!("Chat reaction task failed for {hash_hex}: {e}"),
    }
}

/// Tell open conversations the reactions a message now has.
pub(super) fn emit_chat_reactions(
    app_handle: &crate::host::AppHandle,
    friend_hash: &str,
    id: i64,
    mine: Option<u8>,
    theirs: Option<u8>,
) {
    let _ = app_handle.emit(
        "ember:chat-reactions",
        serde_json::json!({
            "user_hash": friend_hash,
            "id": id,
            "mine": mine,
            "theirs": theirs,
        }),
    );
}

/// Record whether `friend`'s Ember reads message ids, replies, edits and
/// reactions, as its session just announced, and send what it is owed.
pub(super) async fn note_friend_chat_features(
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    ember_sessions: &ed2k::upload::EmberSessionMap,
    ed25519_secret_key: &[u8; 32],
    friend: [u8; 16],
    features: u32,
) {
    let reads = features & ed2k::messages::EMBER_FEATURE_CHAT_V2 != 0;
    let hash_hex = hex::encode(friend);
    let db_caps = db.clone();
    let hex_caps = hash_hex.clone();
    match tokio::task::spawn_blocking(move || db_caps.set_friend_chat_v2(&hex_caps, reads)).await {
        Ok(Ok(())) => {
            let _ = app_handle.emit(
                "ember:friend-chat-v2",
                serde_json::json!({ "user_hash": hash_hex, "chat_v2": reads }),
            );
        }
        Ok(Err(e)) => warn!("Failed to record what {hash_hex}'s chat reads: {e}"),
        Err(e) => warn!("Chat feature task failed for {hash_hex}: {e}"),
    }
    if reads {
        flush_chat_signals(db, ember_sessions, ed25519_secret_key, friend).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::ember::crypto;

    fn keys() -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        let ours = [1u8; 32];
        let theirs = [2u8; 32];
        let our_pub = crypto::signing_key_from_bytes(&ours).verifying_key().to_bytes();
        let their_pub = crypto::signing_key_from_bytes(&theirs).verifying_key().to_bytes();
        (ours, our_pub, theirs, their_pub)
    }

    fn sub_type(frame: &[u8]) -> Option<u8> {
        // `proto(1) || len(4) || opcode(1) || payload`; an ext frame's payload
        // starts with its sub-type.
        (frame.get(5) == Some(&ed2k::messages::OP_EMBER_EXT)).then(|| frame[6])
    }

    /// A friend who reads ids gets the meta and the text; anyone else, and a
    /// row without an id, gets exactly what an older build sent.
    #[test]
    fn a_row_goes_out_in_the_form_its_friend_reads() {
        let (ours, our_pub, theirs, their_pub) = keys();
        let meta = Some(([5; 16], Some([6; 16])));
        let v2 = chat_row_frames(&ours, &their_pub, true, "hi", meta, Some([5; 16]), Some(600)).unwrap();
        assert_eq!(v2.len(), 2);
        assert_eq!(sub_type(&v2[0]), Some(ed2k::messages::EMBER_EXT_CHAT_META));
        assert_eq!(v2[1][5], ed2k::messages::OP_EMBER_CHAT_MSG);
        let (_, body) = ed2k::messages::parse_ember_ext(&v2[0][6..]).unwrap();
        assert_eq!(
            crypto::decrypt_chat_meta(&theirs, &our_pub, body),
            Some(crypto::ChatMeta {
                msg_id: [5; 16],
                reply_to: Some([6; 16]),
                ttl_secs: Some(600),
            })
        );

        let old = chat_row_frames(&ours, &their_pub, false, "hi", meta, Some([5; 16]), Some(600)).unwrap();
        assert_eq!(
            old.iter().map(|frame| sub_type(frame)).collect::<Vec<_>>(),
            vec![Some(ed2k::messages::EMBER_EXT_CHAT_ID), None, Some(ed2k::messages::EMBER_EXT_CHAT_EXPIRE)],
            "the mailbox id ahead, the text, then the timer"
        );
        let unnamed = chat_row_frames(&ours, &their_pub, true, "hi", None, None, None).unwrap();
        assert_eq!(unnamed.len(), 1, "a row from before ids goes as its text alone");
        assert_eq!(unnamed[0][5], ed2k::messages::OP_EMBER_CHAT_MSG);
    }

    /// Queued chat waits until a session's friend has said what it reads,
    /// whatever it says, and a friend's second session takes the first one's
    /// word; with no session there is nothing to wait for.
    #[tokio::test]
    async fn queued_chat_waits_until_the_session_says_what_it_reads() {
        let (friend, older) = ([0xC1; 16], [0xC2; 16]);
        let sessions: ed2k::upload::EmberSessionMap = Default::default();
        let channel = || tokio::sync::mpsc::channel(1).0;
        let handle = ed2k::upload::EmberSessionHandle::new_secure(channel(), [7; 32], friend);
        let old_build = ed2k::upload::EmberSessionHandle::new_secure(channel(), [8; 32], older);
        sessions.write().await.insert(friend, handle.clone());
        sessions.write().await.insert(older, old_build.clone());
        assert!(chat_flush_awaits_features(&sessions, friend).await, "nothing said yet");
        assert!(!chat_flush_awaits_features(&sessions, [0xC3; 16]).await, "no session");

        handle.mark_features(ed2k::messages::EMBER_FEATURES);
        assert!(!chat_flush_awaits_features(&sessions, friend).await, "the session said it");
        old_build.mark_features(0);
        assert!(!chat_flush_awaits_features(&sessions, older).await, "a word without chat v2 is a word");
        assert!(
            !old_build.has_feature(ed2k::messages::EMBER_FEATURE_CHAT_V2),
            "and says nothing it did not"
        );

        let second = ed2k::upload::EmberSessionHandle::new_secure(channel(), [7; 32], friend);
        assert!(second.features_announced(), "a second session takes the first one's word");
        drop((sessions, handle, old_build, second));
    }
}
