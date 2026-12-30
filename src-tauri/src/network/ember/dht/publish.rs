use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Instant;

use byteorder::{LittleEndian, WriteBytesExt};
use ed25519_dalek::SigningKey;
use tracing::{debug, trace, warn};

use super::messages;
use super::search::keyword_hash;
use super::{EmberContact, EmberNodeId};
use crate::network::ember::channel;
use crate::network::ember::crypto;

/// Longest file name that still leaves a keyword or source record inside
/// [`messages::MAX_STORE_RECORD_BYTES`], so we never sign a body a storer
/// would accept and a `FOUND_VALUE` packer would then skip.
fn max_encoded_name_bytes(contact_bytes: usize) -> usize {
    messages::MAX_STORE_RECORD_BYTES
        .saturating_sub(RECORD_HEADER_LEN)
        .saturating_sub(contact_bytes)
}

/// Longest extension [`clamp_name_to_record_budget`] keeps on a shortened name.
const MAX_KEPT_EXTENSION_BYTES: usize = 16;

/// How far back from the budget a shortened name looks for the end of a word.
const WORD_BACKOFF_BYTES: usize = 64;

/// Shorten `file_name` so the encoded body fits the FOUND_VALUE pack budget.
///
/// The cut is taken out of the middle, before the extension, and at the end of
/// a word. Cutting the tail took the extension with it, and a searcher's type
/// and extension filters read those off the stored name, so a long name went
/// missing from every filtered search; and a cut inside a word left its first
/// letters to be published as a keyword of their own.
fn clamp_name_to_record_budget(file_name: &str, contact_bytes: usize) -> std::borrow::Cow<'_, str> {
    let max = max_encoded_name_bytes(contact_bytes);
    if file_name.len() <= max {
        return std::borrow::Cow::Borrowed(file_name);
    }
    let ext = file_name
        .rfind('.')
        .map(|dot| &file_name[dot..])
        .filter(|ext| {
            ext.len() > 1
                && ext.len() <= MAX_KEPT_EXTENSION_BYTES
                && ext[1..].chars().all(char::is_alphanumeric)
        })
        .unwrap_or("");
    let stem_end = file_name.len() - ext.len();
    let mut end = max.saturating_sub(ext.len()).min(stem_end);
    while end > 0 && !file_name.is_char_boundary(end) {
        end -= 1;
    }
    let cut_in_word = file_name[end..]
        .chars()
        .next()
        .is_some_and(char::is_alphanumeric);
    if cut_in_word {
        if let Some(boundary) = file_name[..end].rfind(|c: char| !c.is_alphanumeric()) {
            if boundary > 0 && end - boundary <= WORD_BACKOFF_BYTES {
                end = boundary;
            }
        }
    }
    let stem = file_name[..end].trim_end();
    std::borrow::Cow::Owned(format!("{stem}{ext}"))
}

/// Maximum concurrent publish operations.
pub const MAX_ACTIVE_PUBLISHES: usize = 128;

/// How long to wait for a STORE_ACK before timing out.
const PUBLISH_TIMEOUT_SECS: u64 = 30;

/// Minimum number of nodes to store a record on.
pub const MIN_STORE_NODES: usize = 5;

/// Record type constants.
pub const RECORD_TYPE_KEYWORD: u8 = 0x01;
pub const RECORD_TYPE_SOURCE: u8 = 0x02;
/// Channel index, presence, or moderation metadata. Never carries an IP.
pub const RECORD_TYPE_CHANNEL: u8 = 0x03;
/// A feed's head: the publisher's signed pointer at the current list (see
/// [`crate::network::ember::feed`]). Builds before feeds store it as a type
/// they do not know, for a day, and neither replicate nor read it.
pub const RECORD_TYPE_FEED: u8 = 0x04;
/// A public feed's listing in the feed index: the head's fields, signed by
/// the publisher and filed under a shard of the index (see
/// [`crate::network::ember::feed::feed_index_key`]) so Discover can find feeds
/// nobody has a link to. Builds before it keep it as an unknown type for a day.
pub const RECORD_TYPE_FEED_LISTING: u8 = 0x05;

pub const CHANNEL_KIND_INDEX: u8 = 1;
pub const CHANNEL_KIND_PRESENCE: u8 = 2;
pub const CHANNEL_KIND_MODERATION: u8 = 3;
pub const CHANNEL_KIND_HANDOFF: u8 = 4;
pub const CHANNEL_KIND_EPOCH: u8 = 5;
pub const CHANNEL_KIND_CLAIM: u8 = 6;
/// The salts of the rooms an identity owns, signed by the identity; see
/// [`channel::derive_owned_room_seed`].
pub const CHANNEL_KIND_OWNED_ROOMS: u8 = 7;
/// Version byte leading an owned-rooms list. A later version keeps this one's
/// layout as its prefix and appends after it, so a build that knows only this
/// one still reads every salt in a newer list, and storers keep it.
const OWNED_ROOMS_VERSION: u8 = 1;
/// Most salts one list carries. Well inside a record: an identity owns
/// `MAX_OWNED_CHANNELS` rooms it made, and the rooms it took over.
pub const OWNED_ROOMS_MAX: usize = 48;
/// A room's settings beside the frozen moderation snapshot, signed by the
/// channel key and filed under [`channel::settings_key`]. See
/// [`encode_settings_extra`] for the layout.
pub const CHANNEL_KIND_SETTINGS: u8 = 8;
/// Version byte leading a settings record. A later version keeps the tagged
/// framing, so a build that knows only this one still reads the tags it knows
/// in a newer record, and storers keep it.
const SETTINGS_VERSION: u8 = 1;
/// Tag of the owner's commitments to the content keys of the epochs it keeps:
/// `count(1) || (epoch(8) || commitment(32)) × count`, newest first. Private
/// rooms only; a public room's key derives from a secret everyone holds.
const SETTINGS_TAG_KEY_COMMITMENTS: u8 = 1;
/// Tag of how the room admits a member its roster does not hold: one byte,
/// read by [`channel::RosterAdmission::from_setting`]. Left out for 0.
const SETTINGS_TAG_ADMISSION: u8 = 2;
/// `epoch(8) || commitment(32)`.
const KEY_COMMITMENT_ENTRY_LEN: usize = 8 + 32;
/// Most commitments one record carries: one per epoch the owner keeps.
pub const SETTINGS_KEY_COMMITMENTS_MAX: usize =
    crate::storage::database::Database::CHANNEL_KEY_EPOCHS_KEPT;
// Adding a kind here does *not* need an `EMBER_DHT_VERSION` bump, and must not
// get one. That byte versions the frame *layout*, so that a peer handed a frame
// it would misparse refuses it outright; bumping it partitions the transport for
// everything — file search, friend presence — not just channels. A kind an older
// build has never heard of is already a clean refusal: `channel_store_ok` falls
// through to `false`, and every `parse_channel_*` gates on `kind`. The record
// simply is not stored or read by that peer, which is the correct outcome.
//
// The same holds for appending to a record's `extra`: see [`ModerationTail`],
// where a reader accepts any prefix and rejects a partial field.
/// `member(32) || epoch(8) || sealed envelope`.
const EPOCH_EXTRA_PREFIX_LEN: usize = 32 + 8;
pub const CHANNEL_FLAG_PRIVATE: u8 = 0x01;
/// Presence record that means the publisher has left the room.
///
/// Same key and extra shape as a live announcement so storers that do not
/// know the flag still accept it; ingest on this build drops the member.
/// Not a wire-format break: `flags` already lives in `file_size`'s second
/// byte, and unknown bits were ignored. A newer timestamp replaces the live
/// record under the same `(publisher, channel_id)` store key.
pub const CHANNEL_FLAG_DEPARTED: u8 = 0x02;
/// A key-epoch record (kind 5) in its v2 form: filed under
/// [`channel::epoch_key_v2`], with [`channel::epoch_member_id`] where v1 has
/// the member's key. Storers on this build recompute the v2 key from the
/// record as they do the v1 one; builds before 1.7.5 recompute the v1 key from
/// the extra and refuse it.
pub const CHANNEL_FLAG_BLINDED: u8 = 0x04;
const CHANNEL_TRAILER_VERSION: u8 = 1;
/// `version(1) + extra_len(2)` before the variable extra blob.
const CHANNEL_TRAILER_MIN_LEN: usize = 1 + 2;
pub const CHANNEL_NAME_MAX: usize = 64;
pub const CHANNEL_WELCOME_MAX: usize = 256;
pub const CHANNEL_BAN_LIST_MAX: usize = 12;
pub const CHANNEL_MOD_LIST_MAX: usize = 6;
/// Most messages an owner may pin in one room.
///
/// Not covered by the compile-time budget below, unlike every other maximum
/// here: see [`ModerationTail::pinned_msg_ids`] for why pins take whatever
/// room the rest of the snapshot leaves rather than a reserved share of it.
pub const CHANNEL_PIN_MAX: usize = 3;
/// Wire width of one pinned message's id — the gossip `msg_id`.
const CHANNEL_PIN_ID_LEN: usize = 16;

/// Largest [`ModerationTail::encode`] output with no pins: `owner_pubkey(32) +
/// key_epoch(8) + successor_nominee(32) + claim_after_days(2) +
/// invites_owner_only(1) + slow_mode_secs(2) + room_name(1 + 64) +
/// announce_only(1) + pin_count(1)`.
///
/// Every field the encoder can write has to be counted here. This budget is
/// what [`moderation_snapshot_fits`] reserves, so a field left out of the sum
/// lets a snapshot sitting on the boundary pass the check and then publish a
/// record the network refuses — losing the whole governance snapshot, not just
/// the new field. The pin entries themselves are the one deliberate exception:
/// they are fitted into what is left per record ([`moderation_pin_capacity`])
/// and dropped before anything else is, so they can never be what pushes a
/// snapshot over.
const MODERATION_TAIL_MAX_LEN: usize =
    32 + 8 + 32 + 2 + 1 + 2 + 1 + CHANNEL_NAME_MAX + 1 + 1;

/// Fixed cost of a moderation `extra` blob: the three length prefixes plus a
/// fully-populated tail.
const MODERATION_EXTRA_FIXED_LEN: usize = 2 + 2 + 2 + MODERATION_TAIL_MAX_LEN;

/// A moderation record is a *full snapshot* of a room's governance, so one that
/// does not fit is not a partial update — it is the loss of the topic, the
/// welcome, the ban and moderator lists, the owner key that lets members refuse
/// a moderator's ban aimed at the owner, the key epoch that tells them to fetch
/// a rotated key, and the successor nomination, all at once.
///
/// The four maxima above used to be stated independently of the byte budget and
/// were jointly unreachable by more than a factor of two: `CHANNEL_BAN_LIST_MAX`
/// alone at 32 needed 1024 bytes of a ~967-byte allowance. Past the real limit
/// the record was refused by our own store and by every recipient's decoder, so
/// no `STORE_ACK` ever came back, the last good copy expired a day later, and
/// the UI reported success throughout.
///
/// This pins them together. Anything that widens the welcome, lengthens the
/// tail or grows either list now fails to compile instead of silently
/// un-publishing rooms.
///
/// With the announce flag and the pin count counted, the worst case is 1164 of
/// 1165 bytes: one byte of slack. Even a single 16-byte pin cannot be reserved
/// without shrinking a limit rooms already publish at, which is why pin
/// entries are fitted per record instead.
const _: () = assert!(
    RECORD_HEADER_LEN
        + CHANNEL_NAME_MAX
        + CHANNEL_TRAILER_MIN_LEN
        + MODERATION_EXTRA_FIXED_LEN
        + CHANNEL_WELCOME_MAX
        + 32 * (CHANNEL_BAN_LIST_MAX + CHANNEL_MOD_LIST_MAX)
        <= messages::MAX_STORE_RECORD_BYTES,
    "the advertised channel moderation limits must fit one STORE record"
);

/// Wire size of the trailing contact block a source record appends after
/// its file name: ip(4) + tcp_port(2) + udp_port(2) + flags(1) + noise_pub(32).
pub(super) const SOURCE_CONTACT_WIRE_LEN: usize = 4 + 2 + 2 + 1 + 32;

/// Optional callback trailer after the contact block, present on firewalled
/// source records: publisher eD2K user_hash(16) + buddy ip(4) + buddy
/// udp_port(2) + buddy noise_pub(32) + callback token(16), then the buddy's
/// endorsement of that endpoint — its ed25519 key(32) + expiry(8) +
/// signature(64). HighID records stay 41 bytes. v2 parsers that ignore
/// trailing bytes still accept the contact; this build reads the extra 174
/// when they are there. Not a version bump.
pub(super) const SOURCE_CALLBACK_TRAILER_LEN: usize =
    SOURCE_CALLBACK_TRAILER_V1_LEN + BUDDY_ENDORSEMENT_TRAILER_LEN;

/// The trailer as it shipped before the buddy endorsed its own endpoint:
/// user_hash(16) + buddy ip(4) + udp(2) + noise_pub(32) + token(16).
///
/// Records of this shape are already on the live network, and
/// `decode_source_contact` infers trailer presence from residual length alone
/// (deliberately, so a longer trailer is forward-compatible rather than a
/// version bump). So the endorsement had to go on the *end*: a 70-byte
/// residual still decodes as "buddy, unendorsed" — which
/// [`DiscoveredSource::takes_callback`] then refuses to dial, because nothing
/// but the publisher vouches for the address.
pub(super) const SOURCE_CALLBACK_TRAILER_V1_LEN: usize = 16 + 4 + 2 + 32 + 16;

/// Endorsement bytes appended to the v1 trailer: the buddy's Ed25519 identity
/// key, the expiry, and its signature over its own endpoint.
pub(super) const BUDDY_ENDORSEMENT_TRAILER_LEN: usize = 32 + 8 + 64;

/// Contact flag: the record's last two bytes are the publisher's advertised
/// QUIC port, which a relay dials to reach it.
///
/// A flag and a fixed position at the very end, rather than a length rule like
/// the callback trailer's: older decoders infer that trailer from the residual
/// length being at least its size and ignore anything past it, and two bytes
/// alone are below it, so they read these records exactly as before. The bit
/// is the high one so it cannot collide with the EPX source flags this byte
/// otherwise shares, and the decoder clears it from [`SourceContact::flags`].
const SOURCE_CONTACT_FLAG_QUIC_PORT: u8 = 0x80;
const SOURCE_QUIC_PORT_LEN: usize = 2;

/// Domain separator for the buddy endorsement signature.
///
/// Without one, a signature this scheme accepts could be harvested from
/// another Ember protocol that happens to sign a byte string with the same
/// shape under the same identity key.
const BUDDY_ENDORSE_DOMAIN: &[u8] = b"ember-buddy-endorse-v1";

/// The exact bytes a buddy signs to endorse itself as `publisher_id`'s buddy.
///
/// Covers the endpoint a searcher will dial (`ip`, `udp_port`, `noise_pub`),
/// the publisher the endorsement is issued to, and when it lapses. Binding the
/// publisher is what stops the endorsement being a bearer token any node could
/// lift out of someone else's record and reuse to name this buddy.
///
/// Shared by the signer (`EmberDht::build_buddy_endorse`) and the verifier
/// ([`SourceBuddy::endorsement_covers`]) so the two cannot drift.
pub fn buddy_endorsement_signing_bytes(
    ip: Ipv4Addr,
    udp_port: u16,
    noise_pub: &[u8; 32],
    publisher_id: &[u8; 16],
    expires_at: i64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(BUDDY_ENDORSE_DOMAIN.len() + 4 + 2 + 32 + 16 + 8);
    buf.extend_from_slice(BUDDY_ENDORSE_DOMAIN);
    buf.extend_from_slice(&ip.octets());
    buf.extend_from_slice(&udp_port.to_le_bytes());
    buf.extend_from_slice(noise_pub);
    buf.extend_from_slice(publisher_id);
    buf.extend_from_slice(&expires_at.to_le_bytes());
    buf
}

/// Whether a buddy would survive `decode_source_contact`.
///
/// The decoder discards a trailer whose buddy has port 0 or an unspecified IP
/// (and with it the `user_hash` and `callback_token` that share the trailer),
/// so writing one is a 174-byte round-trip loss: `decode(encode(sc)) != sc`,
/// and re-encoding the parsed contact would give 41 bytes where
/// `source_contact_encoded_len` promised 215. Both the encoder and the length
/// helper ask this question so all three agree on when the trailer exists.
///
/// The endorsement is deliberately not part of the question: an unendorsed or
/// forged buddy is one the decoder keeps and the dial gate then rejects, not a
/// trailer the encoder should silently drop.
///
/// Not reachable from the current publish path — `ember_named_source_buddy`
/// applies the stricter `SourceBuddy::is_routable` before naming anyone — but
/// this is the one helper whose entire job is predicting the encoder's output.
fn buddy_survives_decode(buddy: &SourceBuddy) -> bool {
    buddy.udp_port != 0 && !buddy.ip.is_unspecified()
}

/// The QUIC port the encoder will write. Port 0 is nobody's, so it is dropped
/// rather than round-tripped.
fn encoded_quic_port(sc: &SourceContact) -> Option<u16> {
    sc.quic_port.filter(|port| *port != 0)
}

fn source_contact_encoded_len(contact: Option<&SourceContact>) -> usize {
    let Some(sc) = contact else {
        return 0;
    };
    let trailer = if sc.buddy.as_ref().is_some_and(buddy_survives_decode) {
        SOURCE_CALLBACK_TRAILER_LEN
    } else {
        0
    };
    let quic = if encoded_quic_port(sc).is_some() { SOURCE_QUIC_PORT_LEN } else { 0 };
    SOURCE_CONTACT_WIRE_LEN + trailer + quic
}

fn encode_source_contact(data: &mut Vec<u8>, sc: &SourceContact) {
    let quic_port = encoded_quic_port(sc);
    let flags = if quic_port.is_some() {
        sc.flags | SOURCE_CONTACT_FLAG_QUIC_PORT
    } else {
        sc.flags & !SOURCE_CONTACT_FLAG_QUIC_PORT
    };
    data.extend_from_slice(&sc.ip.octets());
    data.write_u16::<LittleEndian>(sc.tcp_port).unwrap();
    data.write_u16::<LittleEndian>(sc.udp_port).unwrap();
    data.push(flags);
    data.extend_from_slice(&sc.noise_pub);
    if let Some(buddy) = sc.buddy.filter(buddy_survives_decode) {
        data.extend_from_slice(&sc.user_hash.unwrap_or([0u8; 16]));
        data.extend_from_slice(&buddy.ip.octets());
        data.write_u16::<LittleEndian>(buddy.udp_port).unwrap();
        data.extend_from_slice(&buddy.noise_pub);
        data.extend_from_slice(&sc.callback_token.unwrap_or([0u8; 16]));
        data.extend_from_slice(&buddy.ed25519_pub);
        data.write_i64::<LittleEndian>(buddy.endorsed_until).unwrap();
        data.extend_from_slice(&buddy.endorsement);
    }
    if let Some(port) = quic_port {
        data.write_u16::<LittleEndian>(port).unwrap();
    }
}

fn decode_source_contact(data: &[u8], off: usize) -> Option<SourceContact> {
    if data.len() < off + SOURCE_CONTACT_WIRE_LEN {
        return None;
    }
    let ip = Ipv4Addr::new(data[off], data[off + 1], data[off + 2], data[off + 3]);
    let tcp_port = u16::from_le_bytes([data[off + 4], data[off + 5]]);
    let udp_port = u16::from_le_bytes([data[off + 6], data[off + 7]]);
    let flags = data[off + 8];
    let mut noise_pub = [0u8; 32];
    noise_pub.copy_from_slice(&data[off + 9..off + 41]);
    let rest = off + SOURCE_CONTACT_WIRE_LEN;
    let (end, quic_port) = if flags & SOURCE_CONTACT_FLAG_QUIC_PORT != 0 {
        if data.len() < rest + SOURCE_QUIC_PORT_LEN {
            return None;
        }
        let at = data.len() - SOURCE_QUIC_PORT_LEN;
        let port = u16::from_le_bytes([data[at], data[at + 1]]);
        (at, (port != 0).then_some(port))
    } else {
        (data.len(), None)
    };
    let data = &data[..end];
    let mut contact = SourceContact {
        ip,
        tcp_port,
        udp_port,
        flags: flags & !SOURCE_CONTACT_FLAG_QUIC_PORT,
        noise_pub,
        user_hash: None,
        buddy: None,
        callback_token: None,
        quic_port,
    };
    // Trailer presence is still inferred from residual length, and the
    // endorsement sits last, so a record published before it existed reads
    // back as an unendorsed buddy rather than as no buddy at all.
    if data.len() >= rest + SOURCE_CALLBACK_TRAILER_V1_LEN {
        let mut user_hash = [0u8; 16];
        user_hash.copy_from_slice(&data[rest..rest + 16]);
        let b = rest + 16;
        let buddy_ip = Ipv4Addr::new(data[b], data[b + 1], data[b + 2], data[b + 3]);
        let buddy_udp = u16::from_le_bytes([data[b + 4], data[b + 5]]);
        let mut buddy_noise = [0u8; 32];
        buddy_noise.copy_from_slice(&data[b + 6..b + 38]);
        let mut token = [0u8; 16];
        token.copy_from_slice(&data[b + 38..b + 54]);
        let mut ed25519_pub = [0u8; 32];
        let mut endorsed_until = 0i64;
        let mut endorsement = [0u8; 64];
        if data.len() >= rest + SOURCE_CALLBACK_TRAILER_LEN {
            let e = b + 54;
            ed25519_pub.copy_from_slice(&data[e..e + 32]);
            endorsed_until = i64::from_le_bytes(data[e + 32..e + 40].try_into().ok()?);
            endorsement.copy_from_slice(&data[e + 40..e + 104]);
        }
        if buddy_udp != 0 && !buddy_ip.is_unspecified() {
            contact.user_hash = (user_hash != [0u8; 16]).then_some(user_hash);
            contact.buddy = Some(SourceBuddy {
                ip: buddy_ip,
                udp_port: buddy_udp,
                noise_pub: buddy_noise,
                ed25519_pub,
                endorsed_until,
                endorsement,
            });
            contact.callback_token = (token != [0u8; 16]).then_some(token);
        }
    }
    Some(contact)
}

/// The salts an owned-rooms list carries: `version(1) || count(1) || salt*`,
/// exactly for this version, and as the prefix of a later one, whose salts are
/// read and whose additions are left alone.
fn decode_owned_rooms_extra(extra: &[u8]) -> Option<Vec<channel::OwnedRoomSalt>> {
    if extra.len() < 2 || extra[0] == 0 {
        return None;
    }
    let count = extra[1] as usize;
    let salts_end = 2 + count * 16;
    // A later version may carry more than this one does; the record budget
    // still bounds it.
    let shaped = if extra[0] == OWNED_ROOMS_VERSION {
        count <= OWNED_ROOMS_MAX && extra.len() == salts_end
    } else {
        extra.len() >= salts_end
    };
    if !shaped {
        return None;
    }
    Some(
        extra[2..salts_end].as_chunks::<16>().0.to_vec(),
    )
}

/// A settings record's `extra`: `version(1) || (tag(1) || len(2) || value)*`,
/// tags ascending and each at most once, with no fields at all when every
/// setting is off.
///
/// Tagged rather than appended like [`ModerationTail`], whose every new field
/// cost older members the whole snapshot because they refuse bytes they cannot
/// place. A writer leaves out what is off and a reader skips a tag it does not
/// know by its length, so neither ever has to.
///
/// `None` for a commitment list [`decode_key_commitments`] would refuse, which
/// every storer would refuse too.
pub fn encode_settings_extra(key_commitments: &[(i64, [u8; 32])], admission: u8) -> Option<Vec<u8>> {
    let mut extra = vec![SETTINGS_VERSION];
    if !key_commitments.is_empty() {
        let value = encode_key_commitments(key_commitments)?;
        extra.push(SETTINGS_TAG_KEY_COMMITMENTS);
        extra.extend_from_slice(&(value.len() as u16).to_le_bytes());
        extra.extend_from_slice(&value);
    }
    if admission != 0 {
        extra.push(SETTINGS_TAG_ADMISSION);
        extra.extend_from_slice(&1u16.to_le_bytes());
        extra.push(admission);
    }
    Some(extra)
}

/// Tag 1's value; `None` for a list [`decode_key_commitments`] would refuse.
pub fn encode_key_commitments(key_commitments: &[(i64, [u8; 32])]) -> Option<Vec<u8>> {
    let mut value = Vec::with_capacity(1 + key_commitments.len() * KEY_COMMITMENT_ENTRY_LEN);
    value.push(u8::try_from(key_commitments.len()).ok()?);
    for (epoch, commitment) in key_commitments {
        value.extend_from_slice(&epoch.to_le_bytes());
        value.extend_from_slice(commitment);
    }
    decode_key_commitments(&value)?;
    Some(value)
}

/// Tag 1's value, which must hold at most [`SETTINGS_KEY_COMMITMENTS_MAX`]
/// entries, exactly, with epochs of at least 1 strictly decreasing.
///
/// The order is checked rather than assumed: a list naming one epoch twice
/// would let a reader match an invite against whichever entry it met first.
/// Epoch 0 is the secret the room was created with, which no rotation
/// produced and an invite cannot be checked against (see
/// [`channel::ChannelInvite::key_epoch`]).
pub fn decode_key_commitments(value: &[u8]) -> Option<Vec<(i64, [u8; 32])>> {
    let (&count, entries) = value.split_first()?;
    let count = count as usize;
    if count > SETTINGS_KEY_COMMITMENTS_MAX || entries.len() != count * KEY_COMMITMENT_ENTRY_LEN {
        return None;
    }
    let mut out: Vec<(i64, [u8; 32])> = Vec::with_capacity(count);
    for entry in entries.as_chunks::<KEY_COMMITMENT_ENTRY_LEN>().0 {
        let epoch = i64::from_le_bytes(entry[..8].try_into().ok()?);
        if epoch < 1 || out.last().is_some_and(|(newer, _)| epoch >= *newer) {
            return None;
        }
        out.push((epoch, entry[8..].try_into().ok()?));
    }
    Some(out)
}

/// The `(tag, value)` fields of a settings `extra`, or `None` unless they fill
/// it exactly, in ascending order without repeats, behind a version that is
/// not 0. Any later version is framed the same way, so it is read the same way.
///
/// A tag this build knows is held to its value's shape in every version: a tag
/// keeps its meaning once assigned, and a later build that needs another shape
/// takes another tag. One it does not know is returned for the caller to skip.
fn settings_fields(extra: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let fields = channel::tagged_fields(extra)?;
    for (tag, value) in &fields {
        if *tag == SETTINGS_TAG_KEY_COMMITMENTS {
            decode_key_commitments(value)?;
        }
        if *tag == SETTINGS_TAG_ADMISSION && value.len() != 1 {
            return None;
        }
    }
    Some(fields)
}

/// Fixed-size prefix every record body carries before its file name:
/// `record_type(1) + keyword_hash(16) + file_hash(16) + ember_file_hash(32)
/// + file_size(8) + publisher_key(32) + timestamp(8) + name_len(2)`.
///
/// Shared so the readers in this module and in [`super::store`] cannot drift
/// apart on where the name — and therefore the contact block — begins.
pub(super) const RECORD_HEADER_LEN: usize = 1 + 16 + 16 + 32 + 8 + 32 + 8 + 2;

/// The raw file name bytes in record body `data`; `None` for a body too short
/// to carry the name its header declares.
pub(super) fn name_bytes_from_record_data(data: &[u8]) -> Option<&[u8]> {
    let len_bytes = data.get(RECORD_HEADER_LEN - 2..RECORD_HEADER_LEN)?;
    let name_len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
    data.get(RECORD_HEADER_LEN..RECORD_HEADER_LEN + name_len)
}

/// The buddy address a source record body's signed trailer names; `None` for
/// any other record type, a malformed contact block, or a contact without one.
pub(super) fn source_buddy_ip_from_record_data(data: &[u8]) -> Option<Ipv4Addr> {
    if data.first() != Some(&RECORD_TYPE_SOURCE) {
        return None;
    }
    let name_len = name_bytes_from_record_data(data)?.len();
    decode_source_contact(data, RECORD_HEADER_LEN + name_len)?.buddy.map(|buddy| buddy.ip)
}

/// Whether a record body `data_len` bytes long may carry a name the publisher
/// shortened to fit [`messages::MAX_STORE_RECORD_BYTES`]. The clamp backs off
/// to a UTF-8 boundary and then to the end of a word, so a clamped body can end
/// up to [`WORD_BACKOFF_BYTES`] and three bytes short.
pub fn record_name_may_be_clamped(data_len: usize) -> bool {
    data_len + 3 + WORD_BACKOFF_BYTES >= messages::MAX_STORE_RECORD_BYTES
}

/// The file name a keyword record carrying `media` signs for `file_name`:
/// shortened, where it has to be, to fit the record budget. Keywords are
/// derived from this rather than from the full name, so every key a record is
/// filed under is one a word of its signed name hashes to.
pub fn keyword_record_signed_name<'a>(
    file_name: &'a str,
    media: Option<&crate::types::MediaMetadata>,
) -> std::borrow::Cow<'a, str> {
    clamp_name_to_record_budget(file_name, encode_media_trailer(media).len())
}

/// Version byte leading a keyword record's optional media block.
const MEDIA_TRAILER_VERSION: u8 = 0x01;

const MEDIA_TAG_DURATION: u8 = 0x01;
const MEDIA_TAG_BITRATE: u8 = 0x02;
const MEDIA_TAG_CODEC: u8 = 0x03;
const MEDIA_TAG_ARTIST: u8 = 0x04;
const MEDIA_TAG_ALBUM: u8 = 0x05;
const MEDIA_TAG_TITLE: u8 = 0x06;

/// Caps on the publisher-supplied strings a media block may carry.
///
/// These land in a results table and in its sort keys, so they are held to the
/// same kind of bound the eD2K tag path applies rather than to whatever a
/// publisher felt like sending. They also come out of the file name's budget (see
/// [`SignedRecord::build`]), so generosity here is paid for in truncated names.
const MEDIA_MAX_CODEC_BYTES: usize = 16;
const MEDIA_MAX_TEXT_BYTES: usize = 64;

/// Encode a keyword record's media block, or nothing when there is nothing worth
/// sending. Shape: `version(1)` then `tag(1) len(1) value` triples.
fn encode_media_trailer(media: Option<&crate::types::MediaMetadata>) -> Vec<u8> {
    let Some(media) = media.filter(|m| !m.is_empty()) else {
        return Vec::new();
    };
    let mut out = vec![MEDIA_TRAILER_VERSION];
    let mut push = |tag: u8, value: &[u8]| {
        if let Ok(len) = u8::try_from(value.len()) {
            out.push(tag);
            out.push(len);
            out.extend_from_slice(value);
        }
    };
    if let Some(duration) = media.duration {
        push(MEDIA_TAG_DURATION, &duration.to_le_bytes());
    }
    if let Some(bitrate) = media.bitrate {
        push(MEDIA_TAG_BITRATE, &bitrate.to_le_bytes());
    }
    for (tag, text, cap) in [
        (MEDIA_TAG_CODEC, &media.codec, MEDIA_MAX_CODEC_BYTES),
        (MEDIA_TAG_ARTIST, &media.artist, MEDIA_MAX_TEXT_BYTES),
        (MEDIA_TAG_ALBUM, &media.album, MEDIA_MAX_TEXT_BYTES),
        (MEDIA_TAG_TITLE, &media.title, MEDIA_MAX_TEXT_BYTES),
    ] {
        if let Some(text) = text.as_deref().filter(|t| !t.is_empty()) {
            push(tag, truncate_utf8(text, cap).as_bytes());
        }
    }
    // Version byte alone means every field was empty or unencodable.
    if out.len() == 1 {
        return Vec::new();
    }
    out
}

/// Read the media block trailing a keyword record's name, if there is one.
///
/// Lenient throughout: this is publisher-supplied display text, and a record
/// whose block is malformed is still a perfectly good search hit. Anything
/// unrecognised, truncated or over-long is dropped and the rest is kept.
///
/// Only ever called for `RECORD_TYPE_KEYWORD`, because on the other record types
/// these bytes are the source contact block or the channel trailer.
fn decode_media_trailer(data: &[u8]) -> Option<crate::types::MediaMetadata> {
    if *data.first()? != MEDIA_TRAILER_VERSION {
        return None;
    }
    let mut media = crate::types::MediaMetadata::default();
    let tlv = &data[1..];
    let mut i = 0usize;
    while i + 2 <= tlv.len() {
        let tag = tlv[i];
        let len = tlv[i + 1] as usize;
        let Some(value) = tlv.get(i + 2..i + 2 + len) else {
            break;
        };
        let text = |cap: usize| -> Option<String> {
            if value.len() > cap {
                return None;
            }
            // Real UTF-8 rather than lossy: a mangled tag is better dropped than
            // shown with replacement characters in a table.
            std::str::from_utf8(value)
                .ok()
                .filter(|t| !t.is_empty())
                .map(str::to_string)
        };
        match tag {
            MEDIA_TAG_DURATION => {
                if let Ok(bytes) = <[u8; 4]>::try_from(value) {
                    media.duration = Some(u32::from_le_bytes(bytes));
                }
            }
            MEDIA_TAG_BITRATE => {
                if let Ok(bytes) = <[u8; 4]>::try_from(value) {
                    media.bitrate = Some(u32::from_le_bytes(bytes));
                }
            }
            MEDIA_TAG_CODEC => media.codec = text(MEDIA_MAX_CODEC_BYTES),
            MEDIA_TAG_ARTIST => media.artist = text(MEDIA_MAX_TEXT_BYTES),
            MEDIA_TAG_ALBUM => media.album = text(MEDIA_MAX_TEXT_BYTES),
            MEDIA_TAG_TITLE => media.title = text(MEDIA_MAX_TEXT_BYTES),
            _ => {}
        }
        i += 2 + len;
    }
    media.into_option()
}

/// Whether a packed record body satisfies a searcher's `FIND_VALUE`
/// constraints, read at fixed offsets without parsing or verifying the record.
///
/// Cheap on purpose: this runs once per candidate record per inbound
/// `FIND_VALUE`, on the task that also drives eD2K and KAD, and a hot key can
/// hold a thousand of them. Size is a fixed offset; the type is inferred from the
/// name's extension by this build's own list. A searcher on another build may
/// know more extensions, and then a type filter misses those files here.
///
/// Unverified bytes decide only what we *decline* to send. A forged body can
/// therefore keep itself out of an answer, which costs it nothing it could not
/// achieve by staying silent.
pub(super) fn record_matches_constraints(
    data: &[u8],
    constraints: &super::messages::ValueConstraints,
) -> bool {
    if constraints.min_size.is_none()
        && constraints.max_size.is_none()
        && constraints.file_type.is_none()
        && constraints.file_extension.is_none()
    {
        return true;
    }
    if data.len() < RECORD_HEADER_LEN {
        return false;
    }
    let Ok(size_bytes) = <[u8; 8]>::try_from(&data[65..73]) else {
        return false;
    };
    let file_size = u64::from_le_bytes(size_bytes);
    if constraints.min_size.is_some_and(|min| file_size < min) {
        return false;
    }
    // Zero is "no limit" on every search path this overlay borrows from, so a
    // sender that forwards it unfiltered is asking for everything, not nothing.
    if constraints
        .max_size
        .is_some_and(|max| max > 0 && file_size > max)
    {
        return false;
    }
    if constraints.file_type.is_some() || constraints.file_extension.is_some() {
        let Some(name) = name_bytes_from_record_data(data) else {
            return false;
        };
        // Lossy is right here and not in `parse_unverified`: this only decides
        // whether to serve the record, and a name with a broken byte in it still
        // has a usable extension.
        let name = String::from_utf8_lossy(name);
        let extension = name.rsplit_once('.').map(|(_, e)| e).unwrap_or_default();
        if let Some(want) = &constraints.file_type {
            if crate::search::index::infer_file_type(extension) != *want {
                return false;
            }
        }
        if let Some(want) = &constraints.file_extension {
            // The decoder already lowercased and de-dotted the constraint; this
            // side has to match that, and the name's extension is whatever the
            // publisher typed.
            if !extension.eq_ignore_ascii_case(want) {
                return false;
            }
        }
    }
    true
}

/// The file hash a packed record body is about, read at its fixed offset.
/// `None` when the body is too short to hold one.
///
/// A caller holding a whole blob should prefer [`SignedRecord::from_value_blob`],
/// which verifies as it parses. This exists for the paths that need nothing but
/// the hash and cannot afford a parse to get it: the searcher's result budget,
/// the store's replacement scan, and the peer-side keyword intersection, each of
/// which reads it once per record on a key that may hold a thousand.
pub(crate) fn file_hash_from_record_data(data: &[u8]) -> Option<[u8; 16]> {
    if data.len() < 33 {
        return None;
    }
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&data[17..33]);
    Some(hash)
}

/// The Ember BLAKE3 a packed record body names, read at its fixed offset — all
/// zero when it names none. `None` when the body is too short to hold one.
///
/// Unverified, like [`file_hash_from_record_data`], and for the same callers:
/// ones that bucket records by what they claim and parse nothing else.
pub(super) fn ember_digest_from_record_data(data: &[u8]) -> Option<[u8; 32]> {
    data.get(33..65)?.try_into().ok()
}

/// DHT key under which a file's source records live: `BLAKE3(file_hash)[..16]`.
///
/// Publish (`SignedRecord::source`) and find (the download source-lookup
/// driver) MUST agree on this derivation, so it lives in one place.
pub fn source_key(file_hash: &[u8; 16]) -> [u8; 16] {
    let hash = blake3::hash(file_hash);
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash.as_bytes()[..16]);
    key
}

/// HighID buddy a firewalled publisher names so a searcher can send
/// `CALLBACK_REQ` instead of dialling the unverified source address.
///
/// Every field except `ip`/`udp_port`/`noise_pub` exists to answer one
/// question: did the node at this endpoint actually agree to be named here?
/// `SOURCE_FLAG_FIREWALLED` exempts a source record from the storer's
/// anti-reflection sender-IP bind, so without an answer a publisher could name
/// any victim and have every reachable searcher open an unsolicited Noise
/// handshake to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceBuddy {
    pub ip: Ipv4Addr,
    pub udp_port: u16,
    pub noise_pub: [u8; 32],
    /// The buddy's Ed25519 identity key. Its `BLAKE3` prefix is the buddy's
    /// DHT node ID (see [`Self::node_id`]), and it is the key
    /// [`Self::endorsement`] verifies under.
    ///
    /// Zero on a record published before the trailer carried an endorsement.
    /// Those are never dialled: see [`Self::has_identity`].
    pub ed25519_pub: [u8; 32],
    /// Unix seconds after which the endorsement is stale.
    pub endorsed_until: i64,
    /// The buddy's own signature over its own endpoint, bound to the
    /// publishing node. Forging one needs the buddy's private key, which is
    /// what makes naming a third party impossible rather than merely
    /// implausible.
    pub endorsement: [u8; 64],
}

impl SourceBuddy {
    /// Whether this buddy is a plausible UDP destination for `CALLBACK_REQ`.
    /// Special-use / unspecified IPv4 and port 0 never are.
    pub fn is_routable(&self) -> bool {
        self.udp_port != 0
            && !self.ip.is_unspecified()
            && !crate::security::is_special_use_v4(self.ip)
    }

    /// Whether the trailer carried an identity key at all — i.e. whether there
    /// is an endorsement to check. False for a record published before the
    /// endorsement existed, which parks rather than dialling.
    pub fn has_identity(&self) -> bool {
        self.ed25519_pub != [0u8; 32]
    }

    /// The buddy's DHT node ID, derived from its identity key exactly as
    /// every other Ember subsystem derives one. `None` if the key is absent or
    /// not a valid curve point.
    pub fn node_id(&self) -> Option<[u8; 16]> {
        if !self.has_identity() {
            return None;
        }
        crypto::node_id_from_ed25519_bytes(&self.ed25519_pub)
    }

    /// Whether the endorsement in this trailer is a well-formed, live signature
    /// over this endpoint, bound to this publisher.
    ///
    /// **This is only half the check, and it is the weaker half.** The signature
    /// verifies under [`Self::ed25519_pub`], which the publisher also supplies,
    /// so all it establishes is that whoever wrote the trailer holds the private
    /// key for the key *in* the trailer. A publisher can generate a throwaway
    /// keypair and sign any endpoint with it, including a third party's — the
    /// endorsement would verify here and the endpoint would still be a
    /// reflection target. What it does buy: the endorsement cannot be lifted
    /// from another publisher's record (`publisher_id` is signed), cannot be
    /// moved to a different endpoint after signing, and cannot outlive
    /// `endorsed_until`.
    ///
    /// The binding to a real identity comes from
    /// `EmberDht::buddy_endpoint_corroborated`, and
    /// [`DiscoveredSource::takes_callback`] requires both. On the publisher side
    /// the binding instead comes from the authenticated frame sender — see
    /// `EmberDht::absorb_buddy_endorsement`, which refuses an endorsement whose
    /// key does not derive to the node ID the frame was attributed to.
    pub fn endorsement_covers(&self, publisher_id: &[u8; 16], now: i64) -> bool {
        if !self.is_routable() || !self.has_identity() {
            return false;
        }
        if self.endorsed_until <= now {
            return false;
        }
        let Some(key) = crypto::verifying_key_from_bytes(&self.ed25519_pub) else {
            return false;
        };
        let signed = buddy_endorsement_signing_bytes(
            self.ip,
            self.udp_port,
            &self.noise_pub,
            publisher_id,
            self.endorsed_until,
        );
        crypto::verify(&key, &signed, &self.endorsement)
    }
}

/// The publisher's self-reported reachable contact, carried inside a
/// signed `RECORD_TYPE_SOURCE` record (and therefore covered by the
/// publisher's signature). A downloader uses `ip` + `tcp_port` to dial the
/// source over the existing eD2K client-to-client path; `noise_pub` is
/// stashed for future native (Noise) dialing. Firewalled records also
/// carry [`Self::buddy`] so the searcher can ask that HighID to bounce a
/// connect-back rather than dialling the unverified address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceContact {
    pub ip: Ipv4Addr,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub flags: u8,
    pub noise_pub: [u8; 32],
    /// Publisher's eD2K user hash, present with [`Self::buddy`] so a
    /// connect-back Hello can match the pending callback the way KAD
    /// matches `TAG_BUDDYHASH` sources by user hash rather than NAT IP.
    pub user_hash: Option<[u8; 16]>,
    /// HighID buddy named in the trailer. Publish `PROXY_STORE`s only this
    /// contact; consume `CALLBACK_REQ`s it.
    pub buddy: Option<SourceBuddy>,
    /// Publisher-derived token the searcher copies into `CALLBACK_REQ` and
    /// the buddy copies into `CALLBACK`. Bind connect-back to a file we
    /// actually asked this buddy to proxy.
    pub callback_token: Option<[u8; 16]>,
    /// The publisher's advertised QUIC port, on firewalled records. A relay
    /// dials this to reach the publisher; it is often not `tcp_port`.
    pub quic_port: Option<u16>,
}

impl Default for SourceContact {
    fn default() -> Self {
        Self {
            ip: Ipv4Addr::UNSPECIFIED,
            tcp_port: 0,
            udp_port: 0,
            flags: 0,
            noise_pub: [0u8; 32],
            user_hash: None,
            buddy: None,
            callback_token: None,
            quic_port: None,
        }
    }
}

/// A source record a `FIND_VALUE` returned, after signature verification.
///
/// Distinct from [`SourceContact`] so the consume path can keep the
/// publisher's Ember node ID (derived from the signed Ed25519 key) next
/// to the buddy fields without stuffing it into the on-wire contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveredSource {
    pub ip: Ipv4Addr,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub flags: u8,
    pub user_hash: Option<[u8; 16]>,
    pub buddy: Option<SourceBuddy>,
    /// Token from the signed trailer; `CALLBACK_REQ` must carry it.
    pub callback_token: Option<[u8; 16]>,
    /// `BLAKE3(publisher Ed25519)[..16]` — the identity `CALLBACK_REQ`
    /// names so the buddy can look up who it proxied for.
    pub publisher_id: [u8; 16],
    /// See [`SourceContact::quic_port`].
    pub quic_port: Option<u16>,
}

impl DiscoveredSource {
    /// Whether a reachable searcher should `CALLBACK_REQ` this source instead
    /// of parking it. A firewalled searcher, a HighID record, a missing
    /// publisher id, an unusable buddy, or a buddy that did not endorse the
    /// endpoint for *this* publisher all return false — the caller then falls
    /// back to the firewalled EPX park path rather than dropping the source or
    /// TCP-dialling the unverified NAT address.
    ///
    /// `buddy_endpoint_corroborated` **must** come from
    /// `EmberDht::buddy_endpoint_corroborated`, which asks whether a node we
    /// have actually heard from holds the trailer's address and keys. It is a
    /// required argument rather than something this function derives because
    /// `DiscoveredSource` has no routing table — but it is not optional
    /// *information*: [`SourceBuddy::endorsement_covers`] verifies the
    /// endorsement under a key the publisher itself supplies, so on its own it
    /// binds the endpoint to nobody. Sending on a `true` that nobody asked the
    /// engine for re-opens a third-party reflection primitive. The one caller
    /// that passes a bare `true` sends nothing: it asks whether a buddy we have
    /// not met is all that is missing, and so worth looking up.
    pub fn takes_callback(
        &self,
        searcher_tcp_firewalled: bool,
        buddy_endpoint_corroborated: bool,
        now: i64,
    ) -> bool {
        if searcher_tcp_firewalled {
            return false;
        }
        if !buddy_endpoint_corroborated {
            return false;
        }
        if self.flags & crate::network::ember::SOURCE_FLAG_FIREWALLED == 0 {
            return false;
        }
        if self.publisher_id == [0u8; 16] {
            return false;
        }
        let Some(token) = self.callback_token else {
            return false;
        };
        if token == [0u8; 16] {
            return false;
        }
        self.buddy
            .is_some_and(|b| b.endorsement_covers(&self.publisher_id, now))
    }
}

/// Channel-specific trailer parsed from a `RECORD_TYPE_CHANNEL` body.
///
/// `kind`/`flags` are also packed into `file_size` so the store can pick a
/// TTL without walking the variable-length name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelRecordMeta {
    pub kind: u8,
    pub flags: u8,
    pub extra: Vec<u8>,
}

impl ChannelRecordMeta {
    pub fn is_private(&self) -> bool {
        self.flags & CHANNEL_FLAG_PRIVATE != 0
    }

    pub fn is_departed(&self) -> bool {
        self.flags & CHANNEL_FLAG_DEPARTED != 0
    }
}

/// A member announced under a channel presence key. No address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelPresenceMember {
    pub publisher_key: [u8; 32],
    pub nickname: String,
    /// When they were here, on our clock once the walk has clamped it.
    pub timestamp: i64,
    /// Their own stamp on it, as signed: to be compared with others of theirs.
    pub signed_at: i64,
    pub noise_pub: [u8; 32],
    /// True when this is a leave tombstone (`CHANNEL_FLAG_DEPARTED`).
    pub departed: bool,
    /// The language the member says they speak, from [`CHANNEL_LANGUAGES`].
    /// `None` when they chose none, or published from a build without it.
    pub language: Option<&'static str>,
    /// A second language they speak; see [`ChannelLanguages`]. `None` beside
    /// a `None` first, and never the same as it.
    pub language2: Option<&'static str>,
}

/// Newest-wins across presence records for one publisher.
///
/// Current and previous epoch are two FIND_VALUE walks; without merging
/// first, a prev-epoch live announce ingested after a current-epoch
/// tombstone re-inserts a departed member, and a prev-epoch tombstone
/// deletes a rejoiner. Equal timestamps prefer the tombstone so a
/// same-second leave cannot be revived by parse order. By the stamps they
/// signed: two from a fast clock are both clamped to now.
pub fn keep_latest_presence_member(
    latest: &mut HashMap<[u8; 32], ChannelPresenceMember>,
    member: ChannelPresenceMember,
) {
    match latest.get(&member.publisher_key) {
        Some(prev) if prev.signed_at > member.signed_at => {}
        Some(prev) if prev.signed_at == member.signed_at && prev.departed && !member.departed => {}
        _ => {
            latest.insert(member.publisher_key, member);
        }
    }
}

/// Owner-signed topic, welcome, ban list, and delegated moderators. No addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelModeration {
    pub topic: String,
    pub welcome: String,
    pub banned_pubkeys: Vec<[u8; 32]>,
    pub moderator_pubkeys: Vec<[u8; 32]>,
    /// Owner-signed facts appended after the original three fields. Each is
    /// `None` for a record published before it existed — unknown, not a
    /// definite negative.
    pub tail: ModerationTail,
    pub timestamp: i64,
    pub publisher_key: [u8; 32],
    /// Breaks ties between two snapshots stamped the same second. See
    /// [`moderation_supersedes`].
    pub signature: [u8; 64],
    /// The room is private, as its owner signed it.
    pub private: bool,
}

/// Whether a snapshot stamped `(timestamp, signature)` replaces the one held
/// at `(held_timestamp, held_signature)`.
///
/// Newer wins. Two different snapshots in one second — which an owner on a
/// build before stamps were made strictly increasing can still produce — are
/// ordered by signature, so every member and storer settles on the same one
/// rather than on whichever reached it last. The same snapshot again is not a
/// replacement but is harmless to apply, and a held one whose signature was
/// never recorded is treated as the old rule treated every tie.
pub fn moderation_supersedes(
    timestamp: i64,
    signature: &[u8; 64],
    held_timestamp: i64,
    held_signature: Option<&[u8; 64]>,
) -> bool {
    match timestamp.cmp(&held_timestamp) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => held_signature.is_none_or(|held| signature >= held),
    }
}

/// What an owner-signed settings record says, in the fields this build reads.
///
/// Ordered against the copy already held by [`moderation_supersedes`], like
/// the snapshot, and on its own: neither record says anything about the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelSettings {
    /// `(epoch, commitment)` for each epoch the owner keeps, newest first.
    /// Empty when the record carries no tag 1.
    pub key_commitments: Vec<(i64, [u8; 32])>,
    /// Tag 2's byte as the owner wrote it, 0 when the record carries none.
    /// Read through [`channel::RosterAdmission::from_setting`].
    pub admission: u8,
    pub timestamp: i64,
    pub publisher_key: [u8; 32],
    pub signature: [u8; 64],
}

/// A key-epoch record as a reader sees it, in either form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelKeyEpochRecord {
    /// The member's key (v1) or blinded member id (v2).
    pub slot: [u8; 32],
    pub epoch: i64,
    pub envelope: Vec<u8>,
    /// Flagged [`CHANNEL_FLAG_BLINDED`].
    pub blinded: bool,
    pub timestamp: i64,
}

/// Owner-signed successor mapping. `file_hash` is the **old** channel_id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelHandoff {
    pub version: u64,
    pub successor_pubkey: [u8; 32],
    pub successor_channel_id: [u8; 16],
    pub flags: u8,
    pub timestamp: i64,
    pub publisher_key: [u8; 32],
}

pub fn pack_channel_file_size(kind: u8, flags: u8) -> u64 {
    u64::from(kind) | (u64::from(flags) << 8)
}

/// Languages an owner can mark as a room's default, as language codes.
///
/// A code's wire id is its position plus one, which is why this list is
/// append-only: reordering or removing an entry would relabel every room that
/// already carries a later one. Zero means no default language. A byte this
/// build has no entry for comes from a later build's longer list and reads as
/// no language. Mirrored by `CHANNEL_LANGUAGES` in
/// `src/lib/channelLanguages.ts`, which owns names and flags.
pub const CHANNEL_LANGUAGES: &[&str] = &[
    "en", "es", "fr", "de", "pt", "it", "ru", "zh", "ja", "ko", "ar", "hi", "tr", "pl", "nl", "sv",
    "uk", "vi", "id", "th", "fa", "he", "el", "cs", "ro", "hu", "da", "fi", "no", "bn", "ms",
    "fil", "bg", "hr", "sr", "sk", "ca",
];
const _: () = assert!(CHANNEL_LANGUAGES.len() < u8::MAX as usize);

/// The registry entry for `code`, or `None` if rooms cannot carry it.
pub fn channel_language(code: &str) -> Option<&'static str> {
    CHANNEL_LANGUAGES.iter().copied().find(|c| *c == code)
}

fn channel_language_wire_id(code: &str) -> u8 {
    CHANNEL_LANGUAGES
        .iter()
        .position(|c| *c == code)
        .map_or(0, |i| (i + 1) as u8)
}

fn channel_language_from_wire_id(id: u8) -> Option<&'static str> {
    usize::from(id)
        .checked_sub(1)
        .and_then(|i| CHANNEL_LANGUAGES.get(i).copied())
}

/// The language a channel record's `file_size` carries in its third byte.
///
/// That byte, like the five above it, was always written as zero and never
/// read: every build masks `file_size` down to the kind and flag bytes, and
/// the size filter that reads the whole value only runs for file searches. So
/// an index or moderation record, or a public room's presence record, can
/// carry a language without a byte of its trailer, and every storer that
/// accepted the record before still does. The signature covers it like the
/// rest of the header. A private room's presence keeps its member's language
/// inside the seal instead, where a storer cannot read it.
pub fn channel_language_from_file_size(file_size: u64) -> Option<&'static str> {
    channel_language_from_wire_id(((file_size >> 16) & 0xff) as u8)
}

/// A presence record's second language: the fourth byte of `file_size`, which
/// every build before it wrote as zero and none reads, so they go on showing
/// the first alone. Only a public room's presence carries one there.
pub fn channel_second_language_from_file_size(file_size: u64) -> Option<&'static str> {
    channel_language_from_wire_id(((file_size >> 24) & 0xff) as u8)
}

fn pack_channel_file_size_with_language(kind: u8, flags: u8, language: Option<&str>) -> u64 {
    pack_channel_file_size(kind, flags)
        | (u64::from(language.map_or(0, channel_language_wire_id)) << 16)
}

fn pack_channel_file_size_with_languages(kind: u8, flags: u8, languages: ChannelLanguages) -> u64 {
    let (first, second) = languages.wire_ids();
    pack_channel_file_size(kind, flags) | (u64::from(first) << 16) | (u64::from(second) << 24)
}

/// The languages a member's presence says they speak: the one to write to
/// them in first, and a second they also read. A second is kept only beside
/// a first and never repeats it, whatever a record or a setting held.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChannelLanguages {
    pub primary: Option<&'static str>,
    pub secondary: Option<&'static str>,
}

impl ChannelLanguages {
    pub fn new(primary: Option<&'static str>, secondary: Option<&'static str>) -> Self {
        let secondary = secondary.filter(|second| primary.is_some_and(|first| first != *second));
        Self { primary, secondary }
    }

    fn wire_ids(self) -> (u8, u8) {
        (
            self.primary.map_or(0, channel_language_wire_id),
            self.secondary.map_or(0, channel_language_wire_id),
        )
    }

    fn from_wire_ids(primary: u8, secondary: u8) -> Self {
        Self::new(channel_language_from_wire_id(primary), channel_language_from_wire_id(secondary))
    }
}

pub fn channel_kind_from_data(data: &[u8]) -> Option<u8> {
    // `file_size` sits at offset 65 in the fixed header and is little-endian,
    // so the low byte — the kind — is `data[65]`.
    if data.first() == Some(&RECORD_TYPE_CHANNEL) {
        data.get(65).copied()
    } else {
        None
    }
}

/// Second byte of packed `file_size` (kind at `[65]`, flags at `[66]`).
pub fn channel_flags_from_data(data: &[u8]) -> Option<u8> {
    if data.first() == Some(&RECORD_TYPE_CHANNEL) {
        data.get(66).copied()
    } else {
        None
    }
}

/// A signed record ready for DHT storage.
#[derive(Debug, Clone)]
pub struct SignedRecord {
    pub record_type: u8,
    pub keyword_hash: [u8; 16],
    pub file_hash: [u8; 16],
    pub ember_file_hash: [u8; 32],
    pub file_size: u64,
    pub file_name: String,
    pub publisher_key: [u8; 32],
    pub timestamp: i64,
    /// Serialized record data (everything above, packed).
    pub data: Vec<u8>,
    /// Ed25519 signature over `data`.
    pub signature: [u8; 64],
    /// Present only for `RECORD_TYPE_SOURCE`: the publisher's reachable
    /// contact, appended to `data` after the file name and thus signed.
    pub source_contact: Option<SourceContact>,
    /// Present only for `RECORD_TYPE_CHANNEL`.
    pub channel: Option<ChannelRecordMeta>,
    /// Present only for `RECORD_TYPE_KEYWORD`, and only when the publisher had
    /// media metadata to send. Display-only: length, bitrate, codec and tags,
    /// so a search hit can fill the columns a server result fills.
    pub media: Option<crate::types::MediaMetadata>,
}

impl SignedRecord {
    /// Create a keyword record: associates a keyword hash with file metadata.
    ///
    /// Reached only through `build_keyword_record` and the tests, so it is
    /// gated with them — production publishes carry media metadata and go
    /// through `keyword_with_media`.
    #[cfg(any(test, debug_assertions))]
    pub fn keyword(
        keyword: &str,
        file_hash: [u8; 16],
        ember_file_hash: [u8; 32],
        file_size: u64,
        file_name: &str,
        signing_key: &SigningKey,
    ) -> Self {
        Self::keyword_with_media(
            keyword,
            file_hash,
            ember_file_hash,
            file_size,
            file_name,
            None,
            signing_key,
        )
    }

    /// The same, carrying the media metadata the publisher holds for the file.
    ///
    /// Separate constructor rather than another argument on [`Self::keyword`]
    /// because almost every caller — the tests, the dev command — has no media to
    /// offer, and threading a `None` through all of them buys nothing.
    #[allow(clippy::too_many_arguments)]
    pub fn keyword_with_media(
        keyword: &str,
        file_hash: [u8; 16],
        ember_file_hash: [u8; 32],
        file_size: u64,
        file_name: &str,
        media: Option<&crate::types::MediaMetadata>,
        signing_key: &SigningKey,
    ) -> Self {
        let kw_hash = keyword_hash(keyword);
        Self::build_with_media(
            RECORD_TYPE_KEYWORD,
            kw_hash,
            file_hash,
            ember_file_hash,
            file_size,
            file_name,
            None,
            None,
            media,
            signing_key,
            chrono::Utc::now().timestamp(),
        )
    }

    /// Create a source record: announces that `contact` is a source for the
    /// file identified by `file_hash`. The contact is part of the signed
    /// payload, so a downloader can dial it after verifying the signature.
    pub fn source(
        file_hash: [u8; 16],
        ember_file_hash: [u8; 32],
        file_size: u64,
        file_name: &str,
        contact: SourceContact,
        signing_key: &SigningKey,
    ) -> Self {
        Self::build(
            RECORD_TYPE_SOURCE,
            source_key(&file_hash),
            file_hash,
            ember_file_hash,
            file_size,
            file_name,
            Some(contact),
            None,
            signing_key,
        )
    }

    /// [`Self::source`] with a chosen creation time, so a test can build the
    /// newer copy that replaces a resident.
    #[cfg(test)]
    pub(crate) fn source_at(
        file_hash: [u8; 16],
        file_name: &str,
        contact: SourceContact,
        signing_key: &SigningKey,
        timestamp: i64,
    ) -> Self {
        Self::build_with_media(
            RECORD_TYPE_SOURCE,
            source_key(&file_hash),
            file_hash,
            [0u8; 32],
            1,
            file_name,
            Some(contact),
            None,
            None,
            signing_key,
            timestamp,
        )
    }

    /// Public/private index listing, signed by the **channel** key. The
    /// language rides in `file_size` (see [`channel_language_from_file_size`]),
    /// so Discover can show it before anyone joins.
    pub fn channel_index(
        name: &str,
        channel_id: [u8; 16],
        channel_pubkey: [u8; 32],
        private: bool,
        language: Option<&str>,
        signing_key: &SigningKey,
    ) -> Self {
        let flags = if private { CHANNEL_FLAG_PRIVATE } else { 0 };
        let name = truncate_utf8(name, CHANNEL_NAME_MAX);
        Self::build(
            RECORD_TYPE_CHANNEL,
            channel::index_key_for_channel(&channel_id),
            channel_id,
            channel_pubkey,
            pack_channel_file_size_with_language(CHANNEL_KIND_INDEX, flags, language),
            name,
            None,
            Some(Vec::new()),
            signing_key,
        )
    }

    /// Membership presence: pubkey + nickname + Noise static key, never an
    /// address. Signed by the **member**, with the channel pubkey in
    /// `ember_file_hash`. `noise_pub` lets XOR-neighbors start Noise_IK
    /// after a rendezvous lookup without publishing an IP.
    ///
    /// The v1 form alone; what this build publishes is
    /// [`Self::channel_presence_forms`].
    #[cfg(test)]
    pub fn channel_presence(
        nickname: &str,
        channel_id: [u8; 16],
        channel_pubkey: [u8; 32],
        join_secret: &[u8; 32],
        private: bool,
        epoch: i64,
        noise_pub: &[u8; 32],
        signing_key: &SigningKey,
    ) -> Self {
        Self::channel_presence_v1_at(
            nickname,
            ChannelLanguages::default(),
            channel_id,
            channel_pubkey,
            join_secret,
            private,
            epoch,
            false,
            noise_pub,
            signing_key,
            chrono::Utc::now().timestamp(),
        )
    }

    /// The v1 presence record, live or departed, stamped `timestamp`.
    ///
    /// `languages` ride where the nickname does: in the signed header of a
    /// public room's record, inside the seal of a private room's.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn channel_presence_v1_at(
        nickname: &str,
        languages: ChannelLanguages,
        channel_id: [u8; 16],
        channel_pubkey: [u8; 32],
        join_secret: &[u8; 32],
        private: bool,
        epoch: i64,
        departed: bool,
        noise_pub: &[u8; 32],
        signing_key: &SigningKey,
        timestamp: i64,
    ) -> Self {
        let flags = (if private { CHANNEL_FLAG_PRIVATE } else { 0 })
            | if departed { CHANNEL_FLAG_DEPARTED } else { 0 };
        let (first, second) = languages.wire_ids();
        let (nickname, extra) = channel::encode_presence_extra(
            private,
            &channel::content_key(join_secret),
            &channel_id,
            noise_pub,
            nickname,
            first,
            second,
        );
        let header_languages = if private { ChannelLanguages::default() } else { languages };
        Self::build_with_media(
            RECORD_TYPE_CHANNEL,
            channel::presence_key(&channel_id, join_secret, epoch),
            channel_id,
            channel_pubkey,
            pack_channel_file_size_with_languages(CHANNEL_KIND_PRESENCE, flags, header_languages),
            &nickname,
            None,
            Some(extra),
            None,
            signing_key,
            timestamp,
        )
    }

    /// A private room's presence in its v2 form, live or departed, stamped
    /// `timestamp` and filed under the presence epoch of that stamp.
    ///
    /// Signed by the member's pseudonym for the room
    /// ([`channel::presence_pseudonym`]), with the room-blind key
    /// ([`channel::presence_room_blind`]) where v1 has the channel id and
    /// pubkey, so the record names neither who nor which room. The member's
    /// own key and its binding to this record ride inside the seal
    /// ([`channel::encode_presence_extra_v2`]). A storer still learns the
    /// member from the STORE, which goes out under the member's long-term DHT
    /// identity; it learns no room.
    #[allow(clippy::too_many_arguments)]
    pub fn channel_presence_v2_at(
        nickname: &str,
        languages: ChannelLanguages,
        channel_id: [u8; 16],
        join_secret: &[u8; 32],
        departed: bool,
        noise_pub: &[u8; 32],
        member: &SigningKey,
        timestamp: i64,
    ) -> Self {
        let epoch = channel::presence_epoch(timestamp);
        let mut seed = member.to_bytes();
        let pseudonym = channel::presence_pseudonym(&seed, &channel_id, join_secret);
        zeroize::Zeroize::zeroize(&mut seed);
        let pseudonym_pub = pseudonym.verifying_key().to_bytes();
        let (blind_id, blind_pub) = channel::presence_room_blind(&channel_id, join_secret);
        let (first, second) = languages.wire_ids();
        let extra = channel::encode_presence_extra_v2(
            &channel::content_key(join_secret),
            &channel_id,
            &pseudonym_pub,
            noise_pub,
            nickname,
            first,
            second,
            member,
            epoch,
            departed,
            timestamp,
        );
        let flags = CHANNEL_FLAG_PRIVATE | if departed { CHANNEL_FLAG_DEPARTED } else { 0 };
        Self::build_with_media(
            RECORD_TYPE_CHANNEL,
            channel::presence_key(&channel_id, join_secret, epoch),
            blind_id,
            blind_pub,
            pack_channel_file_size(CHANNEL_KIND_PRESENCE, flags),
            "",
            None,
            Some(extra),
            None,
            &pseudonym,
            timestamp,
        )
    }

    /// Every form of our presence in a room this build publishes, live or
    /// departed, stamped `now`: v2 for a private room, and v1 for a public
    /// room, whose key anyone can derive, so blinding it would hide nothing.
    /// From 1.7.5 to 1.7.8 a private room's went out in v1 too
    /// ([`channel::V1_CUT_OVER`]).
    ///
    /// A leave notice carries no `languages`: it removes the row they would label.
    #[allow(clippy::too_many_arguments)]
    pub fn channel_presence_forms(
        nickname: &str,
        languages: ChannelLanguages,
        channel_id: [u8; 16],
        channel_pubkey: [u8; 32],
        join_secret: &[u8; 32],
        private: bool,
        departed: bool,
        noise_pub: &[u8; 32],
        member: &SigningKey,
        now: i64,
    ) -> Vec<Self> {
        let languages = if departed { ChannelLanguages::default() } else { languages };
        let form = if private {
            Self::channel_presence_v2_at(nickname, languages, channel_id, join_secret, departed, noise_pub, member, now)
        } else {
            Self::channel_presence_v1_at(
                nickname,
                languages,
                channel_id,
                channel_pubkey,
                join_secret,
                private,
                channel::presence_epoch(now),
                departed,
                noise_pub,
                member,
                now,
            )
        };
        vec![form]
    }

    /// Leave tombstone under the same presence key as a live announcement.
    ///
    /// Extra is still well-formed so storers accept it; `CHANNEL_FLAG_DEPARTED`
    /// is what ingest uses to drop the member. A newer timestamp replaces the
    /// live record. Older builds ignore the unknown flag and treat this as a
    /// last announce until TTL elapses — the least-breaking option without a
    /// new record kind.
    #[cfg(test)]
    pub fn channel_presence_departure(
        nickname: &str,
        channel_id: [u8; 16],
        channel_pubkey: [u8; 32],
        join_secret: &[u8; 32],
        private: bool,
        epoch: i64,
        noise_pub: &[u8; 32],
        signing_key: &SigningKey,
    ) -> Self {
        Self::channel_presence_v1_at(
            nickname,
            ChannelLanguages::default(),
            channel_id,
            channel_pubkey,
            join_secret,
            private,
            epoch,
            true,
            noise_pub,
            signing_key,
            chrono::Utc::now().timestamp(),
        )
    }

    /// Moderation record signed by the **channel** key: topic, welcome, bans, mods.
    pub fn channel_moderation(
        topic: &str,
        welcome: &str,
        banned_pubkeys: &[[u8; 32]],
        moderator_pubkeys: &[[u8; 32]],
        tail: &ModerationTail,
        channel_id: [u8; 16],
        channel_pubkey: [u8; 32],
        private: bool,
        signing_key: &SigningKey,
    ) -> Option<Self> {
        Self::channel_moderation_at(
            topic,
            welcome,
            banned_pubkeys,
            moderator_pubkeys,
            tail,
            channel_id,
            channel_pubkey,
            private,
            signing_key,
            chrono::Utc::now().timestamp(),
        )
    }

    /// [`Self::channel_moderation`] stamped `timestamp` rather than now.
    ///
    /// Snapshots are whole replacements ordered by this stamp alone, and it is
    /// whole seconds, so an owner signing two in one second — an edit racing the
    /// republish — would publish two different snapshots every storer and
    /// member ranks as equal. Owners stamp from
    /// `Database::stamp_owner_snapshot`, which never repeats.
    pub fn channel_moderation_at(
        topic: &str,
        welcome: &str,
        banned_pubkeys: &[[u8; 32]],
        moderator_pubkeys: &[[u8; 32]],
        tail: &ModerationTail,
        channel_id: [u8; 16],
        channel_pubkey: [u8; 32],
        private: bool,
        signing_key: &SigningKey,
        timestamp: i64,
    ) -> Option<Self> {
        let flags = if private { CHANNEL_FLAG_PRIVATE } else { 0 };
        let tail = fit_moderation_pins(topic, welcome, banned_pubkeys, moderator_pubkeys, tail);
        let topic = truncate_utf8(topic, CHANNEL_NAME_MAX);
        let extra = encode_moderation_extra(welcome, banned_pubkeys, moderator_pubkeys, &tail);
        // `None` rather than an oversized record: this is a full snapshot of a
        // room's governance, so publishing one the network refuses does not
        // leave the previous state standing — it lets the last good copy expire
        // and takes the topic, welcome, ban and moderator lists, owner key, key
        // epoch and successor nomination with it. The caller has to be able to
        // tell the user their edit did not go out.
        if RECORD_HEADER_LEN + topic.len() + CHANNEL_TRAILER_MIN_LEN + extra.len()
            > messages::MAX_STORE_RECORD_BYTES
        {
            return None;
        }
        Some(Self::build_with_media(
            RECORD_TYPE_CHANNEL,
            channel::moderation_key(&channel_id),
            channel_id,
            channel_pubkey,
            pack_channel_file_size_with_language(CHANNEL_KIND_MODERATION, flags, tail.language),
            topic,
            None,
            Some(extra),
            None,
            signing_key,
            timestamp,
        ))
    }

    /// One member's copy of one rotated content key, signed by the channel key
    /// so only the owner can mint it, and sealed so only that member can read
    /// it. Published per member; the room key itself never appears in the clear.
    ///
    /// The v1 form alone; what this build publishes is
    /// [`Self::channel_key_epoch_forms`].
    #[cfg(test)]
    pub fn channel_key_epoch(
        channel_id: [u8; 16],
        channel_pubkey: [u8; 32],
        member_pubkey: &[u8; 32],
        epoch: i64,
        sealed: &[u8],
        signing_key: &SigningKey,
    ) -> Self {
        Self::channel_key_epoch_at(
            channel_id,
            channel_pubkey,
            member_pubkey,
            None,
            epoch,
            sealed,
            signing_key,
            chrono::Utc::now().timestamp(),
        )
    }

    /// One member's copy of one rotated content key, in v1 form, or in v2 when
    /// `blind` is the member's [`channel::epoch_blind`] for the room: filed
    /// under [`channel::epoch_key_v2`], with [`channel::epoch_member_id`] in
    /// place of the member's key and [`CHANNEL_FLAG_BLINDED`] set. Stamped
    /// `timestamp`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn channel_key_epoch_at(
        channel_id: [u8; 16],
        channel_pubkey: [u8; 32],
        member_pubkey: &[u8; 32],
        blind: Option<&[u8; 32]>,
        epoch: i64,
        sealed: &[u8],
        signing_key: &SigningKey,
        timestamp: i64,
    ) -> Self {
        let (key, slot, flags) = match blind {
            Some(blind) => {
                let member_id = channel::epoch_member_id(blind, epoch);
                (
                    channel::epoch_key_v2(&channel_id, &member_id, epoch),
                    member_id,
                    CHANNEL_FLAG_PRIVATE | CHANNEL_FLAG_BLINDED,
                )
            }
            None => (
                channel::epoch_key(&channel_id, member_pubkey, epoch),
                *member_pubkey,
                CHANNEL_FLAG_PRIVATE,
            ),
        };
        let mut extra = Vec::with_capacity(EPOCH_EXTRA_PREFIX_LEN + sealed.len());
        extra.extend_from_slice(&slot);
        extra.extend_from_slice(&epoch.to_le_bytes());
        extra.extend_from_slice(sealed);
        Self::build_with_media(
            RECORD_TYPE_CHANNEL,
            key,
            channel_id,
            channel_pubkey,
            // Always private in effect: a public room's key is derivable by
            // anyone, so rotating one would evict nobody.
            pack_channel_file_size(CHANNEL_KIND_EPOCH, flags),
            "",
            None,
            Some(extra),
            None,
            signing_key,
            timestamp,
        )
    }

    /// Every form of one member's copy of one epoch this build publishes, all
    /// stamped now: v2 under `blind`, the member's [`channel::epoch_blind`],
    /// and v1 too for `own_copy`, the owner's copy sealed to itself. The
    /// owner's key is already public in the room's moderation snapshot, so v1
    /// hides nothing there, and it is the form a device restored from a backup
    /// reads its keys back from (`catch_up_own_epochs`). A member's copy went
    /// out in v1 too from 1.7.5 to 1.7.8 ([`channel::V1_CUT_OVER`]), stamped
    /// and sealed alike and naming the member, so a storer holding both could
    /// link the v2 one to the member until the cut-over.
    #[allow(clippy::too_many_arguments)]
    pub fn channel_key_epoch_forms(
        channel_id: [u8; 16],
        channel_pubkey: [u8; 32],
        member_pubkey: &[u8; 32],
        own_copy: bool,
        epoch: i64,
        blind: &[u8; 32],
        sealed: &[u8],
        signing_key: &SigningKey,
    ) -> Vec<Self> {
        let now = chrono::Utc::now().timestamp();
        let mut forms = Vec::with_capacity(2);
        // Storers refuse a flagged record below epoch 1, which no rotation makes.
        if epoch >= 1 {
            forms.push(Self::channel_key_epoch_at(
                channel_id,
                channel_pubkey,
                member_pubkey,
                Some(blind),
                epoch,
                sealed,
                signing_key,
                now,
            ));
        }
        if own_copy {
            forms.push(Self::channel_key_epoch_at(
                channel_id,
                channel_pubkey,
                member_pubkey,
                None,
                epoch,
                sealed,
                signing_key,
                now,
            ));
        }
        forms
    }

    /// The rooms `identity` owns, as the salts their seeds are derived from,
    /// signed by the identity and filed under [`channel::owned_rooms_key`].
    /// `None` past [`OWNED_ROOMS_MAX`], so the caller can say so rather than
    /// publish a list the network refuses.
    pub fn owned_rooms(salts: &[channel::OwnedRoomSalt], identity: &SigningKey) -> Option<Self> {
        if salts.len() > OWNED_ROOMS_MAX {
            return None;
        }
        let pubkey = identity.verifying_key().to_bytes();
        let node_id = crypto::node_id_from_ed25519_bytes(&pubkey)?;
        let mut extra = Vec::with_capacity(2 + salts.len() * 16);
        extra.push(OWNED_ROOMS_VERSION);
        extra.push(salts.len() as u8);
        for salt in salts {
            extra.extend_from_slice(salt);
        }
        Some(Self::build(
            RECORD_TYPE_CHANNEL,
            channel::owned_rooms_key(&pubkey),
            node_id,
            pubkey,
            pack_channel_file_size(CHANNEL_KIND_OWNED_ROOMS, 0),
            "",
            None,
            Some(extra),
            identity,
        ))
    }

    /// The salts in an owned-rooms list `identity_pubkey` signed, and when it
    /// signed it.
    pub fn parse_owned_rooms(
        blob: &[u8],
        identity_pubkey: &[u8; 32],
    ) -> Option<(Vec<channel::OwnedRoomSalt>, i64)> {
        let rec = Self::from_value_blob(blob)?;
        if rec.record_type != RECORD_TYPE_CHANNEL
            || rec.publisher_key != *identity_pubkey
            || !rec.channel_store_ok()
        {
            return None;
        }
        let meta = rec.channel.as_ref()?;
        if meta.kind != CHANNEL_KIND_OWNED_ROOMS {
            return None;
        }
        Some((decode_owned_rooms_extra(&meta.extra)?, rec.timestamp))
    }

    /// A feed's head, signed by the publisher's identity and filed under
    /// [`crate::network::ember::feed::feed_key`], stamped `timestamp`: its
    /// locator in `file_hash`, and all but its sequence sealed in the trailer
    /// ([`crate::network::ember::feed::encode_sealed_head`]). The header's
    /// digest and size are the trailer's, so the record names nothing of the
    /// feed. `None` for a head with a field out of bounds.
    pub fn feed_head_record(
        salt: &crate::network::ember::feed::FeedSalt,
        head: &crate::network::ember::feed::FeedHead,
        identity: &SigningKey,
        timestamp: i64,
    ) -> Option<Self> {
        use crate::network::ember::feed;
        let pubkey = identity.verifying_key().to_bytes();
        let extra = feed::encode_sealed_head(&pubkey, salt, head)?;
        Some(Self::build_with_media(
            RECORD_TYPE_FEED,
            feed::feed_key(&pubkey, salt),
            feed::feed_locator(salt),
            *blake3::hash(&extra).as_bytes(),
            extra.len() as u64,
            feed::FEED_HEAD_RECORD_NAME,
            None,
            Some(extra),
            None,
            identity,
            timestamp,
        ))
    }

    /// The head of the feed `salt` this record carries, if it is one of it,
    /// well formed and opens under the salt's key. Says nothing about the
    /// signature: from a verified record only.
    pub fn feed_head(&self, salt: &crate::network::ember::feed::FeedSalt) -> Option<crate::network::ember::feed::FeedHead> {
        use crate::network::ember::feed;
        if self.record_type != RECORD_TYPE_FEED || self.file_hash != feed::feed_locator(salt) {
            return None;
        }
        let (_, extra) = self.name_and_trailer_extra()?;
        feed::decode_sealed_head(&self.publisher_key, salt, extra)
    }

    /// The sequence of a head of the feed `salt` that a later build wrote, in
    /// a version this one cannot open: what a follower is told it needs a
    /// newer Ember for. `None` for a head this build reads, or another record.
    pub fn feed_head_of_later_version(&self, salt: &crate::network::ember::feed::FeedSalt) -> Option<u64> {
        use crate::network::ember::feed;
        if self.record_type != RECORD_TYPE_FEED || self.file_hash != feed::feed_locator(salt) {
            return None;
        }
        let (_, extra) = self.name_and_trailer_extra()?;
        if *extra.first()? <= feed::FEED_HEAD_VERSION {
            return None;
        }
        feed::head_sequence(extra)
    }

    /// Whether this is a feed listing a later build wrote, in a version of
    /// the listed head this one cannot read, that lists its feed rather than
    /// withdrawing it (its flags, read by every version, say which).
    pub fn feed_listing_of_later_version(&self) -> bool {
        use crate::network::ember::feed::{FEED_LISTED_HEAD_VERSION, FEED_LISTING_WITHDRAWN};
        self.record_type == RECORD_TYPE_FEED_LISTING
            && self.name_and_trailer_extra().is_some_and(|(_, extra)| {
                extra.first().is_some_and(|flags| flags & FEED_LISTING_WITHDRAWN == 0)
                    && extra.get(1).is_some_and(|version| *version > FEED_LISTED_HEAD_VERSION)
            })
    }

    /// The sequence a feed head's record body carries in the clear, of any
    /// version this build or a later one writes: what a storer ranks a
    /// feed's heads by. `None` for any other record.
    pub fn feed_head_sequence_of(data: &[u8]) -> Option<u64> {
        if data.first() != Some(&RECORD_TYPE_FEED) {
            return None;
        }
        let name_len = usize::from(u16::from_le_bytes(data.get(113..115)?.try_into().ok()?));
        let off = 115 + name_len;
        let extra_len = usize::from(u16::from_le_bytes(data.get(off + 1..off + 3)?.try_into().ok()?));
        crate::network::ember::feed::head_sequence(data.get(off + 3..off + 3 + extra_len)?)
    }

    /// Whether `data`, a record body, is a feed listing that withdraws its
    /// feed: its flags, which every version writes first. Parses nothing else.
    pub(super) fn feed_listing_withdrawn_in(data: &[u8]) -> bool {
        use crate::network::ember::feed::FEED_LISTING_WITHDRAWN;
        let flags = || {
            let name_len = usize::from(u16::from_le_bytes(data.get(113..115)?.try_into().ok()?));
            let off = 115 + name_len;
            let extra_len = usize::from(u16::from_le_bytes(data.get(off + 1..off + 3)?.try_into().ok()?));
            data.get(off + 3..off + 3 + extra_len)?.first().copied()
        };
        data.first() == Some(&RECORD_TYPE_FEED_LISTING)
            && flags().is_some_and(|flags| flags & FEED_LISTING_WITHDRAWN != 0)
    }

    /// The title (the record's name) and the trailer's extra bytes of a record
    /// framed with the channel trailer.
    fn name_and_trailer_extra(&self) -> Option<(String, &[u8])> {
        let name_len = u16::from_le_bytes(self.data.get(113..115)?.try_into().ok()?) as usize;
        let title = std::str::from_utf8(self.data.get(115..115 + name_len)?).ok()?.to_string();
        let off = 115 + name_len;
        let extra_len = u16::from_le_bytes(self.data.get(off + 1..off + 3)?.try_into().ok()?) as usize;
        Some((title, self.data.get(off + 3..off + 3 + extra_len)?))
    }

    /// A head from a feed record's header and decoded trailer fields, if valid.
    fn feed_head_from(
        &self,
        title: String,
        listed: crate::network::ember::feed::ListedHead,
    ) -> Option<crate::network::ember::feed::FeedHead> {
        let head = crate::network::ember::feed::FeedHead {
            sequence: listed.sequence,
            list_ed2k_hash: listed.list_ed2k_hash,
            list_size: self.file_size,
            list_blake3: self.ember_file_hash,
            item_count: listed.item_count,
            total_size: listed.total_size,
            title,
            description: listed.description,
            deleted: false,
        };
        head.valid().then_some(head)
    }

    /// Whether a storer should keep this feed head: one of this version or a
    /// later one, whose sequence it can read, filed under the key its
    /// publisher and locator give. Nothing more is checked, as nothing more
    /// can be read without the salt, and a later build's head passes through
    /// this one.
    pub fn feed_store_ok(&self) -> bool {
        self.record_type == RECORD_TYPE_FEED
            && self
                .name_and_trailer_extra()
                .is_some_and(|(_, extra)| crate::network::ember::feed::head_sequence(extra).is_some())
            && self.keyword_hash == crate::network::ember::feed::feed_key_at(&self.publisher_key, &self.file_hash)
    }

    /// A public feed's listing: the head `head` of the feed `salt`, signed by
    /// the publisher's identity and filed under its shard of the feed index,
    /// stamped `timestamp`. `withdrawn` takes the feed out of the index. `None`
    /// for a head with a field out of bounds.
    #[cfg(test)]
    pub fn feed_listing_record(
        salt: &crate::network::ember::feed::FeedSalt,
        head: &crate::network::ember::feed::FeedHead,
        withdrawn: bool,
        identity: &SigningKey,
        timestamp: i64,
    ) -> Option<Self> {
        let flags = if withdrawn { crate::network::ember::feed::FEED_LISTING_WITHDRAWN } else { 0 };
        Self::feed_listing_record_flagged(salt, head, flags, identity, timestamp)
    }

    /// [`Self::feed_listing_record`] with its flags byte as given.
    pub fn feed_listing_record_flagged(
        salt: &crate::network::ember::feed::FeedSalt,
        head: &crate::network::ember::feed::FeedHead,
        flags: u8,
        identity: &SigningKey,
        timestamp: i64,
    ) -> Option<Self> {
        let extra = crate::network::ember::feed::encode_feed_listing_extra_flags(head, flags)?;
        let pubkey = identity.verifying_key().to_bytes();
        let shard = crate::network::ember::feed::feed_index_shard(&pubkey, salt);
        let record = Self::build_with_media(
            RECORD_TYPE_FEED_LISTING,
            crate::network::ember::feed::feed_index_key(shard),
            *salt,
            head.list_blake3,
            head.list_size,
            &head.title,
            None,
            Some(extra),
            None,
            identity,
            timestamp,
        );
        (record.file_name == head.title).then_some(record)
    }

    /// The salt, head and whether it is withdrawn, of a feed listing that is
    /// one and well formed. From a verified record only, as [`Self::feed_head`].
    pub fn feed_listing(
        &self,
    ) -> Option<(crate::network::ember::feed::FeedSalt, crate::network::ember::feed::FeedHead, bool)> {
        if self.record_type != RECORD_TYPE_FEED_LISTING {
            return None;
        }
        let (title, extra) = self.name_and_trailer_extra()?;
        let (flags, fields) = crate::network::ember::feed::decode_feed_listing_extra(extra)?;
        let head = self.feed_head_from(title, fields)?;
        let withdrawn = flags & crate::network::ember::feed::FEED_LISTING_WITHDRAWN != 0;
        Some((self.file_hash, head, withdrawn))
    }

    /// Whether a feed listing says followers cannot fetch its files now
    /// ([`crate::network::ember::feed::FEED_LISTING_CANNOT_SHARE`]).
    pub fn feed_listing_cannot_share(&self) -> bool {
        self.record_type == RECORD_TYPE_FEED_LISTING
            && self
                .name_and_trailer_extra()
                .and_then(|(_, extra)| crate::network::ember::feed::decode_feed_listing_extra(extra))
                .is_some_and(|(flags, _)| flags & crate::network::ember::feed::FEED_LISTING_CANNOT_SHARE != 0)
    }

    /// Whether a storer should keep this listing: one of this version or a
    /// later one ([`crate::network::ember::feed::listing_storable`]), filed
    /// under the index shard its publisher and salt give, so a listing cannot
    /// be aimed at whichever shard key is nearest a storer. One of this
    /// version must also read as a follower reads it: a malformed listing
    /// would only take a shard's slot from a real one. A later version is
    /// read no further.
    pub fn feed_listing_store_ok(&self) -> bool {
        use crate::network::ember::feed::{listing_storable, FEED_LISTED_HEAD_VERSION};
        self.record_type == RECORD_TYPE_FEED_LISTING
            && self.name_and_trailer_extra().is_some_and(|(_, extra)| {
                listing_storable(extra)
                    && (extra[1] > FEED_LISTED_HEAD_VERSION || self.feed_listing().is_some())
            })
            && self.keyword_hash
                == crate::network::ember::feed::feed_index_key(crate::network::ember::feed::feed_index_shard(
                    &self.publisher_key,
                    &self.file_hash,
                ))
    }

    /// A room's settings, signed by the **channel** key and filed under
    /// [`channel::settings_key`], stamped `timestamp`.
    ///
    /// Stamped by the caller for the same reason as
    /// [`Self::channel_moderation_at`]: two records ranked by whole seconds
    /// need a stamp that never repeats. `None` for a commitment list the
    /// network would refuse.
    pub fn channel_settings_at(
        key_commitments: &[(i64, [u8; 32])],
        admission: u8,
        channel_id: [u8; 16],
        channel_pubkey: [u8; 32],
        private: bool,
        signing_key: &SigningKey,
        timestamp: i64,
    ) -> Option<Self> {
        let flags = if private { CHANNEL_FLAG_PRIVATE } else { 0 };
        let extra = encode_settings_extra(key_commitments, admission)?;
        Some(Self::build_with_media(
            RECORD_TYPE_CHANNEL,
            channel::settings_key(&channel_id),
            channel_id,
            channel_pubkey,
            pack_channel_file_size(CHANNEL_KIND_SETTINGS, flags),
            "",
            None,
            Some(extra),
            None,
            signing_key,
            timestamp,
        ))
    }

    /// Parse an owner-signed settings blob for `expected_channel_id`, reading
    /// the tags this build knows and skipping the rest.
    pub fn parse_channel_settings(
        blob: &[u8],
        expected_channel_id: &[u8; 16],
    ) -> Option<ChannelSettings> {
        let rec = Self::from_value_blob(blob)?;
        if rec.record_type != RECORD_TYPE_CHANNEL || rec.file_hash != *expected_channel_id {
            return None;
        }
        if !rec.channel_store_ok() {
            return None;
        }
        let meta = rec.channel.as_ref()?;
        if meta.kind != CHANNEL_KIND_SETTINGS {
            return None;
        }
        let mut key_commitments = Vec::new();
        let mut admission = 0;
        for (tag, value) in settings_fields(&meta.extra)? {
            if tag == SETTINGS_TAG_KEY_COMMITMENTS {
                key_commitments = decode_key_commitments(value)?;
            } else if tag == SETTINGS_TAG_ADMISSION {
                admission = value[0];
            }
        }
        Some(ChannelSettings {
            key_commitments,
            admission,
            timestamp: rec.timestamp,
            publisher_key: rec.publisher_key,
            signature: rec.signature,
        })
    }

    /// Parse an epoch record for `expected_channel_id`, returning the recipient
    /// it was sealed for, the epoch, and the sealed envelope. A v2 record's
    /// recipient is its blinded member id.
    #[cfg(test)]
    pub fn parse_channel_key_epoch(
        blob: &[u8],
        expected_channel_id: &[u8; 16],
    ) -> Option<([u8; 32], i64, Vec<u8>)> {
        Self::parse_channel_key_epoch_record(blob, expected_channel_id)
            .map(|record| (record.slot, record.epoch, record.envelope))
    }

    /// [`Self::parse_channel_key_epoch`] with what a reader needs to tell the
    /// two forms apart and order copies. Either form's key is checked against
    /// its slot and epoch here, as storers check it.
    pub fn parse_channel_key_epoch_record(
        blob: &[u8],
        expected_channel_id: &[u8; 16],
    ) -> Option<ChannelKeyEpochRecord> {
        let rec = Self::from_value_blob(blob)?;
        if rec.record_type != RECORD_TYPE_CHANNEL || rec.file_hash != *expected_channel_id {
            return None;
        }
        if !rec.channel_store_ok() {
            return None;
        }
        let meta = rec.channel.as_ref()?;
        if meta.kind != CHANNEL_KIND_EPOCH {
            return None;
        }
        let (slot, epoch, envelope) = decode_epoch_extra(&meta.extra)?;
        Some(ChannelKeyEpochRecord {
            slot,
            epoch,
            envelope: envelope.to_vec(),
            blinded: meta.flags & CHANNEL_FLAG_BLINDED != 0,
            timestamp: rec.timestamp,
        })
    }

    /// A nominee claiming a room whose owner has gone silent, signed by the
    /// nominee's own user key.
    ///
    /// `ember_file_hash` stays the old channel pubkey so the record still
    /// belongs to that room; the publisher is the claimant. Members decide
    /// whether to honour it by checking the claimant against the nomination in
    /// the owner's last signed record, and the silence against their own copy
    /// of its timestamp.
    pub fn channel_succession_claim(
        old_channel_id: [u8; 16],
        old_channel_pubkey: [u8; 32],
        successor_pubkey: &[u8; 32],
        witnessed_moderation_ts: i64,
        private: bool,
        claimant_signing_key: &SigningKey,
    ) -> Self {
        let flags = if private { CHANNEL_FLAG_PRIVATE } else { 0 };
        let extra = channel::encode_claim_extra(successor_pubkey, witnessed_moderation_ts);
        Self::build(
            RECORD_TYPE_CHANNEL,
            channel::claim_key(&old_channel_id),
            old_channel_id,
            old_channel_pubkey,
            pack_channel_file_size(CHANNEL_KIND_CLAIM, flags),
            "",
            None,
            Some(extra),
            claimant_signing_key,
        )
    }

    /// Parse a succession claim: `(claimant, successor_pubkey,
    /// successor_channel_id, witnessed_moderation_ts, keep_join_secret)`.
    pub fn parse_channel_succession_claim(
        blob: &[u8],
        expected_channel_id: &[u8; 16],
    ) -> Option<([u8; 32], [u8; 32], [u8; 16], i64, bool)> {
        Self::parse_channel_succession_claim_signed(blob, expected_channel_id).map(|(claim, _)| claim)
    }

    /// [`Self::parse_channel_succession_claim`] with the time the claimant
    /// signed this copy at, which it chooses and renews on every republish.
    pub fn parse_channel_succession_claim_signed(
        blob: &[u8],
        expected_channel_id: &[u8; 16],
    ) -> Option<(([u8; 32], [u8; 32], [u8; 16], i64, bool), i64)> {
        let rec = Self::from_value_blob(blob)?;
        if rec.record_type != RECORD_TYPE_CHANNEL || rec.file_hash != *expected_channel_id {
            return None;
        }
        if !rec.channel_store_ok() {
            return None;
        }
        let meta = rec.channel.as_ref()?;
        if meta.kind != CHANNEL_KIND_CLAIM {
            return None;
        }
        let (successor_pubkey, successor_channel_id, ts) =
            channel::decode_claim_extra(&meta.extra)?;
        let keep = meta.flags & CHANNEL_FLAG_PRIVATE != 0;
        Some((
            (rec.publisher_key, successor_pubkey, successor_channel_id, ts, keep),
            rec.timestamp,
        ))
    }

    /// Successor mapping signed by the **old** channel key. Does not copy
    /// the seed; members follow `successor_channel_id`.
    pub fn channel_handoff(
        version: u64,
        successor_pubkey: [u8; 32],
        old_channel_id: [u8; 16],
        old_channel_pubkey: [u8; 32],
        private: bool,
        signing_key: &SigningKey,
    ) -> Self {
        let flags = if private {
            channel::HANDOFF_FLAG_KEEP_JOIN_SECRET
        } else {
            0
        };
        let extra = channel::encode_handoff_extra(version, &successor_pubkey, flags);
        Self::build(
            RECORD_TYPE_CHANNEL,
            channel::handoff_key(&old_channel_id),
            old_channel_id,
            old_channel_pubkey,
            pack_channel_file_size(CHANNEL_KIND_HANDOFF, flags),
            "",
            None,
            Some(extra),
            signing_key,
        )
    }

    /// Whether a STORE of this channel record is well-formed enough to keep.
    ///
    /// Storers cannot check a private presence key (it folds in `join_secret`),
    /// but they can refuse a record whose channel_id does not match the
    /// claimed channel pubkey, an index/moderation record not signed by that
    /// key, or an index filed under the wrong shard.
    pub fn channel_store_ok(&self) -> bool {
        if self.record_type != RECORD_TYPE_CHANNEL {
            return false;
        }
        let Some(meta) = &self.channel else {
            return false;
        };
        let Some(expected_id) = crypto::node_id_from_ed25519_bytes(&self.ember_file_hash) else {
            return false;
        };
        if self.file_hash != expected_id {
            return false;
        }
        match meta.kind {
            CHANNEL_KIND_INDEX => {
                self.publisher_key == self.ember_file_hash
                    && self.keyword_hash == channel::index_key_for_channel(&self.file_hash)
            }
            CHANNEL_KIND_PRESENCE => {
                // A v2 record is signed by a pseudonym and carries a room-blind
                // key in place of the channel's, both valid Ed25519 keys, so the
                // rules above and here hold for it unchanged.
                crypto::verifying_key_from_bytes(&self.publisher_key).is_some()
                    && channel::presence_extra_store_ok(&meta.extra)
            }
            CHANNEL_KIND_MODERATION => {
                self.publisher_key == self.ember_file_hash
                    && self.keyword_hash == channel::moderation_key(&self.file_hash)
            }
            CHANNEL_KIND_HANDOFF => {
                self.publisher_key == self.ember_file_hash
                    && self.keyword_hash == channel::handoff_key(&self.file_hash)
                    && channel::decode_handoff_extra(&meta.extra).is_some()
            }
            CHANNEL_KIND_EPOCH => {
                // Both forms are self-validating: the recipient (v2: its
                // blinded id) and the epoch are in the extra, so a storer can
                // recompute the key this record claims to live under and
                // refuse one filed anywhere else. It cannot read the envelope,
                // only check its shape.
                let Some((member, epoch, envelope)) = decode_epoch_extra(&meta.extra) else {
                    return false;
                };
                if self.publisher_key != self.ember_file_hash
                    || !channel::epoch_envelope_store_ok(envelope)
                {
                    return false;
                }
                if meta.flags & CHANNEL_FLAG_BLINDED != 0 {
                    epoch >= 1
                        && self.keyword_hash == channel::epoch_key_v2(&self.file_hash, &member, epoch)
                } else {
                    self.keyword_hash == channel::epoch_key(&self.file_hash, &member, epoch)
                }
            }
            CHANNEL_KIND_OWNED_ROOMS => {
                // Signed by the identity it lists rooms for, filed under the key
                // that identity derives, and well formed.
                self.publisher_key == self.ember_file_hash
                    && self.keyword_hash == channel::owned_rooms_key(&self.publisher_key)
                    && decode_owned_rooms_extra(&meta.extra).is_some()
            }
            CHANNEL_KIND_SETTINGS => {
                // Kept whatever version and tags it carries, so a later build's
                // settings reach its members through storers on this one, but
                // only framed as every version is.
                self.publisher_key == self.ember_file_hash
                    && self.keyword_hash == channel::settings_key(&self.file_hash)
                    && self.data.len() <= messages::MAX_STORE_RECORD_BYTES
                    && settings_fields(&meta.extra).is_some()
            }
            CHANNEL_KIND_CLAIM => {
                // Signed by the *nominee's* user key, not the room key — the
                // whole point is that the owner is unreachable — so unlike a
                // handoff this does not require publisher == channel pubkey.
                // Whether the claim is legitimate is a question only a member
                // holding the owner's nomination can answer; a storer just
                // checks the shape and the slot.
                crypto::verifying_key_from_bytes(&self.publisher_key).is_some()
                    && self.keyword_hash == channel::claim_key(&self.file_hash)
                    && channel::decode_claim_extra(&meta.extra).is_some()
            }
            _ => false,
        }
    }

    /// Every record type except a keyword record with media, which is the only
    /// one with anything to put in the trailing block.
    #[allow(clippy::too_many_arguments)]
    fn build(
        record_type: u8,
        keyword_hash: [u8; 16],
        file_hash: [u8; 16],
        ember_file_hash: [u8; 32],
        file_size: u64,
        file_name: &str,
        source_contact: Option<SourceContact>,
        channel_extra: Option<Vec<u8>>,
        signing_key: &SigningKey,
    ) -> Self {
        Self::build_with_media(
            record_type,
            keyword_hash,
            file_hash,
            ember_file_hash,
            file_size,
            file_name,
            source_contact,
            channel_extra,
            None,
            signing_key,
            chrono::Utc::now().timestamp(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_with_media(
        record_type: u8,
        keyword_hash: [u8; 16],
        file_hash: [u8; 16],
        ember_file_hash: [u8; 32],
        file_size: u64,
        file_name: &str,
        source_contact: Option<SourceContact>,
        channel_extra: Option<Vec<u8>>,
        media: Option<&crate::types::MediaMetadata>,
        signing_key: &SigningKey,
        timestamp: i64,
    ) -> Self {
        let publisher_key = signing_key.verifying_key().to_bytes();
        let contact_bytes = source_contact_encoded_len(source_contact.as_ref());
        // Encoded before the name is clamped, because its length is part of what
        // the name has to fit around.
        let media_trailer = if record_type == RECORD_TYPE_KEYWORD {
            encode_media_trailer(media)
        } else {
            Vec::new()
        };
        // The channel trailer is written below but was left out of the name
        // budget, so a record could be clamped to "fit" and then have up to two
        // kilobytes appended past the cap. Every trailing block has to be
        // charged here, since the name is the only part this can shorten.
        let trailer_bytes = channel_extra
            .as_ref()
            .map_or(0, |extra| CHANNEL_TRAILER_MIN_LEN + extra.len())
            + media_trailer.len();
        let file_name = clamp_name_to_record_budget(file_name, contact_bytes + trailer_bytes);
        let name_bytes = file_name.as_bytes();
        let name_len = name_bytes.len();

        let mut data = Vec::with_capacity(
            1 + 16 + 16 + 32 + 8 + 32 + 8 + 2 + name_len + contact_bytes,
        );
        data.push(record_type);
        data.extend_from_slice(&keyword_hash);
        data.extend_from_slice(&file_hash);
        data.extend_from_slice(&ember_file_hash);
        data.write_u64::<LittleEndian>(file_size).unwrap();
        data.extend_from_slice(&publisher_key);
        data.write_i64::<LittleEndian>(timestamp).unwrap();
        data.write_u16::<LittleEndian>(name_len as u16).unwrap();
        data.extend_from_slice(&name_bytes[..name_len]);

        // Source records append a fixed-size contact block after the name; it
        // is signed along with everything above so a relayed record can't have
        // its address rewritten.
        if let Some(sc) = source_contact {
            encode_source_contact(&mut data, &sc);
        }

        // A keyword record's media block goes in the same place, and is signed
        // for the same reason. Older builds read the name from its length prefix
        // and never check that the body ends there, so they parse this record
        // correctly and ignore the block — which is what lets it be added without
        // moving the wire version.
        data.extend_from_slice(&media_trailer);
        let media = decode_media_trailer(&media_trailer);

        // A feed head carries the same trailer; only a channel record reads it
        // as channel metadata.
        let channel = if let Some(extra) = channel_extra {
            let extra_len = extra.len().min(u16::MAX as usize);
            data.push(CHANNEL_TRAILER_VERSION);
            data.write_u16::<LittleEndian>(extra_len as u16).unwrap();
            data.extend_from_slice(&extra[..extra_len]);
            (record_type == RECORD_TYPE_CHANNEL).then(|| ChannelRecordMeta {
                kind: (file_size & 0xff) as u8,
                flags: ((file_size >> 8) & 0xff) as u8,
                extra: extra[..extra_len].to_vec(),
            })
        } else {
            None
        };

        // Last line of defence. Trimming the name cannot save a record whose
        // trailer alone overruns the cap, and one that does is not merely
        // large: our own store refuses it, every recipient's decoder refuses
        // it, so no `STORE_ACK` ever returns and the caller cannot tell a
        // record nobody would take from one nobody happened to answer. Callers
        // that can produce a variable trailer check the budget up front and
        // report it; this catches anything that does not.
        debug_assert!(
            data.len() <= messages::MAX_STORE_RECORD_BYTES,
            "record body of {} bytes exceeds the {} the network accepts",
            data.len(),
            messages::MAX_STORE_RECORD_BYTES
        );
        if data.len() > messages::MAX_STORE_RECORD_BYTES {
            tracing::error!(
                "Ember: built a {}-byte record body of type {record_type}, over the \
                 {}-byte store limit; it will be refused by every peer",
                data.len(),
                messages::MAX_STORE_RECORD_BYTES
            );
        }

        let signature = crypto::sign(signing_key, &data);

        Self {
            record_type,
            keyword_hash,
            file_hash,
            ember_file_hash,
            file_size,
            file_name: file_name.to_string(),
            publisher_key,
            timestamp,
            data,
            signature,
            source_contact,
            channel,
            media,
        }
    }

    /// Verify this record's signature against the embedded publisher key.
    ///
    /// [`Self::from_wire`] is [`Self::parse_unverified`] followed by exactly
    /// this, so a caller that parses unverified, runs cheaper checks, and then
    /// asks this has admitted precisely what `from_wire` would have.
    pub fn verify(&self) -> bool {
        if let Some(pk) = crypto::verifying_key_from_bytes(&self.publisher_key) {
            crypto::verify(&pk, &self.data, &self.signature)
        } else {
            false
        }
    }

    /// Parse a record from a `FOUND_VALUE` blob, whose layout is
    /// `record_data || 64-byte publisher signature` (see the engine's
    /// `FIND_VALUE` responder). Verifies the signature; returns `None`
    /// on any malformed/forged input.
    pub fn from_value_blob(blob: &[u8]) -> Option<Self> {
        if blob.len() < 64 {
            return None;
        }
        let split = blob.len() - 64;
        let (data, sig_bytes) = blob.split_at(split);
        let signature: [u8; 64] = sig_bytes.try_into().ok()?;
        Self::from_wire(data, signature)
    }

    /// Parse a channel presence blob into the member's identity. IPs never
    /// appear here; `noise_pub` is the Ember UDP static key for a later
    /// Noise_IK handshake after rendezvous supplies an address.
    pub fn parse_channel_presence_member(
        blob: &[u8],
        expected_channel_id: &[u8; 16],
        content_key: Option<&[u8; 32]>,
    ) -> Option<ChannelPresenceMember> {
        Self::parse_channel_presence_member_in_room(blob, expected_channel_id, content_key, false)
    }

    /// [`Self::parse_channel_presence_member`] for a room known to be public or
    /// private. A private room's v1 presence is flagged private and sealed
    /// under its content key; one that is neither opens under any key, since
    /// [`channel::decode_presence_extra`] takes a bare 32-byte extra as the
    /// public shape, and would pass for proof of the room's current key. Its
    /// header names only the room's id and pubkey, which anyone can learn, so
    /// any node answering the lookup could put a fresh identity on the roster
    /// and be sealed the next key.
    pub fn parse_channel_presence_member_in_room(
        blob: &[u8],
        expected_channel_id: &[u8; 16],
        content_key: Option<&[u8; 32]>,
        private_room: bool,
    ) -> Option<ChannelPresenceMember> {
        let rec = Self::from_value_blob(blob)?;
        if rec.record_type != RECORD_TYPE_CHANNEL || rec.file_hash != *expected_channel_id {
            return None;
        }
        if !rec.channel_store_ok() {
            return None;
        }
        let meta = rec.channel.as_ref()?;
        if meta.kind != CHANNEL_KIND_PRESENCE {
            return None;
        }
        if private_room && (!meta.is_private() || meta.extra.len() == 32) {
            return None;
        }
        let (noise_pub, nickname, sealed_languages) = channel::decode_presence_extra(
            content_key,
            expected_channel_id,
            &meta.extra,
            &rec.file_name,
        )?;
        let languages = match sealed_languages {
            Some((first, second)) => ChannelLanguages::from_wire_ids(first, second),
            None => ChannelLanguages::new(
                channel_language_from_file_size(rec.file_size),
                channel_second_language_from_file_size(rec.file_size),
            ),
        };
        Some(ChannelPresenceMember {
            publisher_key: rec.publisher_key,
            nickname,
            timestamp: rec.timestamp,
            signed_at: rec.timestamp,
            noise_pub,
            departed: meta.is_departed(),
            language: languages.primary,
            language2: languages.secondary,
        })
    }

    /// Parse a v2 presence blob for a private room sealed under `join_secret`,
    /// whose room-blind key ([`channel::presence_room_blind`]) the caller passes
    /// in, since it costs a scalar multiplication and is the same for every
    /// blob of one walk. The member returned is the one the seal names, and
    /// only once their binding to this record verifies; `publisher_key` is
    /// their long-term key, not the pseudonym that signed the record.
    pub fn parse_channel_presence_member_v2(
        blob: &[u8],
        channel_id: &[u8; 16],
        join_secret: &[u8; 32],
        room_blind: &([u8; 16], [u8; 32]),
    ) -> Option<ChannelPresenceMember> {
        let (blind_id, blind_pub) = room_blind;
        // `file_hash`, before paying for the signature: every v1 record and
        // every other room's v2 record differs here.
        if blob.get(17..33) != Some(&blind_id[..]) {
            return None;
        }
        let rec = Self::from_value_blob(blob)?;
        if rec.record_type != RECORD_TYPE_CHANNEL
            || rec.file_hash != *blind_id
            || rec.ember_file_hash != *blind_pub
            || !rec.channel_store_ok()
        {
            return None;
        }
        let meta = rec.channel.as_ref()?;
        if meta.kind != CHANNEL_KIND_PRESENCE || !meta.is_private() {
            return None;
        }
        let epoch = channel::presence_epoch(rec.timestamp);
        if rec.keyword_hash != channel::presence_key(channel_id, join_secret, epoch) {
            return None;
        }
        let opened = channel::decode_presence_extra_v2(
            &channel::content_key(join_secret),
            channel_id,
            &rec.publisher_key,
            &meta.extra,
            epoch,
            meta.is_departed(),
            rec.timestamp,
        )?;
        let languages = ChannelLanguages::from_wire_ids(opened.language, opened.language2);
        Some(ChannelPresenceMember {
            publisher_key: opened.member_pubkey,
            nickname: opened.nickname,
            timestamp: rec.timestamp,
            signed_at: rec.timestamp,
            noise_pub: opened.noise_pub,
            departed: meta.is_departed(),
            language: languages.primary,
            language2: languages.secondary,
        })
    }

    /// Parse an owner-signed moderation blob. Topic lives in `file_name`;
    /// welcome and the ban list are in the trailer extra.
    pub fn parse_channel_moderation(
        blob: &[u8],
        expected_channel_id: &[u8; 16],
    ) -> Option<ChannelModeration> {
        let rec = Self::from_value_blob(blob)?;
        if rec.record_type != RECORD_TYPE_CHANNEL || rec.file_hash != *expected_channel_id {
            return None;
        }
        if !rec.channel_store_ok() {
            return None;
        }
        let meta = rec.channel.as_ref()?;
        if meta.kind != CHANNEL_KIND_MODERATION {
            return None;
        }
        let (welcome, banned_pubkeys, moderator_pubkeys, mut tail) =
            decode_moderation_extra(&meta.extra)?;
        tail.language = channel_language_from_file_size(rec.file_size);
        Some(ChannelModeration {
            topic: rec.file_name,
            welcome,
            banned_pubkeys,
            moderator_pubkeys,
            tail,
            timestamp: rec.timestamp,
            publisher_key: rec.publisher_key,
            signature: rec.signature,
            private: meta.flags & CHANNEL_FLAG_PRIVATE != 0,
        })
    }

    /// Parse an owner-signed handoff blob for `expected_channel_id` (the old id).
    pub fn parse_channel_handoff(
        blob: &[u8],
        expected_channel_id: &[u8; 16],
    ) -> Option<ChannelHandoff> {
        let rec = Self::from_value_blob(blob)?;
        if rec.record_type != RECORD_TYPE_CHANNEL || rec.file_hash != *expected_channel_id {
            return None;
        }
        if !rec.channel_store_ok() {
            return None;
        }
        let meta = rec.channel.as_ref()?;
        if meta.kind != CHANNEL_KIND_HANDOFF {
            return None;
        }
        let (version, successor_pubkey, successor_channel_id, flags) =
            channel::decode_handoff_extra(&meta.extra)?;
        Some(ChannelHandoff {
            version,
            successor_pubkey,
            successor_channel_id,
            flags,
            timestamp: rec.timestamp,
            publisher_key: rec.publisher_key,
        })
    }

    /// Whether a `FOUND_VALUE` blob is still within its life by the storer's
    /// rule, with slack for the searcher's own clock. A responder is not a
    /// storer and need not have applied it, so a search checks for itself: an
    /// expired source record names an address that may belong to someone else
    /// by now, and an expired keyword record a file its publisher has stopped
    /// sharing.
    pub fn value_blob_is_current(blob: &[u8], now_unix: i64) -> bool {
        blob.len() >= 64 && super::store::record_is_current(&blob[..blob.len() - 64], now_unix)
    }

    /// Whether `blob` carries a signature its embedded publisher key really
    /// made, without building the record.
    ///
    /// [`Self::from_value_blob`] answers the same question, but allocates a
    /// `String` for the name and copies the body to do it. A search asks this
    /// of every blob a peer offers and keeps none of the parsed fields, so it
    /// takes the verdict alone; whoever consumes the result parses properly.
    ///
    /// The framing checks mirror [`Self::from_wire`] on purpose: a blob that
    /// would be refused there has to be refused here too, or it wins a result
    /// slot only to be dropped at the far end.
    pub fn value_blob_is_authentic(blob: &[u8]) -> bool {
        if blob.len() < 115 + 64 {
            return false;
        }
        let (data, sig_bytes) = blob.split_at(blob.len() - 64);
        let name_len = u16::from_le_bytes([data[113], data[114]]) as usize;
        if data.len() < 115 + name_len {
            return false;
        }
        if data[0] == RECORD_TYPE_SOURCE && decode_source_contact(data, 115 + name_len).is_none() {
            return false;
        }
        if matches!(data[0], RECORD_TYPE_CHANNEL | RECORD_TYPE_FEED | RECORD_TYPE_FEED_LISTING)
            && !channel_trailer_len(data, name_len)
                .is_some_and(|n| data.len() == 115 + name_len + n)
        {
            return false;
        }
        let (Ok(signature), Ok(publisher_key)) = (
            <[u8; 64]>::try_from(sig_bytes),
            <[u8; 32]>::try_from(&data[73..105]),
        ) else {
            return false;
        };
        crypto::verifying_key_from_bytes(&publisher_key)
            .is_some_and(|pk| crypto::verify(&pk, data, &signature))
    }

    /// Parse a signed record from raw data + signature.
    pub fn from_wire(data: &[u8], signature: [u8; 64]) -> Option<Self> {
        let parsed = Self::parse_unverified(data, signature)?;
        parsed.verify().then_some(parsed)
    }

    /// Parse a record body's structure **without checking its signature**.
    ///
    /// Everything returned is derived from `data` alone, so it says nothing
    /// about who wrote it: a caller that does not verify must not act on the
    /// identity fields. It exists for callers that verify separately — and
    /// would otherwise pay twice. `DhtStore::restore` is one: it runs
    /// synchronously at startup against a 20,000-record ceiling sized on one
    /// Ed25519 check each, so a second one per record is a real launch cost
    /// rather than a micro-optimisation. The inbound STORE and `PROXY_STORE`
    /// paths are the other: they refuse on these fields first and call
    /// [`Self::verify`] only for a record that survives, so junk costs no
    /// signature check at all.
    pub fn parse_unverified(data: &[u8], signature: [u8; 64]) -> Option<Self> {
        // Minimum: type(1) + kw_hash(16) + file_hash(16) + ember_hash(32) +
        //          size(8) + pub_key(32) + timestamp(8) + name_len(2) = 115
        if data.len() < 115 {
            return None;
        }

        let record_type = data[0];
        let mut keyword_hash = [0u8; 16];
        keyword_hash.copy_from_slice(&data[1..17]);
        let mut file_hash = [0u8; 16];
        file_hash.copy_from_slice(&data[17..33]);
        let mut ember_file_hash = [0u8; 32];
        ember_file_hash.copy_from_slice(&data[33..65]);
        let file_size = u64::from_le_bytes(data[65..73].try_into().ok()?);
        let mut publisher_key = [0u8; 32];
        publisher_key.copy_from_slice(&data[73..105]);
        let timestamp = i64::from_le_bytes(data[105..113].try_into().ok()?);
        let name_len = u16::from_le_bytes(data[113..115].try_into().ok()?) as usize;

        if data.len() < 115 + name_len {
            return None;
        }
        let file_name = String::from_utf8_lossy(&data[115..115 + name_len]).to_string();

        // Source records carry a fixed-size trailing contact block. Reject a
        // source record that doesn't carry it (truncated/forged) rather than
        // silently treating it as contactless.
        let source_contact = if record_type == RECORD_TYPE_SOURCE {
            let off = 115 + name_len;
            Some(decode_source_contact(data, off)?)
        } else {
            None
        };

        let channel = if record_type == RECORD_TYPE_CHANNEL {
            let off = 115 + name_len;
            let trailer_len = channel_trailer_len(data, name_len)?;
            if data.len() != off + trailer_len {
                return None;
            }
            if data[off] != CHANNEL_TRAILER_VERSION {
                return None;
            }
            let extra_len = u16::from_le_bytes([data[off + 1], data[off + 2]]) as usize;
            Some(ChannelRecordMeta {
                kind: (file_size & 0xff) as u8,
                flags: ((file_size >> 8) & 0xff) as u8,
                extra: data[off + 3..off + 3 + extra_len].to_vec(),
            })
        } else {
            None
        };
        // A feed head and a feed listing carry the same trailer framing, read
        // on demand by `feed_head` and `feed_listing`; its shape is checked
        // here so a malformed one is not a record at all.
        if record_type == RECORD_TYPE_FEED || record_type == RECORD_TYPE_FEED_LISTING {
            let off = 115 + name_len;
            let trailer_len = channel_trailer_len(data, name_len)?;
            if data.len() != off + trailer_len || data[off] != CHANNEL_TRAILER_VERSION {
                return None;
            }
        }

        // Keyword records only: on the other types these bytes are the contact
        // block or the channel trailer read above. Absent for every record
        // written before the block existed, which is the whole body of the
        // network today — hence `Option` rather than a default.
        let media = if record_type == RECORD_TYPE_KEYWORD {
            data.get(115 + name_len..).and_then(decode_media_trailer)
        } else {
            None
        };

        Some(Self {
            record_type,
            keyword_hash,
            file_hash,
            ember_file_hash,
            file_size,
            file_name,
            publisher_key,
            timestamp,
            data: data.to_vec(),
            signature,
            media,
            source_contact,
            channel,
        })
    }
}

fn channel_trailer_len(data: &[u8], name_len: usize) -> Option<usize> {
    let off = 115 + name_len;
    if data.len() < off + CHANNEL_TRAILER_MIN_LEN {
        return None;
    }
    let extra_len = u16::from_le_bytes([data[off + 1], data[off + 2]]) as usize;
    Some(CHANNEL_TRAILER_MIN_LEN + extra_len)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The owner-signed facts appended to a moderation record after its original
/// three fields.
///
/// Encoded as an append-only run in declaration order, each field readable only
/// if the whole of it is present. Any prefix is valid, so a reader accepts
/// every version of the record ever published and a writer never has to
/// coordinate with one; a *partial* field is malformed, not old.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModerationTail {
    /// The owner's own user identity. Lets any member refuse a moderator's ban
    /// aimed at the owner — nothing else on the wire identifies them.
    pub owner_pubkey: Option<[u8; 32]>,
    /// Current content-key epoch, so a member can tell they are behind and go
    /// looking for the epoch record sealed to them.
    pub key_epoch: Option<u64>,
    /// Who may take the room over if the owner goes quiet.
    ///
    /// All zeros means "explicitly nobody", which is not the same as absent: a
    /// current build always writes this field, so zeros are how an owner
    /// *withdraws* a nomination. Without that distinction there is no way to
    /// clear one — stopping at `None` would truncate the field away, and a
    /// reader cannot tell a truncated tail from a withdrawal, so members would
    /// honour a nominee the owner had already dropped.
    pub successor_nominee: Option<[u8; 32]>,
    /// How long the owner must be silent before that claim is honoured.
    pub claim_after_days: Option<u16>,
    /// Whether only the owner may hand out invites.
    ///
    /// A guardrail against a careless member re-sharing the key, not a control
    /// against a hostile one: every member necessarily holds the key already,
    /// so a patched client could still mint. Absent means the room predates
    /// the field, which reads as "anyone", the behaviour it had then.
    pub invites_owner_only: Option<bool>,
    /// Seconds a member must wait between messages, or absent for no limit.
    ///
    /// Owner-set and opt-in, which is the whole point: an automatic throttle
    /// misfires on the newcomer saying hello, where a human turning this on has
    /// already decided the room needs it. Enforced by each sender declining to
    /// publish, so like [`Self::invites_owner_only`] it is a guardrail against
    /// a flood of ordinary clients rather than against a patched one.
    ///
    /// Unlike the two fields above this one is left absent when off rather than
    /// written as zero, and that is deliberate. Absent and zero mean the same
    /// thing here — there is no withdrawal to distinguish, because going back
    /// to "no limit" *is* the absent state — and builds that predate the field
    /// refuse a tail with bytes they cannot place. Writing it unconditionally
    /// would push every room's snapshot past what those builds accept and cost
    /// them the whole record. This way the wire is byte-identical for every
    /// room that never turns it on.
    pub slow_mode_secs: Option<u16>,
    /// The room's name: carried once its owner has renamed it, and from 1.7.5
    /// in every new room's first snapshot too, which is where recovering the
    /// room from the identity alone reads it back.
    ///
    /// A member learns the name once, from the invite or listing they joined
    /// through, and nothing else ever corrects it; this is how a rename reaches
    /// them. Absent for an older room never renamed, for the same reason as
    /// [`Self::slow_mode_secs`]: builds from before 1.6.0 refuse tail bytes
    /// they cannot place, and this field forces the one before it onto the
    /// wire. Those builds lose a renamed or new room's snapshot until they
    /// update, and nothing changes for any other room. Encoded as a length byte and
    /// at most [`CHANNEL_NAME_MAX`] bytes of UTF-8; a length of zero means no
    /// name is carried, which is how a later field is written without one.
    pub room_name: Option<String>,
    /// Only the owner and the moderators named in this snapshot may post.
    ///
    /// A guardrail like [`Self::slow_mode_secs`], enforced by each sender
    /// declining to publish: receivers keep storing whatever arrives. Deciding
    /// on receipt would need to know when the policy took effect and who was a
    /// moderator at the time a line was written, and this record carries
    /// neither — only the state as of its own signing. Members learn a change
    /// minutes apart, so a receiver judging by what it holds now would drop an
    /// honest line one member accepted, or an ex-moderator's announcement
    /// replayed to a newcomer, and the room would split over what was said.
    ///
    /// Written only when on, or as an explicit `false` when pins follow it, so
    /// a room that never uses it publishes the tail it did before. Absent reads
    /// as off, as for slow mode.
    ///
    /// Older builds, like for [`Self::room_name`]: 1.6.x stops reading after
    /// slow mode, so its members keep the rest of the snapshot but neither see
    /// the pins nor decline to post — and since nothing filters on receipt,
    /// what they post is shown to everyone. Builds before 1.6.0 refuse tail
    /// bytes they cannot place and lose the room's snapshot until they update.
    pub announce_only: Option<bool>,
    /// Gossip ids of the messages the owner has pinned, oldest pin first.
    ///
    /// Encoded as a count byte and that many 16-byte ids. The count and the
    /// field before it are in the compile-time budget; the entries are not,
    /// because the worst-case snapshot leaves one spare byte and reserving
    /// even one pin would mean shrinking the welcome or a list below what
    /// rooms already publish. Instead a record carries as many of the newest
    /// pins as fit beside everything else ([`moderation_pin_capacity`]) and
    /// sheds the oldest first, so a new ban always wins over an old pin. A room
    /// short of the maximum on every other front — nearly all of them — has
    /// room for [`CHANNEL_PIN_MAX`].
    ///
    /// Empty means none, and nothing is written, as for slow mode.
    pub pinned_msg_ids: Vec<[u8; CHANNEL_PIN_ID_LEN]>,
    /// The language the owner expects the room to be held in, shown beside
    /// its name. Advisory: nothing is filtered on it.
    ///
    /// Not part of the encoded tail: [`SignedRecord::channel_moderation`]
    /// writes it into the record's `file_size` (see
    /// [`channel_language_from_file_size`]) and
    /// [`SignedRecord::parse_channel_moderation`] reads it back, so it costs
    /// the tail's byte budget nothing and every build that reads a snapshot
    /// today keeps reading it. The public index record carries it the same
    /// way, which is what lets Discover show it before anyone joins.
    pub language: Option<&'static str>,
}

impl ModerationTail {
    fn encode(&self, out: &mut Vec<u8>) {
        // Stops at the first absent field: a later field cannot be located
        // without the earlier ones, so writing one alone would be unreadable.
        let Some(owner) = self.owner_pubkey else {
            return;
        };
        out.extend_from_slice(&owner);
        let Some(epoch) = self.key_epoch else {
            return;
        };
        out.extend_from_slice(&epoch.to_le_bytes());
        let Some(nominee) = self.successor_nominee else {
            return;
        };
        out.extend_from_slice(&nominee);
        let Some(days) = self.claim_after_days else {
            return;
        };
        out.extend_from_slice(&days.to_le_bytes());
        let Some(owner_only) = self.invites_owner_only else {
            return;
        };
        out.push(u8::from(owner_only));
        let pins = self.pins_to_encode();
        let announce = self.announce_only == Some(true);
        let later = announce || !pins.is_empty();
        // A later field needs the one before it written to be located, so a
        // room with a name, an announce flag or pins and no slow mode writes an
        // explicit zero, which reads as "off" exactly as absence does.
        let Some(slow) = self
            .slow_mode_secs
            .or_else(|| (self.room_name.is_some() || later).then_some(0))
        else {
            return;
        };
        out.extend_from_slice(&slow.to_le_bytes());
        let name = truncate_utf8(self.room_name.as_deref().unwrap_or(""), CHANNEL_NAME_MAX);
        if name.is_empty() && !later {
            return;
        }
        // Zero-length when there is no name: "no name carried".
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        if !later {
            return;
        }
        out.push(u8::from(announce));
        if pins.is_empty() {
            return;
        }
        out.push(pins.len() as u8);
        for id in pins {
            out.extend_from_slice(id);
        }
    }

    /// The newest [`CHANNEL_PIN_MAX`] pins, which is all a record ever carries.
    fn pins_to_encode(&self) -> &[[u8; CHANNEL_PIN_ID_LEN]] {
        let ids = &self.pinned_msg_ids;
        &ids[ids.len().saturating_sub(CHANNEL_PIN_MAX)..]
    }

    fn decode(mut rest: &[u8]) -> Option<Self> {
        let mut tail = Self::default();
        if rest.is_empty() {
            return Some(tail);
        }
        if rest.len() < 32 {
            return None;
        }
        let mut owner = [0u8; 32];
        owner.copy_from_slice(&rest[..32]);
        tail.owner_pubkey = Some(owner);
        rest = &rest[32..];
        if rest.is_empty() {
            return Some(tail);
        }
        if rest.len() < 8 {
            return None;
        }
        tail.key_epoch = Some(u64::from_le_bytes(rest[..8].try_into().ok()?));
        rest = &rest[8..];
        if rest.is_empty() {
            return Some(tail);
        }
        if rest.len() < 32 {
            return None;
        }
        let mut nominee = [0u8; 32];
        nominee.copy_from_slice(&rest[..32]);
        tail.successor_nominee = Some(nominee);
        rest = &rest[32..];
        if rest.is_empty() {
            return Some(tail);
        }
        if rest.len() < 2 {
            return None;
        }
        tail.claim_after_days = Some(u16::from_le_bytes(rest[..2].try_into().ok()?));
        rest = &rest[2..];
        if rest.is_empty() {
            return Some(tail);
        }
        tail.invites_owner_only = Some(rest[0] != 0);
        rest = &rest[1..];
        if rest.is_empty() {
            return Some(tail);
        }
        if rest.len() < 2 {
            return None;
        }
        tail.slow_mode_secs = Some(u16::from_le_bytes(rest[..2].try_into().ok()?));
        rest = &rest[2..];
        if rest.is_empty() {
            return Some(tail);
        }
        // A zero length is "no name carried": how a writer with a later field
        // to place skips this one without inventing a rename.
        let name_len = usize::from(rest[0]);
        if rest.len() < 1 + name_len {
            return None;
        }
        // A name this build would not have written — longer than it allows,
        // say from a later build that raised the limit — is read as absent
        // rather than as a malformed record. The bytes are all there, so the
        // fields after it still decode, and refusing would cost members the
        // whole snapshot (bans, epoch, nominee) over one display string.
        if name_len > 0 && name_len <= CHANNEL_NAME_MAX {
            tail.room_name = std::str::from_utf8(&rest[1..1 + name_len]).ok().map(str::to_string);
        }
        rest = &rest[1 + name_len..];
        if rest.is_empty() {
            return Some(tail);
        }
        tail.announce_only = Some(rest[0] != 0);
        rest = &rest[1..];
        if rest.is_empty() {
            return Some(tail);
        }
        // The count is not checked against `CHANNEL_PIN_MAX`: a later build
        // allowed more would otherwise cost this one the whole snapshot. Only
        // the newest this build shows are kept.
        let pin_count = usize::from(rest[0]);
        let pins_end = 1 + pin_count * CHANNEL_PIN_ID_LEN;
        if rest.len() < pins_end {
            return None;
        }
        for &id in rest[1..pins_end].as_chunks::<CHANNEL_PIN_ID_LEN>().0 {
            // A repeat is one pin, where it was first placed.
            if !tail.pinned_msg_ids.contains(&id) {
                tail.pinned_msg_ids.push(id);
            }
        }
        let excess = tail.pinned_msg_ids.len().saturating_sub(CHANNEL_PIN_MAX);
        tail.pinned_msg_ids.drain(..excess);
        // Anything past the last field this build knows is a newer one's
        // addition, and is ignored rather than refused. A moderation record is
        // a whole governance snapshot, so rejecting it over an unreadable
        // trailing field would drop the topic, both lists, and the owner key
        // that lets members refuse a moderator's ban aimed at the owner — a far
        // worse outcome than not knowing one new fact. A *partial* known field
        // above is still malformed, because that one would be misread rather
        // than skipped.
        Some(tail)
    }
}

fn decode_epoch_extra(extra: &[u8]) -> Option<([u8; 32], i64, &[u8])> {
    if extra.len() <= EPOCH_EXTRA_PREFIX_LEN {
        return None;
    }
    let mut member = [0u8; 32];
    member.copy_from_slice(&extra[..32]);
    let epoch = i64::from_le_bytes(extra[32..EPOCH_EXTRA_PREFIX_LEN].try_into().ok()?);
    if epoch < 0 {
        return None;
    }
    Some((member, epoch, &extra[EPOCH_EXTRA_PREFIX_LEN..]))
}

#[cfg(test)]
mod moderation_budget_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    /// The worst case the byte budget has to cover, so **every** field is
    /// present. Leaving one out silently shrinks what these tests measure:
    /// this fixture stopped naming `invites_owner_only` when that field was
    /// added, and the budget below went a byte short without anything failing.
    fn tail() -> ModerationTail {
        ModerationTail {
            owner_pubkey: Some([0x11; 32]),
            key_epoch: Some(7),
            successor_nominee: Some([0x22; 32]),
            claim_after_days: Some(30),
            invites_owner_only: Some(true),
            slow_mode_secs: Some(300),
            room_name: Some("n".repeat(CHANNEL_NAME_MAX)),
            announce_only: Some(true),
            pinned_msg_ids: vec![[0x31; 16], [0x32; 16], [0x33; 16]],
            language: None,
        }
    }

    /// The constant the compile-time budget assert is written against, which
    /// counts every field but the pin entries; those cost 16 bytes each on top.
    #[test]
    fn a_full_tail_encodes_to_the_length_the_budget_assumes() {
        let mut out = Vec::new();
        tail().encode(&mut out);
        assert_eq!(out.len(), MODERATION_TAIL_MAX_LEN + CHANNEL_PIN_MAX * CHANNEL_PIN_ID_LEN);

        // One pin keeps the count byte the budget reserves.
        let one_pin = ModerationTail {
            pinned_msg_ids: vec![[0x31; 16]],
            ..tail()
        };
        let mut out = Vec::new();
        one_pin.encode(&mut out);
        assert_eq!(out.len(), MODERATION_TAIL_MAX_LEN + CHANNEL_PIN_ID_LEN);

        // No pins: the count byte is not written, so the budget over-reserves
        // by exactly that one byte.
        let no_pins = ModerationTail {
            pinned_msg_ids: Vec::new(),
            ..tail()
        };
        let mut out = Vec::new();
        no_pins.encode(&mut out);
        assert_eq!(out.len(), MODERATION_TAIL_MAX_LEN - 1);
    }

    /// The language rides in `file_size`, not the tail: every trailer byte is
    /// unchanged by it, and a reader that only looks at the kind and flag
    /// bytes — every released build — sees the record it always did.
    #[test]
    fn the_language_rides_in_file_size_and_leaves_the_trailer_alone() {
        let ident = crate::network::ember::channel::ChannelIdentity::generate();
        let plain = SignedRecord::channel_moderation(
            "t", "w", &[], &[], &tail(), ident.channel_id, ident.pubkey, false, &ident.signing_key,
        )
        .expect("fits");
        let tagged = SignedRecord::channel_moderation(
            "t",
            "w",
            &[],
            &[],
            &ModerationTail {
                language: Some("ja"),
                ..tail()
            },
            ident.channel_id,
            ident.pubkey,
            false,
            &ident.signing_key,
        )
        .expect("fits");
        assert_eq!(plain.data.len(), tagged.data.len(), "no trailer byte is spent on it");
        let (plain_meta, tagged_meta) = (plain.channel.unwrap(), tagged.channel.unwrap());
        assert_eq!(plain_meta.extra, tagged_meta.extra);
        assert_eq!(plain_meta.kind, tagged_meta.kind);
        assert_eq!(plain_meta.flags, tagged_meta.flags);
        assert_eq!(channel_kind_from_data(&tagged.data), Some(CHANNEL_KIND_MODERATION));
        assert_eq!(channel_flags_from_data(&tagged.data), Some(0));

        let parsed = SignedRecord::parse_channel_moderation(&[tagged.data.clone(), tagged.signature.to_vec()].concat(), &ident.channel_id)
            .expect("parses");
        assert_eq!(parsed.tail.language, Some("ja"));
        let parsed = SignedRecord::parse_channel_moderation(&[plain.data.clone(), plain.signature.to_vec()].concat(), &ident.channel_id)
            .expect("parses");
        assert_eq!(parsed.tail.language, None);

        let index = SignedRecord::channel_index(
            "Lobby", ident.channel_id, ident.pubkey, false, Some("de"), &ident.signing_key,
        );
        assert!(index.channel_store_ok());
        assert_eq!(channel_language_from_file_size(index.file_size), Some("de"));
        assert_eq!(index.channel.as_ref().unwrap().kind, CHANNEL_KIND_INDEX);
        let reread = SignedRecord::from_value_blob(&[index.data.clone(), index.signature.to_vec()].concat()).expect("reparses");
        assert_eq!(channel_language_from_file_size(reread.file_size), Some("de"));
    }

    #[test]
    fn language_wire_ids_are_stable_and_unknown_ones_read_as_none() {
        let with = |id: u64| pack_channel_file_size(CHANNEL_KIND_INDEX, 0) | (id << 16);
        assert_eq!(channel_language_from_file_size(with(0)), None);
        assert_eq!(channel_language_from_file_size(with(1)), Some("en"));
        assert_eq!(channel_language_from_file_size(with(255)), None);
        assert_eq!(channel_language_from_file_size(pack_channel_file_size(CHANNEL_KIND_INDEX, 1)), None);
        for code in CHANNEL_LANGUAGES {
            let packed = pack_channel_file_size_with_language(CHANNEL_KIND_INDEX, 1, Some(code));
            assert_eq!(channel_language_from_file_size(packed), Some(*code));
            assert_eq!(packed & 0xffff, pack_channel_file_size(CHANNEL_KIND_INDEX, 1));
        }
        assert_eq!(channel_language_wire_id("xx"), 0);
    }

    /// The slack the budget comment claims, so the next field added knows what
    /// it has to work with.
    #[test]
    fn the_worst_case_snapshot_leaves_one_byte() {
        let worst = RECORD_HEADER_LEN
            + CHANNEL_NAME_MAX
            + CHANNEL_TRAILER_MIN_LEN
            + MODERATION_EXTRA_FIXED_LEN
            + CHANNEL_WELCOME_MAX
            + 32 * (CHANNEL_BAN_LIST_MAX + CHANNEL_MOD_LIST_MAX);
        assert_eq!(messages::MAX_STORE_RECORD_BYTES, 1165);
        assert_eq!(worst, 1164);
    }

    /// A room at every other maximum has no room left for a pin, so its pins
    /// are shed — oldest first — and the record still publishes whole.
    #[test]
    fn pins_give_way_to_the_rest_of_a_full_snapshot() {
        let topic = "t".repeat(CHANNEL_NAME_MAX);
        let welcome = "w".repeat(CHANNEL_WELCOME_MAX);
        let bans = vec![[0xAA; 32]; CHANNEL_BAN_LIST_MAX];
        let mods = vec![[0xBB; 32]; CHANNEL_MOD_LIST_MAX];
        assert_eq!(moderation_pin_capacity(&topic, &welcome, &bans, &mods, &tail()), 0);
        let fitted = fit_moderation_pins(&topic, &welcome, &bans, &mods, &tail());
        assert!(fitted.pinned_msg_ids.is_empty());
        assert_eq!(fitted.announce_only, Some(true), "only pins are shed");

        // Two bans short of the cap frees 64 bytes: three pins' worth at 48.
        let fewer = &bans[..CHANNEL_BAN_LIST_MAX - 2];
        assert_eq!(moderation_pin_capacity(&topic, &welcome, fewer, &mods, &tail()), 3);
        // One short frees 32 plus the byte of slack: two pins, not three.
        let one_fewer = &bans[..CHANNEL_BAN_LIST_MAX - 1];
        assert_eq!(moderation_pin_capacity(&topic, &welcome, one_fewer, &mods, &tail()), 2);
        let fitted = fit_moderation_pins(&topic, &welcome, one_fewer, &mods, &tail());
        assert_eq!(
            fitted.pinned_msg_ids,
            vec![[0x32; 16], [0x33; 16]],
            "the newest pins survive"
        );
        // A welcome 20 bytes short of full leaves 21: exactly one pin.
        let shorter = "w".repeat(CHANNEL_WELCOME_MAX - 20);
        assert_eq!(moderation_pin_capacity(&topic, &shorter, &bans, &mods, &tail()), 1);

        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let record = SignedRecord::channel_moderation(
            &topic, &shorter, &bans, &mods, &tail(), [0x33; 16], [0x44; 32], false, &sk,
        )
        .expect("shedding pins keeps the record publishable");
        assert!(record.data.len() <= messages::MAX_STORE_RECORD_BYTES);
        let meta = record.channel.as_ref().expect("channel meta");
        let (_, _, _, decoded) = decode_moderation_extra(&meta.extra).expect("decodes");
        assert_eq!(decoded.pinned_msg_ids, vec![[0x33; 16]]);
    }

    /// An ordinary room — a topic, a short welcome, a ban or two — carries
    /// every pin the owner is allowed.
    #[test]
    fn a_typical_room_carries_every_pin() {
        let bans = vec![[0xAA; 32]; 2];
        assert_eq!(
            moderation_pin_capacity("Lobby", "Be kind.", &bans, &[], &tail()),
            CHANNEL_PIN_MAX
        );
        assert_eq!(
            fit_moderation_pins("Lobby", "Be kind.", &bans, &[], &tail()),
            tail()
        );
    }

    /// Everything the advertised maxima allow, at once, has to fit — that is
    /// what the `const _: () = assert!` beside them pins, and this is the
    /// runtime half showing the encoder really produces what it predicts.
    #[test]
    fn the_advertised_maxima_fit_one_record() {
        let topic = "t".repeat(CHANNEL_NAME_MAX);
        let welcome = "w".repeat(CHANNEL_WELCOME_MAX);
        let bans = vec![[0xAA; 32]; CHANNEL_BAN_LIST_MAX];
        let mods = vec![[0xBB; 32]; CHANNEL_MOD_LIST_MAX];
        assert!(moderation_snapshot_fits(
            &topic, &welcome, &bans, &mods, &tail()
        ));

        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let record = SignedRecord::channel_moderation(
            &topic,
            &welcome,
            &bans,
            &mods,
            &tail(),
            [0x33; 16],
            [0x44; 32],
            false,
            &sk,
        )
        .expect("the advertised maxima must be publishable");
        assert!(record.data.len() <= messages::MAX_STORE_RECORD_BYTES);
    }

    /// More bans than the cap is reported as not fitting, because the encoder
    /// would drop the surplus and the room would go on believing it had banned
    /// them. The record itself still publishes — a governance snapshot that
    /// lapses entirely is far worse than one missing its newest entries — so
    /// the caller has to be the one to refuse.
    #[test]
    fn a_snapshot_that_would_be_truncated_does_not_count_as_fitting() {
        let bans = vec![[0xAA; 32]; CHANNEL_BAN_LIST_MAX + 1];
        let welcome = "w".repeat(CHANNEL_WELCOME_MAX);
        assert!(!moderation_snapshot_fits(
            "topic",
            &welcome,
            &bans,
            &[],
            &tail()
        ));

        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let record = SignedRecord::channel_moderation(
            "topic",
            &welcome,
            &bans,
            &[],
            &tail(),
            [0x33; 16],
            [0x44; 32],
            false,
            &sk,
        )
        .expect("a truncated snapshot still publishes rather than lapsing");
        assert!(record.data.len() <= messages::MAX_STORE_RECORD_BYTES);

        // An over-long welcome is caught the same way.
        assert!(!moderation_snapshot_fits(
            "topic",
            &"w".repeat(CHANNEL_WELCOME_MAX + 1),
            &[],
            &[],
            &tail()
        ));
    }

    /// The channel trailer used to be written after the name was clamped, so a
    /// record could be trimmed to "fit" and then overrun anyway.
    #[test]
    fn the_name_clamp_accounts_for_the_channel_trailer() {
        let sk = SigningKey::from_bytes(&[3u8; 32]);
        let welcome = "w".repeat(CHANNEL_WELCOME_MAX);
        let bans = vec![[0xAA; 32]; CHANNEL_BAN_LIST_MAX];
        let record = SignedRecord::channel_moderation(
            &"n".repeat(CHANNEL_NAME_MAX),
            &welcome,
            &bans,
            &[],
            &tail(),
            [0x55; 16],
            [0x66; 32],
            false,
            &sk,
        )
        .expect("fits");
        assert!(
            record.data.len() <= messages::MAX_STORE_RECORD_BYTES,
            "body of {} bytes overran the {}-byte store cap",
            record.data.len(),
            messages::MAX_STORE_RECORD_BYTES
        );
    }
}

/// Whether a moderation snapshot would be published *whole*.
///
/// `false` means something would be silently dropped on the way out —
/// [`encode_moderation_extra`] truncates the welcome and both lists to the
/// advertised maxima, which keeps a room publishable but quietly stops
/// enforcing the entries past the cut. Callers use this to refuse the edit and
/// say so, instead of reporting success for a ban that will never take effect.
///
/// Both halves are checked because they fail differently. Exceeding a list
/// maximum is silent truncation; exceeding the byte budget is a record the
/// network refuses outright. The maxima are pinned to fit the budget by the
/// assert beside them, so the second half only bites if those constants are
/// ever changed apart — which is exactly when a caller would want to know.
pub fn moderation_snapshot_fits(
    topic: &str,
    welcome: &str,
    banned_pubkeys: &[[u8; 32]],
    moderator_pubkeys: &[[u8; 32]],
    tail: &ModerationTail,
) -> bool {
    if banned_pubkeys.len() > CHANNEL_BAN_LIST_MAX
        || moderator_pubkeys.len() > CHANNEL_MOD_LIST_MAX
        || welcome.len() > CHANNEL_WELCOME_MAX
    {
        return false;
    }
    // Pins are shed before this is measured, the same way the record is built,
    // so a pin is never the reason a ban or a welcome edit is refused.
    let tail = fit_moderation_pins(topic, welcome, banned_pubkeys, moderator_pubkeys, tail);
    moderation_record_len(topic, welcome, banned_pubkeys, moderator_pubkeys, &tail)
        <= messages::MAX_STORE_RECORD_BYTES
}

fn moderation_record_len(
    topic: &str,
    welcome: &str,
    banned_pubkeys: &[[u8; 32]],
    moderator_pubkeys: &[[u8; 32]],
    tail: &ModerationTail,
) -> usize {
    let topic_len = truncate_utf8(topic, CHANNEL_NAME_MAX).len();
    let extra = encode_moderation_extra(welcome, banned_pubkeys, moderator_pubkeys, tail);
    RECORD_HEADER_LEN + topic_len + CHANNEL_TRAILER_MIN_LEN + extra.len()
}

/// How many pins a moderation record for this snapshot has room for, up to
/// [`CHANNEL_PIN_MAX`], whatever `tail` itself holds.
///
/// Pins are the one part of the snapshot without a reserved share of the
/// record (see [`ModerationTail::pinned_msg_ids`]), so an owner pinning a
/// message needs to hear "no room" up front rather than find the pin shed.
pub fn moderation_pin_capacity(
    topic: &str,
    welcome: &str,
    banned_pubkeys: &[[u8; 32]],
    moderator_pubkeys: &[[u8; 32]],
    tail: &ModerationTail,
) -> usize {
    let mut probe = tail.clone();
    for count in (1..=CHANNEL_PIN_MAX).rev() {
        // Distinct ids so the probe measures exactly what `count` real pins
        // would cost; their values do not matter.
        probe.pinned_msg_ids = (0..count as u8).map(|i| [i; CHANNEL_PIN_ID_LEN]).collect();
        if moderation_record_len(topic, welcome, banned_pubkeys, moderator_pubkeys, &probe)
            <= messages::MAX_STORE_RECORD_BYTES
        {
            return count;
        }
    }
    0
}

/// `tail` as a record for this snapshot will carry it: the newest pins that
/// fit, the oldest shed first. What the owner stores locally after a commit,
/// so their pin bar shows what members will see.
pub fn fit_moderation_pins(
    topic: &str,
    welcome: &str,
    banned_pubkeys: &[[u8; 32]],
    moderator_pubkeys: &[[u8; 32]],
    tail: &ModerationTail,
) -> ModerationTail {
    let mut fitted = tail.clone();
    let pins = tail.pins_to_encode();
    if pins.is_empty() {
        fitted.pinned_msg_ids.clear();
        return fitted;
    }
    let keep = moderation_pin_capacity(topic, welcome, banned_pubkeys, moderator_pubkeys, tail)
        .min(pins.len());
    // Debug, not warn: this runs for every build of the record — each commit
    // measures it more than once, and the owner loop republishes every room
    // on a timer — so a room at capacity would log this on every pass. An
    // owner's pin edit is refused up front instead (`moderation_pin_capacity`).
    if keep < pins.len() {
        tracing::debug!(
            "Ember: channel moderation snapshot sheds {} of {} pin(s) to fit one record",
            pins.len() - keep,
            pins.len()
        );
    }
    fitted.pinned_msg_ids = pins[pins.len() - keep..].to_vec();
    fitted
}

fn encode_moderation_extra(
    welcome: &str,
    banned_pubkeys: &[[u8; 32]],
    moderator_pubkeys: &[[u8; 32]],
    tail: &ModerationTail,
) -> Vec<u8> {
    let welcome = truncate_utf8(welcome, CHANNEL_WELCOME_MAX);
    let bans = banned_pubkeys
        .iter()
        .take(CHANNEL_BAN_LIST_MAX)
        .collect::<Vec<_>>();
    let mods = moderator_pubkeys
        .iter()
        .take(CHANNEL_MOD_LIST_MAX)
        .collect::<Vec<_>>();
    // Truncation keeps the room publishable, which is the right trade against
    // letting its whole governance snapshot lapse — but the entries past the
    // cut stop being enforced, and a room that has carried more than this
    // (these limits were once set well above what one record could hold) has no
    // other way to find out. `moderation_snapshot_fits` is what stops a *new*
    // edit reaching this point silently.
    if banned_pubkeys.len() > bans.len() || moderator_pubkeys.len() > mods.len() {
        tracing::warn!(
            "Ember: channel moderation snapshot trimmed to {} ban(s) of {} and {} moderator(s) \
             of {} to fit one record; the rest are no longer published",
            bans.len(),
            banned_pubkeys.len(),
            mods.len(),
            moderator_pubkeys.len()
        );
    }
    let mut extra =
        Vec::with_capacity(2 + welcome.len() + 2 + bans.len() * 32 + 2 + mods.len() * 32 + 32);
    extra.extend_from_slice(&(welcome.len() as u16).to_le_bytes());
    extra.extend_from_slice(welcome.as_bytes());
    extra.extend_from_slice(&(bans.len() as u16).to_le_bytes());
    for pk in bans {
        extra.extend_from_slice(pk);
    }
    extra.extend_from_slice(&(mods.len() as u16).to_le_bytes());
    for pk in mods {
        extra.extend_from_slice(pk);
    }
    tail.encode(&mut extra);
    extra
}

/// Decode the extra blob from a moderation record.
///
/// The format has grown twice and every addition is optional on the way in, so
/// a reader accepts whatever a record carries: no delegation list (pre-
/// delegation), and any prefix of [`ModerationTail`] after it. An absent field
/// means "this record does not say", which readers must treat as unknown
/// rather than as a definite negative.
type ModerationExtra = (String, Vec<[u8; 32]>, Vec<[u8; 32]>, ModerationTail);

pub fn decode_moderation_extra(extra: &[u8]) -> Option<ModerationExtra> {
    if extra.len() < 4 {
        return None;
    }
    let welcome_len = u16::from_le_bytes([extra[0], extra[1]]) as usize;
    if extra.len() < 2 + welcome_len + 2 {
        return None;
    }
    let welcome = String::from_utf8(extra[2..2 + welcome_len].to_vec()).ok()?;
    let ban_off = 2 + welcome_len;
    let ban_count = u16::from_le_bytes([extra[ban_off], extra[ban_off + 1]]) as usize;
    if ban_count > CHANNEL_BAN_LIST_MAX {
        return None;
    }
    let bans_end = ban_off + 2 + ban_count * 32;
    if extra.len() < bans_end {
        return None;
    }
    let mut bans = Vec::with_capacity(ban_count);
    bans.extend_from_slice(extra[ban_off + 2..bans_end].as_chunks::<32>().0);
    let rest = &extra[bans_end..];
    if rest.is_empty() {
        return Some((welcome, bans, Vec::new(), ModerationTail::default()));
    }
    if rest.len() < 2 {
        return None;
    }
    let mod_count = u16::from_le_bytes([rest[0], rest[1]]) as usize;
    if mod_count > CHANNEL_MOD_LIST_MAX {
        return None;
    }
    let mods_end = 2 + mod_count * 32;
    if rest.len() < mods_end {
        return None;
    }
    let mut mods = Vec::with_capacity(mod_count);
    mods.extend_from_slice(rest[2..mods_end].as_chunks::<32>().0);
    let tail = ModerationTail::decode(&rest[mods_end..])?;
    Some((welcome, bans, mods, tail))
}

/// Tracks a single publish operation: store a record on the closest K nodes.
pub struct PublishOperation {
    pub id: u32,
    pub record: SignedRecord,
    /// DHT key to publish under (the keyword_hash from the record).
    pub dht_key: EmberNodeId,
    /// Target nodes to store on.
    pub targets: Vec<EmberContact>,
    /// Nodes that acknowledged storage.
    pub acked: Vec<EmberNodeId>,
    /// Nodes that failed.
    pub failed: Vec<EmberNodeId>,
    /// STOREs handed to the transport. A target whose STORE could not be
    /// sent is failed without counting here.
    pub sent: usize,
    /// A record fanned out as a publisher's buddy, whose STOREs are charged
    /// to each storer's forwarding share as they are sent.
    pub forwarded: bool,
    /// Outstanding request IDs mapped to node IDs.
    pub pending_requests: HashMap<u32, EmberNodeId>,
    pub started_at: Instant,
    pub complete: bool,
    /// Monotonic per-publish request-id counter; see the matching
    /// field on `IterativeSearch` for the rationale (avoids the
    /// `rand::random` collision that silently overwrites a pending
    /// node mapping).
    next_request_id: u32,
}

impl PublishOperation {
    fn new(id: u32, record: SignedRecord, targets: Vec<EmberContact>) -> Self {
        let dht_key = EmberNodeId(record.keyword_hash);
        Self {
            id,
            record,
            dht_key,
            targets,
            acked: Vec::new(),
            failed: Vec::new(),
            sent: 0,
            forwarded: false,
            pending_requests: HashMap::new(),
            started_at: Instant::now(),
            complete: false,
            next_request_id: 1,
        }
    }

    /// Get targets that haven't been sent to yet.
    pub fn next_to_store(&mut self) -> Vec<(EmberContact, u32)> {
        let mut batch = Vec::new();
        for target in &self.targets {
            if self.acked.contains(&target.node_id)
                || self.failed.contains(&target.node_id)
                || self
                    .pending_requests
                    .values()
                    .any(|id| *id == target.node_id)
            {
                continue;
            }
            let req_id = self.next_request_id;
            self.next_request_id = self.next_request_id.wrapping_add(1);
            self.pending_requests.insert(req_id, target.node_id);
            batch.push((target.clone(), req_id));
        }
        batch
    }

    /// Process a STORE_ACK from a node.
    pub fn process_ack(&mut self, request_id: u32) {
        if let Some(node_id) = self.pending_requests.remove(&request_id) {
            self.acked.push(node_id);
            trace!("Publish {}: node {} acked", self.id, node_id);
        }
        self.check_complete();
    }

    /// Mark a store request as failed.
    pub fn mark_failed(&mut self, request_id: u32) {
        if let Some(node_id) = self.pending_requests.remove(&request_id) {
            self.failed.push(node_id);
        }
        self.check_complete();
    }

    fn check_complete(&mut self) {
        if self.complete {
            return;
        }
        if self.started_at.elapsed().as_secs() > PUBLISH_TIMEOUT_SECS {
            self.complete = true;
            return;
        }
        if self.pending_requests.is_empty() {
            self.complete = true;
        }
    }

    /// Re-evaluate completion and report it. Lets the driver finish a
    /// publish that had zero reachable targets (nothing to ack), mirroring
    /// `IterativeSearch::poll_complete`.
    pub fn poll_complete(&mut self) -> bool {
        self.check_complete();
        self.complete
    }
}

/// Manages multiple concurrent publish operations.
pub struct PublishManager {
    operations: HashMap<u32, PublishOperation>,
    next_id: u32,
}

impl PublishManager {
    pub fn new() -> Self {
        Self {
            operations: HashMap::new(),
            next_id: 1,
        }
    }

    /// Start a publish onto an already-resolved target set.
    ///
    /// Every caller resolves the set the way library keyword/source publish
    /// does, lookup-backed with the table's closest as fallback, instead of
    /// storing only on whoever happens to sit in this node's table.
    pub fn start_publish_to(
        &mut self,
        record: SignedRecord,
        targets: Vec<EmberContact>,
    ) -> Option<u32> {
        if self.operations.len() >= MAX_ACTIVE_PUBLISHES {
            warn!(
                "Too many active publishes ({}), rejecting new publish",
                self.operations.len()
            );
            return None;
        }

        if targets.len() < MIN_STORE_NODES {
            debug!(
                "Only {} targets for publish (need {MIN_STORE_NODES}), publishing anyway",
                targets.len()
            );
        }

        let id = self.alloc_id()?;
        let op = PublishOperation::new(id, record, targets);
        trace!(
            "Starting publish {} on {} nodes for key {}",
            id,
            op.targets.len(),
            op.dht_key
        );
        self.operations.insert(id, op);
        Some(id)
    }

    pub fn get_mut(&mut self, publish_id: u32) -> Option<&mut PublishOperation> {
        self.operations.get_mut(&publish_id)
    }

    pub fn remove(&mut self, publish_id: u32) -> Option<PublishOperation> {
        self.operations.remove(&publish_id)
    }

    /// Remove and return the operations long past their timeout, with what
    /// they got through, so their waiters hear it.
    pub fn cleanup_expired(&mut self) -> Vec<PublishOperation> {
        let expired: Vec<u32> = self
            .operations
            .iter()
            .filter(|(_, op)| op.started_at.elapsed().as_secs() > PUBLISH_TIMEOUT_SECS * 2)
            .map(|(id, _)| *id)
            .collect();
        expired.into_iter().filter_map(|id| self.operations.remove(&id)).collect()
    }

    pub fn active_count(&self) -> usize {
        self.operations.len()
    }

    fn alloc_id(&mut self) -> Option<u32> {
        for _ in 0..=MAX_ACTIVE_PUBLISHES {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            if !self.operations.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    /// A searcher applies the storer's clock rule itself: a responder can
    /// return records it would never have been allowed to store. Its own clock
    /// gets the skew tolerance again, so its error is not stacked on the
    /// publisher's.
    #[test]
    fn a_searcher_refuses_expired_and_future_dated_records() {
        let sk = SigningKey::from_bytes(&[0x61; 32]);
        let now = chrono::Utc::now().timestamp();
        let blob = |at: i64| {
            let rec = SignedRecord::source_at([0x11; 16], "a.iso", SourceContact::default(), &sk, at);
            let mut blob = rec.data;
            blob.extend_from_slice(&rec.signature);
            blob
        };
        assert!(SignedRecord::value_blob_is_current(&blob(now - 60), now));
        assert!(
            SignedRecord::value_blob_is_current(&blob(now + 90 * 60), now),
            "a fresh record seen by a searcher whose clock is ninety minutes slow"
        );
        assert!(
            SignedRecord::value_blob_is_current(&blob(now - 6 * 3600 - 30 * 60), now),
            "or one fresh enough at the storer, seen by a fast searcher"
        );
        assert!(!SignedRecord::value_blob_is_current(&blob(now - 7 * 3600 - 1), now), "past its TTL and the slack");
        assert!(!SignedRecord::value_blob_is_current(&blob(now + 2 * 3600 + 1), now), "beyond twice the skew tolerance");
        assert!(!SignedRecord::value_blob_is_current(&[0u8; 80], now), "too short to carry a date");
    }

    /// The slack scales with the record's life: half an hour slow used to
    /// refuse three in four presence records, and 45 minutes fast all of them.
    #[test]
    fn a_searchers_clock_skew_does_not_cost_it_presence_records() {
        let channel_id = [0x22; 16];
        let sk = SigningKey::from_bytes(&[0x62; 32]);
        let rec = SignedRecord::channel_presence(
            "nick",
            channel_id,
            [0x23; 32],
            &[0x24; 32],
            false,
            0,
            &[0x25; 32],
            &sk,
        );
        let mut blob = rec.data;
        blob.extend_from_slice(&rec.signature);
        let made = rec.timestamp;
        let ttl = 45 * 60;
        for age in [0, 5 * 60, 10 * 60] {
            assert!(SignedRecord::value_blob_is_current(&blob, made + age - 30 * 60), "slow, age {age}");
            assert!(SignedRecord::value_blob_is_current(&blob, made + age + 45 * 60), "fast, age {age}");
        }
        assert!(!SignedRecord::value_blob_is_current(&blob, made - ttl - 1), "a whole life too slow");
        assert!(!SignedRecord::value_blob_is_current(&blob, made + ttl + ttl / 2), "a life and a half old");
    }

    /// A maximum size of zero is how every search path here spells "no limit",
    /// and a sender that forwards it unfiltered must not have every record under
    /// the key refused.
    #[test]
    fn a_zero_max_size_constraint_is_no_limit() {
        let sk = SigningKey::from_bytes(&[0x5C; 32]);
        let record = SignedRecord::keyword(
            "holiday",
            [0x11; 16],
            [0u8; 32],
            700_000,
            "holiday.mkv",
            &sk,
        );
        let zero = super::super::messages::ValueConstraints {
            max_size: Some(0),
            ..Default::default()
        };
        assert!(record_matches_constraints(&record.data, &zero));

        let zero_with_type = super::super::messages::ValueConstraints {
            max_size: Some(0),
            file_type: Some("Video".to_string()),
            ..Default::default()
        };
        assert!(
            record_matches_constraints(&record.data, &zero_with_type),
            "the other constraints still apply on their own"
        );

        let real_ceiling = super::super::messages::ValueConstraints {
            max_size: Some(1_000),
            ..Default::default()
        };
        assert!(
            !record_matches_constraints(&record.data, &real_ceiling),
            "a non-zero ceiling is still enforced"
        );
    }

    /// A keyword record's media block has to survive the wire, and — the property
    /// that lets it exist at all — a build that has never heard of it has to
    /// parse the record correctly anyway. That build is reproduced by comparing
    /// against the same record without the block: the header and name are
    /// byte-identical, so a reader that stops at the name cannot tell them apart.
    #[test]
    fn a_keyword_records_media_survives_the_wire_and_stays_ignorable() {
        let sk = SigningKey::generate(&mut OsRng);
        let media = crate::types::MediaMetadata {
            duration: Some(214),
            bitrate: Some(320),
            codec: Some("mp3".into()),
            artist: Some("Anne Müller".into()),
            album: Some("Heliopause".into()),
            title: Some("Drifting Circles".into()),
        };
        let with = SignedRecord::keyword_with_media(
            "heliopause",
            [0xA1; 16],
            [0xB2; 32],
            9_000_000,
            "anne-muller-heliopause.mp3",
            Some(&media),
            &sk,
        );

        let mut blob = with.data.clone();
        blob.extend_from_slice(&with.signature);
        let parsed = SignedRecord::from_value_blob(&blob).expect("verifies");
        assert_eq!(parsed.media.as_ref(), Some(&media));
        assert_eq!(parsed.file_name, "anne-muller-heliopause.mp3");

        // What an older reader sees. It takes the name from its length prefix and
        // never checks that the body ends there, so the bytes it reads are the
        // same ones it would have read without the block.
        let without = SignedRecord::keyword(
            "heliopause",
            [0xA1; 16],
            [0xB2; 32],
            9_000_000,
            "anne-muller-heliopause.mp3",
            &sk,
        );
        assert!(without.media.is_none());
        let name_end = RECORD_HEADER_LEN + without.file_name.len();
        assert_eq!(
            with.data[..name_end],
            without.data[..name_end],
            "the block must trail the name, not move anything an older reader indexes"
        );
        assert_eq!(
            without.data.len(),
            name_end,
            "a record with no media must not grow a block at all"
        );
        assert!(with.data.len() > name_end);

        // And the signature covers the block, so a relay cannot rewrite it.
        let mut tampered = with.data.clone();
        *tampered.last_mut().unwrap() ^= 0xFF;
        tampered.extend_from_slice(&with.signature);
        assert!(
            SignedRecord::from_value_blob(&tampered).is_none(),
            "the media block is signed like the rest of the body"
        );
    }

    /// The block is publisher-supplied display text, so a malformed one must cost
    /// the record its media and nothing else — it is still a valid search hit.
    #[test]
    fn a_malformed_media_block_costs_only_the_media() {
        let sk = SigningKey::generate(&mut OsRng);
        let base = SignedRecord::keyword("ubuntu", [0x11; 16], [0u8; 32], 4096, "ubuntu.iso", &sk);

        for trailer in [
            vec![0x00],                                                     // unknown version
            vec![MEDIA_TRAILER_VERSION],                                    // version with no tags
            vec![MEDIA_TRAILER_VERSION, 0x01],                              // tag with no length
            vec![MEDIA_TRAILER_VERSION, MEDIA_TAG_DURATION, 0x09, 0x01],    // length overruns
            vec![MEDIA_TRAILER_VERSION, MEDIA_TAG_CODEC, 0x02, 0xFF, 0xFE], // invalid UTF-8
        ] {
            let mut data = base.data.clone();
            data.extend_from_slice(&trailer);
            let signature = crypto::sign(&sk, &data);
            let mut blob = data.clone();
            blob.extend_from_slice(&signature);
            let parsed = SignedRecord::from_value_blob(&blob)
                .unwrap_or_else(|| panic!("{trailer:?} must still parse as a record"));
            assert_eq!(parsed.file_name, "ubuntu.iso");
            assert!(parsed.media.is_none(), "{trailer:?} must not become media");
        }
    }

    /// Publisher-supplied strings decide sort keys and column widths, so an
    /// over-long one is refused rather than shown. The encoder truncates its own
    /// output; this pins the decoder against a body built by hand.
    #[test]
    fn over_long_media_text_is_dropped_by_the_reader_and_clamped_by_the_writer() {
        let sk = SigningKey::generate(&mut OsRng);
        let long = "a".repeat(MEDIA_MAX_TEXT_BYTES + 40);
        let written = SignedRecord::keyword_with_media(
            "ubuntu",
            [0x11; 16],
            [0u8; 32],
            4096,
            "ubuntu.iso",
            Some(&crate::types::MediaMetadata {
                artist: Some(long.clone()),
                ..Default::default()
            }),
            &sk,
        );
        let artist = written
            .media
            .as_ref()
            .and_then(|m| m.artist.clone())
            .expect("the writer keeps it, clamped");
        assert_eq!(artist.len(), MEDIA_MAX_TEXT_BYTES);

        // A hand-built body naming more than the cap: the reader drops that field
        // rather than trusting the length it was handed.
        let base = SignedRecord::keyword("ubuntu", [0x11; 16], [0u8; 32], 4096, "ubuntu.iso", &sk);
        let mut data = base.data.clone();
        let over = "b".repeat(MEDIA_MAX_TEXT_BYTES + 1);
        data.extend_from_slice(&[MEDIA_TRAILER_VERSION, MEDIA_TAG_ARTIST, over.len() as u8]);
        data.extend_from_slice(over.as_bytes());
        let signature = crypto::sign(&sk, &data);
        let mut blob = data.clone();
        blob.extend_from_slice(&signature);
        let parsed = SignedRecord::from_value_blob(&blob).expect("still a record");
        assert!(parsed.media.is_none(), "an over-long field is not shown");
    }

    #[test]
    fn signed_keyword_record_round_trip() {
        let sk = SigningKey::generate(&mut OsRng);
        let record =
            SignedRecord::keyword("test", [1u8; 16], [2u8; 32], 12345, "test_file.txt", &sk);

        assert!(record.verify());
        assert_eq!(record.record_type, RECORD_TYPE_KEYWORD);
        assert_eq!(record.file_name, "test_file.txt");
        assert_eq!(record.file_size, 12345);

        let parsed = SignedRecord::from_wire(&record.data, record.signature).unwrap();
        assert_eq!(parsed.record_type, record.record_type);
        assert_eq!(parsed.file_hash, record.file_hash);
        assert_eq!(parsed.file_name, record.file_name);
        assert!(parsed.verify());
    }

    fn test_contact() -> SourceContact {
        SourceContact {
            ip: Ipv4Addr::new(88, 1, 2, 3),
            tcp_port: 4662,
            udp_port: 4672,
            flags: 0x05,
            noise_pub: [0x33; 32],
            ..Default::default()
        }
    }

    const BUDDY_IP: Ipv4Addr = Ipv4Addr::new(8, 8, 4, 4);
    const BUDDY_UDP: u16 = 4672;
    const BUDDY_NOISE: [u8; 32] = [0xB1; 32];
    /// `discovered_firewalled` publishes under this identity, so an endorsement
    /// has to be bound to it.
    const TEST_PUBLISHER: [u8; 16] = [0xAAu8; 16];

    /// A buddy whose endorsement bytes are structurally present but not a real
    /// signature. Enough for the wire round-trip and length tests, which do not
    /// care whether the endorsement verifies; the gate tests use
    /// [`endorsed_buddy`].
    fn test_buddy() -> SourceBuddy {
        SourceBuddy {
            ip: BUDDY_IP,
            udp_port: BUDDY_UDP,
            noise_pub: BUDDY_NOISE,
            ed25519_pub: [0xB2; 32],
            endorsed_until: 4_000_000_000,
            endorsement: [0xB3; 64],
        }
    }

    /// A buddy that really did sign its own endpoint for `publisher_id`.
    /// Sign an endorsement over an **arbitrary** endpoint.
    ///
    /// The point of taking the endpoint as a parameter rather than hardcoding
    /// [`BUDDY_IP`] is that it lets a test sign over a victim's address *from
    /// the start*. Building an honest buddy and then overriding `ip` afterwards
    /// via struct-update syntax produces a signature/endpoint mismatch, which
    /// fails for the wrong reason and cannot exercise the aiming attack at all.
    fn endorsed_buddy_at(
        buddy_sk: &SigningKey,
        ip: Ipv4Addr,
        udp_port: u16,
        noise_pub: [u8; 32],
        publisher_id: &[u8; 16],
        until: i64,
    ) -> SourceBuddy {
        let signed =
            buddy_endorsement_signing_bytes(ip, udp_port, &noise_pub, publisher_id, until);
        SourceBuddy {
            ip,
            udp_port,
            noise_pub,
            ed25519_pub: buddy_sk.verifying_key().to_bytes(),
            endorsed_until: until,
            endorsement: crypto::sign(buddy_sk, &signed),
        }
    }

    fn endorsed_buddy(buddy_sk: &SigningKey, publisher_id: &[u8; 16], until: i64) -> SourceBuddy {
        endorsed_buddy_at(
            buddy_sk,
            BUDDY_IP,
            BUDDY_UDP,
            BUDDY_NOISE,
            publisher_id,
            until,
        )
    }

    #[test]
    fn signed_source_record_round_trip() {
        let sk = SigningKey::generate(&mut OsRng);
        let contact = test_contact();
        let record = SignedRecord::source(
            [0xAA; 16],
            [0xBB; 32],
            99999,
            "source_file.mp3",
            contact,
            &sk,
        );

        assert!(record.verify());
        assert_eq!(record.record_type, RECORD_TYPE_SOURCE);
        // The DHT key is derived from the file hash, identical to find side.
        assert_eq!(record.keyword_hash, source_key(&[0xAA; 16]));
        assert_eq!(record.source_contact, Some(contact));

        // The contact survives a full wire round-trip (and the blob form
        // returned by FIND_VALUE).
        let parsed = SignedRecord::from_wire(&record.data, record.signature).unwrap();
        assert_eq!(parsed.source_contact, Some(contact));
        let mut blob = record.data.clone();
        blob.extend_from_slice(&record.signature);
        let from_blob = SignedRecord::from_value_blob(&blob).unwrap();
        assert_eq!(from_blob.source_contact, Some(contact));
    }

    #[test]
    fn firewalled_source_record_round_trips_the_callback_trailer() {
        let sk = SigningKey::generate(&mut OsRng);
        let contact = SourceContact {
            flags: crate::network::ember::SOURCE_FLAG_FIREWALLED,
            user_hash: Some([0xCCu8; 16]),
            buddy: Some(test_buddy()),
            callback_token: Some([0xDDu8; 16]),
            ..test_contact()
        };
        let record = SignedRecord::source(
            [0xAA; 16],
            [0xBB; 32],
            99999,
            "fw.mp3",
            contact,
            &sk,
        );
        assert_eq!(
            record.data.len(),
            115 + "fw.mp3".len() + SOURCE_CONTACT_WIRE_LEN + SOURCE_CALLBACK_TRAILER_LEN
        );
        let parsed = SignedRecord::from_wire(&record.data, record.signature).unwrap();
        assert_eq!(parsed.source_contact, Some(contact));
        let mut blob = record.data.clone();
        blob.extend_from_slice(&record.signature);
        let from_blob = SignedRecord::from_value_blob(&blob).unwrap();
        assert_eq!(from_blob.source_contact, Some(contact));
        assert!(SignedRecord::value_blob_is_authentic(&blob));
    }

    /// The trailer grew a 16-byte buddy node ID on the end, and trailer
    /// presence is inferred from residual length. Records signed before that
    /// are on the live network and cannot be re-signed, so the shorter form
    /// must still decode as a buddy — just one with no identity to
    /// verify, which the dial gate then refuses.
    #[test]
    fn a_trailer_from_before_the_endorsement_still_decodes_as_a_buddy() {
        let sk = SigningKey::generate(&mut OsRng);
        let contact = SourceContact {
            flags: crate::network::ember::SOURCE_FLAG_FIREWALLED,
            user_hash: Some([0xCCu8; 16]),
            buddy: Some(test_buddy()),
            callback_token: Some([0xDDu8; 16]),
            ..test_contact()
        };
        assert_eq!(
            (SOURCE_CALLBACK_TRAILER_V1_LEN, SOURCE_CALLBACK_TRAILER_LEN),
            (70, 174),
            "records already on the network carry the 70-byte prefix; it cannot move"
        );
        let record = SignedRecord::source([0xAA; 16], [0xBB; 32], 9, "old.mp3", contact, &sk);
        // Drop the endorsement, exactly as a v1 publisher would never have
        // written it. The signature no longer covers the body, so decode
        // directly.
        let legacy = &record.data[..record.data.len() - BUDDY_ENDORSEMENT_TRAILER_LEN];
        assert_eq!(
            legacy.len(),
            115 + "old.mp3".len() + SOURCE_CONTACT_WIRE_LEN + SOURCE_CALLBACK_TRAILER_V1_LEN
        );
        let parsed = decode_source_contact(legacy, 115 + "old.mp3".len()).expect("v1 trailer");
        let buddy = parsed.buddy.expect("v1 trailer still names a buddy");
        assert_eq!(buddy.ip, BUDDY_IP);
        assert_eq!(buddy.udp_port, BUDDY_UDP);
        assert_eq!(buddy.noise_pub, BUDDY_NOISE);
        assert_eq!(parsed.user_hash, Some([0xCCu8; 16]));
        assert_eq!(parsed.callback_token, Some([0xDDu8; 16]));
        assert!(
            !buddy.has_identity() && buddy.node_id().is_none(),
            "a v1 buddy carries no key, so there is no endorsement to check"
        );
        assert!(
            !DiscoveredSource {
                ip: parsed.ip,
                tcp_port: parsed.tcp_port,
                udp_port: parsed.udp_port,
                flags: parsed.flags,
                user_hash: parsed.user_hash,
                buddy: parsed.buddy,
                callback_token: parsed.callback_token,
                publisher_id: TEST_PUBLISHER,
                quic_port: parsed.quic_port,
            }
            .takes_callback(false, true, 1_000),
            "and so must park rather than be dialled"
        );
    }

    #[test]
    fn source_record_without_trailer_still_parses() {
        let sk = SigningKey::generate(&mut OsRng);
        let contact = test_contact();
        let record = SignedRecord::source([0xAA; 16], [0xBB; 32], 1, "x", contact, &sk);
        assert_eq!(
            record.data.len(),
            115 + 1 + SOURCE_CONTACT_WIRE_LEN,
            "HighID records must not grow the callback trailer"
        );
        let parsed = SignedRecord::from_wire(&record.data, record.signature).unwrap();
        assert_eq!(parsed.source_contact, Some(contact));
        assert!(parsed.source_contact.unwrap().buddy.is_none());
    }

    #[test]
    fn keyword_record_carries_no_contact() {
        let sk = SigningKey::generate(&mut OsRng);
        let record = SignedRecord::keyword("test", [1u8; 16], [2u8; 32], 1, "f.txt", &sk);
        assert_eq!(record.source_contact, None);
        let parsed = SignedRecord::from_wire(&record.data, record.signature).unwrap();
        assert_eq!(parsed.source_contact, None);
    }

    #[test]
    fn truncated_source_contact_is_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let record = SignedRecord::source([0xAA; 16], [0xBB; 32], 10, "x", test_contact(), &sk);
        // Drop a byte from the trailing contact block: the length guard in
        // from_wire must reject it rather than admit a malformed source record.
        let truncated = &record.data[..record.data.len() - 1];
        assert!(SignedRecord::from_wire(truncated, record.signature).is_none());
    }

    #[test]
    fn tampered_source_contact_fails_verify() {
        let sk = SigningKey::generate(&mut OsRng);
        let record = SignedRecord::source([0xAA; 16], [0xBB; 32], 10, "x", test_contact(), &sk);
        // Flip a byte inside the trailing (signed) contact block; the
        // publisher signature must no longer verify.
        let mut data = record.data.clone();
        let last = data.len() - 1;
        data[last] ^= 0xFF;
        assert!(SignedRecord::from_wire(&data, record.signature).is_none());
    }

    #[test]
    fn keyword_record_layout_is_stable() {
        let sk = SigningKey::generate(&mut OsRng);
        let name = "ubuntu-24.04.iso";
        let record = SignedRecord::keyword("ubuntu", [1u8; 16], [2u8; 32], 4096, name, &sk);
        // Keyword records must NOT grow a trailing contact block: the layout
        // stays the 115-byte fixed header + the UTF-8 name, byte-for-byte as
        // before slice 9, so existing keyword records remain valid.
        assert_eq!(record.data.len(), 115 + name.len());
        assert!(record.verify());
    }

    #[test]
    fn tampered_record_fails_verification() {
        let sk = SigningKey::generate(&mut OsRng);
        let record =
            SignedRecord::keyword("test", [1u8; 16], [2u8; 32], 12345, "test_file.txt", &sk);

        let mut tampered_data = record.data.clone();
        tampered_data[20] ^= 0xFF; // flip a byte
        assert!(SignedRecord::from_wire(&tampered_data, record.signature).is_none());
    }

    #[test]
    fn publish_manager_lifecycle() {
        use super::super::routing::RoutingTable;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let local = EmberNodeId([0u8; 16]);
        let mut rt = RoutingTable::new(local, false);

        for i in 1..=10u8 {
            let mut id = [0u8; 16];
            id[0] = i;
            rt.add_contact(EmberContact {
                node_id: EmberNodeId(id),
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, i, 1, 1)), 4662),
                noise_pub: [i; 32],
                ed25519_pub: [i; 32],
                last_seen: chrono::Utc::now().timestamp(),
                failed_queries: 0,
            });
        }

        let sk = SigningKey::generate(&mut OsRng);
        let record = SignedRecord::keyword("test", [0xAA; 16], [0xBB; 32], 1000, "file.txt", &sk);

        let mut pm = PublishManager::new();
        let dht_key = EmberNodeId(record.keyword_hash);
        let targets = rt.find_closest_prefer_verified(&dht_key, super::super::K_BUCKET_SIZE);
        let pub_id = pm.start_publish_to(record, targets).expect("publish slot");

        let op = pm.get_mut(pub_id).unwrap();
        let to_store = op.next_to_store();
        assert!(!to_store.is_empty());

        // Simulate acks
        for (_, req_id) in &to_store {
            op.process_ack(*req_id);
        }
        assert!(op.complete);
        assert_eq!(op.acked.len(), to_store.len());
    }

    #[test]
    fn channel_index_round_trip_and_store_ok() {
        let ident = channel::ChannelIdentity::generate();
        let record = SignedRecord::channel_index(
            "Lobby",
            ident.channel_id,
            ident.pubkey,
            false,
            None,
            &ident.signing_key,
        );
        assert_eq!(record.record_type, RECORD_TYPE_CHANNEL);
        assert_eq!(
            record.keyword_hash,
            channel::index_key_for_channel(&ident.channel_id)
        );
        assert!(record.channel_store_ok());
        assert_eq!(record.channel.as_ref().unwrap().kind, CHANNEL_KIND_INDEX);
        assert!(!record.channel.as_ref().unwrap().is_private());

        let parsed = SignedRecord::from_wire(&record.data, record.signature).unwrap();
        assert_eq!(parsed.file_name, "Lobby");
        assert_eq!(parsed.file_hash, ident.channel_id);
        assert!(parsed.channel_store_ok());
        let mut blob = record.data.clone();
        blob.extend_from_slice(&record.signature);
        assert!(SignedRecord::value_blob_is_authentic(&blob));
    }

    #[test]
    fn channel_index_rejects_wrong_shard() {
        let ident = channel::ChannelIdentity::generate();
        let mut record = SignedRecord::channel_index(
            "Lobby",
            ident.channel_id,
            ident.pubkey,
            false,
            None,
            &ident.signing_key,
        );
        record.keyword_hash = channel::index_key(index_other_shard(&ident.channel_id));
        assert!(!record.channel_store_ok());
    }

    fn index_other_shard(channel_id: &[u8; 16]) -> u8 {
        (channel::index_shard(channel_id) + 1) % channel::INDEX_SHARD_COUNT
    }

    #[test]
    fn channel_presence_is_signed_by_member_not_channel() {
        let channel = channel::ChannelIdentity::generate();
        let member = SigningKey::generate(&mut OsRng);
        let join = channel::public_join_secret(&channel.pubkey);
        let noise_pub = [0x42u8; 32];
        let mut record = SignedRecord::channel_presence(
            "Ada",
            channel.channel_id,
            channel.pubkey,
            &join,
            false,
            3,
            &noise_pub,
            &member,
        );
        assert_eq!(record.publisher_key, member.verifying_key().to_bytes());
        assert_ne!(record.publisher_key, channel.pubkey);
        assert!(record.channel_store_ok());
        assert_eq!(
            record.keyword_hash,
            channel::presence_key(&channel.channel_id, &join, 3)
        );
        let parsed = SignedRecord::from_wire(&record.data, record.signature).unwrap();
        assert_eq!(parsed.file_name, "Ada");
        assert_eq!(parsed.channel.as_ref().unwrap().kind, CHANNEL_KIND_PRESENCE);
        assert_eq!(parsed.channel.as_ref().unwrap().extra, noise_pub);
        assert!(parsed.source_contact.is_none());

        let mut blob = record.data.clone();
        blob.extend_from_slice(&record.signature);
        let member_info =
            SignedRecord::parse_channel_presence_member(&blob, &channel.channel_id, None).unwrap();
        assert_eq!(member_info.publisher_key, member.verifying_key().to_bytes());
        assert_eq!(member_info.nickname, "Ada");
        assert_eq!(member_info.noise_pub, noise_pub);
        assert!(!member_info.departed);
        assert!(SignedRecord::parse_channel_presence_member(&blob, &[0x00; 16], None).is_none());
        record.channel.as_mut().unwrap().extra.clear();
        assert!(!record.channel_store_ok());
    }

    #[test]
    fn a_presence_departure_is_the_same_key_with_the_departed_flag() {
        let channel = channel::ChannelIdentity::generate();
        let member = SigningKey::generate(&mut OsRng);
        let join = channel::public_join_secret(&channel.pubkey);
        let noise_pub = [0x42u8; 32];
        let live = SignedRecord::channel_presence(
            "Ada",
            channel.channel_id,
            channel.pubkey,
            &join,
            false,
            3,
            &noise_pub,
            &member,
        );
        let left = SignedRecord::channel_presence_departure(
            "Ada",
            channel.channel_id,
            channel.pubkey,
            &join,
            false,
            3,
            &noise_pub,
            &member,
        );
        assert_eq!(live.keyword_hash, left.keyword_hash);
        assert_eq!(live.file_hash, left.file_hash);
        assert!(left.channel.as_ref().unwrap().is_departed());
        let mut blob = left.data.clone();
        blob.extend_from_slice(&left.signature);
        let parsed =
            SignedRecord::parse_channel_presence_member(&blob, &channel.channel_id, None).unwrap();
        assert!(parsed.departed);
        assert_eq!(parsed.publisher_key, member.verifying_key().to_bytes());
    }

    #[test]
    fn newest_presence_wins_and_equal_timestamp_prefers_the_tombstone() {
        fn member(pk: [u8; 32], timestamp: i64, departed: bool) -> ChannelPresenceMember {
            ChannelPresenceMember {
                publisher_key: pk,
                nickname: String::new(),
                timestamp,
                signed_at: timestamp,
                noise_pub: [0u8; 32],
                departed,
                language: None,
                language2: None,
            }
        }
        let pk = [0xAAu8; 32];
        let mut latest = HashMap::new();
        keep_latest_presence_member(&mut latest, member(pk, 200, false));
        keep_latest_presence_member(&mut latest, member(pk, 50, true));
        assert!(
            !latest[&pk].departed && latest[&pk].timestamp == 200,
            "an older tombstone must not drop a newer live announce"
        );

        latest.clear();
        keep_latest_presence_member(&mut latest, member(pk, 100, false));
        keep_latest_presence_member(&mut latest, member(pk, 100, true));
        assert!(
            latest[&pk].departed,
            "equal timestamps prefer the leave tombstone"
        );

        latest.clear();
        keep_latest_presence_member(&mut latest, member(pk, 100, true));
        keep_latest_presence_member(&mut latest, member(pk, 100, false));
        assert!(
            latest[&pk].departed,
            "a same-second live record must not revive a tombstone that arrived first"
        );
    }

    #[test]
    fn private_channel_presence_extra_is_encrypted() {
        let channel = channel::ChannelIdentity::generate();
        let member = SigningKey::generate(&mut OsRng);
        let join = [0x77u8; 32];
        let noise_pub = [0x42u8; 32];
        let record = SignedRecord::channel_presence(
            "Ada",
            channel.channel_id,
            channel.pubkey,
            &join,
            true,
            3,
            &noise_pub,
            &member,
        );
        assert!(record.channel_store_ok());
        assert!(record.file_name.is_empty());
        assert_ne!(record.channel.as_ref().unwrap().extra, noise_pub);
        let mut blob = record.data.clone();
        blob.extend_from_slice(&record.signature);
        assert!(
            SignedRecord::parse_channel_presence_member(&blob, &channel.channel_id, None).is_none()
        );
        let key = channel::content_key(&join);
        let member_info =
            SignedRecord::parse_channel_presence_member(&blob, &channel.channel_id, Some(&key))
                .unwrap();
        assert_eq!(member_info.nickname, "Ada");
        assert_eq!(member_info.noise_pub, noise_pub);
    }

    /// A v2 presence record carries neither the room nor the member in the
    /// clear, and a member of the room reads back exactly who announced, live
    /// or leaving.
    #[test]
    fn a_v2_presence_record_round_trips_and_names_only_the_member_inside_the_seal() {
        let channel = channel::ChannelIdentity::generate();
        let member = SigningKey::generate(&mut OsRng);
        let member_pub = member.verifying_key().to_bytes();
        let join = [0x77u8; 32];
        let noise_pub = [0x42u8; 32];
        let now = 1_800_000_123;
        let blind = channel::presence_room_blind(&channel.channel_id, &join);
        for departed in [false, true] {
            let record = SignedRecord::channel_presence_v2_at(
                "Ada", ChannelLanguages::default(), channel.channel_id, &join, departed, &noise_pub, &member, now,
            );
            assert!(record.channel_store_ok());
            assert_ne!(record.publisher_key, member_pub);
            assert_ne!(record.file_hash, channel.channel_id);
            assert_ne!(record.ember_file_hash, channel.pubkey);
            assert_eq!((record.file_hash, record.ember_file_hash), blind);
            assert!(record.file_name.is_empty());
            assert_eq!(
                record.keyword_hash,
                channel::presence_key(&channel.channel_id, &join, channel::presence_epoch(now))
            );
            let extra = &record.channel.as_ref().unwrap().extra;
            assert_eq!(extra.len(), channel::PRESENCE_EXTRA_V2_LEN);
            assert!(!extra.windows(32).any(|w| w == member_pub));
            assert!(!record.data.windows(16).any(|w| w == channel.channel_id));

            let blob = blob_of(&record);
            let read = SignedRecord::parse_channel_presence_member_v2(
                &blob,
                &channel.channel_id,
                &join,
                &blind,
            )
            .unwrap();
            assert_eq!(read.publisher_key, member_pub);
            assert_eq!(read.nickname, "Ada");
            assert_eq!(read.noise_pub, noise_pub);
            assert_eq!(read.timestamp, now);
            assert_eq!(read.departed, departed);

            let key = channel::content_key(&join);
            assert!(
                SignedRecord::parse_channel_presence_member(&blob, &channel.channel_id, Some(&key))
                    .is_none(),
                "a v2 record is never read as v1"
            );
            let other = [0x78u8; 32];
            assert!(SignedRecord::parse_channel_presence_member_v2(
                &blob,
                &channel.channel_id,
                &other,
                &channel::presence_room_blind(&channel.channel_id, &other),
            )
            .is_none());
        }
    }

    /// A v2 seal cannot be passed off under another pseudonym. Copied as it is
    /// into a record another key signs, it does not open (the AAD names the
    /// pseudonym). Re-sealed for that key by someone holding the content key,
    /// it opens, and the member's binding, which covers the pseudonym, is what
    /// refuses it; the binding covers the epoch, the flag and the time too.
    #[test]
    fn a_v2_seal_copied_into_a_record_another_pseudonym_signs_fails_the_binding() {
        let channel = channel::ChannelIdentity::generate();
        let member = SigningKey::generate(&mut OsRng);
        let join = [0x77u8; 32];
        let now = 1_800_000_123;
        let epoch = channel::presence_epoch(now);
        let blind = channel::presence_room_blind(&channel.channel_id, &join);
        let genuine = SignedRecord::channel_presence_v2_at(
            "Ada", ChannelLanguages::default(), channel.channel_id, &join, false, &[0x42; 32], &member, now,
        );
        let sealed = genuine.channel.as_ref().unwrap().extra.clone();
        let read = |record: &SignedRecord| {
            SignedRecord::parse_channel_presence_member_v2(
                &blob_of(record),
                &channel.channel_id,
                &join,
                &blind,
            )
        };
        assert!(read(&genuine).is_some());
        let signed_by = |signer: &SigningKey, extra: Vec<u8>| {
            SignedRecord::build_with_media(
                RECORD_TYPE_CHANNEL,
                genuine.keyword_hash,
                blind.0,
                blind.1,
                pack_channel_file_size(CHANNEL_KIND_PRESENCE, CHANNEL_FLAG_PRIVATE),
                "",
                None,
                Some(extra),
                None,
                signer,
                now,
            )
        };

        let storer = SigningKey::generate(&mut OsRng);
        let copied = signed_by(&storer, sealed.clone());
        assert!(copied.channel_store_ok(), "a storer cannot tell, so it keeps it");
        assert!(read(&copied).is_none());

        // A member of the room, holding the content key, re-seals Ada's seal
        // for its own pseudonym and signs the record with it.
        let key = channel::content_key(&join);
        let pseudonym = genuine.publisher_key;
        let mut mallory_seed = SigningKey::generate(&mut OsRng).to_bytes();
        let mallory = channel::presence_pseudonym(&mallory_seed, &channel.channel_id, &join);
        zeroize::Zeroize::zeroize(&mut mallory_seed);
        let mallory_pub = mallory.verifying_key().to_bytes();
        let resealed = channel::reseal_presence_extra_v2(
            &key, &channel.channel_id, &pseudonym, &mallory_pub, &sealed,
        )
        .expect("the content key opens any member's seal");
        assert!(
            channel::reseal_presence_extra_v2(&key, &channel.channel_id, &mallory_pub, &pseudonym, &resealed)
                .is_some(),
            "the re-seal opens under the forger's AAD"
        );
        let forged = signed_by(&mallory, resealed.clone());
        assert!(forged.channel_store_ok());
        assert!(read(&forged).is_none(), "Ada's binding names her pseudonym, not this one");
        assert!(channel::decode_presence_extra_v2(
            &key, &channel.channel_id, &mallory_pub, &resealed, epoch, false, now,
        )
        .is_none());

        // Opened under the right pseudonym but checked against another time,
        // epoch or flag, the binding is what refuses it.
        let open = |epoch, departed, at| {
            channel::decode_presence_extra_v2(
                &key, &channel.channel_id, &pseudonym, &sealed, epoch, departed, at,
            )
        };
        assert!(open(epoch, false, now).is_some());
        assert!(open(epoch, false, now + 1).is_none());
        assert!(open(epoch + 1, false, now).is_none());
        assert!(open(epoch, true, now).is_none());
        assert!(channel::decode_presence_extra_v2(
            &key,
            &channel.channel_id,
            &storer.verifying_key().to_bytes(),
            &sealed,
            epoch,
            false,
            now,
        )
        .is_none());
    }

    /// Storers on this build keep v2 presence on its shape and flagged
    /// key-epoch records only under the key they recompute from the record,
    /// and refuse malformed or misfiled ones. A storer on 1.7.4, which knows
    /// neither, refuses both.
    #[test]
    fn storers_keep_v2_presence_and_blinded_epoch_records_and_refuse_malformed_ones() {
        let channel = channel::ChannelIdentity::generate();
        let member = SigningKey::generate(&mut OsRng);
        let join = [0x77u8; 32];
        let presence = SignedRecord::channel_presence_v2_at(
            "Ada", ChannelLanguages::new(Some("ja"), None), channel.channel_id, &join, false, &[0x42; 32], &member, 1_800_000_000,
        );
        assert!(presence.channel_store_ok());
        let extra = presence.channel.as_ref().unwrap().extra.clone();
        for bad in [extra[..extra.len() - 1].to_vec(), [extra.clone(), vec![0]].concat(), {
            let mut v = extra.clone();
            v[0] = 3;
            v
        }] {
            let mut malformed = presence.clone();
            malformed.channel.as_mut().unwrap().extra = bad;
            assert!(!malformed.channel_store_ok());
        }
        // The only shapes a 1.7.4 storer keeps.
        assert!(![32, channel::PRESENCE_EXTRA_ENC_LEN].contains(&channel::PRESENCE_EXTRA_V2_LEN));

        let member_pub = member.verifying_key().to_bytes();
        let owner_seed = [0x0Au8; 32];
        let blind = channel::epoch_blind(&owner_seed, &member_pub, &channel.channel_id).unwrap();
        let member_id = channel::epoch_member_id(&blind, 2);
        let envelope = [&[channel::EPOCH_ENVELOPE_VERSION][..], &[0u8; channel::EPOCH_ENVELOPE_LEN - 1]].concat();
        let build = |blind: Option<&[u8; 32]>, epoch: i64, envelope: &[u8], signer: &SigningKey| {
            SignedRecord::channel_key_epoch_at(
                channel.channel_id,
                channel.pubkey,
                &member_pub,
                blind,
                epoch,
                envelope,
                signer,
                1_800_000_000,
            )
        };
        let epoch = build(Some(&blind), 2, &envelope, &channel.signing_key);
        assert!(epoch.channel_store_ok());
        assert_eq!(channel_flags_from_data(&epoch.data).map(|f| f & CHANNEL_FLAG_BLINDED), Some(CHANNEL_FLAG_BLINDED));
        assert_eq!(&epoch.channel.as_ref().unwrap().extra[..32], &member_id);
        assert_eq!(epoch.keyword_hash, channel::epoch_key_v2(&channel.channel_id, &member_id, 2));
        assert!(!build(Some(&blind), 0, &envelope, &channel.signing_key).channel_store_ok());
        assert!(!build(Some(&blind), 2, &envelope[..40], &channel.signing_key).channel_store_ok());
        assert!(!build(Some(&blind), 2, &envelope, &member).channel_store_ok());

        // Signed by the room key itself but filed under any other key, it is
        // refused: another epoch's, another member id's, another room's, the
        // v1 key, or any key at all.
        let other_id = channel::epoch_member_id(&[0x5Eu8; 32], 2);
        for key in [
            channel::epoch_key_v2(&channel.channel_id, &member_id, 3),
            channel::epoch_key_v2(&channel.channel_id, &channel::epoch_member_id(&blind, 3), 2),
            channel::epoch_key_v2(&channel.channel_id, &other_id, 2),
            channel::epoch_key_v2(&[0x01; 16], &member_id, 2),
            channel::epoch_key(&channel.channel_id, &member_id, 2),
            channel::presence_key(&channel.channel_id, &join, 7),
            [0xEE; 16],
        ] {
            let misfiled = SignedRecord::build_with_media(
                RECORD_TYPE_CHANNEL,
                key,
                channel.channel_id,
                channel.pubkey,
                pack_channel_file_size(CHANNEL_KIND_EPOCH, CHANNEL_FLAG_PRIVATE | CHANNEL_FLAG_BLINDED),
                "",
                None,
                Some(epoch.channel.as_ref().unwrap().extra.clone()),
                None,
                &channel.signing_key,
                1_800_000_000,
            );
            assert!(!misfiled.channel_store_ok());
        }

        // Without the flag, the v1 rule recomputes the key and refuses it.
        let mut as_v1 = epoch.clone();
        as_v1.channel.as_mut().unwrap().flags &= !CHANNEL_FLAG_BLINDED;
        assert!(!as_v1.channel_store_ok());

        let parsed = SignedRecord::parse_channel_key_epoch_record(&blob_of(&epoch), &channel.channel_id).unwrap();
        assert!(parsed.blinded);
        assert_eq!(parsed.slot, member_id);
    }

    /// A member's languages read back from every form of their presence: from
    /// the signed header in a public room, from inside the seal in a private
    /// one, where the header says nothing a storer could read. A leave notice
    /// carries none.
    #[test]
    fn a_members_language_rides_every_presence_form() {
        let channel = channel::ChannelIdentity::generate();
        let member = SigningKey::generate(&mut OsRng);
        let now = 1_800_000_000;
        let ja_en = ChannelLanguages::new(Some("ja"), Some("en"));

        let public_join = channel::public_join_secret(&channel.pubkey);
        let public = SignedRecord::channel_presence_forms(
            "Ada", ja_en, channel.channel_id, channel.pubkey, &public_join, false, false, &[0x42; 32], &member, now,
        );
        assert_eq!(public.len(), 1);
        assert!(public[0].channel_store_ok());
        assert_eq!(channel_language_from_file_size(public[0].file_size), Some("ja"), "what older builds read");
        assert_eq!(channel_second_language_from_file_size(public[0].file_size), Some("en"));
        assert_eq!(channel_kind_from_data(&public[0].data), Some(CHANNEL_KIND_PRESENCE));
        let read = SignedRecord::parse_channel_presence_member(&blob_of(&public[0]), &channel.channel_id, None).unwrap();
        assert_eq!((read.nickname.as_str(), read.language, read.language2), ("Ada", Some("ja"), Some("en")));

        let join = [0x77u8; 32];
        let key = channel::content_key(&join);
        let blind = channel::presence_room_blind(&channel.channel_id, &join);
        let mut private = SignedRecord::channel_presence_forms(
            "Ada", ja_en, channel.channel_id, channel.pubkey, &join, true, false, &[0x42; 32], &member, now,
        );
        assert_eq!(private.len(), 1);
        // The v1 copy as 1.7.5 to 1.7.8 still publish it beside v2.
        private.push(SignedRecord::channel_presence_v1_at(
            "Ada",
            ja_en,
            channel.channel_id,
            channel.pubkey,
            &join,
            true,
            channel::presence_epoch(now),
            false,
            &[0x42; 32],
            &member,
            now,
        ));
        for record in &private {
            assert!(record.channel_store_ok());
            assert_eq!(channel_language_from_file_size(record.file_size), None, "kept out of the header");
            assert_eq!(channel_second_language_from_file_size(record.file_size), None);
        }
        let v2 = SignedRecord::parse_channel_presence_member_v2(&blob_of(&private[0]), &channel.channel_id, &join, &blind)
            .unwrap();
        assert_eq!((v2.language, v2.language2), (Some("ja"), Some("en")));
        let v1 = SignedRecord::parse_channel_presence_member(&blob_of(&private[1]), &channel.channel_id, Some(&key))
            .unwrap();
        assert_eq!((v1.language, v1.language2), (Some("ja"), Some("en")));

        let none = SignedRecord::channel_presence_forms(
            "Ada", ChannelLanguages::default(), channel.channel_id, channel.pubkey, &public_join, false, false, &[0x42; 32], &member, now,
        );
        let read = SignedRecord::parse_channel_presence_member(&blob_of(&none[0]), &channel.channel_id, None).unwrap();
        assert_eq!((read.language, read.language2), (None, None));

        for private in [false, true] {
            let secret = if private { join } else { public_join };
            let left = SignedRecord::channel_presence_forms(
                "Ada", ja_en, channel.channel_id, channel.pubkey, &secret, private, true, &[0x42; 32], &member, now,
            );
            let last = left.last().unwrap();
            let read = if private {
                SignedRecord::parse_channel_presence_member_v2(&blob_of(last), &channel.channel_id, &join, &blind)
            } else {
                SignedRecord::parse_channel_presence_member(&blob_of(last), &channel.channel_id, Some(&key))
            }
            .unwrap();
            assert!(read.departed);
            assert_eq!((read.language, read.language2), (None, None));
        }
    }

    /// A second language stands only beside a first and never repeats it,
    /// whether a setting or a peer's record says otherwise.
    #[test]
    fn a_second_language_needs_a_different_first() {
        assert_eq!(ChannelLanguages::new(Some("de"), Some("fr")).secondary, Some("fr"));
        assert_eq!(ChannelLanguages::new(Some("de"), Some("de")).secondary, None);
        assert_eq!(ChannelLanguages::new(None, Some("fr")), ChannelLanguages::default());
        let de = channel_language_wire_id("de");
        let fr = channel_language_wire_id("fr");
        assert_eq!(ChannelLanguages::from_wire_ids(de, de), ChannelLanguages::new(Some("de"), None));
        assert_eq!(ChannelLanguages::from_wire_ids(0, fr), ChannelLanguages::default());
        assert_eq!(ChannelLanguages::from_wire_ids(de, 255).secondary, None, "a later build's code reads as none");
    }

    /// Past the cut-over a private room's presence and key records go out in
    /// v2 alone, but for the owner's own key copy, and v1 only where v2 would
    /// hide nothing.
    #[test]
    fn private_membership_records_are_published_in_v2_past_the_cut_over() {
        let channel = channel::ChannelIdentity::generate();
        let member = SigningKey::generate(&mut OsRng);
        let join = [0x77u8; 32];
        let now = 1_800_000_000;
        for departed in [false, true] {
            let forms = SignedRecord::channel_presence_forms(
                "Ada", ChannelLanguages::default(), channel.channel_id, channel.pubkey, &join, true, departed, &[0x42; 32], &member, now,
            );
            assert_eq!(forms.len(), 1);
            assert_ne!(forms[0].file_hash, channel.channel_id, "v2, which names neither the room nor the member");
            assert_eq!(forms[0].keyword_hash, channel::presence_key(&channel.channel_id, &join, channel::presence_epoch(now)));
            assert!(forms.iter().all(|r| r.timestamp == now && r.channel_store_ok()));
            assert!(forms.iter().all(|r| r.channel.as_ref().unwrap().is_departed() == departed));
        }
        let public = SignedRecord::channel_presence_forms(
            "Ada",
            ChannelLanguages::default(),
            channel.channel_id,
            channel.pubkey,
            &channel::public_join_secret(&channel.pubkey),
            false,
            false,
            &[0x42; 32],
            &member,
            now,
        );
        assert_eq!(public.len(), 1);
        assert_eq!(public[0].file_hash, channel.channel_id);

        let member_pub = member.verifying_key().to_bytes();
        let blind = channel::epoch_blind(&[0x0Au8; 32], &member_pub, &channel.channel_id).unwrap();
        let sealed = [&[channel::EPOCH_ENVELOPE_VERSION][..], &[0u8; channel::EPOCH_ENVELOPE_LEN - 1]].concat();
        let epoch_forms = |own: bool, epoch: i64| {
            SignedRecord::channel_key_epoch_forms(
                channel.channel_id, channel.pubkey, &member_pub, own, epoch, &blind, &sealed, &channel.signing_key,
            )
        };
        for epoch in [1, 2] {
            let members = epoch_forms(false, epoch);
            assert_eq!(members.len(), 1, "a member's copy in v2 alone");
            assert!(members[0].channel.as_ref().unwrap().flags & CHANNEL_FLAG_BLINDED != 0);
            assert_eq!(
                members[0].keyword_hash,
                channel::epoch_key_v2(&channel.channel_id, &channel::epoch_member_id(&blind, epoch), epoch)
            );
            assert!(members[0].channel_store_ok());

            // The owner's own copy still goes out in v1 too: kind 3 names the
            // owner already, and a restored device reads its keys back from it.
            let own = epoch_forms(true, epoch);
            assert_eq!(own.len(), 2);
            assert_eq!(own[1].keyword_hash, channel::epoch_key(&channel.channel_id, &member_pub, epoch));
            assert!(own.iter().all(|r| r.timestamp == own[0].timestamp && r.channel_store_ok()));
        }
    }

    /// A snapshot carries the stamp it was built at and the signature that
    /// orders it against another from the same second.
    #[test]
    fn a_stamped_moderation_snapshot_parses_back_with_its_stamp_and_signature() {
        let ident = channel::ChannelIdentity::generate();
        let at = chrono::Utc::now().timestamp() + 3;
        let record = SignedRecord::channel_moderation_at(
            "rules",
            "",
            &[],
            &[],
            &ModerationTail::default(),
            ident.channel_id,
            ident.pubkey,
            false,
            &ident.signing_key,
            at,
        )
        .expect("the fixture fits one record");
        assert_eq!(record.timestamp, at);
        let mut blob = record.data.clone();
        blob.extend_from_slice(&record.signature);
        let parsed = SignedRecord::parse_channel_moderation(&blob, &ident.channel_id).unwrap();
        assert_eq!(parsed.timestamp, at);
        assert_eq!(parsed.signature, record.signature);
    }

    #[test]
    fn moderation_snapshots_order_by_stamp_then_signature() {
        let (low, high) = ([0x10u8; 64], [0x20u8; 64]);
        assert!(moderation_supersedes(11, &low, 10, Some(&high)), "newer wins");
        assert!(!moderation_supersedes(9, &high, 10, Some(&low)), "older never does");
        assert!(moderation_supersedes(10, &high, 10, Some(&low)));
        assert!(!moderation_supersedes(10, &low, 10, Some(&high)));
        assert!(
            moderation_supersedes(10, &low, 10, Some(&low)),
            "the same snapshot again is harmless to apply"
        );
        assert!(
            moderation_supersedes(10, &low, 10, None),
            "a held snapshot with no recorded signature ties the old way"
        );
    }

    #[test]
    fn channel_moderation_round_trip() {
        let ident = channel::ChannelIdentity::generate();
        let banned = [[0x11u8; 32], [0x22u8; 32]];
        let mods = [[0xAAu8; 32]];
        let owner = [0x77u8; 32];
        let owner_tail = ModerationTail {
            owner_pubkey: Some(owner),
            ..Default::default()
        };
        let record = SignedRecord::channel_moderation(
            "rules",
            "be kind",
            &banned,
            &mods,
            &owner_tail,
            ident.channel_id,
            ident.pubkey,
            false,
            &ident.signing_key,
        )
        .expect("the fixture fits one record");
        assert!(record.channel_store_ok());
        let parsed = SignedRecord::from_wire(&record.data, record.signature).unwrap();
        let (welcome, bans, parsed_mods, parsed_tail) =
            decode_moderation_extra(&parsed.channel.unwrap().extra).unwrap();
        assert_eq!(parsed.file_name, "rules");
        assert_eq!(welcome, "be kind");
        assert_eq!(bans, banned);
        assert_eq!(parsed_mods, mods);
        assert_eq!(parsed_tail.owner_pubkey, Some(owner));

        let mut blob = record.data.clone();
        blob.extend_from_slice(&record.signature);
        let mod_info = SignedRecord::parse_channel_moderation(&blob, &ident.channel_id).unwrap();
        assert_eq!(mod_info.topic, "rules");
        assert_eq!(mod_info.welcome, "be kind");
        assert_eq!(mod_info.banned_pubkeys, banned);
        assert_eq!(mod_info.moderator_pubkeys, mods);
        assert_eq!(
            mod_info.tail.owner_pubkey,
            Some(owner),
            "members can only refuse a ban on the owner if the record names them"
        );
        assert_eq!(mod_info.publisher_key, ident.pubkey);
        assert!(SignedRecord::parse_channel_moderation(&blob, &[0x00; 16]).is_none());

        // A record that omits the owner is readable, and reports unknown rather
        // than defaulting to some pubkey nobody holds.
        let anonymous = SignedRecord::channel_moderation(
            "rules",
            "be kind",
            &banned,
            &mods,
            &ModerationTail::default(),
            ident.channel_id,
            ident.pubkey,
            false,
            &ident.signing_key,
        )
        .expect("the fixture fits one record");
        let mut anon_blob = anonymous.data.clone();
        anon_blob.extend_from_slice(&anonymous.signature);
        let anon_info =
            SignedRecord::parse_channel_moderation(&anon_blob, &ident.channel_id).unwrap();
        assert_eq!(anon_info.tail.owner_pubkey, None);
        assert_eq!(anon_info.banned_pubkeys, banned);

        let successor = channel::ChannelIdentity::generate();
        let handoff = SignedRecord::channel_handoff(
            1,
            successor.pubkey,
            ident.channel_id,
            ident.pubkey,
            true,
            &ident.signing_key,
        );
        assert!(handoff.channel_store_ok());
        assert_ne!(handoff.keyword_hash, record.keyword_hash);
        let mut hblob = handoff.data.clone();
        hblob.extend_from_slice(&handoff.signature);
        let parsed = SignedRecord::parse_channel_handoff(&hblob, &ident.channel_id).unwrap();
        assert_eq!(parsed.successor_pubkey, successor.pubkey);
        assert_eq!(parsed.successor_channel_id, successor.channel_id);
        assert_eq!(parsed.flags, channel::HANDOFF_FLAG_KEEP_JOIN_SECRET);
        assert!(SignedRecord::parse_channel_handoff(&hblob, &[0u8; 16]).is_none());

        // Pre-delegation extra: welcome + bans and nothing after.
        let mut legacy = encode_moderation_extra("hi", &banned, &[], &ModerationTail::default());
        legacy.truncate(legacy.len() - 2);
        let (w, b, m, legacy_tail) = decode_moderation_extra(&legacy).unwrap();
        assert_eq!(w, "hi");
        assert_eq!(b, banned);
        assert!(m.is_empty());
        assert_eq!(legacy_tail, ModerationTail::default());

        // A partial owner key is malformed, not an older record: accepting a
        // short tail would let a truncated pubkey stand in for the owner.
        let mut short_owner = encode_moderation_extra(
            "hi",
            &banned,
            &[],
            &ModerationTail { owner_pubkey: Some([0x99u8; 32]), ..Default::default() },
        );
        short_owner.truncate(short_owner.len() - 1);
        assert!(decode_moderation_extra(&short_owner).is_none());
    }

    /// The moderation tail is how a member learns who owns a room, which epoch
    /// it is on, and who may inherit it. Fields were appended over time, so
    /// every prefix has to stay readable — a reader that rejected an older
    /// record would lose all three facts, and one that accepted a partial field
    /// would invent a truncated pubkey.
    #[test]
    fn every_prefix_of_the_moderation_tail_decodes_and_partials_do_not() {
        let owner = [0x11u8; 32];
        let nominee = [0x22u8; 32];
        let full = ModerationTail {
            owner_pubkey: Some(owner),
            key_epoch: Some(9),
            successor_nominee: Some(nominee),
            claim_after_days: Some(14),
            invites_owner_only: Some(true),
            slow_mode_secs: Some(30),
            room_name: None,
            announce_only: None,
            pinned_msg_ids: Vec::new(),
            language: None,
        };

        let round_trip = |tail: &ModerationTail| -> ModerationTail {
            let extra = encode_moderation_extra("hi", &[[0x01u8; 32]], &[[0x02u8; 32]], tail);
            let (_, _, _, decoded) = decode_moderation_extra(&extra).expect("decodes");
            decoded
        };

        // Every prefix survives, and stopping early does not fabricate the rest.
        assert_eq!(round_trip(&full), full);
        let no_slow = ModerationTail {
            slow_mode_secs: None,
            ..full.clone()
        };
        assert_eq!(round_trip(&no_slow), no_slow);
        let no_invites = ModerationTail {
            invites_owner_only: None,
            ..no_slow.clone()
        };
        assert_eq!(round_trip(&no_invites), no_invites);
        let no_days = ModerationTail {
            claim_after_days: None,
            ..no_invites.clone()
        };
        assert_eq!(round_trip(&no_days), no_days);
        let owner_and_epoch = ModerationTail {
            successor_nominee: None,
            ..no_days.clone()
        };
        assert_eq!(round_trip(&owner_and_epoch), owner_and_epoch);
        let owner_only = ModerationTail {
            owner_pubkey: Some(owner),
            ..Default::default()
        };
        assert_eq!(round_trip(&owner_only), owner_only);
        assert_eq!(
            round_trip(&ModerationTail::default()),
            ModerationTail::default()
        );

        // A later field without its predecessor cannot be located, so it is
        // dropped on the way out rather than written somewhere unreadable.
        let orphan = ModerationTail {
            owner_pubkey: None,
            key_epoch: Some(4),
            successor_nominee: Some(nominee),
            claim_after_days: Some(7),
            invites_owner_only: None,
            slow_mode_secs: Some(10),
            room_name: None,
            announce_only: Some(true),
            pinned_msg_ids: vec![[0x44u8; 16]],
            language: None,
        };
        assert_eq!(round_trip(&orphan), ModerationTail::default());

        // A renamed room with slow mode off writes an explicit zero so the
        // name can be located after it; zero reads back as "off".
        let renamed = ModerationTail {
            slow_mode_secs: None,
            room_name: Some("Renamed Room".to_string()),
            ..full.clone()
        };
        assert_eq!(
            round_trip(&renamed),
            ModerationTail {
                slow_mode_secs: Some(0),
                ..renamed.clone()
            }
        );
        // A room never renamed publishes exactly what it did before the field.
        assert_eq!(
            encode_moderation_extra("hi", &[], &[], &no_slow),
            encode_moderation_extra(
                "hi",
                &[],
                &[],
                &ModerationTail { room_name: None, ..no_slow.clone() }
            )
        );
        // A name cut short is malformed, not an older record.
        let with_name = encode_moderation_extra("hi", &[], &[], &renamed);
        assert!(decode_moderation_extra(&with_name[..with_name.len() - 1]).is_none());
        // A zero-length name is a writer skipping the field, not a rename.
        let mut skipped = encode_moderation_extra("hi", &[], &[], &no_slow);
        skipped.extend_from_slice(&0u16.to_le_bytes());
        skipped.push(0);
        let (_, _, _, decoded) = decode_moderation_extra(&skipped).expect("decodes");
        assert_eq!(decoded.room_name, None);
        // And the byte past it is the announce flag, which leaves the name be.
        let mut newer = with_name.clone();
        newer.push(1);
        let (_, _, _, decoded) = decode_moderation_extra(&newer).expect("decodes");
        assert_eq!(decoded.room_name.as_deref(), Some("Renamed Room"));
        assert_eq!(decoded.announce_only, Some(true));
        // A name longer than this build writes — a later build's, say — is
        // skipped whole, and what follows it still decodes.
        let long_name = [b'n'; CHANNEL_NAME_MAX + 1];
        let mut longer = skipped.clone();
        longer.pop();
        longer.push(long_name.len() as u8);
        longer.extend_from_slice(&long_name);
        let complete_len = longer.len();
        longer.push(1);
        longer.push(1);
        longer.extend_from_slice(&[0x5Au8; 16]);
        let (_, _, _, decoded) =
            decode_moderation_extra(&longer).expect("an over-long name costs only the name");
        assert_eq!(decoded.room_name, None);
        assert_eq!(decoded.announce_only, Some(true));
        assert_eq!(decoded.pinned_msg_ids, vec![[0x5Au8; 16]]);
        assert_eq!(decoded.owner_pubkey, no_slow.owner_pubkey);
        let (_, _, _, decoded) =
            decode_moderation_extra(&longer[..complete_len]).expect("and may end the tail");
        assert_eq!(decoded.room_name, None);
        // Only bytes that are not there make it malformed.
        assert!(decode_moderation_extra(&longer[..complete_len - 1]).is_none());

        // Every partial field is malformed, not old. The lengths a writer can
        // legitimately stop at are the running totals of the field widths.
        const FULL_TAIL: usize = 32 + 8 + 32 + 2 + 1 + 2;
        let legitimate = [0, 32, 40, 72, 74, 75, FULL_TAIL];
        let base = encode_moderation_extra("hi", &[], &[], &full);
        let prefix_len = base.len() - FULL_TAIL;
        for tail_len in 0..=FULL_TAIL {
            if legitimate.contains(&tail_len) {
                continue;
            }
            let mut truncated = base.clone();
            truncated.truncate(prefix_len + tail_len);
            assert!(
                decode_moderation_extra(&truncated).is_none(),
                "a {tail_len}-byte tail is malformed"
            );
        }

        // A field this build has never heard of is skipped, not treated as a
        // reason to throw away the owner key and both lists with it. It comes
        // after every field this build knows, the pins included.
        let everything = ModerationTail {
            room_name: Some("Lobby".to_string()),
            announce_only: Some(true),
            pinned_msg_ids: vec![[0x0Au8; 16], [0x0Bu8; 16]],
            ..full.clone()
        };
        let mut from_the_future = encode_moderation_extra("hi", &[], &[], &everything);
        from_the_future.extend_from_slice(&[0xEE; 6]);
        let (_, _, _, decoded) = decode_moderation_extra(&from_the_future)
            .expect("a longer tail from a newer build still decodes");
        assert_eq!(decoded, everything);
    }

    /// The announce flag and the pins, with and without the fields before them
    /// that they force onto the wire.
    #[test]
    fn announce_only_and_pins_round_trip_behind_every_combination_of_their_predecessors() {
        let base = ModerationTail {
            owner_pubkey: Some([0x11u8; 32]),
            key_epoch: Some(3),
            successor_nominee: Some([0u8; 32]),
            claim_after_days: Some(0),
            invites_owner_only: Some(false),
            ..Default::default()
        };
        let round_trip = |tail: &ModerationTail| -> ModerationTail {
            let extra = encode_moderation_extra("hi", &[[0x01u8; 32]], &[[0x02u8; 32]], tail);
            decode_moderation_extra(&extra).expect("decodes").3
        };
        let pins = vec![[0xA1u8; 16], [0xA2u8; 16], [0xA3u8; 16]];
        for slow in [None, Some(30)] {
            for name in [None, Some("Renamed".to_string())] {
                for announce in [None, Some(true)] {
                    for pinned in [Vec::new(), pins.clone()] {
                        let tail = ModerationTail {
                            slow_mode_secs: slow,
                            room_name: name.clone(),
                            announce_only: announce,
                            pinned_msg_ids: pinned.clone(),
                            ..base.clone()
                        };
                        let later = announce.is_some() || !pinned.is_empty();
                        // What a reader sees for each forced predecessor: zero
                        // slow mode, no name, and an explicit "not announce-only".
                        let expected = ModerationTail {
                            slow_mode_secs: slow.or((name.is_some() || later).then_some(0)),
                            announce_only: if later { Some(announce.is_some()) } else { None },
                            ..tail.clone()
                        };
                        assert_eq!(round_trip(&tail), expected, "{tail:?}");
                    }
                }
            }
        }

        // Off is not written, so a room that never used either field is
        // byte-identical to what it published before they existed.
        let off = ModerationTail {
            announce_only: Some(false),
            ..base.clone()
        };
        assert_eq!(
            encode_moderation_extra("hi", &[], &[], &off),
            encode_moderation_extra("hi", &[], &[], &base)
        );

        // Past the cap, only the newest pins travel; repeats are one pin.
        let many = ModerationTail {
            pinned_msg_ids: vec![[1u8; 16], [2u8; 16], [3u8; 16], [4u8; 16]],
            ..base.clone()
        };
        assert_eq!(
            round_trip(&many).pinned_msg_ids,
            vec![[2u8; 16], [3u8; 16], [4u8; 16]]
        );
        let mut repeated = encode_moderation_extra("hi", &[], &[], &base);
        repeated.extend_from_slice(&0u16.to_le_bytes());
        repeated.push(0);
        repeated.push(1);
        repeated.push(2);
        repeated.extend_from_slice(&[7u8; 16]);
        repeated.extend_from_slice(&[7u8; 16]);
        let decoded = decode_moderation_extra(&repeated).expect("decodes").3;
        assert_eq!(decoded.pinned_msg_ids, vec![[7u8; 16]]);
        assert_eq!(decoded.announce_only, Some(true));
        // A later build allowed more pins than this one: still readable, and
        // the newest are what this build keeps.
        let mut wider = encode_moderation_extra("hi", &[], &[], &base);
        wider.extend_from_slice(&0u16.to_le_bytes());
        wider.push(0);
        wider.push(0);
        wider.push(5);
        for i in 1..=5u8 {
            wider.extend_from_slice(&[i; 16]);
        }
        let decoded = decode_moderation_extra(&wider).expect("decodes").3;
        assert_eq!(decoded.pinned_msg_ids, vec![[3u8; 16], [4u8; 16], [5u8; 16]]);
    }

    /// Every length a writer can stop at, now that the tail runs on past the
    /// room name, and a partial field everywhere else.
    #[test]
    fn the_tail_with_pins_decodes_at_every_field_boundary_and_nowhere_else() {
        let full = ModerationTail {
            owner_pubkey: Some([0x11u8; 32]),
            key_epoch: Some(9),
            successor_nominee: Some([0x22u8; 32]),
            claim_after_days: Some(14),
            invites_owner_only: Some(true),
            slow_mode_secs: Some(30),
            room_name: Some("Lobby".to_string()),
            announce_only: Some(true),
            pinned_msg_ids: vec![[0xA1u8; 16], [0xA2u8; 16]],
            language: None,
        };
        const TO_SLOW: usize = 32 + 8 + 32 + 2 + 1 + 2;
        const TO_NAME: usize = TO_SLOW + 1 + 5;
        const TO_ANNOUNCE: usize = TO_NAME + 1;
        const FULL_TAIL: usize = TO_ANNOUNCE + 1 + 2 * 16;
        let base = encode_moderation_extra("hi", &[], &[], &full);
        let prefix_len = base.len() - FULL_TAIL;
        let legitimate = [0, 32, 40, 72, 74, 75, TO_SLOW, TO_NAME, TO_ANNOUNCE, FULL_TAIL];
        for tail_len in 0..=FULL_TAIL {
            let mut truncated = base.clone();
            truncated.truncate(prefix_len + tail_len);
            let decoded = decode_moderation_extra(&truncated);
            if legitimate.contains(&tail_len) {
                assert!(decoded.is_some(), "a {tail_len}-byte tail is a valid prefix");
            } else {
                assert!(decoded.is_none(), "a {tail_len}-byte tail is malformed");
            }
        }
        let (_, _, _, decoded) = decode_moderation_extra(&base).expect("decodes");
        assert_eq!(decoded, full);
        // Stopping after the flag reads as "announce-only, nothing pinned".
        let mut flag_only = base.clone();
        flag_only.truncate(prefix_len + TO_ANNOUNCE);
        let decoded = decode_moderation_extra(&flag_only).expect("decodes").3;
        assert_eq!(decoded.announce_only, Some(true));
        assert!(decoded.pinned_msg_ids.is_empty());
    }

    /// The decoder released builds run (v1.6.0 through v1.6.7), verbatim but
    /// for returning the fields it knew as a tuple. It stops after slow mode.
    #[allow(clippy::type_complexity)]
    fn v1_6_decode(
        mut rest: &[u8],
    ) -> Option<(
        Option<[u8; 32]>,
        Option<u64>,
        Option<[u8; 32]>,
        Option<u16>,
        Option<bool>,
        Option<u16>,
    )> {
        let mut tail = (None, None, None, None, None, None);
        if rest.is_empty() {
            return Some(tail);
        }
        if rest.len() < 32 {
            return None;
        }
        tail.0 = Some(<[u8; 32]>::try_from(&rest[..32]).ok()?);
        rest = &rest[32..];
        if rest.is_empty() {
            return Some(tail);
        }
        if rest.len() < 8 {
            return None;
        }
        tail.1 = Some(u64::from_le_bytes(rest[..8].try_into().ok()?));
        rest = &rest[8..];
        if rest.is_empty() {
            return Some(tail);
        }
        if rest.len() < 32 {
            return None;
        }
        tail.2 = Some(<[u8; 32]>::try_from(&rest[..32]).ok()?);
        rest = &rest[32..];
        if rest.is_empty() {
            return Some(tail);
        }
        if rest.len() < 2 {
            return None;
        }
        tail.3 = Some(u16::from_le_bytes(rest[..2].try_into().ok()?));
        rest = &rest[2..];
        if rest.is_empty() {
            return Some(tail);
        }
        tail.4 = Some(rest[0] != 0);
        rest = &rest[1..];
        if rest.is_empty() {
            return Some(tail);
        }
        if rest.len() < 2 {
            return None;
        }
        tail.5 = Some(u16::from_le_bytes(rest[..2].try_into().ok()?));
        Some(tail)
    }

    /// A released 1.6 build reads an announce-only room with pins as the room
    /// it already understood: every field it knows, intact, and the rest
    /// ignored. That holds with or without slow mode and a name, since both
    /// are forced onto the wire as "off" / "none" when a later field needs them.
    #[test]
    fn a_released_decoder_reads_the_fields_it_knows_from_a_tail_with_pins() {
        for slow in [None, Some(60)] {
            for name in [None, Some("Lobby".to_string())] {
                let tail = ModerationTail {
                    owner_pubkey: Some([0x11u8; 32]),
                    key_epoch: Some(5),
                    successor_nominee: Some([0x22u8; 32]),
                    claim_after_days: Some(30),
                    invites_owner_only: Some(true),
                    slow_mode_secs: slow,
                    room_name: name,
                    announce_only: Some(true),
                    pinned_msg_ids: vec![[0xA1u8; 16], [0xA2u8; 16], [0xA3u8; 16]],
                    language: None,
                };
                let mut out = Vec::new();
                tail.encode(&mut out);
                let old = v1_6_decode(&out).expect("a 1.6 build still accepts the snapshot");
                assert_eq!(
                    old,
                    (
                        Some([0x11u8; 32]),
                        Some(5),
                        Some([0x22u8; 32]),
                        Some(30),
                        Some(true),
                        Some(slow.unwrap_or(0)),
                    )
                );
            }
        }
    }

    #[test]
    fn truncated_channel_trailer_is_rejected() {
        let ident = channel::ChannelIdentity::generate();
        let record = SignedRecord::channel_index(
            "x",
            ident.channel_id,
            ident.pubkey,
            false,
            None,
            &ident.signing_key,
        );
        let truncated = &record.data[..record.data.len() - 1];
        assert!(SignedRecord::from_wire(truncated, record.signature).is_none());
        let mut blob = truncated.to_vec();
        blob.extend_from_slice(&record.signature);
        assert!(!SignedRecord::value_blob_is_authentic(&blob));
    }

    /// `decode_source_contact` carries the most length arithmetic in this file
    /// — the 41-byte contact block plus a 174-byte buddy/endorsement trailer —
    /// and the record-level fuzz essentially never reached it: a random buffer
    /// gets there only if byte 0 happens to be `RECORD_TYPE_SOURCE` *and* the
    /// random `u16` name length is small enough for the body to hold it, which
    /// is a fraction of a percent per iteration. Fuzzing the decoder directly is
    /// what the moderation test already does, and is the model here.
    /// A firewalled record's QUIC port survives the round trip, and older
    /// decoders see the record they always did: two bytes alone are below the
    /// callback trailer's size, and with a buddy the trailer's own bytes come
    /// first, unchanged.
    #[test]
    fn a_quic_port_round_trips_without_disturbing_older_decoders() {
        let buddy = SourceBuddy {
            ip: Ipv4Addr::new(198, 51, 100, 9),
            udp_port: 4672,
            noise_pub: [0x66; 32],
            ed25519_pub: [0x77; 32],
            endorsed_until: 1_900_000_000,
            endorsement: [0x88; 64],
        };
        let plain = SourceContact {
            ip: Ipv4Addr::new(203, 0, 113, 7),
            tcp_port: 4662,
            udp_port: 4672,
            flags: crate::network::ember::SOURCE_FLAG_FIREWALLED,
            noise_pub: [0x33; 32],
            ..SourceContact::default()
        };
        let buddied = SourceContact {
            user_hash: Some([0x44; 16]),
            callback_token: Some([0x55; 16]),
            buddy: Some(buddy),
            ..plain
        };
        for base in [plain, buddied] {
            let with_port = SourceContact { quic_port: Some(4711), ..base };
            let mut without = Vec::new();
            encode_source_contact(&mut without, &base);
            let mut with = Vec::new();
            encode_source_contact(&mut with, &with_port);

            assert_eq!(decode_source_contact(&with, 0), Some(with_port));
            assert_eq!(decode_source_contact(&without, 0), Some(base));
            assert_eq!(with.len(), source_contact_encoded_len(Some(&with_port)));
            assert_eq!(with.len(), without.len() + SOURCE_QUIC_PORT_LEN);
            // Everything but the flag byte matches up to the old length.
            let flags_at = 8;
            assert_eq!(with[..flags_at], without[..flags_at]);
            assert_eq!(with[flags_at + 1..without.len()], without[flags_at + 1..]);
            let residual = with.len() - SOURCE_CONTACT_WIRE_LEN;
            if base.buddy.is_none() {
                assert!(residual < SOURCE_CALLBACK_TRAILER_V1_LEN);
            }
        }
        let zero = SourceContact { quic_port: Some(0), ..plain };
        let mut buf = Vec::new();
        encode_source_contact(&mut buf, &zero);
        assert_eq!(buf.len(), SOURCE_CONTACT_WIRE_LEN, "port 0 is not written");
    }

    /// The cheap authenticity check refuses what `from_wire` refuses: a source
    /// whose contact flags a QUIC port it has no room for, and which would
    /// otherwise take a result slot only to be dropped at the far end.
    #[test]
    fn a_source_flagging_a_quic_port_it_lacks_is_not_authentic() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x5C; 32]);
        let contact = SourceContact {
            ip: Ipv4Addr::new(203, 0, 113, 7),
            tcp_port: 4662,
            udp_port: 4672,
            flags: crate::network::ember::SOURCE_FLAG_FIREWALLED,
            noise_pub: [0x33; 32],
            quic_port: Some(4711),
            ..SourceContact::default()
        };
        let blob = |record: &SignedRecord| [record.data.as_slice(), &record.signature].concat();
        let good = SignedRecord::source([1; 16], [0; 32], 10, "q.iso", contact, &sk);
        assert!(SignedRecord::value_blob_is_authentic(&blob(&good)));
        assert_eq!(
            source_buddy_ip_from_record_data(&good.data),
            None,
            "no buddy named"
        );

        let plain = SignedRecord::source([1; 16], [0; 32], 10, "q.iso", SourceContact { quic_port: None, ..contact }, &sk);
        let mut data = plain.data.clone();
        data[RECORD_HEADER_LEN + "q.iso".len() + 8] |= SOURCE_CONTACT_FLAG_QUIC_PORT;
        let signature = crypto::sign(&sk, &data);
        assert!(SignedRecord::from_wire(&data, signature).is_none());
        let mut forged = data.clone();
        forged.extend_from_slice(&signature);
        assert!(!SignedRecord::value_blob_is_authentic(&forged));
    }

    #[test]
    fn a_source_records_trailer_names_its_buddy() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x5D; 32]);
        let buddy_ip = Ipv4Addr::new(198, 51, 100, 9);
        let contact = SourceContact {
            ip: Ipv4Addr::new(10, 0, 0, 7),
            tcp_port: 4662,
            udp_port: 4672,
            flags: crate::network::ember::SOURCE_FLAG_FIREWALLED,
            noise_pub: [0x33; 32],
            callback_token: Some([0x55; 16]),
            buddy: Some(SourceBuddy {
                ip: buddy_ip,
                udp_port: 4672,
                noise_pub: [0x66; 32],
                ed25519_pub: [0x77; 32],
                endorsed_until: 1_900_000_000,
                endorsement: [0x88; 64],
            }),
            ..SourceContact::default()
        };
        let record = SignedRecord::source([2; 16], [0; 32], 10, "b.iso", contact, &sk);
        assert_eq!(source_buddy_ip_from_record_data(&record.data), Some(buddy_ip));
        let keyword = SignedRecord::keyword("b", [2; 16], [0; 32], 10, "b.iso", &sk);
        assert_eq!(source_buddy_ip_from_record_data(&keyword.data), None);
    }

    #[test]
    fn decode_source_contact_fuzz_never_panics() {
        use rand::Rng;
        let mut rng = crate::fuzz::rng(0x50C0_17AC);

        let plain = SourceContact {
            ip: std::net::Ipv4Addr::new(203, 0, 113, 7),
            tcp_port: 4662,
            udp_port: 4672,
            flags: 0,
            noise_pub: [0x33; 32],
            user_hash: None,
            buddy: None,
            callback_token: None,
            quic_port: None,
        };
        let with_buddy = SourceContact {
            flags: crate::network::ember::SOURCE_FLAG_RELAY_CAPABLE,
            user_hash: Some([0x44; 16]),
            callback_token: Some([0x55; 16]),
            buddy: Some(SourceBuddy {
                ip: std::net::Ipv4Addr::new(198, 51, 100, 9),
                udp_port: 4672,
                noise_pub: [0x66; 32],
                ed25519_pub: [0x77; 32],
                endorsed_until: 1_900_000_000,
                endorsement: [0x88; 64],
            }),
            ..plain
        };
        let with_quic = SourceContact { quic_port: Some(4711), ..plain };
        let buddy_and_quic = SourceContact { quic_port: Some(4711), ..with_buddy };
        let mut seeds = Vec::new();
        for sc in [plain, with_buddy, with_quic, buddy_and_quic] {
            let mut buf = Vec::new();
            encode_source_contact(&mut buf, &sc);
            seeds.push(buf);
        }

        let mut decoded_ok = 0usize;
        for i in 0..crate::fuzz::rounds(2_000) {
            // Mostly random, with well-formed encodings and bit-flipped copies
            // mixed in so the trailer's own length checks are actually reached.
            let buf = match i % 7 {
                0 => seeds[i % seeds.len()].clone(),
                1 => {
                    let mut b = seeds[i % seeds.len()].clone();
                    if !b.is_empty() {
                        let at = rng.gen_range(0..b.len());
                        b[at] ^= 1 << rng.gen_range(0..8);
                    }
                    b
                }
                2 => {
                    let mut b = seeds[i % seeds.len()].clone();
                    let keep = rng.gen_range(0..=b.len());
                    b.truncate(keep);
                    b
                }
                _ => {
                    let len = rng.gen_range(0..=400usize);
                    let mut b = vec![0u8; len];
                    rng.fill(&mut b[..]);
                    b
                }
            };
            // Offsets past the end included deliberately: the decoder has to
            // refuse them rather than index into nothing.
            let off = if i % 3 == 0 {
                0
            } else {
                rng.gen_range(0..=buf.len().saturating_add(8))
            };
            if decode_source_contact(&buf, off).is_some() {
                decoded_ok += 1;
            }
        }
        assert!(
            decoded_ok > 0,
            "the fuzz never produced a contact the decoder accepted"
        );
    }

    #[test]
    fn an_epoch_record_in_a_later_envelope_version_is_stored_and_read_back() {
        let room = SigningKey::from_bytes(&[0x52; 32]);
        let room_pub = room.verifying_key().to_bytes();
        let channel_id = channel::channel_id_from_pubkey(&room_pub);
        let member = [0x61u8; 32];
        let mut later = vec![0xEEu8; 200];
        later[0] = 2;
        let record = SignedRecord::channel_key_epoch(channel_id, room_pub, &member, 7, &later, &room);
        assert!(record.channel_store_ok(), "a storer cannot read it, so it takes it");
        let mut blob = record.data.clone();
        blob.extend_from_slice(&record.signature);
        assert_eq!(
            SignedRecord::parse_channel_key_epoch(&blob, &channel_id),
            Some((member, 7, later.clone())),
            "and a member is handed it to decide whether it can open it"
        );
        let mut store = super::super::store::DhtStore::new();
        assert!(store.store(record.keyword_hash, record.data.clone(), record.signature));

        let bare = SignedRecord::channel_key_epoch(channel_id, room_pub, &member, 7, &[2], &room);
        assert!(!bare.channel_store_ok(), "a version byte alone is no envelope");
    }

    fn owned_rooms_record_with_extra(identity: &SigningKey, keyword_of: &[u8; 32], extra: Vec<u8>) -> SignedRecord {
        let pubkey = identity.verifying_key().to_bytes();
        SignedRecord::build(
            RECORD_TYPE_CHANNEL,
            channel::owned_rooms_key(keyword_of),
            crypto::node_id_from_ed25519_bytes(&pubkey).unwrap(),
            pubkey,
            pack_channel_file_size(CHANNEL_KIND_OWNED_ROOMS, 0),
            "",
            None,
            Some(extra),
            identity,
        )
    }

    #[test]
    fn an_owned_rooms_list_round_trips_and_only_its_identity_can_file_it() {
        let identity = SigningKey::from_bytes(&[0x3C; 32]);
        let pubkey = identity.verifying_key().to_bytes();
        let salts: Vec<channel::OwnedRoomSalt> = (0..OWNED_ROOMS_MAX as u8).map(|i| [i; 16]).collect();
        let record = SignedRecord::owned_rooms(&salts, &identity).expect("a full list fits");
        assert_eq!(record.keyword_hash, channel::owned_rooms_key(&pubkey));
        assert!(record.channel_store_ok());
        assert!(
            record.data.len() <= super::super::messages::MAX_STORE_RECORD_BYTES,
            "the longest list still fits one STORE"
        );
        let mut store = super::super::store::DhtStore::new();
        assert!(store.store(record.keyword_hash, record.data.clone(), record.signature));
        let mut blob = record.data.clone();
        blob.extend_from_slice(&record.signature);
        let (read, signed_at) = SignedRecord::parse_owned_rooms(&blob, &pubkey).expect("parses");
        assert_eq!(read, salts);
        assert_eq!(signed_at, record.timestamp);
        assert!(
            SignedRecord::parse_owned_rooms(&blob, &[0x01; 32]).is_none(),
            "read only as the identity it was asked for"
        );

        let empty = SignedRecord::owned_rooms(&[], &identity).unwrap();
        assert!(empty.channel_store_ok(), "an empty list is published too");
        assert!(SignedRecord::owned_rooms(&vec![[0u8; 16]; OWNED_ROOMS_MAX + 1], &identity).is_none());

        // Filed under someone else's key: refused, so no identity can replace
        // another's list.
        let other = SigningKey::from_bytes(&[0x4D; 32]).verifying_key().to_bytes();
        let mut extra = vec![OWNED_ROOMS_VERSION, 1];
        extra.extend_from_slice(&[9u8; 16]);
        assert!(!owned_rooms_record_with_extra(&identity, &other, extra.clone()).channel_store_ok());
        assert!(owned_rooms_record_with_extra(&identity, &pubkey, extra.clone()).channel_store_ok());

        // Miscounted, or trailing bytes this version does not have: refused.
        let mut short = extra.clone();
        short[1] = 2;
        assert!(!owned_rooms_record_with_extra(&identity, &pubkey, short).channel_store_ok());
        let mut trailing = extra.clone();
        trailing.push(0);
        assert!(!owned_rooms_record_with_extra(&identity, &pubkey, trailing).channel_store_ok());
        assert!(!owned_rooms_record_with_extra(&identity, &pubkey, vec![0, 0]).channel_store_ok());
    }

    #[test]
    fn a_later_owned_rooms_list_is_stored_and_its_salts_still_read() {
        let identity = SigningKey::from_bytes(&[0x5E; 32]);
        let pubkey = identity.verifying_key().to_bytes();
        let mut extra = vec![OWNED_ROOMS_VERSION + 1, 2];
        extra.extend_from_slice(&[1u8; 16]);
        extra.extend_from_slice(&[2u8; 16]);
        extra.extend_from_slice(b"what a later build adds");
        let record = owned_rooms_record_with_extra(&identity, &pubkey, extra);
        assert!(record.channel_store_ok());
        let mut blob = record.data.clone();
        blob.extend_from_slice(&record.signature);
        let (salts, _) = SignedRecord::parse_owned_rooms(&blob, &pubkey).expect("its prefix reads");
        assert_eq!(salts, vec![[1u8; 16], [2u8; 16]]);
    }

    fn settings_record_with_extra(
        signer: &SigningKey,
        room_pub: [u8; 32],
        keyword: [u8; 16],
        extra: Vec<u8>,
    ) -> SignedRecord {
        SignedRecord::build(
            RECORD_TYPE_CHANNEL,
            keyword,
            channel::channel_id_from_pubkey(&room_pub),
            room_pub,
            pack_channel_file_size(CHANNEL_KIND_SETTINGS, CHANNEL_FLAG_PRIVATE),
            "",
            None,
            Some(extra),
            signer,
        )
    }

    fn blob_of(record: &SignedRecord) -> Vec<u8> {
        let mut blob = record.data.clone();
        blob.extend_from_slice(&record.signature);
        blob
    }

    fn field(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&(value.len() as u16).to_le_bytes());
        out.extend_from_slice(value);
        out
    }

    fn commitments_value(entries: &[(i64, [u8; 32])]) -> Vec<u8> {
        let mut out = vec![entries.len() as u8];
        for (epoch, commitment) in entries {
            out.extend_from_slice(&epoch.to_le_bytes());
            out.extend_from_slice(commitment);
        }
        out
    }

    #[test]
    fn a_settings_record_round_trips_and_only_the_room_key_can_file_it() {
        let room = SigningKey::from_bytes(&[0x81; 32]);
        let room_pub = room.verifying_key().to_bytes();
        let channel_id = channel::channel_id_from_pubkey(&room_pub);
        let commitments: Vec<(i64, [u8; 32])> =
            (1..=SETTINGS_KEY_COMMITMENTS_MAX as i64).rev().map(|e| (e, [e as u8; 32])).collect();
        let now = chrono::Utc::now().timestamp();
        let record = SignedRecord::channel_settings_at(&commitments, 0, channel_id, room_pub, true, &room, now)
            .expect("a full list fits");
        assert_eq!(record.keyword_hash, channel::settings_key(&channel_id));
        assert_ne!(record.keyword_hash, channel::moderation_key(&channel_id), "never the snapshot's slot");
        assert_eq!(channel_kind_from_data(&record.data), Some(CHANNEL_KIND_SETTINGS));
        assert_eq!(channel_flags_from_data(&record.data), Some(CHANNEL_FLAG_PRIVATE));
        assert!(record.channel_store_ok());
        assert_eq!(
            record.channel.as_ref().unwrap().extra.len(),
            1 + 3 + 1 + 40 * SETTINGS_KEY_COMMITMENTS_MAX,
            "161 bytes of commitments behind the version and the field header"
        );
        let mut store = super::super::store::DhtStore::new();
        assert!(store.store(record.keyword_hash, record.data.clone(), record.signature));

        let parsed = SignedRecord::parse_channel_settings(&blob_of(&record), &channel_id).expect("parses");
        assert_eq!(parsed.key_commitments, commitments);
        assert_eq!(parsed.timestamp, now);
        assert_eq!(parsed.publisher_key, room_pub);
        assert_eq!(parsed.signature, record.signature);
        assert!(SignedRecord::parse_channel_settings(&blob_of(&record), &[0u8; 16]).is_none());

        // Nothing to say is one byte, and still a record storers keep.
        let empty = SignedRecord::channel_settings_at(&[], 0, channel_id, room_pub, true, &room, 1).unwrap();
        assert_eq!(empty.channel.as_ref().unwrap().extra, vec![SETTINGS_VERSION]);
        assert!(empty.channel_store_ok());
        assert!(SignedRecord::parse_channel_settings(&blob_of(&empty), &channel_id)
            .unwrap()
            .key_commitments
            .is_empty());

        // Signed by anyone but the room key, or filed anywhere but its own
        // slot, it is refused, so nobody can stand in for the owner or crowd
        // out the snapshot.
        let extra = encode_settings_extra(&commitments, 1).unwrap();
        let member = SigningKey::from_bytes(&[0x82; 32]);
        let forged = settings_record_with_extra(&member, room_pub, channel::settings_key(&channel_id), extra.clone());
        assert!(!forged.channel_store_ok());
        assert!(SignedRecord::parse_channel_settings(&blob_of(&forged), &channel_id).is_none());
        for misfiled in [channel::moderation_key(&channel_id), channel::settings_key(&[0x11; 16])] {
            let record = settings_record_with_extra(&room, room_pub, misfiled, extra.clone());
            assert!(!record.channel_store_ok());
            assert!(SignedRecord::parse_channel_settings(&blob_of(&record), &channel_id).is_none());
        }
        assert!(settings_record_with_extra(&room, room_pub, channel::settings_key(&channel_id), extra)
            .channel_store_ok());

        assert!(
            SignedRecord::channel_settings_at(&[(1, [0; 32]), (2, [0; 32])], 1, channel_id, room_pub, true, &room, 1)
                .is_none(),
            "the builder will not sign a list the network refuses"
        );
    }

    #[test]
    fn malformed_settings_are_refused_by_storers_and_readers() {
        let room = SigningKey::from_bytes(&[0x83; 32]);
        let room_pub = room.verifying_key().to_bytes();
        let channel_id = channel::channel_id_from_pubkey(&room_pub);
        let key = channel::settings_key(&channel_id);
        let good = commitments_value(&[(3, [3; 32]), (2, [2; 32])]);
        let with_fields = |fields: &[Vec<u8>]| {
            let mut extra = vec![SETTINGS_VERSION];
            for f in fields {
                extra.extend_from_slice(f);
            }
            extra
        };
        let mut overrun = field(SETTINGS_TAG_KEY_COMMITMENTS, &good);
        overrun[1] += 1;
        let five: Vec<(i64, [u8; 32])> = (1..=5).rev().map(|e| (e, [0; 32])).collect();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("no version", Vec::new()),
            ("version 0", vec![0]),
            ("a length running past the end", with_fields(&[overrun])),
            ("bytes left over", {
                let mut extra = with_fields(&[field(SETTINGS_TAG_KEY_COMMITMENTS, &good)]);
                extra.push(0);
                extra
            }),
            ("half a field header", with_fields(&[vec![9, 0]])),
            ("tags out of order", with_fields(&[field(5, b"x"), field(4, b"y")])),
            ("a tag repeated", with_fields(&[field(5, b"x"), field(5, b"y")])),
            ("tag 1 repeated", with_fields(&[
                field(SETTINGS_TAG_KEY_COMMITMENTS, &good),
                field(SETTINGS_TAG_KEY_COMMITMENTS, &good),
            ])),
            ("epochs rising", with_fields(&[field(
                SETTINGS_TAG_KEY_COMMITMENTS,
                &commitments_value(&[(2, [2; 32]), (3, [3; 32])]),
            )])),
            ("an epoch twice", with_fields(&[field(
                SETTINGS_TAG_KEY_COMMITMENTS,
                &commitments_value(&[(3, [3; 32]), (3, [4; 32])]),
            )])),
            ("epoch 0", with_fields(&[field(
                SETTINGS_TAG_KEY_COMMITMENTS,
                &commitments_value(&[(1, [1; 32]), (0, [0; 32])]),
            )])),
            ("a negative epoch", with_fields(&[field(
                SETTINGS_TAG_KEY_COMMITMENTS,
                &commitments_value(&[(-1, [1; 32])]),
            )])),
            ("more epochs than are kept", with_fields(&[field(
                SETTINGS_TAG_KEY_COMMITMENTS,
                &commitments_value(&five),
            )])),
            ("miscounted", with_fields(&[field(SETTINGS_TAG_KEY_COMMITMENTS, &{
                let mut value = good.clone();
                value[0] = 3;
                value
            })])),
            ("an empty commitment value", with_fields(&[field(SETTINGS_TAG_KEY_COMMITMENTS, &[])])),
            ("an empty admission value", with_fields(&[field(SETTINGS_TAG_ADMISSION, &[])])),
            ("a two-byte admission value", with_fields(&[field(SETTINGS_TAG_ADMISSION, &[1, 0])])),
            ("tag 2 before tag 1", with_fields(&[
                field(SETTINGS_TAG_ADMISSION, &[1]),
                field(SETTINGS_TAG_KEY_COMMITMENTS, &good),
            ])),
        ];
        for (what, extra) in cases {
            let record = settings_record_with_extra(&room, room_pub, key, extra);
            assert!(!record.channel_store_ok(), "a storer kept {what}");
            assert!(
                SignedRecord::parse_channel_settings(&blob_of(&record), &channel_id).is_none(),
                "a reader took {what}"
            );
        }
    }

    #[test]
    fn a_later_settings_version_and_unknown_tags_are_kept_and_skipped() {
        let room = SigningKey::from_bytes(&[0x84; 32]);
        let room_pub = room.verifying_key().to_bytes();
        let channel_id = channel::channel_id_from_pubkey(&room_pub);
        let key = channel::settings_key(&channel_id);
        let commitments = vec![(9, [9u8; 32]), (7, [7u8; 32])];
        for version in [SETTINGS_VERSION, SETTINGS_VERSION + 1, u8::MAX] {
            let mut extra = vec![version];
            extra.extend(field(0, b"before"));
            extra.extend(field(SETTINGS_TAG_KEY_COMMITMENTS, &commitments_value(&commitments)));
            extra.extend(field(9, b"what a later build adds"));
            extra.extend(field(200, &[]));
            let record = settings_record_with_extra(&room, room_pub, key, extra);
            assert!(record.channel_store_ok(), "version {version} is kept");
            let parsed = SignedRecord::parse_channel_settings(&blob_of(&record), &channel_id)
                .expect("the tags this build knows read");
            assert_eq!(parsed.key_commitments, commitments, "version {version}");
        }
        let only_unknown = settings_record_with_extra(&room, room_pub, key, {
            let mut extra = vec![SETTINGS_VERSION + 1];
            extra.extend(field(3, &[0xAB; 300]));
            extra
        });
        assert!(only_unknown.channel_store_ok());
        assert!(SignedRecord::parse_channel_settings(&blob_of(&only_unknown), &channel_id)
            .unwrap()
            .key_commitments
            .is_empty());

        // Within the store limit only: past it, refused whatever it carries.
        let mut oversized = only_unknown.clone();
        oversized.data.resize(messages::MAX_STORE_RECORD_BYTES + 1, 0);
        assert!(!oversized.channel_store_ok());
    }

    /// Tag 2 is one byte after tag 1, left out for 0, and kept and read back
    /// as written whatever its value; a later version holds it to the same
    /// one byte.
    #[test]
    fn the_admission_tag_is_one_byte_after_the_commitments() {
        let room = SigningKey::from_bytes(&[0x85; 32]);
        let room_pub = room.verifying_key().to_bytes();
        let channel_id = channel::channel_id_from_pubkey(&room_pub);
        let key = channel::settings_key(&channel_id);

        assert_eq!(encode_settings_extra(&[], 1).unwrap(), vec![SETTINGS_VERSION, SETTINGS_TAG_ADMISSION, 1, 0, 1]);
        assert_eq!(encode_settings_extra(&[], 0).unwrap(), vec![SETTINGS_VERSION], "0 is written by leaving it out");
        let commitments = vec![(2, [2u8; 32]), (1, [1u8; 32])];
        let both = encode_settings_extra(&commitments, 1).unwrap();
        let mut expected = vec![SETTINGS_VERSION];
        expected.extend(field(SETTINGS_TAG_KEY_COMMITMENTS, &commitments_value(&commitments)));
        expected.extend(field(SETTINGS_TAG_ADMISSION, &[1]));
        assert_eq!(both, expected);

        let record = SignedRecord::channel_settings_at(&commitments, 1, channel_id, room_pub, true, &room, 7).unwrap();
        assert!(record.channel_store_ok());
        let parsed = SignedRecord::parse_channel_settings(&blob_of(&record), &channel_id).unwrap();
        assert_eq!(parsed.admission, 1);
        assert_eq!(parsed.key_commitments, commitments);
        let without = SignedRecord::channel_settings_at(&commitments, 0, channel_id, room_pub, true, &room, 8).unwrap();
        assert_eq!(SignedRecord::parse_channel_settings(&blob_of(&without), &channel_id).unwrap().admission, 0);

        for value in [0u8, 1, 2, 0x7F, u8::MAX] {
            for version in [SETTINGS_VERSION, SETTINGS_VERSION + 1] {
                let mut extra = vec![version];
                extra.extend(field(SETTINGS_TAG_ADMISSION, &[value]));
                extra.extend(field(3, b"later"));
                let record = settings_record_with_extra(&room, room_pub, key, extra);
                assert!(record.channel_store_ok(), "value {value} at version {version} is kept");
                let parsed = SignedRecord::parse_channel_settings(&blob_of(&record), &channel_id).unwrap();
                assert_eq!(parsed.admission, value, "read back as written");
            }
        }
        let mut later = vec![SETTINGS_VERSION + 1];
        later.extend(field(SETTINGS_TAG_ADMISSION, &[1, 1]));
        let later = settings_record_with_extra(&room, room_pub, key, later);
        assert!(!later.channel_store_ok(), "the layout holds in every version");
        assert!(SignedRecord::parse_channel_settings(&blob_of(&later), &channel_id).is_none());
    }

    #[test]
    fn settings_fields_fuzz_never_panics() {
        use rand::Rng;
        let mut rng = crate::fuzz::rng(0x5E77_1465);
        let well_formed = encode_settings_extra(&[(4, [4; 32]), (2, [2; 32])], 1).unwrap();
        let mut read = 0usize;
        for i in 0..crate::fuzz::rounds(2_000) {
            let buf = match i % 3 {
                0 => well_formed.clone(),
                1 => {
                    let mut b = well_formed.clone();
                    let at = rng.gen_range(0..b.len());
                    b[at] ^= 1 << rng.gen_range(0..8);
                    b.truncate(rng.gen_range(0..=b.len()));
                    b
                }
                _ => (0..rng.gen_range(0..120)).map(|_| rng.gen()).collect(),
            };
            if settings_fields(&buf).is_some() {
                read += 1;
            }
        }
        assert!(read > 0, "the fuzz never produced fields the reader accepted");
    }

    #[test]
    fn key_commitments_are_stable_and_bind_room_epoch_and_key() {
        let room = [0x10u8; 16];
        let key = [0x20u8; 32];
        let commitment = channel::key_commitment(&room, 3, &key);
        let mut material = Vec::new();
        material.extend_from_slice(&room);
        material.extend_from_slice(&3i64.to_le_bytes());
        material.extend_from_slice(&key);
        assert_eq!(commitment, blake3::derive_key("ember channel key commitment v1", &material));
        assert_eq!(
            hex::encode(commitment),
            "b6b950c01d3a5b5f4dbc74d76005a5d8db0812c44e3605fe21e69c9db9236bc3",
            "every published commitment depends on this never changing"
        );
        assert_ne!(commitment, channel::key_commitment(&[0x11; 16], 3, &key), "the room");
        assert_ne!(commitment, channel::key_commitment(&room, 4, &key), "the epoch");
        assert_ne!(commitment, channel::key_commitment(&room, 3, &[0x21; 32]), "the key");
        assert_ne!(
            channel::settings_key(&room),
            channel::moderation_key(&room),
            "and the record carrying it has a slot of its own"
        );
    }

    /// The channel sub-decoders sit behind `channel_store_ok`, which is only
    /// reached after an Ed25519 signature verifies — so random and bit-flipped
    /// buffers cannot get to them, and the record-level fuzz's two deterministic
    /// seeds are fixed at kinds 2 and 3. That left EPOCH, CLAIM and HANDOFF with
    /// no fuzz input at all.
    #[test]
    fn decode_epoch_extra_fuzz_never_panics() {
        use rand::Rng;
        let mut rng = crate::fuzz::rng(0xE70C_4EA5);

        let mut well_formed = Vec::new();
        well_formed.extend_from_slice(&[0x21u8; 32]);
        well_formed.extend_from_slice(&1_900_000_000i64.to_le_bytes());
        well_formed.extend_from_slice(&[0xEE; 48]);

        let mut decoded_ok = 0usize;
        for i in 0..crate::fuzz::rounds(2_000) {
            let buf = match i % 5 {
                0 => well_formed.clone(),
                1 => {
                    let mut b = well_formed.clone();
                    let at = rng.gen_range(0..b.len());
                    b[at] ^= 1 << rng.gen_range(0..8);
                    b
                }
                2 => {
                    let mut b = well_formed.clone();
                    b.truncate(rng.gen_range(0..=b.len()));
                    b
                }
                _ => {
                    let len = rng.gen_range(0..=300usize);
                    let mut b = vec![0u8; len];
                    rng.fill(&mut b[..]);
                    b
                }
            };
            if decode_epoch_extra(&buf).is_some() {
                decoded_ok += 1;
            }
        }
        assert!(
            decoded_ok > 0,
            "the fuzz never produced an epoch blob the decoder accepted"
        );
    }

    #[test]
    fn decode_moderation_extra_fuzz_never_panics() {
        use rand::Rng;
        let mut rng = crate::fuzz::rng(0xC8A1_E07A);
        let well_formed = encode_moderation_extra(
            "welcome ☕",
            &[[0x11u8; 32], [0x22u8; 32]],
            &[[0xAAu8; 32]],
            &ModerationTail { owner_pubkey: Some([0x77u8; 32]), ..Default::default() },
        );
        let mut legacy = encode_moderation_extra("hi", &[[0x11u8; 32]], &[], &ModerationTail::default());
        legacy.truncate(legacy.len() - 2);
        let mut decoded_ok = 0usize;
        for i in 0..crate::fuzz::rounds(2_000) {
            let extra = match i {
                0 => well_formed.clone(),
                1 => legacy.clone(),
                _ => {
                    let len = rng.gen_range(0..=800);
                    let mut buf = vec![0u8; len];
                    rng.fill(&mut buf[..]);
                    if i % 19 == 0 {
                        buf = well_formed.clone();
                        let at = rng.gen_range(0..buf.len());
                        buf[at] ^= rng.gen_range(1u8..=255);
                    }
                    buf
                }
            };
            if decode_moderation_extra(&extra).is_some() {
                decoded_ok += 1;
            }
        }
        let (welcome, bans, mods, fuzz_tail) = decode_moderation_extra(&well_formed).unwrap();
        assert_eq!(welcome, "welcome ☕");
        assert_eq!(bans.len(), 2);
        assert_eq!(mods.len(), 1);
        assert_eq!(fuzz_tail.owner_pubkey, Some([0x77u8; 32]));
        assert!(
            decoded_ok > 0,
            "the fuzz never produced a buffer that reached decode_moderation_extra"
        );
    }

    #[test]
    fn channel_record_parse_fuzz_never_panics() {
        use rand::Rng;
        let mut rng = crate::fuzz::rng(0xC8A1_51C6);
        let ident = channel::ChannelIdentity::generate();
        let member = SigningKey::generate(&mut OsRng);
        let join = channel::public_join_secret(&ident.pubkey);
        let presence = SignedRecord::channel_presence(
            "Ada",
            ident.channel_id,
            ident.pubkey,
            &join,
            false,
            3,
            &[0x42u8; 32],
            &member,
        );
        let moderation = SignedRecord::channel_moderation(
            "rules",
            "be kind",
            &[[0x11u8; 32]],
            &[[0xAAu8; 32]],
            &ModerationTail { owner_pubkey: Some([0x77u8; 32]), ..Default::default() },
            ident.channel_id,
            ident.pubkey,
            false,
            &ident.signing_key,
        )
        .expect("the fixture fits one record");
        let mut presence_blob = presence.data.clone();
        presence_blob.extend_from_slice(&presence.signature);
        let mut moderation_blob = moderation.data.clone();
        moderation_blob.extend_from_slice(&moderation.signature);
        let mut parsed_ok = 0usize;
        for i in 0..crate::fuzz::rounds(2_000) {
            let buf = match i {
                0 => presence_blob.clone(),
                1 => moderation_blob.clone(),
                _ => {
                    let len = rng.gen_range(0..=1_200);
                    let mut buf = vec![0u8; len];
                    rng.fill(&mut buf[..]);
                    if i % 21 == 0 {
                        buf = if i % 2 == 0 {
                            presence_blob.clone()
                        } else {
                            moderation_blob.clone()
                        };
                        let at = rng.gen_range(0..buf.len());
                        buf[at] ^= rng.gen_range(1u8..=255);
                    }
                    buf
                }
            };
            let _ = SignedRecord::from_value_blob(&buf);
            let _ = SignedRecord::value_blob_is_authentic(&buf);
            if SignedRecord::parse_channel_presence_member(&buf, &ident.channel_id, None).is_some()
            {
                parsed_ok += 1;
            }
            if SignedRecord::parse_channel_moderation(&buf, &ident.channel_id).is_some() {
                parsed_ok += 1;
            }
            let _ = SignedRecord::parse_channel_presence_member(&buf, &[0u8; 16], None);
            let _ = SignedRecord::parse_channel_moderation(&buf, &[0u8; 16]);
        }
        assert!(SignedRecord::parse_channel_presence_member(
            &presence_blob,
            &ident.channel_id,
            None
        )
        .is_some());
        assert!(
            SignedRecord::parse_channel_moderation(&moderation_blob, &ident.channel_id).is_some()
        );
        assert!(
            parsed_ok > 0,
            "the fuzz never produced a buffer that reached the channel record parsers"
        );
    }

    #[test]
    fn start_publish_to_uses_the_supplied_targets_not_the_table() {
        use super::super::routing::RoutingTable;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let local = EmberNodeId([0u8; 16]);
        let rt = RoutingTable::new(local, false);
        let supplied = EmberContact {
            node_id: EmberNodeId([0x77; 16]),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, 7, 1, 1)), 4662),
            noise_pub: [0x77; 32],
            ed25519_pub: [0x77; 32],
            last_seen: chrono::Utc::now().timestamp(),
            failed_queries: 0,
        };

        let sk = SigningKey::generate(&mut OsRng);
        let record = SignedRecord::keyword("test", [0xAA; 16], [0xBB; 32], 1000, "file.txt", &sk);

        let mut pm = PublishManager::new();
        let pub_id = pm
            .start_publish_to(record, vec![supplied.clone()])
            .expect("publish slot");
        let op = pm.get_mut(pub_id).unwrap();
        let to_store = op.next_to_store();
        assert_eq!(to_store.len(), 1);
        assert_eq!(to_store[0].0.node_id, supplied.node_id);
        assert!(
            rt.find_closest_prefer_verified(&EmberNodeId([0xAA; 16]), 20)
                .is_empty(),
            "the table is empty; the target must have come from start_publish_to"
        );
    }

    #[test]
    fn an_expired_publish_is_handed_back_with_what_it_sent() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let target = |i: u8| EmberContact {
            node_id: EmberNodeId([i; 16]),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, i, 1, 1)), 4662),
            noise_pub: [i; 32],
            ed25519_pub: [i; 32],
            last_seen: chrono::Utc::now().timestamp(),
            failed_queries: 0,
        };
        let sk = SigningKey::generate(&mut OsRng);
        let record = SignedRecord::keyword("test", [0xAA; 16], [0xBB; 32], 1000, "file.txt", &sk);
        let mut pm = PublishManager::new();
        let pub_id = pm
            .start_publish_to(record, vec![target(1), target(2)])
            .expect("publish slot");
        let op = pm.get_mut(pub_id).unwrap();
        assert_eq!(op.next_to_store().len(), 2);
        op.sent = 2;
        assert!(pm.cleanup_expired().is_empty(), "not yet expired");

        let op = pm.get_mut(pub_id).unwrap();
        op.started_at = Instant::now() - std::time::Duration::from_secs(PUBLISH_TIMEOUT_SECS * 2 + 1);
        let expired = pm.cleanup_expired();
        assert_eq!(
            expired.iter().map(|op| (op.id, op.sent, op.acked.len(), op.targets.len())).collect::<Vec<_>>(),
            vec![(pub_id, 2, 0, 2)]
        );
        assert_eq!(pm.active_count(), 0);
    }

    /// A huge filename used to produce a body the STORE decoder accepted and
    /// the FOUND_VALUE packer skipped. Encode now clamps so we never sign
    /// something a searcher cannot be served.
    #[test]
    fn a_huge_filename_is_clamped_to_the_found_value_budget() {
        let sk = SigningKey::generate(&mut OsRng);
        let huge = "n".repeat(8 * 1024);
        let record = SignedRecord::keyword("ubuntu", [0xAA; 16], [0xBB; 32], 1, &huge, &sk);
        assert!(
            record.data.len() <= super::super::messages::MAX_STORE_RECORD_BYTES,
            "encoded body {} exceeds the pack budget",
            record.data.len()
        );
        assert_eq!(
            record.data.len(),
            super::super::messages::MAX_STORE_RECORD_BYTES
        );
        assert!(record.file_name.len() < huge.len());
        assert!(record.verify());
    }

    /// A shortened name keeps its extension, which type and extension filters
    /// read off the stored name, and ends on a whole word.
    #[test]
    fn a_shortened_name_keeps_its_extension_and_whole_words() {
        let sk = SigningKey::generate(&mut OsRng);
        let words: String = (0..400).map(|i| format!("Episode{i:03} ")).collect();
        let name = format!("Show {words}Finale.mkv");
        let record = SignedRecord::keyword("show", [0xAA; 16], [0xBB; 32], 1, &name, &sk);
        assert!(record.data.len() <= super::super::messages::MAX_STORE_RECORD_BYTES);
        assert!(record.file_name.len() < name.len());
        assert!(record.file_name.ends_with(".mkv"), "{}", &record.file_name[record.file_name.len() - 20..]);
        let stem = record.file_name.trim_end_matches(".mkv");
        let last = stem.rsplit(' ').next().unwrap();
        assert!(last.len() == "Episode000".len() && last.starts_with("Episode"), "cut inside a word: {last}");
        assert!(record_name_may_be_clamped(record.data.len()));
        assert!(record.verify());

        assert_eq!(keyword_record_signed_name("Show Finale.mkv", None), "Show Finale.mkv");
    }

    fn discovered_firewalled(buddy: Option<SourceBuddy>) -> DiscoveredSource {
        DiscoveredSource {
            ip: Ipv4Addr::new(10, 0, 0, 9),
            tcp_port: 4662,
            udp_port: 4672,
            flags: crate::network::ember::SOURCE_FLAG_FIREWALLED,
            user_hash: Some([0xCCu8; 16]),
            buddy,
            callback_token: Some([0xDDu8; 16]),
            publisher_id: [0xAAu8; 16],
            quic_port: None,
        }
    }

    #[test]
    fn routable_buddy_is_a_public_udp_destination() {
        assert!(test_buddy().is_routable());
        assert!(!SourceBuddy {
            ip: Ipv4Addr::new(10, 0, 0, 1),
            ..test_buddy()
        }
        .is_routable());
        assert!(!SourceBuddy {
            udp_port: 0,
            ..test_buddy()
        }
        .is_routable());
        assert!(
            !SourceBuddy {
                ip: Ipv4Addr::new(203, 0, 113, 10),
                ..test_buddy()
            }
            .is_routable(),
            "TEST-NET documentation addresses are not callback destinations"
        );
        assert!(
            test_buddy().has_identity()
                && !SourceBuddy {
                    ed25519_pub: [0u8; 32],
                    ..test_buddy()
                }
                .has_identity(),
            "identity is the key, independent of whether the address routes"
        );
    }

    #[test]
    fn takes_callback_requires_a_reachable_searcher_and_a_usable_buddy() {
        let buddy_sk = SigningKey::generate(&mut OsRng);
        let now = 1_000_000i64;
        let buddy = endorsed_buddy(&buddy_sk, &TEST_PUBLISHER, now + 3600);
        let src = discovered_firewalled(Some(buddy));
        assert!(src.takes_callback(false, true, now));
        assert!(
            !src.takes_callback(true, true, now),
            "a firewalled searcher must park, not CALLBACK_REQ"
        );

        let highid = DiscoveredSource {
            flags: 0,
            ..src
        };
        assert!(!highid.takes_callback(false, true, now));

        // A different publisher cannot ride this endorsement, and with a zero
        // publisher id there is nothing for one to be bound to.
        let no_id = DiscoveredSource {
            publisher_id: [0u8; 16],
            ..src
        };
        assert!(!no_id.takes_callback(false, true, now));
        let other_publisher = DiscoveredSource {
            publisher_id: [0x77u8; 16],
            ..src
        };
        assert!(
            !other_publisher.takes_callback(false, true, now),
            "an endorsement lifted from another publisher's record must not verify"
        );

        let lan_buddy = discovered_firewalled(Some(SourceBuddy {
            ip: Ipv4Addr::new(192, 168, 1, 1),
            ..buddy
        }));
        assert!(
            !lan_buddy.takes_callback(false, true, now),
            "unusable buddy must not take the callback path (park instead)"
        );

        let unendorsed = discovered_firewalled(Some(SourceBuddy {
            ed25519_pub: [0u8; 32],
            ..buddy
        }));
        assert!(
            !unendorsed.takes_callback(false, true, now),
            "a buddy with no identity key has no endorsement to check, so park"
        );

        let no_buddy = discovered_firewalled(None);
        assert!(!no_buddy.takes_callback(false, true, now));

        let no_token = DiscoveredSource {
            callback_token: None,
            ..src
        };
        assert!(!no_token.takes_callback(false, true, now));

        assert!(
            !src.takes_callback(false, true, buddy.endorsed_until),
            "an endorsement is not valid at the instant it lapses"
        );
        assert!(!src.takes_callback(false, true, buddy.endorsed_until + 1));
    }

    /// The attack this whole mechanism exists to stop: a validly-signed
    /// firewalled source record for a popular file naming a victim's address as
    /// the buddy, so every reachable searcher opens an unsolicited Noise
    /// handshake to it.
    ///
    /// Note what the endorsement does **not** buy, asserted explicitly below: an
    /// attacker who mints its own keypair and signs the victim's endpoint from
    /// the start produces an endorsement that `endorsement_covers` accepts. The
    /// signature is verified under a key the trailer itself carries, so it can
    /// only ever prove self-consistency. The routing-table corroboration is what
    /// actually refuses the aimed record, which is why `takes_callback` requires
    /// both.
    ///
    /// An earlier version of this test appeared to cover the attack but did not:
    /// it built an honest buddy and overrode `ip` afterwards, so every case
    /// failed on a signature/endpoint mismatch and the self-minted-key path was
    /// never reached.
    #[test]
    fn a_buddy_endpoint_its_owner_did_not_sign_is_never_dialled() {
        let buddy_sk = SigningKey::generate(&mut OsRng);
        let now = 1_000_000i64;
        let honest = endorsed_buddy(&buddy_sk, &TEST_PUBLISHER, now + 3600);
        assert!(discovered_firewalled(Some(honest)).takes_callback(false, true, now));

        let victim_ip = Ipv4Addr::new(9, 9, 9, 9);
        // Repoint the endpoint, keeping the real key and a real signature.
        for aimed in [
            SourceBuddy { ip: victim_ip, ..honest },
            SourceBuddy { udp_port: 53, ..honest },
            SourceBuddy {
                noise_pub: [0xC1; 32],
                ..honest
            },
        ] {
            assert!(
                !discovered_firewalled(Some(aimed)).takes_callback(false, true, now),
                "moving any signed field must invalidate the endorsement"
            );
        }

        // The real attack: mint a keypair and sign the *victim's* endpoint with
        // it from the start, so nothing is tampered with after signing.
        let attacker_sk = SigningKey::generate(&mut OsRng);
        let aimed_at_victim = endorsed_buddy_at(
            &attacker_sk,
            victim_ip,
            53,
            [0xC1; 32],
            &TEST_PUBLISHER,
            now + 3600,
        );
        assert!(
            aimed_at_victim.endorsement_covers(&TEST_PUBLISHER, now),
            "a self-minted endorsement over a victim endpoint is self-consistent \
             and passes the signature check — this is precisely why the signature \
             alone cannot be the gate"
        );
        assert!(
            !discovered_firewalled(Some(aimed_at_victim)).takes_callback(false, false, now),
            "an endpoint no verified contact holds must never be dialled"
        );
        // And the honest buddy is refused on the same footing when we have not
        // actually met it, so the corroboration is load-bearing rather than
        // incidental to some other field.
        assert!(
            !discovered_firewalled(Some(honest)).takes_callback(false, false, now),
            "corroboration is required even for a genuinely honest endorsement"
        );

        // And the domain separator means a signature over the same fields
        // without it does not transfer.
        let mut raw = Vec::new();
        raw.extend_from_slice(&BUDDY_IP.octets());
        raw.extend_from_slice(&BUDDY_UDP.to_le_bytes());
        raw.extend_from_slice(&BUDDY_NOISE);
        raw.extend_from_slice(&TEST_PUBLISHER);
        raw.extend_from_slice(&(now + 3600).to_le_bytes());
        let undomained = SourceBuddy {
            endorsement: crypto::sign(&buddy_sk, &raw),
            ..honest
        };
        assert!(!discovered_firewalled(Some(undomained)).takes_callback(false, true, now));
    }
}
