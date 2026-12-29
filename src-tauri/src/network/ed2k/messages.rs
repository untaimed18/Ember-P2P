use std::io::{self, Cursor, Read, Write};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};

// Protocol headers
pub const OP_EDONKEYHEADER: u8 = 0xE3;
pub const OP_EMULEPROT: u8 = 0xC5;

// Client-to-client opcodes (OP_EDONKEYHEADER)
pub const OP_HELLO: u8 = 0x01;
pub const OP_HELLOANSWER: u8 = 0x4C;
pub const OP_SETREQFILEID: u8 = 0x4F;
pub const OP_FILESTATUS: u8 = 0x50;
pub const OP_REQUESTFILENAME: u8 = 0x58;
pub const OP_REQFILENAMEANSWER: u8 = 0x59;
pub const OP_STARTUPLOADREQ: u8 = 0x54;
pub const OP_ACCEPTUPLOADREQ: u8 = 0x55;
pub const OP_CANCELTRANSFER: u8 = 0x56;
pub const OP_OUTOFPARTREQS: u8 = 0x57;
pub const OP_REQUESTPARTS: u8 = 0x47;
pub const OP_SENDINGPART: u8 = 0x46;
pub const OP_END_OF_DOWNLOAD: u8 = 0x49;
pub const OP_FILEREQANSNOFIL: u8 = 0x48;
/// "View Files" request — no payload. Vanilla eMule's context-menu
/// "Show shared files" action, and the mechanism every ed2k-compatible
/// client (eMule, aMule, MLDonkey, ...) uses to browse a peer's shared
/// library over an already-established client-to-client session.
pub const OP_ASKSHAREDFILES: u8 = 0x4A;
/// Reply to [`OP_ASKSHAREDFILES`]: `<count 4>(<HASH 16><ID 4><PORT 2><1
/// Tag_set>)[count]` — identical per-file shape to `OP_OFFERFILES`.
pub const OP_ASKSHAREDFILESANSWER: u8 = 0x4B;
/// Polite refusal sent instead of [`OP_ASKSHAREDFILESANSWER`] when the
/// local user has browsing disabled (eMule: "denied" reply so the asker's
/// UI shows "Access denied" rather than timing out). No payload.
pub const OP_ASKSHAREDDENIEDANS: u8 = 0x61;

/// The directory-based browse, which is what eMule actually asks with.
///
/// `SendSharedDirectories` is selected by `m_fSharedDirectories`
/// (`BaseClient.cpp:1570-1571`), and that flag is set the moment a
/// `CT_EMULE_VERSION` tag appears in the Hello (`:540`) or the EmuleInfo
/// version byte is at least 0x28 (`:769`). Ember sends both, so a stock eMule
/// or aMule peer *always* takes this path and never sends
/// [`OP_ASKSHAREDFILES`] — which is why the flat responder, and the polite
/// denial beside it, were unreachable for every client they were written for:
/// eMule's handler for an opcode it has no case for just logs and returns
/// (`ListenSocket.cpp:825-828`), so "View shared files" hung forever.
///
/// Empty payload; answered with [`OP_ASKSHAREDDIRSANS`].
pub const OP_ASKSHAREDDIRS: u8 = 0x5D;
/// Follow-up asking for the files in one directory named by
/// [`OP_ASKSHAREDDIRSANS`]. Payload is a single ed2k string.
pub const OP_ASKSHAREDFILESDIR: u8 = 0x5E;
/// Reply to [`OP_ASKSHAREDDIRS`]: `<count 4>(<string>)[count]`
/// (`BaseClient.cpp:2943-2946`).
pub const OP_ASKSHAREDDIRSANS: u8 = 0x5F;
/// Reply to [`OP_ASKSHAREDFILESDIR`]: the requested directory string echoed
/// back, then the same `<count 4>(entry)[count]` body as
/// [`OP_ASKSHAREDFILESANSWER`] (`ListenSocket.cpp:750-756`). eMule answers
/// even when the directory holds nothing, because it advertises every shared
/// directory whether or not it has files in it.
pub const OP_ASKSHAREDFILESDIRANS: u8 = 0x60;

/// eMule's pseudo-directory for files that are not under any shared folder
/// (`Opcodes.h:241`). Sent verbatim, so it must not be translated.
pub const OP_OTHER_SHARED_FILES: &str = "!Other";

// Extended opcodes (OP_EMULEPROT)
pub const OP_EMULEINFO: u8 = 0x01;
pub const OP_EMULEINFOANSWER: u8 = 0x02;
pub const OP_COMPRESSEDPART: u8 = 0x40;
pub const OP_QUEUERANKING: u8 = 0x60;
pub const OP_MULTIPACKET: u8 = 0x92;
pub const OP_MULTIPACKETANSWER: u8 = 0x93;
pub const OP_AICHREQUEST: u8 = 0x9B;
pub const OP_AICHANSWER: u8 = 0x9C;
pub const OP_AICHFILEHASHANS: u8 = 0x9D;
pub const OP_AICHFILEHASHREQ: u8 = 0x9E;
pub const OP_COMPRESSEDPART_I64: u8 = 0xA1;
pub const OP_SENDINGPART_I64: u8 = 0xA2;
pub const OP_REQUESTPARTS_I64: u8 = 0xA3;
pub const OP_MULTIPACKET_EXT: u8 = 0xA4;
pub const OP_FWCHECKUDPREQ: u8 = 0xA7;
pub const OP_KAD_FWTCPCHECK_ACK: u8 = 0xA8;
pub const OP_MULTIPACKET_EXT2: u8 = 0xA9;
pub const OP_MULTIPACKETANSWER_EXT2: u8 = 0xB0;
pub const OP_PORTTEST: u8 = 0xFE;

// Hashset opcodes (v1: OP_EDONKEYHEADER, v2: OP_EMULEPROT)
pub const OP_HASHSETREQ: u8 = 0x51;
pub const OP_HASHSETANSWER: u8 = 0x52;
pub const OP_HASHSETREQUEST2: u8 = 0xB1; // OP_EMULEPROT
pub const OP_HASHSETANSWER2: u8 = 0xB2; // OP_EMULEPROT

// Legacy opcodes (OP_EDONKEYHEADER)
pub const OP_QUEUERANK: u8 = 0x5C;

// Source exchange opcodes (OP_EMULEPROT)
pub const OP_REQUESTSOURCES: u8 = 0x81;
pub const OP_ANSWERSOURCES: u8 = 0x82;
pub const OP_REQUESTSOURCES2: u8 = 0x83;
pub const OP_ANSWERSOURCES2: u8 = 0x84;
pub const SOURCEEXCHANGE2_VERSION: u8 = 4;

// Queue opcodes (OP_EMULEPROT)
//
// `OP_QUEUEFULL` is 0x93, which on TCP is `OP_MULTIPACKETANSWER`. eMule
// declares it only in its UDP section (`Opcodes.h:293`, under "extended prot
// client <-> extended prot client UDP") and never writes it to a TCP stream:
// the one send site that is reached from a TCP packet, the `OP_REASKCALLBACKTCP`
// handler at `ListenSocket.cpp:1469`, answers over `theApp.clientudp`.
//
// So we only ever *receive* this on TCP, never send it — see
// `UploadServer::serve_peer`. Sending it was actively harmful: eMule dispatches
// on the opcode alone (`ListenSocket.cpp:1030`), reads a file hash out of the
// empty body (`:1059`), throws, and lands in the invalid-packet handler at
// `:1806-1808`, which sets `DS_ERROR`. `CUpDownClient::Disconnected` then treats
// `DS_ERROR` as a dead source (`BaseClient.cpp:1188-1194`): it calls
// `RemoveSource` *and* `AddDeadSource`, so the peer deletes us as a source for
// that file and refuses to dial us for 15 minutes (30 if we are LowID). That
// fired on ordinary refusals — including the re-admit right after a successful
// session rotation — so a busy node shed the peers it had just served.
//
// eMule's own queue refusal is silence: every rejection path in
// `CUploadQueue::AddClientToQueue` (`UploadQueue.cpp:523, 530, 564, 590, 632`)
// simply returns, and the waiting downloader assumes "remote queue full" until
// it hears otherwise.
//
// Parsing it inbound stays, because other clients do send it over UDP and
// older Ember builds still send it over TCP.
pub const OP_QUEUEFULL: u8 = 0x93;

// UDP reask opcodes (OP_EMULEPROT, peer-to-peer UDP)
pub const OP_REASKFILEPING: u8 = 0x90;
pub const OP_REASKACK: u8 = 0x91;
pub const OP_FILENOTFOUND_UDP: u8 = 0x92;
pub const OP_QUEUEFULL_UDP: u8 = 0x93;
pub const OP_REASKCALLBACKUDP: u8 = 0x94;
pub const OP_DIRECTCALLBACKREQ: u8 = 0x95;

// Public IP exchange (OP_EMULEPROT)
pub const OP_PUBLICIP_REQ: u8 = 0x97;
pub const OP_PUBLICIP_ANSWER: u8 = 0x98;

// Callback / relay opcodes (OP_EMULEPROT)
pub const OP_CALLBACK: u8 = 0x99;
pub const OP_REASKCALLBACKTCP: u8 = 0x9A;

// Buddy keepalive (OP_EMULEPROT)
pub const OP_BUDDYPING: u8 = 0x9F;
pub const OP_BUDDYPONG: u8 = 0xA0;

// Comment/rating exchange (OP_EMULEPROT)
pub const OP_FILEDESC: u8 = 0x61;

// Secure identification opcodes (OP_EMULEPROT)
pub const OP_PUBLICKEY: u8 = 0x85;
pub const OP_SIGNATURE: u8 = 0x86;
pub const OP_SECIDENTSTATE: u8 = 0x87;

// Ember extensions (OP_EMULEPROT) — silently ignored by non-Ember peers
pub const OP_EMBER_SOURCEEXCHANGE: u8 = 0xF0;

/// Whether a peer packet is one the two ends exchange about a file: opening
/// it, its parts, hashes and comment, the upload queue, and the requests for
/// blocks. File data itself, source exchange and identity are not.
pub fn is_file_request(protocol: u8, opcode: u8) -> bool {
    match protocol {
        OP_EDONKEYHEADER => matches!(
            opcode,
            OP_SETREQFILEID
                | OP_FILESTATUS
                | OP_REQUESTFILENAME
                | OP_REQFILENAMEANSWER
                | OP_FILEREQANSNOFIL
                | OP_STARTUPLOADREQ
                | OP_ACCEPTUPLOADREQ
                | OP_CANCELTRANSFER
                | OP_OUTOFPARTREQS
                | OP_REQUESTPARTS
                | OP_END_OF_DOWNLOAD
                | OP_HASHSETREQ
                | OP_HASHSETANSWER
                | OP_QUEUERANK
        ),
        // `OP_QUEUEFULL` is `OP_MULTIPACKETANSWER` with nothing in it.
        OP_EMULEPROT => matches!(
            opcode,
            OP_QUEUERANKING
                | OP_FILEDESC
                | OP_MULTIPACKET
                | OP_MULTIPACKETANSWER
                | OP_MULTIPACKET_EXT
                | OP_MULTIPACKET_EXT2
                | OP_MULTIPACKETANSWER_EXT2
                | OP_REQUESTPARTS_I64
                | OP_HASHSETREQUEST2
                | OP_HASHSETANSWER2
                | OP_AICHREQUEST
                | OP_AICHANSWER
                | OP_AICHFILEHASHREQ
                | OP_AICHFILEHASHANS
        ),
        _ => false,
    }
}

/// Count a peer packet of `payload_len` bytes on the wire that was sent, if it
/// is a file request, for the Statistics page.
pub fn note_packet_sent(protocol: u8, opcode: u8, payload_len: usize) {
    if is_file_request(protocol, opcode) {
        crate::storage::statistics::peer_requests().record_upload(6 + payload_len as u64);
    }
}

/// [`note_packet_sent`] for one received, `protocol` being what the packet
/// reads as once unpacked.
pub fn note_packet_received(protocol: u8, opcode: u8, payload_len: usize) {
    if is_file_request(protocol, opcode) {
        crate::storage::statistics::peer_requests().record_download(6 + payload_len as u64);
    }
}
pub const OP_EMBER_CHAT_MSG: u8 = 0xF1;
pub const OP_EMBER_BROWSE_REQ: u8 = 0xF2;
pub const OP_EMBER_BROWSE_RES: u8 = 0xF3;
pub const OP_EMBER_FRIEND_REQ: u8 = 0xF4;
pub const OP_EMBER_KEEPALIVE: u8 = 0xF5;
pub const OP_EMBER_AUTH_CHALLENGE: u8 = 0xF6;
pub const OP_EMBER_AUTH_RESPONSE: u8 = 0xF7;
/// Ember-private handshake. Vanilla eMule peers ignore unknown OP_EMULEPROT
/// opcodes (`ListenSocket.cpp` ProcessExtPacket default branch), so this is
/// invisible to non-Ember clients and keeps our public Hello / EmuleInfo
/// byte-identical to vanilla eMule. Carries `ember_hash`, `mod_version`,
/// nickname, and optionally the Ed25519 pubkey. Sent right after the
/// standard EmuleInfo exchange completes; replied with `OP_EMBER_HELLOANSWER`.
pub const OP_EMBER_HELLO: u8 = 0xF8;
pub const OP_EMBER_HELLOANSWER: u8 = 0xF9;
/// Friend-to-friend transfer negotiation, carried on an established friend
/// session (see [`build_ember_xfer_req`]). This is the friend-layer
/// equivalent of the eD2K server's `OP_CALLBACKREQUEST`: it lets a friend
/// who cannot accept inbound TCP be asked to dial *us* for a specific file,
/// without an eD2K server or KAD buddy in the path.
pub const OP_EMBER_XFER_REQ: u8 = 0xFA;
pub const OP_EMBER_XFER_ACK: u8 = 0xFB;
/// A friend offering to send us a file we did not ask for. See
/// [`EmberFileOffer`]; the recipient decides whether to start the download.
pub const OP_EMBER_FILE_OFFER: u8 = 0xFC;
/// Recipient's answer to [`OP_EMBER_FILE_OFFER`].
pub const OP_EMBER_FILE_OFFER_ACK: u8 = 0xFD;
/// Extension envelope: a leading sub-type byte selects the message, so future
/// friend-session additions cost one byte of payload rather than an opcode.
///
/// This takes the last free code in the `OP_EMULEPROT` space, which is what
/// makes the envelope necessary rather than merely tidy — there is no second
/// one to spend. `0xF0`–`0xFD` are Ember's, and `0xFE` is eMule's
/// [`OP_PORTTEST`]: this constant was originally assigned there, colliding with
/// a live eMule opcode that stock clients dispatch mid-session. A peer that
/// predates a sub-type ignores it, exactly as it would an unknown opcode.
pub const OP_EMBER_EXT: u8 = 0xFF;

/// [`OP_EMBER_EXT`] sub-type: relay attestations the sender knows about, so a
/// pair with no swarm in common can still populate their relay brokers. Every
/// attestation is independently signed and independently verified, so the
/// sender is a courier rather than an authority.
pub const EMBER_EXT_RELAY_OFFER: u8 = 0x01;

/// [`OP_EMBER_EXT`] sub-type: the sender is withdrawing a friend request the
/// recipient has not answered yet, so it stops sitting on their Friends page
/// once the sender changes their mind. Carries no body — the only thing it has
/// to say is who sent it, and that is the authenticated session identity.
/// Acting on it may only ever delete a queued request, never a friendship.
pub const EMBER_EXT_FRIEND_RETRACT: u8 = 0x02;

/// [`OP_EMBER_EXT`] sub-type: the sender is (or has just stopped) composing a
/// friend-chat message. Live only — never queued — and the body is the same
/// chat AEAD envelope as [`OP_EMBER_CHAT_MSG`], wrapping a single status byte.
/// A peer that predates this sub-type ignores it.
pub const EMBER_EXT_CHAT_TYPING: u8 = 0x03;

/// [`OP_EMBER_EXT`] sub-type: the sender has read friend-chat up through the
/// message whose body hash is in the encrypted payload. Same AEAD envelope
/// as chat; ignored by older builds.
pub const EMBER_EXT_CHAT_READ: u8 = 0x04;

/// [`OP_EMBER_EXT`] sub-type: the sender is asking for Ember DHT contacts.
///
/// A friend is the strongest bootstrap signal the app has — explicitly
/// trusted, on a live authenticated session, and holding exactly the routing
/// table a cold node is missing. The only route from that to a DHT contact was
/// the eD2K hello carrying a non-zero UDP port plus one bridge `PING` being
/// answered, so a friend whose hello named no port, or whose address the
/// discovery guards reject, was never even attempted. The overlay rides UDP,
/// so such a friend can never *be* a contact — but it can still hand over the
/// contacts it already has, and this asks over the session that demonstrably
/// works.
///
/// Body is the asker's own 16-byte DHT node ID, so the answer can be the
/// contacts closest to it; an absent or short body means "anything you have".
pub const EMBER_EXT_DHT_CONTACT_REQ: u8 = 0x05;

/// [`OP_EMBER_EXT`] sub-type: the answer to [`EMBER_EXT_DHT_CONTACT_REQ`].
///
/// Body is a DHT wire contact list
/// ([`crate::network::ember::dht::messages::encode_contact_list`]), reused
/// rather than reinvented so the identity binding travels with it: no node ID
/// is carried, every ID is re-derived from the Ed25519 key beside it, and a
/// contact whose key is not a valid point is dropped. A friend therefore
/// cannot name a contact under an ID it does not control, which is the same
/// guarantee gossip over the DHT wire gets.
pub const EMBER_EXT_DHT_CONTACTS: u8 = 0x06;

/// [`OP_EMBER_EXT`] sub-type: the sender is refusing a friend request the
/// recipient sent them, so the requester stops waiting on an answer that is
/// never coming.
///
/// The mirror image of [`EMBER_EXT_FRIEND_RETRACT`]: that one is the *sender*
/// taking their request back, this one is the *recipient* turning it down.
/// Carries no body for the same reason — the only thing it has to say is who
/// refused, and that is the authenticated session identity.
///
/// Acting on it may only ever delete a one-sided `friends` row we have not had
/// accepted, never a friendship. A peer cannot use this to unfriend anybody:
/// once a friendship is mutual their own row is the one that would have to go,
/// and they can already do that by removing us.
///
/// Older builds log and ignore an unknown sub-type, so declining a request
/// from a peer that predates this costs nothing beyond them not learning of
/// it — which is exactly the behaviour before it existed.
pub const EMBER_EXT_FRIEND_DECLINE: u8 = 0x07;

/// [`OP_EMBER_EXT`] sub-type: the sender is offering the recipient a file in
/// chat. Body is
/// [`crate::network::ember::attach::encode_attach_offer`].
///
/// Signalling only — no file bytes ride the friend session. It names a transfer
/// id, a size, the BLAKE3 root the content is committed to, and the port of the
/// sender's QUIC endpoint; the recipient dials that for the data if it wants
/// the file. Envelope rather than an opcode because `0xFF` was the last free
/// code in the `OP_EMULEPROT` space, and a peer that predates these three
/// sub-types ignores them — which reads to the sender as an offer nobody ever
/// answered, and lapses on its own.
pub const EMBER_EXT_ATTACH_OFFER: u8 = 0x08;

/// [`OP_EMBER_EXT`] sub-type: the recipient's answer to
/// [`EMBER_EXT_ATTACH_OFFER`]. Body is
/// [`crate::network::ember::attach::encode_attach_reply`].
///
/// An accept is what tells the sender to keep the grant alive and expect a
/// stream; every other answer retires it. Nothing is transferred on the
/// strength of an offer alone.
pub const EMBER_EXT_ATTACH_REPLY: u8 = 0x09;

/// [`OP_EMBER_EXT`] sub-type: either side is giving up on an attachment. Body
/// is [`crate::network::ember::attach::encode_attach_cancel`].
///
/// Sent by a recipient that no longer wants the file and by a sender that can
/// no longer read it, so the other end stops waiting rather than sitting on a
/// transfer until it lapses.
pub const EMBER_EXT_ATTACH_CANCEL: u8 = 0x0A;

/// [`OP_EMBER_EXT`] sub-type: which entries of the browse answer that follows
/// on the same session are friends-only. Body is
/// `crate::network::browse::encode_browse_scope`.
///
/// Its own frame rather than a field of [`OP_EMBER_BROWSE_RES`] because the v1
/// browse body has no room left: the Ember digest trailer is only accepted
/// when it ends the payload exactly, so appending anything would strip every
/// digest for peers already in the field. A peer that predates this sub-type
/// ignores it and treats the listing as unrestricted, as it always did.
pub const EMBER_EXT_BROWSE_SCOPE: u8 = 0x0B;

/// [`OP_EMBER_EXT`] sub-type: how many distinct files the sender would list
/// to this friend if the browse answer that follows had no size cap. Body is
/// [`crate::network::browse::encode_browse_summary`]. A separate frame for the
/// same reason as [`EMBER_EXT_BROWSE_SCOPE`]; a peer that predates it ignores
/// it and simply cannot tell the listing was cut short.
pub const EMBER_EXT_BROWSE_SUMMARY: u8 = 0x0C;

/// [`OP_EMBER_EXT`] sub-type: "I am sending you a DHT `PING` from my Ember UDP
/// socket — send me one too." A friend-coordinated simultaneous open, for a
/// friend we hold a session with but cannot reach as a DHT contact: each
/// outbound `PING` opens the return path through its sender's own NAT, and
/// whichever lands first is answered with a signed `PONG` that admits its
/// sender through the ordinary path.
///
/// Body is [`encode_dht_meet`]: the sender's Ember UDP port, whether this is
/// the answer to one, and the sender's Noise static key. The port is claimed
/// because it cannot be observed;
/// the IP never travels and is always taken from the session itself, so a
/// friend cannot aim our `PING` at a third party. The frame grants nothing —
/// only a real `PONG` creates a contact. A peer that predates it ignores it.
pub const EMBER_EXT_DHT_MEET: u8 = 0x0D;

/// [`OP_EMBER_EXT`] sub-type, empty body: "I understand
/// [`EMBER_EXT_BROWSE_SCOPE`]". Sent ahead of each [`OP_EMBER_BROWSE_REQ`];
/// the answerer remembers it for the session.
///
/// The `EBR1` request marker predates the scope frame, so it cannot say
/// whether the requester will honour friends-only markings. A requester that
/// drops the scope frame as unknown files friends-only entries as public and
/// republishes them, so an answerer lists friends-only files only to a
/// session that has sent this.
pub const EMBER_EXT_BROWSE_SCOPE_AWARE: u8 = 0x0E;

/// [`OP_EMBER_EXT`] sub-type: the `EMBER_FEATURE_*` bits the sender answers,
/// as a `u32` LE, sent when a friend session comes up. The Ember hello carries
/// the same word, but not every friend session exchanges one. A build before
/// 1.8.0 logs and ignores it.
pub const EMBER_EXT_FEATURES: u8 = 0x17;

/// [`OP_EMBER_EXT`] sub-type: the sender's disappearing-message timer for
/// something they just sent — a chat message, named by its body hash, or an
/// attachment, named by its transfer id. Body is the chat AEAD envelope over
/// [`crate::network::ember::crypto::encode_chat_expire`].
///
/// A frame of its own, following the message, rather than a field of
/// [`OP_EMBER_CHAT_MSG`]: that payload is the text and nothing else, so a
/// timer inside it would show as part of the message on every peer that
/// predates this. As it is, such a peer shows the message exactly as before
/// and ignores the timer — it keeps its copy, which the sender's UI says.
pub const EMBER_EXT_CHAT_EXPIRE: u8 = 0x0F;

/// [`OP_EMBER_EXT`] sub-type: whether this side collects chat left for it in
/// the rendezvous chat mailbox, as one byte (1 yes, 0 no). Sent whenever a
/// secure session comes up. A friend leaves messages there only for someone
/// whose last word was yes; a build that predates this says nothing and is
/// never left any.
pub const EMBER_EXT_MAILBOX_AWARE: u8 = 0x10;

/// [`OP_EMBER_EXT`] sub-type: the mailbox id of the [`OP_EMBER_CHAT_MSG`] that
/// immediately follows, sealed under the chat key
/// ([`crate::network::ember::crypto::encrypt_chat_id`]). Sent only ahead of a
/// message that was also left in the mailbox, so a friend who already
/// collected it there shows it once.
pub const EMBER_EXT_CHAT_ID: u8 = 0x11;

/// [`OP_EMBER_EXT`] sub-type: chat attachment offers that wait for the user.
/// Two forms, told apart by the body.
///
/// Empty: "an offer you make me can wait for my answer, and tell me again
/// which of mine you keep". Sent whenever a secure session comes up, ahead of
/// the queued files that go out then, and by a sender that let held offers go
/// when one of the friend's sessions ended while another stayed up. The
/// reader marks the session; a receiver names only to a marked session, since
/// only such a sender answers. On receiving it a receiver puts every offer
/// the sender had said it holds back on
/// [`crate::network::ember::attach::ATTACH_OFFER_TTL_SECS`] from then, and
/// names each again.
///
/// `ATTACH_VERSION || xfer_id`
/// ([`crate::network::ember::attach::encode_attach_held`]), meaning by which
/// end of the offer sends it. From the offer's receiver: "I am keeping your
/// offer of this file for my user", sent when an offer is left waiting on the
/// user and again after every session change. From the offer's sender, in
/// answer: "I hold it", sent only when it does. The sender holds its grant
/// past five minutes only on the receiver's note, and the receiver waits past
/// five minutes only on the sender's echo, so neither waits on the other
/// longer than the other will. A sender whose offer is over answers with
/// [`EMBER_EXT_ATTACH_CANCEL`] instead; one that will not hold an offer that
/// is still answerable says nothing.
///
/// Not [`EMBER_EXT_MAILBOX_AWARE`]: 1.7.4 sends that and still drops an
/// offer at five minutes, so it says nothing about waiting. A peer that
/// predates this ignores both forms and never sends either, so nothing waits
/// with it.
pub const EMBER_EXT_ATTACH_WAITS: u8 = 0x12;

/// The status we show a friend while connected: online, away or busy.
/// Encrypted to the friend like a typing signal
/// ([`crate::network::ember::crypto::encrypt_chat_status`]). Sent when a
/// secure session comes up and again whenever the user changes it. The
/// receiver forgets it when the friend goes offline, so a status never
/// outlives the session that carried it. A peer that predates this logs and
/// ignores it, and shows us online.
pub const EMBER_EXT_STATUS: u8 = 0x13;

/// A feed head the friend just published: its signed record as a value blob
/// (`data || signature`), sealed to us like a chat message. Pushed so friends
/// following the feed see an update at once rather than at their next
/// lookup; verified on arrival exactly as a looked-up head is, and taken only
/// if signed by the friend who sent it. A peer that predates this ignores it.
pub const EMBER_EXT_FEED_HEAD: u8 = 0x14;

/// [`OP_EMBER_EXT`] sub-type on an eD2K session: "prove you hold the Ember key
/// your HELLO advertised". Body is a fresh 32-byte random nonce.
///
/// Sent at most once per session, and only to a peer whose `OP_EMBER_HELLO`
/// showed it is an Ember client, so a plain eMule peer never sees one. Not
/// friend-gated: it is how a stranger's Ember identity gets tied to its eD2K
/// user hash for Ember-stream credit
/// ([`crate::network::ed2k::key_link`]). A peer that predates it ignores it
/// and never gets the link.
pub const EMBER_EXT_KEY_LINK_CHALLENGE: u8 = 0x15;

/// [`OP_EMBER_EXT`] sub-type: the answer to [`EMBER_EXT_KEY_LINK_CHALLENGE`].
/// Body is `ember_pubkey(32) || ed25519_sig(64) || rsa_sig_len(1) ||
/// rsa_sig(rsa_sig_len)`, `rsa_sig_len` always 48 (RSA-384). Both signatures
/// cover `"ember-ed2k-key-link-v1\0" || nonce(32) || prover_user_hash(16) ||
/// challenger_user_hash(16) || prover_ember_pubkey(32) ||
/// BLAKE3(prover_secident_pubkey)(32)`: the Ed25519 one by the Ember key, the
/// RSA one by the prover's SecIdent key (SecIdent's PKCS#1 v1.5 / SHA-1, over
/// the statement zero-padded to 320 bytes, longer than anything SecIdent
/// signs).
///
/// Taken only as the answer to our one outstanding nonce, from an Ember key
/// that hashes to the identity the peer advertised, and checked against the
/// SecIdent key proven for the peer's user hash, in this session or an
/// earlier one; at first contact it waits for SecIdent to prove one. A
/// session answers at most two challenges.
pub const EMBER_EXT_KEY_LINK_PROOF: u8 = 0x16;

/// [`OP_EMBER_EXT`] sub-type: what the [`OP_EMBER_CHAT_MSG`] that immediately
/// follows is beyond its text: its message id, the message it answers, and the
/// sender's disappearing timer, sealed under the chat key
/// ([`crate::network::ember::crypto::encrypt_chat_meta`]). Sent only to a
/// friend whose session announced [`EMBER_FEATURE_CHAT_V2`], in place of
/// [`EMBER_EXT_CHAT_ID`] and [`EMBER_EXT_CHAT_EXPIRE`], which name a message
/// the older way. A peer that predates it would ignore it and show the text
/// as before.
pub const EMBER_EXT_CHAT_META: u8 = 0x18;

/// [`OP_EMBER_EXT`] sub-type: the sender changed the text of a message they
/// sent, named by its message id; body sealed under the chat key
/// ([`crate::network::ember::crypto::encrypt_chat_edit`]). Taken only for a
/// message the sender sent us. Sent only to a friend that announced
/// [`EMBER_FEATURE_CHAT_V2`].
pub const EMBER_EXT_CHAT_EDIT: u8 = 0x19;

/// [`OP_EMBER_EXT`] sub-type: the sender's reaction to one of our messages,
/// named by its message id, or 0 to withdraw it; body sealed under the chat
/// key ([`crate::network::ember::crypto::encrypt_chat_reaction`]). Sent only
/// to a friend that announced [`EMBER_FEATURE_CHAT_V2`].
pub const EMBER_EXT_CHAT_REACT: u8 = 0x1A;

/// [`OP_EMBER_EXT`] sub-type: the sender removed the recipient from their
/// friends. Carries no body: the authenticated session says who sent it.
/// Delivered like [`EMBER_EXT_FRIEND_RETRACT`], over a dial of its own and
/// retried until the friend is reached. Acting on it only ever makes the
/// friendship one-sided on the recipient's side; it never removes anyone.
pub const EMBER_EXT_FRIEND_REMOVED: u8 = 0x1B;

const DHT_MEET_FLAG_ANSWER: u8 = 0x01;

/// [`EMBER_EXT_DHT_MEET`] body: `udp_port(2, LE) || flags(1) || noise_pub(32)`.
///
/// The sender's Noise static key rides along so the friend can `PING` it with
/// IK. Without it the friend falls back to XX for an address it holds no key
/// for, and an XX dial in flight refuses every handshake the other side starts
/// — which, in a meet, is exactly the one that would have got through. Taken
/// on the friend's word, which the session behind this frame authenticates; a
/// key that is not really theirs only makes the `PING` fail. Older builds read
/// the first three bytes and ignore the rest.
pub fn encode_dht_meet(udp_port: u16, answer: bool, noise_pub: &[u8; 32]) -> [u8; 35] {
    let [lo, hi] = udp_port.to_le_bytes();
    let mut body = [0u8; 35];
    body[0] = lo;
    body[1] = hi;
    body[2] = if answer { DHT_MEET_FLAG_ANSWER } else { 0 };
    body[3..].copy_from_slice(noise_pub);
    body
}

/// A friend's [`EMBER_EXT_DHT_MEET`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhtMeet {
    pub udp_port: u16,
    pub answer: bool,
    /// Absent from a build that predates it.
    pub noise_pub: Option<[u8; 32]>,
}

/// The claimed UDP port, the answer flag and the sender's Noise key, or `None`
/// for a body too short or naming port zero. Longer bodies are read for what
/// they start with, so a later build can append fields.
pub fn decode_dht_meet(body: &[u8]) -> Option<DhtMeet> {
    let udp_port = u16::from_le_bytes([*body.first()?, *body.get(1)?]);
    if udp_port == 0 {
        return None;
    }
    let answer = body.get(2).is_some_and(|flags| flags & DHT_MEET_FLAG_ANSWER != 0);
    let noise_pub = body
        .get(3..35)
        .and_then(|key| <[u8; 32]>::try_from(key).ok())
        .filter(|key| *key != [0u8; 32]);
    Some(DhtMeet { udp_port, answer, noise_pub })
}

/// Wrap `body` in an [`OP_EMBER_EXT`] payload under `ext_type`.
pub fn build_ember_ext(ext_type: u8, body: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + body.len());
    payload.push(ext_type);
    payload.extend_from_slice(body);
    payload
}

/// Split an [`OP_EMBER_EXT`] payload into its sub-type and body. `None` for an
/// empty payload, which carries no sub-type to dispatch on.
pub fn parse_ember_ext(payload: &[u8]) -> Option<(u8, &[u8])> {
    let (ext_type, body) = payload.split_first()?;
    Some((*ext_type, body))
}

/// Full `OP_EMULEPROT` frame for an [`OP_EMBER_EXT`] sub-type, ready to hand
/// to a friend-session writer.
pub fn build_ember_ext_frame(ext_type: u8, body: &[u8]) -> Vec<u8> {
    let payload = build_ember_ext(ext_type, body);
    let mut packet = Vec::with_capacity(6 + payload.len());
    packet.push(OP_EMULEPROT);
    packet.extend_from_slice(&((1 + payload.len()) as u32).to_le_bytes());
    packet.push(OP_EMBER_EXT);
    packet.extend_from_slice(&payload);
    packet
}

// Constants
pub const EMBLOCKSIZE: u64 = 184_320;
pub const PARTSIZE: u64 = 9_728_000;

/// eMule's "large file" threshold (`OLD_MAX_EMULE_FILE_SIZE`). A file is
/// treated as *large* — and therefore offered to / requested from servers
/// using the 64-bit size encoding — when its size **exceeds** this value, not
/// when it exceeds `u32::MAX`. It is the largest whole number of parts that
/// still fits in 32 bits: `(u32::MAX / PARTSIZE) * PARTSIZE` = 441 * 9_728_000.
///
/// This boundary matters on the wire: uploaders offer files in the
/// `(OLD_MAX_EMULE_FILE_SIZE, u32::MAX]` window as large files (FT_FILESIZE +
/// FT_FILESIZE_HI=0), so a server indexes them as large. A source request that
/// uses only a 32-bit size for such a file won't match the server's large-file
/// entry and comes back empty — which is why we must classify large files the
/// same way eMule does in every OP_OFFERFILES / OP_GETSOURCES / OP_GLOBGETSOURCES2.
pub const OLD_MAX_EMULE_FILE_SIZE: u64 = 4_290_048_000;
/// ED2K file-status/hashset wire fields use a u16 part count. Because the
/// wire count is `floor(size / PARTSIZE) + 1`, this is the largest file that
/// can be represented without wrapping a standard eMule peer.
pub const ED2K_MAX_WIRE_PARTS: usize = u16::MAX as usize;
pub const ED2K_MAX_FILE_SIZE_BYTES: u64 = (ED2K_MAX_WIRE_PARTS as u64)
    .saturating_mul(PARTSIZE)
    .saturating_sub(1);

/// Number of actual data chunks (≈9.28 MiB each) for a given file size.
///
/// Matches eMule `CKnownFile::GetPartCount()` = `ceil(filesize / PARTSIZE)`.
/// Use for internal part tracking, hash verification, and chunk management.
/// For wire-protocol part counts (OP_FILESTATUS, extended requests), use
/// [`ed2k_wire_part_count`] instead.
pub fn ed2k_part_count_for_size(file_size: u64) -> usize {
    if file_size == 0 {
        0
    } else {
        file_size.div_ceil(PARTSIZE) as usize
    }
}

/// ED2K wire-protocol part count matching eMule `GetED2KPartCount()`.
///
/// Formula: `floor(filesize / PARTSIZE) + 1`.  Differs from
/// [`ed2k_part_count_for_size`] when file size is an exact multiple of
/// PARTSIZE — eMule always adds one extra "part" on the wire.  Using the wrong
/// count causes the peer's `ProcessExtendedInfo` to reject us with FNF.
pub fn ed2k_wire_part_count(file_size: u64) -> usize {
    if file_size == 0 {
        0
    } else {
        (file_size / PARTSIZE + 1) as usize
    }
}

/// Checked form for packet builders. Never truncate a count into a different
/// valid-looking u16 value: callers must reject or avoid advertising files
/// that standard ED2K peers cannot represent.
pub fn ed2k_wire_part_count_u16(file_size: u64) -> Option<u16> {
    u16::try_from(ed2k_wire_part_count(file_size)).ok()
}

pub fn source_exchange_id_to_ipv4(version: u8, source_id: u32) -> std::net::Ipv4Addr {
    if version < 3 {
        std::net::Ipv4Addr::from(source_id.to_le_bytes())
    } else {
        std::net::Ipv4Addr::from(source_id.to_be_bytes())
    }
}

/// Recover eMule's "hybrid" (host-order) source ID from a wire ID, undoing the
/// per-version byte order.
///
/// eMule sends the ID byte-swapped (`htonl`) for source-exchange versions < 3
/// and verbatim for v >= 3 (see `CPartFile::CreateSrcInfoPacket`). On receive
/// it reconstructs the hybrid value and classifies the source with
/// `IsLowID(hybrid)` (`hybrid < 0x0100_0000`). Using the *raw* little-endian
/// value for that test mis-classifies v1/v2 LowID peers as HighID (their
/// swapped ID is large), which then derives a bogus `0.x.x.x` address and
/// drops them. This helper mirrors eMule so the LowID test — and the
/// server-assigned client ID we use for callbacks — are correct on every
/// version.
pub fn source_exchange_hybrid_id(version: u8, source_id: u32) -> u32 {
    if version < 3 {
        source_id.swap_bytes()
    } else {
        source_id
    }
}

/// A tag value in eMule's *old* wire form, which is the only form
/// [`write_ed2k_tag`] emits.
///
/// Deliberately has no narrow integer variants. `WriteTagToFile`
/// (`Packets.cpp:667-681`) writes whatever type the `CTag` holds and a full
/// four-byte value; the width-shrinking that produces `TAGTYPE_UINT8` and
/// `TAGTYPE_UINT16` lives only in `WriteNewEd2kTag` (`:575-583`), which builds
/// the compact form with a one-byte inline name and is a different encoder
/// entirely. Offering `Uint8`/`Uint16` here invited a narrow value into the
/// wide encoder, which is how the EmuleInfo packet ended up 42 bytes where
/// eMule's is 62 while still claiming to be byte-identical. The decoder still
/// accepts every width, because peers legitimately send them.
#[derive(Debug, Clone)]
pub enum Ed2kTagValue {
    String(String),
    Uint32(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileIdentifier {
    pub md4_hash: [u8; 16],
    pub file_size: Option<u64>,
    pub aich_hash: Option<[u8; 20]>,
}

impl FileIdentifier {
    pub fn compare_relaxed(&self, other: &Self) -> bool {
        self.md4_hash == other.md4_hash
            && (self.file_size.is_none()
                || other.file_size.is_none()
                || self.file_size == other.file_size)
            && (self.aich_hash.is_none()
                || other.aich_hash.is_none()
                || self.aich_hash == other.aich_hash)
    }

    pub fn write_identifier(&self, buf: &mut Vec<u8>) {
        let includes_md4 = 1u8;
        let includes_size = self.file_size.is_some() as u8;
        let includes_aich = self.aich_hash.is_some() as u8;
        let desc = includes_md4 | (includes_size << 1) | (includes_aich << 2);
        buf.push(desc);
        buf.extend_from_slice(&self.md4_hash);
        if let Some(size) = self.file_size {
            buf.extend_from_slice(&size.to_le_bytes());
        }
        if let Some(aich) = self.aich_hash {
            buf.extend_from_slice(&aich);
        }
    }

    pub fn read_identifier(cursor: &mut Cursor<&[u8]>) -> io::Result<Self> {
        let desc = cursor.read_u8()?;
        let has_md4 = (desc & 0x01) != 0;
        let has_size = (desc & 0x02) != 0;
        let has_aich = (desc & 0x04) != 0;
        let mandatory_opts = (desc >> 3) & 0x03;
        if mandatory_opts != 0 || !has_md4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid file identifier",
            ));
        }
        let mut md4_hash = [0u8; 16];
        cursor.read_exact(&mut md4_hash)?;
        let file_size = if has_size {
            Some(cursor.read_u64::<LittleEndian>()?)
        } else {
            None
        };
        let aich_hash = if has_aich {
            let mut aich = [0u8; 20];
            cursor.read_exact(&mut aich)?;
            Some(aich)
        } else {
            None
        };
        Ok(Self {
            md4_hash,
            file_size,
            aich_hash,
        })
    }
}

/// Optional buddy info to include in Hello/HelloAnswer tags.
///
/// `buddy_ip` must be in eMule's "LSB-first host integer" convention — i.e.
/// the same format as Winsock `sin_addr.s_addr` on a little-endian host, and
/// the same as `m_dwUserIP` / `GetIP()` inside eMule. For dotted-quad
/// `a.b.c.d` this is `u32::from_le_bytes([a, b, c, d])` (= `0xddccbbaa`),
/// **not** `u32::from(Ipv4Addr)` (= `0xaabbccdd`). The Hello tag `0xFC`
/// (`CT_EMULE_BUDDYIP`) is then LE-encoded on the wire so the bytes come out
/// in dotted-quad order `[a, b, c, d]`, which is what eMule reads back via
/// `m_nBuddyIP = temptag.GetInt()` with no `htonl`. See `BaseClient.cpp`
/// `SendHelloTypePacket` / `ProcessHelloTypePacket` for the reference.
#[derive(Clone)]
pub struct BuddyInfo {
    pub buddy_ip: u32,
    pub buddy_port: u16,
}

#[derive(Debug, Clone)]
pub struct HelloOptions {
    pub udp_port: u16,
    pub kad_port: u16,
    pub supports_crypt_layer: bool,
    pub requests_crypt_layer: bool,
    pub requires_crypt_layer: bool,
    pub supports_direct_udp_callback: bool,
    pub supports_captcha: bool,
    pub server_ip: u32,
    pub server_port: u16,
    pub kad_version: u8,
}

impl HelloOptions {
    pub fn default_for_udp_port(udp_port: u16) -> Self {
        Self {
            udp_port,
            kad_port: udp_port,
            supports_crypt_layer: true,
            requests_crypt_layer: true,
            requires_crypt_layer: false,
            supports_direct_udp_callback: false,
            supports_captcha: false,
            server_ip: 0,
            server_port: 0,
            kad_version: 0x09,
        }
    }
}

/// Process-wide mirror of `AppSettings::allow_shared_files_browse`.
///
/// Every Hello we send has to give the same answer — the responder handshake
/// from the upload listener, and the dialer handshakes from the download,
/// friend and buddy paths — but only the upload listener has a settings
/// handle in scope. One atomic keeps them consistent without threading a
/// snapshot through five signatures and their call sites, and the value is a
/// single user setting, so there is genuinely nothing per-connection about it.
/// Kept current by the network task; see `set_share_browsing_allowed`.
static SHARE_BROWSING_ALLOWED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Mirror the current `allow_shared_files_browse` setting for Hello building.
pub fn set_share_browsing_allowed(allowed: bool) {
    SHARE_BROWSING_ALLOWED.store(allowed, std::sync::atomic::Ordering::Relaxed);
}

/// Whether peers are currently told they may browse our shared files.
pub fn share_browsing_allowed() -> bool {
    SHARE_BROWSING_ALLOWED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Process-wide client ID every Hello / HelloAnswer advertises, computed by
/// [`emule_client_id`]. Mirrored for the same reason as
/// [`SHARE_BROWSING_ALLOWED`]: the upload listener, the per-source download
/// tasks and the probe paths build Hellos without a `NetworkState`.
///
/// Not our public IP. A firewalled node usually knows that too, but a Hello
/// carrying it makes eMule file us as HighID (`ID == socket IP`), so when our
/// upload slot comes it drops us from its queue and dials us — which fails —
/// and Source Exchange hands us on as directly dialable.
static HELLO_CLIENT_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub fn set_hello_client_id(id: u32) {
    HELLO_CLIENT_ID.store(id, std::sync::atomic::Ordering::Relaxed);
}

/// Our client ID as Hellos advertise it right now.
pub fn hello_client_id() -> u32 {
    HELLO_CLIENT_ID.load(std::sync::atomic::Ordering::Relaxed)
}

/// eMule's `CemuleApp::GetID()`: KAD's public IP while KAD is connected and
/// not firewalled; otherwise the ID the server assigned (a LowID when
/// firewalled, our IP when HighID); otherwise `1` for a firewalled KAD-only
/// node; otherwise `0`. `server_client_id` is `None` when not logged in to a
/// server. IPs are in eD2K HighID form (the octets read little-endian).
pub fn emule_client_id(
    kad_connected: bool,
    kad_firewalled: bool,
    kad_ip: Option<std::net::Ipv4Addr>,
    server_client_id: Option<u32>,
) -> u32 {
    if kad_connected && !kad_firewalled {
        kad_ip.map_or(0, |ip| u32::from_le_bytes(ip.octets()))
    } else if let Some(id) = server_client_id {
        id
    } else if kad_connected {
        1
    } else {
        0
    }
}

/// Whether an eD2K client ID is a LowID (`0` included).
pub fn is_low_client_id(id: u32) -> bool {
    id < super::server::LOWID_THRESHOLD
}

/// Peer capability flags parsed from Hello/EmuleInfo exchanges.
#[derive(Debug, Clone, Default)]
pub struct PeerCapabilities {
    /// Peer ED2K client ID from Hello / HelloAnswer. Used for HighID/LowID
    /// classification (`id >= LOWID_THRESHOLD` ⇒ HighID).
    pub client_id: u32,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub kad_port: u16,
    pub compression_ver: u8,
    pub udp_ver: u8,
    pub source_exchange_ver: u8,
    pub extended_requests_ver: u8,
    pub comments_ver: u8,
    pub supports_large_files: bool,
    pub supports_crypt_layer: bool,
    pub requests_crypt_layer: bool,
    pub requires_crypt_layer: bool,
    pub supports_source_ex2: bool,
    pub ext_multi_packet: bool,
    pub supports_file_ident: bool,
    pub supports_direct_udp_callback: bool,
    pub supports_captcha: bool,
    pub kad_version: u8,
    pub supports_aich: bool,
    pub supports_unicode: bool,
    pub supports_secure_ident: bool,
    pub secure_ident_level: u8,
    pub supports_preview: bool,
    /// `CT_EMULE_MISCOPTIONS1` bit 2 inverted: `Some(false)` when the peer
    /// lets nobody view its shared files, `Some(true)` otherwise, `None` when
    /// its Hello carried no MISCOPTIONS1. eMule's flag cannot tell
    /// "Everybody" from "Friends", so `Some(true)` is only a maybe
    /// (`UpdownClient.h:622`).
    pub view_shared_files: Option<bool>,
    pub supports_multi_packet: bool,
    pub compatible_client: u8,
    pub version_major: u8,
    pub emule_version_min: u8,
    pub version_update: u8,
    /// eMule's `m_byEmuleVersion`: `0x99` once a Hello carries
    /// `CT_EMULE_VERSION` (`BaseClient.cpp:539`), otherwise the version byte
    /// of the peer's EmuleInfo (`:743`), 0 when neither arrived. Only this
    /// byte, never the Hello's minor version, decides eMule's old-client
    /// score halving (`UploadClient.cpp:228`).
    pub emule_version_byte: u8,
    pub mod_version: String,
    pub peer_name: String,
    /// eMule's `m_bEmuleProtocol` / `ExtProtocolAvailable()`
    /// (`UpdownClient.h:127`): the peer has proven it speaks the eMule
    /// extended protocol, so `OP_EMULEPROT` packets are safe to send it.
    ///
    /// Set in exactly the two places eMule sets it (`BaseClient.cpp:663`,
    /// `:884`): a Hello carrying `CT_EMULE_VERSION`, or a parsed EmuleInfo.
    /// Notably *not* implied by the MISCOPTIONS bitfields — a plain eDonkey
    /// client sends none of these, and anything we send it on `OP_EMULEPROT`
    /// is a packet it has no case for.
    pub ext_protocol: bool,
    /// Ember peer — set only from `OP_EMBER_HELLO` / `OP_EMBER_HELLOANSWER`
    /// (never from MISCOPTIONS2; that legacy in-band signal was removed).
    pub is_ember: bool,
    /// Ember-specific identity hash for the friend system. Learned from
    /// `OP_EMBER_HELLO` / `OP_EMBER_HELLOANSWER` only; the `ET_EMBER_HASH`
    /// EmuleInfo harvest was removed (see the tag loop in `parse_emule_info`).
    pub ember_hash: Option<[u8; 16]>,
    /// Ed25519 public key for Ember auth, from the same private handshake as
    /// `ember_hash`. The `ET_EMBER_PUBKEY` EmuleInfo harvest was removed too.
    pub ember_pubkey: Option<[u8; 32]>,
    /// Feature bits from the same handshake (`EMBER_FEATURE_*`); 0 for a peer
    /// before 1.8.0 or one that is not Ember.
    pub ember_features: u32,
}

pub fn build_hello_with_buddy_opts(
    user_hash: &[u8; 16],
    client_id: u32,
    tcp_port: u16,
    nickname: &str,
    buddy: Option<BuddyInfo>,
    options: &HelloOptions,
) -> Vec<u8> {
    build_hello_inner(
        user_hash, client_id, tcp_port, nickname, true, buddy, options,
    )
}

pub fn build_hello_answer_with_buddy_opts(
    user_hash: &[u8; 16],
    client_id: u32,
    tcp_port: u16,
    nickname: &str,
    buddy: Option<BuddyInfo>,
    options: &HelloOptions,
) -> Vec<u8> {
    build_hello_inner(
        user_hash, client_id, tcp_port, nickname, false, buddy, options,
    )
}

// NOTE: Ember used to advertise a `COMPAT_CLIENT_EMBER = 0xC5` byte in the
// high byte of `CT_EMULE_VERSION` (Hello) and as `ET_COMPATIBLECLIENT`
// (EmuleInfo). Both have been REMOVED. Vanilla eMule explicitly comments
// out the compat byte in its Hello (`BaseClient.cpp` SendHelloTypePacket,
// the line `//(uCompatibleClientID << 24) |`) and never emits
// ET_COMPATIBLECLIENT in EmuleInfo. Anti-leecher mods in widespread use
// (NeoMule, MorphXT, Xtreme, ScarAngel, Magic Angel) flag any incoming
// Hello with a non-zero CT_EMULE_VERSION high byte as a third-party
// spoofing client and either silently ban us or refuse to add us to the
// upload queue (peer answers OP_REQFILENAMEANSWER politely then closes
// the socket — exactly the symptom we hit in the wild). Ember identity
// now travels in a separate `OP_EMBER_HELLO` opcode that vanilla peers
// ignore, so we look byte-identical to eMule on the public handshake.

// `CT_EMULE_MISCOPTIONS1` / `CT_EMULE_MISCOPTIONS2` field positions, named
// after eMule's own locals in `BaseClient.cpp` `SendHelloTypePacket` (see
// `emulesource/BaseClient.cpp:963-1024`).
//
// These are named constants rather than inline comments because the fields are
// packed adjacently and the labels have drifted before: a clippy `identity_op`
// sweep removed the always-zero terms (`uPeerCache << 3`, `uSupportPreview << 0`
// in MISCOPTIONS1, `uReserved << 6` in MISCOPTIONS2) and left every surviving
// comment sitting one field away from the bit it described. Nothing changed on
// the wire, so only a reader comparing against eMule could notice — and these
// are the words that decide whether a peer offers us comments, multipacket or
// obfuscation at all. A shift that cannot be separated from its name cannot
// drift again.
//
// Bits deliberately left clear (and therefore unnamed): MISCOPTIONS1 bit 3
// (`uPeerCache`) and bit 0 (`uSupportPreview`), MISCOPTIONS2 bit 6
// (`uReserved`, the mod bit).
const MO1_AICH_VER: u32 = 29;
const MO1_UNICODE_SUPPORT: u32 = 28;
const MO1_UDP_VER: u32 = 24;
const MO1_DATA_COMP_VER: u32 = 20;
const MO1_SUPPORT_SEC_IDENT: u32 = 16;
const MO1_SOURCE_EXCHANGE_VER: u32 = 12;
const MO1_EXTENDED_REQUESTS_VER: u32 = 8;
const MO1_ACCEPT_COMMENT_VER: u32 = 4;
const MO1_NO_VIEW_SHARED_FILES: u32 = 2;
const MO1_MULTI_PACKET: u32 = 1;

const MO2_FILE_IDENTIFIERS: u32 = 13;
const MO2_DIRECT_UDP_CALLBACK: u32 = 12;
const MO2_SUPPORTS_CAPTCHA: u32 = 11;
const MO2_SUPPORTS_SOURCE_EX2: u32 = 10;
const MO2_REQUIRES_CRYPT_LAYER: u32 = 9;
const MO2_REQUESTS_CRYPT_LAYER: u32 = 8;
const MO2_SUPPORTS_CRYPT_LAYER: u32 = 7;
const MO2_EXT_MULTI_PACKET: u32 = 5;
const MO2_SUPPORT_LARGE_FILES: u32 = 4;

/// `ET_FEATURES` (0x27) layout. eMule defines exactly two fields
/// (`BaseClient.cpp:847-853`, whose own comment is the authority here):
/// bits 0-1 are the SecureIdent level — a value, not a flag, hence no shift —
/// and **bit 7** is preview. Everything between is "0 - reserved", and we
/// leave it so: the crypt layer is advertised in `CT_EMULE_MISCOPTIONS2`, as
/// eMule does, not in this tag.
const ET_FEATURES_SEC_IDENT_LEVEL: u8 = 3;
const ET_FEATURES_PREVIEW: u32 = 7;

/// Whether a SecureIdent keypair is actually usable this session.
///
/// eMule advertises the level as `CryptoAvailable() ? 3 : 0` in both places it
/// states it — `CT_EMULE_MISCOPTIONS1` (`BaseClient.cpp:966`) and `ET_FEATURES`
/// (`:722`) — because the claim is a promise it has to keep: a peer that reads
/// level 3 sends `OP_SECIDENTSTATE` and expects a key back.
///
/// Ember used to write 3 unconditionally, including when `cryptkey.dat` exists
/// but cannot be read — a state it detects, reports as `"broken"` and logs as
/// "SecIdent remains disabled". The peer's `InfoPacketsReceived` then asks,
/// never gets an answer, leaves us at `IS_NOTAVAILABLE`, and we forfeit the
/// cross-session credits the claim was supposed to earn. "Claims SecIdent,
/// never completes it" is also a pattern anti-leech mods score against.
///
/// A process-global rather than a parameter: `build_emule_info` has seventeen
/// call sites across six modules and most have no reason to hold a credit
/// manager. Same shape as `GLOBAL_PREVIEW_PRIORITY` in `sharing::manager` —
/// written once as the keypair loads, read on the handshake path.
static SECIDENT_AVAILABLE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Record whether the SecureIdent keypair loaded. Called once from network
/// startup, after `load_or_create_keypair`.
pub fn set_secident_available(available: bool) {
    SECIDENT_AVAILABLE.store(available, std::sync::atomic::Ordering::Relaxed);
}

/// eMule's `CryptoAvailable()`: the level to advertise, 3 or 0.
fn secident_level() -> u8 {
    if SECIDENT_AVAILABLE.load(std::sync::atomic::Ordering::Relaxed) {
        ET_FEATURES_SEC_IDENT_LEVEL
    } else {
        0
    }
}

/// Compute CT_EMULE_MISCOPTIONS1 matching eMule BaseClient.cpp SendHelloTypePacket.
///
/// Bit 2 is "no view shared files", so it is the *inverse* of the user's
/// setting. It used to be hardcoded to 1, which meant that enabling "Allow
/// shared files browse" changed nothing on the wire: every peer was still told
/// on the handshake that our shares were private, eMule stored that as
/// `m_bNoViewSharedFiles` and suppressed its "View Files" action, so
/// `OP_ASKSHAREDFILES` never arrived and the whole responder path — including
/// the polite `OP_ASKSHAREDDENIEDANS` refusal — was unreachable for the
/// clients it was written for.
pub fn build_misc_options1() -> u32 {
    misc_options1_with(!share_browsing_allowed())
}

/// Split from [`build_misc_options1`] so the packing can be pinned by a test
/// without reaching into the process-global share-browsing mirror.
fn misc_options1_with(no_view_shared_files: bool) -> u32 {
    (1u32 << MO1_AICH_VER)
        | (1u32 << MO1_UNICODE_SUPPORT)
        | (4u32 << MO1_UDP_VER)
        | (1u32 << MO1_DATA_COMP_VER)
        | ((secident_level() as u32) << MO1_SUPPORT_SEC_IDENT)
        | (4u32 << MO1_SOURCE_EXCHANGE_VER)
        | (2u32 << MO1_EXTENDED_REQUESTS_VER)
        | (1u32 << MO1_ACCEPT_COMMENT_VER)
        | ((no_view_shared_files as u32) << MO1_NO_VIEW_SHARED_FILES)
        | (1u32 << MO1_MULTI_PACKET)
}

/// Compute CT_EMULE_MISCOPTIONS2 matching eMule BaseClient.cpp SendHelloTypePacket.
/// Only standard eMule-defined bits are set; Ember identification uses the
/// ET_MOD_VERSION tag in EmuleInfo instead to avoid triggering anti-leecher
/// detection in eMule mods that reject unknown bits in reserved positions.
pub fn build_misc_options2(options: &HelloOptions) -> u32 {
    // `uKadVersion` occupies bits 0-3, so it contributes unshifted.
    let kad_version = options.kad_version as u32;
    (1u32 << MO2_FILE_IDENTIFIERS)
        | ((options.supports_direct_udp_callback as u32) << MO2_DIRECT_UDP_CALLBACK)
        | ((options.supports_captcha as u32) << MO2_SUPPORTS_CAPTCHA)
        | (1u32 << MO2_SUPPORTS_SOURCE_EX2)
        | ((options.requires_crypt_layer as u32) << MO2_REQUIRES_CRYPT_LAYER)
        | ((options.requests_crypt_layer as u32) << MO2_REQUESTS_CRYPT_LAYER)
        | ((options.supports_crypt_layer as u32) << MO2_SUPPORTS_CRYPT_LAYER)
        | (1u32 << MO2_EXT_MULTI_PACKET)
        | (1u32 << MO2_SUPPORT_LARGE_FILES)
        | kad_version
}

fn build_hello_inner(
    user_hash: &[u8; 16],
    client_id: u32,
    tcp_port: u16,
    nickname: &str,
    include_hash_size: bool,
    buddy: Option<BuddyInfo>,
    options: &HelloOptions,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);

    if include_hash_size {
        buf.write_u8(16).unwrap();
    }
    buf.write_all(user_hash).unwrap();
    buf.write_u32::<LittleEndian>(client_id).unwrap();
    buf.write_u16::<LittleEndian>(tcp_port).unwrap();

    // eMule SendHelloTypePacket sends 6 base tags (+2 if buddy)
    let mut tag_count: u32 = 6;
    if buddy.is_some() {
        tag_count += 2;
    }
    buf.write_u32::<LittleEndian>(tag_count).unwrap();

    // Tag 1: CT_NAME (0x01)
    write_ed2k_tag(&mut buf, 0x01, &Ed2kTagValue::String(nickname.to_string()));
    // Tag 2: CT_VERSION (0x11) = EDONKEYVERSION (0x3C)
    write_ed2k_tag(&mut buf, 0x11, &Ed2kTagValue::Uint32(0x3C));
    // Tag 3: CT_EMULE_UDPPORTS (0xF9) = (kadPort << 16) | udpPort
    let udp_ports: u32 = ((options.kad_port as u32) << 16) | (options.udp_port as u32);
    write_ed2k_tag(&mut buf, 0xF9, &Ed2kTagValue::Uint32(udp_ports));
    // Buddy tags, if any, sit here — between CT_EMULE_UDPPORTS and
    // CT_EMULE_MISCOPTIONS1 — because that is where eMule writes them
    // (`BaseClient.cpp:955-961`). They used to go last, after
    // CT_EMULE_VERSION. eMule's reader is a `switch` in a loop so ordering
    // means nothing to vanilla, but every other tag in this packet is in
    // eMule's exact order for the anti-leech reason the CT_EMULE_VERSION
    // comment below sets out, and these two only appear when we are
    // firewalled with a KAD buddy — the moment we can least afford a peer to
    // find our handshake unusual.
    if let Some(ref bi) = buddy {
        write_ed2k_tag(&mut buf, 0xFC, &Ed2kTagValue::Uint32(bi.buddy_ip));
        write_ed2k_tag(&mut buf, 0xFD, &Ed2kTagValue::Uint32(bi.buddy_port as u32));
    }
    // Tag 4: CT_EMULE_MISCOPTIONS1 (0xFA)
    write_ed2k_tag(&mut buf, 0xFA, &Ed2kTagValue::Uint32(build_misc_options1()));
    // Tag 5: CT_EMULE_MISCOPTIONS2 (0xFE)
    write_ed2k_tag(
        &mut buf,
        0xFE,
        &Ed2kTagValue::Uint32(build_misc_options2(options)),
    );
    // Tag 6: CT_EMULE_VERSION (0xFB).
    // Layout from BaseClient.cpp: (compat << 24) | (major << 17) | (minor << 10) | (update << 7).
    // Match eMule exactly — `BaseClient.cpp` SendHelloTypePacket explicitly
    // comments out `(uCompatibleClientID << 24)` and ALWAYS leaves the
    // high byte zero in Hello. Anti-leecher mods specifically check this
    // byte: any non-zero value is treated as a third-party / spoofing
    // client and triggers a silent queue-ban (the peer accepts the
    // connection, answers OP_REQFILENAMEANSWER, then closes the socket
    // before sending OP_FILESTATUS). We claim eMule 0.50a, the last official
    // build and the one whose Kad v9 and capability set this Hello matches,
    // so anti-leecher version-range heuristics accept us. The update field is
    // the letter's offset from 'a' (`Emule.cpp:316`), so it is 0; 1 read as a
    // "0.50b" that never shipped. Ember-specific identity is exchanged later
    // via `OP_EMBER_HELLO`, which vanilla peers ignore.
    let emule_version: u32 = 50u32 << 10;
    write_ed2k_tag(&mut buf, 0xFB, &Ed2kTagValue::Uint32(emule_version));

    buf.write_u32::<LittleEndian>(options.server_ip).unwrap();
    buf.write_u16::<LittleEndian>(options.server_port).unwrap();

    buf
}

/// Write an ed2k bare string: `u16` byte length then UTF-8 bytes.
///
/// eMule's `CSafeMemFile::WriteString` with `utf8strRaw` — the same shape the
/// tag encoder uses for its value, but with no tag header around it. Used by
/// the directory browse, where the payload is a string on its own.
///
/// Truncated at `u16::MAX` on a character boundary rather than by byte count,
/// so a clipped name is still valid UTF-8 for the receiver.
pub(super) fn write_ed2k_string(buf: &mut Vec<u8>, value: &str) {
    let mut bytes = value.as_bytes();
    if bytes.len() > u16::MAX as usize {
        let mut end = u16::MAX as usize;
        while end > 0 && !value.is_char_boundary(end) {
            end -= 1;
        }
        bytes = &value.as_bytes()[..end];
    }
    buf.write_u16::<LittleEndian>(bytes.len() as u16).unwrap();
    buf.write_all(bytes).unwrap();
}

/// Read an ed2k bare string written by [`write_ed2k_string`].
///
/// Returns `None` when the payload is truncated or the bytes are not UTF-8,
/// rather than lossily converting: the value names a directory we are about to
/// match against, and a mangled name should miss rather than match something
/// adjacent.
pub(super) fn read_ed2k_string(payload: &[u8]) -> Option<String> {
    if payload.len() < 2 {
        return None;
    }
    let len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let bytes = payload.get(2..2 + len)?;
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

/// Write a single ed2k tag in old format (type, name_len=1, name_id, value).
///
/// `pub(super)` so sibling modules (e.g. `upload`'s `OP_ASKSHAREDFILESANSWER`
/// builder) can reuse the same tested tag encoder instead of duplicating it.
pub(super) fn write_ed2k_tag(buf: &mut Vec<u8>, name_id: u8, value: &Ed2kTagValue) {
    match value {
        Ed2kTagValue::String(s) => {
            buf.write_u8(0x02).unwrap();
            buf.write_u16::<LittleEndian>(1).unwrap();
            buf.write_u8(name_id).unwrap();
            let bytes = s.as_bytes();
            let clamped = &bytes[..bytes.len().min(u16::MAX as usize)];
            buf.write_u16::<LittleEndian>(clamped.len() as u16).unwrap();
            buf.write_all(clamped).unwrap();
        }
        Ed2kTagValue::Uint32(v) => {
            buf.write_u8(0x03).unwrap();
            buf.write_u16::<LittleEndian>(1).unwrap();
            buf.write_u8(name_id).unwrap();
            buf.write_u32::<LittleEndian>(*v).unwrap();
        }
    }
}

/// Whether we, having dialed, should send `OP_EMULEINFO` after reading the
/// peer's HelloAnswer.
///
/// eMule never does as the dialer. Only its listener sends MuleInfo, and only
/// to an eMule-hash peer whose Hello lacked `CT_EMULE_VERSION`
/// (`ListenSocket.cpp:272-273`); a Hello with that tag already carries every
/// capability. We ask that same legacy kind of peer, and Ember 1.6.x: its
/// listener waits for our MuleInfo on an obfuscated connection and discards
/// every packet it reads before one arrives, file request included.
pub fn dialer_needs_mule_info(peer_user_hash: &[u8; 16], hello_caps: &PeerCapabilities) -> bool {
    let emule_hash = peer_user_hash[5] == 14 && peer_user_hash[14] == 111;
    emule_hash && (hello_caps.emule_version_byte != 0x99 || is_ember_1_6_hello(hello_caps))
}

/// Ember before 1.7 claimed eMule "0.50b" in `CT_EMULE_VERSION` (update 1),
/// a build eMule never shipped; 1.7 claims 0.50a like the real client.
fn is_ember_1_6_hello(caps: &PeerCapabilities) -> bool {
    caps.compatible_client == 0
        && caps.version_major == 0
        && caps.emule_version_min == 50
        && caps.version_update == 1
}

/// Build an EmuleInfo packet payload matching eMule `BaseClient.cpp`
/// `SendMuleInfoPacket` byte-for-byte: version(1) + EMULE_PROTOCOL(1) +
/// tag_count(4) + 7 ET_ tags. **No** `ET_COMPATIBLECLIENT`, **no**
/// `ET_MOD_VERSION`, **no** Ember-specific tags — vanilla eMule emits none
/// of these and any extras tip off anti-leecher mods that we're a
/// third-party client and lead to queue bans.
///
/// The `ember_hash` and `ed25519_pubkey` parameters are accepted for
/// API stability but are intentionally ignored here — Ember identity is
/// exchanged in a separate `OP_EMBER_HELLO` opcode that vanilla peers
/// silently ignore. Callers that need Ember peer identification should
/// also send `build_ember_hello(...)` after their EmuleInfoAnswer. The
/// obfuscation flag is ignored for the same byte-for-byte reason: the Hello's
/// `CT_EMULE_MISCOPTIONS2` already states it.
pub fn build_emule_info(
    udp_port: u16,
    _obfuscation_enabled: bool,
    _ember_hash: Option<&[u8; 16]>,
    _ed25519_pubkey: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);

    // eMule's `m_byEmuleVersion` sentinel meaning "my real version is in the
    // Hello's CT_EMULE_VERSION tag, not here" — which is exactly true for us.
    //
    // `SendMuleInfoPacket` writes `m_uCurVersionShort` in this slot, but a
    // modern eMule only ever sends MuleInfo to a peer whose Hello was *not* a
    // mule hello (`ListenSocket.cpp`: `if (GetHashType() == SO_EMULE &&
    // !bIsMuleHello)`), so between two modern clients this packet never
    // appears and the receiver keeps the `0x99` its Hello handler stored
    // (`BaseClient.cpp`: `m_byEmuleVersion = 0x99` on CT_EMULE_VERSION).
    // Because we do send MuleInfo on some paths, writing a real version byte
    // here *overwrites* that 0x99 via `ProcessMuleInfoPacket` and leaves the
    // peer holding "claims eMule, version > 0.30.0, mule version set but not
    // 0x99" — the exact signature anti-leecher mods punish as a spoofed eMule
    // (eMuleAI `Shield.cpp` PR_FAKEMULEVERSION; reported upstream as
    // eMuleAI issue #154). Sending the sentinel keeps this field agreeing
    // with the Hello instead of contradicting it, and is safe on every
    // consumer: the `< 0x25` legacy downgrades don't apply, `>= 0x28` sets
    // shared-directories exactly as the Hello path does, the version-string
    // builder takes the `!= 0x99` branch and reports our Hello version, and
    // `IsEmuleClient()` (`!= 0`) stays true.
    buf.write_u8(0x99).unwrap();
    // EMULE_PROTOCOL marker
    buf.write_u8(0x01).unwrap();

    // eMule sends 7 tags exactly. See BaseClient.cpp:705-726.
    let tag_count: u32 = 7;
    buf.write_u32::<LittleEndian>(tag_count).unwrap();

    // Every tag is a u32, which is what "byte-for-byte" above requires.
    // eMule builds all seven as `CTag(uint8, uint64, bInt64 = false)`, which
    // sets `TAGTYPE_UINT32` (`Packets.cpp:331-339`), and `WriteTagToFile`
    // writes that type and a full 4-byte value with no narrowing
    // (`Packets.cpp:667-681`) — the width-shrinking lives only in
    // `WriteNewEd2kTag`, which this packet never uses. Writing `Uint8`/`Uint16`
    // here made the payload 42 bytes where eMule's is 62. eMule's reader
    // widens both back (`Packets.cpp:471-478`) so it never broke interop, but
    // the packet was not the byte-identical eMule handshake the comment above
    // claims, and being byte-identical is the entire anti-leech argument.
    //
    // ET_COMPRESSION (0x20) = 1
    write_ed2k_tag(&mut buf, 0x20, &Ed2kTagValue::Uint32(1));
    // ET_UDPVER (0x22) = 4 (must match MISCOPTIONS1 UDP ver to avoid downgrade)
    write_ed2k_tag(&mut buf, 0x22, &Ed2kTagValue::Uint32(4));
    // ET_UDPPORT (0x21) = udp_port
    write_ed2k_tag(&mut buf, 0x21, &Ed2kTagValue::Uint32(udp_port as u32));
    // ET_SOURCEEXCHANGE (0x23) = 3, eMule's literal (`BaseClient.cpp:715`)
    // even though its MISCOPTIONS1 says 4. Source exchange runs on the
    // MISCOPTIONS2 SX2 bit, so the value only has to match what eMule sends.
    write_ed2k_tag(&mut buf, 0x23, &Ed2kTagValue::Uint32(3));
    // ET_COMMENTS (0x24) = 1
    write_ed2k_tag(&mut buf, 0x24, &Ed2kTagValue::Uint32(1));
    // ET_EXTENDEDREQUEST (0x25) = 2
    write_ed2k_tag(&mut buf, 0x25, &Ed2kTagValue::Uint32(2));
    // ET_FEATURES (0x27): the SecureIdent level, as eMule writes it (`:722`).
    //
    // Preview stays clear deliberately rather than by omission, but not for the
    // reason this comment used to give. It said Ember's browse responder was
    // unreachable from stock eMule, which asks with `OP_ASKSHAREDDIRS` (0x5D);
    // that opcode is answered now, so browsability is no longer the blocker and
    // `share_browsing_allowed()` would be the flag to gate on — eMule sets the
    // bit when `CanSeeShares() != vsfaNobody` (`BaseClient.cpp:723`).
    //
    // What is still missing is the protocol itself: there is no
    // `OP_REQUESTPREVIEW` handler anywhere in this crate, so a peer that read
    // the bit and asked would get silence. Claiming a capability and then not
    // answering it is worse than not claiming it, which is the whole argument
    // behind the SecIdent level above. Set this only alongside a responder.
    let features: u32 = secident_level() as u32;
    write_ed2k_tag(&mut buf, 0x27, &Ed2kTagValue::Uint32(features));

    buf
}

/// Build the Ember-private handshake packet sent right after a successful
/// standard EmuleInfo exchange. Vanilla eMule peers silently ignore unknown
/// `OP_EMULEPROT` opcodes (see `ListenSocket.cpp` ProcessExtPacket default
/// branch) so this is invisible to non-Ember clients. Ember peers reply
/// with their own `OP_EMBER_HELLOANSWER` carrying the same fields, which
/// is how we authoritatively detect peer Ember-ness, mod_version, and
/// ember_hash / ember_pubkey now that we no longer leak any of that in
/// the public Hello / EmuleInfo.
///
/// Wire format (little-endian):
/// - version(1) = 0x01
/// - flags(1) = bit 0 set when ed25519_pubkey is present
/// - ember_hash(16)
/// - mod_version_len(u16) + mod_version_utf8(...)
/// - nickname_len(u16) + nickname_utf8(...)
/// - if flags & 0x01: ed25519_pubkey(32)
/// - if flags & 0x02: features(u32), the [`EMBER_FEATURES`] this build answers
///
/// The feature word is additive: [`parse_ember_hello`] has never required the
/// payload to end after the pubkey, so builds before 1.8.0 read every field
/// they know and ignore it.
///
/// `nickname` is the name the Hello carried, site tag and all; an Ember peer
/// is given it without the tag, which is only for eMule users.
pub fn build_ember_hello(
    ember_hash: &[u8; 16],
    nickname: &str,
    ed25519_pubkey: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mod_version = format!("Ember {}", env!("CARGO_PKG_VERSION"));
    let mod_bytes = mod_version.as_bytes();
    let nick_bytes = crate::types::without_nickname_site_tag(nickname).as_bytes();
    let mut buf = Vec::with_capacity(2 + 16 + 2 + mod_bytes.len() + 2 + nick_bytes.len() + 32 + 4);

    buf.write_u8(0x01).unwrap(); // version
    let pubkey_flag = if ed25519_pubkey.is_some() { 0x01 } else { 0x00 };
    buf.write_u8(pubkey_flag | EMBER_HELLO_FLAG_FEATURES).unwrap();
    buf.write_all(ember_hash).unwrap();
    buf.write_u16::<LittleEndian>(mod_bytes.len().min(u16::MAX as usize) as u16)
        .unwrap();
    buf.write_all(&mod_bytes[..mod_bytes.len().min(u16::MAX as usize)])
        .unwrap();
    buf.write_u16::<LittleEndian>(nick_bytes.len().min(u16::MAX as usize) as u16)
        .unwrap();
    buf.write_all(&nick_bytes[..nick_bytes.len().min(u16::MAX as usize)])
        .unwrap();
    if let Some(pk) = ed25519_pubkey {
        buf.write_all(pk).unwrap();
    }
    buf.write_u32::<LittleEndian>(EMBER_FEATURES).unwrap();
    buf
}

/// `OP_EMBER_HELLO` flag: a `u32` of feature bits follows the optional pubkey.
const EMBER_HELLO_FLAG_FEATURES: u8 = 0x02;

/// Feature bit: answers an `EBR2` browse request, filtered before the caps.
pub const EMBER_FEATURE_FILTERED_BROWSE: u32 = 1 << 0;
/// Feature bit: adopts a slot grant that arrives over a secure friend dial
/// into the download queued for it, as a plain push-grant is. A friend waiting
/// for a friends-only file can only be granted its slot that way.
pub const EMBER_FEATURE_SECURE_PUSH_GRANT: u32 = 1 << 1;
/// Feature bit: reads a browse answer's details section (`EBD1`, after the
/// Ember digests), so one may be sent to it. Older parsers want the digests
/// to end the answer and would drop them.
pub const EMBER_FEATURE_BROWSE_DETAILS: u32 = 1 << 2;
/// Feature bit: reads friend chat's structured form, so it may be sent
/// [`EMBER_EXT_CHAT_META`], [`EMBER_EXT_CHAT_EDIT`],
/// [`EMBER_EXT_CHAT_REACT`], a read receipt that names a message by its id,
/// and a mailbox reply.
pub const EMBER_FEATURE_CHAT_V2: u32 = 1 << 3;

/// The feature bits this build advertises. A bit is set only alongside the
/// code that answers it: a peer that reads one will send what it names.
pub const EMBER_FEATURES: u32 = EMBER_FEATURE_FILTERED_BROWSE
    | EMBER_FEATURE_SECURE_PUSH_GRANT
    | EMBER_FEATURE_BROWSE_DETAILS
    | EMBER_FEATURE_CHAT_V2;

/// Parsed contents of an `OP_EMBER_HELLO` / `OP_EMBER_HELLOANSWER` payload.
#[derive(Debug, Clone, Default)]
pub struct EmberIdentity {
    pub ember_hash: [u8; 16],
    pub mod_version: String,
    pub nickname: String,
    pub ed25519_pubkey: Option<[u8; 32]>,
    /// Feature bits the peer advertised; 0 from a build before 1.8.0.
    pub features: u32,
}

/// Parse the Ember-private handshake packet built by [`build_ember_hello`].
/// Returns `None` for any malformed payload — Ember-ness is just not detected
/// in that case (no error is propagated; the standard handshake always wins).
pub fn parse_ember_hello(payload: &[u8]) -> Option<EmberIdentity> {
    if payload.len() < 2 + 16 + 2 + 2 {
        return None;
    }
    let mut cursor = Cursor::new(payload);
    let _version = cursor.read_u8().ok()?;
    let flags = cursor.read_u8().ok()?;
    let mut ember_hash = [0u8; 16];
    cursor.read_exact(&mut ember_hash).ok()?;
    let mod_len = cursor.read_u16::<LittleEndian>().ok()? as usize;
    if mod_len > 256 {
        return None;
    }
    let p = cursor.position() as usize;
    if p + mod_len > payload.len() {
        return None;
    }
    let mod_version =
        crate::security::sanitize_remote_text(&String::from_utf8_lossy(&payload[p..p + mod_len]), mod_len);
    cursor.set_position((p + mod_len) as u64);
    let nick_len = cursor.read_u16::<LittleEndian>().ok()? as usize;
    if nick_len > 256 {
        return None;
    }
    let p = cursor.position() as usize;
    if p + nick_len > payload.len() {
        return None;
    }
    let nickname = clean_peer_nickname(&String::from_utf8_lossy(&payload[p..p + nick_len]));
    let mut p = p + nick_len;
    let ed25519_pubkey = if (flags & 0x01) != 0 {
        if p + 32 > payload.len() {
            None
        } else {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&payload[p..p + 32]);
            p += 32;
            Some(pk)
        }
    } else {
        None
    };
    // A short or missing word reads as no features rather than refusing the
    // hello: the identity fields above are what the handshake depends on.
    let features = if (flags & EMBER_HELLO_FLAG_FEATURES) != 0 {
        payload
            .get(p..p + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0)
    } else {
        0
    };
    Some(EmberIdentity {
        ember_hash,
        mod_version,
        nickname,
        ed25519_pubkey,
        features,
    })
}

/// How the requester wants the friend to establish the data connection for
/// [`EmberXferRequest`]. The method rides its own wire byte so a peer that
/// predates a method answers [`XFER_STATUS_DECLINED_METHOD`] rather than
/// misreading the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmberXferMethod {
    /// "You dial me." The requester is reachable and the friend is not, so
    /// the friend opens a connection to `tcp_port` and serves the upload
    /// there. The friend-layer analogue of eD2K `OP_CALLBACKREQUESTED`.
    ConnectBack,
    /// "Let's punch, now." Neither side can accept an inbound TCP connection,
    /// so both register with the rendezvous server and QUIC hole-punch. The
    /// requester registers its punch before sending this, and the friend finds
    /// the requester's address in its own punch mailbox — so, unlike
    /// [`Self::ConnectBack`], no address or port travels in the payload and
    /// `tcp_port` is unused.
    ///
    /// This is what makes the punch *coordinated*: the friend session tells
    /// both sides to register inside the rendezvous server's 30 s punch TTL,
    /// instead of relying on two independently-scheduled retry loops happening
    /// to overlap.
    Punch,
}

impl EmberXferMethod {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::ConnectBack => 1,
            Self::Punch => 2,
        }
    }

    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::ConnectBack),
            2 => Some(Self::Punch),
            _ => None,
        }
    }
}

pub const XFER_STATUS_ACCEPTED: u8 = 0;
pub const XFER_STATUS_DECLINED_NOT_SHARED: u8 = 1;
pub const XFER_STATUS_DECLINED_RATE_LIMITED: u8 = 2;
pub const XFER_STATUS_DECLINED_METHOD: u8 = 3;

/// Wire length of an `OP_EMBER_XFER_REQ` payload: version + method +
/// file hash + port + nonce.
const EMBER_XFER_REQ_LEN: usize = 1 + 1 + 16 + 2 + 16;
/// Wire length of an `OP_EMBER_XFER_ACK` payload: version + status + nonce.
const EMBER_XFER_ACK_LEN: usize = 1 + 1 + 16;

/// A friend asking us to connect back so they can download `file_hash` from
/// us. Parsed from [`OP_EMBER_XFER_REQ`] by [`parse_ember_xfer_req`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmberXferRequest {
    pub method: EmberXferMethod,
    pub file_hash: [u8; 16],
    /// The requester's advertised listening port, i.e. where we should dial
    /// for [`EmberXferMethod::ConnectBack`].
    pub tcp_port: u16,
    /// Correlates the [`OP_EMBER_XFER_ACK`] with this request. The requester
    /// generates it randomly per attempt and refuses an ack that doesn't
    /// match the outstanding one, so a duplicate or replayed ack from an
    /// earlier attempt can't be mistaken for a fresh acceptance.
    pub nonce: [u8; 16],
}

/// Build an [`OP_EMBER_XFER_REQ`] payload. Carried inside an established
/// friend session, so this rides the session's Noise encryption and needs no
/// signature of its own — session setup already proved both identities.
pub fn build_ember_xfer_req(req: &EmberXferRequest) -> Vec<u8> {
    let mut buf = Vec::with_capacity(EMBER_XFER_REQ_LEN);
    buf.push(0x01); // payload version
    buf.push(req.method.as_u8());
    buf.extend_from_slice(&req.file_hash);
    buf.extend_from_slice(&req.tcp_port.to_le_bytes());
    buf.extend_from_slice(&req.nonce);
    buf
}

/// Parse an [`OP_EMBER_XFER_REQ`] payload. Returns `None` for a malformed
/// payload, an unknown payload version, or an unrecognised method — the
/// caller answers [`XFER_STATUS_DECLINED_METHOD`] rather than guessing.
pub fn parse_ember_xfer_req(payload: &[u8]) -> Option<EmberXferRequest> {
    if payload.len() < EMBER_XFER_REQ_LEN || payload[0] != 0x01 {
        return None;
    }
    let method = EmberXferMethod::from_u8(payload[1])?;
    let mut file_hash = [0u8; 16];
    file_hash.copy_from_slice(&payload[2..18]);
    let tcp_port = u16::from_le_bytes([payload[18], payload[19]]);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&payload[20..36]);
    Some(EmberXferRequest {
        method,
        file_hash,
        tcp_port,
        nonce,
    })
}

/// Build an [`OP_EMBER_XFER_ACK`] payload echoing the request's nonce.
pub fn build_ember_xfer_ack(status: u8, nonce: &[u8; 16]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(EMBER_XFER_ACK_LEN);
    buf.push(0x01); // payload version
    buf.push(status);
    buf.extend_from_slice(nonce);
    buf
}

/// Parse an [`OP_EMBER_XFER_ACK`] payload into `(status, nonce)`.
pub fn parse_ember_xfer_ack(payload: &[u8]) -> Option<(u8, [u8; 16])> {
    if payload.len() < EMBER_XFER_ACK_LEN || payload[0] != 0x01 {
        return None;
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&payload[2..18]);
    Some((payload[1], nonce))
}

/// Longest file name we will carry in a file offer. The name is only a hint
/// for the recipient's prompt — the hash is what identifies the content — so a
/// generous but bounded cap keeps a hostile friend from bloating the session.
pub const EMBER_OFFER_MAX_NAME_LEN: usize = 512;
/// Minimum wire length of an `OP_EMBER_FILE_OFFER` payload: version + file
/// hash + size + name length. The name itself follows.
const EMBER_FILE_OFFER_MIN_LEN: usize = 1 + 16 + 8 + 2;
/// Wire length of an `OP_EMBER_FILE_OFFER_ACK` payload: version + status +
/// file hash.
const EMBER_FILE_OFFER_ACK_LEN: usize = 1 + 1 + 16;

/// The offer reached us and was shown to the user. It does **not** mean the
/// user wants the file — acceptance of the content is expressed by starting a
/// download, not by this ack.
pub const OFFER_STATUS_ACCEPTED: u8 = 0;
/// The offer was refused outright, e.g. the recipient turned friend messaging
/// off. Reserved values above this are ignored by current parsers.
pub const OFFER_STATUS_DECLINED: u8 = 1;
/// The recipient is rate-limiting offers and never showed this one to anyone.
///
/// Distinct from [`OFFER_STATUS_DECLINED`] because the sender reports the two
/// differently: a decline is a decision, whereas this only means "too fast",
/// and telling the user their friend refused would be wrong.
pub const OFFER_STATUS_THROTTLED: u8 = 2;

/// A friend telling us about a file they are willing to send.
///
/// Purely an invitation: nothing is transferred until the recipient accepts
/// and starts an ordinary download keyed on `file_hash`, with the sender
/// already known as a source. That keeps the push flow on the same transfer
/// machinery (and the same escalation paths) as a pull.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmberFileOffer {
    pub file_hash: [u8; 16],
    pub file_size: u64,
    /// Display name for the prompt. Untrusted: sanitise before showing.
    pub file_name: String,
    /// BLAKE3 content digest when the sender already knows it. Rides a
    /// 32-byte trailer after the v1 name so pre-1.5.5 parsers (which stop at
    /// the declared name length) ignore it.
    pub ember_file_hash: Option<[u8; 32]>,
    /// The sender restricts this file to friends, so the recipient must not
    /// advertise or serve its copy on the open network. Carried in a flags
    /// byte after the digest slot; absent means unrestricted.
    pub friends_only: bool,
}

/// [`EmberFileOffer`] flags bit: the offered file is friends-only.
const EMBER_OFFER_FLAG_FRIENDS_ONLY: u8 = 0x01;

/// Build an [`OP_EMBER_FILE_OFFER`] payload. Rides the friend session's Noise
/// encryption, so like the XFER messages it carries no signature of its own.
pub fn build_ember_file_offer(offer: &EmberFileOffer) -> Vec<u8> {
    let name = offer.file_name.as_bytes();
    let name = if name.len() > EMBER_OFFER_MAX_NAME_LEN {
        // Truncate on a char boundary so the peer never receives a split
        // multi-byte sequence.
        let mut end = EMBER_OFFER_MAX_NAME_LEN;
        while end > 0 && !offer.file_name.is_char_boundary(end) {
            end -= 1;
        }
        &offer.file_name.as_bytes()[..end]
    } else {
        name
    };
    let mut buf = Vec::with_capacity(EMBER_FILE_OFFER_MIN_LEN + name.len());
    buf.push(0x01); // payload version
    buf.extend_from_slice(&offer.file_hash);
    buf.extend_from_slice(&offer.file_size.to_le_bytes());
    buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
    buf.extend_from_slice(name);
    if offer.friends_only {
        // The flags byte sits after a fixed digest slot; zeros read as
        // "no digest" to every parser that knows the slot.
        buf.extend_from_slice(&offer.ember_file_hash.unwrap_or([0u8; 32]));
        buf.push(EMBER_OFFER_FLAG_FRIENDS_ONLY);
    } else if let Some(digest) = offer.ember_file_hash {
        buf.extend_from_slice(&digest);
    }
    buf
}

/// Parse an [`OP_EMBER_FILE_OFFER`] payload. Returns `None` for a malformed
/// payload, an unknown version, a declared name length that overruns the
/// buffer, or a name that is not valid UTF-8.
pub fn parse_ember_file_offer(payload: &[u8]) -> Option<EmberFileOffer> {
    if payload.len() < EMBER_FILE_OFFER_MIN_LEN || payload[0] != 0x01 {
        return None;
    }
    let mut file_hash = [0u8; 16];
    file_hash.copy_from_slice(&payload[1..17]);
    let mut size_bytes = [0u8; 8];
    size_bytes.copy_from_slice(&payload[17..25]);
    let file_size = u64::from_le_bytes(size_bytes);
    let name_len = u16::from_le_bytes([payload[25], payload[26]]) as usize;
    if name_len > EMBER_OFFER_MAX_NAME_LEN {
        return None;
    }
    let start = EMBER_FILE_OFFER_MIN_LEN;
    let end = start.checked_add(name_len)?;
    if payload.len() < end {
        return None;
    }
    let file_name = std::str::from_utf8(&payload[start..end]).ok()?.to_string();
    let ember_file_hash = if payload.len() >= end + 32 {
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&payload[end..end + 32]);
        digest.iter().any(|&b| b != 0).then_some(digest)
    } else {
        None
    };
    let friends_only = payload
        .get(end + 32)
        .is_some_and(|flags| flags & EMBER_OFFER_FLAG_FRIENDS_ONLY != 0);
    Some(EmberFileOffer {
        file_hash,
        file_size,
        file_name,
        ember_file_hash,
        friends_only,
    })
}

/// Build an [`OP_EMBER_FILE_OFFER_ACK`] payload echoing the offered hash, so
/// a reply is unambiguous when several offers are outstanding.
pub fn build_ember_file_offer_ack(status: u8, file_hash: &[u8; 16]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(EMBER_FILE_OFFER_ACK_LEN);
    buf.push(0x01); // payload version
    buf.push(status);
    buf.extend_from_slice(file_hash);
    buf
}

/// Parse an [`OP_EMBER_FILE_OFFER_ACK`] payload into `(status, file_hash)`.
pub fn parse_ember_file_offer_ack(payload: &[u8]) -> Option<(u8, [u8; 16])> {
    if payload.len() < EMBER_FILE_OFFER_ACK_LEN || payload[0] != 0x01 {
        return None;
    }
    let mut file_hash = [0u8; 16];
    file_hash.copy_from_slice(&payload[2..18]);
    Some((payload[1], file_hash))
}

/// CT_MODVERSION / ET_MOD_VERSION (`0x55`) — used by the anti-leech haystack.
/// eMule's `CTag::WriteNewEd2kTag` emits strings of length 1–16 as compact
/// `TAGTYPE_STRn` rather than a length-prefixed `TAGTYPE_STRING`, so both
/// Hello and EmuleInfo parsers must harvest this name id from either form.
const MAX_MOD_VERSION_LEN: usize = 8192;

fn harvest_mod_version_tag(caps: &mut PeerCapabilities, name_id: u8, bytes: &[u8]) {
    if name_id != 0x55 {
        return;
    }
    let capped = bytes.len().min(MAX_MOD_VERSION_LEN);
    // Shown as the client's name and version. Cleaned, it also cannot slip past
    // an anti-leech pattern with an invisible character in the mod's name.
    caps.mod_version =
        crate::security::sanitize_remote_text(&String::from_utf8_lossy(&bytes[..capped]), capped);
}

/// A nickname a peer announced, as it is stored and shown: without control,
/// invisible or direction-changing characters, and no longer than
/// [`crate::security::sanitize_display_name`] allows. Empty when nothing is
/// left, unlike there: empty is how every reader knows the peer gave no name,
/// and shows its address or keeps the name it had.
///
/// Another Ember's site tag comes off too: it is for eMule users, and an Ember
/// user knows the client already.
fn clean_peer_nickname(raw: &str) -> String {
    const MAX_NICKNAME_CHARS: usize = 128;
    let clean = crate::security::sanitize_remote_text(raw, raw.len());
    crate::security::sanitize_remote_text(
        crate::types::without_nickname_site_tag(&clean),
        MAX_NICKNAME_CHARS,
    )
}

/// Parse an EmuleInfo or EmuleInfoAnswer payload into peer capabilities.
/// Format: version(1) + protocol(1) + tag_count(u32) + tags.
/// Also handles legacy format without protocol byte (version(1) + tag_count(u32) + tags).
pub fn parse_emule_info(payload: &[u8]) -> PeerCapabilities {
    let mut caps = PeerCapabilities::default();
    if payload.len() < 6 {
        return caps;
    }
    // Receiving this packet at all is the other half of eMule's
    // `m_bEmuleProtocol` (`BaseClient.cpp:884`, the tail of
    // `ProcessMuleInfoPacket`) — a client that sends an EmuleInfo speaks the
    // extended protocol whatever its tags turn out to say.
    caps.ext_protocol = true;
    let mut cursor = Cursor::new(payload);
    caps.emule_version_byte = cursor.read_u8().unwrap_or(0);
    let protocol_or_tag_count_byte = cursor.read_u8().unwrap_or(0);

    let tag_count = if protocol_or_tag_count_byte == 0x01 {
        // New format with EMULE_PROTOCOL byte
        cursor.read_u32::<LittleEndian>().unwrap_or(0)
    } else {
        // Legacy format without protocol byte -- rewind and read u32
        cursor.set_position(1);
        cursor.read_u32::<LittleEndian>().unwrap_or(0)
    };

    for _ in 0..tag_count.min(20) {
        let pos = cursor.position() as usize;
        if pos >= payload.len() {
            break;
        }

        // Both tag encodings, because eMule reads both here. `CTag::CTag`
        // (`Packets.cpp:437-443`) takes the high bit as "the name is one byte,
        // inline" and otherwise reads a u16 length — and it is the *same*
        // reader for Hello and EmuleInfo, so a peer may use either form in
        // either packet.
        //
        // This used to read the length unconditionally, which desynchronised on
        // the first compact tag: the type byte was consumed, the next two bytes
        // were read as a name length, and the `MAX_TAG_NAME_LEN` guard then
        // broke the loop with default capabilities — compression 0, source
        // exchange 0, extended requests 0, UDP port 0. That silently downgrades
        // the whole session to the least capable request path rather than
        // failing visibly. Vanilla eMule writes the old form here so it never
        // tripped; mods and other stacks that use `WriteNewEd2kTag` did.
        let tag_type_raw = cursor.read_u8().unwrap_or(0);
        let (tag_type, name_id) = if tag_type_raw & 0x80 != 0 {
            let nid = match cursor.read_u8() {
                Ok(n) => n,
                Err(_) => break,
            };
            (tag_type_raw & 0x7F, nid)
        } else {
            let name_len = match cursor.read_u16::<LittleEndian>() {
                Ok(n) => n as usize,
                Err(_) => break,
            };
            if pos + 3 + name_len > payload.len() {
                break;
            }
            // Tag names in eMule are single-byte identifiers; cap defensively
            // to avoid amplifying a malicious payload into megabytes of
            // allocations.
            const MAX_TAG_NAME_LEN: usize = 256;
            if name_len > MAX_TAG_NAME_LEN {
                break;
            }
            let mut name_buf = vec![0u8; name_len];
            if cursor.read_exact(&mut name_buf).is_err() {
                break;
            }
            (tag_type_raw, if name_len == 1 { name_buf[0] } else { 0 })
        };

        let int_val = match tag_type {
            0x03 => cursor.read_u32::<LittleEndian>().unwrap_or(0),
            0x08 => cursor.read_u16::<LittleEndian>().unwrap_or(0) as u32,
            0x09 => cursor.read_u8().unwrap_or(0) as u32,
            0x0B => {
                cursor.read_u64::<LittleEndian>().unwrap_or(0);
                continue;
            } // UINT64 — skip
            0x02 => {
                // String tag. We used to harvest `ET_MOD_VERSION (0x55)` here
                // and treat any value starting with "Ember" as authoritative
                // proof that the peer was Ember — but vanilla eMule's
                // `SendMuleInfoPacket` doesn't even *include* `ET_MOD_VERSION`,
                // and our own `build_emule_info` no longer does either. Ember
                // peer identification migrated to `OP_EMBER_HELLO` (0xF8)
                // which vanilla peers silently ignore. We still skip past
                // any string tag a third-party client might send so the
                // tag-loop stays in sync.
                let slen = cursor.read_u16::<LittleEndian>().unwrap_or(0) as usize;
                let p = cursor.position() as usize;
                if p + slen > payload.len() {
                    break;
                }
                harvest_mod_version_tag(&mut caps, name_id, &payload[p..p + slen]);
                cursor.set_position((p + slen) as u64);
                continue;
            }
            0x01 => {
                // HASH — 16 bytes; eMule never emits hash-typed tags
                // here so we just advance the cursor. The old `ET_EMBER_HASH
                // (0x56)` harvest is gone — `ember_hash` is now learned via
                // `OP_EMBER_HELLO` exclusively.
                let p = cursor.position() as usize;
                if p + 16 > payload.len() {
                    break;
                }
                cursor.set_position((p + 16) as u64);
                continue;
            }
            0x04 => {
                cursor.read_u32::<LittleEndian>().unwrap_or(0);
                continue;
            } // FLOAT32
            0x05 => {
                cursor.read_u8().unwrap_or(0);
                continue;
            } // BOOL
            0x06 => {
                // BOOLARRAY
                let count = cursor.read_u16::<LittleEndian>().unwrap_or(0) as usize;
                let byte_count = (count + 7) / 8;
                let p = cursor.position() as usize;
                if p + byte_count > payload.len() {
                    break;
                }
                cursor.set_position((p + byte_count) as u64);
                continue;
            }
            0x07 => {
                // BLOB (BSob with u32 length prefix). Same migration as
                // the hash and string tag arms: vanilla eMule never emits
                // a blob in EmuleInfo, and the old `ET_EMBER_PUBKEY (0x57)`
                // harvest moved to `OP_EMBER_HELLO`. Just skip the bytes
                // so a third-party client that does send a blob doesn't
                // desync our tag loop.
                let blen = cursor.read_u32::<LittleEndian>().unwrap_or(0) as usize;
                let p = cursor.position() as usize;
                if blen > payload.len() || p > payload.len() - blen {
                    break;
                }
                cursor.set_position((p + blen) as u64);
                continue;
            }
            0x0A => {
                // BSOB
                let blen = cursor.read_u8().unwrap_or(0) as usize;
                let p = cursor.position() as usize;
                if p + blen > payload.len() {
                    break;
                }
                cursor.set_position((p + blen) as u64);
                continue;
            }
            t if (0x11..=0x26).contains(&t) => {
                // STR1..STR22 (STR17-22 are legacy eMule 0.42f compat)
                let slen = (t - 0x11 + 1) as usize;
                let p = cursor.position() as usize;
                if p + slen > payload.len() {
                    break;
                }
                harvest_mod_version_tag(&mut caps, name_id, &payload[p..p + slen]);
                cursor.set_position((p + slen) as u64);
                continue;
            }
            _ => {
                tracing::debug!("parse_emule_info: unknown tag type 0x{tag_type:02X} at offset {pos}, stopping parse");
                break;
            }
        };

        match name_id {
            0x20 => caps.compression_ver = int_val as u8, // ET_COMPRESSION
            0x21 => caps.udp_port = int_val as u16,       // ET_UDPPORT
            0x22 => caps.udp_ver = int_val as u8,         // ET_UDPVER
            0x23 => caps.source_exchange_ver = int_val as u8, // ET_SOURCEEXCHANGE
            0x24 => caps.comments_ver = int_val as u8,    // ET_COMMENTS
            0x25 => caps.extended_requests_ver = int_val as u8, // ET_EXTENDEDREQUEST
            0x26 => caps.compatible_client = int_val as u8, // ET_COMPATIBLECLIENT
            0x27 => {
                // ET_FEATURES
                caps.secure_ident_level = (int_val & 0x03) as u8;
                caps.supports_secure_ident = caps.secure_ident_level != 0;
                // Bit 7, not bit 2. eMule's own layout comment is explicit —
                // "Bit 7: Preview / Bit 6-0: secure identification" — and it
                // reads `(temptag.GetInt() >> 7) & 1` (`BaseClient.cpp:847-853`)
                // against a writer that sets `dwTagValue |= 0x80` (`:723-724`).
                // Reading bit 2 meant a vanilla eMule advertising preview was
                // always recorded as not supporting it.
                caps.supports_preview = (int_val & (1 << ET_FEATURES_PREVIEW)) != 0;
                // No crypt-layer bits here: eMule carries those only in the
                // Hello's CT_EMULE_MISCOPTIONS2, and bits 2-6 of this tag are
                // unassigned, so a mod setting them must not change ours.
            }
            _ => {}
        }
    }
    caps
}

/// Parse capabilities from an OP_HELLOANSWER payload using the classic eMule
/// hello tag layout from BaseClient.cpp.
pub fn parse_hello_answer(payload: &[u8]) -> io::Result<([u8; 16], PeerCapabilities)> {
    if payload.len() < 16 + 4 + 2 + 4 + 4 + 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "helloanswer too short",
        ));
    }
    let mut cursor = Cursor::new(payload);
    let mut user_hash = [0u8; 16];
    cursor.read_exact(&mut user_hash)?;
    let client_id = cursor.read_u32::<LittleEndian>()?;
    let hello_tcp_port = cursor.read_u16::<LittleEndian>()?;
    let tag_count = cursor.read_u32::<LittleEndian>()?;

    let mut caps = PeerCapabilities {
        client_id,
        tcp_port: hello_tcp_port,
        ..PeerCapabilities::default()
    };
    let safe_count = tag_count.min(256);
    if tag_count > 256 {
        tracing::debug!("Hello answer has excessive tags: {tag_count}, capping at 256");
    }
    for _ in 0..safe_count {
        let tag_type_raw = cursor.read_u8().unwrap_or(0);
        // Support new-format tags (0x80 bit = 1-byte name)
        let (tag_type, name_id) = if tag_type_raw & 0x80 != 0 {
            let real_type = tag_type_raw & 0x7F;
            let nid = cursor.read_u8().unwrap_or(0);
            (real_type, nid)
        } else {
            let name_len = cursor.read_u16::<LittleEndian>().unwrap_or(0) as usize;
            // Hard cap the tag-name length before allocating. A hostile peer
            // can otherwise force ~64 KiB allocation per tag × up to 256 tags
            // per hello (tens of MiB transient) just to amplify DoS.
            const MAX_TAG_NAME_LEN: usize = 256;
            if name_len > MAX_TAG_NAME_LEN {
                break;
            }
            // Also verify the name bytes fit in the remaining payload; only
            // allocate after both checks pass.
            let pos = cursor.position() as usize;
            if name_len > payload.len().saturating_sub(pos) {
                break;
            }
            let nid = if name_len == 1 {
                cursor.read_u8().unwrap_or(0)
            } else {
                let mut name = vec![0u8; name_len];
                if cursor.read_exact(&mut name).is_err() {
                    break;
                }
                0
            };
            (tag_type_raw, nid)
        };

        let int_val = match tag_type {
            0x03 => cursor.read_u32::<LittleEndian>().unwrap_or(0),
            0x08 => cursor.read_u16::<LittleEndian>().unwrap_or(0) as u32,
            0x09 => cursor.read_u8().unwrap_or(0) as u32,
            0x0B => {
                cursor.read_u64::<LittleEndian>().unwrap_or(0);
                continue;
            }
            0x02 => {
                let slen = cursor.read_u16::<LittleEndian>().unwrap_or(0) as usize;
                let pos = cursor.position() as usize;
                if pos + slen > payload.len() {
                    break;
                }
                if name_id == 0x01 {
                    const MAX_HELLO_STRING_LEN: usize = 8192;
                    let capped = slen.min(MAX_HELLO_STRING_LEN);
                    let name = String::from_utf8_lossy(&payload[pos..pos + capped]);
                    caps.peer_name = clean_peer_nickname(&name);
                } else {
                    // CT_MODVERSION / ET_MOD_VERSION. Mods that skip
                    // OP_EMULEINFO still often put VeryCD / easyMule here;
                    // the anti-leech haystack reads this field. Compact
                    // STR1..STR16 (handled below) is the common eMule
                    // encoding for short mod names.
                    harvest_mod_version_tag(&mut caps, name_id, &payload[pos..pos + slen]);
                }
                cursor.set_position((pos + slen) as u64);
                continue;
            }
            0x01 => {
                let p = cursor.position() as usize;
                if p + 16 > payload.len() {
                    break;
                }
                cursor.set_position((p + 16) as u64);
                continue;
            }
            0x04 => {
                cursor.read_u32::<LittleEndian>().unwrap_or(0);
                continue;
            }
            0x05 => {
                cursor.read_u8().unwrap_or(0);
                continue;
            }
            0x06 => {
                let count = cursor.read_u16::<LittleEndian>().unwrap_or(0) as usize;
                let bc = (count + 7) / 8;
                let p = cursor.position() as usize;
                if p + bc > payload.len() {
                    break;
                }
                cursor.set_position((p + bc) as u64);
                continue;
            }
            0x07 => {
                let blen = cursor.read_u32::<LittleEndian>().unwrap_or(0) as usize;
                let p = cursor.position() as usize;
                if blen > payload.len() || p > payload.len() - blen {
                    break;
                }
                cursor.set_position((p + blen) as u64);
                continue;
            }
            0x0A => {
                let blen = cursor.read_u8().unwrap_or(0) as usize;
                let p = cursor.position() as usize;
                if p + blen > payload.len() {
                    break;
                }
                cursor.set_position((p + blen) as u64);
                continue;
            }
            t if (0x11..=0x26).contains(&t) => {
                let slen = (t - 0x11 + 1) as usize;
                let p = cursor.position() as usize;
                if p + slen > payload.len() {
                    break;
                }
                harvest_mod_version_tag(&mut caps, name_id, &payload[p..p + slen]);
                cursor.set_position((p + slen) as u64);
                continue;
            }
            _ => {
                break;
            }
        };

        match name_id {
            0xF9 => {
                caps.kad_port = (int_val >> 16) as u16;
                caps.udp_port = int_val as u16;
            }
            0xFA => {
                caps.supports_aich = ((int_val >> 29) & 0x07) != 0;
                caps.supports_unicode = ((int_val >> 28) & 0x01) != 0;
                caps.udp_ver = ((int_val >> 24) & 0x0F) as u8;
                caps.compression_ver = ((int_val >> 20) & 0x0F) as u8;
                caps.secure_ident_level = ((int_val >> 16) & 0x0F) as u8;
                caps.supports_secure_ident = caps.secure_ident_level != 0;
                caps.source_exchange_ver = ((int_val >> 12) & 0x0F) as u8;
                caps.extended_requests_ver = ((int_val >> 8) & 0x0F) as u8;
                caps.comments_ver = ((int_val >> 4) & 0x0F) as u8;
                caps.supports_multi_packet = ((int_val >> 1) & 0x01) != 0;
                caps.supports_preview = (int_val & 0x01) != 0;
                caps.view_shared_files = Some((int_val >> MO1_NO_VIEW_SHARED_FILES) & 0x01 == 0);
            }
            0xFE => {
                // `is_ember` (and the old unused `epx_version` field) used
                // to be harvested from bits 20 and 21-23 of MISCOPTIONS2 —
                // a legacy in-band signal. We removed both: vanilla eMule
                // never sets these bits and our `build_misc_options2`
                // doesn't either. Modern Ember peer detection uses
                // `OP_EMBER_HELLO` (see `parse_ember_hello`) which gives
                // us is_ember plus nickname, mod_version, and pubkey.
                caps.supports_file_ident = ((int_val >> 13) & 0x01) != 0;
                caps.supports_direct_udp_callback = ((int_val >> 12) & 0x01) != 0;
                caps.supports_captcha = ((int_val >> 11) & 0x01) != 0;
                caps.supports_source_ex2 = ((int_val >> 10) & 0x01) != 0;
                caps.requires_crypt_layer = ((int_val >> 9) & 0x01) != 0;
                caps.requests_crypt_layer = ((int_val >> 8) & 0x01) != 0;
                caps.supports_crypt_layer = ((int_val >> 7) & 0x01) != 0;
                caps.ext_multi_packet = ((int_val >> 5) & 0x01) != 0;
                caps.supports_large_files = ((int_val >> 4) & 0x01) != 0;
                caps.kad_version = (int_val & 0x0F) as u8;
                caps.requests_crypt_layer &= caps.supports_crypt_layer;
                caps.requires_crypt_layer &= caps.requests_crypt_layer;
            }
            0xFB => {
                // eMule's test for "this is a mule" is the presence of this
                // one tag and nothing else — `bIsMule = (dwEmuleTags & 0x04)`
                // (`BaseClient.cpp:661-664`), where every other eMule tag is
                // explicitly optional.
                caps.ext_protocol = true;
                caps.compatible_client = (int_val >> 24) as u8;
                caps.version_major = ((int_val >> 17) & 0x7F) as u8;
                caps.emule_version_min = ((int_val >> 10) & 0x7F) as u8;
                caps.version_update = ((int_val >> 7) & 0x07) as u8;
                caps.emule_version_byte = 0x99;
            }
            _ => {}
        }
    }

    // eMule appends server_ip(u32) + server_port(u16) after the tag list
    let remaining = payload.len().saturating_sub(cursor.position() as usize);
    if remaining >= 6 {
        let _server_ip = cursor.read_u32::<LittleEndian>().unwrap_or(0);
        let _server_port = cursor.read_u16::<LittleEndian>().unwrap_or(0);
    }

    Ok((user_hash, caps))
}

pub fn parse_hello_packet(payload: &[u8]) -> io::Result<([u8; 16], PeerCapabilities)> {
    if payload.first().copied() == Some(16) {
        parse_hello_answer(&payload[1..])
    } else {
        parse_hello_answer(payload)
    }
}

/// Build an enhanced OP_REASKFILEPING UDP payload (udp_ver > 3).
///
/// Wire format (eMule CUpDownClient::UDPReaskForDownload):
///   file_hash (16) + part_count (u16) + bitmap (ceil(part_count/8)) + complete_sources (u16)
///
/// `completed_parts` may be `None` to send an all-zeros bitmap (= "we need every part").
pub fn build_reask_file_ping(
    file_hash: &[u8; 16],
    file_size: u64,
    complete_source_count: u16,
    completed_parts: Option<&[bool]>,
) -> Option<Vec<u8>> {
    let part_count = ed2k_wire_part_count_u16(file_size)?;
    let bitmap_bytes = bitmap_len_for_part_count(part_count as usize);
    let mut buf = Vec::with_capacity(16 + 2 + bitmap_bytes + 2);
    buf.extend_from_slice(file_hash);
    buf.extend_from_slice(&part_count.to_le_bytes());
    encode_part_bitmap(file_size, completed_parts, &mut buf);
    buf.extend_from_slice(&complete_source_count.to_le_bytes());
    Some(buf)
}

/// The whole `OP_REASKCALLBACKUDP` datagram asking a firewalled uploader's
/// buddy to pass `reask`, a [`build_reask_file_ping`] payload, on to it
/// (`UDPReaskForDownload`, DownloadClient.cpp:1610-1634).
///
/// `buddy_id` is in md4 byte order: eMule sends `GetBuddyID()`, which it
/// filled with `CUInt128::ToByteArray`, unlike the KAD packets that carry the
/// same id.
pub fn build_reask_callback_udp(buddy_id: &[u8; 16], reask: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(2 + 16 + reask.len());
    buf.extend_from_slice(&[OP_EMULEPROT, OP_REASKCALLBACKUDP]);
    buf.extend_from_slice(buddy_id);
    buf.extend_from_slice(reask);
    buf
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaskFilePing {
    pub file_hash: [u8; 16],
    pub completed_parts: Option<Vec<bool>>,
    pub complete_sources: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaskAck {
    pub rank: Option<u16>,
    pub available_parts: Option<Vec<bool>>,
}

fn bitmap_len_for_part_count(part_count: usize) -> usize {
    (part_count + 7) / 8
}

/// Upper bound on a wire-declared part count accepted by the UDP reask parsers.
/// A wire count is u16, so accepting the full protocol range is still bounded
/// (~8 KiB bitmap). This must match standard large-file peers.
const MAX_REASK_PARTS: usize = ED2K_MAX_WIRE_PARTS;

fn decode_part_bitmap(part_count: usize, data: &[u8]) -> io::Result<Vec<bool>> {
    let need = bitmap_len_for_part_count(part_count);
    if data.len() < need {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "part bitmap shorter than declared part count",
        ));
    }
    let mut parts = Vec::with_capacity(part_count);
    for idx in 0..part_count {
        let byte = data[idx / 8];
        parts.push((byte & (1 << (idx % 8))) != 0);
    }
    Ok(parts)
}

/// Write the `ed2k_wire_part_count(file_size)` bitmap. An exact multiple of
/// `PARTSIZE` has a phantom last wire part with no data behind it, and eMule's
/// `WritePartStatus` never sets its bit (`uPart < GetPartCount()`), so only
/// the real parts can be marked here whatever `parts` says.
fn encode_part_bitmap(file_size: u64, parts: Option<&[bool]>, out: &mut Vec<u8>) {
    let bitmap_bytes = bitmap_len_for_part_count(ed2k_wire_part_count(file_size));
    let real_parts = ed2k_part_count_for_size(file_size);
    for byte_idx in 0..bitmap_bytes {
        let mut byte = 0u8;
        if let Some(parts) = parts {
            for bit in 0..8 {
                let idx = byte_idx * 8 + bit;
                if idx < real_parts && parts.get(idx).copied().unwrap_or(false) {
                    byte |= 1 << bit;
                }
            }
        }
        out.push(byte);
    }
}

/// Parse OP_REASKFILEPING UDP payload.
///
/// eMule picks the layout from the sender's UDP version
/// (`UDPReaskForDownload`): v1/v2 send the 16-byte file hash, v3 appends the
/// u16 complete-source count, v4+ put the part status (part count + bitmap)
/// between the two. A v4+ payload is never shorter than 20 bytes, so 18 is
/// always v3 and gets `completed_parts: None` — answered rank-only, as eMule
/// answers a v3 sender.
pub fn parse_reask_file_ping(payload: &[u8]) -> io::Result<ReaskFilePing> {
    if payload.len() < 16 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "OP_REASKFILEPING payload missing file hash",
        ));
    }
    let mut file_hash = [0u8; 16];
    file_hash.copy_from_slice(&payload[..16]);
    if payload.len() == 16 {
        return Ok(ReaskFilePing {
            file_hash,
            completed_parts: None,
            complete_sources: None,
        });
    }
    if payload.len() == 18 {
        return Ok(ReaskFilePing {
            file_hash,
            completed_parts: None,
            complete_sources: Some(u16::from_le_bytes([payload[16], payload[17]])),
        });
    }
    if payload.len() < 20 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "OP_REASKFILEPING payload has truncated part status",
        ));
    }
    let part_count = u16::from_le_bytes([payload[16], payload[17]]) as usize;
    if part_count > MAX_REASK_PARTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "OP_REASKFILEPING declares too many parts",
        ));
    }
    let bitmap_len = bitmap_len_for_part_count(part_count);
    let complete_sources_at = 18 + bitmap_len;
    if payload.len() < complete_sources_at + 2 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "OP_REASKFILEPING payload has truncated part bitmap",
        ));
    }
    let completed_parts = decode_part_bitmap(part_count, &payload[18..complete_sources_at])?;
    let complete_sources = u16::from_le_bytes([
        payload[complete_sources_at],
        payload[complete_sources_at + 1],
    ]);
    Ok(ReaskFilePing {
        file_hash,
        completed_parts: Some(completed_parts),
        complete_sources: Some(complete_sources),
    })
}

/// Build OP_REASKACK payload. Enhanced ACKs (to UDP v4+ senders) mirror
/// OP_FILESTATUS layout (part_count + bitmap) followed by queue rank.
///
/// `available_parts`: `None` writes no part status (UDP v3 and older), an
/// empty slice writes eMule's u16 `0` part count for a complete file
/// (`ClientUDPSocket.cpp`: `IsPartFile() ? WritePartStatus : WriteUInt16(0)`),
/// anything else writes the wire bitmap.
pub fn build_reask_ack(
    file_size: u64,
    rank: Option<u16>,
    available_parts: Option<&[bool]>,
) -> Option<Vec<u8>> {
    let part_count = ed2k_wire_part_count_u16(file_size)?;
    let mut buf = Vec::new();
    match available_parts {
        None => {}
        Some([]) => buf.extend_from_slice(&0u16.to_le_bytes()),
        Some(parts) => {
            buf.extend_from_slice(&part_count.to_le_bytes());
            encode_part_bitmap(file_size, Some(parts), &mut buf);
        }
    }
    if let Some(rank) = rank {
        buf.extend_from_slice(&rank.to_le_bytes());
    }
    Some(buf)
}

/// Parse OP_REASKACK. A 2-byte payload is legacy rank-only. Enhanced ACKs
/// carry part_count + bitmap first, with an optional trailing rank.
pub fn parse_reask_ack(payload: &[u8]) -> io::Result<ReaskAck> {
    if payload.is_empty() {
        return Ok(ReaskAck {
            rank: None,
            available_parts: None,
        });
    }
    if payload.len() == 2 {
        return Ok(ReaskAck {
            rank: Some(u16::from_le_bytes([payload[0], payload[1]])),
            available_parts: None,
        });
    }
    if payload.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "OP_REASKACK payload has truncated part count",
        ));
    }
    let part_count = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    if part_count > MAX_REASK_PARTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "OP_REASKACK declares too many parts",
        ));
    }
    let bitmap_len = bitmap_len_for_part_count(part_count);
    let rank_at = 2 + bitmap_len;
    if payload.len() < rank_at {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "OP_REASKACK payload has truncated part bitmap",
        ));
    }
    let available_parts = decode_part_bitmap(part_count, &payload[2..rank_at])?;
    let rank = if payload.len() >= rank_at + 2 {
        Some(u16::from_le_bytes([payload[rank_at], payload[rank_at + 1]]))
    } else {
        None
    };
    Ok(ReaskAck {
        rank,
        available_parts: Some(available_parts),
    })
}

/// Build a SetReqFileId + RequestFileName packet payload.
pub fn build_file_request(file_hash: &[u8; 16]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16);
    buf.write_all(file_hash).unwrap();
    buf
}

/// Build a RequestParts payload with 32-bit offsets for legacy peers.
/// Used when peer does not advertise SupportsLargeFiles.
///
/// Callers MUST filter out any offsets exceeding `u32::MAX` before calling this.
/// Any offset above `u32::MAX` is treated as a logic error (debug_assert) and
/// clamped to 0 in release builds as a safety net.
pub fn build_request_parts(file_hash: &[u8; 16], offsets: &[(u64, u64)]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16 + 24);
    buf.write_all(file_hash).unwrap();
    for i in 0..3 {
        if i < offsets.len() {
            debug_assert!(
                offsets[i].0 <= u32::MAX as u64,
                "caller must filter >4GiB offsets"
            );
            let v = offsets[i].0.min(u32::MAX as u64) as u32;
            buf.write_u32::<LittleEndian>(v).unwrap();
        } else {
            buf.write_u32::<LittleEndian>(0).unwrap();
        }
    }
    for i in 0..3 {
        if i < offsets.len() {
            debug_assert!(
                offsets[i].1 <= u32::MAX as u64,
                "caller must filter >4GiB offsets"
            );
            let v = offsets[i].1.min(u32::MAX as u64) as u32;
            buf.write_u32::<LittleEndian>(v).unwrap();
        } else {
            buf.write_u32::<LittleEndian>(0).unwrap();
        }
    }
    buf
}

/// Build a RequestParts_I64 payload (3 part requests).
/// Callers pass exclusive end offsets (byte past last data byte).
pub fn build_request_parts_i64(file_hash: &[u8; 16], offsets: &[(u64, u64)]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16 + 48);
    buf.write_all(file_hash).unwrap();

    for i in 0..3 {
        if i < offsets.len() {
            buf.write_u64::<LittleEndian>(offsets[i].0).unwrap();
        } else {
            buf.write_u64::<LittleEndian>(0).unwrap();
        }
    }
    for i in 0..3 {
        if i < offsets.len() {
            buf.write_u64::<LittleEndian>(offsets[i].1).unwrap();
        } else {
            buf.write_u64::<LittleEndian>(0).unwrap();
        }
    }

    buf
}

/// Parse a SendingPart_I64 payload.
pub fn parse_sending_part_i64(payload: &[u8]) -> io::Result<([u8; 16], u64, u64, &[u8])> {
    if payload.len() < 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sending part too short",
        ));
    }
    let mut cursor = Cursor::new(payload);
    let mut hash = [0u8; 16];
    cursor.read_exact(&mut hash)?;
    let start = cursor.read_u64::<LittleEndian>()?;
    let end = cursor.read_u64::<LittleEndian>()?;
    let expected_len_u64 = end
        .checked_sub(start)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "part end before start"))?;
    let expected_len = usize::try_from(expected_len_u64).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("sending part length too large: {expected_len_u64}"),
        )
    })?;
    let data_start = cursor.position() as usize;
    let data_len = payload.len() - data_start;
    if data_len != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("sending part length mismatch: expected {expected_len}, got {data_len}"),
        ));
    }
    Ok((hash, start, end, &payload[data_start..]))
}

/// Parse a CompressedPart_I64 payload (64-bit start offset).
/// Returns (hash, start_offset, total_packed_size, compressed_chunk).
/// `total_packed_size` is the total compressed byte count for this block
/// (eMule may split compressed data across multiple packets of up to 10240 bytes each).
pub fn parse_compressed_part_i64(payload: &[u8]) -> io::Result<([u8; 16], u64, u32, &[u8])> {
    if payload.len() < 28 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "compressed part i64 too short",
        ));
    }
    let mut cursor = Cursor::new(payload);
    let mut hash = [0u8; 16];
    cursor.read_exact(&mut hash)?;
    let start = cursor.read_u64::<LittleEndian>()?;
    let total_packed_size = cursor.read_u32::<LittleEndian>()?;
    let data_start = cursor.position() as usize;
    Ok((hash, start, total_packed_size, &payload[data_start..]))
}

/// Parse a CompressedPart payload (32-bit start offset).
/// Returns (hash, start_offset, total_packed_size, compressed_chunk).
/// `total_packed_size` is the total compressed byte count for this block
/// (eMule may split compressed data across multiple packets of up to 10240 bytes each).
pub fn parse_compressed_part_32(payload: &[u8]) -> io::Result<([u8; 16], u64, u32, &[u8])> {
    if payload.len() < 24 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "compressed part 32 too short",
        ));
    }
    let mut cursor = Cursor::new(payload);
    let mut hash = [0u8; 16];
    cursor.read_exact(&mut hash)?;
    let start = cursor.read_u32::<LittleEndian>()? as u64;
    let total_packed_size = cursor.read_u32::<LittleEndian>()?;
    let data_start = cursor.position() as usize;
    Ok((hash, start, total_packed_size, &payload[data_start..]))
}

/// Build a HashSetReq payload (just the file hash).
pub fn build_hashset_request(file_hash: &[u8; 16]) -> Vec<u8> {
    file_hash.to_vec()
}

/// Parse a HashSetAnswer payload. Returns (file_hash, part_hashes).
pub fn parse_hashset_answer(payload: &[u8]) -> io::Result<([u8; 16], Vec<[u8; 16]>)> {
    if payload.len() < 18 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hashset answer too short",
        ));
    }
    let mut cursor = Cursor::new(payload);
    let mut hash = [0u8; 16];
    cursor.read_exact(&mut hash)?;
    let count = cursor.read_u16::<LittleEndian>()? as usize;

    const MAX_HASHSET_PARTS: usize = ED2K_MAX_WIRE_PARTS;
    if count > MAX_HASHSET_PARTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("hashset answer claims {count} hashes, exceeds maximum {MAX_HASHSET_PARTS}"),
        ));
    }

    let remaining = payload.len() - cursor.position() as usize;
    if remaining < count * 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("hashset answer claims {count} hashes but only {remaining} bytes remain"),
        ));
    }

    let mut hashes = Vec::with_capacity(count);
    for _ in 0..count {
        let mut h = [0u8; 16];
        cursor.read_exact(&mut h)?;
        hashes.push(h);
    }

    Ok((hash, hashes))
}

pub fn build_hashset_request2(
    file_hash: &[u8; 16],
    file_size: u64,
    aich_hash: Option<[u8; 20]>,
    request_md4: bool,
    request_aich: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    FileIdentifier {
        md4_hash: *file_hash,
        file_size: Some(file_size),
        aich_hash,
    }
    .write_identifier(&mut buf);
    let mut options = 0u8;
    if request_md4 {
        options |= 0x01;
    }
    if request_aich {
        options |= 0x02;
    }
    buf.push(options);
    buf
}

pub struct Hashset2Response {
    pub identifier: FileIdentifier,
    pub md4_hashes: Option<Vec<[u8; 16]>>,
    pub aich_master_hash: Option<[u8; 20]>,
    pub aich_part_hashes: Option<Vec<[u8; 20]>>,
}

impl PeerCapabilities {
    /// eMule `SetConnectOptions` crypt bits: bit0=supports, bit1=requests, bit2=requires.
    pub fn crypt_options_byte(&self) -> u8 {
        let mut opts = 0u8;
        if self.supports_crypt_layer {
            opts |= 0x01;
        }
        if self.requests_crypt_layer {
            opts |= 0x02;
        }
        if self.requires_crypt_layer {
            opts |= 0x04;
        }
        opts
    }

    /// True when Hello client_id is a HighID (`>= LOWID_THRESHOLD`).
    pub fn is_high_id(&self) -> bool {
        self.client_id >= crate::network::ed2k::server::LOWID_THRESHOLD
    }
}

pub fn merge_caps(base: &mut PeerCapabilities, update: PeerCapabilities) {
    if update.client_id != 0 {
        base.client_id = update.client_id;
    }
    if update.tcp_port != 0 {
        base.tcp_port = update.tcp_port;
    }
    if update.udp_port != 0 {
        base.udp_port = update.udp_port;
    }
    if update.kad_port != 0 {
        base.kad_port = update.kad_port;
    }
    base.compression_ver = base.compression_ver.max(update.compression_ver);
    base.udp_ver = base.udp_ver.max(update.udp_ver);
    base.source_exchange_ver = base.source_exchange_ver.max(update.source_exchange_ver);
    base.extended_requests_ver = base.extended_requests_ver.max(update.extended_requests_ver);
    base.comments_ver = base.comments_ver.max(update.comments_ver);
    base.supports_large_files |= update.supports_large_files;
    base.supports_crypt_layer |= update.supports_crypt_layer;
    base.requests_crypt_layer |= update.requests_crypt_layer;
    base.requires_crypt_layer |= update.requires_crypt_layer;
    base.requires_crypt_layer &= base.requests_crypt_layer;
    base.requests_crypt_layer &= base.supports_crypt_layer;
    base.supports_source_ex2 |= update.supports_source_ex2;
    base.ext_multi_packet |= update.ext_multi_packet;
    base.supports_file_ident |= update.supports_file_ident;
    base.supports_direct_udp_callback |= update.supports_direct_udp_callback;
    base.supports_captcha |= update.supports_captcha;
    base.kad_version = base.kad_version.max(update.kad_version);
    base.supports_aich |= update.supports_aich;
    base.supports_unicode |= update.supports_unicode;
    base.supports_secure_ident |= update.supports_secure_ident;
    base.secure_ident_level = base.secure_ident_level.max(update.secure_ident_level);
    base.supports_preview |= update.supports_preview;
    if update.view_shared_files.is_some() {
        base.view_shared_files = update.view_shared_files;
    }
    base.supports_multi_packet |= update.supports_multi_packet;
    // Latches on, like eMule's flag: Hello and EmuleInfo arrive in either
    // order and each is sufficient on its own.
    base.ext_protocol |= update.ext_protocol;
    if update.compatible_client != 0 {
        base.compatible_client = update.compatible_client;
    }
    if update.version_major != 0 {
        base.version_major = update.version_major;
    }
    if update.emule_version_min != 0 {
        base.emule_version_min = update.emule_version_min;
    }
    if update.version_update != 0 {
        base.version_update = update.version_update;
    }
    // Last writer wins, as in eMule: an EmuleInfo after the Hello
    // overwrites the Hello's 0x99.
    if update.emule_version_byte != 0 {
        base.emule_version_byte = update.emule_version_byte;
    }
    if !update.mod_version.is_empty() {
        base.mod_version = update.mod_version;
    }
    if !update.peer_name.is_empty() {
        base.peer_name = update.peer_name;
    }
    base.is_ember |= update.is_ember;
    if update.ember_hash.is_some() {
        base.ember_hash = update.ember_hash;
    }
    if update.ember_pubkey.is_some() {
        base.ember_pubkey = update.ember_pubkey;
    }
    base.ember_features |= update.ember_features;

    // No `is_ember` corroboration check needed anymore — `parse_hello_*`
    // and `parse_emule_info` no longer set `is_ember` from bit-20 or
    // ET_MOD_VERSION (vanilla eMule never sets either, and we no longer
    // emit them ourselves). The only path that sets `update.is_ember = true`
    // is the `OP_EMBER_HELLO` handler in `multi_source.rs` / `upload.rs`,
    // which is by definition authoritative — only an Ember peer can
    // produce a parseable Ember-Hello payload.
}

/// Build a human-readable client software string from peer capabilities.
pub fn client_software_from_caps(caps: &PeerCapabilities) -> String {
    if caps.is_ember {
        if caps.mod_version.starts_with("Ember") && caps.mod_version.len() > 5 {
            return caps.mod_version.clone();
        }
        return "Ember".to_string();
    }
    let name = match caps.compatible_client {
        0 => "eMule",
        1 => "cDonkey",
        2 => "xMule",
        3 => "aMule",
        4 => "Shareaza",
        5 => "eMule Plus",
        6 => "Hydranode",
        10 => "MLDonkey",
        20 => "lphant",
        0x26 => "IMule",
        40 => "Shareaza",
        _ if caps.compatible_client != 0 => "eMule Compat",
        _ => "eD2k",
    };
    if caps.version_major != 0 || caps.emule_version_min != 0 {
        if caps.version_update != 0 {
            format!(
                "{name} {}.{}.{}",
                caps.version_major, caps.emule_version_min, caps.version_update
            )
        } else {
            format!("{name} {}.{}", caps.version_major, caps.emule_version_min)
        }
    } else {
        name.to_string()
    }
}

pub fn parse_hashset_answer2(payload: &[u8]) -> io::Result<Hashset2Response> {
    let mut cursor = Cursor::new(payload);
    let ident = FileIdentifier::read_identifier(&mut cursor)?;
    let options = cursor.read_u8()?;
    let has_md4 = (options & 0x01) != 0;
    let has_aich = (options & 0x02) != 0;
    const MAX_HASHSET2_PARTS: usize = ED2K_MAX_WIRE_PARTS;
    let mut md4_hashes = None;
    if has_md4 {
        let mut md4_hash = [0u8; 16];
        cursor.read_exact(&mut md4_hash)?;
        if md4_hash != ident.md4_hash {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hashset2 md4 header mismatch",
            ));
        }
        let count = cursor.read_u16::<LittleEndian>()? as usize;
        if count > MAX_HASHSET2_PARTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("hashset2 md4 count {count} exceeds maximum"),
            ));
        }
        let remaining = payload.len().saturating_sub(cursor.position() as usize);
        if remaining < count * 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("hashset2 md4 claims {count} hashes but only {remaining} bytes remain"),
            ));
        }
        let mut hashes = Vec::with_capacity(count);
        for _ in 0..count {
            let mut h = [0u8; 16];
            cursor.read_exact(&mut h)?;
            hashes.push(h);
        }
        md4_hashes = Some(hashes);
    }
    let (aich_master_hash, aich_part_hashes) = if has_aich {
        let mut master = [0u8; 20];
        cursor.read_exact(&mut master)?;
        let count = cursor.read_u16::<LittleEndian>()? as usize;
        if count > MAX_HASHSET2_PARTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("hashset2 aich count {count} exceeds maximum"),
            ));
        }
        let remaining = payload.len().saturating_sub(cursor.position() as usize);
        if remaining < count * 20 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("hashset2 aich claims {count} hashes but only {remaining} bytes remain"),
            ));
        }
        let mut hashes = Vec::with_capacity(count);
        for _ in 0..count {
            let mut h = [0u8; 20];
            cursor.read_exact(&mut h)?;
            hashes.push(h);
        }
        (Some(master), Some(hashes))
    } else {
        (None, None)
    };
    Ok(Hashset2Response {
        identifier: ident,
        md4_hashes,
        aich_master_hash,
        aich_part_hashes,
    })
}

#[derive(Debug, Clone)]
pub struct SourceExchange1Entry {
    pub source_id: u32,
    pub tcp_port: u16,
    pub server_ip: u32,
    pub server_port: u16,
    pub user_hash: Option<[u8; 16]>,
    pub crypt_options: Option<u8>,
}

#[derive(Debug, Clone)]
pub struct SourceExchange2Entry {
    pub source_id: u32,
    pub tcp_port: u16,
    pub server_ip: u32,
    pub server_port: u16,
    pub user_hash: Option<[u8; 16]>,
    pub crypt_options: Option<u8>,
}

/// Parse an OP_ANSWERSOURCES2 payload using the fixed-size eMule SX2 layout.
///
/// Wire format:
///   version(1) + file_hash(16) + count(u16) + entries[count]
///
/// Entry sizes by version (matching eMule PartFile::AddClientSources):
///   v1: 4 + 2 + 4 + 2
///   v2/v3: v1 + 16-byte user hash
///   v4: v2/v3 + 1-byte crypt options
pub fn parse_answer_sources2(
    payload: &[u8],
) -> io::Result<(u8, [u8; 16], Vec<SourceExchange2Entry>)> {
    if payload.len() < 19 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "answersources2 too short",
        ));
    }

    let version = payload[0];
    let entry_size = match version {
        1 => 12usize,
        2 | 3 => 28usize,
        4 => 29usize,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SX2 version {version}"),
            ))
        }
    };

    let mut file_hash = [0u8; 16];
    file_hash.copy_from_slice(&payload[1..17]);
    let count = u16::from_le_bytes([payload[17], payload[18]]) as usize;
    // Use checked arithmetic so a hostile count value cannot wrap usize on
    // unusual targets; `count` is bounded by u16::MAX and `entry_size` by
    // 29, so the real product always fits in usize on 32/64-bit platforms,
    // but defensively saturate to usize::MAX on overflow to fail-closed.
    let expected_len = count
        .checked_mul(entry_size)
        .and_then(|n| n.checked_add(19))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SX2 length overflow: count={count} entry_size={entry_size}"),
            )
        })?;
    if payload.len() < expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid SX2 payload size: got {}, expected {} for version {} count {}",
                payload.len(),
                expected_len,
                version,
                count
            ),
        ));
    }

    // Cap how many entries we allocate/process from one packet. The length
    // check above ties `count` to the payload size, but a peer can still
    // declare up to ~65 k entries within the wire cap; extras are ignored.
    let process_count = count.min(MAX_SX_SOURCES);
    let mut cursor = Cursor::new(&payload[19..]);
    let mut entries = Vec::with_capacity(process_count);
    for _ in 0..process_count {
        let source_id = cursor.read_u32::<LittleEndian>()?;
        let tcp_port = cursor.read_u16::<LittleEndian>()?;
        let server_ip = cursor.read_u32::<LittleEndian>()?;
        let server_port = cursor.read_u16::<LittleEndian>()?;
        let user_hash = if version >= 2 {
            let mut hash = [0u8; 16];
            cursor.read_exact(&mut hash)?;
            Some(hash)
        } else {
            None
        };
        let crypt_options = if version >= 4 {
            Some(cursor.read_u8()?)
        } else {
            None
        };
        entries.push(SourceExchange2Entry {
            source_id,
            tcp_port,
            server_ip,
            server_port,
            user_hash,
            crypt_options,
        });
    }

    Ok((version, file_hash, entries))
}

/// Maximum source-exchange entries we allocate/process from a single packet.
/// Real eMule SX answers carry far fewer sources; the declared `count` is a
/// u16 (up to ~65 k), so this caps the per-packet allocation/processing a peer
/// can force. Any entries beyond the cap are ignored.
const MAX_SX_SOURCES: usize = 1000;

pub fn parse_answer_sources(
    payload: &[u8],
    client_sx_version: u8,
) -> io::Result<(u8, [u8; 16], Vec<SourceExchange1Entry>)> {
    if payload.len() < 18 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "answersources too short",
        ));
    }

    let mut cursor = Cursor::new(payload);
    let mut file_hash = [0u8; 16];
    cursor.read_exact(&mut file_hash)?;
    let count = cursor.read_u16::<LittleEndian>()? as usize;
    let data_size = payload.len() - 18;
    let packet_version = if count * 12 == data_size {
        1
    } else if count * 28 == data_size {
        if client_sx_version == 2 {
            2
        } else {
            3
        }
    } else if count * 29 == data_size {
        4
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid legacy SX payload size: count={count} data_size={data_size} client_ver={client_sx_version}"
            ),
        ));
    };
    let process_count = count.min(MAX_SX_SOURCES);
    let mut entries = Vec::with_capacity(process_count);

    for _ in 0..process_count {
        let source_id = cursor.read_u32::<LittleEndian>()?;
        let tcp_port = cursor.read_u16::<LittleEndian>()?;
        let server_ip = cursor.read_u32::<LittleEndian>()?;
        let server_port = cursor.read_u16::<LittleEndian>()?;
        let user_hash = if packet_version >= 2 {
            let mut hash = [0u8; 16];
            cursor.read_exact(&mut hash)?;
            Some(hash)
        } else {
            None
        };
        let crypt_options = if packet_version >= 4 {
            Some(cursor.read_u8()?)
        } else {
            None
        };
        entries.push(SourceExchange1Entry {
            source_id,
            tcp_port,
            server_ip,
            server_port,
            user_hash,
            crypt_options,
        });
    }

    Ok((packet_version, file_hash, entries))
}

pub fn build_answer_sources1_versioned(
    sources: &[super::sources::SourceEntry],
    file_hash: &[u8; 16],
    requested_version: u8,
) -> Vec<u8> {
    let version = requested_version.clamp(1, 4);
    let entry_size = match version {
        1 => 12,
        2 | 3 => 28,
        _ => 29,
    };
    let mut resp = Vec::with_capacity(16 + 2 + sources.len() * entry_size);
    resp.extend_from_slice(file_hash);
    resp.extend_from_slice(&(sources.len() as u16).to_le_bytes());
    for src in sources {
        // eMule "hybrid" ID: LowID client id for firewalled sources, else the
        // host-order IP. Byte-swapped for versions < 3 (CreateSrcInfoPacket's
        // htonl), verbatim for v >= 3.
        let id_value = super::sources::sx_answer_source_id(src);
        if version < 3 {
            resp.extend_from_slice(&id_value.to_be_bytes());
        } else {
            resp.extend_from_slice(&id_value.to_le_bytes());
        }
        resp.extend_from_slice(&src.tcp_port.to_le_bytes());
        resp.extend_from_slice(&src.server_ip.to_le_bytes());
        resp.extend_from_slice(&src.server_port.to_le_bytes());
        if version >= 2 {
            resp.extend_from_slice(&src.user_hash);
        }
        if version >= 4 {
            resp.push(src.connect_options);
        }
    }
    resp
}

/// Sub-opcode inside a MultiPacket request.
#[derive(Debug)]
pub enum MultiPacketSubReq {
    RequestFileName,
    SetReqFileId,
    RequestSources,
    RequestSources2 { version: u8, _options: u16 },
    AichFileHashReq,
}

/// Parsed MultiPacket request.
#[derive(Debug)]
pub struct MultiPacketRequest {
    pub file_hash: [u8; 16],
    pub file_size: Option<u64>,
    pub file_identifier: Option<FileIdentifier>,
    pub sub_opcodes: Vec<MultiPacketSubReq>,
    pub is_ext2: bool,
    /// The downloader's advertised ED2K part status from the
    /// `OP_REQUESTFILENAME` extended-info block, as `(wire_part_count,
    /// raw_bitmap_bytes)`. `wire_part_count` follows eMule's
    /// `GetED2KPartCount()` convention; the bitmap is LSB-first, bit `i` =
    /// part `i`. `None` when the peer omitted it (extended-requests v0) or it
    /// was malformed. Drives the dark "peer already has" shading on the upload
    /// parts bar — the analog of eMule `m_abyUpPartStatus` in
    /// `CUpDownClient::ProcessExtendedInfo`.
    pub req_part_status: Option<(u16, Vec<u8>)>,
}

/// Parse an OP_MULTIPACKET / OP_MULTIPACKET_EXT / OP_MULTIPACKET_EXT2 payload.
///
/// Wire format (eMule ListenSocket.cpp ProcessExtPacket):
///   OP_MULTIPACKET:      <hash 16> <sub-opcodes...>
///   OP_MULTIPACKET_EXT:  <hash 16> <filesize u64> <sub-opcodes...>
///   OP_MULTIPACKET_EXT2: <hash 16> [<AICH hash 20>] <sub-opcodes...>
///     (EXT2 uses a FileIdentifier: MD4 hash + optional AICH. Minimal = 16 + 1 byte AICH flag.)
///
/// Each sub-opcode is a single u8 that may be followed by extra data depending
/// on the opcode. We handle the two that eMule always sends:
///   OP_REQUESTFILENAME (0x58) - no extra data
///   OP_SETREQFILEID    (0x4F) - no extra data
pub fn parse_multipacket(
    payload: &[u8],
    opcode: u8,
    extended_requests_ver: u8,
) -> io::Result<MultiPacketRequest> {
    const MAX_MULTIPACKET_SUBOPS: usize = 32;

    if payload.len() < 17 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "multipacket too short",
        ));
    }
    let mut cursor = Cursor::new(payload);
    let mut file_hash = [0u8; 16];

    let is_ext2 = opcode == OP_MULTIPACKET_EXT2;
    let mut file_size = None;
    let mut file_identifier = None;

    if opcode == OP_MULTIPACKET_EXT2 {
        let ident = FileIdentifier::read_identifier(&mut cursor)?;
        file_hash = ident.md4_hash;
        file_size = ident.file_size;
        file_identifier = Some(ident);
    } else {
        cursor.read_exact(&mut file_hash)?;
    }

    if opcode == OP_MULTIPACKET_EXT {
        file_size = Some(cursor.read_u64::<LittleEndian>()?);
    }

    let mut sub_opcodes = Vec::new();
    let mut req_part_status: Option<(u16, Vec<u8>)> = None;
    while (cursor.position() as usize) < payload.len() {
        if sub_opcodes.len() >= MAX_MULTIPACKET_SUBOPS {
            tracing::debug!(
                "parse_multipacket: reached sub-opcode cap ({MAX_MULTIPACKET_SUBOPS}), stopping parse"
            );
            break;
        }
        let sub_op = cursor.read_u8()?;
        match sub_op {
            OP_REQUESTFILENAME => {
                sub_opcodes.push(MultiPacketSubReq::RequestFileName);
                // eMule ExtendedRequests v1+: partcount(u16) + part_status_bitmap
                // eMule ExtendedRequests v2+: + complete_sources(u16)
                // Decode by the negotiated capability, never by inspecting
                // bytes that might legally be the low byte of a v2 source
                // count and also happen to equal a sub-opcode.
                if extended_requests_ver == 0 {
                    continue;
                }
                // eMule's `ProcessExtendedInfo` tolerates the extended block
                // being entirely absent at end-of-packet (its
                // `GetLength() == GetPosition()` guard): some clients
                // advertise ExtendedRequests in Hello but send a bare
                // OP_REQUESTFILENAME as the last sub-op. Only a *partial*
                // block is malformed.
                if cursor.position() as usize >= payload.len() {
                    continue;
                }
                let part_count = cursor.read_u16::<LittleEndian>()? as usize;
                if part_count > MAX_REASK_PARTS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "multipacket part count {part_count} exceeds maximum {MAX_REASK_PARTS}"
                        ),
                    ));
                }
                let bitmap_bytes = (part_count + 7) / 8;
                let pos = cursor.position() as usize;
                let end = pos.checked_add(bitmap_bytes).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "multipacket bitmap overflow")
                })?;
                if end > payload.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "multipacket part bitmap is truncated",
                    ));
                }
                // Capture the advertised bitmap before skipping past it, so
                // the uploader can paint the peer's pre-existing parts.
                req_part_status = Some((part_count as u16, payload[pos..end].to_vec()));
                cursor.set_position(end as u64);
                if extended_requests_ver >= 2 && (cursor.position() as usize) < payload.len() {
                    let _complete_sources = cursor.read_u16::<LittleEndian>()?;
                }
            }
            OP_SETREQFILEID => {
                sub_opcodes.push(MultiPacketSubReq::SetReqFileId);
            }
            OP_REQUESTSOURCES => {
                sub_opcodes.push(MultiPacketSubReq::RequestSources);
            }
            OP_REQUESTSOURCES2 => {
                let version = cursor.read_u8()?;
                let options = cursor.read_u16::<LittleEndian>()?;
                sub_opcodes.push(MultiPacketSubReq::RequestSources2 {
                    version,
                    _options: options,
                });
            }
            OP_AICHFILEHASHREQ => {
                sub_opcodes.push(MultiPacketSubReq::AichFileHashReq);
            }
            unknown => {
                tracing::debug!(
                    "parse_multipacket: unknown sub-opcode 0x{unknown:02X}, stopping parse"
                );
                break;
            }
        }
    }

    // One answer per sub-request kind. Repeats were accepted (bounded only by
    // `MAX_MULTIPACKET_SUBOPS`), and the upload handler loops the list building
    // a complete answer for each entry — so a 48-byte packet carrying 32
    // repeats of `OP_REQUESTSOURCES` fanned out into 32 full source-exchange
    // answers, each taking the source-manager lock and cloning + sorting the
    // source list. Keyed on the discriminant so `RequestSources2`'s payload
    // cannot be varied to slip past the dedup.
    {
        let mut seen = std::collections::HashSet::new();
        sub_opcodes.retain(|s| seen.insert(std::mem::discriminant(s)));
    }

    Ok(MultiPacketRequest {
        file_hash,
        file_size,
        file_identifier,
        sub_opcodes,
        is_ext2,
        req_part_status,
    })
}

/// Build a MultiPacketAnswer payload based on the sub-opcodes requested.
///
/// Wire format:
///   <hash 16> (<sub-opcode u8> <sub-data>)*
///
/// Each sub-opcode in the request maps to a response sub-opcode:
///   OP_REQUESTFILENAME  -> OP_REQFILENAMEANSWER (0x59): <name_len u16> <name bytes>
///   OP_SETREQFILEID     -> OP_FILESTATUS        (0x50): <part_count u16> <bitmap>
pub fn build_multipacket_answer(
    file_hash: &[u8; 16],
    file_name: &str,
    file_size: u64,
    is_complete: bool,
    completed_parts: Option<&[bool]>,
    aich_hash: Option<[u8; 20]>,
    is_ext2: bool,
    sub_opcodes: &[MultiPacketSubReq],
) -> Option<Vec<u8>> {
    let ed2k_part_count = ed2k_wire_part_count_u16(file_size)?;
    let bitmap_bytes = ((ed2k_part_count as usize) + 7) / 8;
    let name_bytes = file_name.as_bytes();

    let mut buf = Vec::with_capacity(16 + 1 + 2 + name_bytes.len() + 1 + 2 + bitmap_bytes + 8);

    if is_ext2 {
        FileIdentifier {
            md4_hash: *file_hash,
            file_size: Some(file_size),
            aich_hash,
        }
        .write_identifier(&mut buf);
    } else {
        buf.write_all(file_hash).unwrap();
    }

    for sub in sub_opcodes {
        match sub {
            MultiPacketSubReq::RequestFileName => {
                buf.write_u8(OP_REQFILENAMEANSWER).unwrap();
                let clamped_len = name_bytes.len().min(u16::MAX as usize);
                buf.write_u16::<LittleEndian>(clamped_len as u16).unwrap();
                buf.write_all(&name_bytes[..clamped_len]).unwrap();
            }
            MultiPacketSubReq::SetReqFileId => {
                buf.write_u8(OP_FILESTATUS).unwrap();
                if is_complete {
                    buf.write_u16::<LittleEndian>(0).unwrap();
                } else {
                    buf.write_u16::<LittleEndian>(ed2k_part_count).unwrap();
                    for byte_idx in 0..bitmap_bytes {
                        let mut byte = 0u8;
                        for bit in 0..8 {
                            let part_idx = byte_idx * 8 + bit;
                            if part_idx < ed2k_part_count as usize {
                                let is_available = completed_parts
                                    .and_then(|parts| parts.get(part_idx).copied())
                                    .unwrap_or(false);
                                if is_available {
                                    byte |= 1 << bit;
                                }
                            }
                        }
                        buf.write_u8(byte).unwrap();
                    }
                }
            }
            MultiPacketSubReq::RequestSources | MultiPacketSubReq::RequestSources2 { .. } => {}
            MultiPacketSubReq::AichFileHashReq => {
                if let Some(aich_hash) = aich_hash {
                    buf.write_u8(OP_AICHFILEHASHANS).unwrap();
                    buf.write_all(&aich_hash).unwrap();
                }
            }
        }
    }

    Some(buf)
}

/// Parsed MultiPacketAnswer payload.
#[derive(Debug, Default)]
pub struct MultiPacketAnswer {
    pub file_hash: [u8; 16],
    pub file_identifier: Option<FileIdentifier>,
    pub file_name: Option<String>,
    pub file_status: Option<Vec<bool>>,
    pub aich_hash: Option<[u8; 20]>,
    pub no_file: bool,
}

/// Parse OP_MULTIPACKETANSWER / OP_MULTIPACKETANSWER_EXT2 payload.
///
/// Wire format:
///   <hash 16> [<hasAICH 1> [<AICH 20>]] (<sub-opcode u8><sub-data>)*
pub fn parse_multipacket_answer(payload: &[u8], opcode: u8) -> io::Result<MultiPacketAnswer> {
    if payload.len() < 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "multipacket answer too short",
        ));
    }

    let mut cursor = Cursor::new(payload);
    let (file_hash, file_identifier) = if opcode == OP_MULTIPACKETANSWER_EXT2 {
        let ident = FileIdentifier::read_identifier(&mut cursor)?;
        (ident.md4_hash, Some(ident))
    } else {
        let mut file_hash = [0u8; 16];
        cursor.read_exact(&mut file_hash)?;
        (file_hash, None)
    };

    let mut out = MultiPacketAnswer {
        file_hash,
        file_identifier,
        ..Default::default()
    };

    while (cursor.position() as usize) < payload.len() {
        let sub_op = cursor.read_u8()?;
        match sub_op {
            OP_REQFILENAMEANSWER => {
                if cursor.position() as usize + 2 > payload.len() {
                    break;
                }
                let len = cursor.read_u16::<LittleEndian>()? as usize;
                if cursor.position() as usize + len > payload.len() {
                    break;
                }
                const MAX_MULTIPACKET_FILENAME_LEN: usize = 8192;
                if len > MAX_MULTIPACKET_FILENAME_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "multipacket filename length {len} exceeds maximum {MAX_MULTIPACKET_FILENAME_LEN}"
                        ),
                    ));
                }
                let mut name = vec![0u8; len];
                cursor.read_exact(&mut name)?;
                out.file_name = Some(String::from_utf8_lossy(&name).to_string());
            }
            OP_FILESTATUS => {
                if cursor.position() as usize + 2 > payload.len() {
                    break;
                }
                let part_count = cursor.read_u16::<LittleEndian>()? as usize;
                // Same cap as the standalone parse_file_status path; a malicious
                // peer can otherwise force a 65 535-entry Vec<bool> + O(n) inner
                // loop per multipacket. 10 000 parts * PARTSIZE = ~95 GiB, which
                // already exceeds realistic shared files.
                const MAX_FILE_STATUS_PARTS: usize = ED2K_MAX_WIRE_PARTS;
                if part_count > MAX_FILE_STATUS_PARTS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("multipacket file status claims {part_count} parts, exceeds maximum {MAX_FILE_STATUS_PARTS}"),
                    ));
                }
                let bitmap_bytes = (part_count + 7) / 8;
                if cursor.position() as usize + bitmap_bytes > payload.len() {
                    break;
                }
                let mut bitmap = vec![0u8; bitmap_bytes];
                if bitmap_bytes > 0 {
                    cursor.read_exact(&mut bitmap)?;
                }
                let mut parts = Vec::with_capacity(part_count);
                for i in 0..part_count {
                    parts.push((bitmap[i / 8] >> (i % 8)) & 1 != 0);
                }
                out.file_status = Some(parts);
            }
            OP_FILEREQANSNOFIL => {
                out.no_file = true;
            }
            OP_AICHFILEHASHANS => {
                if cursor.position() as usize + 20 > payload.len() {
                    break;
                }
                let mut aich = [0u8; 20];
                cursor.read_exact(&mut aich)?;
                out.aich_hash = Some(aich);
            }
            _ => break,
        }
    }

    Ok(out)
}

/// Parse a FileStatus response.
pub fn parse_file_status(payload: &[u8]) -> io::Result<([u8; 16], Vec<bool>)> {
    if payload.len() < 18 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file status too short",
        ));
    }
    let mut cursor = Cursor::new(payload);
    let mut hash = [0u8; 16];
    cursor.read_exact(&mut hash)?;
    let part_count = cursor.read_u16::<LittleEndian>()? as usize;

    const MAX_FILE_STATUS_PARTS: usize = ED2K_MAX_WIRE_PARTS;
    if part_count > MAX_FILE_STATUS_PARTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file status claims {part_count} parts, exceeds maximum {MAX_FILE_STATUS_PARTS}"
            ),
        ));
    }

    let bitmap_bytes = (part_count + 7) / 8;
    let remaining = payload.len() - cursor.position() as usize;
    if bitmap_bytes > remaining {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file status bitmap needs {bitmap_bytes} bytes but only {remaining} remain"),
        ));
    }
    let mut bitmap = vec![0u8; bitmap_bytes];
    if bitmap_bytes > 0 {
        cursor.read_exact(&mut bitmap)?;
    }

    let mut parts = Vec::with_capacity(part_count);
    for i in 0..part_count {
        parts.push((bitmap[i / 8] >> (i % 8)) & 1 != 0);
    }

    Ok((hash, parts))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// File Requests on the Statistics page is these messages and no others:
    /// file data counts as transferred, and source exchange has its own rows.
    #[test]
    fn file_requests_are_told_from_data_and_source_exchange() {
        for (protocol, opcode) in [
            (OP_EDONKEYHEADER, OP_REQUESTPARTS),
            (OP_EMULEPROT, OP_REQUESTPARTS_I64),
            (OP_EDONKEYHEADER, OP_STARTUPLOADREQ),
            (OP_EMULEPROT, OP_QUEUERANKING),
            (OP_EMULEPROT, OP_QUEUEFULL),
            (OP_EMULEPROT, OP_MULTIPACKET_EXT2),
            (OP_EMULEPROT, OP_HASHSETANSWER2),
        ] {
            assert!(is_file_request(protocol, opcode), "0x{protocol:02X} 0x{opcode:02X}");
        }
        for (protocol, opcode) in [
            (OP_EDONKEYHEADER, OP_SENDINGPART),
            (OP_EMULEPROT, OP_SENDINGPART_I64),
            (OP_EMULEPROT, OP_COMPRESSEDPART),
            (OP_EMULEPROT, OP_COMPRESSEDPART_I64),
            (OP_EMULEPROT, OP_REQUESTSOURCES2),
            (OP_EMULEPROT, OP_ANSWERSOURCES2),
            (OP_EMULEPROT, OP_EMBER_SOURCEEXCHANGE),
            (OP_EMULEPROT, OP_EMBER_CHAT_MSG),
            // The same numbers as requests, under the other protocol.
            (OP_EDONKEYHEADER, OP_ASKSHAREDFILESDIRANS),
            (OP_EMULEPROT, OP_REQUESTPARTS),
        ] {
            assert!(!is_file_request(protocol, opcode), "0x{protocol:02X} 0x{opcode:02X}");
        }
    }

    const PUBLIC: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 7);
    const PUBLIC_ID: u32 = u32::from_le_bytes([203, 0, 113, 7]);
    const LOW_ID: u32 = 0x0012_3456;

    /// The case that lost us queue places: a LowID node that knows its public
    /// IP must still advertise the LowID, or eMule takes the Hello for a
    /// HighID one and dials us when the slot comes.
    #[test]
    fn a_firewalled_node_advertises_its_server_lowid_not_its_public_ip() {
        let id = emule_client_id(false, true, Some(PUBLIC), Some(LOW_ID));
        assert_eq!(id, LOW_ID);
        assert!(is_low_client_id(id));
        assert_eq!(emule_client_id(true, true, Some(PUBLIC), Some(LOW_ID)), LOW_ID);
    }

    #[test]
    fn client_id_follows_emule_get_id_precedence() {
        // KAD open wins, over a server LowID too.
        assert_eq!(emule_client_id(true, false, Some(PUBLIC), Some(LOW_ID)), PUBLIC_ID);
        assert_eq!(emule_client_id(true, false, Some(PUBLIC), None), PUBLIC_ID);
        // KAD open with no known address is KAD's own 0, as in eMule.
        assert_eq!(emule_client_id(true, false, None, Some(LOW_ID)), 0);
        // Server HighID when KAD is firewalled or down.
        assert_eq!(emule_client_id(true, true, Some(PUBLIC), Some(PUBLIC_ID)), PUBLIC_ID);
        assert_eq!(emule_client_id(false, false, Some(PUBLIC), Some(PUBLIC_ID)), PUBLIC_ID);
        // An open verdict means nothing while KAD is disconnected.
        assert_eq!(emule_client_id(false, false, Some(PUBLIC), Some(LOW_ID)), LOW_ID);
        // Firewalled KAD only: the placeholder LowID 1.
        assert_eq!(emule_client_id(true, true, Some(PUBLIC), None), 1);
        // Nothing connected.
        assert_eq!(emule_client_id(false, false, Some(PUBLIC), None), 0);
        assert_eq!(emule_client_id(false, true, None, None), 0);
    }

    #[test]
    fn low_client_id_threshold() {
        assert!(is_low_client_id(0));
        assert!(is_low_client_id(1));
        assert!(is_low_client_id(super::super::server::LOWID_THRESHOLD - 1));
        assert!(!is_low_client_id(super::super::server::LOWID_THRESHOLD));
        assert!(!is_low_client_id(PUBLIC_ID));
    }

    /// eMule's ET_FEATURES holds the SecIdent level and the preview bit and
    /// nothing else; crypt preferences come from the Hello alone, so a mod
    /// setting the unassigned bits changes nothing.
    #[test]
    fn emule_info_features_carry_no_crypt_preferences() {
        let mut payload = vec![0x99, 0x01];
        payload.extend_from_slice(&1u32.to_le_bytes());
        write_ed2k_tag(&mut payload, 0x27, &Ed2kTagValue::Uint32(0x80 | 0x38 | 0x01));
        let caps = parse_emule_info(&payload);
        assert!(caps.supports_preview);
        assert_eq!(caps.secure_ident_level, 1);
        assert!(!caps.supports_crypt_layer && !caps.requests_crypt_layer && !caps.requires_crypt_layer);
    }

    /// Pins the two Hello capability words to the exact `u32` eMule expects.
    ///
    /// Every field here is packed adjacent to its neighbours, so an off-by-one
    /// shift stays a valid-looking word that silently claims a different
    /// capability — no parse error, no wire-format mismatch, just peers that
    /// stop offering us comments or obfuscation. Only a golden value catches it.
    /// Cross-check against `emulesource/BaseClient.cpp:980-1024`.
    /// Serialises every test that reads or writes the `SECIDENT_AVAILABLE`
    /// process-global, and puts it back even if the test panics.
    ///
    /// The suite runs in parallel threads against one global, so a test that
    /// overrides it could be observed mid-flight by any other test that builds
    /// a Hello or EmuleInfo — and restoring at the end of a test body does not
    /// run when an assertion fails, which would leak the override into whatever
    /// happened to run next. Both problems are the guard's job, not the
    /// individual test's.
    static SECIDENT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct SecIdentOverride {
        _guard: std::sync::MutexGuard<'static, ()>,
        previous: bool,
    }

    impl SecIdentOverride {
        /// Take the lock without disturbing the value, for readers.
        fn hold() -> Self {
            let guard = SECIDENT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let previous = SECIDENT_AVAILABLE.load(std::sync::atomic::Ordering::Relaxed);
            Self {
                _guard: guard,
                previous,
            }
        }

        fn set(available: bool) -> Self {
            let held = Self::hold();
            set_secident_available(available);
            held
        }
    }

    impl Drop for SecIdentOverride {
        fn drop(&mut self) {
            set_secident_available(self.previous);
        }
    }

    #[test]
    fn misc_options_match_emule_hello_layout() {
        // SecIdent is `CryptoAvailable() ? 3 : 0` (`BaseClient.cpp:966`), and
        // the golden values below are the with-a-key form.
        let _secident = SecIdentOverride::set(true);

        // AICH 1<<29 | Unicode 1<<28 | UDPv4 4<<24 | Comp 1<<20 | SecIdent 3<<16
        // | SourceExch 4<<12 | ExtReq 2<<8 | AcceptComment 1<<4 | MultiPacket 1<<1
        assert_eq!(misc_options1_with(false), 0x3413_4212);
        // Same, plus NoViewSharedFiles at bit 2.
        assert_eq!(misc_options1_with(true), 0x3413_4216);

        // Without a usable keypair the level is 0 and *only* that field moves.
        // Promising SecIdent we cannot perform costs the credits it was meant
        // to earn and reads as a spoof to anti-leech mods.
        set_secident_available(false);
        assert_eq!(
            misc_options1_with(false),
            0x3413_4212 & !(3 << MO1_SUPPORT_SEC_IDENT),
            "only the SecIdent field may change when no keypair is available"
        );

        assert_eq!(
            build_misc_options1(),
            misc_options1_with(!share_browsing_allowed())
        );

        // FileIdentifiers 1<<13 | SourceEx2 1<<10 | RequestsCrypt 1<<8
        // | SupportsCrypt 1<<7 | ExtMultiPacket 1<<5 | LargeFiles 1<<4 | Kad 9
        let options = HelloOptions::default_for_udp_port(4672);
        assert_eq!(build_misc_options2(&options), 0x25B9);

        // Each optional flag must land on its own bit and nothing else.
        let all_on = HelloOptions {
            supports_crypt_layer: true,
            requests_crypt_layer: true,
            requires_crypt_layer: true,
            supports_direct_udp_callback: true,
            supports_captcha: true,
            kad_version: 0,
            ..options
        };
        assert_eq!(build_misc_options2(&all_on), 0x3FB0);
    }

    /// The envelope exists so future friend-session messages cost a sub-type
    /// byte instead of one of the two opcodes left in the private range, so
    /// the split has to survive an arbitrary body.
    #[test]
    fn ember_ext_envelope_round_trips() {
        let body = b"\x01\x02\x03payload";
        let payload = build_ember_ext(EMBER_EXT_RELAY_OFFER, body);
        let (ext_type, parsed) = parse_ember_ext(&payload).expect("well-formed envelope");
        assert_eq!(ext_type, EMBER_EXT_RELAY_OFFER);
        assert_eq!(parsed, body);
    }

    /// A body-less sub-type is legal; a payload with no sub-type at all is
    /// not, because there is nothing to dispatch on.
    #[test]
    fn ember_ext_rejects_only_the_empty_payload() {
        let empty_body = build_ember_ext(EMBER_EXT_RELAY_OFFER, &[]);
        assert_eq!(
            parse_ember_ext(&empty_body),
            Some((EMBER_EXT_RELAY_OFFER, &[][..]))
        );
        assert_eq!(parse_ember_ext(&[]), None);
    }

    /// The retraction carries no body, so it is the case the "body-less
    /// sub-type is legal" rule above exists to serve. A dispatcher that
    /// confused it for a malformed envelope would silently leave withdrawn
    /// requests on the recipient's screen.
    #[test]
    fn ember_ext_friend_retract_survives_an_empty_body() {
        let payload = build_ember_ext(EMBER_EXT_FRIEND_RETRACT, &[]);
        assert_eq!(
            parse_ember_ext(&payload),
            Some((EMBER_EXT_FRIEND_RETRACT, &[][..]))
        );
    }

    /// The decline is the other body-less sub-type, and it travels the same
    /// courier as the retraction — so a dispatcher that told the two apart by
    /// anything other than the sub-type byte would act on the wrong one.
    #[test]
    fn ember_ext_friend_decline_is_body_less_and_distinct_from_retract() {
        let payload = build_ember_ext(EMBER_EXT_FRIEND_DECLINE, &[]);
        assert_eq!(
            parse_ember_ext(&payload),
            Some((EMBER_EXT_FRIEND_DECLINE, &[][..]))
        );
        assert_ne!(EMBER_EXT_FRIEND_DECLINE, EMBER_EXT_FRIEND_RETRACT);
    }

    #[test]
    fn ember_ext_frame_carries_the_sub_type() {
        let frame = build_ember_ext_frame(EMBER_EXT_CHAT_TYPING, b"env");
        assert_eq!(frame[0], OP_EMULEPROT);
        assert_eq!(frame[5], OP_EMBER_EXT);
        assert_eq!(
            parse_ember_ext(&frame[6..]),
            Some((EMBER_EXT_CHAT_TYPING, &b"env"[..]))
        );
    }

    #[test]
    fn a_dht_meet_body_round_trips_and_refuses_port_zero() {
        let key = [0x5Au8; 32];
        let meet = |udp_port, answer, noise_pub| Some(DhtMeet { udp_port, answer, noise_pub });
        assert_eq!(decode_dht_meet(&encode_dht_meet(4672, false, &key)), meet(4672, false, Some(key)));
        assert_eq!(decode_dht_meet(&encode_dht_meet(51_000, true, &key)), meet(51_000, true, Some(key)));
        assert_eq!(decode_dht_meet(&encode_dht_meet(0, false, &key)), None);
        assert_eq!(decode_dht_meet(&[0x40]), None);
    }

    /// What a build that predates the key sends, and anything cut short of a
    /// whole key, still decodes, with no key: the friend then pings by XX.
    #[test]
    fn a_dht_meet_body_without_a_whole_key_still_decodes() {
        let meet = |udp_port, answer| Some(DhtMeet { udp_port, answer, noise_pub: None });
        assert_eq!(decode_dht_meet(&[0x40, 0x12]), meet(0x1240, false), "flags are optional");
        assert_eq!(decode_dht_meet(&[0x40, 0x12, 0x01]), meet(0x1240, true));
        assert_eq!(decode_dht_meet(&[0x40, 0x12, 0x01, 0xAA]), meet(0x1240, true), "a partial key is ignored");
        let mut zero_key = encode_dht_meet(4672, false, &[0u8; 32]).to_vec();
        assert_eq!(decode_dht_meet(&zero_key), meet(4672, false), "an all-zero key is no key");
        zero_key.extend_from_slice(&[7; 8]);
        assert_eq!(decode_dht_meet(&zero_key), meet(4672, false), "trailing fields are left for later builds");
    }

    /// Sub-types dispatch off one byte with no length or type tag around it, so
    /// a duplicate would silently route one message into the other's handler.
    #[test]
    fn ember_ext_sub_types_are_distinct() {
        let sub_types = [
            EMBER_EXT_RELAY_OFFER,
            EMBER_EXT_FRIEND_RETRACT,
            EMBER_EXT_CHAT_TYPING,
            EMBER_EXT_CHAT_READ,
            EMBER_EXT_DHT_CONTACT_REQ,
            EMBER_EXT_DHT_CONTACTS,
            EMBER_EXT_FRIEND_DECLINE,
            EMBER_EXT_ATTACH_OFFER,
            EMBER_EXT_ATTACH_REPLY,
            EMBER_EXT_ATTACH_CANCEL,
            EMBER_EXT_BROWSE_SCOPE,
            EMBER_EXT_BROWSE_SUMMARY,
            EMBER_EXT_DHT_MEET,
            EMBER_EXT_BROWSE_SCOPE_AWARE,
            EMBER_EXT_CHAT_EXPIRE,
            EMBER_EXT_MAILBOX_AWARE,
            EMBER_EXT_CHAT_ID,
            EMBER_EXT_ATTACH_WAITS,
            EMBER_EXT_STATUS,
            EMBER_EXT_FEED_HEAD,
            EMBER_EXT_KEY_LINK_CHALLENGE,
            EMBER_EXT_KEY_LINK_PROOF,
            EMBER_EXT_FEATURES,
            EMBER_EXT_CHAT_META,
            EMBER_EXT_CHAT_EDIT,
            EMBER_EXT_CHAT_REACT,
            EMBER_EXT_FRIEND_REMOVED,
        ];
        let mut seen = std::collections::HashSet::new();
        for sub_type in sub_types {
            assert!(
                seen.insert(sub_type),
                "duplicate OP_EMBER_EXT sub-type {sub_type:#04x}"
            );
        }
    }

    /// Every opcode we send under `OP_EMULEPROT` must stay distinct — from each
    /// other *and* from eMule's, which is the half this test originally missed.
    /// It compared the Ember constants only, so `OP_EMBER_EXT` sat on `0xFE`
    /// alongside `OP_PORTTEST` and the test passed. Stock eMule dispatches that
    /// opcode mid-session, and we broadcast the envelope to every live friend,
    /// so the eMule table below is the part that matters.
    #[test]
    fn ember_ext_opcode_does_not_collide() {
        let emule_opcodes = [
            OP_EMULEINFO,
            OP_EMULEINFOANSWER,
            OP_COMPRESSEDPART,
            OP_QUEUERANKING,
            OP_MULTIPACKET,
            OP_MULTIPACKETANSWER,
            OP_AICHREQUEST,
            OP_AICHANSWER,
            OP_AICHFILEHASHANS,
            OP_AICHFILEHASHREQ,
            OP_COMPRESSEDPART_I64,
            OP_SENDINGPART_I64,
            OP_REQUESTPARTS_I64,
            OP_MULTIPACKET_EXT,
            OP_FWCHECKUDPREQ,
            OP_KAD_FWTCPCHECK_ACK,
            OP_MULTIPACKET_EXT2,
            OP_MULTIPACKETANSWER_EXT2,
            OP_PORTTEST,
            OP_HASHSETREQUEST2,
            OP_HASHSETANSWER2,
        ];
        let opcodes = [
            OP_EMBER_SOURCEEXCHANGE,
            OP_EMBER_CHAT_MSG,
            OP_EMBER_BROWSE_REQ,
            OP_EMBER_BROWSE_RES,
            OP_EMBER_FRIEND_REQ,
            OP_EMBER_KEEPALIVE,
            OP_EMBER_AUTH_CHALLENGE,
            OP_EMBER_AUTH_RESPONSE,
            OP_EMBER_HELLO,
            OP_EMBER_HELLOANSWER,
            OP_EMBER_XFER_REQ,
            OP_EMBER_XFER_ACK,
            OP_EMBER_FILE_OFFER,
            OP_EMBER_FILE_OFFER_ACK,
            OP_EMBER_EXT,
        ];
        let mut seen = std::collections::HashSet::new();
        for op in opcodes {
            assert!(seen.insert(op), "duplicate Ember opcode {op:#04x}");
        }
        for op in emule_opcodes {
            assert!(
                !seen.contains(&op),
                "Ember opcode {op:#04x} collides with an eMule opcode"
            );
        }
    }

    #[test]
    fn sx_hybrid_id_roundtrip_lowid_and_highid() {
        // HighID: the host-order IP must survive encode->wire->decode on every
        // SX version, and reconstruct the same IPv4.
        let ip = std::net::Ipv4Addr::new(1, 2, 3, 4);
        let host = u32::from(ip);

        // v1/v2 are sent byte-swapped (CreateSrcInfoPacket's htonl == to_be on
        // a LE host); the receiver reads the wire u32 little-endian.
        let read_v1 = u32::from_le_bytes(host.to_be_bytes());
        assert_eq!(source_exchange_hybrid_id(1, read_v1), host);
        assert_eq!(source_exchange_id_to_ipv4(1, read_v1), ip);

        // v3+ are sent verbatim (little-endian on the wire).
        let read_v3 = u32::from_le_bytes(host.to_le_bytes());
        assert_eq!(source_exchange_hybrid_id(3, read_v3), host);
        assert_eq!(source_exchange_id_to_ipv4(3, read_v3), ip);

        // LowID: a small server-assigned client id must still classify as
        // LowID after the round trip on every version. Before the fix, the
        // v1/v2 raw value (byte-swapped, hence large) was misread as a HighID.
        let lowid: u32 = 0x00AB_CDEF;
        assert!(lowid < 16_777_216);

        let lo_v1 = u32::from_le_bytes(lowid.to_be_bytes());
        assert_eq!(source_exchange_hybrid_id(1, lo_v1), lowid);
        assert!(source_exchange_hybrid_id(1, lo_v1) < 16_777_216);

        let lo_v4 = u32::from_le_bytes(lowid.to_le_bytes());
        assert_eq!(source_exchange_hybrid_id(4, lo_v4), lowid);
        assert!(source_exchange_hybrid_id(4, lo_v4) < 16_777_216);
    }

    #[test]
    fn file_identifier_roundtrip_preserves_optional_fields() {
        let ident = FileIdentifier {
            md4_hash: [0x11; 16],
            file_size: Some(123_456_789),
            aich_hash: Some([0x22; 20]),
        };

        let mut buf = Vec::new();
        ident.write_identifier(&mut buf);
        let mut cursor = Cursor::new(buf.as_slice());
        let parsed = FileIdentifier::read_identifier(&mut cursor).unwrap();

        assert_eq!(parsed, ident);
    }

    #[test]
    fn parse_hello_packet_roundtrip_preserves_core_capabilities() {
        let user_hash = [0x33; 16];
        let opts = HelloOptions {
            udp_port: 4672,
            kad_port: 4672,
            supports_crypt_layer: true,
            requests_crypt_layer: true,
            requires_crypt_layer: false,
            supports_direct_udp_callback: true,
            supports_captcha: false,
            server_ip: 0x0102_0304,
            server_port: 4661,
            kad_version: 0x09,
        };

        let tagged = crate::types::ed2k_nickname("ember", true);
        let payload =
            build_hello_with_buddy_opts(&user_hash, 0x7F00_0001, 4662, &tagged, None, &opts);
        let (parsed_hash, caps) = parse_hello_packet(&payload).unwrap();

        assert_eq!(parsed_hash, user_hash);
        assert_eq!(caps.peer_name, "ember", "an Ember reads another's name without the site tag");
        assert_eq!(caps.udp_port, 4672);
        assert_eq!(caps.kad_port, 4672);
        assert!(caps.supports_large_files);
        assert!(caps.supports_multi_packet);
        assert!(caps.supports_source_ex2);
        assert!(caps.supports_direct_udp_callback);
        assert_eq!(caps.extended_requests_ver, 2);
    }

    /// Both hellos store a name fit to show, and none at all as empty, which
    /// is what readers take as "no name given".
    #[test]
    fn a_peers_nickname_is_cleaned_where_it_is_parsed() {
        assert_eq!(clean_peer_nickname("\u{202E}ev\nil\u{200B} name\u{7}"), "evil name");
        assert_eq!(clean_peer_nickname("Pöttinger שלום"), "Pöttinger שלום");
        assert_eq!(clean_peer_nickname("\u{200B} \u{202E}"), "");
        assert_eq!(clean_peer_nickname(&"é".repeat(500)).chars().count(), 128);
        let tagged = format!("{}\u{200B}", crate::types::ed2k_nickname("ali\u{202E}ce", true));
        assert_eq!(clean_peer_nickname(&tagged), "alice");

        let hello = parse_ember_hello(&build_ember_hello(&[1u8; 16], "\u{202E}bob\u{7}", None)).unwrap();
        assert_eq!(hello.nickname, "bob");

        let mut caps = PeerCapabilities::default();
        harvest_mod_version_tag(&mut caps, 0x55, "Very\u{200B}CD\u{202E}".as_bytes());
        assert_eq!(caps.mod_version, "VeryCD");
    }

    #[test]
    fn parse_hello_harvests_mod_version_string_tag() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0x11u8; 16]);
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&4662u16.to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.push(0x82); // new-format string tag
        payload.push(0x55); // CT_MODVERSION
        let modv = b"VeryCD 080828";
        payload.extend_from_slice(&(modv.len() as u16).to_le_bytes());
        payload.extend_from_slice(modv);
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());

        let (_hash, caps) = parse_hello_answer(&payload).unwrap();
        assert_eq!(caps.mod_version, "VeryCD 080828");
        assert!(!caps.is_ember);
    }

    #[test]
    fn parse_hello_harvests_compact_mod_version_str_tag() {
        // eMule CTag::WriteNewEd2kTag encodes 1–16 char strings as
        // TAGTYPE_STRn | 0x80. "VeryCD 080828" is 13 bytes → STR13.
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0x11u8; 16]);
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&4662u16.to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.push(0x80 | 0x1D); // new-format STR13
        payload.push(0x55); // CT_MODVERSION
        payload.extend_from_slice(b"VeryCD 080828");
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());

        let (_hash, caps) = parse_hello_answer(&payload).unwrap();
        assert_eq!(caps.mod_version, "VeryCD 080828");
        assert!(!caps.is_ember);
    }

    #[test]
    fn parse_emule_info_roundtrip_preserves_flags() {
        // Reads the SecIdent global through `build_emule_info`; hold it steady
        // against the test that overrides it.
        let _secident = SecIdentOverride::hold();
        let caps = parse_emule_info(&build_emule_info(4672, true, None, None));

        assert_eq!(caps.udp_port, 4672);
        assert_eq!(caps.compression_ver, 1);
        assert_eq!(caps.extended_requests_ver, 2);
        assert!(caps.source_exchange_ver > 0);
    }

    /// `parse_emule_info` MUST NOT raise `is_ember` from `ET_MOD_VERSION`
    /// any more (vanilla eMule never emits the tag, and a peer that does
    /// is just a third-party mod identifying itself, not necessarily an
    /// Ember client). The single source of truth for is_ember is now
    /// `OP_EMBER_HELLO`.
    #[test]
    fn parse_emule_info_does_not_set_is_ember_from_mod_version() {
        // Hand-craft an EmuleInfo payload that includes a fake
        // ET_MOD_VERSION = "Ember 9.9.9" string tag — exactly what an old
        // Ember build (or a malicious client trying to impersonate one)
        // would send. parse_emule_info should record it in `mod_version`
        // for diagnostics but leave `is_ember = false`.
        let mut buf: Vec<u8> = Vec::new();
        buf.write_u8(0x32).unwrap();
        buf.write_u8(0x01).unwrap();
        buf.write_u32::<LittleEndian>(1).unwrap(); // 1 tag
                                                   // tag: type=0x02 (string), name_len=1, name_id=0x55 (ET_MOD_VERSION)
        buf.write_u8(0x02).unwrap();
        buf.write_u16::<LittleEndian>(1).unwrap();
        buf.write_u8(0x55).unwrap();
        let s = b"Ember 9.9.9";
        buf.write_u16::<LittleEndian>(s.len() as u16).unwrap();
        buf.write_all(s).unwrap();

        let caps = parse_emule_info(&buf);
        assert_eq!(
            caps.mod_version, "Ember 9.9.9",
            "mod_version is recorded for diagnostics"
        );
        assert!(
            !caps.is_ember,
            "is_ember must come from OP_EMBER_HELLO, not ET_MOD_VERSION"
        );
    }

    #[test]
    fn parse_emule_info_harvests_compact_mod_version_str_tag() {
        // Old-format EmuleInfo tag with TAGTYPE_STR6 ("VeryCD").
        let mut buf: Vec<u8> = Vec::new();
        buf.write_u8(0x32).unwrap();
        buf.write_u8(0x01).unwrap();
        buf.write_u32::<LittleEndian>(1).unwrap();
        buf.write_u8(0x16).unwrap(); // STR6
        buf.write_u16::<LittleEndian>(1).unwrap();
        buf.write_u8(0x55).unwrap();
        buf.write_all(b"VeryCD").unwrap();

        let caps = parse_emule_info(&buf);
        assert_eq!(caps.mod_version, "VeryCD");
        assert!(!caps.is_ember);
    }

    /// `OP_EMBER_HELLO` round-trip: the builder + parser must agree on the
    /// wire format including the optional ed25519 pubkey. This is the
    /// authoritative Ember peer-detection path now.
    #[test]
    fn ember_hello_roundtrip() {
        let hash = [0x42u8; 16];
        let pk = [0xAAu8; 32];
        let payload = build_ember_hello(&hash, "alice", Some(&pk));
        let parsed = parse_ember_hello(&payload).expect("must parse");
        assert_eq!(parsed.ember_hash, hash);
        assert_eq!(parsed.nickname, "alice");
        assert!(
            parsed.mod_version.starts_with("Ember "),
            "mod_version='{}'",
            parsed.mod_version
        );
        assert_eq!(parsed.ed25519_pubkey, Some(pk));

        // Built from the name the Hello carried, but an Ember peer is not
        // given the site tag that is only there for eMule users.
        let tagged = crate::types::ed2k_nickname("alice", true);
        assert_eq!(parse_ember_hello(&build_ember_hello(&hash, &tagged, None)).unwrap().nickname, "alice");

        let payload_nopk = build_ember_hello(&hash, "bob", None);
        let parsed_nopk = parse_ember_hello(&payload_nopk).expect("must parse");
        assert_eq!(parsed_nopk.ember_hash, hash);
        assert_eq!(parsed_nopk.nickname, "bob");
        assert_eq!(parsed_nopk.ed25519_pubkey, None);
    }

    /// The feature word rides after the pubkey, or after the nickname when
    /// there is none, and a hello from before 1.8.0 reads as no features.
    #[test]
    fn ember_hello_features_are_additive() {
        let hash = [0x42u8; 16];
        let pk = [0xAAu8; 32];
        for pubkey in [Some(&pk), None] {
            let payload = build_ember_hello(&hash, "alice", pubkey);
            let parsed = parse_ember_hello(&payload).expect("must parse");
            assert_eq!(parsed.features, EMBER_FEATURES);
            assert_eq!(parsed.ed25519_pubkey, pubkey.copied());

            // What a 1.7 build sends: the same fields, bit 1 clear and no word.
            let mut old = payload[..payload.len() - 4].to_vec();
            old[1] &= !EMBER_HELLO_FLAG_FEATURES;
            let parsed_old = parse_ember_hello(&old).expect("must parse");
            assert_eq!(parsed_old.features, 0);
            assert_eq!(parsed_old.ember_hash, parsed.ember_hash);
            assert_eq!(parsed_old.nickname, parsed.nickname);
            assert_eq!(parsed_old.ed25519_pubkey, parsed.ed25519_pubkey);

            // A truncated word costs the features, never the identity.
            let short = &payload[..payload.len() - 2];
            let parsed_short = parse_ember_hello(short).expect("must parse");
            assert_eq!(parsed_short.features, 0);
            assert_eq!(parsed_short.ed25519_pubkey, pubkey.copied());
        }
    }

    #[test]
    fn ember_xfer_req_roundtrip() {
        let request = EmberXferRequest {
            method: EmberXferMethod::ConnectBack,
            file_hash: [0x7Bu8; 16],
            tcp_port: 4662,
            nonce: [0x5Au8; 16],
        };
        let payload = build_ember_xfer_req(&request);
        assert_eq!(payload.len(), EMBER_XFER_REQ_LEN);
        assert_eq!(parse_ember_xfer_req(&payload), Some(request));
    }

    #[test]
    fn ember_xfer_ack_roundtrip() {
        let nonce = [0x11u8; 16];
        let payload = build_ember_xfer_ack(XFER_STATUS_DECLINED_NOT_SHARED, &nonce);
        assert_eq!(payload.len(), EMBER_XFER_ACK_LEN);
        assert_eq!(
            parse_ember_xfer_ack(&payload),
            Some((XFER_STATUS_DECLINED_NOT_SHARED, nonce))
        );
    }

    /// A truncated, wrong-version, or unknown-method payload must parse as
    /// `None` so the receiver declines instead of acting on a guess. An
    /// unknown method in particular is how a future coordinated-hole-punch
    /// method reaches an older peer.
    #[test]
    fn ember_xfer_req_rejects_malformed_and_unknown_method() {
        let request = EmberXferRequest {
            method: EmberXferMethod::ConnectBack,
            file_hash: [0x01u8; 16],
            tcp_port: 1,
            nonce: [0x02u8; 16],
        };
        let good = build_ember_xfer_req(&request);

        assert_eq!(parse_ember_xfer_req(&good[..good.len() - 1]), None);
        assert_eq!(parse_ember_xfer_req(&[]), None);

        let mut wrong_version = good.clone();
        wrong_version[0] = 0x02;
        assert_eq!(parse_ember_xfer_req(&wrong_version), None);

        let mut unknown_method = good;
        unknown_method[1] = 0xFE;
        assert_eq!(parse_ember_xfer_req(&unknown_method), None);
    }

    #[test]
    fn ember_file_offer_roundtrip() {
        let offer = EmberFileOffer {
            file_hash: [0x33u8; 16],
            file_size: 4_294_967_296, // deliberately over u32 to prove 64-bit sizing
            file_name: "holiday video.mkv".to_string(),
            ember_file_hash: None,
            friends_only: false,
        };
        let payload = build_ember_file_offer(&offer);
        assert_eq!(parse_ember_file_offer(&payload), Some(offer));
    }

    #[test]
    fn ember_file_offer_roundtrip_with_digest() {
        let offer = EmberFileOffer {
            file_hash: [0x55u8; 16],
            file_size: 12,
            file_name: "clip.mp4".to_string(),
            ember_file_hash: Some([0xABu8; 32]),
            friends_only: false,
        };
        let payload = build_ember_file_offer(&offer);
        assert_eq!(parse_ember_file_offer(&payload), Some(offer));
        // Pre-trailer parsers stop at the declared name; the digest is extra.
        let without = &payload[..payload.len() - 32];
        let parsed = parse_ember_file_offer(without).expect("legacy body still parses");
        assert_eq!(parsed.file_name, "clip.mp4");
        assert_eq!(parsed.ember_file_hash, None);
    }

    #[test]
    fn ember_file_offer_friends_only_flag_round_trips_with_and_without_digest() {
        for digest in [None, Some([0xCDu8; 32])] {
            let offer = EmberFileOffer {
                file_hash: [0x66u8; 16],
                file_size: 99,
                file_name: "private.flac".to_string(),
                ember_file_hash: digest,
                friends_only: true,
            };
            let payload = build_ember_file_offer(&offer);
            assert_eq!(parse_ember_file_offer(&payload), Some(offer));
        }
    }

    /// A parser that predates the flags byte reads the same hash, name and
    /// digest; one that knows it reads a flagless offer as unrestricted.
    #[test]
    fn ember_file_offer_flag_is_invisible_to_older_parsers() {
        let restricted = EmberFileOffer {
            file_hash: [0x77u8; 16],
            file_size: 5,
            file_name: "x.bin".to_string(),
            ember_file_hash: None,
            friends_only: true,
        };
        let payload = build_ember_file_offer(&restricted);
        // What a pre-flag build sees: everything up to the digest slot.
        let pre_flag = &payload[..payload.len() - 1];
        let parsed = parse_ember_file_offer(pre_flag).expect("pre-flag body parses");
        assert_eq!(parsed.file_hash, restricted.file_hash);
        assert_eq!(parsed.ember_file_hash, None);
        assert!(!parsed.friends_only);

        let public = EmberFileOffer {
            friends_only: false,
            ..restricted
        };
        let public_payload = build_ember_file_offer(&public);
        assert_eq!(public_payload.len(), EMBER_FILE_OFFER_MIN_LEN + "x.bin".len());
        assert!(!parse_ember_file_offer(&public_payload).unwrap().friends_only);
    }

    #[test]
    fn ember_file_offer_ack_roundtrip() {
        let file_hash = [0x44u8; 16];
        let payload = build_ember_file_offer_ack(OFFER_STATUS_DECLINED, &file_hash);
        assert_eq!(payload.len(), EMBER_FILE_OFFER_ACK_LEN);
        assert_eq!(
            parse_ember_file_offer_ack(&payload),
            Some((OFFER_STATUS_DECLINED, file_hash))
        );
    }

    /// The name is attacker-controlled length-prefixed data, so a declared
    /// length that overruns the buffer must be rejected rather than panicking
    /// or reading adjacent bytes.
    #[test]
    fn ember_file_offer_rejects_malformed_payloads() {
        let offer = EmberFileOffer {
            file_hash: [0x01u8; 16],
            file_size: 10,
            file_name: "a.bin".to_string(),
            ember_file_hash: None,
            friends_only: false,
        };
        let good = build_ember_file_offer(&offer);

        assert_eq!(parse_ember_file_offer(&[]), None);
        assert_eq!(parse_ember_file_offer(&good[..good.len() - 1]), None);

        let mut wrong_version = good.clone();
        wrong_version[0] = 0x02;
        assert_eq!(parse_ember_file_offer(&wrong_version), None);

        // Declared name length far beyond what the payload actually carries.
        let mut overrun = good.clone();
        overrun[25] = 0xFF;
        overrun[26] = 0x00;
        assert_eq!(parse_ember_file_offer(&overrun), None);

        // Invalid UTF-8 in the name must not surface as a lossy string.
        let mut bad_utf8 = good;
        let name_at = 1 + 16 + 8 + 2;
        bad_utf8[name_at] = 0xFF;
        assert_eq!(parse_ember_file_offer(&bad_utf8), None);
    }

    /// An over-long name is truncated on a char boundary, so a multi-byte
    /// glyph can never be split across the length prefix.
    #[test]
    fn ember_file_offer_truncates_long_names_on_char_boundary() {
        let offer = EmberFileOffer {
            file_hash: [0u8; 16],
            file_size: 1,
            // 3 bytes per char, so the cap lands mid-character if unguarded.
            file_name: "日".repeat(400),
            ember_file_hash: None,
            friends_only: false,
        };
        let payload = build_ember_file_offer(&offer);
        let parsed = parse_ember_file_offer(&payload).expect("truncated name still parses");
        assert!(parsed.file_name.len() <= EMBER_OFFER_MAX_NAME_LEN);
        assert!(parsed.file_name.chars().all(|c| c == '日'));
    }

    /// The opcodes must stay inside the Ember-private `OP_EMULEPROT` range
    /// that vanilla eMule ignores, and must not collide with an existing one.
    #[test]
    fn ember_xfer_opcodes_are_distinct_and_private() {
        let taken = [
            OP_EMBER_SOURCEEXCHANGE,
            OP_EMBER_CHAT_MSG,
            OP_EMBER_BROWSE_REQ,
            OP_EMBER_BROWSE_RES,
            OP_EMBER_FRIEND_REQ,
            OP_EMBER_KEEPALIVE,
            OP_EMBER_AUTH_CHALLENGE,
            OP_EMBER_AUTH_RESPONSE,
            OP_EMBER_HELLO,
            OP_EMBER_HELLOANSWER,
        ];
        for op in [OP_EMBER_XFER_REQ, OP_EMBER_XFER_ACK] {
            assert!(op >= 0xF0, "op 0x{op:02X} is outside the Ember range");
            assert!(!taken.contains(&op), "op 0x{op:02X} collides");
        }
        assert_ne!(OP_EMBER_XFER_REQ, OP_EMBER_XFER_ACK);
    }

    #[test]
    fn a_dialer_sends_mule_info_only_to_legacy_peers_and_ember_1_6() {
        let mut emule_hash = [0u8; 16];
        emule_hash[5] = 14;
        emule_hash[14] = 111;
        let hello = |update: u8| PeerCapabilities {
            emule_version_byte: 0x99,
            emule_version_min: 50,
            version_update: update,
            ..Default::default()
        };
        assert!(!dialer_needs_mule_info(&emule_hash, &hello(0)), "eMule 0.50a, Ember 1.7");
        assert!(dialer_needs_mule_info(&emule_hash, &hello(1)), "Ember 1.6.x");
        assert!(
            dialer_needs_mule_info(&emule_hash, &PeerCapabilities::default()),
            "a Hello without CT_EMULE_VERSION"
        );
        assert!(
            !dialer_needs_mule_info(&[0u8; 16], &PeerCapabilities::default()),
            "not an eMule user hash"
        );
    }

    /// Anti-leecher contract: the public Hello our `build_hello_with_buddy_opts`
    /// produces MUST have a zero high byte in CT_EMULE_VERSION. Mods like
    /// NeoMule/MorphXT/Xtreme/ScarAngel treat any non-zero high byte as a
    /// third-party spoofing client and silently queue-ban us — exactly the
    /// failure mode we observed in the wild before this fix.
    #[test]
    fn hello_ct_emule_version_high_byte_is_zero() {
        let user_hash = [0x33; 16];
        let opts = HelloOptions {
            udp_port: 4672,
            kad_port: 4672,
            supports_crypt_layer: true,
            requests_crypt_layer: true,
            requires_crypt_layer: false,
            supports_direct_udp_callback: false,
            supports_captcha: false,
            server_ip: 0,
            server_port: 0,
            kad_version: 0x09,
        };
        let payload =
            build_hello_with_buddy_opts(&user_hash, 0x1234_5678, 4662, "ember", None, &opts);
        let (_hash, caps) = parse_hello_packet(&payload).unwrap();
        assert_eq!(
            caps.compatible_client, 0,
            "CT_EMULE_VERSION high byte (compatible_client) MUST be 0 in Hello to match vanilla eMule and avoid anti-leecher queue bans",
        );
    }

    /// Tag-count contract: vanilla eMule's `SendMuleInfoPacket` writes
    /// exactly 7 ET_ tags. We must do the same — adding extra tags
    /// (`ET_COMPATIBLECLIENT`, `ET_MOD_VERSION`, custom Ember tags) makes
    /// us look like a third-party client to anti-leecher mods.
    #[test]
    fn emule_info_has_exactly_seven_tags() {
        let _secident = SecIdentOverride::hold();
        let payload = build_emule_info(4672, true, None, None);
        // Layout: version(1) + protocol(1) + tag_count(u32) + tags
        assert_eq!(
            payload[0], 0x99,
            "version byte must be eMule's 'version is in the Hello tag' sentinel; \
             a real version byte here overwrites the receiver's 0x99 and trips \
             anti-leecher fake-eMule detection"
        );
        assert_eq!(payload[1], 0x01, "protocol marker");
        let tag_count = u32::from_le_bytes([payload[2], payload[3], payload[4], payload[5]]);
        assert_eq!(tag_count, 7, "must match eMule SendMuleInfoPacket exactly");
    }

    #[test]
    fn ed2k_part_count_for_size_matrix() {
        assert_eq!(ed2k_part_count_for_size(0), 0);
        assert_eq!(ed2k_part_count_for_size(1), 1);
        assert_eq!(ed2k_part_count_for_size(PARTSIZE), 1);
        assert_eq!(ed2k_part_count_for_size(PARTSIZE + 1), 2);
        assert_eq!(ed2k_part_count_for_size(PARTSIZE * 2), 2);
        assert_eq!(ed2k_part_count_for_size(PARTSIZE * 2 + 1), 3);
    }

    #[test]
    fn ed2k_wire_part_count_matches_emule() {
        // eMule GetED2KPartCount() = floor(size/PARTSIZE) + 1
        assert_eq!(ed2k_wire_part_count(0), 0);
        assert_eq!(ed2k_wire_part_count(1), 1);
        // Key difference from ed2k_part_count_for_size: exact multiples get +1
        assert_eq!(ed2k_wire_part_count(PARTSIZE), 2);
        assert_eq!(ed2k_wire_part_count(PARTSIZE + 1), 2);
        assert_eq!(ed2k_wire_part_count(PARTSIZE * 2), 3);
        assert_eq!(ed2k_wire_part_count(PARTSIZE * 2 + 1), 3);
    }

    #[test]
    fn reask_ping_hash_only_layout_is_udp_v1_v2() {
        let hash = [0x11u8; 16];
        let reask = parse_reask_file_ping(&hash).unwrap();
        assert_eq!(reask.file_hash, hash);
        assert_eq!(reask.completed_parts, None);
        assert_eq!(reask.complete_sources, None);
    }

    /// `UDPReaskForDownload` for UDP v3: hash + complete-source count and no
    /// part status. Read as a part count, the count demanded a bitmap and
    /// trailing u16 that are not there and every v3 reask was dropped.
    #[test]
    fn reask_ping_hash_and_complete_count_layout_is_udp_v3() {
        let hash = [0x22u8; 16];
        let mut payload = hash.to_vec();
        payload.extend_from_slice(&7u16.to_le_bytes());
        let reask = parse_reask_file_ping(&payload).unwrap();
        assert_eq!(reask.file_hash, hash);
        assert_eq!(reask.completed_parts, None, "a v3 sender gets a rank-only ack");
        assert_eq!(reask.complete_sources, Some(7));
    }

    #[test]
    fn reask_ping_part_status_layout_is_udp_v4() {
        let hash = [0x33u8; 16];
        let size = PARTSIZE * 2 + 1;
        let payload = build_reask_file_ping(&hash, size, 9, Some(&[true, false, true])).unwrap();
        assert_eq!(payload.len(), 16 + 2 + 1 + 2);
        let reask = parse_reask_file_ping(&payload).unwrap();
        assert_eq!(reask.file_hash, hash);
        assert_eq!(reask.completed_parts, Some(vec![true, false, true]));
        assert_eq!(reask.complete_sources, Some(9));

        // A complete file's sender writes a zero part count and no bitmap.
        let mut zero = hash.to_vec();
        zero.extend_from_slice(&0u16.to_le_bytes());
        zero.extend_from_slice(&4u16.to_le_bytes());
        let reask = parse_reask_file_ping(&zero).unwrap();
        assert_eq!(reask.completed_parts, Some(vec![]));
        assert_eq!(reask.complete_sources, Some(4));

        let mut truncated = hash.to_vec();
        truncated.extend_from_slice(&[0, 0, 0]);
        assert!(parse_reask_file_ping(&truncated).is_err());
    }

    #[test]
    fn reask_ack_for_a_complete_file_writes_a_zero_part_count() {
        let ack = build_reask_ack(PARTSIZE * 3, Some(12), Some(&[])).unwrap();
        assert_eq!(ack, vec![0, 0, 12, 0]);
        let parsed = parse_reask_ack(&ack).unwrap();
        assert_eq!(parsed.rank, Some(12));
        assert_eq!(parsed.available_parts, Some(vec![]));

        assert_eq!(build_reask_ack(PARTSIZE * 3, Some(12), None).unwrap(), vec![12, 0]);
    }

    #[test]
    fn reask_bitmaps_never_set_the_phantom_part_of_an_exact_multiple() {
        let size = PARTSIZE * 8;
        assert_eq!(ed2k_wire_part_count(size), 9);
        let all = vec![true; 9];

        let ack = build_reask_ack(size, Some(1), Some(&all)).unwrap();
        assert_eq!(ack, vec![9, 0, 0xFF, 0x00, 1, 0]);
        let parsed = parse_reask_ack(&ack).unwrap();
        assert_eq!(parsed.available_parts.unwrap().iter().filter(|p| **p).count(), 8);

        let ping = build_reask_file_ping(&[0u8; 16], size, 0, Some(&all)).unwrap();
        assert_eq!(&ping[16..20], &[9, 0, 0xFF, 0x00]);
    }

    /// The opcodes a stock eMule actually browses with. Getting any of these
    /// numbers wrong is indistinguishable from not implementing them: eMule's
    /// dispatcher logs and returns for an opcode it has no case for, so the
    /// asker simply waits forever.
    #[test]
    fn shared_directory_browse_opcodes_match_emule() {
        assert_eq!(OP_ASKSHAREDDIRS, 0x5D);
        assert_eq!(OP_ASKSHAREDFILESDIR, 0x5E);
        assert_eq!(OP_ASKSHAREDDIRSANS, 0x5F);
        assert_eq!(OP_ASKSHAREDFILESDIRANS, 0x60);
        // Sent verbatim on the wire, so it is a protocol constant rather than
        // a label (`Opcodes.h:241`).
        assert_eq!(OP_OTHER_SHARED_FILES, "!Other");
    }

    /// A directory name is a bare ed2k string — `u16` length then bytes — and
    /// the answer echoes back exactly what the asker sent, which is what it
    /// keys its pending request on.
    #[test]
    fn ed2k_strings_round_trip_and_reject_truncation() {
        let mut buf = Vec::new();
        write_ed2k_string(&mut buf, "Movies");
        assert_eq!(&buf[..2], &6u16.to_le_bytes());
        assert_eq!(read_ed2k_string(&buf).as_deref(), Some("Movies"));

        // Non-ASCII survives, since folder names routinely are.
        let mut utf8 = Vec::new();
        write_ed2k_string(&mut utf8, "Música");
        assert_eq!(read_ed2k_string(&utf8).as_deref(), Some("Música"));

        // A length that runs past the payload must not read adjacent bytes.
        let mut short = Vec::new();
        write_ed2k_string(&mut short, "Movies");
        short.truncate(5);
        assert_eq!(read_ed2k_string(&short), None);
        assert_eq!(read_ed2k_string(&[]), None);

        // Invalid UTF-8 misses rather than being lossily mangled into a name
        // that might match a different directory.
        assert_eq!(read_ed2k_string(&[2, 0, 0xFF, 0xFE]), None);
    }

    /// eMule sets `m_bEmuleProtocol` in exactly two places: a Hello carrying
    /// `CT_EMULE_VERSION` (`BaseClient.cpp:661-664`, where that one tag *is*
    /// the test and every other eMule tag is optional) and a parsed EmuleInfo
    /// (`:884`). Everything sent on `OP_EMULEPROT` is gated on the result, so
    /// a false positive here means talking extended protocol at a client that
    /// cannot read it.
    #[test]
    fn ext_protocol_is_claimed_only_where_emule_claims_it() {
        let _secident = SecIdentOverride::hold();
        let user_hash = [0x11u8; 16];
        let hello = build_hello_with_buddy_opts(
            &user_hash,
            0x1234_5678,
            4662,
            "ember",
            None,
            &HelloOptions::default_for_udp_port(4672),
        );
        let (_, caps) = parse_hello_packet(&hello).unwrap();
        assert!(
            caps.ext_protocol,
            "our own Hello carries CT_EMULE_VERSION, so a peer must read us as a mule"
        );

        // A bare eDonkey Hello: user hash, client id, port, zero tags, then
        // the trailing server address. No CT_EMULE_VERSION anywhere.
        let mut plain = Vec::new();
        plain.extend_from_slice(&user_hash);
        plain.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        plain.extend_from_slice(&4662u16.to_le_bytes());
        plain.extend_from_slice(&0u32.to_le_bytes());
        plain.extend_from_slice(&0u32.to_le_bytes());
        plain.extend_from_slice(&0u16.to_le_bytes());
        let (_, plain_caps) = parse_hello_answer(&plain).unwrap();
        assert!(
            !plain_caps.ext_protocol,
            "a Hello with no CT_EMULE_VERSION is eMule's `bIsMule == false`"
        );

        // Receiving an EmuleInfo at all is the other half, whatever its tags
        // turn out to say.
        let info = build_emule_info(4672, true, None, None);
        assert!(parse_emule_info(&info).ext_protocol);

        // Either packet alone is enough, and the flag latches through a merge
        // in whichever order the two arrive.
        let mut merged = plain_caps.clone();
        merge_caps(&mut merged, parse_emule_info(&info));
        assert!(merged.ext_protocol);
    }

    #[test]
    fn empty_0x93_is_queue_full_not_a_multipacket_answer() {
        assert_eq!(OP_QUEUEFULL, OP_MULTIPACKETANSWER);
        let err = parse_multipacket_answer(&[], OP_MULTIPACKETANSWER).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
