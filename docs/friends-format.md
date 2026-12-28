# Friends: formats and the rules that keep builds talking

What every Ember build sends and reads between friends, and the rules for
changing it. `channels-format.md` is the same for Channels. From 1.8.2 these
formats are frozen: what follows may only grow in the ways each section
allows, and a retired number is never reused.

The code is the authority; this file says where to look and why things are
the way they are. Opcodes and sub-types are in
`src-tauri/src/network/ed2k/messages.rs`, the chat crypto in
`src-tauri/src/network/ember/crypto.rs`.

## The session

A friend session is an eD2K TCP connection (or the same handshake over a
relayed or QUIC transport) wrapped in a Noise stream:
`Noise_IK_25519_ChaChaPoly_BLAKE2s`, prologue `ember-secure-friend-stream-v2\0`
(`ed2k/secure_stream.rs`). The static keys are the two friends' Ed25519
identity keys in X25519 form, so the handshake is also the proof of
possession every friend privilege rests on. Chat, browse, offers and every
sub-type below are accepted only on such a session, and only from someone on
the friend list (`friend_privileges_allowed`), except the three verdicts at
the end of the sub-type table, which need the proof of possession alone.

Inside it, frames are ordinary eD2K packets: `OP_EMULEPROT (0xC5) || len(4,
LE) || opcode(1) || payload`. Ember's opcodes:

| Opcode | Name | What it carries |
| --- | --- | --- |
| `0xF0` | `OP_EMBER_SOURCEEXCHANGE` | EPX source exchange (not friend-only) |
| `0xF1` | `OP_EMBER_CHAT_MSG` | A chat message: its text, sealed (below) |
| `0xF2` | `OP_EMBER_BROWSE_REQ` | Browse request; `EBR2` adds a filter |
| `0xF3` | `OP_EMBER_BROWSE_RES` | Browse answer, `EBR1`, digests, then `EBD1` details for a peer that reads them |
| `0xF4` | `OP_EMBER_FRIEND_REQ` | Friend request (the sender's nickname) |
| `0xF5` | `OP_EMBER_KEEPALIVE` | Liveness only |
| `0xF6`, `0xF7` | `OP_EMBER_AUTH_CHALLENGE`, `_RESPONSE` | The retired v1 proof of possession |
| `0xF8`, `0xF9` | `OP_EMBER_HELLO`, `_HELLOANSWER` | Identity, nickname, public key, feature word |
| `0xFA`, `0xFB` | `OP_EMBER_XFER_REQ`, `_ACK` | Ask a friend to dial us for a file |
| `0xFC`, `0xFD` | `OP_EMBER_FILE_OFFER`, `_ACK` | Offer a shared file, and the answer |
| `0xFF` | `OP_EMBER_EXT` | The extension envelope: `sub_type(1) || body` |

`OP_EMBER_EXT` took the last free code in the `OP_EMULEPROT` space (`0xFE` is
eMule's `OP_PORTTEST`). **Everything added from here is an `OP_EMBER_EXT`
sub-type.** A build that does not know a sub-type ignores it; that is the
whole compatibility story, so a new sub-type must mean nothing harmful when
ignored, or go only to a peer that announced it reads it (feature bits,
below).

## Extension sub-types

"Sealed" means the body is a chat envelope (below) over a plaintext that
starts with the magic shown, so no envelope can be taken for another kind
under the same key.

| Sub-type | Name | Body | An older build |
| --- | --- | --- | --- |
| `0x01` | `RELAY_OFFER` | Signed relay attestations | ignores it |
| `0x02` | `FRIEND_RETRACT` | Empty: we withdraw our pending request | ignores it |
| `0x03` | `CHAT_TYPING` | Sealed: one status byte | ignores it |
| `0x04` | `CHAT_READ` | Sealed: body hash (16), or body hash and message id (32) | ignores it |
| `0x05` | `DHT_CONTACT_REQ` | Our DHT node id, or empty | ignores it |
| `0x06` | `DHT_CONTACTS` | A DHT wire contact list | ignores it |
| `0x07` | `FRIEND_DECLINE` | Empty: we refuse their pending request | ignores it |
| `0x08`–`0x0A` | `ATTACH_OFFER`, `_REPLY`, `_CANCEL` | `ATTACH_VERSION` (1) bodies, `network/ember/attach.rs` | lets the offer lapse |
| `0x0B` | `BROWSE_SCOPE` | Which browse entries are friends-only | lists them as public |
| `0x0C` | `BROWSE_SUMMARY` | How many files an uncapped listing holds | cannot tell it was cut |
| `0x0D` | `DHT_MEET` | UDP port, answer flag, Noise static key | ignores it |
| `0x0E` | `BROWSE_SCOPE_AWARE` | Empty: we read `BROWSE_SCOPE` | gets no friends-only entries |
| `0x0F` | `CHAT_EXPIRE` | Sealed `EXP1`: a disappearing timer, by body hash or transfer id | keeps its copy |
| `0x10` | `MAILBOX_AWARE` | One byte: we collect from the chat mailbox | is never left mail |
| `0x11` | `CHAT_ID` | Sealed `CID1`: the mailbox id of the message that follows | may show it twice |
| `0x12` | `ATTACH_WAITS` | Empty, or `ATTACH_VERSION || xfer_id` | offers lapse at five minutes |
| `0x13` | `STATUS` | Sealed `STA1`: online, away or busy | shows us online |
| `0x14` | `FEED_HEAD` | A signed feed head | sees it at its next lookup |
| `0x15`, `0x16` | `KEY_LINK_CHALLENGE`, `_PROOF` | eD2K sessions only: ties a user hash to an Ember key | never links |
| `0x17` | `FEATURES` | `u32` LE feature bits, plaintext | logs and ignores it |
| `0x18` | `CHAT_META` | Sealed `CMT1`: what the next message is (below) | never gets it |
| `0x19` | `CHAT_EDIT` | Sealed `CED1`: a new text for a message, by id | never gets it |
| `0x1A` | `CHAT_REACT` | Sealed `CRX1`: a reaction to a message, by id | never gets it |
| `0x1B` | `FRIEND_REMOVED` | Empty: we removed them | goes on sending, unread |

`FRIEND_RETRACT`, `FRIEND_DECLINE` and `FRIEND_REMOVED` are verdicts on the
friendship. Each is sent over a dial of its own (`friend_connect.rs`,
`send_friend_request_verdict`), over the server relay when no dial reaches
them (`send_friend_verdict_over_relay`), or on a session the other side opens
to us while it is owed (`friends.rs`, `answer_owed_verdicts`). A withdrawal
and a decline are each followed by a removal, for a side that already holds
the friendship as mutual. Each is retried
from a queue for up to a week, and taken on the proof of possession alone,
because the receiver may no longer count the sender as a friend. None of them can ever remove a friendship on
the receiving side: a retraction clears a pending request, a decline a
one-sided row, and a removal turns a mutual row one-sided.

## Feature bits

A `u32`, little-endian, sent in `OP_EMBER_HELLO` (flag `0x02`) and in
`EMBER_EXT_FEATURES` when a session comes up. A bit is set only beside the
code that answers it.

| Bit | Name | The sender reads |
| --- | --- | --- |
| 0 | `FILTERED_BROWSE` | `EBR2` filtered browse requests |
| 1 | `SECURE_PUSH_GRANT` | A slot grant over a secure friend dial |
| 2 | `BROWSE_DETAILS` | A browse answer's `EBD1` details |
| 3 | `CHAT_V2` | `CHAT_META`, `CHAT_EDIT`, `CHAT_REACT`, a 32-byte `CHAT_READ`, a mailbox reply |

The receiver keeps `CHAT_V2` per friend (`friend_chat_caps.chat_v2`), so what
waits for a friend who is offline takes the form they last said they read.
Chat queued for a friend waits, as a session comes up, for that session's
`EMBER_EXT_FEATURES`, and goes in whichever form it then names; if none comes
(a build before 1.8.0), a retry a few seconds later sends the older form. A
session that only delivers a verdict, such as a removal notice, never
announces features and ends before that retry, so nothing queued is sent into
it.

## Chat messages

**The envelope.** `version(1) || nonce(24) || ciphertext||tag`, XChaCha20-
Poly1305, the version byte bound in as associated data so it cannot be
flipped between two live formats. Version 1 is the only one. The key is
HKDF-SHA256 (info `ember-friend-chat-v1`) over the static X25519 exchange of
the two identity keys: the same in both directions, which is why every sealed
plaintext names its kind with a magic and the mailbox binds its box inside
the seal. A payload that does not decrypt is dropped, never shown.

**A message** is `OP_EMBER_CHAT_MSG` with the sealed UTF-8 text and nothing
else, at most 4096 bytes. Every build reads that, so it stays the carrier of
the text for good. What a message is beyond its text rides in a frame just
ahead of it:

- To a friend that announced `CHAT_V2`: `CHAT_META`, plaintext
  `CMT1 || msg_id(16)` followed by fields `tag(1) || len(1) || value`. A reader
  skips a tag it does not know and drops a meta whose known field has the
  wrong length. Tag 1 is the id of the message this one answers (16 bytes),
  tag 2 the sender's disappearing timer in seconds (4, LE). New fields take
  new tags; a tag's meaning never changes.
- To anyone else: `CHAT_ID` ahead when the message was also left in the
  mailbox, and `CHAT_EXPIRE` after when it carries a timer, both naming the
  message by its id or by its body hash (BLAKE3-16 of the text).

Every message we send has a random 16-byte id, chosen when it is queued and
used by the mailbox copy as well, so a friend who receives both shows it
once. A message from a build that predates ids has none, and nothing can
reply to, edit or react to it.

**Read receipts** name the newest message read: by body hash, and to a
`CHAT_V2` friend by id as well (`hash || msg_id`). The id wins where it
resolves; two messages with the same text are two ids.

**Edits.** `CHAT_EDIT`, plaintext `CED1 || target(16) || text`. The sender may
edit only its own message, for 15 minutes after sending it (the window
Channels use). The receiver applies it only to a message that sender sent
it, and only within 8 days of receiving it: the week an edit may wait in the
sender's outbox, and a day besides. The text is sanitised and capped as a
message is; the message keeps its id and its place.

**Reactions.** `CHAT_REACT`, plaintext `CRX1 || target(16) || code(1)`, room
after it for fields a later build appends. Codes 1 to 20 are the curated
reactions Channels use; 0 withdraws. Each side holds at most one reaction on
the other side's message, never on its own.

Edits and reactions made while the friend is offline wait in
`chat_signal_outbox` for up to a week and go when a `CHAT_V2` session comes
up. Each says what the row says when it is sent, so only the last edit or
reaction goes, and no edited text waits anywhere unencrypted. They do not go
through the mailbox.

## The chat mailbox

For a friend who is offline. A box is one sender's channel to one recipient
for one UTC day: `derive_pairwise_capability` over purpose
`chat-mailbox-v1\0 || recipient_pubkey`, which both friends compute and
nobody else can. An entry is sealed as above over `MBX1 || box(32) || kind(1)
|| body_len(2, LE) || body`, padded to 512, 1024, 2048 or 4608 bytes, so its
length shows only as one of those. The server (`rendezvous-server/src/
chat_mailbox.rs`) stores opaque blobs for a week and parses nothing.

| Kind | Body |
| --- | --- |
| 1 Message | `msg_id(16) || ttl_secs(4, LE) || text` |
| 2 Receipt | Up to 200 collected `msg_id`s |
| 3 Decline | Room mail only: `at(8, LE)` |
| 4 Reply | `msg_id(16) || ttl_secs(4, LE) || reply_to(16) || text`; only for a `CHAT_V2` friend |

A collector drops a kind it does not know, so a new kind goes only to a
friend that announced it reads it.

## Forward secrecy, decided

Live chat rides the Noise IK session, whose transport keys come from fresh
ephemeral keys (its `ee` and `se`): a recording of the session cannot be read
with an identity key stolen later. The chat envelope inside it uses the
static key and adds no forward secrecy of its own. Mailbox entries are sealed
with that static key alone, so whoever obtains either friend's identity key
while an entry still waits on the server, up to a week, can read it.

For 1.x this stands. A ratchet for the mailbox would be envelope version 2,
announced by a feature bit and sent only to friends that set it; the version
byte is already bound into the tag, so the two can coexist without a
downgrade.

## Friend Codes

`ember3:<Friend ID>:<public key>:<intro secret>`, lowercase hex
(`commands/peers.rs`): the identity hash (16 bytes), its Ed25519 key (32),
and a random secret that only someone given the code knows, which is what
lets them find our intro entry. `ember2:<Friend ID>:<public key>` and a bare
Friend ID are still read. Reset code replaces the secret.

## Presence

Friends find each other through the Rendezvous server (`rendezvous.rs`,
`rendezvous-server/src/main.rs`):

- `/register` keeps our identity's entry alive: id, port, address, public key
  and timestamp, signed by the identity key. Its optional `instance` is a
  random id for this run of Ember, outside the signature. The server answers
  `{"elsewhere": true}` when another instance registered the identity since
  this one last did, which is the same identity running on two devices; a
  first registration never is, so a restart is not taken for a second
  device. A server without the check answers with no body, which reads as
  false.
- Pairwise capabilities, one per friend and rotating every 15 minutes, hold
  the address only that friend can look up. The intro capability, derived
  from the intro secret, lets a holder of our `ember3:` code find us before
  we know their key. It also lets them offer us a relayed session under the
  envelope purpose `friend-request`, when nothing else reaches us: a few are
  taken at a time, for three minutes each, to hear the request or its
  withdrawal. A build that
  does not know the purpose ignores the offer.
- A server whose `/v4/protocol` answer has `"presence_batch": true` also takes
  several capabilities in one request: `/v4/presence/register-batch` (up to
  32) and `/v4/presence/lookup-batch` (up to 8). Each item is what the single
  request would carry and is answered on its own. Without the flag Ember
  sends them one at a time, as every released build does.

## What is frozen

From 1.8.2: every opcode and sub-type above keeps its number and its body;
`CHAT_ENVELOPE_VERSION` 1, its key context and the magics stay; `CHAT_META`
grows only by new tags; the mailbox grows only by new kinds sent to friends
that read them; feature bits keep their meaning. A change outside that needs
a new sub-type or kind, a feature bit to gate it, and an entry here.
