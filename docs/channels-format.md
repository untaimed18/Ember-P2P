# Channels: wire and DHT formats

The format spec for Channels, as frozen with 1.7.5
([post-1.7.4 item 4](archived-plans/post-1.7.4.md#4-a-short-format-spec); what is frozen is
listed at the end). It covers what goes over the gossip mesh, what is kept on
the Ember DHT, the friend-session sub-types frozen with them, and the Feeds
formats, frozen with 1.8.2. Every number here is read
from the code; identifiers are in backticks so they can be grepped. Where the
code does not settle a question, this file says so rather than guessing.

Code: gossip bodies and envelopes in
[`network/ember/channel.rs`](../src-tauri/src/network/ember/channel.rs), their
handling in [`network/channel_gossip.rs`](../src-tauri/src/network/channel_gossip.rs),
DHT records in [`network/ember/dht/publish.rs`](../src-tauri/src/network/ember/dht/publish.rs)
and their lifetimes in [`network/ember/dht/store.rs`](../src-tauri/src/network/ember/dht/store.rs).

All integers are little-endian. Offsets are in bytes, half-open (`1..17` is
sixteen bytes starting at 1).

---

## Layers

A room frame is three layers deep:

1. A DHT frame on the overlay: `MSG_CHANNEL_MSG` (`0x11`) carries a gossip
   envelope, `MSG_CHANNEL_RELAY` (`0x12`) carries a relay envelope wrapping
   one. Both ride the Ember DHT transport and its own `EMBER_DHT_VERSION`,
   which this file does not cover.
2. The **gossip envelope** (`ChannelGossip`, version `CHANNEL_MSG_VERSION`): a
   cleartext header, then a body sealed under the room's content key.
3. The **plaintext** inside the seal. Its first byte says what it is: a frame
   number below 64 (`*_PLAIN_VERSION` and the transfer `*_SEALED_VERSION`
   constants), or an extension frame (64 and up).

## Gossip envelope

`ChannelGossip::encode` / `decode`. The fixed header is `GOSSIP_HEADER_LEN`
(50) bytes; the sealed body follows.

| Offset | Len | Field | Notes |
| --- | --- | --- | --- |
| 0 | 1 | version | `CHANNEL_MSG_VERSION` = 1 |
| 1..17 | 16 | `channel_id` | `BLAKE3(channel_pubkey)[..16]` |
| 17..33 | 16 | `msg_id` | random per frame |
| 33 | 1 | `ttl` | hop budget; clamped on decode to `CHANNEL_MSG_TTL_DEFAULT` (8) |
| 34..42 | 8 | `timestamp` | `i64`, Unix seconds |
| 42..50 | 8 | `sender_counter` | `u64` |
| 50 | 1 | body version | `CHANNEL_MSG_VERSION` = 1, outside the seal |
| 51..75 | 24 | nonce | XChaCha20-Poly1305 |
| 75.. | n + 16 | ciphertext and tag | plaintext of `n` bytes |

`decode` refuses anything shorter than `GOSSIP_HEADER_LEN + 16`. The AAD is
`"ember-channel-gossip-v1\0" || channel_id || msg_id || sender_counter ||
timestamp` (`gossip_aad`). Neither version byte nor `ttl` is under the AEAD:
`ttl` has to change as the frame travels, which is why a relay can raise it
(see [post-1.7.4 item 8](archived-plans/post-1.7.4.md#8-an-authenticated-marker-on-catch-up-re-serves)
and kind 8's [admission rule](#admission-item-8), which is how 1.7.5 answers it).
`GOSSIP_ENVELOPE_OVERHEAD` (41) is the body version, nonce and tag.

## Relay envelope

`encode_channel_relay_envelope` / `decode_channel_relay_envelope`, carried in
`MSG_CHANNEL_RELAY` to an overlay contact that forwards it to a member it can
reach. The hop cannot open `inner`.

| Offset | Len | Field | Notes |
| --- | --- | --- | --- |
| 0 | 1 | version | `CHANNEL_RELAY_ENVELOPE_VERSION` = 1 |
| 1..17 | 16 | `channel_id` | must equal the inner frame's `channel_id` |
| 17..33 | 16 | `target_id` | the target's node id, `BLAKE3(member_pubkey)[..16]` |
| 33.. | rest | `inner` | an encoded gossip envelope; must be non-empty |

`CHANNEL_RELAY_ENVELOPE_HEADER` is 33. When `target_id` is our own node id,
`inner` is handled as gossip from the hop that relayed it.

## Envelope versions

Each envelope has exactly one version this build reads, tested by equality:
`gossip_envelope_version_supported` (outer header and sealed body alike),
`relay_envelope_version_supported`, and `epoch_envelope_version_supported`.

**Unknown gossip and relay versions.** A frame whose version is not read is
dropped, but no longer silently. `unread_envelope_room` takes byte 0 as the
version and bytes 1..17 as the room id; `note_unread_channel_envelope` then
records it against the room (`channel_newer_frames`, source `envelope` or
`relay`) and raises the room's "needs a newer Ember" banner. A v1 header
around a sealed body whose own version byte is unknown is noted the same way,
as `envelope`. Two limits, both deliberate:

- Only a hop on the room's roster counts, and only for a room this device is
  in. The frame is charged to the hop's per-frame budget first, like any
  other, because finding the room reads the database. The version byte is outside any seal, so anyone who has seen a room id
  in a gossip header could otherwise raise the banner there. A relay hop that
  is not a member goes unreported: that costs a banner, never a message.
- One row per room, source and version, and one database write per session
  for each (`NOTED_NEWER_ENVELOPES`). Dismissing the banner clears them;
  a member still sending them is noted again after Ember restarts.

**New rule for every future gossip and relay envelope version:** byte 0 stays
the version and bytes 1..17 stay the channel id. Builds from 1.7.4 on
read the room at that offset to show the notice; a version that moved it
would only go unreported. The same goes for the sealed body inside a v1
header: its byte 0 stays the body version.

**An unknown version is not relayed, by decision.** Item 3 of the post-1.7.3
plan asked whether it should be; 1.7.5 settled that it is not. Members only
pass on frames that open: `handle_inbound_channel_relay` forwards only for a
room we are in (`inbound_channel_relay_may_forward`), and refuses a frame that
does not open under one of the room's keys unless we are behind the room's
key; gossip is only fanned out after its body is read. That is what stops a
hop with a session using members to spread junk, and an unknown version cannot
be opened by definition, whatever a signed field announced. **Rule for every
later envelope version:** it is sent beside a v1 envelope carrying the same
content while builds that read only v1 are in the room, as chat v2 is sent
beside the legacy line (below), and only then on its own.

**Epoch-key envelope.** A member's sealed copy of one content-key epoch,
carried inside DHT record kind 5 (`seal_channel_key_epoch`):

| Offset | Len | Field |
| --- | --- | --- |
| 0 | 1 | `EPOCH_ENVELOPE_VERSION` = 1 |
| 1..25 | 24 | nonce |
| 25..73 | 48 | sealed 32-byte content key and tag |

`EPOCH_ENVELOPE_LEN` is 73. The AAD is `"ember-channel-key-epoch-v1\0" ||
channel_id || epoch`. Storers cannot open it, so `epoch_envelope_store_ok`
checks shape only: version 1 must be exactly 73 bytes; a later version is
kept on its leading byte with at least one byte after it, within the record
size every store enforces; version 0 is refused. A member that finds only a
version it cannot open for its own slot notes the room (`note_channel_newer_key`,
source `key`) instead of waiting for a key that will not come.

**A later epoch-envelope version needs a DHT key of its own.** A storer keeps
one record per publisher under a key, so a later version filed under
`epoch_key` replaces the v1 copy rather than sitting beside it, and members
still on v1 lose the key. A build that wants them to keep reading has to file
the new version under a different key and keep publishing v1 alongside.

## Plaintext frame numbers

The first byte of the opened plaintext. Numbers are never reused: a retired
number stays retired, so a peer still sending the old frame is refused rather
than misread. v1.6.x routes by this byte alone and drops a number it does
not know without scoring the hop (see the comment on `TYPING_PLAIN_VERSION`),
and fixed-length frames are decoded at exactly their length (every build so
far reads 17 only at 137 bytes), which is why each new frame got a new number
rather than a longer old one.

| No. | Constant | Status | What it is |
| --- | --- | --- | --- |
| 0 | — | unassigned | Nothing in the code says whether it was ever used |
| 1 | — | retired | Chat before it carried the author's signature |
| 2 | — | retired | Unsigned moderator action |
| 3 | — | retired | Unsigned sync request |
| 4, 5, 8 | — | retired | The withdrawn broadcast-attachment path; builds still running it are on the network |
| 6 | `HANDOFF_OFFER_PLAIN_VERSION` | in use | Handoff offer, signed by the channel key; 137 bytes |
| 7 | — | retired | Unsigned handoff-ready |
| 9 | `XFER_OFFER_PLAIN_VERSION` | read only | Transfer offer, readable by every member it passes; sent by 1.7.0 and earlier, and by 1.7.1 to 1.7.8 only on their user's say |
| 10 | `XFER_REPLY_PLAIN_VERSION` | in use | Accept or deny |
| 11 | `XFER_BLOCK_REQUEST_PLAIN_VERSION` | in use | Receiver asks for blocks |
| 12 | — | retired | Block with its payload sealed only by the room key |
| 13 | `XFER_CANCEL_PLAIN_VERSION` | in use | Either side gives up |
| 14 | `XFER_DONE_PLAIN_VERSION` | in use | Transfer complete |
| 15 | `CHAT_PLAIN_VERSION` | read only | Signed chat line; sent beside kind 64 from 1.7.5 to 1.7.8, read from older builds since ([Chat v2](#chat-v2-kinds-64-and-65)) |
| 16 | `MOD_ACTION_PLAIN_VERSION` | in use | Signed ban or unban; 130 bytes |
| 17 | `HANDOFF_READY_PLAIN_VERSION` | in use | Signed handoff-ready, exactly 137 bytes; nominees still send it beside 29 |
| 18 | `SYNC_REQUEST_PLAIN_VERSION` | in use | Signed catch-up request; 105 bytes |
| 19 | `CHAT_EDIT_PLAIN_VERSION` | read only | Revision of a line, signed by its author; sent beside kind 65 from 1.7.5 to 1.7.8, read from older builds since |
| 20 | `REACTION_PLAIN_VERSION` | in use | Batch of reactions |
| 21 | `XFER_BLOCK_DATA_SEALED_VERSION` | in use | Block encrypted to the recipient alone |
| 22 | `PRESENCE_BEACON_PLAIN_VERSION` | in use | Batch of signed [presence beacons](#presence-beacons-22) |
| 23 | `TYPING_PLAIN_VERSION` | in use | Typing indicator; one hop (`CHANNEL_TYPING_TTL` = 1), never stored or re-served |
| 24 | — | retired | Stream frame with ports and address under the room key only; never shipped |
| 25 | `XFER_STREAM_SEALED_VERSION` | in use | Transfer QUIC port, encrypted to the other end |
| 26 | `XFER_OFFER_SEALED_VERSION` | in use | Offer encrypted to the recipient |
| 27 | `ROOM_FRIEND_REQUEST_PLAIN_VERSION` | in use | Friend request addressed by a pairwise tag |
| 28 | `XFER_SEEN_PLAIN_VERSION` | in use | "Your sealed offer arrived and I can read it"; still sent to every sealed offer's sender for the sake of 1.7.1 to 1.7.8 ones, and ignored on arrival from 1.8.0 |
| 29 | `HANDOFF_READY_PROVEN_PLAIN_VERSION` | in use | Handoff-ready plus the successor key's signature; 201 bytes |
| 30 | `LIBRARY_REQUEST_PLAIN_VERSION` | in use (from 1.8.0) | [Room library](#room-libraries-30-31-and-kind-67) request, sealed to one member |
| 31 | `LIBRARY_ANSWER_PLAIN_VERSION` | in use (from 1.8.0) | The answer to a 30 |
| 32–63 | — | unassigned | The code says they "stay unassigned" |
| 64–255 | `EXT_KIND_MIN` and up | extension | See below |
| 66 | `EXT_KIND_PRIVATE_MESSAGE` | in use (from 1.7.5) | [Private message](#private-messages-kind-66), sealed to one member |
| 67 | `EXT_KIND_ROOM_LIBRARY` | in use (from 1.8.0) | A member's [room library](#room-libraries-30-31-and-kind-67) opening or closing |

The transfer frames (9, 10, 11, 13, 14, 21, 25, 26, 28) share a header,
`version(1) || sender(32) || target(32) || xfer_id(16)` (`XFER_HEADER_LEN`, 81),
and end in a 16-byte pairwise authenticator (`XFER_MAC_LEN`) under
`derive_xfer_key`. 25, 26 and 28 are only sent by 1.7.0 and later, so from
1.7.1 to 1.7.8 a sender took any of them from the recipient as proof that it
read sealed offers, and held no plain offer for it. 1.8.0 sends sealed offers
only and keeps no such record.

**Stamped transfer ids (from 1.8.0).** A sender mints `xfer_id` as
`E7 5B 0F FE || seconds(5, LE) || random(7)` (`mint_xfer_id`), so the id
dates its offer. No frame changes: the id was always 16 opaque bytes to every
build, and it sits in the header the pairwise authenticator covers, so a
member the offer is forwarded through can neither read past it nor rewrite the
time. A recipient drops a stamped offer older than `XFER_OFFER_TTL_SECS` plus
`CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS`, or ahead by more than the skew
(`xfer_offer_fresh`), which ends the replay of an offer once the recipient has
forgotten its transfer. An id from a sender before 1.8.0 is random, carries no
mark (one in 2^32 does by chance, and is dropped as stale), and is taken as
before. Forwarders learn when the offer was made, which its arrival already
told them to within a few seconds.

Retired numbers have no constant left in the code; the table is built from
the comments beside the live constants and from the test that the retired
attachment numbers are not read as transfers
(`xfer_frames_do_not_decode_as_each_other`).

### Presence beacons (22)

`encode_channel_presence_beacons` / `decode_channel_presence_beacons`:
`version(1) = 22 || count(1)`, then `count` entries of
`PRESENCE_BEACON_ENTRY_LEN` (105) bytes, then, where any entry has one, a
trailer of `count` key proofs of `PRESENCE_BEACON_PROOF_LEN` (8) bytes, zero
for an entry without. At most `PRESENCE_BEACON_BATCH_MAX` (10) entries, 9 with
proofs.

| Offset | Len | Field | Notes |
| --- | --- | --- | --- |
| 0 | 1 | `flags` | bit 0 (`0x01`) departed; bit 1 (`0x02`) signed off, from 1.9.2 |
| 1..33 | 32 | `member` | the member's Ed25519 key |
| 33..41 | 8 | `timestamp` | `i64`, Unix seconds, by the member's clock |
| 41..105 | 64 | `signature` | the member's |

The signature covers `"ember-channel-presence-beacon-v1\0" || channel_id ||
key_epoch(8) || member || timestamp || state(1)`
(`presence_beacon_preimage`), and the proof is `BLAKE3_keyed(content_key,
"ember-channel-presence-key-proof-v1\0" || channel_id || member || timestamp
|| state(1))[..8]`. `state` is 0 for an ordinary beacon, 1 for a departure and
2 for a sign-off (`BeaconState`), so nobody passing a beacon on can turn one
into another. An entry that does not verify is dropped alone.

**Signed off (from 1.9.2)** means that this device closed; its member is still
in the room. A closing Ember sends one per room, alone in a frame with a full
`ttl`, over the sessions it has open. A reader that holds the member on its
roster shows them offline at once and keeps the row, passes the beacon on
under a flood limit of its own (`PRESENCE_BEACON_FLOOD_MIN_SECS`) and carries
it in its digests; one that does not hold them drops it. A sign-off older than
`PRESENCE_FRESH_SECS` (20 minutes), or than the newest thing known of the
member, is an old one played again, and is dropped and not passed on. A device
that receives one under its own key, from another device of the same identity,
does not pass it on either and announces itself again. Between two beacons
the newer stands, and in one second a departure stands over a sign-off and a
sign-off over an ordinary beacon (`beacon_superseded`). Anything the member
signed later, a beacon, a chat line or a DHT presence record, ends it; nothing
of the same second or earlier does. On starting, as on joining, the first two
beacons that reach anybody go out alone with a full `ttl` as well, 45 seconds
apart so that the second clears the flood limit, and a DHT presence record is
due at once.

**Silence.** Nothing is sent for a member who stops without signing off, so
each reader judges it alone (`channel_presence::member_presence`). A digest
holds its sender and the eight members it heard last, for one hop, so only
with up to nine others there is everybody heard all the time: then a member
heard live and silent for `PRESENCE_SILENT_SECS` (5 minutes) is offline. In a
larger room, and wherever the silence may be the reader's own, they are
offline `PRESENCE_FRESH_SECS` after they were last seen by any means. With one
other member there, traffic from any Ember peer shows that the reader itself
is online.

**Builds before 1.9.2** read bit 0 of `flags` only and rebuild the preimage
with a 0, so a sign-off fails its signature there and is dropped, with the
rest of its frame read as usual; the member is shown until their last beacon
ages out, as before. A flag bit given a meaning later has to change `state` in
the same way.

### Room libraries (30, 31 and kind 67)

From 1.8.0, in private rooms only. One member browses the files another keeps
for that room and asks for one of them. Code: `ember/room_library.rs` for the
frames, `network/room_library.rs` for who is answered.

30 is a request and 31 its answer, both addressed to one member and never
passed on: `version(1) || sender(32) || target(32) || request_id(16) ||
nonce(24) || ciphertext`. The key comes from the pair's identities and the room
(`LibraryKey::derive`), and the ciphertext is XChaCha20-Poly1305 with
`"ember-room-library-v1\0" || version || channel_id || header` as associated
data, the header being everything before the nonce. The plaintext is
`type(1) || len(2) || fields`, padded to `REQUEST_PLAIN_LEN` (160) or
`ANSWER_PLAIN_LEN` (992).

- **Requests:** 1 a page of a folder or of a search, 2 a file.
- **Answers:** 1 a page, 2 the library is closed, 3 no such folder, 4 the file
  is being readied, 5 refused (1 gone, 2 busy, 3 could not be read).

A file asked for is then offered as an ordinary transfer (26) whose `xfer_id`
is the request's id. A member is answered at most 40 pages in 10 seconds and
12 files a minute (`LIST_RATE`, `FETCH_RATE`); a page over the rate gets no
answer.

Kind 67 is an [extension frame](#extension-frames) to the whole room saying
whether its author's library is open: `version(1) = 1 || open(1)`. It is not
displayable.

## Extension frames

Every plaintext whose first byte is `EXT_KIND_MIN` (64) or more is laid out as
`ChannelExtFrame` (`decode_channel_ext_frame`):

| Offset | Len | Field |
| --- | --- | --- |
| 0 | 1 | `kind`, 64–255 |
| 1 | 1 | `flags` |
| 2..34 | 32 | `sender`, the author's Ed25519 key |
| 34..98 | 64 | `signature` |
| 98.. | rest | `body`, defined per kind |

The signature covers `"ember-channel-ext-author-v1\0" || channel_id || msg_id
|| timestamp || kind || flags || sender || body` (`ext_sig_preimage`), so the
frame is bound to its room, id and time, and no member passing it on can
change its kind or flags. A frame whose signature does not check is dropped.

`EXT_FLAG_DISPLAY` (`0x01`) marks a frame a person would have seen. Other
flag bits are kept, not refused: they are signed and a later build may give
them a meaning.

**Kinds defined.** From 1.7.5, `UNDERSTOOD_EXT_KINDS` holds 64
(`EXT_KIND_CHAT_LINE`) and 65 (`EXT_KIND_CHAT_EDIT`), the second version of
the chat line and of its revision, under [Chat v2](#chat-v2-kinds-64-and-65),
and 66 (`EXT_KIND_PRIVATE_MESSAGE`), under
[Private messages](#private-messages-kind-66). From 1.8.0 it holds 67
(`EXT_KIND_ROOM_LIBRARY`) too, under
[Room libraries](#room-libraries-30-31-and-kind-67). 68–255 are unassigned. A kind
is added to that list by the build that first
gives it a meaning; `ext_kind_understood` is true for those kinds only, and a
`channel_newer_frames` row of such a kind stops counting once a build knows it.

**How an unknown kind is handled** (`handle_inbound_channel_ext`; kinds 64
and 65 are handled ahead of it, as chat). It is held
to what a chat line is held to: dropped from a banned member, dropped if it
opened under a retired key and its author is not on the roster, and dropped
if fresh but over its author's rate. Then:

- If it is displayable, of a kind this build does not understand and not our
  own, a row is written to `channel_newer_frames` (source `line`, keyed by
  `msg_id`, the kind kept). The newest `CHANNEL_NEWER_LINES_PER_ROOM` (200)
  are kept per room, and the banner counts them as lines needing a newer
  Ember. A row stops counting once an update teaches the build that kind.
- It is relayed, whatever its kind, if it is fresh by its signed time
  (`gossip_fresh_for_relay`, 10 minutes) and has hops left.
- It is not stored, so this build does not re-serve it in catch-up.

The post-1.7.3 plan states that builds from 1.7.2 on relay extension frames;
older builds drop them like any number they do not know.

## Chat v2 (kinds 64 and 65)

From 1.7.5. It fills in
[post-1.7.4 item 2](archived-plans/post-1.7.4.md#2-a-second-version-of-the-chat-message).
A chat line (15) and its revision (19) have fixed layouts, so replies were
fitted inside the signed text as tag characters (`with_reply_trailer`) and
any further field would have needed another frame number. The second version
of each is an extension frame whose body is a tagged field list, so a later
field needs only a new tag. Code: `decode_chat_v2_body`,
`encode_chat_v2_body`, `outgoing_chat_line`, `outgoing_chat_edit`,
`chat_legacy_text`, `chat_v2_outgoing_text` and `ChatTwinCredits` in
`channel.rs`; `handle_inbound_channel_chat` and `handle_inbound_channel_edit`
in `channel_gossip.rs`; `ingest_channel_chat_v2_line`,
`adopt_channel_line_signature` and `apply_channel_message_edit_with` in
`storage/database.rs`.

### Frame

An ordinary [extension frame](#extension-frames): `kind || flags || sender
|| signature || body`, signed over `ext_sig_preimage`, so the author's
signature covers the room, the frame's own envelope `msg_id` and timestamp,
the kind, the flags and every byte of the body, optional and unknown fields
included. A frame whose signature does not check is dropped before its body
is read.

- **Kind 64, line.** The envelope timestamp is the line's send time.
- **Kind 65, revision.** The envelope timestamp is the revision's time
  (`edited_at`); the original send time is in the body.

### Body

`version(1) || (tag(1) || len(2) || value(len))*`, version
`CHAT_V2_BODY_VERSION` = 1: the framing of kind 8's `extra`, shared as
`tagged_fields`. Tags appear in ascending order, each at most once, and must
fill the body exactly; version 0, a length running past the end, bytes left
over, or tags out of order or repeated make the body malformed, and the frame
is dropped and not relayed. A later version keeps this framing, and a reader
that knows only 1 reads its fields the same way. A tag this build does not
know is skipped. A known tag keeps its layout in every version and in both
kinds; a later build that needs another layout takes a new tag.

| Tag | Field | Value | Kind 64 | Kind 65 |
| --- | --- | --- | --- | --- |
| 1 | line id | 16 bytes: for 64, the line's own id, which a legacy twin travels under and, from 1.8.0, the frame itself; for 65, the line revised | required | required |
| 2 | text | UTF-8, not empty, without a reply trailer; emoji joiners kept | required | required |
| 3 | reply parent | 16 bytes, the id of the line this one answers; absent for a line that is not a reply | optional | optional |
| 4 | original time | `i64`, the revised line's send time | ignored | required |

Tags 5–255 are unassigned. Nothing else that rides in a legacy line's text
moves into a field: the reply trailer is the only hidden field the legacy
text carries (mentions and links are plain text and stay in tag 2).

**Readers** (`decode_chat_v2_body`) also refuse a tag 2 that itself ends in a
reply trailer, since stored with the trailer that tag 3 maps to it would read
as a reply, and a body whose two forms would not read alike
(`chat_v2_text_reads_alike`): the stored text and its legacy text
(`chat_legacy_text`) must each name tag 3 as their parent, or none, and each
leave a body that is not empty. That refuses a trailer hidden behind an emoji
joiner (which builds before 1.7.5 would read as a reply and this build would
not) and a tag 2 of joiners alone (whose legacy text is a bare trailer, read
there as no reply). Tag characters are not refused as such; subdivision flags
are spelled with them. The stored text of a v2 line is tag 2 followed by the
reply trailer for tag 3 (`ChatV2Body::stored_text`), so the `reply_to` column,
display and quotes are read the same way for both forms, and pairing, which
swaps only the text, leaves `reply_to` true.

**A line's id has to be its author's.** A kind 64 frame is dropped unless its
tag 1 is bound to the frame's signer and signed time
(`chat_msg_id_binds`, the id `new_chat_msg_id` mints; every build that sends
kind 64 mints those). So a v2 line can name only its own author's line, sent
at its own time, whether or not that line is held here. A kind 65 frame is
held to what an edit frame is: the editor must be the line's author, or for a
line not held, the id must bind the editor at tag 4's time.

**Line id derivation** (`chat_msg_id_from_nonce` in `channel.rs`). A bound
line id is 16 bytes:

```
nonce(6) || BLAKE3("ember-channel-chat-msg-id-v1\0" || channel_id || author || timestamp || nonce)[..10]
```

- `nonce` is 6 random bytes, and is also the id's first 6 bytes.
- The domain string is the 28 ASCII bytes `ember-channel-chat-msg-id-v1`
  followed by one zero byte, 29 bytes in all.
- `channel_id` is the room's 16-byte id, the one in the gossip header.
- `author` is the line author's 32-byte Ed25519 key: the extension frame's
  `sender` for kind 64 and 65, the signer of a line 15 or edit 19.
- `timestamp` is the line's send time as an `i64`, 8 bytes little-endian:
  the time the line is signed and sealed with, which is kind 64's envelope
  timestamp and kind 65's tag 4.
- The hash is plain, unkeyed BLAKE3 over the concatenation, and the id takes
  the first 10 bytes of its 32-byte output.

An id binds an author and a time when recomputing it from its own first 6
bytes and that author and time gives the whole id. Ids minted by builds
before the binding are 16 random bytes and bind nobody but by chance
(2^-80). For kind 65 the check is against the editor and tag 4. When the
line is held, the editor must also be the held row's author. When it is
not held, a revision whose id does not bind the editor is refused rather
than stored under the editor's name. One that binds creates the line from
the revision, as received, with its edit window judged on the author's
clock (`apply_channel_message_edit_with`). A held row from another author
whose id does not bind that author gives way to a revision whose id binds
the editor.

### Pairing with the legacy frames

During the transition (1.7.5 to 1.7.8) every line went out twice: as chat
line 15 under the line's id, and as kind 64 under a **`msg_id` of its own**
(random), naming the line in tag 1. Every build drops a frame whose `msg_id`
it has seen; had the two shared one, a 1.7.4 build that met the v2 frame
first would drop the legacy line as a duplicate and never show it. Revisions
went out as 19 and 65, each under its own random envelope id, as 19 already
did. 1.8.0 sends kind 64 alone, under the line's id
([below](#the-cut-over-in-180)).

Receivers on 1.7.5 keep one row per line, under the line's id; whichever form
arrives first makes it:

- **v2 after its legacy line** (same author, same time, not yet revised): its
  text replaces the stored text, which brings back the emoji joiners the
  legacy text had stripped, and the frame is kept beside the row. Nothing
  else about the row moves. The bubble is updated with
  `ember:channel-message-edited` at `edited_at` 0.
- **Legacy after its v2 line:** a no-op, except that its signature is kept so
  the line can be re-served to builds that read only 15.
- **The two must agree.** Either is taken beside the other only if the legacy
  text is the v2 text with its trailer and with the emoji joiners (ZWNJ, ZWJ,
  VS15, VS16) taken out (`chat_legacy_text`), and only if the row is the
  author's at the same time: a legacy line may travel under any id, so its
  author can put one under the id of a line sent at another time. Otherwise
  the first to arrive stands, the second changes nothing, and it is not
  relayed (`ChannelV2LineOutcome::Unpaired`, `ChannelLegacyTwinOutcome::Unpaired`).
  A second v2 frame of a row already holding a v2 text is held to that text
  the same way. So no row holds two forms that say different things, a
  stored row's legacy text is always derivable from it, and a 1.7.5 member
  passes on only the form that arrived first. An author can still send each
  build different words, the legacy line to one part of the room and the v2
  frame to another; the members who see both keep the first.
- **A v2 line sanitising changes is dropped.** The receive-side rules
  (`sanitize_message_text`) must leave the v2 text as signed, as for a
  revision; otherwise its row could hold neither form's signature and never
  take the legacy twin's, so the legacy twin is left to make the row.
- **Under another author's line:** a v2 frame naming a line whose row has a
  different author is dropped (`ChannelV2LineOutcome::NotAuthor`), and not
  relayed. An unbound row squatting on the id gives way, as for chat.
- **Revisions** pair the same way against the revision held at the same
  `edited_at` (`ChannelEditOutcome::Paired`): a v2 revision's text replaces
  the legacy revision's when they agree, and an edit frame arriving after its
  v2 twin keeps only its signature and is relayed. One that does not pair is
  `NotNewer` and not relayed. Only a row already revised pairs: an edit frame
  at `edited_at` 0 names no revision. A different `edited_at` is an ordinary
  newer-wins revision.

**Relay.** A form that made the row or paired with it is relayed, if fresh
by its signed time and with hops left. A form that finds the line held and
changes nothing is relayed too, as a line always was, except a variant (a
frame under an envelope id seen with another body). A form that does not pair,
or names another author's line, is not relayed. A legacy variant of a line
held is settled before the rate charge, as before; a v2 variant is not, since
its envelope id is its own and in the clear, and the genuine frame may arrive
behind one a member sent first under that id. It goes to the database, which
pairs it or finds it held.

**Rate.** Both forms of a line or revision count once against the author's
`CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC`, whichever arrives first
(`chat_author_allow`): the first form pays and leaves a credit, and only the
other form spends it. The credit is keyed by room, author, line id, revision
time (0 for the line) and the time both forms sign: the line's send time,
which is the legacy envelope's and the v2 frame's, or the revision's
`edited_at`. A line leaves or spends one only when its id binds its author at
that time (`chat_msg_id_binds`), as every id minted beside a v2 frame does; a
legacy line under any other id is charged on its own. A credit lasts
`CHAT_TWIN_CREDIT_TTL` (5 seconds): a 1.7.5 to 1.7.8 sender hands both frames to the network
together and every hop passes them on in that order, so honest twins arrive
back to back, and one form sent alone cannot bank a free frame for a burst
later. At most `CHAT_TWIN_CREDITS_CAP` (4096) are held. A third frame for the
same line is charged, so an author cannot turn one line into a stream of v2
frames under fresh envelope ids. A 1.7.5 to 1.7.8 sender counted the pair as
one message for its own per-room limit (`LOCAL_SEND_PER_MINUTE`) and for slow
mode, and handed both frames to the network task as one command
(`FanoutChannelChat`), legacy first.

**Budgets count frames.** The relay allowance (`CHANNEL_GOSSIP_OUT_PER_SEC`,
16 a second), the per-hop inbound allowance derived from it, and a catch-up
reply's frame budget (`CHANNEL_HISTORY_SYNC_FRAME_MAX`, 40) count frames, not
lines. While both forms went out (1.7.5 to 1.7.8), a line or revision was two
frames, so each carried half as many lines: 8 relayed a second, and as few as
20 lines in a catch-up reply. From 1.8.0 it is one frame again, though a row
a 1.7.x author sent in both forms is still re-served as two. A twin whose credit was spent is not exempted from
them: the relay allowance is this node's own bound on what it forwards, and
it is spent per frame sent.

**Sending.** From 1.7.5 to 1.7.8 the legacy frame carried the text as before,
joiners stripped (`sanitize_outgoing_message_text`). The v2 frame carries what
was typed under the receive-side rules (`sanitize_message_text`, joiners
kept), unless that would not pair with the legacy text or would take the
stored text past 4096 bytes (`CHAT_TEXT_MAX_BYTES`), in which case it carries
the legacy body (`chat_v2_outgoing_text`). 1.8.0 sends the v2 frame alone
under the same rule, so its text still reads alike with the legacy text
derived from it (`chat_legacy_text`), as on a row from a 1.7.5 to 1.7.8
author. Such a row holds the v2 text and both frames' signatures; a 1.8.0
row holds no legacy signature.

**Display flag.** From 1.7.5 to 1.7.8, beside the legacy frames, kinds 64
and 65 were sent **without** `EXT_FLAG_DISPLAY`. Builds 1.7.2–1.7.4 count
a displayable frame of a kind they cannot read as a line needing a newer
Ember, and with the flag set every line would raise that banner there even
though its legacy twin shows it. Builds before 1.7.2 drop the frame as an
unknown number.

**Builds before 1.7.5** charge both frames against the author's rate (four a
second), so a member there saw a 1.7.5 to 1.7.8 author's lines capped at two
a second. The legacy frame was sent first, so it was the one such a build
admitted when an author was at the edge.

### Storage and catch-up

Each `channel_messages` row keeps one v2 frame, the one of the text it holds
now: the line's (64) until revised, then the revision's (65). Columns
`v2_kind`, `v2_flags`, `v2_frame_id`, `v2_signed_at`, `v2_sig`, and
`v2_body` sealed under the chat key and bound to the row, the kind and the
frame id (`seal_channel_v2_body`). They are added when the database opens
(`shape_channel_messages_v2_locked`), not by a numbered migration, so the
schema stays at 62 and 1.7.0 still opens the database. A revision 1.7.0
applies leaves the columns naming the revision before, so a frame is read only
when `v2_signed_at` is the row's time (64) or its `edited_at` (65)
(`channel_v2_form_current`).

Catch-up (`reply_channel_history_sync`) re-serves every form held: the legacy
frame, over the row's legacy text, then the v2 frame under its own envelope id
and signed time, both of which its signature binds. A row holding only one
form is served in that form alone; one holding neither is not served. Each
frame counts against the reply's frame budget.

**After a downgrade** to 1.7.0–1.7.4, those builds serve a row's legacy frame
over the stored text itself. For a paired line whose v2 text has emoji
joiners, that is not the text the signature covers, so every receiver rejects
the re-serve; and a row only a v2 revision changed holds no edit signature
for them to serve the revision with. The lines stay readable on the device
that downgraded; only re-serving them is lost.

### The cut-over in 1.8.0

1.8.0 stops sending 15 and 19 and sets `EXT_FLAG_DISPLAY` on 64 and 65, so a
build that cannot read them says so: 1.7.2 to 1.7.4 count each line as one
needing a newer Ember, and builds before 1.7.2 drop it. The flag is
`CHAT_V2_FLAGS`, and `outgoing_chat_line` and `outgoing_chat_edit` build the
one frame. With no legacy frame to shadow, a kind 64 frame takes the
line's id as its own envelope id, so the line's delivery is settled by the
frame that carries it; receivers already accepted that. A revision's frame
keeps an id of its own. 1.8.0 still reads 15 and 19 from members on older
builds, and pairs them as above. 1.8.0 is also the release that stops
publishing v1 membership records
([item 9](#the-transition-and-the-cut-over-in-180)), so a room has one
cut-over.

## Private messages (kind 66)

A message from one member to another, carried by the room like chat and
sealed to the recipient (`network/ember/room_dm.rs`). From 1.7.5, as an
extension kind, so nothing else in the format changes for it. `flags`
is always 0, and a frame of this kind with any flag set is dropped unread: a
displayable one would have older builds tell the room a private message
passed. A build that cannot read the kind relays it under chat's rules (ban,
retired-key roster check, author rate) and shows nothing. It is not stored
for catch-up.

Body: `version(1) = 1 || tag(16) || nonce(24) || ciphertext`.

- **Pairwise secret.** `derive_pairwise_capability(seed, peer, "ch-dm-v1" ||
  channel_id, 0)`, never `derive_chat_key`, whose key depends on the two
  identities alone and would make a room message open as friend chat.
  `tag_key = BLAKE3_derive_key("ember room private message tag v1", secret)`
  and `seal_key = BLAKE3_derive_key("ember room private message key v1",
  secret)` (`PairwiseBase`).
- **Tag.** `BLAKE3_keyed(tag_key, msg_id)[..16]`: only the two members can
  compute it, and it differs on every envelope, so relays cannot group frames
  by recipient. A receiver keeps one `PairwiseBase` per sender and room, and
  derives one only for a sender on the room's roster.
- **Ciphertext.** XChaCha20-Poly1305 under `seal_key` with a random 24-byte
  nonce, associated data `"ember-room-dm-v1\0" || channel_id || msg_id ||
  timestamp (i64 LE) || sender || tag`, so a body cannot be moved into
  another envelope, room or sender.
- **Plaintext.** `type(1) || len(2, LE) || fields`, zero-padded to exactly
  256, 960 or `DM_TOP_BUCKET` bytes. Any other length, a non-zero pad byte, or
  a body shorter than the smallest bucket's (313 bytes) is refused. 960 keeps
  a middle-sized frame unfragmented, relay envelope and all.
  `DM_TOP_BUCKET` is what one datagram leaves once the overlay relay envelope
  (33), the gossip envelope, the extension header and the body's own 57 bytes
  are counted (3670); the text cap, `DM_TEXT_MAX_BYTES`, is that less `type ||
  len || message_id` (3651). Types and their fields, exactly: 1 message
  (`message_id(16) || UTF-8 text`), 2 receipt (`message_id(16)`), 3 accept
  (none), 4 decline (none), and from 1.8.0 5 timer (`message_id(16) ||
  ttl_secs(4, LE)`) and 6 collects (none). One kind of frame for all of them,
  so relays cannot tell a message from a receipt, and a timer pads to the
  bucket a receipt does.

**Room mail (type 6, from 1.8.0).** A member who collects room mail says so
with a type 6 frame beside a receipt, at most once an hour to each member
(up to 1.9.2, beside its first receipt in a session); the sender keeps that word for 30 days (`room_dm_mail_peers`). One of ours
still unanswered two minutes after it went, to a member who said so, is left
on the rendezvous server the way chat mail is (`network::room_dm_mail`): the
same server calls and the same sealed `MailboxPayload`, in boxes of their own
(`derive_room_dm_mailbox_box`, purpose `room-dm-mailbox-v1\0 || recipient`),
which no friend-chat box can be, and every blob binds its box. Once left, a
message is resent live no more and waits for its receipt for the week the
server keeps it, shown as waiting in their mailbox. A member collects only
from the conversations it has, declined ones included, so a stranger's first
message still needs them online. It collects with private messages off too,
and leaves nothing of its own then. What it collects is kept on the terms a
live message is (the roster, the policy, the ignore list, the caps), and its
entry goes once the answer is on the server: a receipt for what was kept,
and for what is declined a `MailboxPayload::Decline` (kind 3, room mail
only, body `at(8, LE)`, unix seconds), which the sender records as a live
decline dated no later than when it read it. What a live message would drop
unanswered (ignored, off the roster, over a request's hold) is cleared
without one; one over the sender's hourly allowance stays for a later round.
Builds before 1.8.0 drop type 6 as they drop type 5, and so are never left
mail. It rides the chat mailbox's round and its setting.

**Disappearing messages (type 5, from 1.8.0).** A conversation's timer is
chosen on the sender's side (`room_dm_disappear`, off by default) and goes out
as a frame of its own after every copy of a message, new or resent, rather
than as a field of type 1, whose fields are its text and nothing else. It goes
once more after the message's receipt, held back as a reply is so its timing
does not tie the two members together: a copy that was lost, paced out or
overtook its message is otherwise never taken. A
build before 1.8.0 opens it, finds a type it does not read, and drops it: the
message arrives and is kept there for good, as an older friend keeps a friend
chat message. A recipient takes a timer only for a message it kept, once,
held to friend chat's bounds (`CHAT_DISAPPEAR_PEER_MIN_SECS` to
`CHAT_DISAPPEAR_PEER_MAX_SECS`). Ours runs from its receipt and theirs from
when the conversation is read (at once if it already was), and the cleanup
sweep deletes each at its time (`dm_expire_due`). Timers live in tables of
their own (`room_dm_timers`, `room_dm_disappear`) beside `room_dm_messages`,
which is unchanged.

**Receiving** (`network::room_dm::on_private_message`). Only after the frame
met the relay rules, only under the room's current key, only within
`DM_MAX_AGE_SECS` of its envelope time (the 10-minute relay window, inside
which a frame is also charged to its author; at most 5 minutes ahead), only
from a sender on the roster, and never our own. A sender the user ignores
(`settings.ignored_members`, everywhere or in that room) is dropped before
anything is kept or answered. A message is kept only from a member the room's
roster has seen and not banned; then `room_dm_policy` decides: `off` declines
everything, a resend of something already held included; `anyone` opens a
conversation; `ask` (the default) holds a new one as a request, at most
`DM_REQUESTS_PER_ROOM_HOUR` (5) new requests per room an hour. A request
holds at most `DM_REQUEST_MESSAGES_MAX` (20) messages until answered, at most
`DM_STORED_PER_SENDER_HOUR` (120) are kept from one member an hour, and a
conversation keeps its newest `DM_THREAD_MESSAGES_KEPT` (2000). A sender the
user declined, or whose request was deleted, is declined for
`DM_DECLINE_MEMORY_SECS` (7 days). Ignoring a sender whose request waits
removes it and what it held without any reply, and keeps no refusal: nothing
goes to them, not even a reply already queued, so their messages go
undelivered as if we were offline.

A kept message or a resend of one is answered with a receipt, a declined one
with a decline; anything over a cap is dropped unanswered. Replies wait a
random 10 to 90 seconds (`queue_reply`): every member sees who sent each
frame, and a receipt right behind a message would say whom it was for. A
member draws at most 30 replies and one decline from us in 10 minutes, so
nobody can spend our author rate for us and crowd out our chat. When its time
comes a queued reply is checked again, and again if it then waits on the send
pace: nothing goes to a member ignored or banned
since, and a decline goes only while it is still the answer (the
policy is `off`, or our refusal of them holds). An accept or decline is
recorded only in a conversation open on our side (one we wrote in or
accepted), and only if its envelope is newer than the answer already held, so
a replayed old one cannot undo a later one. Their decline stops our pending
messages and lasts 7 days, as ours does. Answers are dated by their envelope
timestamp: a decline stays recorded after its 7 days, so one sent after it
ran out counts again and stops our pending messages again, while a newer copy
of the decline in force only dates it. A message from them is their implicit
accept, dated by its own timestamp, so a decline sent before it cannot undo
it, and it does not undo an answer dated after it.

**Sending** (`commands::room_dm`). Through a room both are in, the one the
conversation last used while both remain. Each message keeps its
`message_id` and is resent under a fresh envelope 2 minutes after each
attempt plus 0 to 30 seconds at random, until a receipt, for 20 minutes, then
marked not delivered. A device writes at most 20 new private messages a
minute through one room, Try again included. Every frame of this kind it
sends, new messages, resends, replies and the user's answers alike, goes
through one queue: at most 2 into a room in any 1.2 seconds, a second and a
margin for jitter, and a backlog drained one a room per tick of its
one-second drain, below the relays' per-author rate (4 a second, chat
included); a frame over that waits its turn rather than going out to be
dropped, a room's answers ahead of its other frames. Past 256 waiting, a
receipt, decline or message is dropped (a message goes again with its next
resend), and an answer takes the place of the oldest frame that is not one. A
frame that waited goes only if it still holds: a reply as above, an answer
while its member is on the roster unbanned and not ignored, a message while
it is still being sent and the policy is not `off`. One that waited over 60
seconds is dropped, and everything queued is dropped while Ember is off or
chat is locked. Nothing to a friend (friend chat is the place), to someone
whose decline holds, with no shared room, or while `room_dm_policy` is `off`,
which also stops what is still being sent; Try again meets the same rules.

**Limits.** The ed25519 signature covers the ciphertext, so a message is not
deniable: a recipient who gives away `seal_key` (which does not give away
their identity) lets anyone check that the sender wrote that text. There is
no forward secrecy. Members passing a frame learn that its sender sent a
private message, and the delayed reply blurs, but does not remove, the link
to whoever answers.

## DHT channel records

All channel records are `RECORD_TYPE_CHANNEL` (`0x03`) signed records. The
fields that matter here sit in the fixed record header (`RECORD_HEADER_LEN`,
115 bytes):

| Offset | Len | Field | In a channel record |
| --- | --- | --- | --- |
| 0 | 1 | `record_type` | 3 |
| 1..17 | 16 | `keyword_hash` | the DHT key the record is filed under |
| 17..33 | 16 | `file_hash` | the channel id (kind 7: the identity's node id; kind 2 v2: the room-blind id) |
| 33..65 | 32 | `ember_file_hash` | the channel pubkey (kind 7: the identity pubkey; kind 2 v2: the room-blind key) |
| 65..73 | 8 | `file_size` | byte 65 kind, 66 flags, 67 language (index, moderation, and from 1.7.5 a public room's presence), 68 second language (a public room's presence, from 1.7.6) |
| 73..105 | 32 | `publisher_key` | the signer (kind 2 v2: the member's pseudonym for the room) |
| 105..113 | 8 | `timestamp` | |
| 113..115 | 2 | `name_len` | then the name |

After the name comes the channel trailer: `CHANNEL_TRAILER_VERSION` (1),
`extra_len` (`u16`), then `extra`. The body must end exactly there. The
signature travels beside the body; see the
[DHT specification](ember-dht-specification.pdf) for the record as a whole.

**Language wire ids** (`CHANNEL_LANGUAGES` in `network/ember/dht/publish.rs`,
mirrored by `src/lib/channelLanguages.ts`). Bytes 67 and 68 of `file_size`,
and the language bytes in a private room's presence seal (kind 2 below),
carry a language as its position in this list plus one; 0 is no language:

| Id | Code | Id | Code | Id | Code | Id | Code |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `en` | 2 | `es` | 3 | `fr` | 4 | `de` |
| 5 | `pt` | 6 | `it` | 7 | `ru` | 8 | `zh` |
| 9 | `ja` | 10 | `ko` | 11 | `ar` | 12 | `hi` |
| 13 | `tr` | 14 | `pl` | 15 | `nl` | 16 | `sv` |
| 17 | `uk` | 18 | `vi` | 19 | `id` | 20 | `th` |
| 21 | `fa` | 22 | `he` | 23 | `el` | 24 | `cs` |
| 25 | `ro` | 26 | `hu` | 27 | `da` | 28 | `fi` |
| 29 | `no` | 30 | `bn` | 31 | `ms` | 32 | `fil` |
| 33 | `bg` | 34 | `hr` | 35 | `sr` | 36 | `sk` |
| 37 | `ca` | | | | | | |

The list is append-only. An entry is never removed or moved, since that
would relabel every record carrying a later id; a new language takes the
next id, and the list stays under 255 entries. A reader with no entry for an
id, which is a later build's longer list, reads it as no language.

**Storer rule.** A STORE of a channel record is kept only if
`channel_store_ok` passes (checked on the wire in `engine.rs`'s
`accept_record`, again when `store.rs` loads the persisted store at startup,
and by every `parse_channel_*` reader). For every kind,
`file_hash` must equal `BLAKE3(ember_file_hash)[..16]` with `ember_file_hash`
a valid Ed25519 key. A kind it does not know is refused, which is why adding a
kind needs no `EMBER_DHT_VERSION` bump and must not get one (the comment after
the `CHANNEL_KIND_*` constants). Per kind:

| Kind | Constant | Signed by | Storer also requires | TTL (`record_ttl`) |
| --- | --- | --- | --- | --- |
| 1 | `CHANNEL_KIND_INDEX` | channel key | publisher is the channel key; key is `index_key_for_channel` (one of 16 shards) | `CHANNEL_INDEX_TTL`, 7 days |
| 2 | `CHANNEL_KIND_PRESENCE` | member (v2: the member's pseudonym) | publisher is a valid Ed25519 key; `presence_extra_store_ok`: extra of 32 bytes, or 138 led by 1, or (from 1.7.5) 234 led by 2 | `CHANNEL_PRESENCE_TTL`, 45 min; departed, the same 45 min |
| 3 | `CHANNEL_KIND_MODERATION` | channel key | publisher is the channel key; key is `moderation_key` | `CHANNEL_GOVERNANCE_TTL`, 30 days |
| 4 | `CHANNEL_KIND_HANDOFF` | old channel key | publisher is the channel key; key is `handoff_key`; `decode_handoff_extra` | `CHANNEL_HANDOFF_TTL`, 30 days |
| 5 | `CHANNEL_KIND_EPOCH` | channel key | publisher is the channel key; `epoch_envelope_store_ok`; unflagged, key is `epoch_key(channel_id, member, epoch)` from the extra; flagged `CHANNEL_FLAG_BLINDED` (from 1.7.5), epoch at least 1 and key is `epoch_key_v2(channel_id, member_id, epoch)` from the extra | `CHANNEL_GOVERNANCE_TTL`, 30 days |
| 6 | `CHANNEL_KIND_CLAIM` | nominee's user key | publisher is a valid Ed25519 key; key is `claim_key`; `decode_claim_extra` | `CHANNEL_HANDOFF_TTL`, 30 days |
| 7 | `CHANNEL_KIND_OWNED_ROOMS` | the identity | publisher is `ember_file_hash`; key is `owned_rooms_key(publisher)`; `decode_owned_rooms_extra` | `CHANNEL_GOVERNANCE_TTL`, 30 days |
| 8 | `CHANNEL_KIND_SETTINGS` | channel key | publisher is the channel key; key is `settings_key`; within `MAX_STORE_RECORD_BYTES`; `settings_fields` | `CHANNEL_GOVERNANCE_TTL`, 30 days |

`record_ttl` falls back to `KEYWORD_RECORD_TTL` (24 hours) for any other kind,
but `channel_store_ok` refuses those first.

The 16 room-index shard keys hold room listings (kind 1) and nothing else,
off the wire and when stored records are restored. A full shard drops a listing
for a newer one only once the old listing has gone 13 hours unsigned: two of its
owner's 6-hour re-signs plus the skew tolerance. A key holding records only its
owner can make (kinds 3, 4, 5, 7, 8, and feed heads) serves them ahead of
records filed there freely, and when full, drops a freely filed record to take
one of them (see `docs/ember-dht.md`, "Keys are not all bound alike").

The `extra` each kind carries:

- **1, index.** Empty. The room name is the record name; flag
  `CHANNEL_FLAG_PRIVATE` (`0x01`).
- **2, presence.** Public room: the member's 32-byte Noise key, nickname in
  the name. Private room, v1: `PRESENCE_EXTRA_ENC_LEN` (138) bytes led by
  `PRESENCE_EXTRA_ENC_VERSION` (1), nickname and Noise key sealed under the
  content key, name empty. A private room's reader drops a v1 record that is
  not flagged private or carries the 32-byte public extra: that shape is
  sealed under nothing, so anyone knowing the room's id and pubkey could sign
  one, and it must not pass for proof of the current key
  (`parse_channel_presence_member_in_room`). Private room, v2 (from 1.7.5):
  `PRESENCE_EXTRA_V2_LEN` (234) bytes led by `PRESENCE_EXTRA_V2_VERSION` (2),
  signed by a pseudonym, under
  [Private membership records, v2](#private-membership-records-v2-item-9).
  The key folds in the join secret and a 15-minute epoch, so a storer cannot
  check it. `CHANNEL_FLAG_DEPARTED` (`0x02`) marks a leave; its TTL must not
  be shorter than a live record's, or a harvested live copy could be
  re-stored after the tombstone lapsed.

  **The member's language** (from 1.7.5), the one they chose to show beside
  their name, as a `CHANNEL_LANGUAGES` wire id (position plus one, 0 for
  none), where the nickname is: byte 67 of a public room's record, and the
  last byte of the 64-byte nickname pad inside a private room's seal, v1 and
  v2 alike, never the header, so a storer cannot read it. The pad byte counts
  only while `nick_len` is under 64. Builds before it zero-fill the pad and
  read only `nick_len` bytes of it, and mask `file_size` to its first two
  bytes, so their records read as none and ours read to them as before. A
  leave carries none. A reader takes it only from the member's own record:
  beacons, chat lines and snapshots never set or clear it.

  **A second language** (from 1.7.6), for a member who writes in two, rides
  beside the first: byte 68 of a public room's record, and the pad byte
  before the last inside a private room's seal, counted only while
  `nick_len` is under 63 (a Channel username is at most 12). Builds before it
  write zero in both places and read neither, so they show the first alone. A
  second is kept only beside a first and only when it differs from it
  (`ChannelLanguages::new`), whatever the record holds.
- **3, moderation.** The owner's whole governance snapshot (welcome, bans,
  moderators, `ModerationTail`). The storer does not check its shape; readers
  do. Worst case 1164 of 1165 bytes (see
  [post-1.7.4 item 1](archived-plans/post-1.7.4.md#1-decide-the-future-of-the-room-settings-snapshot)).
  From 1.7.5 this record is frozen as it is, and new room settings go in
  kind 8.
- **4, handoff.** `version(8) || successor_pubkey(32) || successor_id(16) ||
  flags(1)`, 57 bytes; `successor_id` must derive from `successor_pubkey`.
  `HANDOFF_FLAG_KEEP_JOIN_SECRET` (`0x01`) in the flags.
- **5, epoch.** `member(32) || epoch(8) || envelope`; the epoch must not be
  negative. Always flagged private. In v2 (from 1.7.5, flagged
  `CHANNEL_FLAG_BLINDED`, `0x04`) the first 32 bytes are a blinded member id
  and the key is built from it; see
  [Private membership records, v2](#private-membership-records-v2-item-9).
- **6, claim.** `successor_pubkey(32) || witnessed_moderation_ts(8)`, exactly
  40 bytes, the key a valid point. `CHANNEL_FLAG_PRIVATE` here means keep the
  join secret. Whether a claim is legitimate only a member holding the owner's
  nomination can decide; the storer checks shape and slot.
- **7, owned rooms.** Below.
- **8, room settings.** Below.

## The owned-rooms list (kind 7)

The salts of the rooms an identity owns, so one backup of the identity brings
back every room it owns. A room's seed is
`derive_owned_room_seed(identity_seed, salt)`; salts are 16 random bytes
(`OwnedRoomSalt`). The list is filed under `owned_rooms_key` =
`BLAKE3("ember:identity:owned-rooms:v1" || identity_pubkey)[..16]`, with an
empty name and kind flags 0.

`extra` is `version(1) || count(1) || salt(16) × count`:

- Version 1 (`OWNED_ROOMS_VERSION`): `count` at most `OWNED_ROOMS_MAX` (48),
  and the extra exactly `2 + 16 × count` bytes.
- **Prefix rule:** a later version keeps version 1's layout as its prefix and
  appends after it. A reader that knows only version 1 accepts any later
  version at least `2 + 16 × count` bytes long, reads the salts, and leaves the
  rest alone; storers keep it. No 48-salt cap is applied to a later version,
  only the record size.
- Version 0 is refused. An empty list is valid and is published, so a deleted
  last room stops being listed.
- **Padding (read from 1.7.5, published from 1.8.0).** A list is padded to
  8, 16, 32 or 48 salts, the smallest that holds it, and put in byte order
  (`pad_owned_rooms_list`). A pad is
  `BLAKE3_derive_key("ember-identity-owned-rooms-pad-v1",
  identity_seed || index)[..16]`, so it reads like any salt to everyone but the
  identity, whose recovery drops it before any lookup (`is_owned_rooms_pad`).
  Nothing in the format changes. 1.7.5 to 1.7.8 drop pads from what they read
  but do not publish them (`PAD_OWNED_ROOMS_LIST`, on from 1.8.0): a build
  before 1.7.5, on the same identity, looks the pads up, finds no room,
  carries them as unsettled and publishes them back in its own list.

Publishing (`maybe_publish_owned_rooms_list`) waits until the network's list
has been read this launch, so an old database cannot overwrite a newer list.
It repeats every `MODERATION_REPUBLISH_SECS` (6 hours), and once more within
`OWNED_ROOMS_CONFIRM_SECS` (30 minutes) after the list changes. From 1.7.5 a
device reads the network's list again while it runs, about ten minutes before
its own next publish and at least every `SETTLED_REREAD_SECS` (3 hours), and
carries the salts it did not know, so the same identity on another device does
not have its newer rooms dropped by this one's next publish. Those rooms are
carried, not run here, until the next launch or a look from Settings. Every
publish, changed or scheduled, goes out only after a look that began within
the last 15 minutes (`owned_rooms_publish_waits`,
`OWNED_ROOMS_READ_FRESH_SECS`); without one the publish asks the read loop to
look at once and goes out when that look ends, whether or not it could read
the list, or after 10 minutes if none ends (`OWNED_ROOMS_READ_WAIT_SECS`). A
carried salt is listed for 60 days (`CHANNEL_CARRIED_SALT_SECS`) from when it
was first carried, or from the latest look that found the room's snapshot,
so a room another device runs stays listed while it runs there.
Recovery (`commands/channel_recovery.rs`) merges the salts of every copy the
identity signed that comes back (`merged_lists`), and takes a lookup that
finds nothing as "no list" only once `MIN_RESPONDERS_FOR_ABSENCE` (4) nodes
have answered. Builds older than kind 7 do not store it. The known limits are
under [Owned-room recovery](archived-plans/post-1.7.4.md#owned-room-recovery).

## Room settings (kind 8)

From 1.7.5. It fills in
[post-1.7.4 item 1](archived-plans/post-1.7.4.md#1-decide-the-future-of-the-room-settings-snapshot)
and carries [item 7](archived-plans/post-1.7.4.md#7-a-way-back-in-for-a-member-behind-a-private-rooms-key)'s
key commitment and [item 8](archived-plans/post-1.7.4.md#8-an-authenticated-marker-on-catch-up-re-serves)'s
admission rule. Code: `SignedRecord::channel_settings_at`,
`parse_channel_settings`, `encode_settings_extra` and `settings_fields` in
`publish.rs`; `settings_key`, `key_commitment` and `RosterAdmission` in
`channel.rs`; the schedules in `network/channel_membership.rs`.

### Why a record of its own, under a key of its own

Kind 3 is frozen as it is: its worst case is 1164 of 1165 bytes. A storer
keeps one record per DHT key, publisher and `file_hash`, and a kind 8 record
shares kind 3's publisher (the channel key) and `file_hash` (the channel id),
so filed under `moderation_key` it would replace the snapshot. It has its own
key:

`settings_key(channel_id) = BLAKE3("ember:channel:settings:v1" ||
channel_id)[..16]` (`SETTINGS_KEY_PREFIX`).

### Header

| Field | Value |
| --- | --- |
| `keyword_hash` | `settings_key(channel_id)` |
| `file_hash` | the channel id |
| `ember_file_hash` | the channel pubkey |
| `file_size` | byte 65 kind 8, byte 66 flags (`CHANNEL_FLAG_PRIVATE` as the room is), byte 67 zero |
| `publisher_key` | the channel key |
| `timestamp` | strictly increasing per publish (`Database::stamp_channel_settings`) |
| name | empty |

### `extra`

`version(1) || field*`, version `SETTINGS_VERSION` = 1. Each field is
`tag(1) || len(2) || value(len)`. Tags appear in ascending order, each at
most once. A record with every setting off is the version byte alone.

Tagged rather than kind 3's append-only tail. A tail can only grow at its end
and older builds refuse bytes they cannot place, which is how every new kind 3
field ended up costing older members the whole snapshot (see
`ModerationTail`). With tags a writer leaves out what is off, and a reader
skips a tag it does not know by its length.

**Readers** (`parse_channel_settings`) read the fields they know and skip the
rest. A record whose fields do not exactly fill `extra` (a length running past
the end, or bytes left over) is malformed and ignored as a whole, as is one
with tags out of order or repeated. A later `version` keeps this framing; a
reader that knows only 1 reads its fields the same way.

**A tag keeps its value's layout once assigned.** A tag this build knows is
held to its layout in every version, by readers and storers alike, so a
version 2 record with a malformed tag 1 is refused as one at version 1 is. A
later build that needs another layout takes a new tag.

**Storers** (`channel_store_ok`, kind 8): the publisher is the channel key;
the key is `settings_key`; the record is within `MAX_STORE_RECORD_BYTES`;
`settings_fields` passes: `version` is not 0, the fields frame exactly, in
ascending order without repeats, and each known tag's value is well formed
(tag 1 as `decode_key_commitments` reads it, tag 2 exactly one byte).
Unknown tags and versions are kept, so a later build's settings reach its
members through storers on this build.

**TTL:** `CHANNEL_GOVERNANCE_TTL`, 30 days, as kind 3.

### Fields in version 1

| Tag | Field | Value | Storer rule |
| --- | --- | --- | --- |
| 1 | key commitments | private rooms only: `count(1) || (epoch(8) || commitment(32)) × count` | `decode_key_commitments` reads it |
| 2 | admission | private rooms only: one byte, 1 = newcomers admitted only on proof of the current content key; left out for 0 | exactly 1 byte, any value |

**Key commitments (item 7).** One entry per rotated content-key epoch the
owner still keeps, newest first, at most `SETTINGS_KEY_COMMITMENTS_MAX`, which
is `CHANNEL_KEY_EPOCHS_KEPT` (4), so 161 bytes at most. The epoch is an `i64`,
little-endian, at least 1, strictly decreasing along the list; a list that
breaks that, or whose length is not exactly `1 + 40 × count`, is malformed
(`decode_key_commitments`). The commitment (`key_commitment`) is
`blake3::derive_key("ember channel key commitment v1", channel_id ||
epoch || content_key(join_secret))`. It reveals no key: each epoch's secret
is 32 bytes that only the room's owner can compute, derived from the room's
seed (`derive_owned_join_secret`, `derive_owned_epoch_secret`), or drawn at
random for epochs minted before 1.8.0. Nor does it reveal anything kind 3
does not already, since `key_epoch` there says how many epochs there have
been. A public room
writes no tag 1: its content key derives from a secret everyone holds. Nor
does epoch 0, the secret a private room was created with, which no rotation
made and which invites minted before any rotation carry.

How a member uses it (`committed_key_epoch` and `take_offered_key` in
`network/channel_membership.rs`, from `join_channel`): an invite carries a join
secret and its epoch (`ChannelInvite::key_epoch`). For a private room this
device already holds, an invite with `key_epoch` above 0 has its secret taken
for that epoch only if the newest kind 8 record held names that epoch with a
matching commitment to the secret's content key, and either this device is
behind the room's key by the owner's announcement (`key_epoch_wanted` beyond
the newest epoch it holds) or the invite names an epoch past the newest it
holds. Behind by the announcement, that is any epoch the record commits to,
one below the newest held included: such a key fills an epoch this device
never received, which it needs for lines sent under it. It never replaces a
held key. Held keys the commitments contradict are dropped first
(`settle_channel_keys`), so a slot still holding a key at that epoch holds
the committed one; `insert_channel_key_epoch` refuses a slot holding a
different key, and never moves the room's current epoch back. The key is
then stored, and joining goes on as a re-entry. A public invite is refused,
as is one at epoch 0, which does not say which epoch its secret belongs to,
and, while this device is not behind by the announcement, one for an epoch
at or below the newest it holds. A first join still takes the invite as it
stands, since there is nothing yet to check it against.

**Pending invites.** The view an invite is checked against can be stale:
kind 3 and kind 8 are looked up only while the room is entered, so a member
who left and is coming back, one just launched, or one whose lookup fell
between a rotation's kind 3 and its kind 8, holds no commitment to the
invite's epoch yet. An invite whose epoch is at or past the newest this device
holds, for which it does not already hold the same key, is then kept in
memory, never on disk, for 30 minutes (`PENDING_INVITE_KEY_SECS`), at most 16
at once across every room (`PENDING_INVITE_KEYS_MAX`, the oldest giving way),
and the room's kind 3 and kind 8 are looked up at once
(`NetworkCommand::RefreshChannelOwnerRecords`). After each kind 3 or kind 8
lookup for the room the check runs again (`settle_channel_keys`), and the key
is taken once it passes. Only that check takes a waiting key, so a crafted
one waits and lapses.

**A held key the commitments contradict.** The store keeps the first key an
epoch is given, so a crafted first-join invite (any secret at the room's
current epoch, or at any epoch up to the invite's cap) would otherwise pin the
device: the genuine key could never be stored for that epoch. After each kind
8 record it newly holds, after each kind 3 lookup that applied the room's
first snapshot or raised `key_epoch_wanted` (`moderation_pass_rechecks_keys`),
and before checking an invite, a member compares the keys it holds for a room
it does not own with the commitments (`epochs_contradicting_commitments`). An
epoch the record names under a different commitment is treated as not held.
So is an epoch past both the newest the record names and the owner's
announced `key_epoch` (only an unchecked first join stores one: the key-epoch
loop fetches nothing past `key_epoch_wanted`), but only once a snapshot has
been applied for the room (`moderation_updated_at` above 0). Before that
`key_epoch_wanted` is still 0, and kind 3 and kind 8 are separate lookups
written in separate batches, so a first join's genuine key could otherwise be
judged against a kind 8 from before the rotation to its epoch and dropped. The
re-check after the snapshot lands is what still drops a crafted one promptly.
Its key is dropped (`Database::drop_channel_key_epochs`) and `key_epoch` falls
back to the newest still held, so the device stops sealing under it and
reading with it, and is behind again. The drop is made against the key judged,
not the epoch number: each row is deleted only if it still holds that secret,
checked in the same transaction, so a settle judging on an older read (the
ingest's and a join's can interleave) never deletes the genuine key another
has stored in the slot since. The dropped key waits in memory as a pending
invite does, in case a later record vouches for it after all. The genuine key
then fills the slot from an invite that checks or from the owner's sealed
epoch record, which the key-epoch loop looks for again; nothing else does,
since re-entry takes only checked keys. A drop or take made while joining is
handled as one an ingest makes: the room's epoch fetch stamp is cleared and
the room redrawn (`NetworkCommand::ChannelKeysChanged`). A record without tag
1 contradicts nothing, and epoch 0, which has no commitment, is never judged.

A key equal to the room's join secret is not spared the check: every first
join stores its invite's key as both, crafted or genuine, so sparing it would
spare the case the check exists for. What is left is a first join whose newest
reachable kind 3 and kind 8 both predate the rotation to the invite's epoch
(an owner gone before either landed): the genuine key is then past everything
announced and is dropped like a crafted one. It waits in memory for 30
minutes, taken back if a kind 8 naming it arrives, and otherwise the room is
behind and gets the key from the owner's sealed record once the owner's
renewal reaches this member.

### Admission (item 8)

Tag 2 says how a private room admits a member its roster does not hold
(`RosterAdmission`, read by `RosterAdmission::from_setting`):

- **0, or tag 2 absent, or no kind 8 held:** as before 1.7.5. A live chat
  line under the current key, at a TTL above 1 and fresh by its signed time,
  also puts its author on the roster (`chat_author_joins_gossip_roster`).
- **1:** only proof of the current content key admits; a chat line never does.
  Members already on the roster stay, and a line from one still refreshes
  their `last_seen`.
- **Any other value reads as 1.** A later build may give a value above 1 only
  to a rule at least as strict as 1, since builds from 1.7.5 on apply 1 to it.

Writers leave the tag out for 0. The value is one byte in every version, and
the tag keeps that layout from here on, as tag 1 keeps its own.

Why: a catch-up re-serve is re-sealed by the responder under its current key
and sent at TTL 1, and the TTL is outside the AEAD, so a relay can raise it.
A line an evicted member wrote, stored by a lagging member and re-served
recently enough, then reads as a live line under the current key, puts the
evicted identity on the roster, and the owner's next rotation seals the new
epoch to it. 1.7.5 closes that by dropping chat-based admission rather than by
marking re-serves inside the seal, so the gossip formats do not change.

**Who applies it.** An owner on 1.7.5 writes 1 for every private room it owns,
and applies 1 to its own rooms from launch, whatever it holds. A member
applies the newest kind 8 it holds for the room (`private_room_admission`),
kept in `channel_settings.admission`; a failed read counts as 1. Public rooms
never admit by chat anyway, so the tag means nothing there.

**Every path that adds a row to a private room's roster**, and what 1 does to
it:

| Path | Code | Under 1 |
| --- | --- | --- |
| Live chat line | `chat_author_joins_gossip_roster`, from `chat_line_admits_author` in `channel_gossip.rs`, the chat handler's one roster write | closed; a member already held is still refreshed (`note_channel_member_alive`) |
| Presence beacon | `apply_channel_presence_beacons`, `beacon_admits_newcomer` | unchanged: a newcomer needs their own `PresenceBeacon::proves_key` against the current key whatever the rule, as since 1.7.0 |
| DHT presence record (kind 2) | `ingest_channel_presence_records` | a member not held is admitted only by a v2 record that opens under the current key and whose binding verifies; a v1 record refreshes a member already held and admits nobody |
| Our own row | `record_self_member`, `maybe_publish_channel_presence` | unchanged; only ever our own key |
| Owner's snapshot (kind 3) | `apply_channel_moderation` | unchanged: banned and moderator rows on the owner's signature |
| Moderator's ban or unban | `apply_channel_ban_action` | unchanged: a moderator the owner named is an authority over who is in the room |
| Handoff | `channel_handoff_transition_locked` copying the old room's roster | unchanged: rows already held |

**A DHT presence record counts as proof of the current key.** It is the
member's own signed record, filed under `presence_key` from the current
epoch's join secret, with its extra sealed under the current content key, and
it has to stay: it is how a newcomer finds the room's members and how they
find the newcomer, before either has anyone to send a beacon to. In v1 the
seal's AAD names the room but not the member (`presence_extra_aad`), so a
storer holding a current member's record could copy the sealed extra into a
record it signs itself, and every device that counted it would put the
storer's key on the roster for the owner to seal the next epoch to. Every
member published a v1 copy from 1.7.5 to 1.7.8, and members still on 1.7.4
publish only that, so a storer of the room's presence slot may hold one.
Only the v2 form from
[item 9](#private-membership-records-v2-item-9) counts in a private room: its
AAD names the pseudonym that signs the record and the seal carries the
member's signature binding them. A v1 record is still read, refreshing a
member already held, and admits nobody (`merge_channel_presence_blobs`). A
newcomer on 1.7.0 to 1.7.4 publishes only v1 and is admitted by the key proof
in their own beacon instead, which room digests carry to every member.

**Older members.** Builds before 1.7.0 send no key proofs. In a room whose
owner runs 1.7.5 they are no longer admitted through their chat lines, but
every build since 1.6.0 seals its presence record under the current epoch, so
they still join rosters on the presence walk (`PRESENCE_FETCH_SECS`, five
minutes; twenty seconds for the room on screen) rather than at their first
line.

### When only one of the two records arrives

The two records never carry the same setting: kind 3 is frozen, so every
setting added from 1.7.5 on lives only in kind 8. Each is applied on its own,
newest first by `moderation_supersedes` against the last held copy of the
same kind:

- **Kind 3 without kind 8:** governance as today; every kind 8 setting stays
  at its last held value, or its default if none was ever held. A missing
  tag 1 means invites cannot be checked, so a held room takes none, keeping
  each in memory for its 30 minutes in case kind 8 arrives (pending invites,
  above); a missing tag 2 means chat lines admit as before 1.7.5.
- **Kind 8 without kind 3:** its settings apply; governance stays as last held.
- **Neither:** nothing changes. Absence is not a reset for either record.

Defaults are chosen so that a room whose owner never publishes kind 8 behaves
exactly as it did in 1.7.4, which is also what members see while an owner is
still on 1.7.4. A newer kind 8 that leaves a tag out turns that setting off:
the record is the owner's whole settings, and a writer leaves out what is off.

Members keep the newest copy per room in the `channel_settings` table:
its timestamp, signature, tag 1's value and tag 2's byte as written
(`admission`, 0 when absent) (`Database::ingest_channel_settings`).
The table is created on first use rather than by a numbered migration, so the
schema stays at 62 and 1.7.0 still opens the database. A table made before
`admission` gains it when the database opens
(`shape_channel_settings_locked`), its rows reading 0. The row goes with the
room when it is forgotten or deleted.

### Publishing and fetching

**Owner** (`maybe_publish_channel_settings`, on the Ember maintenance tick,
once a minute, beside the kind 3 republish and under the same gates, and at
once after a rotation committed from a command,
`NetworkCommand::PublishOwnedChannelSettings`). It publishes kind 8 as soon as
the commitment list differs from the one it last published, both read from
the room's epochs when signed, so every key rotation and every rotation taken
back goes out, including one taken back and minted again under the same epoch
(with the same key from 1.8.0, whose owner rotations derive it, and another
before); then once more within 30 minutes
(`CHANNEL_SETTINGS_CONFIRM_SECS`), and otherwise on kind 3's republish cadence
(`MODERATION_REPUBLISH_SECS`, 6 hours) and once each launch. The first of a
launch is confirmed within 30 minutes too when its commitments differ from
those of the copy held, so a rotation committed just before a quit, or before
the launch's first pass, gets its confirm. A room's keys are
read only when its key generation has moved (`Database::channel_key_generation`,
moved by every write to the room's epochs) or its schedule has come
(`channel_settings_read_due`, `channel_settings_publish_plan`), and reading,
decrypting and signing run on the blocking pool (`read_owned_channel_settings`),
so a settled room costs a pass nothing. A publish that could not start, or that
no node acknowledged, is tried again a minute later
(`CHANNEL_SETTINGS_RETRY_SECS`); a room the gates hold back is looked at again
after five minutes (`CHANNEL_SETTINGS_HELD_BACK_SECS`), or as soon as its keys
move. It goes to the same lookup-backed replica set as kind 3
(`start_own_channel_publish`). Every private room it owns publishes one, since
each states tag 2 = 1 (`owner_publishes_channel_settings`,
`own_channel_settings`): a room that has never rotated publishes tag 2 alone,
and one whose commitments run out keeps publishing without them, so
commitments it no longer stands behind are taken back. A public room publishes
nothing. Each copy is held locally once its publish has started and before it
goes out, so the next stamp counts on from it.

A rotation's sealed key records go out only once the kind 3 snapshot
announcing it has committed (`rotate_and_commit`), so a rotation taken back
hands its key to nobody. Nor does its commitment: the snapshot is checked for
size before the key is stored, and from just before the key is stored until
the commit or the rollback is done the room is marked as rotating
(`RotatingRoom`), and a settings pass signs nothing for it. The pass also
signs nothing from a read during which the room's key generation moved, which
is what a rollback finishing between its read and its check leaves; ending the
rotation moves the generation, so the room is read again on the next pass. A
moderator's ban rotated from the owner loop needs no mark: it stores the key
and starts the snapshot on the network task, which the settings pass also
runs on. Records a rolled-back rotation sent before this build cannot be withdrawn.
They share their DHT keys with the records of the key minted next under the
same epoch, which replace them on every storer that receives both and which a
member reading both takes first (newest first, in
`ingest_channel_epoch_records`); a member that stored the rolled-back key all
the same drops it once kind 8 commits to the new one (above).

**Members** (`maybe_refresh_channel_settings`). Decided for 1.7.5: kind 8 is
looked up on every third kind 3 pass, the first included, which with
`MODERATION_FETCH_SECS` (5 minutes) is every 15 minutes
(`CHANNEL_SETTINGS_FETCH_EVERY_PASSES`), and at once after a kind 3 pass
(`settings_owed_after_pass`) whose snapshot moved `key_epoch` past any before
it, or while this device is behind (`key_epoch_wanted` beyond the newest epoch
it holds) and the kind 8 it holds does not name `key_epoch_wanted`. The second
covers a lookup that fell between a rotation's kind 3 and its kind 8: the next
kind 3 pass asks again rather than leaving it for 15 minutes. Those extra
lookups back off while the room stays behind on the same epochs and no kind
8 lands (`settings_lookup_backoff_allows`): the first at once, the next a pass
later, then each twice as long after the one before, up to 6 hours
(`SETTINGS_LOOKUP_BACKOFF_MAX_SECS`). An owner on 1.7.4 never publishes kind
8, and a member behind its key would otherwise look it up after every pass.
A move of `key_epoch_wanted` or of the newest epoch held, or a kind 8 landing,
starts over; the lookup on every third pass goes on regardless. A lookup given up
on before it finished (`release_ember_search_state`) leaves the room owed one,
and an invite that could not be checked looks both records up at once (pending
invites, above). This build reads tags 1 and 2, both meaningful only in a private
room, and an owner applies its own tag 2, so it looks kind 8 up for private
rooms it does not own; a build that gives public rooms a kind 8 setting widens
that (`channel_settings_fetched_for`). A record is held only if its signer is
the room key this device joined and it parses, and only if it supersedes the
copy held (`moderation_supersedes`); a lookup that finds nothing writes nothing.

### Builds before 1.7.5

They do not store or read kind 8 (`channel_store_ok` refuses an unknown kind),
so until the network updates fewer nodes keep it, as for kind 7. They are
unaffected otherwise: nothing they rely on moves out of kind 3.

## Private membership records, v2 (item 9)

From 1.7.5. It fills in
[post-1.7.4 item 9](archived-plans/post-1.7.4.md#9-keep-private-room-membership-out-of-the-dht).
In v1 a private room's presence record names the room (`file_hash`,
`ember_file_hash`) and the member (`publisher_key`) in its header, so every
storer learns the roster, and its seal binds the room but not the member, so
a storer could copy the seal into a record it signs itself. A v1 key-epoch
record is filed under `epoch_key(channel_id, member, epoch)`, all public
values, with the member's key in the clear, so anyone who knows the room id
can test whether a key is a member. Both kinds gain a second form. Code:
`presence_pseudonym`, `presence_room_blind`, `encode_presence_extra_v2`,
`decode_presence_extra_v2`, `epoch_blind`, `epoch_member_id`, `epoch_key_v2`
and `V1_CUT_OVER` in `channel.rs`;
`SignedRecord::channel_presence_v2_at`, `parse_channel_presence_member_v2`,
`channel_key_epoch_at` and the two `*_forms` builders in `publish.rs`;
`merge_channel_presence_blobs`, `ingest_channel_epoch_records`,
`maybe_refresh_channel_key_epoch` and `channel_epoch_lookup` in
`network/channel_membership.rs`. Public rooms keep v1 only: their join secret
is derivable by anyone, so blinding with it hides nothing.

v2 takes the room and the member out of the records. It does not take the
member out of the DHT traffic that carries them; see
[What storers still learn](#what-storers-still-learn).

### Presence, v2

Every derivation below takes `join_secret`, the secret the room seals new
traffic with, which is the one `presence_key` already folds in.

| Field | Value |
| --- | --- |
| `keyword_hash` | `presence_key(channel_id, join_secret, presence_epoch(timestamp))`, as v1 |
| `file_hash` | room-blind id: `BLAKE3(room-blind key)[..16]` |
| `ember_file_hash` | room-blind key: the Ed25519 public key whose seed is `blake3::derive_key("ember channel presence room v1", channel_id || join_secret)` |
| `file_size` | byte 65 kind 2, byte 66 `CHANNEL_FLAG_PRIVATE`, with `CHANNEL_FLAG_DEPARTED` for a leave |
| `publisher_key` | the pseudonym: the Ed25519 public key whose seed is `blake3::derive_key("ember channel presence pseudonym v1", member_seed || channel_id || join_secret)`, `member_seed` being the member's long-term Ed25519 seed |
| `timestamp` | the record is filed under the presence epoch of this stamp |
| name | empty |

The room-blind key is a valid point and `file_hash` derives from it, so the
storer rule every kind shares holds unchanged, and the record names neither
the room nor the member. (The STORE that carries it still names the member:
see [What storers still learn](#what-storers-still-learn).) The pseudonym is
the same across presence epochs while the join secret stands, so a tombstone
replaces the live record under the one store key, as in v1.

`extra`, `PRESENCE_EXTRA_V2_LEN` = 234 bytes:

| Offset | Len | Field |
| --- | --- | --- |
| 0 | 1 | `PRESENCE_EXTRA_V2_VERSION` = 2 |
| 1..25 | 24 | nonce |
| 25..234 | 209 | 193-byte plaintext sealed under `content_key(join_secret)`, and tag |

The plaintext is v1's, then the member: `noise_pub(32) || nick_len(1) ||
nickname padded to 64 || member_pubkey(32) || binding(64)`, the pad's last
two bytes carrying the member's languages as in v1 (see kind 2 above). The AAD is
`"ember-channel-presence-extra-v2\0" || channel_id || pseudonym_pubkey`
(`presence_extra_v2_aad`). The binding is the member's long-term key's
signature over `"ember-channel-presence-binding-v2\0" || channel_id ||
pseudonym_pubkey || presence_epoch(8) || departed(1, 0 or 1) || timestamp(8)`
(`presence_binding_preimage`).

**Readers** (`parse_channel_presence_member_v2`): for each join secret held,
newest first, a blob whose `file_hash` is that secret's room-blind id is
read as v2 and only as v2. It is kept only if the pseudonym's signature
checks, `ember_file_hash` is the room-blind key, the record is kind 2 flagged
private, `keyword_hash` is `presence_key` for the presence epoch of its
stamp, the seal opens under the pseudonym's AAD, and the binding verifies for
that pseudonym, epoch, flag and stamp. The member is then the key the seal
names, not the signer. A v2 record that fails any of these is dropped. A seal
copied into a record another key signs fails the AAD; a seal re-made for
another pseudonym by someone holding the content key opens, and fails the
binding, which names the member's own pseudonym. The record opened under the
current secret counts as proof of the current key for
[admission](#admission-item-8); in a private room a v1 record does not.

### Key epochs, v2

For epoch `E` (at least 1), sealed by the owner to one member. The blind is
derived from the owner–member pairwise secret, the static X25519 DH between
the owner's identity key and the member's that the envelope's wrapping key
(`derive_channel_epoch_secret`) already uses, under a purpose of its own and
with the epoch fixed at 0, so it is per room and per member and does not
change with the epoch. The owner computes it from its seed and the member's
key, the member from its seed and the owner's key, which kind 3 names.

- `pairwise = derive_pairwise_capability(seed, peer_pubkey,
  "ch-epoch-blind-v2" || channel_id, 0)` (HKDF-SHA256 over the DH, as every
  pairwise capability; `EPOCH_BLIND_PURPOSE`).
- `blind = blake3::derive_key("ember channel epoch blind v2", pairwise)`
  (`epoch_blind`).
- `member_id = blake3::derive_key("ember channel epoch member v2", blind ||
  E as i64 little-endian)` (`epoch_member_id`), a different one in every
  epoch, so a storer cannot link one member's key records across rotations
  once v1 stops going out. Until then it can: see
  [the transition](#the-transition-and-the-cut-over-in-180).
- `keyword_hash = BLAKE3("ember:channel:epoch:v2" || channel_id ||
  member_id || E as i64 little-endian)[..16]` (`epoch_key_v2`), with
  `channel_id` the record's `file_hash`.
- `extra` = `member_id(32) || E(8) || envelope`: v1's layout and length.
- `file_size` flags `CHANNEL_FLAG_PRIVATE | CHANNEL_FLAG_BLINDED` (`0x04`, a
  bit no kind used before). Header otherwise as v1: the channel id and pubkey,
  signed by the channel key. The envelope is unchanged.

The key is built only from what the record carries, so a storer recomputes it
as it does `epoch_key` (below); only someone holding the member's blind can
compute the member id to find or test the slot by. That holds for the v2
record alone: while the v1 copy beside it goes out, its key, `epoch_key`, is
built from the room id, the member's key and `E`, all public values, so
anyone who knows the room can still test whether a key is a member. A reader
takes a flagged record as its own when `member_id` is the one it derives
against the owner's key; the parse has already checked `keyword_hash` against
`member_id` and `E`.

**A member computes its record's key for any epoch directly,** whatever it
holds or missed: one several epochs behind, one whose copy of a rotation was
never published, and one unbanned after rotations it was left out of all look
up the current epoch's record as a member who never fell behind does. Each
pass looks up the newest epoch in the retention window the member is missing
(`channel_epoch_lookup`, which reads epoch numbers only, on the blocking
pool), so history under the epochs in between comes after the current key. A
key stored clears the room's fetch stamp, so the next missing epoch is looked
up on the next maintenance tick (`EMBER_MAINT_INTERVAL`, a minute) rather than
possibly the one after, the fetch interval (`CHANNEL_EPOCH_FETCH_SECS`) being a
minute too. A room with nothing to look up is stamped like one looked up. The
window runs back from the newer of the announced epoch and the newest held,
as the retention keeps it, and a fetched key the retention drops on arrival
counts as nothing found. An older epoch a lookup did not find is passed over
for six hours (`CHANNEL_EPOCH_MISS_RETRY_SECS`) when every walk of the lookup
finished, enough peers answered one for finding nothing to mean the record is
not there (`MIN_RESPONDERS_FOR_ABSENCE`, four, as recovery reads absence), and
the epoch was already older than the one the room announced when the lookup
began (`EpochLookupEnd::miss_counts`), and not while chat is locked. The announced one never is, nor is anything
after a lookup nobody answered. Otherwise a member who joined after a
rotation, to whom the epoch before it was never sealed, would ask for it
every minute for as long as it stayed in the window.

**Owners renew the retained epochs too.** The owner pass renews the current
epoch's records when the epoch has moved or six hours have passed since it
last got them all out, and about once a week (`RETAINED_EPOCH_RENEW_SECS`) each
older epoch the room still keeps is renewed as well, sealed the same way to
every unbanned member on the roster (`maybe_renew_retained_channel_epochs`).
When each epoch's records last all went out is kept in the database
(`channel_epoch_renewals`), the current epoch's included, so the week holds
across restarts and an epoch's first week as an older one counts from its
last renewal as the current one. One older epoch at a time across all the
rooms the device owns, the longest unrenewed first: its records are sealed
together, members in an order drawn afresh (`seal_epoch_records`, as an
owner's own ban seals them too), and started as the publish table has room
beside a margin of 16 slots, since a large room's epoch can hold more records
than the table and starting them all at once would push out the next room's
snapshot. Each batch leaves out members banned since the records were
sealed, and a room deleted or handed over meanwhile is dropped. The epoch
counts as renewed once every record has started; a batch held up for longer
than a republish interval is sealed again. A key-epoch record lives 30 days from
its last renewal, so without this an older epoch would lapse a month after
it was superseded, and one minted before a member joined would never be
sealed to them. Either way the member could not read what a peer still on
that epoch re-served, or an attachment sealed under it. Sealing an older
epoch to a member who joined after it, or to one unbanned since it was
minted while they were banned, gives them nothing a catch-up would not:
replies are sealed under the responder's current key.

### Storer rules on 1.7.5

- **Kind 2:** unchanged except that `presence_extra_store_ok` also takes 234
  bytes led by 2. A storer cannot open the seal or check the binding.
- **Kind 5:** the publisher is the channel key (`ember_file_hash`, of which
  `file_hash` is the hash) and `epoch_envelope_store_ok` passes. Unflagged,
  the key must be `epoch_key(file_hash, member, E)` from the extra, as before.
  Flagged `CHANNEL_FLAG_BLINDED`, `E` must be at least 1 and the key must be
  `epoch_key_v2(file_hash, member_id, E)` from the extra. Either way a record
  is kept only under the one key it derives; any key pair can be a room's, so
  what the rule holds a signer to is that derivation, not who signs.

**Builds before 1.7.5 keep neither:** `presence_extra_store_ok` there knows
32 and 138 bytes only, and a v1 storer recomputes `epoch_key` from a v2
record's extra and finds it filed elsewhere. Like kinds 7 and 8, v2 lives on
1.7.5 storers only until the network updates.

### The transition, and the cut-over in 1.8.0

**Publishing.** From 1.7.5 to 1.7.8 builds published both forms, stamped
alike; what 1.8.0 still publishes is below. A private presence record went
out as v2 and v1, under the same presence key; the two never share a store
slot (publisher and `file_hash` both differ), so neither replaces the other.
A republish or a leave counts as landed when any form it sent stored
(`any_publish_stored`), since a reader takes either. A key-epoch record
always goes out as v2 (every rotated epoch is at least 1), and from 1.7.5 to
1.7.8 went out as v1 too. `SignedRecord::channel_presence_forms` and `channel_key_epoch_forms`
build the forms; rotation, the owner's renewal
(`queue_channel_key_epoch`, whose key read, DH and seals run on the
blocking pool, `seal_epoch_records_to`) and an unban's re-seal publish the
same ones. They are queued per room rather than published at once, and
started a few at a time as the publish table has room
(`drain_channel_epoch_handouts`).

**What the transition gives away.** A key-epoch record's v2 and v1 copies
went out together, stamped the same second and carrying the same envelope,
and the v1 copy named the member. A storer that holds both links the v2 copy's
`member_id` to that member, so until 1.8.0 one member's key records could be
linked across rotations after all, and each v1 copy's key stays testable from
public values (above). The v2 ids are per epoch, so this needs no cut-over
rotation of its own: the first epoch minted after v1 stops has ids nothing
published before linked.

**Reading.** Presence: one walk of the presence keys, as before, returns
both forms; each blob is read as v2 first and as v1 only if it is not v2, and
the newest record per member wins, with the v2 copy standing over a v1 copy
signed the same second (`merge_channel_presence_blobs`). Key epochs: each
pass looks up the newest missing epoch under its v2 key and its v1 key; the
two lookups are held until both end and read together
(`buffer_channel_epoch_records`), newest first and v2 first among copies
signed the same second.

**1.8.0 stops publishing v1,** the same release that stops sending the old
chat frames (item 2), so a room has one cut-over. A private room's presence
record goes out as v2 alone, and a public room's as v1 alone, as before. The
owner's own key-epoch copy stays v1 as well as v2: kind 3 already names the
owner, so v1 hides nothing there, and it is the form a device restored from a
backup reads its keys back from (`catch_up_own_epochs`). 1.8.0 still reads
v1, which is what members on 1.7.4 publish; stopping that, and with it
admission on a v1 presence record, is left until no such members remain.

**The cut-over also rotates every private room once.** During the
transition a member's v1 and v2 presence copies sit side by side under one
presence key with the same stamp and flags, so a storer keeping a table can
link pseudonym `P` and room-blind key `R` to member `M` and room `C`. `P`
and `R` change only when the join secret does, so without a rotation the v2
records after the cut-over would carry ids the transition already linked.
Owners therefore rotate each private room they own once when they stop
publishing v1, and the v2 ids after it are unlinkable to the transition's
(as far as the records go; see below). The first time 1.8.0 runs, every
private room the identity owns is marked as owed a rotation
(`take_channel_cut_over_rotations`, recorded in `channel_cut_overs` under
`V1_CUT_OVER` so it is done once), and the owner
loop makes it with the snapshot naming the new epoch, as it makes the one a
moderator's ban is owed, once the routing table has heard from enough
contacts (`MIN_STORE_NODES`) to store that snapshot: members learn the epoch
from nothing else, and the next regular republish is hours away. An owner's
snapshot that no storer took, one announcing a rotation included, goes out
again five minutes later (`note_owner_snapshot_finished`). A room created later
never had a v1 record, one taken over is owed its rotation by the takeover,
and one recovered onto the device after the cut-over was taken is marked by
the recovery (`adopt_recovered_owned_channel`), since the device it came from
published its v1 records. Key-epoch records do not need it, since their ids
change with every epoch, but the same rotation is what gives them their first
epoch past the transition.

**Rooms with members still on 1.7.x rotate once more.** A member still on
1.7.5 to 1.7.8 when the owner rotates takes the new key and goes on
publishing v1 and v2 presence side by side under it, so storers link that
member's new ids at once, and they stay linked after the member updates. The
owner reads those copies in its own presence walks: a v1 copy opened under
the current key from a key on the roster (`merge_channel_presence_blobs`'s
third set) is noted with the epoch it was seen in (`note_channel_v1_walk`, in
`channel_v1_sightings`), counted only once the cut-over's rotation is made
and only in the room's current epoch. Each walk after that which finds
records but no such copy adds the time since the previous walk to a quiet
span, at most `PRESENCE_FRESH_SECS` (20 minutes, what one walk speaks for),
and a sighting starts the span over. A walk that found nothing at all counts
for nothing; one only this node's own store answered still counts, for at
most the 45 minutes a presence record lives there, which is nothing against
a week. So time the walks did not watch counts for little, and an owner who
was offline, or not in its own room (which it then does not walk), does not
take the silence for an update. A rotation in between, a ban's say, carries
the sightings into its epoch with the span started over and the first
sighting kept: a member seen on 1.7.x took that key too, and may have
published v1 under it before updating. Once the span reaches a week
(`V1_RELINK_QUIET_SECS`), or 30 days after the first sighting
(`V1_RELINK_GRACE_SECS`) if they keep coming, or if the owner has since
stopped walking the room, the room is owed a second rotation
(`take_channel_relink_rotation`), recorded in
`channel_relink_rotations` so it is made once. That unlinks everyone who
updated meanwhile. A member away longer than the quiet week and still on
1.7.x, or one who never updates, is linked again by this rotation as by any
other. A room never seen with such a copy is owed nothing, the first
rotation having been enough. Both tables are per database: a second device
owning the room keeps its own, and may make the second rotation once more
itself, which costs only that rotation. A device that downgrades to 1.7.x
and comes back is not rotated again for the cut-over, which is recorded.

**Two devices owning a room.** An identity can own a room on two devices, and
each makes the room's rotations on its own. Every owner rotation, the owner
pass's and an owner's own ban alike, mints the key the room's seed derives for
the new epoch (`derive_owned_epoch_secret`) rather than drawing one, so two
devices rotating from the same epoch mint the same key instead of splitting
the room between two. The same epoch therefore always gets the same key, which
sets three rules:

- A rotation starts past the newest epoch the room has announced
  (`key_epoch_wanted`), not just the newest held here
  (`next_rotation_epoch`, and the owner pass likewise): the other device's key
  for an epoch it already sealed must not be minted again under a ban it did
  not make. A device learns of such an epoch from every copy of the snapshot
  a lookup brings back, those it does not apply included
  (`note_owned_snapshot_seen`). A device behind the room's announcement looks
  up its own copy of the newer key as a member would
  (`channel_epoch_lookup`), whether or not it is in the room (never for a
  room deleted here), and then the epochs in between, which the other device
  sealed to this identity too; the newest key fetched so brings its next
  owner pass forward, which re-seals it to the members this device knows. Until
  then it sends, and re-seals, under the newest epoch it holds, which members
  still read. An owner not behind checks for such a gap every six hours.
  Meanwhile its snapshots announce the room's newest epoch, not the one it
  holds, so a member whose newest snapshot is this device's is not told to
  stop at an older epoch. One whose lookups, each answered by enough peers,
  have gone on finding nothing for twelve hours (`OWNER_BEHIND_ROTATE_SECS`,
  counted in the
  database across restarts, each gap between lookups adding ten minutes at
  most, so time offline counts for little) rotates past the epoch it never
  found (`note_owner_epoch_missed`): the other device announced it and left
  before its records were stored, and the members told of it cannot read or
  send until a newer key reaches them.
- A rotation claims its epoch: it mints only if neither that epoch nor a later
  one is held or has been announced (`mint_channel_key_epoch`), the check and
  the mint in one transaction. An owner's ban that loses that race is refused
  with `channels_owner_reading` and can be made again on the room as it now
  is: whichever rotation took the epoch sealed it before this ban was
  committed, so the member being banned has that key too. A pass that loses
  it, or cannot announce a rotation yet, tries again a few minutes on
  (`OWNER_SNAPSHOT_RETRY_SECS`) rather than at its next republish; a pass
  brought forward so re-seals the current epoch only when it has moved or its
  six hours are up.
- A key taken back, by a rotation whose snapshot did not commit, must not
  have gone out, since the next rotation from that epoch mints it again.

A device that takes in the other's newer snapshot (`ingest_channel_moderation`)
banning someone it had not banned, while it already holds the epoch the
snapshot names or a later one, may have sealed that key to them before it
knew: it owes the room a rotation past it (`owe_rotation_for_unseen_bans_locked`),
made on its next owner pass, which is brought forward. So does a copy it does
not take that names the epoch this device is on, while that is the newest the
room has announced, and leaves out someone this device's own snapshots ban
(the newest the record carries, never the owner's key) who was banned before
that copy was signed: whoever signed it did not know of the ban and may have
sealed this very key to them, as when both devices ban someone in the same
minute and the room keeps one of the two snapshots
(`note_owned_snapshot_not_taken_locked`). This device's own snapshots carry
every such ban, so they owe nothing. The name the other
device renamed the room to is taken with the snapshot (`apply_own_room_name`),
unless this device renamed the room since that snapshot was signed; otherwise
this device's next republish and registry renewal would name the room back.
The once-a-day rule stays the registry's, which refuses a rename too soon
after the other device's. Two snapshots the
devices signed in the same second are settled as members settle them, by
signature: each device keeps the signature of its newest
(`note_owner_snapshot_signed`) and takes the other's only if it orders after
(`owner_takes_fetched_locked`), so neither republishes over the one the room
kept.

And because a snapshot is a whole state whose newer stamp wins, an edit
signed from what a device held before the other device's edit undoes that
edit everywhere. A look counts when it found the snapshot on another node,
not just in this one's own store, or when enough peers answered it for
finding nothing to mean something (`moderation_look_answered`). A routine republish signs only after such a
look, begun within the last 30 seconds or since the republish first asked,
and written to the database (`owner_republish_read_gate`); that leaves about
a minute between the look and the signature. Waiting two minutes for one in
vain, it puts itself off five minutes rather than sign, since a stamp taken
from a stale view would outrank every snapshot the other device signed
meanwhile, which this one would then refuse and undo; only once it has been
putting itself off for a republish interval (`OWNER_REPUBLISH_DEFER_MAX_SECS`,
six hours, each gap between tries counting ten minutes at most, so a sleep
does not count) does it sign regardless, so the room's renewal, and its
registry name with it, cannot hang on a network that answers nobody. Every
other commit of an owner snapshot, the UI's edits among them, waits for such
a look written within the last ten minutes (`owner_edit_waits_for_first_read`,
`OWNER_EDIT_READ_FRESH_SECS`), and is refused with `channels_owner_reading`
until then; one that finds a snapshot already fetched and still being written
waits the moments that takes instead (`wait_for_unwritten_read`). The refusal asks the moderation poll to look the room up at once,
whether or not the device is in it. Two minutes after the first edit refused
(`OWNER_EDIT_READ_WAIT_SECS`) edits go ahead regardless for ten minutes, and
the wait starts over after that, so an unreachable network, or Ember's
network being off, cannot keep the owner from editing, and a device woken
from a sleep still reads first. A recovered room's re-key, which has no one
to ask to try again, waits for the read itself (`wait_for_owner_read`), as
does a rename once the registry has granted the name, so the name it now
holds is not left without its snapshot. A
room created on the device, or taken over by its claim, counts as just read.
In a room the device is in, the regular lookup every five minutes
(`MODERATION_FETCH_SECS`) keeps the view fresh, so edits there are not held
back once it has been read. An edit on each device within those few minutes
still has the later one win, as two people editing one document would.

**What it costs a member still on 1.7.4 or older.** They read neither the v2
chat frames nor the v2 key records. Lines from members on 1.8.0 are lost to
them from the cut-over on: 1.7.2 to 1.7.4 count each one as needing a newer
Ember, and older builds drop them silently. From the rotation on they cannot
follow the key, so they read nothing more, and nothing tells them so, since
their lookup for the new epoch finds no record. Updating lets them back in on
the current key.

### What storers still learn

v2 hides the room from storers but not the member. Every DHT STORE and
FIND_VALUE is signed under the sender's long-term DHT identity
(`identity.ed25519_secret_key`, with `sender_id = BLAKE3(pubkey)[..16]`),
which is the same key a member is known by in its rooms. A v2 presence record
goes straight from the member to its storers, and a member's key-epoch
lookups come from the member, so a storer sees which member stored or asked
for which presence key and which key-epoch key, and with that the
pseudonym, room-blind key and blinded member id that member uses. It still
cannot tell from the records which room those belong to. Sending membership
STOREs and lookups under a throwaway DHT identity, ideally through a relay,
would close this; it is transport behaviour, not a record format, and is
planned in [post-1.7.5 item 1](archived-plans/post-1.7.5.md#1-private-room-membership-traffic-under-a-throwaway-dht-identity).

## Feed heads (record type 0x04)

Not a room format, but a DHT record with the same header and trailer framing
as channel records (`network/ember/feed.rs`, `SignedRecord::feed_head_record`).
A feed is a signed, updatable list of files under a publisher's identity; the
head points at the current list, which is an ordinary collection file
fetched like any download. Design: [post-1.7.5 item 3](archived-plans/post-1.7.5.md#3-follow-a-publisher-feeds).

**Privacy.** A feed is public to whoever has its link, and to nobody else
unless it is listed (below). The 16-byte salt only the link holds is never
sent: the head names its feed by the salt's locator, and everything in it but
its sequence is sealed under a key derived from the salt, as is the list. A
storer of the head, or of the list's source records, sees who publishes a
feed and when it was published, and nothing of its title, description or
files; it cannot compute the link, the list's hash, or the feed stream's ids
and capabilities.

**Keys.** From the salt: `locator = BLAKE3_derive_key("Ember feed locator
v1", salt)[..16]`, and the sealing keys `BLAKE3_derive_key("Ember feed head
key v1", salt)`, `BLAKE3_derive_key("Ember feed list key v1", salt)` and
`BLAKE3_derive_key("Ember feed nonce key v1", salt)`. Sealing is
XChaCha20-Poly1305 under the head or list key, `nonce(24) || ciphertext ||
tag(16)`, the nonce the first 24 bytes of `BLAKE3_keyed(nonce key,
len(aad)(8, LE) || aad || plaintext)`: the same bytes seal the same way, so a
list written again from its items is the list its head names.

**Header.** `record_type` `RECORD_TYPE_FEED` (`0x04`), signed by the
publisher's identity key:

- `keyword_hash` is `feed_key = BLAKE3("ember-feed-v2" || publisher || locator)[..16]`;
- `file_hash` is the locator, so the per-publisher dedupe keeps one head per
  feed;
- `ember_file_hash` is the BLAKE3 of the trailer's extra bytes and
  `file_size` their length, naming nothing of the feed;
- the name is `-`.

**Trailer.** Framed as the channel trailer, little-endian: `version(1) = 2 ||
sequence(8) || sealed`, where `sealed` seals `list_ed2k_hash(16) ||
list_blake3(32) || list_size(8) || item_count(4) || total_size(8) ||
flags(1) || title_len(1) || title || description_len(2) || description`
(title 1 to 64 bytes, description at most 256) under the head key, with
`aad = "ember-feed-head" || version || publisher || locator || sequence`.
`total_size` is the sum of the sizes of the files the list names, as the
publisher counted them, for display. Flag `0x01` (`FEED_HEAD_DELETED`) marks
a tombstone (below); other bits are ignored, for later builds. From 1.8.2
the description may be followed by later fields, each `tag(1) || len(1) ||
value(len)`, which a reader skips whatever their tag (`later_fields_whole`);
none is assigned yet, a tag keeps its layout once it is, and none may be
written while followers on 1.8.1 or earlier, which refuse any byte past the
description, still matter. A body with a field out of bounds, text that is
not UTF-8, a byte short, or a later field cut short is refused. Followers
from 1.8.2 that find a head of a later version than they open, with a
sequence above every one they read, say the feed needs a newer Ember
(`feed_head_of_later_version`) rather than that it is gone; the head they
hold stays. `sequence` is the publisher's clock in
milliseconds, never less than one past the last it published
(`next_sequence`), so the latest publish wins on any of the publisher's
devices; a device's republish first looks for a newer head and leaves it in
place. A follower opens the head with the salt, takes the highest `sequence`
it has seen and never goes back.

**Storers** that know the type (`accept_record`, `feed_store_ok`) refuse a head
whose `keyword_hash` is not the `feed_key` of its signer and locator, or whose
trailer is not version 2 or later with a sequence after it; they read nothing
more, as nothing more can be read without the salt, so a later version
passes through them. They keep it `CHANNEL_GOVERNANCE_TTL` (30 days),
replicate it, and among a feed's heads keep the highest `sequence`, then the
newest timestamp (the larger signature on a tie), so a device's republish of
an older head, or a newer one signed after the clock went back, is ranked as
followers rank it. One publisher may hold at most 64 heads across every key
on a storer (`MAX_FEED_HEADS_PER_PUBLISHER`, far past the eight feeds one
identity keeps and their tombstones), as each feed's head has a key of its
own and no per-key cap binds it; a head replacing a head the publisher
holds there is always taken (a record of another type under that key with
the same `file_hash` is not one). A tombstone holds its slot for up to about
60 days (re-sent for 30 days after the delete, each copy kept 30), so heavy
delete churn on a tiny network, where one storer holds most of an identity's
heads, can reach the cap. Builds before it file it as an unknown type for
`KEYWORD_RECORD_TTL` (24 hours) without replicating or reading it. The
publisher republishes hourly while it runs, and on every publish: while most
storers are such builds, a head stored a day ago has often lost every node
that held it. Each republish is also pushed to friends with a session, as a
publish is, so a friend who followed since takes it whatever the DHT holds.

**Tombstones.** Deleting a feed ever published (a head sent or left pending)
signs a tombstone head: flag `0x01`, a sequence past every head the feed
published or left pending, the withdrawal's placeholder list fields (every
hash byte `0xFF`, size 1, no items, total 0) and the title last published
(`-` if none), with no description (`tombstone_head`). Storers rank it above
every live copy by its sequence, and a device's republish of the feed that
finds it yields, as to any newer head naming a list not its own. It is sent
at once, pushed to friends once a node stores it, and signed and sent again
every 6 hours (`feeds_own_deleted`, 10 minutes after a send no node stored)
until 30 days after the delete, by when every live head, each signed before
it, has lapsed.

**Followers** look a feed up every 30 minutes, and every 3 minutes while it
has never been found, for a day after following it. Each one-minute tick
takes as many lookups as that needs, and two more for those that reached no
node or fell behind, between 3 and 24 (720 feeds each half hour), up to 8 at
once. A lookup whose key gives
no head reads the feed's index shard (below), at most every 15 minutes, and
takes the head the newest listing of the feed carries, unless it withdraws
it. A follower that takes up a tombstone marks the feed deleted
(`FollowedFeed::deleted`): it keeps the feed's items and files, and the list
it holds, gives up any list fetch on its way, fetches no list and starts no
auto-download for it, and still looks it up, as a live head published after
it takes the feed back up: every 24 hours rather than every 30 minutes
(`DELETED_POLL_SECS`, counted so in each tick's share), and never in its
index shard, as no listing carries a head newer than the tombstone. "Check
now" on it says the feed was deleted.

**The list** is `"EMBRFL01" ||` a format-v2 collection
(`network/ed2k/collection.rs`) sealed under the list key, with `aad =
"EMBRFL01" || publisher || locator` (`seal_list`). The collection holds at
most 2,000 entries, each with name, size, eD2K, AICH and Ember BLAKE3, and
its name and author are the feed's title and the publisher's name. An entry
may carry a note, tag `FT_EMBER_NOTE` (`0xE3`, a string of at most 256 bytes).
A feed list never carries `FT_EMBER_FOLDER` (`0xE4`, a collection entry's
relative folder), so its bytes are the same as before that tag existed.
A follower uses a list only if its size, eD2K hash and BLAKE3 (of the sealed
bytes) all match the head, it opens under the salt, it parses, it holds
`item_count` entries and every entry names a file one could fetch; otherwise
the feed is marked broken. A list is at most 2 MiB (`MAX_LIST_BYTES`), sealed:
a publisher refuses to publish a larger one, and a follower that finds the
newest head naming a larger one says so and fetches neither it nor an older
head's list. A list an earlier build wrote in the clear is no longer served
and is deleted at startup; a feed of ours published with one is published
again, sealed.
The list is shared hidden by its publisher, under the name `ember-feed-list`:
served to whoever asks for its hash, and never in the Library, a browse
answer, a keyword record, KAD or a server. Its publisher announces it with an
Ember source record. A follower holding it does both only while "Share files
from this feed" is on for the feed, since either shows that its identity, at
its address, follows it, and otherwise answers as for a file it does not have.
Builds before 1.9.3 served the list of every feed followed to whoever asked,
and those before 1.8.0 announced it too. Turned off, no more records go out, and those other nodes hold lapse
within six hours. The publisher counts its followers by these records, so the
count is a minimum: followers that do not share the feed's files are not seen.
These source records go out ahead of the library's, so a publisher with a large library
behind a firewall is found as a source of a new list within one publishing
pass. A follower connected to the publisher as a friend also asks the friend
directly. A fetch is given up after 30 minutes with no byte and no source
(queued at one counts as a source), or 6 hours in all, and tried again 30
minutes later from the start: what it had is deleted, as the retry is a new
download and a list is at most 2 MiB.

**Links.** `ember-feed:` followed by `publisher(32) || salt(16)` in lowercase
unpadded RFC 4648 base32 (77 characters in all), or the same after
`https://emberp2p.org/feed/` or `https://www.emberp2p.org/feed/`, read in
either case and with whitespace around it. Only the one canonical encoding of
the 48 bytes is accepted (no character more than they need, padding bits
zero), so two texts never name one feed. A link whose publisher is not a
valid Ed25519 key is refused.

## Feed listings (record type 0x05)

A publisher may list a feed in a public index, for anyone to find in the Feeds
page's Discover tab without its link; a feed not listed is found only by its
link, as before (`network/ember/feed.rs`, `SignedRecord::feed_listing_record`).
The choice is made when the feed is created and can be changed at any time.
There is no directory server: the index is sixteen DHT keys.

A listing is public by design: it carries the salt, and so the link, and the
head in the clear.

**Header.** `record_type` `RECORD_TYPE_FEED_LISTING` (`0x05`), signed by the
publisher's identity key:

- `keyword_hash` is the index shard key `BLAKE3("ember-feed-index-v1" ||
  shard)[..16]`, where `shard` is one byte, `feed_key[0] % 16`;
- `file_hash` is the salt, so the per-publisher dedupe keeps one listing per
  feed in a shard;
- `ember_file_hash` is the list's BLAKE3, `file_size` its size and the name
  the title.

**Trailer.** Framed as the channel trailer: `flags(1) ||` the head in the
clear (`version(1) = 1 || sequence(8) || list_ed2k_hash(16) || item_count(4) ||
total_size(8) || description_len(2) || description`, then from 1.8.2 any
later fields as a head's sealed body has them, skipped alike). Flag `0x01` withdraws the feed from the
index. A walk from 1.8.2 counts the feeds it finds listed only in a later
head version, and not withdrawn, for Discover to say a newer Ember would
show them (`feed_listing_of_later_version`). Flag `0x02` (`FEED_LISTING_CANNOT_SHARE`, from 1.7.6) says followers
cannot fetch the feed's files now: its publisher can place no source record
(firewalled with no buddy, or no known address) and is not registered on the
rendezvous server either (see "Reaching a publisher" below). Discover shows such
a feed's running publisher as online with its files unavailable. Other bits
are kept for later builds. A listing names its feed by
publisher and salt, which is all its link holds, so Discover follows it as it
would the link. A withdrawal carries a
fixed placeholder head (`withdrawal_head`: title `-`, every hash byte `0xFF`,
size 1, no items) rather than the feed's, so it says nothing of the feed but
what the listing it displaces already said.

**Storers** that know the type (`feed_listing_store_ok`) refuse a listing whose
`keyword_hash` is not the shard key of its signer and salt, so one cannot be
aimed at whichever shard key lies nearest a storer, or whose trailer has no
flags and head version 1 or later (`listing_storable`). One of version 1 must
read as a follower reads it, header and trailer, or it would only take a
shard's slot from a real listing; a later version is read no further, and
passes through storers. A shard key holds listings and nothing else: any
other record filed under one of the sixteen is refused, off the wire and
when persisted records are restored, as it would take a slot the eviction
below never frees. They keep a listing a week
(`FEED_LISTING_TTL`; the publisher re-signs it hourly while it runs),
replicate it, and keep the newest timestamp per feed (the larger signature on
a tie). One publisher may hold at most 16 records under a shard key
(`MAX_FEED_LISTINGS_PER_PUBLISHER_PER_KEY`, twice the feeds one identity
keeps, for withdrawals of deleted ones), against 150 under other keys; a
replacement of one it holds is always taken. A shard key holding its 1,000
records (`MAX_RECORDS_PER_KEY`) drops its stalest listing for one signed
after it, but only a listing gone 3 hours unsigned: two of the publisher's
hourly re-signs (`FEED_LISTING_RESIGN_SECS`) plus the hour's skew tolerance,
so a listing whose publisher is running is never displaced, however often junk
is re-signed. Each is dated by the earlier of its stamp and when it was stored
(the date its expiry is aged from), so a stamp ahead of the clock buys nothing.
Junk filling a full shard keeps newcomers out only while it is re-signed, and
lapses within a week when it is not. Older builds file it as an unknown type
for 24 hours.

**The publisher** signs its listing anew with every publish and every hourly
republish while the feed is listed. Each listing or withdrawal of a feed is
stamped at least a second after the last, a stamp kept in the database across
restarts, and whether the feed is listed is read as it is stamped, so a
change of mind is never a tie nor outranked by a listing decided before it.
Taking a feed out of the index sends a withdrawal, the listing with flag
`0x01`, which displaces the last at each storer, and again with each
republish until a week after the last listing sent, by when it has lapsed. A
feed never listed while published sends none: no listing named it. Deleting a
listed feed keeps its salt as a tombstone, whose withdrawal the feeds service
sends within a minute while the Ember Network is on and daily after, until
the same week has passed.

**Discover** walks the sixteen shard keys, as rooms' Discover does, and keeps
the newest listing of each feed (the larger signature on a tie), signed and
stamped within the last week and no more than ten minutes ahead of the
local clock. A head's `sequence` past the listing's own time is cut to it, as a
head is published before its listing is signed. Discover drops withdrawn feeds,
takes at most eight listed feeds from one publisher (the most one identity
keeps), the last listed, and cleans titles and descriptions as any remote
text. A listing signed in the last 3 hours shows its publisher as active.
What a walk finds is cached: a shard that too few nodes answered, or that came
back with as many records as a lookup returns (300, `MAX_SEARCH_RESULTS`, so
it may hold more), keeps its cached feeds, and one that settled without a
cached feed forgets it. Rooms' Discover settles shards by the same rule. The
user can hide a feed or a publisher from Discover, locally.

## Feed file stream (type 0x09)

A follower fetches a feed's file from its publisher first over the file
stream chat attachments (`0x07`) and room transfers (`0x08`) use
(`network/ember/attach.rs`, `attach_stream.rs`), under a first byte of its
own, `FEED_STREAM_MSG_TYPE` (`0x09`). Neither side need be the other's friend
or share a room with it (`network/feed_direct.rs`).

**Carriers.** The follower dials QUIC to the publisher, with the
publisher's node id pinned in the TLS verifier, at the address and QUIC port
of the publisher's own signed Ember source record for the file, a reachable
one (not firewalled, a TCP port set, not a special-use address; TCP alone when
it names no QUIC port), or for a
friend publisher at the address of their last session, at once. After 3
seconds without QUIC (`TCP_HEAD_START`) it dials the publisher's TCP upload
port beside it, as a Noise secure stream that must prove the same node id,
whose first byte after the handshake is `0x09`. Never over a relay.

**Request.** The shared 46-byte request: `0x09 || version(1) = 1 ||
reserved(4) || xfer_id(16) || tag(16) || start_chunk(4, LE)`, where
`xfer_id = BLAKE3_derive_key("Ember feed stream id v1", publisher(32) ||
salt(16) || ed2k(16))[..16]`, the tag is `BLAKE3_keyed(capability,
"ember-attach-stream-tag-v1" || xfer_id)[..16]`, and `capability =
BLAKE3_derive_key("Ember feed stream capability v1", publisher || salt ||
ed2k)`. Both are public to whoever holds the feed's link and list; what they
show is that the dialer does, and they name one file of one feed.

**Answer.** A status byte (`0` ok, `1` unknown, `2` unauthorized, `3`
source gone, `4` bad cursor, `5` busy), then for `0` the file's size (8, LE), its chunk
count (4, LE) and a 32-byte value for each 256 KiB chunk, then the chunks
from `start_chunk` to the end. A file may be up to 8 GiB
(`FEED_STREAM_MAX_BYTES`) here, against 2 GiB for the other two types; a
larger one is fetched over eD2K. Where the other types send each chunk's own
BLAKE3, a feed stream sends its **chaining value** in the file's BLAKE3 tree
(`chunk_value`: the chunk hashed at its offset into the file and finalised as
a non-root node; for a file of one chunk, its BLAKE3), so the values merge, as
BLAKE3's tree does, into the file's BLAKE3 (`root_of_chunk_values`). The
follower refuses a list that does not come to the BLAKE3 the feed's signed
list names, and a chunk whose value is not the list's, before a byte of it is
written: a publisher whose file changed, or anyone between, cannot put a
wrong byte on disk. The finished file is then checked against the list's
eD2K, AICH and BLAKE3 as any download is. Once it has read the last chunk the
follower closes QUIC with `attach done`, or writes `0x01` on TCP.

**The publisher** serves a file under its `xfer_id` while the file is named
by the list of a feed's published head or its pending one (what a follower
can hold; not the editor's unpublished items), is still shared with everyone
and has the BLAKE3 the list names; the table is rebuilt each minute and on
every publish or delete, one rebuild at a time. Each request is checked
again as an eMule upload is: the file must still be shared with everyone in
the Library (when the Library can be read without waiting), not friends-only
by `known.met`, not recorded as unshared (the Library can be behind that
record), and it is opened through the approved-root layer, inside a
shared or download folder and not through a link out of them. It answers `1`
to an id it does not serve or a file that fails these, and `3` to one that
cannot be opened there. A file whose chunk list is not cached is hashed for followers
one at a time, at most 32 GiB of such reads an hour (`FEED_HASH_BUDGET`),
since anyone with the link may ask for any of a feed's files; past that it
answers `5`. Once the chunk list is ready it takes a serve slot, and answers
`5` while 8 feed streams already run (`MAX_SERVES`) or 2 to this follower's
node id (`MAX_SERVES_PER_FOLLOWER`). A stream is a priority upload, ahead of
the eD2K slots, within the upload limit; one whose follower takes less than
1 MiB over 60 seconds spent waiting on them (time waiting on the upload limit
aside) is ended (`FEED_MIN_BYTES_PER_WINDOW`).

A follower is counted as having downloaded a file once it has been sent a
whole file's worth of it, over this stream and its earlier ones (kept in
memory, for up to 8,192 follower and file pairs), and acknowledges the
stream that brought it there. Each node id counts once per file; a file's
count stops at 10,000 (`FEED_DOWNLOADS_PER_FILE_MAX`), and counts of a file
the feed no longer lists are dropped at the next publish.

**The follower** writes each verified chunk's missing bytes into the
download's part file, as any source does, and asks again from the next missing
chunk when the next four are held already. A `5` is asked again after 15
seconds, doubling to at most 2 minutes, and ends the stream after 8 in a row;
the download's hold for its publisher ends meanwhile once nothing arrives, so
the rest of the network is asked alongside. Three failed dials or streams in
a row, any other refusal, or a chunk that does not verify end it, and every
network is asked for the file. A feed's download restored after a restart is
held for its publisher again, as when it was started.

**Lists.** From 1.7.6 the publisher also serves its feeds' published and
pending lists on this stream, under the same `xfer_id` and `capability`
derivations with the list's eD2K hash, from the app folder it keeps them in.
A list is never in the Library, so none of the Library's checks apply to it.

## Reaching a publisher (1.7.6)

A follower whose list fetch has found no source for 3 minutes
(`REACH_AFTER`), at most once every 20 minutes per feed or at once on Retry,
reaches the publisher through the rendezvous server
(`network/feed_reach.rs`). A firewalled publisher with no buddy places no
source record, while its head and listing still go out, so its feed was
found and never loaded.

**Presence.** Each heartbeat, after the friend and room registrations, the
publisher registers its 16 most lately published feeds (`MAX_REGISTERED_FEEDS`)
with `POST /v4/presence/register` as sealed intros: `intro = true`,
`peer_pubkey` its own key, and `intro_key = BLAKE3_derive_key("ember-feed-presence-key-v1:{epoch}",
publisher(32) || salt(16))`, with the capability that key derives as a
sealed intro's does (`ember-intro-presence-v2:{epoch}` over publisher ||
key). Only holders of the feed's link can compute it. The server checks
the derivation under the registrant's key, as for any sealed intro, and
learns nothing of which feed it is; no server change was needed. A server
that refuses sealed intros gets no feed entries.

**Lookup.** The follower looks the capability up for the current and the
previous epoch, and checks the answer as a friend's is: signed by the feed's
publisher key over the address, the key hashing to the id asked for, fresh,
and a routable IPv4.

**Connecting.** In order, stopping at the first that works:

1. *Direct:* the registered address and TCP port, as the feed stream's
   secure TCP carrier, pinned to the publisher's node id. An address the
   follower's IP filter, ban list or "Block private IPs" refuses is not
   dialled, here or after a punch, and the next way is tried.
2. *Hole punch:* the follower first registers presence for the publisher
   alone, under the pairwise capability their keys share (so the
   publisher's reply is admitted), then `POST /v4/punch/register` under the
   feed's capability. A publisher answers a punch from a non-friend only
   when its capability is one of its own feeds', only from an IP-bound
   (v4) registration whose proof verifies, at most 6 a minute and 2 from
   one follower, and only toward an address its listeners would take a
   connection from: never a banned one, nor, with "filter incoming
   connections" on, one the IP filter blocks. While the filter's list is
   still loading it leaves such a punch unacknowledged for its next poll.
   Otherwise it
   acknowledges it, registers a reply to the follower, and dials it to open
   its NAT. The follower dials QUIC pinned to the publisher at the address
   the reply names, and the publisher's accept loop serves the feed stream.
3. *Server relay:* an offer under the feed's capability whose sealed
   envelope names the purpose `feed-list`. The publisher accepts it only
   for one of its own feeds' capabilities, at most 2 at once
   (`MAX_FEED_RELAY_SESSIONS`) and one per follower, runs the secure
   handshake as the responder over the relay, and serves the feed stream for
   lists only, for at most 2 minutes. A follower that has not joined,
   finished the handshake and asked within 30 seconds
   (`FEED_RELAY_REQUEST_WAIT`) loses its session. A 1.7.5 publisher
   drops an unknown purpose. Items never cross the server relay.

Whichever connects, the follower asks for the list on the feed stream,
checks the chunk list against the BLAKE3 the head names and every chunk
against it, and takes the list up as a fetched one, checked against the head
again.

**The publisher's page.** A published feed whose publisher can place no
source record says followers reach it only through the server, and followers
on 1.7.5 or older cannot fetch it; one that is not registered either says
followers cannot fetch it at all. That last state is what flag `0x02` of its
listing carries, sent again (at most every 10 minutes) when it changes.

## Friend sessions: `EMBER_EXT_BROWSE_SCOPE_AWARE`

Not a room format, but added by the same audit and frozen with it.
`EMBER_EXT_BROWSE_SCOPE_AWARE` (`0x0E`, in `network/ed2k/messages.rs`) is an
`OP_EMBER_EXT` sub-type with an empty body meaning "I understand
`EMBER_EXT_BROWSE_SCOPE`" (`0x0B`, the frame naming which entries of a browse
answer are friends-only). The requester sends it ahead of each
`OP_EMBER_BROWSE_REQ`, and the answerer remembers it for the session. The
`EBR1` request marker predates the scope frame, and a requester that drops the
scope frame as unknown would file friends-only entries as public and
republish them, so **Browse lists friends-only files only to a session that
has sent it** (`supports_scope` on `EmberBrowseRequest`).

**File offers, from 1.7.4.** A friend session that has sent
`EMBER_EXT_BROWSE_SCOPE_AWARE` or `EMBER_EXT_MAILBOX_AWARE` (`0x10`) is
treated as honouring friends-only markings: both sub-types are newer than the
file offer's friends-only flag. 1.7.3 sends only the first, and only ahead of
a browse; 1.7.4 sends the mailbox frame whenever a secure session comes up,
so a 1.7.4 friend qualifies at once. The reader marks the session
(`mark_honours_friends_only`) on either frame, whatever the mailbox frame's
yes-or-no byte, on inbound and outbound sessions alike (`upload.rs`,
`friend_connect.rs`). Every live secure session of a friend is the same
running build, so the mark is set on all of them at once, and a session opened
while one is marked starts marked; otherwise it starts false. In the
`OfferFileToFriend` arm of `network/command.rs`, an offer whose file is
friends-only (or might be, while `known.met` is not yet absorbed) is refused
with `peers_offer_needs_newer_ember` unless `honours_friends_only` is set on
the session; such a file still needs a mutual friend in any case.

Browse and offers do not use the same test: Browse still requires
`EMBER_EXT_BROWSE_SCOPE_AWARE` itself, while an offer also accepts the
mailbox frame. It makes no difference in practice, since every build that
browses sends the scope frame ahead of the request.

**Chat attachment offers that wait, from 1.7.5.** `EMBER_EXT_ATTACH_WAITS`
(`0x12`) has two forms.

- **Empty, either way:** "an offer you make me can wait for my answer, and
  tell me again which of mine you keep". Each side sends it when a secure
  session comes up, and a sender sends it again over the session it routes
  through when another of the friend's sessions ended and it let held offers
  go. The reader marks the session (`mark_holds_offers`), spread across the
  friend's live sessions like the friends-only mark. A receiver that gets it
  puts every offer from that friend the friend had said it holds back on
  `ATTACH_OFFER_TTL_SECS` from then, and names every offer of theirs still
  waiting and not lapsed that the friend does not hold.
- **`ATTACH_VERSION (1) || xfer_id (16)`** (`encode_attach_held`), whose
  meaning follows from which end of the offer sends it. From the offer's
  receiver: "I am keeping your offer of this file for my user", sent only to
  a marked session, when the offer is left waiting on the user and again
  when the friend's empty form arrives or a session with them ends while
  another still routes. From the offer's sender, in answer: "I hold it".

Either form that finds the session's queue full is sent again on the next
few half-minute ticks.

The sender holds its grant past `ATTACH_OFFER_TTL_SECS` only on the
receiver's note, and the receiver waits past it only on the sender's echo.
The first hold is taken only while the offer is unanswered and still on its
five minutes, and runs `ATTACH_GRANT_TTL_SECS` plus five minutes from then; a
repeat while held moves nothing and is echoed again. The receiver keeps an
echoed offer `ATTACH_GRANT_TTL_SECS` from its arrival, so it lets go first. A
sender that will not hold an offer still answerable does not echo, and the
receiver keeps the five minutes; one whose offer is over answers with
`EMBER_EXT_ATTACH_CANCEL`. An offer reopened by the receiver's "Try again" is
never held. Any secure session with the friend ending — the routed one, a
retired one, or a duplicate beside the routed one — releases the sender's
holds and puts the receiver's back on five minutes from then; a release
allows one hold again on the next note, while the offer is in date and only
to where the first hold ended. Any other body
names no offer. `EMBER_EXT_MAILBOX_AWARE` says nothing about waiting: 1.7.4
sends it and still drops an offer at five minutes, and 1.7.4 sends neither
form, so nothing waits with it.

**Friend status, from 1.7.5.** `EMBER_EXT_STATUS` (`0x13`) carries the
status a user shows friends while connected. Its body is a chat envelope
(`encrypt_chat_status`) under the friend's chat key, sealing `"STA1" ||
status(1)`: 0 online, 1 away, 2 busy, and any other value read as online.
Bytes after the status are read past, so a later build may add fields; an
envelope over `MAX_CHAT_STATUS_WIRE_LEN` is dropped. Each side sends it when
a secure session comes up, whatever the status, and again to every live
session when the user changes it (`send_friend_status`,
`announce_friend_status`). A sender whose user chose Online sends Away on
its own while they are idle (`auto_away_minutes`, `friend_status.rs`) and
Online again when they return; to the receiver that is the same status. The
receiver shows it only while the friend is online and drops it when their
session ends, so a friend with no session always shows offline; a friend who
never sends one shows online.
Older builds log the sub-type as unknown and ignore it.

**Feed heads, from 1.7.5.** `EMBER_EXT_FEED_HEAD` (`0x14`) pushes a feed head
the sender just published, so friends who follow it see the update without
waiting for their next lookup. Its body is a chat envelope
(`encrypt_chat_for_peer`) under the friend's chat key, sealing the signed
record as a DHT value blob; an envelope over `MAX_CHAT_WIRE_LEN` is dropped.
The receiver checks the record exactly as one found in the DHT and takes it
only for a feed it follows whose publisher is the friend who sent it; a head
signed by anyone else, or forwarded, is ignored. Older builds log the sub-type as unknown and ignore it.

**Key link, from 1.7.6.** `EMBER_EXT_KEY_LINK_CHALLENGE` (`0x15`) and
`EMBER_EXT_KEY_LINK_PROOF` (`0x16`) tie a peer's Ember identity to its eD2K
user hash, so bytes it sends or takes over Ember's own streams (feeds, chat
files, room transfers) count in the eD2K credit ledger. Unlike the other
sub-types they ride plain eD2K sessions, download and upload alike, to any
peer whose `OP_EMBER_HELLO` showed it is an Ember client, friend or not; a
plain eMule peer never sends that HELLO and never sees either. Friend
sessions carry neither.

- CHALLENGE body: `nonce(32)`, fresh from the OS RNG. Each side sends at most
  one per session, after the peer's HELLO named an Ember identity: a
  downloader once its file request is on the wire, an uploader as soon as the
  HELLO arrives.
- PROOF body: `ember_pubkey(32) || ed25519_sig(64) || rsa_sig_len(1) ||
  rsa_sig(rsa_sig_len)`. `rsa_sig_len` must be 48, the signature size of the
  RSA-384 keys eMule, aMule and Ember use for SecIdent; any other value, and
  any body that is not exactly 145 bytes, is refused.

Both signatures cover one statement, the 151 bytes
`"ember-ed2k-key-link-v1\0" || nonce(32) || prover_user_hash(16) ||
challenger_user_hash(16) || prover_ember_pubkey(32) ||
BLAKE3(prover_secident_pubkey)(32)`, the SecIdent public key hashed exactly
as its `OP_PUBLICKEY` carries it:

- `ed25519_sig` is by the Ember key, over the statement.
- `rsa_sig` is by the prover's SecIdent RSA key, with SecIdent's own
  primitive (PKCS#1 v1.5 over SHA-1), over the statement followed by zero
  bytes to 320 in all. No SecIdent signer, in any Ember or eMule version,
  signs more than 264 bytes (a peer key of at most 255, the challenge, and
  the 5-byte IP tail), so no SecIdent answer is, or can be steered into
  being, a key-link RSA signature; Ember's signer also refuses any input but
  that exact 320-byte form under this domain.

The prover always names its own user hash, its own Ember and SecIdent keys,
and the user hash the session's peer sent in Hello, and never signs anything
else under that prefix. A client without a SecIdent key pair answers
nothing. A session answers at most two challenges.

The challenger takes a proof only as the answer to its one outstanding nonce,
which any proof spends; an unsolicited or second proof is ignored. The Ember
key must hash to the identity the peer's HELLO advertised; the statement is
rebuilt with the session's peer user hash as prover, the challenger's own as
challenger, and the digest of the SecIdent key on record for the peer's user
hash, which must be one SecIdent has proven, on this session or any earlier
one (`CreditManager::proven_public_key`); the Ed25519 signature must verify
by the Ember key and the RSA signature by that record key. SecIdent need not
run on the proof's own session, so a peer already verified at its address
(for which SecIdent is skipped) still links. Only at first contact, when no
key for the user hash has been proven yet, is the proof kept (nonce, length
and binding already checked) and checked when SecIdent proves a key on that
session; it is dropped if that key did not sign it. However a proof
verifies, it goes through one call that makes the link
(`CreditManager::note_session_proven_ember`, which also requires the record
still to hold that proven key); a later proof from the same Ember key for
another user hash moves it.

Each key endorses the other, which rules out, in turn: a replayed Ember
public key (no Ed25519 signature); our nonce relayed to the real key holder
by a stranger under its own user hash (the statement names the key holder's
user hash and the stranger's); the same relay by a stranger that reached us
first under the key holder's user hash with its own RSA key (the key
holder's RSA signature is not by the key on record); and a stranger that
passes SecIdent for the key holder's user hash by relaying one of its
SecIdent answers, which SecIdent v1 allows, then proves its own Ember key
(it has no signature by the key holder's RSA key over that Ember key, and a
SecIdent answer cannot serve as one), so it can neither take the user hash's
link nor replace it.

The link is stored in `credit_key_links` with the SecIdent key it was proven
under and is restored only while the user hash still holds that key; the older
`credit_ember_links` table, which builds before 1.7.6 filled from a public
key alone, is shown on Known Ember Peers and never earns credit. Both tables
sit outside the numbered schema, so a 1.7.6 backup restores on 1.7.5.

A peer that never answers, or whose user hash never has a key proven, just
never gets the link: nothing waits on it and no session is dropped. 1.7.5
logs both sub-types as unknown and ignores them, on every session loop; a
1.7.5 downloader that meets an uploader's challenge before its own file
request takes it as the end of its pre-request reads and skips it in the
file-status wait, as it would any packet it does not expect there.

What remains is what SecIdent itself guarantees: the link ties an Ember key
to whoever holds the RSA key on record for the user hash, and that key is
first-come for a user hash never seen before. Someone who holds both the
Ember private key and that RSA key can make the link, as they can already
collect that user hash's eD2K credit; a stranger who is first to claim an
unseen user hash under its own RSA key can link only its own Ember key to
it, never another client's.

---

## What freezes at the end of the beta

Frozen in 1.7.5; the beta ended in 1.7.6, which changed none of it and added
only a member's second language, in two bytes 1.7.5 writes as zero and never
reads (see kind 2 above).

**Fixed from then on:**

- The plaintext frame numbers above, in use and retired. Nothing is reused;
  30–63 stay unassigned; new kinds of frame are extension frames.
- The [presence beacon](#presence-beacons-22) entry and its two preimages.
  1.9.2 gave flag bit 1 and `state` 2 a meaning, which builds before it drop
  as an entry that does not verify.
- The extension-frame layout, its signature preimage and `EXT_FLAG_DISPLAY`,
  and the rule that unknown kinds are relayed under chat's rules and counted
  when displayable.
- Chat v2, decided and built in 1.7.5 for item 2: kinds 64 and 65, the
  tagged body at version 1 with the kind 8 framing, tags 1 to 4 and their
  layouts, the rule that a known tag keeps its layout and unknown tags are
  skipped, the line id bound to its author and signed time, the rule that a
  body's two forms name the same reply parent, the pairing rules (one row per
  line id, the legacy text being the v2 text without emoji joiners at the same
  signed time, first to arrive standing and the second not relayed when they
  disagree, one rate charge for both forms), and the transition: both forms
  sent from 1.7.5 to 1.7.8, the v2 frame under an envelope id of its own and
  without `EXT_FLAG_DISPLAY`, then from 1.8.0 the v2 frames alone, a line's
  under its own id, with the flag set.
- The gossip header and relay envelope layouts at their current versions, the
  rule that every later version keeps byte 0 as the version and bytes 1..17 as
  the channel id, and the rule that an unknown version is never relayed, so a
  later one is sent beside v1 until every build in the room reads it.
- Record kinds 1 to 8 with their storer rules and TTLs, the channel trailer
  version, and the rule that a new kind needs no DHT version bump.
- Kind 8's tagged framing, the rule that a tag keeps its value's layout once
  assigned, tag 1's layout and the key-commitment derivation.
- Kind 8 tag 2 (admission), decided and built in 1.7.5 for item 8: one byte,
  0 or absent the rule before 1.7.5, 1 admitting newcomers only on proof of
  the current key, and every other value read as 1, so a later value may only
  name a rule at least as strict. Catch-up re-serves stay unmarked: the gossip
  envelope and its seal do not change for item 8.
- The owned-rooms prefix rule, and the rule that a later epoch-envelope
  version is filed under a key of its own.
- The v2 private membership records, decided and built in 1.7.5 for item 9:
  the presence pseudonym and room-blind derivations, the 234-byte v2 presence
  extra, its AAD and binding preimage, the rule that a v2 presence record is
  filed under the presence epoch of its own stamp; the v2 epoch blind derived
  from the owner–member pairwise secret (purpose `ch-epoch-blind-v2` ||
  channel id, epoch 0, then `ember channel epoch blind v2`), the blinded
  member id from the blind and the epoch (`ember channel epoch member v2`),
  and the v2 epoch
  key from the channel id, member id and epoch, which storers recompute;
  `CHANNEL_FLAG_BLINDED` (`0x04`) on kind 5; both storer rules; and the
  transition: both forms published from 1.7.5 to 1.7.8, then from 1.8.0 v2
  alone but for the owner's own key copy, each owned private room rotated
  once at the cut-over, and once more where a member's v1 copies were seen
  after it, once a week of the owner's walks sees none or 30 days after the
  first.
  Sending membership traffic under a throwaway DHT identity is not part of
  the format and can come later (`docs/archived-plans/post-1.7.5.md` item 1).
- A member's languages in their presence record: the first in byte 67 of a
  public room's record and the nickname pad's last byte in a private room's
  seal, and, from 1.7.6, the second in byte 68 and the pad byte before the
  last; each a `CHANNEL_LANGUAGES` wire id with 0 for none, a second kept only
  beside a different first, and the rule that only the member's own presence
  record sets or clears them.
- The `CHANNEL_LANGUAGES` wire ids 1 to 37 as tabled under
  [DHT channel records](#dht-channel-records), and the rule that the list
  only grows at its end.
- The meaning of `EMBER_EXT_BROWSE_SCOPE_AWARE`, and that it or
  `EMBER_EXT_MAILBOX_AWARE` marks a session as honouring friends-only files.
- Both forms of `EMBER_EXT_ATTACH_WAITS`: the empty one asking for the named
  ones again, and the named one meaning "keep" from an offer's receiver and
  "held" from its sender; that a sender holds past five minutes only on the
  receiver's note and a receiver waits past five minutes only on the
  sender's echo; and that any session's end releases both, to be named and
  held again no further than the first hold reached.

**Feeds, frozen with 1.8.2** for the end of their beta: the feed head
(record type `0x04`) at trailer version 2 and its sealed body, the listing
(`0x05`) with its flags and listed head at version 1, the later-field
framing both share from 1.8.2 and the rule that a tag keeps its layout once
assigned, the key derivations, `feed_key` and the sixteen index shard keys,
the sealed list (`EMBRFL01`) over an eMule collection whose unknown tag ids
are skipped, the tombstone and withdrawal heads, the feed file stream (type
`0x09`), and the rendezvous registration under the feed's sealed capability.
New head fields go in later fields. A later head version cannot be sent
beside the current one, as storers keep one head per feed, so it replaces it
for every follower: one is written only once the followers that matter read
it, and a follower that finds one it cannot read says the feed needs a newer
Ember rather than going quiet.

**Nothing is left open.** Every question the post-1.7.4 plan listed for the
freeze was decided in 1.7.5; the decisions are above and in
[post-1.7.4.md](archived-plans/post-1.7.4.md#channels-the-format-freeze). The
one change scheduled since was made in **1.8.0**: it stops sending chat
frames 15 and 19 (and sets `EXT_FLAG_DISPLAY` on kinds 64 and 65), and stops
publishing v1 private membership records, rotating every private room once
as it does, so a room has one cut-over. Nothing in the formats changed for
it. A catch-up reply that reaches the asker through another member's relay
still moves no catch-up frontier, so the range is asked for again: marking
such replies would need a relay envelope version sent beside v1 for as long
as any build in the room reads only v1, and it costs bandwidth, never a line
(see [future-plan.md](future-plan.md#considered-and-dropped)).
