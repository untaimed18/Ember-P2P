# Ember DHT — plan

The protocol specification is
[ember-dht-specification.pdf](ember-dht-specification.pdf), written against wire
version 4 and rebuilt from [its HTML source](ember-dht-specification.html) with
[`scripts/build-ember-dht-spec.sh`](../scripts/build-ember-dht-spec.sh). It carries
the v3 frame changes, what moved it to v4 (see
[item 2](#2-wire-versioning-rejects-cleanly-and-now-advertises-but-still-cannot-route-around-old-peers)),
and every additive change since — each marked as additive, since that is the
distinction an implementer needs.

**This is the overlay's design record.** What is still to do, across the whole
app, is listed in [future-plan.md](future-plan.md), section 4 for the overlay, with
when to pick each item up; the design detail behind those items stays here. It
replaces the separate `ember-dht-search-plan.md`, whose live content — the
friend-browse filter design, the extension decision, and the standing "already
better than KAD" list — is folded in below. Finished work is no longer narrated
item by item; it is listed in [Closed](#closed), and the reasoning behind each
closed item is in git history and in the specification.

Status: **protocol slices complete** and the overlay is **always on**
(`ember_native_enabled`; profiles that still had it off are turned on at load).
Keyword/source publish, iterative search, join via the KAD rendezvous key, buddy
`PROXY_STORE`, peer announce, BLAKE3 integrity digests, network-size-adaptive
abuse limits, streamed search results, `FIND_VALUE` paging, and diagnostics are
live. Start at [Outstanding work](#outstanding-work); everything below it is
reference, decisions already taken, or closed.

Code: [`src-tauri/src/network/ember/dht/`](../src-tauri/src/network/ember/dht/).

---

## How a node joins

There is no central bootstrap and no shipped address list. A cold node
gets in through, in rough order of who arrives first:

1. **The KAD rendezvous key.** Ember nodes advertise themselves under one
   fixed KAD key as an ordinary source record carrying their Noise pubkey
   tag; a node with a near-empty table runs a plain source lookup there.
   Re-advertised every 5 hours (`EMBER_RENDEZVOUS_REPUBLISH_SECS`, matching
   KAD's source TTL), whether or not the node shares anything, but only
   while its UDP port is known to take unsolicited datagrams — KAD's UDP
   firewall check passed, or Ember's own evidence
   (`ember_udp_reachable`) — because the joiner reads the address off the
   advert and DHT-pings it. TCP reachability alone does not get a node
   listed: a HighID node behind filtered UDP stays unlisted. It can still
   keep one off, because the advert is built like any KAD source record: a
   LowID node needs an open UDP port *and* either a KAD buddy or direct UDP
   callback support, or it has no record to publish. While no listed peer has become a contact, lookups
   are retried after 60 seconds, doubling to 10 minutes
   (`EMBER_RENDEZVOUS_FIRST_RETRY_SECS` up to
   `EMBER_RENDEZVOUS_LOOKUP_INTERVAL_SECS`); once one has, they wait the
   full 10 minutes. Past one k-bucket of verified contacts they slow to one
   an hour (`EMBER_RENDEZVOUS_SETTLED_SECS`) rather than stopping, since the
   key is where nodes that joined since are listed.
2. **The KAD bridge.** Ember peers noticed in ordinary KAD traffic get
   DHT-pinged so their signed `PONG` folds them into the routing table.
   Capped at `EMBER_KAD_BRIDGE_MAX_PINGS` per maintenance cycle, plus a fast
   pass of up to `EMBER_BRIDGE_FAST_MAX_PINGS` every
   `EMBER_BRIDGE_FAST_INTERVAL` off the 1 Hz search timer while the table is
   starved, and at most `EMBER_KAD_BRIDGE_SETTLED_MAX_PINGS` (4) a cycle above
   `EMBER_KAD_BRIDGE_UNTIL_CONTACTS`. A peer the table holds, in a bucket or
   waiting in a replacement cache, is never dialled, and one that answered but
   found no room rests for half an hour. Candidates the
   ban list or the private-IP setting refuses are skipped. The IP filter
   (`ipfilter.dat`) is not consulted anywhere in the DHT: the default list
   blocks whole hosting and VPN networks, and applying it kept those users out
   of the overlay while hiding nothing, since every reachable node is listed
   under the public rendezvous key. Room frames and EPX, which share the
   transport, are still filtered after decryption, as are eD2K, KAD and
   transfers.
3. **eD2K client-to-client sessions.** Peers that advertise the Ember
   capability bit over a normal eD2K transfer are cached with their UDP
   port and bridged too, via Noise_XX when no static key is known. This is
   the path for a client running with no KAD at all.
4. **A friend's routing table, over the friend session.** While below one
   k-bucket of verified contacts, live friend sessions are asked for the
   contacts they hold (`EMBER_EXT_DHT_CONTACT_REQ`). This is the only path that
   needs no dialable UDP address for the peer introducing us.
5. **DHT gossip** (`FOUND_NODE` / `PEER_LIST` / `ANNOUNCE_PEER`) and
   **`nodes_ember.dat`** (up to `EMBER_PERSIST_MAX_CONTACTS` = 1,000) once
   the node has been online before.

The rendezvous server is still used for *friend* NAT traversal and relay.
It has no role in DHT bootstrap: that pool, its endpoint, and the pinned
key it verified were deleted, because the server and client never agreed
on the envelope format and restoring it would have handed the operator an
identity-to-IP map of every participant.

---

## Outstanding work

The items below are tracked in [future-plan.md](future-plan.md); this section
keeps their design.

### 1. Ember-native transfers are partly wired

[`network/ember/transfer.rs`](../src-tauri/src/network/ember/transfer.rs)
holds the 256 KiB chunk protocol and the BLAKE3 hash tree. Its `HashTree` is
now live: **Ember Transfer**
([`network/ember/xfer.rs`](../src-tauri/src/network/ember/xfer.rs)) uses it to
identify a file that one channel member hands to another, over the
authenticated Noise/UDP session the room already provides. One sender, one
recipient, an explicit accept before any bytes move, receiver-driven block
requests, and its own send budget so a transfer never starves chat.

Every transfer frame is authenticated to the two members it is between. The
room's content key is shared by all of them, so on its own it proves only that
a frame came from *somebody* in the room — enough for chat, not enough for a
prompt that names who is sending you a file. Each frame therefore carries a
16-byte tag under a key derived from static X25519 Diffie-Hellman between the
two Ed25519 identities the presence records already publish
(`channel::derive_xfer_key`), bound to the room and the transfer id. A member
cannot forge another member's offer, accept, cancel, block request, or block
data; a non-member cannot produce a frame at all. Symmetric rather than a
signature because 64 bytes per frame would push a block past the unfragmented
datagram budget, and nothing here needs to be provable to a third party.

Since 1.7.0 the same offers move over a direct QUIC or TCP stream where one can be
opened (`attach_stream.rs`); the blocks here are the fallback. There is no
multi-source notion yet. Ordinary
library downloads still discover sources over Ember and move bytes over eD2K
client-to-client. The two remaining pieces, if the goal is a network that
does not need the eMule wire at all:

- **Reach.** Rendezvous publishes presence for the 8 XOR-closest members of at
  most 4 rooms, so an arbitrary member holding a file may not be dialable.
  Ember Transfer falls back to the channel relay, which works but is slower
  than a direct session.
- **Throughput.** Blocks are 1008 bytes and paced by
  `XFER_BLOCKS_OUT_PER_SEC`, sized so the block plus its authenticator, gossip
  envelope, and relay header stay inside one unfragmented datagram
  (`xfer_block_frame_fits_one_unfragmented_datagram` pins the arithmetic).
  Only the fallback is held to this; a direct stream is not.

### 2. Wire versioning rejects cleanly and now advertises, but still cannot route around old peers

`EMBER_DHT_VERSION` is now **4**, with `EMBER_DHT_MIN_VERSION` 4 alongside it:
the decoder accepts a *range*, and a frame outside it is refused at the version
byte instead of becoming a malformed-frame counter that reads like packet loss. A
change that only adds to the format can lower the minimum rather than raising
both — neither of the last two could. v3 changed the shape of two existing frames
(contact lists lost `node_id`, `FOUND_VALUE` gained two positions), which a v2
peer reads at fixed offsets. v4 appends the sender's own Noise static key to the
*signed* bytes without transmitting it, binding a frame to the session it
arrives on so a signed frame stops being a bearer token any prior recipient can
replay; a v3 signature cannot verify here and ours cannot verify there, so the
version byte has to move with it.

**This is the breaking change the section used to warn about**, and it has now
landed on an overlay that ships **on**. Two peers on incompatible versions fail
cleanly and never fold each other into a routing table.

The local half of that is no longer silent, and this section used to say it was.
A refused frame is counted as `ember_dht_version_mismatch`, split into
`ember_dht_version_peer_older` and `ember_dht_version_peer_newer`, and `/ember`
raises a banner while older peers are being turned away — so a node on this
build can tell a thin table from packet loss. What cannot be fixed from here is
the other half: the peer that needs to update is by definition the one that
cannot decode anything we send, and it is running a build from before those
counters existed. It sees the network shrink with nothing to explain it. That is
a release-note problem, not a code one.

**The negotiation half is now started, and it had to start before it could be
useful.** A `PING` and a `PONG` carry the range this build can decode —
`VersionRange`, tag/len/value trailing the payload, `OUR_VERSION_RANGE` pinned to
the two constants `decode_message` actually enforces — and the receiver keeps it
per peer (`peer_versions`, pruned to the routing table each maintenance tick).
`ember_dht_version_advertisers` on `/ember` is the number to read against
verified contacts.

Additive on exactly the terms the closed `FIND_VALUE` constraint and record
metadata changes turned out to be (see [Closed](#closed)), and the version
deliberately did **not** move: `MSG_PING`
discards its payload entirely and `MSG_PONG` reads its address through
`decode_socket_addr`, which checks only a minimum length and reports what it
consumed, so a v4 build reads both frames exactly as it does today. Bumping for
this would have been self-defeating — the peers it exists to reach are the ones
that would refuse the frame carrying it.
`the_version_block_is_invisible_to_a_decoder_that_ignores_it` pins that property
at the payload codec, since that is precisely where a v4 peer differs from us.

Two shapes are load-bearing. The block only ever trails a field a reader parses
first, so an addressless `PONG` — the pre-slice-19 shape — carries none: with no
address in front of it an older build would read the tag byte as an address type
and reject the whole frame. And absent, truncated and nonsensical all read as
"this peer told us nothing" rather than as a range or as an error, because an
advisory field must not be able to drop a frame.

What this does not do yet is *use* the answer. `peer_accepts_version` has no
production caller and cannot have one: `EMBER_DHT_MIN_VERSION` equals
`EMBER_DHT_VERSION`, so every peer we can exchange a frame with speaks exactly
one version and there is no decision to make. Its first caller is whatever
encodes the next wire change, and the ordering is the point — the ranges have to
be arriving from the field *before* a bump can route around the peers that lack
them, or the first peer to advertise one is also the first to need it. So the
standing gap is now narrower and different: not "nothing advertises a range" but
"a shape change still partitions every peer running a build older than this
one", which the advertiser count is what measures.

**1.7.7 put the second tag in the block, as it was built to allow.** After the
range, `UDP_REACH_TAG` (`0x02`) carries the sender's word on its own UDP port:
open or firewalled, from its own firewall check (`ember_advertised_reach`), and
nothing while that check has not concluded. A build that knows only the range
stops reading at the range tag, so the claim is invisible to it
(`the_reachability_claim_is_invisible_to_a_range_only_reader`). The receiver
keeps it per peer (`peer_reach`), and an absent claim clears a held one.
Contacts claiming firewalled are left out of the replies we hand others, and
maintenance pings a few contacts that have not stated a claim
(`ember_reach_probe_targets`), since the liveness pass never pings a chatty
one. A third capability would ride the same block. Item 7 lists the ones
deferred.

No build ever claimed firewalled: the claim asked for a check that had passed and
a port that was filtered, which no node is, and KAD's check cannot show a port is
filtered anyway, only that nobody answered. Since 1.9.5 a node whose check ended
that way says *probably* firewalled (value 3, `UdpReach::Suspected`), which an
earlier build reads as no claim. It is counted with the firewalled ones on the
Ember page and changes nothing else. Acting on it would make a wrong claim keep
itself alive, since the strangers who prove a port open would no longer hear of
the node.

### 3. Meeting a friend we cannot dial — built in 1.7.2, unvalidated live

Built as designed below, as `EMBER_EXT_DHT_MEET` (`0x0D`; `0x07` was taken by
then). Body is the sender's Ember UDP port, an answer flag and (since 1.7.6) the
sender's Noise static key, so each side's `PING` opens with IK; a node that only
knew the friend's ed2k hash used to fall back to XX, and an XX dial in flight
refuses every inbound handshake, so the two crossed pings could both stall. The
first handshake message 1 is usually eaten by the far side's NAT before its own
ping opens the pinhole, and the crossed-dial tie-break means only a resend gets
through, so the side that keeps its dial resends message 1 the moment it refuses
the other's (at most once a second and twice a dial, and only for a packet the
size of a whole message 1), however late that comes. Every dial also
resends message 1 once at one second, which recovers a lost message 1 or 2 (the
responder replays its cached message 2 and probe), and a crossed dial once more
at three seconds. A node asks each
direct-session friend it holds no verified contact for, at most every ten
minutes and two per tick, least recently asked first; the friend `PING`s the
asker's session address at the claimed port and answers with its own port; the
asker `PING`s back on the answer. An answer is only acted on within a minute of
the ask, and an ask is answered at most once a minute per friend. Skipped for a
relayed session (no address of the friend's own) and while our own NAT is
symmetric. Diagnostics: `ember_dht_friend_meets` against
`ember_dht_friend_meets_converted`. What follows is the design it was built
from.

Still open on this path: nothing uses the friend session to carry a *live*
introduction, so a friend we cannot dial never becomes an overlay contact however
long the session lasts. This section used to say "that needs relay, not another
ask". Having costed the relay, that conclusion was wrong, and the cheaper
mechanism is also the better one.

**What is actually blocked.** `note_connected_ember_peer` returns at
`udp_port == 0` — "the peer is now a known Ember host and will never be a DHT
contact: the overlay rides the shared UDP socket, so with no port there is nothing
to bridge to". That is the normal case for a friend reached by relay or NAT
traversal, and it is a dead end rather than a slow path: no retry policy helps
something that is never attempted. A friend that *did* advertise a port but sits
behind a NAT that drops unsolicited datagrams is the same dead end one step later,
because the bridge ping is unsolicited by definition.

**Why not relay.** Three reasons, in increasing order of how much they cost:

- The DHT does not need direct pairs. A record is found on whichever nodes are
  closest to its key, so A does not need B as a contact to find B's files — it
  needs *any* twenty working nodes. Making two specific peers contacts of each
  other is close to worthless on its own.
- A relayed contact is a fiction the routing table cannot hold. `is_verified()`
  means we heard a signed frame *directly*; refreshing `last_seen` from relayed
  traffic tells the liveness model an address works when it does not, and the
  address is then gossiped onward in `FOUND_NODE` to peers for whom it certainly
  does not.
- It would duplicate the channel relay for the only population that genuinely
  cannot punch — both ends symmetric — and that population already has the friend
  session itself for chat, browse and file offers, plus the channel relay for
  rooms. The marginal gain is a routing-table entry nobody can use.

**The mechanism instead: a friend-coordinated simultaneous open.** The friend
session is an authenticated, live, bidirectional channel to exactly the peer we
want to meet. That is all a UDP simultaneous open needs, and it needs no third
party, no rendezvous server and no new trust relationship.

One new `EMBER_EXT` sub-type (the next free one; `0x01` to `0x0C` are taken, `0x07`
being `EMBER_EXT_FRIEND_DECLINE`), sent over the
friend session: *"I am sending you a DHT `PING` from my Ember UDP socket now — send
me one too."* Both sides send immediately, each outbound datagram opens the return
path through its own NAT, and whichever `PING` lands first is answered with a
signed `PONG` that folds the sender into the routing table through the ordinary
path. Nothing new touches the table.

Four details carry the design:

- **Observed IP, claimed port.** Take the friend's IP from the TCP connection we
  are already talking to them on, and the UDP port from the payload — the port
  cannot be observed and must be asserted, exactly as `BUDDY_ENDORSE` has a buddy
  assert its own endpoint. Never take the IP from the payload; that is the rule
  `CALLBACK` states as "a claimed address would let anyone aim the publisher at a
  third party", and it applies here for the same reason.
- **The frame grants nothing.** It is a request to *try*, not an introduction to
  be believed. Only a real `PONG` creates a contact, so a friend that lies about
  its port costs us one datagram and gets nothing — no table entry, no session, no
  gossip.
- **Fire it when it can help, not on a timer.** The condition is precise: we hold
  no verified contact for this friend. That is cheaper than the starvation gate the
  contact ask uses (`verified_len() < EMBER_KAD_BRIDGE_UNTIL_CONTACTS`) and correct
  at any table size. Add a per-friend interval on the same stamp-before-send
  pattern as `EMBER_FRIEND_CONTACT_ASK_INTERVAL`, and the same
  least-recently-asked rotation, so a handful of friends cannot monopolise it.
- **It composes with the ask already there.** A friend hands over the contacts it
  holds *and* can now become one. For a small overlay that is the difference
  between a friend being a phone book and being a peer.

**Where it stops.** Both-ends-symmetric fails a simultaneous open, and that is
where this design ends rather than falling back. `NatType::can_punch_with` already
states that case as unpunchable, and the live gate is narrower still — it checks
only that *our own* type is not `Symmetric`, because the peer's type is not known
until a punch is already in flight. Worth knowing when reading that predicate: STUN
here only ever assigns `Open`, `Symmetric`, `PortRestricted` or `Unknown`, so
`FullCone` and `RestrictedCone` are dead branches and the common real answer is
`PortRestricted`, which punches.

Diagnostics, mirroring `ember_dht_friend_contact_asks` against
`ember_dht_friend_contacts_learned`: meets attempted against contacts gained. Those
two are also the evidence that would justify revisiting the relay — a population
whose attempts never convert is the both-symmetric case, measured rather than
assumed.

### 4. Cold join when eMule is not available

Every path in the list above except `nodes_ember.dat` used to presuppose either
a live KAD connection or an eD2K transfer with an Ember-capable peer, so a
first-run user with KAD off and no servers had no way in. Seed lists are
deliberately not planned.

**Narrowed, not closed.** The friend contact exchange — now closed, see
[Closed](#closed) — needs neither: a friend session is
reached by stored address or through the rendezvous server, so a user who has
added one friend can now join with KAD off and no servers. What is still
uncovered is the user who has *nobody* — no friend, no KAD, no server — and for
them the answer remains that Ember rides eMule's bootstrap. That is now a
documentation matter rather than a gap for most first runs, but the shape of the
hole has not changed.

### 5. Validation past the happy path

Search → download over a live network is confirmed working. Still
unexercised end to end:

- LowID / firewalled publishing through buddy `PROXY_STORE`. **The priority of
  the three**, because three parts of it changed in `df849818` and none has been
  seen on a live network: the buddy now requires an endorsement before it will
  proxy at all, the publish side no longer emits the compatibility trailer, and
  the buddy's own replica is attributed to the sender. Each has unit coverage,
  which says nothing about whether the chain completes.

  The chain to walk, with the counter that shows each hop:
  `BUDDY_ENDORSE_REQ` → endorsement absorbed → `PROXY_STORE` sent
  (`ember_dht_buddy_publishes`) → accepted and fanned out by the buddy
  (`ember_dht_buddy_forwards`, on the buddy, whose `ember_dht_relaying_for`
  then counts the publisher for `CALLBACK_CLIENT_TTL`) → `PROXY_STORE_ACK` → overlay
  `STORE` → searcher
  finds the record → `CALLBACK_REQ` (`ember_dht_callback_sent`) → buddy bounces
  `CALLBACK` (`ember_dht_callback_forwards`) → publisher connects back
  (`ember_dht_callback_connects`).

  One behaviour to confirm specifically: with the compatibility trailer gone, a
  publisher that never obtains an endorsement publishes *nothing* for that file
  rather than a record no searcher would dial, and `ember_dht_waiting_buddy` is
  the only evidence that state exists. Check it lights, and then clears once an
  endorsement lands.
- A cold join from an empty contact file with no KAD.
- Republish behaviour across a full record TTL on a large library.

For a local two-node test where neither side can reach KAD, the dev
*commands* remain in debug builds (they are `#[cfg(debug_assertions)]`, so a
release build has none of them) even though the dev page is gone —
`add_ember_dht_contact` is the only way to introduce two nodes directly,
alongside `ember_dht_ping_peer`, `ember_dht_find_node`,
`ember_dht_iterative_find_node`, `ember_dht_publish_keyword`,
`ember_dht_find_value`, and `ember_dht_run_maintenance`.

### 6. Filter the friend browse on the wire — built in 1.8.0

What the constraint cannot do is answer "show me every `.mp3`" with no keyword at
all. Kademlia has to walk *toward* something, and the only key such a query could
name is the hotspot above — so if browsing by type is wanted, it must not be a DHT
feature.

**The three open questions this section used to carry are answered by where the
feature has to live**, so they are recorded as decided rather than left open.

`OP_EMBER_EXT` — the envelope the sketch proposed — is gated on
`friend_privileges_allowed(secure_v2_authenticated, is_ember_friend)`, so an
ember-ext sub-type is friends-only with proof of possession *by construction*. And
a dedicated friend browse already exists beside it: `OP_EMBER_BROWSE_REQ` (0xF2) /
`OP_EMBER_BROWSE_RES` (0xF3), over a secure-v2 friend session, gated on mutual
friendship and `friend_browse_disabled`, answering with the `EBR1` format that
carries AICH roots and Ember digests. So:

1. **Who may ask** — friends, and only friends. Not a new policy and not a new
   setting: a stranger cannot get the frame past the opcode gate. Mutual friends
   already see `friends_only` shares (`is_friend_visible()` is `shared` alone,
   against `is_public_listable()`'s `shared && !friends_only`), so the filter
   exposes nothing a friend could not already ask for.
2. **Where it surfaces** — in the Friend Browse dialog, which is where browse
   already lives. Not a search method: presenting it beside "Ember Only" invites
   the comparison it loses, because it can only show what one friend holds.
3. **How results merge** — they do not. One friend's answer is one friend's list,
   so no availability semantics, no publisher corroboration, no digest rules.

**What the user actually gains**, which is the reason to build it: the friend
browse answer is capped at `MAX_BROWSE_ANSWER_FILES` = 1000 files and
`MAX_BROWSE_ANSWER_BYTES` = 400 KiB, and the parse and UI sides cap at 1000 too
(`MAX_BROWSE_ENTRIES`, `MAX_BROWSE_FILES`). The filter that exists today is
*client-side*, so browsing a friend with 40,000 shared files filters an arbitrary
thousand of them. Filtering before the cap is what turns "some of your friend's
files" into "your friend's FLACs".

### The trap: the request marker is compared for equality

`browse_request_supports_v1` is `payload == BROWSE_RESPONSE_V1_MAGIC` — an exact
comparison of the whole payload, not a prefix test. So appending a filter block to
the existing request does **not** read as additive: an unpatched answerer sees a
payload that is not exactly `EBR1`, decides the requester is a legacy peer, and
replies in the pre-v1 format *without* AICH roots or Ember digests. A new client
browsing an old friend would get a worse answer than it gets today.

That is the same class of mistake the trailing-block trick avoids everywhere else,
and it does not apply here, because there is no field in front of the marker for a
block to trail.

### The prerequisite: the friend handshake cannot advertise anything

There is no feature or protocol version in `PeerCapabilities` — only `is_ember`,
`ember_hash` and `ember_pubkey`. The ext envelope degrades well for *unknown
sub-types* (they are logged and ignored, which is the whole point of it), but
nothing lets a sender know in advance whether a peer speaks one, so every new
sub-type is fire-and-forget. That is the same gap the DHT wire had until `PING`
and `PONG` began carrying a version range, and it wants the same shape of fix.

`OP_EMBER_HELLO` can carry it additively. `parse_ember_hello` reads
`version(1) ‖ flags(1) ‖ ember_hash(16) ‖ len-prefixed mod_version ‖
len-prefixed nickname ‖ optional ed25519_pubkey(32)`, taking every field from a
length prefix or a flag bit and **never checking that the payload ends** — so
bytes past the pubkey are already valid and ignored by every build. Only bit 0 of
`flags` is in use.

So: **set `flags` bit 1 and append a feature-bits field.** An older peer ignores
it; a newer peer learns what this one speaks before it sends anything. Do this
first, and the browse filter becomes a plain negotiated feature instead of an
optimistic guess with a fallback dance. It is also reusable by every friend-session
feature after this one, which is most of the value.

### Design

1. **Feature bits on the Ember hello.** `flags & 0x02` ⇒ a `u32` LE of feature
   bits follows the optional pubkey. Bit 0 = filtered browse. Surface it on
   `PeerCapabilities` beside `is_ember`. Pin the additivity the way the DHT block
   is pinned: a test asserting that a hello carrying feature bits parses
   identically on the field-for-field path an older build takes.
2. **A new request marker, sent only to a peer that advertised the bit.**
   `EBR2` ‖ filter block. Keep `browse_request_supports_v1`'s exact comparison
   untouched, and add an exact comparison for `EBR2`; do not loosen either to a
   prefix test, or the next addition inherits this same trap.
3. **Reuse `ValueConstraints` for the filter.** Its four content fields —
   `min_size`, `max_size`, `file_type`, `file_extension` — are exactly the
   browse filter, and its encoder already skips unknown tags, truncates
   over-long strings and writes *nothing* when the filter is empty. `extra_keys`
   is DHT-specific and stays unset. One encoder and one decoder then serve both
   the keyword walk and the browse, which is the only way the two stay agreed on
   what `Video` means — both must derive type from the extension with
   `search::index::infer_file_type`, as the DHT path already does.
4. **Apply the filter before the caps, and report the total.** Filtering after
   the 1000-file cap would reproduce the bug being fixed. The answer carries
   `total_matched` alongside the entries, so the dialog can say "showing 1000 of
   3400 — narrow the filter" instead of silently truncating. That is `FOUND_VALUE`'s
   `total_available` reasoning applied to a browse, and it is cheaper than paging.
5. **Rate-limit the answer, stamped before the work.** A filter makes the request
   cheap to send and the answer expensive to build — an index walk over every
   shared file — which is the wrong asymmetry to leave open. Copy
   `EMBER_FRIEND_CONTACT_SERVE_INTERVAL` exactly, including recording the stamp
   *before* the walk rather than after a successful send, so a friend whose writer
   queue is full cannot buy an unthrottled walk per request.

**Not a confidentiality change, and worth saying so explicitly** so nobody
"hardens" it later by accident: a mutual friend can already see every `shared`
file, `friends_only` included. What the filter changes is how much of that they can
retrieve per request, so the rate limit is about CPU and bandwidth, not about
exposure.

**Deliberately out of scope:** filtering the *vanilla* `OP_ASKSHAREDFILES` browse.
That one answers any peer, is off by default (`allow_shared_files_browse`),
excludes `friends_only`, and refuses explicitly with `OP_ASKSHAREDDENIEDANS`. A
filter there would let a stranger enumerate a library far past the single capped
packet the setting was reasoned about, which is a genuine exposure change and a
separate decision.

**As built in 1.8.0**, with two departures from the design above:

- **Feature bits travel twice.** The Ember hello carries them as designed
  (`flags & 0x02`, then `EMBER_FEATURES` as a `u32`), which is how a queued
  waiter's are known for the secure slot grant (`EMBER_FEATURE_SECURE_PUSH_GRANT`).
  A friend session does not always exchange an Ember hello, so each side also
  sends them as `EMBER_EXT_FEATURES` (0x17) when one comes up, and the session
  handle keeps them (`EmberSessionHandle::has_feature`), spread to the friend's
  other live sessions as its other marks are.
- **The request carries a name filter too:** `EBR2 || name_len(u16) || name ||
  constraint block` (`encode_browse_request_v2`). The name is matched as the
  dialog's own filter box matches it, against the name or the hash; the block
  is `encode_constraint_block`, the walk's encoder without keyword hashes or
  resume anchors. The dialog sends only the name and the type.

An answer to a friend that announced `EMBER_FEATURE_BROWSE_DETAILS` (1 << 2)
also carries a details section after the Ember digests: `EBD1`, then per
entry in order `folder_len(u16) || folder || duration(u32) || bitrate(u32) ||
codec_len(u8) || codec` (`encode_browse_details`), from the library's media
record. The folder is empty unless the user turned on
`friend_browse_shows_folders`, and then starts at the shared folder's name
(`browse_folder_of`). Only to a friend that announced the bit: a parser before
1.8.0 wants the digests to end the answer, and drops them otherwise. The
receiver keeps the details only when every record reads, and cleans each
folder part before showing it (`clean_browse_folder`).

The answer is v1's with the filter applied before the dedupe and the caps, and
the summary frame's total counts the matches, which the dialog shows. Every
browse answer, filtered or not, is held to ten per friend in 30 seconds,
taken before the walk (`browse_serve_allowed`), and one over it gets no
answer. So the asker holds its own requests to ten per friend in 35 seconds
(`browse_ask_allowed`) and says *try again in a moment* rather than waiting
out its timeout. A friend that did not announce
the bit gets `EBR1` and is filtered by the dialog as before.

### 7. Deferred from the 1.7.7 overlay work

1.7.7 came out of a 12-hour field run on an overlay of about twenty nodes
(1.7.6, 2026-11-04). It shipped the selective-storer switch, the joining fix,
nodes stating their own UDP reachability, refusal reasons on `STORE_BATCH_ACK`,
the publisher-side cap of 150 records per keyword, friend-ask backoff and the
diagnostics that go with them (see [Closed](#closed)). The items below were
weighed in the same work and held back, each for a stated reason and each with
the number that says when to pick it up. None of them is a wire break.

**7a. Hole punching for firewalled nodes, through an introducer.**

*What.* A contact list leaves out a node that says it is firewalled
(`UdpReach::Firewalled`, in `EmberDht::closest_excluding` and the friend contact
answer), but no build says so (item 2). One behind a filtered port is still
handed out, and costs whoever tries it a probe: nobody but the peers it already
talks to can reach it, so it is no routing contact for anyone it did not dial
first. The fix is BitTorrent's hole punch (BEP 55) on the DHT: A asks an
introducer I, which holds the firewalled F as a live contact, to introduce
them; I sends each side the other's address and Noise key; both dial at once,
which opens each NAT for the other. The friend meet (item 3,
`answer_friend_meet` and `ask_friends_to_meet` in `ember_peers.rs`) already does
the dialling half, with crossing IK handshakes the transport settles by key. It
uses the friend session as its signalling channel, which is why it reaches
friends only.

*Why it waited.* The case for it rested on the 1.7.6 run's directory: 20 to 21
Ember nodes listed under the rendezvous key, only 9 of them ever DHT contacts.
But the directory lists only nodes that proved unsolicited UDP reaches them
(`ember_rendezvous_advert_reachable`), so the 11 others are not firewalled
nodes. They are more likely stale adverts or changed addresses (see 7d). How
many firewalled Ember nodes exist was therefore unknown, and this is a large
NAT feature that cannot be tested from one machine.

*When.* `ember_dht_contacts_reach_firewalled` (Ember page, "Contacts reporting
firewalled") against the open and silent counts, once most contacts run 1.9.5 or
later: until then it reads zero whatever the truth is (item 2). A firewalled share of verified contacts in the tens of percent is the case for
building it. The count is an upper bound: a node whose testers never answered
counts too. Before building, check on a few such nodes that strangers really
cannot reach them.

*Design notes for then.*

- **Messages.** A `PUNCH_REQ` (A to I, naming F's node id) and a `PUNCH` (I to
  each side, naming the other's observed address and Noise key). New message
  types are safe to send blind, since a build that does not know one decodes it
  as `DhtPayload::Unknown` and ignores it. Gate them on an advertised
  capability anyway (a third tag in the `PING`/`PONG` block, beside
  `VERSION_RANGE_TAG` and `UDP_REACH_TAG`), so A never waits on an introducer
  that cannot introduce.
- **Abuse.** I must fill in A's address from the frame's UDP source, never from
  the payload, so F can only be told to dial the node that asked. Rate-limit
  per requester and per target as the callback paths do
  (`accept_callback_forward`, `CALLBACK_FORWARD_WINDOW`), and have F honour a
  `PUNCH` only from a contact it already holds.
- **Keeping it open.** A punched path lives only as long as F's NAT mapping
  toward A, typically 30 to 120 seconds idle. F has to keep pinging the peers it
  punched with, or A faults it out within a few minutes.
- **Gossip.** For anyone to learn F, replies would have to carry it with "reach
  through me" attached. That is a change to the contact encoding, and so a
  trailing-block extension to `encode_contact_list`, or a separate frame.
- **Symmetric NAT** stays out, as for friend meets. Those nodes need a relay.

**7b. Offer records before sending them (`STORE_OFFER`).**

*What.* Every republish sends whole records to about 20 storers that, on a
stable overlay, nearly always hold identical bytes already. An offer would send
`(key, record digest)` pairs, the storer would answer with a bitmap of what it
lacks, and only those records would follow in a `STORE_BATCH`.

*Why it waited.* With storer replication paused on an overlay the size of one
replica set (`SELECTIVE_STORER_ON_CONTACTS`), what is left is our own publishing:
roughly 13 KB a minute on the 1.7.6 run's library of 261 files. That is too
little to justify a new two-step exchange, with a new failure mode (an offer
answered and the batch lost), in the publish state machine
(`ember_publish.rs`, `EmberPublishSchedule`).

*When.* Once nodes routinely run as selective storers ("Republish backlog"
showing a number rather than "Paused (small network)"), or "Stores acked"
grows faster than the overlay does. Gate it on an advertised capability as in
7a. A storer that predates it must never be left owing a reply.

*Now.* The condition holds. On December 5, 2026 one node on an overlay of
about 36 showed a republish backlog of 100 to 135 and sent about 1,190 records
a minute, nearly all storer replication (about 75 records a minute, each to
about 20 storers), while its own 266-file library needed about 5 files a
minute.

*Design.*

- **Capability.** A `STORE_OFFER_TAG` (`0x04`, no value) in the `PING`/`PONG`
  trailing block after the STORE budget. A peer is offered to only once it
  has stated the tag on a frame; absent replaces held, as for the other tags.
  Everyone else gets `STORE_BATCH` as today.
- **`STORE_OFFER` (`0x15`).** A count, then per record the key (16 bytes) and
  the first 8 bytes of `BLAKE3(record || signature)`: 24 bytes against the
  250 to 300 a record and its signature take, so about 45 to a datagram. Exact
  framing, like `STORE_BATCH`: surplus bytes refuse the frame.
- **`STORE_OFFER_ACK` (`0x16`).** A bitmap of the entries the storer wants,
  then the extensible trailing block (the STORE budget tag rides it). The
  storer wants an entry unless it holds that exact copy or a newer one from
  the same publisher for the same file, so a replicator holding an old copy
  stops pushing it. A copy it declines because it holds it is stamped as
  replicated, as the same copy sent whole is when it replaces the storer's:
  that is what keeps one holder's round of replication from being repeated by
  every other holder in the same interval. It stands in for the storer's own
  replication for at most four intervals (`MAX_DEFERRED_INTERVALS`), since
  anyone can name a copy the storer holds and nothing shows they replicated
  it; the storer then takes its own turn. Built without the stamp, 1.8.3
  storers replicated every record they held every interval.
- **Cost to the storer.** An offer costs a hash lookup per entry and one frame
  signature, not two Ed25519 checks per record, so it is charged to the lookup
  budget, not the STORE budget. What it asks for is charged as any batch.
- **Flow, replication first.** `take_republish_batch` output for an offer-able
  destination becomes offer entries in a per-destination queue beside the
  batch queue. A wanted entry joins the ordinary batch queue and is paced and
  acked as now. An unanswered offer sends nothing and re-arms the record
  (`mark_republish_due`), so a lost offer costs one cycle, never the record.
  An offer answered and its batch lost is today's lost batch. Since 1.9.5 a
  record only its key's owner can make is sent whole, never offered: a full
  storer takes it, but cannot tell it from the offer and declined.
- **Our own library second,** once replication shows the gain: republishes of
  our records to storers that already hold them are the same waste on a
  smaller scale, and a first publish is never offered (nobody holds it yet).
- **No version bump.** Both types decode as unknown on an older build, but
  only advertisers are ever sent them.

*Measure before building.* `ember_sim` has no storer replication yet. Add it
(each node runs `take_republish_batch` on the simulated clock), then compare
records sent and placements with offers on and off, and with storers that do
and do not advertise. Live, the publish heartbeat gains offers sent, entries
wanted and entries skipped. Expected, from the December 5 numbers: if most
replicated copies are already held, replication upload falls by most of its
size, since an entry is about a twelfth of the record it stands for.

*Built, for storer replication, after 1.8.2.* As designed above, with these
specifics: the entry names a copy by the first 8 bytes of its signature, which
the storer compares against what it holds without hashing anything
(`DhtStore::holds_copy`); a storer also declines an entry for a key it is not
among the closest to, since it would refuse that record; and the "newer copy"
check was left out, because a signature prefix cannot say which copy is newer,
so a replicator holding an older copy still sends it, and a storer holding the
newer one refuses it as before.
The live heartbeat line reads "replication offered=N (M wanted)".

In `ember_sim` (30 nodes, a fifth leaving and six joining, twelve minutes of
replication): without offers 84.7% of the 169,920 records replication sent were
already held by their storer. With offers it sent between 2,225 and 2,444
records across runs, and 169,920 entries, and left the overlay exactly as
repaired (3,556 of 3,600 copies in place either way, nothing missing). With
half the nodes on a build that predates offers, it sent about 74,400 records,
repaired the same, and those nodes were sent records whole as before. Several
replicators offering a newcomer the same record are each told to send it, so
some copies land twice; that is bounded by what is missing, not by what is
held. Our own library's republishes are not offered yet.

A storer that lets an offer go unanswered while still being heard from — one
gone back to a build that predates offers, whose claim a peer we hear from
constantly may never restate — is sent records whole until its next `PING` or
`PONG` (`ember_forget_offers_ignored`). One that has gone quiet altogether
keeps being offered, at 24 bytes a record, until the routing table's liveness
checks remove it; sending whole records to a departed storer cost far more.
In `ember_sim`, a newcomer that stopped answering offers went from holding
none of the records it should to all of them.

**7c. Ending source, room and directory lookups sooner — mostly built in 1.8.0.**

*What.* A keyword walk ends a few seconds after the k closest live contacts
have answered (`KEYWORD_SETTLE_SECS`). Every other `FIND_VALUE` walked its
whole shortlist, and each silent first contact on it cost the full queued-query
wait (`EMBER_SEARCH_QUEUED_QUERY_TIMEOUT`, 12 seconds). The 1.7.6 run averaged
20 seconds a lookup, against 9.7 seconds on 1.7.3.

*Built in 1.8.0.* Source and room presence lookups settle the way keyword walks
do (`IterativeSearch::mark_settling_lookup`). Records live on the k closest, so
the cost is only records held by stragglers outside them. Lookups whose empty
answer is read as "there is none" (a room's moderation, settings, handoff or
claim) still ask every node they can, and the feed and directory walks are
unchanged. And a query queued behind a first contact's handshake fails at
`EMBER_SEARCH_HANDSHAKE_TIMEOUT` (6 seconds) if the handshake has not
completed by then, rather than at 12; once it completes, the query keeps the
rest of its budget.

*Built in 1.8.7.* Per-peer timeouts from measured round trips
(`ember_dht::LookupRttTable`), so one slow node stops setting the pace. A lookup
query on a live session is given its node's smoothed round trip plus four mean
deviations, as TCP's retransmit timer is (RFC 6298), once the node has answered
three times; never less than 1.5 seconds (`EMBER_LOOKUP_MIN_TIMEOUT`, the sweep
runs once a second) and never more than the fixed 5. Past it the query is
stalled, not failed (`IterativeSearch::mark_stalled`): it gives up its
concurrency slot, at most ALPHA of them per search, so the walk asks another
node in its place, but it stays pending until the fixed 5 seconds, so a late
answer is still taken and measured. Only that fixed deadline fails a query,
spends one of its two attempts or holds it against the node, exactly as before,
so a slow node loses nothing it would have had. Each stall doubles the node's
budget toward the 5 seconds (Karn's backoff), so a node that slowed down stops
costing an extra query, and an answer resets it. Queries behind a first
contact's handshake keep the 12- and 6-second budgets: there is nothing to
measure yet.
Built ahead of the reading it was waiting on, as it is safe either way: it
changes nothing on the wire and cannot make a lookup wait longer.

*Changed in 1.9.2.* A stall freed a slot but did not shorten a lookup: it ends
only once each of the k closest has answered or failed, and one silent node
among them failed only after two fixed deadlines. Now the second attempt goes
out when the query stalls (`IterativeSearch::note_resent`), at 2.5 seconds
(`EMBER_LOOKUP_RESEND_AFTER`) if the node's own round trips do not say sooner,
and the 5 seconds are final. A handshake that never completed is not tried
again in the same lookup, since the transport resends message 1 itself. An
address that let one go unanswered, and that the table has not heard from, is
passed over by lookups for three minutes (`EMBER_LOOKUP_REST`): peers go on
naming a node for a while after it has gone, and every lookup that met it waited
out its handshake again. An answer to a query sent twice is not timed.

**7d. Rendezvous adverts that never become contacts.**

On the 1.7.6 run, 11 of the 20 listed peers matched no contact by IP and UDP
port (`ember_rendezvous_converted_contacts`), and the bridge found no new key to
dial among them. They are probably adverts outliving the node behind them (a KAD
source record lasts its full TTL) or a node that changed address within it. If
they are reachable nodes failing to join, that is a real loss, and the log has
no line that says which. A debug line per listed peer the bridge tries, and how
it ended, would settle it in one run.

*Built in 1.8.0, readable from 1.8.7.* `note_rendezvous_adverts` gives each
advert a debug line (already a contact, no UDP port, unroutable, no Noise key,
a key differing from a live contact's, or dialable with how many pings went
unanswered), and the bridge logs its ping, any refusal and the answer. Those
are debug, which a normal run does not log, so 1.8.7 adds an info line per
lookup with the split (`RendezvousTally`) and logs each advert that answers at
info. *Left:* read one multi-day log. Many dialable adverts that never answer
point at reachable nodes failing to join (or adverts outliving their node);
adverts with no key or no UDP port are ones the bridge could never use, which
cost nothing.

**7e. Bring the specification up to date — done for 1.8.7.**

*Done.* The reachability tag, the refusal reasons and the publisher-side 150
per keyword were already in by 1.8.6. 1.8.7 adds the STORE budget (§6.5, §6.8,
§9.1), `STORE_OFFER` and its ack (new §6.10, §9.2), the catalog rows and
constants, corrects §9.2's heartbeat names, notes the per-node lookup stall
(§8.1), and dates the spec to 1.8.7. Rebuilt with WeasyPrint. On Windows the
script's `bash` may be WSL's, whose Python lacks WeasyPrint; running its one
`python -m weasyprint` line with the GTK runtime on `PATH` does the same.

*Corrected for 1.9.2*, after comparing it with the code; the PDF still has to be
rebuilt. The spec now says that a request inside `IK_INIT` waits for a frame that
proves the address, and that a control `PING` must be answered (§4.2, §4.4);
gives the transport nonce's byte order (§4.1), the 174-byte callback trailer and
the bytes an endorsement signs (§7.2), and record types 4 and 5 (§7); and
corrects what is keyed on the address, the gate ahead of the decrypt, what
happens to residents when the caps tighten (§12.1, §12.2), a superseded copy's
answer (§7.4, §12.4) and the save limits (§14).

The original list, kept for reference:

The spec PDF and its HTML source predate the 1.7.7 additive wire changes, so
they need the following, each marked additive as the spec's convention is,
followed by a rebuild with `scripts/build-ember-dht-spec.sh`:

- **The reachability tag** in the `PING`/`PONG` trailing block (`UDP_REACH_TAG`
  `0x02`, one byte: 1 open, 2 firewalled, 3 probably firewalled), after the
  version range.
- **The refusal reasons** trailing a `STORE_BATCH_ACK` (`STORE_ACK_REASONS_TAG`
  `0x01`, a length, then one code per record: 0 taken, 1 invalid, 2 stale,
  3 not closest, 4 publisher cap, 5 key full, 6 store full, 7 other).
- **The publisher-side rule** of 150 records per keyword.
- **The STORE budget** (after 1.8.2): `STORE_BUDGET_TAG` `0x03` in the
  `PING`/`PONG` block and tag `0x02` after the reasons in a `STORE_BATCH_ACK`,
  each a little-endian `u16` of records accepted per sender per minute.
- **`STORE_OFFER`** (after 1.8.2): `STORE_OFFER_TAG` `0x04`, no value, in the
  `PING`/`PONG` block; `STORE_OFFER` (`0x15`, a count then 16-byte key and
  8-byte signature prefix per entry, exact) and `STORE_OFFER_ACK` (`0x16`, a
  `u64` bitmap, then tag `0x01` for the STORE budget).

**7f. Node identities that cost something.**

Node ids are free (`BLAKE3(ed25519_pub)`), so one host can mint as many as it
likes. What that does and does not buy is in the Sybil note under
[Hardening and ops](#hardening-and-ops). The remaining step there is a cost on
identity, such as a proof of work on node ids, and lookups over disjoint paths
(the S/Kademlia approach). Both change what a valid node is, so this is a
version bump and a flag day. It mattered little at twenty nodes and should land
before the overlay is worth attacking. Growth does not raise the price by itself:
holding every one of the 20 closest slots to a key takes seven /24s, at three
each, whether the overlay has a hundred nodes or a thousand.

---

## Already better than KAD — do not "fix" these

Worth recording, because each one looks like a gap until you check the other side.

- **Republish cadence.** Keyword records live 24 h (`KEYWORD_RECORD_TTL`) and are
  re-announced every 12 h (`EMBER_KEYWORD_REPUBLISH`), against KAD's 24 h TTL and
  ~20 h republish. Ember has twice the margin.
- **Availability is counted, not claimed.** Ember's number is distinct Ed25519
  publishers of a signed record. KAD's `TAG_SOURCES` / `TAG_COMPLETE_SOURCES` is
  one peer's assertion about a swarm it cannot observe.
- **Streaming and completion ordering.** Partial batches stream while the walk is
  still running, the closing batch is rebuilt cumulatively so per-batch
  aggregates cannot under-count, and `search-complete` cannot fire before the
  final results. `dedup_streamed_batch` turns a re-emitted row into an
  availability update rather than a duplicate.
- **Empty `source_addresses` is deliberate.** A keyword hit identifies a file;
  source discovery is the separate slice-9 lookup at download time. Download,
  bulk download and link copying all work from the hash.

---

## Decisions on the record

### Searching by extension — a constraint, never a keyword

Settled: an extension is a **constraint**, never a keyword key.

Indexing it was the tempting version and it is the harmful one. A key holds
`MAX_RECORDS_PER_KEY` = 1000 records, `MAX_RECORDS_PER_PUBLISHER_PER_KEY` = 150 per
publisher, and `MD4("mp3")` would immediately be the hottest key on the network:
every mp3 anyone shares competing for a thousand slots on the twenty nodes closest
to one key. A full key *refuses* new records rather than evicting incumbents
(`a_full_keyword_never_evicts_an_incumbent`), so most of those publishes would be
rejected after spending publish budget; the results a searcher got back would be an
arbitrary three hundred files out of millions, which reads as broken rather than
thin; and it would park a permanent load hotspot on whichever peers are unlucky
enough to sit near the key — a concentration worth an attacker's attention. On top
of that it is one extra record per file against an
`EMBER_KEYWORDS_PER_FILE_ESTIMATE` of eight, so ~12% more keyword publish traffic
for the worst-behaved key we would own.

As a `ValueConstraints` field it costs no key, no publish traffic and no hotspot:
the searcher still walks a real word, and the responder drops everything that is
not an `.mp3` before it packs a page. Ember-only by construction, since only Ember
reads the block.

A bare `.mp3` typed on Ember or KAD now moves itself into the Extension box and
asks for a word, rather than running a search whose only hits can be the user's own
library.

**A quirk to know:** four-letter extensions already are keywords, by accident. The
publisher strips a trailing token only when it is *exactly* three characters and
three bytes, so `flac`, `webm` and `epub` are indexed while `mp3`, `mkv` and `avi`
are not. "flac" as a query has always worked; "mp3" never has. Nothing here changes
that, and the constraint makes both behave the same as a filter.

### Future wire additions cannot advertise in the version byte

The version byte is range-checked on receive
(`decode_message`, and [item 2](#2-wire-versioning-rejects-cleanly-and-now-advertises-but-still-cannot-route-around-old-peers)),
so raising `EMBER_DHT_VERSION` partitions the overlay on the day it ships
regardless of where `EMBER_DHT_MIN_VERSION` sits — the *other* side is what
refuses, and it is running the old range. Lowering the minimum only helps a build
that already speaks the higher number.

So a change that wants to stay compatible cannot advertise itself in the version
byte. It has to go where an existing decoder does not look: after the fields a
payload's parser reads at fixed offsets, or after a record's length-prefixed name.
Both `FIND_VALUE` and keyword records have that room, which is why the constraint
block and record metadata both landed without touching the version at all. (The
per-node result ceiling is searcher-local policy and touches no wire format, so it
never faced the question.)

A change that needs to alter an existing field still has no path but a bump. What
has changed is that the bump no longer has to be blind: `PING` and `PONG` now
carry the range each side can decode, by the same trailing-block trick and with
the version deliberately left alone, so a v5 encoder can ask per peer instead of
assuming. That only helps against peers running a build with the advertisement in
it — `ember_dht_version_advertisers` against verified contacts is how to tell
when that is most of them — so the flag day is now a measurable risk rather than
a certainty, which is not the same as gone.

### Explicitly not planned

- Hardcoded `seeds.txt` or DNS SRV seed lists — join stays the KAD
  rendezvous key, the bridges, gossip, and the persisted contact file.
- A rendezvous-hosted bootstrap pool. It leaks an identity-to-IP roster of
  every participant to whoever runs the server.

---

## Known limits (document for users / release notes)

- Multi-keyword AND is by word, not substring, for this build's searches: a
  responder serves every record under the primary key but leads with those whose
  signed name carries every other keyword as a word, and the searcher keeps only
  those. `server` does not match `servers`. A searcher predating this still gets
  every record (subject to the per-node budget) and filters by substring, as it
  always did.
- An `OR` query whose sides share no term walks its longest term plus up to two
  more branches that lack it, and at most four extra walks in all counting
  second spellings, so a query of four or more such branches still misses the
  files matching only through the rest.
- A key holds a thousand records and refuses the rest, so a file shared late
  under a popular word is findable only by its name's other words. From 1.9.2 a
  search of several words that meets a full key also walks its next longest one
  (`ember_second_word`), within the same four extra walks. A search for the
  popular word alone still sees only what the key holds, at most 300 files of it.
  Under a type, size or extension filter a storer counts only the records inside
  it, so a hundred of those are taken for a full key. A full key with fewer goes
  unnoticed, as does one with none, whose storer answers as if it lacked the key.
- A keyword walk ends once the k closest live contacts and every pinned session
  peer have answered and no record has arrived for 5 seconds, rather than
  exhausting its shortlist; a record held only by a farther node is missed.
  Only those k closest and the pinned session peers hear the query's extra keys
  and filters: any farther hop is asked for the primary key alone and its answer
  is filtered locally.
- A stored record keeps at most 64 keys of its name's words, earliest first, for ordering
  multi-keyword answers, so a match whose other words come later in a long name
  is served after the matches rather than among them. Since 1.9.2 a searcher
  stops two pages past the matches, and so misses it if that many come between.
- Keywords are normalised (NFKC, lowercase, final sigma folded) for Ember keys
  only. A name whose normalised words hash differently from its words as typed
  is published under both; a search walks the normalised key and, when the query
  as typed hashes elsewhere, that key too. ASCII is unaffected.
- A storer predating normalisation counts every record filed under a
  normalised key that differs from the typed one in
  `ember_dht_keyword_key_off_name`, since it cannot derive that key from the
  name. Read that counter on such storers with this in mind; nothing is refused
  on it.
- A name too long for its record is shortened before signing. Releases before
  1.7.4 derived keywords from the full name, so a record of theirs may sit under
  a word its signed name no longer has; the searcher accepts such a record
  without that word, provided the rest of the query is in what is left.
- A peer serves only a few records per keyword *datagram* — five for a bare
  record, four for one carrying media, two in the worst case — but a searcher can
  now page a node until its key is exhausted, bounded by the per-node result
  allowance and the page ceiling that allowance sizes. Both are two-tier: a peer
  is held to a quarter of the budget while the walk still has somewhere to go, and
  may spend the rest of it once the shortlist is exhausted. See
  [Closed](#closed). In a one-word search only the first two holders are paged
  from the front, and the others elsewhere in the key (1.9.2, under
  [Closed](#closed)).
- A keyword search may name up to `MAX_FIND_VALUE_KEYS_TOTAL` (23) keywords, but
  only the first eight travel in the count-prefixed run that every build reads.
  The rest ride the constraint block, so a peer predating it intersects on eight
  and leaves the remainder to the filename match at emit.
- A keyword record may carry media (length, bitrate, codec, artist, album,
  title). A peer predating that block ignores it and reads the record correctly;
  a record published by a build predating it simply has none, so the columns stay
  empty until that publisher's next republish.
- One publisher may hold 150 records under any one keyword, network-wide (KAD's
  own allowance), so a user sharing more files than that with a word in common
  still will not have all of them findable under it.
- Gossip contacts are unverified until the node hears from them directly
  (same as Kademlia). Admission is bounded by the diversity caps in
  [`scale.rs`](../src-tauri/src/network/ember/dht/scale.rs), and probing them
  is rationed by the introducer's record (see Hardening below).
- The diversity caps now apply to *residents* as well as to admission.
  `RoutingTable::enforce_scale_quotas` runs on the maintenance tick and
  demotes over-quota contacts to their bucket's replacement cache once the
  table has grown a margin past the tier boundary (13 verified for `Small`,
  100 for `Established`, against admission's 10 and 80). Before it, a peer
  admitted under the cold-start allowance held its share of a bucket for the
  life of the process — a contact that answers liveness pings is never stale,
  never faults out, and is never displaced — and bucket occupancy is
  geometric, so that share sat in the bucket deciding most of what
  `find_closest` serves. The margin and the one-way ratchet on the enforced
  tier are what stop a table on a boundary demoting and re-admitting the same
  contacts. Demotion is not eviction: the cache is where a contact the caps
  turn away already waits, and promotion brings it back if a slot frees up.

  Those two were not sufficient on their own, and the gap is worth recording
  because it made the whole pass a no-op in the case it was written for.
  Demotion moves contacts out of the buckets, and `scale()` counts bucket
  residents — so pruning a crowded table drops the very reading that chose the
  tier, and `promote_cached_contacts`, which runs immediately afterwards in
  the same tick, read the loosened tier and re-admitted what had just been
  demoted. The ratchet stopped `enforce_scale_quotas` re-running; it did
  nothing about the promotion pass. Admission and promotion now read
  `RoutingTable::admission_scale` — the stricter of the live tier and the
  enforced one — and `promotion_does_not_re_admit_what_the_quota_pass_just_demoted`
  pins it.
- Download content transfer is still eD2K c2c (see item 1 above).
- BLAKE3 verify runs when an expected digest is available (search hit, DHT
  source record, known.met / library). Deep links without a digest still
  complete and hash for future share.

---

## Future improvements

Ordered roughly by leverage. None block a release if the items above are
settled.

### Bootstrap and network health

- ~~Monitoring for rendezvous-key health: how many nodes are listed, how
  often a cold lookup returns nothing.~~ Surfaced as `ember_dht_rendezvous_*`
  on the Ember page (listed / lookups / empty).
- ~~Weight a gossip contact by whether the leads its introducer gave us turned
  out to be reachable.~~ Done — see the Sybil note under Hardening and ops.
- Shard the rendezvous key space. The derivation is already versioned for
  this; it matters once one KAD bucket's 1000-entry cap is in sight.

  **Its trigger is now observable, and the obvious gauge could not see it.**
  `ember_dht_rendezvous_last_peers` counts what one lookup *returned*, and a
  KAD source search stops querying at `SOURCE_SEARCH_STOP_THRESHOLD` (300) —
  so it saturates well below `MAX_ENTRIES_PER_KEY` (1000) and can never report
  approaching it. That gauge is a bootstrap canary ("did a cold
  lookup find anyone"), not an occupancy one.

  What can see it is the storer's own load byte, which already arrives on every
  advert we place and is the same signal the keyword publish path backs off on
  at 90. `ember_dht_rendezvous_key_load` is the highest any storer has reported
  for the rendezvous key this session — highest rather than latest, because the
  twenty nodes closest to the key fill at different rates and the first one to
  run out is what decides whether the advert still lands. Read 90 or above as
  due.

### Search and publish

The gaps against KAD's *keyword search* specifically are closed — wire-side
constraint filtering, record metadata and the per-node result ceiling are all in
[Closed](#closed). This list stays the home for indexing ideas that are not gaps
against KAD.

- Richer keyword indexing (stemming, more than space-split tokens) if
  recall lags KAD on real libraries.

  **That condition is now measured**, which it was not: the search-quality
  averages describe how a walk ran — nodes answered, milliseconds, records
  returned — not whether Ember found the files KAD did. For searches where both
  legs actually ran (`ember_dht_recall_searches`, the denominator), each file is
  scored as found by both, by KAD only, or by Ember only. `both` climbing with
  the two `_only` counts near zero is the tokenizers agreeing and the case for
  doing nothing; `kad_only` pulling ahead is the lag this item is conditional
  on, and by how much.

  `ember_only` is the half worth having before anyone tunes the Ember tokenizer
  toward KAD's — Ember already indexes four-letter extensions that KAD strips
  (`flac`, `webm`, `epub`), so the two are not ordered by quality and "fixing"
  one toward the other can lose recall. Presence rather than availability, so
  Ember counting publishers where KAD counts a claimed swarm does not matter;
  the sample is bounded by what `note_dht_availability` tracks, which caps the
  cost of a diagnostic nobody is waiting on.
- ~~Clearer search UI when Ember is joining (empty table) versus
  enabled-but-quiet.~~ Search, the Ember page, and the status bar wait for
  a verified contact; gossip-only no longer looks connected. After the
  join timeout with still-zero verified peers, Search shows the muted
  no-peers hint.
- ~~Storer-side replication telemetry.~~ Done in 1.8.0: beside the
  `Ember publish cycle` heartbeat (which carries replication offered and
  wanted), each minute logs an `Ember store cycle` line with what the store
  holds for others, space used, records accepted and refused by reason, lookups
  answered, records republished and the replication backlog.

### Integrity and downloads

- ~~Surface BLAKE3 verify pass/fail in the transfer UI.~~ Pass is the Ember
  badge on a completed row (`ember_verified`). A mismatch never reopens parts
  that already matched the ed2k hash, and is reported only once the ed2k hash
  and any AICH pin have matched. Against a digest hashed here or one a feed's
  signed list gave, it is a permanent failure with a red Ember badge. Against
  one only remote say-so stood behind (a DHT corroboration, or the digest on a
  row a click pinned), the pin is dropped with the download's own copy, the
  digest is remembered as refuted for the session so no walk pins it again, and
  the download is re-queued to finish on its ed2k hash and AICH.
- ~~Seed `emberFileHash` from more UI entry points when the digest is
  already known.~~ ed2k `eh=` links, friend-browse trailers, file-offer
  trailers, paste/deep-link, library copy, and friend accept all pass it
  when present. Old peers ignore the extra bytes.

### Hardening and ops

- Longer fuzz / property tests in CI; overnight soak jobs.
- **Sybil pressure: what is bounded and what is not.** Worth stating plainly,
  because the two halves of the overlay are in very different shape.

  The *routing table* is anchored on something scarce. Its caps are keyed on
  address and /24, not on identity, so a keypair buys nothing on its own — and
  `enforce_scale_quotas` closed the last hole, where a share admitted under the
  cold-start tier was kept for the life of the process. An address, though, is
  free to *claim*: unproven leads count toward those caps too, so leads gossiped
  at a peer's address or /24 from node ids in other buckets used to hold the
  share the peer itself needed. A verified newcomer now takes it back from a lead
  holding it in any bucket (`RoutingTable::lead_holding`), not only its own.

  *Lookups* keep the same limits on their shortlist: at most 3 entries per /24
  and 2 per address (`MAX_SHORTLIST_ENTRIES_PER_SUBNET`, `_PER_IP`), and the
  per-referrer quota is the responder's /24's, so one host's ground keys cannot
  fill the closest set a walk ends on or publishes to.

  *Keys* are not all bound alike. Room governance, key epochs, owned-rooms lists
  and feed heads can only be made by the key's owner; sources, room listings and
  claims, feed listings and a public room's presence have a key that follows from
  their body; keyword records, and presence whose key a storer cannot work out (a
  private room's), go wherever their signer files them. A responder serves a
  key's records in that order, and a full key makes room for one of the first two
  kinds by dropping the newest loosely filed record of whoever holds the most
  there (`store::key_binding`), though never one filed under a word of its own
  name, so keyword records filed under a room's handoff
  or epoch key can neither bury nor shut out the record it exists for. Until
  1.9.5 only owner-made records got in that way: seven identities filing 1,000
  keyword records under a file's source key, or a public room's presence key, shut
  every new source or member out. Sources are held to a few an address, and so are
  a room's members now (`MAX_MEMBERS_PER_ADDRESS`, 32), so made-up ones cannot take
  a key from one host either.

  **Gossip is now scored, which was the remaining gap here.** Naming a contact
  was free and unpriced: a peer could hand out addresses that never answer,
  forever, for the cost of one frame, and each name cost us a probe — a
  datagram, usually a Noise handshake behind it, and a slot in the in-flight
  ping map a real lead then could not have. One `FOUND_NODE` carries up to 17 of
  them, and eleven consecutive `Too many active Ember searches` in two
  milliseconds is what that looks like from inside.
  [`dht/gossip.rs`](../src-tauri/src/network/ember/dht/gossip.rs) tracks, per
  introducer /24 (IPv6 /48), how many of the leads we *probed* went on to
  answer, and trickles the probes for one whose leads almost never do. Leads an
  `ANNOUNCE_PEER` names are probed at once at most every 20 seconds per /24;
  past that they wait for the maintenance tick.

  Four properties are deliberate, because each is a way this could cost more
  than the problem:

  - **An introducer with no record is funded.** The first contacts a node ever
    hears about arrive by gossip, so a scheme that must earn trust before
    granting any closes the only door in.
  - **It never refuses a contact.** Only probing is rationed; the table's own
    caps still decide what may hold a slot, and a lead that answers is worth
    having however it arrived.
  - **It is not consulted while the table is starved.** A node with nothing has
    to try everything: probing junk costs bandwidth, failing to join costs the
    overlay.
  - **A rationed introducer is still sampled**, one lead in eight, and tallies
    halve past 64 outcomes — so a peer whose contacts went dark in a netsplit
    recovers instead of being written off for the life of the process.

  Attribution starts at the probe, not at the naming, or an introducer would be
  charged for our own budget running out. An answer is credited on any signed
  frame rather than only a `PONG`, because the question a probe asks is whether
  the address is real. Diagnostics: `ember_dht_gossip_leads_rationed` and the
  introducer gauge beside it separate "nobody is naming anyone reachable" from
  "a few peers are naming a great many unreachable ones".

  From 1.9.2 a table that has finished joining probes only the leads it kept
  (`gossip_lead_worth_probing`), in a bucket or a replacement cache, which is
  where any node that belongs in our buckets is. The rest have no slot an answer
  could win. One that ignored a probe is not probed again at that address for ten
  minutes on a further mention; the liveness pass still tries it.

  Being keyed on the introducer's /24, a fresh keypair no longer resets the
  record; only a fresh /24 does, which is a rate limit rather than a defence —
  the volume half still needs something scarcer, which is the proof-of-work
  note below.

  A lead that has missed a ping no longer holds its node id against every other
  claim: a lead naming another address or key replaces it (keeping its strikes,
  so rotating endpoints cannot keep an unanswering id alive), and a saved
  address that answered us in an earlier session is offered ahead of it.

  The *store* is not, and its caps cannot be fixed the same way. They —
  `MAX_RECORDS_PER_PUBLISHER_PER_KEY` (150), `MAX_KEYS_PER_PUBLISHER` (6,250),
  `MAX_BYTES_PER_PUBLISHER` (6 MiB) — are all keyed on `publisher_key`, so a
  Sybil spending one identity per record is never over its share and the rule
  never engages. The comments on those constants explain why the obvious fix is
  worse than the gap: a per-publisher rule that *moves* capacity rather than
  withholding it is an eviction primitive, since an arrival holding nothing
  always outranks an incumbent. Attributing keyword records to the sender's
  address instead is what closed the equivalent hole for *source* records, but
  it cannot be extended, because storer-side replication legitimately relays
  many publishers' records from one address — the author/relayer split is
  load-bearing.

  **The aiming is the half that would hurt, and binding it was tried and
  rejected.** Both eviction rankers order victims by XOR distance from our own
  node ID, so a publisher choosing keys next to us makes every honest key look
  further out and therefore evictable. For keyword records that choice is free:
  the word is not on the wire, so `key == keyword_hash` is the only check
  available and the publisher writes both sides of it.

  It *is* closable. The file name is on the wire, signed beside the key, and the
  publish loop derives its keywords from that name with `extract_keywords`, so a
  storer can recompute the set and require the key to be one of its hashes. That
  was implemented, tested and then backed out; it is in `git stash` if the threat
  ever becomes real. Two reasons it is not worth shipping now:

  - The benefit does not reach the user. The store is what a node *serves to
    others* — a user's own searches walk outward, and their own records enter
    through `store_own_record`, which never touches this path. Poisoning costs
    the network aggregate index quality, not the operator anything they would
    notice, and the magnitude is bounded by `MAX_STORE_BYTES` and by the
    key-cap rule: at the 50,000-key cap a key we do not hold displaces only a
    key one publisher alone holds with no owner-made record on it
    (`key_is_displaceable`), so planted keys cannot push out keys honest
    publishers share. (`MAX_STORE_IDENTITIES_PER_ADDR` limits frame senders per
    address, not the publisher keys records carry.) Name keys a lookup can match
    are charged to the store's byte budget with their record, but not to the
    publisher's share, which counts the record alone.
  - The cost lands on planned work. It makes record *validity* depend on the
    tokenizer, so the "richer keyword indexing (stemming, more than space-split
    tokens)" item under Search and publish stops being a drop-in change: new
    publishers' records would be refused by every storer still on the old
    tokenizer. Today that improvement needs no version bump. Binding the key
    turns it into a wire break of the same class that forced v3 and v4.

  **The cheap precursor is now shipped, as measurement rather than enforcement**:
  `ember_dht_keyword_key_off_name` counts verified inbound keyword records whose
  key no word in their own signed name hashes to (`name_hashes_to_key`, applied
  in `accept_record`). Zero-risk, because nothing is refused on the answer and so
  no record's validity depends on the tokenizer.

  Where it is counted is the load-bearing part. Past `from_wire` and past the
  replay collapse, so unsigned junk cannot appear in it and a retransmit storm
  cannot inflate it into a publisher that looks like it aimed thousands of times;
  before the proximity gate and the store's caps, because the question is what
  publishers are doing rather than what we happened to keep.

  Read the shape rather than the number. Climbing against a few publishers is
  someone choosing keys instead of deriving them, which is the evidence that
  would justify enforcing the rule. Climbing broadly across publishers is far
  more likely to be our own two tokenizers having drifted apart — the second
  reason this counter is worth having, since the stemming item above is exactly
  the change that would cause that.

  Volume is the other half, and that genuinely needs something scarcer than a
  keypair: a proof-of-work constraint on `BLAKE3(ed25519_pub)` is the only
  measure that prices identity directly, and being a one-time cost it prices
  mass Sybils rather than a hundred-identity one. The honest alternative is to
  accept the bound and rely on the byte ceiling and the per-address STORE cap to
  keep the damage to bandwidth and memory rather than correctness. A flood cannot
  forge a record, displace a validly signed one, or make a search return
  something unsigned.

  It *can* manufacture agreement, which is the one place free keys reach
  correctness. A keyword row's availability and the digest a download enforces
  are both votes among publishers, and a single responder can answer with as
  many freshly keyed records as it likes. A digest that wins that vote pins a
  BLAKE3 the real file does not have: every eD2K part verifies and the content
  check fails (a remote pin is then dropped and the download re-queued, see
  Integrity, but the whole file was read for nothing). So the searcher
  counts responders as well as publishers. On its own word, one responder's
  answer — a responder being its /24 (IPv6 /48) wherever its address is known,
  so keys on one host share one allowance — contributes at most
  `MAX_PUBLISHERS_PER_FILE_PER_NODE` (5) keyword records per file and digest to
  a search, across the main walk and its feeding walks, and at most its share of
  the result budget (our own store's seed counts as one); the rest
  are held, and taken only when a node in another /24 returns the same record
  (each confirmer unlocking at most four shares' worth per file and digest) or
  the walk ends with that node the only one to have returned a record, our own
  store included. A row counts only the
  publishers that name its digest or none; a digest is ranked by how many
  responders vouch for it before how many publishers name it; and automatic
  pinning needs `MIN_EMBER_DIGEST_PUBLISHERS` (2) publishers carried by
  `MIN_EMBER_DIGEST_RESPONDERS` (2) distinct responders, where a record two
  responders both returned counts as two. A responder is its /24 when the search
  knows the address (`EmberResponder`), because a node id is only a keypair and
  one host answering under several keys used to corroborate a digest alone. A
  search answer is taken only from the address the query went to
  (`EmberSearchRequest::sent_to`), and request ids step by a random amount, so a
  host cannot answer from its own address for keys it gossiped elsewhere and
  pass for nodes in other /24s. That bounds what a responder can fabricate in its
  own reply: the attack costs a second node in another /24 on the searcher's
  shortlist, not a second keypair.

  It does not bound what a node can STORE. The storers near a keyword return
  records planted on them as their own, so a fake digest planted there arrives
  with as many responders as the real one. What keeps that from choosing the pin
  is that a contested file — more than one digest vouched for by
  `MIN_EMBER_DIGEST_RESPONDERS` responders, however many publishers name each —
  is not pinned at all, and its row carries no digest for a click to pin either.
  (Requiring the rival to have two publishers as well let two planted keys
  outvote a file's one real publisher.) Planting beside the real records can
  therefore suppress the optional BLAKE3 check, leaving the eD2K/AICH hashes to
  carry verification, but not choose it. Neither rule bounds colluding nodes.

  A search also stops asking new nodes after 110 (`MAX_NODES_QUERIED_PER_SEARCH`)
  and ends after 2,400 signature checks (`MAX_BLOBS_VERIFIED_PER_SEARCH`), so a
  chain of fast-answering identities cannot keep one verifying for its whole
  minute. A source lookup takes vouched sources first and at most 10 unvouched
  HighID sources per responder and 20 per lookup, in turns, so one responder
  cannot aim every downloader's dials at a host of its choice; Noise keys are
  cached only from vouched HighID records or our own store.

  A firewalled publisher's connect-backs are charged to the searcher, 8 a minute
  per address and 16 per /24 through any buddy, within 32 in flight: the callback
  token is in the public source record, and a per-buddy charge let one reader of
  it spend every honest searcher's turn. A connect-back never goes to a port
  below 1024. A buddy endorses at most 16 publishers per address and 64 per /24
  within an endorsement's life, proxies a file for only as many publishers per
  /24 as a storer allows one address, refuses records with no callback token,
  and forwards at most 60 at once, 24 a minute per address and 32 per /24.
  Storers grant the relayed (4×) source allowance only to a record that arrives
  from the buddy its own trailer names; any other firewalled record takes its
  sender's direct cap. We send no `CALLBACK_REQ` while our own TCP port is
  below 1024, and such sources take the park/broker path instead.

  On the publishing side, "Relayed" means our TCP port is firewalled and a buddy
  is named; a node with TCP open and UDP closed publishes its own address and
  asks no buddy. A `PROXY_STORE` the buddy refused (it acked something sent no
  earlier) holds the file back 15 minutes, without the failed-round charge a
  storer's refusal earns, since an ask lost on the way looks the same; a silent
  buddy's is released at once, as skipping it already covers that. A buddy
  whose key or IP address no longer matches its endorsement (a NAT-remapped
  port does not count), or that is
  skipped, has the endorsement dropped and is asked again at once (then at most
  every 5 minutes); while we wait, no buddy is named. Buddy choice, asks,
  proxied stores and the keepalive skip banned peers and addresses the IP
  policy refuses. Strangers' forwarded stores get their own 24 a minute of each
  storer's budget, their lookups are queued only once the commit succeeds, and
  their results are counted apart from ours. Only answers to our own requests,
  and `ANNOUNCE_PEER`, put gossiped contacts in the table or the session map.

  Firewalled publishing has a ceiling the per-buddy rate sets: 24 `PROXY_STORE`s
  a minute is 2,880 per 2-hour republish interval, up to 4 a minute going to
  feed lists, so about 2,400 Library files keep the full cadence, and with the
  6-hour record life up to about 8,640 stay listed at a slower one. A buddy also
  remembers callbacks for only the 1,024 files a publisher proxied through it
  most recently, so older files' searchers fall back to the park/broker path:
  in practice about 1,024 callable files per buddy. From 1.8.5 a library past
  that names up to three buddies (`ember_source_buddies_wanted`), each file's
  record naming the one that acked its `PROXY_STORE`: a file keeps its buddy
  while that one has allowance and carries no more than its share, others go
  to the buddy carrying the fewest, and only the files naming a buddy no
  longer named fall due again (an ask still out to one is let go, so a late
  ack cannot place a record naming it).
  Each named buddy gets the keepalive. The overlay is unchanged: a record
  still names one buddy, and a buddy bounces callbacks only for the files it
  carried (`callbacks_reach_the_publisher_through_each_of_its_buddies`).

  From 1.9.2 a searcher that has never met a record's buddy looks it up
  (`ember_buddies::BuddyLookups`). A `CALLBACK_REQ` goes only to a buddy heard
  from at the endpoint it signed, and that used to mean a table contact: always
  so at 40 nodes, about one time in five at 500. The walk goes toward the id one
  bit off the buddy's own, since a walk never asks the node it is named after,
  and a buddy that answers counts though its bucket has no room for it
  (`EmberDht::seek_buddy`). Nothing is sent to the trailer's address on its word.
  At most four walks a minute, two at once and three per file in ten minutes;
  the source takes the relay path meanwhile. A buddy not reached is left alone for
  an hour, so a file's next walks go to buddies not tried yet.

  A buddy that restarts forgets whom it relays for, and says nothing when it
  drops a callback. The publisher notices its Noise session with the buddy being
  replaced (`BuddySessions`) and proxies that buddy's files again, at most every
  30 minutes. Having the buddy save its table was the alternative: it would help
  only once the buddy had updated, and put a list of who shares what on its disk.

  **"If abuse appears" is now a number rather than a judgement.**
  `MAX_STORE_IDENTITIES_PER_ADDR` (8) is the only cap keyed on something a
  keypair cannot mint, so it is the only place a rotating-identity flood shows
  up as a refusal rather than as ordinary traffic — and every refusal in
  `protection.rs` used to land in one lumped `dropped_rate`, itself never
  surfaced (`dropped_rate_limited` carried a stale `#[allow(dead_code)]` saying
  it was "kept for the diagnostics surface to report drops"). Both are now on
  `/ember`: `ember_dht_store_addr_ceiling` for that cap alone and
  `ember_dht_rate_limited` for the total. The total climbing while the ceiling
  stays flat is pacing; the two climbing together is the case proof-of-work
  would be for.

---

## Closed

Every item here is finished. They were each carried as a numbered section with its
own rationale; that detail is in git history rather than deleted, and the wire-level
outcomes are in the specification. Kept as a ledger so this file reads as a plan.

**From the KAD comparison (Aug 2026)** — the whole pass is done:

- The serving ceiling — done, wire v3.
- Per-publisher keyword capacity.
- Stream search results as they arrive — done in 1.5.3.
- Firewalled sources are discoverable but not dialable.
- The pre-endorsement buddy trailer — retired rather than fixed.
- Persist the Ember source publish schedule.
- Storer-side replication costs more than it buys — settled.
- Contact encoding wasted 18% of every response — done, wire v3.
- Search slots were held by searches that had finished.
- A truncated `nodes_ember.dat` could still shrink itself away.
- Transport hardening — one done, two decided against.
- Observability gaps, and the items outside the DHT proper.

**From the search comparison (Sep 2026)** — the whole pass is done, and none of the
wire additions needed a version bump:

- `FIND_VALUE` carries no constraints — done additively, and bumping would have
  been actively wrong: the peers a bump exists to reach are the ones that would
  refuse the frame carrying it.
- Keyword records carry no metadata — media now rides the record.
- Per-node result ceiling was an eighth of KAD's.
- A corrected digest does not reach the row.
- "Sources" meant two different things in one column.
- Smaller items: surplus keywords ride the constraint block past
  `MAX_FIND_VALUE_KEYS`; tab overflow sheds within an origin class instead of
  dropping every Ember row; spam heuristics needed no Ember exemption; and
  `CancelEmberSearch` was closed by the shared `release_ember_search_state`
  teardown, with the buffered-batch half turning out to be unreachable rather
  than unfixed.

**From the standing list:**

- Bootstrapping from a friend — a friend now hands over the contacts it holds
  (`EMBER_EXT_DHT_CONTACT_REQ` / `EMBER_EXT_DHT_CONTACTS`), asked
  least-recently-first, answered only from verified contacts, and the retry
  interval no longer backs off while the table is starved.
- `store_attributed` binds the key but not the author or the date — all three are
  now derived from the one signed body rather than trusted from the caller.

**From the 1.7.6 field run (Nov 2026), shipped in 1.7.7** — none of it a version
bump. What was weighed and held back is item 7.

- Storer replication and the filtered per-publisher shares flipped at exactly
  k verified contacts, 76 times in twelve hours on a twenty-node overlay, and
  each flip re-sent tens of thousands of records peers already held. They now
  follow a selective-storer switch with hysteresis (`SelectiveStorerGate`: on at
  25 held 15 minutes, off below 20 held as long, with a join that reaches 25 in
  its first 15 minutes switching at once). The Ember page says "Paused (small
  network)" rather than a backlog of 0. Decided, not overlooked: a restart
  whose contacts take longer than 15 minutes to re-verify waits out the hold
  once more before switching on. Widening the fast path to "while the count is
  still climbing" would let a small overlay's first new peak switch it on,
  which is the flapping this fixed. The delay costs only altruistic replication,
  and the filtered shares only matter once a store is full.
- A join that had held a working set was reopened by every new peak, so a dip
  to 19 brought back the cold-start allowances (`EmberJoinProgress::starved`).
- Nodes state their own UDP reachability, and contacts that say they are
  firewalled are left out of contact lists (item 2, and 7a for what is left). No
  build has claimed it, so that part has had no effect yet.
- `STORE_BATCH_ACK` names why each refused record was refused. A record every
  storer refused for good skips its retries, and a round lost that way
  everywhere is deferred a full interval at once
  (`fail_ember_record_pending_with`).
- Publishers hold themselves to 150 records per keyword, the storers' own
  limit, keeping the files closest to the key (`ember_keyword_cap_from`).
- Friend contact asks back off while they teach us nobody new: 346 asks had
  learned one contact (`ember_friend_contact_backoff`).
- Diagnostics: keyword search time apart from the overall average, our refused
  stores by reason, and contacts by reachability.

**Shipped in 1.8.0** — no wire change.

- Source and room presence lookups settle once their neighbourhood has
  answered, and a first contact's handshake has a deadline of its own (item 7c).
- A replayed `IK_INIT` could take over a crossed dial (deferred from 1.7.1).
  Past `HANDSHAKE_REPLAY_TTL` (30 s) a captured `IK_INIT` reads as fresh, and
  replayed from the peer's address while the higher key had a dial pending, it
  made that node seal its first message and queue into a session the real peer
  could not read, and send into it until a fault. The higher key of a crossed
  dial now holds its messages, and anything sent meanwhile, until the session
  the peer's handshake built decrypts a frame from the peer; past
  `CROSSING_HOLD` (3 s) they go out over a fresh dial, which the real peer
  answers and a replayer cannot (`crossing_holds`). It still gives up its own
  dial rather than keep it pending: a peer before 1.7.1 answers a kept dial's
  resend once its own dial has completed, which could leave the two ends on
  different sessions. The cost is a round trip before the higher key's first
  message in an honest crossing.

**Lookups and searches, 1.9.2** — no wire change. The seconds and counts are
from a model of the walk, not a live run.

- Replicas of a popular word are read in different places
  (`IterativeSearch::next_spread_window`). They hold a key in much the same
  order, so paging all twenty from the front read the same first records twenty
  times and ended there: about 120 files of a key holding a thousand, in some
  540 queries. Spread, a search fills its 300 in about 125. The first two
  holders still read in order, so a key held by one or two nodes is read as
  before. Positions count as read only by records whose signatures checked out,
  and by two /24s, so a node cannot steer the others off records by claiming to
  have served them. Not for presence, source or listing lookups, which want the
  newest copy of a record.
- A search of several words takes only the records its rows would be built from
  (`ember_record_filter`, the row builder's own test), so the rest no longer
  spend its file budget or keep it from settling, and it stops paging a node two
  pages past the last match. The rest still count for the node that serves them,
  once their signatures check out (`vouch_for_unshown`, at most 1,200 of a
  search's 2,400 checks and 300 a /24): a query like `windows 11`, whose second
  word is too short to be hashed, has to page past them to reach its matches.
- A lookup's failed entries no longer take the places of live nodes, and a
  `FIND_NODE` keeps five entries past k (`FIND_NODE_SPARES`) for the ones yet to
  fail, so a publish finds twenty live nodes rather than eighteen when one in
  eight is gone.
- Several lookups waiting on one contact when it goes quiet are one strike, not
  one each (`ContactSilence::take_strike`). Three evict, and a gap of a few
  seconds used to be enough.
- How a lookup ends: see item 7c.

**Sessions and storage, 1.9.2** — no wire change.

- Two requests a second or more apart that go unanswered, with nothing heard
  since the first, have the next send dial the peer afresh
  (`EmberTransport::note_unanswered`). A peer that restarted used to be sent to
  on a session it no longer had until a liveness ping was missed, some ten
  minutes on. The old session is still read, and the contact takes no strike. A
  batch counts only when the storer had stated its budget, as one over budget is
  dropped without an ack.
- A contact that says it is firewalled no longer counts towards the k closest
  when a storer decides whether a key is its to hold (`store_proximity_ok`). No
  publisher or searcher is ever given it, so counting it cost a record copies.
  No build has claimed it, so this has had no effect yet.
- A source republish goes to the nodes its lookup found, not to the ones of them
  our table kept (`ember_publish_targets_for`). A set is good for four hours, two
  rounds of sources, but from half an hour on only nodes the table held were used
  and the rest made up from its own closest, which refuse a distant key: in a
  model, 8 of 20 copies landed at 500 nodes and 13 at 200. A node known to have
  left (two rounds of batches unanswered with no ack between, or evicted) is taken
  out, and a set down to fewer than fifteen after losing one is looked up again
  (`drop_gone_publish_targets`).
- Those sets have room for about 4,600 files' source keys (`EMBER_PUBLISH_TARGETS_MAX`,
  5,632 sets, some 14 MB at the most), keyword sets go first but not below 1,024,
  and waits that have ended no longer count towards the 4,096 that may be open.
- A store that trims remembers how far it reached (`TrimMark`) and refuses or
  declines new keys past it, as *store full*, instead of taking and acking what
  the next trim drops. It still takes a key it is one of the five closest
  reachable nodes to (`KEPT_WHILE_FULL`), or one within half the distance to its
  own k-th closest (`least_reach`), and it refuses only while it holds at least
  what a trim leaves, so a refusal never costs it room it has. Records filed next
  to a node's public ID can pull the boundary in to it, as they could always push
  everyone else's records out; what they cannot do is keep the store shut once
  they lapse. A restart starts without a boundary.
- A trim keeps records only a key's owner can make (room governance, key epochs,
  feed heads), nearest first, up to an eighth of the store (`OWNER_MADE_SHARE`);
  past that they go by distance. And it stops taking a publisher's keys first
  once it is back under its share.
- Our presence in a room goes out at once as before and again to the nodes a
  lookup for its key found, as key epochs do, with lookups of its own
  (`PRESENCE_LOOKUPS_PER_CYCLE`). Since 1.9.5 so do the listings, governance
  snapshots, settings and owned-rooms lists of rooms we run, eight a minute
  between them. Handoffs and claims do not: one taken back must not go out later.
- The publish heartbeat splits stores by whose record it was and shows *not
  closest* apart, and the store line counts an older copy than the one held apart
  from an invalid record.
- Datagrams on a proven session have a budget of their own ahead of the decrypt
  (`check_ember_session_rate_limit`). At the 40 a second everyone shares, most of
  a room transfer's window was dropped before the room budget was asked.

**Growing past one table, December 26, 2026** — an audit of the overlay at its
new size, and what 1.9.2 does about it. No wire change.

The numbers that prompted it, from one node over a week: verified contacts went
from 40 to 68, store failures from 8.8% to 15.2%, and a publish waited up to 540
seconds on its target lookup. 68 verified contacts means an overlay of a little
over a hundred nodes. A table holds about 64 of them at a hundred nodes, 84 at
200, 112 at 500 and 130 at 1,000, so up to a hundred it was most of the network,
and past that it is not. The design had been tuned, and `ember_sim` run, at 20
to 40.

What held: the diversity tiers tighten at 80 verified contacts and prune at 100
without flapping, the liveness budget reaches every contact in about eleven
minutes at any size this will see, and a node takes exactly the keys it is among
the 20 closest to.

What did not, and changed:

- **Target sets.** A node a lookup found was used for half an hour unless the
  table held it. Past a hundred nodes the table holds fewer and fewer of them (of
  a key's 20 closest, 13 at 200 nodes and 5 at 1,000), so a source republished
  two hours later went largely to nodes that refused it. A set now keeps its
  nodes for its whole life, less those known to have left
  (`drop_gone_publish_targets`).
- **Gossip probes and the KAD bridge** kept pinging peers the table had no room
  for, or already held in a replacement cache. See
  [Hardening and ops](#hardening-and-ops) and [How a node joins](#how-a-node-joins).
- **Bucket refresh** was put off by any frame from a contact in the bucket, and
  liveness pings draw one about every ten minutes, so it never ran. It now goes
  by when a lookup last targeted the bucket (`RoutingTable::note_lookup`). Only
  the sixteen farthest buckets are looked at, which bounds it to sixteen walks an
  hour, and an empty one is asked about when the nearer buckets hold somebody.
- **"Gossip refused"** counted a peer in a replacement cache each time it was
  named. It now counts only peers we did not hold.
- **Node lookups** no longer open by asking the peers held for eD2K sessions,
  which only a thin table or a LAN island has a use for there.

`ember_sim_growth` measures this: nodes that join one at a time and know only
whom they have met, real lookups, loss, and dead and firewalled nodes, on
overlays of up to 500. Its test fails if a republish stops reaching the nodes a
search asks.

Left, each with its condition, in [future-plan.md](future-plan.md), section 5:
storing our own library on 10 nodes, and node identities that cost something
(item 7f).

---

## Carried over from the 2026-08-18 audit

That audit's remediation plan closed all 33 of its findings and has been removed;
these are the parts that outlived it.

**`NetworkState` is still one struct on one task.** The parameter bundling and the
6,251-line move out of `network/mod.rs` both landed, but the single-task ownership
model that produced the original starvation bug is unchanged. Splitting
`NetworkState` per stack and giving each stack its own task with an explicit message
boundary is a redesign rather than code motion: it cannot be compiler-verified the
way that pass was, and it needs integration testing against live peers. **This
remains the single most pressing architectural risk in the codebase.** The
groundwork is in place — `command.rs` is separable and `NetworkDeps` gives the entry
point a real signature.

**The clippy backlog is gone, and CI now holds it there.** That plan recorded 123
remaining library warnings, down from 415. `cargo clippy --all-targets` reports
**zero** at default lint levels on Windows and Linux, and since 1.8.0 every clippy
step in [`ci.yml`](../.github/workflows/ci.yml) runs with `-- -D warnings`. CI
tracks current stable, so a new Rust release can bring a new lint and turn CI red
until it is fixed; releases run no clippy, so that never blocks one. The
crate-level baseline in `lib.rs` still allows exactly four families, each with a
written justification; anything outside those four is expected to stay at zero.

## Working notes for this tree

Not Ember-specific, but they cost time to rediscover and had no other home.

- `src-tauri/src/network/mod.rs` is large enough that repo-wide search tools may
  skip it on size. Search it explicitly if a result matters —
  `Select-String -Path ...\network\mod.rs` — or you can draw the wrong conclusion.
  This has already produced one false "dead code" finding.
- The shell here is PowerShell: chain with `;`, not `&&`, and `head`/`tail` do not
  exist. Backticks are the escape character, so they need care inside patterns.
- Adding a `coded("...")` error requires `error_<code>` in all nine
  `messages/*.json`, or an entry in `KNOWN_UNTRANSLATED` in
  `scripts/error-codes.test.mjs`, or `npm test` fails.

---

## Quick reference

| Area | Location |
| --- | --- |
| DHT engine / wire | `src-tauri/src/network/ember/dht/` |
| Network loop | `src-tauri/src/network/mod.rs`, ticks in `network/event_loop/` |
| Ember maintenance / publish / search drivers | `network/ember_dht.rs`, `network/ember_publishing.rs`, `network/ember_search.rs` |
| Adaptive abuse limits | `src-tauri/src/network/ember/dht/scale.rs` |
| Chunk hash list of file streams | `src-tauri/src/network/ember/transfer.rs` |
| Overlay enable flag | `ember_native_enabled` — always on, with no UI control anywhere |
| User-facing status | `/ember` (Ember Network page) |
| Library publish badges | `shared_ember` on `FileInfo` → Library "Shared" column |

Protocol constants live in
[`dht/mod.rs`](../src-tauri/src/network/ember/dht/mod.rs): 128-bit node IDs
(BLAKE3 of the Ed25519 public key), k = 20, α = 5, wire version 4.

`MAX_CONTACTS_PER_RESPONSE` is 20 but is still not reachable: `encode_contact_list`
trims by bytes, and at 71 bytes per IPv4 contact (7 address + 32 Noise key + 32
Ed25519 key) 17 fit the 1253-byte payload budget — up from 14 while contacts also
carried a redundant 16-byte ID. A `FOUND_NODE` therefore never carries a full
k-bucket. The contact-encoding change that got it from 14 to 17 is in
[Closed](#closed).
