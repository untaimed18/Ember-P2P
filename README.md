# Ember — Decentralized P2P File Sharing

Ember is a modern, open-source P2P file sharing client built on the **eMule KAD network** and **eD2K servers**. It is fully compatible with the existing eMule ecosystem while bringing a modern tech stack, improved source discovery, and a clean interface.

It also runs a network of its own: the [**Ember Network**](#ember-network) is an encrypted, server-less overlay where Ember nodes find each other, publish their shared files, and resolve download sources over their own DHT. It is on by default and runs alongside KAD and eD2K rather than replacing them.

No spyware. No ads. No nonsense.

**Website:** [www.emberp2p.org](https://www.emberp2p.org/)

<a href="docs/screenshots/ember-transfers-light.png">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/ember-transfers-dark.png">
    <img alt="Ember's Transfers page: downloads with progress bars and categories, and uploads to eMule, aMule and Ember peers" src="docs/screenshots/ember-transfers-light.png">
  </picture>
</a>

<sub>Full size: <a href="docs/screenshots/ember-transfers-light.png">light</a> · <a href="docs/screenshots/ember-transfers-dark.png">dark</a></sub>

## Join Our Reddit Community!

https://www.reddit.com/r/EmberP2P/

## Design Philosophy

Ember is a ground-up rewrite of the eMule concept using modern technologies:

- **Rust backend** — Memory-safe, async networking powered by Tokio. No buffer overflows, no dangling pointers, no data races. The entire protocol stack (KAD DHT, eD2K client/server, obfuscation, credits) is implemented in safe Rust.
- **Lightweight shell** — Tauri v2 produces a small, fast desktop app (about 25 MB to download on Windows) without bundling a full browser engine. The frontend is a SvelteKit SPA that communicates with the Rust backend over Tauri's IPC bridge.
- **Full protocol compliance** — Ember speaks the same KAD and eD2K wire protocols as eMule 0.50a and compatible clients (aMule, eMule Xtreme, etc.). It participates in the same network, finds the same sources, and respects the same credit system. Your downloads and uploads work alongside every other eMule-family client.
- **A network of its own** — On top of that compatibility, Ember runs the [Ember Network](#ember-network): its own Kademlia DHT over an encrypted Noise transport, with no directory server, no tracker, and no shipped seed list. Peers join through the networks they are already on.
- **Modern UI** — A responsive, dark-mode-first interface with real-time transfer monitoring, inline search spam detection, virtual-scrolling tables, and a first-time setup wizard.

## Ember Network

The Ember Network is Ember's own encrypted peer-to-peer overlay: a second network Ember nodes run between themselves, in parallel with KAD and eD2K. Nodes find each other directly, publish the files they share, and resolve download sources over their own Kademlia DHT. There is no directory server, no tracker, and no shipped seed list.

It is **always on** (`ember_native_enabled`) and joins by itself: there is no switch to turn it off and no Connect button anywhere in the UI. Code lives in [`src-tauri/src/network/ember/`](src-tauri/src/network/ember/) with the DHT under [`dht/`](src-tauri/src/network/ember/dht/); the protocol specification is [docs/ember-dht-specification.pdf](docs/ember-dht-specification.pdf), and the design record — decisions taken, known limits, what is closed, and the design of the work still open — is [docs/ember-dht.md](docs/ember-dht.md). What is still to do, for the overlay and the rest of Ember, is in [docs/future-plan.md](docs/future-plan.md).

> The overlay is in daily use, but see [Current limits](#current-limits) before relying on it.

### Transport

Ember frames ride the KAD UDP socket (4672 by default) and are told apart by a two-byte magic (`0xEB 0x3E`), so one forwarded port serves both networks. Everything after the magic is encrypted.

- **`Noise_IK_25519_ChaChaPoly_BLAKE2s`** when the peer's static X25519 key is already known.
- **`Noise_XX_25519_ChaChaPoly_BLAKE2s`** for first contact, with a stateless retry cookie handed to initiators whose source address is not yet proven return-routable. The cookie is only sent once the unvalidated-handshake budget is spent, so a peer that does not know the packet type still completes first contact whenever we are not under a flood.
- Control frames and DHT frames share one decrypted byte stream and are namespaced by a leading version byte (`0xC1` for control), chosen so the two decoders cannot alias each other.
- Sessions idle for 15 minutes are evicted; concurrent sessions (4096) and pending handshakes (512) are capped.

### DHT

| Property | Value |
|----------|-------|
| Node ID | 128-bit, BLAKE3 of the node's Ed25519 public key |
| Bucket size (k) | 20 |
| Lookup concurrency (α) | 5 |
| Contacts per response | At most 20; 17 IPv4 contacts fit in one packet |
| Contact liveness | 600s timeout, evicted after 3 consecutive unanswered queries |
| Subnet diversity | 5, 4 or 3 per /24 in a bucket, and 20, 16 or 10 in the whole table, tightening as more contacts answer |
| Wire version | 4 (`EMBER_DHT_VERSION`, `EMBER_DHT_MIN_VERSION`) |
| Persisted contacts | 1,000 (`nodes_ember.dat`) |

Frames are Ed25519-signed, and a contact counts as verified only once it has answered directly — gossip from `FOUND_NODE` / `PEER_LIST` and entries read back from disk are leads until they reply. The version byte is checked against a *range* rather than a single value, so an incompatible peer is refused cleanly at the version instead of accumulating malformed-frame counters that read like packet loss. A future change that only adds to the format can lower the minimum instead of raising both.

### Joining

There is no bootstrap server and no bundled address list. A cold node gets in through the following, in rough order of who arrives first:

1. **The KAD rendezvous key** — Ember nodes advertise themselves under one fixed KAD key as an ordinary source record carrying their Noise pubkey tag; a node with a near-empty table runs a plain source lookup there. Re-advertised every 5 hours (matching KAD's source TTL) while the node is reachable enough to be a useful first contact. Deliberately not gated on sharing anything: this key is how most cold nodes join, and requiring a library excluded every downloader — a large share of exactly the reachable, long-running nodes that make good first contacts. A firewalled node that cannot be reached directly is still left out. Lookups start a minute apart and slow to every 10 minutes, then to one an hour once 20 contacts have answered.
2. **The KAD bridge** — Ember peers noticed in ordinary KAD traffic get DHT-pinged so their signed `PONG` folds them into the routing table. Rate-capped per maintenance cycle, and at most 4 a minute once 20 contacts have answered.
3. **eD2K client-to-client sessions** — Peers that advertise the Ember capability bit over a normal eD2K transfer are cached with their UDP port and bridged in, via Noise_XX when no static key is known. This is the path for a client running with no KAD at all.
4. **DHT gossip and `nodes_ember.dat`** — `FOUND_NODE` / `PEER_LIST` / `ANNOUNCE_PEER`, plus up to 1,000 persisted contacts, once the node has been online before.

The rendezvous server behind [Friends](#friends--ember-exclusive-social-features) has **no role** in DHT bootstrap. A server-hosted bootstrap pool is explicitly not planned: it would hand whoever runs the server an identity-to-IP roster of every participant. Hardcoded seed lists and DNS SRV seeds are ruled out for the same reason — joining stays the rendezvous key, the bridges, gossip, and the persisted contact file.

The consequence is that a node with no saved contacts needs a live KAD connection, an eD2K transfer with an Ember-capable peer, or a connected friend who is already on the network (Ember asks friends for the nodes they know while it has few of its own), so **a first run with none of these has no way in**. Ember rides eMule's bootstrap by design. A fresh node can also legitimately sit at zero contacts for a minute or two while its first maintenance cycle runs the bridge; the Ember Network page reports **Connecting** for that window rather than claiming a fault.

### Publish and search

Shared files are published as keyword records (findable by name) and source records (fetchable), and republished on a cycle to stay alive. Publishing starts once the node has contacts.

- **Search** — The Search page exposes an **Ember only** method, and **All networks** queries Ember alongside KAD and servers, merging into one de-duplicated result list. With KAD and eD2K both offline, All networks falls back to Ember alone.
- **Source lookup** — Downloads resolve sources on the Ember DHT in addition to KAD and servers, so a file found elsewhere can still gain Ember sources.
- **Publish badge** — The Library marks a shared file with an **Ember** badge (`shared_ember` on `FileInfo`) once a source record is placed, which is the point at which other Ember users can actually fetch it.
- **Firewalled publishing and consume** — LowID and firewalled nodes publish through a buddy `PROXY_STORE` fan-out instead of storing directly, and name that buddy in the source record so a reachable searcher can `CALLBACK_REQ` them (KAD callback analogue; LowID↔LowID still needs relay).
- **BLAKE3 integrity** — Records carry a BLAKE3 digest and a download verifies against it whenever one is available (search hit, DHT source record, `known.met` / library). Deep links without a digest still complete and are hashed for future sharing.
- **Adaptive abuse limits** — Admission and storage limits scale with observed network size ([`dht/scale.rs`](src-tauri/src/network/ember/dht/scale.rs)): per-IP and per-subnet caps, return-routability checks before a node spends anything substantial on a request (so Ember cannot be used as a traffic reflector), and per-publisher storage quotas so one peer cannot fill the space this node offers the network or sidestep its quota by changing port.

### Current limits

- **Library content still moves over eD2K.** Ember discovers the source; the bytes travel the eMule wire. Three exceptions move over a QUIC stream of their own, or an encrypted stream on the sender's TCP upload port when their UDP port cannot be reached, each 256 KiB chunk checked against a BLAKE3 hash list ([`ember/transfer.rs`](src-tauri/src/network/ember/transfer.rs)) as it lands ([`ember/attach_stream.rs`](src-tauri/src/network/ember/attach_stream.rs)): a friend chat attachment and a room transfer between two 1.7.0+ members ([`network/channel_xfer.rs`](src-tauri/src/network/channel_xfer.rs)), both accept-first and up to 2 GB, and a [feed](#feeds)'s file fetched from its publisher, up to 8 GiB. A room transfer that can open neither falls back to receiver-driven blocks over the room's Noise session ([`ember/xfer.rs`](src-tauri/src/network/ember/xfer.rs)). Putting ordinary downloads on the same footing is the largest remaining piece toward a network that does not need the eMule wire at all.
- **Bootstrap depends on eMule** — as described above; seed lists are deliberately not planned.
- **A peer that needs to update cannot be told so** — incompatible peers refuse each other cleanly at the version byte and never fold each other into a routing table. Your side counts the refusals, split into peer-older and peer-newer, and the Ember page shows a banner while older peers are being turned away, but the outdated peer cannot decode anything sent to it, so it gets no upgrade prompt.
- **Search matches whole words** — a search looks up its longest word and shows only files whose names carry the others too, so `server` does not find `servers`. A word holds at most 1,000 records, so a file shared late under a very common one can be missed.
- **Identities are free** — a peer whose introductions almost never answer has its leads probed less often, and the caps above are per address and /24, but one host can still make as many node IDs as it likes.
- **Not yet exercised end to end** — LowID publishing through buddy `PROXY_STORE` and Ember callback consume, a cold join from an empty contact file with no KAD, and republish behavior across a full record TTL on a large library.

## EPX — Ember Peer Exchange

EPX is an Ember-exclusive extension to the eMule protocol that accelerates source discovery between Ember peers.

EPX and the [Ember Network](#ember-network) are separate mechanisms that are easy to conflate. EPX is an extra opcode on the *eMule* wire, exchanged with Ember peers you are already transferring with; the Ember Network is a whole overlay with its own DHT and its own transport. They work independently: EPX helps with any Ember peer you are transferring with, whether or not it is in your routing table.

### How it works

When one Ember client asks another for a file, both send the sources they know for that file, if they are downloading it themselves. Each gains sources it may not have found through KAD or eD2K alone.

A peer is only told about files it has named on that connection: it asked for the file, was asked for it, or listed it. Connecting is not enough: as on the other networks, someone has to know a file already to find out that you are downloading it, and how many they can try is limited. Ember 1.9.2 and older still send their whole list; from such a list, Ember answers for the files both are downloading. Friends-only files and private feed downloads are never included.

### Wire protocol

EPX uses opcode `0xF0` on the eMule extended protocol (`OP_EMULEPROT`). The current version is **v4**. The payload format:

```
version       (1 byte, currently 0x04)
file_count    (u16 LE)
  for each file:
    ed2k_hash   (16 bytes)
    file_size   (u64 LE)
    file_flags  (u8, bit 0 = has AICH root hash)
    aich_root   (20 bytes, only present if bit 0 of file_flags is set)
    source_count (u16 LE)
      for each source:
        ipv4      (4 bytes, network order)
        tcp_port  (u16 LE)
        udp_port  (u16 LE)
        flags     (u8, bit 0 = firewalled, bit 1 = obfuscation, bit 2 = relay-capable)
peer_count    (u16 LE)
  for each peer:
    ipv4      (4 bytes, network order)
    tcp_port  (u16 LE)
```

v4 is layout-identical to v3 and adds a per-source flag bit
(`relay-capable = 0x04`) and the ERAT trailer below. v3
additions over v2: per-file AICH root hashes, UDP port and capability
flags per source, and a peer section. v2 and v3 payloads are still accepted.
Up to 1.9.2 a parser rejects any version newer than its own. After that it reads
one as v4 and leaves what follows alone, so a new version may only add to the
end; a different layout needs an opcode of its own.

After 1.9.2 Ember sends no AICH roots, no peers and no ERAT trailer, and uses
neither of the first two when an older version sends them. A root was only
believed by those who had it already, nothing ever dialled a listed peer, and a
relay serves its friends only, who get its attestation over their own session.

### Safety limits

| Limit | Value |
|-------|-------|
| Max files per packet | 200 |
| Max sources per file | 100 |
| Max payload size | 64 KB |
| Max packets per TCP connection | 3 |
| Max packets per address in 5 minutes | 20 |
| Max total sources per event | 2,000 |
| Untried sources taken from others | a quarter of a file's source list, 3 ports per address |
| Max relay attestations (ERAT trailer) | 16 |
| Relay attestation max TTL | 30 minutes |

Private/reserved IPs and zero-port entries are silently dropped, as is our own address and port when a peer hands it back. These caps prevent abuse from poisoned or malicious payloads.

A source known only from another user's list makes way for one from a server, KAD or the Ember Network, and is passed on only once it has answered. Sources marked firewalled are not sent, and are ignored when received: the list has no room to say how to reach them.

EPX ingest and send require the Ember HELLO handshake plus a verified BLAKE3 binding between the peer's advertised Ed25519 public key and its Ember hash. That binding is an offline consistency check rather than proof the peer holds the matching private key — an attacker who observed the pair on the wire can replay it — so it is deliberately a lower bar than the proof-of-possession required for chat, browse and other friend privileges. EPX carries source data only, bounded by the caps above, and never grants those privileges. The per-source `relay-capable` flag is advisory only: a relay is recorded only from a friend's own verified attestation.

### ERAT — relay attestation trailer (v4)

After the peer list, a v4 payload from 1.9.2 or older may append an optional trailer. A friend who can relay sends you the same block, holding its own attestation, over your session (`EMBER_EXT_RELAY_OFFER`):

```
"ERAT"            (4 bytes magic)
version           (1 byte, currently 0x01)
count             (u16 LE, max 16)
  for each attestation:
    ed25519_pubkey  (32 bytes)
    relay_ipv4      (4 bytes, network order)
    relay_port      (u16 LE)
    expires_at      (u64 LE, unix seconds)
    capability_bits (u32 LE; bit 0 = relay v1)
    signature_len   (u16 LE, always 64)
    signature       (64 bytes Ed25519 over a domain-separated payload)
```

Attestations are verified before the connection broker records a relay candidate. Only a friend's relay is recorded, as a relay refuses anyone who is not its friend. Invalid, expired, over-TTL, or special-use-IP attestations are dropped; the two clocks may differ by 5 minutes.

### Backward compatibility

Non-Ember eMule clients silently ignore the `0xF0` opcode — it causes no errors, disconnects, or side effects. Ember detects peer support via the private `OP_EMBER_HELLO` / `OP_EMBER_HELLOANSWER` handshake (not `ET_MOD_VERSION` or `CT_EMULE_MISCOPTIONS2`). EPX is only exchanged with peers that complete Ember Hello and whose advertised key binds to their Ember hash on that TCP session.

## Friends — Ember-Exclusive Social Features

Friends left beta in 1.8.2, with its formats frozen: later releases add to them without breaking 1.8.2 ([`docs/friends-format.md`](docs/friends-format.md)).

Ember includes a friend system that works only between Ember users. It runs on a separate cryptographic identity from the eD2K one: an Ed25519 identity keypair generated on first launch, whose truncated BLAKE3 digest (`BLAKE3(ed25519_pub)[..16]`) is the 16-byte **Ember Hash**. That hash is distinct from the standard eD2K `user_hash` used for protocol operations and credits.

### Friend Codes

The Ember Hash is your **Friend ID**. The Friends page presents it as a **v3 Friend Code**, which carries the public key and a random per-identity *intro secret* alongside it:

```
ember3:<32 hex — Ember Hash>:<64 hex — Ed25519 public key>:<32 hex — intro secret>
```

The key must BLAKE3-bind to the hash or the code is rejected at parse time (`verify_ember_hash_binding`), so a code cannot advertise an identity its holder does not own. The intro secret lives in `identity.json` and can be regenerated with **Reset code**, which invalidates every code shared so far. `ember2:` codes, bare-hex Friend IDs and bare public keys are still accepted, but they can only locate peers running builds from before v3 codes.

### Discovery

Discovery runs through a lightweight **rendezvous server** ([`rendezvous-server/`](rendezvous-server/)). Ember registers presence under 32-byte *capabilities* rather than a raw Friend ID, and every register and lookup is Ed25519-signed by the identity that owns it, so an entry cannot be spoofed with a stolen hash alone. Pairwise capabilities are derived from the friend relationship and ACL-gated to that peer; a separate intro capability (`open_intro`) is derived from the owner's public key, intro secret and epoch, so only holders of the owner's v3 Friend Code can resolve it — a public key seen in a room roster is not enough. That protects the lookup here, not the address itself: a node's ID on the Ember Network is its Friend ID, and nodes answer whoever asks for the contacts nearest an ID with their addresses, so anyone who knows a Friend ID, or works it out from a room roster, can find that node unless it has reported itself firewalled. Resetting the code changes the secret, not the ID. Nor does it hide the friend graph from the server: a pairwise registration names the peer it is for, so the operator can tell which identities are friends, and an on-path observer sees both Ember Hashes in the clear preamble of a friend session. The owner proves each registration with a per-epoch key the server checks the capability against, without the server learning the secret itself. Deploy the rendezvous server update before (or with) the client: clients only register the sealed intro where `/v4/protocol` advertises `sealed_intro`, and on older or third-party servers fall back to the legacy public-key-derived intro, where current friend codes do not find them. The legacy intro is also kept alongside the sealed one while the user has *mutual* friends Ember holds no public key for (older friendships); each heartbeat looks up a few of those keys so pairwise presence can take over, after which the legacy intro stops. A friend who has not been seen for 14 days, or whose key still cannot be found after about a day of lookups, stops keeping it published (they are then looked up weekly), and the Friends page asks the user to send them a current code. Pairwise capabilities rotate on a 15-minute epoch (`PAIRWISE_CAPABILITY_EPOCH_SECS`) and server-side entries expire 5 minutes after the last heartbeat (`ENTRY_TTL`), so nothing stored there is a long-lived identifier. Adding or accepting a friend forces a presence refresh instead of waiting out the normal heartbeat interval.

Between Ember peers, the Ember Hash and its public key are exchanged over the private `OP_EMBER_HELLO` / `OP_EMBER_HELLOANSWER` handshake. The legacy EmuleInfo tag harvest (`ET_EMBER_HASH`, `0x56`) has been removed — nothing is learned from ordinary eMule metadata any more.

### Sessions

Once a friend is located, Ember opens a direct TCP connection and negotiates a **`Noise_IK_25519_ChaChaPoly_BLAKE2s`** secure stream ([`ed2k/secure_stream.rs`](src-tauri/src/network/ed2k/secure_stream.rs)). The handshake is the proof of possession, not just the offline hash↔pubkey binding check: the X25519 static key that IK authenticates is checked against the standard Ed25519→X25519 conversion of the advertised identity key, so only the holder of that key can complete it, and the session and the Friend ID cannot disagree. Chat, browse, offers, friends-only shares and verified requests unlock only on that authenticated session; when ordinary HighID or callback routes are unavailable, friend file transfers can also run over it.

### Chat encryption

Friend chat (`OP_EMBER_CHAT_MSG`) is encrypted end to end, inside the Noise session:

- The AEAD key is HKDF-derived (info `ember-friend-chat-v1`) from an X25519 Diffie-Hellman between the two friends' Ed25519 identity keys, converted to Montgomery form. No separate chat keypair is minted, advertised or rotated: both sides have already proven possession of the identity key.
- Bodies are sealed with **XChaCha20-Poly1305** in a versioned envelope (`version || 24-byte nonce || ciphertext‖tag`), so old and new builds cannot silently misread each other. Once encryption is available, a plaintext fallback is refused rather than accepted.
- Conversation history is encrypted at rest under a dedicated random key stored beside the database (`chat-history.key`); plaintext rows are migrated forward and a plaintext read is refused. If the key cannot be recovered, history stays sealed and says so rather than failing obscurely.
- Outbound messages queue locally and retry once the friend is reachable again.

This is a **static** DH, not a ratchet. It gives confidentiality and integrity against anyone observing or relaying the session — including a compromised rendezvous or relay hop — but **no forward secrecy** if an identity key is compromised later. IP addresses, capabilities, message size and timing remain observable. The in-app UI states the same caveat rather than implying more.

### Friend features

- **v3 Friend Codes** — Share the code from the Friends page and add theirs. Ember finds them through the rendezvous server and sends a friend request.
- **Mutual Friend Requests** — The recipient sees an incoming request on the Friends page and can accept or reject it. Chat, browse, offers and priority uploads activate only once both sides have accepted **and** a secure session is up.
- **Friend Status** — Online, Away, Busy or Offline on friend cards, in the chat dock and in a friend's settings, plus a banner when your own identity is registered and discoverable (and a warning when registration failed, so you know friends may not find you). Ember can show you as Away after 5 to 60 idle minutes (Windows only); both ends need 1.7.5 to see each other's status.
- **Names and labels** — A friend's card follows the name they chose; a label you give them is shown with their own name beside it, and only you see it.
- **End-to-End Encrypted Chat** — A slide-out conversation sidebar, which can pop out into its own window, with an **Encrypted** badge, durable history, and messages that queue while a friend is offline.
- **Send Files in Chat** — Attach a file, up to 2 GB, and it goes directly to that friend over QUIC (or an encrypted stream on the sender's TCP upload port), checked piece by piece against the offered hash. Received files land in an unshared **Chat Files** folder, small ones can download automatically, and programs, scripts and disguised files carry a warning. Between two 1.7.5 machines an offer waits up to a day for an answer; with an older Ember at either end it lapses after five minutes. Not sent through relays.
- **Remote File Browsing** — Browse a mutual friend's shared library while they are online and start downloads straight from the results.
- **Friends-Only Shares** — Mark Library files as friends-only so they stay out of public search and only mutual friends can request them.
- **Friend File Offers** — Push a specific shared file to a mutual friend; it arrives as an actionable notification they can accept or decline.
- **Friend Transfers Without HighID** — When you cannot connect to a mutual friend for a download, Ember asks them over the secure friend session to connect to you, or coordinates a hole punch. A file asked for this way goes directly, never through a relay.
- **Priority Upload Slots** — Friends you have listed get queue priority on authenticated sessions (one-sided). Private friends-only content still requires mutual friendship. Ordinary eMule file connections do not.
- **Friend Block List** — Block a Friend ID to reject future requests, chat, browse and offers from that identity. Blocking removes any existing mutual friendship, and unblocking does not restore it.
- **Optional Peer Relaying** — **Relay for friends** (Settings) lets your friends pass a download through you when they and the other person cannot reach each other directly. It is what makes transfers work behind strict NATs. It spends your upload bandwidth, and only people on your friends list can use it, so it can be turned off.

## Channels — group rooms

Channels are group chat rooms carried over the [Ember Network](#ember-network) itself. No server hosts a room: messages travel encrypted between the members over the same overlay that carries search and source lookup, and members never publish their IP address to the room. That does not hide it from someone determined: a member who works out your Friend ID from the roster may be able to find your address on the Ember Network (see [Discovery](#discovery)).

Friends are one-to-one with people you know. Channels are for a group — a room you can hand an invite to, hand off to someone else, or leave running after you have gone.

Channels left beta in 1.7.6. Their formats have been frozen since 1.7.5 ([docs/channels-format.md](docs/channels-format.md#what-freezes-at-the-end-of-the-beta)), so rooms keep working across updates; read [What to expect](#what-to-expect) before relying on a room.

### Getting in

You need a **Channel username** first: two to twelve letters or numbers, claimed across Ember so two people in a room are never the same name. It is separate from your friend nickname, and Create and Join stay disabled until you have one.

From there, create a room (names are up to 32 characters, claimed once, first come first served), paste an `ember-channel:` invite, or browse **Discover** for public rooms other people have published.

### Public and private

The choice made at creation cannot be changed afterwards.

- **Public** — listed in Discover so anyone can find and join. Anyone who finds it can also *read* it: the key that unlocks the conversation is derived from the address in its public listing. A public room is a public conversation.
- **Private** — never listed, and joining needs an invite link that carries the key. Use this if the conversation should stay with the people you invite.

A private room's owner can rotate its key, cutting off anyone holding an older invite — the remedy when a link has travelled further than intended.

### Running a room

Whoever creates a room owns it. Owner tools open in a room settings window from the gear in the room header.

- **Rename** — a new name, up to 32 characters.
- **Topic and welcome** — a line at the top of the room, and a greeting new members see.
- **Language** — a flag beside the room's name in the room list, the header and Discover.
- **Pins** — up to 3 messages pinned to the top of the room.
- **Announcements only** — only the owner and moderators post; members can still read and react. Each member's own app enforces it.
- **Moderators** — up to 6 members who can ban and unban for you. They cannot ban the owner and cannot delete the room.
- **Bans** — up to 12 at a time.
- **Owner-only invites** — stops a member re-sharing the room without thinking. Every member holds the key either way, so this guards against carelessness rather than against someone determined.
- **Slow mode** — how long members wait between messages, from 5 seconds to 5 minutes. Off unless the owner turns it on; owner and moderators are exempt; everyone in the room can see it is on.
- **Key rotation** — private rooms only, for when an invite has leaked.
- **Succession** — transfer ownership to a member, or nominate a successor who can claim the room after the owner has been silent for a chosen window. Better than sharing the room key.
- **Delete** — permanent. The room name is retired and cannot be claimed again.

One device can own up to 10 rooms at once; deleting one gives the slot back. Joining rooms is not limited. New room names are also rate-limited per connection, so creating many in a burst is refused.

Every member can set a room's notifications to All messages, Mentions only or Off, and **ignore** a member in one room or everywhere. Both are local to the device and are listed under Settings > Channels (Quieter rooms, Ignored members), where they can be undone. Members can also show the language they speak as a flag beside their name (Settings > Channels).

### Private messages

Two members of a room can write to each other privately without becoming friends, from **Message privately** in a member's menu. The message travels through a room they share but is encrypted to the recipient, so members passing it on can see that a private message went by, not to whom or what it says. Settings > Channels decides who may write to you: **Ask first** (the default) holds a first message as a request with Accept, Decline and Ignore everywhere; **Allow from anyone** opens the conversation at once; **Off** declines everything. A message shows Delivered once the recipient's Ember confirms it, after a deliberate 10 to 90 seconds; nothing is stored for a member who is away, and after 20 minutes it shows Not delivered with Try again. Both ends need 1.7.5; a 1.7.4 member passes them on but cannot show them.

### Sending files

A member can send one other member a file, up to **2 GB**, and only after they accept the offer. Unanswered offers lapse after five minutes and up to 4 transfers run at once. Files go directly between the two members, not to the room, sealed to that member rather than to the room. Between two 1.7.0+ members the file moves over a direct QUIC stream, or an encrypted stream on the sender's TCP upload port; otherwise — a 1.6.x member, or two firewalled members who can only meet through a relay — it falls back to the much slower block protocol, limited to 100 MB for a 1.6.x member. Received files land in an unshared **Channel Files** folder.

### What to expect

- **No forward secrecy.** Everyone in a room shares one key; someone who captures traffic today and later obtains that key can read it. Rotating a private room's key protects future messages, not past ones.
- **Moderation is local.** A ban stops honest clients from displaying or serving that member. It is not a network-level eviction, and a modified client can ignore it.
- **Public listings can be spammed.** Discover shows what people published, and nobody vets it.
- **A room holds up to 256 members**, and a message up to 3,728 bytes (3,592 for a reply), so every line still fits through a relay hop.
- **History is what your device kept.** Rooms are not archived centrally. On joining, nearby members share recent messages; older conversation you were not present for is gone. In-room search covers only local history.

## Feeds

A feed is a list of files someone keeps up to date under their Ember identity. Follow one and Ember shows what the publisher adds and removes, and can download it for you. Feeds run on the [Ember Network](#ember-network), with the rendezvous server used only to reach a firewalled publisher; the formats are in [docs/channels-format.md](docs/channels-format.md#feed-heads-record-type-0x04) and the code in [`ember/feed.rs`](src-tauri/src/network/ember/feed.rs) and [`commands/feeds.rs`](src-tauri/src/commands/feeds.rs).

### How a feed works

- **Head** — a DHT record (type `0x04`) the publisher signs with its identity key, naming the current list by size, eD2K hash and BLAKE3. Storers keep it 30 days; the publisher republishes hourly while it runs, and pushes each publish to friends with a session. Older builds keep a head for 24 hours without passing it on, so feeds are found more reliably as more of the network updates.
- **List** — an ordinary format-v2 `.emulecollection` of up to 2,000 files (2 MiB at most), each with an optional note. It is fetched like any download and used only if it matches the head, so nobody but the publisher can change what a feed holds. The publisher, and followers who share the feed's files, serve it as a hidden share: answered by hash, never in the Library, a browse, KAD or a server, and announced with an Ember source record. Any other follower answers for it as for a file it does not have.
- **Links** — `ember-feed:` plus the publisher key and the feed's salt in base32, or the same after `https://www.emberp2p.org/feed/`. One identity can publish up to 8 feeds.
- **Discover** — a publisher may also list a feed (record type `0x05`) under one of sixteen index shard keys, which the Discover tab walks. Anyone can list a feed and nothing vets it; hiding a feed or a publisher is local.

### Following and downloading

Followers look a feed up every 30 minutes (every 3 minutes for a day while it has never been found) and mark files New and Removed. Files downloaded from a feed land in `<download folder>/Feeds/<feed>`, beside `Downloads`, and stay private: the partial is not advertised or served and the finished file goes in no index, `known.met`, KAD or server list. A walk of a shared folder never enters `Feeds`. The Library's **Feed Files** button opens that folder, beside Chat Files and Channel Files.

**Share files from this feed** (per feed, off by default, from 1.8.0) lifts that for one feed, so its followers relieve the publisher: its downloads advertise and serve their partials and finished files as any download does, its folder is shared, and its list gets a source record, so other followers can fetch it while the publisher is offline. Turned off, no more records go out, and those other nodes hold lapse within six hours. Ember adds the folder to the shared list and records it in `feed_share_folders`, so only the switch or Unfollow takes it back, or, when a shared folder of the user's already holds it, that share's walk enters `Feeds` for this folder alone ([`sharing/feed_shares.rs`](src-tauri/src/sharing/feed_shares.rs)). Files the user shares some other way stay shared when it goes off.

A feed download is streamed from the publisher first, friend or not, on the same stream a chat file crosses (type `0x09`, [`ember/attach_stream.rs`](src-tauri/src/network/ember/attach_stream.rs)). Ember finds the publisher's own signed source record for the file, or a friend's last address, and dials QUIC pinned to the publisher's identity, then the publisher's TCP port as a Noise secure stream if QUIC has not answered in 3 seconds. The request names the file by an id derived from the publisher key, the feed salt and the eD2K hash, which only the link and list give; each 256 KiB chunk is checked against the publisher's chunk list as it lands, and the finished file against the list's eD2K, AICH and BLAKE3. The stream runs inside the download's worker as a source beside peers and mirrors ([`multi_source/feed_worker.rs`](src-tauri/src/network/ed2k/multi_source/feed_worker.rs)). The publisher serves it as a priority upload outside the eD2K queue, up to 8 at once, for files up to 8 GiB. If the publisher is not there, refuses, the stream fails, or nothing arrives for 45 seconds, every network is asked at once. Feed downloads are shown and controlled on the Feeds page rather than Transfers, while sharing its speed limits and slots; their progress, speed and completion update on the page as the bytes arrive.

A firewalled publisher with no buddy is still reachable: a follower that finds no source for the list after 3 minutes, or nobody sending a file after 90 seconds, reaches the publisher by hole punch or over the rendezvous relay, and the feed page says when the publisher cannot be reached.

**Followers and downloads.** My feeds shows how many followers a published feed has and, on each file, how many followers downloaded it. Followers are counted every 30 minutes as the distinct identities other than yours with a signed source record standing for the feed's current list or one of the two before it, one DHT lookup per list, so the count is followers online in the last few hours who share the feed's files (or run a build that announced every list followed), those who never downloaded anything included. The others are not seen, so the count is a least number and always shown with a "+". A download counts once a follower's feed stream has run to the end of the file and the follower has acknowledged it, once per follower per file; a follower who got the whole file from other sources is not seen. Identities cost nothing to make, so either count can be inflated; only the publisher sees them, and nothing is ranked by them. Counts are kept per feed and deleted with it.

**Automatic downloads** are per feed and off until turned on, and take only files added from then. Each feed caps the largest file and the total per rolling 24 hours (1 GiB and 4 GiB by default, 0 for no limit), starts at most 1,000 files in that time and has at most 100 unfinished (500 across all feeds), never takes programs, scripts or other risky types, and starts nothing that would leave under 64 MiB free on the drive.

### What to expect

- **Feeds are public.** Anyone with a feed's link can see its files and who publishes it, and a listed feed is visible to everyone in Discover.
- **Following is quiet, not secret.** Nodes answering a lookup and whoever serves the list see your address. When a publisher has to be reached through the rendezvous server, the server can see which publisher you are after and, for a feed listed in Discover, could work out which feed. Nothing announces that you follow a feed, or answers someone checking, unless you share its files; then anyone who can name its list, which for a listed feed is anyone, can look up your Ember identity and address as one of its sources.
- **A list needs someone to serve it.** While the publisher is offline, a new follower or a new version waits for them, for a follower who shares the feed's files, or for a friend who publishes it.
- **A feed belongs to an identity.** Keep a backup (Settings > Backup & import): an identity lost is its feeds lost.

## Network Compatibility

Ember is a first-class citizen of the eMule network:

- **KAD (Kademlia DHT)** — Fully implements the KAD v8/v9 protocol for decentralized peer and file discovery, including firewall checks, buddy relay for firewalled peers, keyword publishing, and note publishing.
- **eD2K servers & peer exchange** — Connects to traditional eD2K servers for centralized search and source finding, and takes part in server-mediated peer/source exchange once connected. Supports server-list updates, UDP global search, and server-side IP filtering.
- **Credits & SecIdent** — Implements the eMule credit system with RSA-based Secure Identification to prevent credit theft. Upload priority is determined by the standard credit ratio formula.
- **Protocol obfuscation** — RC4-based TCP and UDP obfuscation (header encryption) to help with ISP throttling, matching eMule's implementation.
- **AICH** — Advanced Intelligent Corruption Handling for part-level hash verification and recovery.

Ember's own additions — the [Ember Network](#ember-network) overlay and the [EPX](#epx--ember-peer-exchange) source-exchange extension — only involve other Ember clients. Other eMule programs ignore them, and neither affects the compatibility above. They are not hidden, though: Ember marks the records it publishes on KAD, and a node that others can reach is listed with its address under one public KAD key, so anyone who looks can tell that your address runs Ember.

eMule users and eD2K servers see your nickname followed by `[https://emberp2p.org]`, the way eMule's own default name carries its site. It is on by default and can be turned off beside the nickname under Settings > General; friends and other Ember users always see the name alone.

## Features

### Networking

- **Ember Network** — Ember's own encrypted, server-less overlay for peer discovery, keyword search, publishing, and source lookup. On by default, joins automatically, runs alongside KAD and eD2K (see [above](#ember-network)).
- **KAD Network & eD2K Servers** — The decentralized KAD DHT bootstraps on launch and needs no setup; traditional eD2K servers stay opt-in. A community `server.met` can be downloaded from emule-security.org, and fresh KAD `nodes.dat` bootstrap contacts can be fetched from **Bootstrap** on the KAD Network page (From URL → Use the default list) when KAD will not connect.
- **Auto-Connect Server** — Optionally reconnect your last eD2K server on launch; with no server history, it falls back to eMule Sunrise.
- **EPX Source Exchange** — two Ember users who want the same file pass each other its sources, for faster downloads (see above).
- **Connection Doctor** — Settings > Network checks the local ports, Windows Firewall, UPnP, the router's address (to spot carrier-grade NAT), Kad, the eD2K server ID, NAT type, the Ember Network and the clock, has the rendezvous server test your ports from outside, and gives one plain verdict with at most three fixes. It can retry UPnP or add the firewall rules itself, and the status bar links to it while you have a Low ID or are firewalled on Kad. When traffic leaves through a VPN it points to the VPN's own port forwarding instead of the router's UPnP, and the firewall rules it adds open every port for Ember's own executable, so a port change needs no new rules.
- **NAT Traversal** — UPnP automatic port mapping, firewall detection, KAD buddy relay for LowID peers, and relaying through a friend for LowID↔LowID paths.
- **STUN Port Keep-Alive** — Periodic STUN plus a TCP hold from the listen port keeps NAT mappings alive and advertises the discovered public ports for HighID. Aimed at CGNAT and full-cone NAT without UPnP; auto-suspends on symmetric or unstable remapping.
- **Protocol Obfuscation** — RC4-based TCP and UDP header encryption to help with ISP throttling.
- **Deep Links** — Opens `ed2k://` URIs and `.emulecollection` files from the OS, including while Ember is already running. Incoming links require confirm/review before opening, and pending links can be reviewed later.

### Transfers

- **Multi-Source Downloads** — Download from multiple peers simultaneously with part-level hash verification, automatic source rotation, and queue management.
- **Transfer Monitoring** — Real-time progress bars, per-source detail drawers, upload tracking, health indicators, peer country flags, and archive recovery.
- **Bulk Transfer Actions** — Pause, resume, stop or cancel many downloads at once via checkbox selection or the Pause/Resume/Stop/Cancel All commands; finished and failed rows can be selected and removed from the list together, keeping the files. **Completed First** in the More menu, or Show completed downloads first under Settings > Transfers, lists finished rows above running ones.
- **Separate folders for finished and unfinished files** — As in eMule, and on different drives if you like: Settings → Transfers → Finished files and Unfinished files. Both are inside the download folder until you choose otherwise. Downloads already running stay where they started, a finish waits for a drive that is not connected, and Ember asks before sharing a folder you choose.
- **Download Categories** — Audio, Video, Image, Archive, Document, Program, or up to 32 of your own, set from a download's Category menu, or from Download to Category on a search result as it starts, and filtered with the chips above the list. Each can finish in its own folder inside the one for finished files, and a finished download given another category moves there. One window manages them all, opened from Transfers, from the Library's Move to category menu, or from Settings → Transfers.
- **Known Peers** — Known eD2K Peers and Known Ember Peers list everyone you have traded upload credit with, connected or not, for 150 days after the last contact. Each tab lists its 5,000 most recently seen peers and its label counts them all.
- **Web Mirrors** — HTTP/HTTPS mirrors named in an eD2K link are used alongside peers, and **Add Web Mirror…** on an unfinished download adds up to five more. Ember runs 50 downloads at once, or any number up to 500.
- **Upload Speed Sense (USS)** — Optionally adjusts upload speed from network latency to prevent congestion. Requires an upload speed limit to be set.
- **Bandwidth Schedule** — A weekday timetable of upload/download caps (Settings → Bandwidth): full speed overnight, throttled during work hours, whatever the week needs. Windows may cross midnight, the first rule whose times match is the one that applies, and the manual limits apply whenever none does. Off by default; when a window is open, Settings names the rule in force and until when.
- **Keep Awake During Transfers** — Defers OS sleep while a transfer is actually moving, so an overnight download is not cut off by the idle timer. The screen still turns off, stalled transfers do not count, and sleep resumes the moment the work stops. On Linux it goes through the desktop portal (GNOME, KDE, Cinnamon and others), or logind where there is none, and a sleep you choose from the menu still happens.
- **AICH** — Part-level hash verification and recovery for corrupted chunks.

### Search & library

- **Advanced Search** — Multi-tab keyword search across All networks, KAD only, Server only and Ember only methods, with type, size, source, and extension filters.
- **Spam Detection** — Built-in detection with Relaxed, Balanced (the default) and Aggressive profiles, each setting how high a score must be to count as spam, and automatic result hiding.
- **Copy eD2K Links** — Copy the link for one result, every checked result, or the whole result list, from the context menu, the selection toolbar, or Ctrl+C.
- **Library Management** — Virtual-scrolling tables that handle thousands of files, with sorting, filtering, bulk priority edits, comments, ratings, eMule collection support (Open eMule Collection / Create eMule Collection), a scan for missing files, and copy-all-links for the current view. **Chat Files**, **Channel Files** and **Feed Files** at the top open the unshared folders that files from friends, rooms and feeds are saved to.
- **[Ember-P2P] Name Tag** — Rename selected files to start with `[Ember-P2P]`, with Undo. Settings > Library can also tag completed downloads and new media, archive, disc image and document files in shared folders, never programs, hidden files, files in hidden or git folders, or files with same-name companions (subtitles, cue sheets, split archives, disc folders).
- **Library Settings** — Settings > Library holds Allow browsing my shares (off by default), Send video uploads without transfer compression, and the [Ember-P2P] name-tag switches; **Add to feed** on Library rows adds files to one of your feeds.
- **In-App Media Player** — Play supported audio and video from the Library detail drawer; Open Externally is still available.

### Social

- **Friends** — Ember-exclusive friend system with v3 Friend Codes, Noise-secured sessions, Online/Away/Busy status, end-to-end encrypted chat with file sending, remote browsing, friends-only shares, file offers, priority uploads, a block list, and transfers that can work without HighID (see [above](#friends--ember-exclusive-social-features)).
- **Channels** — Group rooms carried over the Ember Network itself: public rooms anyone can find, private rooms that need an invite, moderation with bans, moderators, owner-only invites and slow mode, private messages between members, and member-to-member file sending. Nobody publishes their IP address to the room, though another member may still be able to find it (see [above](#channels--group-rooms)).
- **Feeds** — Follow the files someone publishes under their Ember identity, by link or from Discover, with private downloads fetched from the publisher first and optional automatic downloads; or publish your own (see [above](#feeds)).
- **Credits & SecIdent** — RSA-based Secure Identification prevents credit theft; upload priority follows the standard credit ratio formula.

### Security

- **Security Page** — A dedicated page for IP filter management: download the default list, import a file, fetch from an HTTPS URL, enable or disable filtering, maintain custom ranges, and review per-range hit counts.
- **IP Filtering** — Loads `ipfilter.dat` / `ipfilter.zip` with update support. Incoming connection filtering is off by default, because VPN ranges commonly appear in ipfilter hosting blocks and would silently block legitimate peers; outbound filtering stays active regardless.
- **Anti-Leech Filter** — Rejects incoming connections from known leech client patterns, via a customizable regex list.
- **Signed Anti-Rollback Updates** — Ember checks for updates on launch and hourly while it runs, through the system proxy when one is set, and installs cryptographically signed builds in-app, gated by security epochs so an install only advances when the signed epoch allows. Manual checks live under Settings → About.
- **Safer File Opens** — Deep links require confirm/review, Library drag-and-drop folders ask for a system folder-picker confirmation, and media and upload paths pin approved handles to avoid path-swap races.
- **Hardening** — Private IP blocking, path traversal protection, and strict Content Security Policy headers in the Tauri webview.

### User experience

- **First-Time Setup Wizard** — Guided configuration on first launch: nickname, download folder, ports, speed limits, and theme, plus a summary of the networks Ember joins on its own.
- **Backup & Restore** — Save your profile to a single passphrase-encrypted `.emberbackup` file and restore it on another machine or after a reinstall (Settings → Backup & import). Covers identity and SecIdent keys, credits, settings, shared-folder list, known files, friends, chat history, transfers, server/Kad contacts, IP filter, banned users, anti-leech patterns and learned spam data; excludes the shared files themselves and part-finished downloads. Identity keys are DPAPI-unwrapped into the encrypted archive and re-wrapped for the restoring Windows account, so a restore keeps your user hash, credits and friendships. Restores are staged and applied during the next launch, with the replaced files preserved in a `pre-restore-<timestamp>` folder.
- **Notifications** — Desktop notifications (Settings > Notifications, on by default) for a finished or failed download, a friend coming online, a friend's message or file offer, a friend request, someone viewing your shared files, and room messages (that last one off by default). Each switches off on its own, and by default they only appear while Ember is not the focused window. A separate **Pop-ups in Ember** group hides Ember's own timed confirmation pop-ups by area (Transfers, Search, Library, Friends, Channels, Feeds, Networks); warnings, errors, sticky notices and Undo always show, except that Undo for cancelled and removed downloads has a switch of its own.
- **Close to Tray** — Choose what the title-bar X does: ask each time, minimize to tray, or exit. The tray icon stays available either way, and its tooltip carries the current up/down rates. On a Linux desktop with nothing to show the icon (stock GNOME without the AppIndicator extension), closing to the tray minimizes the window instead of hiding it. A separate **Minimize to the tray** switch (Settings > General, off by default) hides the window in the tray when it is minimized rather than leaving it on the taskbar.
- **Keyboard Shortcuts** — `?` opens a shortcut cheat sheet, Alt+1–9 then Alt+0 jump to the first ten sidebar pages, and Ctrl+, opens Settings.
- **Statistics** — Session and all-time transfer totals, a graph of the transfer rates over five minutes or an hour, average and peak speeds, how long Ember has been running, the protocol overhead by kind, and a peer reputation snapshot.
- **Internationalization** — UI strings via Paraglide (`en`, `es`, `fr`, `pt-BR`, `de`, `zh-CN`, `it`, `ru`, `zh-TW`, `pl`), with a Settings language picker whose **System** option follows the OS locale; see [docs/i18n.md](docs/i18n.md).
- **GeoIP** — Country identification for connected peers from the bundled DB-IP Country Lite database ([IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0).

## Getting Started

### For users

Ember ships for **Windows 10 and Windows 11**, and for **x86-64 Linux** as a `.deb` and an AppImage. No external runtimes are required — no Java, no .NET, no separate browser engine download.

For a server, a NAS or Docker there is **emberd**, Ember without a window, for x86-64 and ARM64 Linux: you use it from a web browser. See [its page](https://www.emberp2p.org/emberd.html).

1. Download the latest release from the [Releases page](https://github.com/untaimed18/Ember-P2P/releases).
2. Run the installer (`.exe` on Windows). On Linux, install the `.deb` with your package manager, or mark the AppImage executable and run it. Both update themselves in place from inside Ember, using the format you installed. The `.deb` needs glibc 2.35 or newer (Ubuntu 22.04, Debian 12 and later), the AppImage glibc 2.39 or newer (Ubuntu 24.04, Debian 13, Fedora 40 and later); the AppImage also needs FUSE 2 to start at all — `libfuse2t64` on Ubuntu 24.04 and Debian 13 — so on those prefer the `.deb`.
3. On first launch, the **Setup Wizard** walks you through essential settings — nickname, download folder, ports, speed limits, and theme.
4. **KAD connects on its own** every launch, so there is nothing to press. eD2K servers are separate: connect from the eD2K Servers page, or turn on **Auto-connect to server** in Settings > Network so Ember rejoins your last one on launch. A community `server.met` list can be downloaded from emule-security.org on first run.
5. The [Ember Network](#ember-network) needs no connect step either — it is on by default and joins on its own, finding its first peers *through* KAD.
6. Add folders to your library, search with the All networks / KAD only / Server only / Ember only methods, open `ed2k://` links, and start downloading. Ember handles multi-source transfers, queueing and source discovery on its own.
7. Optionally open the Friends page, share your Friend Code and add theirs. Once mutual and online you get end-to-end encrypted chat, remote browsing and priority upload slots — see [Friends](#friends--ember-exclusive-social-features).
8. Optionally open the Channels page, pick a Channel username, then create a room or paste an invite. Discover lists public rooms other people have published — see [Channels](#channels--group-rooms).
9. Optionally open the Feeds page and paste an `ember-feed:` link, or follow a feed from Discover, to get the files someone publishes as they add them — see [Feeds](#feeds).

### Port forwarding

Ember uses two port numbers for peer communication:

| Port | Protocol | Purpose |
|------|----------|---------|
| 4662 | TCP | Peer-to-peer file transfers |
| 4672 | UDP | KAD DHT and Ember Network communication (both share this socket) |
| 4662 | UDP | QUIC for relays that dial your TCP port number over UDP (UPnP maps it) |

These are configurable in **Settings > Network**. For best performance (HighID), forward 4662 TCP and 4672 UDP on your router (and 4662 UDP if you forward by hand), enable **UPnP** so Ember maps them automatically, or leave **STUN port keep-alive** on.

STUN keep-alive (on by default) periodically refreshes your NAT mappings with STUN, holds a TCP connection from the listen port, and advertises the discovered public ports so peers connect to the right place. It is aimed at CGNAT and full-cone NAT where UPnP is unavailable, and auto-suspends on Open/Symmetric NAT or unstable remapping, falling back to your configured ports. Symmetric NAT or a VPN that remaps ports unstably still generally needs a VPN with a fixed forwarded port.

### High ID vs Low ID

An ID is derived from your IP address and assigned by the eD2K server when Ember connects. It reflects whether other peers can reach you:

- **High ID** — your TCP port is reachable from the internet. This is the state you want.
- **Low ID** — your port is blocked or unreachable, typically by a firewall, router or NAT. Any ID below **16,777,216** is a Low ID.

A Low ID routes control messages through the server instead of peer to peer, which adds overhead, and two Low ID clients cannot connect to each other at all, so you see fewer sources. On busy servers, messages can also be dropped, costing you queue progress. The ID affects control traffic only — file data always moves client to client — and past the High ID threshold a larger numeric value confers no advantage.

If you are stuck on a Low ID, start with the connection doctor under Settings > Network, which runs these checks for you. Otherwise: confirm 4662/TCP and 4672/UDP are forwarded, check your OS firewall allows Ember on both protocols, enable UPnP, and leave STUN keep-alive on. eD2K Low ID and KAD Firewalled are separate verdicts — the first is TCP reachability as judged by the server, the second is KAD's own assessment of your UDP reachability, so you can legitimately be High ID and Firewalled at once.

### For developers

#### Prerequisites

- [Rust](https://rustup.rs/) (1.94+, matching `rust-version` in [`src-tauri/Cargo.toml`](src-tauri/Cargo.toml))
- [Node.js](https://nodejs.org/) (22.12+ or 24+, matching `engines` in [`package.json`](package.json); CI builds on 24)
- **Windows**: Visual Studio Build Tools with C++ workload
- **Linux**: WebKitGTK 4.1 and GTK 3 development packages. On Debian/Ubuntu:

```bash
sudo apt-get install -y libwebkit2gtk-4.1-dev libgtk-3-dev \
  libayatana-appindicator3-dev librsvg2-dev pkg-config file \
  xdg-utils desktop-file-utils
```

A Linux build from this tree produces the same `.deb` and AppImage the release publishes, which builds the `.deb` on Ubuntu 22.04 and the AppImage on Ubuntu 24.04. Neither carries glibc, so each runs on the distro it was built on or newer and nothing older, and a local build does the same for the distro it is built on. The AppImage needs FUSE 2 (`libfuse2t64` on Ubuntu 24.04 and Debian 13, `libfuse2` on older releases); if it fails to start, run it with `APPIMAGE_EXTRACT_AND_RUN=1`. A large shared library can exceed the kernel's inotify watch limit, which turns off live tracking for that folder until it is raised (`sudo sysctl fs.inotify.max_user_watches=524288`). Ctrl++ / Ctrl+- zoom the UI if the compositor's display scale is not applied.

#### Development

```bash
# Install dependencies
npm install

# Run in development mode
npm run tauri dev

# Type-check the frontend
npm run check

# Run the release policy, locale, and error code tests
npm test

# Build for production
npm run tauri build
```

The production build writes platform packages under `src-tauri/target/release/bundle/`: NSIS/MSI on Windows, `.deb` and AppImage on Linux.

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Frontend | Svelte 5 + TypeScript + Vite |
| App Shell | Tauri v2 |
| Backend | Rust (2021 edition) |
| Database | SQLite via rusqlite |
| Networking | Tokio async runtime |
| Ember Overlay Transport | Noise IK / XX over UDP (ChaCha20-Poly1305 + BLAKE2s) |
| Ember DHT | Kademlia, 128-bit BLAKE3 node IDs, Ed25519-signed frames |
| Friend Discovery | Rendezvous server (Axum on Fly.io) |
| Friend Sessions | Noise IK + Ed25519 proof of possession |
| Friend Chat Crypto | X25519 ECDH → HKDF → XChaCha20-Poly1305 (E2E) |
| GeoIP | DB-IP Country Lite (in MaxMind's MMDB format) |
| AppImage emoji | Noto Color Emoji, bitmap (CBDT) build, SIL Open Font License 1.1 |

## License

GPLv3 — see [LICENSE](LICENSE) for details.
