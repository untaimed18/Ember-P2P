# Future plan

Everything still open for Ember, gathered from every earlier plan. Each item
says what it is, why it matters, when to pick it up when it waits on evidence,
and where its full design is. When an item ships, take it out of this file and
put it in the release notes; when one is decided against, move it to
[Considered and dropped](#considered-and-dropped) with the reason.

The earlier plans are kept in [`archived-plans/`](archived-plans/) as history:
the `post-1.7.x.md` plans, the feed-reachability and update-mirror plans, and
the release checklists. They hold the full designs this file points to, and
what was decided along the way. The overlay's design record (decisions,
known limits, closed work) stays in [`ember-dht.md`](ember-dht.md), and the
Channels formats in [`channels-format.md`](channels-format.md).

## 1. What reports on 1.8.0 will show

1.8.0 shipped on November 22, 2026. Its signed `latest.json` is as planned:
the Windows installer and MSI; the AppImage under
`linux-x86_64-appimage-glibc` alone, with a `min_glibc` of 2.39 and no plain
`linux-x86_64-appimage`; and the `.deb`, still built on Ubuntu 22.04, under
`linux-x86_64-deb`. What only users' machines can show, as reports come in:

- **The Channels cut-over.** Each owned private channel is rotated once
  (`take_channel_cut_over_rotations`) and again where members were still on
  1.7.x (`take_channel_relink_rotation`). A member on 1.7.4 or earlier cannot
  read a private channel once its owner has updated, as the release notes
  say. The detail is in `channels-format.md`, "The cut-over in 1.8.0".
- **The AppImage on Linux.** A 1.7.8 AppImage taking the update on Ubuntu
  24.04, one on 22.04 saying it needs glibc 2.39, and an emoji drawn in the
  window on Fedora, which WSL could not run here. `linux-test-build.yml`
  builds the same AppImage on demand.
- **The features tested only in code** (see "Two-machine runs before 1.8.0"
  under Considered and dropped): channel mail, disappearing private
  messages, the secure slot grant, searching all of a friend's files, and
  sharing a feed's files with the publisher offline.

## 2. Privacy

- **Membership traffic and feed lookups through a one-hop relay.** Private-room
  presence and key-epoch STOREs and lookups are signed under the member's
  long-term DHT identity and ride a Noise session keyed by its long-term
  static key, from its own address, so storers learn who is in private rooms
  (not which room, nor anything said in it), and feed lookups say who follows
  what. A throwaway key alone hides nothing: the Noise key and the address tie
  it back. The version worth building sends these through a one-hop relay, a
  reachable Ember peer (not the rendezvous server, whose one address would
  trip every storer's per-address limits), under a throwaway identity and
  Noise key, so the storer sees the relay's address and a key it has never
  seen. Designed in [membership-relay.md](membership-relay.md): leases on a
  port of the relay's own, the lookups still driven by the member, one
  throwaway identity per room or feed per lease of up to an hour, at most 4
  leases a relay and 8 identities a lease to stay inside older storers'
  limits, and direct sending, counted, where no relay is there. Its numbers
  want a relay's counters from a test run first. The same lease would reach
  friends behind a symmetric NAT, which friend meets skip.

## 3. Friends

Friends has been marked BETA since 1.7.2. Both requests from testing then,
offers that wait for the friend and an Away status, shipped in 1.7.5. What is
left before the badge comes off follows the path Channels took
(`archived-plans/post-1.7.2.md`, "Channels: before the BETA badge comes off"):
settle the formats, write them down and test on real machines; ship one
release with the formats frozen and the badge still on; and remove it in the
next if that one needs no format change. The badge is in `Sidebar.svelte`, the
Friends page's header and the website's features card.

**Before the badge comes off:**

- **A chat message with an id of its own.** `OP_EMBER_CHAT_MSG` carries the
  text and nothing else, so what was added since rides in frames of its own:
  the disappearing timer (`EMBER_EXT_CHAT_EXPIRE`) and read receipts
  (`EMBER_EXT_CHAT_READ`) name a message by its body hash, and only a
  message also left in the mailbox gets an id, sent ahead of it
  (`EMBER_EXT_CHAT_ID`). Two identical messages cannot be told apart, and an
  edit, a reply or a reaction has nothing stable to name.
  Define a structured message as an `OP_EMBER_EXT` sub-type (an id, flags,
  and optional fields a reader skips when it does not know them), send it
  beside the old message during a transition so older builds still read the
  conversation, and keep the first that arrives under an id. This is what
  Channels' second chat message version was for. *Tests:* both forms under
  one id store one message; an older reader still shows it; unknown fields
  are skipped.
- **Decide forward secrecy before the formats freeze.** Chat bodies are
  sealed under a key from a static X25519 exchange between the two identity
  keys (`network/ember/crypto.rs`), and mailbox messages wait up to a week on
  the Rendezvous server under it. A ratchet need not hold up the badge, but
  the decision belongs in the spec below, with the way to one later: a new
  `CHAT_ENVELOPE_VERSION`, announced through `EMBER_EXT_FEATURES`.
- **A short format spec,** `docs/friends-format.md`, as `channels-format.md`
  is for Channels: the Ember opcodes `0xF0` to `0xFD`; every `OP_EMBER_EXT`
  sub-type (`0x01` to `0x17`), its body and what an older build does with it;
  the chat envelope version and key contexts; Friend Codes (`ember2:`,
  `ember3:`); the presence capabilities and the chat mailbox;
  `ATTACH_VERSION` and the browse formats (`EBR1`, `EBR2`); and what is
  frozen. `OP_EMBER_EXT` took the last free opcode, so every addition from
  here is a sub-type, and a retired one is never reused.
- **Test across real machines.** A Friends section for the release
  checklist, run on three or more machines, at least one not reachable from
  outside: add by Friend Code and by request, then accept, decline, withdraw
  and block; chat with the friend online, offline (the mailbox) and coming
  back; disappearing messages on both ends; files that wait a day and outlast
  a restart; browsing and *Search all files*; a friends-only file through the
  secure slot grant; status and Away; and a backup restored on another
  machine. The check of friend meets on real restricted NATs below goes with
  it.

**Gaps to close with it:**

- **Tell a friend when you remove them.** Removing someone deletes the chat
  here and warns "you may stay on their list"; their side goes on queueing
  and mailboxing messages for someone who will never take them. A removal
  sub-type on the session, or left in the mailbox while they are offline,
  would let them mark the friendship one-sided and stop sending. Decide what
  they are shown.
- **Warn when one identity is online on two devices.** Nothing notices it,
  and with emberd a desktop backup restored on a server, beside a desktop
  still running, is an easy mistake: friends' sessions and messages then
  split between the two. Registration is signed by the identity key, so the
  Rendezvous server could notice one key registering from two addresses and
  say so in its answer, for Ember to warn on both. Using one identity on
  several devices on purpose, which issue #174 asks for in another form, is
  not a beta item.
- **Replies, reactions and edits** in friend chat, as channel messages have
  them. Each needs the message id above.

**Known limits, not blockers:**

- Behind a symmetric NAT, Ember asks no friend to meet
  (`ask_friends_to_meet`); the one-hop relay lease under
  [Privacy](#2-privacy) would reach friends from there.
- There is no fingerprint to compare. The Friend Code is already handed over
  outside Ember, which is the check that matters; a short code both sides can
  read aloud would only add to it.

**Also open:**

- **Check friend meets on real restricted NATs.** 1.7.6 resends the first
  handshake message and carries the Noise key in the meet. Tests replay the
  failure, but no meet has run between two real restricted NATs. Compare
  `ember_dht_friend_meets` with `ember_dht_friend_meets_converted` in
  Diagnostics; conversions should be close to meets for friends not behind a
  symmetric NAT.

## 4. The Ember network

Detail for every item here is in `ember-dht.md`: "Outstanding work" items 1,
5 and 7, "Future improvements", and the 2026-08-18 audit notes.

**Do next:**

- **Validate firewalled publishing live.** The buddy `PROXY_STORE` chain has
  changed in three places none of which has been seen on a live network: an
  endorsement before the buddy proxies, no compatibility trailer, and the
  buddy's own replica attributed to the sender. Walk the chain by its counters,
  from `BUDDY_ENDORSE_REQ` to `ember_dht_callback_connects`, and check that a
  publisher with no endorsement publishes nothing for that file and lights
  `ember_dht_waiting_buddy` until one lands. Also still unexercised: a cold
  join from an empty contact file with no KAD, and republishing across a full
  record TTL on a large library.
- **Find out why rendezvous adverts do not become contacts.** On the 1.7.6
  run, 11 of 20 listed peers matched no contact. They are probably stale
  adverts or changed addresses, but if they are reachable nodes failing to
  join, that is a real loss. From 1.8.0 each listed peer gets a debug line
  saying why it is or is not dialable, then its ping and its answer
  (`Ember rendezvous advert` under `RUST_LOG=debug`); one run with those read
  settles it.

**Waiting on a number:**

- **Per-peer lookup timeouts from measured round trips,** instead of the fixed
  5 and 12 seconds. 1.8.0 lets source and presence lookups stop once the
  closest nodes have answered, and gives up on a silent first contact after 6
  seconds rather than 12; the 1.7.6 run averaged 20 seconds a lookup against
  9.7 on 1.7.3. *When:* the overall lookup average on 1.8.0 still stays well
  above "Keyword search avg. time".
- **Hole punching through an introducer** (BitTorrent's BEP 55 on the DHT), so
  a node that says it is firewalled can be a routing contact. *When:*
  `ember_dht_contacts_reach_firewalled` reaches tens of percent of verified
  contacts, once most run 1.7.7 or later. Gate it on a capability tag, take
  the requester's address from the UDP source, keep punched paths alive, and
  leave symmetric NATs out.
- **Offer records before sending them (`STORE_OFFER`).** *When:* nodes
  routinely run as selective storers (the republish backlog shows a number
  rather than "Paused (small network)"), or "Stores acked" grows faster than
  the overlay. Gate it on a capability, and never leave an older storer owing
  a reply.
- **Shard the rendezvous key space.** *When:* `ember_dht_rendezvous_key_load`
  reaches 90. The derivation is already versioned for it.
- **Richer keyword indexing** (stemming, more than space-split tokens).
  *When:* the recall counters show `kad_only` pulling ahead of `both`. Ember
  already indexes four-letter extensions KAD strips, so tuning toward KAD's
  tokenizer can lose recall.
- **Node identities that cost something** (proof of work on node ids, and
  lookups over disjoint paths, as S/Kademlia does). Node ids are free, so one
  host can mint as many as it likes; most caps are keyed on address and /24,
  but the store's per-publisher caps are not. It is a version bump and a flag
  day. *When:* before the overlay is worth attacking, or sooner if
  `ember_dht_store_addr_ceiling` climbs together with `ember_dht_rate_limited`.
  Binding keyword keys to the signed name was built and backed out (it is in
  `git stash`), because it would make the stemming item above a wire break.

**Larger work:**

- **Ember-native transfers.** Library downloads find sources over Ember and
  move bytes over eD2K. Ember Transfer moves files between room members over
  the room session, in 1008-byte blocks. Moving it onto QUIC would lift the
  throughput ceiling, and downloading from several Ember peers at once is what
  a swarm among a link-only feed's followers needs: found under a key derived
  from the feed, so nobody without its link can find it, and served over
  Ember's streams rather than eD2K, beyond what 1.8.0's "Share files from this
  feed" does over the public networks. Reach is the other limit: an arbitrary
  room member holding a file may not be dialable.
- **Retire the legacy QUIC listener.** It stays on the TCP port number for
  relays that dial a KAD-only source there. It can go once those sources have
  a relay target of their own.

## 5. Updates and releases

- **A second place to fetch updates from,** for users who cannot reach
  GitHub's download hosts and have no proxy (mainland China). The updater
  already uses the system proxy, and since 1.7.7 every release can be
  downloaded over eD2K by hand, but the updater itself still cannot update
  those users. The plan: a mirror host chosen by a real download test from
  China (Alibaba Cloud OSS Hong Kong or Cloudflare R2 behind a domain), a
  second manifest signed in `sign-publish` with the same key, a `mirror.yml`
  workflow that uploads on publish with credentials of its own, and an updater
  that tries the mirror only when GitHub is unreachable, sharing the one
  downgrade floor. Detail: `archived-plans/update-mirror-plan.md`.
- **Build the `.deb` on a newer distribution.** From 1.8.0 the AppImage is
  built on Ubuntu 24.04 and published under `linux-x86_64-appimage-glibc`
  alone, with its `min_glibc`. The `.deb` stays on 22.04 (glibc 2.35): a
  `.deb` before 1.8.0 asks for `linux-x86_64-deb` and checks no glibc, so a
  build from a newer distro would install on an older one and then not
  start. 1.8.0's `.deb` prefers `linux-x86_64-deb-glibc` when its system
  meets that entry's `min_glibc`, and says so when it cannot
  (`choose_glibc_target`). Once enough `.deb` installs are on 1.8.0 or later,
  a release can build the `.deb` on 24.04 and publish it there, with
  `add-linux-platforms.mjs` and the release policy following. Whether a 22.04
  build keeps the plain entry beside it, for `.deb` installs before 1.8.0 and
  systems older than 24.04, is the choice then; the two files would need
  different names, since both are `Ember_<version>_amd64.deb` today. It has
  to happen before GitHub retires its Ubuntu 22.04 runners, and until then
  the release policy holds `build-linux-deb` to `ubuntu-22.04`.
- **Flatpak and Snap packages.** Both bring their own runtime (Flatpak a
  GNOME runtime with WebKitGTK, Snap `core24` with its `gnome` extension), so
  one build would run on any distribution with Flatpak or snapd whatever its
  glibc or FreeType, and neither the glibc floors above nor the AppImage's
  emoji workaround would apply. The costs: updates come from Flathub or the
  Snap Store rather than Ember's signed manifest, so the updater has to stand
  aside for them (a build without a bundle marker already finds no entry and
  reports no update); Flathub builds from source on its own infrastructure,
  so what its users run is not the release's signed artifact; and the
  sandbox needs permissions for the download and shared folders, which Ember
  lets the user put anywhere, and for the tray and the `ed2k:` link handler.
  Pick it up when users ask for one, or if the `.deb` cannot leave 22.04 in
  time.
- **`emberd`,** the headless build for servers, NAS boxes and Docker, ships
  with 1.8.0: tarballs and `.deb`s for x86-64 and ARM64 and a Docker image,
  with `emberd ctl`, uploads from the browser and browser notifications. 1.8.1
  adds *Save to this computer* for feeds' files, attachments and files
  received in rooms, collections, eMule import from a typed folder, and
  release sharing. Left, as listed under *Still to do* in
  [headless.md](headless.md): a security review by a person who did not write
  it. Then the desktop can offer the same web interface behind a switch, as
  *Decisions* there describes. Its server-side host types also give tests of
  the network loop an event sink without Tauri's `test` feature (see *Split
  `NetworkState` per stack* below).

## 6. Code health

- **Split `NetworkState` per stack.** One struct on one task is the model that
  produced the original starvation bug, and it is still the most pressing
  architectural risk in the codebase. Each stack would get its own task with
  an explicit message boundary. It is a redesign rather than code motion, so it
  needs integration testing against live peers. `network/command.rs` is
  separable and `NetworkDeps` gives the entry point a real signature. Today only
  `start_network` builds a `NetworkState`, from live sockets and managers; a
  state tests can build comes with the split, and with it a test of private
  messages through two network loops for their routing (the wire, storage and
  pacing are covered: `a_private_message_goes_end_to_end_between_two_members`,
  `dm_pacing_invariants_hold`). The receiver's events need an `AppHandle`,
  which Tauri's `test` feature provides.
- **Overnight runs of Ember itself.** The fuzz loops and the
  `*_invariants_hold` property tests (the Ember routing table and record
  store, the KAD routing table, the batch publisher, private-message pacing)
  run 200 times longer each night from a new seed (`soak.yml`,
  `src-tauri/src/fuzz.rs`). Still missing: a build left running against the
  live network.
- **Find out why most known peers show verification as Needed.** SecureIdent is
  per session, which explains part of it. Run 30 to 60 minutes with
  `RUST_LOG=info,ember_lib::network::ed2k::transfer=debug` and compare each
  peer's `SecIdent:` state with its Known Clients row; if queued or
  download-side peers never get a challenge, send one when their session
  starts. Detail: `archived-plans/post-1.7.1.md` item 5.

## 7. Translations

- **A native speaker's read of the 1.8.0 Russian and Polish plurals.** The
  source-exchange tooltip and the cancel-and-remove confirmation now carry a
  form for 2 to 4 and show the count in their singular, which serves 21, 31
  and so on; `channels_reactors_others_*` needed nothing, as `ещё {count}`
  takes no noun.
- **A native speaker's read of the 1.8.0 rewrites in every language.** The
  wording audit rewrote about 370 strings and renamed rooms to channels in
  about 240, in all nine translations, by machine and checked by script only
  (placeholders, completeness, no word for "room" left). Most at risk: the
  grammatical gender every "channel" sentence changed in es, it, pt-BR, ru
  and pl (the `Transferred` badge follows a name whose gender changed);
  Chinese, which calls the Library
  文件库, 资源库 and 媒体库 in different places, and zh-TW's 共享 against 分享
  for "share"; de `Kürzlich` and pl `Ugruntowany` for the KAD contact types
  *Recent* and *Established*; and es and ru, whose word for a channel ban is
  the one for blocking a friend. Since then, new in every language by
  machine: the deleted-elsewhere banner as a whole sentence, the eMule
  import's refused Incoming folder, the file pickers' titles and filter
  names, the Linux wording of the delete texts (`*_trash`), the eD2K
  server log (`server_log_*`, the reasons as `server_log_reason_*`), and
  emberd's eMule import notes and named Save button
  (`emule_import_*_outside_server`, `emule_import_read_folder`,
  `server_save_named`).

## 8. Left from the 1.8.0 checks

Found by the reviews of every area before 1.8.0 shipped, and left for after
it: each is low in severity, needs unusual conditions, or needs more change
than a release candidate should take. What was fixed then is in commit
`929f0c57` and the wording pass in `2fccc83d`.

**Wording the 1.8.0 audit left:**

- Spellings still split across the English: "this computer" and "this
  device", "your library" and "your Library", "checked" and "ticked",
  British and American spellings, and "Failed to…" beside "Could not…".

## Considered and dropped

Taken off the plan, with why, so they are not added back without a new reason.

- **Letting members back into a channel the server lists as deleted.** A
  channel on the rendezvous server's deleted list walks its members out and
  refuses re-entry and new invites (`refuse_deleted_channel`,
  `enter_stored_channel`) until a complete list no longer names it, though
  only a verified delete proof removes its history. A buggy or compromised
  server could lock members out of a private channel that way. Kept after
  1.8.0, as chosen there: a deleted channel cannot come back.
- **Watching the clipboard for ed2k links on emberd.** The clipboard is the
  server's, not the user's, and a page may read the browser's only on a click.
  The switch stays hidden in emberd's Settings.
- **Taking the Ember network's off state out of the Rust side too.** 1.8.1
  took it out of the pages, which no longer hide, disable or explain anything
  for an Ember network that is off. The Rust side still checks
  `ember_native_enabled`, which is forced on at load and on every save, in
  about eighty places across the network loop, publishing and channel
  membership, and still has the `channels_ember_disabled` error. Removing
  them would mean around 150 edits in the busiest code for no change anyone
  would see, and they are where an off switch would act if one ever came back.

- **Accepting only a member's known public address for a room transfer**
  (`post-1.7.0.md` item 4). Ember holds no STUN reading for other members and
  few past sessions with them, so it would refuse members whose address
  changed, and the connection already has to prove the member's key. Private
  and special-use ranges are already refused.
- **A shorter re-fetch window after an attachment is delivered**
  (`post-1.7.0.md` item 8). It would only take away the retry a failed save
  needs; the 24-hour grant already bounds it.
- **Re-checking friendship on attachment replies and cancels**
  (`post-1.7.0.md` item 9). For symmetry only: both already arrive on
  authenticated friend sessions and are matched against the attachment's
  friend.
- **A marker that lets relayed catch-up replies move the frontier**
  (`post-1.7.5.md`, "Already scheduled for 1.8.0"). A reply that reaches the
  asker through another member's relay still moves no catch-up frontier, so
  that range is asked for again: it costs bandwidth, never a line. Marking
  such replies needs a field the relay envelope has no room for, and the
  frozen formats send a new envelope version beside v1 until every build in
  the room reads it, which would double relayed catch-up traffic for that
  long. A signed note from the neighbor saying how far it served could carry
  the frontier past lines lost on the way, which is worse than asking twice.
- **Web mirrors in feed lists** (`post-1.7.5.md` item 6, step 3). It would let
  a publisher name a server it runs and learn who downloads and when, which it
  cannot learn today without being a source. Followers who opt in to share a
  feed's files (from 1.8.0) relieve the publisher without that.
- **Stronger observed-IP and STUN interplay, and tuning announce against bucket
  refresh** (`ember-dht.md`, "Future improvements"). Neither had a problem or a
  design behind it. Reopen with soak data that shows one.
- **Migration guidance for turning the DHT on beside KAD and eD2K**
  (`ember-dht.md`, "Product / UX"). The overlay is always on, with no switch.
- **Room mail for a stranger's first message.** A first message from someone
  with no conversation is a request the user answers; left in a mailbox, it
  would let anyone in a shared room fill one's box on the server while one is
  away. A first contact waiting for both to be online is the right gate, and
  the alternative needs a field the frozen presence record does not have.
- **Checking block-protocol room transfers chunk by chunk**
  (`post-1.7.0.md` item 2). The block protocol is the fallback for members
  who can only meet through a relay, and the finished file is still checked
  against the offer, so nothing bad is kept. What a bad sender can waste is
  bandwidth, up to the size of a file the user chose to accept from it: not
  worth a new frame on both ends.
- **Tuning Discover's spam folding as a plan item.** There is nothing to
  build; `LIKELY_SPAM_SCORE` and `DUPLICATE_NAME_FLOOD` are revisited when a
  report of a folded good room, or of spam getting through, comes in.
- **Carrying a feed to another device of the same identity.** A backup holds
  `ember.db`, a user's own feeds and their items included (`feeds_own`,
  `feeds_own_items`), so an identity restored from one brings its feeds.
  Keeping two running devices' feeds in step would be a sync feature Ember
  has nowhere else.
- **Sharing any folder without its subfolders from the folder picker.** Ember
  shares a folder with what is under it by design, and the share browser
  already unshares a subfolder, files added to it later included; only a
  subfolder made later is shared. The eMule import makes flat shares itself
  for users who expect eMule's way.
- **Two-machine runs before 1.8.0**: the cut-over from 1.7.8 and beside 1.7.4
  (its checklist: `git log --all -- docs/release-checklist-1.8.0.md`), room
  mail to a member gone offline, disappearing private messages, a friend's
  slot for a friends-only file over the secure dial
  (`secure_push_grant_target`), searching all of a friend's files (`EBR2`),
  and sharing a feed's files with the publisher offline. Not to be made: each
  has automated tests of its formats and paths, end to end where they exist
  (`a_private_message_goes_end_to_end_between_two_members` takes room mail
  too), and what only real machines would show is left to reports after the
  release. The cut-over has the most at stake: as the release notes say, a
  member on 1.7.4 or earlier cannot read a private room once its owner runs
  1.8.0.
- **A test of private messages through two network loops, on its own.** It
  needs a `NetworkState` that tests can build, which is the split's work, so
  it is part of that item (section 6).
- **Already done, found while gathering this plan:** digest corroboration
  across colluding storers (`post-1.7.0.md`; responders are counted per /24 and
  a contested digest is not pinned), and keeping withheld lists in a store of
  their own (`post-1.7.0.md`; 1.7.2 made the list name folders instead, see
  `post-1.7.1.md` item 2).
- **Already done, found since:** unsharing a folder inside a listed folder
  entry (`withhold_under` gives it an empty list of its own, so files added
  later stay unshared).
