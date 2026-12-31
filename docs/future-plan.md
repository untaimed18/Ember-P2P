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
  limits, and direct sending, counted, where no relay is there. The same
  lease would reach friends behind a symmetric NAT, which friend meets skip.

## 3. Friends

Friends was marked BETA from 1.7.2 and leaves it in 1.8.2, on the path
Channels took (`archived-plans/post-1.7.2.md`, "Channels: before the BETA
badge comes off"). 1.8.2 did the code and the writing: a message id on every
chat message (`EMBER_EXT_CHAT_META`), replies, edits and reactions, read
receipts by id, a removal notice (`EMBER_EXT_FRIEND_REMOVED`), the Rendezvous
server's warning when one identity runs on two devices (deployed November 28,
2026, Fly release v35; clients work against either), the forward secrecy
decision, and the formats frozen in [friends-format.md](friends-format.md).
Nothing is left before or after the badge.

**Known limits:**

- Behind a symmetric NAT, Ember asks no friend to meet
  (`ask_friends_to_meet`); the one-hop relay lease under
  [Privacy](#2-privacy) would reach friends from there.
- There is no fingerprint to compare. The Friend Code is already handed over
  outside Ember, which is the check that matters; a short code both sides can
  read aloud would only add to it.
- Mailbox messages have no forward secrecy (see
  [friends-format.md](friends-format.md), "Forward secrecy, decided"), and
  edits and reactions to a friend who is offline wait for their next session
  rather than go through the mailbox.
- Using one identity on several devices on purpose, which issue #174 asks
  for in another form; 1.8.2 warns when it happens by accident.

## 4. Feeds

Feeds was marked BETA from 1.7.5 and leaves it in 1.8.2, with Friends. Its
formats were already specified with Channels'
([channels-format.md](channels-format.md), "Feed heads" to "Reaching a
publisher"). 1.8.2 did what was left of the code and the writing: room for
later fields in both heads, which readers skip, so a field can be added
without the version change that would cut older followers off; followers
told when a feed or a Discover listing needs a newer Ember, instead of the
feed going quiet; Discover keeping a listing's "cannot share" flag across
restarts; Unfollow and delete files; and the formats frozen with 1.8.2 at
the end of that file. Left:

- **No head field may be written** while followers on 1.8.1 or earlier
  matter: they refuse any byte past the description.

**Known limits:**

- Feed lookups say who follows what to the storers asked (see
  [Privacy](#2-privacy)).
- The link is the key: taking a follower's access away means a new feed
  with a new link.
- Follower counts count the other nodes holding a source record for the
  current list, so a follower offline or not sharing is not counted.
- Followers see the newest list's new files first; a publisher reordering
  older files does not move them on followers' pages.
- One identity's feeds on two running devices do not overwrite each other
  (a republish leaves a newer head in place) but are not kept in step either
  (Considered and dropped).

## 5. The Ember network

Detail for every item here is in `ember-dht.md`: "Outstanding work" items 1,
5 and 7, "Future improvements", and the 2026-08-18 audit notes.

**Waiting on a number:**

- **Hole punching through an introducer** (BitTorrent's BEP 55 on the DHT), so
  a node that says it is firewalled can be a routing contact. *When:*
  `ember_dht_contacts_reach_firewalled` reaches tens of percent of verified
  contacts, once most run 1.9.5 or later; no earlier build ever says so, and the
  count reads zero without them. It is an upper bound, as a node whose testers
  never answered counts too, so first check on a few such nodes that strangers
  really cannot reach them. Gate it on a capability tag, take
  the requester's address from the UDP source, keep punched paths alive, and
  leave symmetric NATs out.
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
  day. Holding every slot nearest one key takes addresses in seven /24s, and
  that does not rise as the overlay grows, so past a hundred nodes the first
  condition here is no longer a distant one.
  *When:* before the overlay is worth attacking, or sooner if
  `ember_dht_store_addr_ceiling` climbs together with `ember_dht_rate_limited`.
  Binding keyword keys to the signed name was built and backed out (it is in
  `git stash`), because it would make the stemming item above a wire break.

**Publishing a large library.** The release after 1.8.2 paces each storer
to the STORE budget it advertises, stops sending records storers have refused
as full, keeps a library's most-requested files on when it outgrows the
network, and adds `ember_sim.rs`, an in-process overlay of real engines and
STORE gates that publishing changes are checked against. What it cannot
raise is the index itself: about nodes × 48 MiB ÷ copies per record. The rest
of that work, in order. Each item ships only if `ember_sim` shows it better
without search getting worse, older builds see no change, it falls back on
its own when live numbers turn bad, and the "Ember publish cycle" heartbeat
line shows whether it is working.

*Live, December 5, 2026* (one node, 266 files, about 36 nodes, 4.6 hours on
this build): none of its 31 peers advertised a budget yet, so it paced at 96.
Its oldest publish waiting on a lookup never passed 1 second. 4,688 of 86,884
batches (5.4%) went unanswered, and peers churn: 530 contacts evicted as silent
in the session. About 1,190 records a minute left it, nearly all storer
replication of other publishers' records, while its own library needed about
5 files a minute. Its store held 86,168 records under 23,196 keys, and it
refused 27,258 records from others under "timestamp", as already lapsed or
dated ahead. A record replicated with minutes to live can lapse on the way and
be refused there, so storers now replicate only records with at least 30
minutes left (how much of the 27,258 that was is for the next run to show),
and `/ember` shows store space used against its limit.

*Live, December 6, 2026* (same node on 1.8.3, about 33 nodes): 77 minutes after
a restart its store held 88,404 records under 23,522 keys, 45.9 of 48 MB
(96%), and was still gaining about 700 a minute, so the overlay's index is at
the store limit. Past it, a store drops the keys farthest from its own id
first, so every key stays on its closest nodes with fewer copies ("Avg
replication" read 15). Refusals for a publisher over its eighth of the store
began as it passed 38 MB. Timestamp refusals ran at about 27 a minute against
1.8.2's 99. The restart had kept only 20,000 of the 47,978 records the store
held, the old save limit, so peers spent the next hour sending the rest back.
The save limit is now whatever a full store can hold, and the restore's
signature checks run on every core. Replication had not started inside the
session (it waits two hours), so `STORE_OFFER` still has no live reading.

*Live, December 6, 2026, a later run* (3 hours 16 minutes after a restart,
about half the peers on 1.8.3): replication began two hours in. Peers that
answer offers were offered 52,076 records and asked for 4,451 (8.5%); the rest
of the peers were sent about 50,000 whole, so replication sent about half what
it would have, as `ember_sim` predicted for a half-updated overlay. Two things
to settle before building on it. The share of store batches going unanswered
doubled once replication ran, from 5.3% to 11.1% (1.8.2 replicating: 5.4%;
1.8.3 the evening before: 7.3%), and the counter could not say which batches.
The publish heartbeat now splits it into our own records, replicated records
sent whole, replicated records sent on request, and offer frames. And the
replication backlog climbed from 11,400 to 20,700 in an hour: the store had
refilled within 90 minutes of the restart, so its records came due together
two hours later, against about 75 replicated a minute, the same rate as 1.8.2.
The long 1.8.2 run, with due times spread out, held it between 100 and 600.
Since an offer costs 24 bytes and most are not wanted, replication to peers
that answer offers could run faster, once the split shows offers are not what
goes unanswered.

*Live, December 6, 2026, the development build* (lookup skip, whole-store
restart save and the split counter): the lookup skip held from three minutes
after startup to the end, and refusals of our records as not closest stayed
under 1%. A restart saved 79,495 records and restored 79,448 in about three
seconds of an unoptimised build. Of the batches that went unanswered, records
a storer asked for after an offer were 1 of 447, offers 15 of 278 (5.4%), our
own records 118 of 2,107 (5.6%) and records sent whole to older builds 157 of
2,339 (6.7%): offers are not the problem. The backlog was, and not for the
reason above. A copy re-sent whole to a storer already holding it replaces
that copy and stamps it as replicated, so in 1.8.2 each round of replication
by one holder reset the clocks of the other nineteen and few records ever came
due. An offer the storer declined reset nothing, so on 1.8.3 every holder
replicated every record every interval, at about 75 a minute against stores
of 80,000. A declined offer of a copy we hold now stamps it the same way. That
makes faster replication unnecessary for now: the backlog should fall back to
1.8.2's hundreds as storers update, which the "Republish backlog" row shows.

*Live, December 15, 2026* (a friend's node, not the 266-file node of
the runs above, sharing 6 files, all published; the Ember page after a run of a
few days, about 39 nodes, 31 answering): no "waiting on a number" item has
reached its mark. Rendezvous key load peaked at 3% (mark: 90). No answering
contact reported being firewalled (mark: tens of percent; no build could say so
then). The address ceiling
refused nothing and 27 frames were rate-limited. The lookup-timeout and
keyword-indexing items cannot be judged from it: no keyword search ran, so
"Keyword search avg. time" read "—", and no search compared both DHTs. (The
lookup timeouts were built for 1.8.7 anyway, as they cannot make a lookup slower;
see `ember-dht.md` item 7c.) Search lookups averaged 10.9 seconds (1.7.6: 20;
1.7.3: 9.7), answered by 19 nodes.
The store was 94% full (45.1 of 48 MB, 82,475 records under 14,224 keys) and
refused 211,738 records as not closest, 118,001 as lapsed or dated ahead and
21,994 over a publisher's share, against 120 of ours refused as not closest.
Stores failed 243,276 of 2,664,558 (9.1%), so storing our library on 10 nodes
stays off. The republish backlog read 2,484: well down from 1.8.3's 20,700 but
not yet 1.8.2's hundreds. 3,305 contacts were evicted as silent, and 1,331 of
9,696 liveness pings were answered. For the next reading: run a few keyword
searches so the two timing rows can be compared, and keep the log, whose
publish heartbeat has the unanswered split and "replication offered" that the
page does not show.

*Live, December 26, 2026* (one node over a week): verified contacts went from 40
to 68, an overlay of a little over a hundred nodes, which is more than one
routing table holds. Store failures rose from 8.8% to 15.2% (own files and copies
passed on for others together; since 1.9.5 the page shows them separately), and a
publish waited up to 540 seconds on its target lookup. 1.9.2 fixes what the audit of that found,
without a wire change (`ember-dht.md`, "Growing past one table"). For the next
reading: whether failures fall back and waits stay in seconds once most nodes run
it.

- **Offer records before sending them (`STORE_OFFER`)** — built for storer
  replication after 1.8.2 (`ember-dht.md`, item 7b). In `ember_sim` it cut the
  records replication sends after churn from 169,920 to about 2,300 and
  repaired the overlay exactly as fully, and with half the nodes on older
  builds it still halved them. What is left: offer our own library's republishes the same way
  once replication shows the gain live ("replication offered" on the
  heartbeat), and a way to tell a storer holding a newer copy from one
  lacking it, so an old copy is not pushed and refused.
- **Store our own library records on 10 nodes instead of 20,** for about
  twice the capacity on a small overlay. Replication and channel records keep
  20. In `sim_report`, 10 copies held as well as 20 when storers left at
  random, which is how natural churn falls since node ids are random: every
  file found up to 70% gone. When they left from one part of the keyspace —
  the worst case, close to an attack — 10 copies lost 29% of files with 30%
  gone, where 20 lost none. *When:* the live unanswered share stays well under
  today's 5.4%, and with a guard that returns to 20 copies on its own when
  storers drop out. Not while stores fail as often as on December 26 (15.2%):
  read it again once most nodes run 1.9.2, and check the change in
  `ember_sim_growth` at 200 nodes and more as well as in `ember_sim`.
- **A cookie for refused IK dials.** A host that can forge addresses and send
  about a hundred packets a second can use up a node's handshake budget for one
  /24, and keep newcomers there from dialling that node; sessions that exist and
  dials the other way are untouched. If it is ever seen: answer the refused dial
  with the XX cookie packet, let the dialler send the same message 1 again in a
  new packet type with the cookie in front, at most twice, and admit it from the
  proven budget. Never a fall-back to XX, which anyone could force with a forged
  cookie. *When:* users report nodes they can never reach while others can.
- **Source records without an address,** a separate release. Each file's
  record names only the publisher's identity and lasts a day, beside one
  short-lived address record per publisher: about a twelfth of today's source
  refresh traffic, and an address change rewrites one record instead of the
  whole library. It costs a lookup per download and is a record type older
  nodes cannot read. Send it only to peers whose advertised version range
  says they can read it, and keep publishing today's records beside it until
  most of the overlay has updated. *When:* after the items above have
  settled.
- **Fewer keyword records per file,** for example one record per publisher
  per word covering several files: two-thirds of a keyword record today is
  signature, header and storage bookkeeping. It must still fit one datagram,
  and it changes search results and the per-publisher caps, so it is a wire
  change, rolled out like the item above.

`ember_sim` models full storers (a shrunk key limit), storers leaving from one
part of the keyspace, storer replication with newcomers joining, and offers.
It does not model lookups or network delay; `ember_sim_growth` (1.9.2) does, on
overlays of up to 500 nodes that outgrow one routing table, without STORE budgets
or replication. After 1.8.4 `ember_sim` can also run storer
replication on the live two-hour interval, on its simulated clock, which is
what 1.8.3's replication bug needed: until then every record was due on every
pass, so one holder's replication could never be seen standing in for the
others'. With a node's budget well under what comes due, as on a live store, a
library on 30 nodes over two and a half hours had its records taken up 580
times when copies were sent whole (1.8.2), 3,000 times when offers did not
stamp (1.8.3, every holder), and 550 to 620 times when they do (1.8.4, also
with half the nodes on older builds), the overlay held in full each time.

**Larger work:**

- **Ember-native transfers.** Library downloads find sources over Ember and
  move bytes over eD2K. Files between room members already cross a stream of
  their own, with 1008-byte blocks over the room session as the fallback.
  Downloading from several Ember peers at once is what
  a swarm among a link-only feed's followers needs: found under a key derived
  from the feed, so nobody without its link can find it, and served over
  Ember's streams rather than eD2K, beyond what 1.8.0's "Share files from this
  feed" does over the public networks. Reach is the other limit: an arbitrary
  room member holding a file may not be dialable.
- **Retire the legacy QUIC listener.** It stays on the TCP port number for
  relays that dial a KAD-only source there. It can go once those sources have
  a relay target of their own.

## 6. Updates and releases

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
  different names, since both are `Ember_<version>_amd64.deb` today. GitHub
  retires its Ubuntu 22.04 runners on April 17, 2027, so from 1.8.5 the `.deb`,
  emberd and the Linux CI build in an `ubuntu:22.04` container on newer
  runners, and the release policy holds `build-linux-deb` to that image: the
  move can wait for the installs rather than for GitHub.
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
- **The licences of the libraries Ember is built from,** in one file with every
  download. From 1.9.5 emberd's packages carry Ember's own licence and the
  credit for the country data; the Rust crates and npm packages compiled in
  have licences whose texts are to go with them too. Generated at build time
  from the two lock files, so it cannot fall behind them, and shown from the
  About section as well.
- **`emberd`,** the headless build for servers, NAS boxes and Docker, ships
  with 1.8.0: tarballs and `.deb`s for x86-64 and ARM64 and a Docker image,
  with `emberd ctl`, uploads from the browser and browser notifications. 1.8.1
  adds *Save to this device* for feeds' files, attachments and files
  received in rooms, collections, eMule import from a typed folder, and
  release sharing. 1.8.5 takes the fixes from a review of our own: restores
  kept inside the folders the config allows, logins throttled across
  addresses, Docker and reverse-proxy setups that say what is wrong. Left, as
  listed under *Still to do* in [headless.md](headless.md): a security review
  by a person who did not write it. Then the desktop can offer the same web interface behind a switch, as
  *Decisions* there describes. Its server-side host types also give tests of
  the network loop an event sink without Tauri's `test` feature (see *Split
  `NetworkState` per stack* below).

## 7. Code health

- **Split `NetworkState` per stack.** One struct on one task is the model that
  produced the original starvation bug, and it is still the most pressing
  architectural risk in the codebase. Each stack would get its own task with
  an explicit message boundary. It is a redesign rather than code motion, so it
  needs integration tests of the loops it makes. `network/command.rs` is
  separable and `NetworkDeps` gives the entry point a real signature. Today only
  `start_network` builds a `NetworkState`, from live sockets and managers; a
  state tests can build comes with the split, and with it a test of private
  messages through two network loops for their routing (the wire, storage and
  pacing are covered: `a_private_message_goes_end_to_end_between_two_members`,
  `dm_pacing_invariants_hold`). The receiver's events need an `AppHandle`,
  which Tauri's `test` feature provides.
- **Small findings of the audit before 1.9.5,** left because each is rare or
  its fix riskier than the fault:
  - Undoing an IP range that was added in 1.9.2 does not bring back what it had
    swallowed: the older file does not say.
  - *Search again* puts together its whole waiting list anew each time.
  - After a change of address, as when a VPN drops, peers are dialled again at
    once rather than after a minute.
  - A log line can still hold the end of a path: only its beginning is hidden.
  - A crash loses the count of the uploads made just before it.
  - Approvals of separate download folders are lost to whoever goes back to
    1.9.2 and returns.
  - A new member of a channel who restarts before any neighbour has answered
    starts from nothing again.
  - Against an old rendezvous server, only five friends are connected again at a
    time.
  - Docker calls emberd healthy when a mounted folder cannot hold the sockets it
    needs.
  - After a release, the checks on `main` stay red until the version is raised
    (`verifyVersionAdvanced`), and the release build takes whichever NSIS the
    runner has on its `PATH`.

## 8. Translations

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
  `server_save_named`). For 1.8.5, Spanish was read in full against the
  English, by machine, which fixed about 330 strings; also new by machine:
  the interface size setting (`settings_interface_size_*`), the
  silent-update offer and wizard switch
  (`silent_update_offer_*`, `wizard_silent_update_*`), and the buddies
  relaying row (`ember_stat_source_buddies`).

## 9. Requested on GitHub, not yet scheduled

Reviewed on December 12, 2026, with replies on each issue. 1.8.6 takes three
requests: "First seen" dates in search results (#133), web sources on Library
files in copied links (#165), and the backup passphrase rules shown as you
type (#172). These wait:

- **IPv6** (#143). Ember is IPv4-only throughout: eD2K, KAD, the Ember DHT,
  ban lists, credits and the IP filter. Two parts, in this order. First,
  IPv6 between Ember clients, announced through the Ember DHT and used for
  Ember-to-Ember transfers, which needs no other client to agree. Then IPv6
  through eD2K servers: the issue now names servers (eNode-go, ed2k-rust) and a
  client (eMule Qt) that exchange IPv6 addresses the same way, so read their
  format before choosing one. *When:* as its own release; it is dual-stack work
  across every network.
- **macOS** (#158), Apple Silicon first. Tauri builds for it; the work is the
  platform code (tray, `ed2k:` link handler, firewall and UPnP checks in the
  Connection check, file reveal and trash), code signing and notarisation, and
  the updater's manifest entries. *When:* as its own release, with a tester on
  real hardware.
- **Searching what the network has forgotten** (#160). eD2K servers drop a
  file's keywords about a day after its last source leaves, and KAD entries
  live about as long without republishing. 1.8.6's "first seen" record already
  keeps every file hash Ember meets in search results; keeping their names
  too, and searching that store beside the networks, is the rest. *When:* after
  1.8.6, once the first-seen store's size in real use is known.
- **The ed3k protocol** (#176), a draft from eMule Qt's developers: QUIC,
  BLAKE3 file ids, Ed25519 identities and Protocol Buffers, beside eD2K. The
  Ember network already has the first three, so agreeing on shared formats
  could let the two clients talk. A conversation first (eMule Qt discussion
  #91 and the specification), not a commitment to implement it.

## 10. Requested in Channels, planned for 1.10.0

Asked for in Ember's own channel on December 23 and 24, 2026. The list of
extensions that are never shared, asked for with them, is in 1.9.5
(`sharing::never_shared`).

- **Separate folders for finished and unfinished downloads on `emberd`.** The
  desktop app has them from 1.9.5 (`completed_folder`, `temp_folder`,
  `storage::part_folders`). `emberd` still keeps both inside its download
  folder: it needs two keys beside `download` in `[folders]`, approved at every
  start as that one is, the share of finished files following the new folder
  without a question nobody is there to answer, and a Docker example with a
  volume for each.
- **Sharing only what Ember downloads in a folder it shares with other
  programs.** A folder chosen for finished files is shared whole or not at
  all, as the user answers. Adding each finished
  download to the folder's list instead would share those alone. To settle: a
  file saved later under a finished download's name must not be offered.

## Considered and dropped

Taken off the plan, with why, so they are not added back without a new reason.

- **GitHub requests declined on December 12, 2026** (replies on each issue):
  - *A minimum upload limit users cannot change* (#147). eMule's ratio rule
    already limits downloads when upload is set very low
    (`bandwidth::ratio`), and a locked setting would override users with
    good reason for low upload, such as metered or shared lines.
  - *Adding words like "ed2k", "emule" or "p2p" to file names* (#152).
    Keyword stuffing: it worsens everyone's results and other clients' spam
    filters push such files down. The prefix itself is the `[Ember-P2P]`
    tag.
  - *Notifications through ntfy or email* (#171). It would pass channel
    messages through a third party's server; desktop notifications with
    per-channel levels exist. If it comes back: opt-in, the user's own ntfy
    server, and no message content.
  - *One contributor identity across several devices* (#174). Any client
    could claim others' user hashes for its group to raise its queue
    priority, and no other client would understand it.
  - *The idea list in #146*: AI search, a Lab section, importing releases
    from GitHub and GitLab, and an index linking translated versions of a
    file. Outside what Ember is for, or a lot of upkeep. Its file-name tag
    exists; a combined network dashboard and a browser extension can come
    back as issues of their own.
  - *A weekly development bulletin* (#145). More than can be kept up; the
    release notes and commit history cover it.
  - *Badges and team admission in the app* (#138). A links page could live on
    the website instead.
  - *Online peer peak-hour statistics* (#173). Ember sees only its own peers,
    so the chart would mostly show the user's own sessions.
  - *Easier backup passphrase levels, and a second check during restore
    through the DHT or offline* (#172). A backup holds the private keys, and
    anyone with the file can try passphrases offline without the DHT, so the
    check adds complexity without protection. 1.8.6 shows the rules as you
    type instead.
  - *Passing web sources between Ember users automatically, and asking about
    them in the download dialog* (#165). A web source shows the server the
    user's address, so it stays the user's choice. 1.8.6 lets a user attach
    them to Library files for the links they copy.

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
- **Challenging queued and download-side peers when their session starts**
  (`archived-plans/post-1.7.1.md` item 5, "why most known peers show
  verification as Needed"). A 12-minute run of 1.8.1 on November 28, 2026
  with SecIdent debug logging showed both sides already challenge: 22 peers
  challenged, from the upload and the download path, 19 verified. All 3
  failures were peers sending the all-zero user hash, which shared one
  credit record, so each was checked against another's key and their
  credit pooled; 1.8.2 gives that hash no record (`names_no_one`). The other
  Needed rows are peers not seen this session, as SecureIdent is per session
  and a stored state loads as Needed.
- **Manual test runs.** The real-machine checklists for Friends and Feeds,
  validating firewalled publishing (the buddy `PROXY_STORE` chain, a cold
  join with no KAD, republishing across a full record TTL) and reaching a
  firewalled feed publisher on live networks, the debug run on why
  rendezvous adverts do not become contacts, and a build left running
  against the live network. Not to be made, decided on November 28, 2026:
  only automated tests count. What only real networks show is left to
  reports and to the diagnostics users send, and the Friends and Feeds
  badges came off in 1.8.2 on their formats being frozen, not on a manual
  run.
- **A test of private messages through two network loops, on its own.** It
  needs a `NetworkState` that tests can build, which is the split's work, so
  it is part of that item (section 7).
- **Already done, found while gathering this plan:** digest corroboration
  across colluding storers (`post-1.7.0.md`; responders are counted per /24 and
  a contested digest is not pinned), and keeping withheld lists in a store of
  their own (`post-1.7.0.md`; 1.7.2 made the list name folders instead, see
  `post-1.7.1.md` item 2).
- **Already done, found since:** unsharing a folder inside a listed folder
  entry (`withhold_under` gives it an empty list of its own, so files added
  later stay unshared).
