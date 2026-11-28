# Feeds: the release run on real machines

What the code tests cannot show: Feeds between separate machines, on real
networks. Run it before the release that removes the BETA badge, on three or
more machines, at least one of them not reachable from outside (behind a
router with no port forwarded, or on a mobile hotspot). Call them A, B and C:
A publishes, B and C follow, B is A's friend and C is not, and A is the
unreachable one for the sections that say so. Use 1.8.2 or later on all
three, and keep a 1.8.1 build to hand for the last section.

Note what fails, with the time and both machines' logs; a step that fails
once and passes on a retry is still worth writing down.

## Publishing and following

- [ ] A creates a feed, adds files with Add files and publishes. B and C
      follow by its link: the feed and its files appear within a few minutes
      of a lookup or Check now, which says what it found.
- [ ] A adds a file and removes one, and publishes: B sees the change within
      a minute (the friend push) without Check now; C sees the new file
      marked New and the removed one marked Removed after its next lookup or
      Check now.
- [ ] A edits a file's note and publishes: B and C show the new note.
- [ ] A deletes the feed: B and C show it as deleted by its publisher, keep
      what they downloaded, and nothing new downloads.
- [ ] Two devices on one identity: restore A's backup on a fourth machine or
      emberd, publish a change there, and leave A running past its hourly
      republish: followers keep the change.

## Downloading

- [ ] Publisher first: with A online, B's and C's downloads read "From the
      publisher" and stream from A at once.
- [ ] A closed, and B sharing the feed's files (Share files from this feed):
      C's download finds B and finishes. This is the case only the code has
      tested so far.
- [ ] Auto-download on C, with a type filter (only Audio, say): of the files
      A adds afterwards, only those of that type start; the rest say why they
      are held. The per-file and 24-hour caps hold files back as they say.
- [ ] Risky types are never started automatically, and Download asks first.
- [ ] Feed downloads stay private: not in C's Library, not found by A in a
      search, unless C shares them with Share files from this feed.

## Unreachable publisher

- [ ] A behind a router with no forwarded port and no UPnP: C, not a friend,
      follows a new feed of A's and gets its list within a few minutes
      (through the rendezvous server, a punch or its relay). This is the
      reachability plan's open check: it has not been tried between two
      real NATs.
- [ ] C downloads one of A's files with nobody else holding it.
- [ ] A with no way to be reached at all (rendezvous blocked too): Discover
      on C shows A's listed feed with its files unavailable.

## Discover

- [ ] A lists a feed and keeps another link-only: C's Discover shows the
      listed one and never the other, and C follows it from its card.
- [ ] A turns List in Discover off, then on again; then deletes the listed
      feed: C's Discover follows each change after its next walk.
- [ ] C hides a feed and a publisher; restart C: they stay hidden, and Show
      hidden again brings them back.
- [ ] A listed feed whose publisher cannot share files still says so on C
      after C restarts, before C's next walk.

## Unfollowing

- [ ] C unfollows a feed with Unfollow: downloads in progress are cancelled,
      finished files stay in its folder.
- [ ] C follows it again and unfollows with Unfollow and delete files: the
      files in the feed's folder go to the Recycle Bin (or Trash), the toast
      says how many, and the empty folder goes. A file C put in that folder
      by hand stays, as does a feed file C never downloaded copied in under
      its name, and C's own download of the same file elsewhere.
- [ ] With Delete permanently on in Settings, the files are deleted outright;
      on emberd they always are.

## With an older build

- [ ] With C on 1.8.1: C follows A's feed, gets its updates and downloads
      its files as before. Discover on C lists A's listed feeds.
- [ ] With A on 1.8.1 and C on 1.8.2: the same, the other way round.
