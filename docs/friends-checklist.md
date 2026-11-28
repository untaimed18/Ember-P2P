# Friends: the release run on real machines

What the code tests cannot show: Friends between separate machines, on real
networks. Run it before the release that removes the BETA badge, on three or
more machines, at least one of them not reachable from outside (behind a
router with no port forwarded, or on a mobile hotspot). Call them A, B and C;
C is the unreachable one. Use 1.8.2 or later on all three, and keep a 1.8.1
build to hand for the last section.

Note what fails, with the time and both machines' logs; a step that fails
once and passes on a retry is still worth writing down.

## Adding and refusing

- [ ] A adds B by Friend Code. B sees the request, accepts it; both show each
      other as friends, and online.
- [ ] A adds C by Friend Code and C accepts, though C cannot be reached.
- [ ] B sends A a request and withdraws it before A answers: it leaves A's
      Friends page.
- [ ] C sends B a request, and B declines it: C is told.
- [ ] A blocks a fourth identity (or a throwaway profile) after it sends a
      request: nothing more arrives from it.

## Chat

- [ ] A and B chat both ways with both online; read receipts and typing show.
- [ ] B quits Ember. A writes three messages; they wait. B starts Ember: all
      three arrive, in order, once, from the mailbox or directly.
- [ ] The same with C, which proves the unreachable path.
- [ ] Two identical messages ("ok", "ok") from A both arrive, and B's read
      receipt marks the right one seen.
- [ ] Disappearing messages: A sets a timer for B; the message disappears on
      both machines when the timer ends, counted from B reading it.

## Replies, edits and reactions

- [ ] B replies to a message of A's: A sees the quote above the reply, and
      clicking it jumps to the message.
- [ ] B replies while A is offline: when A comes back, the reply arrives with
      its quote (through the mailbox).
- [ ] A edits a message within 15 minutes: B sees the new text and the edited
      mark. After 15 minutes, Edit is gone.
- [ ] A edits a message while B is offline: B sees the edit when back online.
- [ ] B reacts to A's message, changes the reaction, then withdraws it: A
      sees each change. B cannot react to its own message.
- [ ] A reacts while B is offline: B sees it when back.

## Files and browsing

- [ ] A sends B a file in chat; B accepts and it arrives. A sends a second
      file while B is offline; B accepts it within a day, after a restart.
- [ ] A browses B's files, then uses Search all files on a library with more
      than 1,000 files.
- [ ] B marks a file friends-only; A downloads it, also while every upload
      slot of B's is busy (the secure slot grant).

## Status and presence

- [ ] Away by hand and by idle time shows on the other machine.
- [ ] Removal: A removes B. B is told (a notice, and the card says B was
      removed), B's queued messages to A fail, and B cannot send more. A adds
      B back; once B accepts, chat works both ways again.
- [ ] The same removal while B is offline: B is told when back.
- [ ] Two devices: restore A's backup on a fourth machine (or emberd) and run
      both at once. Within a few minutes both show that the identity is
      online on another device. Quit one; the warning goes on the other
      within a few minutes.
- [ ] Back up B, restore on another machine, and check friends, chat history
      and the Friend Code came along.

## Restricted networks

- [ ] Friend meets between two machines behind restricted NATs: compare
      `ember_dht_friend_meets` with `ember_dht_friend_meets_converted` in
      Diagnostics. They should be close unless one side is behind a
      symmetric NAT.

## With an older build

- [ ] With B on 1.8.1: chat works both ways, but A offers no Reply, Edit or
      reactions on B's messages, and B never sees any.
- [ ] A removes B (on 1.8.1): B's Ember ignores the notice; nothing breaks.
