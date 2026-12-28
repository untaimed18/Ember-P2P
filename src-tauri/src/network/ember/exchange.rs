//! What one eD2K connection shares over Ember Peer Exchange.
//!
//! We hold one snapshot of our downloads and their sources ([`EmberShare`]),
//! and each connection its own [`EpxSession`]. A peer is given the sources of a
//! file only once it has named that file on this connection: it asked us for
//! it, we asked it, or it is on the list the peer sent. Anyone can connect and
//! say they are an Ember client, so sending every peer the whole list told
//! strangers everything we were downloading.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::{
    build_exchange_payload_with_relay_attestations, EmberFileEntry, EmberPeer, ExchangeResult,
    RelayAttestation, MAX_EPX_FILES, MAX_EPX_PACKETS_PER_CONNECTION,
};

/// How long after one exchange a changed one is sent on the same connection.
pub const EPX_RESEND_INTERVAL: Duration = Duration::from_secs(300);

/// How long a peer may take to read one. Past that it has stopped reading, and
/// waiting on it would hold up the rest of the session.
pub const EPX_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Files on the lists of one address that we answer for in [`LISTED_WINDOW`]:
/// three full lists of what Ember up to 1.9.2 sends.
///
/// A peer that asks for file after file we do not have is banned for probing.
/// Listing them costs it nothing, so without a limit a stranger could find out
/// which of any number of files we are downloading.
const MAX_LISTED_PER_ADDRESS: usize = 3 * MAX_EPX_FILES;
const LISTED_WINDOW: Duration = Duration::from_secs(60 * 60);
/// Bounds the record of it; the oldest goes first.
const MAX_LISTED_ADDRESSES: usize = 2000;

type Listed = HashMap<IpAddr, (usize, Instant)>;

/// How many of the `count` files an address lists we answer for, counting them.
fn listed_allowance(listed: &mut Listed, from: IpAddr, count: usize, now: Instant) -> usize {
    let from = from.to_canonical();
    if !listed.contains_key(&from) && listed.len() >= MAX_LISTED_ADDRESSES {
        if let Some(oldest) = listed.iter().min_by_key(|(_, (_, at))| *at).map(|(ip, _)| *ip) {
            listed.remove(&oldest);
        }
    }
    let entry = listed.entry(from).or_insert((0, now));
    if now.saturating_duration_since(entry.1) >= LISTED_WINDOW {
        *entry = (0, now);
    }
    let allowed = count.min(MAX_LISTED_PER_ADDRESS.saturating_sub(entry.0));
    entry.0 += allowed;
    allowed
}

/// Everything we could share, rebuilt as our sources change.
#[derive(Debug, Default)]
pub struct EmberShare {
    files: HashMap<[u8; 16], EmberFileEntry>,
    peers: Vec<EmberPeer>,
    relay_attestations: Vec<RelayAttestation>,
}

impl EmberShare {
    pub fn new(
        files: Vec<EmberFileEntry>,
        peers: Vec<EmberPeer>,
        relay_attestations: Vec<RelayAttestation>,
    ) -> Self {
        Self {
            files: files.into_iter().map(|file| (file.file_hash, file)).collect(),
            peers,
            relay_attestations,
        }
    }

    /// The file, if we have sources of it to tell.
    fn with_sources(&self, hash: &[u8; 16]) -> Option<&EmberFileEntry> {
        self.files.get(hash).filter(|file| !file.sources.is_empty())
    }

    /// The payload for a peer that has named `files`, or `None` with nothing to
    /// tell it. What does not fit is left off the end.
    fn payload_for<'a>(&self, files: impl Iterator<Item = &'a [u8; 16]>) -> Option<Vec<u8>> {
        let entries: Vec<EmberFileEntry> =
            files.filter_map(|hash| self.with_sources(hash)).cloned().collect();
        if entries.is_empty() && self.peers.is_empty() && self.relay_attestations.is_empty() {
            return None;
        }
        Some(build_exchange_payload_with_relay_attestations(
            &entries,
            &self.peers,
            &self.relay_attestations,
        ))
    }
}

/// The exchange as it stands on one connection.
#[derive(Debug, Default)]
pub struct EpxSession {
    /// Files asked for on it, by either side. These go first.
    asked: Vec<[u8; 16]>,
    /// Files that were only on the peer's list.
    listed: Vec<[u8; 16]>,
    /// Those of them whose sources it has been sent.
    told: HashSet<[u8; 16]>,
    /// One was named since we last looked for something to send.
    named_since: bool,
    sent: u8,
    received: u8,
    /// When we last put a payload together, and from which snapshot.
    looked: Option<(Instant, u64)>,
}

impl EpxSession {
    fn named(&self) -> impl Iterator<Item = &[u8; 16]> {
        self.asked.iter().chain(&self.listed)
    }

    /// The peer asked for `file`, or was asked for it.
    pub fn name_file(&mut self, file: [u8; 16]) {
        if self.asked.contains(&file) || self.asked.len() >= MAX_EPX_FILES {
            return;
        }
        let was_listed = self.listed.len();
        self.listed.retain(|listed| *listed != file);
        self.named_since |= self.listed.len() == was_listed;
        self.asked.push(file);
    }

    /// The peer sent its own list. What is on it that we are downloading too, it
    /// may have our sources of. Ember up to 1.9.2 lists everything at once.
    ///
    /// Held to [`MAX_LISTED_PER_ADDRESS`] over all its connections, `from`
    /// being the address such limits go by.
    pub fn name_listed(&mut self, theirs: &ExchangeResult, ours: &EmberShare, from: IpAddr) {
        static LISTED: OnceLock<Mutex<Listed>> = OnceLock::new();
        if theirs.files.is_empty() {
            return;
        }
        let allowed = {
            let mut listed =
                LISTED.get_or_init(Mutex::default).lock().unwrap_or_else(|e| e.into_inner());
            listed_allowance(&mut listed, from, theirs.files.len(), Instant::now())
        };
        for file in theirs.files.iter().take(allowed).map(|file| file.file_hash) {
            if self.listed.len() < MAX_EPX_FILES
                && ours.with_sources(&file).is_some()
                && !self.named().any(|named| *named == file)
            {
                self.listed.push(file);
                self.named_since = true;
            }
        }
    }

    fn rested(&self, now: Instant) -> bool {
        self.looked
            .is_none_or(|(at, _)| now.saturating_duration_since(at) >= EPX_RESEND_INTERVAL)
    }

    /// Whether to look for something to send now, `generation` being the
    /// current snapshot's.
    ///
    /// The peer takes [`MAX_EPX_PACKETS_PER_CONNECTION`] and ignores the rest,
    /// so no more go out, and the last is kept for a change in our sources.
    pub fn due(&self, generation: u64, now: Instant) -> bool {
        if self.named().next().is_none() || self.sent >= MAX_EPX_PACKETS_PER_CONNECTION {
            return false;
        }
        let rested = self.rested(now);
        let last = self.sent + 1 == MAX_EPX_PACKETS_PER_CONNECTION;
        (self.named_since && (rested || !last))
            || (rested && self.looked.is_none_or(|(_, seen)| seen != generation))
    }

    /// The payload to send now that it is [`due`](Self::due), if there is one.
    /// Taken as sent: a write that fails ends the connection.
    pub fn take(&mut self, ours: &EmberShare, generation: u64, now: Instant) -> Option<Vec<u8>> {
        self.named_since = false;
        let news = self
            .named()
            .any(|file| !self.told.contains(file) && ours.with_sources(file).is_some());
        let changed = self.looked.is_none_or(|(_, seen)| seen != generation);
        if !news && !(changed && self.rested(now)) {
            // Only named a file we have nothing on: no reason to use up one of
            // the few, nor to put off the next.
            return None;
        }
        self.looked = Some((now, generation));
        let payload = ours.payload_for(self.named())?;
        let told: Vec<_> =
            self.named().filter(|file| ours.with_sources(file).is_some()).copied().collect();
        self.told.extend(told);
        self.sent += 1;
        Some(payload)
    }

    /// Whether to read one more exchange from the peer, counting it.
    pub fn admit(&mut self) -> bool {
        if self.received >= MAX_EPX_PACKETS_PER_CONNECTION {
            return false;
        }
        self.received += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::super::{parse_exchange_payload, EmberSource};
    use super::*;
    use std::net::Ipv4Addr;

    const A: [u8; 16] = [0xA1; 16];
    const B: [u8; 16] = [0xB2; 16];
    const C: [u8; 16] = [0xC3; 16];

    fn file(hash: [u8; 16], sources: u8) -> EmberFileEntry {
        EmberFileEntry {
            file_hash: hash,
            file_size: 1000,
            aich_root: None,
            sources: (0..sources)
                .map(|i| EmberSource {
                    ip: Ipv4Addr::new(80, 1, 2, i + 1),
                    tcp_port: 4662,
                    udp_port: 4672,
                    flags: 0,
                })
                .collect(),
        }
    }

    fn share() -> EmberShare {
        EmberShare::new(vec![file(A, 2), file(B, 1), file(C, 0)], Vec::new(), Vec::new())
    }

    fn files_in(payload: &[u8]) -> HashSet<[u8; 16]> {
        parse_exchange_payload(payload).unwrap().files.iter().map(|f| f.file_hash).collect()
    }

    /// A stranger that only connects learns nothing of what we download, and
    /// one that asks for a file learns of that one.
    #[test]
    fn a_peer_is_told_only_of_files_it_has_named() {
        let (ours, now) = (share(), Instant::now());
        let mut session = EpxSession::default();
        assert!(!session.due(1, now), "it has named nothing");

        session.name_file(A);
        assert!(session.due(1, now));
        let sent = session.take(&ours, 1, now).unwrap();
        assert_eq!(files_in(&sent), HashSet::from([A]), "and nothing of the others");
        assert_eq!(parse_exchange_payload(&sent).unwrap().files[0].sources.len(), 2);
        assert!(!session.due(1, now), "told once");
    }

    #[test]
    fn a_file_we_have_no_sources_of_is_not_given_away() {
        let (ours, now) = (share(), Instant::now());
        for unknown in [C, [0xD4; 16]] {
            let mut session = EpxSession::default();
            session.name_file(unknown);
            assert_eq!(session.take(&ours, 1, now), None);
            assert!(!session.due(1, now), "not looked up again for every packet");
            assert!(session.due(2, now + EPX_RESEND_INTERVAL), "but once sources may have turned up");
        }
        // Known Ember peers still go to one that asked for a file we share.
        let peer = EmberPeer { ip: Ipv4Addr::new(80, 9, 9, 9), tcp_port: 4662 };
        let ours = EmberShare::new(vec![file(A, 1)], vec![peer], Vec::new());
        let mut session = EpxSession::default();
        session.name_file([0xD4; 16]);
        let sent = parse_exchange_payload(&session.take(&ours, 1, now).unwrap()).unwrap();
        assert!(sent.files.is_empty());
        assert_eq!(sent.peers.len(), 1);
    }

    /// The versions in use list everything they download, so what we share with
    /// them is every file we both want.
    #[test]
    fn a_peers_own_list_names_the_files_we_have_in_common() {
        let (ours, now) = (share(), Instant::now());
        let theirs = EmberShare::new(vec![file(B, 1), file([0xE5; 16], 1)], Vec::new(), Vec::new());
        let list = theirs.payload_for([B, [0xE5; 16]].iter()).unwrap();
        let from = IpAddr::V4(Ipv4Addr::new(80, 7, 7, 1));
        let mut session = EpxSession::default();
        session.name_file(A);
        session.take(&ours, 1, now).unwrap();
        session.name_listed(&parse_exchange_payload(&list).unwrap(), &ours, from);
        assert!(session.due(1, now), "at once: the peer still reads two more");
        assert_eq!(files_in(&session.take(&ours, 1, now).unwrap()), HashSet::from([A, B]));
        assert!(session.named().all(|file| *file != [0xE5; 16]), "nor kept, one we do not want");
    }

    #[test]
    fn no_more_is_sent_than_the_peer_reads() {
        let (ours, start) = (share(), Instant::now());
        let mut session = EpxSession::default();
        session.name_file(A);
        session.take(&ours, 1, start).unwrap();
        assert!(!session.due(2, start + EPX_RESEND_INTERVAL / 2), "changed, but too soon");
        assert!(!session.due(1, start + EPX_RESEND_INTERVAL), "unchanged");
        assert!(session.due(2, start + EPX_RESEND_INTERVAL));
        let later = start + EPX_RESEND_INTERVAL;
        session.take(&ours, 2, later).unwrap();

        // A file we have nothing on does not use up the last one.
        session.name_file(C);
        assert_eq!(session.take(&ours, 3, later + EPX_RESEND_INTERVAL / 2), None, "changed or not");
        assert!(session.due(3, later + EPX_RESEND_INTERVAL), "nor puts it off");

        session.name_file(B);
        assert!(!session.due(2, later), "the last one waits");
        let last = later + EPX_RESEND_INTERVAL;
        assert!(session.due(2, last));
        session.take(&ours, 2, last).unwrap();
        session.name_file([0xF6; 16]);
        assert!(!session.due(9, last + EPX_RESEND_INTERVAL * 9), "the peer reads no more");
    }

    /// Guessed hashes are answered for up to a point, however many connections
    /// they come over.
    #[test]
    fn an_address_can_try_out_only_so_many_files_by_listing_them() {
        let (mut listed, start) = (Listed::new(), Instant::now());
        let ip = |last: u8| IpAddr::V4(Ipv4Addr::new(80, 7, 7, last));
        for _ in 0..3 {
            assert_eq!(listed_allowance(&mut listed, ip(2), MAX_EPX_FILES, start), MAX_EPX_FILES);
        }
        assert_eq!(listed_allowance(&mut listed, ip(2), 1, start), 0);
        let mapped = IpAddr::V6(Ipv4Addr::new(80, 7, 7, 2).to_ipv6_mapped());
        assert_eq!(listed_allowance(&mut listed, mapped, 1, start), 0);
        assert_eq!(listed_allowance(&mut listed, ip(3), 5, start), 5, "others are not held to it");
        assert_eq!(listed_allowance(&mut listed, ip(2), 7, start + LISTED_WINDOW), 7);

        for i in 0..(MAX_LISTED_ADDRESSES as u32 + 10) {
            let other = IpAddr::V4(Ipv4Addr::from(0x5200_0000 + i));
            listed_allowance(&mut listed, other, 1, start + LISTED_WINDOW);
        }
        assert!(listed.len() <= MAX_LISTED_ADDRESSES);
    }

    /// The file being transferred is never what falls off the end of a full list.
    #[test]
    fn what_was_asked_for_goes_before_what_was_listed() {
        let hash = |i: u8| { let mut h = [i; 16]; h[0] = 1; h };
        let ours = EmberShare::new((0..200).map(|i| file(hash(i), 100)).collect(), Vec::new(), Vec::new());
        let mut session = EpxSession::default();
        // Ember up to 1.9.2 sends its list before it asks for the file.
        let list = ExchangeResult {
            files: (0..200).map(|i| file(hash(i), 0)).collect(),
            peers: Vec::new(),
            relay_attestations: Vec::new(),
        };
        session.name_listed(&list, &ours, IpAddr::V4(Ipv4Addr::new(80, 7, 7, 5)));
        for i in [150, 7, 3] {
            session.name_file(hash(i));
        }
        let sent = parse_exchange_payload(&session.take(&ours, 1, Instant::now()).unwrap()).unwrap();
        assert!(sent.files.len() < 200, "it does not all fit");
        let first: Vec<_> = sent.files[..3].iter().map(|f| f.file_hash).collect();
        assert_eq!(first, [hash(150), hash(7), hash(3)]);
    }

    #[test]
    fn no_more_is_read_than_the_limit() {
        let mut session = EpxSession::default();
        for _ in 0..MAX_EPX_PACKETS_PER_CONNECTION {
            assert!(session.admit());
        }
        assert!(!session.admit());
    }

    /// Naming files costs a peer nothing, so what it can make us keep is capped.
    #[test]
    fn a_peer_can_name_only_so_many_files() {
        let mut session = EpxSession::default();
        for i in 0..(MAX_EPX_FILES as u32 + 50) {
            let mut hash = [0u8; 16];
            hash[..4].copy_from_slice(&i.to_le_bytes());
            session.name_file(hash);
        }
        assert_eq!(session.named().count(), MAX_EPX_FILES);
    }
}
