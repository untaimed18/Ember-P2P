use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use tracing::{debug, info};

/// Minimum unique IPs needed to confirm external IP
const MIN_IP_VOTES: usize = 3;
/// Number of firewall check requests to send per cycle.
/// Higher than eMule's default (4) because some contacts won't respond to
/// FirewalledReq if their RequestTCP fails on their end.
const FIREWALL_CHECK_COUNT: u32 = 8;
/// Maximum UDP firewall probes to send across all batches in a single cycle.
/// Each batch picks a few contacts; the Pong handler and periodic tick can
/// dispatch additional batches until this cap is reached.  Set high because
/// many KAD contacts have firewalled TCP and probes require TCP.
const MAX_UDP_FIREWALL_PROBES: u32 = 12;
/// Recheck interval (1 hour)
pub const FIREWALL_RECHECK_SECS: i64 = 3600;
/// Recheck interval after a cycle no UDP tester answered, for the first
/// [`MAX_QUICK_UDP_RECHECKS`] of them in a row.
///
/// Silence counts as firewalled here, though it may only mean that the testers
/// were gone, and until it is corrected we index nothing for the network. eMule
/// goes on asking others and takes six minutes of silence before it concludes
/// anything (UDPFirewallTester.cpp:56-68). Each cycle draws new testers.
const SILENT_UDP_RECHECK_SECS: i64 = 5 * 60;
const MAX_QUICK_UDP_RECHECKS: u32 = 3;
/// How soon others are asked when nobody answered the TCP check that followed a
/// change of our address, and how many such cycles say nothing.
const SILENT_AFTER_MOVE_RECHECK_SECS: i64 = 90;
const MAX_SILENT_AFTER_MOVE: u32 = 3;
/// How long to wait for firewall responses before concluding
const RESPONSE_WINDOW_SECS: i64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallStatus {
    Unknown,
    Open,
    Firewalled,
}

/// One firewall check cycle's own verdict; see [`FirewallChecker::last_cycle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CycleResult {
    pub tcp_open: Option<bool>,
    pub udp_open: Option<bool>,
}

pub struct FirewallChecker {
    /// Per-reported-IP: set of /24 networks of the voters who reported it.
    /// K7: counting raw votes lets a Sybil cluster (or one attacker with
    /// many spoofed source IPs) dominate external-IP confirmation.
    /// Counting distinct /24s raises the bar — at least 3 different
    /// networks must agree before we trust the reported IP.
    external_ip_votes: HashMap<Ipv4Addr, HashSet<[u8; 3]>>,
    confirmed_external_ip: Option<Ipv4Addr>,
    tcp_status: FirewallStatus,
    udp_status: FirewallStatus,
    tcp_responses_received: u32,
    tcp_requests_sent: u32,
    /// `FIREWALLED_RES` answers this cycle. A peer sends one whether or not
    /// its connect-back gets through, so it is what tells "nobody could
    /// connect" apart from "nobody answered".
    tcp_check_answers: u32,
    udp_firewall_responses_received: u32,
    udp_requests_sent: u32,
    last_check_start: i64,
    external_udp_port: Option<u16>,
    /// Per-reported-UDP-port: set of /24 networks of the voters who reported
    /// it. Same distinct-/24 weighting as `external_ip_votes` (K7) so a
    /// single-subnet Sybil cluster can't bias our perceived external UDP port.
    udp_port_votes: HashMap<u16, HashSet<[u8; 3]>>,
    checking: bool,
    /// IPs we sent FirewalledReq to (eMule: IsKadFirewallCheckIP).
    /// Only accept FirewalledRes from these IPs to prevent spoofing.
    pending_check_ips: HashSet<Ipv4Addr>,
    /// IPs we sent TCP-side UDP firewall probes to (eMule UDPFirewallTester).
    pending_udp_check_ips: HashSet<Ipv4Addr>,
    udp_firewall_succeeded: bool,
    /// Cycles in a row that ended without a UDP answer, UDP not proven open.
    silent_udp_cycles: u32,
    /// Since TCP was proven open at an address we have moved from: the cycles
    /// in which nobody asked has answered at all.
    silent_since_move: Option<u32>,
}

impl FirewallChecker {
    pub fn new() -> Self {
        Self {
            external_ip_votes: HashMap::new(),
            confirmed_external_ip: None,
            tcp_status: FirewallStatus::Unknown,
            udp_status: FirewallStatus::Unknown,
            tcp_responses_received: 0,
            tcp_requests_sent: 0,
            tcp_check_answers: 0,
            udp_firewall_responses_received: 0,
            udp_requests_sent: 0,
            last_check_start: 0,
            external_udp_port: None,
            udp_port_votes: HashMap::new(),
            checking: false,
            pending_check_ips: HashSet::new(),
            pending_udp_check_ips: HashSet::new(),
            udp_firewall_succeeded: false,
            silent_udp_cycles: 0,
            silent_since_move: None,
        }
    }

    pub fn is_checking(&self) -> bool {
        self.checking
    }

    /// Forget that our ports were proven open under an address we no longer
    /// have, and make the next check due at once. `keep_tcp` when an eD2K
    /// server's HighID proves TCP at the new address.
    ///
    /// `Firewalled` stays: any later proof lifts it, and dropping it would cost
    /// a firewalled node its buddy.
    pub fn forget_open_verdicts(&mut self, keep_tcp: bool) {
        if !keep_tcp {
            if self.tcp_status == FirewallStatus::Open {
                self.tcp_status = FirewallStatus::Unknown;
                self.silent_since_move = Some(0);
            }
            self.tcp_responses_received = 0;
        }
        if self.udp_status == FirewallStatus::Open {
            self.udp_status = FirewallStatus::Unknown;
        }
        self.udp_firewall_succeeded = false;
        // The old NAT's port, which the next probes would be sent to.
        self.external_udp_port = None;
        self.udp_port_votes.clear();
        self.silent_udp_cycles = 0;
        self.last_check_start = 0;
    }

    pub fn start_check(&mut self) {
        let now = chrono::Utc::now().timestamp();
        self.checking = true;
        self.last_check_start = now;
        self.tcp_responses_received = 0;
        self.tcp_requests_sent = 0;
        self.tcp_check_answers = 0;
        self.udp_firewall_responses_received = 0;
        self.udp_requests_sent = 0;
        self.pending_check_ips.clear();
        self.pending_udp_check_ips.clear();
        self.udp_firewall_succeeded = false;
        // Clear IP votes so a new check cycle can detect external IP changes.
        self.external_ip_votes.clear();
        // Also drop the previously confirmed IP so this cycle must re-confirm
        // it. Without this a changed external IP (new ISP lease, reconnect)
        // could stick forever: KAD votes only fill `state.external_ip` when it
        // is still unset, so a stale KAD confirmation that never reaches the
        // 3-distinct-/24 threshold again would never replace a previous vote.
        // HighID/STUN remain authoritative and are not blanked here.
        // Consumers (`external_ip()`) only ever overwrite `state.external_ip`
        // on a fresh confirmation when it is still `None`, so the last-known
        // IP is retained during the ~30s re-confirmation window.
        self.confirmed_external_ip = None;
        // Preserve external_udp_port from previous cycle so UDP firewall
        // probes can be dispatched immediately without waiting for new pongs.
        // Port votes are cleared so pongs from this cycle can refine it.
        self.udp_port_votes.clear();
        info!(
            "Starting firewall check cycle (current TCP={:?}, UDP={:?}, ext_udp={:?})",
            self.tcp_status, self.udp_status, self.external_udp_port
        );
    }

    pub fn record_tcp_request_sent(&mut self, peer_ip: Ipv4Addr) {
        self.tcp_requests_sent += 1;
        self.pending_check_ips.insert(peer_ip);
    }

    pub fn record_udp_firewall_request_sent(&mut self, peer_ip: Ipv4Addr) {
        self.udp_requests_sent += 1;
        self.pending_udp_check_ips.insert(peer_ip);
    }

    /// Pings are only used to learn the external UDP port. They do not prove
    /// whether we are UDP-firewalled.
    pub fn record_udp_port_probe_sent(&mut self) {}

    pub fn is_udp_firewall_check_ip(&self, ip: Ipv4Addr) -> bool {
        self.pending_udp_check_ips.contains(&ip)
    }

    /// Validate that a FirewalledRes came from a peer we actually sent a
    /// FirewalledReq to (eMule: IsKadFirewallCheckIP).
    pub fn is_firewall_check_ip(&self, ip: Ipv4Addr) -> bool {
        self.pending_check_ips.contains(&ip)
    }

    /// Handle KADEMLIA_FIREWALLED_RES: a peer reports our external IP.
    /// This message arrives via UDP, so it only proves UDP connectivity --
    /// it does NOT indicate TCP is open (the separate TCP connect-back does).
    /// The caller must validate the sender via is_firewall_check_ip() first
    /// and pass the reporter's source IP so we can enforce distinct-voter
    /// (distinct-/24) confirmation.
    pub fn handle_firewalled_response(&mut self, reported_ip: Ipv4Addr, reporter: Ipv4Addr) {
        self.tcp_check_answers = self.tcp_check_answers.saturating_add(1);
        if crate::security::is_special_use_v4(reported_ip) {
            debug!("Ignoring private/reserved external IP vote: {reported_ip}");
            return;
        }
        // K7: require votes from distinct /24 networks. Sybil clusters
        // (one attacker holding many IPs in the same /24, spoofed source
        // IPs in a single subnet) can no longer set our external IP.
        let reporter_octets = reporter.octets();
        let reporter_net: [u8; 3] = [reporter_octets[0], reporter_octets[1], reporter_octets[2]];
        self.external_ip_votes
            .entry(reported_ip)
            .or_default()
            .insert(reporter_net);

        let best_ip = self
            .external_ip_votes
            .iter()
            .max_by_key(|(_, nets)| nets.len())
            .map(|(&ip, _)| ip);

        if let Some(ip) = best_ip {
            let distinct_nets = self.external_ip_votes[&ip].len();
            if distinct_nets >= MIN_IP_VOTES {
                if self.confirmed_external_ip != Some(ip) {
                    // Keep the milestone at info but the user's own public IP at
                    // debug — logs (and support bundles) shouldn't deanonymize the
                    // local node by default. Mirrors rendezvous.rs.
                    info!("External IP confirmed ({distinct_nets} distinct-/24 votes)");
                    debug!("Confirmed external IP: {ip}");
                }
                self.confirmed_external_ip = Some(ip);
            }
        }

        if self.external_ip_votes.len() > 1 {
            let tally: Vec<String> = self
                .external_ip_votes
                .iter()
                .map(|(ip, nets)| format!("{}={}", ip, nets.len()))
                .collect();
            // Keep the disagreement signal (possible spoof/Sybil) at info, but the
            // candidate IPs themselves at debug.
            info!(
                "External IP votes disagree across {} candidates (distinct /24s)",
                self.external_ip_votes.len()
            );
            debug!(
                "External IP vote tally (distinct /24s): [{}]",
                tally.join(", ")
            );
        } else {
            debug!(
                "External IP vote for {reported_ip} (distinct /24 voters: {})",
                self.external_ip_votes
                    .get(&reported_ip)
                    .map(|s| s.len())
                    .unwrap_or(0)
            );
        }
    }

    /// Trusted-source path: the ed2k server we're connected to told us our
    /// HighID. The server is one reporter so distinct-/24 voting can't
    /// apply, but a TCP connect-back from a user-chosen server beats KAD
    /// votes: three colluding /24s must not pin a bogus `external_ip` that
    /// then blocks HighID from correcting it. RFC1918 is allowed (LAN
    /// servers); documentation / class-E / loopback are not.
    pub fn handle_server_highid_response(&mut self, reported_ip: Ipv4Addr) {
        if crate::security::is_bogus_v4(reported_ip) {
            return;
        }
        match self.confirmed_external_ip {
            None => {
                self.confirmed_external_ip = Some(reported_ip);
                info!("External IP confirmed by ed2k server");
                debug!("Server-reported external IP: {reported_ip}");
            }
            Some(existing) if existing == reported_ip => {}
            Some(existing) => {
                info!("Ed2k server HighID replacing KAD-confirmed external IP");
                debug!("Server reported {reported_ip} vs previous {existing}");
                self.confirmed_external_ip = Some(reported_ip);
            }
        }
    }

    /// Record that a peer successfully connected back to our TCP port,
    /// proving we are reachable (not firewalled on TCP).
    pub fn handle_tcp_connect_back(&mut self) {
        self.tcp_responses_received += 1;
        self.tcp_status = FirewallStatus::Open;
        debug!(
            "TCP firewall check: open (connect-back received, {} total)",
            self.tcp_responses_received
        );
    }

    /// Record that an ed2k server assigned us LowID — inbound TCP to our
    /// advertised port failed from the server's perspective.
    ///
    /// Does **not** overwrite a stronger TCP Open proof from a real
    /// connect-back (KAD probe or successful server port-test). Callers may
    /// still set aggregate `firewalled` for LowID; this only protects
    /// `tcp_status` from being wiped back to Firewalled.
    pub fn note_tcp_firewalled(&mut self) {
        if self.tcp_status == FirewallStatus::Open && self.tcp_responses_received > 0 {
            debug!(
                "TCP firewall: keeping Open despite LowID note ({} connect-back(s) already proved reachability)",
                self.tcp_responses_received
            );
            return;
        }
        self.tcp_status = FirewallStatus::Firewalled;
        debug!("TCP firewall check: firewalled (server LowID)");
    }

    /// Handle KADEMLIA2_PONG: peer reports what UDP port it sees us on.
    /// `reporter` is the responding contact's source IP; votes are weighted by
    /// distinct /24 (K7) so a single-subnet cluster can't bias the result.
    pub fn handle_pong(&mut self, reported_udp_port: u16, reporter: Ipv4Addr) {
        if reported_udp_port == 0 {
            return;
        }
        let o = reporter.octets();
        let reporter_net: [u8; 3] = [o[0], o[1], o[2]];
        self.udp_port_votes
            .entry(reported_udp_port)
            .or_default()
            .insert(reporter_net);

        let best_port = self
            .udp_port_votes
            .iter()
            .max_by_key(|(_, nets)| nets.len())
            .map(|(&port, nets)| (port, nets.len()));

        if let Some((port, distinct_nets)) = best_port {
            if distinct_nets >= MIN_IP_VOTES {
                if self.external_udp_port != Some(port) {
                    info!(
                        "External UDP port confirmed: {port} ({distinct_nets} distinct-/24 votes)"
                    );
                }
                self.external_udp_port = Some(port);
            }
        }
    }

    /// Handle KADEMLIA2_FIREWALLUDP response.
    pub fn handle_udp_firewall_result(&mut self, success: bool) {
        if !self.checking {
            debug!("Ignoring late UDP firewall result outside an active check window");
            return;
        }
        self.udp_firewall_responses_received += 1;
        if success {
            self.udp_firewall_succeeded = true;
            self.udp_status = FirewallStatus::Open;
            debug!("UDP firewall check: open");
        } else {
            debug!("UDP firewall check: negative result");
        }
    }

    pub fn needs_udp_firewall_probes(&self) -> bool {
        self.checking
            && self.udp_requests_sent < MAX_UDP_FIREWALL_PROBES
            && !self.udp_firewall_succeeded
    }

    /// Called periodically to evaluate results if the response window has elapsed.
    /// Returns true only if meaningful data was collected and status was updated.
    pub fn evaluate(&mut self) -> bool {
        if !self.checking {
            return false;
        }
        let now = chrono::Utc::now().timestamp();
        if now - self.last_check_start < RESPONSE_WINDOW_SECS {
            return false;
        }

        self.checking = false;
        self.pending_check_ips.clear();
        self.pending_udp_check_ips.clear();

        // If no requests were sent at all this cycle, don't change any status --
        // we have no data to make a determination and shouldn't overwrite whatever
        // the caller already has.
        if self.tcp_requests_sent == 0 && self.udp_requests_sent == 0 {
            debug!(
                "Firewall check cycle completed with no requests sent, preserving existing status"
            );
            return false;
        }

        // Never downgrade a confirmed-Open status to Firewalled based on a single
        // check cycle where contacts didn't respond (they might just be offline).
        // Only mark Firewalled if we've never been confirmed Open.
        // Nor right after we moved, when it was open before and nobody asked has
        // answered at all: after a sleep the contacts are hours old and gone,
        // which says nothing of our port. Others are asked in a moment.
        let nobody_there = self.tcp_status == FirewallStatus::Unknown
            && self.tcp_responses_received == 0
            && self.tcp_requests_sent > 0
            && self.tcp_check_answers == 0;
        let mut silent_move = false;
        if let Some(cycles) = self.silent_since_move.filter(|cycles| nobody_there && *cycles < MAX_SILENT_AFTER_MOVE) {
            self.silent_since_move = Some(cycles + 1);
            // Its silence over UDP is the same silence, and must not use up
            // the few quick UDP checks.
            silent_move = true;
            debug!("TCP firewall check: nobody answered since our address moved; asking again");
        } else if self.tcp_responses_received > 0 {
            self.silent_since_move = None;
            self.tcp_status = FirewallStatus::Open;
        } else if self.tcp_requests_sent > 0 && self.tcp_status != FirewallStatus::Open {
            self.silent_since_move = None;
            self.tcp_status = FirewallStatus::Firewalled;
            info!(
                "TCP firewall check complete: FIREWALLED (0/{} responses)",
                self.tcp_requests_sent
            );
        }

        if self.udp_firewall_succeeded {
            self.udp_status = FirewallStatus::Open;
        } else if self.udp_status != FirewallStatus::Open && self.udp_requests_sent > 0 {
            // We sent probes but never got a success response.
            // If we were already confirmed Open, keep that (transient non-response
            // shouldn't downgrade). Otherwise, conclude Firewalled — including
            // transitioning out of Unknown, which is the initial state.
            self.udp_status = FirewallStatus::Firewalled;
            info!(
                "UDP firewall check complete: FIREWALLED (probes_sent={}, responses={}, success=0)",
                self.udp_requests_sent, self.udp_firewall_responses_received
            );
        } else if self.udp_requests_sent == 0 && self.udp_status == FirewallStatus::Unknown {
            info!("UDP firewall check: no probes dispatched, status remains Unknown");
        }
        self.silent_udp_cycles =
            if self.udp_firewall_responses_received == 0 && self.udp_status != FirewallStatus::Open {
                self.silent_udp_cycles.saturating_add(u32::from(!silent_move))
            } else {
                0
            };

        true
    }

    /// What the cycle `evaluate` just closed measured on its own, without the
    /// rule that keeps a lasting status `Open` through a cycle nobody answered.
    ///
    /// Closed only on evidence: a peer answered and still nobody got through.
    /// A side no peer answered for reads `None`, because silence says nothing
    /// about our port — which is why `evaluate` will not downgrade on it either.
    pub fn last_cycle(&self) -> CycleResult {
        let tcp_open = if self.tcp_responses_received > 0 {
            Some(true)
        } else {
            (self.tcp_check_answers > 0).then_some(false)
        };
        let udp_open = if self.udp_firewall_succeeded {
            Some(true)
        } else {
            (self.udp_firewall_responses_received > 0).then_some(false)
        };
        CycleResult { tcp_open, udp_open }
    }

    pub fn should_recheck(&self) -> bool {
        if self.checking {
            return false;
        }
        let interval = if self.tcp_status == FirewallStatus::Unknown
            && self.silent_since_move.is_some_and(|cycles| cycles > 0)
        {
            SILENT_AFTER_MOVE_RECHECK_SECS
        } else if (1..=MAX_QUICK_UDP_RECHECKS).contains(&self.silent_udp_cycles) {
            SILENT_UDP_RECHECK_SECS
        } else {
            FIREWALL_RECHECK_SECS
        };
        let now = chrono::Utc::now().timestamp();
        now - self.last_check_start > interval
    }

    pub fn tcp_firewalled(&self) -> bool {
        self.tcp_status == FirewallStatus::Firewalled
    }

    pub fn udp_firewalled(&self) -> bool {
        self.udp_status == FirewallStatus::Firewalled
    }

    pub fn external_ip(&self) -> Option<Ipv4Addr> {
        self.confirmed_external_ip
    }

    pub fn ip_vote_count(&self) -> u32 {
        // K7: votes are now keyed by distinct-/24 sets; return the max
        // distinct-voter count across all reported IPs for diagnostics.
        self.external_ip_votes
            .values()
            .map(|nets| nets.len() as u32)
            .max()
            .unwrap_or(0)
    }

    pub fn external_udp_port(&self) -> Option<u16> {
        self.external_udp_port
    }

    pub fn tcp_status(&self) -> FirewallStatus {
        self.tcp_status
    }

    pub fn udp_status(&self) -> FirewallStatus {
        self.udp_status
    }

    pub fn checks_to_send(&self) -> u32 {
        FIREWALL_CHECK_COUNT
    }
}

/// Process-wide TCP/UDP firewall bits advertised in eD2K Hello
/// (`supports_direct_udp_callback`). Hello builders in the upload listener
/// and per-source download tasks do not hold `NetworkState`; they read these
/// atomics instead. Defaults match startup: TCP open-until-proven only after
/// UPnP, UDP firewalled until a probe succeeds.
static LOCAL_TCP_FIREWALLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);
static LOCAL_UDP_FIREWALLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

pub fn publish_local_firewall(tcp_firewalled: bool, udp_firewalled: bool) {
    LOCAL_TCP_FIREWALLED.store(tcp_firewalled, std::sync::atomic::Ordering::Relaxed);
    LOCAL_UDP_FIREWALLED.store(udp_firewalled, std::sync::atomic::Ordering::Relaxed);
}

pub fn note_local_tcp_firewalled(firewalled: bool) {
    LOCAL_TCP_FIREWALLED.store(firewalled, std::sync::atomic::Ordering::Relaxed);
}

/// eMule `SupportsDirectUDPCallback`: TCP firewalled and UDP reachable, so
/// LowID peers can still be reached by UDP callback without wasting a buddy.
pub fn advertised_direct_udp_callback() -> bool {
    LOCAL_TCP_FIREWALLED.load(std::sync::atomic::Ordering::Relaxed)
        && !LOCAL_UDP_FIREWALLED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Same predicate as [`advertised_direct_udp_callback`], for explicit statuses
/// (buddy search uses confirmed `Firewalled`, not the Hello atomics).
pub fn can_advertise_direct_udp_callback(tcp: FirewallStatus, udp: FirewallStatus) -> bool {
    tcp == FirewallStatus::Firewalled && udp != FirewallStatus::Firewalled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_move_forgets_open_ports_and_tests_them_again() {
        let mut fw = FirewallChecker::new();
        fw.start_check();
        fw.handle_tcp_connect_back();
        fw.handle_udp_firewall_result(true);
        fw.record_tcp_request_sent(Ipv4Addr::new(8, 8, 8, 8));
        fw.last_check_start -= RESPONSE_WINDOW_SECS;
        assert!(fw.evaluate());

        fw.forget_open_verdicts(true);
        assert_eq!(fw.tcp_status(), FirewallStatus::Open, "HighID proves it");
        assert_eq!(fw.udp_status(), FirewallStatus::Unknown);
        fw.forget_open_verdicts(false);
        assert_eq!(fw.tcp_status(), FirewallStatus::Unknown);
        assert!(fw.should_recheck());

        fw.start_check();
        fw.record_tcp_request_sent(Ipv4Addr::new(8, 8, 8, 8));
        fw.handle_firewalled_response(Ipv4Addr::new(81, 2, 69, 160), Ipv4Addr::new(8, 8, 8, 8));
        fw.last_check_start -= RESPONSE_WINDOW_SECS;
        assert!(fw.evaluate());
        assert!(fw.tcp_firewalled(), "closed on the new network");
        fw.forget_open_verdicts(false);
        assert!(fw.tcp_firewalled(), "a closed verdict keeps its buddy");
    }

    #[test]
    fn note_tcp_firewalled_does_not_wipe_connect_back_open() {
        let mut fw = FirewallChecker::new();
        fw.handle_tcp_connect_back();
        assert_eq!(fw.tcp_status(), FirewallStatus::Open);
        fw.note_tcp_firewalled();
        assert_eq!(
            fw.tcp_status(),
            FirewallStatus::Open,
            "LowID sticky must not erase proven TCP Open"
        );
    }

    #[test]
    fn a_cycle_reports_its_own_verdict_even_while_the_status_stays_open() {
        let mut fw = FirewallChecker::new();
        fw.handle_tcp_connect_back();
        fw.start_check();
        assert_eq!(fw.last_cycle(), CycleResult { tcp_open: None, udp_open: None });

        fw.record_tcp_request_sent(Ipv4Addr::new(8, 8, 8, 8));
        fw.record_udp_firewall_request_sent(Ipv4Addr::new(9, 9, 9, 9));
        assert_eq!(
            fw.last_cycle(),
            CycleResult { tcp_open: None, udp_open: None },
            "asking proves nothing until somebody answers"
        );

        fw.handle_firewalled_response(Ipv4Addr::new(81, 2, 69, 160), Ipv4Addr::new(8, 8, 8, 8));
        fw.handle_udp_firewall_result(false);
        fw.last_check_start -= RESPONSE_WINDOW_SECS;
        assert!(fw.evaluate());
        assert_eq!(fw.tcp_status(), FirewallStatus::Open, "the lasting status is sticky");
        assert_eq!(
            fw.last_cycle(),
            CycleResult { tcp_open: Some(false), udp_open: Some(false) },
            "but peers answered and nobody got through in this cycle"
        );

        fw.start_check();
        fw.record_tcp_request_sent(Ipv4Addr::new(8, 8, 8, 8));
        fw.handle_tcp_connect_back();
        assert_eq!(fw.last_cycle().tcp_open, Some(true));
        assert_eq!(fw.last_cycle().udp_open, None, "no UDP answer came");
    }

    /// Contacts gone since before a sleep are no verdict on a port that was
    /// open: others are asked soon. One who answers that nobody got through is.
    #[test]
    fn silence_after_a_move_does_not_close_an_open_port_at_once() {
        let peer = Ipv4Addr::new(8, 8, 8, 8);
        let run = |fw: &mut FirewallChecker, answered: bool| {
            fw.start_check();
            fw.record_tcp_request_sent(peer);
            if answered {
                fw.handle_firewalled_response(Ipv4Addr::new(81, 2, 69, 160), peer);
            }
            fw.last_check_start -= RESPONSE_WINDOW_SECS;
            assert!(fw.evaluate());
            fw.tcp_status()
        };
        let moved = || {
            let mut fw = FirewallChecker::new();
            fw.start_check();
            fw.handle_tcp_connect_back();
            fw.last_check_start -= RESPONSE_WINDOW_SECS;
            fw.record_tcp_request_sent(peer);
            assert!(fw.evaluate());
            assert_eq!(fw.tcp_status(), FirewallStatus::Open);
            fw.forget_open_verdicts(false);
            fw
        };
        let mut fw = moved();
        for _ in 0..MAX_SILENT_AFTER_MOVE {
            assert_eq!(run(&mut fw, false), FirewallStatus::Unknown);
            assert!(!fw.should_recheck());
            fw.last_check_start -= SILENT_AFTER_MOVE_RECHECK_SECS;
            assert!(fw.should_recheck());
        }
        assert_eq!(run(&mut fw, false), FirewallStatus::Firewalled, "in the end it is");

        assert_eq!(run(&mut moved(), true), FirewallStatus::Firewalled, "an answer settles it");
        assert_eq!(run(&mut FirewallChecker::new(), false), FirewallStatus::Firewalled, "never proven open");
    }

    /// Testers that never answer are no verdict on our port, so others are
    /// asked soon; a node that really is closed settles to the hourly check.
    #[test]
    fn a_check_no_udp_tester_answered_is_repeated_soon_a_few_times() {
        let run = |fw: &mut FirewallChecker, opened: bool| {
            fw.start_check();
            fw.record_udp_firewall_request_sent(Ipv4Addr::new(9, 9, 9, 9));
            if opened {
                fw.handle_udp_firewall_result(true);
            }
            fw.last_check_start -= RESPONSE_WINDOW_SECS;
            assert!(fw.evaluate());
            assert!(!fw.should_recheck(), "not at once");
            fw.last_check_start -= SILENT_UDP_RECHECK_SECS;
            fw.should_recheck()
        };
        let mut fw = FirewallChecker::new();
        for _ in 0..MAX_QUICK_UDP_RECHECKS {
            assert!(run(&mut fw, false));
            assert!(fw.udp_firewalled(), "still taken for closed meanwhile");
        }
        assert!(!run(&mut fw, false), "then hourly");
        fw.last_check_start -= FIREWALL_RECHECK_SECS;
        assert!(fw.should_recheck());

        assert!(!run(&mut fw, true), "an answer settles it");
        assert_eq!(fw.udp_status(), FirewallStatus::Open);
        assert!(!run(&mut fw, false), "and proven open, silence changes nothing");
    }

    #[test]
    fn note_tcp_firewalled_sets_firewalled_without_prior_proof() {
        let mut fw = FirewallChecker::new();
        assert_eq!(fw.tcp_status(), FirewallStatus::Unknown);
        fw.note_tcp_firewalled();
        assert_eq!(fw.tcp_status(), FirewallStatus::Firewalled);
    }

    #[test]
    fn firewalled_response_rejects_documentation_and_cgnat() {
        let mut fw = FirewallChecker::new();
        let reporters = [
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(9, 9, 9, 9),
        ];
        for reporter in reporters {
            fw.handle_firewalled_response(Ipv4Addr::new(203, 0, 113, 50), reporter);
            fw.handle_firewalled_response(Ipv4Addr::new(100, 64, 0, 1), reporter);
            fw.handle_firewalled_response(Ipv4Addr::new(240, 0, 0, 1), reporter);
        }
        assert!(fw.external_ip().is_none());
    }

    #[test]
    fn server_highid_replaces_conflicting_kad_confirmation() {
        let mut fw = FirewallChecker::new();
        let kad = Ipv4Addr::new(203, 0, 113, 1);
        let highid = Ipv4Addr::new(8, 8, 8, 8);
        fw.handle_firewalled_response(kad, Ipv4Addr::new(1, 0, 0, 1));
        fw.handle_firewalled_response(kad, Ipv4Addr::new(1, 1, 0, 1));
        fw.handle_firewalled_response(kad, Ipv4Addr::new(1, 2, 0, 1));
        assert!(
            fw.external_ip().is_none(),
            "documentation IPs must not confirm via KAD"
        );

        let kad_public = Ipv4Addr::new(4, 4, 4, 4);
        fw.handle_firewalled_response(kad_public, Ipv4Addr::new(1, 0, 0, 1));
        fw.handle_firewalled_response(kad_public, Ipv4Addr::new(1, 1, 0, 1));
        fw.handle_firewalled_response(kad_public, Ipv4Addr::new(1, 2, 0, 1));
        assert_eq!(fw.external_ip(), Some(kad_public));

        fw.handle_server_highid_response(highid);
        assert_eq!(fw.external_ip(), Some(highid));
    }

    #[test]
    fn server_highid_rejects_bogus_addresses() {
        let mut fw = FirewallChecker::new();
        fw.handle_server_highid_response(Ipv4Addr::new(203, 0, 113, 1));
        fw.handle_server_highid_response(Ipv4Addr::new(127, 0, 0, 1));
        fw.handle_server_highid_response(Ipv4Addr::new(240, 0, 0, 1));
        assert!(fw.external_ip().is_none());
        fw.handle_server_highid_response(Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(
            fw.external_ip(),
            Some(Ipv4Addr::new(10, 0, 0, 5)),
            "LAN HighID from a local server is adoptable"
        );
    }

    #[test]
    fn pong_ignores_reported_port_zero() {
        let mut fw = FirewallChecker::new();
        let reporters = [
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(9, 9, 9, 9),
        ];
        for reporter in reporters {
            fw.handle_pong(0, reporter);
        }
        assert!(fw.external_udp_port().is_none());
    }

    #[test]
    fn advertised_direct_udp_callback_requires_tcp_fw_and_udp_open() {
        publish_local_firewall(true, true);
        assert!(!advertised_direct_udp_callback());
        publish_local_firewall(true, false);
        assert!(advertised_direct_udp_callback());
        publish_local_firewall(false, false);
        assert!(!advertised_direct_udp_callback());
        publish_local_firewall(true, true);
        assert!(can_advertise_direct_udp_callback(
            FirewallStatus::Firewalled,
            FirewallStatus::Open
        ));
        assert!(!can_advertise_direct_udp_callback(
            FirewallStatus::Firewalled,
            FirewallStatus::Firewalled
        ));
        assert!(!can_advertise_direct_udp_callback(
            FirewallStatus::Open,
            FirewallStatus::Open
        ));
    }
}
