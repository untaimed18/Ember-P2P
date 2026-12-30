//! The connection doctor: what works, what does not, what Ember already does
//! about it, and the one thing worth trying next.
//!
//! Almost everything here is a reading of state the network loop already
//! holds — the Kad firewall checks, the eD2K server's ID, UPnP, the STUN NAT
//! class, the Ember DHT — put into plain words by [`assess`]. The one check of
//! its own is the outside-in probe: the rendezvous server dials our TCP port
//! and sends a UDP datagram to our Kad port (`/v4/reachability`), which answers
//! in seconds where the Kad checks need other peers. Without that endpoint the
//! doctor still finishes, from the rest.

use std::net::Ipv4Addr;

use serde::Serialize;

use crate::app_state::AppState;
use crate::commands::errors::{await_reply, coded, coded_ctx};
use crate::network::NetworkCommand;
use crate::types::NetworkStats;

/// A clock this far from the rendezvous server's breaks signed records and
/// session timestamps; less is ordinary drift.
const CLOCK_SKEW_WARN_SECS: i64 = 300;
/// How long after start a session with no TCP finding is still checking:
/// time for Kad to connect and run its check, or a server to give an ID.
const SETTLING_SECS: u64 = 15 * 60;
/// How long into a session a connected Kad with no TCP answer yet is still
/// checking. Kad's check answers within minutes when it can; past this it has
/// nothing more to say, and "checking" would otherwise last all session.
const KAD_TCP_CHECK_SECS: u64 = 30 * 60;

/// How long into a session the Ember Network may still be joining: the Ember
/// page's own wait (`EMBER_JOIN_TIMEOUT_MS`).
const EMBER_JOIN_SECS: u64 = 150;

/// How recently KAD must have been heard to show we are online. Its own status
/// says connected for 20 minutes after the last packet.
const KAD_HEARD_WITHIN_SECS: u32 = 5 * 60;
/// How long into a session an enabled IP filter with no list in place may
/// still be loading one. Past this the load failed, and the filter, failing
/// closed, blocks every peer until a list loads.
const IP_FILTER_LOAD_SECS: u64 = 60;

/// The one-line answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Peers can reach us directly.
    Reachable,
    /// eMule users reach us; Kad and Ember connections go through a buddy or
    /// relays, which works, a little slower to start.
    Relayed,
    /// eMule users who are themselves firewalled cannot download from us,
    /// and we reach fewer sources. Ember's relays still carry friends and rooms.
    Limited,
    /// Online, nothing has tested TCP from outside yet, and something still
    /// can: the Kad check is running, the server was only busy, or the session
    /// has just started. Too early to say.
    Checking,
    /// Online, nothing has tested TCP from outside, and nothing will as
    /// things stand: no probe answer, Kad not connected, no eD2K server ID,
    /// past the first minutes. Nothing shows the port closed either.
    Untested,
    /// Not connected to anything.
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

/// One line of the report. `id` names the check for the translated label;
/// `detail` names the outcome for the translated explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub id: &'static str,
    pub status: CheckStatus,
    pub detail: &'static str,
}

/// A fix the doctor suggests, most likely first. `action` is set for the ones
/// it can do itself, after the user confirms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fix {
    pub id: &'static str,
    pub action: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionReport {
    pub verdict: Verdict,
    pub checks: Vec<Check>,
    /// What Ember is already doing about it: `relay`, `buddy`, `punch`.
    pub helping: Vec<&'static str>,
    pub fixes: Vec<Fix>,
    pub tcp_port: u16,
    pub udp_port: u16,
    /// This computer's address on the local network, for port-forwarding
    /// steps; empty when it could not be read.
    pub lan_ip: String,
    /// The address peers see, as far as anyone told us.
    pub public_ip: String,
    /// Whether the outside-in probe ran.
    pub probed: bool,
}

/// What the outside-in probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpProbe {
    Open,
    Closed,
    Timeout,
}

/// Everything [`assess`] judges from, gathered by [`gather`].
#[derive(Debug, Clone, Default)]
pub struct Signals {
    pub kad_connected: bool,
    pub server_connected: bool,
    pub dht_contacts: u32,
    pub tcp_listen_failed: bool,
    /// The configured UDP port and the one bound, when they differ.
    pub udp_port_moved: bool,
    /// Windows only: whether the inbound rules are in place.
    pub firewall_rules: Option<bool>,
    /// On Windows, the rule check itself failed, so `firewall_rules` is
    /// unknown rather than not applicable.
    pub firewall_check_failed: bool,
    pub upnp_enabled: bool,
    pub upnp_mapped: bool,
    pub upnp_stood_down: bool,
    /// Every connection is kept on a chosen VPN interface, so UPnP does not
    /// run and the router cannot be asked to forward.
    pub bound_interface: bool,
    /// Internet traffic leaves through a VPN's adapter, which the router's
    /// UPnP cannot open ports on; the VPN's own port forwarding is what can.
    pub behind_vpn: bool,
    /// The router's own WAN address is private or carrier-grade.
    pub router_behind_nat: bool,
    /// The router told us its WAN address.
    pub router_wan_known: bool,
    pub kad_tcp: Option<bool>,
    pub kad_udp: Option<bool>,
    pub low_id: Option<bool>,
    /// A LowID the outside test contradicts, so the server is being logged in
    /// to again for a fresh ID.
    pub logging_in_again: bool,
    pub nat_symmetric: bool,
    pub nat_known: bool,
    pub buddy_connected: bool,
    pub probe_tcp: Option<TcpProbe>,
    pub probe_udp: Option<bool>,
    /// The server would have probed, but this address had used its checks
    /// for the hour.
    pub probe_rate_limited: bool,
    /// The server's general limit refused the probe, which passes in a minute.
    pub probe_busy: bool,
    /// How long the network loop has run.
    pub session_secs: u64,
    pub clock_skew_secs: Option<i64>,
    /// Saved ports or UPnP differ from what this session runs on, so a fix
    /// for them only takes effect at a restart.
    pub restart_pending: bool,
    /// The network said how the IP filter stands: whether it is on, and
    /// whether its list is in place. Unknown, the filter has no check.
    pub ip_filter_known: bool,
    pub ip_filter_enabled: bool,
    pub ip_filter_ready: bool,
}

impl Signals {
    /// Whatever answers on our TCP port when Ember could not open it is
    /// another program, often eMule itself, so nothing then says it is open.
    fn tcp_open(&self) -> bool {
        !self.tcp_listen_failed
            && (self.probe_tcp == Some(TcpProbe::Open) || self.kad_tcp == Some(true) || self.low_id == Some(false))
    }

    fn udp_open(&self) -> bool {
        self.probe_udp == Some(true) || self.kad_udp == Some(true)
    }

    /// Nothing has tested the TCP port from outside: no probe, the Kad check
    /// still running, no server ID. A port Ember could not open needs no test.
    fn tcp_untested(&self) -> bool {
        !self.tcp_listen_failed && self.probe_tcp.is_none() && self.kad_tcp.is_none() && self.low_id.is_none()
    }

    /// Something can still test TCP from outside with no change from the
    /// user: the Kad check is running in a session young enough for it to
    /// answer, the probe can run again in a minute, or the session is too
    /// young for Kad or a server to have answered.
    fn tcp_test_pending(&self) -> bool {
        (self.kad_connected && self.kad_tcp.is_none() && self.session_secs < KAD_TCP_CHECK_SECS)
            || self.probe_busy
            || self.session_secs < SETTLING_SECS
    }

    fn online(&self) -> bool {
        self.kad_connected || self.server_connected || self.dht_contacts > 0
    }

    /// The filter is on with no list, past the time a load takes: it is
    /// blocking every peer.
    fn ip_filter_blocking_all(&self) -> bool {
        self.ip_filter_known
            && self.ip_filter_enabled
            && !self.ip_filter_ready
            && self.session_secs >= IP_FILTER_LOAD_SECS
    }
}

/// The verdict, the checks and the ranked fixes, from `s`. Pure, so every
/// combination the doctor can meet is under test.
pub fn assess(s: &Signals) -> (Verdict, Vec<Check>, Vec<&'static str>, Vec<Fix>) {
    use CheckStatus::*;
    let tcp_open = s.tcp_open();
    let udp_open = s.udp_open();
    let verdict = if !s.online() {
        Verdict::Offline
    } else if tcp_open && udp_open {
        Verdict::Reachable
    } else if tcp_open {
        Verdict::Relayed
    } else if s.tcp_untested() && s.tcp_test_pending() {
        Verdict::Checking
    } else if s.tcp_untested() {
        Verdict::Untested
    } else {
        Verdict::Limited
    };
    let settled = matches!(verdict, Verdict::Reachable | Verdict::Relayed | Verdict::Limited);

    let mut checks = Vec::new();
    let mut check = |id, status, detail| checks.push(Check { id, status, detail });
    check(
        "listen_ports",
        if s.tcp_listen_failed { Fail } else if s.udp_port_moved { Warn } else { Pass },
        if s.tcp_listen_failed { "tcp_taken" } else if s.udp_port_moved { "udp_moved" } else { "ok" },
    );
    if s.ip_filter_known {
        if !s.ip_filter_enabled {
            check("ip_filter", Skip, "off");
        } else if s.ip_filter_ready {
            check("ip_filter", Pass, "ok");
        } else if s.ip_filter_blocking_all() {
            check("ip_filter", Fail, "blocking_all");
        } else {
            check("ip_filter", Skip, "loading");
        }
    }
    match s.firewall_rules {
        Some(true) => check("windows_firewall", Pass, "ok"),
        Some(false) => check("windows_firewall", Fail, "missing"),
        None if s.firewall_check_failed => check("windows_firewall", Skip, "check_failed"),
        None => check("windows_firewall", Skip, "not_windows"),
    }
    if s.bound_interface {
        check("upnp", Skip, "bound_interface");
    } else if !s.upnp_enabled {
        check("upnp", Skip, "off");
    } else if s.upnp_stood_down {
        check("upnp", Warn, "stood_down");
    } else if s.upnp_mapped {
        check("upnp", Pass, "mapped");
    } else if s.behind_vpn {
        check("upnp", Skip, "vpn");
    } else {
        check("upnp", Fail, "not_mapped");
    }
    if s.router_behind_nat {
        check("router_wan", Fail, "carrier_nat");
    } else if s.router_wan_known {
        check("router_wan", Pass, "public");
    } else {
        check("router_wan", Skip, "unknown");
    }
    let not_run = if s.probe_rate_limited {
        "rate_limited"
    } else if s.probe_busy {
        "busy"
    } else {
        "not_run"
    };
    match s.probe_tcp {
        Some(TcpProbe::Open) if s.tcp_listen_failed => check("outside_tcp", Warn, "another_program"),
        Some(TcpProbe::Open) => check("outside_tcp", Pass, "open"),
        Some(TcpProbe::Closed) => check("outside_tcp", Fail, "closed"),
        Some(TcpProbe::Timeout) => check("outside_tcp", Fail, "filtered"),
        None => check("outside_tcp", Skip, not_run),
    }
    match s.probe_udp {
        Some(true) => check("outside_udp", Pass, "open"),
        Some(false) => check("outside_udp", Fail, "filtered"),
        None => check("outside_udp", Skip, not_run),
    }
    match (s.kad_tcp, s.kad_udp) {
        (Some(true), Some(true)) => check("kad_firewall", Pass, "open"),
        (None, None) if !s.kad_connected => check("kad_firewall", Skip, "not_connected"),
        (None, None) => check("kad_firewall", Skip, "checking"),
        (Some(false), _) | (_, Some(false)) => check("kad_firewall", Fail, "firewalled"),
        _ => check("kad_firewall", Warn, "partly"),
    }
    match s.low_id {
        Some(false) => check("server_id", Pass, "high_id"),
        Some(true) if s.logging_in_again => check("server_id", Skip, "logging_in_again"),
        Some(true) => check("server_id", Fail, "low_id"),
        None => check("server_id", Skip, "not_connected"),
    }
    if !s.nat_known {
        check("nat_type", Skip, "unknown");
    } else if s.nat_symmetric {
        check("nat_type", Warn, "symmetric");
    } else {
        check("nat_type", Pass, "ok");
    }
    let (status, detail) = if s.dht_contacts > 0 {
        (Pass, "ok")
    } else if s.session_secs < EMBER_JOIN_SECS {
        (Skip, "checking")
    } else {
        (Fail, "no_contacts")
    };
    check("ember_dht", status, detail);
    match s.clock_skew_secs {
        Some(skew) if skew.abs() > CLOCK_SKEW_WARN_SECS => check("clock", Warn, "skewed"),
        Some(_) => check("clock", Pass, "ok"),
        None => check("clock", Skip, "unknown"),
    }

    // What Ember already does when peers cannot reach us directly, once
    // something has shown that they cannot.
    let mut helping = Vec::new();
    if settled && !(tcp_open && udp_open) {
        helping.push("relay");
        if s.buddy_connected {
            helping.push("buddy");
        }
        if !s.nat_symmetric {
            helping.push("punch");
        }
    }

    // Most likely first, at most three. Port forwarding is never suggested
    // where it cannot work: behind a carrier's NAT, or behind a VPN, nor
    // before anything has shown that the port is closed.
    // A change already saved and waiting on a restart comes first, and the
    // port and router fixes wait for it: judged against this session, they
    // would only say again what the saved change is about to change.
    // A router whose own WAN address is private or carrier-grade is behind
    // another NAT for certain, whatever the verdict and whatever is saved, so
    // that is said wherever peers do not already reach us.
    let mut fixes = Vec::new();
    // Ahead of everything: while it lasts, no other fix can show.
    if s.ip_filter_blocking_all() {
        fixes.push(Fix { id: "ip_filter", action: Some("download_ip_filter") });
    }
    if s.restart_pending {
        fixes.push(Fix { id: "restart", action: None });
    }
    if s.tcp_listen_failed && !s.restart_pending {
        fixes.push(Fix { id: "port_in_use", action: Some("move_ports") });
    }
    if s.firewall_rules == Some(false) {
        // Adding them needs the desktop app's window for the UAC prompt.
        let action = cfg!(feature = "desktop").then_some("add_firewall_rules");
        fixes.push(Fix { id: "windows_firewall", action });
    }
    let unreachable = !(tcp_open && udp_open);
    if unreachable && s.router_behind_nat {
        fixes.push(Fix { id: "carrier_nat", action: None });
    } else if unreachable && settled && !s.restart_pending {
        // A forward the router did make still counts behind a VPN: a client
        // that tunnels only some programs can leave Ember outside it.
        if s.bound_interface {
            fixes.push(Fix { id: "bound_interface", action: None });
        } else if s.upnp_stood_down || (s.behind_vpn && !s.upnp_mapped) {
            fixes.push(Fix { id: "vpn", action: None });
        } else if !s.upnp_enabled {
            fixes.push(Fix { id: "enable_upnp", action: Some("enable_upnp") });
        } else if !s.upnp_mapped {
            fixes.push(Fix { id: "router_upnp", action: Some("retry_upnp") });
            fixes.push(Fix { id: "forward_ports", action: None });
        } else {
            fixes.push(Fix { id: "forward_ports", action: None });
        }
    }
    match verdict {
        Verdict::Offline => fixes.push(Fix { id: "offline", action: Some("recheck") }),
        Verdict::Checking => fixes.push(Fix { id: "checking", action: Some("recheck") }),
        Verdict::Untested => fixes.push(Fix { id: "untested", action: None }),
        _ => {}
    }
    if s.clock_skew_secs.is_some_and(|skew| skew.abs() > CLOCK_SKEW_WARN_SECS) {
        fixes.push(Fix { id: "clock", action: None });
    }
    fixes.truncate(3);
    (verdict, checks, helping, fixes)
}

/// The router's WAN address, when it named one a host can hold. A router
/// with its own uplink down, or a range extender, reports 0.0.0.0, and
/// `0/8`, loopback, multicast and `240/4` are no interface's address, so
/// none of them says anything about the network beyond it.
fn router_wan(text: &str) -> Option<Ipv4Addr> {
    let wan: Ipv4Addr = text.parse().ok()?;
    let a = wan.octets()[0];
    (a != 0 && !wan.is_loopback() && a < 224).then_some(wan)
}

/// Whether the router's WAN address means it is itself behind another NAT:
/// private, carrier-grade (100.64/10), DS-Lite's 192.0.0.0/24, or an address
/// no public network hands out. `wan` is one [`router_wan`] accepted.
fn behind_another_nat(wan: Ipv4Addr) -> bool {
    let [a, b, c, _] = wan.octets();
    wan.is_private()
        || wan.is_link_local()
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..20).contains(&b))
}

/// This computer's address on the local network: the source address the OS
/// would use to reach the internet. Nothing is sent.
fn lan_ip() -> String {
    crate::net_bind::std_udp(0)
        .and_then(|socket| {
            socket.connect("192.0.2.1:9")?;
            socket.local_addr()
        })
        .map(|addr| addr.ip())
        .ok()
        .filter(|ip| !ip.is_unspecified())
        .map(|ip| ip.to_string())
        .unwrap_or_default()
}

fn status_of(text: &str) -> Option<bool> {
    match text {
        "Open" => Some(true),
        "Firewalled" => Some(false),
        _ => None,
    }
}

async fn network_stats(state: &AppState) -> Result<NetworkStats, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetNetworkStatsSnapshot { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "doctor_failed", "Could not read the network state").await
}

/// The ports this session runs on, which a saved change only replaces at a
/// restart: `(tcp, bound udp, configured udp, upnp)`. Saved settings stand in
/// for a network loop too old to say.
fn session_ports(stats: &NetworkStats, settings: &crate::types::AppSettings) -> (u16, u16, u16, bool) {
    if stats.session_tcp_port == 0 {
        let bound = if stats.bound_udp_port != 0 { stats.bound_udp_port } else { settings.udp_port };
        return (settings.tcp_port, bound, settings.udp_port, settings.upnp_enabled);
    }
    let bound = if stats.bound_udp_port != 0 { stats.bound_udp_port } else { stats.session_udp_port };
    (stats.session_tcp_port, bound, stats.session_udp_port, stats.session_upnp_enabled)
}

/// The ports the outside-in probe dials: the ones peers are told to dial,
/// since a probe of any other port says nothing about whether they get
/// through. The local ports stand in for a network loop too old to say.
fn probe_ports(stats: &NetworkStats, tcp_port: u16, bound_udp: u16) -> (u16, u16) {
    let or = |advertised: u16, local: u16| if advertised != 0 { advertised } else { local };
    (or(stats.advertised_tcp_port, tcp_port), or(stats.advertised_udp_port, bound_udp))
}

/// What gathering found besides the signals.
struct Gathered {
    signals: Signals,
    stats: NetworkStats,
    /// The ports to forward and to name: the ones this computer listens on.
    tcp_port: u16,
    udp_port: u16,
    probed: bool,
}

/// Whether the IP filter is on, and whether its list is in place; `None`
/// when the network does not answer, so the check says nothing it cannot know.
async fn ip_filter_state(state: &AppState) -> Option<(bool, bool)> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    // In the order the ranges are kept, so the page asked for costs no sort.
    state
        .network_tx
        .try_send(NetworkCommand::GetIpFilterStats {
            query: String::new(),
            sort: "range".to_string(),
            sort_asc: true,
            offset: 0,
            limit: 1,
            tx,
        })
        .ok()?;
    let stats = tokio::time::timeout(std::time::Duration::from_secs(5), rx).await.ok()?.ok()?;
    Some((stats.enabled, stats.ranges_ready))
}

fn kad_live(stats: &NetworkStats) -> bool {
    stats.status == crate::types::NetworkStatus::Connected
        && stats.kad_heard_secs_ago.is_none_or(|secs| secs < KAD_HEARD_WITHIN_SECS)
}

/// Read every signal, running the outside-in probe when `probe` is set.
async fn gather(state: &AppState, probe: bool) -> Result<Gathered, String> {
    let stats = network_stats(state).await?;
    let settings = state.config.read().await.settings.clone();
    let (tcp_port, bound_udp, session_udp, upnp_enabled) = session_ports(&stats, &settings);
    let (probe_tcp, probe_udp) = probe_ports(&stats, tcp_port, bound_udp);
    let wan = router_wan(&stats.upnp_wan_ip);

    // Read after the probe, which spends its time waiting on the server.
    #[cfg(target_os = "windows")]
    let firewall_check = {
        let (tcp, udp, quic) = (tcp_port, bound_udp, stats.quic_udp_port);
        tokio::task::spawn_blocking(move || crate::security::firewall::rules_in_place(tcp, udp, quic))
    };

    let mut signals = Signals {
        kad_connected: kad_live(&stats),
        server_connected: stats.server_status == "connected",
        dht_contacts: stats.ember_dht_verified_contacts,
        tcp_listen_failed: stats.tcp_listen_failed,
        udp_port_moved: bound_udp != session_udp,
        upnp_enabled,
        upnp_mapped: stats.upnp_mapped,
        upnp_stood_down: stats.upnp_stood_down,
        bound_interface: stats.interface_bound,
        behind_vpn: crate::vpn::default_route_is_vpn().unwrap_or(false),
        router_behind_nat: wan.is_some_and(behind_another_nat),
        router_wan_known: wan.is_some(),
        kad_tcp: status_of(&stats.tcp_status),
        kad_udp: status_of(&stats.udp_status),
        low_id: stats.ed2k_low_id,
        nat_symmetric: stats.nat_type == "Symmetric",
        nat_known: !stats.nat_type.is_empty() && stats.nat_type != "Unknown",
        // `connected:<buddy id>` once its id is known.
        buddy_connected: stats.buddy_status.starts_with("connected"),
        restart_pending: settings.tcp_port != tcp_port
            || settings.udp_port != session_udp
            || settings.upnp_enabled != upnp_enabled,
        session_secs: stats.session_age_secs,
        ..Signals::default()
    };
    if let Some((enabled, ready)) = ip_filter_state(state).await {
        (signals.ip_filter_known, signals.ip_filter_enabled, signals.ip_filter_ready) = (true, enabled, ready);
    }

    let mut probed = false;
    if probe {
        use crate::network::rendezvous::Reachability;
        let url = crate::commands::channels::rendezvous_url(state).await;
        // Also kept as the network's outside verdict, so a check run here
        // tells Ember whether peers can reach it, as the background one does.
        match crate::network::reachability::outside_in_probe(&url, probe_tcp, probe_udp).await {
            // Ember listens on IPv4 only: an answer about another address
            // says nothing about the ports peers reach.
            Ok((Reachability::Probed(answer), udp_arrived)) if answer.ip.parse::<Ipv4Addr>().is_ok() => {
                probed = true;
                signals.probe_tcp = Some(match answer.tcp.as_str() {
                    "open" => TcpProbe::Open,
                    "closed" => TcpProbe::Closed,
                    _ => TcpProbe::Timeout,
                });
                signals.probe_udp = udp_arrived;
                if answer.server_time > 0 {
                    signals.clock_skew_secs = Some(chrono::Utc::now().timestamp() - answer.server_time);
                }
            }
            Ok((Reachability::RateLimited, _)) => signals.probe_rate_limited = true,
            Ok((Reachability::Busy, _)) => signals.probe_busy = true,
            Ok((Reachability::Declined { server_time }, _)) if server_time > 0 => {
                signals.clock_skew_secs = Some(chrono::Utc::now().timestamp() - server_time);
            }
            _ => {}
        }
    }
    #[cfg(target_os = "windows")]
    {
        signals.firewall_rules = firewall_check.await.ok().flatten();
        signals.firewall_check_failed = signals.firewall_rules.is_none();
    }
    Ok(Gathered { signals, stats, tcp_port, udp_port: bound_udp, probed })
}

/// Run every check and say what they mean.
#[ember_macros::command]
pub async fn run_connection_check(state: crate::host::State<'_, AppState>) -> Result<ConnectionReport, String> {
    let mut gathered = gather(&state, true).await?;
    // The outside test reached the TCP port the server would test, so a LowID
    // is from before whatever opened it, and lasts until a login asks again.
    let s = &gathered.signals;
    if s.low_id == Some(true) && s.probe_tcp == Some(TcpProbe::Open) && !s.tcp_listen_failed {
        gathered.signals.logging_in_again = log_in_again(&state, false).await;
    }
    let (verdict, checks, helping, fixes) = assess(&gathered.signals);
    Ok(ConnectionReport {
        verdict,
        checks,
        helping,
        fixes,
        tcp_port: gathered.tcp_port,
        udp_port: gathered.udp_port,
        lan_ip: lan_ip(),
        public_ip: gathered.stats.external_ip,
        probed: gathered.probed,
    })
}

/// Do one of the fixes a report offered. `move_ports` and `enable_upnp` are
/// settings the page changes itself; these are the ones that need the backend.
#[ember_macros::command]
pub async fn connection_doctor_action(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    action: String,
) -> Result<bool, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    match action.as_str() {
        "retry_upnp" => {
            crate::network::UPNP_RETRY_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok(true)
        }
        "recheck" => {
            // A server that gave a LowID tests the port only at a login, so
            // checking again logs in again too.
            let low_id = network_stats(&state).await?.ed2k_low_id == Some(true);
            let logged_in_again = low_id && log_in_again(&state, false).await;
            let (tx, rx) = tokio::sync::oneshot::channel();
            state
                .network_tx
                .try_send(NetworkCommand::RecheckFirewall { tx })
                .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
            match await_reply(rx, "doctor_failed", "Could not start the checks again").await? {
                Ok(_) => Ok(true),
                // Kad had nobody to ask, but the server is testing the port.
                Err(_) if logged_in_again => Ok(true),
                Err(e) => Err(e),
            }
        }
        // Elevation needs a window to own its prompt, which only the
        // desktop app has.
        #[cfg(all(target_os = "windows", feature = "desktop"))]
        "add_firewall_rules" => {
            // The ports the check looked for: the ones this session listens on.
            let stats = network_stats(&state).await?;
            let settings = state.config.read().await.settings.clone();
            let (tcp, udp, _, _) = session_ports(&stats, &settings);
            let quic = stats.quic_udp_port;
            // The permission prompt belongs to this window, so it opens in
            // front of Ember rather than behind it.
            let owner = window.hwnd().map(|hwnd| hwnd.0 as isize).unwrap_or(0);
            let added = tokio::task::spawn_blocking(move || {
                crate::security::firewall::add_rules_elevated(tcp, udp, quic, owner)
            })
            .await
            .map_err(|e| coded_ctx("doctor_failed", "Task error", e))?;
            if added {
                retest_ports(&state, stats.ed2k_low_id == Some(true)).await;
            }
            Ok(added)
        }
        _ => Err(coded("doctor_unknown_action", "That fix is not available here")),
    }
}

/// Have the ports tested again once rules let peers in: Kad's firewall check
/// answers within a minute, and an eD2K server that gave a LowID (`low_id`)
/// only hands out another ID at a fresh login, so that one logs in again.
#[cfg(all(target_os = "windows", feature = "desktop"))]
async fn retest_ports(state: &AppState, low_id: bool) {
    let (tx, _) = tokio::sync::oneshot::channel();
    let _ = state.network_tx.try_send(NetworkCommand::RecheckFirewall { tx });
    if low_id {
        // New rules are exactly what a fresh login has to see, so they are
        // not held back by the pause between checks.
        log_in_again(state, true).await;
    }
}

/// How long after one login the doctor asks for another. A LowID that a fresh
/// login does not clear is a real finding; logging in on every check hid it
/// behind "logging in again" and dropped the server connection each time.
const RELOGIN_PAUSE: std::time::Duration = std::time::Duration::from_secs(5 * 60);

static LAST_RELOGIN: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// Run `ask` if a login may be asked for now, and record the login only when
/// `ask` says it went out, so a login that could not be queued does not hold
/// back the next one. `force` skips the pause but still records the login.
fn take_relogin_slot(force: bool, ask: impl FnOnce() -> bool) -> bool {
    let mut last = LAST_RELOGIN.lock().unwrap_or_else(|e| e.into_inner());
    if !force && last.is_some_and(|at| at.elapsed() < RELOGIN_PAUSE) {
        return false;
    }
    let asked = ask();
    if asked {
        *last = Some(std::time::Instant::now());
    }
    asked
}

/// Log in to the eD2K server we are on again, which is when a server tests our
/// port and hands out an ID. Returns whether a login was asked for; at most one
/// per [`RELOGIN_PAUSE`] unless `force`.
async fn log_in_again(state: &AppState, force: bool) -> bool {
    let (tx, rx) = tokio::sync::oneshot::channel();
    if state.network_tx.try_send(NetworkCommand::GetConnectedServerSnapshot { tx }).is_err() {
        return false;
    }
    let Ok(Some(server)) = rx.await else {
        return false;
    };
    take_relogin_slot(force, || {
        let (tx, _) = tokio::sync::oneshot::channel();
        state
            .network_tx
            .try_send(NetworkCommand::ConnectToServer { ip: server.ip, port: server.port, tx })
            .is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ember_is_still_joining_before_it_has_no_contacts() {
        let line = |dht_contacts, session_secs| {
            let (_, checks, _, _) = assess(&Signals { dht_contacts, session_secs, ..reachable() });
            checks.into_iter().find(|c| c.id == "ember_dht").map(|c| (c.status, c.detail))
        };
        assert_eq!(line(0, EMBER_JOIN_SECS - 1), Some((CheckStatus::Skip, "checking")));
        assert_eq!(line(0, EMBER_JOIN_SECS), Some((CheckStatus::Fail, "no_contacts")));
        assert_eq!(line(1, 0), Some((CheckStatus::Pass, "ok")));
    }

    #[test]
    fn kad_shows_we_are_online_only_while_it_is_heard() {
        let heard = |kad_heard_secs_ago| NetworkStats {
            status: crate::types::NetworkStatus::Connected,
            kad_heard_secs_ago,
            ..NetworkStats::default()
        };
        assert!(kad_live(&heard(Some(KAD_HEARD_WITHIN_SECS - 1))));
        assert!(!kad_live(&heard(Some(KAD_HEARD_WITHIN_SECS))));
        assert!(kad_live(&heard(None)));
        assert!(!kad_live(&NetworkStats { status: crate::types::NetworkStatus::Disconnected, ..heard(Some(1)) }));
    }

    /// A LowID a fresh login did not clear stays on screen as a finding: the
    /// next check inside the pause does not log in again and hide it.
    #[test]
    fn a_second_login_waits_out_the_pause_unless_forced() {
        *LAST_RELOGIN.lock().unwrap() = None;
        assert!(!take_relogin_slot(false, || false), "a login that was not queued");
        assert!(take_relogin_slot(false, || true), "does not hold back the first that is");
        assert!(!take_relogin_slot(false, || true), "a second check inside the pause does not log in");
        assert!(take_relogin_slot(true, || true), "new firewall rules still get their login");
        *LAST_RELOGIN.lock().unwrap() = Some(std::time::Instant::now() - RELOGIN_PAUSE);
        assert!(take_relogin_slot(false, || true), "after the pause a check logs in again");
        *LAST_RELOGIN.lock().unwrap() = None;
    }

    fn reachable() -> Signals {
        Signals {
            kad_connected: true,
            dht_contacts: 12,
            firewall_rules: Some(true),
            upnp_enabled: true,
            upnp_mapped: true,
            router_wan_known: true,
            kad_tcp: Some(true),
            kad_udp: Some(true),
            low_id: Some(false),
            nat_known: true,
            probe_tcp: Some(TcpProbe::Open),
            probe_udp: Some(true),
            session_secs: 20 * 60,
            clock_skew_secs: Some(2),
            ip_filter_known: true,
            ip_filter_enabled: true,
            ip_filter_ready: true,
            ..Signals::default()
        }
    }

    /// An IP filter that is on with no list blocks every peer: once a load has
    /// had its time, that is the first thing the doctor says and offers to
    /// fix. Before then the list may still be loading, and with no answer
    /// from the network the filter has no check at all.
    #[test]
    fn an_ip_filter_with_no_list_is_named_first() {
        let blocking = Signals { ip_filter_ready: false, session_secs: IP_FILTER_LOAD_SECS, ..reachable() };
        let (_, checks, _, fixes) = assess(&blocking);
        assert!(checks.contains(&Check { id: "ip_filter", status: CheckStatus::Fail, detail: "blocking_all" }));
        assert_eq!(fixes[0], Fix { id: "ip_filter", action: Some("download_ip_filter") });

        let loading = Signals { session_secs: IP_FILTER_LOAD_SECS - 1, ..blocking.clone() };
        assert!(!fix_ids(&loading).contains(&"ip_filter"));
        assert!(assess(&loading).1.contains(&Check { id: "ip_filter", status: CheckStatus::Skip, detail: "loading" }));

        let off = Signals { ip_filter_enabled: false, ..reachable() };
        for (fine, detail) in [(reachable(), "ok"), (off, "off")] {
            assert!(!fix_ids(&fine).contains(&"ip_filter"));
            assert!(assess(&fine).1.iter().any(|c| c.id == "ip_filter" && c.detail == detail));
        }

        let unknown = Signals { ip_filter_known: false, ..blocking };
        assert!(!fix_ids(&unknown).contains(&"ip_filter"));
        assert!(!assess(&unknown).1.iter().any(|c| c.id == "ip_filter"), "no answer is no check");
    }

    fn fix_ids(s: &Signals) -> Vec<&'static str> {
        assess(s).3.into_iter().map(|fix| fix.id).collect()
    }

    #[test]
    fn a_reachable_computer_is_told_so_and_offered_nothing() {
        let (verdict, checks, helping, fixes) = assess(&reachable());
        assert_eq!(verdict, Verdict::Reachable);
        assert!(checks.iter().all(|c| c.status == CheckStatus::Pass), "{checks:?}");
        assert!(helping.is_empty() && fixes.is_empty());
    }

    #[test]
    fn closed_udp_alone_is_relayed_and_names_what_ember_does_about_it() {
        let s = Signals { kad_udp: Some(false), probe_udp: Some(false), buddy_connected: true, ..reachable() };
        let (verdict, _, helping, _) = assess(&s);
        assert_eq!(verdict, Verdict::Relayed);
        assert_eq!(helping, vec!["relay", "buddy", "punch"]);
    }

    #[test]
    fn a_firewalled_computer_is_limited_and_gets_the_likeliest_fix_first() {
        let closed = Signals {
            kad_tcp: Some(false),
            kad_udp: Some(false),
            low_id: Some(true),
            probe_tcp: Some(TcpProbe::Timeout),
            probe_udp: Some(false),
            upnp_mapped: false,
            ..reachable()
        };
        assert_eq!(assess(&closed).0, Verdict::Limited);
        assert_eq!(fix_ids(&closed), vec!["router_upnp", "forward_ports"]);

        let no_rules = Signals { firewall_rules: Some(false), ..closed.clone() };
        assert_eq!(fix_ids(&no_rules), vec!["windows_firewall", "router_upnp", "forward_ports"]);

        let upnp_off = Signals { upnp_enabled: false, ..closed.clone() };
        assert_eq!(fix_ids(&upnp_off), vec!["enable_upnp"]);
    }

    #[test]
    fn port_forwarding_is_never_advised_where_it_cannot_work() {
        let closed = Signals {
            kad_tcp: Some(false),
            low_id: Some(true),
            probe_tcp: Some(TcpProbe::Timeout),
            ..reachable()
        };
        let cgnat = Signals { router_behind_nat: true, ..closed.clone() };
        assert_eq!(fix_ids(&cgnat), vec!["carrier_nat"]);
        let vpn = Signals { upnp_stood_down: true, ..closed };
        assert_eq!(fix_ids(&vpn), vec!["vpn"]);
    }

    /// On a chosen interface UPnP never runs, whatever Settings says, so
    /// neither turning it on nor asking the router again is offered.
    #[test]
    fn on_a_chosen_interface_upnp_is_not_offered() {
        let closed = Signals {
            kad_tcp: Some(false),
            low_id: Some(true),
            probe_tcp: Some(TcpProbe::Timeout),
            upnp_mapped: false,
            bound_interface: true,
            ..reachable()
        };
        let (_, checks, _, _) = assess(&closed);
        let upnp = checks.iter().find(|c| c.id == "upnp").expect("a UPnP line");
        assert_eq!((upnp.status, upnp.detail), (CheckStatus::Skip, "bound_interface"));
        assert_eq!(fix_ids(&closed), vec!["bound_interface"]);
        let upnp_off = Signals { upnp_enabled: false, ..closed };
        assert_eq!(fix_ids(&upnp_off), vec!["bound_interface"]);
    }

    /// A LowID the outside test contradicts is from before the port opened:
    /// the server line says a login is asking again rather than failing, and
    /// the verdict follows the probe.
    #[test]
    fn a_low_id_from_before_the_port_opened_is_not_a_failure_while_logging_in_again() {
        let stale = Signals { low_id: Some(true), logging_in_again: true, ..reachable() };
        let (verdict, checks, _, fixes) = assess(&stale);
        assert_eq!(verdict, Verdict::Reachable);
        let server = checks.iter().find(|c| c.id == "server_id").expect("a server line");
        assert_eq!((server.status, server.detail), (CheckStatus::Skip, "logging_in_again"));
        assert!(fixes.is_empty());

        let still_low = Signals { low_id: Some(true), ..reachable() };
        let (_, checks, _, _) = assess(&still_low);
        assert!(checks.iter().any(|c| c.id == "server_id" && c.status == CheckStatus::Fail));
    }

    /// Behind a VPN no router answers UPnP, which is how it should be, so
    /// that is neither a failure nor a reason to visit the router: the VPN's
    /// own port forwarding is. The Windows rules still come first.
    #[test]
    fn behind_a_vpn_upnp_is_not_a_failure_and_the_vpn_is_the_fix() {
        let tunnelled = Signals {
            kad_tcp: Some(false),
            kad_udp: Some(false),
            low_id: Some(true),
            probe_tcp: Some(TcpProbe::Timeout),
            probe_udp: Some(false),
            upnp_mapped: false,
            behind_vpn: true,
            firewall_rules: Some(false),
            ..reachable()
        };
        let (_, checks, _, _) = assess(&tunnelled);
        let upnp = checks.iter().find(|c| c.id == "upnp").expect("a UPnP line");
        assert_eq!((upnp.status, upnp.detail), (CheckStatus::Skip, "vpn"));
        assert_eq!(fix_ids(&tunnelled), vec!["windows_firewall", "vpn"]);

        let upnp_off = Signals { upnp_enabled: false, ..tunnelled.clone() };
        assert_eq!(fix_ids(&upnp_off), vec!["windows_firewall", "vpn"], "turning UPnP on would not help");

        // Some VPN clients tunnel only chosen programs, and a forward the
        // router made for Ember outside the tunnel is real.
        let split = Signals { upnp_mapped: true, ..tunnelled };
        let (_, checks, _, _) = assess(&split);
        assert!(checks.iter().any(|c| c.id == "upnp" && c.status == CheckStatus::Pass));
        assert_eq!(fix_ids(&split), vec!["windows_firewall", "forward_ports"]);
    }

    /// Whatever answers on a port Ember could not open is another program,
    /// so the probe, HighID and Kad finding it open say nothing about Ember.
    #[test]
    fn a_port_another_program_holds_is_never_called_reachable() {
        let taken = Signals { tcp_listen_failed: true, ..reachable() };
        let (verdict, checks, _, fixes) = assess(&taken);
        assert_eq!(verdict, Verdict::Limited);
        assert!(checks.iter().any(|c| c.id == "outside_tcp" && c.detail == "another_program"));
        assert_eq!(fixes[0].id, "port_in_use");
    }

    /// A saved change waiting on a restart is what to do next, and the port
    /// and router fixes, judged against this session, wait for it.
    #[test]
    fn a_change_waiting_on_a_restart_comes_before_anything_it_would_change() {
        let closed = Signals {
            kad_tcp: Some(false),
            low_id: Some(true),
            probe_tcp: Some(TcpProbe::Timeout),
            upnp_enabled: false,
            restart_pending: true,
            ..reachable()
        };
        assert_eq!(fix_ids(&closed), vec!["restart"]);
        let taken = Signals { tcp_listen_failed: true, restart_pending: true, ..reachable() };
        assert_eq!(fix_ids(&taken), vec!["restart"]);
    }

    #[test]
    fn a_check_the_server_would_not_run_this_hour_says_so() {
        let s = Signals { probe_tcp: None, probe_udp: None, probe_rate_limited: true, ..reachable() };
        let (_, checks, _, _) = assess(&s);
        assert!(checks.iter().any(|c| c.id == "outside_tcp" && c.detail == "rate_limited"));
        assert!(checks.iter().any(|c| c.id == "outside_udp" && c.detail == "rate_limited"));
    }

    #[test]
    fn a_taken_port_comes_first_and_offline_is_its_own_verdict() {
        let taken = Signals { tcp_listen_failed: true, ..reachable() };
        assert_eq!(fix_ids(&taken)[0], "port_in_use");
        let offline = Signals {
            kad_connected: false,
            server_connected: false,
            dht_contacts: 0,
            ..Signals::default()
        };
        assert_eq!(assess(&offline).0, Verdict::Offline);
        assert_eq!(fix_ids(&offline), vec!["offline"]);
    }

    #[test]
    fn a_clock_far_off_is_reported_and_a_little_drift_is_not() {
        let off = Signals { clock_skew_secs: Some(-900), ..reachable() };
        assert_eq!(fix_ids(&off), vec!["clock"]);
        let drift = Signals { clock_skew_secs: Some(40), ..reachable() };
        assert!(fix_ids(&drift).is_empty());
    }

    #[test]
    fn without_the_probe_the_kad_and_server_results_decide() {
        let s = Signals { probe_tcp: None, probe_udp: None, ..reachable() };
        let (verdict, checks, _, _) = assess(&s);
        assert_eq!(verdict, Verdict::Reachable);
        assert!(checks.iter().any(|c| c.id == "outside_tcp" && c.status == CheckStatus::Skip));
    }

    #[test]
    fn carrier_grade_and_private_wan_addresses_are_told_apart_from_public_ones() {
        assert!(behind_another_nat("100.64.1.2".parse().unwrap()));
        assert!(behind_another_nat("100.127.255.1".parse().unwrap()));
        assert!(behind_another_nat("192.168.0.2".parse().unwrap()));
        assert!(behind_another_nat("10.1.2.3".parse().unwrap()));
        assert!(behind_another_nat("192.0.0.2".parse().unwrap()), "DS-Lite");
        assert!(behind_another_nat("198.18.0.1".parse().unwrap()));
        assert!(!behind_another_nat("100.128.0.1".parse().unwrap()));
        assert!(!behind_another_nat("203.0.113.5".parse().unwrap()));
        assert!(!behind_another_nat("192.0.2.1".parse().unwrap()));
    }

    /// A router with its uplink down, or an extender, says 0.0.0.0: that is
    /// no WAN address, not a carrier's NAT.
    #[test]
    fn a_wan_address_no_interface_holds_is_unknown_not_carrier_nat() {
        for nonsense in ["0.0.0.0", "0.1.2.3", "127.0.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "", "x"] {
            assert_eq!(router_wan(nonsense), None, "{nonsense}");
        }
        assert_eq!(router_wan("100.64.1.2"), Some(Ipv4Addr::new(100, 64, 1, 2)));
        assert_eq!(router_wan("203.0.113.5"), Some(Ipv4Addr::new(203, 0, 113, 5)));

        let wan_down = Signals { router_wan_known: false, router_behind_nat: false, ..reachable() };
        let (_, checks, _, _) = assess(&wan_down);
        assert!(checks.iter().any(|c| c.id == "router_wan" && c.status == CheckStatus::Skip && c.detail == "unknown"));
    }

    /// With nothing yet tested from outside, the doctor says so instead of
    /// calling the port closed, and sends no one to their router.
    #[test]
    fn with_no_tcp_evidence_yet_the_verdict_is_still_checking_and_no_router_fix_is_offered() {
        let untested = Signals {
            server_connected: false,
            kad_tcp: None,
            kad_udp: None,
            low_id: None,
            probe_tcp: None,
            probe_udp: None,
            ..reachable()
        };
        let (verdict, _, helping, _) = assess(&untested);
        assert_eq!(verdict, Verdict::Checking);
        assert!(helping.is_empty());
        assert_eq!(assess(&untested).3, vec![Fix { id: "checking", action: Some("recheck") }]);

        for upnp in [
            Signals { upnp_mapped: false, ..untested.clone() },
            Signals { upnp_enabled: false, ..untested.clone() },
        ] {
            assert_eq!(fix_ids(&upnp), vec!["checking"]);
        }
        // UDP already known either way does not settle TCP.
        assert_eq!(assess(&Signals { probe_udp: Some(true), ..untested.clone() }).0, Verdict::Checking);
        assert_eq!(assess(&Signals { kad_udp: Some(false), ..untested.clone() }).0, Verdict::Checking);
        // What is already certain still comes first.
        let no_rules = Signals { firewall_rules: Some(false), ..untested.clone() };
        assert_eq!(fix_ids(&no_rules), vec!["windows_firewall", "checking"]);
    }

    /// Online over the Ember network alone, past the first minutes, with no
    /// probe answer: nothing will test TCP as things stand.
    fn nothing_left_to_test() -> Signals {
        Signals {
            kad_connected: false,
            server_connected: false,
            kad_tcp: None,
            kad_udp: None,
            low_id: None,
            probe_tcp: None,
            probe_udp: None,
            ..reachable()
        }
    }

    /// "Still checking" lasts only while something can still test TCP
    /// without the user: Kad connected with its check running in the first
    /// half hour, a probe the server was only too busy for, or a session in
    /// its first minutes.
    #[test]
    fn checking_lasts_only_while_something_can_still_test_tcp() {
        let idle = nothing_left_to_test();
        assert_eq!(assess(&idle).0, Verdict::Untested);
        for pending in [
            Signals { kad_connected: true, ..idle.clone() },
            Signals { kad_connected: true, session_secs: KAD_TCP_CHECK_SECS - 1, ..idle.clone() },
            Signals { probe_busy: true, ..idle.clone() },
            Signals { session_secs: 60, ..idle.clone() },
            Signals { session_secs: SETTLING_SECS - 1, ..idle.clone() },
        ] {
            assert_eq!(assess(&pending).0, Verdict::Checking, "{pending:?}");
        }
        assert_eq!(assess(&Signals { session_secs: SETTLING_SECS, ..idle.clone() }).0, Verdict::Untested);
        for late in [KAD_TCP_CHECK_SECS, 6 * 3600] {
            let kad_silent = Signals { kad_connected: true, session_secs: late, ..idle.clone() };
            assert_eq!(assess(&kad_silent).0, Verdict::Untested, "a Kad check with no answer by {late} s");
        }
        // A UDP finding says nothing about TCP, nor does a used-up probe.
        assert_eq!(assess(&Signals { kad_udp: Some(true), ..idle.clone() }).0, Verdict::Untested);
        assert_eq!(assess(&Signals { probe_rate_limited: true, ..idle }).0, Verdict::Untested);
    }

    /// Untested says so honestly: nothing shows the port closed, so nothing
    /// is listed as handled and no router step is offered, and the Kad check
    /// reads as not connected rather than still running.
    #[test]
    fn an_untested_connection_gets_no_router_steps_and_is_told_how_to_get_tested() {
        let idle = nothing_left_to_test();
        let (verdict, checks, helping, fixes) = assess(&idle);
        assert_eq!(verdict, Verdict::Untested);
        assert!(helping.is_empty());
        assert_eq!(fixes, vec![Fix { id: "untested", action: None }]);
        assert!(checks.iter().any(|c| c.id == "kad_firewall" && c.detail == "not_connected"));
        for upnp in [
            Signals { upnp_mapped: false, ..idle.clone() },
            Signals { upnp_enabled: false, ..idle.clone() },
            Signals { upnp_stood_down: true, ..idle.clone() },
        ] {
            assert_eq!(fix_ids(&upnp), vec!["untested"]);
        }
        let no_rules = Signals { firewall_rules: Some(false), ..idle };
        assert_eq!(fix_ids(&no_rules), vec!["windows_firewall", "untested"]);
    }

    /// A router behind another NAT is known for certain, so that is said
    /// whatever the verdict, except where peers already reach us.
    #[test]
    fn carrier_nat_is_said_whatever_the_verdict() {
        let checking = Signals {
            server_connected: false,
            kad_tcp: None,
            kad_udp: None,
            low_id: None,
            probe_tcp: None,
            probe_udp: None,
            router_behind_nat: true,
            ..reachable()
        };
        assert_eq!(assess(&checking).0, Verdict::Checking);
        assert_eq!(fix_ids(&checking), vec!["carrier_nat", "checking"]);
        let untested = Signals { router_behind_nat: true, ..nothing_left_to_test() };
        assert_eq!(fix_ids(&untested), vec!["carrier_nat", "untested"]);
        let offline = Signals { router_behind_nat: true, ..Signals::default() };
        assert_eq!(fix_ids(&offline), vec!["carrier_nat", "offline"]);
        let waiting = Signals { kad_tcp: Some(false), router_behind_nat: true, restart_pending: true, ..checking };
        assert_eq!(fix_ids(&waiting), vec!["restart", "carrier_nat"]);
        let reachable = Signals { router_behind_nat: true, ..reachable() };
        assert!(!fix_ids(&reachable).contains(&"carrier_nat"));
    }

    /// The server's general limit is a passing refusal: the check says the
    /// server is busy, and the verdict waits for the retry.
    #[test]
    fn a_busy_server_is_not_the_hourly_limit_and_keeps_the_verdict_checking() {
        let busy = Signals { probe_busy: true, ..nothing_left_to_test() };
        let (verdict, checks, _, fixes) = assess(&busy);
        assert_eq!(verdict, Verdict::Checking);
        assert!(checks.iter().any(|c| c.id == "outside_tcp" && c.detail == "busy"));
        assert!(checks.iter().any(|c| c.id == "outside_udp" && c.detail == "busy"));
        assert_eq!(fixes, vec![Fix { id: "checking", action: Some("recheck") }]);
    }

    #[test]
    fn any_one_tcp_finding_settles_the_verdict() {
        let untested = Signals { kad_tcp: None, low_id: None, probe_tcp: None, probe_udp: None, ..reachable() };
        for closed in [
            Signals { probe_tcp: Some(TcpProbe::Closed), ..untested.clone() },
            Signals { probe_tcp: Some(TcpProbe::Timeout), ..untested.clone() },
            Signals { kad_tcp: Some(false), ..untested.clone() },
            Signals { low_id: Some(true), ..untested.clone() },
        ] {
            let (verdict, _, helping, _) = assess(&closed);
            assert_eq!(verdict, Verdict::Limited, "{closed:?}");
            assert!(helping.contains(&"relay"));
            assert_eq!(fix_ids(&closed), vec!["forward_ports"]);
        }
        let taken = Signals { tcp_listen_failed: true, ..untested };
        assert_eq!(assess(&taken).0, Verdict::Limited);
    }

    #[test]
    fn a_firewall_check_that_failed_is_not_called_not_applicable() {
        let failed = Signals { firewall_rules: None, firewall_check_failed: true, ..reachable() };
        let (_, checks, _, fixes) = assess(&failed);
        assert!(checks.iter().any(|c| c.id == "windows_firewall" && c.status == CheckStatus::Skip && c.detail == "check_failed"));
        assert!(fixes.is_empty());
        let elsewhere = Signals { firewall_rules: None, ..reachable() };
        let (_, checks, _, _) = assess(&elsewhere);
        assert!(checks.iter().any(|c| c.id == "windows_firewall" && c.detail == "not_windows"));
    }

    /// The probe dials what peers are told to dial: the UPnP forward over a
    /// STUN remap, never a STUN reading that was not confirmed.
    #[test]
    fn the_probe_dials_the_advertised_ports_not_the_last_stun_observation() {
        let stats = NetworkStats {
            advertised_tcp_port: 4662,
            advertised_udp_port: 4672,
            public_tcp_port: 51234,
            public_udp_port: 51240,
            ..Default::default()
        };
        assert_eq!(probe_ports(&stats, 4662, 4672), (4662, 4672));
        let remapped = NetworkStats { advertised_tcp_port: 51234, advertised_udp_port: 51240, ..Default::default() };
        assert_eq!(probe_ports(&remapped, 4662, 4672), (51234, 51240));
        let old_loop = NetworkStats { public_tcp_port: 51234, public_udp_port: 51240, ..Default::default() };
        assert_eq!(probe_ports(&old_loop, 4662, 4673), (4662, 4673));
    }

    /// What the doctor judges is what this session runs on; saved settings
    /// stand in only for a loop too old to say.
    #[test]
    fn the_ports_judged_are_the_ones_this_session_listens_on() {
        let settings = crate::types::AppSettings { tcp_port: 5000, udp_port: 5010, upnp_enabled: true, ..Default::default() };
        let running = NetworkStats {
            session_tcp_port: 4662,
            session_udp_port: 4672,
            bound_udp_port: 4673,
            session_upnp_enabled: false,
            ..Default::default()
        };
        assert_eq!(session_ports(&running, &settings), (4662, 4673, 4672, false));
        let old_loop = NetworkStats { bound_udp_port: 5011, ..Default::default() };
        assert_eq!(session_ports(&old_loop, &settings), (5000, 5011, 5010, true));
    }
}
