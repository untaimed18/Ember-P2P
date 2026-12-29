//! eD2K server connection: connect, disconnect, session reset, the server
//! log, and IP-filter enforcement on the connected server.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;

/// One recorded line of eD2K server activity.
///
/// `seq` is assigned here rather than in the frontend so a replayed line and
/// the live event announcing it can be recognised as the same line.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ServerLogLine {
    pub seq: u64,
    /// Epoch milliseconds at the moment the line was recorded. Carried through
    /// so replayed lines keep the time they happened rather than the time they
    /// were read back.
    pub at: i64,
    /// The line in English, shown when the page has nothing for `key`.
    pub message: String,
    /// The `server_log_<key>` message the page shows, filled from `args` and,
    /// for its `{reason}`, from `reason`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<&'static str>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub args: std::collections::BTreeMap<&'static str, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<ServerLogReason>,
}

/// Why a server connection failed or ended: the `server_log_reason_<key>`
/// message when Ember can tell, and the error as it came, in English, either
/// way, which the page shows when there is no key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ServerLogReason {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<&'static str>,
    pub detail: String,
}

impl ServerLogReason {
    pub(super) fn of(error: &str) -> Self {
        Self {
            key: server_error_cause(error),
            detail: error.to_string(),
        }
    }
}

/// The OS error code an `io::Error` rendered into `error` as `(os error N)`,
/// which decodes the same way on every platform.
fn os_error_code(error: &str) -> Option<i32> {
    error
        .rsplit_once("(os error ")
        .and_then(|(_, rest)| rest.split_once(')'))
        .and_then(|(code, _)| code.parse::<i32>().ok())
}

/// What a server connection error comes down to, as the
/// `server_log_reason_<key>` the page says it with, or `None` when Ember
/// cannot tell and the error is shown as it came.
///
/// The connect task and the session hand back only an error's text, so this
/// reads the OS's own code where there is one, and otherwise the sentences
/// Ember's own errors are written in.
fn server_error_cause(error: &str) -> Option<&'static str> {
    use std::io::ErrorKind;
    if let Some(code) = os_error_code(error) {
        // Windows' resolver failures have no `ErrorKind` of their own.
        if matches!(code, 11001 | 11002 | 11004) {
            return Some("dns");
        }
        let kind = match std::io::Error::from_raw_os_error(code).kind() {
            ErrorKind::ConnectionRefused => Some("refused"),
            ErrorKind::TimedOut => Some("timed_out"),
            ErrorKind::ConnectionReset => Some("reset"),
            ErrorKind::ConnectionAborted => Some("aborted"),
            ErrorKind::HostUnreachable => Some("host_unreachable"),
            ErrorKind::NetworkUnreachable | ErrorKind::NetworkDown => Some("network_down"),
            ErrorKind::BrokenPipe | ErrorKind::NotConnected => Some("lost"),
            _ => None,
        };
        if kind.is_some() {
            return kind;
        }
    }
    const CAUSES: &[(&str, &str)] = &[
        ("blocked by ip filter", "ip_filter"),
        ("blocked by the ip filter", "ip_filter"),
        ("no longer in the server list", "not_listed"),
        ("has moved", "moved"),
        ("after moving moments ago", "moved"),
        ("failed to lookup address", "dns"),
        ("no ipv4 address", "dns"),
        ("rejected login", "rejected"),
        ("login did not complete", "no_login"),
        ("login sequence did not complete", "no_login"),
        ("user disconnected", "you"),
        ("no server activity", "silent"),
        ("without a live session", "lost"),
        ("without an id", "bad_reply"),
        ("parse panicked", "bad_reply"),
        // Before "closed connection": the login's own read timing out is
        // reported as the server having closed it after so many packets.
        ("timed out", "timed_out"),
        ("deadline has elapsed", "timed_out"),
        ("closed connection", "closed"),
        ("early eof", "closed"),
        ("reader stopped", "closed"),
        ("write failed", "lost"),
        ("writer stopped", "lost"),
        ("could not reach", "host_unreachable"),
        ("no last server in the list", "no_server"),
        ("server.met", "server_met"),
    ];
    let text = error.to_ascii_lowercase();
    CAUSES
        .iter()
        .find(|(phrase, _)| text.contains(phrase))
        .map(|(_, key)| *key)
}

/// What a server log line says, in English and as the message the page
/// translates it from. Built by [`log_line`], which keeps each key beside the
/// arguments its message takes.
#[derive(Debug, Clone)]
pub(super) struct ServerLogText {
    message: String,
    key: Option<&'static str>,
    args: std::collections::BTreeMap<&'static str, String>,
    reason: Option<ServerLogReason>,
}

impl ServerLogText {
    fn line(key: &'static str, message: String) -> Self {
        Self {
            message,
            key: Some(key),
            args: std::collections::BTreeMap::new(),
            reason: None,
        }
    }

    fn arg(mut self, name: &'static str, value: impl ToString) -> Self {
        self.args.insert(name, value.to_string());
        self
    }

    fn because(mut self, error: &str) -> Self {
        self.reason = Some(ServerLogReason::of(error));
        self
    }
}

/// A line with no message of its own, shown as written.
impl From<&str> for ServerLogText {
    fn from(message: &str) -> Self {
        Self {
            message: message.to_string(),
            key: None,
            args: std::collections::BTreeMap::new(),
            reason: None,
        }
    }
}

/// Every line Ember writes to the server log. Each is the
/// `server_log_<name>` message, taking these arguments and, where the line
/// says why, a `{reason}` (`server_log_reason_*`).
pub(super) mod log_line {
    use super::ServerLogText as Text;
    use crate::network::ed2k::server::ServerMessageLine;

    pub(crate) fn connecting(addr: &str) -> Text {
        Text::line("connecting", format!("Connecting to {addr}…")).arg("addr", addr)
    }

    pub(crate) fn trying_encrypted(addr: &str) -> Text {
        Text::line("trying_encrypted", format!("Trying an encrypted connection to {addr}…")).arg("addr", addr)
    }

    pub(crate) fn encrypted_established() -> Text {
        Text::line("encrypted_established", "Encrypted connection established".into())
    }

    pub(crate) fn encrypted_failed(port: u16) -> Text {
        Text::line(
            "encrypted_failed",
            format!("Encrypted connection failed, trying plain TCP on port {port}…"),
        )
        .arg("port", port)
    }

    pub(crate) fn tcp_established() -> Text {
        Text::line("tcp_established", "TCP connection established".into())
    }

    pub(crate) fn sending_login(port: u16) -> Text {
        Text::line("sending_login", format!("Sending the login (client TCP port {port})…")).arg("port", port)
    }

    pub(crate) fn encrypted_login_failed(error: &str) -> Text {
        Text::line(
            "encrypted_login_failed",
            format!("Encrypted login failed ({error}), trying plain TCP…"),
        )
        .because(error)
    }

    pub(crate) fn sending_plain_login(port: u16) -> Text {
        Text::line("sending_plain_login", format!("Sending the login over plain TCP (port {port})…")).arg("port", port)
    }

    /// `id` is `HighID` or `LowID`, which eMule and Ember call them in every
    /// language.
    pub(crate) fn connected(server: &str, users: u32, files: u32, id: &str) -> Text {
        Text::line(
            "connected",
            format!("Connected to {server} ({users} users, {files} files, {id})"),
        )
        .arg("server", server)
        .arg("users", users)
        .arg("files", files)
        .arg("id", id)
    }

    pub(crate) fn reassigned(id: &str, client_id: u32) -> Text {
        Text::line("reassigned", format!("The server assigned a new {id} ({client_id})"))
            .arg("id", id)
            .arg("client_id", client_id)
    }

    pub(crate) fn added_from_update(count: usize) -> Text {
        Text::line("added_from_update", format!("Servers added from a server list update: {count}")).arg("count", count)
    }

    pub(crate) fn added_from_server(count: usize) -> Text {
        Text::line("added_from_server", format!("Servers added from the connected server: {count}")).arg("count", count)
    }

    pub(crate) fn moved(addr: &str, new_addr: &str) -> Text {
        Text::line("moved", format!("Server {addr} has moved to {new_addr}."))
            .arg("addr", addr)
            .arg("new_addr", new_addr)
    }

    pub(crate) fn blocked(addr: &str) -> Text {
        Text::line("blocked", format!("Server {addr} is blocked by the IP filter")).arg("addr", addr)
    }

    pub(crate) fn not_connecting(addr: &str, reason: &str) -> Text {
        Text::line("not_connecting", format!("Not connecting to {addr}: {reason}."))
            .arg("addr", addr)
            .because(reason)
    }

    pub(crate) fn disconnecting() -> Text {
        Text::line("disconnecting", "Disconnecting from the current server…".into())
    }

    pub(crate) fn disconnected(reason: &str) -> Text {
        Text::line("disconnected", format!("Server disconnected: {reason}")).because(reason)
    }

    pub(crate) fn failed(error: &str) -> Text {
        Text::line("failed", format!("Connection failed ({error}).")).because(error)
    }

    pub(crate) fn retrying(error: &str, attempt: u32, attempts: u32) -> Text {
        Text::line(
            "retrying",
            format!("Connection failed ({error}); retrying the preferred server ({attempt}/{attempts})…"),
        )
        .arg("attempt", attempt)
        .arg("attempts", attempts)
        .because(error)
    }

    pub(crate) fn retrying_later(error: &str, minutes: u64) -> Text {
        Text::line(
            "retrying_later",
            format!("Connection failed ({error}); retrying the preferred server in {minutes} min…"),
        )
        .arg("minutes", minutes)
        .because(error)
    }

    pub(crate) fn retrying_network_down(error: &str, seconds: u64) -> Text {
        Text::line(
            "retrying_network_down",
            format!("Connection failed ({error}); no network, retrying in {seconds} s…"),
        )
        .arg("seconds", seconds)
        .because(error)
    }

    pub(crate) fn auto_connect_failed(detail: &str) -> Text {
        Text::line(
            "auto_connect_failed",
            format!("Auto-connect gave up ({detail}). Connect to a server from this page."),
        )
        .because(detail)
    }

    pub(crate) fn connection_error(error: &str) -> Text {
        Text::line("connection_error", format!("Connection error: {error}")).because(error)
    }

    /// The server's own words, with what eMule calls the line.
    pub(crate) fn server_message(line: &ServerMessageLine) -> Text {
        let (key, text) = match line {
            ServerMessageLine::Info(text) => ("server_message", text),
            ServerMessageLine::Warning(text) => ("server_warning", text),
            ServerMessageLine::Error(text) => ("server_error", text),
        };
        Text::line(key, line.log_line()).arg("text", text)
    }
}

/// Lines kept for replay. Matches `MAX_ENTRIES` in `stores/serverLog.ts`;
/// there is no point holding more here than the view will show.
pub(super) const SERVER_LOG_HISTORY: usize = 200;

/// Replay buffer behind [`get_server_log`](crate::commands::server::get_server_log).
///
/// `emit_server_log` used to only emit. That was survivable while the sole
/// consumer was a frontend store that outlived tab switches, but the store
/// does not outlive a reload of the webview — and the uploads pane was
/// offering the webview's own Reload as its context menu — so the log came
/// back empty with the connection still up and no way to get the history
/// back. Keeping the last lines here means the frontend can ask.
///
/// Process-global because `emit_server_log` is called from all over the
/// network task with nothing but an `AppHandle` to hand.
pub(super) static SERVER_LOG: std::sync::LazyLock<parking_lot::Mutex<VecDeque<ServerLogLine>>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(VecDeque::new()));

/// Record a line in the replay buffer and return it, ready to emit.
pub(super) fn record_server_log(text: ServerLogText) -> ServerLogLine {
    static NEXT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let line = ServerLogLine {
        seq: NEXT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        at: chrono::Utc::now().timestamp_millis(),
        message: text.message,
        key: text.key,
        args: text.args,
        reason: text.reason,
    };
    let mut log = SERVER_LOG.lock();
    if log.len() >= SERVER_LOG_HISTORY {
        log.pop_front();
    }
    log.push_back(line.clone());
    line
}

pub(super) fn emit_server_log(app: &crate::host::AppHandle, text: ServerLogText) {
    let _ = app.emit("server-log", record_server_log(text));
}

/// The retained log, oldest first.
pub fn server_log_history() -> Vec<ServerLogLine> {
    SERVER_LOG.lock().iter().cloned().collect()
}

/// Discard the retained log. `seq` deliberately keeps counting, so a line
/// recorded after a clear can still never collide with one the frontend is
/// already holding.
pub fn clear_server_log_history() {
    SERVER_LOG.lock().clear();
}

/// Extract a human-readable message from a `catch_unwind` panic payload.
pub(super) fn describe_panic(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

/// Try to connect to a server, attempting the DH-encrypted connection first (for HighID),
/// then falling back to plain text (for LowID).
///
/// Many servers use the same port for both plain and obfuscated connections (the server
/// detects the mode from the first byte). If no dedicated obfuscation port is known,
/// we try DH on the regular port first.
pub(super) async fn try_connect_server(
    ip: &str,
    port: u16,
    obf_port: u16,
    app: &crate::host::AppHandle,
    force_plain: bool,
    obfuscation_enabled: bool,
) -> anyhow::Result<(Ed2kServerConnection, SocketAddr)> {
    // Decide whether/where to attempt the obfuscated (DH) server handshake.
    // eMule negotiates protocol obfuscation via a DH agreement on the server's
    // *standard* port when no separate obfuscation port is advertised (its log:
    // "Connecting to … (45.82.80.155:5687 - using Protocol Obfuscation)" /
    // "Obfuscated connection established on: … (45.82.80.155:5687)"). Crucially,
    // some servers — notably "eMule Security" — return source lists ONLY over an
    // obfuscated connection, so connecting plain there yields a working login
    // (HighID, status, welcome) but zero OP_FOUNDSOURCES. So prefer obfuscation
    // whenever it's enabled: use the dedicated obfuscation port if we learned
    // one, otherwise the standard port. Fall back to plain if the DH handshake
    // fails (e.g. a server that doesn't actually support obfuscation).
    // Gated on the setting first. Reading `obf_port` before it meant that once
    // a server's obfuscation port had been learned — which happens
    // automatically from any extended UDP status reply, so for most
    // obfuscation-capable servers — turning obfuscation off in Settings did
    // nothing. That is not cosmetic: `login()` sets
    // `SRVCAP_SUPPORTCRYPT | SRVCAP_REQUESTCRYPT` on an encrypted transport,
    // and the server relays those bits to peers as instructions for how to
    // connect back to us.
    let enc_port = if !obfuscation_enabled {
        None
    } else if obf_port != 0 {
        Some(obf_port)
    } else {
        Some(port)
    };
    if !force_plain {
        if let Some(enc_port) = enc_port {
            let enc_addr = crate::net_bind::lookup_host((ip, enc_port))
                .await?
                .find(|addr| addr.is_ipv4())
                .ok_or_else(|| anyhow::anyhow!("No IPv4 address found for {ip}:{enc_port}"))?;
            info!("Trying encrypted DH connection to server {ip}:{enc_port}");
            emit_server_log(app, log_line::trying_encrypted(&format!("{ip}:{enc_port}")));
            match Ed2kServerConnection::connect_encrypted(enc_addr).await {
                Ok(conn) => {
                    info!("Encrypted DH connection to server {ip}:{enc_port} established");
                    emit_server_log(app, log_line::encrypted_established());
                    return Ok((conn, enc_addr));
                }
                Err(e) => {
                    debug!("Encrypted DH connection to server {ip}:{enc_port} failed: {e}, falling back to plain");
                    emit_server_log(app, log_line::encrypted_failed(port));
                }
            }
        } else {
            info!("Obfuscation disabled and no obfuscation port for server {ip}:{port}, using plain TCP");
        }
    } else {
        info!("Skipping encryption (force_plain) for server {ip}:{port}");
    }
    let addr = crate::net_bind::lookup_host((ip, port))
        .await?
        .find(|addr| addr.is_ipv4())
        .ok_or_else(|| anyhow::anyhow!("No IPv4 address found for {ip}:{port}"))?;
    let conn = Ed2kServerConnection::connect(addr).await?;
    info!("Plain TCP connection to server {ip}:{port} established");
    emit_server_log(app, log_line::tcp_established());
    Ok((conn, addr))
}

/// Clear per-session eD2K identity and in-flight search state. Does not touch
/// the connection fields.
pub(super) fn reset_ed2k_server_session(state: &mut NetworkState, app_handle: &crate::host::AppHandle) {
    // No session means no server capabilities; leaving the mirror set would
    // have a related search keep planning around a co-share request that can no
    // longer be sent.
    ed2k::server::set_server_flags_mirror(0);
    ed2k::server::set_server_session_up(false);
    state.server_poll_count = 0;
    state.server_search_more_due_at = None;
    state.server_search_more_requests = 0;
    // No session, no way to send it — and the flags mirror cleared above means
    // the next plan will not count on a co-share request either.
    state.server_followup_search = None;
    state.server_followup_due_at = None;
    // A new session has no memory of the search that left pages unread.
    if let Some(finished) = state.finished_search.as_mut() {
        finished.server_has_more = false;
    }
    // Kept past the session: a LowID says the forwarded port did not work, and
    // the reconnect picks its login port on that (`login_tcp_port`).
    if state.server_client_id != 0 {
        state.last_server_session_low_id = state.low_id;
    }
    state.low_id = false;
    state.server_client_id = 0;
    crate::network::kad_io::refresh_hello_client_id(state);
    // A new connection (even to the same server) is a fresh session that
    // has no memory of any previous OP_OFFERFILES we sent — the dedup
    // signature in the `SharedFilesChanged` handler must not carry over,
    // or the first offer after reconnecting could be wrongly skipped as
    // "unchanged" when the new server session has never seen it.
    state.last_offer_files_signature = None;
    state.offered_ed2k_hashes.clear();
    // Asks for this server's sources; the next server's first sweep covers
    // every download anyway.
    state.server_tcp_srcreq_asks.clear();
    if let Some(mut pending) = state.pending_server_search.take() {
        let request_id = pending.request_id;
        if let Some(tx) = pending.tx.take() {
            let _ = tx.send(pending.results);
        }
        if let Some(active) = state.active_search_request.as_mut() {
            if active.request_id == request_id && active.server_pending {
                active.server_pending = false;
                // Without it the search read as finished, server and all.
                emit_search_notice(app_handle, request_id, "ServerDropped");
            }
        }
        maybe_finish_active_search(state, app_handle, request_id);
    }
    if let Some(active) = state.active_search_request.as_mut() {
        let rid = active.request_id;
        let mut changed = false;
        if active.udp_pending {
            active.udp_pending = false;
            state.server_udp_search_age = 0;
            // With the leg over, every reply is refused; the rest of the
            // queue would only be sent to be ignored.
            state.udp_search_queue.clear();
            changed = true;
        }
        if active.server_pending {
            active.server_pending = false;
            changed = true;
        }
        if changed {
            emit_search_notice(app_handle, rid, "ServerDropped");
            maybe_finish_active_search(state, app_handle, rid);
        }
    }
}

pub(super) async fn handle_server_disconnect(
    state: &mut NetworkState,
    shared_server_addr: &Arc<RwLock<Option<SocketAddr>>>,
    app_handle: &crate::host::AppHandle,
    reason: &str,
) {
    debug!("Server connection lost: {reason}");
    emit_server_log(app_handle, log_line::disconnected(reason));
    if state.server_connected {
        let session_secs = state
            .server_logged_in_at
            .map_or(0, |at| i64::try_from(at.elapsed().as_secs()).unwrap_or(i64::MAX));
        state.server_reconnect_failures =
            reconnect_failures_after_session(state.server_reconnect_failures, session_secs);
        if session_secs < SHORT_SERVER_SESSION_SECS {
            state.server_last_connect_attempt = Some(std::time::Instant::now());
        }
    }
    if let Some(handle) = state.pending_server_connect.take() {
        handle.abort();
    }
    state.udp_search_queue.clear();
    state.server_connected = false;
    state.server_connection = None;
    state.server_addr = None;
    reset_ed2k_server_session(state, app_handle);
    *shared_server_addr.write().await = None;
    state.stats.server_status = "disconnected".to_string();
    let _ = app_handle.emit(
        "server-status-changed",
        serde_json::json!({ "status": "disconnected" }),
    );
    // Losing the server does not stop uploads, whether the user asked for it or
    // not. Serving needs the shared file and the TCP listener; a server only
    // relays callbacks for LowID peers, so a HighID node needs it for nothing at
    // all and a LowID one simply stops receiving callbacks.
    //
    // Two rules have been tried here and both stopped uploads that should have
    // kept running. Keying off `stats.status == Disconnected` meant KAD's status
    // decided the fate of eD2K uploads, so a server-only session lost every
    // upload on the first transient drop — the 120 s activity watchdog, a
    // server-side disconnect, a failed reconnect — and nothing cleared it again,
    // because only `initiate_server_connect` and `KadConnect` did. Keying off
    // the user's offline flag then quietly undid the KAD-disconnect exemption
    // instead: the KAD Disconnect command raised that flag and then called
    // this function to drop the server itself, so the gate came straight back
    // up and uploads stopped anyway.
    //
    // eMule raises no such gate on any disconnect: `CemuleDlg::CloseConnection`
    // never touches its listen socket. The upload listener comes down for
    // shutdown alone.
}

/// Tear down an already-up eD2K session whose IP is now blocked.
///
/// Servers are admitted while `!ranges_ready`. Auto-connect waits; a manual
/// Connect in that window can still be up when the parse finishes.
/// `mark_filtered` keeps the row out of use — this drops the live TCP
/// session too. No-op while fail-closed.
pub(super) async fn disconnect_connected_server_if_ip_filtered(
    state: &mut NetworkState,
    shared_server_addr: &Arc<RwLock<Option<SocketAddr>>>,
    app_handle: &crate::host::AppHandle,
    filter_servers_by_ip: bool,
) {
    if !filter_servers_by_ip {
        return;
    }
    if state.ip_filter.is_enabled() && !state.ip_filter.ranges_ready() {
        return;
    }
    if !state.server_connected && state.server_connection.is_none() {
        return;
    }
    let Some(addr) = state.server_addr else {
        return;
    };
    let ipv4 = match addr.ip() {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4,
            None => return,
        },
    };
    if !state.ip_filter.is_blocked(ipv4) {
        return;
    }
    let ip = ipv4.to_string();
    let port = addr.port();
    warn!("Server {ip}:{port} blocked by IP filter, disconnecting");
    emit_server_log(app_handle, log_line::blocked(&format!("{ip}:{port}")));
    handle_server_disconnect(
        state,
        shared_server_addr,
        app_handle,
        "blocked by IP filter",
    )
    .await;
    if state.server_auto_reconnect {
        abandon_server_auto_reconnect(
            state,
            app_handle,
            &format!("preferred server {ip}:{port} blocked by IP filter"),
        );
        state.server_reconnect_held_by_filter = true;
    }
}

/// Mark the listed servers the filter blocks, and disconnect if the live
/// session is with one. To call after any change to the ranges or to either
/// switch, off as well as on.
pub(super) async fn apply_server_ip_filter(
    state: &mut NetworkState,
    shared_server_addr: &Arc<RwLock<Option<SocketAddr>>>,
    app_handle: &crate::host::AppHandle,
    filter_servers_by_ip: bool,
) {
    let blocked = state.server_list.mark_filtered(&state.ip_filter, filter_servers_by_ip);
    // The filter is what stopped the reconnecting, and is out of the way.
    if state.server_reconnect_held_by_filter && !state.server_auto_reconnect {
        let free = state.preferred_ed2k_server.as_ref().is_some_and(|(ip, port)| {
            state.server_list.find_by_addr(ip, *port).is_some_and(|server| !server.filtered)
        });
        if free {
            info!("The IP filter no longer blocks the server Ember was connected to; reconnecting");
            state.server_reconnect_held_by_filter = false;
            state.server_reconnect_failures = 0;
            state.server_auto_reconnect = true;
        }
    }
    if blocked > 0 {
        info!("The IP filter blocks {blocked} of {} listed servers", state.server_list.len());
    }
    // An attempt under way would log in to it all the same.
    let blocked_target = state.preferred_ed2k_server.clone().filter(|(ip, port)| {
        state.pending_server_connect.is_some()
            && state.server_list.find_by_addr(ip, *port).is_some_and(|server| server.filtered)
    });
    if let Some((ip, port)) = blocked_target {
        if let Some(handle) = state.pending_server_connect.take() {
            handle.abort();
        }
        warn!("Server {ip}:{port} blocked by IP filter, giving up the connection attempt");
        emit_server_log(app_handle, log_line::blocked(&format!("{ip}:{port}")));
        *shared_server_addr.write().await = None;
        state.stats.server_status = "disconnected".to_string();
        let _ = app_handle.emit("server-status-changed", serde_json::json!({ "status": "disconnected" }));
        if state.server_auto_reconnect {
            abandon_server_auto_reconnect(
                state,
                app_handle,
                &format!("preferred server {ip}:{port} blocked by IP filter"),
            );
            state.server_reconnect_held_by_filter = true;
        }
    }
    disconnect_connected_server_if_ip_filtered(
        state,
        shared_server_addr,
        app_handle,
        filter_servers_by_ip,
    )
    .await;
}

/// Preferred-server connect failures that use up the fast retries. After
/// them auto-reconnect stops and the UI is told to connect manually, unless
/// auto-connect is on in Settings, in which case it keeps retrying on the
/// slow schedule (see [`server_reconnect_backoff_secs`]). Covers boot
/// auto-connect and mid-session drop recovery for the same host only.
pub(super) const AUTO_CONNECT_MAX_FAILURES: u32 = 3;

/// First wait once the fast retries are spent, doubling per further failure
/// up to [`SERVER_SLOW_RECONNECT_MAX_SECS`]. Slow enough that a server which
/// kicks us right after login is not redialed at a rate it bans for.
const SERVER_SLOW_RECONNECT_SECS: u64 = 5 * 60;
const SERVER_SLOW_RECONNECT_MAX_SECS: u64 = 15 * 60;

/// Wait between attempts while our own network is unreachable. Those
/// attempts never reach the server, so they neither count toward
/// `AUTO_CONNECT_MAX_FAILURES` nor back off.
const SERVER_NETWORK_DOWN_RETRY_SECS: u64 = 30;

/// A server session that ends sooner than this after login counts toward
/// `AUTO_CONNECT_MAX_FAILURES` (see `handle_server_disconnect`).
const SHORT_SERVER_SESSION_SECS: i64 = 120;

/// The reconnect failure count once a session of `session_secs` has ended.
///
/// A login that is dropped soon after it succeeds is another failed attempt,
/// and only a session that outlasts `SHORT_SERVER_SESSION_SECS` clears the
/// count. Login itself must not: a server that accepts us and then kicks us
/// (flood protection, a ban notice) would otherwise take the count 0→1→0
/// forever, be redialed every few seconds, and see the whole post-login burst
/// each time — the pattern servers blacklist.
fn reconnect_failures_after_session(failures: u32, session_secs: i64) -> u32 {
    if session_secs < SHORT_SERVER_SESSION_SECS {
        failures.saturating_add(1)
    } else {
        0
    }
}

/// Wait before auto-reconnecting to the preferred server after `failures`
/// consecutive failed attempts.
pub(super) fn server_reconnect_backoff_secs(failures: u32) -> u64 {
    if let Some(slow_round) = failures.checked_sub(AUTO_CONNECT_MAX_FAILURES) {
        return (SERVER_SLOW_RECONNECT_SECS << slow_round.min(2))
            .min(SERVER_SLOW_RECONNECT_MAX_SECS);
    }
    match failures {
        0 => 0,
        1 => 3,
        2 => 5,
        3 => 10,
        4 => 20,
        _ => 30,
    }
}

/// Wait before the next auto-reconnect attempt, given how the last one went.
pub(super) fn server_reconnect_wait_secs(failures: u32, network_down: bool) -> u64 {
    if network_down {
        SERVER_NETWORK_DOWN_RETRY_SECS
    } else {
        server_reconnect_backoff_secs(failures)
    }
}

/// Whether auto-reconnect stops for good after `failures` failed attempts on
/// the preferred server.
pub(super) fn server_auto_reconnect_gives_up(failures: u32, settings: &AppSettings) -> bool {
    failures >= AUTO_CONNECT_MAX_FAILURES && !settings.auto_connect_server
}

/// Whether a failed server connect means our own network is down rather than
/// the server being unreachable: the OS said so (`ENETUNREACH` /
/// `ENETDOWN`, `WSAENETUNREACH` / `WSAENETDOWN`), e.g. after resuming from
/// sleep before Wi-Fi is back.
///
/// The connect task hands back only the error's text; `io::Error` renders
/// the raw OS code as `(os error N)`, which decodes the same way on every
/// platform.
pub(super) fn server_connect_error_is_network_down(error: &str) -> bool {
    os_error_code(error).is_some_and(|code| {
        matches!(
            std::io::Error::from_raw_os_error(code).kind(),
            std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::NetworkDown
        )
    })
}

/// Server log line for a failed attempt on the preferred server that will be
/// retried after `wait_secs`.
fn server_retry_log_line(error: &str, attempt: u32, wait_secs: u64, network_down: bool) -> ServerLogText {
    if network_down {
        log_line::retrying_network_down(error, wait_secs)
    } else if attempt < AUTO_CONNECT_MAX_FAILURES {
        log_line::retrying(error, attempt, AUTO_CONNECT_MAX_FAILURES)
    } else {
        log_line::retrying_later(error, wait_secs.div_ceil(60))
    }
}

/// Book a failed server connect: count it unless our own network was down,
/// log what happens next, and stop auto-reconnect if
/// [`server_auto_reconnect_gives_up`]. Returns whether the network was down.
pub(super) fn record_server_connect_failure(
    state: &mut NetworkState,
    settings: &AppSettings,
    app_handle: &crate::host::AppHandle,
    ip: &str,
    port: u16,
    error: &str,
) -> bool {
    let network_down = server_connect_error_is_network_down(error);
    // Uncounted only while auto-connect is on: otherwise nothing would ever
    // end the 30 s retries of a connection the user made by hand.
    let attempt = if network_down && settings.auto_connect_server {
        state.server_reconnect_failures
    } else {
        state.server_reconnect_failures.saturating_add(1)
    };
    state.server_reconnect_failures = attempt;
    state.server_reconnect_network_down = network_down;
    let is_preferred = state
        .preferred_ed2k_server
        .as_ref()
        .is_some_and(|(pip, pport)| pip == ip && *pport == port);
    let gives_up = server_auto_reconnect_gives_up(attempt, settings);
    if state.server_auto_reconnect && is_preferred && !gives_up {
        let wait_secs = server_reconnect_wait_secs(attempt, network_down);
        emit_server_log(app_handle, server_retry_log_line(error, attempt, wait_secs, network_down));
    } else {
        emit_server_log(app_handle, log_line::failed(error));
    }
    if state.server_auto_reconnect && gives_up {
        abandon_server_auto_reconnect(
            state,
            app_handle,
            &format!("could not reach preferred server {ip}:{port}"),
        );
    }
    network_down
}

pub(super) fn emit_server_auto_connect_failed(app_handle: &crate::host::AppHandle, detail: &str) {
    warn!("eD2K auto-connect abandoned: {detail}");
    emit_server_log(app_handle, log_line::auto_connect_failed(detail));
    let _ = app_handle.emit(
        "server-auto-connect-failed",
        serde_json::json!({ "detail": detail }),
    );
}

pub(super) fn abandon_server_auto_reconnect(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    detail: &str,
) {
    state.server_auto_reconnect = false;
    emit_server_auto_connect_failed(app_handle, detail);
}

/// Run session teardown, then pick the TCP port for the next
/// `OP_LOGINREQUEST`. The teardown clears `low_id` but keeps it as
/// `last_server_session_low_id`, which `login_tcp_port` reads, so every path
/// to a new login picks the port the same way.
pub(super) fn capture_advertised_tcp_port_then_reset_ed2k_session(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
) -> u16 {
    reset_ed2k_server_session(state, app_handle);
    login_tcp_port(state)
}

/// Establish a new eD2K server connection to `ip`:`port`, tearing down any
/// existing connection/pending attempt first. Shared by
/// `NetworkCommand::ConnectToServer` (Servers page) and
/// `start_network`'s boot path when `settings.auto_connect_server` is set.
/// KAD Connect does **not** call this — eD2K is opt-in via the Servers page
/// (or the startup auto-connect setting).
///
/// Auto-reconnect (after drop / failed attempt) retries **only** this same
/// preferred server — it never walks the rest of the server list.
pub(super) async fn initiate_server_connect(
    state: &mut NetworkState,
    settings: &AppSettings,
    app_handle: &crate::host::AppHandle,
    shared_server_addr: &Arc<RwLock<Option<SocketAddr>>>,
    ip: String,
    port: u16,
) -> Result<(), ServerDialRefusal> {
    // Checked before anything is torn down: a refused server leaves the
    // current session as it was.
    if let Some(reason) = server_dial_refusal(state, settings, &ip, port) {
        warn!("Not connecting to {ip}:{port}: {reason}");
        emit_server_log(app_handle, log_line::not_connecting(&format!("{ip}:{port}"), &reason.to_string()));
        return Err(reason);
    }
    state.server_auto_reconnect = true;
    state.server_reconnect_held_by_filter = false;
    state.server_reconnect_failures = 0;
    state.server_reconnect_network_down = false;
    state.server_last_attempt_failed = false;
    state.server_last_connect_attempt = Some(std::time::Instant::now());
    state.preferred_ed2k_server = Some((ip.clone(), port));
    // The upload listener needs nothing here — it was never taken down. It
    // used to be, which is what made joining a server after disconnecting KAD
    // reject the server's own HighID TCP port-test and stick the node on LowID.
    // Explicit Connect should be allowed to retry a server that recently
    // failed auto-reconnect — keep fail counts for sort preference.
    state.server_list.clear_connect_cooldowns();
    if let Some(handle) = state.pending_server_connect.take() {
        handle.abort();
    }
    // Either half alone still means a session to end: a panic in the server
    // tick can leave the flag up with the connection gone.
    let tcp_port = if state.server_connected || state.server_connection.is_some() {
        emit_server_log(app_handle, log_line::disconnecting());
        drop(state.server_connection.take());
        state.server_connected = false;
        state.server_addr = None;
        *shared_server_addr.write().await = None;
        state.stats.server_status = "disconnected".to_string();
        let tcp_port = capture_advertised_tcp_port_then_reset_ed2k_session(state, app_handle);
        let _ = app_handle.emit(
            "server-status-changed",
            serde_json::json!({ "status": "disconnected" }),
        );
        tcp_port
    } else {
        login_tcp_port(state)
    };
    let user_hash = state.user_hash;
    let nickname = settings.ed2k_nickname();
    let entry = state.server_list.find_by_addr(&ip, port);
    let obf_port = entry.map_or(0, |s| s.obfuscation_port_tcp);
    let dyn_host = entry.map(|s| s.dyn_host.clone()).unwrap_or_default();
    let obfuscation_enabled = state.obfuscation_enabled;
    let ip_clone = ip.clone();
    let app_for_connect = app_handle.clone();
    // Pre-set server addr so upload handler can detect HighID port test callbacks
    if let Ok(ip_addr) = ip.parse::<std::net::IpAddr>() {
        *shared_server_addr.write().await = Some(SocketAddr::new(ip_addr, port));
    }
    info!("Connecting to ed2k server {ip}:{port} (background)...");
    emit_server_log(app_handle, log_line::connecting(&format!("{ip}:{port}")));
    state.stats.server_status = "connecting".to_string();
    let _ = app_handle.emit(
        "server-status-changed",
        serde_json::json!({ "status": "connecting" }),
    );
    state.pending_server_connect = Some(tokio::spawn(async move {
        if let Some(new_ip) = resolve_moved_server(&dyn_host, &ip_clone, port).await {
            return ServerConnectResult {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                ip,
                port,
                login_tcp_port: tcp_port,
                moved_to: Some(new_ip),
                result: Err("the server has moved".to_string()),
            };
        }
        // One crypt→plain cycle per server. Prefer failing fast on a dead
        // preferred host so auto-reconnect can retry with backoff, then stop
        // after AUTO_CONNECT_MAX_FAILURES instead of walking the server list.
        let result = async {
            let (mut conn, resolved_addr) = try_connect_server(
                &ip_clone,
                port,
                obf_port,
                &app_for_connect,
                false,
                obfuscation_enabled,
            )
            .await
            .map_err(|e| format!("Connect failed: {e}"))?;
            emit_server_log(&app_for_connect, log_line::sending_login(tcp_port));
            match conn.login(&user_hash, &nickname, tcp_port).await {
                Ok(session) => Ok((conn, session, resolved_addr)),
                Err(login_err) if conn.is_encrypted() => {
                    debug!("Encrypted login to {ip_clone}:{port} failed: {login_err}, falling back to plain TCP");
                    emit_server_log(&app_for_connect, log_line::encrypted_login_failed(&login_err.to_string()));
                    drop(conn);
                    let plain_addr = crate::net_bind::lookup_host((ip_clone.as_str(), port))
                        .await
                        .map_err(|e| format!("Plain fallback resolve failed: {e}"))?
                        .find(|addr| addr.is_ipv4())
                        .ok_or_else(|| {
                            format!("No IPv4 address for plain fallback {ip_clone}:{port}")
                        })?;
                    let mut plain_conn = Ed2kServerConnection::connect(plain_addr)
                        .await
                        .map_err(|e| format!("Plain fallback connect failed: {e}"))?;
                    emit_server_log(&app_for_connect, log_line::sending_plain_login(tcp_port));
                    match plain_conn.login(&user_hash, &nickname, tcp_port).await {
                        Ok(session) => Ok((plain_conn, session, plain_addr)),
                        Err(e) => Err(format!("Plain TCP login failed: {e}")),
                    }
                }
                Err(e) => Err(format!("Login failed: {e}")),
            }
        }
        .await;
        let addr = result
            .as_ref()
            .ok()
            .map(|(_, _, resolved_addr)| *resolved_addr)
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
        ServerConnectResult {
            addr,
            ip,
            port,
            login_tcp_port: tcp_port,
            moved_to: None,
            result: result.map(|(conn, session, _)| (conn, session)),
        }
    }));
    Ok(())
}

/// How long the lookup of a server's dynamic hostname may hold up a connect.
const DYN_HOST_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Where a server on a dynamic IP is now: the public IPv4 its hostname
/// resolves to, when that is not `ip`, the address it is listed under. A
/// failed lookup, a private answer, or one that still includes `ip` (round-
/// robin DNS) leaves it where it is listed.
pub(super) async fn resolve_moved_server(dyn_host: &str, ip: &str, port: u16) -> Option<String> {
    if dyn_host.is_empty() {
        return None;
    }
    let addrs: Vec<IpAddr> = tokio::time::timeout(DYN_HOST_LOOKUP_TIMEOUT, crate::net_bind::lookup_host((dyn_host, port)))
        .await
        .ok()?
        .ok()?
        .map(|addr| addr.ip())
        .filter(IpAddr::is_ipv4)
        .collect();
    if addrs.iter().any(|addr| addr.to_string() == ip) {
        return None;
    }
    addrs
        .into_iter()
        .find(|addr| !crate::security::is_private_ip(*addr))
        .map(|addr| addr.to_string())
}

/// Why a server is not dialed (`server_dial_refusal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerDialRefusal {
    /// Removed, or pruned after failing.
    NotInList,
    BlockedByIpFilter,
}

impl std::fmt::Display for ServerDialRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotInList => "it is no longer in the server list",
            Self::BlockedByIpFilter => "it is blocked by the IP filter",
        })
    }
}

/// Why `ip:port` must not be dialed, if it must not: it has left the server
/// list (removed, or pruned after failing), or the IP filter blocks it.
/// Logging in sends our user hash, nickname and port, so this is checked
/// before the connection rather than after the login.
pub(super) fn server_dial_refusal(
    state: &NetworkState,
    settings: &AppSettings,
    ip: &str,
    port: u16,
) -> Option<ServerDialRefusal> {
    if state.server_list.find_by_addr(ip, port).is_none() {
        return Some(ServerDialRefusal::NotInList);
    }
    if settings.filter_servers_by_ip {
        // While the filter is still loading it blocks nothing yet, as in the
        // check after login.
        let loading = state.ip_filter.is_enabled() && !state.ip_filter.ranges_ready();
        if let Ok(v4) = ip.parse::<Ipv4Addr>() {
            if !loading && state.ip_filter.is_blocked_readonly(v4) {
                return Some(ServerDialRefusal::BlockedByIpFilter);
            }
        }
    }
    None
}

/// The TCP port to log in with (`login_tcp_port_from`).
pub(super) fn login_tcp_port(state: &NetworkState) -> u16 {
    login_tcp_port_from(
        state.upnp_tcp_port,
        state.external_tcp_port,
        state.tcp_port,
        state.low_id,
        state.last_server_session_low_id,
    )
}

/// Stop treating a removed server as somewhere to go back to: not by
/// auto-reconnect, and not at the next launch from `last_ed2k_server.json`. A
/// live session with it carries on until it ends.
pub(super) async fn forget_removed_server_as_target(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    shared_server_addr: &Arc<RwLock<Option<SocketAddr>>>,
    ip: &str,
    port: u16,
) {
    let is_target = state
        .preferred_ed2k_server
        .as_ref()
        .is_some_and(|(pip, pport)| pip == ip && *pport == port);
    if is_target {
        state.preferred_ed2k_server = None;
        state.server_reconnect_held_by_filter = false;
        state.server_auto_reconnect = false;
        // An attempt still under way would log in to it anyway.
        if let Some(handle) = state.pending_server_connect.take() {
            handle.abort();
            *shared_server_addr.write().await = None;
            state.stats.server_status = "disconnected".to_string();
            let _ = app_handle.emit(
                "server-status-changed",
                serde_json::json!({ "status": "disconnected" }),
            );
        }
    }
    let last_path = state.data_dir.join("last_ed2k_server.json");
    let names_it = ed2k::server_list::LastEd2kServer::load(&last_path)
        .is_some_and(|last| last.ip == ip && last.port == port);
    if names_it {
        if let Err(e) = std::fs::remove_file(&last_path) {
            warn!("Could not forget the removed server as the last one: {e}");
        }
    }
}

pub(super) fn server_entry_to_info(server: &ServerEntry) -> ServerInfo {
    ServerInfo {
        ip: server.ip.clone(),
        port: server.port,
        name: server.name.clone(),
        description: server.description.clone(),
        user_count: server.user_count,
        file_count: server.file_count,
        max_users: server.max_users,
        soft_files: server.soft_files,
        hard_files: server.hard_files,
        is_static: server.is_static,
        priority: server.priority.as_str().to_string(),
        fail_count: server.fail_count,
        filtered: server.filtered,
        client_id: 0,
        is_low_id: false,
    }
}

/// The `(ip, port)` the connected server is filed under in the server list.
/// `server_addr` holds the list address, not the obfuscation port the socket
/// may have gone to (see `on_server_connect_result`).
pub(super) fn connected_server_list_key(state: &NetworkState) -> Option<(String, u16)> {
    let addr = state.server_addr?;
    Some((addr.ip().to_string(), addr.port()))
}

pub(super) fn connected_server_info(state: &NetworkState) -> Option<ServerInfo> {
    let session = &state.server_connection.as_ref()?.session;
    let (ip, port) = connected_server_list_key(state)?;
    // The live session carries the user/file counts but not the capacity
    // limits — those come from `server.met` (ST_MAXUSERS / ST_SOFTFILES /
    // ST_HARDFILES) or an extended UDP status reply. Zeroing them here meant
    // the server the user is actually on was the one row that could never show
    // its limits, which is backwards. Borrow them from the list entry.
    let limits = state.server_list.find_by_addr(&ip, port);
    // A server that names itself on the wire wins; otherwise show what the
    // list calls it rather than a blank.
    let name = if session.server_name.trim().is_empty() {
        limits.map(|s| s.name.clone()).unwrap_or_default()
    } else {
        session.server_name.clone()
    };
    Some(ServerInfo {
        ip,
        port,
        name,
        description: limits.map(|s| s.description.clone()).unwrap_or_default(),
        user_count: session.user_count,
        file_count: session.file_count,
        max_users: limits.map(|s| s.max_users).unwrap_or(0),
        soft_files: limits.map(|s| s.soft_files).unwrap_or(0),
        hard_files: limits.map(|s| s.hard_files).unwrap_or(0),
        is_static: limits.is_some_and(|s| s.is_static),
        priority: limits
            .map(|s| s.priority)
            .unwrap_or(crate::network::ed2k::server_list::ServerPriority::Normal)
            .as_str()
            .to_string(),
        fail_count: 0,
        filtered: false,
        client_id: state.server_client_id,
        is_low_id: state.low_id,
    })
}

#[cfg(test)]
mod reconnect_backoff_tests {
    use super::*;

    fn english_messages() -> serde_json::Map<String, serde_json::Value> {
        serde_json::from_str(include_str!("../../../messages/en.json")).expect("en.json parses")
    }

    fn placeholders(text: &str) -> std::collections::BTreeSet<String> {
        text.split('{')
            .skip(1)
            .filter_map(|rest| rest.split_once('}').map(|(name, _)| name.to_string()))
            .collect()
    }

    /// Every server log line is a `server_log_*` message taking exactly the
    /// arguments the line carries, with `{reason}` where it says why, and every
    /// such message is a line Ember writes.
    #[test]
    fn every_server_log_line_is_a_message_with_its_arguments() {
        use crate::network::ed2k::server::ServerMessageLine;
        let en = english_messages();
        let error = "Connect failed: deadline has elapsed";
        let lines = [
            log_line::connecting("192.0.2.1:4661"),
            log_line::trying_encrypted("192.0.2.1:4662"),
            log_line::encrypted_established(),
            log_line::encrypted_failed(4661),
            log_line::tcp_established(),
            log_line::sending_login(4662),
            log_line::encrypted_login_failed(error),
            log_line::sending_plain_login(4662),
            log_line::connected("A server", 10, 20, "HighID"),
            log_line::reassigned("LowID", 7),
            log_line::added_from_update(2),
            log_line::added_from_server(3),
            log_line::moved("192.0.2.1:4661", "192.0.2.2:4661"),
            log_line::blocked("192.0.2.1:4661"),
            log_line::not_connecting("192.0.2.1:4661", &ServerDialRefusal::BlockedByIpFilter.to_string()),
            log_line::disconnecting(),
            log_line::disconnected("User disconnected"),
            log_line::failed(error),
            log_line::retrying(error, 1, AUTO_CONNECT_MAX_FAILURES),
            log_line::retrying_later(error, 5),
            log_line::retrying_network_down(error, 30),
            log_line::auto_connect_failed("server.met download failed"),
            log_line::connection_error("task 7 panicked"),
            log_line::server_message(&ServerMessageLine::Info("Welcome".into())),
            log_line::server_message(&ServerMessageLine::Warning("Full".into())),
            log_line::server_message(&ServerMessageLine::Error("Banned".into())),
        ];
        let mut written = std::collections::BTreeSet::new();
        for line in &lines {
            let key = format!("server_log_{}", line.key.expect("every line has a message"));
            let text = en
                .get(&key)
                .and_then(|value| value.as_str())
                .unwrap_or_else(|| panic!("{key} is not in en.json"));
            let mut args: std::collections::BTreeSet<String> = line.args.keys().map(|name| name.to_string()).collect();
            if line.reason.is_some() {
                args.insert("reason".to_string());
            }
            assert_eq!(placeholders(text), args, "{key}");
            written.insert(key);
        }
        let messages: std::collections::BTreeSet<String> = en
            .keys()
            .filter(|key| key.starts_with("server_log_") && !key.starts_with("server_log_reason_"))
            .cloned()
            .collect();
        assert_eq!(messages, written, "every server_log_ message is a line Ember writes");
    }

    /// The error text the connect task and the session hand back comes down
    /// to the cause the page names, from the OS's code where there is one and
    /// Ember's own sentences otherwise, and to none where it would be a guess.
    #[test]
    fn a_server_error_is_read_for_its_cause() {
        use std::io::ErrorKind;
        let cases: Vec<(String, Option<&str>)> = vec![
            (os_error_text(ErrorKind::ConnectionRefused), Some("refused")),
            (os_error_text(ErrorKind::TimedOut), Some("timed_out")),
            ("Connect failed: deadline has elapsed".into(), Some("timed_out")),
            ("Login failed: server login write timed out".into(), Some("timed_out")),
            (
                "Login failed: Server closed connection after 1 packet(s): server read timed out (TimedOut)".into(),
                Some("timed_out"),
            ),
            (os_error_text(ErrorKind::ConnectionReset), Some("reset")),
            (os_error_text(ErrorKind::ConnectionAborted), Some("aborted")),
            (os_error_text(ErrorKind::HostUnreachable), Some("host_unreachable")),
            ("could not reach preferred server 192.0.2.1:4661".into(), Some("host_unreachable")),
            (os_error_text(ErrorKind::NetworkUnreachable), Some("network_down")),
            (os_error_text(ErrorKind::BrokenPipe), Some("lost")),
            ("server write failed, stream unusable: server writer stopped".into(), Some("lost")),
            ("watchdog: server marked connected without a live session".into(), Some("lost")),
            (
                "Login failed: Server closed connection after 3 packet(s): early eof (UnexpectedEof)".into(),
                Some("closed"),
            ),
            ("server reader stopped".into(), Some("closed")),
            ("Connect failed: failed to lookup address information: Name or service not known".into(), Some("dns")),
            ("Connect failed: No IPv4 address found for example.org:4661".into(), Some("dns")),
            ("Connect failed: No such host is known. (os error 11001)".into(), Some("dns")),
            ("the server has moved".into(), Some("moved")),
            ("its hostname now points to 192.0.2.2, after moving moments ago".into(), Some("moved")),
            ("blocked by IP filter".into(), Some("ip_filter")),
            (
                format!("preferred server 192.0.2.1:4661: {}", ServerDialRefusal::BlockedByIpFilter),
                Some("ip_filter"),
            ),
            (ServerDialRefusal::NotInList.to_string(), Some("not_listed")),
            ("Login failed: Server rejected login".into(), Some("rejected")),
            ("Login failed: server rejected login (client_id=0)".into(), Some("rejected")),
            (
                "Login failed: Login did not complete within 30s (2 packet(s) received, no IDCHANGE)".into(),
                Some("no_login"),
            ),
            (
                "Login failed: Login sequence did not complete after 50 packets (no IDCHANGE received)".into(),
                Some("no_login"),
            ),
            ("User disconnected".into(), Some("you")),
            ("watchdog: no server activity for 120s".into(), Some("silent")),
            ("Login failed: server sent an ID change without an ID (2 bytes)".into(), Some("bad_reply")),
            ("server packet 0x38 parse panicked: index out of bounds".into(), Some("bad_reply")),
            (
                "no last server in the list, no High priority server, and eMule Sunrise missing or Low priority".into(),
                Some("no_server"),
            ),
            ("server.met download failed".into(), Some("server_met")),
            ("downloaded server.met could not be parsed".into(), Some("server_met")),
            ("server connection task failed".into(), None),
            ("Connect failed: something no one has seen".into(), None),
        ];
        for (error, cause) in &cases {
            assert_eq!(server_error_cause(error), *cause, "{error}");
        }
        let en = english_messages();
        let named: std::collections::BTreeSet<String> = cases
            .iter()
            .filter_map(|(_, cause)| cause.map(|cause| format!("server_log_reason_{cause}")))
            .collect();
        let messages: std::collections::BTreeSet<String> =
            en.keys().filter(|key| key.starts_with("server_log_reason_")).cloned().collect();
        assert_eq!(messages, named, "a message for every cause, and a cause for every message");
        for key in &messages {
            assert!(placeholders(en[key].as_str().unwrap_or_default()).is_empty(), "{key} takes nothing");
        }
    }

    /// A server that accepts the login and kicks us 20 s later: each redial
    /// has to wait longer than the last, and auto-reconnect gives up after
    /// `AUTO_CONNECT_MAX_FAILURES` of them instead of redialing forever.
    #[test]
    fn repeated_short_sessions_back_off_and_then_stop() {
        let mut failures = 0;
        let mut last_backoff = server_reconnect_backoff_secs(failures);
        for expected in 1..=AUTO_CONNECT_MAX_FAILURES {
            failures = reconnect_failures_after_session(failures, 20);
            assert_eq!(failures, expected);
            let backoff = server_reconnect_backoff_secs(failures);
            assert!(backoff > last_backoff, "backoff must grow: {backoff} after {last_backoff}");
            last_backoff = backoff;
        }
        assert!(failures >= AUTO_CONNECT_MAX_FAILURES);
    }

    #[test]
    fn only_a_session_that_lasts_clears_the_count() {
        assert_eq!(
            reconnect_failures_after_session(2, SHORT_SERVER_SESSION_SECS - 1),
            3
        );
        assert_eq!(reconnect_failures_after_session(2, SHORT_SERVER_SESSION_SECS), 0);
    }

    /// A router reboot outlasts the fast retries. With auto-connect on, the
    /// preferred server keeps being retried every few minutes instead of
    /// being given up on for the rest of the session.
    #[test]
    fn spent_fast_retries_fall_back_to_a_capped_slow_schedule_while_auto_connect_is_on() {
        let fast = server_reconnect_backoff_secs(AUTO_CONNECT_MAX_FAILURES - 1);
        let slow: Vec<u64> = (0..6)
            .map(|round| server_reconnect_backoff_secs(AUTO_CONNECT_MAX_FAILURES + round))
            .collect();
        assert_eq!(slow, [300, 600, 900, 900, 900, 900]);
        assert!(slow[0] > fast);
        assert_eq!(server_reconnect_backoff_secs(u32::MAX), SERVER_SLOW_RECONNECT_MAX_SECS);

        let on = AppSettings {
            auto_connect_server: true,
            ..AppSettings::default()
        };
        let off = AppSettings {
            auto_connect_server: false,
            ..AppSettings::default()
        };
        assert!(!server_auto_reconnect_gives_up(AUTO_CONNECT_MAX_FAILURES + 50, &on));
        assert!(!server_auto_reconnect_gives_up(AUTO_CONNECT_MAX_FAILURES - 1, &off));
        assert!(server_auto_reconnect_gives_up(AUTO_CONNECT_MAX_FAILURES, &off));
    }

    fn os_error_text(kind: std::io::ErrorKind) -> String {
        let code = (1..20_000)
            .find(|code| std::io::Error::from_raw_os_error(*code).kind() == kind)
            .expect("no raw OS error maps to this kind here");
        format!("Connect failed: {}", std::io::Error::from_raw_os_error(code))
    }

    #[test]
    fn only_our_own_network_being_down_is_not_a_server_failure() {
        use std::io::ErrorKind;
        assert!(server_connect_error_is_network_down(&os_error_text(
            ErrorKind::NetworkUnreachable
        )));
        assert!(server_connect_error_is_network_down(&os_error_text(ErrorKind::NetworkDown)));
        assert!(!server_connect_error_is_network_down(&os_error_text(
            ErrorKind::ConnectionRefused
        )));
        assert!(!server_connect_error_is_network_down("Connect failed: deadline has elapsed"));
        assert!(!server_connect_error_is_network_down("Login failed: server rejected login (client_id=0)"));
        assert_eq!(
            server_reconnect_wait_secs(AUTO_CONNECT_MAX_FAILURES + 2, true),
            SERVER_NETWORK_DOWN_RETRY_SECS
        );
    }
}
