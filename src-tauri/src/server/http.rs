//! `emberd`'s web interface: the web UI's files, the login, the commands
//! (`POST /api/invoke/{command}`), the events (`GET /api/events`, a
//! WebSocket) and the library's media (`GET /api/media?path=`).
//!
//! Every route but the files, the health check and the login pages needs a
//! session cookie or a token. A request that changes anything also has to
//! come from the web UI itself: it carries `X-Ember-Request`, which a form on
//! another site cannot send, and an `Origin` naming this server, if any.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as UrlPath, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast::error::RecvError;

use super::auth::{Auth, Refusal};
use crate::host::{AppHandle, Handler, Invoke, InvokeError};
use crate::security::logging::ACCESS_TARGET;

const SESSION_COOKIE: &str = "emberd_session";
/// The header the web UI sends with every request that changes something.
const REQUEST_HEADER: &str = "x-ember-request";
/// Largest request body: a command's arguments, or an uploaded list.
const MAX_BODY: usize = 64 * 1024 * 1024;
/// How often an open event stream checks that its session still holds.
const SESSION_RECHECK: Duration = Duration::from_secs(60);
/// The close code that tells the web UI it fell behind and should read its
/// state afresh, rather than that it was logged out.
const CLOSE_BEHIND: u16 = 4000;
const CLOSE_LOGGED_OUT: u16 = 4001;

pub struct Web {
    app: AppHandle,
    auth: Arc<Auth>,
    commands: HashMap<&'static str, Handler>,
    /// The Content-Security-Policy, with the hashes of `index.html`'s own
    /// scripts.
    csp: HeaderValue,
    tls: bool,
    /// The names it answers to, if the config says (`web.hosts`); else they
    /// are learned ([`admit_names`]).
    hosts: Option<Vec<String>>,
    /// Unknown public names it was asked for by, and whether that was
    /// refused, each logged once.
    names_noted: parking_lot::Mutex<std::collections::HashSet<(String, bool)>>,
    /// Turns at checking a password; see [`PASSWORD_WORK`].
    password_work: Arc<tokio::sync::Semaphore>,
    saves: Saves,
}

/// Password checks at once. Argon2 takes a moment and 19 MiB each time, so a
/// flood of logins waits its turn rather than taking the server's memory.
const PASSWORD_WORK: usize = 2;
/// How long a login waits for its turn before it is told to try again.
const PASSWORD_WAIT: Duration = Duration::from_secs(20);
/// Largest login, setup or password change: a password is at most 1 KiB.
const SMALL_BODY: usize = 16 * 1024;
/// Connections to the web interface at once, so it cannot take the file
/// handles Ember's networks need.
const MAX_CONNECTIONS: usize = 256;
/// Of those, what one address (an IPv6 /64) may hold, so one client with no
/// password cannot take every slot and lock the owner out. Loopback is not
/// counted: behind a reverse proxy every browser arrives from it.
const MAX_CONNECTIONS_PER_PEER: usize = 32;
/// The same for an address of a private network: a reverse proxy on another
/// machine or in another container brings every browser from its own, and may
/// open a connection for each of the 60 files a page starts with.
const MAX_CONNECTIONS_PER_LOCAL_PEER: usize = 128;

fn connections_allowed(peer: std::net::IpAddr) -> usize {
    let private = match peer.to_canonical() {
        std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        std::net::IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    };
    if private { MAX_CONNECTIONS_PER_LOCAL_PEER } else { MAX_CONNECTIONS_PER_PEER }
}

/// A connection's place in [`MAX_CONNECTIONS_PER_PEER`], given back when it
/// ends.
struct PeerSlot {
    counts: Arc<parking_lot::Mutex<HashMap<std::net::IpAddr, usize>>>,
    key: Option<std::net::IpAddr>,
}

impl PeerSlot {
    fn take(counts: &Arc<parking_lot::Mutex<HashMap<std::net::IpAddr, usize>>>, peer: std::net::IpAddr) -> Option<Self> {
        // Before the key, in which `::1` is only its network.
        if peer.to_canonical().is_loopback() {
            return Some(PeerSlot { counts: counts.clone(), key: None });
        }
        let key = super::auth::throttle_key(peer);
        let mut held = counts.lock();
        let count = held.entry(key).or_insert(0);
        if *count >= connections_allowed(peer) {
            return None;
        }
        *count += 1;
        Some(PeerSlot { counts: counts.clone(), key: Some(key) })
    }
}

impl Drop for PeerSlot {
    fn drop(&mut self) {
        let Some(key) = self.key else { return };
        let mut held = self.counts.lock();
        if let Some(count) = held.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                held.remove(&key);
            }
        }
    }
}

/// A connection's place in both counts. An event stream outlives the
/// connection it began on, which ends for the server with the upgrade, so
/// each request carries this for the stream to hold on to.
type Places = Arc<(tokio::sync::OwnedSemaphorePermit, PeerSlot)>;

/// The same for the control socket, which a script may hold open beside the
/// pages; its own count, so neither can crowd the other out.
#[cfg(unix)]
const MAX_CONTROL_CONNECTIONS: usize = 64;
/// How long a connection has to send its request's headers, and a TLS
/// handshake to finish, so a client that never does lets its connection go.
const HEADER_WAIT: Duration = Duration::from_secs(30);
/// How often the event stream pings the page: inside the minute a reverse
/// proxy lets a quiet socket live.
const EVENT_PING: Duration = Duration::from_secs(25);
/// What the page hears with each (`runtime/web/event.ts`).
const ALIVE: &str = r#"{"event":"emberd:alive","payload":null}"#;
const TLS_WAIT: Duration = Duration::from_secs(15);
/// How long a client may take none of an answer before its connection goes, or
/// ones that stop reading would hold every slot. Any progress starts it over,
/// and it is generous because the system reports room to write only once a
/// good part of its buffer has drained, a while on a slow link.
const WRITE_WAIT: Duration = Duration::from_secs(120);
/// The same for what a signed-in browser asked for: a paused video or download
/// stops reading for as long as the pause lasts. A player cut off after even
/// this asks for the rest by range when it plays on.
const SIGNED_IN_WRITE_WAIT: Duration = Duration::from_secs(60 * 60);

/// How long a connection's writes may stand still, set for each request.
#[derive(Clone)]
struct WritePatience(Arc<std::sync::atomic::AtomicU64>);

impl WritePatience {
    fn new(wait: Duration) -> Self {
        let patience = WritePatience(Arc::default());
        patience.set(wait);
        patience
    }

    fn set(&self, wait: Duration) {
        let millis = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        self.0.store(millis, std::sync::atomic::Ordering::Relaxed);
    }

    fn get(&self) -> Duration {
        Duration::from_millis(self.0.load(std::sync::atomic::Ordering::Relaxed))
    }
}

/// A connection that fails once a write has stood still for its
/// [`WritePatience`]. Only a write that is waiting runs the clock: an event
/// stream with nothing to say, or an answer still being made, does not.
struct StallTimeout<S> {
    inner: S,
    patience: WritePatience,
    stalled: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<S> StallTimeout<S> {
    fn new(inner: S, patience: WritePatience) -> Self {
        StallTimeout { inner, patience, stalled: None }
    }

    fn wrote(
        &mut self,
        cx: &mut std::task::Context<'_>,
        result: std::task::Poll<std::io::Result<usize>>,
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        if result.is_ready() {
            self.stalled = None;
            return result;
        }
        let wait = self.patience.get();
        let stalled = self.stalled.get_or_insert_with(|| Box::pin(tokio::time::sleep(wait)));
        match std::future::Future::poll(stalled.as_mut(), cx) {
            Poll::Ready(()) => {
                Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the client stopped reading")))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for StallTimeout<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buffer)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for StallTimeout<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut this.inner).poll_write(cx, buffer);
        this.wrote(cx, result)
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffers: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = std::pin::Pin::new(&mut this.inner).poll_write_vectored(cx, buffers);
        this.wrote(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn password_turn(web: &Web) -> Option<tokio::sync::OwnedSemaphorePermit> {
    tokio::time::timeout(PASSWORD_WAIT, web.password_work.clone().acquire_owned()).await.ok()?.ok()
}

fn busy() -> Response {
    refuse(StatusCode::SERVICE_UNAVAILABLE, "server_busy", "emberd is busy; try again in a moment")
}

/// The whole of a login's, setup's or password change's small body within
/// this long, read before anyone has signed in: a client trickling one in
/// would hold its connection for good.
const SMALL_BODY_WAIT: Duration = Duration::from_secs(20);

async fn small_body_in_time(request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    match tokio::time::timeout(SMALL_BODY_WAIT, axum::body::to_bytes(body, SMALL_BODY)).await {
        Ok(Ok(bytes)) => next.run(Request::from_parts(parts, Body::from(bytes))).await,
        Ok(Err(_)) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Err(_) => busy(),
    }
}

/// The web UI's `index.html` boots with an inline script, which a policy
/// without its hash would block, as Tauri's own build adds it for the window.
fn content_security_policy(web_root: &Path) -> HeaderValue {
    let index = std::fs::read_to_string(web_root.join("index.html")).unwrap_or_default();
    let mut hashes = String::new();
    let mut rest = index.as_str();
    while let Some(open) = rest.find("<script") {
        let after = &rest[open..];
        let Some(tag_end) = after.find('>') else { break };
        let tag = &after[..tag_end];
        let body_start = tag_end + 1;
        let Some(close) = after[body_start..].find("</script>") else { break };
        let body = &after[body_start..body_start + close];
        if !tag.contains("src=") && !body.trim().is_empty() {
            let digest = Sha256::digest(body.as_bytes());
            hashes.push_str(&format!(" 'sha256-{}'", base64::engine::general_purpose::STANDARD.encode(digest)));
        }
        rest = &after[body_start + close..];
    }
    let policy = format!(
        "default-src 'self'; script-src 'self'{hashes}; style-src 'self' 'unsafe-inline'; style-src-elem 'self'; \
         img-src 'self' data:; media-src 'self'; connect-src 'self'; base-uri 'self'; object-src 'none'; \
         frame-ancestors 'none'; form-action 'none'; worker-src 'none'"
    );
    HeaderValue::from_str(&policy).unwrap_or_else(|_| HeaderValue::from_static("default-src 'self'"))
}

impl Web {
    pub fn new(app: AppHandle, auth: Arc<Auth>, config: &super::config::Config) -> Self {
        let commands = crate::command_table::SERVER_COMMANDS.iter().copied().collect();
        Web {
            app,
            auth,
            commands,
            csp: content_security_policy(&config.web_root),
            tls: config.tls.is_some(),
            hosts: config.hosts.clone(),
            names_noted: parking_lot::Mutex::default(),
            password_work: Arc::new(tokio::sync::Semaphore::new(PASSWORD_WORK)),
            saves: Saves::default(),
        }
    }
}

type Shared = Arc<Web>;

pub fn router(web: Shared, web_root: &Path) -> Router {
    let index = web_root.join("index.html");
    let files = tower_http::services::ServeDir::new(web_root)
        .append_index_html_on_directories(true)
        .fallback(tower_http::services::ServeFile::new(index));
    Router::new()
        .route("/api/health", get(health))
        .route("/api/session", get(session))
        .route("/api/setup", post(set_up).layer(DefaultBodyLimit::max(SMALL_BODY)).layer(middleware::from_fn(small_body_in_time)))
        .route("/api/login", post(log_in).layer(DefaultBodyLimit::max(SMALL_BODY)).layer(middleware::from_fn(small_body_in_time)))
        .route("/api/logout", post(log_out))
        .route(
            "/api/password",
            post(change_password).layer(DefaultBodyLimit::max(SMALL_BODY)).layer(middleware::from_fn(small_body_in_time)),
        )
        .route("/api/restart", post(restart))
        .route("/api/host", post(allow_host))
        .route("/api/invoke/{command}", post(invoke))
        .route("/api/events", get(events))
        .route("/api/media", get(media))
        .route("/api/file", get(download))
        .route("/api/saved/{id}", get(saved))
        .route("/api/backup", post(upload_backup))
        .route("/api/upload", post(upload))
        .fallback_service(files)
        .layer(middleware::from_fn_with_state(web.clone(), guard))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(web)
}

/// Every session cookie a request carries. Cookies are not kept apart by port,
/// so another program on this host, or a parent domain, can add one of the
/// same name, which must not hide ours.
fn cookie_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, value)| *name == SESSION_COOKIE && !value.is_empty())
        .map(|(_, value)| value.to_string())
        .collect()
}

/// The session a request comes with: the cookie that is one, or the first, for
/// [`Auth::use_session`] to clear away if it has expired.
fn cookie_token(auth: &Auth, headers: &HeaderMap) -> Option<String> {
    let mut tokens = cookie_tokens(headers);
    let live = tokens.iter().position(|token| auth.holds_session(token)).unwrap_or(0);
    (!tokens.is_empty()).then(|| tokens.swap_remove(live))
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Whether the request's `Origin`, if it has one, is this server: the `Host`
/// it was sent to, or, from a proxy on this computer, the host the proxy says
/// the browser asked for. nginx and Apache pass their own upstream address as
/// `Host` unless told otherwise. Reached over HTTPS (`https_only`), a page of
/// the same name on plain HTTP is not this server's: anyone on the way to the
/// browser can write one.
fn same_origin(headers: &HeaderMap, via_local_proxy: bool, https_only: bool) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let (scheme, authority) = origin.split_once("://").unwrap_or(("", ""));
    if https_only && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let names = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .is_some_and(|host| !authority.is_empty() && authority.eq_ignore_ascii_case(host.trim()))
    };
    names(header::HOST.as_str()) || (via_local_proxy && names("x-forwarded-host"))
}

/// Whether the browser asked over HTTPS, by emberd's own or by what a reverse
/// proxy says. The proxy may be on another machine or in another container, so
/// it is believed from anywhere: all a client gains by claiming it is a cookie
/// kept off plain HTTP and a stricter check of its own `Origin`.
fn asked_over_https(web: &Web, headers: &HeaderMap) -> bool {
    web.tls
        || headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            // `wss`, as some proxies call the event stream's.
            .is_some_and(|proto| ["https", "wss"].iter().any(|secure| proto.trim().eq_ignore_ascii_case(secure)))
}

/// Endings of names that only a local network's own DNS or mDNS answers for,
/// so no site on the internet can have a page under one.
const LOCAL_ENDINGS: &[&str] =
    &[".localhost", ".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain"];

/// Whether a request was sent to a public name that is not one of `listed`.
fn has_unlisted_name(headers: &HeaderMap, via_local_proxy: bool, listed: &[String]) -> bool {
    public_names(headers, via_local_proxy).iter().any(|name| !listed.contains(name))
}

/// A site can point its own name at this server (DNS rebinding), and its page
/// then counts as the same site here; an address, a name with no dot (a
/// computer's, or a Docker service's) or a local one cannot be used that way.
fn is_local_name(name: &str) -> bool {
    !name.contains('.')
        || name.parse::<std::net::IpAddr>().is_ok()
        || LOCAL_ENDINGS.iter().any(|ending| name.ends_with(ending))
}

/// Every public name a request says it was sent to: its `Host`, and from a
/// proxy on this computer, which may put its own upstream address there, each
/// name in `X-Forwarded-Host` as well. A page may write that header itself,
/// and a proxy may add to what the page wrote, so none of them stands in for
/// another: each has to be allowed.
fn public_names(headers: &HeaderMap, via_local_proxy: bool) -> Vec<String> {
    // A browser always sends a `Host`.
    let mut names: Vec<String> = headers
        .get(header::HOST)
        .map(|host| super::config::host_name(&String::from_utf8_lossy(host.as_bytes())))
        .filter(|name| !is_local_name(name))
        .into_iter()
        .collect();
    if via_local_proxy {
        for value in headers.get_all("x-forwarded-host") {
            for host in String::from_utf8_lossy(value.as_bytes()).split(',') {
                let name = super::config::host_name(host);
                if !is_local_name(&name) && !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    }
    names
}

/// What a request carries that lets it in, without marking its session used.
fn credential(web: &Web, headers: &HeaderMap) -> Option<Caller> {
    if bearer_token(headers).is_some_and(|token| web.auth.api_token_valid(&token)) {
        return Some(Caller::Token);
    }
    // One that is not ours is a proxy's own, which says nothing of the cookie.
    cookie_token(&web.auth, headers).filter(|token| web.auth.holds_session(token)).map(Caller::Session)
}

/// With no `web.hosts`: the answer to a request sent to the public `names`, if
/// it is refused.
///
/// A reverse proxy's domain looks just like a rebound one, but for who uses
/// it: a browser gives a session cookie only to the name that set it, so a
/// page under a rebound name never has one. A request with a session or the
/// API token is therefore let in by any name, and teaches it. One without is
/// refused by a name nobody signed in has used, once there has been a sign-in
/// to learn from; until then it is let in, or the owner of a domain whose
/// session had run out could not sign in.
fn admit_names(web: &Web, headers: &HeaderMap, via_local_proxy: bool, names: &[String]) -> Option<Response> {
    if names.is_empty() {
        return None;
    }
    if let Some(caller) = credential(web, headers) {
        // `guard` refuses the rest of these; they teach nothing.
        if same_origin(headers, via_local_proxy, asked_over_https(web, headers)) {
            learn_names(web, names, matches!(caller, Caller::Session(_)));
        }
        return None;
    }
    let unknown = names.iter().find(|name| !web.auth.host_known(name))?;
    let refused = web.auth.hosts_settled();
    note_unknown_name(web, unknown, refused);
    refused.then(|| refuse_name(unknown))
}

/// Remember the names someone signed in uses; see [`Auth::learn_hosts`].
fn learn_names(web: &Web, names: &[String], settles: bool) {
    // Nothing that could not be a name in `web.hosts` is worth keeping.
    let names: Vec<String> = names.iter().filter(|name| super::config::parse_host(name).is_ok()).cloned().collect();
    for name in web.auth.learn_hosts(&names, settles) {
        tracing::info!("The web interface answers to {name} from now on");
    }
}

/// The page a person sees at a name emberd does not know. Plain text, so it
/// needs none of the web UI's files, and nothing in the name is markup.
fn refuse_name(name: &str) -> Response {
    // `emberd ctl` needs a Unix socket.
    let by_command = if cfg!(unix) {
        let shown = super::config::parse_host(name).unwrap_or_else(|_| "ember.example.com".to_string());
        format!("run this on the server, as the user emberd runs as:\n\n    emberd ctl allow-host {shown}\n\nor ")
    } else {
        String::new()
    };
    let text = format!(
        "emberd does not know this name, so it does not answer to it. This keeps other websites from \
         reaching it through a name of their own.\n\n\
         If the name is yours, {by_command}list every name you use in web.hosts in emberd's config file \
         (or in EMBERD_HOSTS) and restart emberd. Until then, open emberd by its IP address or its local \
         name.\n"
    );
    (StatusCode::MISDIRECTED_REQUEST, text).into_response()
}

/// The most names [`note_unknown_name`] logs, as anyone can send any.
const MAX_NAMES_NOTED: usize = 32;

fn note_unknown_name(web: &Web, name: &str, refused: bool) {
    let mut noted = web.names_noted.lock();
    let key = (name.to_string(), refused);
    if noted.len() >= MAX_NAMES_NOTED || noted.contains(&key) {
        return;
    }
    if refused {
        tracing::warn!(
            "Refused to answer to {name:?}, a name nobody has signed in by. If it is yours, run \
             emberd ctl allow-host with it, or list it in web.hosts (EMBERD_HOSTS)."
        );
    } else {
        tracing::warn!(
            "The web interface was opened as {name:?}. After the next sign-in, emberd refuses public \
             names nobody has signed in by."
        );
    }
    noted.insert(key);
}

fn refuse(status: StatusCode, code: &'static str, message: &str) -> Response {
    (status, Json(json!({ "error": crate::commands::errors::coded(code, message) }))).into_response()
}

/// How a request was let in.
#[derive(Clone)]
enum Caller {
    Session(String),
    Token,
}

/// Marks a request that came in on the control socket (`emberd ctl`). Only
/// emberd's own user, or its group under systemd, can open that socket, and it
/// counts as the API token. The group cannot read the token itself, so the
/// socket is asked for the password where a session is
/// ([`confirmed_by_password`]).
#[derive(Clone, Copy)]
struct ControlSocket;

/// Security headers on everything, a refusal included, around [`admit`].
async fn guard(State(web): State<Shared>, request: Request, next: Next) -> Response {
    let api = request.uri().path().starts_with("/api/");
    let mut response = admit(&web, request, next).await;
    let refused_name = response.status() == StatusCode::MISDIRECTED_REQUEST;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, web.csp.clone());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
    let html = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"));
    if api || html || refused_name {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

/// The session or token on what needs one, and the same-site checks on what
/// changes anything.
async fn admit(web: &Shared, mut request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    let api = path.starts_with("/api/");
    // Logging out is open to a session already gone, so its cookie is still
    // cleared rather than left behind a refusal.
    let public = matches!(path.as_str(), "/api/health" | "/api/session" | "/api/setup" | "/api/login" | "/api/logout");
    let control = request.extensions().get::<ControlSocket>().is_some();
    let from_loopback = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        // `::ffff:127.0.0.1`, as a socket listening on `[::]` sees it, too.
        .is_some_and(|ConnectInfo(peer)| peer.ip().to_canonical().is_loopback());
    let headers = request.headers();
    // `emberd ctl` names no host of its own, and a health check says nothing
    // a stranger could use.
    let mut learnable: Option<Vec<String>> = None;
    if !control && path != "/api/health" {
        match &web.hosts {
            Some(listed) => {
                if has_unlisted_name(headers, from_loopback, listed) {
                    // Plain text: a person opening the page reads it as it is.
                    return (
                        StatusCode::MISDIRECTED_REQUEST,
                        "emberd does not answer to this name. Add it to web.hosts (EMBERD_HOSTS) and restart emberd.",
                    )
                        .into_response();
                }
            }
            None => {
                let names = public_names(headers, from_loopback);
                if let Some(refused) = admit_names(web, headers, from_loopback, &names) {
                    return refused;
                }
                learnable = Some(names);
            }
        }
    }
    // Behind an HTTPS reverse proxy emberd itself speaks plain HTTP, and the
    // session cookie went out without `Secure`, so a typed `http://` address
    // would send it in the clear.
    let https = asked_over_https(web, headers);
    let changes = request.method() != Method::GET && request.method() != Method::HEAD;
    let bearer = bearer_token(headers);
    let mut refresh_cookie: Option<String> = None;

    if api {
        // A token is for scripts, which send no cookies a page could abuse.
        let caller = match (&bearer, cookie_token(&web.auth, headers)) {
            _ if control => Some(Caller::Token),
            (Some(token), _) if web.auth.api_token_valid(token) => Some(Caller::Token),
            // Any other is a proxy's own, and the cookie decides.
            (_, Some(token)) => match web.auth.use_session(&token) {
                Some(refresh) => {
                    if refresh {
                        refresh_cookie = Some(token.clone());
                    }
                    Some(Caller::Session(token))
                }
                None => None,
            },
            _ => None,
        };
        let from_page = !matches!(caller, Some(Caller::Token));
        if from_page && !same_origin(headers, from_loopback, https) {
            return refuse(StatusCode::FORBIDDEN, "server_cross_origin", "That request came from another site");
        }
        if from_page && changes && headers.get(REQUEST_HEADER).is_none() {
            return refuse(StatusCode::FORBIDDEN, "server_cross_origin", "That request did not come from Ember's page");
        }
        match caller {
            Some(caller) => {
                // The event stream is never paused: a page that stops taking
                // events is gone, and reconnects if it was only asleep.
                if path != "/api/events" {
                    if let Some(patience) = request.extensions().get::<WritePatience>() {
                        patience.set(SIGNED_IN_WRITE_WAIT);
                    }
                }
                request.extensions_mut().insert(caller);
            }
            None if public => {}
            None => return refuse(StatusCode::UNAUTHORIZED, "server_login_required", "Log in to Ember first"),
        }
    }

    let mut response = next.run(request).await;
    // Signed in just now, by these names or by an address or local name. A
    // wrong password or setup code answers with an error, and teaches nothing.
    if matches!(path.as_str(), "/api/login" | "/api/setup") && response.status().is_success() {
        if let Some(names) = learnable {
            learn_names(web, &names, true);
        }
    }
    let headers = response.headers_mut();
    // The cookie's own lifetime runs from when it was set; renewed with the
    // session's, or an active session would be logged out after the idle limit.
    if let Some(token) = refresh_cookie {
        if !headers.contains_key(header::SET_COOKIE) {
            headers.insert(header::SET_COOKIE, session_cookie(web, &token));
        }
    }
    if https {
        if let Some(secured) = headers
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .filter(|cookie| cookie.starts_with(SESSION_COOKIE) && !cookie.contains("; Secure"))
            .and_then(|cookie| HeaderValue::from_str(&format!("{cookie}; Secure")).ok())
        {
            headers.insert(header::SET_COOKIE, secured);
        }
    }
    response
}

fn session_cookie(web: &Web, token: &str) -> HeaderValue {
    let secure = if web.tls { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000{secure}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn cleared_cookie() -> HeaderValue {
    HeaderValue::from_static("emberd_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
}

fn signed_in(web: &Web, token: &str) -> Response {
    let mut response = Json(json!({ "ok": true })).into_response();
    response.headers_mut().insert(header::SET_COOKIE, session_cookie(web, token));
    response
}

fn refusal(refusal: Refusal) -> Response {
    match refusal {
        Refusal::Wrong => refuse(StatusCode::UNAUTHORIZED, "server_wrong_password", "That is not the password"),
        Refusal::WrongSetupCode => refuse(
            StatusCode::UNAUTHORIZED,
            "server_wrong_setup_code",
            "That is not the setup code; emberd prints it in its log",
        ),
        Refusal::Wait(wait) => {
            // Rounded up: a second early would be refused again.
            let secs = (wait.as_secs() + u64::from(wait.subsec_nanos() > 0)).to_string();
            let error = crate::commands::errors::coded_ctx("server_login_wait", "Too many wrong tries; wait and try again", &secs);
            let mut response = (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": error }))).into_response();
            if let Ok(value) = HeaderValue::from_str(&secs) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
            response
        }
        Refusal::WrongStep => refuse(StatusCode::CONFLICT, "server_wrong_step", "Reload the page and try again"),
        Refusal::Invalid(code) => refuse(StatusCode::BAD_REQUEST, code, "That password cannot be used"),
    }
}

/// Whether emberd does its work, for Docker and monitoring: the pages answer
/// on after the network has stopped, which alone would look well.
async fn health(State(web): State<Shared>) -> (StatusCode, &'static str) {
    let stopped = crate::host::Manager::try_state::<crate::app_state::AppState>(&web.app)
        .is_some_and(|state| state.shutdown_complete.load(std::sync::atomic::Ordering::Acquire));
    if stopped {
        // The page knows emberd by these words (`process.ts`).
        (StatusCode::SERVICE_UNAVAILABLE, "the network has stopped")
    } else {
        (StatusCode::OK, "ok")
    }
}

/// What the page needs before anything else: whether to show the app, the
/// login, or the first-run setup.
async fn session(State(web): State<Shared>, headers: HeaderMap) -> Json<Value> {
    let authenticated = cookie_token(&web.auth, &headers).is_some_and(|token| web.auth.session_valid(&token));
    Json(json!({
        "authenticated": authenticated,
        "setup_required": !web.auth.password_set(),
        "min_password_chars": super::auth::MIN_PASSWORD_CHARS,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

#[derive(Deserialize)]
struct SetUpBody {
    code: String,
    password: String,
}

async fn set_up(State(web): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, Json(body): Json<SetUpBody>) -> Response {
    let ip = peer.ip();
    let auth = web.auth.clone();
    let Some(turn) = password_turn(&web).await else {
        return busy();
    };
    match tokio::task::spawn_blocking(move || {
        let _turn = turn;
        auth.set_up(ip, &body.code, &body.password)
    })
    .await
    {
        Ok(Ok(token)) => {
            tracing::info!(target: ACCESS_TARGET, "The web interface's password was set from {ip}");
            signed_in(&web, &token)
        }
        Ok(Err(e)) => {
            if e == Refusal::WrongSetupCode {
                tracing::warn!(target: ACCESS_TARGET, "A wrong setup code was given to the web interface from {ip}");
            }
            refusal(e)
        }
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "server_internal", "Something went wrong"),
    }
}

#[derive(Deserialize)]
struct LogInBody {
    password: String,
}

async fn log_in(State(web): State<Shared>, ConnectInfo(peer): ConnectInfo<SocketAddr>, Json(body): Json<LogInBody>) -> Response {
    let ip = peer.ip();
    let auth = web.auth.clone();
    let Some(turn) = password_turn(&web).await else {
        return busy();
    };
    match tokio::task::spawn_blocking(move || {
        let _turn = turn;
        auth.log_in(ip, &body.password)
    })
    .await
    {
        Ok(Ok(token)) => {
            tracing::info!(target: ACCESS_TARGET, "Logged in to the web interface from {ip}");
            signed_in(&web, &token)
        }
        Ok(Err(e)) => {
            if e == Refusal::Wrong {
                tracing::warn!(target: ACCESS_TARGET, "A wrong password was given to the web interface from {ip}");
            }
            refusal(e)
        }
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "server_internal", "Something went wrong"),
    }
}

async fn log_out(State(web): State<Shared>, caller: Option<axum::Extension<Caller>>) -> Response {
    if let Some(axum::Extension(Caller::Session(token))) = caller {
        web.auth.log_out(&token);
    }
    let mut response = Json(json!({ "ok": true })).into_response();
    response.headers_mut().insert(header::SET_COOKIE, cleared_cookie());
    response
}

#[derive(Deserialize)]
struct PasswordBody {
    current: String,
    new: String,
}

async fn change_password(
    State(web): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    axum::Extension(caller): axum::Extension<Caller>,
    Json(body): Json<PasswordBody>,
) -> Response {
    let ip = peer.ip();
    let auth = web.auth.clone();
    let session = match caller {
        Caller::Session(token) => Some(token),
        Caller::Token => None,
    };
    let Some(turn) = password_turn(&web).await else {
        return busy();
    };
    let changed = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        auth.change_password(ip, &body.current, &body.new, session.as_deref())
    });
    match changed.await {
        Ok(Ok(token)) => {
            tracing::info!(target: ACCESS_TARGET, "The web interface's password was changed from {ip}");
            signed_in(&web, &token)
        }
        Ok(Err(e)) => {
            if e == Refusal::Wrong {
                tracing::warn!(target: ACCESS_TARGET, "A wrong password was given to change the web interface's from {ip}");
            }
            refusal(e)
        }
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "server_internal", "Something went wrong"),
    }
}

/// Restart Ember, as the desktop app's Restart button relaunches it: the
/// network stops cleanly and `emberd` starts again in the same process, so
/// a service manager sees nothing stop.
async fn restart(State(web): State<Shared>) -> Json<Value> {
    tracing::info!("Restarting, as the web interface asked");
    web.app.exit(super::RESTART);
    Json(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct HostBody {
    name: String,
}

/// Answer to a public name before anyone has signed in by it: `emberd ctl
/// allow-host`.
async fn allow_host(State(web): State<Shared>, Json(body): Json<HostBody>) -> Response {
    if web.hosts.is_some() {
        return refuse(
            StatusCode::CONFLICT,
            "server_wrong_step",
            "The config lists the names emberd answers to: add this one to web.hosts (EMBERD_HOSTS) and restart emberd",
        );
    }
    match super::config::parse_host(&body.name) {
        Ok(name) => {
            // A local one always works.
            if !is_local_name(&name) {
                learn_names(&web, std::slice::from_ref(&name), false);
            }
            Json(json!({ "ok": name })).into_response()
        }
        Err(_) => refuse(
            StatusCode::BAD_REQUEST,
            "server_bad_request",
            "That is not a host name; give one such as ember.example.com, with no https:// or path",
        ),
    }
}

/// Run `work` in a task of its own. The browser can drop a request at any
/// moment, and with it everything it was waiting on; a command stopped halfway
/// leaves the Library, the config and the network disagreeing. An error if it
/// panicked, or Ember is stopping.
async fn run_to_end<T: Send + 'static>(
    work: impl std::future::Future<Output = T> + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    tokio::spawn(work).await
}

/// Commands that ask for the web interface's password again, as `webPassword`
/// beside their own arguments. A backup is the whole identity, under a
/// password whoever asks for it chooses, and a restore replaces it, so a
/// browser left signed in or a copied cookie must not be enough.
const ASK_PASSWORD: &[&str] = &["export_backup_for_download", "import_backup"];

/// Whether `given` is the web interface's password; what to answer if not, as
/// the command's own error: a 401 would send the page back to the login.
async fn confirmed_by_password(
    web: &Web,
    ip: std::net::IpAddr,
    session: Option<String>,
    given: Option<Value>,
) -> Result<(), Response> {
    let error = |code: &'static str, message: &str| {
        Json(json!({ "error": crate::commands::errors::coded(code, message) })).into_response()
    };
    let password = match given {
        Some(Value::String(password)) if !password.is_empty() => password,
        _ => {
            return Err(error("server_confirm_password_needed", "Give the web interface's password (webPassword) as well"))
        }
    };
    let auth = web.auth.clone();
    let Some(turn) = password_turn(web).await else {
        return Err(busy());
    };
    let checked = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        auth.confirm_password(ip, &password, session.as_deref())
    });
    match checked.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(Refusal::Wrong)) => {
            tracing::warn!(target: ACCESS_TARGET, "A wrong password was given for a backup or a restore from {ip}");
            Err(error("server_confirm_wrong_password", "That is not the web interface's password"))
        }
        Ok(Err(other)) => Err(refusal(other)),
        Err(_) => Err(refuse(StatusCode::INTERNAL_SERVER_ERROR, "server_internal", "Something went wrong")),
    }
}

/// One command, as the desktop app's `invoke` would call it: `{ "ok": value }`
/// or `{ "error": what the command returned }`.
async fn invoke(
    State(web): State<Shared>,
    UrlPath(command): UrlPath<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    axum::Extension(caller): axum::Extension<Caller>,
    control: Option<axum::Extension<ControlSocket>>,
    body: Bytes,
) -> Response {
    let Some(handler) = web.commands.get(command.as_str()).copied() else {
        // The web UI hides what emberd cannot do, so this is a page that
        // still offers it.
        tracing::warn!("The web UI asked for {command}, which emberd does not have");
        return refuse(
            StatusCode::NOT_FOUND,
            "server_unsupported",
            "emberd cannot do that: it has no window, tray or desktop of its own",
        );
    };
    let mut args = match serde_json::from_slice::<Value>(&body) {
        _ if body.is_empty() => serde_json::Map::new(),
        Ok(Value::Object(args)) => args,
        Ok(Value::Null) => serde_json::Map::new(),
        _ => return refuse(StatusCode::BAD_REQUEST, "server_bad_request", "The arguments must be a JSON object"),
    };
    if ASK_PASSWORD.contains(&command.as_str()) {
        let given = args.remove("webPassword");
        let session = match caller {
            Caller::Session(token) => Some(token),
            Caller::Token => None,
        };
        // Who holds the API token can read the data folder as it is.
        if session.is_some() || control.is_some() {
            if let Err(refused) = confirmed_by_password(&web, peer.ip(), session, given).await {
                return refused;
            }
        }
    }
    let call = Invoke::new(web.app.clone(), args);
    match run_to_end(async move { handler(call).await }).await {
        Ok(Ok(value)) => Json(json!({ "ok": value })).into_response(),
        Ok(Err(InvokeError::Command(error))) => Json(json!({ "error": error })).into_response(),
        Ok(Err(InvokeError::Args(error))) => (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response(),
        Err(error) => {
            tracing::error!("Command {command} did not finish: {error}");
            refuse(StatusCode::INTERNAL_SERVER_ERROR, "server_internal", "Something went wrong")
        }
    }
}

/// Every event the backend emits, for as long as the page is open and its
/// session holds.
async fn events(
    State(web): State<Shared>,
    caller: axum::Extension<Caller>,
    places: Option<axum::Extension<Places>>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let receiver = web.app.subscribe();
    let held = match caller.0 {
        Caller::Session(token) => StreamHolder::Session(token),
        // Changing the password replaces the API token.
        Caller::Token => match bearer_token(&headers) {
            Some(token) => StreamHolder::Token(token),
            None => StreamHolder::ControlSocket,
        },
    };
    upgrade.on_upgrade(move |socket| async move {
        let _places = places;
        stream_events(web, socket, receiver, held).await;
    })
}

/// What let an event stream in, checked again while it stays open.
enum StreamHolder {
    Session(String),
    Token(String),
    ControlSocket,
}

async fn stream_events(
    web: Shared,
    mut socket: WebSocket,
    mut receiver: tokio::sync::broadcast::Receiver<Arc<crate::host::Event>>,
    held: StreamHolder,
) {
    let mut recheck = tokio::time::interval(SESSION_RECHECK);
    recheck.tick().await;
    // A reverse proxy closes a socket with nothing on it for a minute (nginx's
    // default), and the page then reloads, losing anything typed; a client
    // that went away is noticed too, rather than holding its slot.
    let mut ping = tokio::time::interval(EVENT_PING);
    ping.tick().await;
    let close = |code: u16, reason: &'static str| Message::Close(Some(CloseFrame { code, reason: reason.into() }));
    loop {
        tokio::select! {
            _ = ping.tick() => {
                // The page is not told of a ping, so it hears this as well: a
                // connection dead since the computer slept looks open to it.
                for sign in [Message::Ping(Vec::new().into()), Message::Text(ALIVE.into())] {
                    let sent = tokio::time::timeout(EVENT_PING, socket.send(sign)).await;
                    if !matches!(sent, Ok(Ok(()))) {
                        return;
                    }
                }
            }
            event = receiver.recv() => match event {
                Ok(event) => {
                    let Ok(text) = serde_json::to_string(&*event) else { continue };
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        return;
                    }
                }
                Err(RecvError::Lagged(_)) => {
                    let _ = socket.send(close(CLOSE_BEHIND, "behind")).await;
                    return;
                }
                Err(RecvError::Closed) => return,
            },
            incoming = socket.recv() => match incoming {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(_)) => {}
            },
            _ = recheck.tick() => {
                let gone = match &held {
                    // Asked without using it: the daily use that renews the
                    // cookie has to be a request's, whose answer can carry one.
                    StreamHolder::Session(token) => !web.auth.holds_session(token),
                    StreamHolder::Token(token) => !web.auth.api_token_valid(token),
                    StreamHolder::ControlSocket => false,
                };
                if gone {
                    let _ = socket.send(close(CLOSE_LOGGED_OUT, "logged out")).await;
                    return;
                }
            }
        }
    }
}

/// The library file a request names in `?path=`, still percent-encoded. Not in
/// the address itself: Apache refuses one with an encoded slash unless told
/// otherwise, and other proxies decode it. Not read as a form either, in which
/// `+` is a space.
fn asked_path(uri: &Uri) -> &str {
    uri.query()
        .and_then(|query| query.split('&').find_map(|pair| pair.strip_prefix("path=")))
        .unwrap_or_default()
}

/// A library file for the browser's player, with the checks the desktop's
/// `ember-media` protocol makes (`commands::sharing::serve_media_request`).
async fn media(State(web): State<Shared>, uri: Uri, headers: HeaderMap) -> Response {
    let encoded = asked_path(&uri).to_string();
    let range = headers.get(header::RANGE).and_then(|v| v.to_str().ok()).map(str::to_string);
    let served = crate::commands::sharing::serve_media_request(web.app.clone(), encoded, range).await;
    let (parts, body) = served.into_parts();
    Response::from_parts(parts, Body::from(body))
}

/// A library file, saved to the browser's computer: "Save to this device".
async fn download(
    State(web): State<Shared>,
    method: Method,
    axum::Extension(caller): axum::Extension<Caller>,
    uri: Uri,
) -> Response {
    let Some((file, length, name)) =
        crate::commands::sharing::open_library_file_for_download(&web.app, asked_path(&uri)).await
    else {
        return refuse(StatusCode::NOT_FOUND, "server_file_unavailable", "That file is not in the Library");
    };
    if method == Method::HEAD {
        if web.saves.full(&caller) {
            return saves_busy();
        }
        return saved_file(file, length, &name, None);
    }
    saved_file(file, length, &name, web.saves.start(&caller))
}

/// Files one browser saves at once. Browsers open six connections to a server
/// and no more: with each of them saving a large file, the page itself waited
/// until one was done. Told when it asks (`HEAD`) and not when it saves, where
/// a refusal would be a broken download in the browser's own list.
const MAX_SAVES: usize = 4;

/// The files each session is saving, by the hash of its token.
#[derive(Clone, Default)]
struct Saves(Arc<parking_lot::Mutex<HashMap<[u8; 32], usize>>>);

/// One of them, until it is sent or given up.
struct Saving {
    saves: Saves,
    session: [u8; 32],
}

impl Saves {
    fn key(caller: &Caller) -> Option<[u8; 32]> {
        match caller {
            Caller::Session(token) => Some(Sha256::digest(token.as_bytes()).into()),
            Caller::Token => None,
        }
    }

    fn full(&self, caller: &Caller) -> bool {
        Self::key(caller).is_some_and(|session| self.0.lock().get(&session).is_some_and(|count| *count >= MAX_SAVES))
    }

    fn start(&self, caller: &Caller) -> Option<Saving> {
        let session = Self::key(caller)?;
        *self.0.lock().entry(session).or_insert(0) += 1;
        Some(Saving { saves: self.clone(), session })
    }
}

impl Drop for Saving {
    fn drop(&mut self) {
        let mut held = self.saves.0.lock();
        if let Some(count) = held.get_mut(&self.session) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.session);
            }
        }
    }
}

fn saves_busy() -> Response {
    refuse(StatusCode::TOO_MANY_REQUESTS, "server_saves_busy", "Four files are being saved already; wait for one to finish")
}

/// What a command left for the browser to save (`super::saved`), sent once.
async fn saved(
    State(web): State<Shared>,
    method: Method,
    axum::Extension(caller): axum::Extension<Caller>,
    uri: Uri,
) -> Response {
    let id = uri.path().strip_prefix("/api/saved/").unwrap_or_default();
    if method == Method::HEAD {
        // Only asked about: the page asks before it has the browser save.
        return if !super::saved::held(id) {
            refuse(StatusCode::NOT_FOUND, "server_file_unavailable", "Save it again")
        } else if web.saves.full(&caller) {
            saves_busy()
        } else {
            StatusCode::OK.into_response()
        };
    }
    match super::saved::take(id) {
        Some((super::saved::Content::File(file, length), name)) => {
            saved_file(file, length, &name, web.saves.start(&caller))
        }
        Some((super::saved::Content::Bytes(bytes), name)) => {
            let length = bytes.len() as u64;
            let mut response = Response::new(Body::from(bytes));
            attachment_headers(response.headers_mut(), length, &name);
            response
        }
        None => refuse(StatusCode::NOT_FOUND, "server_file_unavailable", "Save it again"),
    }
}

/// The headers that have the browser save a response as `name`.
fn attachment_headers(headers: &mut HeaderMap, length: u64, name: &str) {
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    if let Ok(value) = HeaderValue::from_str(&attachment(name)) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
}

/// A file for the browser to save as `name`, read as it is sent, and counted
/// as `saving` until then.
fn saved_file(file: std::fs::File, length: u64, name: &str, saving: Option<Saving>) -> Response {
    let sending = Some((tokio::fs::File::from_std(file), saving));
    let chunks = futures::stream::unfold(sending, |mut sending| async move {
        use tokio::io::AsyncReadExt as _;
        let (file, _) = sending.as_mut()?;
        let mut buffer = vec![0u8; 256 * 1024];
        match file.read(&mut buffer).await {
            Ok(0) => None,
            Ok(read) => {
                buffer.truncate(read);
                Some((Ok::<_, std::io::Error>(Bytes::from(buffer)), sending))
            }
            Err(e) => Some((Err(e), None)),
        }
    });
    let mut response = Response::new(Body::from_stream(chunks));
    attachment_headers(response.headers_mut(), length, name);
    response
}

/// Largest backup the web page may upload for a restore.
const MAX_BACKUP_UPLOAD: u64 = 4 * 1024 * 1024 * 1024;

/// A backup uploaded from the browser's computer, chosen for restore: the
/// Settings page then inspects and restores it as it would a picked file.
async fn upload_backup(State(web): State<Shared>, body: Body) -> Response {
    let path = crate::storage::paths::resolve_data_dir().join(crate::commands::backup::UPLOADED_BACKUP);
    match save_upload(body, &path).await {
        Ok(()) => {}
        Err(Upload::TooLarge) => return refuse(StatusCode::BAD_REQUEST, "server_upload_too_large", "That file is too large"),
        Err(Upload::Failed) => return refuse(StatusCode::BAD_REQUEST, "server_upload_failed", "The upload did not finish"),
    }
    let state = crate::host::Manager::state::<crate::app_state::AppState>(&web.app);
    match crate::commands::backup::choose_uploaded_backup(&state, &path).await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(error) => (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response(),
    }
}

#[derive(Deserialize)]
struct UploadName {
    name: String,
}

/// A file from the browser's computer, for a command to use by the id this
/// answers with (`super::uploads`).
async fn upload(axum::extract::Query(file): axum::extract::Query<UploadName>, body: Body) -> Response {
    match super::uploads::receive(body, &file.name).await {
        Ok(id) => Json(json!({ "ok": id })).into_response(),
        Err(super::uploads::Refused::TooLarge) => {
            refuse(StatusCode::BAD_REQUEST, "server_upload_too_large", "That file is too large")
        }
        Err(super::uploads::Refused::Failed) => {
            refuse(StatusCode::BAD_REQUEST, "server_upload_failed", "The upload did not finish")
        }
    }
}

enum Upload {
    TooLarge,
    Failed,
}

/// Write an upload to `path`, readable by emberd alone, replacing any earlier
/// one only once all of it has arrived.
async fn save_upload(body: Body, path: &Path) -> Result<(), Upload> {
    use futures::StreamExt as _;
    use tokio::io::AsyncWriteExt as _;
    // Its own name for each upload: two at once, from two tabs, would
    // otherwise write into one file, and the one renamed last would be both.
    let partial = path.with_extension(format!("partial-{:016x}", rand::random::<u64>()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(&partial).map_err(|_| Upload::Failed)?;
    let mut file = tokio::fs::File::from_std(file);
    let mut stream = body.into_data_stream();
    let mut total = 0u64;
    let outcome = async {
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| Upload::Failed)?;
            total += chunk.len() as u64;
            if total > MAX_BACKUP_UPLOAD {
                return Err(Upload::TooLarge);
            }
            file.write_all(&chunk).await.map_err(|_| Upload::Failed)?;
        }
        file.flush().await.map_err(|_| Upload::Failed)
    }
    .await;
    drop(file);
    match outcome {
        Ok(()) => tokio::fs::rename(&partial, path).await.map_err(|_| Upload::Failed),
        Err(why) => {
            let _ = tokio::fs::remove_file(&partial).await;
            Err(why)
        }
    }
}

/// `Content-Disposition` for saving `name`: an ASCII stand-in, and the real
/// name percent-encoded (RFC 6266).
fn attachment(name: &str) -> String {
    let plain: String = name
        .chars()
        .map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' { c } else { '_' })
        .collect();
    let mut encoded = String::new();
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("attachment; filename=\"{plain}\"; filename*=UTF-8''{encoded}")
}

/// The certificate and key for HTTPS.
pub(super) fn tls_acceptor(tls: &super::config::Tls) -> Result<tokio_rustls::TlsAcceptor, String> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_file_iter(&tls.cert)
        .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("Could not read the certificate {}: {e}", tls.cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(&tls.key)
        .map_err(|e| format!("Could not read the key {}: {e}", tls.key.display()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("The certificate and key do not go together: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// How often to look whether the certificate was renewed. Those that renew by
/// themselves do so weeks before the old one ends.
const CERTIFICATE_CHECK: Duration = Duration::from_secs(60 * 60);

/// When the certificate and its key were last written, links followed.
type CertificateTimes = [Option<std::time::SystemTime>; 2];

fn certificate_times(tls: &super::config::Tls) -> CertificateTimes {
    [&tls.cert, &tls.key].map(|path| std::fs::metadata(path).and_then(|meta| meta.modified()).ok())
}

/// The certificate anew, if it was written since `seen`. One that cannot be
/// used, as when only half of the pair is there yet, is tried again next time.
/// Blocking.
fn renewed_certificate(
    tls: &super::config::Tls,
    seen: CertificateTimes,
) -> Option<Result<(tokio_rustls::TlsAcceptor, CertificateTimes), String>> {
    let now = certificate_times(tls);
    (now != seen).then(|| tls_acceptor(tls).map(|acceptor| (acceptor, now)))
}

/// Take the web interface's address, not listening on it yet: [`serve`] does.
///
/// The one socket `net_bind` does not place: it is for the operator, and must
/// stay on this computer or the local network even while every connection to
/// the networks is kept on a VPN.
#[allow(clippy::disallowed_methods)]
pub(super) fn bind(listen: SocketAddr) -> std::io::Result<tokio::net::TcpSocket> {
    let socket = if listen.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    // Past connections of an emberd just stopped do not hold the address. On
    // Windows the option would let another program take it as well.
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket.bind(listen)?;
    Ok(socket)
}

/// Listen for the web interface on `socket` until `shutdown` fires.
pub async fn serve(
    web: Shared,
    config: &super::config::Config,
    socket: tokio::net::TcpSocket,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    // Before it is read: one renewed meanwhile counts as new.
    let mut certificate_seen = config.tls.as_ref().map(certificate_times);
    let mut acceptor = config.tls.as_ref().map(tls_acceptor).transpose()?;
    let mut certificate_check = tokio::time::interval(CERTIFICATE_CHECK);
    certificate_check.tick().await;
    let listener = socket.listen(1024).map_err(|e| format!("its address could not be listened on: {e}"))?;
    let router = router(web, &config.web_root);
    let scheme = if acceptor.is_some() { "https" } else { "http" };
    tracing::info!(target: ACCESS_TARGET, "Web interface at {scheme}://{}", display_address(config.listen));
    #[cfg(unix)]
    serve_control_socket(
        router.clone(),
        super::control_socket_path(&crate::storage::paths::resolve_data_dir()),
        shutdown.clone(),
    );
    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let per_peer = Arc::new(parking_lot::Mutex::new(HashMap::new()));
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::debug!("Web interface accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = certificate_check.tick() => {
                if let (Some(tls), Some(seen)) = (config.tls.clone(), certificate_seen) {
                    let look = tokio::task::spawn_blocking(move || renewed_certificate(&tls, seen));
                    // Nobody is let in meanwhile, so a drive that does not
                    // answer is not waited for.
                    let Ok(found) = tokio::time::timeout(Duration::from_secs(10), look).await else { continue };
                    match found {
                        Ok(Some(Ok((renewed, now)))) => {
                            acceptor = Some(renewed);
                            certificate_seen = Some(now);
                            tracing::info!("The web interface uses its renewed certificate");
                        }
                        Ok(Some(Err(e))) => tracing::warn!(
                            "The web interface keeps its old certificate, as the new one cannot be used: {e}"
                        ),
                        Ok(None) | Err(_) => {}
                    }
                }
                continue;
            }
            _ = shutdown.changed() => return Ok(()),
        };
        let Some(peer_slot) = PeerSlot::take(&per_peer, peer.ip()) else {
            tracing::debug!(
                "Web interface turned {peer} away: {} connections open from it",
                connections_allowed(peer.ip())
            );
            continue;
        };
        let Ok(held) = connections.clone().try_acquire_owned() else {
            tracing::debug!("Web interface turned {peer} away: {MAX_CONNECTIONS} connections open");
            continue;
        };
        let router = router.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let places: Places = Arc::new((held, peer_slot));
            let for_streams = places.clone();
            let patience = WritePatience::new(WRITE_WAIT);
            let for_requests = patience.clone();
            let service = tower::ServiceExt::map_request(router, move |mut request: Request<hyper::body::Incoming>| {
                // Until `guard` finds this one signed in.
                for_requests.set(WRITE_WAIT);
                request.extensions_mut().insert(for_requests.clone());
                request.extensions_mut().insert(for_streams.clone());
                request.extensions_mut().insert(ConnectInfo(peer));
                request
            });
            let service = hyper_util::service::TowerToHyperService::new(service);
            // HTTP/1 alone, as the pages speak it: the auto builder reads the
            // protocol's first bytes with no timer, so a connection that sent
            // nothing held its slot for good.
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder.timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(HEADER_WAIT);
            let result = match acceptor {
                Some(acceptor) => match tokio::time::timeout(
                    TLS_WAIT,
                    acceptor.accept(StallTimeout::new(stream, patience)),
                )
                .await
                {
                    Ok(Ok(tls)) => {
                        builder.serve_connection(hyper_util::rt::TokioIo::new(tls), service).with_upgrades().await
                    }
                    Ok(Err(e)) => {
                        tracing::debug!("TLS handshake from {peer} failed: {e}");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!("TLS handshake from {peer} took too long");
                        return;
                    }
                },
                None => {
                    // A request's first byte within the header wait, whenever
                    // hyper's own timer starts.
                    let mut first = [0u8; 1];
                    if !matches!(tokio::time::timeout(HEADER_WAIT, stream.peek(&mut first)).await, Ok(Ok(n)) if n > 0) {
                        return;
                    }
                    let stream = StallTimeout::new(stream, patience);
                    builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service).with_upgrades().await
                }
            };
            if let Err(e) = result {
                tracing::debug!("Web interface connection from {peer} ended: {e}");
            }
            drop(places);
        });
    }
}

/// The control socket for `emberd ctl`: the web interface's routes, reached
/// as the API token reaches them, by whoever may open the socket. Without it
/// emberd runs on, with no command line.
#[cfg(unix)]
fn serve_control_socket(router: Router, path: std::path::PathBuf, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    use std::os::unix::fs::PermissionsExt;
    // Whatever is there is a socket an emberd before this one left: the
    // instance lock lets only one run on this data folder.
    let _ = std::fs::remove_file(&path);
    let listener = match tokio::net::UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(e) => {
            tracing::warn!("No command line: could not open {}: {e}", path.display());
            return;
        }
    };
    // systemd's runtime folder is shared with the service's group; the data
    // folder is emberd's alone.
    let mode = if std::env::var_os("RUNTIME_DIRECTORY").is_some() { 0o660 } else { 0o600 };
    if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)) {
        tracing::warn!("No command line: could not restrict {}: {e}", path.display());
        let _ = std::fs::remove_file(&path);
        return;
    }
    tracing::info!("Command line (emberd ctl) at {}", path.display());
    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONTROL_CONNECTIONS));
    tokio::spawn(async move {
        loop {
            let stream = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => stream,
                    Err(e) => {
                        tracing::debug!("Control socket accept failed: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
                _ = shutdown.changed() => break,
            };
            let Ok(held) = connections.clone().try_acquire_owned() else {
                tracing::debug!("Control socket turned a connection away: {MAX_CONTROL_CONNECTIONS} open");
                continue;
            };
            let router = router.clone();
            tokio::spawn(async move {
                let _held = held;
                let service = tower::ServiceExt::map_request(router, |mut request: Request<hyper::body::Incoming>| {
                    request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 0))));
                    request.extensions_mut().insert(ControlSocket);
                    request
                });
                let service = hyper_util::service::TowerToHyperService::new(service);
                let builder = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                if let Err(e) = builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service).await {
                    tracing::debug!("Control socket connection ended: {e}");
                }
            });
        }
        let _ = std::fs::remove_file(&path);
    });
}

/// The address to type: `localhost` for this computer.
pub fn display_address(listen: SocketAddr) -> String {
    if listen.ip().is_loopback() || listen.ip().is_unspecified() {
        format!("localhost:{}", listen.port())
    } else {
        listen.to_string()
    }
}

/// The web UI's files, if they are where `emberd` looks.
pub fn web_root_usable(web_root: &Path) -> bool {
    web_root.join("index.html").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn only_a_page_from_this_server_counts_as_the_same_site() {
        assert!(same_origin(&headers(&[("host", "box:4711")]), false, false), "no Origin is a script or a same-site GET");
        assert!(same_origin(&headers(&[("host", "box:4711"), ("origin", "http://box:4711")]), false, false));
        assert!(same_origin(&headers(&[("host", "BOX:4711"), ("origin", "https://box:4711")]), false, false));
        assert!(!same_origin(&headers(&[("host", "box:4711"), ("origin", "http://evil.example")]), false, false));
        assert!(!same_origin(&headers(&[("host", "box:4711"), ("origin", "null")]), false, false));
        assert!(!same_origin(&headers(&[("origin", "http://box:4711")]), false, false), "no Host to match");
    }

    /// A renewed certificate is taken up once both its halves are there.
    #[test]
    fn a_renewed_certificate_is_noticed_and_half_of_one_is_not_used() {
        let dir = std::env::temp_dir().join(format!("emberd-cert-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let tls = super::super::config::Tls { cert: dir.join("cert.pem"), key: dir.join("key.pem") };
        let pair = || {
            let made = rcgen::generate_simple_self_signed(vec!["box".to_string()]).unwrap();
            (made.cert.pem(), made.signing_key.serialize_pem())
        };
        let write = |path: &Path, text: &str, age: u64| {
            std::fs::write(path, text).unwrap();
            let at = std::time::SystemTime::now() - Duration::from_secs(age);
            std::fs::File::options().write(true).open(path).unwrap().set_modified(at).unwrap();
        };
        let (cert, key) = pair();
        write(&tls.cert, &cert, 300);
        write(&tls.key, &key, 300);
        let seen = certificate_times(&tls);
        assert!(renewed_certificate(&tls, seen).is_none(), "not written since");
        let (cert, key) = pair();
        write(&tls.cert, &cert, 200);
        assert!(matches!(renewed_certificate(&tls, seen), Some(Err(_))), "the key is still the old one");
        write(&tls.key, &key, 100);
        let Some(Ok((_, now))) = renewed_certificate(&tls, seen) else { panic!("a whole new pair") };
        assert!(renewed_certificate(&tls, now).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_address_in_use_is_found_before_anything_starts() {
        let first = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = first.local_addr().unwrap();
        let _listening = first.listen(1).unwrap();
        assert!(bind(address).is_err());
    }

    /// Four files at once, a fifth once one is sent or given up, and nobody
    /// else held up by it.
    #[tokio::test]
    async fn a_browser_saves_four_files_at_once() {
        let saves = Saves::default();
        let (ours, theirs) = (Caller::Session("a".into()), Caller::Session("b".into()));
        let dir = std::env::temp_dir().join(format!("emberd-saves-{:016x}", rand::random::<u64>()));
        std::fs::write(&dir, b"some bytes").unwrap();
        let save = || saved_file(std::fs::File::open(&dir).unwrap(), 10, "a", saves.start(&ours));
        let mut running: Vec<Response> = (0..MAX_SAVES).map(|_| save()).collect();
        assert!(saves.full(&ours) && !saves.full(&theirs) && !saves.full(&Caller::Token));
        let sent = axum::body::to_bytes(running.pop().unwrap().into_body(), 64).await.unwrap();
        assert_eq!(&sent[..], b"some bytes");
        assert!(!saves.full(&ours), "one was sent");
        running.push(save());
        assert!(saves.full(&ours));
        drop(running);
        assert!(saves.0.lock().is_empty(), "given up");
        let _ = std::fs::remove_file(dir);
    }

    /// The path arrives as the page encoded it, whatever is in it.
    #[test]
    fn a_library_file_is_named_in_the_query() {
        let decoded = |uri: &str| crate::commands::sharing::percent_decode_path(asked_path(&uri.parse().unwrap())).unwrap();
        assert_eq!(decoded("/api/file?path=%2Fsrv%2Fa%2Bb%20c%25%26%3D%C3%A9.mkv"), "/srv/a+b c%&=é.mkv");
        assert_eq!(decoded("/api/media?v=2&path=D%3A%5Cx+y.mp3&z=1"), "D:\\x+y.mp3", "a plus is a plus");
        assert_eq!(decoded("/api/file"), "");
        assert_eq!(decoded("/api/file?apath=x"), "");
    }

    #[test]
    fn a_plain_page_of_the_same_name_is_not_this_server_over_https() {
        let from = |origin: &str| same_origin(&headers(&[("host", "box:4711"), ("origin", origin)]), false, true);
        assert!(from("https://box:4711"));
        assert!(!from("http://box:4711"));
        assert!(!from("null"));
        assert!(same_origin(&headers(&[("host", "box:4711")]), false, true), "no Origin");
    }

    /// `::1` is this computer though its /64 is not, and so is 127.0.0.1 as a
    /// socket on `[::]` sees it.
    #[test]
    fn this_computer_is_not_held_to_the_connections_of_one_address() {
        let counts = Arc::default();
        for ours in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let slots: Vec<_> =
                (0..=MAX_CONNECTIONS_PER_PEER).map(|_| PeerSlot::take(&counts, ours.parse().unwrap())).collect();
            assert!(slots.iter().all(Option::is_some), "{ours}");
        }
        let other = "192.0.2.7".parse().unwrap();
        let slots: Vec<_> = (0..MAX_CONNECTIONS_PER_PEER).map(|_| PeerSlot::take(&counts, other)).collect();
        assert!(slots.iter().all(Option::is_some));
        assert!(PeerSlot::take(&counts, other).is_none());
        drop(slots);
        assert!(PeerSlot::take(&counts, other).is_some());
        for (peer, allowed) in [
            ("192.0.2.7", MAX_CONNECTIONS_PER_PEER),
            ("2001:db8::1", MAX_CONNECTIONS_PER_PEER),
            ("172.17.0.1", MAX_CONNECTIONS_PER_LOCAL_PEER),
            ("::ffff:192.168.1.5", MAX_CONNECTIONS_PER_LOCAL_PEER),
            ("fd00::5", MAX_CONNECTIONS_PER_LOCAL_PEER),
        ] {
            assert_eq!(connections_allowed(peer.parse().unwrap()), allowed, "{peer}");
        }
    }

    #[test]
    fn a_proxy_on_this_computer_may_name_the_host_the_browser_asked_for() {
        let proxied = headers(&[
            ("host", "127.0.0.1:4711"),
            ("origin", "https://ember.example.com"),
            ("x-forwarded-host", "ember.example.com"),
        ]);
        assert!(same_origin(&proxied, true, false));
        assert!(!same_origin(&proxied, false, false), "only from loopback, where the proxy is");
        let evil = headers(&[
            ("host", "127.0.0.1:4711"),
            ("origin", "https://evil.example"),
            ("x-forwarded-host", "ember.example.com"),
        ]);
        assert!(!same_origin(&evil, true, false));
    }

    #[test]
    fn only_a_public_name_has_to_be_listed() {
        let listed = ["ember.example.com".to_string()];
        let unlisted = |host: &str| has_unlisted_name(&headers(&[("host", host)]), false, &listed);
        for fine in [
            "localhost:4711",
            "127.0.0.1:4711",
            "192.168.1.5",
            "[::1]:4711",
            "[fd00::5]",
            "nas:4711",
            "emberd",
            "nas.local",
            "NAS.lan:4711",
            "nas.home.arpa",
            "host.docker.internal:4711",
            "ember.example.com",
            "Ember.Example.com:8443",
            "ember.example.com.",
        ] {
            assert!(!unlisted(fine), "{fine}");
        }
        for (host, name) in [
            ("evil.example:4711", "evil.example"),
            ("ember.example.com.evil.example", "ember.example.com.evil.example"),
            ("127.0.0.1.evil.example", "127.0.0.1.evil.example"),
            ("evillan.example", "evillan.example"),
        ] {
            assert!(unlisted(host), "{host}");
            assert_eq!(public_names(&headers(&[("host", host)]), false), [name]);
        }
        assert!(!has_unlisted_name(&headers(&[]), true, &listed), "no browser leaves it out");
    }

    #[test]
    fn a_local_proxys_forwarded_names_count_beside_the_host() {
        let proxied = headers(&[
            ("host", "127.0.0.1:4711"),
            ("x-forwarded-host", "Ember.example.com:8443, inner.example.net"),
            ("x-forwarded-host", "nas.lan"),
        ]);
        assert_eq!(public_names(&proxied, true), ["ember.example.com", "inner.example.net"]);
        assert!(public_names(&proxied, false).is_empty(), "only a proxy on this computer is asked");
        // A page writing the header itself does not hide the name it is under.
        let forged = headers(&[("host", "evil.example"), ("x-forwarded-host", "localhost")]);
        assert_eq!(public_names(&forged, true), ["evil.example"]);
    }

    const PASSWORD: &str = "long enough";

    /// A web interface on a data folder of its own, asked as a client would.
    struct Site {
        dir: std::path::PathBuf,
        auth: Arc<Auth>,
        router: Router,
        setup_code: Option<String>,
    }

    impl Site {
        /// With [`PASSWORD`] set.
        fn new(hosts: Option<&[&str]>) -> Self {
            let site = Self::fresh(hosts);
            site.auth.set_password(PASSWORD).unwrap();
            site
        }

        fn fresh(hosts: Option<&[&str]>) -> Self {
            let dir = std::env::temp_dir().join(format!("emberd-hosts-{:016x}", rand::random::<u64>()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("index.html"), "<html></html>").unwrap();
            Self::open(dir, hosts)
        }

        fn open(dir: std::path::PathBuf, hosts: Option<&[&str]>) -> Self {
            let (auth, setup_code) = Auth::load(&dir).unwrap();
            let auth = Arc::new(auth);
            let config = super::super::config::Config {
                path: None,
                data_dir: None,
                other_data: None,
                key_file: None,
                resource_dir: dir.clone(),
                web_root: dir.clone(),
                listen: super::super::config::DEFAULT_LISTEN,
                tls: None,
                hosts: hosts.map(|hosts| hosts.iter().map(|host| host.to_string()).collect()),
                folders: Default::default(),
                check_for_updates: false,
            };
            let web = Arc::new(Web::new(AppHandle::new(dir.clone()), auth.clone(), &config));
            Site { router: router(web, &dir), dir, auth, setup_code }
        }

        /// The same data folder after a restart.
        fn restarted(self, hosts: Option<&[&str]>) -> Self {
            Self::open(self.dir, hosts)
        }

        async fn ask(&self, method: &str, path: &str, pairs: &[(&'static str, &str)], body: Value) -> Response {
            let mut request = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header(REQUEST_HEADER, "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            request.headers_mut().extend(headers(pairs));
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50_000))));
            tower::ServiceExt::oneshot(self.router.clone(), request).await.unwrap()
        }

        async fn get(&self, path: &str, pairs: &[(&'static str, &str)]) -> StatusCode {
            self.ask("GET", path, pairs, Value::Null).await.status()
        }

        async fn log_in(&self, pairs: &[(&'static str, &str)], password: &str) -> StatusCode {
            self.ask("POST", "/api/login", pairs, json!({ "password": password })).await.status()
        }

        /// A cookie for a session no request has shown a name with.
        fn cookie(&self) -> String {
            let token = self.auth.log_in(std::net::IpAddr::from([192, 0, 2, 7]), PASSWORD).unwrap();
            format!("{SESSION_COOKIE}={token}")
        }

        fn done(self) {
            let _ = std::fs::remove_dir_all(self.dir);
        }
    }

    const REFUSED: StatusCode = StatusCode::MISDIRECTED_REQUEST;

    #[tokio::test]
    async fn a_command_runs_on_when_its_request_is_dropped() {
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        let (finished, done) = tokio::sync::oneshot::channel();
        let mut request = Box::pin(run_to_end(async move {
            let _ = wait.await;
            let _ = finished.send(());
        }));
        let dropped = tokio::time::timeout(Duration::from_millis(20), &mut request).await;
        assert!(dropped.is_err(), "still running");
        drop(request);
        go.send(()).expect("the command is still waiting");
        tokio::time::timeout(Duration::from_secs(5), done).await.expect("in time").expect("ran to its end");

        assert!(run_to_end::<()>(async { panic!("a command that panics") }).await.is_err());
    }

    /// Before the first sign-in any name is answered, so an owner whose
    /// session ran out can sign in by theirs; a wrong password by another name
    /// teaches nothing. After it, only the name used is answered.
    #[tokio::test]
    async fn the_first_sign_in_settles_the_names() {
        let site = Site::new(None);
        let ours = [("host", "ember.example.com")];
        let evil = [("host", "evil.example:4711")];
        assert_eq!(site.get("/", &ours).await, StatusCode::OK);
        assert_eq!(site.log_in(&evil, "a guess").await, StatusCode::UNAUTHORIZED);
        assert!(!site.auth.host_known("evil.example") && !site.auth.hosts_settled());

        assert_eq!(site.log_in(&ours, PASSWORD).await, StatusCode::OK);
        assert!(site.auth.host_known("ember.example.com") && site.auth.hosts_settled());
        for path in ["/", "/api/session", "/api/events", "/favicon.png"] {
            assert_eq!(site.get(path, &evil).await, REFUSED, "{path}");
        }
        assert_eq!(site.log_in(&evil, PASSWORD).await, REFUSED, "not even a guess");
        assert_eq!(site.get("/api/health", &evil).await, StatusCode::OK);
        assert_eq!(site.get("/", &ours).await, StatusCode::OK, "signed out, by a known name");

        let site = site.restarted(None);
        assert_eq!(site.get("/", &evil).await, REFUSED);
        assert_eq!(site.get("/", &ours).await, StatusCode::OK);
        site.done();
    }

    /// A sign-in by an address or a local name is one too, and those names
    /// are never refused.
    #[tokio::test]
    async fn a_sign_in_by_address_settles_with_no_name() {
        let site = Site::new(None);
        assert_eq!(site.log_in(&[("host", "192.168.1.5:4711")], PASSWORD).await, StatusCode::OK);
        for local in ["192.168.1.5:4711", "[::1]:4711", "localhost:4711", "nas", "nas.lan"] {
            assert_eq!(site.get("/", &[("host", local)]).await, StatusCode::OK, "{local}");
        }
        let refused = site.ask("GET", "/", &[("host", "ember.example.com")], Value::Null).await;
        assert_eq!(refused.status(), REFUSED);
        let page = axum::body::to_bytes(refused.into_body(), 4096).await.unwrap();
        let page = String::from_utf8(page.to_vec()).unwrap();
        assert!(page.contains("web.hosts") && page.contains("EMBERD_HOSTS"), "{page}");
        site.done();
    }

    /// A session or the API token is let in by any name and teaches it; a
    /// token that is neither is a stranger's.
    #[tokio::test]
    async fn a_live_session_teaches_the_name_it_is_used_by() {
        let site = Site::new(None);
        site.auth.learn_hosts(&[], true);
        let cookie = site.cookie();
        let ours = "ember.example.com";
        assert_eq!(site.get("/", &[("host", ours), ("cookie", "emberd_session=made-up")]).await, REFUSED);
        assert_eq!(site.get("/", &[("host", ours), ("cookie", cookie.as_str())]).await, StatusCode::OK);
        assert_eq!(site.get("/", &[("host", ours)]).await, StatusCode::OK);

        let token = std::fs::read_to_string(site.dir.join(super::super::auth::CLI_TOKEN_FILE)).unwrap();
        let bearer = format!("Bearer {}", token.trim());
        assert_eq!(site.get("/", &[("host", "scripts.example"), ("authorization", "Bearer no")]).await, REFUSED);
        assert_eq!(site.get("/", &[("host", "scripts.example"), ("authorization", bearer.as_str())]).await, StatusCode::OK);
        assert!(site.auth.host_known("scripts.example"));

        // A session's request that another site's page sent teaches nothing.
        let crossed = [("host", "other.example"), ("origin", "https://evil.example"), ("cookie", cookie.as_str())];
        assert_eq!(site.get("/api/session", &crossed).await, StatusCode::FORBIDDEN);
        assert!(!site.auth.host_known("other.example"));
        site.done();
    }

    /// Behind a proxy here that passes its own address as `Host`, the name
    /// the browser asked for is the one learned and checked.
    #[tokio::test]
    async fn a_proxys_forwarded_name_is_learned_and_checked() {
        let site = Site::new(None);
        let ours = [("host", "127.0.0.1:4711"), ("x-forwarded-host", "ember.example.com")];
        let evil = [("host", "127.0.0.1:4711"), ("x-forwarded-host", "evil.example")];
        let appended = [("host", "127.0.0.1:4711"), ("x-forwarded-host", "ember.example.com, evil.example")];
        assert_eq!(site.log_in(&ours, PASSWORD).await, StatusCode::OK);
        assert_eq!(site.get("/", &ours).await, StatusCode::OK);
        assert_eq!(site.get("/", &evil).await, REFUSED);
        assert_eq!(site.get("/", &appended).await, REFUSED);
        site.done();
    }

    /// Choosing the first password counts as the first sign-in; a wrong code
    /// does not.
    #[tokio::test]
    async fn the_first_password_settles_the_names() {
        let site = Site::fresh(None);
        let code = site.setup_code.clone().unwrap();
        let ours = [("host", "ember.example.com")];
        let body = |code: &str| json!({ "code": code, "password": PASSWORD });
        let wrong = site.ask("POST", "/api/setup", &[("host", "evil.example")], body("WRONG")).await;
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
        assert!(!site.auth.hosts_settled());
        assert_eq!(site.ask("POST", "/api/setup", &ours, body(&code)).await.status(), StatusCode::OK);
        assert!(site.auth.host_known("ember.example.com"));
        assert_eq!(site.get("/", &[("host", "evil.example")]).await, REFUSED);
        site.done();
    }

    /// A cookie of the same name from another program on this host, and a
    /// token a proxy adds for itself, do not hide the session.
    #[tokio::test]
    async fn a_session_is_found_beside_what_is_not_one() {
        let site = Site::new(None);
        let both = format!("emberd_session=someone-elses; {}", site.cookie());
        let ask = [("host", "localhost"), ("cookie", both.as_str()), ("authorization", "Bearer a-proxys-own")];
        let reply = site.ask("GET", "/api/session", &ask, Value::Null).await;
        let body = axum::body::to_bytes(reply.into_body(), 4096).await.unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["authenticated"], true);
        let unknown = site.ask("POST", "/api/invoke/no_such_command", &ask, json!({})).await;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND, "let in");
        let stranger = [("host", "localhost"), ("authorization", "Bearer a-proxys-own")];
        assert_eq!(site.ask("POST", "/api/invoke/get_transfers", &stranger, json!({})).await.status(), StatusCode::UNAUTHORIZED);
        site.done();
    }

    /// Refusals carry the security headers too, and none is kept by a cache.
    #[tokio::test]
    async fn refusals_carry_the_security_headers() {
        let site = Site::new(Some(&[]));
        let cookie = site.cookie();
        let crossed = [("host", "localhost"), ("cookie", cookie.as_str()), ("origin", "https://evil.example")];
        for (path, pairs, status) in [
            ("/", &[("host", "evil.example")][..], REFUSED),
            ("/api/transfers", &[("host", "localhost")][..], StatusCode::UNAUTHORIZED),
            ("/api/session", &crossed[..], StatusCode::FORBIDDEN),
        ] {
            let reply = site.ask("GET", path, pairs, Value::Null).await;
            assert_eq!(reply.status(), status, "{path}");
            for name in ["content-security-policy", "x-content-type-options", "x-frame-options", "cache-control"] {
                assert!(reply.headers().contains_key(name), "{path}: {name}");
            }
        }
        site.done();
    }

    /// Behind an HTTPS proxy, on this computer or not, the cookie stays off
    /// plain HTTP.
    #[tokio::test]
    async fn the_cookie_is_secure_behind_an_https_proxy() {
        let site = Site::new(None);
        for (proto, secure) in [("https", true), ("wss", true), ("https, http", true), ("http", false)] {
            let pairs = [("host", "localhost"), ("x-forwarded-proto", proto)];
            let reply = site.ask("POST", "/api/login", &pairs, json!({ "password": PASSWORD })).await;
            let cookie = reply.headers()[header::SET_COOKIE].to_str().unwrap();
            assert_eq!(cookie.contains("; Secure"), secure, "{cookie}");
        }
        site.done();
    }

    /// The code of the error a command was refused with, by status 200 alone.
    async fn refused_code(reply: Response) -> String {
        assert_eq!(reply.status(), StatusCode::OK, "a 401 would send the page to the login");
        let body = axum::body::to_bytes(reply.into_body(), 4096).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        let error: Value = serde_json::from_str(body["error"].as_str().unwrap()).unwrap();
        error["code"].as_str().unwrap().to_string()
    }

    /// A signed-in browser, or a copy of its cookie, makes no backup and
    /// restores none without the password, and cannot guess it at speed.
    #[tokio::test]
    async fn a_backup_and_a_restore_ask_for_the_password() {
        let site = Site::new(None);
        let cookie = site.cookie();
        let pairs = [("host", "localhost"), ("cookie", cookie.as_str())];
        let (asked, with) = (&site, &pairs);
        let ask = |command: &str, args: Value| {
            let path = format!("/api/invoke/{command}");
            async move { asked.ask("POST", &path, with, args).await }
        };
        for command in ASK_PASSWORD {
            for args in [json!({ "passphrase": "x" }), json!({ "webPassword": "" }), json!({ "webPassword": 7 })] {
                assert_eq!(refused_code(ask(command, args).await).await, "server_confirm_password_needed");
            }
        }
        for _ in 0..3 {
            let wrong = ask("import_backup", json!({ "passphrase": "x", "webPassword": "nope" })).await;
            assert_eq!(refused_code(wrong).await, "server_confirm_wrong_password");
        }
        let waits = ask("import_backup", json!({ "passphrase": "x", "webPassword": PASSWORD })).await;
        assert_eq!(waits.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(site.auth.holds_session(cookie.split_once('=').unwrap().1), "still signed in");
        for command in ASK_PASSWORD {
            assert!(crate::command_table::SERVER_COMMANDS.iter().any(|(name, _)| name == command), "{command}");
        }
        site.done();
    }

    /// The browser that changed the password goes on by its new cookie; a
    /// copy of the old one does not.
    #[tokio::test]
    async fn changing_the_password_hands_out_a_new_cookie() {
        let site = Site::new(None);
        let old = site.cookie();
        let pairs = [("host", "localhost"), ("cookie", old.as_str())];
        let body = json!({ "current": PASSWORD, "new": "even longer" });
        let reply = site.ask("POST", "/api/password", &pairs, body).await;
        assert_eq!(reply.status(), StatusCode::OK);
        let new = reply.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_string();
        let held = |cookie: &str| site.auth.holds_session(cookie.split_once('=').unwrap().1);
        assert!(held(&new) && !held(&old));
        site.done();
    }

    /// `web.hosts` is the whole list: a session does not add to it.
    #[tokio::test]
    async fn listed_names_are_the_only_ones() {
        let site = Site::new(Some(&["ember.example.com"]));
        let cookie = site.cookie();
        assert_eq!(site.get("/", &[("host", "ember.example.com")]).await, StatusCode::OK);
        assert_eq!(site.get("/", &[("host", "192.168.1.5")]).await, StatusCode::OK);
        assert_eq!(site.get("/", &[("host", "other.example")]).await, REFUSED, "before any sign-in too");
        assert_eq!(site.get("/", &[("host", "other.example"), ("cookie", cookie.as_str())]).await, REFUSED);
        assert!(!site.auth.host_known("other.example"));

        // Through a proxy here that sends its own upstream address as `Host`,
        // Apache's default.
        for (forwarded, status) in [
            ("ember.example.com", StatusCode::OK),
            ("nas.lan", StatusCode::OK),
            ("evil.example", REFUSED),
            ("ember.example.com, evil.example", REFUSED),
        ] {
            let proxied = [("host", "127.0.0.1:4711"), ("x-forwarded-host", forwarded)];
            assert_eq!(site.get("/", &proxied).await, status, "{forwarded}");
        }
        let forged = [("host", "evil.example"), ("x-forwarded-host", "ember.example.com")];
        assert_eq!(site.get("/", &forged).await, REFUSED);
        site.done();
    }

    /// `emberd ctl allow-host` asks this.
    #[tokio::test]
    async fn a_name_can_be_allowed_before_it_is_used() {
        let site = Site::new(None);
        site.auth.learn_hosts(&[], true);
        let allow = json!({ "name": "Ember.example.com:443" });
        let stranger = site.ask("POST", "/api/host", &[("host", "localhost")], allow.clone()).await;
        assert_eq!(stranger.status(), StatusCode::UNAUTHORIZED);
        let cookie = site.cookie();
        let signed_in = [("host", "localhost"), ("cookie", cookie.as_str())];
        assert_eq!(site.ask("POST", "/api/host", &signed_in, allow.clone()).await.status(), StatusCode::OK);
        assert_eq!(site.get("/", &[("host", "ember.example.com")]).await, StatusCode::OK);
        let wrong = site.ask("POST", "/api/host", &signed_in, json!({ "name": "https://x.example" })).await;
        assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);

        let site = site.restarted(Some(&[]));
        assert_eq!(site.ask("POST", "/api/host", &signed_in, allow).await.status(), StatusCode::CONFLICT);
        site.done();
    }

    /// A client that reads nothing is let go; one that reads slowly, taking
    /// longer over the whole than the wait allows for a standstill, is not.
    #[tokio::test]
    async fn a_client_that_stops_reading_is_cut_and_a_slow_one_is_not() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (ours, _theirs) = tokio::io::duplex(8);
        let mut stopped = StallTimeout::new(ours, WritePatience::new(Duration::from_millis(50)));
        let error = stopped.write_all(&[0; 64]).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);

        let (ours, mut theirs) = tokio::io::duplex(8);
        let mut slow = StallTimeout::new(ours, WritePatience::new(Duration::from_millis(600)));
        let reader = tokio::spawn(async move {
            let mut piece = [0u8; 8];
            for _ in 0..16 {
                tokio::time::sleep(Duration::from_millis(60)).await;
                theirs.read_exact(&mut piece).await.unwrap();
            }
        });
        slow.write_all(&[0; 128]).await.unwrap();
        reader.await.unwrap();
    }

    /// Signed in, a pause is waited out: the wait is the one set for the
    /// request, not the one the connection began with.
    #[tokio::test]
    async fn a_signed_in_pause_outlasts_the_ordinary_wait() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let patience = WritePatience::new(Duration::from_millis(50));
        let (ours, mut theirs) = tokio::io::duplex(8);
        let mut paused = StallTimeout::new(ours, patience.clone());
        patience.set(SIGNED_IN_WRITE_WAIT);
        let reader = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let mut all = [0u8; 64];
            theirs.read_exact(&mut all).await.unwrap();
        });
        paused.write_all(&[0; 64]).await.unwrap();
        reader.await.unwrap();
    }

    /// Text built from what headers and names are made of, the awkward
    /// characters most of all.
    fn fuzz_text(rng: &mut rand::rngs::StdRng) -> String {
        use rand::Rng;
        const PIECES: &[&str] = &[
            ";", "=", ":", " ", "\"", "\\", "/", "%", "%2F", "%00", "\r\n", "\t", "\0", "é", "漢", "🙂", "\u{202e}",
            "emberd_session=", "Bearer ", "http://", "://", "localhost:4711", "..",
        ];
        let mut text = String::new();
        for _ in 0..rng.gen_range(0..24) {
            if rng.gen_bool(0.6) {
                text.push_str(PIECES[rng.gen_range(0..PIECES.len())]);
            } else {
                text.push(char::from_u32(rng.gen_range(0..0x3000)).unwrap_or('x'));
            }
        }
        text
    }

    /// What a request with no session reaches: its cookies, its token, its
    /// Origin, and the name a saved file goes by.
    #[test]
    fn request_parsing_fuzz_never_panics() {
        let mut rng = crate::fuzz::rng(0xE3BE_D001);
        for _ in 0..crate::fuzz::rounds(4_000) {
            let text = fuzz_text(&mut rng);
            let mut map = HeaderMap::new();
            if let Ok(value) = HeaderValue::from_bytes(text.as_bytes()) {
                for name in [header::COOKIE, header::AUTHORIZATION, header::ORIGIN, header::HOST] {
                    map.insert(name, value.clone());
                }
            }
            let _ = cookie_tokens(&map);
            let _ = bearer_token(&map);
            let _ = same_origin(&map, true, true);
            if let Ok(value) = HeaderValue::from_bytes(text.as_bytes()) {
                map.insert("x-forwarded-host", value);
            }
            assert!(public_names(&map, true).iter().all(|name| !is_local_name(name)), "{text:?}");
            assert!(HeaderValue::from_str(&attachment(&text)).is_ok(), "{text:?}");
            let _ = super::super::auth::normalize_code(&text);
            let name = super::super::uploads::safe_name(&text);
            assert!(!name.is_empty() && !name.contains(['/', '\\']) && name != "." && name != "..", "{text:?} -> {name:?}");
            let _ = crate::commands::sharing::percent_decode_path(&text);
        }
    }

    #[test]
    fn a_saved_file_keeps_its_name_and_cannot_break_the_header() {
        assert_eq!(
            attachment("Movie (2001).mkv"),
            "attachment; filename=\"Movie (2001).mkv\"; filename*=UTF-8''Movie%20%282001%29.mkv"
        );
        assert_eq!(
            attachment("a\"b\\c\r\nd é.txt"),
            "attachment; filename=\"a_b_c__d _.txt\"; filename*=UTF-8''a%22b%5Cc%0D%0Ad%20%C3%A9.txt"
        );
        assert!(HeaderValue::from_str(&attachment("x\u{0}y\n")).is_ok());
    }

    #[test]
    fn the_session_cookie_is_found_among_others() {
        let map = headers(&[("cookie", "theme=dark; emberd_session=abc123; other=1")]);
        assert_eq!(cookie_tokens(&map), ["abc123"]);
        assert!(cookie_tokens(&headers(&[("cookie", "emberd_session=")])).is_empty());
        assert_eq!(bearer_token(&headers(&[("authorization", "Bearer tok")])).as_deref(), Some("tok"));
    }

    #[test]
    fn the_policy_lets_index_html_boot_and_nothing_inline_else() {
        let dir = std::env::temp_dir().join(format!("emberd-csp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("index.html"),
            "<html><script src=\"/a.js\"></script><script>\n  boot();\n</script></html>",
        )
        .unwrap();
        let policy = content_security_policy(&dir);
        let policy = policy.to_str().unwrap();
        let expected = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(b"\n  boot();\n"));
        assert!(policy.contains(&format!("'sha256-{expected}'")), "{policy}");
        assert!(policy.contains("frame-ancestors 'none'"));
        assert_eq!(policy.matches("sha256-").count(), 1, "the src script needs no hash");
        let _ = std::fs::remove_dir_all(dir);
    }
}
