//! Who may use `emberd`'s web interface: one administrator, by password.
//!
//! The password is kept as an Argon2id hash in `emberd-auth.json` in the data
//! folder, beside the sessions it opened (by the SHA-256 of their tokens,
//! never the tokens). With no password yet, the first visit asks for a setup
//! code, which `emberd` writes to its log and to `emberd-setup-code` in the
//! data folder: only someone who can read either can choose the password.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use argon2::password_hash::{rand_core::OsRng as HashRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(super) const AUTH_FILE: &str = "emberd-auth.json";
pub const SETUP_CODE_FILE: &str = "emberd-setup-code";
/// A token for scripts on this computer, readable by the service's user.
pub const CLI_TOKEN_FILE: &str = "emberd-cli-token";

/// A session unused this long has to log in again.
const SESSION_IDLE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Most sessions kept at once; the least recently used go first.
const MAX_SESSIONS: usize = 64;
/// Shortest password accepted.
pub const MIN_PASSWORD_CHARS: usize = 8;
/// Longest password accepted, to keep hashing bounded.
pub const MAX_PASSWORD_BYTES: usize = 1024;
/// Failed logins from one address before each further try waits.
const FREE_FAILURES: u32 = 3;
/// The longest wait between tries.
const MAX_WAIT: Duration = Duration::from_secs(300);
/// Wrong tries from every address together that [`GLOBAL_WINDOW`] allows.
/// The per-address count alone let anyone with many addresses (an IPv6 /48 is
/// free) guess at the full speed of the password hash, three tries an address,
/// since a flood of addresses also pushes the oldest out of the table. While
/// over it, every login waits, but for one from an address that logged in
/// lately ([`KNOWN_FOR`]), or anyone at all could keep the owner out. A
/// session already open is not affected, changing the password included. Both
/// still wait for their own address's wrong tries.
const GLOBAL_FAILURES: usize = 30;
const GLOBAL_WINDOW: Duration = Duration::from_secs(600);
/// How long after a login its address is let past [`GLOBAL_FAILURES`].
const KNOWN_FOR: Duration = SESSION_IDLE;
/// The most such addresses remembered; the longest ago goes first.
const MAX_KNOWN: usize = 64;

#[derive(Default, Clone, Serialize, Deserialize)]
struct Stored {
    password: Option<String>,
    #[serde(default)]
    sessions: Vec<StoredSession>,
    #[serde(default)]
    tokens: Vec<StoredToken>,
    /// The public names the web interface has been used by while signed in,
    /// or allowed from the command line; the longest known first. An emberd
    /// older than this ignores it, and drops it when it next writes the file.
    #[serde(default)]
    hosts: Vec<String>,
    /// A sign-in since names have been kept, so those in `hosts` are the ones
    /// in use and an unknown one is refused.
    #[serde(default)]
    hosts_settled: bool,
}

/// The most public names remembered; the longest known goes first.
const MAX_HOSTS: usize = 16;

#[derive(Clone, Serialize, Deserialize)]
struct StoredSession {
    hash: String,
    created: i64,
    /// When it was last used, as of the last time that was written down: at
    /// most a [`SESSION_USE_SAVED_EVERY`] behind. `0` from a file older than
    /// this, read as `created`.
    #[serde(default)]
    last_used: i64,
}

/// How far behind the stored last use of a session may fall. Writing it on
/// every request would write the file on every request.
const SESSION_USE_SAVED_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Serialize, Deserialize)]
struct StoredToken {
    hash: String,
    name: String,
}

struct Failures {
    count: u32,
    last: Instant,
}

/// The most addresses whose wrong passwords are counted at once.
const MAX_TRACKED: usize = 4096;

/// Whose wrong passwords count together: an IPv4 address, or an IPv6
/// network's /64, which one connection usually has all of to choose from.
pub(super) fn throttle_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut octets = v6.octets();
                octets[8..].fill(0);
                IpAddr::V6(octets.into())
            }
        },
    }
}

struct State {
    stored: Stored,
    /// When each session was last used, this run.
    last_used: HashMap<String, Instant>,
    setup_code: Option<String>,
    failures: HashMap<IpAddr, Failures>,
    /// When each of the latest wrong tries was counted, from any address.
    recent_failures: std::collections::VecDeque<Instant>,
    /// When each address last logged in with the present password, this run.
    known: HashMap<IpAddr, Instant>,
    /// Wrong passwords given by whoever holds each session: let past the
    /// overall wait, a copied cookie could otherwise guess from any number of
    /// addresses.
    session_failures: HashMap<String, Failures>,
}

pub struct Auth {
    dir: PathBuf,
    state: Mutex<State>,
}

/// Why a login did not go through.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Wrong,
    WrongSetupCode,
    /// Too many wrong tries from this address; try again after this long.
    Wait(Duration),
    /// A password is set already, or none is yet.
    WrongStep,
    Invalid(&'static str),
}

fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Eight characters in two groups, from letters and digits nobody misreads.
fn random_setup_code() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let chars: String = bytes.iter().map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char).collect();
    format!("{}-{}", &chars[..4], &chars[4..])
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The setup code as typed: case and the dash do not matter.
pub(super) fn normalize_code(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

pub fn check_new_password(password: &str) -> Result<(), Refusal> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Refusal::Invalid("server_password_too_short"));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(Refusal::Invalid("server_password_too_long"));
    }
    Ok(())
}

fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut HashRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| e.to_string())
}

fn password_matches(stored: &str, password: &str) -> bool {
    PasswordHash::new(stored)
        .map(|hash| Argon2::default().verify_password(password.as_bytes(), &hash).is_ok())
        .unwrap_or(false)
}

impl Auth {
    /// Load what the data folder holds. With no password set, a setup code is
    /// made, written beside it and returned so the caller can log it.
    pub fn load(dir: &Path) -> Result<(Self, Option<String>), String> {
        let path = dir.join(AUTH_FILE);
        let stored = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice::<Stored>(&bytes)
                .map_err(|e| format!("{} is not readable: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Stored::default(),
            Err(e) => return Err(format!("Could not read {}: {e}", path.display())),
        };
        let mut stored = stored;
        let setup_code = stored.password.is_none().then(random_setup_code);
        let started = Instant::now();
        let wall = now();
        let idle_for = |s: &StoredSession| {
            Duration::from_secs(u64::try_from(wall.saturating_sub(s.last_used.max(s.created))).unwrap_or(0))
        };
        // Idle across restarts counts too, or a session nobody used for a year
        // stayed good for as long as emberd kept being restarted.
        let before = stored.sessions.len();
        stored.sessions.retain(|s| idle_for(s) <= SESSION_IDLE);
        let expired = stored.sessions.len() != before;
        let last_used = stored
            .sessions
            .iter()
            .map(|s| (s.hash.clone(), started.checked_sub(idle_for(s)).unwrap_or(started)))
            .collect();
        let auth = Auth {
            dir: dir.to_path_buf(),
            state: Mutex::new(State {
                stored,
                last_used,
                setup_code: setup_code.clone(),
                failures: HashMap::new(),
                recent_failures: std::collections::VecDeque::new(),
                known: HashMap::new(),
                session_failures: HashMap::new(),
            }),
        };
        if expired {
            let state = auth.state.lock();
            if let Err(e) = auth.save(&state.stored) {
                tracing::warn!("Sessions idle too long could not be removed from the file: {e}");
            }
        }
        match &setup_code {
            Some(code) => auth.write_private(SETUP_CODE_FILE, &format!("{code}\n"))?,
            None => {
                let _ = std::fs::remove_file(dir.join(SETUP_CODE_FILE));
            }
        }
        Ok((auth, setup_code))
    }

    fn write_private(&self, name: &str, text: &str) -> Result<(), String> {
        crate::security::atomic_write(&self.dir.join(name), text.as_bytes(), true)
            .map_err(|e| format!("Could not write {name}: {e}"))
    }

    fn save(&self, stored: &Stored) -> Result<(), String> {
        let text = serde_json::to_string_pretty(stored).map_err(|e| e.to_string())?;
        self.write_private(AUTH_FILE, &text)
    }

    pub fn password_set(&self) -> bool {
        self.state.lock().stored.password.is_some()
    }

    /// The token `emberd ctl` reads, made on first use.
    pub fn ensure_cli_token(&self) -> Result<(), String> {
        let path = self.dir.join(CLI_TOKEN_FILE);
        let existing = std::fs::read_to_string(&path).ok().map(|t| t.trim().to_string());
        let mut state = self.state.lock();
        if let Some(token) = existing.filter(|t| !t.is_empty()) {
            if state.stored.tokens.iter().any(|t| t.hash == token_hash(&token)) {
                return Ok(());
            }
        }
        let token = random_token();
        state.stored.tokens.retain(|t| t.name != "cli");
        state.stored.tokens.push(StoredToken { hash: token_hash(&token), name: "cli".to_string() });
        self.save(&state.stored)?;
        drop(state);
        self.write_private(CLI_TOKEN_FILE, &format!("{token}\n"))
    }

    /// How long `ip` must wait before trying again, if it must. The holder of
    /// `session` (by its hash) and an address that logged in lately wait only
    /// for their own tries.
    fn wait_for(state: &State, ip: IpAddr, session: Option<&str>) -> Option<Duration> {
        let known = state.known.get(&throttle_key(ip)).is_some_and(|at| at.elapsed() < KNOWN_FOR);
        let global = (session.is_none() && !known && state.recent_failures.len() >= GLOBAL_FAILURES)
            .then(|| state.recent_failures.front())
            .flatten()
            .and_then(|oldest| GLOBAL_WINDOW.checked_sub(oldest.elapsed()))
            .filter(|wait| !wait.is_zero());
        let owed = |failures: &Failures| {
            if failures.count < FREE_FAILURES {
                return None;
            }
            let wait = Duration::from_secs(1u64 << (failures.count - FREE_FAILURES).min(9)).min(MAX_WAIT);
            let waited = failures.last.elapsed();
            (waited < wait).then(|| wait - waited)
        };
        let own = state.failures.get(&throttle_key(ip)).and_then(owed);
        // Not from where the owner signs in, or whoever copied the cookie
        // could keep the owner waiting by guessing wrong.
        let of_session = session.filter(|_| !known).and_then(|session| state.session_failures.get(session)).and_then(owed);
        own.max(of_session).max(global)
    }

    /// Count a try against `ip` and against every address together. Returns
    /// when, for [`Self::forgive`] to take back if it was the right one.
    fn note_failure(state: &mut State, ip: IpAddr) -> Instant {
        let counted = Instant::now();
        while state.recent_failures.front().is_some_and(|at| at.elapsed() >= GLOBAL_WINDOW) {
            state.recent_failures.pop_front();
        }
        state.recent_failures.push_back(counted);
        while state.recent_failures.len() > GLOBAL_FAILURES {
            state.recent_failures.pop_front();
        }
        let entry = state.failures.entry(throttle_key(ip)).or_insert(Failures { count: 0, last: Instant::now() });
        entry.count = entry.count.saturating_add(1);
        entry.last = Instant::now();
        // Bounded: an address that stopped trying is forgotten first, then,
        // under a flood from more addresses than that frees, the longest
        // quiet of the rest.
        if state.failures.len() > MAX_TRACKED {
            state.failures.retain(|_, f| f.last.elapsed() < MAX_WAIT);
        }
        if state.failures.len() > MAX_TRACKED {
            // A quarter at a time, so a flood sorts once per thousand tries
            // rather than once per try.
            let mut by_age: Vec<(IpAddr, Instant)> = state.failures.iter().map(|(ip, f)| (*ip, f.last)).collect();
            by_age.sort_by_key(|(_, last)| *last);
            let excess = state.failures.len() - MAX_TRACKED * 3 / 4;
            for (ip, _) in by_age.into_iter().take(excess) {
                state.failures.remove(&ip);
            }
        }
        counted
    }

    /// The try counted at `counted` was right: `ip` starts afresh, and it no
    /// longer counts towards every address's wait, or the owner logging in
    /// often would make everyone wait.
    fn forgive(state: &mut State, ip: IpAddr, counted: Instant) {
        state.failures.remove(&throttle_key(ip));
        if let Some(at) = state.recent_failures.iter().position(|at| *at == counted) {
            state.recent_failures.remove(at);
        }
    }

    /// `ip` gave the right password: see [`KNOWN_FOR`].
    fn remember(state: &mut State, ip: IpAddr) {
        state.known.insert(throttle_key(ip), Instant::now());
        if state.known.len() > MAX_KNOWN {
            let oldest = state.known.iter().min_by_key(|(_, at)| **at).map(|(ip, _)| *ip);
            if let Some(oldest) = oldest {
                state.known.remove(&oldest);
            }
        }
    }

    /// A wrong password was found: its wait runs from now, not from when the
    /// try was counted, since Argon2 took a moment in between.
    fn failure_found(state: &mut State, ip: IpAddr) {
        if let Some(entry) = state.failures.get_mut(&throttle_key(ip)) {
            entry.last = Instant::now();
        }
    }

    fn new_session(state: &mut State) -> String {
        let token = random_token();
        let hash = token_hash(&token);
        let created = now();
        state.stored.sessions.push(StoredSession { hash: hash.clone(), created, last_used: created });
        state.last_used.insert(hash, Instant::now());
        if state.stored.sessions.len() > MAX_SESSIONS {
            let oldest = state
                .stored
                .sessions
                .iter()
                .min_by_key(|s| state.last_used.get(&s.hash).copied().unwrap_or_else(Instant::now))
                .map(|s| s.hash.clone());
            if let Some(oldest) = oldest {
                state.stored.sessions.retain(|s| s.hash != oldest);
                state.last_used.remove(&oldest);
            }
        }
        token
    }

    /// Write a changed password down, with a session for whoever changed it. On
    /// a full disk all is as it was `before`: a password in use until the next
    /// start only, with every session gone, would lock the owner out.
    fn save_with_new_session(&self, state: &mut State, before: Stored) -> Result<String, Refusal> {
        let token = Self::new_session(state);
        if let Err(e) = self.save(&state.stored) {
            tracing::error!("The password could not be saved, and stays as it was: {e}");
            state.last_used.remove(&token_hash(&token));
            state.stored = before;
            return Err(Refusal::Invalid("server_auth_save_failed"));
        }
        Ok(token)
    }

    /// Choose the first password, with the setup code. Returns a session.
    pub fn set_up(&self, ip: IpAddr, code: &str, password: &str) -> Result<String, Refusal> {
        check_new_password(password)?;
        let mut state = self.state.lock();
        if state.stored.password.is_some() {
            return Err(Refusal::WrongStep);
        }
        if let Some(wait) = Self::wait_for(&state, ip, None) {
            return Err(Refusal::Wait(wait));
        }
        let expected = state.setup_code.as_deref().map(normalize_code).unwrap_or_default();
        let given = normalize_code(code);
        let matches: bool = !expected.is_empty()
            && subtle::ConstantTimeEq::ct_eq(expected.as_bytes(), given.as_bytes()).into();
        if !matches {
            Self::note_failure(&mut state, ip);
            return Err(Refusal::WrongSetupCode);
        }
        let hash = hash_password(password).map_err(|_| Refusal::Invalid("server_password_unusable"))?;
        let before = state.stored.clone();
        state.stored.password = Some(hash);
        let token = self.save_with_new_session(&mut state, before)?;
        state.setup_code = None;
        state.failures.remove(&throttle_key(ip));
        Self::remember(&mut state, ip);
        drop(state);
        let _ = std::fs::remove_file(self.dir.join(SETUP_CODE_FILE));
        Ok(token)
    }

    /// Start checking a password from `ip`, by whoever holds `session`, if
    /// anyone: the hash to check it against, and when the try was counted.
    /// The lock is let go while Argon2 runs, so the finish checks that the
    /// hash is still the one in use ([`Self::right_password`]).
    fn start_check(&self, ip: IpAddr, session: Option<&str>) -> Result<(String, Instant), Refusal> {
        let mut state = self.state.lock();
        let hash = state.stored.password.clone().ok_or(Refusal::WrongStep)?;
        let session = session.map(token_hash).filter(|session| state.stored.sessions.iter().any(|s| &s.hash == session));
        if let Some(wait) = Self::wait_for(&state, ip, session.as_deref()) {
            return Err(Refusal::Wait(wait));
        }
        // Counted as it starts, so tries made at once wait as tries made
        // one after another do; the right password clears the count.
        if let Some(session) = session {
            let State { session_failures, stored, .. } = &mut *state;
            session_failures.retain(|hash, _| stored.sessions.iter().any(|s| &s.hash == hash));
            let entry = session_failures.entry(session).or_insert(Failures { count: 0, last: Instant::now() });
            entry.count = entry.count.saturating_add(1);
            entry.last = Instant::now();
        }
        Ok((hash, Self::note_failure(&mut state, ip)))
    }

    /// Whether `password` is the one in use, asked again of someone already
    /// let in (by `session`, if any) before what a copied cookie must not be
    /// enough for. Wrong ones wait as at the login. Blocks.
    pub fn confirm_password(&self, ip: IpAddr, password: &str, session: Option<&str>) -> Result<(), Refusal> {
        let (stored_hash, counted) = self.start_check(ip, session)?;
        if password.len() > MAX_PASSWORD_BYTES || !password_matches(&stored_hash, password) {
            Self::failure_found(&mut self.state.lock(), ip);
            return Err(Refusal::Wrong);
        }
        let mut state = self.state.lock();
        Self::right_password(&mut state, ip, &stored_hash, counted)?;
        if let Some(session) = session {
            state.session_failures.remove(&token_hash(session));
        }
        Ok(())
    }

    /// The password matched `verified`. Refused as wrong if the password was
    /// changed meanwhile, or the old one would still open a session, or make
    /// a change of its own, after the change that was to end its use.
    fn right_password(state: &mut State, ip: IpAddr, verified: &str, counted: Instant) -> Result<(), Refusal> {
        if state.stored.password.as_deref() != Some(verified) {
            Self::failure_found(state, ip);
            return Err(Refusal::Wrong);
        }
        Self::forgive(state, ip, counted);
        Ok(())
    }

    /// Log in. Returns a session. Argon2 takes a moment, so this blocks:
    /// call it off the async runtime.
    pub fn log_in(&self, ip: IpAddr, password: &str) -> Result<String, Refusal> {
        let (stored_hash, counted) = self.start_check(ip, None)?;
        if password.len() > MAX_PASSWORD_BYTES || !password_matches(&stored_hash, password) {
            Self::failure_found(&mut self.state.lock(), ip);
            return Err(Refusal::Wrong);
        }
        self.finish_log_in(ip, &stored_hash, counted)
    }

    fn finish_log_in(&self, ip: IpAddr, verified: &str, counted: Instant) -> Result<String, Refusal> {
        let mut state = self.state.lock();
        Self::right_password(&mut state, ip, verified, counted)?;
        Self::remember(&mut state, ip);
        let token = Self::new_session(&mut state);
        // On a full disk the pages are where to free some, and signing in ends
        // nothing that a restart could bring back.
        if let Err(e) = self.save(&state.stored) {
            tracing::warn!("This sign-in ends when emberd stops, as it could not be written down: {e}");
        }
        Ok(token)
    }

    /// Change the password, as whoever holds `session`, if anyone. Ends every
    /// session, the asking one too: a cookie copied from that browser is the
    /// same session, and would have outlived the change made to be rid of it.
    /// Replaces the API token for the same reason. Returns a new session for
    /// the one asking. Blocks.
    pub fn change_password(
        &self,
        ip: IpAddr,
        current: &str,
        new: &str,
        session: Option<&str>,
    ) -> Result<String, Refusal> {
        check_new_password(new)?;
        let (stored_hash, counted) = self.start_check(ip, session)?;
        if !password_matches(&stored_hash, current) {
            Self::failure_found(&mut self.state.lock(), ip);
            return Err(Refusal::Wrong);
        }
        let hash = hash_password(new).map_err(|_| Refusal::Invalid("server_password_unusable"))?;
        self.finish_change(ip, &stored_hash, counted, hash)
    }

    fn finish_change(&self, ip: IpAddr, verified: &str, counted: Instant, hash: String) -> Result<String, Refusal> {
        let mut state = self.state.lock();
        Self::right_password(&mut state, ip, verified, counted)?;
        let before = state.stored.clone();
        state.stored.password = Some(hash);
        state.stored.sessions.clear();
        state.stored.tokens.clear();
        let token = self.save_with_new_session(&mut state, before)?;
        let fresh = token_hash(&token);
        state.last_used.retain(|hash, _| *hash == fresh);
        state.session_failures.clear();
        // Whoever knew only the old password is a stranger again.
        state.known.clear();
        Self::remember(&mut state, ip);
        drop(state);
        self.replace_cli_token();
        Ok(token)
    }

    /// Set the password from the command line, ending every session and
    /// replacing the API token.
    pub fn set_password(&self, password: &str) -> Result<(), String> {
        check_new_password(password).map_err(|_| {
            format!("A password needs at least {MIN_PASSWORD_CHARS} characters")
        })?;
        let hash = hash_password(password)?;
        let mut state = self.state.lock();
        state.stored.password = Some(hash);
        state.stored.sessions.clear();
        state.last_used.clear();
        state.known.clear();
        state.stored.tokens.clear();
        state.setup_code = None;
        self.save(&state.stored)?;
        drop(state);
        let _ = std::fs::remove_file(self.dir.join(SETUP_CODE_FILE));
        self.replace_cli_token();
        Ok(())
    }

    /// A new API token in its file, for the old one was just revoked.
    fn replace_cli_token(&self) {
        if let Err(e) = self.ensure_cli_token() {
            tracing::warn!("The API token could not be replaced: {e}");
        }
    }

    /// Whether the web interface has been used by the public name `name`
    /// while signed in, or it was allowed from the command line.
    pub fn host_known(&self, name: &str) -> bool {
        self.state.lock().stored.hosts.iter().any(|known| known == name)
    }

    /// Whether a name that is not [`Self::host_known`] is refused: only once
    /// a sign-in has shown which names are in use, or an owner whose session
    /// ran out before names were kept could not sign in by theirs.
    pub fn hosts_settled(&self) -> bool {
        self.state.lock().stored.hosts_settled
    }

    /// Remember the public names `names`, which whoever holds a session or
    /// the API token used or named; none when they came by an address or a
    /// local name. `settles` says that this was a sign-in in a browser.
    /// Returns the names not known before. Writes the file only for news.
    pub fn learn_hosts(&self, names: &[String], settles: bool) -> Vec<String> {
        let mut state = self.state.lock();
        let mut new = Vec::new();
        for name in names {
            if !state.stored.hosts.contains(name) {
                state.stored.hosts.push(name.clone());
                new.push(name.clone());
            }
        }
        let excess = state.stored.hosts.len().saturating_sub(MAX_HOSTS);
        state.stored.hosts.drain(..excess);
        let settling = settles && !state.stored.hosts_settled;
        state.stored.hosts_settled |= settles;
        if settling || !new.is_empty() {
            if let Err(e) = self.save(&state.stored) {
                tracing::warn!("The names the web interface is used by could not be written down: {e}");
            }
        }
        new
    }

    /// Whether `token` is a live session, without marking it used:
    /// [`Self::use_session`] says once a day to renew the cookie, and only a
    /// caller that can do so may ask it.
    pub fn holds_session(&self, token: &str) -> bool {
        Self::session_live(&self.state.lock(), &token_hash(token))
    }

    fn session_live(state: &State, hash: &str) -> bool {
        // The written-down use too, a day behind at most: on a machine up for
        // less time than the session sat idle, the one in memory could only
        // start from when emberd did.
        let written_limit = i64::try_from((SESSION_IDLE + SESSION_USE_SAVED_EVERY).as_secs()).unwrap_or(i64::MAX);
        let wall = now();
        state.last_used.get(hash).is_some_and(|last| last.elapsed() <= SESSION_IDLE)
            && !state
                .stored
                .sessions
                .iter()
                .find(|s| s.hash == hash)
                .is_some_and(|s| wall.saturating_sub(s.last_used.max(s.created)) > written_limit)
    }

    /// Whether `token` is a live session, and if so mark it used.
    pub fn session_valid(&self, token: &str) -> bool {
        self.use_session(token).is_some()
    }

    /// Mark `token` used if it is a live session. `Some(true)` when that use
    /// is written down, at most once a [`SESSION_USE_SAVED_EVERY`]: the time
    /// to hand the browser a fresh cookie too, whose own lifetime ran from
    /// the login and would end an active session after the idle limit.
    pub fn use_session(&self, token: &str) -> Option<bool> {
        let hash = token_hash(token);
        let mut state = self.state.lock();
        if !state.last_used.contains_key(&hash) {
            return None;
        }
        let wall = now();
        if !Self::session_live(&state, &hash) {
            state.last_used.remove(&hash);
            state.stored.sessions.retain(|s| s.hash != hash);
            let _ = self.save(&state.stored);
            return None;
        }
        state.last_used.insert(hash.clone(), Instant::now());
        let saved_every = i64::try_from(SESSION_USE_SAVED_EVERY.as_secs()).unwrap_or(i64::MAX);
        let session = state.stored.sessions.iter_mut().find(|s| s.hash == hash)?;
        if wall.saturating_sub(session.last_used.max(session.created)) < saved_every {
            return Some(false);
        }
        session.last_used = wall;
        // The cookie is renewed whether or not the file took it: the session
        // is live either way, and the next write is a day off.
        if let Err(e) = self.save(&state.stored) {
            tracing::warn!("A session's last use could not be written down: {e}");
        }
        Some(true)
    }

    /// Whether `token` is one of the tokens for scripts.
    pub fn api_token_valid(&self, token: &str) -> bool {
        let hash = token_hash(token);
        self.state.lock().stored.tokens.iter().any(|t| t.hash == hash)
    }

    pub fn log_out(&self, token: &str) {
        let hash = token_hash(token);
        let mut state = self.state.lock();
        state.last_used.remove(&hash);
        let before = state.stored.sessions.len();
        state.stored.sessions.retain(|s| s.hash != hash);
        if state.stored.sessions.len() != before {
            let _ = self.save(&state.stored);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("emberd-auth-{}", random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));

    /// Date the wrong passwords counted so far to this moment. The first wait is
    /// a second, counted from when a check starts, and a busy computer takes
    /// longer than that over the check itself.
    fn as_if_just_now(auth: &Auth) {
        let mut state = auth.state.lock();
        let State { failures, session_failures, .. } = &mut *state;
        for failures in failures.values_mut().chain(session_failures.values_mut()) {
            failures.last = Instant::now();
        }
    }

    /// One IPv6 connection has a /64 to choose its address from, so a new
    /// address in it does not start the count again.
    #[test]
    fn an_ipv6_network_counts_as_one_address() {
        let in_net = |last: u16| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last));
        let next_net = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1));
        assert_eq!(throttle_key(in_net(1)), throttle_key(in_net(0xffff)));
        assert_ne!(throttle_key(in_net(1)), throttle_key(next_net));
        assert_eq!(throttle_key("::ffff:192.0.2.7".parse().unwrap()), IP, "a mapped IPv4 address is that address");

        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        for last in 1..=FREE_FAILURES as u16 {
            assert_eq!(auth.log_in(in_net(last), "nope"), Err(Refusal::Wrong));
        }
        as_if_just_now(&auth);
        assert!(matches!(auth.log_in(in_net(99), "long enough"), Err(Refusal::Wait(_))));
        assert!(auth.log_in(next_net, "long enough").is_ok(), "the next network is not held up");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Tries made at once from one address are counted as they start, so
    /// they wait as tries made one after another do.
    #[test]
    fn wrong_passwords_tried_at_once_still_slow_down() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        let auth = std::sync::Arc::new(auth);
        let tries: Vec<_> = (0..8)
            .map(|_| {
                let auth = auth.clone();
                std::thread::spawn(move || auth.log_in(IP, "nope"))
            })
            .collect();
        let refused: Vec<Refusal> = tries.into_iter().map(|t| t.join().unwrap().unwrap_err()).collect();
        let checked = refused.iter().filter(|r| **r == Refusal::Wrong).count();
        assert!(checked <= FREE_FAILURES as usize, "only {FREE_FAILURES} free tries, at once or not; {checked} were checked");
        as_if_just_now(&auth);
        assert!(matches!(auth.log_in(IP, "long enough"), Err(Refusal::Wait(_))));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Wrong passwords from many addresses, a few each, add up: past the
    /// overall budget every login waits, whatever address it comes from.
    #[test]
    fn wrong_passwords_spread_over_many_addresses_still_slow_down() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        let address = |i: u32| IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        for i in 0..GLOBAL_FAILURES as u32 {
            assert_eq!(auth.log_in(address(i), "nope"), Err(Refusal::Wrong));
        }
        assert!(
            matches!(auth.log_in(address(9_999), "nope"), Err(Refusal::Wait(_))),
            "a fresh address waits once the overall budget is spent"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Strangers spending the overall budget do not keep out an address that
    /// logged in lately, or a signed-in owner changing the password; their
    /// own wrong tries still do.
    #[test]
    fn the_overall_wait_spares_the_owner_but_not_their_own_wrong_tries() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        let session = auth.log_in(IP, "long enough").unwrap();
        let spend = || {
            let mut state = auth.state.lock();
            for i in 0..GLOBAL_FAILURES as u32 {
                Auth::note_failure(&mut state, IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i)));
            }
        };
        spend();
        let elsewhere = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 8));
        assert!(matches!(auth.log_in(elsewhere, "long enough"), Err(Refusal::Wait(_))), "a stranger waits");
        assert!(auth.log_in(IP, "long enough").is_ok(), "an address that logged in lately does not");

        // A right password takes its own try back out of the full budget.
        spend();
        let change = |keep: Option<&str>| auth.change_password(elsewhere, "long enough", "even longer", keep);
        assert!(matches!(change(None), Err(Refusal::Wait(_))));
        assert!(matches!(change(Some("not a session")), Err(Refusal::Wait(_))));
        let session = change(Some(&session)).expect("signed in, from an address not seen before");

        // The change forgot the address that knew only the old password.
        spend();
        assert!(matches!(auth.log_in(IP, "even longer"), Err(Refusal::Wait(_))));

        for _ in 0..FREE_FAILURES {
            assert_eq!(auth.change_password(elsewhere, "nope", "longer still", Some(&session)), Err(Refusal::Wrong));
        }
        as_if_just_now(&auth);
        assert!(matches!(
            auth.change_password(elsewhere, "even longer", "longer still", Some(&session)),
            Err(Refusal::Wait(_))
        ));
        assert!(matches!(auth.log_in(elsewhere, "even longer"), Err(Refusal::Wait(_))));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_addresses_that_logged_in_stay_bounded() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        let mut state = auth.state.lock();
        for i in 0..MAX_KNOWN as u32 * 2 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            Auth::remember(&mut state, ip);
            assert!(state.known.len() <= MAX_KNOWN);
        }
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The password changed while Argon2 was still checking the old one: the
    /// login opens no session and the other change does not go through.
    #[test]
    fn a_check_in_flight_does_not_outlive_a_password_change() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        let session = auth.log_in(IP, "long enough").unwrap();

        let (hash, counted) = auth.start_check(IP, None).unwrap();
        assert!(password_matches(&hash, "long enough"));
        auth.change_password(IP, "long enough", "even longer", Some(&session)).unwrap();
        assert_eq!(auth.finish_log_in(IP, &hash, counted), Err(Refusal::Wrong));
        assert_eq!(auth.state.lock().stored.sessions.len(), 1, "only the one that changed it");

        let (hash, counted) = auth.start_check(IP, Some(&session)).unwrap();
        let theirs = hash_password("their choice").unwrap();
        auth.set_password("longer still").unwrap();
        assert_eq!(auth.finish_change(IP, &hash, counted, theirs), Err(Refusal::Wrong));
        assert!(auth.state.lock().stored.sessions.is_empty());
        assert!(auth.log_in(IP, "longer still").is_ok(), "the change made first stands");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Only wrong passwords spend that budget: logging in often does not
    /// lock everyone out.
    #[test]
    fn right_passwords_do_not_spend_the_overall_budget() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        for _ in 0..=GLOBAL_FAILURES {
            assert!(auth.log_in(IP, "long enough").is_ok());
        }
        assert!(auth.state.lock().recent_failures.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A flood from more addresses than are counted stays bounded, and keeps
    /// counting the latest.
    #[test]
    fn a_flood_from_many_addresses_stays_bounded() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        let mut state = auth.state.lock();
        let address = |i: u32| IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        let flood = MAX_TRACKED as u32 * 3;
        for i in 0..flood {
            Auth::note_failure(&mut state, address(i));
            assert!(state.failures.len() <= MAX_TRACKED);
        }
        assert!(state.failures.contains_key(&address(flood - 1)));
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_first_password_takes_the_setup_code_and_then_logs_in() {
        let dir = temp_dir();
        let (auth, code) = Auth::load(&dir).unwrap();
        let code = code.expect("a code while no password is set");
        assert_eq!(std::fs::read_to_string(dir.join(SETUP_CODE_FILE)).unwrap().trim(), code);
        assert_eq!(auth.set_up(IP, "WRONG-CODE", "long enough"), Err(Refusal::WrongSetupCode));
        assert_eq!(auth.set_up(IP, &code, "short"), Err(Refusal::Invalid("server_password_too_short")));
        let session = auth.set_up(IP, &code.to_lowercase().replace('-', ""), "long enough").unwrap();
        assert!(auth.session_valid(&session));
        assert!(!dir.join(SETUP_CODE_FILE).exists(), "the code is spent");
        assert_eq!(auth.set_up(IP, &code, "another one"), Err(Refusal::WrongStep));

        // Read back from disk, the session and the password still hold.
        let (again, code) = Auth::load(&dir).unwrap();
        assert!(code.is_none());
        assert!(again.session_valid(&session));
        assert!(again.log_in(IP, "long enough").is_ok());
        assert_eq!(again.log_in(IP, "not it"), Err(Refusal::Wrong));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A session's idle time counts across restarts, and its use is written
    /// down once a day, which is also when the browser gets a fresh cookie.
    #[test]
    fn a_session_idle_too_long_ends_even_across_restarts() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        let idle = auth.log_in(IP, "long enough").unwrap();
        let active = auth.log_in(IP, "long enough").unwrap();
        assert_eq!(auth.use_session(&active), Some(false), "just written at login");
        {
            let mut state = auth.state.lock();
            let day = SESSION_USE_SAVED_EVERY.as_secs() as i64;
            let idle_limit = SESSION_IDLE.as_secs() as i64;
            for session in &mut state.stored.sessions {
                if session.hash == token_hash(&idle) {
                    session.created = now() - idle_limit - day;
                    session.last_used = 0;
                } else {
                    session.created = now() - idle_limit - day;
                    session.last_used = now() - day - 1;
                }
            }
            auth.save(&state.stored).unwrap();
        }
        let (again, _) = Auth::load(&dir).unwrap();
        assert!(!again.session_valid(&idle), "idle past the limit before the restart");
        assert_eq!(again.use_session(&active), Some(true), "a day since its use was written");
        assert_eq!(again.use_session(&active), Some(false), "and not again the same day");
        let stored = std::fs::read_to_string(dir.join(AUTH_FILE)).unwrap();
        assert!(!stored.contains(&token_hash(&idle)), "the idle one is gone from the file");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A session idle for longer than the machine has been up ends on what
    /// was written down, though its clock in memory starts at emberd's start.
    #[test]
    fn a_session_idle_past_the_limit_on_file_ends_after_a_short_uptime() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        let session = auth.log_in(IP, "long enough").unwrap();
        {
            let mut state = auth.state.lock();
            let long_ago = now() - (SESSION_IDLE + SESSION_USE_SAVED_EVERY).as_secs() as i64 - 60;
            for stored in &mut state.stored.sessions {
                stored.created = long_ago;
                stored.last_used = long_ago;
            }
        }
        assert!(!auth.session_valid(&session));
        let _ = std::fs::remove_dir_all(dir);
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    /// Names are written down once each, survive a restart, and stay bounded.
    #[test]
    fn the_names_it_is_used_by_are_kept_and_capped() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        assert!(!auth.hosts_settled());
        assert_eq!(auth.learn_hosts(&names(&["ember.example.com"]), false), ["ember.example.com"]);
        assert!(!auth.hosts_settled(), "not a sign-in");

        let (again, _) = Auth::load(&dir).unwrap();
        assert!(again.host_known("ember.example.com"));
        assert!(!again.host_known("evil.example"));
        assert!(!again.hosts_settled());

        // Nothing new: nothing is written, not even over a file that is gone.
        std::fs::remove_file(dir.join(AUTH_FILE)).unwrap();
        assert!(again.learn_hosts(&names(&["ember.example.com"]), false).is_empty());
        assert!(!dir.join(AUTH_FILE).exists());
        assert!(again.learn_hosts(&[], true).is_empty());
        assert!(dir.join(AUTH_FILE).exists(), "the first sign-in is news");

        for i in 0..MAX_HOSTS {
            again.learn_hosts(&[format!("n{i}.example")], true);
        }
        let (last, _) = Auth::load(&dir).unwrap();
        assert!(last.hosts_settled());
        assert_eq!(last.state.lock().stored.hosts.len(), MAX_HOSTS);
        assert!(!last.host_known("ember.example.com"), "the longest known went");
        assert!(last.host_known("n0.example"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A file from before names were kept loads with none, and a file with
    /// them loads in an emberd that does not know them.
    #[test]
    fn auth_files_load_across_versions() {
        #[derive(Deserialize)]
        struct Older {
            password: Option<String>,
            #[serde(default)]
            sessions: Vec<StoredSession>,
        }
        let dir = temp_dir();
        std::fs::write(dir.join(AUTH_FILE), r#"{ "password": "x", "sessions": [], "tokens": [] }"#).unwrap();
        let (auth, code) = Auth::load(&dir).unwrap();
        assert!(code.is_none());
        assert!(!auth.hosts_settled());
        auth.learn_hosts(&names(&["ember.example.com"]), true);
        let older: Older = serde_json::from_slice(&std::fs::read(dir.join(AUTH_FILE)).unwrap()).unwrap();
        assert_eq!(older.password.as_deref(), Some("x"));
        assert!(older.sessions.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn asking_whether_a_session_is_held_does_not_use_it() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        let session = auth.log_in(IP, "long enough").unwrap();
        auth.state.lock().stored.sessions[0].created -= SESSION_USE_SAVED_EVERY.as_secs() as i64 + 1;
        auth.state.lock().stored.sessions[0].last_used = 0;
        assert!(auth.holds_session(&session));
        assert_eq!(auth.use_session(&session), Some(true), "the daily renewal is still to come");
        assert!(!auth.holds_session("not a session"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn repeated_wrong_passwords_wait_longer() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        for _ in 0..FREE_FAILURES {
            assert_eq!(auth.log_in(IP, "nope"), Err(Refusal::Wrong));
        }
        as_if_just_now(&auth);
        assert!(matches!(auth.log_in(IP, "long enough"), Err(Refusal::Wait(_))), "even the right one waits");
        let other = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 8));
        assert!(auth.log_in(other, "long enough").is_ok(), "another address is not held up");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn changing_the_password_ends_other_sessions() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        let other = auth.log_in(IP, "long enough").unwrap();
        let asking = auth.log_in(IP, "long enough").unwrap();
        let renewed = auth.change_password(IP, "long enough", "even longer", Some(&asking)).unwrap();
        assert!(!auth.session_valid(&other));
        assert!(!auth.session_valid(&asking), "nor does a copy of the asking browser's cookie");
        assert!(auth.session_valid(&renewed), "the browser that changed it stays signed in, by a new one");
        assert!(auth.log_in(IP, "long enough").is_err());

        // From a script, with no session: one comes back too.
        let fresh = auth.change_password(IP, "even longer", "longer still", None).unwrap();
        assert!(!auth.session_valid(&renewed));
        assert!(auth.session_valid(&fresh));
        auth.log_out(&fresh);
        assert!(!auth.session_valid(&fresh));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A password that could not be written down is not in use: the old one,
    /// and the session that asked, go on.
    #[test]
    fn a_change_that_cannot_be_saved_changes_nothing() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        let session = auth.log_in(IP, "long enough").unwrap();
        // With the folder gone, nothing can be written.
        std::fs::remove_dir_all(&dir).unwrap();
        let changed = auth.change_password(IP, "long enough", "even longer", Some(&session));
        assert_eq!(changed, Err(Refusal::Invalid("server_auth_save_failed")));
        assert!(auth.holds_session(&session));
        assert_eq!(auth.state.lock().last_used.len(), 1);
        assert_eq!(auth.confirm_password(IP, "long enough", Some(&session)), Ok(()));
        let another = auth.log_in(IP, "long enough").expect("signing in needs no disk");
        assert!(auth.holds_session(&another));
        assert!(!dir.exists());
    }

    /// A copied cookie cannot guess the password from a new address each time,
    /// and the right password clears its count.
    #[test]
    fn a_session_waits_for_its_own_wrong_passwords_from_any_address() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        let session = auth.log_in(IP, "long enough").unwrap();
        let address = |i: u32| IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        for i in 0..FREE_FAILURES - 1 {
            assert_eq!(auth.confirm_password(address(i), "nope", Some(&session)), Err(Refusal::Wrong));
        }
        assert_eq!(auth.confirm_password(address(50), "long enough", Some(&session)), Ok(()));
        for i in 0..FREE_FAILURES {
            assert_eq!(auth.confirm_password(address(100 + i), "nope", Some(&session)), Err(Refusal::Wrong));
        }
        as_if_just_now(&auth);
        assert!(matches!(auth.confirm_password(address(200), "long enough", Some(&session)), Err(Refusal::Wait(_))));
        assert!(matches!(
            auth.change_password(address(201), "long enough", "even longer", Some(&session)),
            Err(Refusal::Wait(_))
        ));
        assert!(auth.session_valid(&session), "it only waits");
        assert_eq!(auth.confirm_password(IP, "long enough", Some(&session)), Ok(()), "nor is the owner held up");
        assert!(auth.log_in(address(202), "long enough").is_ok(), "nobody else does");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_cli_token_is_made_once_and_checked_by_hash() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.ensure_cli_token().unwrap();
        let token = std::fs::read_to_string(dir.join(CLI_TOKEN_FILE)).unwrap().trim().to_string();
        assert!(auth.api_token_valid(&token));
        auth.ensure_cli_token().unwrap();
        assert_eq!(std::fs::read_to_string(dir.join(CLI_TOKEN_FILE)).unwrap().trim(), token);
        assert!(!auth.api_token_valid("not a token"));
        let stored = std::fs::read_to_string(dir.join(AUTH_FILE)).unwrap();
        assert!(!stored.contains(&token), "only the hash is kept");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A token that leaked with the password stops working when the password
    /// is changed, by either way, and its file holds the new one.
    #[test]
    fn changing_the_password_replaces_the_api_token() {
        let dir = temp_dir();
        let (auth, _) = Auth::load(&dir).unwrap();
        auth.set_password("long enough").unwrap();
        let read = || std::fs::read_to_string(dir.join(CLI_TOKEN_FILE)).unwrap().trim().to_string();
        let first = read();
        assert!(auth.api_token_valid(&first));

        auth.change_password(IP, "long enough", "even longer", None).unwrap();
        let second = read();
        assert!(!auth.api_token_valid(&first));
        assert!(auth.api_token_valid(&second));

        auth.set_password("longer still").unwrap();
        assert!(!auth.api_token_valid(&second));
        assert!(auth.api_token_valid(&read()));
        let _ = std::fs::remove_dir_all(dir);
    }
}
