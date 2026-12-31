//! `emberd`: Ember with no window, driven from a web browser
//! (`docs/headless.md`). The same startup, network and commands as the
//! desktop app; this module adds the config file, the login, the web
//! interface and the command line.
#![warn(dead_code, unused_imports)]

mod auth;
mod config;
mod ctl;
mod http;
pub(crate) mod saved;
pub(crate) mod uploads;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use tracing::{error, info, warn};

use crate::host::AppHandle;
use crate::security::logging::ACCESS_TARGET;

const USAGE: &str = "\
emberd: Ember without a window, used from a web browser.

Usage:
  emberd [--config FILE]               Run Ember and its web interface
  emberd passwd [--config FILE] [--stdin]
                                       Set the web interface's password
  emberd ctl COMMAND...                Downloads and search from a shell;
                                       emberd ctl --help says more
  emberd --version                     Print the version
  emberd --help                        Print this

The config file is optional; see docs/headless.md for its keys and the
EMBERD_* environment variables. Without one, the web interface is at
http://localhost:4711 and only this computer can reach it.";

enum Command {
    Run { config: Option<PathBuf> },
    Passwd { config: Option<PathBuf>, stdin: bool },
    Ctl(Vec<String>),
    Version,
    Help,
}

fn parse(args: &[String]) -> Result<Command, String> {
    // Everything after `ctl` is its own.
    if args.first().map(String::as_str) == Some("ctl") {
        return Ok(Command::Ctl(args[1..].to_vec()));
    }
    let mut config = None;
    let mut stdin = false;
    let mut subcommand: Option<&str> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => return Ok(Command::Help),
            "-V" | "--version" | "version" => return Ok(Command::Version),
            "-c" | "--config" => {
                let value = iter.next().ok_or("--config needs a file")?;
                config = Some(PathBuf::from(value));
            }
            "--stdin" => stdin = true,
            "run" | "passwd" if subcommand.is_none() => subcommand = Some(arg.as_str()),
            other => {
                if let Some(value) = other.strip_prefix("--config=") {
                    config = Some(PathBuf::from(value));
                } else {
                    return Err(format!("emberd: unknown argument \"{other}\""));
                }
            }
        }
    }
    match subcommand {
        Some("passwd") => Ok(Command::Passwd { config, stdin }),
        _ if stdin => Err("emberd: --stdin only goes with passwd".to_string()),
        _ => Ok(Command::Run { config }),
    }
}

/// `emberd`'s `main`. The exit status: 0 stopped cleanly, 1 could not start or
/// broke, which another try may mend, 2 the command line or config was wrong,
/// or the data is from a newer version, which none will.
pub fn main() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse(&args) {
        Ok(Command::Help) => {
            println!("{USAGE}");
            0
        }
        Ok(Command::Version) => {
            println!("emberd {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Ok(Command::Run { config }) => run(config.as_deref()),
        Ok(Command::Passwd { config, stdin }) => passwd(config.as_deref(), stdin),
        Ok(Command::Ctl(args)) => ctl::run(&args),
        Err(e) => {
            eprintln!("{e}\n\n{USAGE}");
            2
        }
    }
}

/// What the environment said of the data folder before [`prepare`] put the one
/// from the config there, where a restart in place would find it and take it
/// over a config changed since. Unset while it is the environment's own. An
/// empty one is kept apart from none: the config reads them differently.
static DATA_DIR_BEFORE: std::sync::OnceLock<Option<std::ffi::OsString>> = std::sync::OnceLock::new();

/// Read the config and point Ember's data folder at the one it names. Before
/// any thread starts: the data folder is an environment variable.
fn prepare(config_path: Option<&Path>) -> Result<config::Config, String> {
    let config = config::load(config_path)?;
    if let Some(dir) = &config.data_dir {
        let given = std::env::var_os(crate::storage::paths::EMBER_DATA_DIR_ENV);
        if given.as_ref().is_none_or(|given| given.is_empty()) {
            let _ = DATA_DIR_BEFORE.set(given);
        }
        std::env::set_var(crate::storage::paths::EMBER_DATA_DIR_ENV, dir);
    }
    Ok(config)
}

/// Held while `emberd` runs: the same lock the desktop app takes, so emberd
/// never starts on a folder the desktop app is using, and `emberd.lock`,
/// which the desktop app checks before it starts.
fn take_instance_lock(data_dir: &Path) -> Result<(std::fs::File, std::fs::File), String> {
    use fs2::FileExt;
    let open = |name: &str| {
        let path = data_dir.join(name);
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("Could not open {}: {e}", path.display()))
    };
    let busy = || {
        format!(
            "Another Ember is using the data folder {} (emberd, or the desktop app). Stop it first.",
            data_dir.display()
        )
    };
    let instance = open("instance.lock")?;
    instance.try_lock_exclusive().map_err(|_| busy())?;
    let emberd = open(crate::storage::paths::EMBERD_LOCK_FILE)?;
    emberd.try_lock_exclusive().map_err(|_| busy())?;
    Ok((instance, emberd))
}

/// The exit status that asks for a restart rather than a stop.
pub(crate) const RESTART: i32 = -75;

/// A signal asked emberd to stop, whatever else it was doing.
static STOP_ASKED: AtomicBool = AtomicBool::new(false);

/// The start failed for a reason that trying again does not change.
static NO_USE_RETRYING: AtomicBool = AtomicBool::new(false);

/// Ember's database is from a newer version. The service manager would start
/// emberd every few seconds for good, so the exit status says not to.
pub(crate) fn needs_newer_version() {
    NO_USE_RETRYING.store(true, Ordering::Release);
}

/// How long the interface has to be back, in looks three seconds apart, and
/// emberd to have run, before it restarts by itself to use it: a VPN that
/// comes and goes must not have it restart over and over.
const INTERFACE_BACK_LOOKS: u32 = 10;
const INTERFACE_RESTART_AFTER: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Whether to restart for a network interface that came back as another device
/// or at another address, which the sockets open now cannot use. `looks` in a
/// row found it so.
pub(crate) fn restart_for_interface(looks: u32, running: std::time::Duration) -> bool {
    looks >= INTERFACE_BACK_LOOKS && running >= INTERFACE_RESTART_AFTER
}

/// The control socket `emberd ctl` talks to.
const SOCKET_NAME: &str = "emberd.sock";

/// Where emberd opens its control socket: `EMBERD_SOCKET`, else the runtime
/// folder systemd gives the service (`RuntimeDirectory=`), else the data
/// folder.
#[cfg(unix)]
fn control_socket_path(data_dir: &Path) -> PathBuf {
    if let Some(socket) = std::env::var_os("EMBERD_SOCKET") {
        return PathBuf::from(socket);
    }
    if let Some(runtime) = std::env::var_os("RUNTIME_DIRECTORY") {
        if let Some(first) = std::env::split_paths(&runtime).next() {
            return first.join(SOCKET_NAME);
        }
    }
    data_dir.join(SOCKET_NAME)
}

fn run(config_path: Option<&Path>) -> i32 {
    let config = match prepare(config_path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("emberd: {e}");
            return 2;
        }
    };
    let log_guard = crate::init_process();
    let code = crate::host::async_runtime::block_on(serve_until_stopped(config));
    if code != RESTART {
        return code;
    }
    // Everything is saved and the lock is let go: start again in place.
    drop(log_guard);
    restart_in_place()
}

/// Run `emberd` again with the same arguments. On Unix the same process
/// becomes the new one, keeping its id, so systemd and Docker see one service
/// throughout; descriptors close on exec, the instance lock among them.
fn restart_in_place() -> i32 {
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("emberd: could not find its own program to restart");
        return 1;
    };
    let mut command = std::process::Command::new(exe);
    command.args(std::env::args_os().skip(1));
    match DATA_DIR_BEFORE.get() {
        Some(Some(given)) => command.env(crate::storage::paths::EMBER_DATA_DIR_ENV, given),
        Some(None) => command.env_remove(crate::storage::paths::EMBER_DATA_DIR_ENV),
        None => &mut command,
    };
    // Asked to stop while it was stopping to restart.
    if STOP_ASKED.load(Ordering::Acquire) {
        return 0;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = command.exec();
        eprintln!("emberd: could not restart: {error}");
        1
    }
    #[cfg(not(unix))]
    {
        match command.spawn() {
            Ok(_) => 0,
            Err(error) => {
                eprintln!("emberd: could not restart: {error}");
                1
            }
        }
    }
}

/// How long a backup sent for a restore waits for someone to restore it.
const KEEP_BACKUP: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// Remove the backups made for a page, or sent by one, that nothing was
/// written to for `keep`, and the parts of any cut off midway.
fn tidy_backups(data_dir: &Path, keep: std::time::Duration) {
    let names = [crate::commands::backup::DOWNLOAD_BACKUP, crate::commands::backup::UPLOADED_BACKUP];
    let Ok(entries) = std::fs::read_dir(data_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let ours = names.iter().any(|backup| {
            // `<name>.partial`, or `.partial-<random>` for an upload.
            let stem = Path::new(backup).with_extension("partial");
            name == *backup || stem.to_str().is_some_and(|partial| name.starts_with(partial))
        });
        let old = || {
            keep.is_zero()
                || entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > keep))
        };
        if ours && old() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

async fn serve_until_stopped(config: config::Config) -> i32 {
    let data_dir = crate::storage::paths::resolve_data_dir();
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        error!("Could not create the data folder {}: {e}", data_dir.display());
        return 1;
    }
    let _lock = match take_instance_lock(&data_dir) {
        Ok(lock) => lock,
        Err(e) => {
            error!("{e}");
            return 1;
        }
    };
    info!("emberd {} using the data folder {}", env!("CARGO_PKG_VERSION"), data_dir.display());
    // Before any network comes up: found taken only once they were, the port
    // had a service manager start and stop every network for good. Not
    // listened on yet, so a browser is told no rather than left waiting.
    let socket = match http::bind(config.listen) {
        Ok(socket) => socket,
        Err(e) => {
            error!(target: ACCESS_TARGET, "The web interface could not use {}: {e}", config.listen);
            return 1;
        }
    };
    // A backup the last run made for a page, or was sent for a restore, is
    // done with: a restore staged from one does not need it.
    tidy_backups(&data_dir, std::time::Duration::ZERO);
    uploads::tidy(&data_dir);
    let tidy_dir = data_dir.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(std::time::Duration::from_secs(6 * 60 * 60));
        every.tick().await;
        loop {
            every.tick().await;
            let dir = tidy_dir.clone();
            let _ = tokio::task::spawn_blocking(move || {
                uploads::tidy_sent(&dir);
                tidy_backups(&dir, KEEP_BACKUP);
            })
            .await;
        }
    });
    if let Some(path) = &config.path {
        info!("Config read from {}", path.display());
    }
    if !http::web_root_usable(&config.web_root) {
        warn!(
            "The web UI's files are not at {}; set web.root (EMBERD_WEB_ROOT) to the folder holding index.html",
            config.web_root.display()
        );
    }
    // Before any network comes up: read only once the web interface started,
    // a certificate or key emberd cannot use took every network up and down
    // again, and a service manager restarted it to do so for good. Tried
    // again, as one half renewed, or not readable yet, is put right without
    // emberd: running, it goes on with the old one.
    if let Some(tls) = &config.tls {
        if let Err(e) = http::tls_acceptor(tls) {
            error!("{e}");
            return 1;
        }
    }
    let (auth, setup_code) = match auth::Auth::load(&data_dir) {
        Ok(loaded) => loaded,
        Err(e) => {
            error!("{e}");
            return 1;
        }
    };
    if let Err(e) = auth.ensure_cli_token() {
        warn!("{e}");
    }
    let _ = OPERATOR.set(config.folders.clone());
    let shown = |path: &Path| crate::commands::share_browser::display_fs_path(path);
    let _ = OVERVIEW.set(ServerOverview {
        version: env!("CARGO_PKG_VERSION").to_string(),
        config_file: config.path.as_deref().map(shown),
        data_folder: shown(&data_dir),
        web_address: format!(
            "{}://{}",
            if config.tls.is_some() { "https" } else { "http" },
            http::display_address(config.listen)
        ),
        https: config.tls.is_some(),
        download_folder: config.folders.download.as_deref().map(shown),
        shared_folders: config.folders.shared.iter().map(|p| shown(p)).collect(),
        browse_under: config.folders.browse_under.iter().map(|p| shown(p)).collect(),
        min_password_chars: auth::MIN_PASSWORD_CHARS,
        new_version: None,
    });
    let key_file = config.key_file.clone().unwrap_or_else(|| data_dir.join(KEY_FILE));
    if cfg!(windows) {
        // Windows seals with the service account's DPAPI key instead.
        if config.key_file.is_some() {
            warn!("key_file is not used on Windows, where the account's own key seals Ember's secrets");
        }
    } else {
        crate::storage::secret_store::use_key_file(key_file);
    }

    let app = AppHandle::new(config.resource_dir.clone());
    let setup_app = app.clone();
    // As the desktop app runs it, on a thread outside the async runtime:
    // parts of it block on futures of their own.
    match tokio::task::spawn_blocking(move || crate::setup(&setup_app).map_err(|e| e.to_string())).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) if NO_USE_RETRYING.load(Ordering::Acquire) => {
            error!("emberd does not try again by itself. Update it, then start it (sudo systemctl start emberd)");
            return 2;
        }
        Ok(Err(e)) => {
            error!("Ember could not start: {e}");
            return 1;
        }
        Err(e) => {
            error!("Ember's startup failed: {e}");
            return 1;
        }
    }

    watch_signals(app.clone());
    tokio::spawn(watch_releases(app.clone(), config.check_for_updates));

    let web = Arc::new(http::Web::new(app.clone(), Arc::new(auth), &config));
    let (stop_web, stop_rx) = tokio::sync::watch::channel(false);
    let address = http::display_address(config.listen);
    let scheme = if config.tls.is_some() { "https" } else { "http" };
    let web_config = config.clone();
    let mut server = tokio::spawn(async move { http::serve(web, &web_config, socket, stop_rx).await });
    if let Some(code) = setup_code {
        warn!("");
        warn!("No password is set for the web interface yet. Open {scheme}://{address}");
        warn!("and enter this setup code to choose one: {code}");
        warn!("(The code is also in {}.)", data_dir.join(auth::SETUP_CODE_FILE).display());
        warn!("");
    }
    if config.tls.is_none() && !config.loopback_only() {
        warn!(
            "The web interface is reachable from other computers over plain HTTP: the password and \
             everything you do there travel unencrypted. Use it on a network you trust, or give it a \
             certificate (web.tls_cert and web.tls_key) or put it behind a reverse proxy with HTTPS."
        );
    }
    if config.listen.ip().is_loopback() && in_container() {
        warn!(
            "The web interface listens on {address}, which is inside this container only: a published \
             port cannot reach it. Give EMBERD_LISTEN an address as well as the port, such as 0.0.0.0:{}.",
            config.listen.port()
        );
    }

    let code = tokio::select! {
        code = wait_for_stop(&app) => code,
        result = &mut server => {
            match result {
                Ok(Err(e)) => error!("The web interface stopped: {e}"),
                Ok(Ok(())) => {}
                Err(e) => error!("The web interface stopped: {e}"),
            }
            1
        }
    };
    info!("Stopping Ember");
    let _ = stop_web.send(true);
    crate::run_graceful_shutdown(&app, crate::SHUTDOWN_WAIT).await;
    info!("Ember stopped");
    code
}

/// Until the service manager, a terminal ([`watch_signals`]) or Ember itself
/// asks to stop.
async fn wait_for_stop(app: &AppHandle) -> i32 {
    let mut exit = app.exit_requested();
    loop {
        if let Some(code) = *exit.borrow_and_update() {
            return code;
        }
        if exit.changed().await.is_err() {
            return 0;
        }
    }
}

/// Stop when a signal asks. For as long as the process runs: one that came
/// while emberd was stopping to restart was lost, and systemd killed the
/// restarted one a minute later.
fn watch_signals(app: AppHandle) {
    let stop = move |name: &str| {
        info!("{name} received");
        STOP_ASKED.store(true, Ordering::Release);
        app.exit(0);
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        // `nohup` starts a program with this one ignored, to outlive its
        // terminal; listening for it would undo that.
        let hangup = (!hangup_ignored()).then_some(("SIGHUP", SignalKind::hangup()));
        let signals = [("SIGTERM", SignalKind::terminate()), ("SIGINT", SignalKind::interrupt())];
        for (name, kind) in signals.into_iter().chain(hangup) {
            let stop = stop.clone();
            match signal(kind) {
                Ok(mut signal) => {
                    tokio::spawn(async move {
                        while signal.recv().await.is_some() {
                            stop(name);
                        }
                    });
                }
                Err(e) => warn!("Could not listen for {name}: {e}"),
            }
        }
    }
    #[cfg(not(unix))]
    tokio::spawn(async move {
        while tokio::signal::ctrl_c().await.is_ok() {
            stop("Ctrl+C");
        }
    });
}

/// Whether whoever started emberd had SIGHUP ignored.
#[cfg(unix)]
fn hangup_ignored() -> bool {
    // SAFETY: only reads the present action into a zeroed struct of its type.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut action) == 0 && action.sa_sigaction == libc::SIG_IGN
    }
}

/// The newest release, when it is newer than this emberd.
static NEW_VERSION: parking_lot::Mutex<Option<String>> = parking_lot::Mutex::new(None);

/// How often to look for a new version. While release sharing is on, its own
/// hourly look tells too.
const VERSION_CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// emberd has no updater, so sharing every release needs a check of its own:
/// hourly, as the desktop app's, from a couple of minutes after the start. The
/// same check tells the operator of a new version, once a day unless the
/// config turns it off (`check_for_updates`).
async fn watch_releases(app: AppHandle, tell: bool) {
    let first = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    let mut every = tokio::time::interval_at(first, std::time::Duration::from_secs(60 * 60));
    let mut looked: Option<tokio::time::Instant> = None;
    let mut failing = false;
    loop {
        every.tick().await;
        let sharing = crate::release_share::seed_folder().is_some();
        // A little early rather than an hour late.
        let due = tell && looked.is_none_or(|at| at.elapsed() + std::time::Duration::from_secs(60) >= VERSION_CHECK_EVERY);
        // With the chosen interface away nothing goes out.
        if !(sharing || due) || !matches!(crate::net_bind::status().state, "any" | "bound") {
            continue;
        }
        // A failed look counts too: once a day is once a day.
        looked = Some(tokio::time::Instant::now());
        match crate::release_fetch::look_for_release(&app).await {
            Ok(newer) => {
                failing = false;
                if tell {
                    note_new_version(newer);
                }
            }
            // Said once until one succeeds.
            Err(e) if !failing => {
                failing = true;
                warn!("Could not look for a new version of Ember: {e:#}");
            }
            Err(_) => {}
        }
    }
}

/// Keep the version for the page, and log each one once.
fn note_new_version(newer: Option<String>) {
    let mut known = NEW_VERSION.lock();
    if let Some(version) = newer.as_ref().filter(|version| known.as_ref() != Some(version)) {
        warn!(
            "emberd {version} is out; this is {}. Update it the way you installed it \
             (https://www.emberp2p.org/emberd.html#updating)",
            env!("CARGO_PKG_VERSION")
        );
    }
    *known = newer;
}

/// The key file Ember's identity is sealed with, in the data folder unless
/// the config names one.
const KEY_FILE: &str = crate::storage::secret_store::DEFAULT_KEY_FILE;

/// The operator's folders, for the startup and the shared-folder commands.
static OPERATOR: OnceLock<config::Folders> = OnceLock::new();

/// What the web page's "This server" settings show: how emberd was started.
#[derive(Clone, serde::Serialize)]
pub struct ServerOverview {
    version: String,
    config_file: Option<String>,
    data_folder: String,
    web_address: String,
    https: bool,
    download_folder: Option<String>,
    shared_folders: Vec<String>,
    browse_under: Vec<String>,
    min_password_chars: usize,
    /// A newer version that is out, once a look found one.
    new_version: Option<String>,
}

static OVERVIEW: OnceLock<ServerOverview> = OnceLock::new();

#[ember_macros::command(server)]
pub fn server_overview() -> Option<ServerOverview> {
    let overview = OVERVIEW.get()?.clone();
    Some(ServerOverview { new_version: NEW_VERSION.lock().clone(), ..overview })
}

/// Where the folders the last start named are remembered, so one taken out of
/// the config stops being shared rather than staying shared for good.
const OPERATOR_FOLDERS_FILE: &str = "emberd-folders.json";

/// How Ember spells a folder in its settings.
fn folder_key(path: &Path) -> String {
    crate::commands::share_browser::display_fs_path(&crate::commands::share_browser::resolved(path))
}

/// The shared folders the config names, as the settings spell them.
pub(crate) fn operator_shared_folders() -> Vec<String> {
    OPERATOR.get().map(|f| f.shared.iter().map(|p| folder_key(p)).collect()).unwrap_or_default()
}

/// Whether `path` is, or lies in, a folder the config shares, which the web
/// interface can neither take off the list nor stop offering. By the real
/// folder: a slash at the end, or a link, does not make it another. Blocking.
pub(crate) fn shared_by_config(path: &str) -> bool {
    let asked = folder_key(Path::new(path));
    operator_shared_folders().iter().any(|named| {
        crate::security::path_within_dir(path, named) || crate::security::path_within_dir(&asked, named)
    })
}

/// Whether the config lets the web interface delete Library files outside the
/// download folder (`folders.allow_delete`).
pub(crate) fn delete_allowed_everywhere() -> bool {
    OPERATOR.get().is_some_and(|f| f.allow_delete)
}

/// The folders under which the web interface may share more.
pub(crate) fn browse_under() -> Vec<PathBuf> {
    OPERATOR.get().map(|f| f.browse_under.clone()).unwrap_or_default()
}

/// The download folder the config names, if it names one.
pub(crate) fn operator_download_folder() -> Option<PathBuf> {
    OPERATOR.get().and_then(|f| f.download.clone())
}

/// The folders [`apply_operator_folders`] has approved afresh on every start.
#[derive(Default)]
pub(crate) struct OperatorRoots {
    /// Named in the config: approved whatever is on file for them.
    pub(crate) named: Vec<String>,
    /// Shared from the web interface, or downloaded to, inside what the
    /// config allows: approved again only if they were approved before. A
    /// restored backup's shares are not, and wait in the Library.
    pub(crate) approved_before: Vec<String>,
}

/// Why emberd must not start: the download folder it used before holds nothing
/// of Ember's any more, though downloads with progress were in it. Most often
/// its drive is not mounted yet, and Docker then hands the container an empty
/// folder in its place: read as "the part files were deleted", every download
/// was stopped and its progress saved as none. Left to the service manager,
/// which tries again until the drive is there.
pub(crate) fn download_folder_gone(
    settings: &crate::types::AppSettings,
    db: &crate::storage::database::Database,
) -> Option<String> {
    let folder = crate::commands::share_browser::server_download_folder();
    let key = folder_key(&folder);
    if settings.download_folder.is_empty()
        || !crate::storage::part_folders::same_folder(&settings.download_folder, &key)
    {
        return None;
    }
    if crate::storage::part_folders::volume_missing(db, Path::new(&key)) {
        // Known to be on a drive of its own that is not mounted: its downloads
        // wait for it, and the rest of Ember works meanwhile.
        error!(
            "The drive of the download folder {} is not mounted; its downloads wait for it. If the folder is meant to \
             be on this disk from now on, make a folder named Temp in it and restart emberd",
            folder.display()
        );
        return None;
    }
    let with_progress = db.incomplete_downloads_with_progress().unwrap_or_else(|e| {
        warn!("Could not read the unfinished downloads: {e}");
        Default::default()
    });
    folder_emptied(&folder, with_progress.values().map(String::as_str)).then(|| {
        format!(
            "the download folder {} is empty, but unfinished downloads were in it. If it is on a drive of its own, \
             that drive is not mounted. Nothing was changed; emberd can start once it is there. If you emptied the \
             folder yourself, make a folder named Temp in it and start emberd again, which gives those downloads up",
            folder.display()
        )
    })
}

/// Whether `folder` has neither of the folders Ember makes in it though a
/// download with progress was last seen there, by the folders `recorded`.
fn folder_emptied<'a>(folder: &Path, mut recorded: impl Iterator<Item = &'a str>) -> bool {
    let gone = |name: &str| {
        std::fs::symlink_metadata(folder.join(name)).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    };
    let key = folder_key(folder);
    gone("Temp") && gone("Downloads") && recorded.any(|seen| crate::storage::part_folders::same_folder(seen, &key))
}

/// The channel libraries `rows`, less every folder outside what the config
/// opens to the web interface, which are set aside in the database too: the
/// commands read it again. A folder is checked when the page adds it, but one
/// can also come with a restored backup's database, or be left from before the
/// config closed it, and nothing else stands between it and the channel. One
/// the config opens again is back at the next start.
pub(crate) fn confine_room_libraries(
    db: &crate::storage::database::Database,
    rows: Vec<(String, crate::sharing::room_library::RoomLibrary)>,
) -> Vec<(String, crate::sharing::room_library::RoomLibrary)> {
    rows.into_iter()
        .map(|(room, mut library)| {
            library.folders.retain(|folder| {
                if room_folder_opened(folder) {
                    return true;
                }
                warn!("{folder} is out of a channel library while emberd's config does not open it (browse_under)");
                if let Err(e) = db.set_room_library_folder_aside(&room, folder) {
                    error!("Could not take {folder} out of the channel library for good: {e}");
                }
                false
            });
            (room, library)
        })
        .collect()
}

/// Whether the config names `folder` itself among those shared with everyone,
/// which goes over its having been in a channel library.
pub(crate) fn names_share(folder: &str) -> bool {
    OPERATOR.get().is_some_and(|folders| {
        folders.shared.iter().any(|named| crate::storage::part_folders::same_folder(folder, &folder_key(named)))
    })
}

/// Whether the config opens `folder` for a channel library.
pub(crate) fn room_folder_opened(folder: &str) -> bool {
    let path = Path::new(folder);
    !crate::commands::share_browser::outside_browse_roots(path)
        && !crate::sharing::room_library::is_system_folder(&path.canonicalize().unwrap_or_else(|_| path.to_path_buf()))
}

/// Put the operator's folders in the settings before the approved roots are
/// read, and return them to be approved: naming a folder in the config is the
/// operator's say-so, as picking it in a dialog is the desktop user's.
pub(crate) fn apply_operator_folders(
    config: &mut crate::storage::config::AppConfig,
    data_dir: &Path,
    db: &crate::storage::database::Database,
) -> OperatorRoots {
    let Some(folders) = OPERATOR.get() else {
        return OperatorRoots::default();
    };
    let mut settings = config.settings.clone();
    // A data folder brought over from the desktop app can name folders of its
    // own for finished and unfinished files, which nothing here can change.
    let own_folders_dropped = !settings.completed_folder.is_empty() || !settings.temp_folder.is_empty();
    let unfinished_in = std::mem::take(&mut settings.temp_folder);
    if !unfinished_in.is_empty() && !settings.previous_download_folders.contains(&unfinished_in) {
        settings.previous_download_folders.insert(0, unfinished_in);
    }
    settings.completed_folder.clear();
    settings.previous_completed_folders.clear();
    let mut approve = Vec::new();
    {
        // With none named, the default, and not the one an earlier config or
        // the desktop app left in the settings: the page says so, and a folder
        // that is neither could not be approved again.
        let download = &crate::commands::share_browser::server_download_folder();
        // A mounted folder that is there but belongs to someone else passes
        // `create_dir_all`, and every download then failed with nothing to
        // say which folder or why.
        let missing = crate::storage::part_folders::volume_missing(db, Path::new(&folder_key(download)));
        let probed =
            if missing { Ok(()) } else { crate::commands::settings::probe_download_folder_writable(download) };
        if let Err(e) = probed {
            error!(
                "emberd cannot write to its download folder {}: {e}. {}",
                download.display(),
                ownership_hint()
            );
        }
        let key = folder_key(download);
        // A download folder changed in the config is a move like one made in
        // Settings: downloads still in the old folder keep it listed, and
        // approved, until they finish.
        if !settings.download_folder.is_empty()
            && crate::commands::settings::normalized_path_components(Path::new(&settings.download_folder))
                != crate::commands::settings::normalized_path_components(Path::new(&key))
        {
            // Not the default of a first start, which was never used.
            if Path::new(&settings.download_folder).is_dir() {
                warn!(
                    "The download folder is {key} from now on, no longer {}. To keep the old one, name it in emberd's \
                     config (folders.download, EMBERD_DOWNLOAD_DIR)",
                    settings.download_folder
                );
            }
            settings.previous_download_folders = crate::storage::part_folders::previous_after_settings_change(
                &settings.download_folders(),
                &key,
                &[],
            );
        }
        // The share Ember seeds, the Downloads folder finished downloads land
        // in, follows the download folder here. Seeded from the home folder's
        // default before the config was read, it otherwise stayed on a folder
        // emberd never downloads to, and finished downloads were not shared.
        // One the user took off the list is not put back.
        let completed = Path::new(&key).join("Downloads");
        // What finished in a folder the profile was really using, shared until
        // now, stays shared where the config opens it, and is set aside below
        // where it does not: moved along, its files went without a word.
        let left_behind = {
            use crate::commands::settings::normalized_path_components as parts_of;
            let old = Path::new(&settings.download_folder).join("Downloads");
            settings
                .shared_folders
                .iter()
                .find(|folder| {
                    !settings.download_folder.is_empty()
                        && parts_of(Path::new(folder.as_str())) == parts_of(&old)
                        && parts_of(&old) != parts_of(&completed)
                        && std::fs::read_dir(&old).is_ok_and(|mut files| files.next().is_some())
                })
                .cloned()
        };
        let seeded_from = [crate::types::default_download_folder(), settings.download_folder.clone()];
        if follow_seeded_share(&mut settings.shared_folders, &seeded_from, &completed) {
            if missing {
                // Not below the empty mount point.
            } else if let Err(e) = std::fs::create_dir_all(&completed) {
                warn!("Could not create {}: {e}", completed.display());
            }
            // Spelled as the settings spell every folder, now that it exists.
            let completed_key = folder_key(&completed);
            follow_seeded_share(&mut settings.shared_folders, std::slice::from_ref(&key), Path::new(&completed_key));
            if !missing {
                approve.push(completed_key);
            }
        }
        settings.shared_folders.extend(left_behind);
        settings.download_folder = key.clone();
        // Not the empty mount point of a drive that is away: the approval on
        // record is of the folder on the drive, and keeps every download from
        // starting over here until that is back.
        if !missing {
            approve.push(key);
        }
        // The startup's own look at where the folders are mounted came before
        // this one was in the settings, and the next start may be without it.
        if settings.download_folder != config.settings.download_folder {
            let folders: Vec<PathBuf> =
                settings.download_folders().file_roots().into_iter().map(PathBuf::from).collect();
            crate::storage::part_folders::remember_volumes(db, &folders);
        }
        // The folder for Ember's releases is in the download folder, which may
        // have moved, and a restored one outside it was dropped. Only a save
        // of the settings made it again, and until then none were shared.
        let releases_here = crate::release_share::folder_in(&settings.download_folder).is_some_and(|folder| {
            crate::storage::part_folders::same_folder(&settings.ember_releases_folder, &folder_key(&folder))
        });
        if !missing && !releases_here && crate::release_share::wanted(&settings) {
            let was = settings.ember_releases_folder.clone();
            let made = crate::host::async_runtime::handle()
                .block_on(crate::commands::settings::sync_release_share_folder(&mut settings));
            match made {
                Ok(_) => approve.push(settings.ember_releases_folder.clone()),
                Err(e) => {
                    warn!("Could not make the folder for Ember's releases: {e}");
                    settings.ember_releases_folder = was;
                }
            }
        }
    }
    // Every folder the config names stays shared, there or not: a mount that
    // comes up after emberd must not be taken off the list. Only those there
    // now can be approved.
    let named: Vec<String> = folders.shared.iter().map(|folder| folder_key(folder)).collect();
    for folder in &folders.shared {
        if folder.is_dir() {
            approve.push(folder_key(folder));
        } else {
            warn!(
                "The shared folder {} is not there; once it is, restart emberd or re-approve it in the Library",
                folder.display()
            );
        }
    }
    let remembered_path = data_dir.join(OPERATOR_FOLDERS_FILE);
    let remembered: Vec<String> = std::fs::read(&remembered_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    // Taken out of the config since the last start: not shared any more.
    settings.shared_folders.retain(|folder| named.contains(folder) || !remembered.contains(folder));
    // Nor through a folder around it that is shared in part, whose list named
    // it (below).
    for gone in remembered.iter().filter(|folder| !named.contains(folder)) {
        let entry = crate::search::index::normalize_path_key(gone);
        for listed in settings.pending_folder_allowlists.values_mut() {
            listed.retain(|path| *path != entry);
        }
    }
    // Nor is one shared from the page in a folder `browse_under` no longer
    // opens. One in an earlier download folder stays with what is left there.
    // Those it does not open are set aside, for when it does, and named in the
    // Library: dropped, they were gone for the desktop app on this data too.
    let earlier = settings.previous_download_folders.clone();
    let opened = |folder: &str| {
        named.iter().any(|root| crate::security::path_within_dir(folder, root))
            || crate::commands::share_browser::operator_allows(Path::new(folder))
            || earlier.iter().any(|root| crate::security::path_within_dir(folder, root))
    };
    crate::commands::settings::take_shares_back(&mut settings, opened);
    let closed: Vec<String> = settings.shared_folders.iter().filter(|folder| !opened(folder)).cloned().collect();
    settings.shared_folders.retain(|folder| !closed.contains(folder));
    for folder in closed {
        warn!("{folder} is not shared: emberd's config does not open it (shared or browse_under in [folders])");
        crate::commands::settings::set_share_aside(&mut settings, folder);
    }
    // Shared in full, whatever an unshare from the page, or a desktop that
    // shared it in part, left on record. A folder in it that was taken out on
    // its own stays out.
    settings
        .pending_folder_allowlists
        .retain(|folder, _| !named.iter().any(|root| crate::storage::part_folders::same_folder(folder, root)));
    for folder in &named {
        if !settings.shared_folders.contains(folder) {
            settings.shared_folders.push(folder.clone());
        }
    }
    // A folder inside another, named in the config or shared from the
    // Library beside one it names, would make every settings save refuse.
    settings.shared_folders =
        crate::commands::settings::dedupe_overlapping_shared_folders(std::mem::take(&mut settings.shared_folders)).0;
    // One that is now shared through a folder around it, itself shared only in
    // part, is on that one's list.
    for folder in &named {
        crate::commands::settings::offer_in_listed_folder(&mut settings, Path::new(folder));
    }
    // Folders the web interface shared under a `browse_under` folder, and
    // earlier download folders inside what the config allows: the config
    // opened that tree, and someone approved them in it. Otherwise a
    // recreated container revoked them on every start.
    let approved_before: Vec<String> = settings
        .shared_folders
        .iter()
        .chain(&settings.previous_download_folders)
        .filter(|folder| !approve.contains(folder))
        .filter(|folder| {
            let path = Path::new(folder.as_str());
            path.is_dir() && crate::commands::share_browser::operator_allows(path)
        })
        .cloned()
        .collect();
    if let Ok(text) = serde_json::to_vec(&named) {
        if let Err(e) = crate::security::atomic_write(&remembered_path, &text, true) {
            warn!("Could not write {}: {e}", remembered_path.display());
        }
    }
    if settings.download_folder != config.settings.download_folder
        || settings.shared_folders != config.settings.shared_folders
        || settings.unopened_shares != config.settings.unopened_shares
        || own_folders_dropped
        || settings.ember_releases_folder != config.settings.ember_releases_folder
        || settings.pending_folder_allowlists != config.settings.pending_folder_allowlists
    {
        match config.prepare_save_settings(&settings) {
            Ok((text, tmp, path)) => {
                if let Err(e) = crate::storage::config::AppConfig::write_to_disk(&text, &tmp, &path) {
                    warn!("Could not save the folders from the config: {e}");
                }
            }
            Err(e) => warn!("Could not save the folders from the config: {e}"),
        }
        config.settings = settings;
    }
    OperatorRoots { named: approve, approved_before }
}

/// Docker and Podman mark their containers with these files.
fn in_container() -> bool {
    cfg!(target_os = "linux") && (Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists())
}

/// What to do about a folder emberd cannot write: give it to the user emberd
/// runs as. In Docker that is uid 1000 unless `--user` says otherwise, and a
/// folder Docker created for a bind mount belongs to root.
fn ownership_hint() -> String {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` and `getegid` take no arguments, cannot fail and
        // touch no memory.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        format!(
            "emberd runs as user {uid}, group {gid}: give them the folder (for a Docker volume, on the host: \
             sudo chown -R {uid}:{gid} <the folder you mounted>), or run emberd as the folder's owner \
             (docker run --user), who then has to own the data folder as well."
        )
    }
    #[cfg(not(unix))]
    {
        "Give the account emberd runs as permission to write there.".to_string()
    }
}

/// Point the share Ember seeds, the `Downloads` folder of a download folder in
/// `seeded_from`, at `completed`, and say whether `completed` is shared now.
/// Only that entry moves: a folder the user shared stays as it is, and one
/// they took off the list is not put back.
fn follow_seeded_share(shared: &mut [String], seeded_from: &[String], completed: &Path) -> bool {
    use crate::commands::settings::normalized_path_components as parts_of;
    let target = parts_of(completed);
    let seeded: Vec<Vec<String>> = seeded_from
        .iter()
        .filter(|folder| !folder.is_empty())
        .map(|folder| parts_of(&Path::new(folder).join("Downloads")))
        .collect();
    let mut shares = false;
    for folder in shared.iter_mut() {
        let parts = parts_of(Path::new(folder.as_str()));
        if parts == target || seeded.contains(&parts) {
            *folder = completed.to_string_lossy().into_owned();
            shares = true;
        }
    }
    shares
}

fn passwd(config_path: Option<&Path>, stdin: bool) -> i32 {
    let config = match prepare(config_path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("emberd: {e}");
            return 2;
        }
    };
    let data_dir = crate::storage::paths::resolve_data_dir();
    if let Some(other) = &config.other_data {
        eprintln!(
            "emberd: the password was not changed. There is data of Ember's in both {} and {}; say which one emberd uses: \
             sudo -u emberd env EMBER_DATA_DIR=<folder> emberd passwd",
            data_dir.display(),
            other.display()
        );
        return 1;
    }
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        eprintln!("emberd: could not create {}: {e}", data_dir.display());
        return 1;
    }
    // Files root writes there are ones the service, as their owner, cannot
    // read, and emberd would not start again.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid` takes no arguments, cannot fail and touches no
        // memory.
        let me = unsafe { libc::geteuid() };
        if let Ok(owner) = std::fs::metadata(&data_dir).map(|m| m.uid()) {
            if me == 0 && owner != 0 {
                eprintln!(
                    "{} belongs to user {owner}, not root. Run this as that user so emberd can still read \
                     what it writes: sudo -u '#{owner}' env EMBER_DATA_DIR='{}' emberd passwd",
                    data_dir.display(),
                    data_dir.display()
                );
                return 1;
            }
        }
    }
    // The running emberd keeps the password in memory and would write over
    // a change made beside it.
    let _lock = match take_instance_lock(&data_dir) {
        Ok(lock) => lock,
        // Held by a running emberd, or not to be opened at all, as in a folder
        // that belongs to another user: it says which.
        Err(e) => {
            eprintln!("emberd: the password was not changed. {e}");
            return 1;
        }
    };
    let password = if stdin {
        read_line_hidden(None)
    } else {
        let first = read_line_hidden(Some("New password: "));
        let second = read_line_hidden(Some("Type the password again: "));
        match (first, second) {
            (Ok(a), Ok(b)) if a == b => Ok(a),
            (Ok(_), Ok(_)) => {
                eprintln!("The two did not match; nothing was changed.");
                return 1;
            }
            (Err(e), _) | (_, Err(e)) => Err(e),
        }
    };
    let password = match password {
        Ok(password) => password,
        Err(e) => {
            eprintln!("emberd: could not read the password: {e}");
            return 1;
        }
    };
    let auth = match auth::Auth::load(&data_dir) {
        Ok((auth, _)) => auth,
        Err(e) => {
            eprintln!("emberd: {e}");
            return 1;
        }
    };
    match auth.set_password(&password) {
        Ok(()) => {
            println!("The password is set. Every browser has to log in again.");
            0
        }
        Err(e) => {
            eprintln!("emberd: {e}");
            1
        }
    }
}

/// A line from standard input, not echoed when it is a terminal.
fn read_line_hidden(prompt: Option<&str>) -> std::io::Result<String> {
    use std::io::{BufRead, Write};
    if let Some(prompt) = prompt {
        eprint!("{prompt}");
        std::io::stderr().flush()?;
    }
    #[cfg(unix)]
    let restore = {
        let fd = libc::STDIN_FILENO;
        // SAFETY: `termios` is plain data that `tcgetattr` fills in.
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `term` is a valid termios for `tcgetattr` to write.
        if unsafe { libc::tcgetattr(fd, &mut term) } == 0 {
            let mut hidden = term;
            hidden.c_lflag &= !libc::ECHO;
            // SAFETY: `hidden` is the terminal's own settings with echo off.
            unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) };
            Some(term)
        } else {
            None
        }
    };
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line);
    #[cfg(unix)]
    if let Some(term) = restore {
        // SAFETY: putting back the settings `tcgetattr` read.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &term) };
        if prompt.is_some() {
            eprintln!();
        }
    }
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_command_line_reads_as_documented() {
        assert!(matches!(parse(&args(&[])), Ok(Command::Run { config: None })));
        assert!(matches!(parse(&args(&["--config", "/e.toml"])), Ok(Command::Run { config: Some(_) })));
        assert!(matches!(parse(&args(&["--config=/e.toml"])), Ok(Command::Run { config: Some(_) })));
        assert!(matches!(parse(&args(&["passwd", "--stdin"])), Ok(Command::Passwd { stdin: true, .. })));
        assert!(matches!(parse(&args(&["--version"])), Ok(Command::Version)));
        assert!(matches!(parse(&args(&["-h"])), Ok(Command::Help)));
        assert!(
            matches!(parse(&args(&["ctl", "--help"])), Ok(Command::Ctl(rest)) if rest == ["--help"]),
            "everything after ctl is its own, --help included"
        );
        assert!(parse(&args(&["--config"])).is_err());
        assert!(parse(&args(&["--stdin"])).is_err());
        assert!(parse(&args(&["frobnicate"])).is_err());
    }

    #[test]
    fn an_interface_that_is_back_restarts_emberd_only_once_settled() {
        let long = INTERFACE_RESTART_AFTER;
        assert!(restart_for_interface(INTERFACE_BACK_LOOKS, long));
        assert!(!restart_for_interface(INTERFACE_BACK_LOOKS - 1, long), "just back");
        assert!(!restart_for_interface(INTERFACE_BACK_LOOKS * 9, long / 2), "restarted a moment ago");
    }

    /// Only backups go, only old ones while emberd runs, and an upload still
    /// arriving is not old.
    #[test]
    fn backups_nobody_fetched_or_restored_are_removed() {
        let dir = std::env::temp_dir().join(format!("emberd-backups-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let uploaded = crate::commands::backup::UPLOADED_BACKUP;
        let stem = Path::new(uploaded).with_extension("partial-00ff").to_string_lossy().into_owned();
        let make = |name: &str, age: std::time::Duration| {
            let file = std::fs::File::create(dir.join(name)).unwrap();
            file.set_modified(std::time::SystemTime::now() - age).unwrap();
        };
        make(uploaded, KEEP_BACKUP * 2);
        make(&stem, std::time::Duration::from_secs(5));
        make("ember.db", KEEP_BACKUP * 2);
        let there = |name: &str| dir.join(name).exists();
        tidy_backups(&dir, KEEP_BACKUP);
        assert!(!there(uploaded) && there(&stem) && there("ember.db"));
        make(crate::commands::backup::DOWNLOAD_BACKUP, std::time::Duration::ZERO);
        tidy_backups(&dir, std::time::Duration::ZERO);
        assert!(!there(&stem) && !there(crate::commands::backup::DOWNLOAD_BACKUP) && there("ember.db"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An empty mount point with downloads on record is a drive that is not
    /// there; a new folder, or one that holds anything of Ember's, is not.
    #[test]
    fn a_download_folder_whose_drive_is_missing_is_noticed() {
        let base = std::env::temp_dir().join(format!("emberd-gone-{:016x}", rand::random::<u64>()));
        let folder = base.join("downloads");
        std::fs::create_dir_all(&folder).unwrap();
        let here = folder_key(&folder);
        let elsewhere = folder_key(&base.join("other"));
        assert!(folder_emptied(&folder, [elsewhere.as_str(), here.as_str()].into_iter()));
        assert!(!folder_emptied(&folder, std::iter::empty()), "nothing was in it");
        assert!(!folder_emptied(&folder, [elsewhere.as_str(), ""].into_iter()), "nor there");
        for name in ["Temp", "Downloads"] {
            std::fs::create_dir(folder.join(name)).unwrap();
            assert!(!folder_emptied(&folder, [here.as_str()].into_iter()), "{name} is there");
            std::fs::remove_dir(folder.join(name)).unwrap();
        }
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(folder_emptied(&folder, [here.as_str()].into_iter()), "not even the mount point");
        let _ = std::fs::remove_dir_all(base);
    }

    /// A link to a drive that is not mounted leads where it does once it is, or
    /// everything shared through it was taken for outside and dropped.
    #[cfg(unix)]
    #[test]
    fn a_link_to_a_missing_drive_keeps_its_place() {
        let base = std::env::temp_dir().join(format!("emberd-links-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(base.join("disk/media/films")).unwrap();
        std::os::unix::fs::symlink(base.join("disk/media"), base.join("media")).unwrap();
        std::os::unix::fs::symlink("disk/media", base.join("beside")).unwrap();
        std::os::unix::fs::symlink(base.join("round"), base.join("round")).unwrap();
        let there = folder_key(&base.join("media/films"));
        std::fs::remove_dir_all(base.join("disk")).unwrap();
        assert_eq!(folder_key(&base.join("media/films")), there);
        assert_eq!(folder_key(&base.join("beside/films")), there, "a relative link");
        assert!(folder_key(&base.join("round/films")).ends_with("films"), "links in a circle end");
        let _ = std::fs::remove_dir_all(base);
    }

    /// The Downloads folder Ember shares by default was seeded from the home
    /// folder before `EMBERD_DOWNLOAD_DIR` was read, so in a container it named
    /// a folder nothing downloads to and finished downloads were not shared.
    #[test]
    fn the_seeded_downloads_share_follows_the_download_folder() {
        let home = "/home/emberd/Downloads/Ember".to_string();
        let completed = Path::new("/downloads/Downloads");

        let mut shared = vec!["/home/emberd/Downloads/Ember/Downloads".to_string(), "/shared/music".to_string()];
        assert!(follow_seeded_share(&mut shared, std::slice::from_ref(&home), completed));
        assert_eq!(shared, ["/downloads/Downloads", "/shared/music"], "only the seeded share moves");

        // Already there: nothing to move, and still shared.
        assert!(follow_seeded_share(&mut shared, std::slice::from_ref(&home), completed));
        assert_eq!(shared, ["/downloads/Downloads", "/shared/music"]);

        // Taken off the list by the user: not put back.
        let mut shared = vec!["/shared/music".to_string()];
        assert!(!follow_seeded_share(&mut shared, &[home], completed));
        assert_eq!(shared, ["/shared/music"]);

        // A config that moves the download folder takes its share along.
        let mut shared = vec!["/srv/old/Downloads".to_string()];
        assert!(follow_seeded_share(&mut shared, &["/srv/old".to_string()], completed));
        assert_eq!(shared, ["/downloads/Downloads"]);
    }
}
