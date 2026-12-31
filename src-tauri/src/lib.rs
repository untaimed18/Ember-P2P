// Clippy baseline. These four families are deliberately accepted crate-wide so
// the remaining warnings are ones worth acting on — the point is that a newly
// introduced warning is visible rather than lost in a few hundred known ones.
// Each is silenced for a specific reason, not for convenience:
//
// * `collapsible_if` is not fixable here at all. Collapsing `if a { if let
//   Some(x) = b {} }` requires let-chains, which are edition 2024; this crate
//   is edition 2021, and clippy's own autofix emits code that does not parse.
// * `manual_div_ceil` fires on ceil-division over integer literals whose type
//   is only fixed by later inference, where `.div_ceil()` does not resolve
//   (E0689). The arithmetic is also load-bearing for ed2k part counts, so
//   rewriting it by hand for style is a poor risk trade.
// * `too_many_arguments` and `type_complexity` flag the eD2K/KAD wire-protocol
//   surface, where the parameter lists and tuple shapes mirror packet layouts.
//   Bundling them into structs would obscure the correspondence to the spec.
//
// Anything not listed here is expected to stay at zero; fix new warnings rather
// than extending this list.
#![allow(clippy::collapsible_if)]
#![allow(clippy::manual_div_ceil)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::type_complexity)]
// `clippy.toml` sends every socket through `net_bind`. Tests open loopback
// sockets of their own; the build without them still checks the rest.
#![cfg_attr(test, allow(clippy::disallowed_methods))]
// The desktop build has every command, so it is the one that finds dead code
// in what both share. `emberd` leaves the desktop's commands out, and their
// helpers would all read as unused; its own modules check themselves.
#![cfg_attr(not(feature = "desktop"), allow(dead_code, unused_imports))]

mod app_state;
mod command_table;
mod host;
#[cfg(all(feature = "desktop", any(all(unix, not(target_os = "macos")), test)))]
mod appimage_fonts;
#[cfg(feature = "desktop")]
mod auto_update;
mod background;
mod bandwidth;
mod commands;
mod emule_import;
mod finish_action;
#[cfg(test)]
mod fuzz;
mod geoip;
mod idle;
mod ipfilter_update;
mod network;
mod power;
mod release_fetch;
mod release_share;
mod search;
pub mod security;
#[cfg(feature = "server")]
mod server;
#[cfg(feature = "desktop")]
mod session_end;
mod sharing;
mod storage;
#[cfg(feature = "desktop")]
mod login_launch;
mod net_bind;
#[cfg(feature = "desktop")]
mod tray;
mod types;
mod vpn;
mod webservices;
#[cfg(feature = "desktop")]
mod window_state;

use futures::FutureExt;
use crate::host::Emitter;

use std::sync::Arc;
#[cfg(feature = "desktop")]
use tauri::menu::{CheckMenuItem, IsMenuItem, Menu, MenuItem, PredefinedMenuItem};
#[cfg(feature = "desktop")]
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use crate::host::Manager;
use tokio::sync::{mpsc, RwLock};
use tracing::info;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

use app_state::AppState;
use bandwidth::limiter::BandwidthLimiter;
use search::index::LocalIndex;
use sharing::indexer::FileIndexer;
use sharing::manager::TransferManager;
use storage::config::AppConfig;
use storage::database::Database;

#[cfg(target_os = "windows")]
fn repair_legacy_data_acls(data_dir: &std::path::Path) {
    const REPAIR_MARKER: &str = ".acl-repair-v2";
    let marker = data_dir.join(REPAIR_MARKER);
    if marker.exists() {
        return;
    }

    let mut complete = true;
    if let Err(error) = security::restrict_file_permissions_checked(data_dir) {
        eprintln!(
            "Failed to repair Ember data directory ACL at {}: {error}",
            data_dir.display()
        );
        complete = false;
    }

    match std::fs::read_dir(data_dir) {
        Ok(entries) => {
            let mut count = 0usize;
            for entry in entries.flatten() {
                if entry.file_name() == REPAIR_MARKER {
                    continue;
                }
                count += 1;
                if count > 4096 {
                    eprintln!("Ember data ACL repair stopped at its safety limit");
                    complete = false;
                    break;
                }
                if let Err(error) = security::restrict_file_permissions_checked(&entry.path()) {
                    eprintln!(
                        "Failed to repair ACL for {}: {error}",
                        entry.path().display()
                    );
                    complete = false;
                }
            }
        }
        Err(error) => {
            eprintln!(
                "Failed to enumerate Ember data for ACL repair at {}: {error}",
                data_dir.display()
            );
            complete = false;
        }
    }

    if complete {
        if let Err(error) = security::atomic_write(&marker, b"2\n", true) {
            eprintln!("Failed to persist Ember ACL repair marker: {error}");
        }
    }
}

/// Raise the soft open-file limit toward the hard one.
///
/// Every peer connection, `.part` file and database handle is a descriptor,
/// `max_connections` allows up to 2000, and the soft limit a Linux desktop
/// session starts with is commonly 1024. Running out shows up as `EMFILE` on
/// accepts and on opening a download, long before the connection cap. Capped
/// rather than taken to the hard limit, which can be in the millions, because
/// every child process (`xdg-open`, the media player) inherits it.
#[cfg(target_os = "linux")]
fn raise_open_file_limit() {
    const WANTED: libc::rlim_t = 65_536;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` only writes the struct it is handed.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        tracing::warn!(
            "Could not read the open-file limit: {}",
            std::io::Error::last_os_error()
        );
        return;
    }
    let target = WANTED.min(limit.rlim_max);
    if limit.rlim_cur >= target {
        return;
    }
    let raised = libc::rlimit {
        rlim_cur: target,
        rlim_max: limit.rlim_max,
    };
    // SAFETY: `setrlimit` only reads the struct it is handed.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
        tracing::info!(
            "Raised the open-file limit from {} to {target}",
            limit.rlim_cur
        );
    } else {
        tracing::warn!(
            "Could not raise the open-file limit from {}: {}",
            limit.rlim_cur,
            std::io::Error::last_os_error()
        );
    }
}

/// The tray icon's menu, in the language the frontend last sent (`tray`).
/// `cancel` is the silent-update countdown's "Cancel update" entry, shown above
/// the others while the countdown runs. The "When downloads finish" countdown
/// gets its own entry there too while it runs.
#[cfg(feature = "desktop")]
pub(crate) fn build_tray_menu<R: tauri::Runtime, M: Manager<R>>(
    manager: &M,
    cancel: Option<&MenuItem<R>>,
) -> tauri::Result<Menu<R>> {
    let labels = tray::labels();
    let show_item = MenuItem::with_id(manager, "tray_show", &labels.show, true, None::<&str>)?;
    let pause_item =
        MenuItem::with_id(manager, "tray_pause_all", &labels.pause_all, true, None::<&str>)?;
    let resume_item =
        MenuItem::with_id(manager, "tray_resume_all", &labels.resume_all, true, None::<&str>)?;
    let alt_speed_item = CheckMenuItem::with_id(
        manager,
        "tray_alt_speed",
        &labels.alt_speed,
        true,
        tray::alt_speed_checked(),
        None::<&str>,
    )?;
    let quit_item = MenuItem::with_id(manager, "tray_quit", &labels.quit, true, None::<&str>)?;
    let actions_separator = PredefinedMenuItem::separator(manager)?;
    let quit_separator = PredefinedMenuItem::separator(manager)?;
    let ordinary: [&dyn IsMenuItem<R>; 7] = [
        &show_item,
        &actions_separator,
        &pause_item,
        &resume_item,
        &alt_speed_item,
        &quit_separator,
        &quit_item,
    ];
    let finish_cancel = match finish_action::countdown_remaining_secs() {
        Some((action, _)) => {
            let label = match action {
                finish_action::FinishAction::Sleep => &labels.cancel_sleep,
                _ => &labels.cancel_exit,
            };
            Some(MenuItem::with_id(
                manager,
                finish_action::TRAY_CANCEL_ID,
                label,
                true,
                None::<&str>,
            )?)
        }
        None => None,
    };
    let separator = PredefinedMenuItem::separator(manager)?;
    let mut items: Vec<&dyn IsMenuItem<R>> = Vec::new();
    if let Some(cancel) = cancel {
        items.push(cancel);
    }
    if let Some(item) = finish_cancel.as_ref() {
        items.push(item);
    }
    if !items.is_empty() {
        items.push(&separator);
    }
    items.extend(ordinary);
    Menu::with_items(manager, &items)
}

async fn reconcile_shared_files(network_tx: &mpsc::Sender<network::NetworkCommand>) -> Result<(), String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    if tokio::time::timeout(
        std::time::Duration::from_secs(2),
        network_tx.send(network::NetworkCommand::SharedFilesChangedAck { tx }),
    )
    .await
    .is_err()
    {
        return Err("the network task is not taking commands".to_string());
    }
    match tokio::time::timeout(std::time::Duration::from_secs(15), rx).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(_)) => Err("the network task dropped the request".to_string()),
        Err(_) => Err("the network task did not answer".to_string()),
    }
}

/// Ceiling on the whole graceful teardown. Must exceed the network task's
/// bounded teardown budget so we don't return (and let the process exit) while
/// .part.met saves are still in flight: the teardown caps its variable phases
/// at ~5s (await aborted downloads) + ~8s (concurrent tracker saves) plus a few
/// seconds of fixed saves (nodes.dat/known.met/stats). The common case
/// completes in well under a second, so this ceiling only bites if the network
/// is genuinely stuck.
pub(crate) const SHUTDOWN_WAIT: std::time::Duration = std::time::Duration::from_secs(45);

/// The one authoritative teardown sequence: stop background work, ask the
/// network task to flush the state it owns (.part.met gap maps, nodes.dat, the
/// known.met checkpoint, sources.met, server.met, reputation, transfer stats)
/// and deregister from ed2k servers / the rendezvous, then flush what it
/// doesn't own.
///
/// `RunEvent::Exit` is not the only way this process dies. Installing an update
/// ends in `std::process::exit(0)` inside `tauri-plugin-updater`, whose
/// `on_before_exit` hook only clears tray icons/resources and hides windows —
/// `RunEvent::Exit` never fires. Both paths call this so an update install can
/// never silently skip the flush and cost the user a full AICH rehash plus the
/// gap maps of every in-progress download.
///
/// Safe to run more than once: once the network task has exited, the shutdown
/// send fails closed instead of waiting, and every remaining step is an
/// idempotent re-save.
pub(crate) async fn run_graceful_shutdown(
    app: &crate::host::AppHandle,
    shutdown_wait: std::time::Duration,
) {
    network::ed2k::preview::cleanup_previews();
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    state
        .bw_shutdown
        .store(true, std::sync::atomic::Ordering::Release);
    // The day's upload count, so the quota resumes where it stood rather than
    // up to a minute behind.
    background::save_upload_quota(app, &state, true).await;

    // Signal every in-flight hash worker to stop ASAP. The startup indexer
    // (and `reload_shared_files`) check these flags between files and mid-file
    // via `FileIndexer::hash_file_cancellable`, so flipping them cuts the
    // worst-case shutdown wait from the full 5-second `scanning_count` grace
    // window down to ~100ms (one MD4 chunk). Without this the window
    // disappears immediately after the user clicks Exit but the process keeps
    // running until the deadline elapses, which surfaces visually as "stuck on
    // the Chromium UnregisterClass error".
    {
        let flags = state.hash_cancel_flags.read().await;
        for flag in flags.values() {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    // The hash top-up deliberately outlives the scan that queued it, so it
    // is not in `hash_cancel_flags` and the loop above does not reach it. It
    // reads whole files and it takes `local_index.write()`, which makes it
    // exactly the kind of task the join below exists to fence — being absent
    // from both sets meant it kept reading the user's drives through exit and
    // could still be mid-update during the authoritative flush.
    crate::commands::sharing::cancel_hash_top_up().await;

    // Cancelling a hasher only asks it to stop; the task still has to unwind,
    // and dropping its `JoinHandle` detaches it rather than aborting it. Join
    // the registered scans here so none of them can still hold
    // `local_index.write()` (or be part-way through a `known_files` update)
    // while the network task performs the authoritative shutdown flush below —
    // that race is what leaves a half-written `known.met`. Bounded, and
    // `await_background_scans` warns and aborts whatever is left when the
    // window elapses, so a wedged scan cannot hold the process open: with the
    // cancel flags already set a cooperative scan stops within ~100ms.
    const SCAN_JOIN_GRACE: std::time::Duration = std::time::Duration::from_secs(3);
    state.await_background_scans(SCAN_JOIN_GRACE).await;

    // `await_background_scans` joins the tasks we track by handle;
    // `scanning_count` additionally covers the `spawn_blocking` hash workers
    // those tasks fan out to, which can outlive the parent that spawned them.
    // Both have to be quiet *before* the network task runs the authoritative
    // flush below, not after it — this wait used to sit past that flush, where
    // it could no longer protect anything, and aborted stragglers without
    // joining them. `register_background_scan` refuses new work once
    // `bw_shutdown` is set, so neither set can be repopulated after this point.
    const SCAN_QUIESCE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
    let scan_quiesce_deadline = std::time::Instant::now() + SCAN_QUIESCE_GRACE;
    let scanning = state.scanning_count.clone();
    while scanning.load(std::sync::atomic::Ordering::Relaxed) > 0
        && std::time::Instant::now() < scan_quiesce_deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    if scanning.load(std::sync::atomic::Ordering::Relaxed) > 0 {
        tracing::warn!(
            "Shutdown: {} hash worker(s) still running after {}s; flushing anyway",
            scanning.load(std::sync::atomic::Ordering::Relaxed),
            SCAN_QUIESCE_GRACE.as_secs()
        );
    }

    // What the scans hashed since their last checkpoint, into known.met before
    // the final save writes it: that save keeps only records the network task
    // already holds, and a file hashed in the last half-minute was not one yet
    // (issue #183). Bounded, as the network task may not be taking commands.
    const RECONCILE_GRACE: std::time::Duration = std::time::Duration::from_secs(3);
    if tokio::time::timeout(RECONCILE_GRACE, reconcile_shared_files(&state.network_tx)).await.is_err() {
        tracing::warn!("Shutdown: files hashed in the last moments may be hashed again next launch");
    }

    // While the manager still holds the session's order: the network
    // shutdown below stops the running downloads. Once, as a second pass
    // runs after that and would save what it left.
    static ORDER_SAVED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !ORDER_SAVED.swap(true, std::sync::atomic::Ordering::AcqRel) {
        commands::transfers::persist_download_order(&state).await;
    }

    let tx = state.network_tx.clone();
    const SHUTDOWN_SEND_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
    let start = std::time::Instant::now();
    let shutdown_deadline = start + shutdown_wait;
    let mut command = network::NetworkCommand::Shutdown {
        deadline: tokio::time::Instant::from_std(shutdown_deadline),
    };
    let shutdown_sent = loop {
        match tx.try_send(command) {
            Ok(()) => {
                info!("Sent shutdown command to network, waiting for save...");
                break true;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(returned))
                if start.elapsed() < SHUTDOWN_SEND_WAIT =>
            {
                command = returned;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Err(e) => {
                tracing::warn!("Failed to send shutdown command within bounded window: {e}");
                break false;
            }
        }
    };

    let flag = state.shutdown_complete.clone();
    while shutdown_sent && !flag.load(std::sync::atomic::Ordering::Acquire) {
        if start.elapsed() > shutdown_wait {
            tracing::warn!(
                "Network shutdown timed out after {}s",
                shutdown_wait.as_secs()
            );
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    if flag.load(std::sync::atomic::Ordering::Acquire) {
        info!("Network shutdown complete");
    } else if shutdown_sent {
        tracing::error!(
            "Shutdown deadline reached before authoritative network writers completed; result is truncated"
        );
    } else {
        // Distinct from the deadline case: no deadline was ever awaited because
        // the command never reached the network task, so it ran no save
        // sequence at all. Reporting this as a timeout sent anyone reading the
        // log looking for a slow writer instead of a full command channel.
        tracing::error!(
            "Network shutdown was never enqueued (command channel stayed full for {}s); \
             no authoritative network writes ran this teardown",
            SHUTDOWN_SEND_WAIT.as_secs()
        );
    }

    network::ed2k::peer_sessions::save_upload_requests(&storage::paths::resolve_data_dir());

    // Flush any learned spam signals not yet persisted by the periodic flush
    // (e.g. an auto-not-spam that landed since the last tick). Through the save
    // gate like every other spam-filter write: a periodic or IPC save still in
    // flight would otherwise rename its older snapshot over this one. Bounded so
    // a stuck writer cannot hang shutdown.
    match tokio::time::timeout_at(
        tokio::time::Instant::from_std(shutdown_deadline),
        search::spam::SpamFilter::drain_saves(&state.spam_filter),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!("Failed to save spam filter on shutdown: {e}"),
        Err(_) => tracing::warn!("Spam filter save did not finish before the shutdown deadline"),
    };

    state.db.mark_clean_shutdown();
}

/// Run as the update watchdog if this process was started as one
/// (`auto_update::watchdog`). Returns whether it was, in which case the process
/// should exit rather than start Ember.
#[cfg(feature = "desktop")]
pub fn run_update_watchdog_if_requested() -> bool {
    auto_update::watchdog::run_if_requested()
}

#[cfg(feature = "desktop")]
const FATAL_STARTUP_TITLE: &str = "Ember cannot start";

/// The user has been told, by [`show_fatal_startup_dialog`] or a question
/// answered with Quit, why Ember is about to exit.
#[cfg(feature = "desktop")]
static FATAL_SHOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Say why `setup` failed where nothing on the way has: Ember closed without a
/// window, and only the log said why.
#[cfg(feature = "desktop")]
fn tell_why_setup_failed(error: Box<dyn std::error::Error>) -> Box<dyn std::error::Error> {
    if !FATAL_SHOWN.load(std::sync::atomic::Ordering::Relaxed) {
        show_fatal_startup_dialog(&format!(
            "{error}\n\nThe disk may be full, or another program may be using Ember's data folder. The log has more."
        ));
    }
    error
}

/// Tell the user why Ember is about to exit when that happens before any
/// window exists. Blocks until the dialog is dismissed. The text is English:
/// the translations live in the frontend, which never loaded.
///
/// `setup` runs inside the event loop's first callback, on its thread, so
/// nothing shown through that loop can appear until it returns: the dialog
/// plugin's `blocking_show` would wait forever. `rfd`'s synchronous dialog
/// runs a modal loop of its own on Windows and macOS.
#[cfg(all(feature = "desktop", any(windows, target_os = "macos")))]
fn show_fatal_startup_dialog(message: &str) {
    FATAL_SHOWN.store(true, std::sync::atomic::Ordering::Relaxed);
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title(FATAL_STARTUP_TITLE)
        .set_description(message)
        .set_buttons(rfd::MessageButtons::Ok)
        .show();
}

/// [`show_fatal_startup_dialog`] elsewhere, where `rfd`'s GTK dialog waits on
/// the GLib main context the event loop holds, which would leave Ember running
/// without a window and holding its instance lock. A separate dialog program
/// has a main loop of its own; without one the log is all there is.
#[cfg(all(feature = "desktop", not(any(windows, target_os = "macos"))))]
fn show_fatal_startup_dialog(message: &str) {
    FATAL_SHOWN.store(true, std::sync::atomic::Ordering::Relaxed);
    let dialogs: [(&str, Vec<&str>); 3] = [
        (
            "zenity",
            vec!["--error", "--no-markup", "--title", FATAL_STARTUP_TITLE, "--text", message],
        ),
        ("kdialog", vec!["--error", message, "--title", FATAL_STARTUP_TITLE]),
        ("xmessage", vec!["-center", message]),
    ];
    for (program, args) in dialogs {
        match std::process::Command::new(program).args(&args).status() {
            // 1 is the dialog closed without its button.
            Ok(status) if matches!(status.code(), Some(0 | 1)) => return,
            Ok(status) => tracing::debug!("{program} could not show the startup error: {status}"),
            Err(error) => tracing::debug!("{program} could not show the startup error: {error}"),
        }
    }
}

/// Ask, before any window exists, whether to go on without the identity:
/// `true` only for the button that says so. See [`show_fatal_startup_dialog`].
#[cfg(all(feature = "desktop", any(windows, target_os = "macos")))]
fn ask_to_start_with_new_identity(message: &str) -> bool {
    let start = "Start with a new identity".to_string();
    let answer = rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Warning)
        .set_title(FATAL_STARTUP_TITLE)
        .set_description(message)
        // Quit first: the first button is the one Enter presses.
        .set_buttons(rfd::MessageButtons::OkCancelCustom("Quit".to_string(), start.clone()))
        .show();
    matches!(answer, rfd::MessageDialogResult::Custom(chosen) if chosen == start)
}

#[cfg(all(feature = "desktop", not(any(windows, target_os = "macos"))))]
fn ask_to_start_with_new_identity(message: &str) -> bool {
    // Yes is an exit code of 0 with this printed. kdialog's buttons only tell
    // by codes a lost connection to the desktop gives too, so it is a list,
    // which prints the choice, with Quit the one Enter picks.
    let dialogs: [(&str, &str, Vec<&str>); 2] = [
        (
            "zenity",
            "",
            vec![
                "--question", "--no-markup", "--default-cancel", "--title", FATAL_STARTUP_TITLE,
                "--ok-label", "Start with a new identity", "--cancel-label", "Quit", "--text", message,
            ],
        ),
        (
            "kdialog",
            "start",
            vec![
                "--title", FATAL_STARTUP_TITLE, "--menu", message,
                "quit", "Quit", "start", "Start with a new identity",
            ],
        ),
    ];
    for (program, yes, args) in dialogs {
        match std::process::Command::new(program).args(&args).output() {
            Ok(answer) => match answer.status.code() {
                Some(0) => return String::from_utf8_lossy(&answer.stdout).trim() == yes,
                Some(1 | 2) => return false,
                _ => tracing::debug!("{program} could not ask about the identity: {}", answer.status),
            },
            Err(error) => tracing::debug!("{program} could not ask about the identity: {error}"),
        }
    }
    show_fatal_startup_dialog(
        "Ember can't open your identity: the keys your friends, channels, feeds and upload credits know you by. \
         If your login keyring is locked, unlock it and start Ember again. Otherwise install zenity or kdialog, \
         and Ember can ask whether to start with a new identity.",
    );
    false
}

/// When there is an identity and it cannot be opened: make a new one, if the
/// user says so. Without the question Ember closed with nothing shown, and as
/// a backup is restored from inside Ember, one could not be either.
///
/// Before the database is opened: the key of the chat history is most often
/// lost with the identity, and is replaced with it.
fn replace_unopenable_identity(data_dir: &std::path::Path) -> anyhow::Result<()> {
    use storage::identity::{NodeIdentity, UnopenableIdentity};
    if !NodeIdentity::exists(data_dir) {
        return Ok(());
    }
    let error = match NodeIdentity::load_or_create(data_dir) {
        Ok(_) => return Ok(()),
        Err(error) => error,
    };
    tracing::error!("Failed to load node identity: {error}");
    #[cfg(feature = "desktop")]
    {
        // The disk, or another program: the identity itself may be fine.
        if error.downcast_ref::<UnopenableIdentity>().is_none() {
            show_fatal_startup_dialog(&format!(
                "Ember can't read or save your identity right now. Nothing has been changed. Check that the \
                 drive is connected and not full, then start Ember again.\n\nDetails: {error}"
            ));
            return Err(error);
        }
        let first_try = if cfg!(target_os = "linux") {
            "If your login keyring is locked, quit, unlock it and start Ember again."
        } else {
            "If neither is true, quit and try again first."
        };
        let message = format!(
            "Ember can't open your identity: the keys your friends, channels, feeds and upload credits know you by.\n\n\
             This can happen after your computer's password was reset, or if Ember's data folder was copied \
             from another computer or account. {first_try}\n\n\
             If you have an Ember backup, start with a new identity, then restore the backup in \
             Settings > Backup & import. It brings your identity back.\n\n\
             Without a backup, you will be a new person to everyone. You and your friends will have to add each \
             other again. You may need a new invite to private channels and another channel username, and may no \
             longer be able to manage channels you created or read old messages. Your downloads and shared files \
             are not affected.\n\n\
             What is left of your old identity is kept in Ember's data folder, not deleted.\n\n\
             Details: {error}"
        );
        if ask_to_start_with_new_identity(&message) {
            let started = NodeIdentity::set_aside(data_dir).and_then(|kept| {
                tracing::warn!("Starting with a new identity; the old one is kept in {}", kept.display());
                NodeIdentity::load_or_create(data_dir)
            });
            return started.map(|_| ()).inspect_err(|error| {
                tracing::error!("Could not start with a new identity: {error}");
                show_fatal_startup_dialog(&format!("Ember could not start with a new identity.\n\n{error}"));
            });
        }
        FATAL_SHOWN.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    Err(error)
}

#[cfg(feature = "desktop")]
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // First: it sets environment variables, which only a process with one
    // thread may do, and the runtime below starts several.
    #[cfg(target_os = "linux")]
    let appimage_fonts = appimage_fonts::prepare();

    let _log_guard = init_process();
    #[cfg(target_os = "linux")]
    appimage_fonts.log();

    // Multi-instance harness path: when `EMBER_DATA_DIR` is set, every
    // launched process is meant to be an *isolated* node (own config,
    // identity, database, downloads). The `tauri-plugin-single-instance`
    // plugin enforces uniqueness at the OS level via the Tauri identifier,
    // so without this guard a second harness node would silently focus
    // the first instead of starting up. Production launches (no env var)
    // keep the original "click again to focus the existing window"
    // behavior intact.
    let mut builder = tauri::Builder::default();
    if std::env::var(storage::paths::EMBER_DATA_DIR_ENV)
        .map(|v| v.trim().is_empty())
        .unwrap_or(true)
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            // A second launch is how the OS delivers an `ed2k://` link or a
            // `.emulecollection` file while Ember is already running: it spawns
            // a new process with the payload in argv, which this plugin routes
            // here before closing the duplicate. Forward any payload to the
            // existing instance; otherwise just focus the window (the user
            // re-launched the app to bring it to the front). An update's
            // relaunch arrives here when another launch beat it, and the links
            // it carries are the replaced process's.
            // Only the Windows plugin joins and re-splits argv on `|`; elsewhere
            // argv arrives whole, and rejoining would drop what follows a link.
            #[cfg(windows)]
            let args = commands::deeplink::rejoin_forwarded_args(args);
            let payloads = commands::deeplink::extract_deep_link_payloads(&args);
            if payloads.is_empty() {
                commands::chat_window::set_chat_window_visible(app, true);
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.unminimize();
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            } else {
                commands::deeplink::dispatch_deep_links(
                    app,
                    auto_update::resume::without_replayed_links(app, payloads),
                );
            }
        }));
    } else {
        info!(
            "Skipping single-instance plugin: {} is set for harness mode",
            storage::paths::EMBER_DATA_DIR_ENV
        );
    }
    builder = builder.register_asynchronous_uri_scheme_protocol(
        "ember-media",
        |ctx, request, responder| {
            let app = ctx.app_handle().clone();
            let encoded_path = request.uri().path().trim_start_matches('/').to_string();
            let range = request
                .headers()
                .get(tauri::http::header::RANGE)
                .and_then(|header| header.to_str().ok())
                .map(str::to_string);
            crate::host::async_runtime::spawn(async move {
                responder.respond(
                    commands::sharing::serve_media_request(app, encoded_path, range).await,
                );
            });
        },
    );
    builder
        .manage(commands::updater::UpdaterService::default())
        .manage(auto_update::resume::ResumeService::default())
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| setup(app.handle()).map_err(tell_why_setup_failed))
        .invoke_handler({
            // Names the handler's type, which passing it straight to
            // `invoke_handler` used to supply.
            fn typed<F: Fn(tauri::ipc::Invoke) -> bool + Send + Sync + 'static>(handler: F) -> F {
                handler
            }
            // Harness-only commands, reachable by hand from devtools and never
            // called by the UI. They dial arbitrary peers, so a release build
            // has no reason to carry them as callable IPC.
            #[cfg(debug_assertions)]
            let handler = typed(command_table::desktop_handler!(harness));
            #[cfg(not(debug_assertions))]
            let handler = typed(command_table::desktop_handler!());
            // App commands are not covered by the capability files, so the
            // chat window could otherwise call every one of them.
            move |invoke: tauri::ipc::Invoke| {
                if invoke.message.webview_ref().label() == commands::chat_window::CHAT_WINDOW_LABEL
                    && !commands::chat_window::chat_window_may_invoke(invoke.message.command())
                {
                    invoke.resolver.reject(commands::errors::coded(
                        "chat_window_command_denied",
                        "The chat window cannot do that; use the main window",
                    ));
                    return true;
                }
                handler(invoke)
            }
        })
        .on_window_event(|window, event| {
            // Someone came back to an Ember window: a silent update waits for
            // them to be away again.
            if let tauri::WindowEvent::Focused(true) = event {
                auto_update::silent::note_user_activity_now();
            }
            // Title-bar X handler. Decides whether to fully exit, hide to
            // the system tray, or hand off to the frontend dialog based on
            // the user's saved `close_to_tray_behavior`. Only the main
            // window participates. The popped-out chat window's X docks the
            // chat back into the main window instead; see `chat_window`.
            if window.label() == commands::chat_window::CHAT_WINDOW_LABEL {
                match event {
                    tauri::WindowEvent::CloseRequested { api, .. } => {
                        // Quitting closes every window; only a close the user
                        // asked of this one docks the chat back first.
                        let quitting = window.app_handle().try_state::<AppState>().is_some_and(|state| {
                            state.quit_confirmed.load(std::sync::atomic::Ordering::Acquire)
                        });
                        if !quitting {
                            api.prevent_close();
                            commands::chat_window::request_redock(window);
                        }
                    }
                    tauri::WindowEvent::Destroyed => {
                        let _ = window
                            .app_handle()
                            .emit(commands::chat_window::CHAT_WINDOW_CLOSED_EVENT, ());
                    }
                    _ => {}
                }
                return;
            }
            if window.label() != "main" {
                return;
            }

            if let tauri::WindowEvent::Focused(focused) = event {
                if *focused {
                    auto_update::resume::on_main_window_focused(window);
                }
                background::note_main_window_focus(*focused);
                return;
            }

            // Files and folders dropped onto the window. Handled here rather
            // than in the webview's own drag-drop event because a drop the OS
            // delivered to this window is authorization, the same way the
            // in-app folder browser's session tokens are. The frontend still
            // draws the drop overlay; it just no longer decides what was
            // dropped.
            if let tauri::WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) = event {
                let (collections, paths) =
                    commands::deeplink::take_dropped_collections(paths.clone());
                if !collections.is_empty() {
                    commands::deeplink::dispatch_deep_links(window.app_handle(), collections);
                }
                if !paths.is_empty() {
                    let app_handle = window.app_handle().clone();
                    crate::host::async_runtime::spawn(async move {
                        commands::sharing::share_dropped_paths(app_handle, paths).await;
                    });
                }
                return;
            }

            // Tauri has no minimize event; a minimize arrives as a resize.
            if let tauri::WindowEvent::Resized(_) = event {
                let wants_tray = window.app_handle().try_state::<AppState>().is_some_and(|state| {
                    state.minimize_to_tray.load(std::sync::atomic::Ordering::Acquire)
                });
                // Without a visible tray icon the hidden window could not be
                // reached again, so it stays minimized on the taskbar.
                if wants_tray && tray::reachable() && window.is_minimized().unwrap_or(false) {
                    if let Err(e) = window.hide() {
                        tracing::warn!("Failed to hide window for minimize-to-tray: {e}");
                    }
                }
                return;
            }

            let tauri::WindowEvent::CloseRequested { api, .. } = event else { return };

            let app_handle = window.app_handle();
            let Some(state) = app_handle.try_state::<AppState>() else {
                return;
            };

            // User already explicitly chose Quit (dialog button or tray
            // menu) — `quit_app` set the flag and called `app.exit(0)`.
            // Let the destroy proceed; `RunEvent::Exit` runs the shutdown.
            if state
                .quit_confirmed
                .load(std::sync::atomic::Ordering::Acquire)
            {
                return;
            }

            // Read the saved close behavior. We mirror the canonical value
            // into `state.close_behavior` (a synchronous `parking_lot`
            // RwLock) precisely so this UI-thread handler doesn't have to
            // block on the async tokio lock that wraps `AppConfig`.
            let behavior = {
                let guard = state.close_behavior.read();
                match guard.as_str() {
                    "exit" => "exit",
                    "tray" => "tray",
                    _ => "ask",
                }
            };

            match behavior {
                "exit" => {
                    // Exit the app rather than close this window: closing the
                    // main window alone would leave a popped-out chat window
                    // keeping Ember running with no way back to the rest of it.
                    // The same path as `quit_app`, so `RunEvent::Exit` still
                    // runs the shutdown.
                    api.prevent_close();
                    commands::settings::exit_app(app_handle);
                }
                "tray" => {
                    api.prevent_close();
                    if !tray::reachable() {
                        // Nothing would show the icon that brings it back.
                        if let Err(e) = window.minimize() {
                            tracing::warn!("Failed to minimize window for close-to-tray: {e}");
                        }
                        return;
                    }
                    commands::chat_window::set_chat_window_visible(app_handle, false);
                    if let Err(e) = window.hide() {
                        tracing::warn!("Failed to hide window for close-to-tray: {e}");
                    }
                }
                _ => {
                    // "ask" — bounce to the frontend so it can render the
                    // themed three-button confirmation dialog (Cancel /
                    // Minimize to Tray / Exit Ember). The frontend then
                    // re-issues either `hide_to_tray` or `quit_app` to
                    // continue down one of the other branches above.
                    api.prevent_close();
                    // The frontend listener is registered asynchronously
                    // during startup. Record the request first so it can be
                    // consumed after registration if this emit is missed.
                    state
                        .pending_close_request
                        .store(true, std::sync::atomic::Ordering::Release);
                    if let Err(e) = app_handle.emit("close-requested", ()) {
                        tracing::warn!(
                            "Failed to emit close-requested event; falling back to exit: {e}"
                        );
                        // The webview never got the message, so the user
                        // would be stuck with an unresponsive close button.
                        // Mark the close as confirmed and exit so they
                        // aren't trapped.
                        state
                            .quit_confirmed
                            .store(true, std::sync::atomic::Ordering::Release);
                        app_handle.exit(0);
                    }
                }
            }
        })
        .build(tauri::generate_context!())
        .unwrap_or_else(|e| {
            tracing::error!("Fatal: failed to build Tauri application: {e}");
            std::process::exit(1);
        })
        .run(|app_handle, event| {
            // Before the windows close, while the main one still reports where
            // it is. An update install exits without this event; its own
            // resume file carries the window instead.
            if let tauri::RunEvent::ExitRequested { .. } = event {
                window_state::save(app_handle);
            }
            if let tauri::RunEvent::Exit = event {
                // First: a sign-out is already counting down by now.
                #[cfg(windows)]
                session_end::hold_for_saves(app_handle);
                window_state::save(app_handle);
                // Exit is delivered on the main thread, outside the async
                // runtime, and the process is torn down the moment this
                // returns — block here until the teardown has finished
                // flushing rather than letting it race the exit.
                crate::host::async_runtime::handle()
                    .block_on(run_graceful_shutdown(app_handle, SHUTDOWN_WAIT));
            }
        });
}

/// `emberd`'s `main`: Ember with no window, used from a web browser.
#[cfg(feature = "server")]
pub fn emberd_main() -> i32 {
    server::main()
}

/// What both the desktop app and `emberd` do before anything else: the async
/// runtime, TLS, the data folder, logging and the panic hook. The guard
/// flushes the log file; keep it for the life of the process.
pub(crate) fn init_process() -> Option<tracing_appender::non_blocking::WorkerGuard> {
    // Give async tasks a larger worker-thread stack than tokio's 2 MiB default.
    //
    // Ember drives several very large async state machines — the multi-source
    // download loop, the per-peer message loops, and the central network
    // `select!` loop. In debug builds these compile to deep, unboxed poll
    // chains whose combined stack frames sit close to the 2 MiB limit, and
    // small additions have overflowed it (STATUS_STACK_OVERFLOW) right as a
    // download starts. Build our own multi-thread runtime with a roomier stack
    // and hand its handle to Tauri *before* anything spawns (the first spawn
    // happens in `.setup`, and `async_runtime::set` panics if the runtime was
    // already initialized). The runtime is intentionally leaked: Tauri requires
    // the underlying Tokio runtime to outlive the app, and it lives for the
    // whole process regardless.
    let rt = Box::leak(Box::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_stack_size(8 * 1024 * 1024)
            .build()
            .expect("failed to build Tokio runtime"),
    ));
    crate::host::async_runtime::set(rt.handle().clone());

    // Install the process-wide rustls CryptoProvider before *anything*
    // can do TLS. Multiple crates in this app speak rustls 0.23
    // (`quinn`, `tokio-tungstenite`, `reqwest`) and 0.23 deliberately
    // refuses to pick a default automatically — any code path that
    // doesn't pass an explicit provider will panic with:
    //   "Could not automatically determine the process-level
    //    CryptoProvider from Rustls crate features."
    // QUIC is fine because `quic.rs::build_{server,client}_config`
    // pass `builder_with_provider(...)` explicitly, but the WS client
    // used by `connect_server_relay` (every LowID-to-LowID relay
    // fallback) goes through tokio-tungstenite's TLS client,
    // which uses the global default — no install, every relay
    // attempt panicked the spawned task.
    //
    // Idempotent: returns Err if a provider is already installed
    // (e.g. a future `cargo test` linking us in alongside another
    // initializer). We don't care about that case, hence `let _ =`.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let data_dir = storage::paths::resolve_data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    #[cfg(target_os = "windows")]
    repair_legacy_data_acls(&data_dir);

    let log_dir = data_dir.join("logs");
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // Escape hatch for diagnosing a problem the pseudonymised log cannot
    // explain: set `EMBER_VERBOSE_DIAGNOSTICS=1` (or `=true`) and both the
    // console and file layers write raw peer IPs, file hashes, local paths and
    // search text instead of `<ip:…>` / `<id:…>` / `<path:…>` / `<text:…>`
    // tokens. Off by default and deliberately env-only: a log produced with
    // this on must never be shared, so it must not be reachable from the UI.
    let verbose_diagnostics = std::env::var("EMBER_VERBOSE_DIAGNOSTICS")
        .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    // Logs now live in their own directory so a stale/locked file can never
    // block access to the rest of the application data directory.
    security::cleanup_old_logs(&data_dir, 7);

    let file_logging = match std::fs::create_dir_all(&log_dir) {
        Ok(()) => {
            // The folder, not only the files there now: each day's log is
            // made with whatever the umask gives, until the next start.
            if let Err(error) = security::restrict_file_permissions_checked(&log_dir) {
                eprintln!("Failed to restrict Ember's log folder to this user: {error}");
            }

            security::cleanup_old_logs(&log_dir, 7);
            if let Ok(entries) = std::fs::read_dir(&log_dir) {
                for entry in entries.flatten() {
                    if entry.file_name().to_string_lossy().starts_with("ember.log") {
                        let _ = security::restrict_file_permissions_checked(&entry.path());
                    }
                }
            }

            tracing_appender::rolling::RollingFileAppender::builder()
                .rotation(tracing_appender::rolling::Rotation::DAILY)
                .filename_prefix("ember.log")
                // The `cleanup_old_logs` sweep above only ever runs at startup,
                // so a client left running for months rotated one new
                // `ember.log.<date>` per day with nothing pruning them until
                // the next launch. Rotation-time pruning keeps the same 7-file
                // bound enforced in-session; the startup sweep stays because it
                // also removes files left by versions that predate this.
                .max_log_files(7)
                .build(&log_dir)
                .map(|appender| {
                    #[cfg(feature = "server")]
                    let appender = {
                        let today = log_dir.join(format!("ember.log.{}", chrono::Utc::now().format("%Y-%m-%d")));
                        let written = std::fs::metadata(today).map_or(0, |meta| meta.len());
                        security::logging::DailyLimit::new(appender, security::logging::MOST_LOG_A_DAY, written)
                    };
                    tracing_appender::non_blocking(appender)
                })
                .map_err(|error| error.to_string())
        }
        Err(error) => Err(error.to_string()),
    };
    let (file_writer, log_guard) = match file_logging {
        Ok((writer, guard)) => (Some(writer), Some(guard)),
        Err(error) => {
            eprintln!(
                "File logging is unavailable at {}: {error}; continuing with console logging",
                log_dir.display()
            );
            (None, None)
        }
    };
    let file_layer = file_writer.map(|writer| {
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(security::logging::PrivacyMakeWriter::new(
                writer,
                verbose_diagnostics,
            ))
    });

    // Colours only for a terminal: journald and `docker logs` keep the escape
    // codes as text.
    let colour = std::io::IsTerminal::is_terminal(&std::io::stdout());
    // emberd's console is its operator's log, and its messages to them name
    // folders; the log file keeps every path pseudonymised.
    let console = if cfg!(feature = "server") {
        security::logging::PrivacyMakeWriter::keeping_paths(std::io::stdout, verbose_diagnostics)
    } else {
        security::logging::PrivacyMakeWriter::new(std::io::stdout, verbose_diagnostics)
    };
    tracing_subscriber::registry()
        .with(env_filter)
        .with(tracing_subscriber::fmt::layer().with_ansi(colour).with_writer(console))
        .with(file_layer)
        .init();


    // Before any download can dial: an uploader we asked just before the
    // last exit still counts that ask against the next one.
    network::ed2k::peer_sessions::load_upload_requests(&data_dir);

    // Route panics into the log file. Release builds are linked with
    // `windows_subsystem = "windows"` (no console), so the default hook's
    // stderr message goes nowhere and a startup panic is indistinguishable
    // from "the window opened and instantly closed". Without this, the log
    // simply stops mid-startup with no cause recorded.
    let default_panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown location>".to_string());
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "<non-string panic payload>".to_string());
        tracing::error!(
            "PANIC at {location} on thread '{}': {payload}",
            std::thread::current().name().unwrap_or("unnamed"),
        );
        default_panic_hook(info);
    }));

    tracing::info!(
        "Ember starting: version={} os={} arch={}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    );

    #[cfg(target_os = "linux")]
    raise_open_file_limit();
    log_guard
}

/// Ember's startup, for the desktop app and `emberd` alike: the data folder,
/// the database, the config, the identity, the approved roots, the state
/// every command reads, the background tasks, the library scan and the
/// network. What only the desktop app has (the tray, the window, deep links,
/// the update machinery) is behind `feature = "desktop"`.
pub(crate) fn setup(app: &crate::host::AppHandle) -> Result<(), Box<dyn std::error::Error>> {
    let app_handle = app.clone();

    // First, before anything slow: an update watchdog judges "Ember is
    // running again" by this lock, and a first launch of a new version
    // can spend minutes in migrations or an antivirus scan before
    // reaching the rest of setup.
    #[cfg(feature = "desktop")]
    {
        let lock_dir = storage::paths::resolve_data_dir_with_app(&app_handle);
        if std::fs::create_dir_all(&lock_dir).is_ok() {
            // Two Embers on one profile would share its identity, database
            // and part files.
            if storage::paths::emberd_running_on(&lock_dir) {
                let message = format!(
                    "emberd is running on Ember's data folder:\n\n{}\n\nStop emberd before starting the Ember app, \
                     or give emberd a data folder of its own (data_dir in emberd.toml).",
                    lock_dir.display()
                );
                show_fatal_startup_dialog(&message);
                return Err(message.into());
            }
            auto_update::watchdog::hold_instance_lock(&lock_dir);
        }
    }

    // Associate the `ed2k://` scheme with this executable.
    //
    // URI schemes have no Windows "UserChoice" protection: the last
    // writer wins, and a per-user (HKCU) entry overrides a machine-wide
    // one. So calling `register_all()` on every production launch would
    // silently re-claim `ed2k://` from whatever client the user
    // actually prefers (eMule, another ed2k app) — even if they set it
    // back by hand. That's hostile, so we DON'T do it in release.
    //
    // Instead, installed builds get the scheme registered once by the
    // NSIS/MSI installer (driven by `plugins.deep-link.desktop.schemes`
    // in tauri.conf.json), which is an explicit, user-initiated install
    // action and is undone on uninstall. Runtime `register_all()` is
    // only needed for dev builds, which aren't installed and so have no
    // installer to register the scheme — hence the `debug_assertions`
    // gate on Windows. Linux has no standard installer-side mechanism,
    // so it registers at runtime there, but only while no other client
    // holds the scheme. macOS reads the association from the bundle's
    // Info.plist and needs neither path.
    #[cfg(all(feature = "desktop", debug_assertions, windows))]
    {
        use tauri_plugin_deep_link::DeepLinkExt;
        if let Err(e) = app.deep_link().register_all() {
            tracing::warn!("Failed to register ed2k:// deep link scheme: {e}");
        }
    }
    #[cfg(all(feature = "desktop", target_os = "linux"))]
    commands::deeplink::register_scheme_unless_taken(&app_handle);

    // Show the running version in the main window title so users
    // can confirm which build they're on at a glance (matches the
    // wix product version we ship and the value reported by the
    // About / Update dialog). `package_info().version` reads the
    // `version` field of `tauri.conf.json` at build time.
    //
    // In harness mode (`EMBER_DATA_DIR` set), we also tag the
    // title with the basename of the data dir so two side-by-side
    // harness instances are visually distinguishable from the
    // taskbar without opening devtools. Production launches
    // (no env var) keep the original title.
    #[cfg(feature = "desktop")]
    if let Some(window) = app.get_webview_window("main") {
        let version = &app.package_info().version;
        let title = match std::env::var(storage::paths::EMBER_DATA_DIR_ENV) {
            Ok(dir) if !dir.trim().is_empty() => {
                let label = std::path::Path::new(dir.trim())
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("harness");
                format!("Ember v{version} [{label}]")
            }
            _ => format!("Ember v{version}"),
        };
        let _ = window.set_title(&title);
    }

    // Swap in a restore staged by `import_backup` before anything
    // opens the files it replaces. Once the database is open and the
    // identity is cached in memory, replacing them underneath is not
    // something that can be done safely. Failures and leftover staging
    // are latched for a blocking UI notice — logging alone left users
    // running on mixed or pre-restore files with no explanation.
    let mut restore_failed_notice = false;
    let mut restore_expired_notice = false;
    let mut restore_applied = false;
    let mut restored_folders = commands::backup::RestoredFolders::default();
    match storage::paths::ensure_data_dir_with_app(&app_handle) {
        Ok(dir) => {
            use commands::backup::StartupRestore;
            match commands::backup::apply_pending_restore(&dir) {
                Err(e) => {
                    tracing::error!("Failed to apply the staged restore: {e}");
                    restore_failed_notice = true;
                }
                // A leftover marker after `Applied` is a failed
                // staging-dir cleanup, not a failed restore — the
                // toast would wrongly say we are on previous files.
                // `NotApplied` with a marker still on disk is schema-
                // too-new or a mid-apply abort left for retry.
                Ok(StartupRestore::NotApplied) => {
                    if commands::backup::pending_restore_still_staged(&dir) {
                        restore_failed_notice = true;
                    }
                }
                Ok(StartupRestore::Applied { folders }) => {
                    restore_applied = true;
                    restored_folders = folders;
                }
                Ok(StartupRestore::Expired) => restore_expired_notice = true,
                // The restored profile is the one in use; only the
                // staged copies were left behind, and are retried.
                Ok(StartupRestore::AlreadyApplied) => {}
            }
        }
        Err(e) => tracing::error!("Failed to prepare the data dir: {e}"),
    }

    let identity_dir = storage::paths::resolve_data_dir_with_app(&app_handle);
    // The restored database goes with the restored identity.
    if restore_applied {
        storage::identity::NodeIdentity::start_over_done(&identity_dir);
    }
    replace_unopenable_identity(&identity_dir)?;
    let db = Arc::new(
        Database::new(&app_handle).map_err(|e| {
            tracing::error!("Failed to initialize database: {e:#}");
            let failure = storage::database::OpenFailure::of(&e);
            #[cfg(feature = "server")]
            if failure == storage::database::OpenFailure::NewerVersion {
                server::needs_newer_version();
            }
            let message = failure.message(&storage::paths::resolve_data_dir_with_app(&app_handle), &e);
            #[cfg(feature = "desktop")]
            show_fatal_startup_dialog(&message);
            #[cfg(not(feature = "desktop"))]
            tracing::error!("{message}");
            e
        })?,
    );

    if storage::identity::NodeIdentity::start_over_owed(&identity_dir) {
        match db.start_over_as_someone_new() {
            Ok(()) => storage::identity::NodeIdentity::start_over_done(&identity_dir),
            Err(e) => tracing::error!("Could not part the database from the old identity; trying at the next start: {e}"),
        }
    }

    storage::database::finish_chat_start_over(&identity_dir, &db);

    // A database that came back from a backup, or was rebuilt, counts
    // only the rooms made before it: the rooms this identity owns are
    // looked for again before a number is handed out.
    if restore_applied || db.corrupt_backup.is_some() {
        commands::channel_recovery::owe_scan(&db);
    }
    let mut config = AppConfig::load(&app_handle).map_err(|e| {
        tracing::error!("Failed to load config: {e}");
        e
    })?;
    let data_dir = storage::paths::resolve_data_dir_with_app(&app_handle);
    std::fs::create_dir_all(&data_dir)?;
    let orphan_disposal = commands::transfers::OrphanDisposal::at_startup(
        &data_dir,
        restore_applied || db.corrupt_backup.is_some(),
    );
    // Before the network task starts and before the window is shown:
    // both come back the way an update restart left them.
    #[cfg(feature = "desktop")]
    auto_update::watchdog::schedule_cleanup(&data_dir);
    #[cfg(feature = "desktop")]
    let resume_window = auto_update::resume::begin_launch(&app_handle, &data_dir);
    #[cfg(feature = "desktop")]
    auto_update::silent::note_launch_outcome(&app_handle);
    // Before anything decides which earlier download folders are still needed.
    match db.feed_folders() {
        Ok(folders) => sharing::feed_downloads::set_followed(folders),
        Err(error) => {
            tracing::error!("Could not read the followed feeds' folders: {error}");
            sharing::feed_downloads::set_followed_unknown();
        }
    }
    // An eMule import staged last session. Here because it rewrites
    // what the identity, the approved roots, the credit store and the
    // network all read below, and none of them can take a change once
    // they have.
    // Before anything is made in the download folder, an import's downloads
    // included, which would hide that its drive is not there.
    #[cfg(feature = "server")]
    if let Some(problem) = server::download_folder_gone(&config.settings, &db) {
        // Nothing was written: the next try need not check the whole database.
        db.mark_clean_shutdown();
        return Err(problem.into());
    }
    let emule_import = emule_import::apply::apply_pending(&data_dir, &db, &mut config);
    storage::part_folders::forget_finished_previous_folders(&db, &mut config);
    // The folders `emberd.toml` names: in the settings, and approved below.
    #[cfg(feature = "server")]
    let operator_roots = server::apply_operator_folders(&mut config, &data_dir, &db);
    // Shares emberd set aside on this profile. Its config says nothing here,
    // and one whose approval lapsed meanwhile is offered for approval again.
    #[cfg(not(feature = "server"))]
    {
        let mut settings = config.settings.clone();
        if commands::settings::take_shares_back(&mut settings, |_| true) {
            let saved = config
                .prepare_save_settings(&settings)
                .and_then(|(text, tmp, path)| storage::config::AppConfig::write_to_disk(&text, &tmp, &path));
            if let Err(error) = saved {
                tracing::warn!("Could not save the shares emberd had set aside: {error}");
            }
            config.settings = settings;
        }
        if let Err(error) = db.take_room_library_folders_back(|_| true) {
            tracing::warn!("Could not put back the channel library folders emberd had set aside: {error}");
        }
    }
    let settings = config.settings.clone();
    // Before the Library is read or anything can be offered.
    sharing::never_shared::set(&settings.never_shared_extensions);
    sharing::cloud::set(settings.share_cloud_files);
    // Before anything opens a socket: with an interface chosen and not
    // there, nothing does (see `net_bind`).
    net_bind::configure(&settings.bind_interface, &settings.bind_interface_name);
    if net_bind::is_configured() {
        #[cfg(feature = "server")]
        let watching = app_handle.clone();
        crate::host::async_runtime::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(3));
            let mut before = net_bind::status().state;
            #[cfg(feature = "server")]
            let (started, mut looks, mut held_back) = (std::time::Instant::now(), 0u32, false);
            loop {
                tick.tick().await;
                let _ = crate::host::async_runtime::spawn_blocking(net_bind::refresh).await;
                let now = net_bind::status();
                if now.state != before {
                    before = now.state;
                    match now.state {
                        "lost" => tracing::warn!("The network interface {} is gone; nothing goes out until it is back", now.name),
                        "changed" => tracing::warn!(
                            "The network interface {} is back, but at another address or as a new device; Ember stays offline until it restarts",
                            now.name
                        ),
                        state => tracing::info!("Chosen network interface: {state}"),
                    }
                }
                #[cfg(feature = "server")]
                {
                    looks = if now.state == "changed" { looks.saturating_add(1) } else { 0 };
                    if server::restart_for_interface(looks, started.elapsed()) {
                        // Starting again applies a restore or an import, which
                        // waits for someone to say when.
                        let dir = storage::paths::resolve_data_dir();
                        if !commands::backup::pending_restore_still_staged(&dir)
                            && emule_import::read_manifest(&dir).is_none()
                        {
                            tracing::warn!("Restarting emberd to use {} again", now.name);
                            watching.exit(server::RESTART);
                            return;
                        }
                        if !std::mem::replace(&mut held_back, true) {
                            tracing::warn!(
                                "emberd does not restart by itself, as that would apply the restore or import that is waiting"
                            );
                        }
                    }
                }
            }
        });
    }
    // Before the library is scanned or a download restored: both must
    // know which downloads, and which folders, are feeds' and private.
    sharing::feed_downloads::set_roots(&settings.feed_roots());
    sharing::room_library::set_download_roots(&settings.download_roots());
    match db.transfer_feed_folders() {
        Ok(rows) => sharing::feed_downloads::load(rows),
        Err(error) => tracing::error!("Could not read which downloads are from feeds: {error}"),
    }
    let sharing_feeds_known = match db.feed_sharing_folders() {
        Ok(folders) => {
            sharing::feed_downloads::set_sharing(folders);
            true
        }
        Err(error) => {
            tracing::error!("Could not read which feeds share their files: {error}");
            false
        }
    };
    // Before the library is scanned too: no walk of a shared folder may enter
    // a folder kept for a room.
    #[cfg(feature = "server")]
    if let Err(error) = db.take_room_library_folders_back(server::room_folder_opened) {
        tracing::warn!("Could not put back the channel library folders the config opens again: {error}");
    }
    match db.room_libraries() {
        #[cfg(feature = "server")]
        Ok(rows) => sharing::room_library::load(server::confine_room_libraries(&db, rows)),
        #[cfg(not(feature = "server"))]
        Ok(rows) => sharing::room_library::load(rows),
        Err(error) => tracing::error!("Could not read the room libraries: {error}"),
    }
    match db.room_library_folders_aside() {
        Ok(folders) => {
            #[cfg(feature = "server")]
            let named = server::operator_shared_folders();
            #[cfg(not(feature = "server"))]
            let named = Vec::new();
            sharing::room_library::set_aside(folders, named);
        }
        Err(error) => tracing::error!("Could not read the folders out of their channel libraries: {error}"),
    }
    match db.transfer_collection_folders() {
        Ok(rows) => storage::category_folders::load_collection_folders(rows),
        Err(error) => tracing::error!("Could not read which downloads came from collections: {error}"),
    }
    // Best-effort, never fatal. A download folder on an unplugged USB
    // drive, an offline NAS or an unmapped share makes these fail, and
    // propagating that out of `setup` returns Err from `build()` — which
    // exits the process before a window exists, with no dialog and no way
    // for the user to correct the path. The condition also survives config
    // load (`validate_settings` checks length and forbidden roots, not
    // reachability), so it would repeat on every launch. Start anyway;
    // `PartFileWriter::open` retries the creation when a download actually
    // needs the directory, so a drive reconnected mid-session self-heals.
    //
    // Not in a folder the user chose for finished or for unfinished files:
    // made below the empty mount point of a drive that is not there, it would
    // take them instead, or read as the drive being there with nothing on it.
    // The first is never made, and a worker makes the other's `Temp`. Nor in
    // the download folder while the drive it was on is known to be away.
    if !settings.download_folder.is_empty()
        && !storage::part_folders::volume_missing(&db, std::path::Path::new(&settings.download_folder))
    {
        let download_folder = std::path::Path::new(&settings.download_folder);
        let wanted = [("Downloads", &settings.completed_folder), ("Temp", &settings.temp_folder)];
        for (sub, _) in wanted.into_iter().filter(|(_, chosen)| chosen.is_empty()) {
            let dir = download_folder.join(sub);
            if let Err(error) = std::fs::create_dir_all(&dir) {
                tracing::error!(
                    "Could not create {}: {error}. Downloads will fail until the \
                     folder is reachable or changed in Settings.",
                    dir.display()
                );
            }
        }
    }
    let configured_roots = settings.configured_roots();
    let mut import_roots =
        emule_import::apply::pending_root_additions(&data_dir, emule_import.as_ref());
    // Re-approved on every start, not only the first: a container recreated
    // over the same mounts gives them new identities.
    #[cfg(feature = "server")]
    let server::OperatorRoots { named: reapproved_roots, approved_before: reapproved_if_recorded } = operator_roots;
    #[cfg(not(feature = "server"))]
    let (reapproved_roots, reapproved_if_recorded) = (Vec::<String>::new(), Vec::<String>::new());
    // The backup deliberately leaves out `approved_roots.json`, whose
    // records bind folders to one machine's file identities, so the
    // download folders a restore just brought back are approved here,
    // as the ones an eMule import names are. Left out, a restore onto
    // a new install kept them configured but unapproved, and every
    // download refused its target. Its shared folders are not: an
    // archive is not the user picking a folder to share, so they wait
    // in the Library for the user to re-approve them.
    if restore_applied {
        for root in settings.download_roots() {
            // Approving a folder approves a share of it, which the one for
            // unfinished files is not to do for one the archive names.
            let shared_too = storage::part_folders::same_folder(&root, &settings.temp_folder)
                && settings.shared_folders.iter().any(|shared| storage::part_folders::same_folder(shared, &root));
            if !import_roots.contains(&root) && !shared_too {
                import_roots.push(root);
            }
        }
    }
    let approved_roots = security::filesystem::initialize_approved_roots_with_additions(
        &data_dir,
        &configured_roots,
        &import_roots,
        &reapproved_roots,
        &reapproved_if_recorded,
    )
    .map_err(|error| anyhow::anyhow!("Failed to load approved filesystem roots: {error}"))?;
    sharing::feed_files::allow_list_dirs(&data_dir);
    // Not an approved root, unlike the lists' folders: nothing in it is
    // ever served.
    network::ember::attach_stream::set_feed_tree_dir(data_dir.join("feed-trees"));
    emule_import::apply::root_additions_approved(&data_dir);
    // Only share_intent.json is read here; the known.met migration runs
    // on its own thread, and every share-intent reader and known.met
    // writer (including `migrate_aich_v2` below) blocks until it lands.
    storage::share_intent::initialize_in_background(&data_dir)
        .map_err(|error| anyhow::anyhow!("Failed to load durable share intent: {error}"))?;
    // Load the persistent identity once before commands or the network
    // task can run. Re-reading/creating it independently at several
    // call sites allowed concurrent first-run callers to generate
    // different identities and race their atomic writes.
    let identity = Arc::new(
        storage::identity::NodeIdentity::load_or_create(
            &storage::paths::resolve_data_dir_with_app(&app_handle),
        )
        .map_err(|e| {
            tracing::error!("Failed to load node identity: {e}");
            e
        })?,
    );
    // Earliest point at which the log pseudonyms can be made stable
    // across restarts — the subscriber is installed before this so a
    // failure in between still reaches the log file.
    security::logging::install_pseudonym_key(&identity.ed25519_secret_key);
    network::friend_intro::set_own_intro_secret(identity.intro_secret);
    match db.get_friend_intro_secrets() {
        Ok(secrets) => network::friend_intro::load_friend_intro_secrets(secrets),
        Err(e) => tracing::warn!("Failed to load friend intro secrets: {e}"),
    }
    // If config.json was corrupt and reset to defaults, surface it to the
    // user once the webview has mounted (the file is preserved as a .bak).
    let corrupt_backup = config.corrupt_backup.clone();
    let ember_default_on_applied = config.ember_default_on_applied;
    let db_corrupt_backup = db.corrupt_backup.clone();
    let mut policy_failures = Vec::new();
    let mut policy_scope = security::policy::PolicyResetScope::default();
    if db_corrupt_backup.is_some() {
        policy_scope.reset_bans = true;
        policy_scope.database_replaced = true;
        policy_failures.push(
            "The policy database was corrupt and was replaced; prior bans cannot be trusted"
                .to_string(),
        );
    }
    if let Err(error) = db.validate_security_policy() {
        policy_scope.reset_bans = true;
        policy_failures.push(format!("Persisted ban policy could not be validated: {error}"));
    }
    if let Err(error) =
        network::ember::reputation::ReputationManager::load_checked(
            &data_dir.join("reputation.json"),
        )
    {
        policy_scope.reset_reputation = true;
        policy_failures.push(error);
    }
    let security_policy = Arc::new(if policy_failures.is_empty() {
        security::policy::SecurityPolicyGate::ready(data_dir.clone())
    } else {
        let reason = policy_failures.join("; ");
        tracing::warn!("Security policy reset required: {reason}");
        #[cfg(feature = "server")]
        tracing::error!(
            "Ember stays OFFLINE until someone opens the web interface and accepts what was lost: the bans or \
             reputations it kept could not be read"
        );
        security::policy::SecurityPolicyGate::blocked(data_dir.clone(), reason, policy_scope)
    });

    let spam_data_dir = storage::paths::resolve_data_dir_with_app(&app_handle);
    let spam_filter = Arc::new(RwLock::new(
        search::spam::SpamFilter::load(&spam_data_dir),
    ));
    let comment_manager = Arc::new(RwLock::new(
        network::ed2k::comments::CommentManager::new(),
    ));

    // Capacity 1024 (was 256): every Tauri command that mutates
    // persistent state (`UpdateSettings`, `BanPeer`, `BootstrapContacts`,
    // `ReloadIpFilter`, `FriendRemoved`, etc.) dispatches a live
    // `NetworkCommand` here via `try_send` after the DB/config write
    // succeeds. The on-disk write is the source of truth, so a
    // dropped live update only delays application until the next
    // restart, but security-relevant changes (ipfilter reload, peer
    // ban) shouldn't degrade silently under burst. 1024 covers the
    // realistic worst case (a user clicking through many rows in
    // rapid succession) with a comfortable margin while the network
    // task drains continuously.
    let (network_tx, network_rx) = mpsc::channel(1024);

    let local_index = Arc::new(RwLock::new(LocalIndex::new()));

    let (initial_upload_limit, initial_download_limit) =
        background::effective_limits_now(&settings);
    let bandwidth_limiter = Arc::new(BandwidthLimiter::new(
        initial_upload_limit,
        initial_download_limit,
    ));
    let uss_rtt_queue = bandwidth::new_uss_rtt_queue();
    let uss_enabled_flag = bandwidth::new_uss_enabled_flag(settings.uss_enabled);

    let transfer_manager = Arc::new(RwLock::new(TransferManager::new(settings.max_concurrent_downloads)));

    let shutdown_complete = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let shutdown_complete_net = shutdown_complete.clone();

    let bw_shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scanning_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let scan_coordination = Arc::new(tokio::sync::Mutex::new(()));

    let cached_peers: Arc<RwLock<Vec<crate::types::PeerInfo>>> = Arc::new(RwLock::new(Vec::new()));
    let cached_stats: Arc<RwLock<crate::types::NetworkStats>> = Arc::new(RwLock::new(crate::types::NetworkStats::default()));
    let cached_contacts: Arc<RwLock<Vec<crate::types::KadContactInfo>>> = Arc::new(RwLock::new(Vec::new()));
    let cached_searches: Arc<RwLock<Vec<crate::types::KadSearchInfo>>> = Arc::new(RwLock::new(Vec::new()));
    let cached_servers: Arc<RwLock<Vec<crate::types::ServerInfo>>> = Arc::new(RwLock::new(Vec::new()));
    let cached_connected_server: Arc<RwLock<Option<crate::types::ServerInfo>>> = Arc::new(RwLock::new(None));
    // The saved totals from the start: only the running network updates this,
    // and it waits for as long as the VPN Ember is tied to is down.
    let cached_transfer_stats: Arc<RwLock<crate::storage::statistics::TransferStats>> = {
        let mut saved = crate::storage::statistics::StatsManager::new();
        saved.load_cumulative(&db);
        Arc::new(RwLock::new(saved.stats))
    };
    let cached_shared_files: Arc<RwLock<Vec<crate::types::FileInfo>>> = Arc::new(RwLock::new(Vec::new()));
    let hash_cancel_flags: Arc<RwLock<std::collections::HashMap<String, Arc<std::sync::atomic::AtomicBool>>>> = Arc::new(RwLock::new(std::collections::HashMap::new()));
    let fresh_part_hashes: Arc<RwLock<std::collections::HashMap<[u8; 16], Vec<[u8; 16]>>>> = Arc::new(RwLock::new(std::collections::HashMap::new()));
    let cached_peers_net = cached_peers.clone();
    let cached_stats_net = cached_stats.clone();
    let cached_contacts_net = cached_contacts.clone();
    let cached_searches_net = cached_searches.clone();
    let cached_servers_net = cached_servers.clone();
    let cached_connected_server_net = cached_connected_server.clone();
    let cached_transfer_stats_net = cached_transfer_stats.clone();
    let cached_shared_files_net = cached_shared_files.clone();
    let startup_network_tx = network_tx.clone();

    let upload_shared_folders: app_state::SharedFolderList = Arc::new(RwLock::new(settings.shared_folders.clone()));
    // Mutual friends are the subset that also added us back. Friend-only
    // shares and browse answers key off that rather than every friend,
    // so a one-sided add cannot reach private content. Both come from
    // one read so they cannot disagree, and a failed read is logged
    // loudly: every friend would otherwise look like a stranger and
    // the friend limit would count from zero.
    let (friend_hashes, mutual_friend_hashes): (
        app_state::SharedFriendHashes,
        app_state::SharedFriendHashes,
    ) = {
        let mut friends = std::collections::HashSet::new();
        let mut mutual = std::collections::HashSet::new();
        match db.get_friends_full() {
            Ok(rows) => {
                for row in &rows {
                    let Ok(hash) = <[u8; 16]>::try_from(
                        hex::decode(&row.0).unwrap_or_default().as_slice(),
                    ) else {
                        continue;
                    };
                    friends.insert(hash);
                    if row.6 {
                        mutual.insert(hash);
                    }
                }
                if !friends.is_empty() {
                    info!(
                        "Loaded {} friends ({} mutual) from database",
                        friends.len(),
                        mutual.len()
                    );
                }
            }
            Err(e) => tracing::error!("Failed to load the friend list: {e}"),
        }
        (Arc::new(RwLock::new(friends)), Arc::new(RwLock::new(mutual)))
    };

    sharing::disk::set_hash_at_low_priority(settings.hash_low_priority);
    release_share::configure(&settings);
    let shared_folder_watcher = sharing::watcher::SharedFoldersWatcher::start(
        app_handle.clone(),
        settings.shared_folders.clone(),
        settings.watch_shared_folders,
    );

    // One-time AICH migration: invalidate multi-part AICH root hashes
    // computed before the SHAHashSet part-boundary fix so they get
    // recomputed on this startup's hashing pass. Must run before ANY
    // known.met consumer loads the file so the indexer/hashing task and
    // network task both see the cleared roots. Guarded by a marker file.
    {
        let data_dir = storage::paths::resolve_data_dir_with_app(&app_handle);
        storage::known_files::migrate_aich_v2(&data_dir);
        storage::early_uploads::load(&data_dir);
        // Sealed bytes from the withdrawn room-attachment feature. The
        // rows that described them went with schema v34, so without
        // this the blobs are unreferenced files nothing will ever open
        // or clean up.
        let legacy_channel_files = data_dir.join("channel-files");
        if legacy_channel_files.exists() {
            if let Err(e) = std::fs::remove_dir_all(&legacy_channel_files) {
                tracing::warn!(
                    error = %e,
                    "could not remove stored room attachments from the previous version"
                );
            }
        }
        commands::backup::sweep_orphaned_scratch(&data_dir);
    }
    // The same reclaim for `%TEMP%/Ember`, which the backup sweep above
    // never looks at: previews land there and are only cleaned up by a
    // clean shutdown, so a crash leaves up to 64 MiB apiece behind
    // indefinitely.
    security::filesystem::sweep_orphaned_temp_dirs();

    // Allow WebView media playback for files under shared/download dirs.
    commands::sharing::sync_asset_protocol_scope(&app_handle, &config);

    let pending_deep_links =
        commands::deeplink::load_pending_queue(&app_handle);
    app.manage(AppState {
        network_tx,
        db: db.clone(),
        approved_roots: approved_roots.clone(),
        pending_folder_drop: Arc::new(tokio::sync::Mutex::new(None)),
        security_policy: security_policy.clone(),
        identity: identity.clone(),
        launch_settings: app_state::LaunchSettings::from_settings(&settings),
        config: Arc::new(RwLock::new(config)),
        settings_save_lock: Arc::new(tokio::sync::Mutex::new(())),
        restore_import_lock: Arc::new(tokio::sync::Mutex::new(())),
        picked_backup: Arc::new(tokio::sync::Mutex::new(None)),
        local_index: local_index.clone(),
        bandwidth_limiter: bandwidth_limiter.clone(),
        transfer_manager: transfer_manager.clone(),
        download_admission: Arc::new(tokio::sync::Mutex::new(())),
        shutdown_complete,
        bw_shutdown: bw_shutdown.clone(),
        scanning_count: scanning_count.clone(),
        library_scan_truncated: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        scan_coordination: scan_coordination.clone(),
        hashing_paused: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        hashing_fs_dirty: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        cached_transfer_stats,
        cached_shared_files: cached_shared_files.clone(),
        hash_cancel_flags: hash_cancel_flags.clone(),
        fresh_part_hashes: fresh_part_hashes.clone(),
        spam_filter: spam_filter.clone(),
        comment_manager: comment_manager.clone(),
        upload_shared_folders: upload_shared_folders.clone(),
        friend_hashes: friend_hashes.clone(),
        mutual_friend_hashes: mutual_friend_hashes.clone(),
        shared_folder_watcher,
        background_scans: Arc::new(RwLock::new(std::collections::HashMap::new())),
        background_scan_seq: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        quit_confirmed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        pending_close_request: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        pending_recovery_notices: Arc::new(parking_lot::Mutex::new(app_state::RecoveryNotices {
            config_backup: corrupt_backup.map(|path| path.to_string_lossy().into_owned()),
            database_backup: db_corrupt_backup.map(|path| path.to_string_lossy().into_owned()),
        })),
        pending_ember_default_on_notice: Arc::new(std::sync::atomic::AtomicBool::new(
            ember_default_on_applied,
        )),
        pending_restore_failed_notice: Arc::new(std::sync::atomic::AtomicBool::new(
            restore_failed_notice,
        )),
        pending_restore_expired_notice: Arc::new(std::sync::atomic::AtomicBool::new(
            restore_expired_notice,
        )),
        pending_restore_download_folder_notice: Arc::new(parking_lot::Mutex::new(
            restored_folders.download_folder_replaced,
        )),
        pending_restore_completed_folder_notice: Arc::new(parking_lot::Mutex::new(
            restored_folders.completed_folder_cleared,
        )),
        network_fatal_errors: Default::default(),
        close_behavior: Arc::new(parking_lot::RwLock::new(
            settings.close_to_tray_behavior.clone(),
        )),
        minimize_to_tray: Arc::new(std::sync::atomic::AtomicBool::new(
            settings.minimize_to_tray,
        )),
        pending_deep_links: Arc::new(parking_lot::Mutex::new(pending_deep_links)),
        runtime_status: Arc::new(parking_lot::RwLock::new(Default::default())),
        upload_quota: Arc::new(parking_lot::Mutex::new(bandwidth::quota::UploadQuota::load(
            &bandwidth::quota::path_in(&storage::paths::resolve_data_dir_with_app(&app_handle)),
            &bandwidth::quota::local_today(),
        ))),
    });

    // Seed the schedule/sleep snapshot and apply whatever bandwidth
    // window is open *before* the first background tick, so a profile
    // whose overnight rule is in force does not spend its first second
    // running at the daytime cap — and so Settings, which can be opened
    // inside that second, does not report "no schedule" while one
    // applies.
    {
        let state = app.state::<AppState>();
        background::seed_status(&state, &settings);
        background::apply_effective_limits(&app_handle, &state, &settings);
    }
    background::spawn(app_handle.clone());
    sharing::offline::spawn(app_handle.clone());
    #[cfg(feature = "desktop")]
    auto_update::scheduler::spawn(app_handle.clone());
    ipfilter_update::spawn(app_handle.clone());
    commands::channel_recovery::spawn_startup_scan(app_handle.clone());
    commands::room_deletion::spawn_deleted_rooms_watch(app_handle.clone());
    commands::room_dm::spawn_resends(app_handle.clone());
    commands::feeds::spawn_feeds(app_handle.clone());

    // Non-silent recovery notice: if config.json was corrupt at load,
    // tell the user (their settings were reset to defaults; the original
    // is preserved). Delay the emit so the webview has registered its
    // listeners — the file is already safely backed up regardless.
    // The folders of feeds that share their files, once the startup
    // scan has begun: one a crash left unshared, or still shared with its
    // feed's switch off, or a download folder moved since, is set right. Not
    // when which feeds share could not be read: every one would be unshared.
    let shares_feeds =
        !sharing::feed_downloads::sharing_folders().is_empty() || !settings.feed_share_folders.is_empty();
    if sharing_feeds_known && shares_feeds {
        let handle = app_handle.clone();
        crate::host::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            sharing::feed_shares::reconcile(&handle, &[]).await;
        });
    }
    if !security_policy.is_loaded() {
        let emit_handle = app_handle.clone();
        let status = security_policy.status();
        crate::host::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            let _ = emit_handle.emit("security-policy-reset-required", status);
        });
    }

    // Cold-start deep link: an `ed2k://` link or `.emulecollection`
    // file that launched Ember arrives in our own process args. Buffer
    // it now (AppState is managed above) — the frontend drains the
    // buffer once it mounts the deep-link handler. Done after
    // `app.manage` so `dispatch_deep_links` can reach the buffer. An
    // update restart carries the replaced process's args, whose links
    // were offered then.
    #[cfg(feature = "desktop")]
    {
        let args: Vec<String> = std::env::args().collect();
        let payloads = auto_update::resume::without_replayed_links(
            &app_handle,
            commands::deeplink::extract_deep_link_payloads(&args),
        );
        if !payloads.is_empty() {
            commands::deeplink::dispatch_deep_links(&app_handle, payloads);
        }
    }

    #[cfg(feature = "desktop")]
    {
        session_end::watch(app);

        // System tray icon. Rendered unconditionally so users who pick
        // "Minimize to Tray" (or the saved `tray` behavior) always have
        // a way back into the running app — without this, hiding the
        // window would orphan the process. The menu also exposes an
        // explicit Quit entry that routes through `app.exit(0)` so the
        // existing `RunEvent::Exit` shutdown sequence still runs.
        let tray_menu = build_tray_menu(app, None)?;

        let tray_icon = app
            .default_window_icon()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing default window icon for tray"))?;

        let tray_result = TrayIconBuilder::with_id("main")
            .icon(tray_icon)
            .tooltip("Ember")
            .menu(&tray_menu)
            // Default to "the menu shows on left-click" so users who
            // can't right-click (touchscreens, accessibility tools)
            // can still get to Show/Quit. Linux ignores this flag.
            .show_menu_on_left_click(false)
            .on_menu_event(|app, event| match event.id.as_ref() {
                "tray_show" => {
                    commands::chat_window::set_chat_window_visible(app, true);
                    if let Some(window) = app.get_webview_window("main") {
                        let _ = window.unminimize();
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
                auto_update::silent::TRAY_CANCEL_ID => {
                    crate::host::async_runtime::spawn(auto_update::silent::postpone());
                }
                finish_action::TRAY_CANCEL_ID => {
                    finish_action::cancel_finish_action(app.clone());
                }
                "tray_pause_all" | "tray_resume_all" => {
                    let pause = event.id.as_ref() == "tray_pause_all";
                    let app = app.clone();
                    crate::host::async_runtime::spawn(async move {
                        let Some(state) = app.try_state::<AppState>() else {
                            return;
                        };
                        let result = if pause {
                            commands::transfers::pause_all_transfers(app.clone(), state).await
                        } else {
                            commands::transfers::resume_all_transfers(app.clone(), state).await
                        };
                        if let Err(error) = result {
                            tracing::warn!("Tray pause/resume all failed: {error}");
                        }
                    });
                }
                "tray_alt_speed" => {
                    let app = app.clone();
                    crate::host::async_runtime::spawn(async move {
                        let Some(state) = app.try_state::<AppState>() else {
                            return;
                        };
                        let patch = commands::settings::QuickLimitsPatch {
                            alt_speed_enabled: Some(!tray::alt_speed_checked()),
                            ..Default::default()
                        };
                        if let Err(error) =
                            commands::settings::apply_quick_limits(&app, &state, patch).await
                        {
                            tracing::warn!("Tray alternative speed toggle failed: {error}");
                        }
                        // The OS flips a check item on click by itself; put it back
                        // in step with what was actually saved.
                        auto_update::silent::rebuild_tray_menu(&app);
                    });
                }
                "tray_quit" => commands::settings::exit_app(app),
                _ => {}
            })
            .on_tray_icon_event(|tray, event| {
                // Single left-click reveals the window. The double-click
                // event is platform-conditional (macOS doesn't fire it),
                // so we settle for the click-up flavor of the single
                // click which is universal.
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    let app = tray.app_handle();
                    commands::chat_window::set_chat_window_visible(app, true);
                    if let Some(window) = app.get_webview_window("main") {
                        let _ = window.unminimize();
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
            })
            .build(app);
        let tray_available = tray_result.is_ok();
        if let Err(e) = tray_result {
            // No session bus / AppIndicator host (WSL, some live sessions,
            // GNOME without the extension). Failing `setup` here would
            // never show a window.
            #[cfg(target_os = "linux")]
            {
                tracing::warn!(
                    "System tray unavailable ({e}); close-to-tray will not have an icon"
                );
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(e.into());
            }
        }
        tray::note_built(tray_available);

        // The window is created hidden (`tauri.conf.json`) and shown here,
        // once the tray exists, so a session an update restart left in the
        // tray comes back there instead of flashing onto the desktop. The
        // "launch maximized" preference is applied here too: it is a
        // launch-time preference, so toggling it in Settings only changes
        // how the *next* launch opens.
        let launch_window = resume_window.or_else(|| {
            window_state::for_launch(
                settings
                    .remember_window_position
                    .then(|| window_state::load(&data_dir))
                    .flatten(),
                settings.launch_maximized,
                login_launch::launched_at_login() && settings.start_hidden_at_login,
            )
        });
        auto_update::resume::show_main_window(
            &app_handle,
            launch_window.as_ref(),
            tray::reachable(),
            settings.launch_maximized,
        );
        login_launch::reconcile_at_launch(&app_handle, settings.launch_at_login);
        auto_update::silent::spawn(app_handle.clone());
    }

    let index_clone = local_index.clone();
    let shared_folders = settings.shared_folders.clone();
    let startup_allowlists = sharing::indexer::discovery_lists(
        &settings.pending_folder_allowlists,
        &settings.withheld_folder_files,
    );
    let startup_scanning = scanning_count.clone();
    let startup_scan_coordination = scan_coordination.clone();
    let csf = cached_shared_files.clone();
    let startup_app = app_handle.clone();
    let net_tx = startup_network_tx;
    let startup_cancel_flags = hash_cancel_flags.clone();
    let startup_fresh_part_hashes = fresh_part_hashes.clone();
    commands::sharing::STARTUP_LIBRARY_LOADING.store(true, std::sync::atomic::Ordering::Release);
    let startup_scan_handle = crate::host::async_runtime::handle().inner().spawn(async move {
        // However the scan ends, the index stops being a partial one.
        struct LibraryLoaded;
        impl Drop for LibraryLoaded {
            fn drop(&mut self) {
                commands::sharing::STARTUP_LIBRARY_LOADING
                    .store(false, std::sync::atomic::Ordering::Release);
            }
        }
        let library_loaded = LibraryLoaded;
        if shared_folders.is_empty() {
            info!("Indexed 0 files from 0 shared folders");
            let _ = net_tx.send(network::NetworkCommand::StartupLibraryIndexed).await;
            return;
        }
        // Held for the whole scan and released when this task ends. It is
        // deliberately not handed to the hash-timeout drain: that drain
        // can block indefinitely on a stuck read, and passing the lease
        // to it would wedge every later reload.
        let _coordination_guard = startup_scan_coordination.clone().lock_owned().await;

        struct StartupScanGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl Drop for StartupScanGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        startup_scanning.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let scan_guard = StartupScanGuard(startup_scanning.clone());
        let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        startup_cancel_flags.write().await.insert("__startup__".to_string(), cancel_flag.clone());

        let discovery_handles: Vec<_> = shared_folders
            .iter()
            .map(|folder| {
                let f = folder.clone();
                // A persisted cursor describes a partial live scan.
                // Startup begins with an empty index, so resuming at a
                // later page would make every earlier page disappear
                // until another full cycle completes. Start each cold
                // scan at the first page; successful startup persists
                // a fresh cursor for the next live reload.
                let cursor: Option<String> = None;
                let scope =
                    sharing::indexer::DiscoveryScope::for_root(&f, &startup_allowlists);
                (
                    folder.clone(),
                    tokio::task::spawn_blocking(move || {
                        match FileIndexer::refuse_unapproved_root(&f) {
                            Some(refused) => (true, false, refused),
                            None => {
                                let turn = sharing::disk::walk_turn(std::path::Path::new(&f));
                                let _walking = turn.lock().unwrap_or_else(|e| e.into_inner());
                                let result = FileIndexer::discover_pages_in(
                                    &f,
                                    cursor.as_deref(),
                                    scope.as_ref(),
                                );
                                let gone = result.saw_nothing()
                                    && sharing::indexer::folder_gone_from_present_volume(
                                        std::path::Path::new(&f),
                                    );
                                (false, gone, result)
                            }
                        }
                    }),
                )
            })
            .collect();
        // Read while the folders are walked; nothing below needs it sooner.
        let known_path =
            storage::paths::resolve_data_dir_with_app(&startup_app).join("known.met");
        let known_load = tokio::task::spawn_blocking(move || {
            let known_list = storage::known_files::KnownFileList::load_at_startup(&known_path);
            if !known_list.was_read_in_full() {
                storage::known_files::note_unread_at_startup();
            }
            // The per-file `effective_shared` calls below would
            // otherwise wait out the share-intent migration on this
            // runtime worker.
            storage::share_intent::wait_until_initialized();
            known_list
        });
        let mut all_discovered: Vec<crate::types::FileInfo> = Vec::new();
        let mut startup_cursor_updates = std::collections::HashMap::new();
        // Not walked until re-approved, so not filled in from known.met
        // either: what is at the path now is not what was approved.
        let mut refused_roots: Vec<String> = Vec::new();
        // Read nothing of: a drive not plugged in, a share offline.
        let mut unreachable_roots: Vec<String> = Vec::new();
        // Inside a share that was read, and could not be listed themselves.
        let mut unreadable_folders: Vec<String> = Vec::new();
        for (folder, handle) in discovery_handles {
            match handle.await {
                Ok((refused, gone, result)) => {
                    if refused {
                        refused_roots.push(folder);
                        continue;
                    }
                    // An unreachable folder (a drive not plugged in)
                    // says nothing about where its paging stood; a
                    // `None` here erased the cursor it had. One deleted
                    // from a drive that is there has nothing to keep
                    // rows for, or they would be announced every session.
                    if result.saw_nothing() {
                        if !gone {
                            unreachable_roots.push(folder);
                        }
                        continue;
                    }
                    if result.reached_file_cap() {
                        tracing::warn!(
                            "Startup discovery reached the per-folder file cap; some files will wait for a later scan"
                        );
                        startup_app
                            .state::<AppState>()
                            .library_scan_truncated
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                        let _ = startup_app.emit(
                            "shared-files-scan-truncated",
                            serde_json::json!({ "folder": "startup", "limit": 100_000 }),
                        );
                    }
                    startup_cursor_updates.insert(folder, result.next_cursor);
                    // What a folder that could not be listed holds is unknown,
                    // not gone, as for a whole share that is away.
                    unreadable_folders.extend(result.unreadable);
                    all_discovered.extend(result.files);
                }
                Err(e) => {
                    tracing::error!("discover_directory panicked for folder: {e}");
                    // The rest of the library still loads; this folder
                    // is simply missing from it, and the user is told.
                    let _ = startup_app.emit(
                        "shared-folder-scan-failed",
                        serde_json::json!({ "folder": folder }),
                    );
                }
            }
        }

        // A Stop during the walk still lets last session's files into
        // the index: only hashing is skipped (see `was_cancelled`).
        // Returning here left the Library empty with the loading flag
        // cleared, and a feed saved or published then dropped every
        // item as gone.
        let cancelled_in_discovery = cancel_flag.load(std::sync::atomic::Ordering::Relaxed);
        if cancelled_in_discovery {
            info!("Startup hashing cancelled during discovery; indexing known files only");
        }

        let known_list = match known_load.await {
            Ok(known_list) => known_list,
            Err(e) => {
                tracing::error!("Startup known.met load panicked: {e}");
                startup_cancel_flags.write().await.remove("__startup__");
                let _ = startup_app.emit("file-hash-progress", serde_json::json!({ "done": true, "current": 0, "total": 0, "file_name": "" }));
                return;
            }
        };

        let mut files_to_hash: Vec<crate::types::FileInfo> = Vec::new();
        // Rows wanting only a digest repair are deliberately *not*
        // accumulated here. They are already servable, so they stay out
        // of `files_to_hash` — a cold start is not a full re-read of the
        // library — and the background pass is handed `all_discovered`
        // itself once the scan has finished with the drives. Collecting
        // them separately meant cloning a whole `FileInfo` per row and
        // holding both copies until the pass drained, which on the run
        // that matters most (first launch after an upgrade, library big
        // enough to paginate) is the entire share resident twice.
        // `queue_hash_top_up` applies the same `wants_hash_top_up`
        // predicate and narrows to the few columns the pass reads, so
        // the list it builds is the same one — minus the rows the
        // shared-folder retain below drops, which have no business
        // costing a whole-file read.
        // Paths with no known.met record at all — genuinely new to
        // this library, as opposed to a previously-shared file that's
        // merely being rediscovered. Only these should inherit a
        // shared folder's *current* default priority below; a file
        // that already has a persisted priority keeps it even if the
        // folder default has since changed, matching `set_file_priority`'s
        // per-file-override contract.
        let mut new_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
        let known_lookup = known_list.name_size_lookup();
        for file in &mut all_discovered {
            if let Some(record) = known_list.find_by_path_and_meta_in(
                &known_lookup,
                &file.path,
                file.size,
                file.modified_at,
            ) {
                let hash = hex::encode(record.file_hash);
                file.id = hash.clone();
                file.hash = hash;
                file.aich_hash = record.aich_hash.clone();
                file.ember_file_hash = record.ember_file_hash.clone();
                // Restore the per-file priority and shared/unshared
                // choice from known.met. Without this, every cold
                // start silently reset custom priorities to "normal"
                // and re-shared files the user had explicitly
                // unshared.
                file.priority = storage::known_files::priority_u8_to_str(record.upload_priority).to_string();
                file.shared = storage::share_intent::effective_shared(
                    &record.file_hash,
                    record.is_shared,
                );
                // Same reasoning for the friends-only scope: losing it
                // on a cold start would republish a file the user had
                // deliberately kept off the open network.
                file.friends_only = record.friends_only;
                file.alltime_requests = record.all_time_requested;
                file.alltime_accepted = record.all_time_accepted;
                file.alltime_transferred = record.all_time_transferred;
                // Restore the last-known Peers count so the Library
                // doesn't show 0 until the next 60s source-count sync.
                file.complete_sources = record.complete_sources;
                // A matched record short-circuits hashing unless it
                // still wants a one-time repair, and both repairs go to
                // the same background pass. Kept in step with
                // `resolve_from_known`, which documents the reasoning:
                //
                // - an empty AICH root (v2 migration, or a file such as
                //   a completed download that arrived without one) is
                //   eD2k recovery data. Valuable, but it costs a
                //   downloader one re-fetched part rather than one
                //   re-fetched block, and only once something is
                //   actually corrupt — not worth blocking a scan that
                //   would otherwise re-read the whole share.
                // - empty ember_file_hash is an Ember-only extra that
                //   lets a downloader double-check the whole file.
                //
                // The row is fully servable without either, so it keeps
                // its content-hash id and enters the index as an
                // ordinary entry. ed2k comes out identical either way;
                // only the missing digests are filled.
            } else {
                commands::sharing::carry_scope_at_path(file, &known_list);
                if file.priority == "normal" {
                    new_paths.insert(crate::search::index::normalize_path_key(&file.path));
                }
                files_to_hash.push(file.clone());
            }
        }
        // Before any hashing starts, so a log from a launch that
        // re-hashes says why even if the user stops it partway.
        {
            let found = all_discovered.len();
            let matched = found - files_to_hash.len();
            let records = known_list.file_count();
            let shift = if files_to_hash.is_empty() {
                None
            } else {
                known_list.time_shift_summary(
                    files_to_hash.iter().map(|f| (f.name.as_str(), f.size, f.modified_at)),
                )
            };
            match shift {
                Some(shift) => info!(
                    "Startup scan: {found} files found, {matched} matched in known.met \
                     ({records} records), {} to hash; {} of those match a known file by \
                     name and size but not by modification time ({} are off by {:+} s)",
                    files_to_hash.len(),
                    shift.files,
                    shift.common_count,
                    shift.common_delta_secs,
                ),
                None => info!(
                    "Startup scan: {found} files found, {matched} matched in known.met \
                     ({records} records), {} to hash",
                    files_to_hash.len(),
                ),
            }
        }

        let current_shared_folders = {
            let state = startup_app.state::<AppState>();
            let cfg = state.config.read().await;
            cfg.settings.shared_folders.clone()
        };
        all_discovered.retain(|file| {
            commands::sharing::file_in_shared_folders(&file.path, &current_shared_folders)
        });
        // A cursor page is intentionally partial. On a cold start the
        // index is empty, so retain previously completed pages from
        // known.met while the first page is rediscovered; otherwise a
        // large share (>100k files) loses every non-first-page row
        // until the user manually triggers enough reloads to cycle it
        // back in.
        //
        // A folder that could not be read at all keeps its rows the
        // same way, as one that goes offline mid-session does: it is
        // unavailable, not empty. Left out, its files looked gone once
        // the Library had loaded, and a feed saved or published then
        // dropped every item on it for good.
        let hydrate_paged = startup_cursor_updates.values().any(Option::is_some);
        if hydrate_paged || !unreachable_roots.is_empty() || !unreadable_folders.is_empty() {
            let hydration_unreachable = unreachable_roots.clone();
            let hydration_unreadable = unreadable_folders.clone();
            let mut known_paths = all_discovered
                .iter()
                .map(|file| crate::search::index::normalize_path_key(&file.path))
                .collect::<std::collections::HashSet<_>>();
            let hydration_records = known_list.all_records().cloned().collect::<Vec<_>>();
            let hydration_folders = current_shared_folders.clone();
            let hydration_refused = refused_roots.clone();
            let hydration_paths = known_paths.clone();
            let (hydration_allowlists, mut hydration_hidden) = {
                let state = startup_app.state::<AppState>();
                let cfg = state.config.read().await;
                let (allowlists, withheld) =
                    (&cfg.settings.pending_folder_allowlists, &cfg.settings.withheld_folder_files);
                (
                    crate::sharing::indexer::AllowlistOffers::with_withheld(allowlists, withheld),
                    crate::sharing::indexer::HiddenPaths::new(
                        hydration_folders.clone(),
                        &crate::sharing::indexer::discovery_lists(allowlists, withheld),
                    ),
                )
            };
            let hydrated_records = tokio::task::spawn_blocking(move || {
                hydration_records
                    .into_iter()
                    .filter(|record| {
                        if record.file_path.is_empty()
                            || hydration_paths.contains(
                                &crate::search::index::normalize_path_key(
                                    &record.file_path,
                                ),
                            )
                            || !commands::sharing::file_in_shared_folders(
                                &record.file_path,
                                &hydration_folders,
                            )
                            || hydration_refused.iter().any(|root| {
                                crate::security::path_within_dir(&record.file_path, root)
                            })
                        {
                            return false;
                        }
                        // Discovery walks a partly shared folder's list
                        // alone, so a record it does not offer is one
                        // left by an earlier share of the folder, and
                        // its flag in known.met may still say shared.
                        if !hydration_allowlists.offers(&record.file_path) {
                            return false;
                        }
                        // Re-apply discovery's exclusions. Hydration
                        // re-admits records without walking the tree, so
                        // a record written before one of these rules
                        // existed (the data-directory guard, `.bak`,
                        // `.migration-tmp`) would otherwise come straight
                        // back into the shared and announced index.
                        let record_path = std::path::Path::new(&record.file_path);
                        if crate::sharing::indexer::is_excluded_share_file_name(record_path)
                            || crate::sharing::indexer::under_private_receive_dir(
                                &hydration_folders,
                                record_path,
                            )
                            || crate::sharing::indexer::is_excluded_share_location(
                                record_path,
                            )
                        {
                            return false;
                        }
                        // As known.met last saw it: its drive cannot
                        // say otherwise until it is back, and the
                        // first walk that reads it reconciles the rows.
                        if hydration_unreachable
                            .iter()
                            .any(|root| crate::security::path_within_dir(&record.file_path, root))
                        {
                            return true;
                        }
                        // Its drive is there, so what the walk leaves out
                        // can be told and is.
                        if hydration_unreadable
                            .iter()
                            .any(|folder| crate::security::path_within_dir(&record.file_path, folder))
                        {
                            return !hydration_hidden.hides(record_path);
                        }
                        if !hydrate_paged {
                            return false;
                        }
                        let metadata = match std::fs::symlink_metadata(&record.file_path)
                        {
                            Ok(metadata)
                                if metadata.file_type().is_file()
                                    && !metadata.file_type().is_symlink() =>
                            {
                                metadata
                            }
                            _ => return false,
                        };
                        if crate::sharing::indexer::is_online_only(&metadata)
                            || hydration_hidden.hides(record_path)
                        {
                            return false;
                        }
                        let modified_at = metadata
                            .modified()
                            .ok()
                            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|duration| duration.as_secs() as i64)
                            .unwrap_or(0);
                        metadata.len() == record.file_size
                            && modified_at == record.modified_at
                    })
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap_or_default();
            for record in hydrated_records {
                let record_path_key =
                    crate::search::index::normalize_path_key(&record.file_path);
                if record.file_path.is_empty()
                    || !commands::sharing::file_in_shared_folders(
                        &record.file_path,
                        &current_shared_folders,
                    )
                    || known_paths.contains(&record_path_key)
                {
                    continue;
                }
                known_paths.insert(record_path_key);
                let hash = hex::encode(record.file_hash);
                let extension = std::path::Path::new(&record.file_path)
                    .extension()
                    .map(|extension| extension.to_string_lossy().to_string())
                    .unwrap_or_default();
                let folder = std::path::Path::new(&record.file_path)
                    .parent()
                    .map(|parent| parent.to_string_lossy().to_string())
                    .unwrap_or_default();
                let hydrated = crate::types::FileInfo {
                    id: hash.clone(),
                    name: record.file_name.clone(),
                    path: record.file_path.clone(),
                    size: record.file_size,
                    hash,
                    aich_hash: record.aich_hash.clone(),
                    ember_file_hash: record.ember_file_hash.clone(),
                    extension,
                    modified_at: record.modified_at,
                    priority: storage::known_files::priority_u8_to_str(
                        record.upload_priority,
                    )
                    .to_string(),
                    requests: 0,
                    accepted: 0,
                    bytes_transferred: 0,
                    alltime_requests: record.all_time_requested,
                    alltime_accepted: record.all_time_accepted,
                    alltime_transferred: record.all_time_transferred,
                    complete_sources: record.complete_sources,
                    folder,
                    shared: storage::share_intent::effective_shared(
                        &record.file_hash,
                        record.is_shared,
                    ),
                    friends_only: record.friends_only,
                    shared_kad: false,
                    shared_ed2k: false,
                    shared_ember: false,
                };
                // A hydrated row is a full member of the index — it is
                // served, searched and published like any other — so it
                // wants the same one-time repairs, and the discovery
                // loop above never saw it to ask. Leaving it out made a
                // paginated library's migration stall at page one: the
                // rows the cursor had not reached kept their empty AICH
                // root or digest until the user happened to trigger
                // enough reloads to cycle them back into a discovery
                // page, which on a library large enough to paginate is
                // exactly the user least likely to be doing that by
                // hand.
                //
                // Handing the whole library to the pass rather than one
                // page of it is affordable because the pass is not
                // paginated in the first place: it works at a duty
                // cycle, stands aside for real scans, checkpoints as it
                // goes and resumes where it stopped. Its cost is set by
                // the drives, not by how much is queued.
                all_discovered.push(hydrated);
            }
        }

        let (
            folder_priorities,
            pending_share_states,
            pending_file_priorities,
            pending_friends_only,
            pending_folder_allowlists,
            withheld_folder_files,
        ) = {
            let state = startup_app.state::<AppState>();
            let cfg = state.config.read().await;
            (
                cfg.settings.folder_priorities.clone(),
                cfg.settings.pending_share_states.clone(),
                cfg.settings.pending_file_priorities.clone(),
                cfg.settings.pending_friends_only.clone(),
                cfg.settings.pending_folder_allowlists.clone(),
                cfg.settings.withheld_folder_files.clone(),
            )
        };
        commands::sharing::apply_folder_allowlists(
            &mut all_discovered,
            &mut files_to_hash,
            &pending_folder_allowlists,
            &withheld_folder_files,
        );
        commands::sharing::withhold_unlisted_known_files(
            &mut all_discovered,
            &pending_folder_allowlists,
            &withheld_folder_files,
        );
        commands::sharing::apply_pending_intents(
            &mut all_discovered,
            &mut files_to_hash,
            &pending_share_states,
            &pending_file_priorities,
            &pending_friends_only,
        );
        {
            let mut index = index_clone.write().await;
            index.add_files(all_discovered.clone());
            // Apply each shared folder's default upload priority so
            // newly discovered files (files with no known.met record —
            // never seen before, or added while the app was closed)
            // inherit eMule-style per-directory priority. Restricted to
            // `new_paths` so this doesn't clobber a per-file priority
            // that was just restored from known.met above for a file
            // that was already known.
            for (folder, priority) in &folder_priorities {
                index.set_priority_under_folder_for_paths(folder, priority, &new_paths);
            }
            // An explicit priority selected while this path was
            // pending wins over its folder default — but only for
            // paths that are actually pending in THIS pass. Applying
            // the map index-wide would override the priority just
            // restored from known.met for already-hashed files (a
            // stale intent would make the user's later choice
            // permanently un-stickable across restarts).
            let pending_priority_paths: std::collections::HashSet<String> = files_to_hash
                .iter()
                .map(|f| crate::search::index::normalize_path_key(&f.path))
                .collect();
            for (path, priority) in &pending_file_priorities {
                if pending_priority_paths
                    .contains(&crate::search::index::normalize_path_key(path))
                {
                    index.set_file_priority_by_path(path, priority);
                }
            }
            // As queued, for telling one set while it hashes from these.
            for file in &mut files_to_hash {
                if let Some(row) = index.get_by_path(&file.path) {
                    file.priority = row.priority.clone();
                }
            }
        }
        commands::sharing::refresh_file_cache(&index_clone, &csf).await;
        // Every file known from last session is in the index now, with
        // its hash; only new ones wait for hashing.
        drop(library_loaded);
        let _ = net_tx.send(network::NetworkCommand::StartupLibraryIndexed).await;

        let _ = startup_app.emit("shared-files-changed", serde_json::json!({
            "phase": "discovered",
            "count": all_discovered.len(),
        }));

        let total_to_hash = files_to_hash.len();
        let mut hashed = 0usize;
        let mut last_cache_refresh = std::time::Instant::now();
        // Checkpoint recomputed hashes into known.met periodically so a
        // long hash pass (notably the one-time AICH migration re-hash)
        // resumes after a restart instead of starting from zero. Bounded
        // by both elapsed time and file count so the loss window stays
        // small whether files hash slowly (large) or quickly (many).
        let mut last_known_met_persist = std::time::Instant::now();
        let mut hashed_since_persist = 0usize;
        let mut was_cancelled = cancelled_in_discovery;

        // Same scheduler the folder-add and reload passes use: one read
        // at a time per physical drive, more only where a drive has
        // reported that its reads do not seek. A cold start on a
        // library spread over several drives used to hash strictly one
        // file at a time and leave every other drive idle — the same
        // waste the reload path was fixed for, on the path that runs
        // before anything else in the app works.
        // Paced like the scans' progress: one event per file flooded
        // the IPC bridge on a cold start of many small files.
        let mut hash_progress = commands::sharing::HashProgressEmitter::new(&files_to_hash);
        let mut pipeline = commands::sharing::HashLookahead::new(
            &files_to_hash,
            cancel_flag.clone(),
        );
        pipeline.log_plan("Startup hashing", total_to_hash);
        let mut unread = commands::sharing::UnreadFiles::default();
        // Every exit that cancels sets `was_cancelled` and breaks.
        while !was_cancelled {
            let started = match pipeline.next_started() {
                commands::sharing::NextHash::Ready(started) => started,
                // Every drive with work left is busy with a read this
                // pass did not start, most likely a download verifying
                // itself. Wait rather than pile on, and never mistake
                // it for the end of the queue.
                commands::sharing::NextHash::Busy => {
                    if cancel_flag.load(std::sync::atomic::Ordering::Relaxed) {
                        was_cancelled = true;
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    continue;
                }
                commands::sharing::NextHash::Done => break,
            };
            if cancel_flag.load(std::sync::atomic::Ordering::Relaxed) {
                info!("Startup hashing cancelled at {hashed}/{total_to_hash}");
                was_cancelled = true;
                // Claimed and already running: hand it to the drain or
                // its claim outlives the scan.
                pipeline.drain_started(started);
                break;
            }

            let file = &files_to_hash[started.index];
            let file_temp_id = file.id.clone();
            let hash_claim = started.claim;
            let mut hash_task = started.task;

            tracing::debug!("Startup hashing {}/{}: {}", hashed + 1, total_to_hash, file.name);

            hash_progress.emit(&startup_app, hashed + 1, total_to_hash, &file.name);

            let hash_result = commands::sharing::await_hash(
                &mut hash_task,
                &started.progress,
                &file.path,
                hash_claim,
            )
            .await;

            match hash_result {
                Ok(Ok(Ok((
                    ed2k_hash,
                    aich_hash,
                    part_hashes,
                    ember_file_hash,
                    hashed_size,
                    hashed_modified_at,
                )))) => {
                    tracing::debug!("Startup hash complete: {} -> {}", file.name, &ed2k_hash[..ed2k_hash.len().min(8)]);
                    let mut updated = file.clone();
                    updated.id = ed2k_hash.clone();
                    updated.hash = ed2k_hash;
                    updated.aich_hash = aich_hash;
                    updated.ember_file_hash = ember_file_hash;
                    updated.size = hashed_size;
                    updated.modified_at = hashed_modified_at;
                    commands::sharing::restore_known_hash_flags(&mut updated, &known_list);
                    let still_shared = {
                        let state = startup_app.state::<AppState>();
                        let cfg = state.config.read().await;
                        commands::sharing::file_in_shared_folders(&updated.path, &cfg.settings.shared_folders)
                    };
                    // Keep the combined-pass handoff only after the
                    // completed row is committed. A cancellation can
                    // remove the pending row after hashing, leaving no
                    // reconciliation path to drain an early insert.
                    let fresh_handoff = still_shared
                        .then(|| {
                            commands::sharing::fresh_part_hash_handoff(
                                &updated.hash,
                                part_hashes,
                            )
                        })
                        .flatten();
                    let finalized = {
                        let mut idx = index_clone.write().await;
                        if !cancel_flag.load(std::sync::atomic::Ordering::Relaxed) && still_shared {
                            // Keep any explicit share/priority choice
                            // made while this row was pending. A
                            // removed pending row must not return just
                            // because its hash computation finished.
                            idx.finalize_pending_hash_queued_as(
                                &file_temp_id,
                                updated.clone(),
                                commands::sharing::queued_priority(file, &pending_file_priorities),
                            )
                            .is_some()
                        } else if still_shared {
                            // Cancelled. A re-hash row is already
                            // servable and keeps its place; only an
                            // unhashed row is discarded.
                            idx.abandon_hash_placeholder(&file_temp_id);
                            false
                        } else {
                            // No longer under a shared folder, so the
                            // row goes whatever kind it is.
                            idx.remove_file_by_id(&file_temp_id);
                            false
                        }
                    };
                    commands::sharing::cache_fresh_part_hash_handoff(
                        &startup_fresh_part_hashes,
                        finalized,
                        fresh_handoff,
                    )
                    .await;
                    if !cancel_flag.load(std::sync::atomic::Ordering::Relaxed) && still_shared {
                        hashed += 1;
                    }
                    if !cancel_flag.load(std::sync::atomic::Ordering::Relaxed)
                        && still_shared
                        && last_cache_refresh.elapsed() >= std::time::Duration::from_secs(5)
                    {
                        commands::sharing::refresh_file_cache(&index_clone, &csf).await;
                        last_cache_refresh = std::time::Instant::now();
                    }
                    // Fold freshly hashed AICH roots into known.met so an
                    // interrupted pass resumes where it left off. A
                    // SharedFilesChanged reconcile copies the index's new
                    // roots into the network task's known.met (preserving
                    // cumulative counters); its periodic + shutdown save
                    // then flush them to disk.
                    if !cancel_flag.load(std::sync::atomic::Ordering::Relaxed)
                        && still_shared
                    {
                        hashed_since_persist += 1;
                        if hashed_since_persist >= 500
                            || last_known_met_persist.elapsed()
                                >= std::time::Duration::from_secs(30)
                        {
                            // Waited out again even when it failed: the network
                            // holds the ack while it waits to go online, and
                            // asking after every file made each one wait too.
                            let _ = reconcile_shared_files(&net_tx).await;
                            last_known_met_persist = std::time::Instant::now();
                            hashed_since_persist = 0;
                        }
                    }
                    commands::sharing::release_in_flight_hash(&file.path, hash_claim);
                }
                Ok(Ok(Err(e))) => {
                    if commands::sharing::is_hash_cancellation(&e, &cancel_flag) {
                        info!("Startup hashing cancelled mid-file");
                        was_cancelled = true;
                        let mut idx = index_clone.write().await;
                        idx.abandon_hash_placeholder(&file_temp_id);
                        drop(idx);
                        commands::sharing::release_in_flight_hash(&file.path, hash_claim);
                        break;
                    }
                    tracing::warn!("Startup hash failed for {}: {e}", file.name);
                    unread.note(&index_clone, file, &file_temp_id).await;
                    commands::sharing::release_in_flight_hash(&file.path, hash_claim);
                }
                Ok(Err(e)) => {
                    tracing::error!("Startup hash task panicked for {}: {e}", file.name);
                    let mut idx = index_clone.write().await;
                    idx.abandon_hash_placeholder(&file_temp_id);
                    drop(idx);
                    commands::sharing::release_in_flight_hash(&file.path, hash_claim);
                }
                Err(commands::sharing::HashStalled) => {
                    // One stuck file must not end the scan. Cancelling the
                    // whole pass here and dropping the pending rows made
                    // every file after this one silently un-indexed, and
                    // it recurred on every launch because the queue is
                    // walked in a stable order — the same failure the
                    // "leaving pending for retry" behaviour was written to
                    // prevent. Leave the row pending and move on.
                    tracing::warn!(
                        "Startup hash of {} read nothing for {} min (file may be on cloud storage or locked); leaving pending for retry",
                        file.name,
                        commands::sharing::HASH_STALL_TIMEOUT.as_secs() / 60
                    );
                    // Drain the abandoned blocking hash and release its
                    // claim only once it really ends. It must hold no
                    // scan lease: the read may be stuck in the kernel
                    // where the cancel flag cannot reach it, and holding
                    // the coordination/scan guards across that wait
                    // would block every later reload and stall shutdown
                    // for the rest of the session.
                    let timed_out_name = file.name.clone();
                    let timed_out_path = file.path.clone();
                    // Keep the drive spoken for until the abandoned
                    // read really ends; otherwise the look-ahead sees
                    // the device as free and stacks another read on
                    // top of the one still running.
                    let orphan_device = sharing::disk::note_external_read_for_key(
                        pipeline.device_key(started.device),
                    );
                    tokio::spawn(async move {
                        let _orphan_device = orphan_device;
                        if let Err(error) = hash_task.await {
                            tracing::warn!(
                                "Timed-out startup hash task for {timed_out_name} failed while draining: {error}"
                            );
                        }
                        commands::sharing::release_in_flight_hash(
                            &timed_out_path,
                            hash_claim,
                        );
                    });
                    continue;
                }
            }
        }
        // Cancelling leaves the look-ahead window full of claimed,
        // still-running hashes; hand them off to drain rather than
        // stranding their claims for the length of the lease.
        pipeline.abandon();
        // A file another pass still held was never hashed here, so this
        // page is unfinished and nothing may be reconciled away on the
        // strength of it. One that failed or stalled is retried by the
        // next walk of the page; see the reload loop.
        let page_complete = pipeline.skipped() == 0;

        {
            let mut idx = index_clone.write().await;
            if was_cancelled {
                idx.remove_pending_files();
            }
            idx.rebuild();
        }

        if !was_cancelled && page_complete {
            let app_state = startup_app.state::<AppState>();
            // Startup always rescans page 1, so its cursor must never
            // move a reload's further-advanced cursor backward.
            match commands::sharing::persist_scan_cursors(
                &app_state,
                &startup_cursor_updates,
                true,
            )
            .await
            {
                // The later pages came back from known.met, which has
                // nothing added to them while Ember was closed; only a
                // walk finds that. Queued like a reload's own pages.
                Ok(()) if startup_cursor_updates.values().any(Option::is_some) => {
                    commands::sharing::schedule_chained_scan_page(
                        startup_app.clone(),
                        commands::sharing::MAX_CHAINED_SCAN_PAGES - 1,
                    )
                    .await;
                }
                Ok(()) => {}
                Err(error) => tracing::warn!(
                    "Startup shared-folder pages were indexed but scan cursors were not saved: {error}"
                ),
            }
        }
        commands::sharing::refresh_file_cache(&index_clone, &csf).await;

        if !was_cancelled {
            let all_hashed: Vec<_> = index_clone.read().await.all_files().iter()
                .filter(|f| !f.hash.is_empty())
                .cloned()
                .collect();
            if !all_hashed.is_empty() {
                if let Err(e) = net_tx.send(network::NetworkCommand::AnnounceFiles { files: all_hashed }).await {
                    tracing::warn!("Failed to send initial file announcement: {e}");
                }
            }
        }

        drop(scan_guard);
        startup_cancel_flags.write().await.remove("__startup__");
        let reconciled = reconcile_shared_files(&net_tx).await;
        if let Err(error) = &reconciled {
            // The network saves what was hashed and applies the rest once it
            // is online (`start_network`).
            if error == network::RECONCILED_BEFORE_START {
                tracing::info!("Startup shared-file reconciliation: {error}");
            } else if net_bind::binding() == net_bind::Binding::Unavailable {
                tracing::info!("Startup shared-file reconciliation runs once the chosen network interface is connected");
            } else {
                tracing::warn!("Startup shared-file reconciliation failed: {error}");
            }
        } else if !was_cancelled {
            // known.met now owns everything hashed this pass — sweep
            // handed-off (or stale pre-fix) pending intents so they
            // can't re-apply share/priority flips on a later rehash.
            let app_state = startup_app.state::<AppState>();
            commands::sharing::prune_pending_intents_for_hashed(&app_state).await;
        }
        if !was_cancelled {
            unread.report(&startup_app);
            // Last, and only once the scan has let go of the drives.
            commands::sharing::queue_hash_top_up(
                startup_app.clone(),
                &all_discovered,
            )
            .await;
        }
        let _ = startup_app.emit("file-hash-progress", serde_json::json!({
            "current": total_to_hash,
            "total": total_to_hash,
            "file_name": "",
            "done": true,
        }));
        let from_known = all_discovered.len().saturating_sub(total_to_hash);
        info!(
            "Indexed {} files from {} shared folders ({} from known.met, {} hashed)",
            index_clone.read().await.file_count(),
            shared_folders.len(),
            from_known,
            hashed,
        );
    });
    {
        let state = app_handle.state::<AppState>();
        crate::host::async_runtime::handle()
            .block_on(state.register_background_scan(startup_scan_handle));
    }

    let net_handle = app_handle.clone();
    let net_index = local_index.clone();
    let net_fresh_part_hashes = fresh_part_hashes.clone();
    let net_db = db.clone();
    let net_transfers = transfer_manager.clone();
    let net_bw = bandwidth_limiter.clone();
    let bw_limiter = bandwidth_limiter.clone();
    let bw_shutdown_spawn = bw_shutdown.clone();
    let bw_rtt = uss_rtt_queue.clone();
    let bw_uss_flag = uss_enabled_flag.clone();
    let net_spam = spam_filter.clone();
    let net_comments = comment_manager.clone();
    let net_identity = identity.clone();
    let net_security_policy = security_policy.clone();
    let net_handle_err = app_handle.clone();
    #[cfg(feature = "server")]
    let net_shutting_down = bw_shutdown.clone();
    #[cfg(feature = "server")]
    let net_started = std::time::Instant::now();
    crate::host::async_runtime::spawn(async move {
        // `catch_unwind` because a panic here is not survivable in the
        // way an `Err` is: it unwinds straight past the reporting below,
        // so the UI is never told and every later poll keeps succeeding
        // off the last cached snapshot. The user sees a frozen-but-
        // plausible network view instead of an error. Release builds set
        // `overflow-checks`, and this loop does arithmetic on lengths and
        // offsets taken from ed2k, KAD and Ember frames, so an overflow
        // panic on hostile input is exactly the case to contain.
        let outcome = std::panic::AssertUnwindSafe(network::start_network(
            network::NetworkDeps {
                app_handle: net_handle,
                cmd_rx: network_rx,
                settings,
                identity: net_identity,
                security_policy: net_security_policy,
                local_index: net_index,
                fresh_part_hashes: net_fresh_part_hashes,
                db: net_db,
                orphan_disposal,
                transfer_manager: net_transfers,
                bandwidth_limiter: net_bw,
                shared_peers: cached_peers_net,
                shared_stats: cached_stats_net,
                shared_contacts: cached_contacts_net,
                shared_searches: cached_searches_net,
                shared_servers: cached_servers_net,
                shared_connected_server: cached_connected_server_net,
                shared_transfer_stats: cached_transfer_stats_net,
                shared_files: cached_shared_files_net,
                upload_shared_folders,
                friend_hashes,
                mutual_friend_hashes,
                uss_rtt_queue,
                uss_enabled_flag,
                spam_filter: net_spam,
                comment_manager: net_comments,
            },
        ))
        .catch_unwind()
        .await;
        // Ended with nobody stopping Ember: it broke. Nobody may look at a
        // server's page for weeks, so emberd stops, and what started it
        // (systemd, Docker) starts it again. One that could not start, or
        // broke at once, stays up, so that the page can be used to put it
        // right: it would only fail the same way, over and over.
        #[cfg(feature = "server")]
        let broke = !matches!(outcome, Ok(Err(_)))
            && net_started.elapsed() > std::time::Duration::from_secs(5 * 60)
            && !net_shutting_down.load(std::sync::atomic::Ordering::Acquire);
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::error!("Network error: {e}");
                // The full error chain can contain IPs, peer IDs, paths,
                // and low-level socket diagnostics we don't want to leak
                // to the UI (it's shown verbatim). Log the rich version
                // for diagnostics and send a redacted, user-facing summary.
                let redacted = crate::security::redact_fatal_error(&e);
                app_state::report_network_fatal(&net_handle_err, redacted);
            }
            Err(_panic) => {
                // Location and payload are already in the log via the
                // panic hook installed at startup; the payload itself can
                // carry peer data, so it is not forwarded to the UI.
                tracing::error!(
                    "Network task panicked; networking is stopped until restart"
                );
                app_state::report_network_fatal(
                    &net_handle_err,
                    crate::commands::errors::coded(
                        "network_task_panicked",
                        "The network service stopped unexpectedly. \
                         Restart Ember to reconnect; see logs for details.",
                    ),
                );
            }
        }
        shutdown_complete_net.store(true, std::sync::atomic::Ordering::Release);
        #[cfg(feature = "server")]
        if broke {
            tracing::error!("The network stopped by itself; stopping emberd so that it is started again");
            net_handle_err.exit(1);
        }
    });
    // Same containment as the network task above, and for the same
    // reason: the release profile enables `overflow-checks`, so
    // arithmetic reachable from a configured limit or a peer-fed RTT
    // sample panics rather than wrapping. Uncontained, that panic drops
    // `RefillAliveGuard`, which flips `refill_alive` so every
    // `acquire_upload`/`acquire_download` caller aborts its transfer —
    // the whole session's rate-limited traffic, with nothing in the UI
    // to explain it. The guard still does its job here; this just adds
    // the log line and the user-facing notice that were missing.
    let refill_handle = app_handle.clone();
    crate::host::async_runtime::spawn(async move {
        let outcome = std::panic::AssertUnwindSafe(bandwidth::limiter::start_token_refill(
            bw_limiter,
            bw_shutdown_spawn,
            bw_rtt,
            bw_uss_flag,
        ))
        .catch_unwind()
        .await;
        if outcome.is_err() {
            // Payload withheld for the same reason as the network task.
            tracing::error!(
                "Token refill task panicked; rate-limited transfers are stopped until restart"
            );
            app_state::report_network_fatal(
                &refill_handle,
                crate::commands::errors::coded(
                    "bandwidth_refill_panicked",
                    "Bandwidth limiting stopped unexpectedly. \
                     Restart Ember to resume limited transfers; see logs for details.",
                ),
            );
        }
    });

    info!("Ember P2P application started");
    Ok(())
}
