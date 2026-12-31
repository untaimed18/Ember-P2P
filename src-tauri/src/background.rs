//! Once-a-second housekeeping that lives outside the network event loop.
//!
//! Jobs that all have to happen on a clock rather than in response to a
//! command:
//!
//! - **Bandwidth schedule.** A window opens at 23:00 with nobody at the
//!   keyboard, so the caps have to be re-resolved on a tick.
//! - **Sleep inhibitor.** Held while transfers are working, released when they
//!   stop — again with nobody watching.
//! - **Tray tooltip.** The one status surface available while the window is
//!   hidden.
//! - **Taskbar progress.** The download list as one bar on the taskbar button,
//!   red while something needs the user.
//! - **Low disk space.** A download drive running out of space is reported
//!   before downloads stop on it.
//!
//! Deliberately *not* folded into `network/mod.rs`'s `stats_timer`: nothing
//! here touches network state, and that loop's arms already run long enough
//! that adding a config read and two syscalls to them is how a UDP timer
//! starts slipping. This task only reads shared state — the config lock, the
//! transfer manager, the bandwidth limiter — and never sends a network command.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::FutureExt;
#[cfg(feature = "desktop")]
use tauri::window::{ProgressBarState, ProgressBarStatus};
use crate::host::{Emitter, Manager};

use crate::app_state::AppState;
use crate::bandwidth::{quota, schedule};
use crate::power::WakeLock;
use crate::sharing::manager::TransferManager;
use crate::types::{RuntimeStatus, TransferDirection, TransferHealth, TransferStatus};

/// How often the download drive's free space is read while downloads run.
const DISK_CHECK_EVERY: u32 = 30;

/// How often, in ticks, the day's upload count is written to disk. A crash
/// loses at most this much of the count, which errs toward uploading more,
/// never less; a clean exit writes it as well.
const QUOTA_SAVE_EVERY: u32 = 60;

/// Granularity of the upload count the UI is sent, so a busy upload does not
/// republish the status every second for a figure shown in gigabytes.
const PUBLISHED_UPLOAD_STEP: u64 = 10_000_000;

/// Bytes uploaded since local midnight, advancing the day's count to now.
fn uploaded_today(state: &AppState) -> u64 {
    let session_total = state.bandwidth_limiter.total_uploaded();
    state
        .upload_quota
        .lock()
        .observe(&quota::local_today(), session_total)
}

fn published_upload_count(bytes: u64) -> u64 {
    bytes - bytes % PUBLISHED_UPLOAD_STEP
}

/// Write the day's upload count if it moved since the last write: by a step
/// at least while Ember runs, by anything at all when `leaving`.
pub async fn save_upload_quota(app: &crate::host::AppHandle, state: &AppState, leaving: bool) {
    let session_total = state.bandwidth_limiter.total_uploaded();
    let pending = {
        let mut quota = state.upload_quota.lock();
        quota.observe(&quota::local_today(), session_total);
        quota.pending_save(session_total, if leaving { 0 } else { quota::SAVE_STEP })
    };
    let Some(bytes) = pending else {
        return;
    };
    let path = quota::path_in(&crate::storage::paths::resolve_data_dir_with_app(app));
    let written = bytes.clone();
    match tokio::task::spawn_blocking(move || quota::write(&path, &written)).await {
        Ok(Ok(())) => state.upload_quota.lock().note_saved(&bytes),
        Ok(Err(error)) => tracing::debug!("Could not save the day's upload count: {error}"),
        Err(error) => tracing::debug!("Could not save the day's upload count: {error}"),
    }
}
const MIB: u64 = 1024 * 1024;

/// Set when the main window gains focus. Whatever had failed has had a chance
/// to be seen, so the taskbar stops asking for attention over it.
static MAIN_WINDOW_FOCUSED: AtomicBool = AtomicBool::new(false);
/// Whether the main window has focus now. A download that fails while the
/// user is looking at Ember has been seen as it happened.
static MAIN_WINDOW_HAS_FOCUS: AtomicBool = AtomicBool::new(false);

pub fn note_main_window_focus(focused: bool) {
    MAIN_WINDOW_HAS_FOCUS.store(focused, Ordering::Release);
    if focused {
        MAIN_WINDOW_FOCUSED.store(true, Ordering::Release);
    }
}

/// Housekeeping cadence. One second matches the limiter's own speed tick, and
/// is the coarsest interval at which a schedule boundary still lands within a
/// second of the minute the user typed.
const TICK: Duration = Duration::from_secs(1);

/// Spawn the monitor. Call once, after `AppState` is managed.
///
/// Restarted rather than merely logged, because the loop carries no state worth
/// preserving — the four `Option`s inside it start unset precisely so the first
/// tick re-establishes the world — and because the consequences of it simply
/// stopping are all silent: the schedule is never re-resolved, so an open
/// throttle window's caps outlive it for the rest of the session; the sleep
/// inhibitor is never released; and the tray tooltip freezes on a stale rate.
/// The network task takes the same precaution (`lib.rs`), for the same reason:
/// the release profile enables `overflow-checks`, so arithmetic reachable from
/// hostile input panics rather than wrapping.
pub fn spawn(app: crate::host::AppHandle) {
    crate::host::async_runtime::spawn(async move {
        loop {
            let handle = app.clone();
            let result = std::panic::AssertUnwindSafe(run(handle))
                .catch_unwind()
                .await;
            if result.is_ok() {
                // `run` only returns when the app is shutting down.
                return;
            }
            // Payload and location are already in the log via the panic hook
            // installed at startup, and the payload can carry peer data — the
            // network task withholds it from its own line for that reason.
            tracing::error!("Background monitor panicked; restarting it");
            tokio::time::sleep(RESTART_DELAY).await;
        }
    });
}

/// Pause before restarting a panicked monitor, so a panic that reproduces every
/// tick cannot become a busy loop of panics.
const RESTART_DELAY: Duration = Duration::from_secs(5);

async fn run(app: crate::host::AppHandle) {
    let wake_lock = WakeLock::new();
    let sleep_inhibit_supported = wake_lock.is_running();

    // Every "last applied" value starts unset so the first tick establishes
    // the world rather than trusting that startup already matched it.
    let mut applied_limits: Option<(u64, u64)> = None;
    let mut quota_held = false;
    #[cfg(feature = "desktop")]
    let mut applied_tooltip: Option<String> = None;
    let mut holding_wake_lock = false;
    let mut applied_taskbar: Option<Taskbar> = None;
    // Failed downloads the user has had a chance to see; `None` until the
    // last session's rows are back, so those do not count as news.
    let mut failures_seen: Option<usize> = None;
    let mut disk = DiskWatch::default();
    let mut ticks: u32 = 0;

    let mut ticker = tokio::time::interval(TICK);
    // Skip, not Burst: after a runtime stall (or a machine resuming from the
    // sleep this task exists to defer) Burst would replay one iteration per
    // missed tick, and every one of them would re-resolve the same schedule
    // and re-emit the same status. Every timer in `network/mod.rs` is Skip for
    // the same reason.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        ticker.tick().await;

        // `try_state` rather than `state`: this task is spawned from `setup`
        // alongside everything else, and a panic here would take the
        // housekeeping down for the session rather than retrying next second.
        let Some(state) = app.try_state::<AppState>() else {
            continue;
        };

        ticks = ticks.wrapping_add(1);
        let (weekday, minute) = schedule::local_now();
        let uploaded_today = uploaded_today(&state);
        let (resolved, quota_cap, prevent_sleep, alt_speed, low_disk_mb, download_folders) = {
            let config = state.config.read().await;
            (
                schedule::resolve_settings(&config.settings, weekday, minute),
                quota::cap(&config.settings, uploaded_today),
                config.settings.prevent_sleep_while_active,
                config.settings.alt_speed_enabled,
                config.settings.low_disk_warning_mb,
                config.settings.download_folders(),
            )
        };
        if quota_cap.is_some() != quota_held {
            if quota_cap.is_some() {
                tracing::info!(
                    "Daily upload quota reached ({uploaded_today} bytes today); uploads held to {} B/s until midnight",
                    quota_cap.unwrap_or_default()
                );
            } else if quota_held {
                tracing::info!("Daily upload quota no longer holds uploads (a new day, or a settings change)");
            }
            quota_held = quota_cap.is_some();
        }
        if ticks.is_multiple_of(QUOTA_SAVE_EVERY) {
            save_upload_quota(&app, &state, false).await;
        }

        // Only on change. `set_configured_limits` is idempotent, but it also
        // arbitrates with the USS controller, and re-running that arbitration
        // once a second for no reason is how a throttle starts flickering.
        let target = (
            quota::apply(resolved.max_upload_speed, quota_cap),
            resolved.max_download_speed,
        );
        if applied_limits != Some(target) {
            state
                .bandwidth_limiter
                .set_configured_limits(target.0, target.1);
            if let Some(previous) = applied_limits {
                // Not necessarily *caused* by the schedule: a settings save
                // changes the target too, and this tick is where the monitor
                // notices. So the line reports the new source rather than
                // claiming a cause it cannot know.
                tracing::info!(
                    "Effective bandwidth limits now up {} (was {}), down {} (was {}); source: {}{}",
                    target.0,
                    previous.0,
                    target.1,
                    previous.1,
                    if target.0 != resolved.max_upload_speed {
                        "daily upload quota".to_string()
                    } else if alt_speed {
                        "alternative limits".to_string()
                    } else {
                        resolved
                            .active
                            .as_ref()
                            .map(|rule| format!("schedule rule {}", rule.id))
                            .unwrap_or_else(|| "manual limits".to_string())
                    },
                    resolved
                        .download_ratio_cap
                        .map(|cap| format!(", download held to {}x upload", cap.ratio))
                        .unwrap_or_default(),
                );
            }
            applied_limits = Some(target);
        }

        let working = count_working_transfers(&state).await;
        let disk_check_due = ticks.is_multiple_of(DISK_CHECK_EVERY);
        let (pending, outstanding, progress, failed, insufficient, restored, part_folders) = {
            let manager = state.transfer_manager.read().await;
            let (failed, insufficient) = needs_attention(&manager);
            let part_folders: Vec<PathBuf> = if disk_check_due {
                crate::finish_action::pending_download_rows(&manager)
                    .filter_map(|t| crate::storage::part_folders::located_folder(&t.id))
                    .collect()
            } else {
                Vec::new()
            };
            (
                crate::finish_action::pending_downloads(&manager),
                crate::finish_action::outstanding_downloads(&manager),
                download_progress(&manager),
                failed,
                insufficient,
                manager.restored,
                part_folders,
            )
        };
        crate::finish_action::tick(&app, outstanding);

        let focused = MAIN_WINDOW_FOCUSED.swap(false, Ordering::AcqRel);
        if focused || MAIN_WINDOW_HAS_FOCUS.load(Ordering::Acquire) || !restored {
            failures_seen = restored.then_some(failed);
        }
        if focused {
            // Showing the window again can give it a fresh taskbar button
            // with no progress on it.
            applied_taskbar = None;
        }
        // A failed row cleared from the list is not a failure seen.
        let seen = failures_seen.get_or_insert(failed);
        *seen = (*seen).min(failed);
        let taskbar = Taskbar::of(pending, progress, insufficient > 0 || failed > *seen);
        if applied_taskbar != Some(taskbar) {
            set_taskbar(&app, taskbar);
            applied_taskbar = Some(taskbar);
        }

        let disk_due = (disk_check_due && pending > 0).then(|| {
            // Where unfinished files grow, and where finished ones have to fit.
            let mut folders =
                vec![download_folders.part_root().to_path_buf(), download_folders.finished().root];
            folders.extend(part_folders);
            folders
        });
        for warning in disk.tick(disk_due, pending > 0, low_disk_mb).await {
            tracing::warn!(
                "Little space is left where downloads go: {} MB in {}",
                warning.free_bytes / (1024 * 1024),
                warning.path
            );
            if let Err(error) = app.emit("disk-space-low", &warning) {
                tracing::debug!("Could not emit the low disk space warning: {error}");
            }
        }
        // `sleep_inhibit_supported` is part of the condition rather than only a
        // display flag: on a platform with no implementation `set` is a no-op,
        // so without it `holding_wake_lock` would report an inhibitor that was
        // never taken.
        let want_awake = sleep_inhibit_supported
            && prevent_sleep
            && working > 0
            && !crate::finish_action::wake_lock_held_off();
        if want_awake != holding_wake_lock {
            wake_lock.set(want_awake);
            holding_wake_lock = want_awake;
        }

        let status = RuntimeStatus {
            // The limiter's own answer for uploads, not the target handed to
            // it. `set_configured_limits` declines to raise the effective
            // upload rate while USS is throttling, so publishing `target.0`
            // reported the configured 200 KB/s while uploads were actually held
            // at 15 — under a field documented as the cap in force. Downloads
            // have no such arbitration, so the target *is* the answer there.
            effective_upload_speed: state.bandwidth_limiter.effective_upload_rate(),
            effective_download_speed: target.1,
            schedule: resolved.active,
            alt_speed,
            download_ratio_cap: resolved.download_ratio_cap,
            sleep_inhibit_supported,
            // What the OS accepted, not what was asked for: a refused
            // `SetThreadExecutionState` is backed off rather than retried every
            // poll, and for that whole window `holding_wake_lock` would have
            // claimed the machine was being kept awake while it was free to
            // suspend.
            sleep_inhibit_held: wake_lock.is_held(),
            uploaded_today: published_upload_count(uploaded_today),
            upload_quota_reached: quota_cap.is_some(),
        };
        // Compared against the published status itself, not a copy this task
        // keeps. `apply_effective_limits` writes the same field on every
        // settings save, so a task-local cache is a record of what *this loop*
        // last published rather than of what the UI is currently being told —
        // and the difference is not academic: after a save the guard below
        // would see its own unchanged value, decline to publish, and leave the
        // save's version in place indefinitely.
        let changed = *state.runtime_status.read() != status;
        if changed {
            *state.runtime_status.write() = status.clone();
            if let Err(error) = app.emit("ember:runtime-status", &status) {
                tracing::debug!("Could not emit runtime status: {error}");
            }
        }

        #[cfg(feature = "desktop")]
        {
            let tooltip = tray_tooltip(&state, working);
            if applied_tooltip.as_deref() != Some(tooltip.as_str()) {
                set_tray_tooltip(&app, tooltip.clone());
                applied_tooltip = Some(tooltip);
            }
        }
    }
}

/// How many transfers are doing work the machine must stay awake for.
///
/// `Searching` and `Queued` deliberately do not count: a download with no
/// sources would otherwise pin a laptop awake indefinitely, which is the
/// failure mode that makes users turn the whole feature off. Neither does a row
/// the app's own health model has already called `Stalled` — that is precisely
/// its judgement that nothing is happening.
///
/// Uploads do not count at all. A client with shared files is serving someone
/// nearly all the time, so counting them kept a laptop awake for as long as
/// Ember was open — for strangers' downloads, not the user's. The tray tooltip
/// still shows upload speed, which it reads from the limiter, not from here.
async fn count_working_transfers(state: &AppState) -> usize {
    let manager = state.transfer_manager.read().await;
    manager
        .active
        .values()
        .filter(|transfer| match transfer.status {
            // Local work with a definite end. Interrupting a hash or a
            // completion move is worse than deferring sleep for a minute.
            TransferStatus::Verifying
            | TransferStatus::Completing
            | TransferStatus::Hashing => true,
            TransferStatus::Active => {
                transfer.direction == TransferDirection::Download
                    && transfer.health != TransferHealth::Stalled
            }
            _ => false,
        })
        .count()
}

/// Failed downloads on the list, and downloads held for want of disk space.
fn needs_attention(manager: &TransferManager) -> (usize, usize) {
    let failed = manager
        .completed
        .iter()
        .filter(|t| t.direction == TransferDirection::Download && t.status == TransferStatus::Failed)
        .count();
    let insufficient = manager
        .active
        .values()
        .chain(manager.queue.iter())
        .filter(|t| t.direction == TransferDirection::Download && t.status == TransferStatus::Insufficient)
        .count();
    (failed, insufficient)
}

/// Bytes done and bytes in all, over the downloads that will still finish on
/// their own.
fn download_progress(manager: &TransferManager) -> (u64, u64) {
    crate::finish_action::pending_download_rows(manager).fold((0, 0), |(done, total), t| {
        (
            done.saturating_add(t.completed_size.min(t.total_size)),
            total.saturating_add(t.total_size),
        )
    })
}

/// What the taskbar button shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Taskbar {
    Off,
    Progress { percent: u64, attention: bool },
}

impl Taskbar {
    /// With nothing left to download but something needing the user, a full
    /// red bar.
    fn of(pending: usize, (done, total): (u64, u64), attention: bool) -> Self {
        if pending == 0 && !attention {
            return Taskbar::Off;
        }
        let percent = if pending == 0 {
            100
        } else if total == 0 {
            0
        } else {
            u64::try_from(u128::from(done) * 100 / u128::from(total)).unwrap_or(100)
        };
        Taskbar::Progress {
            percent: percent.min(100),
            attention,
        }
    }
}

/// `emberd` has no taskbar button.
#[cfg(not(feature = "desktop"))]
fn set_taskbar(_app: &crate::host::AppHandle, _taskbar: Taskbar) {}

#[cfg(feature = "desktop")]
fn set_taskbar(app: &crate::host::AppHandle, taskbar: Taskbar) {
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let state = match taskbar {
        Taskbar::Off => ProgressBarState {
            status: Some(ProgressBarStatus::None),
            progress: None,
        },
        Taskbar::Progress { percent, attention } => ProgressBarState {
            status: Some(if attention {
                ProgressBarStatus::Error
            } else {
                ProgressBarStatus::Normal
            }),
            progress: Some(percent),
        },
    };
    if let Err(error) = window.set_progress_bar(state) {
        tracing::debug!("Could not set the taskbar progress: {error}");
    }
}

/// The `disk-space-low` event.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct DiskSpaceLow {
    path: String,
    free_bytes: u64,
}

/// One drive's free space, as read through the first folder found on it.
struct VolumeReading {
    volume: String,
    path: String,
    free: u64,
}

/// Free space on the drives downloads are written to, read off the monitor's
/// own task: a network drive can take a long time to answer.
#[derive(Default)]
struct DiskWatch {
    probe: Option<tokio::task::JoinHandle<Vec<VolumeReading>>>,
    /// Drives already warned about, by [`volume_key`].
    warned: HashSet<String>,
}

impl DiskWatch {
    /// `due` carries the folders to read when a reading is due: the download
    /// folder and every earlier one still holding a download's part files.
    async fn tick(
        &mut self,
        due: Option<Vec<PathBuf>>,
        downloading: bool,
        threshold_mb: u32,
    ) -> Vec<DiskSpaceLow> {
        let threshold = u64::from(threshold_mb).saturating_mul(MIB);
        let mut warnings = Vec::new();
        if let Some(probe) = self.probe.take_if(|probe| probe.is_finished()) {
            if let Ok(readings) = probe.await {
                // A drive no longer downloaded to is forgotten, so going back
                // to it while it is still low warns again.
                self.warned
                    .retain(|volume| readings.iter().any(|r| &r.volume == volume));
                for reading in readings {
                    let mut warned = self.warned.contains(&reading.volume);
                    if crossed_below(&mut warned, reading.free, threshold) {
                        warnings.push(DiskSpaceLow {
                            path: reading.path,
                            free_bytes: reading.free,
                        });
                    }
                    if warned {
                        self.warned.insert(reading.volume);
                    } else {
                        self.warned.remove(&reading.volume);
                    }
                }
            }
        }
        // With nothing downloading there are no readings to clear a warning,
        // so a drive that recovered meanwhile would never warn again.
        if threshold == 0 || !downloading {
            self.warned.clear();
        } else if let Some(folders) = due.filter(|_| self.probe.is_none()) {
            self.probe = Some(tokio::task::spawn_blocking(move || read_volumes(folders)));
        }
        warnings
    }
}

/// Free space per drive, each drive read once however many folders are on it.
fn read_volumes(folders: Vec<PathBuf>) -> Vec<VolumeReading> {
    let mut readings: Vec<VolumeReading> = Vec::new();
    for folder in folders {
        let Some(existing) = existing_ancestor(&folder) else {
            continue;
        };
        let Some(volume) = volume_key(existing) else {
            continue;
        };
        if readings.iter().any(|r| r.volume == volume) {
            continue;
        }
        if let Ok(free) = fs2::available_space(existing) {
            readings.push(VolumeReading {
                volume,
                path: folder.to_string_lossy().into_owned(),
                free,
            });
        }
    }
    readings
}

/// What tells two folders' drives apart: the device on Unix, the drive or
/// share on Windows.
#[cfg(unix)]
fn volume_key(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.dev().to_string())
}

#[cfg(windows)]
fn volume_key(path: &Path) -> Option<String> {
    use std::path::Prefix;
    let std::path::Component::Prefix(prefix) = path.components().next()? else {
        return None;
    };
    // `\\?\C:` and `C:` are one drive, as are `\\?\UNC\server\share` and
    // `\\server\share`.
    Some(match prefix.kind() {
        Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => {
            format!("{}:", char::from(letter).to_ascii_uppercase())
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => format!(
            r"\\{}\{}",
            server.to_string_lossy().to_uppercase(),
            share.to_string_lossy().to_uppercase()
        ),
        _ => prefix.as_os_str().to_string_lossy().to_uppercase(),
    })
}

#[cfg(not(any(unix, windows)))]
fn volume_key(path: &Path) -> Option<String> {
    Some(path.to_string_lossy().into_owned())
}

/// Whether `free` has just gone under `threshold`. Once warned, it has to
/// climb a quarter above the threshold before it can warn again, so a drive
/// hovering at the line does not warn every half minute.
fn crossed_below(warned: &mut bool, free: u64, threshold: u64) -> bool {
    if threshold == 0 {
        return false;
    }
    if free < threshold {
        let first = !*warned;
        *warned = true;
        first
    } else {
        if free >= threshold.saturating_add(threshold / 4) {
            *warned = false;
        }
        false
    }
}

/// The nearest part of `path` that exists: the folder may not have been
/// created yet.
fn existing_ancestor(path: &Path) -> Option<&Path> {
    path.ancestors()
        .find(|p| !p.as_os_str().is_empty() && p.exists())
}

/// Tooltip for the tray icon: the current rates, or just the app name when
/// nothing is moving.
///
/// Composed from symbols and byte units rather than words because the tray is
/// owned by the backend, which has no idea which of the ten shipped locales
/// the user is reading. `↓`/`↑` and `MB/s` need no translation; "3 downloads"
/// would.
#[cfg(feature = "desktop")]
fn tray_tooltip(state: &AppState, working: usize) -> String {
    // A silent update about to install says so, with the time left, since the
    // tray may be the only part of Ember on screen.
    if let Some(secs) = crate::auto_update::silent::countdown_remaining_secs() {
        return format!(
            "Ember\n\u{27F3} {}",
            crate::auto_update::silent::format_countdown(secs)
        );
    }
    if let Some((action, secs)) = crate::finish_action::countdown_remaining_secs() {
        let symbol = match action {
            crate::finish_action::FinishAction::Sleep => '\u{263E}',
            _ => '\u{2715}',
        };
        return format!(
            "Ember\n{symbol} {}",
            crate::auto_update::silent::format_countdown(secs)
        );
    }
    let down = state.bandwidth_limiter.smoothed_download_speed();
    let up = state.bandwidth_limiter.smoothed_upload_speed();
    if working == 0 && down == 0 && up == 0 {
        return "Ember".to_string();
    }
    format!(
        "Ember\n\u{2193} {}  \u{2191} {}",
        format_rate(down),
        format_rate(up)
    )
}

/// Decimal (not binary) units, matching `formatSpeed` in `src/lib/utils.ts` so
/// the tooltip and the status bar cannot disagree about the same number.
fn format_rate(bytes_per_sec: u64) -> String {
    if bytes_per_sec >= 1_000_000_000 {
        format!("{:.2} GB/s", bytes_per_sec as f64 / 1_000_000_000.0)
    } else if bytes_per_sec >= 1_000_000 {
        format!("{:.1} MB/s", bytes_per_sec as f64 / 1_000_000.0)
    } else if bytes_per_sec >= 1_000 {
        format!("{:.0} KB/s", bytes_per_sec as f64 / 1_000.0)
    } else {
        format!("{bytes_per_sec} B/s")
    }
}

/// Update the tray tooltip from the main thread.
///
/// `tray-icon` requires its shell notifications to be issued on the thread that
/// owns the icon, which is the GUI thread — not whichever Tokio worker this
/// task happens to be parked on. `run_on_main_thread` is the only safe hop.
/// Best-effort: the tray may legitimately not exist (its builder is allowed to
/// fail at startup on a session with no notification area).
#[cfg(feature = "desktop")]
fn set_tray_tooltip(app: &crate::host::AppHandle, tooltip: String) {
    let handle = app.clone();
    if let Err(error) = app.run_on_main_thread(move || {
        if let Some(tray) = handle.tray_by_id("main") {
            if let Err(error) = tray.set_tooltip(Some(&tooltip)) {
                tracing::debug!("Could not set tray tooltip: {error}");
            }
        }
    }) {
        tracing::debug!("Could not reach the main thread to set the tray tooltip: {error}");
    }
}

/// Resolve the caps in force right now, for callers outside this task.
///
/// `update_settings` needs exactly this: applying the freshly-typed manual
/// limits while a schedule window is open would undo the schedule for up to a
/// tick, and the visible result is a limit that moves on its own moments after
/// being saved.
pub fn effective_limits_now(settings: &crate::types::AppSettings) -> (u64, u64) {
    let (weekday, minute) = schedule::local_now();
    let resolved = schedule::resolve_settings(settings, weekday, minute);
    (resolved.max_upload_speed, resolved.max_download_speed)
}

/// Wake the monitor's decisions up early after a settings save.
///
/// The tick would get there within a second regardless, but the schedule can
/// switch off mid-save and the limits it left behind should not outlive the
/// command that removed them.
pub fn apply_effective_limits(
    app: &crate::host::AppHandle,
    state: &AppState,
    settings: &crate::types::AppSettings,
) {
    let (upload, download) = effective_limits_now(settings);
    let uploaded = uploaded_today(state);
    let quota_cap = quota::cap(settings, uploaded);
    state
        .bandwidth_limiter
        .set_configured_limits(quota::apply(upload, quota_cap), download);

    // Republish immediately rather than leaving it to the tick. The banner in
    // Settings names the rule in force and the time it runs until, so a save
    // that switches the schedule off or deletes the active rule otherwise left
    // that claim on screen for up to a second after the limits behind it were
    // gone — and the tick only emits on change, so a save that happens to
    // resolve to the same numbers would never correct the rule name at all.
    //
    // Only the three fields this call is authoritative for are written. The
    // wake-lock pair belongs to the monitor, which owns the `WakeLock` and is
    // the only thing that can say whether the OS accepted a request or whether
    // the owning thread ever started; rebuilding the whole struct here answered
    // both from compile-time constants and re-enabled a toggle that had been
    // correctly greyed out. The upload figure is the limiter's, not the target
    // just handed to it, for the reason given on the monitor's own publish.
    let upload_in_force = state.bandwidth_limiter.effective_upload_rate();
    let (weekday, minute) = schedule::local_now();
    let resolved = schedule::resolve_settings(settings, weekday, minute);
    let status = {
        let mut published = state.runtime_status.write();
        published.effective_upload_speed = upload_in_force;
        published.effective_download_speed = resolved.max_download_speed;
        published.schedule = resolved.active;
        published.alt_speed = settings.alt_speed_enabled;
        published.download_ratio_cap = resolved.download_ratio_cap;
        published.uploaded_today = published_upload_count(uploaded);
        published.upload_quota_reached = quota_cap.is_some();
        published.clone()
    };
    if let Err(error) = app.emit("ember:runtime-status", &status) {
        tracing::debug!("Could not emit runtime status after a settings save: {error}");
    }
    #[cfg(feature = "desktop")]
    if crate::tray::note_alt_speed(settings.alt_speed_enabled) {
        crate::auto_update::silent::rebuild_tray_menu(app);
    }
}

/// The runtime snapshot for a first paint. Kept here so the shape of the
/// status has one owner.
pub fn snapshot(state: &AppState) -> RuntimeStatus {
    state.runtime_status.read().clone()
}

/// Seed the cached status before the first tick lands.
///
/// Settings can be opened inside the first second of a launch, and an
/// all-zeroes snapshot would report "no schedule, unlimited" for a profile
/// whose overnight window is open right now.
pub fn seed_status(state: &AppState, settings: &crate::types::AppSettings) {
    let mut status = resolved_status(settings);
    let uploaded = uploaded_today(state);
    let quota_cap = quota::cap(settings, uploaded);
    status.effective_upload_speed = quota::apply(status.effective_upload_speed, quota_cap);
    status.uploaded_today = published_upload_count(uploaded);
    status.upload_quota_reached = quota_cap.is_some();
    *state.runtime_status.write() = status;
}

/// The status for a given settings snapshot, with nothing held yet.
///
/// Shared by the seed and by the post-save refresh so the two cannot describe
/// the same settings differently.
///
/// `sleep_inhibit_supported` is the compile-time answer here, which the tick
/// then narrows to `wake_lock.is_running()` — a thread that failed to spawn is
/// a supported platform that cannot honour a request. The two disagree for at
/// most the first tick, and erring towards "available" for that second is
/// better than greying out a toggle that is about to work.
fn resolved_status(settings: &crate::types::AppSettings) -> RuntimeStatus {
    let (weekday, minute) = schedule::local_now();
    let resolved = schedule::resolve_settings(settings, weekday, minute);
    RuntimeStatus {
        effective_upload_speed: resolved.max_upload_speed,
        effective_download_speed: resolved.max_download_speed,
        schedule: resolved.active,
        alt_speed: settings.alt_speed_enabled,
        download_ratio_cap: resolved.download_ratio_cap,
        sleep_inhibit_supported: crate::power::supported(),
        sleep_inhibit_held: false,
        uploaded_today: 0,
        upload_quota_reached: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tooltip is read by hovering, so it has to say something even when
    /// idle, and must never render a bare "0 B/s ↓ 0 B/s ↑" wall.
    #[test]
    fn rates_format_the_way_the_status_bar_does() {
        assert_eq!(format_rate(0), "0 B/s");
        assert_eq!(format_rate(999), "999 B/s");
        assert_eq!(format_rate(1_000), "1 KB/s");
        assert_eq!(format_rate(1_500), "2 KB/s");
        assert_eq!(format_rate(1_000_000), "1.0 MB/s");
        assert_eq!(format_rate(12_300_000), "12.3 MB/s");
        assert_eq!(format_rate(2_500_000_000), "2.50 GB/s");
    }

    #[test]
    fn the_disk_warning_comes_once_per_dip() {
        let mut warned = false;
        let threshold = 1000;
        assert!(!crossed_below(&mut warned, 5000, threshold));
        assert!(crossed_below(&mut warned, 999, threshold));
        assert!(!crossed_below(&mut warned, 500, threshold), "already said");
        assert!(!crossed_below(&mut warned, 1100, threshold));
        assert!(!crossed_below(&mut warned, 900, threshold), "hovering at the line");
        assert!(!crossed_below(&mut warned, 1250, threshold));
        assert!(crossed_below(&mut warned, 900, threshold), "climbed clear, then fell again");
        assert!(!crossed_below(&mut warned, 0, 0), "off");
    }

    #[test]
    fn folders_on_one_drive_are_read_and_warned_about_once() {
        let base = std::env::temp_dir();
        let readings = read_volumes(vec![
            base.join("ember-not-created-yet").join("Downloads"),
            base.clone(),
        ]);
        assert_eq!(readings.len(), 1, "one drive, one reading");
        assert!(readings[0].path.ends_with("Downloads"), "named by the first folder on it");
    }

    #[cfg(windows)]
    #[test]
    fn a_verbatim_path_is_the_same_drive_as_the_plain_one() {
        assert_eq!(volume_key(Path::new(r"\\?\c:\Downloads")), volume_key(Path::new(r"C:\Other")));
        assert_eq!(
            volume_key(Path::new(r"\\?\UNC\nas\media\a")),
            volume_key(Path::new(r"\\NAS\Media\b"))
        );
        assert_ne!(volume_key(Path::new(r"C:\")), volume_key(Path::new(r"D:\")));
    }

    #[test]
    fn the_taskbar_shows_downloads_and_what_needs_the_user() {
        assert_eq!(Taskbar::of(0, (0, 0), false), Taskbar::Off);
        assert_eq!(
            Taskbar::of(2, (250, 1000), false),
            Taskbar::Progress { percent: 25, attention: false }
        );
        assert_eq!(
            Taskbar::of(0, (0, 0), true),
            Taskbar::Progress { percent: 100, attention: true }
        );
        assert_eq!(
            Taskbar::of(1, (0, 0), false),
            Taskbar::Progress { percent: 0, attention: false }
        );
        assert_eq!(
            Taskbar::of(1, (u64::MAX, u64::MAX), false),
            Taskbar::Progress { percent: 100, attention: false }
        );
    }
}
