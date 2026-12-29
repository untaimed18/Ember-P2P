//! Automatic IP filter updates.
//!
//! When the user leaves the Security page's Auto-update switch on, the bundled
//! default list is downloaded again once it is a day old: on a timer while
//! Ember runs, and on the next launch when the day ran out while it was
//! closed. Lives in the backend for the reason the app update check does: a
//! hidden webview is throttled, and the people who leave Ember in the tray for
//! weeks are the ones whose list goes stale.
//!
//! Only a list that came from the default URL is replaced. One the user
//! installed from a file or another URL is theirs to keep, so the record of
//! where the installed list came from ([`IpFilterRecord`]) pauses the updates
//! until the default list is installed again. The user's own range edits
//! survive either way: they are kept apart and re-applied to every new list
//! (`storage::ipfilter_edits`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use futures::FutureExt;
use crate::host::{AppHandle, Emitter, Manager};

use crate::app_state::AppState;

/// Emitted with the `IpFilterApplyResult` after an automatic update stores a
/// list, so an open Security page can say so and refresh its counts.
pub const UPDATED_EVENT: &str = "ipfilter-auto-updated";

/// How old the installed list may get before it is fetched again.
const MAX_AGE_SECS: i64 = 24 * 60 * 60;

/// Wait after a failed attempt before the next one, doubled for each failure
/// before it, up to a day. The poll runs more often than this; without it, a
/// mirror that is down would be asked every poll, and a line too slow for the
/// list would be busy with it all day.
const RETRY_AFTER_FAILURE_SECS: i64 = 60 * 60;

/// Held while a list is installed, from the check of what it replaces to the
/// record of where it came from: the daily update could otherwise land over a
/// list the user installed while it was downloading, and go on doing so.
pub static INSTALLING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Delay before the first check of a session, so it never competes with
/// startup or the network coming up.
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(60);

/// How often the scheduler asks whether an update is due. Asking is a config
/// read and a small file read.
const POLL_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// Pause before restarting a panicked scheduler.
const RESTART_DELAY: Duration = Duration::from_secs(60);

const RECORD_FILE: &str = "ipfilter_update.json";

/// Where the installed IP filter came from, and when.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct IpFilterRecord {
    /// The installed list is the bundled default; false once the user
    /// installed one from a file or another URL.
    #[serde(default = "default_true")]
    pub from_default: bool,
    /// Unix seconds the installed list was written; 0 when unknown.
    #[serde(default)]
    pub updated_at: i64,
    /// Unix seconds of the last automatic attempt that failed; 0 when none.
    #[serde(default)]
    pub failed_at: i64,
    /// That attempt got a list that cannot be right (`implausible_list`). It
    /// will be the same one for a while, so the next waits a day.
    #[serde(default)]
    pub refused: bool,
    /// How many have failed in a row, for how long to wait.
    #[serde(default)]
    pub failures: u32,
}

fn default_true() -> bool {
    true
}

fn record_path(data_dir: &Path) -> PathBuf {
    data_dir.join(RECORD_FILE)
}

/// The record, or what can be told without one: an older install has a list
/// but no record, and is taken to hold the default list as of the file's own
/// modification time — the default is what nearly everyone runs, and the
/// first-run wizard installs it.
pub fn read_record(data_dir: &Path) -> IpFilterRecord {
    let path = record_path(data_dir);
    crate::security::recover_interrupted_replace(&path);
    match std::fs::read(&path) {
        Ok(bytes) => {
            if let Ok(record) = serde_json::from_slice::<IpFilterRecord>(&bytes) {
                return record;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return IpFilterRecord { from_default: true, updated_at: installed_at(data_dir), ..Default::default() };
        }
        Err(_) => {}
    }
    // There is one, and it cannot be read: the list may be the user's own, so
    // it is left alone until the default one is installed again.
    IpFilterRecord { from_default: false, updated_at: installed_at(data_dir), ..Default::default() }
}

/// Unix seconds the installed list was written, by its file; 0 when unknown.
fn installed_at(data_dir: &Path) -> i64 {
    std::fs::metadata(data_dir.join("ipfilter.dat"))
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub fn write_record(data_dir: &Path, record: &IpFilterRecord) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(record)?;
    crate::security::atomic_write(&record_path(data_dir), &bytes, false)
}

/// Note that a new list was installed: from the default URL, or from
/// somewhere the user chose. Blocking (a small file write).
pub fn note_installed(data_dir: &Path, from_default: bool) -> std::io::Result<()> {
    let updated_at = chrono::Utc::now().timestamp();
    write_record(data_dir, &IpFilterRecord { from_default, updated_at, ..Default::default() })
}

/// Whether an automatic update is due at `now`.
///
/// A time ahead of `now` was written by a clock that has since been put
/// back, and counts as long past: kept as it is, it held the next update or
/// retry off until the clock caught up with it, which could be years.
fn update_due(record: &IpFilterRecord, now: i64) -> bool {
    let since = |at: i64| if at > now { i64::MAX } else { now.saturating_sub(at) };
    let retry_after = if record.refused {
        MAX_AGE_SECS
    } else {
        (RETRY_AFTER_FAILURE_SECS << record.failures.saturating_sub(1).min(5)).min(MAX_AGE_SECS)
    };
    record.from_default
        && since(record.updated_at) >= MAX_AGE_SECS
        && since(record.failed_at) >= retry_after
}

/// Start the scheduler. Call once, after `AppState` is managed.
pub fn spawn(app: AppHandle) {
    crate::host::async_runtime::spawn(async move {
        loop {
            let result = std::panic::AssertUnwindSafe(run(app.clone()))
                .catch_unwind()
                .await;
            if result.is_ok() {
                return;
            }
            tracing::error!("IP filter update scheduler panicked; restarting it");
            tokio::time::sleep(RESTART_DELAY).await;
        }
    });
}

async fn run(app: AppHandle) {
    tokio::time::sleep(FIRST_CHECK_DELAY).await;
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    // Waking from a long sleep updates once, not once per missed poll.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        maybe_update(&app).await;
    }
}

/// Serializes attempts: the poll and the switch being turned on can both ask.
static UPDATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Whether to update now: the switch is on, the filter is in use, the list is
/// the default one, and it is a day old.
pub async fn is_due(app: &AppHandle, state: &AppState) -> bool {
    let (auto_update, filter_enabled) = {
        let config = state.config.read().await;
        (config.settings.ip_filter_auto_update, config.settings.ip_filter_enabled)
    };
    // A switched-off filter is not being used; downloading for it would only
    // spend bandwidth on a list nothing reads.
    if !auto_update || !filter_enabled {
        return false;
    }
    let data_dir = crate::storage::paths::resolve_data_dir_with_app(app);
    tokio::task::spawn_blocking(move || read_record(&data_dir))
        .await
        .is_ok_and(|record| update_due(&record, chrono::Utc::now().timestamp()))
}

/// Note that an attempt failed, on the record as it is now: the user may have
/// installed a list of their own meanwhile, which is none of its business.
async fn note_failed(app: &AppHandle, refused: bool) {
    let _installing = INSTALLING.lock().await;
    let data_dir = crate::storage::paths::resolve_data_dir_with_app(app);
    let _ = tokio::task::spawn_blocking(move || {
        let record = read_record(&data_dir);
        if !record.from_default {
            return;
        }
        let failures = record.failures.saturating_add(1);
        let failed_at = chrono::Utc::now().timestamp();
        if let Err(error) = write_record(&data_dir, &IpFilterRecord { failed_at, refused, failures, ..record }) {
            tracing::warn!("Could not record the failed IP filter update: {error}");
        }
    })
    .await;
}

/// Update the IP filter if [`is_due`].
pub async fn maybe_update(app: &AppHandle) {
    let Ok(_guard) = UPDATE_LOCK.try_lock() else {
        return;
    };
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    if !is_due(app, &state).await {
        return;
    }
    tracing::info!("IP filter is over a day old; downloading the default list");
    match crate::commands::ip_filter_list::update_default_list(app, &state).await {
        Ok(Some(result)) => {
            let _ = app.emit(UPDATED_EVENT, result);
        }
        Ok(None) => tracing::info!("IP filter update dropped: it is no longer called for"),
        Err(error) => {
            tracing::warn!("Automatic IP filter update failed: {error}");
            note_failed(app, error.contains("security_ipfilter_implausible")).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = MAX_AGE_SECS;

    #[test]
    fn a_default_list_is_updated_once_it_is_a_day_old() {
        let record = IpFilterRecord { from_default: true, updated_at: 1_000_000, failed_at: 0, ..Default::default() };
        assert!(!update_due(&record, 1_000_000 + DAY - 1));
        assert!(update_due(&record, 1_000_000 + DAY));
    }

    /// Only where there never was a record is the list taken for the default.
    #[test]
    fn a_record_that_cannot_be_read_leaves_the_list_alone() {
        let dir = std::env::temp_dir()
            .join(format!("ember-ipfilter-record-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(read_record(&dir).from_default);
        std::fs::write(record_path(&dir), b"{\"from_def").unwrap();
        assert!(!read_record(&dir).from_default);
        note_installed(&dir, true).unwrap();
        assert!(read_record(&dir).from_default);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_list_the_user_installed_from_elsewhere_is_left_alone() {
        let record = IpFilterRecord { from_default: false, updated_at: 0, failed_at: 0, ..Default::default() };
        assert!(!update_due(&record, 10 * DAY));
    }

    #[test]
    fn a_failed_attempt_waits_before_the_next() {
        let now = 10 * DAY;
        let mut record = IpFilterRecord { from_default: true, updated_at: 0, failed_at: now - 60, ..Default::default() };
        assert!(!update_due(&record, now));
        assert!(update_due(&record, now - 60 + RETRY_AFTER_FAILURE_SECS));
        for (failures, hours) in [(1, 1), (2, 2), (4, 8), (6, 24), (u32::MAX, 24)] {
            record.failures = failures;
            assert!(!update_due(&record, now - 61 + hours * RETRY_AFTER_FAILURE_SECS), "{failures}");
            assert!(update_due(&record, now - 60 + hours * RETRY_AFTER_FAILURE_SECS), "{failures}");
        }
        record.failures = 1;
        record.refused = true;
        assert!(!update_due(&record, now - 60 + RETRY_AFTER_FAILURE_SECS));
        assert!(update_due(&record, now - 60 + DAY));
    }

    /// Times written while the clock ran ahead do not hold updates off once
    /// it is put right.
    #[test]
    fn a_time_from_a_clock_that_ran_ahead_does_not_hold_the_update_off() {
        let now = 10 * DAY;
        let ahead = now + 365 * DAY;
        assert!(update_due(&IpFilterRecord { from_default: true, updated_at: ahead, failed_at: 0, ..Default::default() }, now));
        assert!(update_due(&IpFilterRecord { from_default: true, updated_at: 0, failed_at: ahead, refused: true, failures: 9 }, now));
    }

    #[test]
    fn no_list_at_all_is_due_at_once() {
        assert!(update_due(&IpFilterRecord { from_default: true, updated_at: 0, failed_at: 0, ..Default::default() }, DAY));
    }
}
