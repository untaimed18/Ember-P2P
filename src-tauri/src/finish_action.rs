//! "When downloads finish": exit Ember or put the computer to sleep once the
//! download list has run dry.
//!
//! Session-only on purpose. A choice that survived a restart would put a
//! machine to sleep the next evening for a reason nobody remembers setting, so
//! every launch starts at "do nothing".
//!
//! The background monitor drives it once a second, and the backend owns the
//! clock: a webview hidden in the tray is throttled and cannot be trusted to
//! end a countdown on time, or at all.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use crate::host::{AppHandle, Emitter};

#[cfg(feature = "desktop")]
use crate::app_state::AppState;
#[cfg(feature = "desktop")]
use crate::commands::errors::coded;
use crate::sharing::manager::TransferManager;
use crate::types::{Transfer, TransferDirection, TransferStatus};

/// How long the user has to change their mind once the last download is done.
const COUNTDOWN: Duration = Duration::from_secs(60);

const STATUS_EVENT: &str = "ember:finish-action";
const SLEEP_FAILED_EVENT: &str = "ember:finish-action-sleep-failed";

/// The tray's "Cancel exit" / "Cancel sleep" entry, shown while the countdown runs.
pub const TRAY_CANCEL_ID: &str = "tray_finish_action_cancel";

/// Whether the tray menu was last built with the countdown's entry.
static TRAY_SHOWS_CANCEL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishAction {
    #[default]
    None,
    Exit,
    Sleep,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishActionStatus {
    pub action: FinishAction,
    pub sleep_supported: bool,
    /// Armed, but no download has been seen running since, so finishing has
    /// not started to mean anything yet.
    pub waiting_for_downloads: bool,
    /// Unix milliseconds.
    pub countdown_ends_at: Option<i64>,
}

#[derive(Debug, Default)]
struct Machine {
    action: FinishAction,
    saw_pending: bool,
    deadline: Option<(Instant, i64)>,
}

/// What a tick decided.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Nothing,
    Changed,
    Run(FinishAction),
}

impl Machine {
    fn arm(&mut self, action: FinishAction) {
        *self = Machine {
            action,
            ..Machine::default()
        };
    }

    fn tick(&mut self, pending: usize, now: Instant, now_ms: i64) -> Step {
        if self.action == FinishAction::None {
            return Step::Nothing;
        }
        if pending > 0 {
            let changed = !self.saw_pending || self.deadline.is_some();
            // A download added during the countdown means the list is not
            // finished after all; the countdown starts over when it is.
            self.saw_pending = true;
            self.deadline = None;
            return if changed { Step::Changed } else { Step::Nothing };
        }
        if !self.saw_pending {
            return Step::Nothing;
        }
        match self.deadline {
            None => {
                let ms = i64::try_from(COUNTDOWN.as_millis()).unwrap_or(i64::MAX);
                self.deadline = Some((now + COUNTDOWN, now_ms.saturating_add(ms)));
                Step::Changed
            }
            Some((at, _)) if now >= at => {
                let action = self.action;
                *self = Machine::default();
                Step::Run(action)
            }
            Some(_) => Step::Nothing,
        }
    }

    /// Start a running countdown over, whole. Returns whether one was running.
    fn restart_countdown(&mut self, now: Instant, now_ms: i64) -> bool {
        if self.deadline.is_none() {
            return false;
        }
        let ms = i64::try_from(COUNTDOWN.as_millis()).unwrap_or(i64::MAX);
        self.deadline = Some((now + COUNTDOWN, now_ms.saturating_add(ms)));
        true
    }

    fn status(&self) -> FinishActionStatus {
        FinishActionStatus {
            action: self.action,
            sleep_supported: sleep_supported(),
            waiting_for_downloads: self.action != FinishAction::None && !self.saw_pending,
            countdown_ends_at: self.deadline.map(|(_, ms)| ms),
        }
    }
}

static MACHINE: parking_lot::Mutex<Machine> = parking_lot::Mutex::new(Machine {
    action: FinishAction::None,
    saw_pending: false,
    deadline: None,
});

/// Longest step between two of the monitor's one-second ticks that still
/// counts as ordinary running, a stalled runtime included.
const TICK_GAP: Duration = Duration::from_secs(10);

/// Notices the computer having slept, or its clock having been set, between
/// two ticks. Either makes every download look silent for however long it was,
/// and can end a countdown nobody was there to see.
#[derive(Debug)]
struct TickClock {
    last: Option<(Instant, i64)>,
}

impl TickClock {
    const fn new() -> Self {
        Self { last: None }
    }

    /// Record a tick, and say whether time jumped since the one before. Both
    /// clocks are asked: `Instant` runs on through a suspend on Windows but
    /// stops on Linux and macOS, and only the wall clock shows it being set.
    fn jumped(&mut self, now: Instant, now_ms: i64) -> bool {
        let Some((at, at_ms)) = self.last.replace((now, now_ms)) else {
            return false;
        };
        now.saturating_duration_since(at) > TICK_GAP
            || u128::from(now_ms.saturating_sub(at_ms).unsigned_abs()) > TICK_GAP.as_millis()
    }
}

/// One each for the idle count and the countdown, so that a jump landing
/// between the two in one tick is still seen by the second.
static COUNT_CLOCK: parking_lot::Mutex<TickClock> = parking_lot::Mutex::new(TickClock::new());
static COUNTDOWN_CLOCK: parking_lot::Mutex<TickClock> = parking_lot::Mutex::new(TickClock::new());

/// When this asked the computer to sleep, so the monitor stops holding it
/// awake for a while either side of the request.
static SLEEP_REQUESTED_AT: parking_lot::Mutex<Option<Instant>> = parking_lot::Mutex::new(None);
const WAKE_LOCK_RELEASE: Duration = Duration::from_millis(2_500);
const WAKE_LOCK_HOLD_OFF: Duration = Duration::from_secs(60);

/// Whether the sleep inhibitor must stay released because Ember itself just
/// asked for sleep. Without it, an upload still running would re-take the
/// lock on the next tick and, on Linux, veto the very suspend that was asked
/// for.
pub fn wake_lock_held_off() -> bool {
    SLEEP_REQUESTED_AT
        .lock()
        .is_some_and(|at| at.elapsed() < WAKE_LOCK_HOLD_OFF)
}

pub const fn sleep_supported() -> bool {
    cfg!(any(windows, target_os = "linux", target_os = "macos"))
}

/// Downloads that will still finish on their own. Paused and stopped rows wait
/// for the user, and a disk-full one for free space. What holds the action
/// back is [`outstanding_downloads`].
pub fn pending_downloads(manager: &TransferManager) -> usize {
    pending_download_rows(manager).count()
}

/// The rows [`pending_downloads`] counts.
pub fn pending_download_rows(manager: &TransferManager) -> impl Iterator<Item = &Transfer> {
    manager
        .active
        .values()
        .chain(manager.queue.iter())
        .filter(|t| t.direction == TransferDirection::Download)
        .filter(|t| !crate::sharing::feed_files::is_internal_fetch(&t.id))
        .filter(|t| !is_parked(t) && !matches!(t.status, TransferStatus::Insufficient))
        .filter(|t| !matches!(t.status, TransferStatus::Completed | TransferStatus::Failed))
}

fn is_parked(t: &Transfer) -> bool {
    matches!(t.status, TransferStatus::Paused | TransferStatus::Stopped)
}

/// What the action has learned about the list since it was armed.
#[derive(Debug, Default)]
pub(crate) struct OutstandingTrack {
    /// Downloads seen running since the action was armed. One of those paused
    /// or stopped since holds the action back: Pause all in the tray during a
    /// call is not the list finishing, and must not put the machine to sleep.
    /// A row parked all along does not — one paused before the choice was
    /// made, one added paused, one restored paused from the last session — or
    /// a single forgotten file would keep the machine awake all night.
    pub ran: HashSet<String>,
    /// Unix seconds each running download was first seen holding a slot.
    /// Rows carry no such time of their own (`started_at` is when they were
    /// added), and a row promoted from the queue has only just begun to look
    /// for data.
    pub slot_since: HashMap<String, i64>,
    /// Unix seconds the action was armed. Rows restored from the last session
    /// carry old timestamps, and have not had their chance yet either.
    pub armed_at: i64,
}

impl OutstandingTrack {
    /// Give every row a fresh idle allowance from `now`, after a stretch in
    /// which nothing could have been received or the clock was set.
    fn rebase(&mut self, now: i64) {
        self.armed_at = now;
        for since in self.slot_since.values_mut() {
            *since = now;
        }
    }
}

static TRACK: parking_lot::Mutex<Option<OutstandingTrack>> = parking_lot::Mutex::new(None);

/// How long a running download may receive nothing before it stops holding
/// the action back. On eD2K a rare file can wait for sources for days, and one
/// of those would otherwise keep the machine up all night, which is the case
/// the feature exists for. Generous, because a source's upload queue can keep
/// a download waiting a good while before the first byte.
pub const IDLE_AFTER_SECS: i64 = 60 * 60;

/// What the action waits on: [`pending_downloads`], less the running ones
/// that have gone idle, plus the downloads parked after running since it was
/// armed.
pub fn outstanding_downloads(manager: &TransferManager) -> usize {
    let wall = chrono::Utc::now();
    let now = wall.timestamp();
    let jumped = COUNT_CLOCK.lock().jumped(Instant::now(), wall.timestamp_millis());
    let mut track = TRACK.lock();
    let track = track.get_or_insert_with(|| OutstandingTrack { armed_at: now, ..Default::default() });
    if jumped {
        track.rebase(now);
    }
    count_outstanding_at(manager, track, now)
}

/// [`count_outstanding_at`] as of an action armed this instant, so nothing has
/// had time to go idle.
#[cfg(test)]
pub(crate) fn count_outstanding(manager: &TransferManager, ran_since_arm: &mut HashSet<String>) -> usize {
    let now = chrono::Utc::now().timestamp();
    let mut track = OutstandingTrack { ran: std::mem::take(ran_since_arm), slot_since: HashMap::new(), armed_at: now };
    let outstanding = count_outstanding_at(manager, &mut track, now);
    *ran_since_arm = track.ran;
    outstanding
}

/// Received nothing for [`IDLE_AFTER_SECS`], counted from the last data, the
/// row's slot, or the arming, whichever is latest.
fn is_idle(t: &Transfer, now: i64, chance_since: i64) -> bool {
    if t.speed > 0 {
        return false;
    }
    let since = t.last_received.unwrap_or(t.started_at).max(chance_since);
    now.saturating_sub(since) >= IDLE_AFTER_SECS
}

/// Waiting on the network, so silence there means something. Verifying,
/// hashing and completing are work on the local disk that receives nothing,
/// and can outlast an hour on a large restored list.
fn may_go_idle(t: &Transfer) -> bool {
    matches!(
        t.status,
        TransferStatus::Searching | TransferStatus::Queued | TransferStatus::Active | TransferStatus::NoneNeeded
    )
}

pub(crate) fn count_outstanding_at(manager: &TransferManager, track: &mut OutstandingTrack, now: i64) -> usize {
    let mut outstanding = 0;
    let mut live_in_slot = 0;
    let mut active_slot_ids: HashSet<&str> = HashSet::new();
    let mut live_row_ids: HashSet<&str> = HashSet::new();
    for t in manager.active.values() {
        if t.direction != TransferDirection::Download
            || crate::sharing::feed_files::is_internal_fetch(&t.id)
        {
            continue;
        }
        if is_finished(t) {
            continue;
        }
        live_row_ids.insert(t.id.as_str());
        if counts_as_parked(t, track, &mut outstanding) {
            continue;
        }
        active_slot_ids.insert(t.id.as_str());
        let in_slot_since = *track.slot_since.entry(t.id.clone()).or_insert(now);
        if may_go_idle(t) && is_idle(t, now, in_slot_since.max(track.armed_at)) {
            // Gone quiet, so pausing it later is tidying up, not the list
            // being interrupted.
            track.ran.remove(&t.id);
        } else {
            outstanding += 1;
            live_in_slot += 1;
            track.ran.insert(t.id.clone());
        }
    }
    // A row in the queue cannot receive anything until a slot frees, so it is
    // still work, unless every slot is held by a download that has gone idle:
    // nothing frees one then, and the queue would hold the action for good.
    let active_user_downloads = manager
        .active
        .values()
        .filter(|t| {
            t.direction == TransferDirection::Download
                && !crate::sharing::feed_files::is_internal_fetch(&t.id)
                && !is_finished(t)
                && !is_parked(t)
        })
        .count();
    let queue_blocked =
        live_in_slot == 0 && active_user_downloads >= manager.max_concurrent as usize;
    for t in manager.queue.iter() {
        if t.direction != TransferDirection::Download
            || crate::sharing::feed_files::is_internal_fetch(&t.id)
        {
            continue;
        }
        if is_finished(t) {
            continue;
        }
        live_row_ids.insert(t.id.as_str());
        if counts_as_parked(t, track, &mut outstanding) {
            continue;
        }
        track.slot_since.remove(&t.id);
        if queue_blocked {
            track.ran.remove(&t.id);
        } else {
            outstanding += 1;
            track.ran.insert(t.id.clone());
        }
    }
    track
        .slot_since
        .retain(|id, _| active_slot_ids.contains(id.as_str()));
    track
        .ran
        .retain(|id| live_row_ids.contains(id.as_str()));
    outstanding
}

fn is_finished(t: &Transfer) -> bool {
    matches!(
        t.status,
        TransferStatus::Insufficient | TransferStatus::Completed | TransferStatus::Failed
    )
}

/// Handles a paused or stopped row, counting it when it ran since arming.
/// `true` when the row was one, and is done with.
fn counts_as_parked(t: &Transfer, track: &mut OutstandingTrack, outstanding: &mut usize) -> bool {
    if !is_parked(t) {
        return false;
    }
    track.slot_since.remove(&t.id);
    if track.ran.contains(&t.id) {
        *outstanding += 1;
    }
    true
}

/// Seconds left on the countdown, for the tray tooltip.
pub fn countdown_remaining_secs() -> Option<(FinishAction, u64)> {
    let machine = MACHINE.lock();
    machine
        .deadline
        .map(|(at, _)| (machine.action, at.saturating_duration_since(Instant::now()).as_secs()))
}

fn publish(app: &AppHandle, status: &FinishActionStatus) {
    if let Err(error) = app.emit(STATUS_EVENT, status) {
        tracing::debug!("Could not emit the finish action status: {error}");
    }
    let counting = status.countdown_ends_at.is_some();
    if TRAY_SHOWS_CANCEL.swap(counting, std::sync::atomic::Ordering::AcqRel) != counting {
        #[cfg(feature = "desktop")]
        crate::auto_update::silent::rebuild_tray_menu(app);
    }
}

/// One step of the monitor. `pending` is [`outstanding_downloads`] right now.
pub fn tick(app: &AppHandle, pending: usize) {
    let (now, now_ms) = (Instant::now(), chrono::Utc::now().timestamp_millis());
    let jumped = COUNTDOWN_CLOCK.lock().jumped(now, now_ms);
    let (step, status) = {
        let mut machine = MACHINE.lock();
        // Whoever just woke the computer gets the whole countdown to call it
        // off, rather than the action on the first tick.
        let restarted = jumped && machine.restart_countdown(now, now_ms);
        let step = match machine.tick(pending, now, now_ms) {
            Step::Nothing if restarted => Step::Changed,
            step => step,
        };
        (step, machine.status())
    };
    match step {
        Step::Nothing => {}
        Step::Changed => publish(app, &status),
        Step::Run(action) => {
            *TRACK.lock() = None;
            publish(app, &status);
            run(app, action);
        }
    }
}

fn run(app: &AppHandle, action: FinishAction) {
    match action {
        FinishAction::None => {}
        FinishAction::Exit => {
            tracing::info!("Downloads finished; exiting as asked");
            crate::commands::settings::exit_app(app);
        }
        FinishAction::Sleep => {
            tracing::info!("Downloads finished; putting the computer to sleep as asked");
            *SLEEP_REQUESTED_AT.lock() = Some(Instant::now());
            let app = app.clone();
            crate::host::async_runtime::spawn_blocking(move || {
                // Long enough for the monitor's next tick to let go of the
                // sleep inhibitor it holds while uploads run; logind refuses
                // a suspend while a block lock is held, ours included.
                std::thread::sleep(WAKE_LOCK_RELEASE);
                if let Err(error) = suspend() {
                    tracing::warn!("Could not put the computer to sleep: {error}");
                    // Said where it will be seen: whoever comes back to an
                    // awake machine should not have to guess why.
                    if let Err(error) = app.emit(SLEEP_FAILED_EVENT, ()) {
                        tracing::debug!("Could not report the failed sleep: {error}");
                    }
                }
            });
        }
    }
}

#[cfg(all(windows, feature = "desktop"))]
fn suspend() -> Result<(), String> {
    // Sleep, not hibernate (the first argument), and wake events stay enabled
    // (the third): a scheduled task or a wake-on-LAN should still be able to
    // bring the machine back.
    let ok = unsafe { windows_sys::Win32::System::Power::SetSuspendState(false, false, false) };
    if !ok {
        Err(std::io::Error::last_os_error().to_string())
    } else {
        Ok(())
    }
}

#[cfg(all(target_os = "linux", feature = "desktop"))]
fn suspend() -> Result<(), String> {
    let connection = zbus::blocking::Connection::system().map_err(|e| e.to_string())?;
    connection
        .call_method(
            Some("org.freedesktop.login1"),
            "/org/freedesktop/login1",
            Some("org.freedesktop.login1.Manager"),
            "Suspend",
            // Not interactive: there is nobody at the keyboard to answer a
            // polkit prompt, which is the point of the feature.
            &(false,),
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(all(target_os = "macos", feature = "desktop"))]
fn suspend() -> Result<(), String> {
    let status = std::process::Command::new("/usr/bin/pmset")
        .arg("sleepnow")
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("pmset exited with {status}"))
    }
}

/// `emberd` never sleeps the machine it serves from.
#[cfg(not(all(feature = "desktop", any(windows, target_os = "linux", target_os = "macos"))))]
fn suspend() -> Result<(), String> {
    Err("not supported on this platform".to_string())
}

#[ember_macros::command(desktop)]
pub fn get_finish_action() -> FinishActionStatus {
    MACHINE.lock().status()
}

#[ember_macros::command(desktop)]
pub async fn set_finish_action(
    app: AppHandle,
    state: crate::host::State<'_, AppState>,
    action: FinishAction,
) -> Result<FinishActionStatus, String> {
    if action == FinishAction::Sleep && !sleep_supported() {
        return Err(coded(
            "finish_action_sleep_unsupported",
            "Sleep is not supported on this platform",
        ));
    }
    let pending = if action == FinishAction::None {
        *TRACK.lock() = None;
        0
    } else {
        let manager = state.transfer_manager.read().await;
        let now = chrono::Utc::now().timestamp();
        let mut track = TRACK.lock();
        count_outstanding_at(
            &manager,
            track.insert(OutstandingTrack { armed_at: now, ..Default::default() }),
            now,
        )
    };
    let status = {
        let mut machine = MACHINE.lock();
        machine.arm(action);
        // Settled now rather than on the next tick, so the reply already says
        // whether there is anything to wait for.
        if action != FinishAction::None && pending > 0 {
            machine.saw_pending = true;
        }
        machine.status()
    };
    publish(&app, &status);
    Ok(status)
}

/// "Cancel" in the countdown: the choice goes back to doing nothing.
#[ember_macros::command(desktop)]
pub fn cancel_finish_action(app: AppHandle) -> FinishActionStatus {
    *TRACK.lock() = None;
    let status = {
        let mut machine = MACHINE.lock();
        machine.arm(FinishAction::None);
        machine.status()
    };
    publish(&app, &status);
    status
}

/// "Now" in the countdown. Only while one is running, so a stale dialog
/// cannot fire an action the countdown already gave up on.
#[ember_macros::command(desktop)]
pub fn run_finish_action_now(app: AppHandle) -> FinishActionStatus {
    let (action, status) = {
        let mut machine = MACHINE.lock();
        let action = if machine.deadline.is_some() {
            let action = machine.action;
            *machine = Machine::default();
            Some(action)
        } else {
            None
        };
        (action, machine.status())
    };
    if action.is_some() {
        *TRACK.lock() = None;
    }
    publish(&app, &status);
    if let Some(action) = action {
        run(&app, action);
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armed(action: FinishAction) -> Machine {
        let mut machine = Machine::default();
        machine.arm(action);
        machine
    }

    #[test]
    fn nothing_happens_until_a_download_has_been_seen() {
        let start = Instant::now();
        let mut machine = armed(FinishAction::Exit);
        assert_eq!(machine.tick(0, start, 0), Step::Nothing);
        assert!(machine.status().waiting_for_downloads);
        assert_eq!(machine.tick(0, start + COUNTDOWN * 5, 0), Step::Nothing);
    }

    #[test]
    fn the_countdown_starts_when_the_last_download_finishes_and_then_runs() {
        let start = Instant::now();
        let mut machine = armed(FinishAction::Sleep);
        assert_eq!(machine.tick(2, start, 1_000), Step::Changed);
        assert_eq!(machine.tick(1, start, 1_000), Step::Nothing);
        assert_eq!(machine.tick(0, start, 1_000), Step::Changed);
        assert_eq!(machine.status().countdown_ends_at, Some(61_000));
        assert_eq!(machine.tick(0, start + COUNTDOWN / 2, 31_000), Step::Nothing);
        assert_eq!(
            machine.tick(0, start + COUNTDOWN, 61_000),
            Step::Run(FinishAction::Sleep)
        );
        assert_eq!(machine.status().action, FinishAction::None, "one-shot");
        assert_eq!(machine.tick(0, start + COUNTDOWN * 2, 0), Step::Nothing);
    }

    #[test]
    fn a_new_download_during_the_countdown_calls_it_off() {
        let start = Instant::now();
        let mut machine = armed(FinishAction::Exit);
        machine.tick(1, start, 0);
        machine.tick(0, start, 0);
        assert!(machine.status().countdown_ends_at.is_some());
        assert_eq!(machine.tick(1, start + COUNTDOWN, 0), Step::Changed);
        assert_eq!(machine.status().countdown_ends_at, None);
        assert_eq!(machine.status().action, FinishAction::Exit, "still armed");
    }

    #[test]
    fn a_jump_shows_on_either_clock_and_in_either_direction() {
        let start = Instant::now();
        let second = Duration::from_secs(1);
        let mut clock = TickClock::new();
        assert!(!clock.jumped(start, 0), "nothing to compare the first tick with");
        assert!(!clock.jumped(start + second, 1_000));
        assert!(clock.jumped(start + second * 2, 7_200_000), "slept with `Instant` stopped, or set forward");
        assert!(!clock.jumped(start + second * 3, 7_201_000), "once per jump");
        assert!(clock.jumped(start + second * 3_600, 7_202_000), "slept, and the clock set back over it");
        assert!(clock.jumped(start + second * 3_601, 0), "set back");
    }

    #[test]
    fn a_countdown_slept_through_starts_over_instead_of_running() {
        let start = Instant::now();
        let mut machine = armed(FinishAction::Sleep);
        assert!(!machine.restart_countdown(start, 0), "none running yet");
        machine.tick(1, start, 0);
        machine.tick(0, start, 0);

        let woke = start + COUNTDOWN * 60;
        assert!(machine.restart_countdown(woke, 3_600_000));
        assert_eq!(machine.tick(0, woke, 3_600_000), Step::Nothing);
        assert_eq!(machine.status().countdown_ends_at, Some(3_660_000));
        assert_eq!(
            machine.tick(0, woke + COUNTDOWN, 3_660_000),
            Step::Run(FinishAction::Sleep)
        );
    }

    #[test]
    fn a_countdown_restarted_as_downloads_count_again_is_still_called_off() {
        let start = Instant::now();
        let mut machine = armed(FinishAction::Exit);
        machine.tick(1, start, 0);
        machine.tick(0, start, 0);
        let woke = start + COUNTDOWN * 60;
        assert!(machine.restart_countdown(woke, 3_600_000));
        assert_eq!(machine.tick(1, woke, 3_600_000), Step::Changed);
        assert_eq!(machine.status().countdown_ends_at, None);
    }

    #[test]
    fn a_rebase_gives_every_row_a_fresh_idle_allowance() {
        let mut track = OutstandingTrack { armed_at: 1_000, ..Default::default() };
        track.slot_since.insert("a".to_string(), 1_000);
        track.slot_since.insert("b".to_string(), 2_000);
        track.ran.insert("a".to_string());
        track.rebase(50_000);
        assert_eq!(track.armed_at, 50_000);
        assert!(track.slot_since.values().all(|since| *since == 50_000));
        assert!(track.ran.contains("a"), "what ran since arming is still known");
    }

    #[test]
    fn disarmed_never_runs() {
        let start = Instant::now();
        let mut machine = Machine::default();
        assert_eq!(machine.tick(1, start, 0), Step::Nothing);
        assert_eq!(machine.tick(0, start + COUNTDOWN * 2, 0), Step::Nothing);
    }
}
