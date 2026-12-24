//! Saving state when the session ends: a sign-out, a shutdown or a signal.
//!
//! Logoff and shutdown on Linux arrive as SIGTERM, which never delivers
//! `RunEvent::Exit`, so [`crate::run_graceful_shutdown`] was skipped and the
//! gap maps of every running download were lost. Routing the signal through
//! `app.exit(0)` takes the normal exit path. SIGINT (Ctrl+C in the terminal
//! Ember was started from) and SIGHUP (that terminal closing) used to end the
//! process the same abrupt way and get the same treatment.
//!
//! On Windows tao ends the event loop on `WM_ENDSESSION`, which does deliver
//! `RunEvent::Exit`, but Windows ends a program still busy about five seconds
//! later unless it has said why it needs longer ([`hold_for_saves`]).

/// What Windows shows beside Ember's name while a sign-out waits for it, until
/// the frontend has sent its translation.
#[cfg(any(windows, test))]
const SAVING_REASON: &str = "Saving your downloads and settings";
/// Windows' limit is 256 UTF-16 units (`MAX_STR_BLOCKREASON`), the closing NUL
/// among them.
const MAX_REASON_UTF16: usize = 255;

static TRANSLATED_REASON: parking_lot::RwLock<Option<String>> = parking_lot::RwLock::new(None);

/// Take the frontend's wording for [`hold_for_saves`], which it sends with the
/// tray menu's labels on every page load, so after a language change too. One
/// not fit to show puts English back rather than keeping an older language's.
pub fn set_saving_reason(reason: &str) {
    *TRANSLATED_REASON.write() = usable_reason(reason);
}

fn usable_reason(reason: &str) -> Option<String> {
    let reason = reason.trim();
    let fits = !reason.is_empty()
        && reason.encode_utf16().count() <= MAX_REASON_UTF16
        && !reason.chars().any(|c| c.is_control() || crate::tray::is_bidi_control(c));
    fits.then(|| reason.to_string())
}

#[cfg(any(windows, test))]
fn saving_reason() -> String {
    TRANSLATED_REASON.read().clone().unwrap_or_else(|| SAVING_REASON.to_string())
}

/// Ask Windows to let the final saves finish before it ends the session. Call
/// on the main thread, which owns the window, before the shutdown sequence.
/// Only from `RunEvent::Exit`, which nothing can cancel: the reason is never
/// taken back, since the process ends right after, and the reason with it. On
/// an ordinary exit it shows only if the session ends meanwhile.
#[cfg(windows)]
pub fn hold_for_saves(app: &crate::host::AppHandle) {
    use crate::host::Manager;
    use windows_sys::Win32::System::Shutdown::ShutdownBlockReasonCreate;

    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let hwnd = match window.hwnd() {
        Ok(hwnd) => hwnd.0,
        Err(error) => {
            tracing::debug!("No window to hold the session's end with: {error}");
            return;
        }
    };
    let reason: Vec<u16> = saving_reason().encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `hwnd` is this process's own live window, and `reason` is
    // NUL-terminated and outlives the call, which copies it.
    if unsafe { ShutdownBlockReasonCreate(hwnd, reason.as_ptr()) } == 0 {
        tracing::debug!(
            "Could not ask Windows to wait for the final saves: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Starts listening for the end of the session.
pub fn watch(app: &crate::host::AppHandle) {
    #[cfg(unix)]
    unix::watch(app.clone());
    #[cfg(not(unix))]
    let _ = app;
}

#[cfg(unix)]
mod unix {
    use crate::host::Manager;
    use tokio::signal::unix::{signal, Signal, SignalKind};

    pub(super) fn watch(app: crate::host::AppHandle) {
        crate::host::async_runtime::spawn(async move {
            let listen = |kind: SignalKind, name: &str| match signal(kind) {
                Ok(stream) => Some(stream),
                Err(e) => {
                    tracing::warn!("Cannot listen for {name}: {e}");
                    None
                }
            };
            let mut terminate = listen(SignalKind::terminate(), "SIGTERM");
            // A launcher that set these to be ignored (`nohup`, a shell's
            // background job) meant Ember to outlive the terminal; listening
            // would replace that disposition and end it after all.
            let mut interrupt = (!ignored(libc::SIGINT))
                .then(|| listen(SignalKind::interrupt(), "SIGINT"))
                .flatten();
            let mut hangup = (!ignored(libc::SIGHUP))
                .then(|| listen(SignalKind::hangup(), "SIGHUP"))
                .flatten();
            if terminate.is_none() && interrupt.is_none() && hangup.is_none() {
                return;
            }

            let name = next_signal(&mut terminate, &mut interrupt, &mut hangup).await;
            tracing::info!("{name} received; exiting through the normal shutdown");
            if let Some(state) = app.try_state::<crate::app_state::AppState>() {
                state
                    .quit_confirmed
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            app.exit(0);

            // Listening replaced the default action, so without this a shutdown
            // that hangs could no longer be interrupted at all. Asking twice is
            // how a terminal user says "now".
            let name = next_signal(&mut terminate, &mut interrupt, &mut hangup).await;
            tracing::warn!("{name} received again during shutdown; exiting immediately");
            std::process::exit(130);
        });
    }

    /// Whether `signal` is set to be ignored, as inherited from the launcher.
    fn ignored(signal: libc::c_int) -> bool {
        // SAFETY: with a null new action, `sigaction` only writes the current
        // one into `current`, which is a zeroed, properly sized struct.
        unsafe {
            let mut current: libc::sigaction = std::mem::zeroed();
            libc::sigaction(signal, std::ptr::null(), &mut current) == 0
                && current.sa_sigaction == libc::SIG_IGN
        }
    }

    /// The name of the next signal to arrive on any stream still listening.
    async fn next_signal(
        terminate: &mut Option<Signal>,
        interrupt: &mut Option<Signal>,
        hangup: &mut Option<Signal>,
    ) -> &'static str {
        async fn recv(stream: &mut Option<Signal>) {
            if let Some(stream) = stream {
                if stream.recv().await.is_some() {
                    return;
                }
            }
            std::future::pending().await
        }
        tokio::select! {
            () = recv(terminate) => "SIGTERM",
            () = recv(interrupt) => "SIGINT",
            () = recv(hangup) => "SIGHUP",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reason_is_the_frontends_or_english() {
        assert_eq!(saving_reason(), SAVING_REASON, "before the page has loaded");
        set_saving_reason(" Загрузки и настройки сохраняются ");
        assert_eq!(saving_reason(), "Загрузки и настройки сохраняются");
        set_saving_reason("");
        assert_eq!(saving_reason(), SAVING_REASON);
    }

    #[test]
    fn a_reason_windows_would_refuse_is_not_taken() {
        let longest = "Ы".repeat(MAX_REASON_UTF16);
        assert_eq!(usable_reason(&longest), Some(longest.clone()));
        assert_eq!(usable_reason(&format!("{longest}Ы")), None);
        assert_eq!(usable_reason(&"🔥".repeat(128)), None, "counted in UTF-16, not characters");
        assert_eq!(usable_reason("Saving\nnow"), None);
        assert_eq!(usable_reason("\u{202E}gnivaS"), None);
    }
}
