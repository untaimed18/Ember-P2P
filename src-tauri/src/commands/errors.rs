//! Structured, translatable command errors.
//!
//! Tauri commands return `Result<T, String>`; an `Err` string is delivered
//! to the frontend verbatim. Historically those strings were hardcoded
//! English, which made them impossible to localize. Instead of changing
//! every command's signature to a custom error type, we encode a small
//! JSON envelope into the error `String`:
//!
//! ```json
//! { "__coded": true, "code": "server_ip_required", "context": "…optional…" }
//! ```
//!
//! The frontend (`src/lib/i18n.ts`) detects the `__coded` sentinel,
//! maps `code` to a Paraglide message key (`m.error_<code>()`), and
//! interpolates `context` into the `{detail}` placeholder when present.
//! Anything that isn't a coded envelope is shown as-is, so untouched/
//! foreign error strings still surface their original text.
//!
//! Keep `code` values stable: they are the contract with the frontend
//! message catalog. Use snake_case matching the `error_<code>` key.

use serde::Serialize;

#[derive(Serialize)]
struct CodedError {
    /// Sentinel so the frontend can distinguish our envelopes from
    /// arbitrary error strings that merely happen to be valid JSON.
    __coded: bool,
    code: &'static str,
    /// English fallback. Shown if the frontend has no key for `code`
    /// (e.g. an older UI build against a newer backend), so we never
    /// regress to a blank or opaque error.
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<String>,
}

/// Build a coded error with no dynamic context.
///
/// `code` is the stable machine code (snake_case, matches the
/// `error_<code>` message key). `message` is the English fallback.
pub fn coded(code: &'static str, message: impl Into<String>) -> String {
    serde_json::to_string(&CodedError {
        __coded: true,
        code,
        message: message.into(),
        context: None,
    })
    // Serialization of this fixed shape cannot fail in practice; fall
    // back to the bare message so an error is never swallowed.
    .unwrap_or_else(|_| code.to_string())
}

/// Build a coded error that carries dynamic detail (e.g. the
/// `Display` of an underlying error). The frontend interpolates
/// `context` into the translated framing via `{detail}`.
pub fn coded_ctx(
    code: &'static str,
    message: impl Into<String>,
    context: impl std::fmt::Display,
) -> String {
    let raw = context.to_string();
    let mut safe: String = raw
        .chars()
        .filter(|ch| {
            !ch.is_control()
                && !matches!(
                    *ch as u32,
                    0x200B..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0xFEFF
                )
        })
        .take(512)
        .collect();
    if raw.chars().count() > 512 {
        safe.push('…');
    }
    serde_json::to_string(&CodedError {
        __coded: true,
        code,
        message: message.into(),
        context: Some(safe),
    })
    .unwrap_or_else(|_| code.to_string())
}

/// Default ceiling for awaiting a oneshot reply from the network task.
///
/// Every IPC command that round-trips through the network event loop must
/// bound its wait: if a handler ever stalls (lock contention, a slow
/// syscall, a bug), an unbounded `rx.await` would freeze the originating UI
/// action forever. 10s is comfortably longer than any healthy in-process
/// reply yet short enough that the user gets a clear error instead of a
/// permanent spinner.
pub const CMD_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Bound how long an IPC command waits to *enqueue* work on the network
/// task. Matched to [`CMD_REPLY_TIMEOUT`] (10s): a full send queue under
/// load should still clear within a healthy reply window, while a hung
/// network task surfaces a coded timeout instead of blocking forever.
pub const CMD_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub async fn bounded_send<T: Send>(
    sender: &tokio::sync::mpsc::Sender<T>,
    command: T,
) -> Result<(), String> {
    match tokio::time::timeout(CMD_SEND_TIMEOUT, sender.send(command)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(coded("network_busy", "The network task is unavailable")),
        Err(_) => Err(coded("network_timeout", "The network is not responding")),
    }
}

/// Room in the queue for one command, waited for as [`bounded_send`] does. For
/// a change that is saved first and must then reach the network task.
pub async fn bounded_reserve<T: Send>(
    sender: &tokio::sync::mpsc::Sender<T>,
) -> Result<tokio::sync::mpsc::Permit<'_, T>, String> {
    match tokio::time::timeout(CMD_SEND_TIMEOUT, sender.reserve()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) => Err(coded("network_busy", "The network task is unavailable")),
        Err(_) => Err(coded("network_timeout", "The network is not responding")),
    }
}

/// Await a oneshot reply from the network task with [`CMD_REPLY_TIMEOUT`].
///
/// Drop-in replacement for `rx.await.map_err(|_| coded(dropped_code, msg))`:
/// returns exactly `Result<T, String>`, but additionally fails with a coded
/// `network_timeout` error (instead of hanging) if the reply never arrives.
pub async fn await_reply<T>(
    rx: tokio::sync::oneshot::Receiver<T>,
    dropped_code: &'static str,
    dropped_message: &'static str,
) -> Result<T, String> {
    match tokio::time::timeout(CMD_REPLY_TIMEOUT, rx).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) => Err(coded(dropped_code, dropped_message)),
        Err(_) => Err(coded("network_timeout", "The network is not responding")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coded_context_cannot_inject_lines_or_bidi_controls() {
        let encoded = coded_ctx(
            "test",
            "Test failed",
            "peer text\nforged warning\u{202e}txt",
        );
        let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        let context = value["context"].as_str().unwrap();
        assert!(!context.contains('\n'));
        assert!(!context.contains('\u{202e}'));
        assert!(context.contains("peer text"));
    }
}
