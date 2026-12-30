//! Which library folders cannot be reached just now, on a drive that is
//! unplugged or a network share that is down.
//!
//! Their files stay in the Library, since the drive is expected back, but they
//! are not offered while nobody could get them.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::commands::sharing::path_key_covers;
use crate::search::index::normalize_path_key;

const EVERY: Duration = Duration::from_secs(30);
/// Before a folder missing once is looked for again: a network drive drops out
/// for a moment and a sleeping disk takes one to answer.
const AGAIN: Duration = Duration::from_secs(5);

static OFFLINE: parking_lot::RwLock<Vec<String>> = parking_lot::RwLock::new(Vec::new());
/// Whether [`OFFLINE`] holds any, so the usual case costs no lock per file.
static ANY: AtomicBool = AtomicBool::new(false);

/// Whether `path` is in a folder that cannot be reached.
pub fn is_offline(path: &str) -> bool {
    ANY.load(Ordering::Acquire) && in_any(&OFFLINE.read(), path)
}

/// `roots` as `normalize_path_key` forms. Asked of every file in passes over
/// the whole library, so the path is taken apart once and not per root.
fn in_any(roots: &[String], path: &str) -> bool {
    let key = normalize_path_key(path);
    roots.iter().any(|root| path_key_covers(root, &key))
}

/// The key forms of `roots`, without those inside another.
fn outermost_keys(roots: &[String]) -> Vec<String> {
    let mut keys: Vec<String> = roots.iter().map(|root| normalize_path_key(root)).collect();
    keys.sort();
    keys.dedup();
    let all = keys.clone();
    keys.retain(|key| !all.iter().any(|other| other != key && path_key_covers(other, key)));
    keys
}

fn reachable(root: &str) -> bool {
    match std::fs::metadata(Path::new(root)) {
        Ok(_) => true,
        // There, though not for us: a permission is not a missing drive.
        Err(error) => error.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

/// Look at each folder. Blocking.
fn look(roots: Vec<String>) -> Vec<(String, bool)> {
    // An empty card reader or disc drive is an answer, not something for
    // Windows to put up a "no disk" message about every half a minute.
    #[cfg(windows)]
    let before = {
        use windows_sys::Win32::System::Diagnostics::Debug::{SetThreadErrorMode, SEM_FAILCRITICALERRORS};
        let mut before = 0;
        // SAFETY: both arguments are valid for the call, which only changes
        // this thread's error mode.
        let set = unsafe { SetThreadErrorMode(SEM_FAILCRITICALERRORS, &mut before) } != 0;
        set.then_some(before)
    };
    let seen = roots
        .into_iter()
        .filter(|root| !root.is_empty())
        .map(|root| {
            let reachable = reachable(&root);
            (root, reachable)
        })
        .collect();
    #[cfg(windows)]
    if let Some(before) = before {
        // SAFETY: a null old-mode pointer is allowed. The thread goes back to
        // the pool as it came.
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::SetThreadErrorMode(before, std::ptr::null_mut());
        }
    }
    seen
}

/// How often each folder has been missing in a row.
#[derive(Default)]
struct Misses(HashMap<String, u8>);

impl Misses {
    /// Take up one look at the folders. Returns those offline, missing twice in
    /// a row, and whether one has been missing only once.
    fn note(&mut self, seen: Vec<(String, bool)>) -> (Vec<String>, bool) {
        let mut offline = Vec::new();
        let mut in_doubt = false;
        let mut next = HashMap::new();
        for (root, reachable) in seen {
            if reachable {
                continue;
            }
            let missed = self.0.get(&root).copied().unwrap_or(0).saturating_add(1);
            if missed >= 2 {
                offline.push(root.clone());
            } else {
                in_doubt = true;
            }
            next.insert(root, missed);
        }
        self.0 = next;
        offline.sort();
        offline.dedup();
        (offline, in_doubt)
    }
}

/// Keep watch over the library folders for as long as Ember runs. What is
/// offered follows each change.
pub fn spawn(app: crate::host::AppHandle) {
    use crate::host::Manager;
    crate::host::async_runtime::spawn(async move {
        let mut misses = Misses::default();
        // A change the network has not taken up yet.
        let mut owed = false;
        loop {
            let (config, network_tx) = {
                let state = app.state::<crate::app_state::AppState>();
                (state.config.clone(), state.network_tx.clone())
            };
            // Not the earlier download folders: only downloads are left there.
            let roots = {
                let settings = &config.read().await.settings;
                let mut roots = settings.shared_folders.clone();
                roots.push(settings.download_folder.clone());
                roots.extend(Some(&settings.completed_folder).filter(|folder| !folder.is_empty()).cloned());
                roots
            };
            // Off the runtime: a network share that is down can take a minute
            // to say so.
            let looked = tokio::task::spawn_blocking(move || look(roots)).await;
            let mut wait = EVERY;
            if let Ok(seen) = looked {
                let (offline, in_doubt) = misses.note(seen);
                if in_doubt {
                    wait = AGAIN;
                }
                let keys = outermost_keys(&offline);
                if *OFFLINE.read() != keys {
                    if keys.is_empty() {
                        tracing::info!("Every library folder can be reached again");
                    } else {
                        tracing::info!(
                            "Not offering files in folders that cannot be reached: {}",
                            offline.join(", ")
                        );
                    }
                    let any = !keys.is_empty();
                    *OFFLINE.write() = keys;
                    ANY.store(any, Ordering::Release);
                    owed = true;
                }
                if owed {
                    match crate::commands::sharing::reconcile_shared_files(&network_tx).await {
                        Ok(()) => owed = false,
                        // Asked again at the next look.
                        Err(error) => tracing::debug!("The network has not taken up the change yet: {error}"),
                    }
                }
            }
            tokio::time::sleep(wait).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_is_offline_once_missing_twice_in_a_row() {
        let seen = |there: bool| vec![("D:\\Media".to_string(), there), ("C:\\Files".to_string(), true)];
        let mut misses = Misses::default();
        assert_eq!(misses.note(seen(true)), (vec![], false));
        assert_eq!(misses.note(seen(false)), (vec![], true));
        assert_eq!(misses.note(seen(true)), (vec![], false), "it was only a moment");
        assert_eq!(misses.note(seen(false)), (vec![], true));
        assert_eq!(misses.note(seen(false)), (vec!["D:\\Media".to_string()], false));
        assert_eq!(misses.note(seen(false)), (vec!["D:\\Media".to_string()], false));
        assert_eq!(misses.note(seen(true)), (vec![], false), "back at once");
        assert_eq!(misses.note(vec![]), (vec![], false), "no longer shared");
    }

    #[test]
    fn only_files_inside_an_offline_folder_are_offline() {
        let root = if cfg!(windows) { r"D:\Media" } else { "/mnt/media" };
        let sep = std::path::MAIN_SEPARATOR;
        let roots = outermost_keys(&[format!("{root}{sep}Show"), root.to_string(), root.to_string()]);
        assert_eq!(roots, [normalize_path_key(root)], "one inside another says nothing more");
        assert!(in_any(&roots, &format!("{root}{sep}Show{sep}a.mkv")));
        assert!(!in_any(&roots, &format!("{root} 2{sep}a.mkv")));
        assert!(!in_any(&[], &format!("{root}{sep}a.mkv")));
        if cfg!(windows) {
            let drive = outermost_keys(&["E:\\".to_string()]);
            assert!(in_any(&drive, r"\\?\e:\a.mkv"));
            assert!(!in_any(&drive, r"F:\a.mkv"));
        }
    }

    #[test]
    fn a_folder_that_is_not_there_is_not_reachable() {
        let here = env!("CARGO_MANIFEST_DIR");
        assert!(reachable(here));
        assert!(!reachable(&format!("{here}{}no-such-folder", std::path::MAIN_SEPARATOR)));
    }
}
