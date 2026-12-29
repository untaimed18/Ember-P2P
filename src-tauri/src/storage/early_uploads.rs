//! What was uploaded of files that are still being downloaded.
//!
//! A file's totals are kept in its known.met record, and a download has none
//! until it finishes. Its parts are shared from the first one on, so what went
//! out by then was in no total at all. It is counted here and handed to the
//! record when the download finishes.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

const FILE: &str = "early_uploads.json";
/// Downloads given up on leave their counts behind; the oldest go first.
const MAX_FILES: usize = 2_000;
const MAX_AGE_SECS: i64 = 180 * 24 * 3600;
const MAX_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarlyUploads {
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub requests: u32,
    #[serde(default)]
    pub accepted: u32,
    /// Unix time of the last change.
    #[serde(default)]
    at: i64,
}

#[derive(Default)]
struct Store {
    files: HashMap<String, EarlyUploads>,
    dirty: bool,
}

impl Store {
    fn add(&mut self, hash: &[u8; 16], bytes: u64, requests: u32, accepted: u32, now: i64) {
        let entry = self.files.entry(hex::encode(hash)).or_default();
        entry.bytes = entry.bytes.saturating_add(bytes);
        entry.requests = entry.requests.saturating_add(requests);
        entry.accepted = entry.accepted.saturating_add(accepted);
        entry.at = now;
        self.dirty = true;
        if self.files.len() > MAX_FILES {
            if let Some(oldest) =
                self.files.iter().min_by_key(|(_, totals)| totals.at).map(|(hash, _)| hash.clone())
            {
                self.files.remove(&oldest);
            }
        }
    }

    fn take(&mut self, hash: &[u8; 16]) -> EarlyUploads {
        let taken = self.files.remove(&hex::encode(hash));
        self.dirty |= taken.is_some();
        taken.unwrap_or_default()
    }

    fn from_bytes(bytes: &[u8], now: i64) -> Self {
        let mut files: HashMap<String, EarlyUploads> =
            serde_json::from_slice(bytes).unwrap_or_default();
        files.retain(|hash, totals| hash.len() == 32 && now.saturating_sub(totals.at) <= MAX_AGE_SECS);
        Self { files, dirty: false }
    }
}

static STORE: std::sync::LazyLock<parking_lot::Mutex<Store>> =
    std::sync::LazyLock::new(Default::default);
/// One save at a time, so an older one cannot land on a newer.
static SAVING: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// Take up what the last session left. Blocking; before the network starts.
pub fn load(data_dir: &Path) {
    let path = data_dir.join(FILE);
    if std::fs::metadata(&path).is_ok_and(|meta| meta.len() <= MAX_FILE_BYTES) {
        match std::fs::read(&path) {
            Ok(bytes) => *STORE.lock() = Store::from_bytes(&bytes, chrono::Utc::now().timestamp()),
            Err(error) => tracing::warn!("Could not read {FILE}: {error}"),
        }
    }
}

/// Count an upload of a file that has no known.met record yet.
pub fn add(hash: &[u8; 16], bytes: u64, requests: u32, accepted: u32) {
    STORE.lock().add(hash, bytes, requests, accepted, chrono::Utc::now().timestamp());
}

/// What was counted for `hash`, now its record's to keep.
pub fn take(hash: &[u8; 16]) -> EarlyUploads {
    STORE.lock().take(hash)
}

/// Save what changed. Blocking.
pub fn save(data_dir: &Path) {
    let _saving = SAVING.lock();
    let bytes = {
        let mut store = STORE.lock();
        if !store.dirty {
            return;
        }
        store.dirty = false;
        serde_json::to_vec(&store.files)
    };
    let saved = bytes
        .map_err(std::io::Error::other)
        .and_then(|bytes| crate::security::atomic_write(&data_dir.join(FILE), &bytes, false));
    if let Err(error) = saved {
        STORE.lock().dirty = true;
        tracing::warn!("Could not save {FILE}: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_add_up_and_are_handed_over_once() {
        let mut store = Store::default();
        store.add(&[1; 16], 100, 1, 0, 10);
        store.add(&[1; 16], 50, 0, 1, 20);
        let bytes = serde_json::to_vec(&store.files).unwrap();
        let mut again = Store::from_bytes(&bytes, 30);
        assert_eq!(
            again.take(&[1; 16]),
            EarlyUploads { bytes: 150, requests: 1, accepted: 1, at: 20 }
        );
        assert!(again.dirty, "gone from the file too");
        assert_eq!(again.take(&[1; 16]), EarlyUploads::default());
    }

    #[test]
    fn abandoned_downloads_do_not_pile_up() {
        let mut store = Store::default();
        for n in 0..=MAX_FILES as u32 {
            let mut hash = [0u8; 16];
            hash[..4].copy_from_slice(&n.to_be_bytes());
            store.add(&hash, 1, 0, 0, i64::from(n));
        }
        assert_eq!(store.files.len(), MAX_FILES);
        assert_eq!(store.take(&[0; 16]).bytes, 0, "the oldest went");
        let bytes = serde_json::to_vec(&store.files).unwrap();
        assert!(Store::from_bytes(&bytes, MAX_AGE_SECS + 1_000_000).files.is_empty());
        assert!(Store::from_bytes(b"not json", 0).files.is_empty());
    }
}
