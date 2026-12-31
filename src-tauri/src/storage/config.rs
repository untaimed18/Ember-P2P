use std::path::{Path, PathBuf};

use tracing::info;

use crate::storage::paths;
use crate::types::AppSettings;

/// Marks Auto upload slots in `config.json`. In memory Auto is
/// `max_concurrent_uploads == 0`, which 1.7.1 and earlier repaired to one slot
/// and saved, so a downgrade left one upload slot. On disk Auto is this flag
/// beside a count every build accepts, [`UPLOAD_SLOTS_AUTO_ON_DISK`].
const UPLOAD_SLOTS_AUTO_KEY: &str = "upload_slots_auto";
/// The count an older build reads while Auto is on: eMule's own floor of four
/// slots (`max(MIN_UP_CLIENTS_ALLOWED, 4)`), which Auto never goes under.
const UPLOAD_SLOTS_AUTO_ON_DISK: u32 = 4;

/// `settings` as `config.json` holds them. Every writer of the file goes
/// through this, so Auto upload slots are never stored as 0, and the keys
/// this build does not know ([`AppSettings::extra`]) are written back.
pub(crate) fn settings_json(settings: &AppSettings) -> serde_json::Result<String> {
    let mut value = serde_json::to_value(settings)?;
    if let Some(fields) = value.as_object_mut() {
        for (key, kept) in &settings.extra {
            if key != UPLOAD_SLOTS_AUTO_KEY && !fields.contains_key(key) {
                fields.insert(key.clone(), kept.clone());
            }
        }
        if settings.max_concurrent_uploads == 0 {
            fields.insert("max_concurrent_uploads".into(), UPLOAD_SLOTS_AUTO_ON_DISK.into());
            fields.insert(UPLOAD_SLOTS_AUTO_KEY.into(), true.into());
        }
    }
    serde_json::to_string_pretty(&value)
}

/// `config.json` read back, Auto upload slots included, and whether the file
/// should be written again in the current form: one an earlier build wrote
/// with Auto as 0, which would otherwise stay that way until some other save
/// and still downgrade to one slot.
///
/// The flag reads as Auto only beside [`UPLOAD_SLOTS_AUTO_ON_DISK`], the
/// count written with it. A count edited by hand beside the flag is the
/// count: a number set by hand to four is never written with the flag.
fn parse_settings(data: &str) -> serde_json::Result<(AppSettings, bool)> {
    let value: serde_json::Value = serde_json::from_str(data)?;
    let flagged = value.get(UPLOAD_SLOTS_AUTO_KEY).and_then(serde_json::Value::as_bool) == Some(true);
    // Written by every Ember since silent updates came (1.7.1). Without it the
    // profile is older still, and like every existing one is asked rather
    // than finding them on (`silent_update_offered`).
    let predates_silent_updates = value.get("silent_update_enabled").is_none();
    let mut settings: AppSettings = serde_json::from_value(value)?;
    if predates_silent_updates {
        settings.silent_update_enabled = false;
    }
    // Written from `max_concurrent_uploads` alone, so a stale flag can never
    // reach the file beside a count set by hand to four.
    settings.extra.remove(UPLOAD_SLOTS_AUTO_KEY);
    let old_auto = !flagged && settings.max_concurrent_uploads == 0;
    if flagged && settings.max_concurrent_uploads == UPLOAD_SLOTS_AUTO_ON_DISK {
        settings.max_concurrent_uploads = 0;
    }
    Ok((settings, old_auto))
}

/// The defaults a `config.json` that cannot be used is replaced with, still on
/// the network interface it named. Resetting that too would send every
/// connection out of whatever interface is up, off the VPN the user bound
/// Ember to, which is what the binding is there to prevent (`net_bind`). A
/// value that is itself unreadable is kept as far as it reads: it names no
/// interface, so the network stays off until one is chosen again.
fn defaults_on_its_interface(data: &str) -> AppSettings {
    let field = |key: &str| -> Option<String> {
        match serde_json::from_str::<serde_json::Value>(data) {
            Ok(value) => value.get(key).and_then(serde_json::Value::as_str).map(str::to_string),
            // Not JSON at all: the value may still read as written.
            Err(_) => regex::Regex::new(&format!(r#""{key}"\s*:\s*"([^"]*)""#))
                .ok()?
                .captures(data)
                .map(|found| found[1].to_string()),
        }
    };
    let usable = |text: String| -> String {
        let mut text: String = text.chars().filter(|c| !c.is_control()).collect();
        while text.len() > 256 {
            text.pop();
        }
        text
    };
    let mut settings = AppSettings::default();
    if let Some(interface) = field("bind_interface").map(usable) {
        if !interface.is_empty() {
            tracing::warn!("Keeping the network interface config.json named, so the reset cannot move traffic off it");
        }
        settings.bind_interface = interface;
    }
    if let Some(name) = field("bind_interface_name").map(usable) {
        settings.bind_interface_name = name;
    }
    // Nor may the reset start sharing files of the types it said never to.
    if let Some(list) = field("never_shared_extensions") {
        settings.never_shared_extensions = crate::sharing::never_shared::repair(&list);
    }
    settings
}

/// Run a file read again for up to half a second before giving up on it: a
/// virus scanner or backup program holding the file lets go in moments. A
/// file that is not there is an answer, not a failure. Blocking.
pub(crate) fn retry_read<T>(
    mut read: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let mut waits = [50u64, 150, 300].into_iter();
    loop {
        match read() {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => match waits.next() {
                Some(ms) => std::thread::sleep(std::time::Duration::from_millis(ms)),
                None => return Err(error),
            },
            settled => return settled,
        }
    }
}

/// `std::fs::read` through [`retry_read`].
pub(crate) fn read_with_retry(path: &Path) -> std::io::Result<Vec<u8>> {
    retry_read(|| std::fs::read(path))
}

/// What is stored at the path of `config.json`.
#[derive(Debug, PartialEq, Eq)]
enum StoredConfig {
    /// Nothing: a new install.
    Missing,
    Text(String),
    /// Read, but not UTF-8: damaged. Holds what of it is text.
    NotText(String),
}

/// Read `config.json`. An error means the settings are there and could not be
/// read just now, which says nothing about whether they are damaged.
fn read_config(path: &Path) -> std::io::Result<StoredConfig> {
    let bytes = retry_read(|| {
        // An interrupted Windows replace parks the destination under a fixed
        // backup name and leaves nothing at `path`. Reading that as "absent"
        // means a fresh install: every setting resets and every shared folder
        // is dropped, and the defaults are then written back over the
        // recovered file, making the loss permanent. Restore before deciding.
        crate::security::recover_interrupted_replace(path);
        match std::fs::read(path) {
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && crate::security::interrupted_replace_backup_exists(path) =>
            {
                Err(std::io::Error::other(
                    "an interrupted save left it as config.json.ember-replace-bak, which could not be renamed back",
                ))
            }
            read => read,
        }
    });
    match bytes {
        Ok(bytes) => Ok(match String::from_utf8(bytes) {
            Ok(text) => StoredConfig::Text(text),
            Err(error) => {
                StoredConfig::NotText(String::from_utf8_lossy(error.as_bytes()).into_owned())
            }
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(StoredConfig::Missing),
        Err(error) => Err(error),
    }
}

/// Move a corrupt or semantically-invalid `config.json` aside so the user's
/// original settings stay recoverable, returning the backup path on success.
/// Uses a timestamp + counter so repeated failures within the same wall-clock
/// second don't clobber a previous backup.
fn backup_corrupt_config(config_path: &Path, reason: &str) -> anyhow::Result<PathBuf> {
    let ts = chrono::Utc::now().format("%Y%m%d%H%M%S");
    let mut bak = config_path.with_extension(format!("json.{ts}.bak"));
    let mut n = 1u32;
    while bak.exists() && n < 1000 {
        bak = config_path.with_extension(format!("json.{ts}.{n}.bak"));
        n += 1;
    }
    // The search gives up after 1000 attempts. Writing to the name it stopped
    // at would destroy the config preserved by an earlier failure — the one
    // recoverable copy this function exists to keep — so fail closed instead.
    if bak.exists() {
        anyhow::bail!(
            "config.json {reason}, but every backup name for this second is already \
             taken; refusing to overwrite a previously preserved copy"
        );
    }
    if std::fs::rename(config_path, &bak).is_ok() {
        tracing::warn!(
            "config.json {reason}; reset to defaults. Original preserved at {}",
            bak.display()
        );
        Ok(bak)
    } else if std::fs::copy(config_path, &bak).is_ok() {
        std::fs::remove_file(config_path).map_err(|e| {
            anyhow::anyhow!(
                "Copied unreadable config.json to {}, but could not remove the original: {e}",
                bak.display()
            )
        })?;
        tracing::warn!(
            "config.json {reason}; reset to defaults. Original copied to {}",
            bak.display()
        );
        Ok(bak)
    } else {
        anyhow::bail!(
            "config.json {reason}, and it could not be moved or copied to a backup; \
             refusing to overwrite the only recoverable copy"
        )
    }
}

/// Compares two filesystem paths for equality without requiring either to
/// exist on disk. `Path::canonicalize` needs a real, resolvable path and
/// silently fails to detect equality for a not-yet-created folder — exactly
/// the situation these migration checks run into on a fresh install/first
/// launch, before the app has created its default download subfolder.
/// Falling back to plain `Path` equality in that case is case-sensitive and
/// mixed-separator-sensitive on Windows, which can miss a match that's
/// semantically the same folder (e.g. a config.json hand-edited or written
/// by a different code path with different casing) and add a harmless but
/// confusing duplicate `shared_folders` entry. Comparing via `components()`
/// instead normalizes separators and trailing slashes; the Windows-only
/// ASCII case-fold matches its case-insensitive filesystem.
fn paths_likely_equal(a: &Path, b: &Path) -> bool {
    let normalize = |p: &Path| {
        p.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/")
    };
    let (na, nb) = (normalize(a), normalize(b));
    if cfg!(target_os = "windows") {
        na.eq_ignore_ascii_case(&nb)
    } else {
        na == nb
    }
}

/// One-shot upgrade that turns the Ember overlay on for profiles created while
/// it was still opt-in.
///
/// Such a config stores `ember_native_enabled: false` because that was the
/// default at the time, not because the user chose it. The overlay bootstraps
/// from other clients rather than a central pool, so it is only useful when
/// ordinary profiles take part — hence the flip. `ember_default_on_migrated`
/// is what keeps it one-shot.
///
/// Skipped entirely on a fresh install, where the default already applies.
/// After this runs, [`force_ember_always_on`] still turns the overlay on for
/// any profile that had it off.
///
/// Returns `(config_needs_saving, told_the_user_we_turned_it_on)`. The second
/// flag drives a startup notice: joining the overlay publishes source records
/// carrying this node's address and keyword records for its shared files, and we
/// cannot distinguish "false because that was the default" from "false because
/// the user chose it", so the one case where we override a possible choice is not
/// something to leave in a log line nobody reads.
fn migrate_ember_default_on(settings: &mut AppSettings, config_existed: bool) -> (bool, bool) {
    if !config_existed || settings.ember_default_on_migrated {
        return (false, false);
    }
    let mut turned_on = false;
    if !settings.ember_native_enabled {
        settings.ember_native_enabled = true;
        turned_on = true;
        info!(
            "Joining the Ember Network for this profile: it is always on from this \
             version and the stored value predates that default."
        );
    }
    settings.ember_default_on_migrated = true;
    (true, turned_on)
}

/// What new profiles started with before: 5 up to 1.7.5, then 10. Each release
/// left existing profiles at the number they had.
const EARLIER_DEFAULT_MAX_DOWNLOADS: [u32; 2] = [5, 10];

/// Move a profile still at an earlier default of Max downloads to the present
/// one, once. A default looks the same on disk as the same number chosen by
/// hand, so someone who chose 5 or 10 is moved too and can set it back: the
/// marker keeps it from happening again. Any other number was chosen, and stays.
///
/// Returns whether the config needs saving.
fn raise_default_max_downloads(settings: &mut AppSettings) -> bool {
    if std::mem::replace(&mut settings.max_downloads_default_raised, true) {
        return false;
    }
    if EARLIER_DEFAULT_MAX_DOWNLOADS.contains(&settings.max_concurrent_downloads) {
        info!(
            "Raising Max downloads from its earlier default of {} to {}",
            settings.max_concurrent_downloads,
            crate::types::DEFAULT_MAX_DOWNLOADS
        );
        settings.max_concurrent_downloads = crate::types::DEFAULT_MAX_DOWNLOADS;
    }
    true
}

/// The overlay cannot be turned off. Flip any stored `false` so a profile that
/// had it disabled (or a hand-edited config) still joins.
fn force_ember_always_on(settings: &mut AppSettings) -> bool {
    if settings.ember_native_enabled {
        return false;
    }
    settings.ember_native_enabled = true;
    true
}

pub struct AppConfig {
    pub settings: AppSettings,
    config_path: PathBuf,
    /// Set to the `.bak` path when `config.json` was corrupt at load time and
    /// the app fell back to defaults. Lets startup surface a non-silent notice
    /// to the user (their settings were reset; the original is recoverable).
    pub corrupt_backup: Option<PathBuf>,
    /// Set when the one-shot migration turned the Ember overlay on for a profile
    /// that had it off. Startup surfaces a notice, for the same reason the
    /// corrupt-config recovery does: it is a change the user did not ask for, and
    /// this one puts them on a network.
    pub ember_default_on_applied: bool,
}

impl AppConfig {
    pub fn load(app_handle: &crate::host::AppHandle) -> anyhow::Result<Self> {
        let app_dir = paths::ensure_data_dir_with_app(app_handle)
            .map_err(|e| anyhow::anyhow!("Failed to prepare data dir: {e}"))?;

        let config_path = app_dir.join("config.json");

        // Settings that are there but cannot be read end the launch, as an
        // unreadable database does. Running on defaults instead would share,
        // download and connect as the user never chose, off the network
        // interface they bound Ember to, and the first save would then replace
        // the real settings. Nothing is touched, so the next launch tries again.
        let stored = match read_config(&config_path) {
            Ok(stored) => stored,
            Err(error) => {
                let message = format!(
                    "Ember could not read its settings file, so it will not start with the wrong \
                     settings:\n\n{}\n\n{error}\n\nThe file has not been changed. Close any program \
                     that may be using it, check that your account can open it, and start Ember again.",
                    config_path.display()
                );
                #[cfg(feature = "desktop")]
                crate::show_fatal_startup_dialog(&message);
                anyhow::bail!("{message}");
            }
        };
        let config_existed = stored != StoredConfig::Missing;
        let mut corrupt_backup: Option<PathBuf> = None;
        let mut config_changed = false;
        let mut settings = if config_existed {
            // What an unreadable file still says of its network interface, so
            // the reset keeps Ember off any other route.
            let mut unreadable: Option<String> = None;
            let data = match stored {
                StoredConfig::Text(data) => Some(data),
                StoredConfig::NotText(text) => {
                    unreadable = Some(text);
                    corrupt_backup = Some(backup_corrupt_config(&config_path, "is not UTF-8 text")?);
                    config_changed = true;
                    None
                }
                StoredConfig::Missing => None,
            };
            match data.as_deref().map(parse_settings) {
                None => unreadable.as_deref().map(defaults_on_its_interface).unwrap_or_default(),
                // Parsed cleanly. Soft-repair out-of-range numerics / invalid
                // enums first so a hand-edited or downgraded config.json does
                // not wipe every setting. Overlapping shared folders from older
                // builds are also soft-fixed. Only if validation still fails
                // (e.g. forbidden paths) do we backup and reset — last resort.
                // Completely unreadable JSON is handled in the Err branch below.
                Some(Ok((mut s, old_auto))) => {
                    // Rewritten now, so a downgrade before any other save
                    // finds four slots rather than repairing 0 to one.
                    config_changed |= old_auto;
                    let (deduped, deduped_changed) =
                        crate::commands::settings::dedupe_overlapping_shared_folders(
                            std::mem::take(&mut s.shared_folders),
                        );
                    s.shared_folders = deduped;
                    if deduped_changed {
                        tracing::warn!(
                            "Removed overlapping/duplicate shared folders from config on load"
                        );
                        config_changed = true;
                    }
                    if crate::commands::settings::soft_repair_settings(&mut s) {
                        tracing::warn!(
                            "Soft-repaired out-of-range or invalid settings fields on load"
                        );
                        config_changed = true;
                    }
                    if !s.preview_player.is_empty()
                        && !crate::network::ed2k::preview::player_path_is_local(
                            std::path::Path::new(&s.preview_player),
                        )
                    {
                        tracing::warn!(
                            "Cleared a configured media player that is not on a local drive"
                        );
                        s.preview_player.clear();
                        config_changed = true;
                    }
                    match crate::commands::settings::validate_settings(&s) {
                        Ok(()) => s,
                        Err(e) => {
                            corrupt_backup = Some(backup_corrupt_config(
                                &config_path,
                                &format!("has invalid settings after soft-repair ({e})"),
                            )?);
                            config_changed = true;
                            defaults_on_its_interface(data.as_deref().unwrap_or_default())
                        }
                    }
                }
                Some(Err(e)) => {
                    corrupt_backup = Some(backup_corrupt_config(
                        &config_path,
                        &format!("corrupt ({e})"),
                    )?);
                    config_changed = true;
                    defaults_on_its_interface(data.as_deref().unwrap_or_default())
                }
            }
        } else {
            AppSettings::default()
        };
        // Defaults standing in for a file that could not be used are still an
        // existing profile's, which skips the wizard below: asked about silent
        // updates, as every existing profile is, rather than switched to them.
        if corrupt_backup.is_some() {
            settings.silent_update_enabled = false;
            settings.silent_update_offered = false;
        }

        // Existing users who upgrade to a version with the wizard should skip it.
        // Only applies when a real config file existed on disk (not a fresh install).
        if config_existed && !settings.setup_complete {
            settings.setup_complete = true;
            config_changed = true;
        }

        let (ember_migrated, mut ember_default_on_applied) =
            migrate_ember_default_on(&mut settings, config_existed);
        if force_ember_always_on(&mut settings) {
            ember_default_on_applied = true;
            config_changed = true;
        }
        config_changed |= ember_migrated;
        config_changed |= raise_default_max_downloads(&mut settings);

        // Migrate: old configs pointed download_folder directly at the user's
        // Downloads dir.  It should be a Ember subfolder so we don't pollute it.
        if !settings.download_folder.is_empty() {
            let dl = std::path::Path::new(&settings.download_folder);
            let is_default = directories::UserDirs::new()
                .and_then(|u| u.download_dir().map(|d| d.to_path_buf()))
                .map(|d| paths_likely_equal(dl, &d))
                .unwrap_or(false);
            if is_default
                && dl
                    .file_name()
                    .map(|n| !n.eq_ignore_ascii_case("Ember"))
                    .unwrap_or(false)
            {
                let migrated = dl.join("Ember").to_string_lossy().to_string();
                tracing::info!(
                    "Migrating download_folder: {} -> {}",
                    settings.download_folder,
                    migrated
                );
                settings.download_folder = migrated;
                let _ = std::fs::create_dir_all(&settings.download_folder);
                config_changed = true;
            }
        }

        // Seed the default share once, not on every launch. Existing configs
        // from builds predating this marker are marked as already considered:
        // those builds always seeded the folder themselves, so an absent entry
        // means the user deliberately removed it and must be respected.
        if !settings.default_shared_folder_seeded {
            let should_seed = !config_existed || corrupt_backup.is_some();
            if should_seed && !settings.download_folder.is_empty() {
                let completed_path =
                    std::path::Path::new(&settings.download_folder).join("Downloads");
                let completed_dir = completed_path.to_string_lossy().to_string();
                let already_shared = settings.shared_folders.iter().any(|f| {
                    let a = std::path::Path::new(f);
                    let b = &completed_path;
                    paths_likely_equal(a, b)
                        || a.canonicalize()
                            .ok()
                            .zip(b.canonicalize().ok())
                            .is_some_and(|(ca, cb)| ca == cb)
                });
                if !already_shared {
                    tracing::info!("Adding default shared folder: {completed_dir}");
                    settings.shared_folders.push(completed_dir);
                }
            }
            settings.default_shared_folder_seeded = true;
            config_changed = true;
        }

        if config_changed {
            let data = settings_json(&settings)?;
            crate::security::atomic_write(&config_path, data.as_bytes(), true)?;
        }

        info!("Config loaded from {}", config_path.display());
        Ok(Self {
            settings,
            config_path,
            corrupt_backup,
            ember_default_on_applied,
        })
    }

    /// Serialize the *given* settings to JSON and return the data + path for
    /// async writing, without touching the in-memory config. This lets the
    /// caller drop the RwLock before doing file I/O, and lets it persist to
    /// disk first and only commit the new settings to `self.settings` after the
    /// write succeeds, so a failed write can't leave the running config diverged
    /// from disk. The tmp path is a placeholder for back-compat; the actual temp
    /// path is generated uniquely per write inside `write_to_disk`.
    pub fn prepare_save_settings(
        &self,
        settings: &AppSettings,
    ) -> anyhow::Result<(String, std::path::PathBuf, std::path::PathBuf)> {
        let data = settings_json(settings)?;
        Ok((data, self.config_path.clone(), self.config_path.clone()))
    }

    /// Where `config.json` lives, for writers that run before the config is
    /// shared behind its lock (the startup apply of an eMule import).
    pub fn config_path(&self) -> &std::path::Path {
        &self.config_path
    }

    /// Blocking file write -- call this OUTSIDE of the RwLock.
    /// `_tmp_path` is retained for back-compat but ignored; `atomic_write`
    /// generates a unique temp path internally.
    pub fn write_to_disk(
        data: &str,
        _tmp_path: &std::path::Path,
        final_path: &std::path::Path,
    ) -> anyhow::Result<()> {
        crate::security::atomic_write(final_path, data.as_bytes(), true)?;
        info!("Config saved");
        Ok(())
    }
}

#[cfg(test)]
mod ember_default_on_tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ember-config-{name}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Only a file that was read can be found damaged. One that could not be
    /// is an error, neither a new install nor a config to move aside.
    #[test]
    fn a_config_that_cannot_be_read_is_not_a_damaged_or_missing_one() {
        let dir = scratch("read");
        let path = dir.join("config.json");
        assert_eq!(read_config(&path).unwrap(), StoredConfig::Missing);
        std::fs::write(&path, b"{}").unwrap();
        assert_eq!(read_config(&path).unwrap(), StoredConfig::Text("{}".into()));
        std::fs::write(&path, b"{\xff}").unwrap();
        assert_eq!(read_config(&path).unwrap(), StoredConfig::NotText("{\u{fffd}}".into()));

        // A folder in its place stands in for a file that will not open.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(read_config(&path).is_err());
        assert!(path.is_dir());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "nothing is moved aside");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_read_that_fails_for_a_moment_is_tried_again() {
        let mut calls = 0;
        let read = retry_read(|| {
            calls += 1;
            if calls < 3 {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            } else {
                Ok(calls)
            }
        });
        assert_eq!(read.unwrap(), 3);

        let mut calls = 0;
        let missing: std::io::Result<()> = retry_read(|| {
            calls += 1;
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        });
        assert!(missing.is_err());
        assert_eq!(calls, 1, "a missing file is not waited for");
    }

    /// Auto upload slots go to disk as a flag beside a count an older build
    /// accepts, and come back as Auto; a number set by hand stays that number.
    #[test]
    fn auto_upload_slots_survive_a_round_trip_and_a_downgrade() {
        let auto = AppSettings { max_concurrent_uploads: 0, ..AppSettings::default() };
        let on_disk = settings_json(&auto).unwrap();
        let raw: serde_json::Value = serde_json::from_str(&on_disk).unwrap();
        assert_eq!(raw["max_concurrent_uploads"], 4, "an older build reads a usable count");
        assert_eq!(raw["upload_slots_auto"], true);
        assert_eq!(slots(&on_disk), (0, false), "Auto again, nothing to rewrite");

        let manual = AppSettings { max_concurrent_uploads: 7, ..AppSettings::default() };
        let on_disk = settings_json(&manual).unwrap();
        let raw: serde_json::Value = serde_json::from_str(&on_disk).unwrap();
        assert_eq!(raw["max_concurrent_uploads"], 7);
        assert!(raw.get("upload_slots_auto").is_none());
        assert_eq!(slots(&on_disk), (7, false));

        // A config a build before this one wrote, with Auto stored as 0: Auto,
        // and written again in the current form at once.
        let mut old = serde_json::to_value(&auto).unwrap();
        old.as_object_mut().unwrap().remove("upload_slots_auto");
        assert_eq!(slots(&old.to_string()), (0, true));

        // A count edited by hand beside the flag is the count.
        let mut edited: serde_json::Value = serde_json::from_str(&settings_json(&auto).unwrap()).unwrap();
        edited["max_concurrent_uploads"] = 10.into();
        assert_eq!(slots(&edited.to_string()), (10, false));
    }

    /// A key this build does not know is written back as read, under the
    /// known fields; the Auto flag is written from the count alone.
    #[test]
    fn unknown_keys_survive_a_load_and_save() {
        let mut written_later = serde_json::to_value(AppSettings {
            max_concurrent_uploads: 0,
            ..AppSettings::default()
        })
        .unwrap();
        let object = written_later.as_object_mut().unwrap();
        object.insert("later_setting".into(), serde_json::json!({"on": false}));
        object.insert("upload_slots_auto".into(), true.into());
        object.insert("max_concurrent_uploads".into(), UPLOAD_SLOTS_AUTO_ON_DISK.into());

        let (mut settings, _) = parse_settings(&written_later.to_string()).unwrap();
        assert_eq!(settings.max_concurrent_uploads, 0);
        assert!(!settings.extra.contains_key(UPLOAD_SLOTS_AUTO_KEY));
        let saved: serde_json::Value =
            serde_json::from_str(&settings_json(&settings).unwrap()).unwrap();
        assert_eq!(saved["later_setting"], serde_json::json!({"on": false}));
        assert_eq!(saved, written_later, "nothing lost or added");

        // A manual four no longer reads as Auto after the flag came in from
        // disk, and a known field wins over an extra key of its name.
        settings.max_concurrent_uploads = UPLOAD_SLOTS_AUTO_ON_DISK;
        settings.extra.insert("nickname".into(), serde_json::json!("stale"));
        let saved = settings_json(&settings).unwrap();
        let raw: serde_json::Value = serde_json::from_str(&saved).unwrap();
        assert!(raw.get(UPLOAD_SLOTS_AUTO_KEY).is_none());
        assert_eq!(raw["nickname"], serde_json::json!(settings.nickname));
        let (reread, _) = parse_settings(&saved).unwrap();
        assert_eq!(reread.max_concurrent_uploads, UPLOAD_SLOTS_AUTO_ON_DISK);
        assert_eq!(reread.extra.keys().collect::<Vec<_>>(), ["later_setting"]);
    }

    /// One unreadable ignore entry no longer fails the parse, which on load
    /// meant moving the file aside and resetting every setting.
    #[test]
    fn a_bad_ignored_member_keeps_every_other_setting_on_load() {
        let mut value = serde_json::to_value(AppSettings {
            search_timeout_secs: 77,
            auto_away_minutes: 120,
            room_dm_policy: "friends".into(),
            ..AppSettings::default()
        })
        .unwrap();
        value["ignored_members"] = serde_json::json!([
            { "pubkey": "ab".repeat(32) },
            { "rooms": null },
        ]);
        let (mut settings, _) = parse_settings(&value.to_string()).expect("still parses");
        crate::commands::settings::soft_repair_settings(&mut settings);
        crate::commands::settings::validate_settings(&settings).expect("still valid");
        assert_eq!(settings.search_timeout_secs, 77);
        assert_eq!(settings.auto_away_minutes, 120, "a later build's idle time is kept");
        assert_eq!(settings.room_dm_policy, "friends", "and its policy");
        assert_eq!(settings.ignored_members.map(|list| list.len()), Some(1));
    }

    /// A config reset to defaults keeps the interface Ember was bound to, so
    /// the reset cannot put traffic on the wrong one; whatever else was wrong
    /// with the file.
    #[test]
    fn a_reset_config_stays_on_its_network_interface() {
        let mut bound = serde_json::to_value(AppSettings::default()).unwrap();
        bound["bind_interface"] = "{6B29FC40-CA47-1067-B31D-00DD010662DA}".into();
        bound["bind_interface_name"] = "VPN".into();
        bound["download_folder"] = "C:\\Windows\\System32".into();
        let reset = defaults_on_its_interface(&bound.to_string());
        assert_eq!(reset.bind_interface, "{6B29FC40-CA47-1067-B31D-00DD010662DA}");
        assert_eq!(reset.bind_interface_name, "VPN");
        assert_eq!(reset.download_folder, AppSettings::default().download_folder, "everything else resets");

        let mut unparsable = bound.clone();
        unparsable["search_timeout_secs"] = "many".into();
        assert!(parse_settings(&unparsable.to_string()).is_err());
        assert_eq!(defaults_on_its_interface(&unparsable.to_string()).bind_interface_name, "VPN");

        let truncated = r#"{"nickname": "x", "bind_interface": "tun0", "bind_interface_name": "wg", "tcp_po"#;
        let reset = defaults_on_its_interface(truncated);
        assert_eq!((reset.bind_interface.as_str(), reset.bind_interface_name.as_str()), ("tun0", "wg"));

        let mut strange = bound;
        strange["bind_interface"] = format!("tun\u{7}{}", "x".repeat(400)).into();
        let reset = defaults_on_its_interface(&strange.to_string());
        assert!(reset.bind_interface.starts_with("tunx") && reset.bind_interface.len() == 256);
        crate::commands::settings::validate_settings(&reset).expect("a reset config can be saved");

        let not_utf8 = String::from_utf8_lossy(b"{\"nickname\": \"\xff\xfe\", \"bind_interface\": \"tun0\"}");
        assert_eq!(defaults_on_its_interface(&not_utf8).bind_interface, "tun0", "a file that is not UTF-8");

        let unbound = defaults_on_its_interface("not json at all");
        assert!(unbound.bind_interface.is_empty());
    }

    /// Nor does the reset start sharing files of the types the user said are
    /// never shared.
    #[test]
    fn a_reset_config_keeps_the_types_never_shared() {
        let truncated = r#"{"nickname": "x", "never_shared_extensions": "nfo|*|txt", "tcp_po"#;
        assert_eq!(defaults_on_its_interface(truncated).never_shared_extensions, "nfo|txt");
        assert_eq!(defaults_on_its_interface(r#"{"tcp_port": "x"}"#).never_shared_extensions, "");
    }

    /// One entry that cannot be used, in a config edited by hand, costs neither
    /// the others nor the rest of the settings.
    #[test]
    fn a_bad_never_shared_entry_is_dropped_on_load() {
        let mut value = serde_json::to_value(AppSettings::default()).unwrap();
        value["search_timeout_secs"] = 77.into();
        value["never_shared_extensions"] = ".NFO;a/b, txt".into();
        let (mut settings, _) = parse_settings(&value.to_string()).unwrap();
        assert!(crate::commands::settings::soft_repair_settings(&mut settings));
        assert_eq!(settings.never_shared_extensions, "nfo|txt");
        assert_eq!(settings.search_timeout_secs, 77);
        crate::commands::settings::validate_settings(&settings).expect("still valid");
    }

    /// The upload-slot count a config reads as, and whether it is rewritten.
    fn slots(data: &str) -> (u32, bool) {
        let (settings, rewrite) = parse_settings(data).unwrap();
        (settings.max_concurrent_uploads, rewrite)
    }

    /// Silent updates are on for a new install, but a profile from before is
    /// asked (`silent_update_offered`) rather than finding them on, even one
    /// written before the setting existed; what a profile chose stays.
    #[test]
    fn an_existing_profile_is_asked_about_silent_updates_rather_than_switched() {
        let fresh = AppSettings::default();
        assert!(fresh.silent_update_enabled && fresh.silent_update_offered);

        let mut written = serde_json::to_value(AppSettings::default()).unwrap();
        written.as_object_mut().unwrap().remove("silent_update_offered");
        for chosen in [false, true] {
            written["silent_update_enabled"] = chosen.into();
            let (settings, _) = parse_settings(&written.to_string()).unwrap();
            assert_eq!(settings.silent_update_enabled, chosen, "a choice stays");
            assert!(!settings.silent_update_offered, "and the profile is asked once");
        }

        written.as_object_mut().unwrap().remove("silent_update_enabled");
        let (older, _) = parse_settings(&written.to_string()).unwrap();
        assert!(!older.silent_update_enabled, "from before 1.7.1: off until asked");
        assert!(!older.silent_update_offered);
    }

    /// An earlier default is raised once, and only once: put back by hand it
    /// stays. A number that was never a default was chosen.
    #[test]
    fn only_an_earlier_default_of_max_downloads_is_raised_and_only_once() {
        let saved = |count: u32| {
            let mut written = serde_json::to_value(AppSettings::default()).unwrap();
            let fields = written.as_object_mut().unwrap();
            fields.remove("max_downloads_default_raised");
            fields.insert("max_concurrent_downloads".into(), count.into());
            parse_settings(&written.to_string()).unwrap().0
        };
        for (count, after) in [(5, 50), (10, 50), (1, 1), (9, 9), (20, 20), (50, 50)] {
            let mut settings = saved(count);
            assert!(raise_default_max_downloads(&mut settings), "the marker has to be saved");
            assert_eq!(settings.max_concurrent_downloads, after, "from {count}");
        }

        let mut settings = saved(10);
        raise_default_max_downloads(&mut settings);
        settings.max_concurrent_downloads = 10;
        let (mut reread, _) = parse_settings(&settings_json(&settings).unwrap()).unwrap();
        assert!(!raise_default_max_downloads(&mut reread));
        assert_eq!(reread.max_concurrent_downloads, 10, "set back by hand");

        let mut fresh = AppSettings::default();
        assert!(!raise_default_max_downloads(&mut fresh), "nothing to save on a first run");
        assert_eq!(fresh.max_concurrent_downloads, crate::types::DEFAULT_MAX_DOWNLOADS);
    }

    /// A config from the opt-in era stores `false` because that was the
    /// default, not because anyone chose it. Leaving those profiles off would
    /// starve the overlay of the very peers it bootstraps from.
    #[test]
    fn an_upgraded_profile_joins_the_network() {
        let mut settings = AppSettings {
            ember_native_enabled: false,
            ember_default_on_migrated: false,
            ..AppSettings::default()
        };
        let (changed, notify) = migrate_ember_default_on(&mut settings, true);
        assert!(changed);
        assert!(settings.ember_native_enabled);
        assert!(settings.ember_default_on_migrated);
        assert!(
            notify,
            "the user has to be told we put them on a network they had switched off"
        );
    }

    /// An upgraded profile that already had it on is not something to announce:
    /// nothing changed for that user, so a notice would only be noise.
    #[test]
    fn an_upgrade_that_changes_nothing_is_not_announced() {
        let mut settings = AppSettings {
            ember_native_enabled: true,
            ember_default_on_migrated: false,
            ..AppSettings::default()
        };
        let (changed, notify) = migrate_ember_default_on(&mut settings, true);
        assert!(changed, "the marker still has to be persisted");
        assert!(!notify);
    }

    /// The whole point of the old marker was that switching off survived
    /// the next restart. That choice is no longer honoured: the overlay
    /// is always on, so a stored `false` is turned back on.
    #[test]
    fn turning_the_network_off_is_no_longer_honoured() {
        let mut settings = AppSettings {
            ember_native_enabled: false,
            ember_default_on_migrated: true,
            ..AppSettings::default()
        };
        let (changed, notify) = migrate_ember_default_on(&mut settings, true);
        assert!(!changed);
        assert!(!notify);
        assert!(!settings.ember_native_enabled);
        assert!(force_ember_always_on(&mut settings));
        assert!(settings.ember_native_enabled);
    }

    #[test]
    fn already_on_is_left_alone_by_the_always_on_lock() {
        let mut settings = AppSettings::default();
        assert!(settings.ember_native_enabled);
        assert!(!force_ember_always_on(&mut settings));
    }

    /// A fresh install already has the default applied, so the migration must
    /// not claim the config changed and force a redundant save on first run.
    #[test]
    fn a_fresh_install_is_left_alone() {
        let mut settings = AppSettings::default();
        let (changed, notify) = migrate_ember_default_on(&mut settings, false);
        assert!(!changed);
        assert!(!notify);
        assert!(settings.ember_native_enabled);
    }
}
