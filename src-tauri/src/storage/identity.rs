use std::path::Path;

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tracing::info;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::network::ember::crypto;
use crate::network::kad::types::KadId;

/// Contents written to the `identity.protected` tripwire once a wrapped
/// identity has been stored. The scheme is recorded in the payload rather than
/// inferred from the running platform, so a profile copied between machines
/// still names the file the user actually has to recover.
#[cfg(target_os = "windows")]
const PROTECTION_MARKER: &[u8] = b"DPAPI-v1";
#[cfg(not(target_os = "windows"))]
const PROTECTION_MARKER: &[u8] = b"EMBRSEC-v1";

fn protection_scheme_description(marker: &[u8]) -> &'static str {
    if marker.starts_with(b"DPAPI") {
        "a DPAPI-protected identity"
    } else {
        "an identity wrapped by this machine's key store"
    }
}

fn protection_recovery_step(marker: &[u8]) -> &'static str {
    if marker.starts_with(b"DPAPI") {
        "Restore the identity.json that was protected for the original Windows user account, \
         or delete identity.json and identity.protected together to consent to a new identity."
    } else {
        "Restore the identity.json that was wrapped on this machine (unlocking your login \
         keyring first if it is locked), or delete identity.json and identity.protected \
         together to consent to a new identity."
    }
}

/// There is an identity, or was, and it cannot be opened however often it is
/// tried: the errors of [`NodeIdentity::load_or_create`] the user may answer
/// with a new identity. Any other, such as a full disk or a file another
/// program holds, says nothing against the identity itself.
#[derive(Debug)]
pub struct UnopenableIdentity(String);

impl std::fmt::Display for UnopenableIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnopenableIdentity {}

/// Left beside a new identity made in place of one that could not be opened,
/// until the database has been told (`Database::start_over_as_someone_new`).
/// It names the folder the old one is kept in, and then who the new one is.
const START_OVER_OWED: &str = "identity-start-over.pending";

/// Persistent node identity, equivalent to eMule's preferencesKad.dat + preferences.dat.
/// The KAD ID and user hash are generated once and reused across sessions so other
/// nodes recognize us in their routing tables and credit systems.
///
/// Security notes:
/// - On-disk layout is a protected JSON payload written via
///   `security::atomic_write` with `restrict=true`, which applies mode 0o600 on
///   Unix and a Windows ACL limiting access to the current user (see
///   `restrict_file_permissions`).
/// - Windows releases wrap the serialized identity with current-user DPAPI
///   (`CryptProtectData` / `CryptUnprotectData`) via `secret_store`. Non-Windows
///   developer/CI builds retain the restricted-file-permission fallback.
///   The identity is not a cryptographic secret that rotates, but leaking
///   `user_hash` / `ember_hash` deanonymizes the node across sessions.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct NodeIdentity {
    pub kad_id: [u8; 16],
    pub user_hash: [u8; 16],
    /// Random seed for generating UDP verify keys (stable per session in eMule,
    /// but we persist it so verify keys remain valid across short restarts)
    pub udp_key_seed: u32,
    /// Ember node ID: BLAKE3(ed25519_public_key)[0..16].
    /// Derived deterministically from the Ed25519 keypair.
    #[serde(default)]
    pub ember_hash: [u8; 16],
    /// Ed25519 secret key (32 bytes). Used for signing DHT messages and records.
    #[serde(default)]
    pub ed25519_secret_key: [u8; 32],
    /// Ed25519 public key (32 bytes). Shared with other Ember nodes for verification.
    #[serde(default)]
    pub ed25519_public_key: [u8; 32],
    /// X25519 static private key (32 bytes) for Noise protocol transport encryption.
    #[serde(default)]
    pub noise_private_key: [u8; 32],
    /// X25519 static public key (32 bytes) for Noise protocol transport encryption.
    #[serde(default)]
    pub noise_public_key: [u8; 32],
    /// Random secret carried in the `ember3:` friend code. The rendezvous
    /// intro capability is derived from it, so a public key seen in a room
    /// roster is not enough to locate this node. Resettable, so the live
    /// value is `network::friend_intro::own_intro_secret`; this is the
    /// persisted copy read at startup.
    #[serde(default)]
    pub intro_secret: [u8; crypto::INTRO_SECRET_LEN],
}

impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("kad_id", &"[redacted]")
            .field("user_hash", &"[redacted]")
            .field("udp_key_seed", &"[redacted]")
            .field("ember_hash", &"[redacted]")
            .field("ed25519_secret_key", &"[redacted]")
            .field("ed25519_public_key", &"[redacted]")
            .field("noise_private_key", &"[redacted]")
            .field("noise_public_key", &"[redacted]")
            .field("intro_secret", &"[redacted]")
            .finish()
    }
}

impl NodeIdentity {
    fn generate() -> anyhow::Result<Self> {
        let mut rng = OsRng;
        let mut kad_id = [0u8; 16];
        let mut user_hash = [0u8; 16];
        rng.fill_bytes(&mut kad_id);
        rng.fill_bytes(&mut user_hash);
        if user_hash[0] == 14 {
            user_hash[0] = 15;
        }
        // eMule's client marker (`CPreferences::CreateUserHash`): its
        // `GetHashType` reads a hash without it as not-eMule, which contradicts
        // the eMule Hello we send. Only new identities get it — changing an
        // existing hash is a userhash change to every peer that remembers us,
        // and eMule bans those for two hours.
        user_hash[5] = 14;
        user_hash[14] = 111;
        let udp_key_seed: u32 = rng.next_u32();

        let signing_key = SigningKey::generate(&mut OsRng);
        let public_key = signing_key.verifying_key();
        let ember_hash = crypto::node_id_from_public_key(&public_key);

        let noise_params: snow::params::NoiseParams = "Noise_XX_25519_ChaChaPoly_BLAKE2s"
            .parse()
            .expect("static Noise pattern string is always valid");
        let noise_keypair = snow::Builder::new(noise_params)
            .generate_keypair()
            .map_err(|e| anyhow::anyhow!("Noise keypair generation failed: {e:?}"))?;
        let mut noise_private_key = [0u8; 32];
        let mut noise_public_key = [0u8; 32];
        noise_private_key.copy_from_slice(&noise_keypair.private);
        noise_public_key.copy_from_slice(&noise_keypair.public);

        Ok(NodeIdentity {
            kad_id,
            user_hash,
            udp_key_seed,
            ember_hash,
            ed25519_secret_key: signing_key.to_bytes(),
            ed25519_public_key: public_key.to_bytes(),
            noise_private_key,
            noise_public_key,
            intro_secret: crypto::generate_intro_secret(),
        })
    }

    fn save(&self, data_dir: &Path) -> anyhow::Result<()> {
        let data = Zeroizing::new(serde_json::to_vec_pretty(self)?);
        let protected = Zeroizing::new(crate::storage::secret_store::protect(&data)?);
        crate::security::atomic_write(&data_dir.join("identity.json"), &protected, true)?;
        crate::security::atomic_write(
            &data_dir.join("identity.protected"),
            PROTECTION_MARKER,
            true,
        )?;
        Ok(())
    }

    /// Replace the intro secret, invalidating every `ember3:` code shared so
    /// far. Friends already confirmed both ways are unaffected: they find us
    /// through pairwise capabilities, which do not involve this secret.
    pub fn rotate_intro_secret(
        data_dir: &Path,
    ) -> anyhow::Result<[u8; crypto::INTRO_SECRET_LEN]> {
        let mut id = Self::load_or_create(data_dir)?;
        let mut fresh = crypto::generate_intro_secret();
        while fresh == id.intro_secret || fresh == [0u8; crypto::INTRO_SECRET_LEN] {
            fresh = crypto::generate_intro_secret();
        }
        id.intro_secret = fresh;
        id.save(data_dir)?;
        Ok(fresh)
    }

    pub fn kad_id(&self) -> KadId {
        KadId(self.kad_id)
    }

    /// Replace the eD2K user hash and keep the rest of the identity. Used by
    /// an eMule import: peers hold that user's credits against eMule's hash,
    /// alongside the SecIdent key imported with it. Ember's own KAD id and
    /// Ember keys stay, so friends and KAD contacts are unaffected.
    pub fn replace_user_hash(data_dir: &Path, user_hash: [u8; 16]) -> anyhow::Result<()> {
        let mut id = Self::load_or_create(data_dir)?;
        id.user_hash = user_hash;
        id.save(data_dir)
    }

    /// Whether there is an identity, or a trace of one, in `data_dir`.
    pub fn exists(data_dir: &Path) -> bool {
        ["identity.json", "identity.json.ember-replace-bak", "identity.protected"]
            .iter()
            .any(|name| data_dir.join(name).exists())
    }

    /// Move an identity that cannot be opened out of the way, for a new one to
    /// be made in its place, and with it the SecIdent and chat keys if they
    /// cannot be either: sealed the same way, they are most often lost
    /// together, and one left there keeps chat and channels locked and every
    /// backup failing for good. Nothing is deleted: the folder the files are
    /// kept in is returned.
    pub fn set_aside(data_dir: &Path) -> anyhow::Result<std::path::PathBuf> {
        // A key an interrupted save left parked, and that cannot be put back just
        // now, may be a good one. Written anew over it, it would be lost.
        let cryptkey = data_dir.join("cryptkey.dat");
        for path in [&cryptkey, &data_dir.join(crate::storage::database::CHAT_KEY_FILE)] {
            crate::security::recover_interrupted_replace(path);
            if crate::security::interrupted_replace_backup_exists(path) {
                anyhow::bail!(
                    "{} is in use by another program. Close it, or restart your computer, and start Ember again.",
                    path.display()
                );
            }
        }
        let name = format!("identity-set-aside-{}", chrono::Local::now().format("%Y%m%d-%H%M%S"));
        let kept = data_dir.join(&name);
        std::fs::create_dir_all(&kept)?;
        // Before anything is moved, so a crash from here on does not lose it.
        crate::security::atomic_write(&data_dir.join(START_OVER_OWED), name.as_bytes(), false)?;
        let move_out = |name: &str| match std::fs::rename(data_dir.join(name), kept.join(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(anyhow::anyhow!("could not move {name} to {}: {e}", kept.display())),
        };
        // The identity first: if it cannot be moved it may open yet, and the
        // keys that go with it must still be there.
        move_out("identity.json")?;
        move_out("identity.json.ember-replace-bak")?;
        let opens = |stored: &[u8]| crate::storage::secret_store::unprotect(stored).is_ok();
        // Only what is there and cannot be opened: a file that could not be
        // read just now is left alone.
        if std::fs::read(&cryptkey).is_ok_and(|stored| !opens(&stored)) {
            std::fs::rename(&cryptkey, kept.join("cryptkey.dat"))
                .map_err(|e| anyhow::anyhow!("could not move cryptkey.dat to {}: {e}", kept.display()))?;
        }
        crate::storage::database::replace_unopenable_chat_key(data_dir, &kept)?;
        // The marker last: with the identity gone and it still there, the next
        // start refuses to make a new one, as it should while this is half done.
        move_out("identity.protected")?;
        Ok(kept)
    }

    /// Whether the database has yet to be told of a new identity made by
    /// [`Self::set_aside`]: whether the identity here is that one. Not when that
    /// stopped half way, or the old one was put back since: then nobody is new.
    pub fn start_over_owed(data_dir: &Path) -> bool {
        let Ok(owed) = std::fs::read_to_string(data_dir.join(START_OVER_OWED)) else {
            return false;
        };
        let here = std::fs::read(data_dir.join("identity.json"))
            .ok()
            .and_then(|stored| crate::storage::secret_store::unprotect(&stored).ok())
            .and_then(|plain| serde_json::from_slice::<Self>(&plain).ok());
        here.is_some_and(|id| owed.lines().nth(1) == Some(hex::encode(id.ember_hash).as_str()))
    }

    /// It has, or a backup brought back an identity and a database together.
    pub fn start_over_done(data_dir: &Path) {
        match std::fs::remove_file(data_dir.join(START_OVER_OWED)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                tracing::warn!("Could not remove {START_OVER_OWED}: {e}");
            }
            _ => {}
        }
    }

    /// Load identity from disk, or generate and save a new one.
    ///
    /// Identity loss silently rotates `user_hash` / `ember_hash`, which breaks
    /// the user's KAD reputation, credits, and friend relationships. So on a
    /// *parse failure* (malformed JSON) we **refuse to start** rather than
    /// generate a new identity: the raw file is moved aside with a `.corrupt`
    /// suffix and the user is expected to either restore from a backup or
    /// explicitly delete both files to consent to a reset.
    ///
    /// Only the `NotFound` case (genuinely no identity yet) triggers automatic
    /// generation.
    pub fn load_or_create(data_dir: &Path) -> anyhow::Result<Self> {
        let path = data_dir.join("identity.json");
        let protected_marker = data_dir.join("identity.protected");
        // A crash inside `atomic_write`'s Windows replace-fallback can leave the
        // identity parked under its backup name with nothing at `path`. Reaching
        // the `NotFound` arm below would then mint a fresh KAD id and user hash and
        // discard every friendship and upload credit — the one loss this function
        // otherwise goes out of its way to refuse. Restore first; a no-op when
        // there is nothing parked.
        crate::security::recover_interrupted_replace(&path);
        crate::security::recover_interrupted_replace(&protected_marker);
        match std::fs::read(&path) {
            Ok(raw) => {
                // Unwrap at-rest protection. Legacy plaintext files pass
                // through unchanged and are re-saved in protected form below.
                let was_protected = crate::storage::secret_store::is_protected(&raw);
                // Deliberately not gated on the platform. This tripwire was
                // Windows-only while the Unix secret store was a documented
                // pass-through and a plaintext identity.json was simply what
                // Unix looked like; `secret_store` now really wraps on Unix, so
                // an unguarded Unix build accepts a plaintext file carrying an
                // attacker's keypair as a migration and re-wraps it as its own.
                if let Ok(marker) = std::fs::read(&protected_marker) {
                    if !was_protected {
                        // The marker records which scheme wrapped the identity,
                        // so a profile carried between platforms is still told
                        // which file it actually needs back.
                        let scheme = protection_scheme_description(&marker);
                        let recovery = protection_recovery_step(&marker);
                        return Err(UnopenableIdentity(format!(
                            "Identity protection downgrade detected at {}: this installation has \
                             previously stored {}, but identity.json is now plaintext. Refusing \
                             the replacement to prevent silent identity takeover. {}",
                            path.display(),
                            scheme,
                            recovery
                        ))
                        .into());
                    }
                }
                let data = match crate::storage::secret_store::unprotect(&raw) {
                    Ok(d) => d,
                    Err(unwrap_err) => {
                        tracing::error!("identity.json could not be decrypted: {unwrap_err}");
                        let bak = path.with_extension("json.corrupt");
                        let backup_note = match std::fs::copy(&path, &bak) {
                            Ok(_) => {
                                crate::security::restrict_file_permissions(&bak);
                                format!("A copy has been saved to {}. ", bak.display())
                            }
                            Err(bak_err) => {
                                tracing::warn!(
                                    "Failed to back up undecryptable identity.json: {bak_err}"
                                );
                                String::new()
                            }
                        };
                        // The recoverable cause differs by platform, and naming
                        // the wrong one sends the user somewhere useless. On
                        // Unix the usual reason is a keyring that is simply not
                        // reachable this launch (locked collection, or no D-Bus
                        // session because the app was started from a TTY or over
                        // SSH) — the file is intact and unlocking it is the fix.
                        #[cfg(target_os = "windows")]
                        let recovery = "Sign in as the original Windows user, or restore/delete \
                                        identity.json to reset.";
                        #[cfg(not(target_os = "windows"))]
                        let recovery = "If your login keyring is locked or unavailable (for \
                                        example when starting from a TTY or over SSH), unlock it \
                                        and start Ember again — the file itself is probably \
                                        intact. Otherwise restore/delete identity.json to reset.";
                        #[cfg(target_os = "windows")]
                        let cause = "is protected for a different Windows user account or is \
                                     corrupt";
                        #[cfg(not(target_os = "windows"))]
                        let cause = "could not be unwrapped with this machine's key store";
                        return Err(UnopenableIdentity(format!(
                            "Identity file at {} {} ({}). {}Refusing to generate a new identity \
                             automatically because this would permanently reset your KAD ID, \
                             user hash, friend relationships, and upload credits. {}",
                            path.display(),
                            cause,
                            unwrap_err,
                            backup_note,
                            recovery
                        ))
                        .into());
                    }
                };
                match serde_json::from_slice::<NodeIdentity>(&data) {
                    Ok(mut id) => {
                        // A legacy (unprotected) file is treated as needing
                        // migration so it gets re-saved in wrapped form. So is
                        // one wrapped under a superseded scheme: a Unix
                        // `EMBRSEC2`/`EMBRSEC3` blob is keyed by `$USER`, and it
                        // only stops depending on that variable being exported
                        // once it has been rewritten under the uid-keyed scheme.
                        let mut migrated = !was_protected
                            || crate::storage::secret_store::needs_rewrap(&raw);

                        // Migrate: older identities lack Ed25519 keys
                        if id.ed25519_secret_key == [0u8; 32] {
                            let signing_key = SigningKey::generate(&mut OsRng);
                            let public_key = signing_key.verifying_key();
                            id.ed25519_secret_key = signing_key.to_bytes();
                            id.ed25519_public_key = public_key.to_bytes();
                            id.ember_hash = crypto::node_id_from_public_key(&public_key);
                            migrated = true;
                            info!(
                                "Migrated identity: generated Ed25519 keypair, derived ember_hash"
                            );
                        } else if id.ember_hash == [0u8; 16] {
                            // Has keys but ember_hash wasn't derived yet
                            if let Some(pk) =
                                crypto::verifying_key_from_bytes(&id.ed25519_public_key)
                            {
                                id.ember_hash = crypto::node_id_from_public_key(&pk);
                                migrated = true;
                                info!("Migrated identity: derived ember_hash from existing Ed25519 key");
                            }
                        }

                        // Migrate: older identities lack Noise static keys
                        if id.noise_private_key == [0u8; 32] {
                            // Propagate instead of panicking: a parse/RNG failure
                            // during migration should surface as a clean startup
                            // error (caught by the caller), never crash the app.
                            let noise_params: snow::params::NoiseParams =
                                "Noise_XX_25519_ChaChaPoly_BLAKE2s".parse().map_err(|e| {
                                    anyhow::anyhow!(
                                        "invalid Noise params during identity migration: {e:?}"
                                    )
                                })?;
                            let noise_keypair = snow::Builder::new(noise_params)
                                .generate_keypair()
                                .map_err(|e| {
                                    anyhow::anyhow!(
                                        "Noise keypair generation failed during identity migration: {e:?}"
                                    )
                                })?;
                            id.noise_private_key.copy_from_slice(&noise_keypair.private);
                            id.noise_public_key.copy_from_slice(&noise_keypair.public);
                            migrated = true;
                            info!("Migrated identity: generated Noise static keypair");
                        }

                        if id.intro_secret == [0u8; crypto::INTRO_SECRET_LEN] {
                            id.intro_secret = crypto::generate_intro_secret();
                            migrated = true;
                            info!("Migrated identity: generated friend-code intro secret");
                        }

                        if migrated {
                            // Both buffers are the Ed25519 and Noise private keys
                            // in the clear — the serialized JSON always, and
                            // `protect`'s output too on non-Windows builds where
                            // it is a pass-through. A plain `Vec<u8>` leaves them
                            // in freed heap for the rest of the process lifetime
                            // and in any crash dump written afterwards; that is
                            // the exact reason `secret_store::unprotect` hands
                            // back `Zeroizing`.
                            let updated = Zeroizing::new(serde_json::to_vec_pretty(&id)?);
                            let protected =
                                Zeroizing::new(crate::storage::secret_store::protect(&updated)?);
                            crate::security::atomic_write(&path, &protected, true)?;
                        }
                        // The identity is open: that its marker cannot be
                        // written, on a full disk say, is no reason to stop.
                        if (was_protected || migrated)
                            && !std::fs::read(&protected_marker).is_ok_and(|held| held == PROTECTION_MARKER)
                        {
                            if let Err(e) =
                                crate::security::atomic_write(&protected_marker, PROTECTION_MARKER, true)
                            {
                                tracing::warn!("Could not write identity.protected: {e}");
                            }
                        }
                        info!(
                            "Loaded persistent identity (KAD ID={}…)",
                            &hex::encode(id.kad_id)[..4]
                        );
                        Ok(id)
                    }
                    Err(parse_err) => {
                        tracing::error!("identity.json is corrupt: {parse_err}");
                        let bak = path.with_extension("json.corrupt");
                        let backup_note = match std::fs::copy(&path, &bak) {
                            Ok(_) => {
                                crate::security::restrict_file_permissions(&bak);
                                format!("A copy has been saved to {}. ", bak.display())
                            }
                            Err(bak_err) => {
                                tracing::warn!(
                                    "Failed to back up corrupt identity.json: {bak_err}"
                                );
                                String::new()
                            }
                        };
                        Err(UnopenableIdentity(format!(
                            "Identity file at {} is corrupt ({}). {}\
                             Refusing to generate a new identity automatically because this would \
                             permanently reset your KAD ID, user hash, friend relationships, and \
                             upload credits. To reset, delete the identity.json file and restart; \
                             to recover, restore a backup copy of identity.json.",
                            path.display(),
                            parse_err,
                            backup_note
                        ))
                        .into())
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Absent is not the same as never existed. The marker is written
                // right after identity.json and only ever beside a stored
                // identity, and a backup still parked here means the restore
                // above failed rather than that there was nothing to restore.
                // Either way this profile has had an identity, so minting is the
                // silent reset every other arm of this match refuses — and worse
                // here, because `atomic_write` retries the restore and would
                // overwrite a recovered file with the new keypair.
                let parked = crate::security::interrupted_replace_backup_exists(&path);
                if parked || protected_marker.exists() {
                    let evidence = if parked {
                        "a parked identity.json.ember-replace-bak that could not be restored"
                    } else {
                        "identity.protected"
                    };
                    let missing = format!(
                        "Identity file at {} is missing, but this installation has stored an \
                         identity before ({}). Refusing to generate a new identity automatically \
                         because this would permanently reset your KAD ID, user hash, friend \
                         relationships, and upload credits. To recover, restore identity.json \
                         from a backup; to reset deliberately, delete identity.json, \
                         identity.protected, and identity.json.ember-replace-bak together.",
                        path.display(),
                        evidence
                    );
                    // Parked, it is there, and may well be put back next time.
                    if parked {
                        anyhow::bail!(missing);
                    }
                    return Err(UnopenableIdentity(missing).into());
                }
                let id = Self::generate()?;
                let data = Zeroizing::new(serde_json::to_vec_pretty(&id)?);
                let protected = Zeroizing::new(crate::storage::secret_store::protect(&data)?);
                std::fs::create_dir_all(data_dir)?;
                // In place of one set aside. Said before it is saved, so that no
                // crash leaves a new identity the database never hears of.
                let owed = data_dir.join(START_OVER_OWED);
                if let Ok(kept) = std::fs::read_to_string(&owed) {
                    let says = format!("{}\n{}", kept.lines().next().unwrap_or_default(), hex::encode(id.ember_hash));
                    crate::security::atomic_write(&owed, says.as_bytes(), false)?;
                }
                crate::security::atomic_write(&path, &protected, true)?;
                crate::security::atomic_write(&protected_marker, PROTECTION_MARKER, true)?;
                info!(
                    "Generated new identity (KAD ID={}…)",
                    &hex::encode(id.kad_id)[..4]
                );
                Ok(id)
            }
            Err(e) => {
                // For permission-denied / transient I/O errors, do NOT generate a
                // new identity — the real file may still be on disk and readable
                // next launch. Surface the error instead of masking it.
                Err(anyhow::anyhow!(
                    "Failed to read identity file at {}: {}. Fix the underlying I/O error \
                     (permissions, disk, antivirus) and restart.",
                    path.display(),
                    e
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every platform now wraps the identity at rest, so a plaintext
    /// `identity.json` next to a marker is an attacker's keypair being offered
    /// as a migration on any of them — not just Windows.
    #[test]
    fn protected_marker_rejects_plaintext_replacement() {
        let dir = std::env::temp_dir().join(format!(
            "ember-identity-downgrade-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let identity = NodeIdentity::generate().expect("test identity");
        std::fs::write(
            dir.join("identity.json"),
            serde_json::to_vec_pretty(&identity).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join("identity.protected"), PROTECTION_MARKER).unwrap();
        let error = NodeIdentity::load_or_create(&dir).unwrap_err().to_string();
        assert!(error.contains("downgrade"), "unexpected error: {error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The marker is only ever written beside a stored identity, so a marker
    /// with no `identity.json` means the file went missing rather than that this
    /// is a first run. Minting here reset the KAD ID, user hash, Ember identity,
    /// friendships and credits — silently, which is what every other arm of
    /// `load_or_create` exists to refuse.
    #[test]
    fn a_missing_identity_beside_a_marker_refuses_to_mint() {
        let dir = std::env::temp_dir().join(format!(
            "ember-identity-missing-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("identity.protected"), PROTECTION_MARKER).unwrap();

        let error = NodeIdentity::load_or_create(&dir).unwrap_err().to_string();
        assert!(
            error.contains("Refusing to generate a new identity"),
            "unexpected error: {error}"
        );
        assert!(
            !dir.join("identity.json").exists(),
            "a refusal must not leave a freshly minted identity behind"
        );

        // Consenting to a reset is deleting both, and that still works.
        std::fs::remove_file(dir.join("identity.protected")).unwrap();
        NodeIdentity::load_or_create(&dir).expect("a genuine first run still mints");
        assert!(dir.join("identity.json").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What the user agrees to when the identity can't be opened: the old one
    /// kept, whole, and a new one made.
    #[test]
    fn an_identity_set_aside_is_kept_and_makes_way_for_a_new_one() {
        let dir = std::env::temp_dir().join(format!(
            "ember-identity-aside-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let old = NodeIdentity::load_or_create(&dir).unwrap();
        let sealed = std::fs::read(dir.join("identity.json")).unwrap();

        let kept = NodeIdentity::set_aside(&dir).unwrap();
        assert_eq!(std::fs::read(kept.join("identity.json")).unwrap(), sealed);
        assert!(kept.join("identity.protected").exists());
        let new = NodeIdentity::load_or_create(&dir).unwrap();
        assert_ne!(new.ember_hash, old.ember_hash);
        // Moved back by hand, it is the identity again.
        assert_eq!(NodeIdentity::load_or_create(&kept).unwrap().ember_hash, old.ember_hash);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The keys lost with it go too, or chat and channels stay locked and no
    /// backup can be made; one that still opens stays where it is.
    #[test]
    fn keys_that_cannot_be_opened_are_set_aside_with_the_identity() {
        let dir = std::env::temp_dir().join(format!("ember-identity-keys-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let seal = |plain: &[u8]| crate::storage::secret_store::protect(plain).unwrap();
        let mut lost = seal(&[7; 32]);
        *lost.last_mut().unwrap() ^= 1;
        assert!(crate::storage::secret_store::unprotect(&lost).is_err());
        let chat_key = || {
            let stored = std::fs::read(dir.join("chat-history.key")).unwrap();
            crate::storage::secret_store::unprotect(&stored).unwrap().to_vec()
        };

        // Only an identity that is beyond opening is offered to be replaced.
        let replaceable = |dir: &Path| {
            NodeIdentity::load_or_create(dir).unwrap_err().downcast_ref::<UnopenableIdentity>().is_some()
        };
        let other = dir.join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("identity.json"), &lost).unwrap();
        assert!(replaceable(&other));
        std::fs::remove_file(other.join("identity.json")).unwrap();
        std::fs::write(other.join("identity.protected"), PROTECTION_MARKER).unwrap();
        assert!(replaceable(&other), "gone, and there once");
        // There, and not readable as a file.
        std::fs::create_dir_all(other.join("identity.json")).unwrap();
        assert!(!replaceable(&other));

        let usable = seal(b"keypair");
        std::fs::write(dir.join("cryptkey.dat"), &usable).unwrap();
        std::fs::write(dir.join("chat-history.key"), seal(&[7; 32])).unwrap();
        assert!(!NodeIdentity::exists(&dir));
        NodeIdentity::load_or_create(&dir).unwrap();
        // A marker another program holds does not stop one that opens.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let marker = dir.join("identity.protected");
            let held = std::fs::OpenOptions::new().read(true).share_mode(0).open(&marker).unwrap();
            assert!(std::fs::read(&marker).is_err());
            NodeIdentity::load_or_create(&dir).unwrap();
            drop(held);
        }
        assert!(NodeIdentity::exists(&dir) && !NodeIdentity::start_over_owed(&dir));
        let first = NodeIdentity::set_aside(&dir).unwrap();
        assert!(!NodeIdentity::start_over_owed(&dir), "nobody is new yet");
        std::fs::copy(first.join("identity.json"), dir.join("identity.json")).unwrap();
        NodeIdentity::load_or_create(&dir).unwrap();
        assert!(!NodeIdentity::start_over_owed(&dir), "the old one was put back");
        for name in ["identity.json", "identity.protected"] {
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        NodeIdentity::load_or_create(&dir).unwrap();
        assert!(NodeIdentity::start_over_owed(&dir));
        NodeIdentity::start_over_done(&dir);
        assert!(!NodeIdentity::start_over_owed(&dir));
        assert_eq!(std::fs::read(dir.join("cryptkey.dat")).unwrap(), usable);
        assert_eq!(chat_key(), [7; 32]);
        let _ = std::fs::remove_dir_all(first);

        std::fs::write(dir.join("cryptkey.dat"), &lost).unwrap();
        std::fs::write(dir.join("chat-history.key"), &lost).unwrap();
        let kept = NodeIdentity::set_aside(&dir).unwrap();
        assert!(!dir.join("cryptkey.dat").exists(), "a new one is made as the network starts");
        for name in ["cryptkey.dat", "chat-history.key"] {
            assert_eq!(std::fs::read(kept.join(name)).unwrap(), lost);
        }
        assert!(chat_key().len() == 32 && chat_key() != [7; 32]);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The other half of the same guard: a backup still parked after the restore
    /// attempt means the restore failed, so the identity exists and is merely
    /// unreachable. Whether it is still there is the only evidence that
    /// distinguishes that from a first run.
    #[test]
    fn a_parked_replace_backup_is_visible_to_the_mint_guard() {
        let dir = std::env::temp_dir().join(format!(
            "ember-identity-parked-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.json");
        assert!(!crate::security::interrupted_replace_backup_exists(&path));

        std::fs::write(dir.join("identity.json.ember-replace-bak"), b"parked").unwrap();
        assert!(crate::security::interrupted_replace_backup_exists(&path));
        let _ = std::fs::remove_dir_all(dir);
    }

    fn temp_identity_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ember-identity-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn intro_secret_is_generated_persisted_and_rotatable() {
        let dir = temp_identity_dir("intro");
        let first = NodeIdentity::load_or_create(&dir).expect("mint");
        assert_ne!(first.intro_secret, [0u8; crypto::INTRO_SECRET_LEN]);
        let reloaded = NodeIdentity::load_or_create(&dir).expect("reload");
        assert_eq!(reloaded.intro_secret, first.intro_secret);

        let rotated = NodeIdentity::rotate_intro_secret(&dir).expect("rotate");
        assert_ne!(rotated, first.intro_secret);
        let after = NodeIdentity::load_or_create(&dir).expect("reload after rotate");
        assert_eq!(after.intro_secret, rotated);
        assert_eq!(after.ed25519_public_key, first.ed25519_public_key);
        assert_eq!(after.kad_id, first.kad_id);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Identities written before the intro secret existed deserialize with an
    /// all-zero one, which would make every such install share a single
    /// "secret". Loading must mint a real one and persist it.
    #[test]
    fn legacy_identity_without_intro_secret_is_migrated() {
        let dir = temp_identity_dir("intro-legacy");
        let mut legacy = serde_json::to_value(NodeIdentity::generate().unwrap()).unwrap();
        legacy.as_object_mut().unwrap().remove("intro_secret");
        let protected =
            crate::storage::secret_store::protect(&serde_json::to_vec(&legacy).unwrap()).unwrap();
        std::fs::write(dir.join("identity.json"), protected).unwrap();

        let loaded = NodeIdentity::load_or_create(&dir).expect("load legacy");
        assert_ne!(loaded.intro_secret, [0u8; crypto::INTRO_SECRET_LEN]);
        let again = NodeIdentity::load_or_create(&dir).expect("reload");
        assert_eq!(again.intro_secret, loaded.intro_secret);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A marker travels with the profile, so the recovery step is chosen from
    /// what wrapped the file rather than from the platform now reading it.
    #[test]
    fn recovery_step_follows_the_marker_not_the_host() {
        assert!(protection_recovery_step(b"DPAPI-v1").contains("Windows user account"));
        assert!(protection_recovery_step(b"EMBRSEC-v1").contains("keyring"));
        assert!(protection_scheme_description(b"DPAPI-v1").contains("DPAPI"));
        assert!(protection_scheme_description(b"EMBRSEC-v1").contains("key store"));
    }
}
