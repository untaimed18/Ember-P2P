use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key as ChaChaKey, XChaCha20Poly1305, XNonce};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroize;

/// Derive a 16-byte Ember node ID from an Ed25519 public key.
///
/// Uses BLAKE3 to hash the 32-byte public key, then truncates to 16 bytes.
/// This produces a 128-bit ID compatible with the existing `ember_hash` field
/// while being cryptographically bound to the keypair.
pub fn node_id_from_public_key(public_key: &VerifyingKey) -> [u8; 16] {
    let hash = blake3::hash(public_key.as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_bytes()[..16]);
    id
}

/// Derive the 16-byte Ember node ID directly from raw Ed25519 public-key
/// bytes, returning `None` if the bytes are not a valid curve point.
///
/// This is the canonical way to (re)derive a contact's identity from material
/// that arrived over the wire (`FOUND_NODE` contact lists) or off disk
/// (`nodes_ember.dat`). Because the node ID is `BLAKE3(ed25519_pub)[..16]`, a
/// peer-supplied `node_id` is always redundant and must never be trusted — we
/// recompute it here so a malicious or corrupt source cannot inject a contact
/// under an ID it does not actually control (routing-table poisoning / eclipse
/// defense).
pub fn node_id_from_ed25519_bytes(bytes: &[u8; 32]) -> Option<[u8; 16]> {
    verifying_key_from_bytes(bytes).map(|vk| node_id_from_public_key(&vk))
}

/// Verify the identity-binding claim `BLAKE3(pubkey)[0..16] == advertised_hash`.
///
/// This is the cheap, offline half of full Ember identity verification: it
/// confirms that the peer is consistent about which Ed25519 key they claim
/// backs their 16-byte Ember hash, without requiring an interactive
/// challenge-response round trip. A peer that advertises a `pubkey` whose
/// BLAKE3 prefix doesn't match their `ember_hash` is lying about one of the
/// two; treat them as unverified.
///
/// Returns `false` if `pubkey` cannot be parsed as a valid Ed25519 point
/// (bad encoding / subgroup) — we refuse to bind an identity to a
/// non-curve-valid key under any circumstances.
///
/// This check is NOT a proof of private-key possession. Anyone who has
/// observed a peer's legitimate public key on the wire can replay it with
/// a matching hash. The authoritative gate is the secure-v2 handshake
/// (`ed2k::secure_stream`), whose Noise IK static key must be the X25519
/// form of this same identity key. Use this binding check as an always-on
/// pre-filter and the secure-v2 session as the gate whenever you're
/// granting friend-level trust.
pub fn verify_ember_hash_binding(pubkey: &[u8; 32], advertised_hash: &[u8; 16]) -> bool {
    match VerifyingKey::from_bytes(pubkey) {
        Ok(vk) => node_id_from_public_key(&vk) == *advertised_hash,
        Err(_) => false,
    }
}

/// Sign an arbitrary message with an Ed25519 signing key.
pub fn sign(signing_key: &SigningKey, message: &[u8]) -> [u8; 64] {
    signing_key.sign(message).to_bytes()
}

/// Verify an Ed25519 signature against a public key and message.
pub fn verify(public_key: &VerifyingKey, message: &[u8], signature: &[u8; 64]) -> bool {
    let sig = Signature::from_bytes(signature);
    public_key.verify_strict(message, &sig).is_ok()
}

/// Reconstruct a [`VerifyingKey`] from raw 32-byte public key material.
pub fn verifying_key_from_bytes(bytes: &[u8; 32]) -> Option<VerifyingKey> {
    VerifyingKey::from_bytes(bytes).ok()
}

/// Reconstruct a [`SigningKey`] from raw 32-byte secret key material.
pub fn signing_key_from_bytes(bytes: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(bytes)
}

/// Compute the BLAKE3 hash of a file's contents, returning the 32-byte digest.
///
/// This is the "Ember file hash" used for content integrity on the Ember
/// network (alongside the legacy ed2k MD4 hash for KAD/ED2K discovery).
///
/// Production hashing streams through [`Blake3FileHasher`] instead, since
/// shared files are too large to hold in memory; this one-shot form backs
/// the tests that pin the two against each other.
#[cfg(test)]
pub fn blake3_hash_file(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Incremental BLAKE3 hasher for large files that cannot be loaded into memory.
pub struct Blake3FileHasher {
    hasher: blake3::Hasher,
}

impl Blake3FileHasher {
    pub fn new() -> Self {
        Self {
            hasher: blake3::Hasher::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        *self.hasher.finalize().as_bytes()
    }
}

/// Streaming BLAKE3 of a file that is already open, from the start.
///
/// The completion paths verify against a handle whose identity has already been
/// checked, so reopening by path there would hand the check a different file
/// than the one being finalised.
pub fn blake3_hash_open_file(file: &mut std::fs::File) -> anyhow::Result<[u8; 32]> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Blake3FileHasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

// --- Friend-chat end-to-end encryption -------------------------------
//
// Friend chat (`OP_EMBER_CHAT_MSG`) is encrypted with an AEAD key derived
// from an X25519 Diffie-Hellman exchange between the two friends'
// long-term Ed25519 identity keys — the same keys that already back
// `ember_hash` and the secure-v2 handshake, converted to their X25519
// (Montgomery) form via the standard birational map between the two
// curve representations (the same technique libsodium's
// `crypto_sign_ed25519_{sk,pk}_to_curve25519` use). We deliberately reuse
// this identity key rather than minting a separate chat keypair: every
// friend session already requires both sides to have proven possession
// of it (the secure-v2 handshake), so there is no additional trust bootstrap
// needed, and no extra key to advertise, persist, or rotate.
//
// This gives confidentiality and integrity against anyone relaying or
// observing the TCP session (including a malicious/compromised
// rendezvous or relay hop — see `broker.rs`), but it is a *static* DH,
// not a ratcheting protocol: it does not provide forward secrecy against
// a future compromise of either party's long-term Ed25519 secret key.
// That tradeoff matches what's achievable without a persistent
// session/ratchet state store, and is a strict improvement over today's
// plaintext-on-the-wire chat.

/// Version tag for the friend-chat AEAD envelope (`version || nonce ||
/// ciphertext‖tag`). Bumped whenever the wire format, algorithm, or KDF
/// context changes, so old and new builds can never silently misinterpret
/// each other's bytes — see [`decrypt_chat_message`].
pub const CHAT_ENVELOPE_VERSION: u8 = 1;

/// XChaCha20-Poly1305 nonce length in bytes.
const CHAT_NONCE_LEN: usize = 24;
/// Poly1305 authentication tag length in bytes.
const CHAT_TAG_LEN: usize = 16;

/// Fixed per-message overhead `encrypt_chat_message` adds on top of the
/// plaintext (`version(1) + nonce(24) + tag(16)`). Any caller enforcing a
/// wire-size cap on `OP_EMBER_CHAT_MSG` payloads must add this to the
/// plaintext limit, or legitimate encrypted messages at the plaintext cap
/// will be rejected as oversized.
pub const CHAT_ENVELOPE_OVERHEAD: usize = 1 + CHAT_NONCE_LEN + CHAT_TAG_LEN;

/// HKDF "info" context binding the derived key to this exact purpose, so
/// the same raw X25519 DH output can never be reused (even accidentally)
/// as a key for some other protocol layered on the same identity keys.
const CHAT_KEY_INFO: &[u8] = b"ember-friend-chat-v1";
const PAIRWISE_KEY_INFO: &[u8] = b"ember-pairwise-capability-v1\0";
/// Rotating rendezvous capabilities change every fifteen minutes. Presence
/// entries expire sooner server-side, so accepting the previous epoch only
/// bridges a clock/boundary race and does not create a long-lived identifier.
pub const PAIRWISE_CAPABILITY_EPOCH_SECS: i64 = 15 * 60;

/// Derive the X25519 secret scalar corresponding to an Ed25519 signing
/// key's seed, per the standard Ed25519-to-X25519 conversion: hash the
/// 32-byte seed with SHA-512 and take the low 32 bytes (clamping is
/// applied later, at scalar-multiplication time, by `x25519-dalek`
/// itself). This is the exact same scalar Ed25519 uses internally to
/// compute the Edwards public key from the seed — X25519 and Ed25519
/// operate over the same underlying group, just with different point
/// encodings (Montgomery vs. Edwards).
fn ed25519_seed_to_x25519_scalar(seed: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha512::digest(seed);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&hash[..32]);
    hash.zeroize();
    scalar
}

/// Convert the persistent Ed25519 identity seed into the X25519 static
/// private key used by Ember's Noise protocols.  Keeping this conversion in
/// one place prevents the UDP and stream transports from accidentally binding
/// different long-term identities.
pub(crate) fn ed25519_seed_to_x25519_private(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_seed_to_x25519_scalar(seed)
}

/// Convert an Ed25519 public key (Edwards form) to its X25519
/// (Montgomery form) equivalent via the standard birational map between
/// the two curve representations.
///
/// Returns `None` if `ed25519_pubkey` isn't a strictly-valid, canonically
/// encoded Ed25519 point — we first run it through
/// [`VerifyingKey::from_bytes`] (the same strict check
/// [`verify_ember_hash_binding`] and every Ed25519 signature verification
/// in this codebase relies on) rather than only the more permissive
/// `curve25519-dalek` decompression, which accepts some non-canonical
/// encodings that reduce mod p. Callers must treat `None` as "cannot
/// derive a chat key with this peer" rather than panicking or falling
/// back to an insecure default.
fn ed25519_pubkey_to_x25519(ed25519_pubkey: &[u8; 32]) -> Option<X25519PublicKey> {
    VerifyingKey::from_bytes(ed25519_pubkey).ok()?;
    let point = CompressedEdwardsY(*ed25519_pubkey).decompress()?;
    Some(X25519PublicKey::from(point.to_montgomery().to_bytes()))
}

/// Public-key half of [`ed25519_seed_to_x25519_private`].
pub(crate) fn ed25519_public_to_x25519(ed25519_pubkey: &[u8; 32]) -> Option<[u8; 32]> {
    Some(ed25519_pubkey_to_x25519(ed25519_pubkey)?.to_bytes())
}

/// Derive the symmetric AEAD key used to encrypt/decrypt friend-chat
/// messages exchanged with `peer_ed25519_pubkey`, from our own Ed25519
/// identity seed.
///
/// Both sides of a friend session compute this independently (each using
/// their own secret and the other's already PoP-verified public key) and
/// arrive at the same 32-byte key, via X25519 Diffie-Hellman stretched
/// through HKDF-SHA256.
///
/// Returns `None` if `peer_ed25519_pubkey` isn't a valid curve point, or
/// if the DH exchange was non-contributory (see
/// [`x25519_dalek::SharedSecret::was_contributory`] — this rejects
/// degenerate/low-order peer keys that could otherwise force a
/// predictable shared secret).
pub fn derive_chat_key(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
) -> Option<[u8; 32]> {
    let their_x25519_pub = ed25519_pubkey_to_x25519(peer_ed25519_pubkey)?;
    let mut our_scalar = ed25519_seed_to_x25519_scalar(our_ed25519_seed);
    let our_secret = X25519StaticSecret::from(our_scalar);
    our_scalar.zeroize();
    let shared = our_secret.diffie_hellman(&their_x25519_pub);
    if !shared.was_contributory() {
        return None;
    }
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut key = [0u8; 32];
    // 32 bytes is always a valid HKDF-SHA256 output length (max is
    // 255 * 32), so `expand` cannot fail here.
    hk.expand(CHAT_KEY_INFO, &mut key)
        .expect("32-byte OKM is within HKDF-SHA256's output range");
    Some(key)
}

/// Current rotating epoch for pairwise rendezvous capabilities.
pub fn pairwise_capability_epoch(unix_seconds: i64) -> i64 {
    unix_seconds.div_euclid(PAIRWISE_CAPABILITY_EPOCH_SECS)
}

/// Derive a purpose- and epoch-bound pairwise capability from static X25519
/// DH. Only the two holders of the corresponding Ed25519 private keys can
/// compute it; knowing either stable Ember/Friend ID is insufficient.
pub fn derive_pairwise_capability(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    purpose: &[u8],
    epoch: i64,
) -> Option<[u8; 32]> {
    if purpose.is_empty() || purpose.len() > 64 {
        return None;
    }
    let their_x25519_pub = ed25519_pubkey_to_x25519(peer_ed25519_pubkey)?;
    let signing = SigningKey::from_bytes(our_ed25519_seed);
    let our_ed25519_pubkey = signing.verifying_key().to_bytes();
    let mut our_scalar = ed25519_seed_to_x25519_scalar(our_ed25519_seed);
    let our_secret = X25519StaticSecret::from(our_scalar);
    our_scalar.zeroize();
    let shared = our_secret.diffie_hellman(&their_x25519_pub);
    if !shared.was_contributory() {
        return None;
    }
    let (first, second) = if our_ed25519_pubkey <= *peer_ed25519_pubkey {
        (&our_ed25519_pubkey, peer_ed25519_pubkey)
    } else {
        (peer_ed25519_pubkey, &our_ed25519_pubkey)
    };
    let mut info = Vec::with_capacity(
        PAIRWISE_KEY_INFO.len() + 8 + 2 + purpose.len() + first.len() + second.len(),
    );
    info.extend_from_slice(PAIRWISE_KEY_INFO);
    info.extend_from_slice(&epoch.to_le_bytes());
    info.extend_from_slice(&(purpose.len() as u16).to_le_bytes());
    info.extend_from_slice(purpose);
    info.extend_from_slice(first);
    info.extend_from_slice(second);
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut capability = [0u8; 32];
    hk.expand(&info, &mut capability).ok()?;
    Some(capability)
}

/// Directional presence capability for `owner_ed25519_pubkey`. A friend pair
/// shares the DH secret, but each member registers a different owner-bound
/// capability, preventing the rendezvous server's key/value entry for one
/// peer from overwriting the other's presence.
pub fn derive_pairwise_presence_capability(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    owner_ed25519_pubkey: &[u8; 32],
    epoch: i64,
) -> Option<[u8; 32]> {
    let mut purpose = Vec::with_capacity(b"presence-owner-v1\0".len() + 32);
    purpose.extend_from_slice(b"presence-owner-v1\0");
    purpose.extend_from_slice(owner_ed25519_pubkey);
    derive_pairwise_capability(our_ed25519_seed, peer_ed25519_pubkey, &purpose, epoch)
}

/// Legacy friend-code intro presence, computable from the owner's public key
/// alone. Public keys are visible in every room roster, so this build no
/// longer registers it; it is only looked up, to reach peers on older builds.
/// Must stay byte-identical to the rendezvous server's copy.
pub fn derive_legacy_intro_presence_capability(
    owner_ed25519_pubkey: &[u8; 32],
    epoch: i64,
) -> [u8; 32] {
    let context = format!("ember-intro-presence-v1:{epoch}");
    blake3::derive_key(&context, owner_ed25519_pubkey)
}

/// Length of the per-identity intro secret carried in an `ember3:` code.
pub const INTRO_SECRET_LEN: usize = 16;

/// Per-epoch intro key for `owner_ed25519_pubkey`. The owner sends it to the
/// rendezvous server with each intro registration so the server can confirm
/// the capability belongs to the registering key, without ever learning the
/// long-lived secret: one epoch's key only opens that epoch's capability.
pub fn derive_intro_epoch_key(
    owner_ed25519_pubkey: &[u8; 32],
    intro_secret: &[u8; INTRO_SECRET_LEN],
    epoch: i64,
) -> [u8; 32] {
    let context = format!("ember-intro-epoch-key-v2:{epoch}");
    let mut input = [0u8; 32 + INTRO_SECRET_LEN];
    input[..32].copy_from_slice(owner_ed25519_pubkey);
    input[32..].copy_from_slice(intro_secret);
    let key = blake3::derive_key(&context, &input);
    input.zeroize();
    key
}

/// Intro capability from an epoch key. Must stay byte-identical to the
/// rendezvous server's `derive_sealed_intro_presence_capability`.
pub fn derive_sealed_intro_capability_from_key(
    owner_ed25519_pubkey: &[u8; 32],
    epoch_key: &[u8; 32],
    epoch: i64,
) -> [u8; 32] {
    let context = format!("ember-intro-presence-v2:{epoch}");
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(owner_ed25519_pubkey);
    input[32..].copy_from_slice(epoch_key);
    blake3::derive_key(&context, &input)
}

/// Friend-code intro presence: only holders of the owner's `ember3:` code
/// (public key plus intro secret) can compute it. The owner registers it on
/// every heartbeat so a one-sided Add Friend can locate them before pairwise
/// capabilities exist for both sides. Returns `(capability, epoch_key)`.
pub fn derive_sealed_intro_presence_capability(
    owner_ed25519_pubkey: &[u8; 32],
    intro_secret: &[u8; INTRO_SECRET_LEN],
    epoch: i64,
) -> ([u8; 32], [u8; 32]) {
    let epoch_key = derive_intro_epoch_key(owner_ed25519_pubkey, intro_secret, epoch);
    (
        derive_sealed_intro_capability_from_key(owner_ed25519_pubkey, &epoch_key, epoch),
        epoch_key,
    )
}

/// Presence of a feed on the rendezvous server, for followers who find no
/// source for its list: only holders of the feed's link (its publisher key
/// and salt) can compute it. Registered as a sealed intro, so the server
/// checks the epoch key derives the capability under the publisher's key
/// without learning which feed it is. Returns `(capability, epoch_key)`.
pub fn derive_feed_presence_capability(
    publisher_ed25519_pubkey: &[u8; 32],
    salt: &[u8; 16],
    epoch: i64,
) -> ([u8; 32], [u8; 32]) {
    let context = format!("ember-feed-presence-key-v1:{epoch}");
    let mut input = [0u8; 48];
    input[..32].copy_from_slice(publisher_ed25519_pubkey);
    input[32..].copy_from_slice(salt);
    let epoch_key = blake3::derive_key(&context, &input);
    (
        derive_sealed_intro_capability_from_key(publisher_ed25519_pubkey, &epoch_key, epoch),
        epoch_key,
    )
}

/// A fresh random intro secret.
pub fn generate_intro_secret() -> [u8; INTRO_SECRET_LEN] {
    let mut secret = [0u8; INTRO_SECRET_LEN];
    OsRng.fill_bytes(&mut secret);
    secret
}

/// Encrypt a friend-chat plaintext with a fresh random nonce.
///
/// Wire layout: `version(1) || nonce(24) || ciphertext‖tag`, with the version
/// byte bound in as AEAD associated data (see [`decrypt_chat_message`]).
pub fn encrypt_chat_message(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(key));
    let mut nonce_bytes = [0u8; CHAT_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    // A 32-byte key and a 24-byte random nonce make encryption failure
    // impossible for XChaCha20-Poly1305 at chat-message sizes (there's no
    // realistic way to hit its ~256 GiB per-nonce plaintext limit here).
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &[CHAT_ENVELOPE_VERSION],
            },
        )
        .expect("XChaCha20-Poly1305 encryption cannot fail for chat-sized plaintext");
    let mut out = Vec::with_capacity(1 + CHAT_NONCE_LEN + ciphertext.len());
    out.push(CHAT_ENVELOPE_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    out
}

/// Decrypt a friend-chat envelope produced by [`encrypt_chat_message`].
///
/// Returns `None` on any malformed input, unrecognised version byte, or
/// AEAD authentication failure. Callers must treat `None` as "could not
/// decrypt" and must never fall back to displaying the raw envelope bytes
/// as if they were plaintext — the only safe legacy fallback is to
/// re-attempt parsing the *original, un-decrypted* wire payload as
/// plain UTF-8 (for interop with a peer that hasn't upgraded yet).
///
/// The version byte is passed as associated data, so it is covered by the
/// Poly1305 tag rather than only by the equality test below. That test alone
/// is enough while version 1 is the only format that exists, but the moment a
/// version 2 is accepted an unauthenticated selector byte becomes a
/// downgrade lever an on-path attacker can flip between two live formats.
/// Binding it now costs nothing; binding it later would be an interop break.
pub fn decrypt_chat_message(key: &[u8; 32], envelope: &[u8]) -> Option<Vec<u8>> {
    if envelope.len() < CHAT_ENVELOPE_OVERHEAD || envelope[0] != CHAT_ENVELOPE_VERSION {
        return None;
    }
    let nonce = XNonce::from_slice(&envelope[1..1 + CHAT_NONCE_LEN]);
    let ciphertext = &envelope[1 + CHAT_NONCE_LEN..];
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(key));
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &envelope[..1],
            },
        )
        .ok()
}

/// Convenience wrapper: derive the shared key for `peer_ed25519_pubkey`
/// and encrypt `plaintext` in one call. Returns `None` only if key
/// derivation fails (see [`derive_chat_key`]) — this should not happen in
/// practice for any peer on a secure-v2 session, since its handshake
/// requires the same pubkey to be a valid, non-degenerate curve point.
pub fn encrypt_chat_for_peer(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    plaintext: &[u8],
) -> Option<Vec<u8>> {
    let key = derive_chat_key(our_ed25519_seed, peer_ed25519_pubkey)?;
    Some(encrypt_chat_message(&key, plaintext))
}

/// Convenience wrapper: derive the shared key for `peer_ed25519_pubkey`
/// and decrypt `envelope` in one call.
pub fn decrypt_chat_from_peer(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    envelope: &[u8],
) -> Option<Vec<u8>> {
    let key = derive_chat_key(our_ed25519_seed, peer_ed25519_pubkey)?;
    decrypt_chat_message(&key, envelope)
}

/// Maximum on-wire size for an `OP_EMBER_CHAT_MSG` payload: the plaintext
/// UTF-8 size cap enforced client-side (see
/// `commands::peers::send_chat_message`'s 4096-byte limit) plus the fixed
/// AEAD envelope overhead `encrypt_chat_message` adds. Every
/// `OP_EMBER_CHAT_MSG` receive site must check incoming payloads against
/// this constant rather than the plaintext-only 4096 the wire format used
/// pre-encryption, or legitimate encrypted messages at the plaintext cap
/// get silently dropped as "too large".
pub const MAX_CHAT_WIRE_LEN: usize = 4096 + CHAT_ENVELOPE_OVERHEAD;

/// Truncated BLAKE3 of a friend-chat body, used as the read-receipt watermark
/// so receipts do not depend on clocks that the two sides never share.
pub const CHAT_BODY_HASH_LEN: usize = 16;

/// Largest encrypted typing/read-receipt body we will decrypt. The plaintext
/// is one byte (typing) or [`CHAT_BODY_HASH_LEN`] (read); anything larger is
/// not a signal this build produces.
pub const MAX_CHAT_SIGNAL_WIRE_LEN: usize = CHAT_ENVELOPE_OVERHEAD + CHAT_BODY_HASH_LEN;

/// BLAKE3-16 of the UTF-8 chat body. Stored on the row and sent in a read
/// receipt so the original sender can mark that line (and everything before
/// it) seen without a shared message id.
pub fn chat_body_hash(message: &str) -> [u8; CHAT_BODY_HASH_LEN] {
    let full = blake3::hash(message.as_bytes());
    let mut out = [0u8; CHAT_BODY_HASH_LEN];
    out.copy_from_slice(&full.as_bytes()[..CHAT_BODY_HASH_LEN]);
    out
}

/// Encrypt a composing / stopped-composing signal for a live friend session.
pub fn encrypt_chat_typing(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    typing: bool,
) -> Option<Vec<u8>> {
    encrypt_chat_for_peer(our_ed25519_seed, peer_ed25519_pubkey, &[u8::from(typing)])
}

/// Decrypt a typing signal. `None` if the envelope is not ours or the
/// plaintext is not a 0/1 status byte.
pub fn decrypt_chat_typing(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    envelope: &[u8],
) -> Option<bool> {
    if envelope.len() > MAX_CHAT_SIGNAL_WIRE_LEN {
        return None;
    }
    let plain = decrypt_chat_from_peer(our_ed25519_seed, peer_ed25519_pubkey, envelope)?;
    match plain.as_slice() {
        [0] => Some(false),
        [1] => Some(true),
        _ => None,
    }
}

/// Encrypt a read-receipt watermark (body hash of the latest read inbound
/// message) for a live friend session.
pub fn encrypt_chat_read(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    body_hash: &[u8; CHAT_BODY_HASH_LEN],
) -> Option<Vec<u8>> {
    encrypt_chat_for_peer(our_ed25519_seed, peer_ed25519_pubkey, body_hash)
}

/// Largest read-receipt envelope decrypted: a body hash, and for a friend
/// whose Ember reads message ids the message's id after it.
pub const MAX_CHAT_READ_WIRE_LEN: usize = CHAT_ENVELOPE_OVERHEAD + CHAT_BODY_HASH_LEN + CHAT_MESSAGE_ID_LEN;

/// [`encrypt_chat_read`] for a friend whose Ember reads message ids: the
/// line's id after its hash, which no other line shares. A build that
/// predates ids refuses the longer receipt, so it goes only to one that
/// announced `EMBER_FEATURE_CHAT_V2`.
pub fn encrypt_chat_read_with_id(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    body_hash: &[u8; CHAT_BODY_HASH_LEN],
    msg_id: &[u8; CHAT_MESSAGE_ID_LEN],
) -> Option<Vec<u8>> {
    let mut plain = Vec::with_capacity(CHAT_BODY_HASH_LEN + CHAT_MESSAGE_ID_LEN);
    plain.extend_from_slice(body_hash);
    plain.extend_from_slice(msg_id);
    encrypt_chat_for_peer(our_ed25519_seed, peer_ed25519_pubkey, &plain)
}

/// Decrypt a read-receipt watermark: the body hash, and the message id when
/// the friend's Ember sent one. `None` if the envelope is not ours or the
/// plaintext is neither length.
pub fn decrypt_chat_read(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    envelope: &[u8],
) -> Option<([u8; CHAT_BODY_HASH_LEN], Option<[u8; CHAT_MESSAGE_ID_LEN]>)> {
    if envelope.len() > MAX_CHAT_READ_WIRE_LEN {
        return None;
    }
    let plain = decrypt_chat_from_peer(our_ed25519_seed, peer_ed25519_pubkey, envelope)?;
    match plain.len() {
        CHAT_BODY_HASH_LEN => Some((plain.try_into().ok()?, None)),
        len if len == CHAT_BODY_HASH_LEN + CHAT_MESSAGE_ID_LEN => Some((
            plain[..CHAT_BODY_HASH_LEN].try_into().ok()?,
            Some(plain[CHAT_BODY_HASH_LEN..].try_into().ok()?),
        )),
        _ => None,
    }
}

/// Marks the plaintext as a status, so the envelope cannot be taken for any
/// other chat signal under the same key.
const CHAT_STATUS_MAGIC: &[u8; 4] = b"STA1";
/// Largest status envelope decrypted. Room past today's `magic || status` so
/// a later build can append fields, which this one reads past.
pub const MAX_CHAT_STATUS_WIRE_LEN: usize = CHAT_ENVELOPE_OVERHEAD + 64;

/// Encrypt our status byte for a live friend session (`EMBER_EXT_STATUS`).
pub fn encrypt_chat_status(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    status: u8,
) -> Option<Vec<u8>> {
    let mut plain = Vec::with_capacity(CHAT_STATUS_MAGIC.len() + 1);
    plain.extend_from_slice(CHAT_STATUS_MAGIC);
    plain.push(status);
    encrypt_chat_for_peer(our_ed25519_seed, peer_ed25519_pubkey, &plain)
}

/// The status byte in a friend's status envelope. `None` if the envelope is
/// not ours, too large, or not a status.
pub fn decrypt_chat_status(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    envelope: &[u8],
) -> Option<u8> {
    if envelope.len() > MAX_CHAT_STATUS_WIRE_LEN {
        return None;
    }
    let plain = decrypt_chat_from_peer(our_ed25519_seed, peer_ed25519_pubkey, envelope)?;
    plain
        .strip_prefix(CHAT_STATUS_MAGIC.as_slice())
        .and_then(|rest| rest.first().copied())
}

/// What an `EMBER_EXT_CHAT_EXPIRE` timer is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChatExpireTarget {
    /// A chat message, named by its [`chat_body_hash`].
    Message([u8; CHAT_BODY_HASH_LEN]),
    /// A chat attachment, named by its 16-byte transfer id.
    Attachment([u8; 16]),
}

/// Marks the plaintext as a timer, so the envelope cannot be taken for any
/// other chat signal under the same key.
const CHAT_EXPIRE_MAGIC: &[u8; 4] = b"EXP1";
const CHAT_EXPIRE_KIND_MESSAGE: u8 = 1;
const CHAT_EXPIRE_KIND_ATTACHMENT: u8 = 2;
/// `magic(4) || kind(1) || id(16) || ttl_secs(4, LE)`.
const CHAT_EXPIRE_PLAIN_LEN: usize = 4 + 1 + 16 + 4;
/// Largest timer envelope decrypted. Room past today's plaintext so a later
/// build can append fields, which this one reads past.
pub const MAX_CHAT_EXPIRE_WIRE_LEN: usize = CHAT_ENVELOPE_OVERHEAD + 64;

/// The plaintext of a disappearing-message timer.
pub fn encode_chat_expire(target: ChatExpireTarget, ttl_secs: u32) -> Vec<u8> {
    let (kind, id) = match target {
        ChatExpireTarget::Message(hash) => (CHAT_EXPIRE_KIND_MESSAGE, hash),
        ChatExpireTarget::Attachment(xfer) => (CHAT_EXPIRE_KIND_ATTACHMENT, xfer),
    };
    let mut out = Vec::with_capacity(CHAT_EXPIRE_PLAIN_LEN);
    out.extend_from_slice(CHAT_EXPIRE_MAGIC);
    out.push(kind);
    out.extend_from_slice(&id);
    out.extend_from_slice(&ttl_secs.to_le_bytes());
    out
}

/// The target and timer in a disappearing-message plaintext, or `None` for
/// one that is short, unmarked, of a kind this build does not know, or names
/// no timer at all.
pub fn decode_chat_expire(plain: &[u8]) -> Option<(ChatExpireTarget, u32)> {
    if plain.len() < CHAT_EXPIRE_PLAIN_LEN || &plain[..4] != CHAT_EXPIRE_MAGIC {
        return None;
    }
    let id: [u8; 16] = plain[5..21].try_into().ok()?;
    let ttl_secs = u32::from_le_bytes(plain[21..25].try_into().ok()?);
    if ttl_secs == 0 {
        return None;
    }
    let target = match plain[4] {
        CHAT_EXPIRE_KIND_MESSAGE => ChatExpireTarget::Message(id),
        CHAT_EXPIRE_KIND_ATTACHMENT => ChatExpireTarget::Attachment(id),
        _ => return None,
    };
    Some((target, ttl_secs))
}

/// Encrypt a disappearing-message timer for a live friend session.
pub fn encrypt_chat_expire(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    target: ChatExpireTarget,
    ttl_secs: u32,
) -> Option<Vec<u8>> {
    encrypt_chat_for_peer(
        our_ed25519_seed,
        peer_ed25519_pubkey,
        &encode_chat_expire(target, ttl_secs),
    )
}

/// Decrypt a disappearing-message timer. `None` if the envelope is too large,
/// not ours, or does not hold a timer.
pub fn decrypt_chat_expire(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    envelope: &[u8],
) -> Option<(ChatExpireTarget, u32)> {
    if envelope.len() > MAX_CHAT_EXPIRE_WIRE_LEN {
        return None;
    }
    let plain = decrypt_chat_from_peer(our_ed25519_seed, peer_ed25519_pubkey, envelope)?;
    decode_chat_expire(&plain)
}

/// Chat-mailbox boxes rotate daily: a box is one sender's channel to one
/// recipient for one UTC day.
pub const CHAT_MAILBOX_DAY_SECS: i64 = 86_400;
/// The only sealed sizes the rendezvous mailbox stores. A blob is padded to
/// the smallest that fits, so its length shows only as one of these.
pub const CHAT_MAILBOX_BLOB_SIZES: [usize; 4] = [512, 1024, 2048, 4608];
/// Ids named by one receipt.
pub const MAX_MAILBOX_RECEIPT_IDS: usize = 200;
/// Longest chat text a mailbox message carries, the same cap a live one has.
pub const MAX_MAILBOX_TEXT_LEN: usize = 4096;
/// A chat message's mailbox id, also sent ahead of its direct copy.
pub const CHAT_MESSAGE_ID_LEN: usize = 16;

const CHAT_MAILBOX_PURPOSE: &[u8] = b"chat-mailbox-v1\0";
const CHAT_MAILBOX_MAGIC: &[u8; 4] = b"MBX1";
const CHAT_MAILBOX_KIND_MESSAGE: u8 = 1;
const CHAT_MAILBOX_KIND_RECEIPT: u8 = 2;
const CHAT_MAILBOX_KIND_DECLINE: u8 = 3;
/// A message that answers another: `msg_id || ttl || reply_to || text`.
/// Left only for a friend whose Ember reads message ids; one that predates
/// them finds the kind unknown.
const CHAT_MAILBOX_KIND_REPLY: u8 = 4;
/// `magic(4) || box(32) || kind(1) || body_len(2)`, before the body.
const CHAT_MAILBOX_HEADER_LEN: usize = 4 + 32 + 1 + 2;
const CHAT_ID_MAGIC: &[u8; 4] = b"CID1";
/// Largest chat-id envelope decrypted.
pub const MAX_CHAT_ID_WIRE_LEN: usize = CHAT_ENVELOPE_OVERHEAD + 4 + CHAT_MESSAGE_ID_LEN;

/// The mailbox day `unix_seconds` falls in.
pub fn chat_mailbox_day(unix_seconds: i64) -> i64 {
    unix_seconds.div_euclid(CHAT_MAILBOX_DAY_SECS)
}

/// The box where `recipient_ed25519_pubkey` collects what its friend left on
/// `day`. Both friends compute the same box for one direction and a different
/// one for the other; nobody else can compute either.
pub fn derive_chat_mailbox_box(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    recipient_ed25519_pubkey: &[u8; 32],
    day: i64,
) -> Option<[u8; 32]> {
    let mut purpose = Vec::with_capacity(CHAT_MAILBOX_PURPOSE.len() + 32);
    purpose.extend_from_slice(CHAT_MAILBOX_PURPOSE);
    purpose.extend_from_slice(recipient_ed25519_pubkey);
    derive_pairwise_capability(our_ed25519_seed, peer_ed25519_pubkey, &purpose, day)
}

const ROOM_DM_MAILBOX_PURPOSE: &[u8] = b"room-dm-mailbox-v1\0";

/// [`derive_chat_mailbox_box`] for private messages between room members,
/// under a purpose of its own: a box of one is never a box of the other, so
/// a member who later becomes a friend cannot collect room mail as chat, and
/// every blob binds the box it was left in.
pub fn derive_room_dm_mailbox_box(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    recipient_ed25519_pubkey: &[u8; 32],
    day: i64,
) -> Option<[u8; 32]> {
    let mut purpose = Vec::with_capacity(ROOM_DM_MAILBOX_PURPOSE.len() + 32);
    purpose.extend_from_slice(ROOM_DM_MAILBOX_PURPOSE);
    purpose.extend_from_slice(recipient_ed25519_pubkey);
    derive_pairwise_capability(our_ed25519_seed, peer_ed25519_pubkey, &purpose, day)
}

/// What a sealed mailbox entry carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailboxPayload {
    /// A chat message, with the sender's disappearing timer (0 for none) and
    /// the message it answers, if any.
    Message {
        msg_id: [u8; CHAT_MESSAGE_ID_LEN],
        ttl_secs: u32,
        reply_to: Option<[u8; CHAT_MESSAGE_ID_LEN]>,
        text: String,
    },
    /// The messages the sender of this receipt has collected.
    Receipt {
        msg_ids: Vec<[u8; CHAT_MESSAGE_ID_LEN]>,
    },
    /// Room mail only: the sender of this declines what we send, as of `at`
    /// (unix seconds), as a live decline says.
    Decline { at: i64 },
}

/// Seal `payload` for the friend at `peer_ed25519_pubkey`, bound to `mailbox`
/// and padded to a [`CHAT_MAILBOX_BLOB_SIZES`] size.
///
/// The chat key is the same in both directions, so the box goes inside the
/// seal: a server moving a blob into the other direction's box, where its own
/// author would collect it, gets it refused rather than read as the friend's.
pub fn seal_mailbox_payload(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    mailbox: &[u8; 32],
    payload: &MailboxPayload,
) -> Option<Vec<u8>> {
    let (kind, body) = match payload {
        MailboxPayload::Message {
            msg_id,
            ttl_secs,
            reply_to,
            text,
        } => {
            if text.len() > MAX_MAILBOX_TEXT_LEN {
                return None;
            }
            let mut body = Vec::with_capacity(2 * CHAT_MESSAGE_ID_LEN + 4 + text.len());
            body.extend_from_slice(msg_id);
            body.extend_from_slice(&ttl_secs.to_le_bytes());
            if let Some(parent) = reply_to {
                body.extend_from_slice(parent);
            }
            body.extend_from_slice(text.as_bytes());
            let kind = if reply_to.is_some() {
                CHAT_MAILBOX_KIND_REPLY
            } else {
                CHAT_MAILBOX_KIND_MESSAGE
            };
            (kind, body)
        }
        MailboxPayload::Receipt { msg_ids } => {
            if msg_ids.is_empty() || msg_ids.len() > MAX_MAILBOX_RECEIPT_IDS {
                return None;
            }
            (CHAT_MAILBOX_KIND_RECEIPT, msg_ids.concat())
        }
        MailboxPayload::Decline { at } => (CHAT_MAILBOX_KIND_DECLINE, at.to_le_bytes().to_vec()),
    };
    let plain_len = CHAT_MAILBOX_HEADER_LEN + body.len();
    let sealed_len = *CHAT_MAILBOX_BLOB_SIZES
        .iter()
        .find(|&&size| size >= plain_len + CHAT_ENVELOPE_OVERHEAD)?;
    let mut plain = Vec::with_capacity(sealed_len - CHAT_ENVELOPE_OVERHEAD);
    plain.extend_from_slice(CHAT_MAILBOX_MAGIC);
    plain.extend_from_slice(mailbox);
    plain.push(kind);
    plain.extend_from_slice(&u16::try_from(body.len()).ok()?.to_le_bytes());
    plain.extend_from_slice(&body);
    plain.resize(sealed_len - CHAT_ENVELOPE_OVERHEAD, 0);
    encrypt_chat_for_peer(our_ed25519_seed, peer_ed25519_pubkey, &plain)
}

/// Open a blob collected from `mailbox`. `None` for one of another size, not
/// sealed by this friend, addressed to another box, or not well formed.
pub fn open_mailbox_payload(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    mailbox: &[u8; 32],
    blob: &[u8],
) -> Option<MailboxPayload> {
    if !CHAT_MAILBOX_BLOB_SIZES.contains(&blob.len()) {
        return None;
    }
    let plain = decrypt_chat_from_peer(our_ed25519_seed, peer_ed25519_pubkey, blob)?;
    if plain.len() < CHAT_MAILBOX_HEADER_LEN
        || &plain[..4] != CHAT_MAILBOX_MAGIC
        || plain[4..36] != mailbox[..]
    {
        return None;
    }
    let kind = plain[36];
    let body_len = usize::from(u16::from_le_bytes([plain[37], plain[38]]));
    let body = plain.get(CHAT_MAILBOX_HEADER_LEN..CHAT_MAILBOX_HEADER_LEN + body_len)?;
    match kind {
        CHAT_MAILBOX_KIND_MESSAGE | CHAT_MAILBOX_KIND_REPLY => {
            let text_at = if kind == CHAT_MAILBOX_KIND_REPLY {
                2 * CHAT_MESSAGE_ID_LEN + 4
            } else {
                CHAT_MESSAGE_ID_LEN + 4
            };
            if body.len() < text_at {
                return None;
            }
            let msg_id: [u8; CHAT_MESSAGE_ID_LEN] = body[..CHAT_MESSAGE_ID_LEN].try_into().ok()?;
            let ttl_secs = u32::from_le_bytes(body[16..20].try_into().ok()?);
            let reply_to = (kind == CHAT_MAILBOX_KIND_REPLY)
                .then(|| body[20..36].try_into().ok())
                .flatten();
            let text = std::str::from_utf8(&body[text_at..]).ok()?;
            if text.len() > MAX_MAILBOX_TEXT_LEN {
                return None;
            }
            Some(MailboxPayload::Message {
                msg_id,
                ttl_secs,
                reply_to,
                text: text.to_string(),
            })
        }
        CHAT_MAILBOX_KIND_RECEIPT => {
            if body.is_empty()
                || body.len() % CHAT_MESSAGE_ID_LEN != 0
                || body.len() / CHAT_MESSAGE_ID_LEN > MAX_MAILBOX_RECEIPT_IDS
            {
                return None;
            }
            let msg_ids = body.as_chunks::<CHAT_MESSAGE_ID_LEN>().0.to_vec();
            Some(MailboxPayload::Receipt { msg_ids })
        }
        CHAT_MAILBOX_KIND_DECLINE => Some(MailboxPayload::Decline {
            at: i64::from_le_bytes(body.try_into().ok()?),
        }),
        _ => None,
    }
}

/// Seal the mailbox id that goes ahead of a chat message's direct copy, so a
/// friend who already collected it from the mailbox shows it once.
pub fn encrypt_chat_id(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    msg_id: &[u8; CHAT_MESSAGE_ID_LEN],
) -> Option<Vec<u8>> {
    let mut plain = Vec::with_capacity(4 + CHAT_MESSAGE_ID_LEN);
    plain.extend_from_slice(CHAT_ID_MAGIC);
    plain.extend_from_slice(msg_id);
    encrypt_chat_for_peer(our_ed25519_seed, peer_ed25519_pubkey, &plain)
}

pub fn decrypt_chat_id(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    envelope: &[u8],
) -> Option<[u8; CHAT_MESSAGE_ID_LEN]> {
    if envelope.len() > MAX_CHAT_ID_WIRE_LEN {
        return None;
    }
    let plain = decrypt_chat_from_peer(our_ed25519_seed, peer_ed25519_pubkey, envelope)?;
    if plain.len() != 4 + CHAT_MESSAGE_ID_LEN || &plain[..4] != CHAT_ID_MAGIC {
        return None;
    }
    plain[4..].try_into().ok()
}

// --- Structured friend chat (`EMBER_FEATURE_CHAT_V2`) -------------------
//
// `OP_EMBER_CHAT_MSG` carries the text and nothing else, which every build
// reads. What a message is beyond its text goes in an `EMBER_EXT_CHAT_META`
// frame just ahead of it, which builds before this one ignore: its id, the
// message it answers, and the sender's disappearing timer. Edits and
// reactions name a message by that id. Each is sealed under the chat key with
// a magic of its own, so no envelope can be taken for another.

const CHAT_META_MAGIC: &[u8; 4] = b"CMT1";
/// Field: the id of the message this one answers (16 bytes).
const CHAT_META_TAG_REPLY: u8 = 1;
/// Field: the sender's disappearing timer, in seconds (4 bytes, LE).
const CHAT_META_TAG_TTL: u8 = 2;
/// Largest meta envelope decrypted: room past today's fields for ones a
/// later build adds, which this one skips.
pub const MAX_CHAT_META_WIRE_LEN: usize = CHAT_ENVELOPE_OVERHEAD + 4 + CHAT_MESSAGE_ID_LEN + 192;

/// What an `EMBER_EXT_CHAT_META` frame says of the message that follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatMeta {
    pub msg_id: [u8; CHAT_MESSAGE_ID_LEN],
    pub reply_to: Option<[u8; CHAT_MESSAGE_ID_LEN]>,
    /// The sender's timer, when it has one.
    pub ttl_secs: Option<u32>,
}

impl ChatMeta {
    /// The meta an `EMBER_EXT_CHAT_ID` frame stands for: an id alone.
    pub fn id_only(msg_id: [u8; CHAT_MESSAGE_ID_LEN]) -> Self {
        Self {
            msg_id,
            reply_to: None,
            ttl_secs: None,
        }
    }
}

/// `magic(4) || msg_id(16)`, then fields of `tag(1) || len(1) || value`. A
/// reader skips a tag it does not know, so a later build can add fields.
pub fn encode_chat_meta(meta: &ChatMeta) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + CHAT_MESSAGE_ID_LEN + 2 + CHAT_MESSAGE_ID_LEN + 2 + 4);
    out.extend_from_slice(CHAT_META_MAGIC);
    out.extend_from_slice(&meta.msg_id);
    if let Some(parent) = meta.reply_to {
        out.extend_from_slice(&[CHAT_META_TAG_REPLY, CHAT_MESSAGE_ID_LEN as u8]);
        out.extend_from_slice(&parent);
    }
    if let Some(ttl) = meta.ttl_secs.filter(|ttl| *ttl > 0) {
        out.extend_from_slice(&[CHAT_META_TAG_TTL, 4]);
        out.extend_from_slice(&ttl.to_le_bytes());
    }
    out
}

/// The meta in a decrypted `EMBER_EXT_CHAT_META` plaintext. `None` for one
/// unmarked or cut short, or whose known field has the wrong length.
pub fn decode_chat_meta(plain: &[u8]) -> Option<ChatMeta> {
    let rest = plain.strip_prefix(CHAT_META_MAGIC.as_slice())?;
    let msg_id: [u8; CHAT_MESSAGE_ID_LEN] = rest.get(..CHAT_MESSAGE_ID_LEN)?.try_into().ok()?;
    let mut fields = &rest[CHAT_MESSAGE_ID_LEN..];
    let mut meta = ChatMeta::id_only(msg_id);
    while !fields.is_empty() {
        let (&tag, after_tag) = fields.split_first()?;
        let (&len, after_len) = after_tag.split_first()?;
        let value = after_len.get(..usize::from(len))?;
        match tag {
            CHAT_META_TAG_REPLY => meta.reply_to = Some(value.try_into().ok()?),
            CHAT_META_TAG_TTL => {
                meta.ttl_secs = Some(u32::from_le_bytes(value.try_into().ok()?)).filter(|ttl| *ttl > 0);
            }
            _ => {}
        }
        fields = &after_len[usize::from(len)..];
    }
    Some(meta)
}

pub fn encrypt_chat_meta(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    meta: &ChatMeta,
) -> Option<Vec<u8>> {
    encrypt_chat_for_peer(our_ed25519_seed, peer_ed25519_pubkey, &encode_chat_meta(meta))
}

pub fn decrypt_chat_meta(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    envelope: &[u8],
) -> Option<ChatMeta> {
    if envelope.len() > MAX_CHAT_META_WIRE_LEN {
        return None;
    }
    decode_chat_meta(&decrypt_chat_from_peer(our_ed25519_seed, peer_ed25519_pubkey, envelope)?)
}

const CHAT_EDIT_MAGIC: &[u8; 4] = b"CED1";
/// Largest edit envelope decrypted: `magic || target || text`, the text no
/// longer than a message's.
pub const MAX_CHAT_EDIT_WIRE_LEN: usize = CHAT_ENVELOPE_OVERHEAD + 4 + CHAT_MESSAGE_ID_LEN + MAX_MAILBOX_TEXT_LEN;

/// Seal the new text of a message we sent. `None` for text that is empty or
/// longer than a message may be.
pub fn encrypt_chat_edit(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    target: &[u8; CHAT_MESSAGE_ID_LEN],
    text: &str,
) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() > MAX_MAILBOX_TEXT_LEN {
        return None;
    }
    let mut plain = Vec::with_capacity(4 + CHAT_MESSAGE_ID_LEN + text.len());
    plain.extend_from_slice(CHAT_EDIT_MAGIC);
    plain.extend_from_slice(target);
    plain.extend_from_slice(text.as_bytes());
    encrypt_chat_for_peer(our_ed25519_seed, peer_ed25519_pubkey, &plain)
}

/// The message a friend edited and its new text.
pub fn decrypt_chat_edit(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    envelope: &[u8],
) -> Option<([u8; CHAT_MESSAGE_ID_LEN], String)> {
    if envelope.len() > MAX_CHAT_EDIT_WIRE_LEN {
        return None;
    }
    let plain = decrypt_chat_from_peer(our_ed25519_seed, peer_ed25519_pubkey, envelope)?;
    let rest = plain.strip_prefix(CHAT_EDIT_MAGIC.as_slice())?;
    let target: [u8; CHAT_MESSAGE_ID_LEN] = rest.get(..CHAT_MESSAGE_ID_LEN)?.try_into().ok()?;
    let text = std::str::from_utf8(&rest[CHAT_MESSAGE_ID_LEN..]).ok()?;
    (!text.is_empty() && text.len() <= MAX_MAILBOX_TEXT_LEN).then(|| (target, text.to_string()))
}

const CHAT_REACT_MAGIC: &[u8; 4] = b"CRX1";
/// Largest reaction envelope decrypted: `magic || target || code`, with room
/// for fields a later build appends, which this one reads past.
pub const MAX_CHAT_REACT_WIRE_LEN: usize = CHAT_ENVELOPE_OVERHEAD + 4 + CHAT_MESSAGE_ID_LEN + 1 + 32;

/// Seal our reaction to a friend's message: a code, or 0 to withdraw it.
pub fn encrypt_chat_reaction(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    target: &[u8; CHAT_MESSAGE_ID_LEN],
    reaction: u8,
) -> Option<Vec<u8>> {
    let mut plain = Vec::with_capacity(4 + CHAT_MESSAGE_ID_LEN + 1);
    plain.extend_from_slice(CHAT_REACT_MAGIC);
    plain.extend_from_slice(target);
    plain.push(reaction);
    encrypt_chat_for_peer(our_ed25519_seed, peer_ed25519_pubkey, &plain)
}

/// The message a friend reacted to, and the reaction (0 withdrawn).
pub fn decrypt_chat_reaction(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    envelope: &[u8],
) -> Option<([u8; CHAT_MESSAGE_ID_LEN], u8)> {
    if envelope.len() > MAX_CHAT_REACT_WIRE_LEN {
        return None;
    }
    let plain = decrypt_chat_from_peer(our_ed25519_seed, peer_ed25519_pubkey, envelope)?;
    let rest = plain.strip_prefix(CHAT_REACT_MAGIC.as_slice())?;
    let target: [u8; CHAT_MESSAGE_ID_LEN] = rest.get(..CHAT_MESSAGE_ID_LEN)?.try_into().ok()?;
    Some((target, *rest.get(CHAT_MESSAGE_ID_LEN)?))
}

/// Decode an inbound `OP_EMBER_CHAT_MSG` payload for display.
///
/// Returns `None` if the payload fails to decrypt or the plaintext isn't
/// valid UTF-8 — callers must drop the packet in that case, not display
/// anything.
///
/// Deliberately has **no legacy-plaintext fallback**. An earlier version
/// of this function fell back to treating any payload that failed to
/// decrypt as legacy plain UTF-8 text, reasoning that AEAD authentication
/// makes a *legitimate* legacy message and *ciphertext* unambiguous. That
/// reasoning covered the accidental-collision case but missed the actual
/// threat: the retired v1 proof of possession authenticated a peer once,
/// at session setup, not per-packet, so anyone on-path for the
/// remainder of an already-established session — a compromised
/// rendezvous/relay hop (see `broker.rs`), or a TCP/Wi-Fi MITM on a
/// direct connection — can inject an arbitrary `OP_EMBER_CHAT_MSG` packet
/// of their own choosing. Since both sides of this protocol always
/// encrypt (there is no plaintext-send path — see `encrypt_chat_for_peer`
/// and its call sites), any payload that fails to decrypt here is never
/// legitimate, and a fallback would let that attacker's arbitrary
/// ASCII/UTF-8 bytes be silently displayed as a genuine message from the
/// verified friend. Dropping instead closes that hole; the cost is
/// that a friend still running a pre-encryption build simply can't
/// exchange chat with an upgraded one until they update too.
pub fn decrypt_chat_payload(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    payload: &[u8],
) -> Option<String> {
    let plaintext = decrypt_chat_from_peer(our_ed25519_seed, peer_ed25519_pubkey, payload)?;
    String::from_utf8(plaintext).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    #[test]
    fn a_disappearing_timer_round_trips_and_nothing_else_reads_as_one() {
        let alice = SigningKey::generate(&mut OsRng);
        let bob = SigningKey::generate(&mut OsRng);
        let hash = chat_body_hash("see you at eight");
        let target = ChatExpireTarget::Message(hash);
        let envelope = encrypt_chat_expire(
            &alice.to_bytes(),
            &bob.verifying_key().to_bytes(),
            target,
            86_400,
        )
        .unwrap();
        assert_eq!(
            decrypt_chat_expire(&bob.to_bytes(), &alice.verifying_key().to_bytes(), &envelope),
            Some((target, 86_400))
        );

        let xfer = ChatExpireTarget::Attachment([7; 16]);
        assert_eq!(decode_chat_expire(&encode_chat_expire(xfer, 300)), Some((xfer, 300)));
        // A later build may append fields; this one reads what it knows.
        let mut longer = encode_chat_expire(xfer, 300);
        longer.extend_from_slice(&[1, 2, 3]);
        assert_eq!(decode_chat_expire(&longer), Some((xfer, 300)));

        // No timer, an unknown kind, no marker, or a read receipt's bytes.
        assert_eq!(decode_chat_expire(&encode_chat_expire(target, 0)), None);
        let mut unknown = encode_chat_expire(target, 60);
        unknown[4] = 9;
        assert_eq!(decode_chat_expire(&unknown), None);
        assert_eq!(decode_chat_expire(&hash), None);
        let receipt =
            encrypt_chat_read(&alice.to_bytes(), &bob.verifying_key().to_bytes(), &hash).unwrap();
        assert_eq!(
            decrypt_chat_expire(&bob.to_bytes(), &alice.verifying_key().to_bytes(), &receipt),
            None
        );
        // Someone else's key opens nothing.
        let eve = SigningKey::generate(&mut OsRng);
        assert_eq!(
            decrypt_chat_expire(&eve.to_bytes(), &alice.verifying_key().to_bytes(), &envelope),
            None
        );
    }

    #[test]
    fn node_id_deterministic() {
        let sk = SigningKey::generate(&mut OsRng);
        let pk = sk.verifying_key();
        let id1 = node_id_from_public_key(&pk);
        let id2 = node_id_from_public_key(&pk);
        assert_eq!(id1, id2);
    }

    #[test]
    fn different_keys_different_ids() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let id1 = node_id_from_public_key(&sk1.verifying_key());
        let id2 = node_id_from_public_key(&sk2.verifying_key());
        assert_ne!(id1, id2);
    }

    #[test]
    fn sign_verify_round_trip() {
        let sk = SigningKey::generate(&mut OsRng);
        let pk = sk.verifying_key();
        let msg = b"hello ember network";
        let sig = sign(&sk, msg);
        assert!(verify(&pk, msg, &sig));
    }

    #[test]
    fn verify_rejects_wrong_message() {
        let sk = SigningKey::generate(&mut OsRng);
        let pk = sk.verifying_key();
        let sig = sign(&sk, b"original message");
        assert!(!verify(&pk, b"tampered message", &sig));
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let msg = b"test message";
        let sig = sign(&sk1, msg);
        assert!(!verify(&sk2.verifying_key(), msg, &sig));
    }

    #[test]
    fn binding_matches_deterministic_derivation() {
        let sk = SigningKey::generate(&mut OsRng);
        let pk = sk.verifying_key();
        let pk_bytes = pk.to_bytes();
        let hash = node_id_from_public_key(&pk);
        assert!(verify_ember_hash_binding(&pk_bytes, &hash));
    }

    #[test]
    fn binding_rejects_wrong_hash() {
        let sk = SigningKey::generate(&mut OsRng);
        let pk_bytes = sk.verifying_key().to_bytes();
        let bogus_hash = [0xABu8; 16];
        assert!(!verify_ember_hash_binding(&pk_bytes, &bogus_hash));
    }

    #[test]
    fn binding_rejects_mismatched_key() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let hash1 = node_id_from_public_key(&sk1.verifying_key());
        let pk2_bytes = sk2.verifying_key().to_bytes();
        // Same 128-bit space; chance of collision between two freshly
        // generated keys is negligible — this asserts the function
        // correctly separates distinct identities rather than falling
        // into a silent accept.
        assert!(!verify_ember_hash_binding(&pk2_bytes, &hash1));
    }

    #[test]
    fn binding_rejects_invalid_pubkey_bytes() {
        // A 32-byte buffer that's not a valid Ed25519 point encoding —
        // `from_bytes` must reject it, and we must refuse to bind.
        let bad_key = [0xFFu8; 32];
        let some_hash = [0x00u8; 16];
        assert!(!verify_ember_hash_binding(&bad_key, &some_hash));
    }

    #[test]
    fn key_serialization_round_trip() {
        let sk = SigningKey::generate(&mut OsRng);
        let pk = sk.verifying_key();

        let sk_bytes = sk.to_bytes();
        let pk_bytes = pk.to_bytes();

        let sk2 = signing_key_from_bytes(&sk_bytes);
        let pk2 = verifying_key_from_bytes(&pk_bytes).unwrap();

        assert_eq!(sk.to_bytes(), sk2.to_bytes());
        assert_eq!(pk.to_bytes(), pk2.to_bytes());
    }

    #[test]
    fn blake3_file_hash_deterministic() {
        let data = b"some file content for hashing";
        let h1 = blake3_hash_file(data);
        let h2 = blake3_hash_file(data);
        assert_eq!(h1, h2);
        assert_ne!(h1, [0u8; 32]);
    }

    #[test]
    fn blake3_incremental_matches_oneshot() {
        let data = b"chunk one chunk two chunk three";
        let oneshot = blake3_hash_file(data);

        let mut hasher = Blake3FileHasher::new();
        hasher.update(b"chunk one ");
        hasher.update(b"chunk two ");
        hasher.update(b"chunk three");
        let incremental = hasher.finalize();

        assert_eq!(oneshot, incremental);
    }

    fn gen_seed() -> [u8; 32] {
        SigningKey::generate(&mut OsRng).to_bytes()
    }

    #[test]
    fn chat_key_derivation_is_symmetric() {
        let alice_seed = gen_seed();
        let bob_seed = gen_seed();
        let alice_pub = signing_key_from_bytes(&alice_seed)
            .verifying_key()
            .to_bytes();
        let bob_pub = signing_key_from_bytes(&bob_seed).verifying_key().to_bytes();

        let alice_key = derive_chat_key(&alice_seed, &bob_pub).expect("valid peer key");
        let bob_key = derive_chat_key(&bob_seed, &alice_pub).expect("valid peer key");
        assert_eq!(
            alice_key, bob_key,
            "both sides must derive the same shared chat key"
        );
    }

    #[test]
    fn chat_key_derivation_differs_per_peer_pair() {
        let alice_seed = gen_seed();
        let bob_pub = signing_key_from_bytes(&gen_seed())
            .verifying_key()
            .to_bytes();
        let carol_pub = signing_key_from_bytes(&gen_seed())
            .verifying_key()
            .to_bytes();

        let key_with_bob = derive_chat_key(&alice_seed, &bob_pub).unwrap();
        let key_with_carol = derive_chat_key(&alice_seed, &carol_pub).unwrap();
        assert_ne!(key_with_bob, key_with_carol);
    }

    #[test]
    fn pairwise_capabilities_are_symmetric_and_rotate() {
        let alice_seed = gen_seed();
        let bob_seed = gen_seed();
        let alice_pub = signing_key_from_bytes(&alice_seed)
            .verifying_key()
            .to_bytes();
        let bob_pub = signing_key_from_bytes(&bob_seed).verifying_key().to_bytes();
        let epoch = 42;
        let alice = derive_pairwise_capability(&alice_seed, &bob_pub, b"presence", epoch).unwrap();
        let bob = derive_pairwise_capability(&bob_seed, &alice_pub, b"presence", epoch).unwrap();
        assert_eq!(alice, bob);
        assert_ne!(
            alice,
            derive_pairwise_capability(&alice_seed, &bob_pub, b"presence", epoch + 1).unwrap()
        );
    }

    #[test]
    fn pairwise_capabilities_differ_per_friend_and_purpose() {
        let alice_seed = gen_seed();
        let bob_pub = signing_key_from_bytes(&gen_seed())
            .verifying_key()
            .to_bytes();
        let carol_pub = signing_key_from_bytes(&gen_seed())
            .verifying_key()
            .to_bytes();
        let bob = derive_pairwise_presence_capability(&alice_seed, &bob_pub, &bob_pub, 9).unwrap();
        let carol =
            derive_pairwise_presence_capability(&alice_seed, &carol_pub, &carol_pub, 9).unwrap();
        let mailbox = derive_pairwise_capability(&alice_seed, &bob_pub, b"mailbox", 9).unwrap();
        assert_ne!(bob, carol);
        assert_ne!(bob, mailbox);
    }

    #[test]
    fn pairwise_presence_is_directional_per_owner() {
        let alice_seed = gen_seed();
        let bob_seed = gen_seed();
        let alice_pub = signing_key_from_bytes(&alice_seed)
            .verifying_key()
            .to_bytes();
        let bob_pub = signing_key_from_bytes(&bob_seed).verifying_key().to_bytes();
        let alice_presence =
            derive_pairwise_presence_capability(&alice_seed, &bob_pub, &alice_pub, 12).unwrap();
        let bob_lookup_alice =
            derive_pairwise_presence_capability(&bob_seed, &alice_pub, &alice_pub, 12).unwrap();
        let bob_presence =
            derive_pairwise_presence_capability(&bob_seed, &alice_pub, &bob_pub, 12).unwrap();
        assert_eq!(alice_presence, bob_lookup_alice);
        assert_ne!(alice_presence, bob_presence);
    }

    #[test]
    fn legacy_intro_presence_is_public_and_epoch_bound() {
        let alice_pub = signing_key_from_bytes(&gen_seed())
            .verifying_key()
            .to_bytes();
        let bob_pub = signing_key_from_bytes(&gen_seed())
            .verifying_key()
            .to_bytes();
        let a = derive_legacy_intro_presence_capability(&alice_pub, 3);
        let a_again = derive_legacy_intro_presence_capability(&alice_pub, 3);
        let a_next = derive_legacy_intro_presence_capability(&alice_pub, 4);
        let b = derive_legacy_intro_presence_capability(&bob_pub, 3);
        assert_eq!(a, a_again);
        assert_ne!(a, a_next);
        assert_ne!(a, b);
    }

    #[test]
    fn sealed_intro_is_deterministic_and_epoch_bound() {
        let owner = signing_key_from_bytes(&gen_seed())
            .verifying_key()
            .to_bytes();
        let secret = generate_intro_secret();
        let (cap, key) = derive_sealed_intro_presence_capability(&owner, &secret, 7);
        assert_eq!(
            (cap, key),
            derive_sealed_intro_presence_capability(&owner, &secret, 7)
        );
        let (next_cap, next_key) = derive_sealed_intro_presence_capability(&owner, &secret, 8);
        assert_ne!(cap, next_cap);
        assert_ne!(key, next_key);
        assert_eq!(derive_sealed_intro_capability_from_key(&owner, &key, 7), cap);
        assert_eq!(derive_intro_epoch_key(&owner, &secret, 7), key);
    }

    #[test]
    fn sealed_intro_differs_per_secret_and_per_owner() {
        let alice = signing_key_from_bytes(&gen_seed())
            .verifying_key()
            .to_bytes();
        let bob = signing_key_from_bytes(&gen_seed())
            .verifying_key()
            .to_bytes();
        let secret_a = [0x11u8; INTRO_SECRET_LEN];
        let secret_b = [0x22u8; INTRO_SECRET_LEN];
        let (a1, _) = derive_sealed_intro_presence_capability(&alice, &secret_a, 5);
        let (a2, _) = derive_sealed_intro_presence_capability(&alice, &secret_b, 5);
        let (b1, _) = derive_sealed_intro_presence_capability(&bob, &secret_a, 5);
        assert_ne!(a1, a2, "a reset secret must change the capability");
        assert_ne!(a1, b1, "the same secret under another key is another namespace");
        assert_ne!(generate_intro_secret(), generate_intro_secret());
    }

    #[test]
    fn sealed_intro_is_not_computable_from_the_public_key_alone() {
        let owner = signing_key_from_bytes(&gen_seed())
            .verifying_key()
            .to_bytes();
        let epoch = 11;
        let secret = generate_intro_secret();
        let (sealed, epoch_key) = derive_sealed_intro_presence_capability(&owner, &secret, epoch);
        // Everything derivable from the roster-visible key: the legacy intro,
        // and the sealed derivation with an empty or all-zero secret.
        assert_ne!(sealed, derive_legacy_intro_presence_capability(&owner, epoch));
        assert_ne!(
            sealed,
            derive_sealed_intro_presence_capability(&owner, &[0u8; INTRO_SECRET_LEN], epoch).0
        );
        assert_ne!(
            sealed,
            derive_sealed_intro_capability_from_key(&owner, &[0u8; 32], epoch)
        );
        assert_ne!(sealed, blake3::derive_key("ember-intro-presence-v2:11", &owner));
        // The epoch key the server sees does not open the next epoch.
        assert_ne!(
            derive_sealed_intro_capability_from_key(&owner, &epoch_key, epoch + 1),
            derive_sealed_intro_presence_capability(&owner, &secret, epoch + 1).0
        );
    }

    /// Pins the wire derivation the rendezvous server recomputes; a change
    /// here without the server's copy makes every intro registration 403.
    #[test]
    fn sealed_intro_derivation_is_pinned() {
        let owner = [0x42u8; 32];
        let secret = [0x07u8; INTRO_SECRET_LEN];
        let mut key_input = [0u8; 48];
        key_input[..32].copy_from_slice(&owner);
        key_input[32..].copy_from_slice(&secret);
        let expected_key = blake3::derive_key("ember-intro-epoch-key-v2:9", &key_input);
        let mut cap_input = [0u8; 64];
        cap_input[..32].copy_from_slice(&owner);
        cap_input[32..].copy_from_slice(&expected_key);
        let expected_cap = blake3::derive_key("ember-intro-presence-v2:9", &cap_input);
        assert_eq!(
            derive_sealed_intro_presence_capability(&owner, &secret, 9),
            (expected_cap, expected_key)
        );
    }

    #[test]
    fn chat_key_derivation_rejects_invalid_peer_pubkey() {
        let our_seed = gen_seed();
        // y=2 (sign bit clear) does not correspond to any point on the
        // Edwards curve — confirmed by brute-force scan, since not every
        // byte pattern with the high bit clear is actually rejected by
        // decompression (e.g. all-0xFF bytes *does* decode, just to a
        // non-canonically-encoded but otherwise valid point).
        let mut bad_pubkey = [0u8; 32];
        bad_pubkey[0] = 2;
        assert!(derive_chat_key(&our_seed, &bad_pubkey).is_none());
    }

    #[test]
    fn chat_message_round_trip() {
        let key = [0x42u8; 32];
        let plaintext = b"hey, want to grab lunch later?";
        let envelope = encrypt_chat_message(&key, plaintext);
        let decrypted = decrypt_chat_message(&key, &envelope).expect("must decrypt");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn chat_message_envelope_has_expected_overhead() {
        let key = [0x11u8; 32];
        let plaintext = b"short";
        let envelope = encrypt_chat_message(&key, plaintext);
        assert_eq!(envelope.len(), plaintext.len() + CHAT_ENVELOPE_OVERHEAD);
        assert_eq!(envelope[0], CHAT_ENVELOPE_VERSION);
    }

    #[test]
    fn chat_message_nonces_are_not_reused() {
        let key = [0x77u8; 32];
        let a = encrypt_chat_message(&key, b"same message");
        let b = encrypt_chat_message(&key, b"same message");
        assert_ne!(
            a, b,
            "two encryptions of the same plaintext must differ (random nonce)"
        );
    }

    #[test]
    fn chat_message_decrypt_rejects_wrong_key() {
        let key_a = [0x01u8; 32];
        let key_b = [0x02u8; 32];
        let envelope = encrypt_chat_message(&key_a, b"secret");
        assert!(decrypt_chat_message(&key_b, &envelope).is_none());
    }

    #[test]
    fn chat_message_decrypt_rejects_tampered_ciphertext() {
        let key = [0x03u8; 32];
        let mut envelope = encrypt_chat_message(&key, b"do not tamper with me");
        let last = envelope.len() - 1;
        envelope[last] ^= 0xFF;
        assert!(decrypt_chat_message(&key, &envelope).is_none());
    }

    #[test]
    fn chat_message_decrypt_rejects_truncated_envelope() {
        let key = [0x04u8; 32];
        let envelope = encrypt_chat_message(&key, b"hello");
        assert!(decrypt_chat_message(&key, &envelope[..envelope.len() - 1]).is_none());
        assert!(decrypt_chat_message(&key, &[]).is_none());
    }

    #[test]
    fn chat_message_decrypt_rejects_unknown_version() {
        let key = [0x05u8; 32];
        let mut envelope = encrypt_chat_message(&key, b"hello");
        envelope[0] = 0x02;
        assert!(decrypt_chat_message(&key, &envelope).is_none());
    }

    #[test]
    fn chat_message_version_byte_is_authenticated_as_aad() {
        // `decrypt_chat_message`'s equality check would reject a flipped
        // version byte on its own today, so open the AEAD directly: this
        // asserts the byte is covered by the Poly1305 tag, which is the
        // property that still has to hold once a version 2 exists and the
        // equality check accepts more than one value.
        let key = [0x07u8; 32];
        let envelope = encrypt_chat_message(&key, b"bind the version byte");
        let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(&key));
        let nonce = XNonce::from_slice(&envelope[1..1 + CHAT_NONCE_LEN]);
        let ciphertext = &envelope[1 + CHAT_NONCE_LEN..];
        assert!(cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &[CHAT_ENVELOPE_VERSION],
                },
            )
            .is_ok());
        assert!(cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &[CHAT_ENVELOPE_VERSION + 1],
                },
            )
            .is_err());
    }

    #[test]
    fn chat_message_decrypt_rejects_legacy_plaintext_payload() {
        // A pre-upgrade peer's raw UTF-8 chat payload must never be
        // misinterpreted as a valid encrypted envelope.
        let key = [0x06u8; 32];
        let legacy_payload = b"hello from an old client";
        assert!(decrypt_chat_message(&key, legacy_payload).is_none());
    }

    #[test]
    fn decrypt_chat_payload_decrypts_valid_envelope() {
        let alice_seed = gen_seed();
        let bob_seed = gen_seed();
        let alice_pub = signing_key_from_bytes(&alice_seed)
            .verifying_key()
            .to_bytes();
        let bob_pub = signing_key_from_bytes(&bob_seed).verifying_key().to_bytes();

        let envelope = encrypt_chat_for_peer(&alice_seed, &bob_pub, b"encrypted hello").unwrap();
        let decoded = decrypt_chat_payload(&bob_seed, &alice_pub, &envelope).unwrap();
        assert_eq!(decoded, "encrypted hello");
    }

    #[test]
    fn decrypt_chat_payload_has_no_legacy_plaintext_fallback() {
        // Regression test for the integrity gap a security review caught:
        // a bare/attacker-forged UTF-8 payload with no valid envelope
        // must be dropped (`None`), never displayed as if it were a
        // genuine message from the PoP-verified peer. PoP only
        // authenticates the peer once at session setup, not per packet,
        // so an on-path attacker (malicious relay hop, TCP MITM) can
        // inject arbitrary bytes into an already-established session at
        // any time — accepting a plaintext fallback here would let them
        // forge chat messages.
        let our_seed = gen_seed();
        let peer_pub = signing_key_from_bytes(&gen_seed())
            .verifying_key()
            .to_bytes();
        let forged = b"pretend this is from the real friend";
        assert!(decrypt_chat_payload(&our_seed, &peer_pub, forged).is_none());
    }

    #[test]
    fn decrypt_chat_payload_rejects_wrong_recipient() {
        let alice_seed = gen_seed();
        let bob_seed = gen_seed();
        let mallory_seed = gen_seed();
        let alice_pub = signing_key_from_bytes(&alice_seed)
            .verifying_key()
            .to_bytes();
        let mallory_pub = signing_key_from_bytes(&mallory_seed)
            .verifying_key()
            .to_bytes();

        // Encrypted for Mallory, not Bob: Bob must not be able to decrypt
        // it, and it must be dropped outright (no plaintext fallback).
        let envelope =
            encrypt_chat_for_peer(&alice_seed, &mallory_pub, b"for mallory only").unwrap();
        assert!(decrypt_chat_payload(&bob_seed, &alice_pub, &envelope).is_none());
    }

    #[test]
    fn encrypt_decrypt_for_peer_round_trip() {
        let alice_seed = gen_seed();
        let bob_seed = gen_seed();
        let alice_pub = signing_key_from_bytes(&alice_seed)
            .verifying_key()
            .to_bytes();
        let bob_pub = signing_key_from_bytes(&bob_seed).verifying_key().to_bytes();

        let envelope = encrypt_chat_for_peer(&alice_seed, &bob_pub, b"ping").unwrap();
        let decrypted = decrypt_chat_from_peer(&bob_seed, &alice_pub, &envelope).unwrap();
        assert_eq!(decrypted, b"ping");
    }

    #[test]
    fn chat_typing_round_trip_and_rejects_forged() {
        let alice_seed = gen_seed();
        let bob_seed = gen_seed();
        let alice_pub = signing_key_from_bytes(&alice_seed)
            .verifying_key()
            .to_bytes();
        let bob_pub = signing_key_from_bytes(&bob_seed).verifying_key().to_bytes();

        let on = encrypt_chat_typing(&alice_seed, &bob_pub, true).unwrap();
        assert_eq!(decrypt_chat_typing(&bob_seed, &alice_pub, &on), Some(true));
        let off = encrypt_chat_typing(&alice_seed, &bob_pub, false).unwrap();
        assert_eq!(decrypt_chat_typing(&bob_seed, &alice_pub, &off), Some(false));
        assert!(decrypt_chat_typing(&bob_seed, &alice_pub, b"not-an-envelope").is_none());
    }

    /// A status opens only as a status: never from a typing signal or a chat
    /// line under the same key, and a later build's extra fields are read past.
    #[test]
    fn chat_status_round_trip_and_is_its_own_signal() {
        let alice_seed = gen_seed();
        let bob_seed = gen_seed();
        let alice_pub = signing_key_from_bytes(&alice_seed)
            .verifying_key()
            .to_bytes();
        let bob_pub = signing_key_from_bytes(&bob_seed).verifying_key().to_bytes();

        let away = encrypt_chat_status(&alice_seed, &bob_pub, 1).unwrap();
        assert_eq!(decrypt_chat_status(&bob_seed, &alice_pub, &away), Some(1));
        assert!(decrypt_chat_typing(&bob_seed, &alice_pub, &away).is_none());

        let typing = encrypt_chat_typing(&alice_seed, &bob_pub, true).unwrap();
        assert!(decrypt_chat_status(&bob_seed, &alice_pub, &typing).is_none());
        let line = encrypt_chat_for_peer(&alice_seed, &bob_pub, b"hello").unwrap();
        assert!(decrypt_chat_status(&bob_seed, &alice_pub, &line).is_none());

        let later = encrypt_chat_for_peer(&alice_seed, &bob_pub, b"STA1\x02future fields").unwrap();
        assert_eq!(decrypt_chat_status(&bob_seed, &alice_pub, &later), Some(2));
        let empty = encrypt_chat_for_peer(&alice_seed, &bob_pub, b"STA1").unwrap();
        assert!(decrypt_chat_status(&bob_seed, &alice_pub, &empty).is_none());

        let too_big = encrypt_chat_for_peer(&alice_seed, &bob_pub, &[b'S'; 200]).unwrap();
        assert!(decrypt_chat_status(&bob_seed, &alice_pub, &too_big).is_none());
    }

    #[test]
    fn chat_read_receipt_round_trip() {
        let alice_seed = gen_seed();
        let bob_seed = gen_seed();
        let alice_pub = signing_key_from_bytes(&alice_seed)
            .verifying_key()
            .to_bytes();
        let bob_pub = signing_key_from_bytes(&bob_seed).verifying_key().to_bytes();
        let hash = chat_body_hash("hello there");
        let envelope = encrypt_chat_read(&alice_seed, &bob_pub, &hash).unwrap();
        assert_eq!(decrypt_chat_read(&bob_seed, &alice_pub, &envelope), Some((hash, None)));
        assert_ne!(chat_body_hash("hello there"), chat_body_hash("hello there!"));
        let with_id = encrypt_chat_read_with_id(&alice_seed, &bob_pub, &hash, &[7; CHAT_MESSAGE_ID_LEN]).unwrap();
        assert_eq!(
            decrypt_chat_read(&bob_seed, &alice_pub, &with_id),
            Some((hash, Some([7; CHAT_MESSAGE_ID_LEN]))),
            "a receipt for a friend that reads ids names the line by its id too"
        );
        let odd = encrypt_chat_for_peer(&alice_seed, &bob_pub, &[1; 20]).unwrap();
        assert_eq!(decrypt_chat_read(&bob_seed, &alice_pub, &odd), None, "neither length is no receipt");
    }

    #[test]
    fn chat_meta_round_trips_and_skips_fields_it_does_not_know() {
        let (alice_seed, alice_pub, bob_seed, bob_pub) = mailbox_pair();
        let meta = ChatMeta {
            msg_id: [1; CHAT_MESSAGE_ID_LEN],
            reply_to: Some([2; CHAT_MESSAGE_ID_LEN]),
            ttl_secs: Some(600),
        };
        let sealed = encrypt_chat_meta(&alice_seed, &bob_pub, &meta).unwrap();
        assert_eq!(decrypt_chat_meta(&bob_seed, &alice_pub, &sealed), Some(meta));
        let bare = ChatMeta::id_only([3; CHAT_MESSAGE_ID_LEN]);
        assert_eq!(decode_chat_meta(&encode_chat_meta(&bare)), Some(bare));

        let mut later = encode_chat_meta(&meta);
        later.extend_from_slice(&[0x7F, 3, 9, 9, 9]);
        assert_eq!(decode_chat_meta(&later), Some(meta), "a later build's field is read past");
        let mut short = encode_chat_meta(&bare);
        short.extend_from_slice(&[CHAT_META_TAG_REPLY, 16, 1, 2]);
        assert_eq!(decode_chat_meta(&short), None, "a field cut short is no meta");
        let mut wrong = encode_chat_meta(&bare);
        wrong.extend_from_slice(&[CHAT_META_TAG_TTL, 2, 1, 2]);
        assert_eq!(decode_chat_meta(&wrong), None, "a known field of the wrong length is no meta");
        assert_eq!(decode_chat_meta(b"CID1"), None);
        let id_frame = encrypt_chat_id(&alice_seed, &bob_pub, &[4; CHAT_MESSAGE_ID_LEN]).unwrap();
        assert_eq!(decrypt_chat_meta(&bob_seed, &alice_pub, &id_frame), None, "an id frame is not a meta");
    }

    #[test]
    fn chat_edits_and_reactions_round_trip_and_stay_apart() {
        let (alice_seed, alice_pub, bob_seed, bob_pub) = mailbox_pair();
        let target = [5; CHAT_MESSAGE_ID_LEN];
        let edit = encrypt_chat_edit(&alice_seed, &bob_pub, &target, "fixed it").unwrap();
        assert_eq!(decrypt_chat_edit(&bob_seed, &alice_pub, &edit), Some((target, "fixed it".to_string())));
        assert!(encrypt_chat_edit(&alice_seed, &bob_pub, &target, "").is_none());
        assert!(encrypt_chat_edit(&alice_seed, &bob_pub, &target, &"x".repeat(MAX_MAILBOX_TEXT_LEN + 1)).is_none());
        let full = encrypt_chat_edit(&alice_seed, &bob_pub, &target, &"x".repeat(MAX_MAILBOX_TEXT_LEN)).unwrap();
        assert!(full.len() <= MAX_CHAT_EDIT_WIRE_LEN, "the longest edit is one a reader takes");

        let react = encrypt_chat_reaction(&alice_seed, &bob_pub, &target, 3).unwrap();
        assert_eq!(decrypt_chat_reaction(&bob_seed, &alice_pub, &react), Some((target, 3)));
        assert_eq!(decrypt_chat_edit(&bob_seed, &alice_pub, &react), None, "a reaction is not an edit");
        assert_eq!(decrypt_chat_reaction(&bob_seed, &alice_pub, &edit), None, "an edit is not a reaction");
        assert_eq!(decrypt_chat_meta(&bob_seed, &alice_pub, &react), None);
    }

    fn mailbox_pair() -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        let alice_seed = gen_seed();
        let bob_seed = gen_seed();
        let alice_pub = signing_key_from_bytes(&alice_seed).verifying_key().to_bytes();
        let bob_pub = signing_key_from_bytes(&bob_seed).verifying_key().to_bytes();
        (alice_seed, alice_pub, bob_seed, bob_pub)
    }

    #[test]
    fn both_friends_derive_each_direction_s_box_and_nobody_else_does() {
        let (alice_seed, alice_pub, bob_seed, bob_pub) = mailbox_pair();
        let day = chat_mailbox_day(1_790_000_000);
        let to_bob = derive_chat_mailbox_box(&alice_seed, &bob_pub, &bob_pub, day).unwrap();
        assert_eq!(
            derive_chat_mailbox_box(&bob_seed, &alice_pub, &bob_pub, day),
            Some(to_bob),
            "the recipient finds the box its friend writes to"
        );
        let to_alice = derive_chat_mailbox_box(&bob_seed, &alice_pub, &alice_pub, day).unwrap();
        assert_ne!(to_bob, to_alice, "each direction has its own box");
        assert_ne!(
            derive_chat_mailbox_box(&alice_seed, &bob_pub, &bob_pub, day + 1),
            Some(to_bob),
            "boxes rotate daily"
        );
        let (eve_seed, _, _, _) = mailbox_pair();
        assert_ne!(
            derive_chat_mailbox_box(&eve_seed, &bob_pub, &bob_pub, day),
            Some(to_bob),
            "a third identity cannot compute it"
        );
    }

    /// Room mail has boxes of its own: the same two members and day give a
    /// different box than friend chat, and friend collection cannot read it.
    #[test]
    fn room_mail_boxes_are_never_friend_chat_boxes() {
        let (alice_seed, alice_pub, bob_seed, bob_pub) = mailbox_pair();
        let day = chat_mailbox_day(1_790_000_000);
        let room = derive_room_dm_mailbox_box(&alice_seed, &bob_pub, &bob_pub, day).unwrap();
        assert_eq!(derive_room_dm_mailbox_box(&bob_seed, &alice_pub, &bob_pub, day), Some(room));
        let chat = derive_chat_mailbox_box(&alice_seed, &bob_pub, &bob_pub, day).unwrap();
        assert_ne!(room, chat);
        let blob = seal_mailbox_payload(
            &alice_seed,
            &bob_pub,
            &room,
            &MailboxPayload::Message {
                msg_id: [1; CHAT_MESSAGE_ID_LEN],
                ttl_secs: 0,
                reply_to: None,
                text: "hi".into(),
            },
        )
        .unwrap();
        assert!(open_mailbox_payload(&bob_seed, &alice_pub, &chat, &blob).is_none(), "bound to its box");
        assert!(open_mailbox_payload(&bob_seed, &alice_pub, &room, &blob).is_some());
    }

    #[test]
    fn a_mailbox_message_and_receipt_round_trip_padded() {
        let (alice_seed, alice_pub, bob_seed, bob_pub) = mailbox_pair();
        let mailbox = derive_chat_mailbox_box(&alice_seed, &bob_pub, &bob_pub, 7).unwrap();
        let message = MailboxPayload::Message {
            msg_id: [3; CHAT_MESSAGE_ID_LEN],
            ttl_secs: 3600,
            reply_to: None,
            text: "see you tomorrow".to_string(),
        };
        let sealed = seal_mailbox_payload(&alice_seed, &bob_pub, &mailbox, &message).unwrap();
        assert_eq!(sealed.len(), 512, "padded to the smallest bucket");
        assert_eq!(
            open_mailbox_payload(&bob_seed, &alice_pub, &mailbox, &sealed),
            Some(message)
        );
        let reply = MailboxPayload::Message {
            msg_id: [6; CHAT_MESSAGE_ID_LEN],
            ttl_secs: 60,
            reply_to: Some([3; CHAT_MESSAGE_ID_LEN]),
            text: "yes, at noon".to_string(),
        };
        let sealed = seal_mailbox_payload(&alice_seed, &bob_pub, &mailbox, &reply).unwrap();
        assert_eq!(open_mailbox_payload(&bob_seed, &alice_pub, &mailbox, &sealed), Some(reply));

        let long = MailboxPayload::Message {
            msg_id: [4; CHAT_MESSAGE_ID_LEN],
            ttl_secs: 0,
            reply_to: None,
            text: "x".repeat(MAX_MAILBOX_TEXT_LEN),
        };
        let sealed = seal_mailbox_payload(&alice_seed, &bob_pub, &mailbox, &long).unwrap();
        assert_eq!(sealed.len(), 4608, "the longest message fits the largest bucket");
        assert_eq!(open_mailbox_payload(&bob_seed, &alice_pub, &mailbox, &sealed), Some(long));
        let long_reply = MailboxPayload::Message {
            msg_id: [4; CHAT_MESSAGE_ID_LEN],
            ttl_secs: 0,
            reply_to: Some([8; CHAT_MESSAGE_ID_LEN]),
            text: "x".repeat(MAX_MAILBOX_TEXT_LEN),
        };
        let sealed = seal_mailbox_payload(&alice_seed, &bob_pub, &mailbox, &long_reply).unwrap();
        assert_eq!(sealed.len(), 4608, "and so does the longest reply");
        assert_eq!(open_mailbox_payload(&bob_seed, &alice_pub, &mailbox, &sealed), Some(long_reply));
        let too_long = MailboxPayload::Message {
            msg_id: [5; CHAT_MESSAGE_ID_LEN],
            ttl_secs: 0,
            reply_to: None,
            text: "x".repeat(MAX_MAILBOX_TEXT_LEN + 1),
        };
        assert!(seal_mailbox_payload(&alice_seed, &bob_pub, &mailbox, &too_long).is_none());

        let receipt = MailboxPayload::Receipt {
            msg_ids: vec![[9; CHAT_MESSAGE_ID_LEN]; MAX_MAILBOX_RECEIPT_IDS],
        };
        let sealed = seal_mailbox_payload(&bob_seed, &alice_pub, &mailbox, &receipt).unwrap();
        assert!(CHAT_MAILBOX_BLOB_SIZES.contains(&sealed.len()));
        assert_eq!(
            open_mailbox_payload(&alice_seed, &bob_pub, &mailbox, &sealed),
            Some(receipt)
        );

        let decline = MailboxPayload::Decline { at: 1_900_000_000 };
        let sealed = seal_mailbox_payload(&bob_seed, &alice_pub, &mailbox, &decline).unwrap();
        assert_eq!(sealed.len(), 512);
        assert_eq!(open_mailbox_payload(&alice_seed, &bob_pub, &mailbox, &sealed), Some(decline));
    }

    /// The chat key is the same both ways, so the box inside the seal is what
    /// stops a server handing a blob back to its own author as the friend's.
    #[test]
    fn a_blob_moved_to_another_box_is_refused() {
        let (alice_seed, alice_pub, bob_seed, bob_pub) = mailbox_pair();
        let to_bob = derive_chat_mailbox_box(&alice_seed, &bob_pub, &bob_pub, 7).unwrap();
        let to_alice = derive_chat_mailbox_box(&alice_seed, &bob_pub, &alice_pub, 7).unwrap();
        let sealed = seal_mailbox_payload(
            &alice_seed,
            &bob_pub,
            &to_bob,
            &MailboxPayload::Message {
                msg_id: [1; CHAT_MESSAGE_ID_LEN],
                ttl_secs: 0,
                reply_to: None,
                text: "hi".into(),
            },
        )
        .unwrap();
        assert!(open_mailbox_payload(&alice_seed, &bob_pub, &to_alice, &sealed).is_none());
        assert!(open_mailbox_payload(&bob_seed, &alice_pub, &to_alice, &sealed).is_none());
        let mut tampered = sealed.clone();
        tampered[100] ^= 1;
        assert!(open_mailbox_payload(&bob_seed, &alice_pub, &to_bob, &tampered).is_none());
        assert!(open_mailbox_payload(&bob_seed, &alice_pub, &to_bob, &sealed[..511]).is_none());
    }

    #[test]
    fn a_chat_id_round_trips_and_is_not_another_signal() {
        let (alice_seed, alice_pub, bob_seed, bob_pub) = mailbox_pair();
        let id = [8; CHAT_MESSAGE_ID_LEN];
        let envelope = encrypt_chat_id(&alice_seed, &bob_pub, &id).unwrap();
        assert_eq!(decrypt_chat_id(&bob_seed, &alice_pub, &envelope), Some(id));
        let read = encrypt_chat_read(&alice_seed, &bob_pub, &[8; CHAT_BODY_HASH_LEN]).unwrap();
        assert!(decrypt_chat_id(&bob_seed, &alice_pub, &read).is_none());
    }
}
