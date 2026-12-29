// SECURITY NOTE: The ed2k protocol mandates MD4 for file identification hashes.
// MD4 is cryptographically broken (practical collision attacks since 2004). An
// attacker can craft a malicious file with the same ed2k hash as a legitimate one.
// This cannot be changed without breaking eMule/KAD network compatibility.
// AICH (SHA-1 Merkle tree) provides a secondary verification layer.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use digest::Digest;
use md4::Md4;

pub const PARTSIZE: u64 = 9_728_000;

pub(crate) const HASH_BUF_SIZE: usize = 1024 * 1024;

pub fn ed2k_known_met_part_hash_count(file_size: u64) -> usize {
    if file_size < PARTSIZE {
        0
    } else {
        file_size.div_ceil(PARTSIZE) as usize + usize::from(file_size.is_multiple_of(PARTSIZE))
    }
}

/// `part_hashes` in the form eMule stores and expects back
/// (`CFileIdentifier::HasExpectedMD4HashCount`): one MD4 per part, plus the
/// `MD4("")` of the empty last part when the size is an exact multiple of
/// PARTSIZE. A set with any other length is returned unchanged.
pub fn ed2k_known_met_hashset(part_hashes: &[[u8; 16]], file_size: u64) -> Vec<[u8; 16]> {
    let mut hashes = part_hashes.to_vec();
    if file_size >= PARTSIZE
        && file_size.is_multiple_of(PARTSIZE)
        && hashes.len() as u64 == file_size / PARTSIZE
    {
        hashes.push(Md4::digest([]).into());
    }
    hashes
}

/// Hash an already-opened file. Callers that enforce filesystem policy use
/// this to bind verification to the same object identity later finalized.
pub fn ed2k_hash_open_file(file: &mut std::fs::File) -> anyhow::Result<String> {
    static NEVER: AtomicBool = AtomicBool::new(false);
    ed2k_hash_open_file_cancellable(file, &NEVER)
}

/// Cancellable form of [`ed2k_hash_open_file`]. Download verification runs on
/// `spawn_blocking`, which cannot be aborted, so the whole-file read has to
/// poll a flag the async side can set on Stop.
pub fn ed2k_hash_open_file_cancellable(
    file: &mut std::fs::File,
    cancelled: &AtomicBool,
) -> anyhow::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let file_size = file.metadata()?.len();

    if file_size == 0 {
        let hash = Md4::digest([]);
        return Ok(hex::encode(hash));
    }

    // eMule ED2K hash rules (KnownFile.cpp:597-602):
    //   file_size < PARTSIZE:       hash = MD4(data)            (single part, no part hashes)
    //   file_size == PARTSIZE:      hash = MD4(MD4(data) + MD4(""))  (1 data part + 1 empty part)
    //   file_size == n*PARTSIZE:    hash = MD4(part_hashes + MD4("")) (n data parts + trailing empty)
    //   file_size > PARTSIZE (not multiple): hash = MD4(part_hashes)
    if file_size < PARTSIZE {
        let mut hasher = Md4::new();
        let mut buf = vec![0u8; HASH_BUF_SIZE];
        loop {
            if cancelled.load(Ordering::Relaxed) {
                anyhow::bail!("cancelled");
            }
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        return Ok(hex::encode(hasher.finalize()));
    }

    let num_chunks = file_size.div_ceil(PARTSIZE);
    let mut chunk_hashes = Vec::with_capacity((num_chunks as usize + 1) * 16);
    let mut remaining = file_size;
    let mut buf = vec![0u8; HASH_BUF_SIZE];

    for _ in 0..num_chunks {
        let chunk_size = remaining.min(PARTSIZE);
        let mut hasher = Md4::new();
        let mut chunk_remaining = chunk_size;
        while chunk_remaining > 0 {
            if cancelled.load(Ordering::Relaxed) {
                anyhow::bail!("cancelled");
            }
            let to_read = (chunk_remaining as usize).min(buf.len());
            let n = file.read(&mut buf[..to_read])?;
            if n == 0 {
                anyhow::bail!(
                    "unexpected EOF: {} bytes remaining in chunk",
                    chunk_remaining
                );
            }
            hasher.update(&buf[..n]);
            chunk_remaining -= n as u64;
        }
        chunk_hashes.extend_from_slice(&hasher.finalize());
        remaining -= chunk_size;
    }

    if file_size % PARTSIZE == 0 {
        let empty_hash = Md4::digest([]);
        chunk_hashes.extend_from_slice(&empty_hash);
    }

    let final_hash = Md4::digest(&chunk_hashes);
    Ok(hex::encode(final_hash))
}

/// The part hashes alone, read on their own: the reference the one-pass
/// hasher's hashset is checked against.
#[cfg(test)]
pub fn ed2k_part_hashes_file_cancellable(
    path: &Path,
    cancelled: &AtomicBool,
) -> anyhow::Result<Vec<[u8; 16]>> {
    let mut file = std::fs::File::open(path)?;
    let file_size = file.metadata()?.len();
    if file_size < PARTSIZE {
        return Ok(Vec::new());
    }

    let num_chunks = file_size.div_ceil(PARTSIZE);
    let mut part_hashes = Vec::with_capacity((num_chunks as usize) + 1);
    let mut remaining = file_size;
    let mut buf = vec![0u8; HASH_BUF_SIZE];

    for _ in 0..num_chunks {
        let chunk_size = remaining.min(PARTSIZE);
        let mut hasher = Md4::new();
        let mut chunk_remaining = chunk_size;
        while chunk_remaining > 0 {
            if cancelled.load(Ordering::Relaxed) {
                anyhow::bail!("cancelled");
            }
            let to_read = (chunk_remaining as usize).min(buf.len());
            let n = file.read(&mut buf[..to_read])?;
            if n == 0 {
                anyhow::bail!(
                    "unexpected EOF: {} bytes remaining in chunk",
                    chunk_remaining
                );
            }
            hasher.update(&buf[..n]);
            chunk_remaining -= n as u64;
        }
        part_hashes.push(hasher.finalize().into());
        remaining -= chunk_size;
    }

    if file_size % PARTSIZE == 0 {
        part_hashes.push(Md4::digest([]).into());
    }

    Ok(part_hashes)
}

/// Which digests a single pass should produce, beyond the ed2k hash it always
/// computes.
///
/// Selective because the cost is not uniform: MD4 alone runs several times
/// faster than MD4 with SHA-1 and BLAKE3 alongside it, so a caller that needs
/// only the ed2k id should not pay for the other two. What it must *not* do is
/// buy that saving with a second pass over the disk — one read computing three
/// hashes beats three reads computing one each, on every storage kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WantedDigests {
    pub aich: bool,
    pub ember: bool,
}

impl WantedDigests {
    /// Everything — what the library indexer records for a file.
    pub const ALL: Self = Self {
        aich: true,
        ember: true,
    };
}

/// What one pass over a file produced. `aich` and `ember` are `Some` exactly
/// when they were asked for.
#[derive(Clone, Debug)]
pub struct FileDigests {
    pub ed2k: String,
    pub part_hashes: Vec<[u8; 16]>,
    pub aich: Option<[u8; 20]>,
    pub ember: Option<[u8; 32]>,
}

/// Linux page-cache hints for a file read once, front to back. Read-ahead is
/// told so, and what has been digested is dropped from the cache as the read
/// moves on: a pass over a library otherwise filled the cache with files
/// nobody would read again, pushing the desktop's own out and, on a small
/// machine, into swap (issue #182). Dropping only ever drops clean pages, so
/// nothing another program is writing is lost. A no-op elsewhere.
struct ReadOnce {
    #[cfg(target_os = "linux")]
    dropped_to: u64,
    #[cfg(target_os = "linux")]
    read_to: u64,
}

impl ReadOnce {
    /// How much is read between drops: often enough to keep the cache small,
    /// rarely enough to cost nothing.
    #[cfg(target_os = "linux")]
    const DROP_EVERY: u64 = 64 * 1024 * 1024;

    fn new(file: &std::fs::File) -> Self {
        #[cfg(target_os = "linux")]
        Self::advise(file, 0, 0, libc::POSIX_FADV_SEQUENTIAL);
        #[cfg(not(target_os = "linux"))]
        let _ = file;
        ReadOnce {
            #[cfg(target_os = "linux")]
            dropped_to: 0,
            #[cfg(target_os = "linux")]
            read_to: 0,
        }
    }

    fn read(&mut self, file: &std::fs::File, n: u64) {
        #[cfg(target_os = "linux")]
        {
            self.read_to += n;
            if self.read_to - self.dropped_to >= Self::DROP_EVERY {
                Self::advise(file, self.dropped_to, self.read_to - self.dropped_to, libc::POSIX_FADV_DONTNEED);
                self.dropped_to = self.read_to;
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (file, n);
    }

    #[cfg(target_os = "linux")]
    fn advise(file: &std::fs::File, offset: u64, len: u64, advice: libc::c_int) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: a hint about the open file this handle owns; a failure (a
        // filesystem that ignores it) changes nothing.
        unsafe {
            libc::posix_fadvise(
                file.as_raw_fd(),
                offset.min(i64::MAX as u64) as libc::off_t,
                len.min(i64::MAX as u64) as libc::off_t,
                advice,
            );
        }
    }
}

/// Compute the ed2k hash, and whichever of AICH and BLAKE3 were asked for, in a
/// single pass over an already-open file.
///
/// One pass is the entire point. The three digests chunk the file differently —
/// ed2k by 9500 KiB part, AICH by 180 KiB block, BLAKE3 not at all — so they
/// look like they want separate reads, and the interleaving below is what lets
/// them share one. Download verification used to read the file three times over
/// for exactly this reason.
///
/// Seeks to the start, so the caller's file position does not matter.
pub fn hash_open_file_digests_cancellable(
    file: &mut std::fs::File,
    want: WantedDigests,
    cancelled: &AtomicBool,
) -> anyhow::Result<FileDigests> {
    hash_open_file_digests_tracked(file, want, cancelled, &AtomicU64::new(0))
}

/// [`hash_open_file_digests_cancellable`], adding every read's byte count to
/// `progress` as it lands. A caller waiting on the pass from another thread
/// reads it to tell a large file that is still being read from a read that has
/// stopped returning.
pub fn hash_open_file_digests_tracked(
    file: &mut std::fs::File,
    want: WantedDigests,
    cancelled: &AtomicBool,
    progress: &AtomicU64,
) -> anyhow::Result<FileDigests> {
    use sha1::Sha1;

    file.seek(SeekFrom::Start(0))?;
    let file_size = file.metadata()?.len();

    if file_size == 0 {
        return Ok(FileDigests {
            ed2k: hex::encode(Md4::digest([])),
            part_hashes: Vec::new(),
            aich: want.aich.then(|| <[u8; 20]>::from(Sha1::digest([]))),
            ember: want.ember.then(|| *blake3::hash(&[]).as_bytes()),
        });
    }

    let is_single_part = file_size < PARTSIZE;
    let aich_block_size = super::aich::AICH_BLOCK_SIZE as u64;

    let mut ed2k_part_hasher = Md4::new();
    let mut ed2k_part_hashes: Vec<u8> = if is_single_part {
        Vec::new()
    } else {
        let num_parts = file_size.div_ceil(PARTSIZE) as usize;
        Vec::with_capacity((num_parts + 1) * 16)
    };
    let mut ed2k_part_hash_list: Vec<[u8; 16]> = if is_single_part {
        Vec::new()
    } else {
        let num_parts = file_size.div_ceil(PARTSIZE) as usize;
        Vec::with_capacity(num_parts + 1)
    };

    let mut aich_block_hasher = Sha1::new();
    // Reserved only when AICH was asked for. The download-verify paths pass
    // `aich: expected_aich.is_some()`, which is false whenever no AICH master
    // is known — the common case — and at 20 bytes per 180 KiB block this
    // committed ~12 MB for a 100 GiB file that was then never written to.
    let mut aich_leaf_hashes: Vec<[u8; 20]> = if want.aich {
        Vec::with_capacity(file_size.div_ceil(aich_block_size) as usize)
    } else {
        Vec::new()
    };
    let mut ember_hasher = crate::network::ember::crypto::Blake3FileHasher::new();

    let mut ed2k_part_remaining: u64 = file_size.min(PARTSIZE);
    let mut aich_block_remaining: u64 = file_size.min(aich_block_size);

    let mut buf = vec![0u8; HASH_BUF_SIZE];
    let mut file_remaining = file_size;
    let mut cache = ReadOnce::new(file);

    while file_remaining > 0 {
        if cancelled.load(Ordering::Relaxed) {
            anyhow::bail!("cancelled");
        }
        let to_read = (file_remaining as usize).min(buf.len());
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            anyhow::bail!("unexpected EOF: {} bytes remaining", file_remaining);
        }
        progress.fetch_add(n as u64, Ordering::Relaxed);
        cache.read(file, n as u64);

        if want.ember {
            ember_hasher.update(&buf[..n]);
        }

        let mut offset = 0;
        while offset < n {
            let available = n - offset;
            // The slice has to stop at whichever boundary comes first among the
            // digests actually being computed. An AICH block boundary is not a
            // boundary at all when AICH was not asked for, and letting it split
            // the slice anyway would only cost extra loop turns.
            let mut can_take = available.min(ed2k_part_remaining as usize);
            if want.aich {
                can_take = can_take.min(aich_block_remaining as usize);
            }

            let data = &buf[offset..offset + can_take];
            ed2k_part_hasher.update(data);
            if want.aich {
                aich_block_hasher.update(data);
                aich_block_remaining -= can_take as u64;
            }

            ed2k_part_remaining -= can_take as u64;
            file_remaining -= can_take as u64;
            offset += can_take;

            if ed2k_part_remaining == 0 && !is_single_part {
                let part_hash: [u8; 16] = ed2k_part_hasher.finalize_reset().into();
                ed2k_part_hashes.extend_from_slice(&part_hash);
                ed2k_part_hash_list.push(part_hash);
                ed2k_part_remaining = file_remaining.min(PARTSIZE);

                if want.aich {
                    // AICH blocks never straddle a part boundary — eMule's
                    // CAICHHashTree hashes each part's blocks independently
                    // (SHAHashSet.cpp), so force-finalize the current block
                    // here even if it's short of a full AICH_BLOCK_SIZE (this
                    // is *always* the case, since PARTSIZE isn't a multiple of
                    // AICH_BLOCK_SIZE), then start the next part's block count
                    // fresh from its own beginning.
                    aich_leaf_hashes.push(aich_block_hasher.finalize_reset().into());
                    aich_block_remaining = file_remaining.min(aich_block_size);
                }
            } else if want.aich && aich_block_remaining == 0 {
                aich_leaf_hashes.push(aich_block_hasher.finalize_reset().into());
                aich_block_remaining = file_remaining.min(aich_block_size);
            }
        }
    }

    let ed2k_hash = if is_single_part {
        hex::encode(ed2k_part_hasher.finalize())
    } else {
        if file_size % PARTSIZE == 0 {
            let empty_hash: [u8; 16] = Md4::digest([]).into();
            ed2k_part_hashes.extend_from_slice(&empty_hash);
            ed2k_part_hash_list.push(empty_hash);
        }
        hex::encode(Md4::digest(&ed2k_part_hashes))
    };

    Ok(FileDigests {
        ed2k: ed2k_hash,
        part_hashes: ed2k_part_hash_list,
        aich: want
            .aich
            .then(|| super::aich::hierarchical_root(&aich_leaf_hashes, file_size)),
        ember: want.ember.then(|| ember_hasher.finalize()),
    })
}

/// Compute ED2K, AICH and the Ember BLAKE3 in a single pass over the file.
/// Returns `(ed2k_hash_hex, aich_hash_hex, ed2k_part_hashes, ember_blake3_hex)`.
///
/// `ember_blake3_hex` is the streaming BLAKE3 of the whole file (slice 18) —
/// the Ember content integrity digest published alongside the eD2K MD4 id.
///
/// Bytes read are added to `progress` as they land; see
/// [`hash_open_file_digests_tracked`].
pub fn hash_file_combined_cancellable(
    path: &Path,
    cancelled: &AtomicBool,
    progress: &AtomicU64,
) -> anyhow::Result<(String, String, Vec<[u8; 16]>, String)> {
    let mut file = std::fs::File::open(path)?;
    let digests =
        hash_open_file_digests_tracked(&mut file, WantedDigests::ALL, cancelled, progress)?;
    Ok((
        digests.ed2k,
        hex::encode(digests.aich.unwrap_or_default()),
        digests.part_hashes,
        hex::encode(digests.ember.unwrap_or_default()),
    ))
}

/// Streaming BLAKE3 of the whole file and nothing else.
///
/// For the one-time digest migration the ed2k MD4 and the AICH root are already
/// on the `known.met` record — only this is missing — and asking
/// [`hash_file_combined_cancellable`] for it recomputes all three. That is not a
/// rounding difference: measured on one machine over a page-cached 256 MiB
/// sample, the combined pass ran at 618 MB/s against 5.6 GB/s for BLAKE3 alone.
/// On a solid-state disk the combined pass is therefore the bottleneck rather
/// than the drive, and a library big enough to take hours spends most of them
/// recomputing two hashes it already has.
///
/// Reads through the same `HASH_BUF_SIZE` buffer, honours the same
/// cancellation flag and reports the same `progress`, so it stops as promptly
/// mid-file as the full pass does and looks no different to whoever is waiting.
pub fn blake3_file_cancellable(
    path: &Path,
    cancelled: &AtomicBool,
    progress: &AtomicU64,
) -> anyhow::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = crate::network::ember::crypto::Blake3FileHasher::new();
    let mut buf = vec![0u8; HASH_BUF_SIZE];
    loop {
        if cancelled.load(Ordering::Relaxed) {
            anyhow::bail!("cancelled");
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        progress.fetch_add(n as u64, Ordering::Relaxed);
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// In-memory equivalent of [`ed2k_hash_file`], for data already held whole
/// (feed lists, tests).
pub fn ed2k_hash_bytes(data: &[u8]) -> String {
    let file_size = data.len() as u64;

    if file_size == 0 {
        return hex::encode(Md4::digest([]));
    }

    if file_size > 0 && file_size < PARTSIZE {
        return hex::encode(Md4::digest(data));
    }

    let num_chunks = file_size.div_ceil(PARTSIZE);
    let mut chunk_hashes = Vec::with_capacity((num_chunks as usize + 1) * 16);
    for chunk in data.chunks(PARTSIZE as usize) {
        chunk_hashes.extend_from_slice(&Md4::digest(chunk));
    }

    if file_size.is_multiple_of(PARTSIZE) {
        let empty_hash = Md4::digest([]);
        chunk_hashes.extend_from_slice(&empty_hash);
    }

    hex::encode(Md4::digest(&chunk_hashes))
}

/// MD4 digest of empty input — the ed2k file hash for a **zero-byte** file (`file_size == 0`).
#[inline]
pub fn empty_ed2k_file_md4() -> [u8; 16] {
    Md4::digest([]).into()
}

/// Percent-encode a filename for use in an ed2k link.
/// Encodes characters that are not unreserved per RFC 3986,
/// plus `|` which is the ed2k link field delimiter.
fn percent_encode_ed2k(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for &b in name.as_bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'('
            | b')'
            | b'['
            | b']'
            | b'!'
            | b'\''
            | b','
            | b';'
            | b'@' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(char::from(b"0123456789ABCDEF"[(b >> 4) as usize]));
                out.push(char::from(b"0123456789ABCDEF"[(b & 0x0F) as usize]));
            }
        }
    }
    out
}

/// Format an ed2k link with optional AICH root hash, Ember BLAKE3 digest, and
/// source endpoints, matching eMule's link variants plus an Ember extension:
///   ed2k://|file|name|size|hash|h=<base32 AICH>|eh=<hex BLAKE3>|/|sources,ip:port,...|/
///
/// `aich_hex` is the 40-char hex AICH root (as stored on `FileInfo`); it is
/// re-encoded to base32 for the `h=` segment the way eMule expects. `ember_hex`
/// is the 64-char hex BLAKE3 content digest; unknown segments are ignored by
/// eMule, so `eh=` is safe to emit on a mixed network. `sources` are appended
/// only when non-empty.
pub fn format_ed2k_link_ext(
    name: &str,
    size: u64,
    hash: &str,
    aich_hex: Option<&str>,
    ember_hex: Option<&str>,
    sources: &[(String, u16)],
) -> String {
    format_ed2k_link_with_mirrors(name, size, hash, aich_hex, ember_hex, &[], sources)
}

/// [`format_ed2k_link_ext`] with `mirrors` as `s=` web sources, before the
/// closing `/` where eMule reads them (`ED2KLink.cpp`). A `|` in a URL would
/// end the field, so it goes out as `%7C`, which names the same resource.
pub fn format_ed2k_link_with_mirrors(
    name: &str,
    size: u64,
    hash: &str,
    aich_hex: Option<&str>,
    ember_hex: Option<&str>,
    mirrors: &[String],
    sources: &[(String, u16)],
) -> String {
    let mut link = format!(
        "ed2k://|file|{}|{}|{}|",
        percent_encode_ed2k(name),
        size,
        hash.to_uppercase()
    );
    if let Some(hex_str) = aich_hex {
        if let Some(b32) = aich_hex_to_base32(hex_str) {
            link.push_str("h=");
            link.push_str(&b32);
            link.push('|');
        }
    }
    if let Some(digest) =
        ember_hex.filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
    {
        link.push_str("eh=");
        link.push_str(&digest.to_lowercase());
        link.push('|');
    }
    for mirror in mirrors {
        link.push_str("s=");
        link.push_str(&mirror.replace('|', "%7C"));
        link.push('|');
    }
    link.push('/');
    // eMule writes sources as a segment after the link's closing `/`
    // (`AbstractFile.cpp:434-438`) and reads them only from there
    // (`ED2KLink.cpp`); before the `/` they are an unknown parameter it drops.
    if !sources.is_empty() {
        link.push_str("|sources");
        for (ip, port) in sources {
            link.push(',');
            link.push_str(ip);
            link.push(':');
            link.push_str(&port.to_string());
        }
        link.push_str("|/");
    }
    link
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 encode (uppercase, no padding) — the form eMule uses for
/// the `h=` AICH segment of ed2k links.
fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Decode RFC 4648 base32 (case-insensitive, padding tolerated). Returns the
/// raw bytes, or `None` if a non-alphabet character is encountered.
fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for c in s.chars() {
        if c == '=' {
            break;
        }
        let val = match c.to_ascii_uppercase() {
            ch @ 'A'..='Z' => ch as u32 - 'A' as u32,
            ch @ '2'..='7' => ch as u32 - '2' as u32 + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Convert a 40-char hex AICH root into its base32 representation. Returns
/// `None` when the input is not exactly 20 bytes of valid hex.
fn aich_hex_to_base32(aich_hex: &str) -> Option<String> {
    let trimmed = aich_hex.trim();
    if trimmed.len() != 40 {
        return None;
    }
    let bytes = hex::decode(trimmed).ok()?;
    if bytes.len() != 20 {
        return None;
    }
    Some(base32_encode(&bytes))
}

/// Convert a base32 AICH segment back into 40-char hex. Returns `None` unless
/// it decodes to exactly 20 bytes.
fn aich_base32_to_hex(b32: &str) -> Option<String> {
    let normalized = b32.trim();
    // A 20-byte AICH root has exactly 32 unpadded RFC 4648 characters.
    // Reject padding/trailing junk rather than allowing the decoder's
    // stop-at-'=' behavior to hide a malformed deep-link segment.
    if normalized.len() != 32
        || !normalized
            .bytes()
            .all(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'2'..=b'7'))
    {
        return None;
    }
    let bytes = base32_decode(normalized)?;
    if bytes.len() != 20 {
        return None;
    }
    Some(hex::encode(bytes))
}

pub fn percent_decode_str(s: &str) -> String {
    String::from_utf8(percent_decode_bytes(s)).unwrap_or_else(|_| s.to_string())
}

/// A link's file name, decoded: escapes that do not make UTF-8 are read as
/// Windows-1252, as eMule reads an old link's name in the ANSI code page
/// (`OptUtf8ToStr`), rather than leaving the whole name encoded.
fn percent_decode_name(s: &str) -> String {
    crate::network::ed2k::server::decode_wire_text(&percent_decode_bytes(s))
}

fn percent_decode_bytes(s: &str) -> Vec<u8> {
    let mut result = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                result.push(byte);
                i += 3;
                continue;
            }
        }
        result.push(bytes[i]);
        i += 1;
    }
    result
}

fn strip_ed2k_wrapper(raw: &str) -> &str {
    raw.trim()
        .trim_start_matches('\u{feff}')
        .trim_matches('"')
        .trim_matches(['<', '>'])
}

fn strip_ed2k_scheme(s: &str) -> Option<&str> {
    strip_prefix_ignore_ascii_case(s, "ed2k:")
}

/// Skip the `//` (or `%2F%2F`) authority slashes browsers insert or encode
/// after `ed2k:`. Walks only ASCII so `i` stays on a UTF-8 boundary.
fn skip_ed2k_authority_slashes(rest: &str) -> &str {
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            i += 1;
            continue;
        }
        if i + 2 < bytes.len()
            && bytes[i] == b'%'
            && bytes[i + 1] == b'2'
            && matches!(bytes[i + 2], b'F' | b'f')
        {
            i += 3;
            continue;
        }
        break;
    }
    &rest[i..]
}

/// Whether this URI's pipes were rewritten by a browser on the way here.
///
/// The tell is the opcode delimiter. Every `ed2k:` URI opens with one — `|file|`,
/// `|server|` — and a browser that encoded the separators encoded that one too,
/// because it treats the whole run as an authority and rewrites all of it. So an
/// arriving `|` means the pipes were left alone, and any `%7C` further along is
/// a *name* that contains a pipe rather than a separator.
///
/// This has to be decided for the URI as a whole rather than per escape, because
/// after the fact the two are the same three characters. Deciding it from the
/// one field that is always structural is what keeps
/// `ed2k://|file|Track%7C01.mp3|123|<hash>|/` — a legitimate link to a file
/// named `Track|01.mp3` — from splitting into fields at the name, which
/// rejected the link when the fragment after it did not parse as a size, and
/// silently read a different hash when it did.
fn pipes_were_percent_encoded(rest: &str) -> bool {
    !rest.starts_with('|')
}

/// Browsers percent-encode `|` (a forbidden WHATWG host code point) as `%7C`
/// before handing an `ed2k:` URI to the OS handler. Restore field separators
/// without decoding other escapes — those belong to the name field.
fn decode_encoded_pipes(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len()
            && bytes[i] == b'%'
            && bytes[i + 1] == b'7'
            && matches!(bytes[i + 2], b'C' | b'c')
        {
            out.push(b'|');
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

fn lowercase_ed2k_opcode(rest: &str) -> String {
    let Some(s) = rest.strip_prefix('|') else {
        return rest.to_string();
    };
    let Some((opcode, tail)) = s.split_once('|') else {
        return rest.to_string();
    };
    if opcode.eq_ignore_ascii_case("file")
        || opcode.eq_ignore_ascii_case("server")
        || opcode.eq_ignore_ascii_case("serverlist")
    {
        format!("|{}|{tail}", opcode.to_ascii_lowercase())
    } else {
        rest.to_string()
    }
}

/// True when `arg` is an `ed2k:` URI, including browser-encoded forms such as
/// `ed2k://%7Cfile%7C…` that no longer contain a literal `ed2k://|` prefix.
pub fn looks_like_ed2k_uri(arg: &str) -> bool {
    strip_ed2k_scheme(strip_ed2k_wrapper(arg)).is_some()
}

/// Undo browser/OS rewriting of `ed2k:` URIs so a clicked link parses the
/// same way as a clipboard paste of the original href.
///
/// Firefox 122+ uses the WHATWG URL parser, which treats `|` as a forbidden
/// host code point. A click on `ed2k://|file|name|size|hash|/` therefore
/// typically arrives as `ed2k://%7Cfile%7Cname%7Csize%7Chash%7C/` or
/// `ed2k:///%7Cfile%7C…`. An unencoded `#` in the filename is a URL fragment;
/// if the launcher still includes it in argv it is part of the ed2k name and
/// must not be stripped — which is also why the encoding can arrive mixed, the
/// pipes before the `#` rewritten and the ones after it left alone.
///
/// Restoring separators is therefore gated on
/// [`pipes_were_percent_encoded`]: a paste carries its pipes literally, so a
/// `%7C` in one is the name's own and decoding it would split the link at the
/// filename.
pub fn normalize_ed2k_uri(raw: &str) -> String {
    let s = strip_ed2k_wrapper(raw);
    let Some(rest) = strip_ed2k_scheme(s) else {
        return s.to_string();
    };
    let rest = skip_ed2k_authority_slashes(rest);
    let rest = if pipes_were_percent_encoded(rest) {
        decode_encoded_pipes(rest)
    } else {
        rest.to_string()
    };
    let rest = lowercase_ed2k_opcode(&rest);
    format!("ed2k://{rest}")
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    // `bool::then_some` takes its value by argument, so the slice used to be
    // evaluated whatever the length test said: anything shorter than the
    // prefix panicked instead of returning `None`, and `ed2k://` on its own is
    // shorter. Indexing has to happen after the check, and on bytes — a string
    // slice at `prefix.len()` also panics when a multi-byte character straddles
    // that offset.
    let head = s.as_bytes().get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix.as_bytes()) {
        return None;
    }
    // Every prefix byte matched an ASCII one, so this offset is a char boundary.
    Some(&s[prefix.len()..])
}

pub type ParsedEd2kLink = (String, u64, String, Option<String>, Option<String>);

/// Strictly parse an ed2k link, distinguishing an absent AICH segment from a
/// malformed or conflicting one.
///
/// Trailing optional segments (`h=<base32 AICH>`, `eh=<hex BLAKE3>`,
/// `sources,...`, `s=<url>`, etc.) are tolerated; AICH and the Ember digest
/// are surfaced so imported links can carry recovery / integrity data.
pub fn parse_ed2k_link_strict(link: &str) -> Result<ParsedEd2kLink, &'static str> {
    let normalized = normalize_ed2k_uri(link);
    let inner = strip_prefix_ignore_ascii_case(&normalized, "ed2k://|file|")
        .ok_or("Not an ed2k file link")?;
    let mut parts = inner.split('|');
    let raw_name = parts.next().ok_or("Missing ed2k file name")?;
    if raw_name.len() > 4096 {
        return Err("ed2k file name is too long");
    }
    // Sanitize after decoding: `%E2%80%AE` only becomes an RLO here.
    let name = crate::security::sanitize_remote_text(&percent_decode_name(raw_name), 4096);
    let size = parts
        .next()
        .ok_or("Missing ed2k file size")?
        .parse::<u64>()
        .map_err(|_| "Invalid ed2k file size")?;
    let hash = parts.next().ok_or("Missing ed2k file hash")?.to_lowercase();
    if hash.len() != 32 || hex::decode(&hash).is_err() {
        return Err("Invalid ed2k file hash");
    }
    let mut aich: Option<String> = None;
    let mut ember: Option<String> = None;
    for seg in parts {
        if let Some(b32) = seg.strip_prefix("h=") {
            let decoded = aich_base32_to_hex(b32).ok_or("Invalid AICH h= segment in ed2k link")?;
            match &aich {
                None => aich = Some(decoded),
                Some(existing) if *existing != decoded => {
                    return Err("Conflicting AICH h= segments in ed2k link");
                }
                Some(_) => {}
            }
        } else if let Some(digest) = seg.strip_prefix("eh=") {
            let decoded = digest.trim().to_lowercase();
            if decoded.len() != 64 || hex::decode(&decoded).is_err() {
                return Err("Invalid Ember eh= segment in ed2k link");
            }
            match &ember {
                None => ember = Some(decoded),
                Some(existing) if *existing != decoded => {
                    return Err("Conflicting Ember eh= segments in ed2k link");
                }
                Some(_) => {}
            }
        }
    }
    Ok((name, size, hash, aich, ember))
}

/// The `s=<url>` web sources of an ed2k file link — eMule's HTTP sources —
/// in the order they appear, as written. Empty for anything that is not an
/// ed2k file link. Whether a URL is usable is
/// [`super::web_sources::normalize_web_source_url`]'s call.
pub fn ed2k_link_web_sources(link: &str) -> Vec<String> {
    let normalized = normalize_ed2k_uri(link);
    let Some(inner) = strip_prefix_ignore_ascii_case(&normalized, "ed2k://|file|") else {
        return Vec::new();
    };
    // Name, size and hash come first; a web source can only be a later field.
    // The link ends at its `|/`, or at a line break when it has none: text
    // holding several links must not lend this one the mirrors of the next.
    let inner = inner.split(['\n', '\r']).next().unwrap_or_default();
    inner
        .split('|')
        .skip(3)
        .take_while(|seg| !seg.starts_with('/'))
        .filter_map(|seg| seg.strip_prefix("s="))
        .filter(|url| !url.trim().is_empty())
        .map(|url| decode_encoded_web_source(url.trim()))
        .collect()
}

/// Sources read from one link; what a download will take of them.
const MAX_LINK_SOURCES: usize = 64;

/// The people an ed2k file link names as having the file, as `ip:port`: the
/// `|sources,…|/` segment after the link's closing `/`, where eMule and
/// [`format_ed2k_link_with_mirrors`] write it. Only plain public IPv4
/// addresses. Host names, which eMule looks up, are left out: a link must not
/// make this machine ask a name server about a host it chose.
pub fn ed2k_link_sources(link: &str) -> Vec<String> {
    let normalized = normalize_ed2k_uri(link);
    let Some(inner) = strip_prefix_ignore_ascii_case(&normalized, "ed2k://|file|") else {
        return Vec::new();
    };
    let inner = inner.split(['\n', '\r']).next().unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    for segment in inner.split('|').skip(3).skip_while(|seg| !seg.starts_with('/')).skip(1) {
        let Some(list) = strip_prefix_ignore_ascii_case(segment, "sources") else {
            continue;
        };
        // eMule's expiry date, `sources@YYMMDD`: past it the addresses are
        // likely someone else's.
        let expiry = list.split(',').next().and_then(|head| head.strip_prefix('@'));
        if expiry.is_some_and(|day| {
            chrono::NaiveDate::parse_from_str(&format!("20{day}"), "%Y%m%d")
                .is_ok_and(|day| day < chrono::Utc::now().date_naive())
        }) {
            continue;
        }
        for source in list.split(',').skip(1) {
            let Ok(std::net::SocketAddr::V4(addr)) = source.trim().parse::<std::net::SocketAddr>() else {
                continue;
            };
            let usable = addr.port() != 0 && !crate::network::kad::ip_filter::is_private_or_reserved(*addr.ip());
            let source = addr.to_string();
            if usable && out.len() < MAX_LINK_SOURCES && !out.contains(&source) {
                out.push(source);
            }
        }
    }
    out
}

/// A web source percent-encoded whole (`s=https%3A%2F%2F…`), as a web page has
/// to write it: left as it is, a browser reads the `https:` in a clicked link
/// as an empty port and drops the colon. eMule decodes the whole link, so the
/// same link works there. One that opens with its scheme is left alone, since
/// its escapes belong to the URL.
fn decode_encoded_web_source(url: &str) -> String {
    let scheme = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    if scheme.starts_with("http%3a") || scheme.starts_with("https%3a") {
        percent_decode_str(url)
    } else {
        url.to_string()
    }
}

/// Compatibility parser for collection imports. Invalid links (including
/// malformed AICH-bearing links) are skipped rather than partially accepted.
pub fn parse_ed2k_link(link: &str) -> Option<ParsedEd2kLink> {
    parse_ed2k_link_strict(link).ok()
}

#[cfg(test)]
mod link_tests {
    use super::*;

    const HASH: &str = "0123456789abcdef0123456789abcdef";
    // 20-byte AICH root (hex) -> known base32.
    const AICH_HEX: &str = "0000000000000000000000000000000000000000";

    /// An old link's name escaped in Latin-1 reads as eMule reads it, and a
    /// stray byte in a UTF-8 name costs only itself.
    #[test]
    fn a_latin1_escaped_name_decodes() {
        let name = |raw: &str| parse_ed2k_link_strict(&format!("ed2k://|file|{raw}|1|{HASH}|/")).unwrap().0;
        assert_eq!(name("Am%E9lie%20Poulain.avi"), "Amélie Poulain.avi");
        assert_eq!(name("Caf%C3%A9%20%E9t%E9.avi"), "Café été.avi");
        assert_eq!(name("Plain%20Name.avi"), "Plain Name.avi");
    }

    #[test]
    fn base32_round_trips_aich() {
        let aich = "1f2e3d4c5b6a798877665544332211000aabbccd";
        let b32 = aich_hex_to_base32(aich).expect("encode");
        assert_eq!(b32.len(), 32, "20 bytes -> 32 base32 chars");
        let back = aich_base32_to_hex(&b32).expect("decode");
        assert_eq!(back, aich);
    }

    #[test]
    fn base32_all_zero_aich() {
        let b32 = aich_hex_to_base32(AICH_HEX).expect("encode");
        assert_eq!(b32, "A".repeat(32));
    }

    /// Written into every "with source" link, and until now read by eMule only.
    #[test]
    fn a_links_sources_are_read_back() {
        let written = vec![("8.8.8.8".to_string(), 4662), ("9.9.9.9".to_string(), 5000)];
        let link = format_ed2k_link_ext("a.bin", 5, HASH, Some(AICH_HEX), None, &written);
        assert_eq!(ed2k_link_sources(&link), ["8.8.8.8:4662", "9.9.9.9:5000"]);
        // As a browser hands it over.
        assert_eq!(ed2k_link_sources(&link.replace('|', "%7C")), ["8.8.8.8:4662", "9.9.9.9:5000"]);

        let with = |sources: &str| ed2k_link_sources(&format!("ed2k://|file|a.bin|5|{HASH}|/|{sources}|/"));
        assert_eq!(with("sources@990101,8.8.8.8:4662"), ["8.8.8.8:4662"], "eMule's expiry date");
        assert!(with("sources@200101,8.8.8.8:4662").is_empty(), "long past it");
        assert!(with("sources,192.168.1.2:4662,127.0.0.1:80,example.org:4662,8.8.8.8:0,8.8.8.8").is_empty());
        assert_eq!(with("sources,8.8.8.8:4662,8.8.8.8:4662").len(), 1);
        let many = (1..200).map(|n| format!(",8.8.8.{n}:4662")).collect::<String>();
        assert_eq!(with(&format!("sources{many}")).len(), MAX_LINK_SOURCES);
        // Before the closing `/` it is not a source list, nor in another link.
        assert!(ed2k_link_sources(&format!("ed2k://|file|a.bin|5|{HASH}|sources,8.8.8.8:4662|/")).is_empty());
        assert!(ed2k_link_sources(&format!("ed2k://|file|a.bin|5|{HASH}|/\n|sources,8.8.8.8:4662|/")).is_empty());
    }

    #[test]
    fn plain_link_unchanged() {
        let link = format_ed2k_link_ext("movie.avi", 1234, HASH, None, None, &[]);
        assert_eq!(
            link,
            "ed2k://|file|movie.avi|1234|0123456789ABCDEF0123456789ABCDEF|/"
        );
    }

    #[test]
    fn link_with_aich_has_h_segment() {
        let aich = "1f2e3d4c5b6a798877665544332211000aabbccd";
        let link = format_ed2k_link_ext("movie.avi", 1234, HASH, Some(aich), None, &[]);
        assert!(link.contains("|h="), "expected h= segment: {link}");
        assert!(link.ends_with("|/"));
        // Round-trip the embedded AICH back out.
        let (_, _, _, parsed, ember) = parse_ed2k_link(&link).expect("parse");
        assert_eq!(parsed.as_deref(), Some(aich));
        assert!(ember.is_none());
    }

    #[test]
    fn link_with_ember_hash_has_eh_segment() {
        let digest = "ab".repeat(32);
        let link = format_ed2k_link_ext("movie.avi", 1234, HASH, None, Some(&digest), &[]);
        assert!(link.contains(&format!("|eh={digest}|")), "{link}");
        let (_, _, _, aich, parsed) = parse_ed2k_link(&link).expect("parse");
        assert!(aich.is_none());
        assert_eq!(parsed.as_deref(), Some(digest.as_str()));
    }

    /// eMule's layout: the sources follow the link's closing `/`.
    #[test]
    fn link_with_sources_appends_endpoint() {
        let sources = vec![("203.0.113.5".to_string(), 4662u16)];
        let link = format_ed2k_link_ext("movie.avi", 1234, HASH, None, None, &sources);
        assert_eq!(
            link,
            format!("ed2k://|file|movie.avi|1234|{}|/|sources,203.0.113.5:4662|/", HASH.to_uppercase())
        );
        assert_eq!(parse_ed2k_link(&link).expect("parse").2, HASH);
    }

    #[test]
    fn link_with_aich_and_sources_keeps_order() {
        let aich = "1f2e3d4c5b6a798877665544332211000aabbccd";
        let sources = vec![("203.0.113.5".to_string(), 4662u16)];
        let link = format_ed2k_link_ext("a.bin", 9, HASH, Some(aich), None, &sources);
        let h_pos = link.find("h=").unwrap();
        let s_pos = link.find("sources,").unwrap();
        assert!(h_pos < s_pos, "h= must precede sources: {link}");
    }

    #[test]
    fn parse_ignores_unknown_trailing_segments() {
        let link = format!("ed2k://|file|a.bin|9|{HASH}|sources,1.2.3.4:1|s=http://x/y|/");
        let (name, size, hash, aich, ember) = parse_ed2k_link(&link).expect("parse");
        assert_eq!(name, "a.bin");
        assert_eq!(size, 9);
        assert_eq!(hash, HASH);
        assert!(aich.is_none());
        assert!(ember.is_none());
    }

    #[test]
    fn web_sources_are_read_from_s_segments_only() {
        let link = format!(
            "ed2k://|file|a.bin|9|{HASH}|s=https://mirror.example/a.bin|sources,1.2.3.4:1|s=http://other.example/a.bin|/"
        );
        assert_eq!(
            ed2k_link_web_sources(&link),
            vec!["https://mirror.example/a.bin", "http://other.example/a.bin"]
        );
        // A file named like a source is still the name.
        let named = format!("ed2k://|file|s=trick|9|{HASH}|/");
        assert!(ed2k_link_web_sources(&named).is_empty());
        assert!(ed2k_link_web_sources("ed2k://|server|1.2.3.4|4661|/").is_empty());
    }

    /// Kept mirrors go out where eMule and this parser read them, a `|` in
    /// one cannot cut the link short, and sources still follow the `/`.
    #[test]
    fn mirrors_written_into_a_link_read_back_as_its_web_sources() {
        let mirrors = vec![
            "https://mirror.example/a.bin".to_string(),
            "https://odd.example/a|b.bin".to_string(),
        ];
        let sources = vec![("1.2.3.4".to_string(), 4662)];
        let link = format_ed2k_link_with_mirrors("a.bin", 9, HASH, None, None, &mirrors, &sources);
        assert_eq!(
            link,
            format!(
                "ed2k://|file|a.bin|9|{}|s=https://mirror.example/a.bin|s=https://odd.example/a%7Cb.bin|/|sources,1.2.3.4:4662|/",
                HASH.to_uppercase()
            )
        );
        assert_eq!(
            ed2k_link_web_sources(&link),
            vec!["https://mirror.example/a.bin", "https://odd.example/a%7Cb.bin"]
        );
        let (name, size, hash, _, _) = parse_ed2k_link_strict(&link).expect("parse");
        assert_eq!((name.as_str(), size, hash.as_str()), ("a.bin", 9, HASH));
        assert_eq!(
            format_ed2k_link_with_mirrors("a.bin", 9, HASH, None, None, &[], &[]),
            format_ed2k_link_ext("a.bin", 9, HASH, None, None, &[])
        );
    }

    #[test]
    fn a_web_source_encoded_for_a_browser_reads_as_its_url() {
        // What the website's download table links to, as a browser hands it on.
        let clicked = format!(
            "ed2k://%7Cfile%7Ca.bin%7C9%7C{HASH}%7Ch=AERUKZ4JVPG66AJDIVTYTK6N54ASGRLH%7Cs=https%3A%2F%2Fgithub.com%2Fx%2Fa%2520b.bin%7C/"
        );
        assert_eq!(
            ed2k_link_web_sources(&clicked),
            vec!["https://github.com/x/a%20b.bin"]
        );
        let (name, size, hash, aich, _) = parse_ed2k_link_strict(&clicked).expect("clicked");
        assert_eq!((name.as_str(), size), ("a.bin", 9));
        assert_eq!(hash, HASH);
        assert!(aich.is_some());
        // Escapes inside a URL written out as usual are the URL's own.
        let written = format!("ed2k://|file|a.bin|9|{HASH}|s=https://mirror.example/a%2Fb.bin|/");
        assert_eq!(
            ed2k_link_web_sources(&written),
            vec!["https://mirror.example/a%2Fb.bin"]
        );
    }

    #[test]
    fn web_sources_stop_at_the_end_of_their_link() {
        let two = format!(
            "ed2k://|file|a.bin|9|{HASH}|s=https://a.example/a.bin|/\n\
             ed2k://|file|b.bin|9|{HASH}|s=https://b.example/b.bin|/"
        );
        assert_eq!(ed2k_link_web_sources(&two), vec!["https://a.example/a.bin"]);
        let unterminated = format!(
            "ed2k://|file|a.bin|9|{HASH}|s=https://a.example/a.bin\nmore|s=https://b.example/b.bin|/"
        );
        assert_eq!(ed2k_link_web_sources(&unterminated), vec!["https://a.example/a.bin"]);
    }

    #[test]
    fn parse_rejects_bad_base32_aich() {
        let link = format!("ed2k://|file|a.bin|9|{HASH}|h=10101010101010101010101010101010|/");
        assert!(parse_ed2k_link_strict(&link).is_err());
        assert!(parse_ed2k_link(&link).is_none());
    }

    #[test]
    fn parse_rejects_empty_and_conflicting_aich_segments() {
        let empty = format!("ed2k://|file|a.bin|9|{HASH}|h=|/");
        assert!(parse_ed2k_link_strict(&empty).is_err());

        let first = base32_encode(&[0x11; 20]);
        let second = base32_encode(&[0x22; 20]);
        let conflicting = format!("ed2k://|file|a.bin|9|{HASH}|h={first}|h={second}|/");
        assert!(parse_ed2k_link_strict(&conflicting).is_err());

        let repeated = format!("ed2k://|file|a.bin|9|{HASH}|h={first}|h={first}|/");
        assert_eq!(
            parse_ed2k_link_strict(&repeated).unwrap().3,
            Some(hex::encode([0x11; 20]))
        );
    }

    #[test]
    fn parse_rejects_bad_and_conflicting_ember_segments() {
        let short = format!("ed2k://|file|a.bin|9|{HASH}|eh=abcd|/");
        assert!(parse_ed2k_link_strict(&short).is_err());

        let first = "ab".repeat(32);
        let second = "cd".repeat(32);
        let conflicting = format!("ed2k://|file|a.bin|9|{HASH}|eh={first}|eh={second}|/");
        assert!(parse_ed2k_link_strict(&conflicting).is_err());

        let repeated = format!("ed2k://|file|a.bin|9|{HASH}|eh={first}|eh={first}|/");
        assert_eq!(parse_ed2k_link_strict(&repeated).unwrap().4, Some(first));
    }

    #[test]
    fn browser_encoded_pipes_parse_like_the_raw_href() {
        let classic = format!("ed2k://|file|movie.avi|1234|{HASH}|/");
        let encoded = format!("ed2k://%7Cfile%7Cmovie.avi%7C1234%7C{HASH}%7C/");
        let extra_slash = format!("ed2k:///%7Cfile%7Cmovie.avi%7C1234%7C{HASH}%7C/");
        let no_slashes = format!("ed2k:%7Cfile%7Cmovie.avi%7C1234%7C{HASH}%7C/");
        let expected = parse_ed2k_link_strict(&classic).expect("classic");
        for variant in [encoded, extra_slash, no_slashes] {
            assert_eq!(parse_ed2k_link_strict(&variant).expect(&variant), expected);
            assert_eq!(normalize_ed2k_uri(&variant), classic);
        }
        assert_eq!(normalize_ed2k_uri(&classic), classic);
    }

    #[test]
    fn hash_in_filename_survives_browser_mangling() {
        // Websites often leave `#` (issue numbers, etc.) unencoded in the href.
        // Paste sees the raw string; a click arrives with `%7C` separators and
        // the `#` still in the payload if the OS forwarded the fragment.
        let aich = "A".repeat(32);
        let classic = format!("ed2k://|file|Comic%20#43%20Issue.cbr|26434789|{HASH}|h={aich}|/");
        let firefox =
            format!("ed2k://%7Cfile%7CComic%20#43%20Issue.cbr%7C26434789%7C{HASH}%7Ch={aich}%7C/");
        let mixed_fragment_pipes =
            format!("ed2k://%7Cfile%7CComic%20#43%20Issue.cbr|26434789|{HASH}|h={aich}|/");
        let wrapped = format!("<{firefox}>");
        for variant in [&classic, &firefox, &mixed_fragment_pipes, &wrapped] {
            let (name, size, hash, aich_hex, _) = parse_ed2k_link_strict(variant).expect(variant);
            assert_eq!(name, "Comic #43 Issue.cbr");
            assert_eq!(size, 26434789);
            assert_eq!(hash, HASH);
            assert_eq!(
                aich_hex.as_deref(),
                Some("0000000000000000000000000000000000000000")
            );
        }
    }

    /// A pasted link keeps its pipes, so `%7C` inside one is a pipe in the
    /// *file name* — the only way to write one, since the character is the
    /// field separator. Decoding it unconditionally split the link at the name:
    /// here the tail parses as a size and a hash, so the link stopped being
    /// rejected and quietly resolved to a different file than it names.
    #[test]
    fn an_encoded_pipe_in_a_pasted_name_is_not_a_separator() {
        let other = "b".repeat(32);
        let pasted = format!("ed2k://|file|Safe.mp4%7C734003200%7C{other}|734003200|{HASH}|/");
        let (name, size, hash, _, _) = parse_ed2k_link_strict(&pasted).expect("pasted");
        assert_eq!(
            name,
            format!("Safe.mp4|734003200|{other}"),
            "the name field ends at the first literal pipe"
        );
        assert_eq!(size, 734003200);
        assert_eq!(hash, HASH, "the hash is the link's own third field");

        // The ordinary shape of this: a file whose name contains a pipe.
        let named = format!("ed2k://|file|Track%7C01.mp3|4096|{HASH}|/");
        let (name, size, hash, _, _) = parse_ed2k_link_strict(&named).expect("named");
        assert_eq!(name, "Track|01.mp3");
        assert_eq!(size, 4096);
        assert_eq!(hash, HASH);
    }

    #[test]
    fn link_name_strips_percent_encoded_and_raw_bidi_controls() {
        for link in [
            format!("ed2k://|file|Holiday%E2%80%AEgpj.exe|9|{HASH}|/"),
            format!("ed2k://|file|Holiday\u{202E}gpj.exe|9|{HASH}|/"),
            format!("ed2k://%7Cfile%7CHoliday%E2%80%8Bgpj%0A.exe%7C9%7C{HASH}%7C/"),
        ] {
            let (name, size, hash, _, _) = parse_ed2k_link_strict(&link).expect(&link);
            assert_eq!(name, "Holidaygpj.exe", "{link}");
            assert_eq!(size, 9);
            assert_eq!(hash, HASH);
        }
    }

    #[test]
    fn looks_like_ed2k_uri_accepts_encoded_and_quoted_forms() {
        assert!(looks_like_ed2k_uri("ed2k://|file|a|1|aaaa|"));
        assert!(looks_like_ed2k_uri("ED2K://%7Cfile%7Ca"));
        assert!(looks_like_ed2k_uri(
            "\"ed2k:%7Cserver%7C1.2.3.4%7C4661%7C/\""
        ));
        assert!(!looks_like_ed2k_uri("https://example.test/ed2k://|file|"));
        assert!(!looks_like_ed2k_uri(
            r"C:\Users\Ember\shared.emulecollection"
        ));
    }

    /// Input shorter than the prefix being tested, and input whose byte at the
    /// prefix length sits inside a multi-byte character, both used to panic:
    /// the length test and the slice were arguments to the same
    /// `bool::then_some`, so the slice ran either way. Every one of these
    /// reaches the parser from argv or the clipboard, so the panic was a crash
    /// on a malformed link rather than a rejection.
    #[test]
    fn a_truncated_or_non_ascii_link_is_rejected_rather_than_panicking() {
        for raw in [
            "", "e", "ed2", "ed2k", "ed2k:", "ed2k:/", "ed2k://", "ed2k://|", "ed2k://|f",
            // Byte 5 and byte 13 land mid-character.
            "ed2ké", "ed2k://|fileé", "ed2k://|file|é", "é",
        ] {
            assert!(
                parse_ed2k_link_strict(raw).is_err(),
                "{raw:?} is not a complete file link"
            );
            // Neither of these may panic; the verdict itself is only
            // interesting for the ones that carry the scheme.
            let _ = looks_like_ed2k_uri(raw);
            let _ = normalize_ed2k_uri(raw);
        }
        assert!(looks_like_ed2k_uri("ed2k:"));
        assert!(!looks_like_ed2k_uri("ed2k"));
    }
}

#[cfg(test)]
mod combined_hash_tests {
    use super::*;

    /// Asking for fewer digests must not change the ones you do get, and must
    /// not change the ed2k hash at all. The pass slices its read buffer at
    /// whichever digest boundary comes first, so dropping AICH removes a set of
    /// boundaries from that calculation — the loop takes different-sized bites
    /// of the same bytes. If that ever perturbed the ed2k or BLAKE3 result, a
    /// verified download would disagree with the library's own index of the
    /// very same file.
    ///
    /// Sized to straddle two ed2k parts and an odd AICH block, so every
    /// boundary interaction is actually exercised.
    #[test]
    fn asking_for_fewer_digests_does_not_change_the_rest() {
        let aich_block_size = super::super::aich::AICH_BLOCK_SIZE as u64;
        let file_size = PARTSIZE + aich_block_size / 2 + 12_345;
        let path = std::env::temp_dir().join(format!(
            "ember-selective-hash-{}-{file_size}.bin",
            std::process::id()
        ));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&path).expect("create temp file");
            let block: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
            let mut written = 0u64;
            while written < file_size {
                let take = ((file_size - written) as usize).min(block.len());
                f.write_all(&block[..take]).expect("write");
                written += take as u64;
            }
        }

        static NEVER: AtomicBool = AtomicBool::new(false);
        let mut file = std::fs::File::open(&path).expect("open");
        let all = hash_open_file_digests_cancellable(&mut file, WantedDigests::ALL, &NEVER)
            .expect("all digests");

        for want in [
            WantedDigests {
                aich: false,
                ember: false,
            },
            WantedDigests {
                aich: true,
                ember: false,
            },
            WantedDigests {
                aich: false,
                ember: true,
            },
        ] {
            let got = hash_open_file_digests_cancellable(&mut file, want, &NEVER)
                .unwrap_or_else(|e| panic!("{want:?}: {e}"));
            assert_eq!(got.ed2k, all.ed2k, "{want:?} changed the ed2k hash");
            assert_eq!(
                got.part_hashes, all.part_hashes,
                "{want:?} changed the part hashes"
            );
            assert_eq!(got.aich.is_some(), want.aich);
            assert_eq!(got.ember.is_some(), want.ember);
            if want.aich {
                assert_eq!(got.aich, all.aich, "{want:?} changed the AICH root");
            }
            if want.ember {
                assert_eq!(got.ember, all.ember, "{want:?} changed the BLAKE3 digest");
            }
        }

        // The pass seeks for itself, so a caller handing over a used handle
        // gets the same answer — which is what the download verifier does.
        use std::io::{Read, Seek, SeekFrom};
        file.seek(SeekFrom::Start(37)).expect("seek");
        let mut scratch = [0u8; 8];
        let _ = file.read(&mut scratch);
        let after_seek = hash_open_file_digests_cancellable(&mut file, WantedDigests::ALL, &NEVER)
            .expect("digests from a moved handle");
        assert_eq!(after_seek.ed2k, all.ed2k);
        assert_eq!(after_seek.ember, all.ember);

        let _ = std::fs::remove_file(&path);
    }

    /// The two part-count shapes the multi-part test above cannot reach, now
    /// that download completion records these part hashes in `known.met`
    /// instead of re-reading the file to recompute them. They are served to
    /// peers as the file's hashset, so a disagreement with the standalone
    /// reader would be a wrong hashset handed out, not merely a slow path.
    ///
    /// An exact multiple of `PARTSIZE` gains a trailing `MD4("")` sentinel, and
    /// a single-part file has no hashset at all. Both are easy to get wrong in
    /// one implementation and not the other.
    #[test]
    fn part_hashes_from_one_pass_match_the_standalone_reader_at_the_boundaries() {
        static NEVER: AtomicBool = AtomicBool::new(false);
        for (label, file_size) in [
            ("exactly one part", PARTSIZE),
            ("single part, short", 4096u64),
        ] {
            let path = std::env::temp_dir().join(format!(
                "ember-part-boundary-{}-{file_size}.bin",
                std::process::id()
            ));
            {
                use std::io::Write;
                let mut f = std::fs::File::create(&path).expect("create temp file");
                let chunk = vec![0x5au8; 1024 * 1024];
                let mut remaining = file_size;
                while remaining > 0 {
                    let n = remaining.min(chunk.len() as u64) as usize;
                    f.write_all(&chunk[..n]).expect("write");
                    remaining -= n as u64;
                }
            }

            let mut file = std::fs::File::open(&path).expect("open");
            let digests = hash_open_file_digests_cancellable(&mut file, WantedDigests::ALL, &NEVER)
                .expect("digests");
            let standalone = ed2k_part_hashes_file_cancellable(&path, &NEVER).expect("part hashes");
            let _ = std::fs::remove_file(&path);

            assert_eq!(
                digests.part_hashes, standalone,
                "{label}: the pass and the standalone reader disagree"
            );
            assert_eq!(
                digests.part_hashes.len(),
                ed2k_known_met_part_hash_count(file_size),
                "{label}: wrong number of part hashes for known.met"
            );
        }
    }

    /// An empty file still answers for whatever was asked, and only that.
    #[test]
    fn an_empty_file_answers_only_what_was_asked() {
        let path =
            std::env::temp_dir().join(format!("ember-selective-empty-{}.bin", std::process::id()));
        std::fs::File::create(&path).expect("create");
        static NEVER: AtomicBool = AtomicBool::new(false);
        let mut file = std::fs::File::open(&path).expect("open");

        let none = hash_open_file_digests_cancellable(
            &mut file,
            WantedDigests {
                aich: false,
                ember: false,
            },
            &NEVER,
        )
        .expect("digests");
        assert!(none.aich.is_none() && none.ember.is_none());

        let all = hash_open_file_digests_cancellable(&mut file, WantedDigests::ALL, &NEVER)
            .expect("digests");
        assert_eq!(all.ed2k, none.ed2k);
        assert_eq!(all.ember, Some(*blake3::hash(&[]).as_bytes()));

        let _ = std::fs::remove_file(&path);
    }

    /// Cross-validates the two independent AICH-hashing code paths — the
    /// streaming combined ed2k+AICH hasher used when sharing a real file,
    /// and `AICHRecoveryHashSet::build_from_file`'s own read — against each
    /// other on a genuine multi-part (3-part) file. Both must reset AICH
    /// block boundaries at every PARTSIZE boundary (`PARTSIZE %
    /// AICH_BLOCK_SIZE != 0`, so this only exercises correctly if the reset
    /// actually happens); if either regresses to continuous whole-file
    /// block chunking, this test will fail because the two paths would
    /// diverge (or a shared bug would need to affect both identically).
    #[test]
    fn combined_aich_hash_matches_build_from_file_for_multi_part() {
        let aich_block_size = super::super::aich::AICH_BLOCK_SIZE as u64;
        let file_size = PARTSIZE * 2 + aich_block_size;
        let path = std::env::temp_dir().join(format!(
            "ember-hash-test-{}-{}.bin",
            std::process::id(),
            file_size
        ));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&path).expect("create temp file");
            let chunk = vec![0x37u8; 1024 * 1024];
            let mut remaining = file_size;
            while remaining > 0 {
                let n = remaining.min(chunk.len() as u64) as usize;
                f.write_all(&chunk[..n]).expect("write temp file");
                remaining -= n as u64;
            }
        }

        static NEVER: AtomicBool = AtomicBool::new(false);
        let read = AtomicU64::new(0);
        let (_, combined_aich_hex, combined_part_hashes, _) =
            hash_file_combined_cancellable(&path, &NEVER, &read).expect("combined hash");
        assert_eq!(read.load(Ordering::Relaxed), file_size, "every byte read is reported");
        let hs = super::super::aich::AICHRecoveryHashSet::build_from_file(&path)
            .expect("build_from_file");
        let reread_part_hashes =
            ed2k_part_hashes_file_cancellable(&path, &NEVER).expect("part hashes");

        let _ = std::fs::remove_file(&path);

        assert_eq!(combined_aich_hex, hex::encode(hs.root_hash));
        // The part hashes returned as a byproduct of the combined pass must be
        // byte-for-byte identical to independently re-reading the file, since
        // callers (the `SharedFilesChanged` handler) rely on this to skip the
        // second read entirely.
        assert_eq!(combined_part_hashes, reread_part_hashes);
        assert_eq!(
            combined_part_hashes.len(),
            ed2k_known_met_part_hash_count(file_size)
        );
    }

    /// eMule's `CAICHHashTree` over the bytes themselves, apart from the
    /// leaf-list builder in `aich.rs`. A node no larger than its base size is
    /// the SHA-1 of its bytes; a larger one is the SHA-1 of its children, the
    /// left holding `(blocks + is_left) / 2` base-sized blocks. The base is
    /// `EMBLOCKSIZE` for a node of at most `PARTSIZE` bytes, `PARTSIZE` above.
    fn emule_aich_tree(data: &[u8], is_left: bool) -> [u8; 20] {
        use sha1::Sha1;
        const EMBLOCKSIZE: u64 = 184_320;
        let size = data.len() as u64;
        let base = if size <= PARTSIZE { EMBLOCKSIZE } else { PARTSIZE };
        if size <= base {
            return Sha1::digest(data).into();
        }
        let left = (size.div_ceil(base) + u64::from(is_left)) / 2 * base;
        let (l, r) = data.split_at(left as usize);
        let mut node = Sha1::new();
        node.update(emule_aich_tree(l, true));
        node.update(emule_aich_tree(r, false));
        node.finalize().into()
    }

    /// Every completed download of one part or less now records and
    /// advertises an AICH root, so the one-pass hasher, the combined hasher
    /// and `build_from_file` must each give eMule's root wherever the tree
    /// changes shape: inside one block, either side of a block, either side of
    /// and at exactly one part, and one byte into a second. Patterned bytes,
    /// so a block hashed from the wrong offset cannot match by accident.
    #[test]
    fn single_part_aich_roots_match_emule_at_every_boundary() {
        const BLOCK: u64 = 184_320;
        static NEVER: AtomicBool = AtomicBool::new(false);
        for size in [
            1,
            4096,
            BLOCK - 1,
            BLOCK,
            BLOCK + 1,
            2 * BLOCK + 7,
            PARTSIZE - 1,
            PARTSIZE,
            PARTSIZE + 1,
        ] {
            let data: Vec<u8> = (0..size)
                .map(|i| (i.wrapping_mul(0x9E37_79B9) >> 13) as u8)
                .collect();
            let path = std::env::temp_dir().join(format!(
                "ember-aich-single-part-{}-{size}.bin",
                std::process::id()
            ));
            std::fs::write(&path, &data).expect("write temp file");
            let expected = emule_aich_tree(&data, true);

            let mut file = std::fs::File::open(&path).expect("open");
            let pass = hash_open_file_digests_cancellable(&mut file, WantedDigests::ALL, &NEVER)
                .expect("digests")
                .aich;
            drop(file);
            let built = super::super::aich::AICHRecoveryHashSet::build_from_file(&path)
                .expect("build_from_file")
                .root_hash;
            let (_, combined_hex, _, _) =
                hash_file_combined_cancellable(&path, &NEVER, &AtomicU64::new(0))
                    .expect("combined hash");
            let _ = std::fs::remove_file(&path);

            assert_eq!(pass, Some(expected), "{size} bytes: the one-pass hasher");
            assert_eq!(built, expected, "{size} bytes: build_from_file");
            assert_eq!(combined_hex, hex::encode(expected), "{size} bytes: the combined hasher");
        }
    }

    /// A fixed root: a file within one block has its SHA-1 as its AICH root
    /// in eMule, so "abc" has the FIPS 180 test vector's.
    #[test]
    fn a_one_block_files_aich_root_is_its_sha1() {
        static NEVER: AtomicBool = AtomicBool::new(false);
        let path = std::env::temp_dir().join(format!("ember-aich-abc-{}.bin", std::process::id()));
        std::fs::write(&path, b"abc").expect("write temp file");
        let mut file = std::fs::File::open(&path).expect("open");
        let pass = hash_open_file_digests_cancellable(&mut file, WantedDigests::ALL, &NEVER)
            .expect("digests")
            .aich;
        drop(file);
        let built = super::super::aich::AICHRecoveryHashSet::build_from_file(&path)
            .expect("build_from_file")
            .root_hash;
        let _ = std::fs::remove_file(&path);
        let fips: [u8; 20] = hex::decode("a9993e364706816aba3e25717850c26c9cd0d89d")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(pass, Some(fips));
        assert_eq!(built, fips);
    }
}
