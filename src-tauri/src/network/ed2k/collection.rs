use std::io::{Cursor, Read, Write};
use std::path::Path;

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use serde::{Deserialize, Serialize};
const COLLECTION_FILE_VERSION1: u32 = 0x01;
const COLLECTION_FILE_VERSION2_LARGE: u32 = 0x02;

const FT_FILENAME: u8 = 0x01;
const FT_FILESIZE: u8 = 0x02;
const FT_FILEHASH: u8 = 0x28;
const FT_AICH_HASH: u8 = 0x27;
/// Ember BLAKE3 content digest (64 hex chars). Unknown to eMule; skipped by
/// older parsers the same way any other unfamiliar file tag is.
const FT_EMBER_FILE_HASH: u8 = 0xE2;
/// A note on one file, a string (see [`CollectionFile::note`]). A string
/// rather than a new tag type: eMule's reader skips an unknown tag *id* but
/// gives up on an unknown tag *type*.
const FT_EMBER_NOTE: u8 = 0xE3;
/// The folder one file belongs in within the collection, `/`-separated (see
/// [`CollectionFile::folder`]). A string, for the reason [`FT_EMBER_NOTE`] is.
const FT_EMBER_FOLDER: u8 = 0xE4;
/// A line in a text collection naming the folder the links after it belong
/// in, until the next such line; an empty one is the top level. Any reader of
/// link lists skips a line that is not a link, so it costs them nothing.
const TEXT_FOLDER_DIRECTIVE: &str = "#ember-folder:";
const FT_COLLECTIONAUTHOR: u8 = 0x31;
const FT_COLLECTIONAUTHORKEY: u8 = 0x32;

const TAG_STRING: u8 = 0x02;
const TAG_UINT32: u8 = 0x03;
const TAG_HASH: u8 = 0x01;
const TAG_BLOB: u8 = 0x07;
const AICH_BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const MAX_COLLECTION_BYTES: u64 = 32 * 1024 * 1024;
const MAX_COLLECTION_FILES: usize = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionFile {
    pub name: String,
    pub size: u64,
    pub hash: String,
    pub aich_hash: String,
    /// 64-char hex BLAKE3 digest when known. Empty when the collection
    /// predates this field or the source never had a digest.
    #[serde(default)]
    pub ember_file_hash: String,
    /// A short note on the file, as a feed's publisher writes one; empty for
    /// none. Its own tag, which eMule's reader skips like any unknown one.
    #[serde(default)]
    pub note: String,
    /// The folder this file belongs in within the collection (`Season 1`,
    /// `Season 1/Extras`), `/`-separated and cleaned by
    /// `storage::category_folders::normalize_collection_entry_folder`; empty
    /// for the top level. A reader that does not know the tag (eMule) shows
    /// the files flat, as it always has.
    #[serde(default)]
    pub folder: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Collection {
    pub name: String,
    pub author: String,
    pub files: Vec<CollectionFile>,
}

impl Collection {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let metadata = std::fs::metadata(path)?;
        if metadata.len() > MAX_COLLECTION_BYTES {
            return Err(anyhow::anyhow!(
                "Collection is too large ({} bytes > {} MiB cap)",
                metadata.len(),
                MAX_COLLECTION_BYTES / (1024 * 1024)
            ));
        }
        let data = std::fs::read(path)?;
        if data.len() < 8 {
            return Self::load_text(path);
        }

        let mut cursor = Cursor::new(&data);
        let version = cursor.read_u32::<LittleEndian>()?;

        if version == COLLECTION_FILE_VERSION1 || version == COLLECTION_FILE_VERSION2_LARGE {
            Self::load_binary(&mut cursor, version)
        } else {
            Self::load_text(path)
        }
    }

    /// A binary collection already in memory: the very bytes a caller has
    /// checked, rather than the file read again.
    pub fn from_binary_bytes(data: &[u8]) -> anyhow::Result<Self> {
        if data.len() as u64 > MAX_COLLECTION_BYTES || data.len() < 8 {
            return Err(anyhow::anyhow!("Not a binary collection"));
        }
        let data = data.to_vec();
        let mut cursor = Cursor::new(&data);
        let version = cursor.read_u32::<LittleEndian>()?;
        if version != COLLECTION_FILE_VERSION1 && version != COLLECTION_FILE_VERSION2_LARGE {
            return Err(anyhow::anyhow!("Not a binary collection"));
        }
        Self::load_binary(&mut cursor, version)
    }

    fn load_binary(cursor: &mut Cursor<&Vec<u8>>, _version: u32) -> anyhow::Result<Self> {
        let header_tag_count = cursor.read_u32::<LittleEndian>()? as usize;
        // A collection header has a handful of tags; an absurd count means a
        // corrupt/hostile file, so reject it before the skip loop below spins.
        if header_tag_count > 65_536 {
            return Err(anyhow::anyhow!(
                "Collection header tag count too large: {header_tag_count}"
            ));
        }

        let mut name = String::new();
        let mut author = String::new();

        let header_limit = header_tag_count.min(20);
        for _ in 0..header_limit {
            let (tag_id, tag_value) = read_tag(cursor)?;
            match tag_id {
                FT_FILENAME => {
                    if let TagValue::String(s) = tag_value {
                        name = sanitize_collection_text(&s);
                    }
                }
                FT_COLLECTIONAUTHOR => {
                    if let TagValue::String(s) = tag_value {
                        author = sanitize_collection_text(&s);
                    }
                }
                FT_COLLECTIONAUTHORKEY => {
                    if let TagValue::Blob(key_data) = &tag_value {
                        tracing::debug!("Collection has author key ({} bytes)", key_data.len());
                    }
                }
                _ => {}
            }
        }
        for _ in header_limit..header_tag_count {
            let _ = read_tag(cursor)?;
        }

        let file_count = cursor.read_u32::<LittleEndian>()? as usize;
        if file_count > MAX_COLLECTION_FILES {
            return Err(anyhow::anyhow!(
                "Collection too large: {} files (max {})",
                file_count,
                MAX_COLLECTION_FILES
            ));
        }
        let mut files = Vec::with_capacity(file_count);

        for _ in 0..file_count {
            let file_tag_count = cursor.read_u32::<LittleEndian>()? as usize;
            if file_tag_count > 65_536 {
                return Err(anyhow::anyhow!(
                    "Collection file tag count too large: {file_tag_count}"
                ));
            }
            let mut fname = String::new();
            let mut fsize: u64 = 0;
            let mut fhash = String::new();
            let mut faich = String::new();
            let mut fember = String::new();
            let mut fnote = String::new();
            let mut ffolder = String::new();

            let file_limit = file_tag_count.min(20);
            for _ in 0..file_limit {
                let (tag_id, tag_value) = read_tag(cursor)?;
                match tag_id {
                    FT_FILENAME => {
                        if let TagValue::String(s) = tag_value {
                            fname = sanitize_collection_text(&s);
                        }
                    }
                    FT_FILESIZE => match tag_value {
                        TagValue::Uint32(v) => fsize = v as u64,
                        TagValue::Uint64(v) => fsize = v,
                        _ => {}
                    },
                    FT_FILEHASH => {
                        if let TagValue::Hash(h) = tag_value {
                            fhash = hex::encode(h);
                        }
                    }
                    FT_AICH_HASH => {
                        if let TagValue::String(s) = tag_value {
                            faich = normalize_aich_hash(&s);
                        }
                    }
                    FT_EMBER_FILE_HASH => {
                        if let TagValue::String(s) = tag_value {
                            fember = normalize_ember_file_hash(&s);
                        }
                    }
                    FT_EMBER_NOTE => {
                        if let TagValue::String(s) = tag_value {
                            fnote = sanitize_collection_text(&s);
                        }
                    }
                    FT_EMBER_FOLDER => {
                        if let TagValue::String(s) = tag_value {
                            ffolder = normalize_folder(&s);
                        }
                    }
                    _ => {}
                }
            }
            for _ in file_limit..file_tag_count {
                let _ = read_tag(cursor)?;
            }

            files.push(CollectionFile {
                name: fname,
                size: fsize,
                hash: fhash,
                aich_hash: faich,
                ember_file_hash: fember,
                note: fnote,
                folder: ffolder,
            });
        }

        Ok(Collection {
            name,
            author,
            files,
        })
    }

    fn load_text(path: &Path) -> anyhow::Result<Self> {
        // Cap how much of a "text collection" we'll ingest. The binary
        // path enforces a hard 100,000-entry limit (above); the text
        // path historically had no caps, so a multi-GB .txt under an
        // allowed folder could OOM the process. The same 100,000 entry
        // cap mirrors the binary cap; the 32 MiB byte cap is generous
        // for any realistic curated link list.
        let metadata = std::fs::metadata(path)?;
        if metadata.len() > MAX_COLLECTION_BYTES {
            return Err(anyhow::anyhow!(
                "Text collection is too large ({} bytes > {} MiB cap)",
                metadata.len(),
                MAX_COLLECTION_BYTES / (1024 * 1024)
            ));
        }
        let (content, is_text) = decode_text(&std::fs::read(path)?);
        let mut files = Vec::new();
        let name = path
            .file_stem()
            .map(|s| sanitize_collection_text(&s.to_string_lossy()))
            .unwrap_or_default();

        let mut line_count = 0usize;
        let mut folder = String::new();
        for line in content.lines() {
            line_count += 1;
            if line_count > MAX_COLLECTION_FILES {
                return Err(anyhow::anyhow!(
                    "Text collection has too many lines (> {} max)",
                    MAX_COLLECTION_FILES
                ));
            }
            let line = line.trim();
            if let Some(named) = line.strip_prefix(TEXT_FOLDER_DIRECTIVE) {
                folder = normalize_folder(named);
                continue;
            }
            if let Some(mut cf) = parse_ed2k_link(line) {
                cf.folder = folder.clone();
                files.push(cf);
            }
        }
        // Any bytes at all are something in a code page.
        if !is_text && files.is_empty() {
            return Err(anyhow::anyhow!("Not a collection or a list of links"));
        }

        Ok(Collection {
            name,
            author: String::new(),
            files,
        })
    }

    /// Serialized `.emulecollection` bytes.
    ///
    /// Callers write these themselves rather than handing this type a path:
    /// a scoped export has to create its file through a pinned parent handle,
    /// because a pathname can be redirected between the containment check and
    /// the write.
    pub fn to_binary_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let mut buf = Vec::new();
        buf.write_u32::<LittleEndian>(COLLECTION_FILE_VERSION2_LARGE)?;

        let mut header_tags = 0u32;
        let mut header_buf = Vec::new();
        if !self.name.is_empty() {
            write_string_tag(&mut header_buf, FT_FILENAME, &self.name)?;
            header_tags += 1;
        }
        if !self.author.is_empty() {
            write_string_tag(&mut header_buf, FT_COLLECTIONAUTHOR, &self.author)?;
            header_tags += 1;
        }
        buf.write_u32::<LittleEndian>(header_tags)?;
        buf.write_all(&header_buf)?;

        buf.write_u32::<LittleEndian>(self.files.len() as u32)?;

        for file in &self.files {
            let mut file_tags = 0u32;
            let mut file_buf = Vec::new();

            if !file.name.is_empty() {
                write_string_tag(&mut file_buf, FT_FILENAME, &file.name)?;
                file_tags += 1;
            }
            if file.size > u32::MAX as u64 {
                write_u64_tag(&mut file_buf, FT_FILESIZE, file.size)?;
            } else {
                write_u32_tag(&mut file_buf, FT_FILESIZE, file.size as u32)?;
            }
            file_tags += 1;
            if !file.hash.is_empty() {
                if let Ok(hash_bytes) = hex::decode(&file.hash) {
                    if hash_bytes.len() == 16 {
                        write_hash_tag(&mut file_buf, FT_FILEHASH, &hash_bytes)?;
                        file_tags += 1;
                    }
                }
            }
            if !file.aich_hash.is_empty() {
                let wire_aich =
                    aich_hex_to_base32(&file.aich_hash).unwrap_or_else(|| file.aich_hash.clone());
                write_string_tag(&mut file_buf, FT_AICH_HASH, &wire_aich)?;
                file_tags += 1;
            }
            if !file.ember_file_hash.is_empty() {
                write_string_tag(&mut file_buf, FT_EMBER_FILE_HASH, &file.ember_file_hash)?;
                file_tags += 1;
            }
            if !file.note.is_empty() {
                write_string_tag(&mut file_buf, FT_EMBER_NOTE, &file.note)?;
                file_tags += 1;
            }
            let folder = normalize_folder(&file.folder);
            if !folder.is_empty() {
                write_string_tag(&mut file_buf, FT_EMBER_FOLDER, &folder)?;
                file_tags += 1;
            }

            buf.write_u32::<LittleEndian>(file_tags)?;
            buf.write_all(&file_buf)?;
        }

        Ok(buf)
    }

    /// Serialized ed2k-link text. See [`Collection::to_binary_bytes`].
    pub fn to_text_bytes(&self) -> String {
        let mut content = String::new();
        let mut folder = String::new();
        for file in &self.files {
            let file_folder = normalize_folder(&file.folder);
            if file_folder != folder {
                content.push_str(TEXT_FOLDER_DIRECTIVE);
                content.push_str(&file_folder);
                content.push('\n');
                folder = file_folder;
            }
            let aich = if file.aich_hash.is_empty() {
                None
            } else {
                Some(file.aich_hash.as_str())
            };
            let ember = if file.ember_file_hash.is_empty() {
                None
            } else {
                Some(file.ember_file_hash.as_str())
            };
            content.push_str(&super::hash::format_ed2k_link_ext(
                &file.name,
                file.size,
                &file.hash,
                aich,
                ember,
                &[],
            ));
            content.push('\n');
        }
        content
    }
}

/// Collection files come from other users; strip controls and bidi overrides
/// before any name/author reaches the UI.
/// The text of a link list, however it was saved: UTF-8, UTF-16 with its mark as
/// Notepad writes it, or the code page of an older Windows. One accented letter
/// in the last kept the whole list from opening. With whether it is text for
/// certain, which the code page alone never says.
fn decode_text(bytes: &[u8]) -> (String, bool) {
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = rest.chunks_exact(2).map(|pair| unit([pair[0], pair[1]])).collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return (utf16(rest, u16::from_le_bytes), true);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return (utf16(rest, u16::from_be_bytes), true);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    match std::str::from_utf8(bytes) {
        Ok(text) => (text.to_string(), true),
        Err(_) => (decode_code_page(bytes), false),
    }
}

#[cfg(windows)]
fn decode_code_page(bytes: &[u8]) -> String {
    use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_ACP};
    let latin1 = || bytes.iter().map(|&byte| char::from(byte)).collect();
    let Ok(length) = i32::try_from(bytes.len()) else {
        return latin1();
    };
    // SAFETY: `bytes` is valid for `length` bytes, and a null buffer of size 0
    // asks for the length needed.
    let needed =
        unsafe { MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), length, std::ptr::null_mut(), 0) };
    let mut units = vec![0u16; usize::try_from(needed).unwrap_or(0)];
    // SAFETY: as above, with `units` valid for the `needed` units it holds.
    let written =
        unsafe { MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), length, units.as_mut_ptr(), needed) };
    if needed <= 0 || written != needed {
        return latin1();
    }
    String::from_utf16_lossy(&units)
}

/// No code page to ask: every byte as the letter Western Windows had there, or
/// near enough.
#[cfg(not(windows))]
fn decode_code_page(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| char::from(byte)).collect()
}

fn sanitize_collection_text(value: &str) -> String {
    crate::security::sanitize_remote_text(value, 4096)
}

/// A collection entry's folder, cleaned so it cannot leave the folder a
/// download lands in (see `category_folders::normalize_collection_entry_folder`).
fn normalize_folder(value: &str) -> String {
    crate::storage::category_folders::normalize_collection_entry_folder(&sanitize_collection_text(value))
}

fn parse_ed2k_link(link: &str) -> Option<CollectionFile> {
    let (name, size, hash, aich, ember) = super::hash::parse_ed2k_link(link)?;
    Some(CollectionFile {
        name,
        size,
        hash,
        aich_hash: aich.unwrap_or_default(),
        ember_file_hash: ember.unwrap_or_default(),
        note: String::new(),
        folder: String::new(),
    })
}

fn normalize_ember_file_hash(value: &str) -> String {
    crate::security::parse_ember_file_hash(Some(value))
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn normalize_aich_hash(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return trimmed.to_ascii_lowercase();
    }
    aich_base32_to_hex(trimmed).unwrap_or_else(|| trimmed.to_string())
}

fn aich_hex_to_base32(hex_value: &str) -> Option<String> {
    let bytes = hex::decode(hex_value).ok()?;
    if bytes.len() != 20 {
        return None;
    }
    let mut out = String::with_capacity(32);
    let mut buffer: u32 = 0;
    let mut bits = 0u8;
    for byte in bytes {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            let idx = ((buffer >> (bits - 5)) & 0x1F) as usize;
            out.push(AICH_BASE32_ALPHABET[idx] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(AICH_BASE32_ALPHABET[idx] as char);
    }
    Some(out)
}

fn aich_base32_to_hex(value: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(20);
    let mut buffer: u32 = 0;
    let mut bits = 0u8;
    for ch in value.bytes().filter(|b| *b != b'=') {
        let up = ch.to_ascii_uppercase();
        let val = match up {
            b'A'..=b'Z' => up - b'A',
            b'2'..=b'7' => up - b'2' + 26,
            _ => return None,
        } as u32;
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bytes.push(((buffer >> (bits - 8)) & 0xFF) as u8);
            bits -= 8;
        }
    }
    if bytes.len() == 20 {
        Some(hex::encode(bytes))
    } else {
        None
    }
}

enum TagValue {
    String(String),
    Uint32(u32),
    Uint64(u64),
    Hash([u8; 16]),
    Blob(Vec<u8>),
    Unknown,
}

fn read_tag(cursor: &mut Cursor<&Vec<u8>>) -> anyhow::Result<(u8, TagValue)> {
    let tag_type = cursor.read_u8()?;

    let name_id = if tag_type & 0x80 != 0 {
        cursor.read_u8()?
    } else {
        let name_len = cursor.read_u16::<LittleEndian>()? as usize;
        const MAX_TAG_NAME_LEN: usize = 256;
        if name_len > MAX_TAG_NAME_LEN {
            anyhow::bail!("collection tag name too long: {name_len}");
        }
        let pos = cursor.position() as usize;
        if name_len > cursor.get_ref().len().saturating_sub(pos) {
            anyhow::bail!("collection tag name exceeds remaining input");
        }
        let mut name_buf = vec![0u8; name_len];
        cursor.read_exact(&mut name_buf)?;
        // Older Ember writers encoded reserved numeric FT_* ids as a
        // one-byte long-form name. Accept that standards-compatible legacy
        // representation so collections created by affected releases remain
        // recoverable; arbitrary string names still resolve to unknown.
        match name_buf.as_slice() {
            [id] if matches!(
                *id,
                FT_FILENAME
                    | FT_FILESIZE
                    | FT_FILEHASH
                    | FT_AICH_HASH
                    | FT_COLLECTIONAUTHOR
                    | FT_COLLECTIONAUTHORKEY
            ) =>
            {
                *id
            }
            _ => 0,
        }
    };

    let real_type = tag_type & 0x7F;
    let value = match real_type {
        TAG_STRING => {
            let slen = cursor.read_u16::<LittleEndian>()? as usize;
            let capped = slen.min(4096);
            let mut sbuf = vec![0u8; capped];
            cursor.read_exact(&mut sbuf)?;
            if slen > capped {
                let skip = (slen - capped) as u64;
                let new_pos = cursor
                    .position()
                    .checked_add(skip)
                    .filter(|&p| p <= cursor.get_ref().len() as u64)
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "string tag skip out of bounds",
                        )
                    })?;
                cursor.set_position(new_pos);
            }
            TagValue::String(String::from_utf8_lossy(&sbuf).to_string())
        }
        TAG_UINT32 => {
            let v = cursor.read_u32::<LittleEndian>()?;
            TagValue::Uint32(v)
        }
        TAG_HASH => {
            let mut h = [0u8; 16];
            cursor.read_exact(&mut h)?;
            TagValue::Hash(h)
        }
        TAG_BLOB => {
            let blen = cursor.read_u32::<LittleEndian>()? as usize;
            let capped = blen.min(65536);
            let mut bbuf = vec![0u8; capped];
            cursor.read_exact(&mut bbuf)?;
            if blen > capped {
                let skip = (blen - capped) as u64;
                let new_pos = cursor
                    .position()
                    .checked_add(skip)
                    .filter(|&p| p <= cursor.get_ref().len() as u64)
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "blob tag skip out of bounds",
                        )
                    })?;
                cursor.set_position(new_pos);
            }
            TagValue::Blob(bbuf)
        }
        // eMule writes a number in the smallest type that holds it, so the size
        // of a file under 64 KiB comes as one of these.
        0x08 => TagValue::Uint32(u32::from(cursor.read_u16::<LittleEndian>()?)),
        0x09 => TagValue::Uint32(u32::from(cursor.read_u8()?)),
        0x04 => {
            let _ = cursor.read_f32::<LittleEndian>();
            TagValue::Unknown
        }
        0x05 => {
            let _ = cursor.read_u8();
            TagValue::Unknown
        }
        0x0B => {
            let v = cursor.read_u64::<LittleEndian>()?;
            TagValue::Uint64(v)
        }
        0x0A => {
            let blen = cursor.read_u8()? as usize;
            let new_pos = cursor
                .position()
                .checked_add(blen as u64)
                .filter(|&p| p <= cursor.get_ref().len() as u64)
                .ok_or_else(|| anyhow::anyhow!("short blob tag skip out of bounds"))?;
            cursor.set_position(new_pos);
            TagValue::Unknown
        }
        t if (0x11..=0x20).contains(&t) => {
            let len = (t - 0x11 + 1) as usize;
            let mut sbuf = vec![0u8; len];
            cursor.read_exact(&mut sbuf)?;
            TagValue::String(String::from_utf8_lossy(&sbuf).to_string())
        }
        other => {
            anyhow::bail!(
                "unknown collection tag type 0x{other:02X} at position {}",
                cursor.position()
            );
        }
    };

    Ok((name_id, value))
}

fn write_string_tag(buf: &mut Vec<u8>, name_id: u8, value: &str) -> anyhow::Result<()> {
    // Reserved FT_* ids use eMule's compact-tag form: the high bit on the
    // type byte followed directly by the one-byte id.  The reader
    // intentionally treats long-form names as custom strings, so writing a
    // one-byte long-form "name" here made every Ember-authored field unknown
    // when the collection was loaded again.
    buf.write_u8(TAG_STRING | 0x80)?;
    buf.write_u8(name_id)?;
    // Truncate at a UTF-8 char boundary, not an arbitrary byte offset — a
    // raw byte-slice cut can land mid-codepoint, and `read_tag` decodes
    // this value back with `from_utf8_lossy`, which would render the
    // orphaned trailing bytes as one or more U+FFFD glyphs on reload.
    let max_len = u16::MAX as usize;
    let clamped = if value.len() <= max_len {
        value
    } else {
        let mut end = max_len;
        while end > 0 && !value.is_char_boundary(end) {
            end -= 1;
        }
        &value[..end]
    };
    buf.write_u16::<LittleEndian>(clamped.len() as u16)?;
    buf.write_all(clamped.as_bytes())?;
    Ok(())
}

fn write_u32_tag(buf: &mut Vec<u8>, name_id: u8, value: u32) -> anyhow::Result<()> {
    buf.write_u8(TAG_UINT32 | 0x80)?;
    buf.write_u8(name_id)?;
    buf.write_u32::<LittleEndian>(value)?;
    Ok(())
}

fn write_u64_tag(buf: &mut Vec<u8>, name_id: u8, value: u64) -> anyhow::Result<()> {
    buf.write_u8(0x0B | 0x80)?; // TAGTYPE_UINT64, compact FT_* id
    buf.write_u8(name_id)?;
    buf.write_u64::<LittleEndian>(value)?;
    Ok(())
}

fn write_hash_tag(buf: &mut Vec<u8>, name_id: u8, hash: &[u8]) -> anyhow::Result<()> {
    buf.write_u8(TAG_HASH | 0x80)?;
    buf.write_u8(name_id)?;
    buf.write_all(hash)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `scripts/ed2k-links.mjs` writes each release's collection itself,
    /// beside the signing key where nothing from this crate may run; these are
    /// the bytes `scripts/ed2k-links.test.mjs` holds it to, and the link it
    /// writes for the same file.
    #[test]
    fn a_release_collection_from_the_script_loads_in_ember() {
        let hex_text = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../scripts/fixtures/ember-release.emulecollection.hex"
        ));
        let collection = Collection::from_binary_bytes(&hex::decode(hex_text.trim()).unwrap()).unwrap();
        assert_eq!(collection.name, "Ember 9.9.9");
        assert_eq!(collection.author, "Ember");
        assert_eq!(collection.files.len(), 2);
        let setup = &collection.files[0];
        assert_eq!(setup.name, "Ember_9.9.9_x64-setup.exe");
        assert_eq!(setup.size, 20_000_000);
        assert_eq!(setup.hash, "00112233445566778899aabbccddeeff");
        assert_eq!(setup.aich_hash, "0123456789abcdef0123456789abcdef01234567");
        assert_eq!(setup.note, "Windows 10 and 11, 64-bit.");
        let appimage = &collection.files[1];
        assert_eq!(appimage.size, 5_000_000_000, "past 4 GiB, as a 64-bit size");
        assert_eq!(appimage.hash, "ffeeddccbbaa99887766554433221100");
        assert_eq!(appimage.aich_hash, "76543210fedcba9876543210fedcba9876543210");
        assert!(appimage.note.is_empty());

        assert_eq!(
            super::super::hash::format_ed2k_link_ext(
                "Ember_1.8.0_x64-setup.exe",
                5,
                "00112233445566778899aabbccddeeff",
                Some("0123456789abcdef0123456789abcdef01234567"),
                None,
                &[],
            ),
            "ed2k://|file|Ember_1.8.0_x64-setup.exe|5|00112233445566778899AABBCCDDEEFF|h=AERUKZ4JVPG66AJDIVTYTK6N54ASGRLH|/"
        );
    }

    #[test]
    fn binary_collection_round_trips_all_fields() {
        let collection = Collection {
            name: "Ember favorites 🔥".to_string(),
            author: "Test Author".to_string(),
            files: vec![
                CollectionFile {
                    name: "small song.mp3".to_string(),
                    size: 1_234_567,
                    hash: "00112233445566778899aabbccddeeff".to_string(),
                    aich_hash: "0123456789abcdef0123456789abcdef01234567".to_string(),
                    ember_file_hash: "ab".repeat(32),
                    note: String::new(),
                    folder: "Season 1/Extras".to_string(),
                },
                CollectionFile {
                    name: "large video.mkv".to_string(),
                    size: u32::MAX as u64 + 42,
                    hash: "ffeeddccbbaa99887766554433221100".to_string(),
                    aich_hash: String::new(),
                    ember_file_hash: String::new(),
                    note: String::new(),
                    folder: String::new(),
                },
            ],
        };
        let path = std::env::temp_dir().join(format!(
            "ember_collection_roundtrip_{}_{}.emulecollection",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default(),
        ));

        let bytes = collection.to_binary_bytes().expect("serialize collection");
        std::fs::write(&path, &bytes).expect("save collection");
        let loaded = Collection::load(&path).expect("load collection");
        let _ = std::fs::remove_file(&path);

        assert_eq!(loaded.name, collection.name);
        assert_eq!(loaded.author, collection.author);
        assert_eq!(loaded.files.len(), collection.files.len());
        for (actual, expected) in loaded.files.iter().zip(&collection.files) {
            assert_eq!(actual.name, expected.name);
            assert_eq!(actual.size, expected.size);
            assert_eq!(actual.hash, expected.hash);
            assert_eq!(actual.aich_hash, expected.aich_hash);
            assert_eq!(actual.ember_file_hash, expected.ember_file_hash);
            assert_eq!(actual.folder, expected.folder);
        }
    }

    /// A text collection carries folders as directive lines a link reader
    /// skips, one per change, and an older text collection has none.
    #[test]
    fn a_link_list_is_read_however_it_was_saved() {
        let text = "caf\u{e9}\r\nb";
        let units: Vec<u16> = text.encode_utf16().collect();
        let le: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        let be: Vec<u8> = units.iter().flat_map(|unit| unit.to_be_bytes()).collect();
        let known = (text.to_string(), true);
        assert_eq!(decode_text(text.as_bytes()), known);
        assert_eq!(decode_text(&[&[0xEF, 0xBB, 0xBF], text.as_bytes()].concat()), known);
        assert_eq!(decode_text(&[&[0xFF, 0xFE][..], &le].concat()), known);
        assert_eq!(decode_text(&[&[0xFE, 0xFF][..], &be].concat()), known);
        // Which letter depends on this computer; the lines around it do not.
        let (old, certain) = decode_text(b"ed2k://|file|caf\xe9.bin|1|\r\nplain");
        assert!(!certain);
        assert!(old.starts_with("ed2k://|file|caf") && old.ends_with("plain"), "{old}");
    }

    /// eMule writes a size in the smallest number type that holds it. Read as
    /// nothing, a small file came out as 0 bytes and its download never ended.
    #[test]
    fn a_number_in_any_width_is_read() {
        let numbers: [(&[u8], u64); 4] = [
            (&[0x89, FT_FILESIZE, 200], 200),
            (&[0x88, FT_FILESIZE, 0x34, 0x12], 0x1234),
            (&[0x83, FT_FILESIZE, 0x78, 0x56, 0x34, 0x12], 0x1234_5678),
            (&[0x8B, FT_FILESIZE, 1, 0, 0, 0, 1, 0, 0, 0], 0x1_0000_0001),
        ];
        for (bytes, expected) in numbers {
            let bytes = bytes.to_vec();
            let (id, value) = read_tag(&mut Cursor::new(&bytes)).unwrap();
            assert_eq!(id, FT_FILESIZE);
            let read = match value {
                TagValue::Uint32(v) => u64::from(v),
                TagValue::Uint64(v) => v,
                _ => panic!("not read as a number: {bytes:02x?}"),
            };
            assert_eq!(read, expected);
        }
        let cut = vec![0x88, FT_FILESIZE, 0x34];
        assert!(read_tag(&mut Cursor::new(&cut)).is_err(), "cut short");
    }

    #[test]
    fn text_collection_round_trips_folders() {
        let file = |name: &str, folder: &str| CollectionFile {
            name: name.into(),
            size: 9,
            hash: "00112233445566778899aabbccddeeff".into(),
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            note: String::new(),
            folder: folder.into(),
        };
        let collection = Collection {
            name: "show".into(),
            author: String::new(),
            files: vec![
                file("top.nfo", ""),
                file("e1.mkv", "Season 1"),
                file("e2.mkv", "Season 1"),
                file("e3.mkv", "Season 2"),
                file("readme.txt", ""),
            ],
        };
        let text = collection.to_text_bytes();
        assert_eq!(text.matches(TEXT_FOLDER_DIRECTIVE).count(), 3, "one line per change: {text}");
        let path = temp_collection_path("folders", "txt");
        std::fs::write(&path, &text).unwrap();
        let back = Collection::load(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let folders: Vec<&str> = back.files.iter().map(|f| f.folder.as_str()).collect();
        assert_eq!(folders, ["", "Season 1", "Season 1", "Season 2", ""]);
    }

    /// A folder tag is a stranger's text, cleaned before anything can use it as
    /// a path, and an entry without one writes no tag at all, so a feed's list
    /// (whose bytes its signed head commits to) encodes exactly as before.
    #[test]
    fn a_folder_cannot_climb_out_and_none_writes_no_tag() {
        let file = |folder: &str| CollectionFile {
            name: "a.mkv".into(),
            size: 5,
            hash: "00112233445566778899aabbccddeeff".into(),
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            note: String::new(),
            folder: folder.into(),
        };
        let path = temp_collection_path("hostile-folder", "emulecollection");
        let mut bytes = Vec::new();
        // Written raw, past our own writer's cleaning, as another client could.
        bytes.write_u32::<LittleEndian>(COLLECTION_FILE_VERSION2_LARGE).unwrap();
        bytes.write_u32::<LittleEndian>(0).unwrap();
        bytes.write_u32::<LittleEndian>(1).unwrap();
        let mut tags = Vec::new();
        write_string_tag(&mut tags, FT_FILENAME, "a.mkv").unwrap();
        write_string_tag(&mut tags, FT_EMBER_FOLDER, "../../../etc/C:/x").unwrap();
        bytes.write_u32::<LittleEndian>(2).unwrap();
        bytes.extend_from_slice(&tags);
        std::fs::write(&path, &bytes).unwrap();
        let back = Collection::load(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(back.files[0].folder, "etc/C_/x");

        let flat = Collection { name: "c".into(), author: String::new(), files: vec![file("")] };
        let tagged = Collection { name: "c".into(), author: String::new(), files: vec![file("S1")] };
        assert!(tagged.to_binary_bytes().unwrap().len() > flat.to_binary_bytes().unwrap().len());
        assert_eq!(
            Collection { name: "c".into(), author: String::new(), files: vec![file(" / . / ")] }
                .to_binary_bytes()
                .unwrap(),
            flat.to_binary_bytes().unwrap(),
            "a folder that cleans to nothing writes no tag"
        );
    }

    #[test]
    fn text_collection_round_trips_ember_digest() {
        let digest = "cd".repeat(32);
        let collection = Collection {
            name: "links".to_string(),
            author: String::new(),
            files: vec![CollectionFile {
                name: "song.mp3".to_string(),
                size: 9,
                hash: "00112233445566778899aabbccddeeff".to_string(),
                aich_hash: String::new(),
                ember_file_hash: digest.clone(),
                note: String::new(),
                folder: String::new(),
            }],
        };
        let text = collection.to_text_bytes();
        assert!(
            text.contains(&format!("eh={digest}")),
            "text collection must emit eh=: {text}"
        );
        let parsed = parse_ed2k_link(text.trim()).expect("parse emitted link");
        assert_eq!(parsed.ember_file_hash, digest);
    }

    /// A feed's note on an item reads back, cleaned like any text a stranger
    /// wrote; an item without one writes no tag.
    #[test]
    fn a_note_round_trips_and_an_empty_one_writes_nothing() {
        let file = |note: &str| CollectionFile {
            name: "a.flac".into(),
            size: 5,
            hash: "00112233445566778899aabbccddeeff".into(),
            aich_hash: String::new(),
            ember_file_hash: "ab".repeat(32),
            note: note.into(),
            folder: String::new(),
        };
        let with = Collection { name: "f".into(), author: String::new(), files: vec![file("Live, 1998\u{202e}")] };
        let without = Collection { name: "f".into(), author: String::new(), files: vec![file("")] };
        let path = temp_collection_path("note", "emulecollection");
        std::fs::write(&path, with.to_binary_bytes().unwrap()).unwrap();
        let back = Collection::load(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(back.files[0].note, "Live, 1998", "the bidi override is stripped");
        assert!(with.to_binary_bytes().unwrap().len() > without.to_binary_bytes().unwrap().len());
    }

    fn temp_collection_path(tag: &str, ext: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "ember_collection_{tag}_{}_{}.{ext}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default(),
        ))
    }

    #[test]
    fn binary_collection_load_strips_bidi_controls() {
        let collection = Collection {
            name: "Pics\u{202E}exe.gpj".to_string(),
            author: "Mal\u{200B}lory\u{2066}".to_string(),
            files: vec![CollectionFile {
                name: "Holiday\u{202E}gpj.exe\n".to_string(),
                size: 9,
                hash: "00112233445566778899aabbccddeeff".to_string(),
                aich_hash: String::new(),
                ember_file_hash: String::new(),
                note: String::new(),
                folder: String::new(),
            }],
        };
        let path = temp_collection_path("bidi", "emulecollection");
        std::fs::write(&path, collection.to_binary_bytes().unwrap()).unwrap();
        let loaded = Collection::load(&path).expect("load collection");
        let _ = std::fs::remove_file(&path);

        assert_eq!(loaded.name, "Picsexe.gpj");
        assert_eq!(loaded.author, "Mallory");
        assert_eq!(loaded.files[0].name, "Holidaygpj.exe");
        assert_eq!(loaded.files[0].hash, "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn text_collection_load_strips_percent_encoded_bidi_controls() {
        let path = temp_collection_path("bidi_text", "txt");
        std::fs::write(
            &path,
            "ed2k://|file|Holiday%E2%80%AEgpj.exe|9|00112233445566778899aabbccddeeff|/\n",
        )
        .unwrap();
        let loaded = Collection::load(&path).expect("load text collection");
        let _ = std::fs::remove_file(&path);

        assert_eq!(loaded.files.len(), 1);
        assert_eq!(loaded.files[0].name, "Holidaygpj.exe");
    }

    #[test]
    fn reader_accepts_legacy_one_byte_long_form_ids() {
        let mut encoded = Vec::new();
        encoded.write_u8(TAG_STRING).unwrap();
        encoded.write_u16::<LittleEndian>(1).unwrap();
        encoded.write_u8(FT_FILENAME).unwrap();
        encoded.write_u16::<LittleEndian>(4).unwrap();
        encoded.write_all(b"name").unwrap();

        let mut cursor = Cursor::new(&encoded);
        let (id, value) = read_tag(&mut cursor).expect("read legacy tag");
        assert_eq!(id, FT_FILENAME);
        assert!(matches!(value, TagValue::String(ref value) if value == "name"));
    }
}
