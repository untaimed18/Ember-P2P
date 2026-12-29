//! Getting an IP filter list and putting it in place, the same way wherever it
//! comes from: the default address, one the user gave, or a file.

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tracing::info;

use super::errors::{coded, coded_ctx};
use super::security::{
    apply_ipfilter_reload, check_converted_ipfilter_size, check_default_list, extract_ipfilter_from_zip,
    persist_ip_filter_enabled, IpFilterApplyResult, DEFAULT_IPFILTER_ARCHIVE_URL, MAX_RESPONSE_BYTES,
};
use crate::app_state::AppState;
use crate::network::kad::ip_filter::{canonicalize_p2b_to_dat, count_valid_entries, list_shape, sniff_ipfilter_ext};

/// How long a list the user or the daily update asks for may take. A transfer
/// that stalls ends long before (`fetch_pinned_download`), so this is only for
/// one that drips on without end.
pub(crate) const DOWNLOAD_LIMIT: Duration = Duration::from_secs(30 * 60);

/// Download the body at `url`, capped at [`MAX_RESPONSE_BYTES`], within `limit`.
pub(crate) async fn fetch(url: &str, limit: Duration) -> Result<Vec<u8>, String> {
    use futures::StreamExt;
    let fetch = async {
        let response = crate::security::fetch_pinned_download(url)
            .await
            .map_err(|e| {
                // Also where a redirect led.
                if e.contains(crate::security::PRIVATE_ADDRESS_BLOCKED) {
                    coded("security_address_private", "The address leads to a private network")
                } else {
                    coded_ctx("security_http_request_failed", "HTTP request failed", e)
                }
            })?
            .error_for_status()
            .map_err(|e| coded_ctx("security_http_error", "HTTP error", e))?;
        if response.content_length().is_some_and(|length| length > MAX_RESPONSE_BYTES as u64) {
            return Err(coded(
                "security_response_too_large_content_length",
                "Response too large (Content-Length exceeds limit)",
            ));
        }
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk
                .map_err(|e| coded_ctx("security_failed_to_read_response", "Failed to read response", e))?;
            body.extend_from_slice(&chunk);
            if body.len() > MAX_RESPONSE_BYTES {
                return Err(coded("security_response_too_large", "Response too large"));
            }
        }
        Ok(body)
    };
    tokio::time::timeout(limit, fetch)
        .await
        .map_err(|_| coded("security_download_too_slow", "The download took too long"))?
}

/// Download the default list and unpack it, as [`decode`] returns it.
pub(crate) async fn fetch_default_list(limit: Duration) -> Result<(Vec<u8>, usize), String> {
    info!("Downloading ipfilter.zip from {DEFAULT_IPFILTER_ARCHIVE_URL}");
    let raw = fetch(DEFAULT_IPFILTER_ARCHIVE_URL, limit).await?;
    decode(raw, DEFAULT_IPFILTER_ARCHIVE_URL.to_string()).await
}

/// [`decode_blocking`] on the blocking pool.
pub(crate) async fn decode(raw: Vec<u8>, name: String) -> Result<(Vec<u8>, usize), String> {
    tokio::task::spawn_blocking(move || decode_blocking(raw, &name))
        .await
        .map_err(|e| coded_ctx("security_validation_task_failed", "Validation task failed", e))?
}

/// The list in `raw` as the text `ipfilter.dat` is kept in, and how many
/// ranges it blocks. A zip or gzip file is unpacked, whatever it is called, and a
/// PeerGuardian binary list converted. `name` is its file name or address.
///
/// Every list passes here before anything on disk or in memory is touched, so
/// one that is no IP filter never replaces one that is: a dead mirror answers
/// 200 with an error page, and a file is easily picked by mistake.
fn decode_blocking(raw: Vec<u8>, name: &str) -> Result<(Vec<u8>, usize), String> {
    let nothing = || {
        coded(
            "security_ipfilter_no_valid_entries",
            "The file does not contain any valid IP filter entries — keeping the existing filter",
        )
    };
    let mut text = if raw.starts_with(b"PK\x03\x04") {
        extract_ipfilter_from_zip(&raw)?
    } else if raw.starts_with(&[0x1f, 0x8b]) {
        gunzip(&raw)?
    } else {
        raw
    };
    if sniff_ipfilter_ext(&text, name) == "p2b" {
        text = canonicalize_p2b_to_dat(&text).ok_or_else(nothing)?;
        check_converted_ipfilter_size(&text)?;
    }
    // Windows editors start a text file with a mark, which cost the first row.
    if text.starts_with(b"\xef\xbb\xbf") {
        text.drain(..3);
    }
    // As the start reads it: `ipfilter.dat` holds either text format.
    match count_valid_entries(&text, "dat") {
        0 => Err(nothing()),
        // As the Security page counts them: joined, and only what blocks.
        _ => {
            let ranges = list_shape(&text).ranges;
            Ok((text, ranges))
        }
    }
}

/// Unpack a gzip file of one member or several. Bounded, as a small one can
/// expand to many gigabytes.
fn gunzip(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    flate2::read::MultiGzDecoder::new(Cursor::new(raw))
        .take(MAX_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| coded_ctx("security_failed_to_decompress_gz", "Failed to decompress .gz file", e))?;
    if out.len() > MAX_RESPONSE_BYTES {
        return Err(coded_ctx(
            "security_decompressed_gz_too_large",
            "Decompressed .gz file is too large",
            format!("over {} MiB — refusing to load", MAX_RESPONSE_BYTES / (1024 * 1024)),
        ));
    }
    Ok(out)
}

/// The list in the file at `path`, as [`decode`] returns it. Blocking.
pub(crate) fn read_file(path: &Path) -> Result<(Vec<u8>, usize), String> {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.to_ascii_lowercase());
    if !matches!(extension.as_deref(), Some("dat" | "txt" | "gz" | "zip" | "p2p" | "p2b")) {
        return Err(coded(
            "security_invalid_ipfilter_file_type",
            "IP filter file must be a .dat, .txt, .gz, .zip, .p2p, or .p2b file",
        ));
    }
    let unreadable = |e: std::io::Error| coded_ctx("security_failed_to_read_file", "Failed to read file", e);
    // No further than the limit, whatever size the file gives.
    let mut raw = Vec::new();
    std::fs::File::open(path)
        .map_err(unreadable)?
        .take(MAX_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(unreadable)?;
    if raw.len() > MAX_RESPONSE_BYTES {
        return Err(coded_ctx(
            "security_ipfilter_file_too_large",
            "IP filter file is too large",
            format!("over {} MiB", MAX_RESPONSE_BYTES / (1024 * 1024)),
        ));
    }
    decode_blocking(raw, &path.to_string_lossy())
}

/// The data folder, there to be written to.
async fn list_folder(app: &crate::host::AppHandle) -> Result<PathBuf, String> {
    let data_dir = crate::storage::paths::resolve_data_dir_with_app(app);
    tokio::fs::create_dir_all(&data_dir)
        .await
        .map_err(|e| coded_ctx("security_failed_to_create_data_dir", "Failed to create data dir", e))?;
    Ok(data_dir)
}

/// Install a list the user asked for, from [`decode`], and switch the filter
/// on. `from_default` when it is the default list, which the daily update goes
/// on replacing; any other is the user's own.
pub(crate) async fn install(
    app: &crate::host::AppHandle,
    state: &crate::host::State<'_, AppState>,
    text: Vec<u8>,
    entry_count: usize,
    from_default: bool,
) -> Result<IpFilterApplyResult, String> {
    let data_dir = list_folder(app).await?;
    {
        let _installing = crate::ipfilter_update::INSTALLING.lock().await;
        let text = if from_default {
            check_default_list(text, data_dir.clone(), false).await?
        } else {
            text
        };
        store(&data_dir, text, from_default, false).await?;
    }
    persist_ip_filter_enabled(state).await?;
    let outcome = apply_ipfilter_reload(state, data_dir.join("ipfilter.dat"), true).await;
    info!("Installed an IP filter of {entry_count} entries ({outcome:?})");
    Ok(IpFilterApplyResult { outcome, entry_count })
}

/// The daily update: the default list again, over the default list, with the
/// switches left as they are. `None` when that is no longer called for by the
/// time it is here, as when the user installed a list of their own meanwhile.
pub(crate) async fn update_default_list(
    app: &crate::host::AppHandle,
    state: &crate::host::State<'_, AppState>,
) -> Result<Option<IpFilterApplyResult>, String> {
    let (text, entry_count) = fetch_default_list(DOWNLOAD_LIMIT).await?;
    let data_dir = list_folder(app).await?;
    {
        let _installing = crate::ipfilter_update::INSTALLING.lock().await;
        if !crate::ipfilter_update::is_due(app, state).await {
            return Ok(None);
        }
        let text = check_default_list(text, data_dir.clone(), true).await?;
        store(&data_dir, text, true, true).await?;
    }
    let outcome = apply_ipfilter_reload(state, data_dir.join("ipfilter.dat"), false).await;
    info!("Updated the IP filter to {entry_count} entries ({outcome:?})");
    Ok(Some(IpFilterApplyResult { outcome, entry_count }))
}

/// Write `text` over the installed list and record where it came from. For a
/// caller holding `INSTALLING`.
///
/// Atomic, so a crash mid-save can't leave a partial file that would disable
/// filtering at the next start, and gated, so a range edit still queued on the
/// network task can't land the old list over this one.
async fn store(data_dir: &Path, text: Vec<u8>, from_default: bool, updating: bool) -> Result<(), String> {
    let data_dir = data_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let failed = |e: std::io::Error| {
            coded_ctx("security_failed_to_write_ipfilter", "Failed to write ipfilter.dat", e)
        };
        let path = data_dir.join("ipfilter.dat");
        // The note that a list is the user's own comes first: a list without
        // it is one the daily update replaces.
        let before = crate::ipfilter_update::read_record(&data_dir);
        if !from_default {
            crate::ipfilter_update::note_installed(&data_dir, false).map_err(failed)?;
        }
        let written = if updating {
            crate::network::write_ipfilter_dat_updating(&path, &text)
        } else {
            crate::network::write_ipfilter_dat_superseding(&path, &text)
        };
        if let Err(e) = written {
            if !from_default {
                let _ = crate::ipfilter_update::write_record(&data_dir, &before);
            }
            return Err(failed(e));
        }
        // What the old list had under the user's own ranges says nothing about
        // this one, should Ember end before it is read. One saved with those
        // ranges in it cannot tell.
        if !text.starts_with(crate::network::kad::ip_filter::SAVED_BY_EMBER) {
            crate::storage::ipfilter_edits::update(&data_dir, |edits| edits.list_replaced());
        }
        if from_default {
            if let Err(e) = crate::ipfilter_update::note_installed(&data_dir, true) {
                tracing::warn!("Could not record the IP filter update: {e}");
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| coded_ctx("security_save_task_failed", "Save task failed", e))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const ROWS: &[u8] = b"1.0.0.0 - 1.0.0.255 , 0 , a\n2.0.0.0 - 2.0.0.255 , 0 , b\n";

    fn gz(text: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(text).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn a_list_is_known_by_what_it_is_whatever_it_is_called() {
        assert_eq!(decode_blocking(ROWS.to_vec(), "list.dat").unwrap(), (ROWS.to_vec(), 2));
        assert_eq!(decode_blocking(gz(ROWS), "https://example.com/get?id=7").unwrap(), (ROWS.to_vec(), 2));

        let mut two_members = gz(&ROWS[..28]);
        two_members.extend(gz(&ROWS[28..]));
        assert_eq!(decode_blocking(two_members, "list.gz").unwrap().1, 2, "every member is read");

        let mut marked = b"\xef\xbb\xbf".to_vec();
        marked.extend(ROWS);
        assert_eq!(decode_blocking(marked, "list.txt").unwrap(), (ROWS.to_vec(), 2), "the first row counts");

        let mut p2b = b"\xff\xff\xff\xffP2B\x02".to_vec();
        p2b.extend(b"x\0\x01\x00\x00\x00\x01\x00\x00\xff");
        let (text, entries) = decode_blocking(gz(&p2b), "list.p2b.gz").unwrap();
        assert_eq!((entries, count_valid_entries(&text, "dat")), (1, 1), "converted to text");
    }

    #[test]
    fn what_is_no_list_is_refused() {
        for (raw, name) in [
            (b"<html>Not found</html>".to_vec(), "ipfilter.zip"),
            (Vec::new(), "list.dat"),
            (gz(b"nothing here"), "list.gz"),
            (b"plain text".to_vec(), "list.p2b"),
        ] {
            let error = decode_blocking(raw, name).unwrap_err();
            assert!(error.contains("security_ipfilter_no_valid_entries"), "{name}: {error}");
        }
    }

    /// Any folder will do: a check of the path refused every home folder on
    /// systems that keep them under `/var`.
    #[test]
    fn a_file_is_read_from_a_folder_named_like_a_system_one() {
        let dir = std::env::temp_dir()
            .join(format!("ember-list-{}-{}", std::process::id(), rand::random::<u64>()))
            .join("var");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("my#list.p2p");
        std::fs::write(&path, b"some net:1.0.0.0-1.0.0.255\n").unwrap();
        assert_eq!(read_file(&path).unwrap().1, 1);
        let wrong = dir.join("list.exe");
        std::fs::write(&wrong, ROWS).unwrap();
        assert!(read_file(&wrong).unwrap_err().contains("security_invalid_ipfilter_file_type"));
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}
