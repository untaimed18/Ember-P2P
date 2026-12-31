#[cfg(target_os = "windows")]
pub mod firewall;

pub mod antileech;
pub mod filesystem;
pub mod policy;
pub mod volume;

pub mod logging {
    use std::io::{self, Write};
    use std::sync::OnceLock;

    use rand::{rngs::OsRng, RngCore};
    use regex::{Captures, Regex};
    use tracing_subscriber::fmt::MakeWriter;

    /// The target of emberd's log lines about who used its web interface and
    /// where that is, whose addresses its console shows: an operator cannot
    /// keep out, or even tell apart, someone named only by a pseudonym. For
    /// addresses emberd saw or was given, never for text a client sent.
    #[cfg(any(feature = "server", test))]
    pub const ACCESS_TARGET: &str = "ember_lib::server::access";
    #[cfg(not(any(feature = "server", test)))]
    const ACCESS_TARGET: &str = "ember_lib::server::access";

    /// The most a day's log file takes on emberd. Something going wrong many
    /// times a second would fill the disk its downloads are on.
    #[cfg(feature = "server")]
    pub const MOST_LOG_A_DAY: u64 = 100 * 1024 * 1024;

    /// Writes to a daily log until it has [`MOST_LOG_A_DAY`], says so in it,
    /// and drops the rest of that day's. The console is not held to it.
    #[cfg(feature = "server")]
    pub struct DailyLimit<W> {
        inner: W,
        most: u64,
        day: i64,
        written: u64,
        full: bool,
    }

    #[cfg(feature = "server")]
    impl<W: Write> DailyLimit<W> {
        /// `written` is what today's file holds already.
        pub fn new(inner: W, most: u64, written: u64) -> Self {
            Self { inner, most, day: Self::today(), written, full: false }
        }

        /// The appender starts a new file by the same clock, in UTC.
        fn today() -> i64 {
            chrono::Utc::now().timestamp().div_euclid(24 * 60 * 60)
        }

        fn write_on(&mut self, day: i64, bytes: &[u8]) -> io::Result<()> {
            if day != self.day {
                (self.day, self.written, self.full) = (day, 0, false);
            }
            if self.full {
                return Ok(());
            }
            if self.written.saturating_add(bytes.len() as u64) > self.most {
                self.full = true;
                return self.inner.write_all(b"The log is full for today; the rest is only on the console\n");
            }
            self.inner.write_all(bytes)?;
            self.written += bytes.len() as u64;
            Ok(())
        }
    }

    #[cfg(feature = "server")]
    impl<W: Write> Write for DailyLimit<W> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.write_on(Self::today(), bytes)?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    #[derive(Clone)]
    pub struct PrivacyMakeWriter<M> {
        inner: M,
        verbose: bool,
        keep_paths: bool,
    }

    impl<M> PrivacyMakeWriter<M> {
        pub fn new(inner: M, verbose: bool) -> Self {
            Self { inner, verbose, keep_paths: false }
        }

        /// The same, leaving local paths as they are: for emberd's console,
        /// which only its operator reads (journald, `docker logs`), and whose
        /// messages to them are about folders. A pseudonym there named no
        /// folder they could fix. Addresses, hashes and peers' text are still
        /// pseudonymised.
        pub fn keeping_paths(inner: M, verbose: bool) -> Self {
            Self { inner, verbose, keep_paths: true }
        }
    }

    pub struct PrivacyWriter<W: Write> {
        inner: Option<W>,
        buffer: Vec<u8>,
        verbose: bool,
        keep_paths: bool,
    }

    impl<W: Write> Write for PrivacyWriter<W> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.buffer.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<W: Write> Drop for PrivacyWriter<W> {
        fn drop(&mut self) {
            let Some(mut inner) = self.inner.take() else {
                return;
            };
            let raw = String::from_utf8_lossy(&self.buffer);
            let rendered = if self.verbose {
                raw.into_owned()
            } else {
                redact_log(&raw, self.keep_paths)
            };
            let _ = inner.write_all(rendered.as_bytes());
            let _ = inner.flush();
        }
    }

    impl<'a, M> MakeWriter<'a> for PrivacyMakeWriter<M>
    where
        M: MakeWriter<'a>,
        M::Writer: Write,
    {
        type Writer = PrivacyWriter<M::Writer>;

        fn make_writer(&'a self) -> Self::Writer {
            PrivacyWriter {
                inner: Some(self.inner.make_writer()),
                buffer: Vec::with_capacity(512),
                verbose: self.verbose,
                keep_paths: self.keep_paths,
            }
        }

        fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
            let mut writer = self.make_writer();
            writer.verbose |= self.keep_paths && meta.target() == ACCESS_TARGET;
            writer
        }
    }

    /// Domain separation for the pseudonym key. Changing this string rotates
    /// every token in every log written afterwards.
    const PSEUDONYM_KEY_CONTEXT: &str = "ember.log.pseudonym.v1";

    static PSEUDONYM_KEY: OnceLock<[u8; 32]> = OnceLock::new();
    static PSEUDONYM_FALLBACK_KEY: OnceLock<[u8; 32]> = OnceLock::new();

    /// Bind the log pseudonyms to this profile's persisted identity, so
    /// `<ip:…>` / `<id:…>` / `<path:…>` for the same address, file hash or path
    /// come out identical in every future session. Seeding from `OsRng` per
    /// process meant a user's log could not be lined up against an earlier one
    /// (or against what they reported), which is most of the reason the tokens
    /// exist at all.
    ///
    /// The key is `blake3::derive_key(PSEUDONYM_KEY_CONTEXT,
    /// identity.ed25519_secret_key)`:
    /// * It is not the identity key. BLAKE3's KDF mode is one-way and context
    ///   bound, so the derived key discloses nothing about the signing key and
    ///   is useless in any other BLAKE3 context.
    /// * A token cannot be walked back to an IP or a path. Tokens are
    ///   `keyed_hash(key, value)` truncated to 6 bytes and the key never leaves
    ///   this process — it is never logged, emitted, or written to disk. The
    ///   *secret* half of the keypair is the input on purpose: the public half
    ///   is handed to every Ember peer we speak to, so deriving from it would
    ///   let anyone holding a log plus our public key rebuild the key and
    ///   enumerate the whole IPv4 space to undo `<ip:…>`.
    /// * Two profiles have two keypairs, so the same IP pseudonymises
    ///   differently in two users' logs — no cross-user correlation.
    ///
    /// Idempotent, first caller wins. The subscriber is installed long before
    /// the identity is loaded (`lib::run` must be able to log a failure in
    /// between), so anything written before this call is pseudonymised under a
    /// throwaway per-process key and will not match the rest of the file. That
    /// window ends before the network task starts, i.e. before any peer
    /// address or shared-file hash can appear.
    pub fn install_pseudonym_key(ed25519_secret_key: &[u8; 32]) {
        let _ = PSEUDONYM_KEY.set(blake3::derive_key(PSEUDONYM_KEY_CONTEXT, ed25519_secret_key));
    }

    fn pseudonym(value: &str) -> String {
        let key = PSEUDONYM_KEY.get().unwrap_or_else(|| {
            PSEUDONYM_FALLBACK_KEY.get_or_init(|| {
                let mut key = [0u8; 32];
                OsRng.fill_bytes(&mut key);
                key
            })
        });
        let digest = blake3::keyed_hash(key, value.as_bytes());
        hex::encode(&digest.as_bytes()[..6])
    }

    fn replace_regex(
        input: String,
        regex: &'static OnceLock<Regex>,
        pattern: &str,
        kind: &'static str,
    ) -> String {
        regex
            .get_or_init(|| Regex::new(pattern).expect("static log redaction regex"))
            .replace_all(&input, |caps: &Captures<'_>| {
                format!("<{kind}:{}>", pseudonym(&caps[0]))
            })
            .into_owned()
    }

    pub fn redact_normal_log(input: &str) -> String {
        redact_log(input, false)
    }

    fn redact_log(input: &str, keep_paths: bool) -> String {
        static WINDOWS_PATH: OnceLock<Regex> = OnceLock::new();
        static UNIX_PATH: OnceLock<Regex> = OnceLock::new();
        static HEX_ID: OnceLock<Regex> = OnceLock::new();
        static IPV4: OnceLock<Regex> = OnceLock::new();
        static IPV6: OnceLock<Regex> = OnceLock::new();
        static PEER_TEXT: OnceLock<Regex> = OnceLock::new();

        let had_newline = input.ends_with('\n');
        // Newlines stay real until the end so a path stops at one, and are
        // escaped last so nothing a peer sent can start a record of its own.
        let mut value = input.trim_end_matches(['\r', '\n']).to_owned();
        value = PEER_TEXT
            .get_or_init(|| {
                Regex::new(
                    r#"(?i)(?:\b(?:nick(?:name)?|query|search(?:_term)?)\s*=\s*|\b(?:search|query)[^'"]{0,48})['"][^'"]*['"]"#,
                )
                .expect("static peer-text regex")
            })
            .replace_all(&value, |caps: &Captures<'_>| {
                format!("<text:{}>", pseudonym(&caps[0]))
            })
            .into_owned();
        // A path is directory components, which may hold spaces, then a last
        // component that only takes another space-separated word when it has
        // an extension, so the words after a path are left readable. A
        // component may hold a `(...)` group (`Program Files (x86)`), while a
        // lone `)` closes the bracket the path sits in. A literal `\n`, `\r`
        // or `\t` is a line break escaped by a `Debug` format, not part of
        // the path.
        if !keep_paths {
            value = WINDOWS_PATH
                .get_or_init(|| {
                    let part = r#"(?:[^\s\\/,;()"']|\([^\s\\/,;()"']*\))"#;
                    Regex::new(&format!(
                        r"(?i)(^|\\[nrt]|\W)([A-Z]:[\\/]+(?:{part}+(?:\x20+{part}+)*[\\/]+)*(?:{part}+(?:\x20+{part}+\.{part}+)*)?)"
                    ))
                    .expect("static Windows path regex")
                })
                .replace_all(&value, |caps: &Captures<'_>| {
                    format!("{}<path:{}>", &caps[1], pseudonym(&caps[2]))
                })
                .into_owned();
            // The leading `/` must follow a delimiter, never a word char or
            // another `/`, so URLs, ed2k:// links and ratios like 3/4 survive.
            // A colon counts only when it does not follow another, so IPv6
            // prefixes like `::/0` survive too. `file://` keeps its scheme, and
            // an HTTP request line (`GET /x HTTP/1.1`) keeps its target.
            value = UNIX_PATH
                .get_or_init(|| {
                    let part = r#"(?:[^\s\\/,;()"']|\([^\s\\/,;()"']*\))"#;
                    let last = format!(r"{part}+(?:\x20+{part}+\.{part}+)*");
                    Regex::new(&format!(
                        r#"(\b(?:GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS)\x20+/\S*\x20+HTTP/)|(^:?|[\s=(\[{{<"'`,]|[^:]:|\\[nrt]|(?i:file://))(/(?:(?:{part}+(?:\x20+{part}+)*/+)+(?:{last})?|{last}))"#
                    ))
                    .expect("static Unix path regex")
                })
                .replace_all(&value, |caps: &Captures<'_>| {
                    if caps.get(1).is_some() {
                        return caps[0].to_owned();
                    }
                    format!("{}<path:{}>", &caps[2], pseudonym(&caps[3]))
                })
                .into_owned();
        }
        value = replace_regex(value, &HEX_ID, r"(?i)\b[0-9a-f]{32,128}\b", "id");
        value = IPV6
            .get_or_init(|| {
                Regex::new(r"(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}").expect("static IPv6 regex")
            })
            .replace_all(&value, |caps: &Captures<'_>| {
                let whole = caps.get(0).expect("group 0 always matches");
                let candidate = whole.as_str();
                // `b::` and `::` are valid addresses, and every Rust path
                // (`ember_lib::network`) is full of them. An address never
                // runs into an identifier, so one that does is not one.
                let word = |c: char| c.is_alphanumeric() || c == '_';
                let joined = value[..whole.start()].chars().next_back().is_some_and(word)
                    || value[whole.end()..].chars().next().is_some_and(word);
                if !joined && candidate.parse::<std::net::Ipv6Addr>().is_ok() {
                    format!("<ip:{}>", pseudonym(candidate))
                } else {
                    candidate.to_string()
                }
            })
            .into_owned();
        value = IPV4
            .get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap())
            .replace_all(&value, |caps: &Captures<'_>| {
                let candidate = &caps[0];
                if candidate.parse::<std::net::Ipv4Addr>().is_ok() {
                    format!("<ip:{}>", pseudonym(candidate))
                } else {
                    candidate.to_string()
                }
            })
            .into_owned();
        let mut value = value.replace(['\r', '\n'], "\\n");
        if had_newline {
            value.push('\n');
        }
        value
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn normal_log_snapshot_contains_no_raw_privacy_canaries() {
            let ip = "198.51.100.77";
            let hash = "0123456789abcdef0123456789abcdef";
            let path = r"C:\Users\Canary Name\private\secret-file.bin";
            let line = format!(
                "peer={ip}:4662 hash={hash} path={path}, nick='Canary Nick' query=\"rare term\"\n"
            );
            let redacted = redact_normal_log(&line);
            assert!(!redacted.contains(ip));
            assert!(!redacted.contains(hash));
            assert!(!redacted.contains(path));
            assert!(!redacted.contains("Canary Nick"));
            assert!(!redacted.contains("rare term"));
            assert!(redacted.contains("<ip:"));
            assert!(redacted.contains("<id:"));
            assert!(redacted.contains("<path:"));
        }

        #[test]
        fn rust_paths_are_not_read_as_ipv6_addresses() {
            for line in [
                "INFO ember_lib::network::ed2k::multi_source: Ember binding ok",
                "ember_lib::storage::known_files: Saved 2915 known files",
                "ember_lib::network::ember::dht::engine: cycle done",
                "std::io::Error",
            ] {
                assert_eq!(redact_normal_log(line), line);
            }
        }

        #[test]
        fn ipv6_addresses_are_still_redacted() {
            for (line, addr) in [
                ("peer [2001:db8::1]:4662 connected", "2001:db8::1"),
                ("bound to ::1 port 4662", "::1"),
                ("from fe80::1%eth0", "fe80::1"),
                ("addr=2001:db8:85a3::8a2e:370:7334", "2001:db8:85a3::8a2e:370:7334"),
            ] {
                let redacted = redact_normal_log(line);
                assert!(!redacted.contains(addr), "{line} -> {redacted}");
                assert!(redacted.contains("<ip:"), "{line} -> {redacted}");
            }
        }

        /// emberd's console names the folders its operator has to fix, and
        /// still hides who was talked to.
        #[test]
        fn the_operator_console_keeps_paths_and_hides_addresses() {
            let line = "Could not create /srv/downloads/Downloads: Permission denied, peer 203.0.113.7";
            let shown = redact_log(line, true);
            assert!(shown.contains("/srv/downloads/Downloads"), "{shown}");
            assert!(!shown.contains("203.0.113.7") && shown.contains("<ip:"), "{shown}");
            assert!(!redact_normal_log(line).contains("/srv/downloads"), "the log file still hides it");
        }

        /// Who tried a password is shown on emberd's console alone, and
        /// nothing else said there shows an address.
        #[test]
        fn only_the_console_names_who_used_the_web_interface() {
            #[derive(Clone, Default)]
            struct Kept(std::sync::Arc<parking_lot::Mutex<Vec<u8>>>);
            impl Write for Kept {
                fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                    self.0.lock().extend_from_slice(bytes);
                    Ok(bytes.len())
                }
                fn flush(&mut self) -> io::Result<()> {
                    Ok(())
                }
            }
            impl<'a> MakeWriter<'a> for Kept {
                type Writer = Kept;
                fn make_writer(&'a self) -> Kept {
                    self.clone()
                }
            }
            use tracing_subscriber::{fmt, layer::SubscriberExt};
            let (console, file) = (Kept::default(), Kept::default());
            let to_console = PrivacyMakeWriter::keeping_paths(console.clone(), false);
            let to_file = PrivacyMakeWriter::new(file.clone(), false);
            let subscriber = tracing_subscriber::registry()
                .with(fmt::layer().with_ansi(false).with_writer(to_console))
                .with(fmt::layer().with_ansi(false).with_writer(to_file));
            tracing::subscriber::with_default(subscriber, || {
                tracing::warn!(target: ACCESS_TARGET, "A wrong password from 203.0.113.7");
                tracing::warn!("A peer at 198.51.100.77");
            });
            let text = |kept: &Kept| String::from_utf8(kept.0.lock().clone()).unwrap();
            assert!(text(&console).contains("203.0.113.7"), "{}", text(&console));
            assert!(!text(&console).contains("198.51.100.77"));
            assert!(!text(&file).contains("203.0.113.7") && text(&file).contains("<ip:"));
        }

        #[cfg(feature = "server")]
        #[test]
        fn a_days_log_stops_at_its_limit_and_the_next_starts_afresh() {
            let mut log = DailyLimit::new(Vec::new(), 30, 12);
            log.write_on(log.day, b"ten bytes\n").unwrap();
            log.write_on(log.day, b"ten more..\n").unwrap();
            log.write_on(log.day, b"dropped\n").unwrap();
            let text = String::from_utf8(log.inner.clone()).unwrap();
            assert!(text.starts_with("ten bytes\nThe log is full") && !text.contains("dropped"), "{text}");
            log.write_on(log.day + 1, b"tomorrow\n").unwrap();
            assert!(String::from_utf8(log.inner.clone()).unwrap().ends_with("tomorrow\n"));
        }

        #[test]
        fn unix_paths_are_redacted() {
            for path in [
                "/home/canary/Downloads/secret-file.bin",
                "/Users/canary/Library/Application Support/Ember",
                "/media/canary/USB/file.iso",
                "/mnt/data/share",
                "/tmp/.mount_EmberAbC123/usr/bin/ember",
                "/tmp",
            ] {
                for line in [
                    format!("path={path}"),
                    format!("opening {path}"),
                    format!("failed to open \"{path}\": denied"),
                    format!("dir ({path}) missing"),
                    format!("{path}, retrying"),
                ] {
                    let redacted = redact_normal_log(&line);
                    assert!(!redacted.contains(path), "{line} -> {redacted}");
                    assert!(redacted.contains("<path:"), "{line} -> {redacted}");
                }
            }
            assert_eq!(
                redact_normal_log("C:/Users/canary/file.bin").matches("<path:").count(),
                1
            );
        }

        #[test]
        fn non_paths_with_slashes_are_left_alone() {
            for line in [
                "GET https://example.com/api/v1/nodes.dat failed",
                "url=http://host/path?q=1",
                "link ed2k://|file|name.bin|1024|0123|/ queued",
                "link ed2k://|server|example.org|4661|/",
                "ratio 3/4 reached",
                "rate 12 KB/s, peers 3 / 5",
                "tcp/udp relay and/or direct",
                "GET /api/v1/status HTTP/1.1",
                "\"POST /announce?info=1 HTTP/1.0\" took 3 ms",
                "see https://example.com/a: ok",
            ] {
                assert_eq!(redact_normal_log(line), line);
            }
        }

        /// Only a real HTTP request line keeps its target; a path after an
        /// uppercase verb anywhere else is a path.
        #[test]
        fn a_path_after_an_http_verb_is_redacted_outside_a_request_line() {
            for line in [
                "DELETE /home/canary/secret.bin failed",
                "GET /home/canary/secret.bin 200",
                "PUT /Users/canary/Library/x.db, retrying",
                "request HEAD /home/canary/a.bin, then DELETE /home/canary/b.bin",
            ] {
                let redacted = redact_normal_log(line);
                assert!(!redacted.contains("canary"), "{line} -> {redacted}");
                assert!(redacted.contains("<path:"), "{line} -> {redacted}");
            }
        }

        #[test]
        fn ipv6_prefixes_are_not_paths() {
            for line in [
                "route ::/0 via gateway",
                "allowed 2001:db8::/32 and fe80::/10",
                "prefix=::/0",
            ] {
                let redacted = redact_normal_log(line);
                assert!(!redacted.contains("<path:"), "{line} -> {redacted}");
            }
            assert!(redact_normal_log("missing:/home/canary/share").contains(":<path:"));
        }

        #[test]
        fn paths_after_a_line_break_are_redacted() {
            for (line, path) in [
                (r"read failed:\n/home/canary/secret.bin", "/home/canary/secret.bin"),
                (r"error=\r/home/canary/secret.bin", "/home/canary/secret.bin"),
                (r"tab\t/home/canary/secret.bin", "/home/canary/secret.bin"),
                ("read failed:\n/home/canary/secret.bin", "/home/canary/secret.bin"),
                (r"read failed:\nC:\Users\canary\secret.bin", r"C:\Users\canary\secret.bin"),
                ("read failed:\nC:\\Users\\canary\\secret.bin", r"C:\Users\canary\secret.bin"),
                (r#"path="C:\\Users\\canary\\secret.bin""#, r"Users\\canary"),
            ] {
                let redacted = redact_normal_log(line);
                assert!(!redacted.contains(path), "{line} -> {redacted}");
                assert!(!redacted.contains("canary"), "{line} -> {redacted}");
                assert!(redacted.contains("<path:"), "{line} -> {redacted}");
                assert!(!redacted.contains('\n'), "{line} -> {redacted}");
            }
            assert!(redact_normal_log("failed:\n/home/canary/x")
                .starts_with(r"failed:\n<path:"));
        }

        #[test]
        fn file_urls_and_colon_prefixed_paths_are_redacted() {
            let redacted = redact_normal_log("opening file:///home/canary/secret.bin now");
            assert!(redacted.starts_with("opening file://<path:"), "{redacted}");
            assert!(redacted.ends_with("> now"), "{redacted}");
            assert!(!redacted.contains("canary"), "{redacted}");

            let redacted = redact_normal_log("file:///C:/Users/canary/secret.bin");
            assert!(!redacted.contains("canary"), "{redacted}");

            for line in ["path:/home/canary/share", "missing:/home/canary/share"] {
                let redacted = redact_normal_log(line);
                assert!(!redacted.contains("canary"), "{line} -> {redacted}");
                assert!(redacted.contains(":<path:"), "{line} -> {redacted}");
            }
        }

        #[test]
        fn the_words_after_a_path_stay_readable() {
            for (line, tail) in [
                ("opening /home/canary/secret.bin for upload", " for upload"),
                (r"opening C:\Users\canary\secret.bin for upload", " for upload"),
                ("moved /home/canary/a.bin and retried", " and retried"),
                ("scan /Users/canary/Library/Application Support/Ember done", " done"),
            ] {
                let redacted = redact_normal_log(line);
                assert!(!redacted.contains("canary"), "{line} -> {redacted}");
                assert!(redacted.ends_with(&format!(">{tail}")), "{line} -> {redacted}");
            }
            for line in [
                "opening /home/canary/My Secret.bin",
                r"opening C:\Users\canary\My Secret.bin",
                r"installed to C:\Program Files (x86)\canary\Ember",
            ] {
                let redacted = redact_normal_log(line);
                assert!(!redacted.contains("canary"), "{line} -> {redacted}");
                assert!(!redacted.contains("Secret"), "{line} -> {redacted}");
                assert!(!redacted.contains("x86"), "{line} -> {redacted}");
            }
        }

        #[test]
        fn peer_newlines_cannot_inject_log_records() {
            let redacted = redact_normal_log("nick='bad\nforged WARN record'\n");
            assert_eq!(redacted.matches('\n').count(), 1);
            assert!(!redacted.contains("forged WARN record"));
        }
    }
}

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Non-queuing resource guard for expensive IPC operations. A compromised
/// renderer cannot build an unbounded waiter backlog: concurrent attempts fail
/// immediately and the flag is released on every return/panic unwind.
#[derive(Debug)]
pub struct SingleFlightGuard<'a>(&'a AtomicBool);

impl Drop for SingleFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub fn try_begin_single_flight(flag: &AtomicBool) -> Option<SingleFlightGuard<'_>> {
    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| SingleFlightGuard(flag))
}

pub(crate) fn unique_tmp_path(final_path: &Path) -> PathBuf {
    use rand::RngCore;
    let mut random = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let pid = std::process::id();
    let parent = final_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = final_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    parent.join(format!(".{stem}.{pid}.{}.tmp", hex::encode(random)))
}

/// Delete what [`atomic_write`]s to `final_path` that never finished left beside
/// it: a crash mid-write leaves a temp file nothing looks for again. Only while
/// nothing in this process can be writing `final_path`. Blocking.
pub(crate) fn remove_unfinished_writes(final_path: &Path) {
    let (Some(parent), Some(name)) = (final_path.parent(), final_path.file_name().and_then(|n| n.to_str())) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    let prefix = format!(".{name}.");
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        // As `unique_tmp_path` names them: `.<name>.<pid>.<32 hex digits>.tmp`.
        let left_over = file_name
            .to_str()
            .and_then(|n| n.strip_prefix(&prefix)?.strip_suffix(".tmp")?.split_once('.'))
            .is_some_and(|(pid, random)| {
                !pid.is_empty()
                    && pid.bytes().all(|b| b.is_ascii_digit())
                    && random.len() == 32
                    && random.bytes().all(|b| b.is_ascii_hexdigit())
            });
        if left_over {
            match std::fs::remove_file(entry.path()) {
                Ok(()) => tracing::info!("Removed a file an interrupted save of {name} left behind"),
                Err(e) => tracing::warn!("Could not remove a file an interrupted save of {name} left behind: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod unfinished_write_tests {
    use super::*;

    #[test]
    fn only_what_an_interrupted_save_left_goes() {
        let dir = std::env::temp_dir().join(format!("ember-unfinished-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("store_ember.dat");
        let left = [unique_tmp_path(&store), unique_tmp_path(&store)];
        let kept = [
            store.clone(),
            dir.join("store_ember.dat.bak"),
            dir.join("store_ember.dat.partial"),
            dir.join(".store_ember.dat.notes.tmp"),
            unique_tmp_path(&dir.join("known.met")),
        ];
        for path in left.iter().chain(&kept) {
            std::fs::write(path, b"x").unwrap();
        }
        remove_unfinished_writes(&store);
        assert!(left.iter().all(|path| !path.exists()));
        assert!(kept.iter().all(|path| path.exists()));
        let _ = std::fs::remove_dir_all(dir);
    }
}

const DANGEROUS_EXTENSIONS: &[&str] = &[
    "exe",
    "bat",
    "cmd",
    "com",
    "scr",
    "pif",
    "msi",
    "msp",
    "mst",
    "cpl",
    "hta",
    "inf",
    "ins",
    "isp",
    "jse",
    "lnk",
    "reg",
    "rgs",
    "sct",
    "shb",
    "shs",
    "vbe",
    "vbs",
    "wsc",
    "wsf",
    "wsh",
    "ws",
    "ps1",
    "ps1xml",
    "ps2",
    "ps2xml",
    "psc1",
    "psc2",
    "psm1",
    "application",
    "gadget",
    "msh",
    "msh1",
    "msh2",
    "mshxml",
    "msh1xml",
    "msh2xml",
    "dll",
    "sys",
    "drv",
];

/// Render a fatal network error for display in the UI without leaking IP
/// addresses, file paths, or deep error-chain diagnostics. The full error is
/// still written to the tracing log for operators.
///
/// Kept conservative: a coded error naming only the causes the user can act
/// on, so it reaches the UI translated.
pub fn redact_fatal_error(err: &anyhow::Error) -> String {
    use crate::commands::errors::coded;
    // The first I/O error in the chain is the root cause worth naming.
    let kind = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map(std::io::Error::kind);
    match kind {
        Some(std::io::ErrorKind::AddrInUse) => coded(
            "network_stopped_port_in_use",
            "Ember's port is already in use by another program",
        ),
        Some(std::io::ErrorKind::PermissionDenied) => coded(
            "network_stopped_permission",
            "The system refused Ember access to the network",
        ),
        _ => coded("network_stopped", "The network service stopped"),
    }
}

/// Returns true if the file extension is potentially dangerous (executable).
pub fn is_dangerous_extension(filename: &str) -> bool {
    let path = Path::new(filename);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    if DANGEROUS_EXTENSIONS.contains(&ext.as_str()) {
        return true;
    }
    if let Some(inner_ext) = path.file_stem().and_then(|s| Path::new(s).extension()) {
        if DANGEROUS_EXTENSIONS.contains(&inner_ext.to_string_lossy().to_lowercase().as_str()) {
            return true;
        }
    }
    false
}

/// True for every IPv4 address that can never be a legitimate, globally
/// routable peer: loopback, RFC1918 private space, link-local, the
/// unspecified and limited-broadcast addresses, multicast, RFC1122 "this
/// network" (`0.0.0.0/8`), reserved class-E (`240.0.0.0/4`), RFC6598 CGNAT,
/// the RFC5737 documentation ranges, RFC2544 benchmarking, the RFC6890 IETF
/// protocol-assignment block (`192.0.0.0/24`) and the deprecated 6to4 relay
/// anycast prefix (`192.88.99.0/24`).
///
/// This is the single source of truth for "special-use" v4 classification;
/// `ip_filter` builds its `block_private` / always-reject split on top of it
/// (see [`is_lan_or_cgnat_v4`] and [`is_bogus_v4`]).
pub(crate) fn is_special_use_v4(v4: std::net::Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_this_network_v4(v4)
        || is_reserved_future_v4(v4)
        || is_shared_address(v4)
        || is_documentation_v4(v4)
        || is_benchmarking_v4(v4)
        || is_protocol_assignment_v4(v4)
        || is_6to4_relay_anycast_v4(v4)
}

/// RFC1918 private space, RFC3927 link-local, and RFC6598 CGNAT — the
/// "LAN-ish" addresses a user on a local/segmented network might legitimately
/// want to reach. These are the *only* special-use ranges gated behind the
/// `block_private_ips` setting; everything else in [`is_special_use_v4`] is
/// always unroutable (see [`is_bogus_v4`]).
pub(crate) fn is_lan_or_cgnat_v4(v4: std::net::Ipv4Addr) -> bool {
    v4.is_private() || v4.is_link_local() || is_shared_address(v4)
}

/// Special-use addresses that are *never* a valid public peer regardless of
/// any user setting (loopback, broadcast, multicast, `0.0.0.0/8`,
/// `240.0.0.0/4`, documentation / benchmarking / protocol / 6to4 blocks).
/// This is exactly [`is_special_use_v4`] minus the LAN ranges in
/// [`is_lan_or_cgnat_v4`], so it stays correct automatically as the
/// special-use set grows.
pub(crate) fn is_bogus_v4(v4: std::net::Ipv4Addr) -> bool {
    is_special_use_v4(v4) && !is_lan_or_cgnat_v4(v4)
}

/// RFC 1122 "this network" (0.0.0.0/8)
fn is_this_network_v4(v4: std::net::Ipv4Addr) -> bool {
    v4.octets()[0] == 0
}

/// Whether `ip`, a stored or caller-supplied peer address, names no host:
/// empty, or anywhere in `0.0.0.0/8`. Not just `0.0.0.0`: the rest of that
/// block is where relayed upload sessions are recorded, and an address taken
/// from one of those names nobody.
pub(crate) fn names_no_peer_address(ip: &str) -> bool {
    if ip.is_empty() {
        return true;
    }
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => is_this_network_v4(v4),
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(is_this_network_v4)
        }
        Err(_) => false,
    }
}

/// Reserved for future use / class E (240.0.0.0/4, includes 255.255.255.255)
fn is_reserved_future_v4(v4: std::net::Ipv4Addr) -> bool {
    v4.octets()[0] >= 240
}

/// RFC 6598 Carrier-Grade NAT shared address space (100.64.0.0/10)
fn is_shared_address(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

/// RFC 5737 documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
fn is_documentation_v4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
}

/// RFC 2544 benchmarking (198.18.0.0/15)
fn is_benchmarking_v4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 198 && (o[1] & 0xFE) == 18
}

/// RFC 6890 IETF protocol assignments (192.0.0.0/24)
fn is_protocol_assignment_v4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 192 && o[1] == 0 && o[2] == 0
}

/// RFC 7526 deprecated 6to4 relay anycast (192.88.99.0/24)
fn is_6to4_relay_anycast_v4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 192 && o[1] == 88 && o[2] == 99
}

pub(crate) fn is_private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_special_use_v4(v4),
        std::net::IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xFE00) == 0xFC00;
            let is_link_local = (segs[0] & 0xFFC0) == 0xFE80;
            // RFC 3879: deprecated site-local fec0::/10, still routed on
            // some internal networks.
            let is_site_local = (segs[0] & 0xFFC0) == 0xFEC0;
            // RFC 3849: 2001:db8::/32 documentation prefix
            let is_doc_v6 = segs[0] == 0x2001 && segs[1] == 0x0DB8;
            // RFC 8215: 64:ff9b:1::/48, NAT64 for local use only.
            let is_local_nat64 = segs[0] == 0x0064 && segs[1] == 0xFF9B && segs[2] == 0x0001;
            if is_ula || is_link_local || is_site_local || is_doc_v6 || is_local_nat64 {
                return true;
            }
            embedded_v4(segs).iter().any(|v4| is_special_use_v4(*v4))
        }
    }
}

/// The IPv4 addresses an IPv6 address carries and hands on to, for the forms
/// that do: v4-mapped `::ffff:a.b.c.d`, v4-compatible `::a.b.c.d`, well-known
/// NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, and Teredo `2001::/32` (its server,
/// and its client stored inverted). Each reaches the IPv4 address it names, so
/// a private one inside is as private as the IPv4 itself.
fn embedded_v4(segs: [u16; 8]) -> Vec<std::net::Ipv4Addr> {
    let v4 = |hi: u16, lo: u16| {
        std::net::Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
    };
    let mut out = Vec::new();
    let mapped = segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xFFFF;
    // `::` and `::1` are handled by the caller; anything else in `::/96` is
    // the deprecated v4-compatible form.
    let compatible = segs[0..6] == [0, 0, 0, 0, 0, 0];
    let nat64 = segs[0..6] == [0x0064, 0xFF9B, 0, 0, 0, 0];
    if mapped || compatible || nat64 {
        out.push(v4(segs[6], segs[7]));
    }
    if segs[0] == 0x2002 {
        out.push(v4(segs[1], segs[2]));
    }
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        out.push(v4(segs[2], segs[3]));
        out.push(v4(!segs[6], !segs[7]));
    }
    out
}

/// Maximum URL length accepted by [`validate_fetch_url`]. RFC 7230 doesn't
/// pin a hard limit, but mainstream HTTP servers and clients struggle past
/// ~8 KB; 2048 fits every documented bootstrap / ipfilter source comfortably
/// while rejecting pathological inputs early before the DNS / TLS round trip.
pub const MAX_FETCH_URL_LEN: usize = 2048;

/// Validate a URL for safe fetching. Blocks non-HTTP schemes and private IPs.
/// Also resolves hostnames and returns the validated (host, resolved_addrs) pair
/// so callers can pin DNS with `reqwest::Client::builder().resolve()`,
/// preventing TOCTOU DNS rebinding attacks.
///
/// HTTPS-only by design: every default URL we ship (nodes.dat, ipfilter)
/// is already https, and accepting plaintext http would expose the
/// downloaded payload to trivial network tampering even with DNS pinning
/// (the pin only proves *which* host you reached, not that the bytes
/// weren't modified in flight). Users who paste a custom http:// URL
/// into the IP filter import field get a clear "https only" error.
#[cfg(test)]
fn parse_fetch_url(url: &str) -> Result<(String, String, u16), String> {
    parse_fetch_url_with(url, false)
}

/// [`parse_fetch_url`], also accepting `http://` when `allow_http` is set.
///
/// For ed2k web sources only: eMule's `s=` links are commonly plain HTTP, and
/// what comes back is checked against the file's MD4 part hashes and AICH tree
/// before it is used or shared, so a tampered byte is caught and re-fetched
/// rather than trusted. Every other caller keeps HTTPS-only.
pub fn parse_fetch_url_with(url: &str, allow_http: bool) -> Result<(String, String, u16), String> {
    let url = url.trim();
    if url.is_empty() {
        return Err("URL is empty".into());
    }
    if url.len() > MAX_FETCH_URL_LEN {
        return Err(format!("URL exceeds {MAX_FETCH_URL_LEN} bytes",));
    }
    // Reject anything that even looks like userinfo, before parsing. Splitting
    // on a literal "://" misses the forms the url crate still accepts for
    // special schemes — `https:user:pass@host/` and `https:/\/\user@host/` both
    // resolve to `host` — which would let `https:trusted.example@attacker.tld/`
    // read as the trusted host while fetching from the attacker. Skip the
    // scheme, then any run of slashes or backslashes, and inspect what is left
    // up to the path/query/fragment.
    let raw_authority = url
        .split_once(':')
        .map(|(_, rest)| rest.trim_start_matches(['/', '\\']))
        .unwrap_or(url)
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or_default();
    if raw_authority.contains('@') {
        return Err("URLs with userinfo (user:pass@host) are not allowed".into());
    }
    let parsed = reqwest::Url::parse(url).map_err(|error| format!("Invalid URL: {error}"))?;
    let scheme_ok = parsed.scheme() == "https" || (allow_http && parsed.scheme() == "http");
    if !scheme_ok {
        return Err(if allow_http {
            "Only http:// and https:// URLs are allowed".into()
        } else {
            "Only https:// URLs are allowed".into()
        });
    }
    // Belt and braces against any encoding the raw scan above does not model.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URLs with userinfo (user:pass@host) are not allowed".into());
    }
    // `host_str()` keeps the brackets on an IPv6 literal, which would defeat the
    // `Ipv6Addr` parses the private-address checks depend on. Take the parsed
    // host so those checks see a bare address.
    let host = match parsed.host() {
        Some(url::Host::Ipv6(addr)) => addr.to_string(),
        _ => parsed
            .host_str()
            .ok_or_else(|| "URL has no host".to_string())?
            .to_string(),
    };
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "URL has no usable port".to_string())?;
    Ok((parsed.to_string(), host, port))
}

pub async fn validate_fetch_url(
    url: &str,
) -> Result<(String, String, Vec<std::net::SocketAddr>), String> {
    validate_fetch_url_with(url, false).await
}

/// In every error of [`validate_fetch_url_with`] over a private address.
pub const PRIVATE_ADDRESS_BLOCKED: &str = "private/loopback address";

/// [`validate_fetch_url`] with [`parse_fetch_url_with`]'s scheme rule.
pub async fn validate_fetch_url_with(
    url: &str,
    allow_http: bool,
) -> Result<(String, String, Vec<std::net::SocketAddr>), String> {
    // Parse once through `Url` so the normalized/punycode host is the exact
    // value used for DNS lookup, reqwest's resolver pin, and the final request.
    // Raw Unicode hostnames otherwise validate one key and connect under a
    // different IDNA key, bypassing DNS pinning.
    let (normalized_url, host, url_port) = parse_fetch_url_with(url, allow_http)?;
    if host == "localhost" {
        return Err("URLs pointing to private/loopback addresses are blocked".into());
    }

    if let Ok(ipv4) = host.parse::<std::net::Ipv4Addr>() {
        if is_special_use_v4(ipv4) {
            return Err("URLs pointing to private/loopback addresses are blocked".into());
        }
    }

    if let Ok(ipv6) = host.parse::<std::net::Ipv6Addr>() {
        if is_private_ip(std::net::IpAddr::V6(ipv6)) {
            return Err("URLs pointing to private/loopback addresses are blocked".into());
        }
    }

    let mut resolved_addrs = Vec::new();

    if let Ok(ipv4) = host.parse::<std::net::Ipv4Addr>() {
        resolved_addrs.push(std::net::SocketAddr::new(
            std::net::IpAddr::V4(ipv4),
            url_port,
        ));
    } else if let Ok(ipv6) = host.parse::<std::net::Ipv6Addr>() {
        resolved_addrs.push(std::net::SocketAddr::new(
            std::net::IpAddr::V6(ipv6),
            url_port,
        ));
    } else {
        // `spawn_blocking(ToSocketAddrs)` cannot be cancelled: a resolver
        // that accepts queries but never answers leaves a blocking worker
        // occupied after every caller timeout. Use Tokio's cancellable lookup
        // future with an explicit deadline instead.
        const DNS_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
        let addrs = tokio::time::timeout(
            DNS_LOOKUP_TIMEOUT,
            crate::net_bind::lookup_host((host.as_str(), url_port)),
        )
        .await
        .map_err(|_| "DNS lookup timed out".to_string())?
        .map_err(|e| format!("DNS lookup failed: {e}"))?
        .collect::<Vec<_>>();
        if addrs.is_empty() {
            return Err("URL hostname could not be resolved".into());
        }
        for addr in &addrs {
            if is_private_ip(addr.ip()) {
                return Err("URL hostname resolves to a private/loopback address".into());
            }
        }
        resolved_addrs = addrs
            .iter()
            .map(|a| std::net::SocketAddr::new(a.ip(), url_port))
            .collect();
    }

    Ok((normalized_url, host, resolved_addrs))
}

/// Build a reqwest client that pins DNS to pre-validated addresses,
/// preventing TOCTOU DNS rebinding attacks.
///
/// Auto-redirects are DISABLED on purpose. reqwest's `resolve` map only
/// pins the *original* host, so its built-in redirect follower would
/// resolve any redirect target host through normal DNS — letting a
/// malicious `Location: https://169.254.169.254/…` (or an internal
/// hostname) sail straight past the private-IP checks in
/// [`validate_fetch_url`]. Callers must follow redirects via
/// [`fetch_pinned_get`], which re-validates every hop.
pub fn build_pinned_client(
    host: &str,
    addrs: &[std::net::SocketAddr],
) -> Result<reqwest::Client, String> {
    // Hard per-request ceiling. Bootstrap downloads should be small
    // and fast; anything over a minute is already failing.
    build_pinned_client_with(host, addrs, |builder| builder.timeout(std::time::Duration::from_secs(60)))
}

/// [`build_pinned_client`] for a file of some megabytes, which can take longer
/// than a minute on a slow line: it ends when nothing arrives for a while.
fn build_pinned_download_client(
    host: &str,
    addrs: &[std::net::SocketAddr],
) -> Result<reqwest::Client, String> {
    build_pinned_client_with(host, addrs, |builder| builder.read_timeout(std::time::Duration::from_secs(30)))
}

fn build_pinned_client_with(
    host: &str,
    addrs: &[std::net::SocketAddr],
    limit: impl FnOnce(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
) -> Result<reqwest::Client, String> {
    let builder = crate::net_bind::http_client()
        .map_err(|e| e.to_string())?
        // Keep these guarantees on the client itself, not just in
        // `validate_fetch_url`: callers can reuse this client for more than
        // the originally validated request, and reqwest otherwise accepts
        // plaintext URLs and environment/system proxy configuration.
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(15))
        .resolve_to_addrs(host, &ipv4_first(addrs));
    limit(builder)
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))
}

/// `addrs` with IPv4 first, for a pinned client's override list.
///
/// One `resolve` call per address kept only the last, since each replaces the
/// host's override: a single address with no fallback, and an IPv6 one
/// whenever the resolver listed it last. The rendezvous binds punch and
/// presence registrations to the IPv4 address they sign, and refused every
/// one arriving over IPv6. The connector races the rest after the first
/// address's family, so IPv4 first keeps those routes on IPv4 and still
/// falls back to IPv6 when IPv4 does not connect.
fn ipv4_first(addrs: &[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> {
    let mut ordered = addrs.to_vec();
    ordered.sort_by_key(|addr| addr.is_ipv6());
    ordered
}

/// [`build_pinned_client`] for an ed2k web source: plain HTTP allowed (see
/// [`parse_fetch_url_with`]), and no ceiling on the whole request — a range of
/// a large file can take as long as the link is slow — but a read that stalls
/// for `idle` ends it.
pub fn build_pinned_web_source_client(
    host: &str,
    addrs: &[std::net::SocketAddr],
    user_agent: &str,
    idle: std::time::Duration,
) -> Result<reqwest::Client, String> {
    let mut builder = crate::net_bind::http_client()
        .map_err(|e| e.to_string())?
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(15))
        .read_timeout(idle)
        .user_agent(user_agent);
    builder = builder.resolve_to_addrs(host, &ipv4_first(addrs));
    builder
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))
}

/// Maximum number of HTTP redirects [`fetch_pinned_get`] will follow before
/// giving up. Generous enough for real hosting platforms (e.g. a
/// `releases/download` → CDN hop) without enabling redirect loops.
const MAX_FETCH_REDIRECTS: usize = 5;

/// GET a URL with full SSRF protection across redirects.
///
/// Every hop — the initial URL and each `Location` target — is run through
/// [`validate_fetch_url`] (https-only, no userinfo, DNS resolved, private/
/// loopback/link-local addresses rejected) and fetched through a freshly
/// DNS-pinned client. This closes the redirect-bypass hole that a single
/// up-front validation + auto-following client would leave open.
///
/// Returns the final non-redirect [`reqwest::Response`]; the caller is
/// responsible for status checks (`error_for_status`) and body/size limits.
pub async fn fetch_pinned_get(initial_url: &str) -> Result<reqwest::Response, String> {
    fetch_pinned_with(initial_url, build_pinned_client).await
}

/// [`fetch_pinned_get`] for a file that may take longer than a minute. Nothing
/// limits the whole of it, only a stall, so the caller must.
pub async fn fetch_pinned_download(initial_url: &str) -> Result<reqwest::Response, String> {
    fetch_pinned_with(initial_url, build_pinned_download_client).await
}

async fn fetch_pinned_with(
    initial_url: &str,
    build_client: fn(&str, &[std::net::SocketAddr]) -> Result<reqwest::Client, String>,
) -> Result<reqwest::Response, String> {
    let mut current = initial_url.to_string();
    for _ in 0..=MAX_FETCH_REDIRECTS {
        let (validated_url, host, resolved_addrs) = validate_fetch_url(&current).await?;
        let client = build_client(&host, &resolved_addrs)?;
        let resp = client
            .get(&validated_url)
            .send()
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?;

        if resp.status().is_redirection() {
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "Redirect response had no usable Location header".to_string())?;
            // Resolve relative redirects against the URL we just fetched.
            let base = reqwest::Url::parse(&validated_url)
                .map_err(|e| format!("Could not parse request URL: {e}"))?;
            let next = base
                .join(location)
                .map_err(|e| format!("Invalid redirect target: {e}"))?;
            current = next.to_string();
            continue;
        }

        return Ok(resp);
    }
    Err(format!(
        "Too many redirects (more than {MAX_FETCH_REDIRECTS})"
    ))
}

/// Check whether a canonical path is within one of the allowed directories.
pub fn is_path_within_dirs(canonical: &Path, allowed_dirs: &[String]) -> bool {
    allowed_dirs
        .iter()
        .any(|dir| match std::fs::canonicalize(dir) {
            Ok(canon_dir) => {
                // Refuse a containment match against a filesystem root (e.g.
                // "C:\" or "/"): every path on the volume `starts_with` it, so
                // a root entry in `allowed_dirs` would authorise the entire
                // disk for open/delete/collection operations. This mirrors the
                // bare-drive guard in `path_matches_dir`. A concrete shared
                // folder always has a parent component.
                if canon_dir.parent().is_none() {
                    tracing::warn!(
                        "Ignoring filesystem-root allowed dir {dir:?} in containment check"
                    );
                    return false;
                }
                canonical.starts_with(&canon_dir)
            }
            Err(e) => {
                tracing::debug!("Skipping non-canonicalizable allowed dir {dir:?}: {e}");
                false
            }
        })
}

fn normalize_match_path(path: &str) -> String {
    // Strip Windows' extended-length prefix first. Folders chosen through the
    // picker are stored `canonicalize`d and so always carry it, while the keys
    // these paths are matched against come from `normalize_path_key`, which
    // strips it — so `\\?\C:\Media` normalized to `?/c:/media` and matched
    // nothing at all. Per-file share and priority intents for any
    // picker-added folder therefore survived that folder's removal, and were
    // silently re-applied if it was ever added back: most visibly, a file the
    // user had since re-shared got unshared again.
    let path = match path.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => path.strip_prefix(r"\\?\").unwrap_or(path).to_string(),
    };
    let replaced = path.replace('\\', "/");
    let parts: Vec<&str> = replaced.split('/').filter(|s| !s.is_empty()).collect();
    let mut resolved = Vec::new();
    for part in parts {
        if part == "." {
            continue;
        } else if part == ".." {
            resolved.pop();
        } else {
            resolved.push(part);
        }
    }
    let joined = resolved.join("/");
    if cfg!(target_os = "windows") {
        joined.to_lowercase()
    } else {
        joined
    }
}

/// Returns true when `path` is the same as `dir` or is nested beneath it,
/// using path-segment boundaries instead of raw string prefix matching.
///
/// Refuses match when `dir` resolves to a filesystem root (POSIX `/` →
/// empty string; Windows `C:\` → bare drive letter like `"c:"`).  A
/// bare-drive-letter prefix would otherwise match every path on the
/// volume — for example `unshare_folder("C:\\")` would flip
/// `shared = false` on every indexed file. Callers should pass concrete
/// folder paths; matching against a root is almost certainly a bug or a
/// malicious request and is rejected here as defense in depth.
pub fn path_matches_dir(path: &str, dir: &str) -> bool {
    let normalized_path = normalize_match_path(path);
    let normalized_dir = normalize_match_path(dir);
    if normalized_dir.is_empty() {
        return false;
    }
    if is_bare_drive_letter(&normalized_dir) {
        return false;
    }
    normalized_path == normalized_dir
        || normalized_path.starts_with(&(normalized_dir.clone() + "/"))
}

/// True for a UNC share (`\\server\share`, `//server/share`, `\\?\UNC\…`) or
/// any other `\\` or NT-namespace (`\??\`) path that does not name a local
/// drive letter.
///
/// Merely resolving such a path makes Windows connect to the server over SMB
/// and offer the user's NTLM credentials, so nothing a renderer or a link
/// supplies may get Ember to touch one unchecked.
pub(crate) fn is_network_path(path: &str) -> bool {
    let normalized = path.trim().replace('/', "\\");
    // The standard library hands `\??\` to Windows untouched, and
    // `\??\UNC\server\share` reaches the share as surely as `\\?\UNC\` does.
    let rest = match normalized.strip_prefix(r"\??\") {
        Some(device) => Some(device),
        None => normalized.strip_prefix(r"\\").map(|rest| {
            rest.strip_prefix(r"?\")
                .or_else(|| rest.strip_prefix(r".\"))
                .unwrap_or(rest)
        }),
    };
    let Some(device) = rest else {
        return false;
    };
    // Windows collapses `..` in a `\\.\` path before resolving it, so
    // `\\.\C:\..\UNC\server\share` climbs off the drive onto a share.
    if device.split('\\').any(|component| component.trim() == "..") {
        return true;
    }
    let names_local_drive = |device: &str| {
        let bytes = device.as_bytes();
        bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
    };
    // A plain `\\` path is a share whatever it names: `\\C:\x` is server "C:".
    let is_device_path = normalized.starts_with(r"\??\")
        || normalized.starts_with(r"\\?\")
        || normalized.starts_with(r"\\.\");
    !(is_device_path && names_local_drive(device))
}

/// `path` is `dir` or lies inside it, compared component by component so a
/// drive root contains what is on it.
///
/// For callers whose `dir` is a folder the user deliberately shared — a whole
/// drive included — taken from the stored shared list or approved roots, and
/// need to know what falls under it. [`path_matches_dir`] refuses a bare drive
/// on purpose, as a guard against a request naming a root; using it there made
/// every containment test against a shared drive answer "no". A `dir` that
/// arrives in a request must be matched against the stored list first, or
/// stay on `path_matches_dir`.
///
/// `..` is resolved lexically and `\` is a separator on every platform, as in
/// [`path_matches_dir`], so `path` may itself be request input:
/// `D:\Share\..\Other` is not inside `D:\Share`.
pub fn path_within_dir(path: &str, dir: &str) -> bool {
    let parts = |value: &str| -> Vec<String> {
        let value = match value.strip_prefix(r"\\?\UNC\") {
            Some(rest) => format!(r"\\{rest}"),
            None => value.strip_prefix(r"\\?\").unwrap_or(value).to_string(),
        };
        let value = if cfg!(windows) {
            value
        } else {
            value.replace('\\', "/")
        };
        let mut out: Vec<String> = Vec::new();
        // Prefix and root components, which `..` never climbs past.
        let mut anchor = 0;
        for component in Path::new(&value).components() {
            match component {
                Component::CurDir => {}
                Component::ParentDir => {
                    if out.len() > anchor {
                        out.pop();
                    }
                }
                other => {
                    let part = other.as_os_str().to_string_lossy();
                    out.push(if cfg!(windows) {
                        part.to_lowercase()
                    } else {
                        part.into_owned()
                    });
                    if !matches!(other, Component::Normal(_)) {
                        anchor = out.len();
                    }
                }
            }
        }
        out
    };
    let dir = parts(dir);
    !dir.is_empty() && parts(path).starts_with(&dir)
}

/// `true` when the normalized path is a single segment ending in `:`
/// (e.g. `"c:"`), i.e. a Windows drive root with no path components.
fn is_bare_drive_letter(normalized: &str) -> bool {
    if normalized.contains('/') {
        return false;
    }
    let bytes = normalized.as_bytes();
    bytes.len() == 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()
}

/// Restrict file permissions to the current user only (platform-specific).
/// The checked form is used for security state so ACL failures are surfaced
/// rather than silently publishing sensitive bytes with inherited access.
pub fn restrict_file_permissions_checked(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if std::fs::metadata(path)?.is_dir() {
            0o700
        } else {
            0o600
        };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(target_os = "windows")]
    {
        restrict_windows_acl_atomic(path)?;
    }
    Ok(())
}

/// Restrict an already-opened object, avoiding a second pathname lookup after
/// filesystem policy has validated the handle.
///
/// On Windows the handle must carry both `WRITE_DAC` and `READ_CONTROL`, since
/// marking the DACL protected makes the write read the existing descriptor
/// first. `GENERIC_WRITE` supplies `READ_CONTROL` but never `WRITE_DAC`, so an
/// ordinary write handle is rejected with `ERROR_ACCESS_DENIED`.
pub fn restrict_open_file_permissions_checked(
    file: &std::fs::File,
    is_dir: bool,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(if is_dir {
            0o700
        } else {
            0o600
        }))?;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::Security::Authorization::{SetSecurityInfo, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{
            DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        };
        let acl = current_user_only_acl(is_dir)?;
        let status = unsafe {
            SetSecurityInfo(
                file.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl.as_ptr().cast(),
                std::ptr::null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn current_user_only_acl(is_dir: bool) -> std::io::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_ALL};
    use windows_sys::Win32::Security::{
        AddAccessAllowedAceEx, GetLengthSid, GetTokenInformation, InitializeAcl, TokenUser, ACL,
        ACL_REVISION, CONTAINER_INHERIT_ACE, OBJECT_INHERIT_ACE, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            let err = std::io::Error::last_os_error();
            let _ = CloseHandle(token);
            return Err(err);
        }
        let mut buffer = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        ) == 0
        {
            let err = std::io::Error::last_os_error();
            let _ = CloseHandle(token);
            return Err(err);
        }
        let token_user = &*(buffer.as_ptr() as *const TOKEN_USER);
        let sid = token_user.User.Sid;
        let sid_len = GetLengthSid(sid);
        let acl_bytes = std::mem::size_of::<ACL>()
            .saturating_add(8)
            .saturating_add(sid_len as usize)
            .saturating_add(64);
        let mut acl_buf = vec![0u8; acl_bytes];
        if InitializeAcl(acl_buf.as_mut_ptr().cast(), acl_bytes as u32, ACL_REVISION) == 0 {
            let err = std::io::Error::last_os_error();
            let _ = CloseHandle(token);
            return Err(err);
        }
        let ace_flags = if is_dir {
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        } else {
            0
        };
        if AddAccessAllowedAceEx(
            acl_buf.as_mut_ptr().cast(),
            ACL_REVISION,
            ace_flags,
            GENERIC_ALL,
            sid,
        ) == 0
        {
            let err = std::io::Error::last_os_error();
            let _ = CloseHandle(token);
            return Err(err);
        }
        let _ = CloseHandle(token);
        Ok(acl_buf)
    }
}

#[cfg(target_os = "windows")]
fn reparse_acl_refusal() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "refusing to apply an ACL through a reparse point",
    )
}

/// Apply a protected, current-user-only DACL, preferring a handle opened
/// without following a final reparse point.
///
/// `SetNamedSecurityInfoW` resolves its pathname argument at call time and
/// *does* traverse junctions, so a swap between the metadata lookup and the ACL
/// write could retarget the permissions change at an attacker-chosen object.
/// Opening once with `FILE_FLAG_OPEN_REPARSE_POINT` and writing the DACL to
/// that handle closes both the traversal and the race.
#[cfg(target_os = "windows")]
fn restrict_windows_acl_atomic(path: &Path) -> std::io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };

    // Attributes are served from the parent's directory entry, so they stay
    // readable even for an object whose own DACL grants nothing.
    let entry_attributes = match std::fs::symlink_metadata(path) {
        Ok(metadata) => Some(metadata.file_attributes()),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => None,
        Err(error) => return Err(error),
    };
    if entry_attributes.is_some_and(|attributes| attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0) {
        return Err(reparse_acl_refusal());
    }
    let hint_directory =
        entry_attributes.is_some_and(|attributes| attributes & FILE_ATTRIBUTE_DIRECTORY != 0);

    if restrict_windows_acl_by_handle(path, hint_directory)? {
        return Ok(());
    }
    // An object left with an empty DACL denies every handle open — including
    // the owner's WRITE_DAC — and that lockout is exactly what this helper
    // exists to repair. The pathname API is the only route the OS still honours
    // there, so fall back to it for an entry just read as a non-link. That read
    // does not pin the name the way a handle would, so this last resort keeps a
    // narrow swap window; it is confined to objects that already deny all
    // access, which in practice are our own files under our own app directory.
    let Some(attributes) = entry_attributes else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "cannot restrict an ACL on an object that permits neither an open nor an attribute read",
        ));
    };
    restrict_windows_acl_by_path(path, attributes & FILE_ATTRIBUTE_DIRECTORY != 0)
}

/// Write the DACL through a no-follow handle.
///
/// `Ok(false)` means no handle could be obtained at all because the object's
/// current DACL denies even its owner, which the caller repairs by pathname.
#[cfg(target_os = "windows")]
fn restrict_windows_acl_by_handle(path: &Path, hint_directory: bool) -> std::io::Result<bool> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    const WRITE_DAC_ACCESS: u32 = 0x0004_0000;
    // Marking the DACL protected makes `SetSecurityInfo` read the existing
    // descriptor before replacing it, so WRITE_DAC on its own is rejected with
    // ERROR_ACCESS_DENIED. The pathname API requested this for itself.
    const READ_CONTROL_ACCESS: u32 = 0x0002_0000;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);

    let open = |directory: bool, read_attributes: bool| -> std::io::Result<std::fs::File> {
        let mut access = WRITE_DAC_ACCESS | READ_CONTROL_ACCESS;
        if read_attributes {
            access |= FILE_READ_ATTRIBUTES;
        }
        let mut flags = FILE_FLAG_OPEN_REPARSE_POINT;
        if directory {
            flags |= FILE_FLAG_BACKUP_SEMANTICS;
        }
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { std::fs::File::from_raw_handle(handle as RawHandle) })
    };

    // Directories only open with BACKUP_SEMANTICS; files open either way. Try
    // the richest form first and degrade, since attribute access is a
    // convenience here but a lockout-repair must not depend on it.
    let mut opened = None;
    let mut first_error = None;
    for (directory, read_attributes) in [
        (hint_directory, true),
        (hint_directory, false),
        (!hint_directory, true),
        (!hint_directory, false),
    ] {
        match open(directory, read_attributes) {
            Ok(file) => {
                opened = Some((file, directory, read_attributes));
                break;
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    let Some((file, opened_as_directory, read_attributes)) = opened else {
        let error = first_error.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "could not open the target to restrict its ACL",
            )
        });
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            return Ok(false);
        }
        return Err(error);
    };

    let mut is_dir = opened_as_directory;
    if read_attributes {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), &mut info) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // The open never followed a final reparse point, so this rejects
        // applying an ACL *to* a link rather than through one.
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(reparse_acl_refusal());
        }
        is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    }
    restrict_open_file_permissions_checked(&file, is_dir).map(|()| true)
}

/// Last-resort DACL write by pathname, for an object no handle can be opened
/// against. Only reachable from [`restrict_windows_acl_atomic`] after the
/// directory entry has been confirmed to be a non-link.
#[cfg(target_os = "windows")]
fn restrict_windows_acl_by_path(path: &Path, is_dir: bool) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let acl = current_user_only_acl(is_dir)?;
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl.as_ptr().cast(),
            std::ptr::null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

pub fn restrict_file_permissions(path: &Path) {
    if let Err(error) = restrict_file_permissions_checked(path) {
        tracing::warn!(
            "Failed to restrict permissions on {}: {error}",
            path.display()
        );
    }
}

/// Where [`atomic_write`]'s Windows replace-fallback parks the existing
/// destination while it publishes the replacement.
fn interrupted_replace_backup_path(final_path: &Path) -> std::path::PathBuf {
    let mut name = final_path.file_name().unwrap_or_default().to_os_string();
    name.push(".ember-replace-bak");
    final_path.with_file_name(name)
}

/// Whether an interrupted atomic replace is still parked beside `final_path`.
///
/// [`recover_interrupted_replace`] restores such a backup whenever the
/// destination is absent, so one that is *still* parked after that call means
/// the restore itself failed. The file exists; it is merely unreachable right
/// now. Callers that would otherwise read absence as "first run" must not
/// mistake that for a fresh profile.
pub fn interrupted_replace_backup_exists(final_path: &Path) -> bool {
    interrupted_replace_backup_path(final_path).exists()
}

/// Restore a destination that a crash left parked by the replace-fallback.
///
/// The fallback renames the old file aside and then renames the replacement in.
/// A process death between those two steps leaves nothing at `final_path` and the
/// only copy under the backup name. Restoring is safe and unconditional-looking
/// but strictly guarded: it acts only when `final_path` is genuinely absent, so
/// it can never overwrite a good file with a stale one, and a leftover backup
/// beside an intact destination is simply removed.
///
/// Call this before *reading* a file whose absence is interpreted as "first run",
/// which is where the loss would otherwise be silent.
pub fn recover_interrupted_replace(final_path: &Path) {
    let backup = interrupted_replace_backup_path(final_path);
    if !backup.exists() {
        return;
    }
    if final_path.exists() {
        // The replacement landed; this is just an unreaped backup.
        let _ = std::fs::remove_file(&backup);
        return;
    }
    match std::fs::rename(&backup, final_path) {
        Ok(()) => tracing::warn!(
            "Restored {} from an interrupted atomic replace",
            final_path.display()
        ),
        Err(error) => tracing::error!(
            "Found an interrupted atomic replace for {} but could not restore it: {error}",
            final_path.display()
        ),
    }
}

/// Write data to `final_path` atomically: a unique temp file in the same
/// directory is created, fsynced, then renamed to the destination. On Unix
/// the parent directory is also fsynced so the rename survives crashes.
/// When `restrict` is true the temp file is created with 0600 on Unix or
/// has `restrict_file_permissions` applied on Windows before the rename,
/// so the final file is never world-readable between creation and chmod.
pub fn atomic_write(final_path: &Path, data: &[u8], restrict: bool) -> std::io::Result<()> {
    use std::io::Write;

    // Reclaim a backup an earlier interrupted replace left behind, before this
    // write creates a second one. Harmless when there is nothing to reclaim.
    recover_interrupted_replace(final_path);

    let (tmp, mut f) = {
        let mut opened = None;
        for _ in 0..32 {
            let candidate = unique_tmp_path(final_path);
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options
                    .mode(if restrict { 0o600 } else { 0o644 })
                    .custom_flags(libc::O_NOFOLLOW);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }
            match options.open(&candidate) {
                Ok(file) => {
                    opened = Some((candidate, file));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        opened.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "could not allocate random atomic-write temp file",
            )
        })?
    };
    if restrict {
        // `restrict_file_permissions_checked` re-opens no-follow with WRITE_DAC
        // internally. The write handle above deliberately does not request
        // WRITE_DAC, so applying the ACL to it directly would fail.
        if let Err(error) = restrict_file_permissions_checked(&tmp) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(error);
        }
    }
    if let Err(e) = f.write_all(data) {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = f.sync_all() {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);

    if let Err(e) = std::fs::rename(&tmp, final_path) {
        #[cfg(target_os = "windows")]
        {
            // Windows rejects rename-over-existing in some cases. The old
            // fallback deleted the destination outright and then retried the
            // rename — but if that retry also failed (AV lock, open handle),
            // the user's original file was already gone AND the temp was
            // removed, destroying data (identity.json, cryptkey.dat, etc.).
            //
            // Instead, move the existing destination aside first, publish the
            // replacement, and only then drop the backup. On any failure we
            // restore the original, so the destination is never lost.
            let _ = e;
            // Deterministic, not randomised: between the two renames below the
            // destination does not exist, and a process death in that window used
            // to leave the only copy under a pid-and-randomness derived name that
            // nothing ever looked for again. For `identity.json` that is silent
            // and unrecoverable — the next launch takes the `NotFound` path and
            // mints a fresh KAD id and user hash, discarding friendships and
            // upload credits. A fixed name is what lets
            // `recover_interrupted_replace` below find and restore it.
            let backup = interrupted_replace_backup_path(final_path);
            match std::fs::rename(final_path, &backup) {
                Ok(()) => {
                    if let Err(retry_err) = std::fs::rename(&tmp, final_path) {
                        // Publish failed — put the original back exactly where
                        // it was and report the error. The temp is cleaned up.
                        let _ = std::fs::rename(&backup, final_path);
                        let _ = std::fs::remove_file(&tmp);
                        return Err(retry_err);
                    }
                    let _ = std::fs::remove_file(&backup);
                }
                Err(_) => {
                    // Couldn't move the destination aside (locked, or it no
                    // longer exists). Retry the rename directly WITHOUT
                    // deleting anything: if it fails, the original is left
                    // intact rather than destroyed.
                    if let Err(retry_err) = std::fs::rename(&tmp, final_path) {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(retry_err);
                    }
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }

    // Best-effort durability for the rename itself by flushing the parent
    // directory's metadata. On Unix this is a plain directory fsync. On Windows
    // a directory handle must be opened with FILE_FLAG_BACKUP_SEMANTICS
    // (0x0200_0000) before `FlushFileBuffers` (std's `sync_all`) will accept it
    // — previously this step was skipped entirely on Windows, so a crash right
    // after the rename could lose the directory entry even though the file
    // contents were synced. Failures are non-fatal: the file data is already
    // durable from the `sync_all` above.
    if let Some(parent) = final_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        #[cfg(unix)]
        {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            if let Ok(dir) = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(parent)
            {
                let _ = dir.sync_all();
            }
        }
    }

    Ok(())
}

/// Back-compat: write a file with restricted perms atomically.
pub fn write_file_restricted(path: &Path, data: &[u8]) -> std::io::Result<()> {
    atomic_write(path, data, true)
}

/// Normalize and validate a trusted AICH master (40 hex chars). Empty input
/// yields `None`; malformed non-empty input is an error so callers fail closed.
pub fn parse_expected_aich(value: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(raw) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let normalized = raw.to_ascii_lowercase();
    if normalized.len() == 40 && normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(Some(normalized))
    } else {
        Err("Expected AICH must be a 40-character hexadecimal SHA-1 root")
    }
}

/// Normalize and validate an Ember content BLAKE3 digest (64 hex chars).
/// Empty input yields `None`; malformed non-empty input is an error so
/// callers fail closed rather than silently dropping the pin.
pub fn parse_ember_file_hash(value: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(raw) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let normalized = raw.to_ascii_lowercase();
    if normalized.len() == 64 && normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(Some(normalized))
    } else {
        Err("Ember file hash must be a 64-character hexadecimal BLAKE3 digest")
    }
}

/// Clean up log files older than the given number of days.
pub fn cleanup_old_logs(log_dir: &Path, max_age_days: u64) {
    let Ok(entries) = std::fs::read_dir(log_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !name.starts_with("ember.log.") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = modified.elapsed() {
                    if age.as_secs() > max_age_days * 86400 {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
        }
    }
}

/// Sanitize a filename received from the network to prevent path traversal attacks.
/// Removes directory separators, parent references (..), and null bytes.
/// Returns a safe filename that can be used for file creation.
pub fn sanitize_filename(name: &str) -> String {
    // Normalize: strip null bytes and convert Windows separators to Unix
    let name = name.replace('\0', "").replace('\\', "/");

    let path = Path::new(&name);
    let safe_name = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .next_back()
        .unwrap_or("unnamed_file");

    let safe = safe_name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() || is_invisible_or_bidi_control(c) => '_',
            c => c,
        })
        .collect::<String>();

    if safe.is_empty() || safe == "." || safe == ".." {
        return "unnamed_file".to_string();
    }

    let safe = shorten_file_name(&safe);
    if safe.is_empty() {
        return "unnamed_file".to_string();
    }

    // Prevent Windows reserved names (CON, PRN, AUX, NUL, COM0-9, LPT0-9).
    // This has to run last, on the trimmed and truncated name: Windows drops
    // trailing dots and spaces when it resolves a path, so "CON " names the
    // console device exactly as "CON" does. Comparing before the trim let the
    // trim produce the very name this check exists to prevent, and the result
    // reaches ShellExecute/Explorer through `open_with_default_app` and
    // `reveal_in_file_manager`, which do resolve device names.
    if is_reserved_windows_device_name(&safe) {
        // `COM1` padded with spaces to the limit has no room for the prefix.
        return shorten_file_name(&format!("_{safe}"));
    }

    safe
}

/// Longest file name [`sanitize_filename`] gives, in bytes: what Linux allows,
/// and never more than NTFS's 255 UTF-16 units.
const MAX_FILE_NAME_BYTES: usize = 255;

/// Extensions of two parts, kept whole when a name is shortened: without its
/// `.tar` a `.gz` is something else.
const COMPOUND_EXTENSIONS: &[&str] = &[
    ".part.met", ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz", ".tar.lzma",
];

/// `name` without trailing dots and spaces, cut to [`MAX_FILE_NAME_BYTES`] on
/// a character boundary. May be empty.
///
/// The cut comes out of the stem, so the file keeps its type. Cut from the
/// end, a peer's `<251 bytes>.exe<padding>.mp4` was offered as a video and
/// saved as a program, and a long name of an honest file lost its extension.
/// A name whose last dot starts no plausible extension has none to keep; the
/// last dot the cut leaves is then replaced, so that the cut cannot give it
/// one.
fn shorten_file_name(name: &str) -> String {
    let name = name.trim_end_matches(['.', ' ']);
    if name.len() <= MAX_FILE_NAME_BYTES {
        return name.to_string();
    }
    let cut = |text: &str, max: usize| {
        let mut end = max.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text[..end].trim_end_matches(['.', ' ']).to_string()
    };
    match kept_extension_at(name) {
        Some(at) => {
            let extension = &name[at..];
            let stem = cut(&name[..at], MAX_FILE_NAME_BYTES - extension.len());
            let stem = if stem.is_empty() { "unnamed_file" } else { stem.as_str() };
            format!("{stem}{extension}")
        }
        None => {
            // Looked for before the trim: a trailing dot dropped by it would
            // leave the text before it as the extension.
            let mut end = MAX_FILE_NAME_BYTES;
            while !name.is_char_boundary(end) {
                end -= 1;
            }
            let mut kept = name[..end].to_string();
            if let Some(dot) = kept.rfind('.') {
                kept.replace_range(dot..=dot, "_");
            }
            cut(&kept, MAX_FILE_NAME_BYTES)
        }
    }
}

/// Where the extension [`shorten_file_name`] keeps begins in `name`, at its
/// dot; `None` when it has no plausible one.
fn kept_extension_at(name: &str) -> Option<usize> {
    let compound = COMPOUND_EXTENSIONS.iter().find_map(|suffix| {
        let at = name.len().checked_sub(suffix.len())?;
        name.get(at..)
            .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
            .then_some(at)
    });
    compound.or_else(|| {
        name.rfind('.').filter(|&dot| {
            let extension = &name[dot + 1..];
            extension.chars().count() <= 16 && !extension.contains(char::is_whitespace)
        })
    })
}

/// Recognizes a file saved under the name [`sanitize_filename`] gave before it
/// kept extensions, when it cut a long name at its end, by `name`, what it
/// gives now. `None` when `name` is too short to have been cut.
///
/// What was cut away is gone from `name`, so the old one is known by the stem
/// the two share, where that was cut to make room for the extension: a volume
/// `<title>.002` is not the old name of `<title>.001`. Long names can share
/// that much, so the caller must also match the file's size, and leave out
/// files that are another's by name. Compare both in the same case where the
/// file system ignores it.
///
/// `strict`, for deleting, also turns down an old name that goes on with a dot
/// of the title's, which could be another file's extension.
pub fn end_cut_form(name: &str, strict: bool) -> Option<impl Fn(&str) -> bool + '_> {
    // A cut lands a few bytes short of the limit when it falls inside a
    // character or after a space or dot.
    let near_limit = |text: &str| (MAX_FILE_NAME_BYTES - 11..=MAX_FILE_NAME_BYTES).contains(&text.len());
    if !near_limit(name) {
        return None;
    }
    let parts = kept_extension_at(name).map(|at| name.split_at(at));
    // Cut at the end now as then, but for the last dot replaced, which kept
    // the end from being trimmed when the dot was there.
    let dot_replaced = move |found: &str| {
        let (was, is) = (found.as_bytes(), name.as_bytes());
        let in_place = was.len() == is.len()
            && found.rfind('.').is_some_and(|dot| {
                is[dot] == b'_' && was[..dot] == is[..dot] && was[dot + 1..] == is[dot + 1..]
            });
        in_place || name.strip_prefix(found).is_some_and(|end| end.trim_start_matches(['.', ' ']) == "_")
    };
    // What `found` has after the stem is what the extension took the place of.
    let stem_cut = move |found: &str| {
        let Some((stem, extension)) = parts else { return false };
        let Some(rest) = found.strip_prefix(stem) else { return false };
        // The stem ends where the next character no longer fitted, or at dots
        // and spaces trimmed before it. Had that fitted, nothing was cut.
        let next = rest.trim_start_matches(['.', ' ']);
        let trimmed = rest.len() - next.len();
        let fitted = next.chars().next().is_some_and(|c| {
            stem.len() + trimmed + c.len_utf8() + extension.len() <= MAX_FILE_NAME_BYTES
        });
        // With a dot trimmed, the old name reaches further than this one. One
        // that does not may be another volume, so it is turned down, though a
        // title with its dot exactly at the cut looks the same.
        if fitted || (rest.starts_with('.') && rest.len() <= extension.len()) {
            return false;
        }
        // The one dot sure to be no other extension's begins what the cut left
        // of this one's.
        !strict || rest.find('.').is_none_or(|dot| dot > 0 && extension.starts_with(&rest[dot..]))
    };
    Some(move |found: &str| near_limit(found) && (found == name || dot_replaced(found) || stem_cut(found)))
}

/// DOS device detection as Windows applies it to a final path component:
/// take the stem (before the first `.`), trim trailing spaces and dots from
/// that stem, and compare. The whole-name trim above does not catch an
/// interior trailing space such as `COM1 .txt`, and `char::to_uppercase`
/// does not map the ISO-8859-1 superscript digits ¹ ² ³ that Microsoft
/// documents as reserved COM#/LPT# forms.
fn is_reserved_windows_device_name(name: &str) -> bool {
    let mut stem = String::new();
    for c in name.chars() {
        if c == '.' {
            break;
        }
        let as_digit = match c {
            '\u{00B9}' => '1',
            '\u{00B2}' => '2',
            '\u{00B3}' => '3',
            other => other,
        };
        stem.extend(as_digit.to_uppercase());
    }
    matches!(
        stem.trim_end_matches(['.', ' ']),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Render a peer hash for logs without leaking the full identifier. Returns
/// the first 8 hex chars (4 bytes) plus an ellipsis — enough to correlate log
/// lines across a session, not enough to deanonymize a peer from a leaked log.
pub fn short_hash(bytes: &[u8]) -> String {
    let hex = hex::encode(bytes);
    let n = hex.len().min(8);
    format!("{}…", &hex[..n])
}

/// Validate that a path stays within the given base directory.
/// Returns the safe path, or None if it escapes the base.
pub fn validate_path_within(base: &Path, relative: &str) -> Option<PathBuf> {
    let sanitized = sanitize_filename(relative);
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        return None;
    }
    if sanitized.contains('/') || sanitized.contains('\\') {
        return None;
    }
    let full = base.join(&sanitized);

    let canonical_base = std::fs::canonicalize(base).ok()?;
    if let Ok(canonical_full) = std::fs::canonicalize(&full) {
        if !canonical_full.starts_with(&canonical_base) {
            return None;
        }
    } else if let Some(parent) = full.parent() {
        let canonical_parent = std::fs::canonicalize(parent).ok()?;
        if !canonical_parent.starts_with(&canonical_base) {
            return None;
        }
    }

    Some(full)
}

/// Returns `true` for code points that are visually invisible or
/// reorder neighbouring text — bidi controls, zero-width spaces,
/// the BOM, and other Cf-category formatters that don't render.
///
/// L20: even with `<bdi>` wrapping (M14) the underlying text still
/// contains the override characters, so they roundtrip through chat,
/// copy-paste, and the friends list. Stripping at sanitise time
/// removes the spoofing primitive entirely instead of just hiding
/// its rendering effects.
/// Public re-export of `is_invisible_or_bidi_control` for callers
/// (e.g. the settings update path) that need the same predicate
/// but a different empty-input fallback than `sanitize_display_name`.
pub fn is_invisible_or_bidi_control_pub(c: char) -> bool {
    is_invisible_or_bidi_control(c)
}

fn is_invisible_or_bidi_control(c: char) -> bool {
    matches!(c,
        // Arabic letter mark (bidi control).
        '\u{061C}'
        // Mongolian vowel separator: invisible, used in some
        // historical spoofing payloads.
        | '\u{180E}'
        // Zero-width spaces, joiners, LTR/RTL marks.
        | '\u{200B}'..='\u{200F}'
        // LTR/RTL embedding, pop, override.
        | '\u{202A}'..='\u{202E}'
        // Unicode line/paragraph separators can visually split a one-line
        // filename or display name without being caught by `is_control`.
        | '\u{2028}' | '\u{2029}'
        // Word joiner, function application, invisible separator
        // / times / plus.
        | '\u{2060}'..='\u{2064}'
        // LTR/RTL/first-strong isolate, pop directional isolate.
        | '\u{2066}'..='\u{2069}'
        // BOM / zero-width no-break space.
        | '\u{FEFF}'
        // Variation selectors (rarely legitimate in user input,
        // sometimes used to alter visual identity of preceding
        // characters).
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Sanitize a nickname/display name from a peer. Removes control
/// characters, bidi-override / zero-width formatters, and limits
/// length to prevent UI injection.
pub fn sanitize_display_name(name: &str) -> String {
    const MAX_DISPLAY_NAME_LEN: usize = 128;

    let sanitized: String = name
        .chars()
        .filter(|c| !c.is_control() && *c != '\0' && !is_invisible_or_bidi_control(*c))
        .take(MAX_DISPLAY_NAME_LEN)
        .collect();

    if sanitized.trim().is_empty() {
        "Anonymous".to_string()
    } else {
        sanitized.trim().to_string()
    }
}

/// Strip non-printing/reordering characters from network-originated UI text
/// while preserving ordinary RTL letters and punctuation. Call this before
/// deriving a filename extension or media type so invisible suffix tricks
/// cannot influence security- or behavior-relevant classification.
pub fn sanitize_remote_text(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() && *c != '\0' && !is_invisible_or_bidi_control(*c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Maximum bytes inspected from an untrusted friend-request payload. The
/// packet reader has a much larger framing limit for other message types, so
/// friend-request handling must impose its own narrow bound before creating a
/// display string, emitting an event, or writing a log/DB row.
pub const MAX_INBOUND_FRIEND_NICKNAME_BYTES: usize = 256;
/// How many characters of a decoded friend-request name are kept before the
/// site tag comes off and [`MAX_FRIEND_NICKNAME_CHARS`] applies. As many as
/// the wire bound has bytes, so a name the wire bound leaves whole is never
/// cut here.
const MAX_INBOUND_FRIEND_NICKNAME_SCAN_CHARS: usize = MAX_INBOUND_FRIEND_NICKNAME_BYTES;
/// The one limit on a stored friend name, in characters, for names a request
/// brings in and names the user types alike: accepting a request must never
/// store a name the rename box would then refuse. `src/lib/friendSettings.ts`
/// holds the same number.
pub const MAX_FRIEND_NICKNAME_CHARS: usize = 64;

/// Normalize a friend-request nickname supplied as decoded text.
///
/// This keeps the request UI compatible with peers that send decorative
/// Unicode while guaranteeing a compact, single-line display value.
///
/// Earlier builds named themselves to Ember peers with the site tag meant for
/// eMule, so the tag comes off before the length cap, which could otherwise
/// leave half of it behind.
pub fn sanitize_inbound_friend_nickname(name: &str) -> String {
    let cleaned = sanitize_remote_text(name, MAX_INBOUND_FRIEND_NICKNAME_SCAN_CHARS);
    let cleaned = crate::types::without_nickname_site_tag(&cleaned)
        .chars()
        .take(MAX_FRIEND_NICKNAME_CHARS)
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.is_empty() {
        "Anonymous".to_string()
    } else {
        cleaned
    }
}

/// Normalize a wire-format friend-request nickname without scanning or
/// allocating from an arbitrarily large payload.
pub fn normalize_inbound_friend_nickname(payload: &[u8]) -> String {
    let bounded = &payload[..payload.len().min(MAX_INBOUND_FRIEND_NICKNAME_BYTES)];
    // A byte cap can land in the middle of a multibyte character. Preserve
    // the valid prefix instead of discarding an otherwise legitimate name.
    let name = match std::str::from_utf8(bounded) {
        Ok(name) => name,
        Err(error) => std::str::from_utf8(&bounded[..error.valid_up_to()]).unwrap_or(""),
    };
    sanitize_inbound_friend_nickname(name)
}

/// Sanitize free-form chat text from the local user before
/// sending. Mirrors `sanitize_display_name` but preserves newlines
/// (the chat textarea allows Shift+Enter), and does NOT default to
/// "Anonymous" on empty input — an empty chat string just means
/// "don't send".
///
/// L20: applied to outbound chat so a malicious paste of
/// `"\u202EnoitPircsed eht"` doesn't ship to friends as a
/// legitimate-looking but bidi-flipped message. Inbound chat is
/// rendered through `<bdi>` (M14) which neutralises the visual
/// effect; stripping on the way out closes the storage and
/// roundtrip vector.
pub fn sanitize_chat_text(text: &str) -> String {
    text.chars()
        .filter(|c| keep_in_chat_text(*c))
        .take(MAX_CHAT_LEN)
        .collect()
}

/// Characters, after filtering, that one chat or room line may hold.
pub const MAX_CHAT_LEN: usize = 4096;

fn keep_in_chat_text(c: char) -> bool {
    // Drop ASCII control chars except newline (\n) and
    // carriage return (\r) — the textarea normalises CRLF
    // to LF on submit, and a lone CR is rare but harmless.
    // Tab (\t) is also kept; users sometimes paste tab-
    // delimited fragments.
    if c == '\n' || c == '\r' || c == '\t' {
        return true;
    }
    !c.is_control() && c != '\0' && !is_invisible_or_bidi_control(c)
}

/// Joiners and emoji presentation selectors that message text needs and names
/// do not: ZWNJ and ZWJ (Persian and Indic spelling, multi-part emoji) and
/// VS15/VS16 (text or emoji presentation). Bidi controls and every other
/// invisible stay stripped.
fn is_message_text_joiner(c: char) -> bool {
    matches!(c, '\u{200C}' | '\u{200D}' | '\u{FE0E}' | '\u{FE0F}')
}

/// [`sanitize_chat_text`] for a message body that arrived from a peer: keeps
/// the joiners in [`is_message_text_joiner`], and refuses rather than
/// truncates. `None` when the filtered text runs past [`MAX_CHAT_LEN`]
/// characters.
///
/// Tolerant on receipt so a build that does send joiners still has its lines
/// stored as signed. What we send goes through
/// [`sanitize_outgoing_message_text`] instead.
///
/// Not for names, file names or any other label: a zero-width joiner there
/// makes two different strings read the same.
pub fn sanitize_message_text(text: &str) -> Option<String> {
    filter_message_text(text, true)
}

/// What the local user may send as a message body, or `None` when it runs past
/// [`MAX_CHAT_LEN`] characters after filtering — refused rather than cut, so
/// they can shorten it instead of sending a line that is not what they typed.
///
/// Joiners are stripped, as they always were: builds already in rooms strip
/// them on receipt, so a line that kept them would no longer match its
/// signature there — not re-served in catch-up, and an edit not even relayed.
pub fn sanitize_outgoing_message_text(text: &str) -> Option<String> {
    filter_message_text(text, false)
}

/// `text` with the joiners [`sanitize_message_text`] keeps taken out, and
/// nothing else changed: for text already sanitised on receipt, what
/// [`sanitize_outgoing_message_text`] would have sent.
pub fn without_message_text_joiners(text: &str) -> String {
    text.chars().filter(|c| !is_message_text_joiner(*c)).collect()
}

fn filter_message_text(text: &str, keep_joiners: bool) -> Option<String> {
    let mut out = String::with_capacity(text.len().min(MAX_CHAT_LEN * 4));
    let mut count = 0usize;
    for c in text.chars() {
        if !(keep_in_chat_text(c) || (keep_joiners && is_message_text_joiner(c))) {
            continue;
        }
        count += 1;
        if count > MAX_CHAT_LEN {
            return None;
        }
        out.push(c);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every resolved address is kept, IPv4 first, so routes the server binds
    /// to a signed IPv4 address are tried over IPv4 and IPv6 is the fallback.
    #[test]
    fn a_pinned_client_keeps_every_address_ipv4_first() {
        let v6: std::net::SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v4a: std::net::SocketAddr = "203.0.113.1:443".parse().unwrap();
        let v4b: std::net::SocketAddr = "203.0.113.2:443".parse().unwrap();
        assert_eq!(ipv4_first(&[v6, v4a, v4b]), vec![v4a, v4b, v6]);
        assert_eq!(ipv4_first(&[v4a, v6]), vec![v4a, v6]);
        assert!(build_pinned_client("example.com", &[v6, v4a]).is_ok());
    }

    #[test]
    fn relayed_stand_ins_name_no_peer_address() {
        for none in ["", "0.0.0.0", "0.0.0.7", "0.255.255.255", "::", "::ffff:0.0.0.7"] {
            assert!(names_no_peer_address(none), "{none:?}");
        }
        for some in ["81.2.69.7", "10.0.0.1", "1.0.0.0", "2001:db8::1", "::ffff:81.2.69.7"] {
            assert!(!names_no_peer_address(some), "{some:?}");
        }
    }

    #[test]
    fn path_within_dir_treats_a_drive_root_as_a_directory() {
        #[cfg(windows)]
        {
            assert!(path_within_dir(r"D:\Music\a.mp3", r"\\?\D:\"));
            assert!(path_within_dir(r"\\?\D:\Music", r"d:\"));
            assert!(path_within_dir(r"D:\", r"D:\"));
            assert!(!path_within_dir(r"E:\Music\a.mp3", r"D:\"));
            assert!(!path_within_dir(r"D:\", r"D:\Music"));
            assert!(path_within_dir(r"\\?\UNC\nas\share\x.mkv", r"\\NAS\share"));
            // The drive root is exactly what `path_matches_dir` refuses.
            assert!(!path_matches_dir(r"D:\Music\a.mp3", r"\\?\D:\"));
        }
        assert!(path_within_dir("/mnt/data/music/a.mp3", "/mnt/data"));
        assert!(!path_within_dir("/mnt/database/a.mp3", "/mnt/data"));
        assert!(!path_within_dir("/mnt/data/a.mp3", ""));
    }

    /// `path` can be request input, so climbing out of the shared folder with
    /// `..` must not count as being inside it — the same answer
    /// `path_matches_dir` gives.
    #[test]
    fn path_within_dir_resolves_parent_components() {
        assert!(!path_within_dir("/mnt/data/share/../other/a.mp3", "/mnt/data/share"));
        assert!(path_within_dir("/mnt/data/share/x/../a.mp3", "/mnt/data/share"));
        assert!(!path_within_dir("/../../etc/passwd", "/mnt/data"));
        assert!(path_within_dir(r"C:\share\a.mp3", "C:/share"));
        #[cfg(windows)]
        {
            assert!(!path_within_dir(r"D:\Share\..\Other\x.mkv", r"\\?\D:\Share"));
            assert!(path_within_dir(r"D:\..\..\x.mkv", r"D:\"), "`..` stops at the drive root");
        }
    }

    #[test]
    fn test_sanitize_filename() {
        assert_eq!(sanitize_filename("normal.txt"), "normal.txt");
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("..\\..\\Windows\\System32\\file"), "file");
        assert_eq!(sanitize_filename("/root/secret"), "secret");
        assert_eq!(sanitize_filename("file\0name.txt"), "filename.txt");
        assert_eq!(sanitize_filename(""), "unnamed_file");
        assert_eq!(sanitize_filename(".."), "unnamed_file");
        assert_eq!(sanitize_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_filename("file:name"), "file_name");
    }

    /// Windows strips trailing dots and spaces when it resolves a path, so a
    /// peer-supplied "CON " is the console device. The reserved-name check used
    /// to run before the trim, which meant the trim handed back exactly the
    /// name the check was there to prevent.
    #[test]
    fn sanitize_filename_rejects_reserved_names_after_trailing_trim() {
        assert_eq!(sanitize_filename("CON "), "_CON");
        assert_eq!(sanitize_filename("nul  "), "_nul");
        assert_eq!(sanitize_filename("CON."), "_CON");
        assert_eq!(sanitize_filename("LPT1 . "), "_LPT1");
        assert_eq!(sanitize_filename("CON.txt"), "_CON.txt");
        // Truncation can expose a device name too: the trim runs on the cut
        // string, so the reserved check has to see that result as well.
        assert_eq!(
            sanitize_filename(&format!("COM1{}x", " ".repeat(252))),
            "_COM1"
        );
        // An ordinary name only loses its trailing space.
        assert_eq!(sanitize_filename("report.txt "), "report.txt");
        assert_eq!(sanitize_filename("console.txt "), "console.txt");
    }

    /// A long name is shortened in the stem: whatever its type was offered as,
    /// that is the type it is saved with.
    #[test]
    fn a_long_file_name_keeps_its_true_extension() {
        let padding = "p".repeat(300);
        let spoof = format!("{}.exe{padding}.mp4", "a".repeat(251));
        let safe = sanitize_filename(&spoof);
        assert_eq!(safe.len(), 255);
        assert!(safe.ends_with(".mp4") && !safe.contains(".exe"), "{safe}");

        // 90 three-byte characters: over the limit in bytes, not in letters.
        let cjk = sanitize_filename(&format!("{}.mkv", "映".repeat(90)));
        assert_eq!(cjk, format!("{}.mkv", "映".repeat(83)));

        for suffix in [".part.met", ".TAR.GZ", ".emulecollection"] {
            let safe = sanitize_filename(&format!("{padding}{suffix}"));
            assert_eq!(safe.len(), 255, "{suffix}");
            assert!(safe.ends_with(suffix), "{safe}");
        }
        // Trailing dots and spaces are no part of the extension.
        assert!(sanitize_filename(&format!("{padding}.mkv . ")).ends_with("p.mkv"));
        // At the limit nothing is taken.
        let exact = format!("{}.mkv", "b".repeat(251));
        assert_eq!(sanitize_filename(&exact), exact);
        // Nothing but dots and spaces before the extension once cut.
        assert_eq!(sanitize_filename(&format!("{}x.mkv", " ".repeat(300))), "unnamed_file.mkv");
    }

    /// With no plausible extension of its own, a name must not be given one
    /// by where it is cut.
    #[test]
    fn cutting_a_long_file_name_never_exposes_an_extension() {
        let stem = "a".repeat(251);
        for tail in [
            format!(".exe.{}", "z".repeat(300)),
            format!(".exe{}z", " ".repeat(300)),
            format!(".exe.{}z", " ".repeat(300)),
        ] {
            for shift in 0..8 {
                let safe = sanitize_filename(&format!("{}{tail}", &stem[shift..]));
                assert!(safe.len() <= 255);
                assert!(!safe.to_ascii_lowercase().ends_with(".exe"), "{safe}");
            }
        }
    }

    /// A file saved when long names were cut at their end is known by the name
    /// it would be saved under now, and other files are not.
    #[test]
    fn a_name_cut_at_its_end_is_recognized() {
        // As `sanitize_filename` used to cut.
        let end_cut = |name: &str| {
            let mut end = name.len().min(255);
            while !name.is_char_boundary(end) {
                end -= 1;
            }
            name[..end].trim_end_matches(['.', ' ']).to_string()
        };
        for name in [
            format!("{}.mkv", "a".repeat(300)),
            format!("{}.mkv", "映".repeat(90)),
            format!("{}.tar.gz", "a".repeat(252)),
            format!("{}.{}", "a".repeat(200), "z".repeat(200)),
            "é".repeat(400),
            // Dots in the title, before the cut.
            format!("Show.S01.{}.mkv", "a".repeat(300)),
            // Part of the extension left by the cut.
            format!("{}.tar.gz", "a".repeat(249)),
        ] {
            let (was, now) = (end_cut(&name), sanitize_filename(&name));
            for strict in [false, true] {
                let is_old = end_cut_form(&now, strict).expect("a long name");
                assert!(is_old(&was), "{was} / {now}");
                assert!(!is_old(&format!("b{}", &now[now.char_indices().nth(1).unwrap().0..])), "another name");
                assert!(!is_old("short.mkv"));
            }
        }
        // A dot of the title just before or after the cut: known, but not
        // surely enough to delete by.
        for before in [250, 252] {
            let name = format!("{}.S01E02.{}.mkv", "a".repeat(before), "b".repeat(60));
            let (was, now) = (end_cut(&name), sanitize_filename(&name));
            assert!(end_cut_form(&now, false).unwrap()(&was), "{was} / {now}");
            assert!(!end_cut_form(&now, true).unwrap()(&was));
        }
        assert!(end_cut_form("short.mkv", false).is_none(), "never cut");
        assert!(end_cut_form("", false).is_none());
    }

    /// Volumes of one archive share a title and a size, and none is the old
    /// name of another, however long the title.
    #[test]
    fn another_volume_is_not_a_name_cut_at_its_end() {
        for title in ["映".repeat(80), "映".repeat(83), "a".repeat(240), "a".repeat(250), "a".repeat(251)] {
            for (one, other) in [(".001", ".002"), (".rar", ".r00"), (".7z.001", ".7z.002"), (".001", "B.001")] {
                let (one, other) = (format!("{title}{one}"), format!("{title}{other}"));
                if one.len() > 255 || other.len() > 255 {
                    continue;
                }
                for strict in [false, true] {
                    if let Some(is_old) = end_cut_form(&one, strict) {
                        assert!(!is_old(&other), "{one} / {other}");
                    }
                }
            }
        }
    }

    /// Restored rows are sanitized again on every start.
    #[test]
    fn sanitizing_a_file_name_twice_changes_nothing() {
        for name in [
            format!("{}.exe{}.mp4", "a".repeat(251), "p".repeat(40)),
            format!("{}.mkv", "映".repeat(90)),
            format!("{}.{}", "a".repeat(200), "z".repeat(200)),
            format!("COM1{}.txt", " ".repeat(247)),
            format!("COM1{}.txt", " ".repeat(400)),
            "é".repeat(400),
            format!(".{}", "h".repeat(400)),
        ] {
            let once = sanitize_filename(&name);
            assert!(once.len() <= 255, "{once}");
            assert!(!is_reserved_windows_device_name(&once), "{once}");
            assert_eq!(sanitize_filename(&once), once);
        }
    }

    #[test]
    fn sanitize_filename_rejects_superscript_zero_and_interior_space_devices() {
        // Interior trailing space on the stem: Windows strips it during device
        // detection, so "COM1 .txt" is COM1 even though the whole-name trim
        // leaves the space (it is not at the end of the full filename).
        assert_eq!(sanitize_filename("COM1 .txt"), "_COM1 .txt");
        assert_eq!(sanitize_filename("LPT1 .txt"), "_LPT1 .txt");
        // ISO-8859-1 superscript digits are digits in COM# / LPT#.
        assert_eq!(sanitize_filename("COM¹.txt"), "_COM¹.txt");
        assert_eq!(sanitize_filename("COM².txt"), "_COM².txt");
        assert_eq!(sanitize_filename("COM³.txt"), "_COM³.txt");
        assert_eq!(sanitize_filename("LPT¹.txt"), "_LPT¹.txt");
        assert_eq!(sanitize_filename("LPT²"), "_LPT²");
        assert_eq!(sanitize_filename("LPT³.txt"), "_LPT³.txt");
        assert_eq!(sanitize_filename("com¹ .txt"), "_com¹ .txt");
        // COM0 / LPT0 exist as DOS devices (Serial0 / parallel).
        assert_eq!(sanitize_filename("COM0.txt"), "_COM0.txt");
        assert_eq!(sanitize_filename("LPT0"), "_LPT0");
        // Neighbours that are not device names stay intact.
        assert_eq!(sanitize_filename("COM10.txt"), "COM10.txt");
        assert_eq!(sanitize_filename("LPT10"), "LPT10");
        assert_eq!(sanitize_filename("console.txt"), "console.txt");
    }

    #[test]
    fn test_sanitize_display_name() {
        assert_eq!(sanitize_display_name("Alice"), "Alice");
        assert_eq!(sanitize_display_name(""), "Anonymous");
        assert_eq!(sanitize_display_name("Bob\x00Evil"), "BobEvil");
        assert_eq!(sanitize_display_name("\n\r\t"), "Anonymous");
        let long_name = "A".repeat(200);
        assert_eq!(sanitize_display_name(&long_name).len(), 128);
    }

    #[test]
    fn sanitize_display_name_strips_bidi_and_zero_width() {
        // L20: invisible / reordering code points must not survive.
        assert_eq!(sanitize_display_name("Al\u{202E}ice"), "Alice");
        assert_eq!(sanitize_display_name("Bo\u{200B}b"), "Bob");
        assert_eq!(sanitize_display_name("Carol\u{2066}\u{2069}"), "Carol");
        assert_eq!(sanitize_display_name("Dave\u{FEFF}"), "Dave");
        assert_eq!(sanitize_display_name("E\u{202A}v\u{202C}e"), "Eve");
        assert_eq!(sanitize_display_name("A\u{061C}rabic"), "Arabic");
        assert_eq!(sanitize_display_name("Line\u{2028}Break"), "LineBreak");
        assert_eq!(sanitize_display_name("Para\u{2029}Break"), "ParaBreak");
        // Variation selectors are also dropped.
        assert_eq!(sanitize_display_name("Frank\u{FE0F}"), "Frank");
        // A nickname that's purely invisible chars falls back like
        // an empty input would.
        assert_eq!(
            sanitize_display_name("\u{202E}\u{200B}\u{FEFF}"),
            "Anonymous"
        );
    }

    #[test]
    fn remote_text_strips_bidi_controls_but_preserves_real_rtl() {
        assert_eq!(
            sanitize_remote_text("report\u{202E}fdp.exe\u{200B}", 128),
            "reportfdp.exe"
        );
        assert_eq!(
            sanitize_remote_text("ملف عربي — קובץ עברי", 128),
            "ملف عربي — קובץ עברי"
        );
        assert_eq!(sanitize_remote_text("a\u{0000}\nb\tc", 128), "abc");
    }

    /// IPv6 forms that hand traffic on to an IPv4 address are as private as
    /// that address, so a hostile DNS answer cannot reach a LAN or metadata
    /// address through them.
    #[test]
    fn ipv6_forms_that_carry_a_private_ipv4_are_private() {
        let private = |s: &str| is_private_ip(s.parse().unwrap());
        for addr in [
            "64:ff9b::a9fe:a9fe",   // NAT64 to 169.254.169.254
            "64:ff9b::7f00:1",      // NAT64 to 127.0.0.1
            "64:ff9b:1::1",         // local-use NAT64
            "::a9fe:a9fe",          // v4-compatible
            "::ffff:10.0.0.1",      // v4-mapped
            "fec0::1",              // site-local
            "2002:c0a8:0101::1",    // 6to4 of 192.168.1.1
            "2001:0:7f00:1::1",     // Teredo server 127.0.0.1
            "2001:0:5ef5:79fb::f5ff:fffe", // Teredo client 10.0.0.1, inverted
        ] {
            assert!(private(addr), "{addr}");
        }
        for addr in [
            "2606:4700::1111",
            "64:ff9b::808:808",          // NAT64 to 8.8.8.8
            "2002:0808:0808::1",         // 6to4 of 8.8.8.8
            "2001:0:5ef5:79fb::f7f7:f7f7", // Teredo client 8.8.8.8, inverted
        ] {
            assert!(!private(addr), "{addr}");
        }
    }

    #[test]
    fn inbound_friend_nickname_is_bounded_before_storage_or_logging() {
        let payload = vec![b'A'; MAX_INBOUND_FRIEND_NICKNAME_BYTES * 64];
        let nickname = normalize_inbound_friend_nickname(&payload);
        assert_eq!(nickname.chars().count(), MAX_FRIEND_NICKNAME_CHARS);
        assert_eq!(
            normalize_inbound_friend_nickname(b"Al\xE2\x80\xAEice"),
            "Alice"
        );
        assert_eq!(normalize_inbound_friend_nickname(&[0xFF; 32]), "Anonymous");

        let mut split_multibyte = vec![b'A'; MAX_INBOUND_FRIEND_NICKNAME_BYTES - 3];
        split_multibyte.extend_from_slice("💬".as_bytes());
        let normalized = normalize_inbound_friend_nickname(&split_multibyte);
        assert_ne!(normalized, "Anonymous");
        assert_eq!(normalized.chars().count(), MAX_FRIEND_NICKNAME_CHARS);
    }

    /// A friend request from a build that sent its eMule name keeps only the
    /// name, even one long enough that the cap would have cut into the tag.
    #[test]
    fn inbound_friend_nickname_drops_the_site_tag() {
        let tagged = crate::types::ed2k_nickname("Brady", true);
        assert_eq!(normalize_inbound_friend_nickname(tagged.as_bytes()), "Brady");
        assert_eq!(sanitize_inbound_friend_nickname(&tagged), "Brady");

        let long = "B".repeat(50);
        let tagged_long = crate::types::ed2k_nickname(&long, true);
        assert!(tagged_long.chars().count() > MAX_FRIEND_NICKNAME_CHARS);
        assert_eq!(normalize_inbound_friend_nickname(tagged_long.as_bytes()), long);

        assert_eq!(
            sanitize_inbound_friend_nickname(crate::types::NICKNAME_SITE_TAG),
            crate::types::NICKNAME_SITE_TAG
        );
    }

    #[test]
    fn fetch_url_parser_uses_one_idna_host_for_validation_and_pinning() {
        let (normalized, host, port) =
            parse_fetch_url("https://bücher.example/path?source=test").unwrap();
        assert_eq!(host, "xn--bcher-kva.example");
        assert!(normalized.starts_with("https://xn--bcher-kva.example/"));
        assert_eq!(port, 443);
        assert!(parse_fetch_url("https://@example.com/").is_err());
    }

    /// Scanning the raw string for '@' only catches the forms that contain a
    /// literal "://". The url crate accepts several that do not, and
    /// re-serializes the credentials into the request, so the check has to run
    /// against the parsed URL.
    #[test]
    fn fetch_url_parser_rejects_userinfo_without_a_literal_scheme_separator() {
        for url in [
            "https:user:pass@evil.example/ipfilter.zip",
            "https:@evil.example/",
            "https:/\\/\\user@evil.example/",
            "https://trusted.example@evil.example/",
        ] {
            assert!(
                parse_fetch_url(url).is_err(),
                "expected userinfo rejection for {url}"
            );
        }
    }

    /// `host_str()` keeps the brackets on an IPv6 literal; the private-address
    /// checks parse this value as an `Ipv6Addr`, so brackets would make both of
    /// them dead code and let every IPv6 URL fall through to a DNS lookup.
    #[test]
    fn fetch_url_parser_returns_a_bare_ipv6_host() {
        let (_, host, port) = parse_fetch_url("https://[2606:4700:4700::1111]/x").unwrap();
        assert_eq!(host, "2606:4700:4700::1111");
        assert_eq!(port, 443);
        assert!(host.parse::<std::net::Ipv6Addr>().is_ok());
    }

    #[test]
    fn single_flight_rejects_overlap_and_releases_on_drop() {
        let flag = AtomicBool::new(false);
        let first = try_begin_single_flight(&flag).expect("first request starts");
        assert!(try_begin_single_flight(&flag).is_none());
        drop(first);
        assert!(try_begin_single_flight(&flag).is_some());
    }

    #[test]
    fn sanitize_chat_text_keeps_newlines_strips_overrides() {
        // L20: chat text preserves whitespace newlines but drops
        // override / zero-width formatting.
        assert_eq!(sanitize_chat_text("hello\nworld"), "hello\nworld");
        assert_eq!(sanitize_chat_text("hello\rworld"), "hello\rworld");
        assert_eq!(sanitize_chat_text("a\tb"), "a\tb");
        assert_eq!(
            sanitize_chat_text("paypal\u{202E}moc.lapyap"),
            "paypalmoc.lapyap",
        );
        assert_eq!(sanitize_chat_text("invisible\u{200B}text"), "invisibletext");
        // NUL bytes are still stripped.
        assert_eq!(sanitize_chat_text("a\0b"), "ab");
        // Cap respected.
        let big = "x".repeat(8_000);
        assert_eq!(sanitize_chat_text(&big).len(), 4096);
    }

    /// A room reply's parent id rides in Unicode tag characters at the end of
    /// the signed text (`channel::with_reply_trailer`). Receivers keep a line's
    /// signature only if sanitising leaves its text unchanged, so filtering tag
    /// characters here would quietly stop replies being re-served — and would
    /// do the same to every build already in the field that shares this filter.
    #[test]
    fn sanitize_chat_text_keeps_the_room_reply_trailer() {
        let wire =
            crate::network::ember::channel::with_reply_trailer("ok", Some(&[0xABu8; 16]));
        assert_eq!(sanitize_chat_text(&wire), wire);
        assert_eq!(sanitize_message_text(&wire).as_deref(), Some(wire.as_str()));
    }

    #[test]
    fn message_text_keeps_joiners_strips_bidi_and_refuses_overlong() {
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        assert_eq!(sanitize_message_text(family).as_deref(), Some(family));
        let heart = "\u{2764}\u{FE0F}";
        assert_eq!(sanitize_message_text(heart).as_deref(), Some(heart));
        let persian = "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}";
        assert_eq!(sanitize_message_text(persian).as_deref(), Some(persian));
        assert_eq!(
            sanitize_message_text("paypal\u{202E}moc\u{200B}.lapyap").as_deref(),
            Some("paypalmoc.lapyap"),
        );
        assert_eq!(sanitize_message_text("a\nb\0").as_deref(), Some("a\nb"));
        // Names still lose them.
        assert_eq!(sanitize_display_name("a\u{200D}b"), "ab");
        // The cap is on what survives the filter, and is a refusal.
        assert_eq!(sanitize_message_text(&"x".repeat(MAX_CHAT_LEN)).map(|s| s.len()), Some(MAX_CHAT_LEN));
        assert_eq!(sanitize_message_text(&"x".repeat(MAX_CHAT_LEN + 1)), None);
        let padded = format!("{}{}", "x".repeat(MAX_CHAT_LEN), "\u{200B}".repeat(10));
        assert!(sanitize_message_text(&padded).is_some(), "stripped characters do not count");
    }

    /// What we send still strips joiners, as builds in the room do on receipt,
    /// but is refused rather than cut when it runs long.
    #[test]
    fn outgoing_message_text_strips_joiners_and_refuses_overlong() {
        assert_eq!(sanitize_outgoing_message_text("\u{2764}\u{FE0F}").as_deref(), Some("\u{2764}"));
        assert_eq!(
            sanitize_outgoing_message_text("\u{2764}\u{FE0F} hi").as_deref(),
            Some(sanitize_chat_text("\u{2764}\u{FE0F} hi").as_str()),
            "matches what older builds keep, so signatures still agree there"
        );
        assert_eq!(sanitize_outgoing_message_text(&"x".repeat(MAX_CHAT_LEN + 1)), None);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn restricted_windows_directory_keeps_current_user_access() {
        let dir = std::env::temp_dir().join(format!(
            "ember-acl-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        restrict_file_permissions_checked(&dir).unwrap();

        let file = dir.join("ember.log.test");
        std::fs::write(&file, b"log").expect("restricted directory must remain writable");
        restrict_file_permissions_checked(&file).unwrap();
        assert_eq!(
            std::fs::read(&file).expect("restricted file must remain readable"),
            b"log"
        );

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn repairs_windows_file_left_with_empty_inherited_acl() {
        use std::os::windows::process::CommandExt;

        let dir = std::env::temp_dir().join(format!(
            "ember-acl-repair-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("ember.db-wal");
        std::fs::write(&file, b"state").unwrap();

        // Reproduce the old bug: removing inheritance from a file with no
        // explicit user ACE leaves it inaccessible.
        let output = std::process::Command::new("icacls")
            .arg(&file)
            .args(["/inheritance:r", "/q"])
            .creation_flags(0x08000000)
            .output()
            .unwrap();
        assert!(output.status.success());

        restrict_file_permissions_checked(&file).expect("ACL repair must restore owner access");
        assert_eq!(std::fs::read(&file).unwrap(), b"state");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A pathname that names a junction must never have its ACL written, and the
    /// junction's target must be left alone: the pathname form of the ACL write
    /// traverses reparse points, so a swapped name could otherwise redirect a
    /// permissions change onto an attacker-chosen object.
    #[cfg(target_os = "windows")]
    #[test]
    fn refuses_to_apply_an_acl_through_a_junction() {
        use std::os::windows::process::CommandExt;

        let base = std::env::temp_dir().join(format!(
            "ember-acl-junction-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let target = base.join("target");
        let link = base.join("link");
        std::fs::create_dir_all(&target).unwrap();

        let created = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                link.to_str().unwrap(),
                target.to_str().unwrap(),
            ])
            .creation_flags(0x08000000)
            .output()
            .unwrap();
        assert!(created.status.success());

        let acl_of = |path: &Path| {
            let output = std::process::Command::new("icacls")
                .arg(path)
                .creation_flags(0x08000000)
                .output()
                .unwrap();
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        let before = acl_of(&target);

        let error = restrict_file_permissions_checked(&link)
            .expect_err("a junction must not receive the ACL meant for its name");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            acl_of(&target),
            before,
            "the junction target's ACL must be untouched"
        );

        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(base);
    }
}
