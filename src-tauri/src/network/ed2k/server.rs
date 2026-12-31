use std::io::{self, Cursor, Read};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use byteorder::{LittleEndian, ReadBytesExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use super::messages::*;

/// Longest silence tolerated at any single point inside a packet body, on a
/// plain or an obfuscated connection.
///
/// This, rather than the total below, is what detects a dead connection. A
/// large `OP_SEARCHRESULT` or `OP_SERVERLIST` over a slow link keeps delivering
/// bytes, so it never trips an idle deadline however long it takes overall,
/// while a server that stops mid-packet is caught in seconds instead of
/// holding the caller for the whole total budget.
const SERVER_PACKET_IDLE_TIMEOUT_SECS: u64 = 10;

/// Hard cap on one packet body once its first byte is consumed.
///
/// There is no safe way to abandon this read, so expiry is treated as a
/// corrupt stream and drops the session. The idle deadline above covers honest
/// slowness; this only bounds a server that trickles just fast enough to keep
/// resetting it. The read runs in the session's reader task, so waiting it out
/// holds up that session and nothing else.
const SERVER_PACKET_BODY_TIMEOUT_SECS: u64 = 120;

/// Bound on any single write to the server socket, in the session's writer
/// task. A server that stops draining its receive buffer — congested,
/// overloaded, or simply hostile — fails the write here rather than after
/// however long the OS TCP stack allows, and a failed write ends the session
/// (see [`ServerLink`]). 30s mirrors the read-side timeout used for the login
/// exchange (`Ed2kServerConnection::login`).
const SERVER_WRITE_TIMEOUT_SECS: u64 = 30;

/// Packets the network loop may queue ahead of the writer task.
///
/// Every producer is paced: `OP_GETSOURCES` leaves only in frames of at most
/// 15 that every asking path shares (`SERVER_TCP_SRCREQ_MAX_PER_FRAME`), LowID
/// callbacks at 4 a second, one `OP_OFFERFILES` chunk and one keep-alive a
/// minute, and a search's follow-up requests seconds apart. Even a frame
/// landing on top of a callback burst is a fraction of this, so a full queue
/// means the writer is stuck behind a server that has stopped reading. Sends
/// then fail at once instead of waiting, the caller keeps what it meant to
/// send exactly as it does for a failed write, and the stuck write ends the
/// session within `SERVER_WRITE_TIMEOUT_SECS`.
const SERVER_WRITE_QUEUE: usize = 64;

/// Decoded server events the reader task may hold for the network loop, which
/// is also the most one server tick takes. While it is full the reader stops
/// reading and TCP flow control pushes back on the server.
pub const SERVER_EVENT_QUEUE: usize = 64;

/// Overall deadline for one `Ed2kServerConnection::login` exchange.
///
/// The per-packet reads are bounded, but nothing bounded the whole sequence:
/// the loop accepts up to 50 packets and only `OP_IDCHANGE` ends it, so a
/// server that drip-feeds a tiny `OP_SERVERMESSAGE` just inside the 30s
/// per-packet budget holds login for ~25 minutes — doubled by the
/// encrypted-then-plain retry in `network/mod.rs`. That all happens in the
/// single `pending_server_connect` slot, which gates auto-reconnect *and*
/// initial auto-connect, so eD2k connectivity sits on "Connecting…" with no
/// fallback for the duration. A real server completes the exchange in well
/// under a second; 45s leaves room for a slow link and a long MOTD.
const SERVER_LOGIN_TIMEOUT_SECS: u64 = 45;

// Server protocol opcodes (OP_EDONKEYHEADER)
pub const OP_LOGINREQUEST: u8 = 0x01;
pub const OP_SERVERMESSAGE: u8 = 0x38;
pub const OP_SERVERLIST: u8 = 0x32;
pub const OP_SERVERSTATUS: u8 = 0x34;
pub const OP_IDCHANGE: u8 = 0x40;
pub const OP_SERVERIDENT: u8 = 0x41;
pub const OP_SEARCHREQUEST: u8 = 0x16;
pub const OP_SEARCHRESULT: u8 = 0x33;
pub const OP_GETSOURCES: u8 = 0x19;
pub const OP_FOUNDSOURCES: u8 = 0x42;
pub const OP_GETSERVERLIST: u8 = 0x14;
pub const OP_REJECT: u8 = 0x05;
pub const OP_OFFERFILES: u8 = 0x15;
pub const OP_CALLBACKREQUEST: u8 = 0x1C;
pub const OP_CALLBACKREQUESTED: u8 = 0x35;
pub const OP_CALLBACK_FAIL: u8 = 0x36;
pub const OP_GETSOURCES_OBFU: u8 = 0x23;
pub const OP_FOUNDSOURCES_OBFU: u8 = 0x44;
pub const OP_QUERY_MORE_RESULT: u8 = 0x21;

/// SRV_TCPFLG constants: server capability flags from OP_IDCHANGE (eMule Server.h)
pub const SRV_TCPFLG_COMPRESSION: u32 = 0x0001;
pub const SRV_TCPFLG_NEWTAGS: u32 = 0x0008;
pub const SRV_TCPFLG_UNICODE: u32 = 0x0010;
pub const SRV_TCPFLG_RELATEDSEARCH: u32 = 0x0040;
pub const SRV_TCPFLG_TYPETAGINTEGER: u32 = 0x0080;
pub const SRV_TCPFLG_LARGEFILES: u32 = 0x0100;
pub const SRV_TCPFLG_TCPOBFUSCATION: u32 = 0x0400;

/// LowID threshold: client_id < this means LowID
pub const LOWID_THRESHOLD: u32 = 0x0100_0000;

/// Process-wide mirror of whether the connected server advertises
/// [`SRV_TCPFLG_RELATEDSEARCH`].
///
/// The authoritative value lives in [`ServerSession::server_flags`], which only
/// the network task can reach. The "find related files" planner runs in a Tauri
/// command and has to know, before any search starts, whether eMule's native
/// co-share request is available — that decides both what the UI tells the user
/// and whether seed hashes are worth sending at all. Following
/// `SHARE_BROWSING_ALLOWED` in `messages.rs`, one atomic is cheaper than
/// threading a server snapshot into the command layer, and there is nothing
/// per-caller about the answer.
static RELATED_SEARCH_SUPPORTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Mirror the connected server's co-share capability. Called with the server's
/// TCP flags on login and on every `OP_IDCHANGE`, and with `0` on disconnect.
pub fn set_server_flags_mirror(server_flags: u32) {
    RELATED_SEARCH_SUPPORTED.store(
        server_flags & SRV_TCPFLG_RELATEDSEARCH != 0,
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Whether the connected server can answer eMule's `related::<HASH>` co-share
/// request. False when no server is connected.
pub fn related_search_supported() -> bool {
    RELATED_SEARCH_SUPPORTED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether we are logged in to a server, for the upload side, which shares the
/// server's address before login so it can recognise the server's port test.
/// Our Hello names the server we are on, and until login that is none.
static SERVER_SESSION_UP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_server_session_up(up: bool) {
    SERVER_SESSION_UP.store(up, std::sync::atomic::Ordering::Relaxed);
}

pub fn server_session_up() -> bool {
    SERVER_SESSION_UP.load(std::sync::atomic::Ordering::Relaxed)
}

/// A file to offer to the ed2k server via OP_OFFERFILES.
pub struct OfferFile {
    pub hash: [u8; 16],
    pub name: String,
    pub size: u64,
    pub is_complete: bool,
    pub file_type: String,
}

#[derive(Debug, Clone)]
pub struct ServerSearchResult {
    pub file_hash: [u8; 16],
    pub client_id: u32,
    pub client_port: u16,
    pub file_name: String,
    pub file_size: u64,
    pub source_count: u32,
    pub complete_source_count: u32,
    pub rating: Option<u8>,
    pub comment: Option<String>,
    pub media: crate::types::MediaMetadata,
}

#[derive(Debug, Clone)]
pub struct ServerSource {
    pub ip: String,
    pub port: u16,
    /// LowID client_id from the server (0 = HighID, use ip:port directly)
    pub client_id: u32,
    pub crypt_options: Option<u8>,
    pub user_hash: Option<[u8; 16]>,
}

#[derive(Debug, Clone)]
pub struct ServerSession {
    pub client_id: u32,
    pub server_flags: u32,
    pub server_name: String,
    pub user_count: u32,
    pub file_count: u32,
    /// Raw OP_SERVERLIST payload received during login (if any)
    pub server_list_data: Option<Vec<u8>>,
    /// MOTD messages received during login (for frontend display)
    pub motd_messages: Vec<ServerMessageLine>,
    /// Server-reported public IP from OP_IDCHANGE (offset 12, if present).
    pub server_reported_ip: u32,
    /// The dynamic hostname the welcome announced (`[emDynIP: host]`).
    pub dyn_host: Option<String>,
}

/// One line of an `OP_SERVERMESSAGE`, sorted as eMule sorts it
/// (`CServerSocket::ProcessPacket`): a line starting `ERROR` or `WARNING` is
/// reported at that level, without the word, and any other line as the
/// server's own text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMessageLine {
    Info(String),
    Warning(String),
    Error(String),
}

impl ServerMessageLine {
    /// The line as the server log shows it.
    pub fn log_line(&self) -> String {
        match self {
            Self::Info(text) => format!("Server: {text}"),
            Self::Warning(text) => format!("Server warning: {text}"),
            Self::Error(text) => format!("Server error: {text}"),
        }
    }
}

/// Characters kept from one server message, all its lines together.
const MAX_SERVER_MESSAGE_CHARS: usize = 4096;

/// An `OP_SERVERMESSAGE` payload's lines, and the dynamic hostname a
/// `[emDynIP: host]` line announces, or `None` for a malformed payload.
///
/// Split before sanitizing: the sanitizer drops line breaks, which ran every
/// line of a welcome into one.
pub fn read_server_message(payload: &[u8]) -> Option<(Vec<ServerMessageLine>, Option<String>)> {
    let len = usize::from(u16::from_le_bytes([*payload.first()?, *payload.get(1)?]));
    let text = String::from_utf8_lossy(payload.get(2..2 + len)?);
    let mut lines = Vec::new();
    let mut dyn_host = None;
    let mut budget = MAX_SERVER_MESSAGE_CHARS;
    for raw in text.split(['\r', '\n']) {
        if budget == 0 {
            break;
        }
        if dyn_host.is_none() {
            dyn_host = dyn_host_in(raw);
        }
        let line = crate::security::sanitize_remote_text(raw, budget);
        if line.is_empty() {
            continue;
        }
        budget = budget.saturating_sub(line.chars().count());
        let rest = |word: &str| line[word.len()..].trim_matches([' ', ':']).to_string();
        lines.push(if line.starts_with("ERROR") {
            ServerMessageLine::Error(rest("ERROR"))
        } else if line.starts_with("WARNING") {
            ServerMessageLine::Warning(rest("WARNING"))
        } else {
            ServerMessageLine::Info(line)
        });
    }
    Some((lines, dyn_host))
}

/// The hostname in a `[emDynIP: host]` line, as eMule reads it.
fn dyn_host_in(line: &str) -> Option<String> {
    const MARKER: &str = "[emDynIP: ";
    let start = line.find(MARKER)? + MARKER.len();
    let end = start + line[start..].find(']')?;
    super::server_list::valid_dyn_host(&line[start..end])
}

/// One per server connection, held for its lifetime. Same reasoning as the
/// upload stream enums: the size difference is a single move at connect time,
/// and boxing would add an indirection to every server packet.
#[allow(clippy::large_enum_variant)]
enum ServerTransport {
    Plain {
        reader: tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
        writer: tokio::io::BufWriter<tokio::net::tcp::OwnedWriteHalf>,
    },
    Encrypted(super::server_crypt::ObfuscatedServerStream),
}

impl ServerTransport {
    fn into_halves(self) -> (ServerReadHalf, ServerWriteHalf) {
        match self {
            ServerTransport::Plain { reader, writer } => {
                (ServerReadHalf::Plain(reader), ServerWriteHalf::Plain(writer))
            }
            ServerTransport::Encrypted(stream) => {
                let (reader, writer) = stream.into_split();
                (
                    ServerReadHalf::Encrypted(reader),
                    ServerWriteHalf::Encrypted(writer),
                )
            }
        }
    }
}

// The encrypted arm carries its RC4 state inline. The half is built once per
// server session and then read in place by its task, so the size difference
// is a single move at login, while a box would add a pointer chase to every
// read. Same trade as `StreamReader` in `upload.rs`.
#[allow(clippy::large_enum_variant)]
enum ServerReadHalf {
    Plain(tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>),
    Encrypted(super::server_crypt::ObfuscatedReadHalf),
}

impl ServerReadHalf {
    /// The next whole packet.
    ///
    /// Waits as long as it takes for the first byte — an idle server is not a
    /// dead one; the keep-alive and the network loop's watchdog decide that —
    /// then gives the rest `SERVER_PACKET_BODY_TIMEOUT_SECS`.
    async fn read_packet(&mut self) -> io::Result<(u8, Vec<u8>)> {
        let body_budget = std::time::Duration::from_secs(SERVER_PACKET_BODY_TIMEOUT_SECS);
        let body = match self {
            ServerReadHalf::Plain(reader) => {
                let protocol = reader.read_u8().await?;
                tokio::time::timeout(
                    body_budget,
                    read_server_packet_after_protocol(reader, protocol),
                )
                .await
            }
            ServerReadHalf::Encrypted(stream) => {
                let first = stream.read_packet_first_byte().await?;
                tokio::time::timeout(body_budget, stream.read_packet_after_first_byte(first)).await
            }
        };
        body.unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "server packet body did not arrive in time, stream is corrupt",
            ))
        })
    }
}

#[allow(clippy::large_enum_variant)] // Same as `ServerReadHalf` above.
enum ServerWriteHalf {
    Plain(tokio::io::BufWriter<tokio::net::tcp::OwnedWriteHalf>),
    Encrypted(super::server_crypt::ObfuscatedWriteHalf),
}

impl ServerWriteHalf {
    /// Send one complete wire packet under `SERVER_WRITE_TIMEOUT_SECS`.
    async fn write_packet(&mut self, wire: &[u8]) -> io::Result<()> {
        let write = async {
            match self {
                ServerWriteHalf::Plain(writer) => {
                    writer.write_all(wire).await?;
                    writer.flush().await
                }
                ServerWriteHalf::Encrypted(stream) => stream.write_packet(wire).await,
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(SERVER_WRITE_TIMEOUT_SECS), write)
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "server write timed out",
                ))
            })?;
        note_packet_sent(wire);
        Ok(())
    }
}

/// `[protocol][length u32 LE][opcode][payload]`, the framing of every server
/// packet in both directions.
fn server_wire_packet(protocol: u8, opcode: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
    let wire_len = u32::try_from(1 + payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "packet payload too large for u32 length field",
        )
    })?;
    let mut wire = Vec::with_capacity(6 + payload.len());
    wire.push(protocol);
    wire.extend_from_slice(&wire_len.to_le_bytes());
    wire.push(opcode);
    wire.extend_from_slice(payload);
    Ok(wire)
}

/// A server connection from TCP connect through login. Once logged in it is
/// handed to [`Ed2kServerConnection::into_link`], which gives the socket to
/// the tasks that carry the session.
pub struct Ed2kServerConnection {
    transport: ServerTransport,
}

impl Ed2kServerConnection {
    pub async fn connect(addr: SocketAddr) -> anyhow::Result<Self> {
        let stream =
            tokio::time::timeout(std::time::Duration::from_secs(10), crate::net_bind::tcp_connect(addr))
                .await??;
        let _ = stream.set_nodelay(true);

        let (reader, writer) = stream.into_split();
        Ok(Self {
            transport: ServerTransport::Plain {
                reader: tokio::io::BufReader::new(reader),
                writer: tokio::io::BufWriter::new(writer),
            },
        })
    }

    pub async fn connect_encrypted(addr: SocketAddr) -> anyhow::Result<Self> {
        let stream = super::server_crypt::connect_obfuscated(addr).await?;
        Ok(Self {
            transport: ServerTransport::Encrypted(stream),
        })
    }

    /// Hand the logged-in socket to the session's reader and writer tasks.
    pub fn into_link(self, session: ServerSession) -> ServerLink {
        ServerLink::spawn(self.transport, session, SERVER_WRITE_QUEUE, SERVER_EVENT_QUEUE)
    }

    pub async fn login(
        &mut self,
        user_hash: &[u8; 16],
        nickname: &str,
        tcp_port: u16,
    ) -> anyhow::Result<ServerSession> {
        let is_encrypted = matches!(self.transport, ServerTransport::Encrypted(_));
        let mut flags: u32 = SRVCAP_ZLIB | SRVCAP_NEWTAGS | SRVCAP_UNICODE | SRVCAP_LARGEFILES;
        // Only advertise crypto preference when we're actually on an encrypted connection.
        // Lugdunum servers close plain connections from clients that claim SRVCAP_REQUESTCRYPT,
        // expecting them to reconnect on the obfuscation port.
        //
        // Match eMule's default crypt prefs here: SUPPORT + REQUEST, but NOT
        // REQUIRE. Stock eMule sets SRVCAP_REQUIRECRYPT only when the user opts
        // into "require obfuscated" (off by default), so advertising it
        // unconditionally was more aggressive than any vanilla client. These
        // bits are relayed to peers (they describe how others should connect to
        // *us*), so dropping REQUIRE doesn't reduce the sources we receive — it
        // just stops us from looking like a require-only client to strict
        // lugdunum servers (e.g. eMule Security) that have been observed
        // dropping the obfuscated login after a valid DH handshake.
        if is_encrypted {
            flags |= SRVCAP_SUPPORTCRYPT | SRVCAP_REQUESTCRYPT;
        }
        let payload = build_login_request(user_hash, tcp_port, nickname, flags);
        info!(
            "Sending OP_LOGINREQUEST ({} bytes, encrypted={}): port={}, flags=0x{:04X}",
            payload.len(),
            is_encrypted,
            tcp_port,
            flags
        );

        let wire_packet = server_wire_packet(OP_EDONKEYHEADER, OP_LOGINREQUEST, &payload)?;

        // Absolute, so it covers the request write and every response read
        // together rather than resetting per packet.
        let login_deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(SERVER_LOGIN_TIMEOUT_SECS);

        tokio::time::timeout(
            std::time::Duration::from_secs(SERVER_WRITE_TIMEOUT_SECS),
            async {
                match &mut self.transport {
                    ServerTransport::Plain { writer, .. } => {
                        writer.write_all(&wire_packet).await?;
                        writer.flush().await
                    }
                    ServerTransport::Encrypted(stream) => stream.write_login(&wire_packet).await,
                }
            },
        )
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "server login write timed out",
            ))
        })?;
        note_packet_sent(&wire_packet);

        let mut session = ServerSession {
            client_id: 0,
            server_flags: 0,
            server_name: String::new(),
            user_count: 0,
            file_count: 0,
            server_list_data: None,
            motd_messages: Vec::new(),
            server_reported_ip: 0,
            dyn_host: None,
        };

        let mut packets_read = 0u32;
        let mut last_error: Option<String> = None;

        for i in 0..50 {
            let (opcode, payload) =
                match tokio::time::timeout_at(login_deadline, self.read_packet()).await {
                    Ok(Ok(p)) => p,
                    Ok(Err(e)) => {
                        info!(
                            "Server read error on packet {i}: kind={:?} msg={e}",
                            e.kind()
                        );
                        last_error = Some(format!("{} ({})", e, e.kind()));
                        break;
                    }
                    Err(_) => {
                        anyhow::bail!(
                            "Login did not complete within {SERVER_LOGIN_TIMEOUT_SECS}s \
                         ({packets_read} packet(s) received, no IDCHANGE)"
                        );
                    }
                };
            packets_read += 1;

            match opcode {
                OP_SERVERMESSAGE => {
                    if let Some((lines, dyn_host)) = read_server_message(&payload) {
                        for line in &lines {
                            info!("Server MOTD: {line:?}");
                        }
                        session.motd_messages.extend(lines);
                        session.dyn_host = dyn_host.or(session.dyn_host.take());
                    }
                }
                OP_IDCHANGE => {
                    // No client ID, no session: taken as one, it read as a
                    // HighID of 0 and offered our files under it.
                    if payload.len() < 4 {
                        return Err(anyhow::anyhow!(
                            "server sent an ID change without an ID ({} bytes)",
                            payload.len()
                        ));
                    }
                    {
                        session.client_id =
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        if session.client_id == 0 {
                            return Err(anyhow::anyhow!("server rejected login (client_id=0)"));
                        }
                        if payload.len() >= 8 {
                            session.server_flags = u32::from_le_bytes([
                                payload[4], payload[5], payload[6], payload[7],
                            ]);
                            let f = session.server_flags;
                            info!(
                                "Server TCP flags: 0x{f:04X} [{}{}{}{}{}{}{}]",
                                if f & SRV_TCPFLG_COMPRESSION != 0 {
                                    "zlib "
                                } else {
                                    ""
                                },
                                if f & SRV_TCPFLG_NEWTAGS != 0 {
                                    "newtags "
                                } else {
                                    ""
                                },
                                if f & SRV_TCPFLG_UNICODE != 0 {
                                    "unicode "
                                } else {
                                    ""
                                },
                                if f & SRV_TCPFLG_RELATEDSEARCH != 0 {
                                    "relsearch "
                                } else {
                                    ""
                                },
                                if f & SRV_TCPFLG_TYPETAGINTEGER != 0 {
                                    "typeint "
                                } else {
                                    ""
                                },
                                if f & SRV_TCPFLG_LARGEFILES != 0 {
                                    "large "
                                } else {
                                    ""
                                },
                                if f & SRV_TCPFLG_TCPOBFUSCATION != 0 {
                                    "obfu "
                                } else {
                                    ""
                                },
                            );
                        }
                        if payload.len() >= 16 {
                            let reported_ip = u32::from_le_bytes([
                                payload[12],
                                payload[13],
                                payload[14],
                                payload[15],
                            ]);
                            if reported_ip >= LOWID_THRESHOLD {
                                session.server_reported_ip = reported_ip;
                            }
                        }
                        info!("Server assigned client ID: {}", session.client_id);
                    }
                    return Ok(session);
                }
                OP_SERVERSTATUS => {
                    if payload.len() >= 8 {
                        session.user_count =
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        session.file_count =
                            u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
                        debug!(
                            "Server status: {} users, {} files",
                            session.user_count, session.file_count
                        );
                    }
                }
                OP_SERVERIDENT => {
                    if let Some(name) = parse_server_ident_name(&payload) {
                        session.server_name = name;
                        debug!("Server name: {}", session.server_name);
                    }
                }
                OP_SERVERLIST => {
                    debug!("Got server list from server ({} bytes)", payload.len());
                    session.server_list_data = Some(payload);
                }
                OP_REJECT => {
                    anyhow::bail!("Server rejected login");
                }
                _ => {
                    debug!("Login phase: ignoring opcode 0x{opcode:02X}");
                }
            }
        }

        match last_error {
            Some(err) => anyhow::bail!(
                "Server closed connection after {packets_read} packet(s): {err}"
            ),
            None => anyhow::bail!(
                "Login sequence did not complete after {packets_read} packets (no IDCHANGE received)"
            ),
        }
    }

    async fn read_packet(&mut self) -> io::Result<(u8, Vec<u8>)> {
        match &mut self.transport {
            ServerTransport::Plain { reader, .. } => read_server_packet_timeout(reader).await,
            ServerTransport::Encrypted(stream) => {
                tokio::time::timeout(std::time::Duration::from_secs(30), stream.read_packet())
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "encrypted server read timed out")
                    })?
            }
        }
    }

    pub fn is_encrypted(&self) -> bool {
        matches!(self.transport, ServerTransport::Encrypted(_))
    }
}

/// What the reader task hands the network loop.
enum ServerInbound {
    Event(ServerEvent),
    /// The reader has stopped, and why. Nothing follows it.
    Closed(String),
}

/// The network loop's handle on a logged-in server session.
///
/// The socket belongs to two tasks: a reader that decodes packets into
/// [`ServerEvent`]s, and a writer that sends queued packets one at a time,
/// each under `SERVER_WRITE_TIMEOUT_SECS`. Both talk to the loop through
/// bounded queues and nothing on this handle awaits, so a slow or hostile
/// server can stall its own session but not UDP, KAD, the Ember DHT, timers
/// or IPC. Dropping the handle stops both tasks and closes the socket.
///
/// A send returning `Ok` means the packet is queued, not that it reached the
/// server; a write that later fails ends the session through
/// [`ServerLink::write_failure`], which the server tick checks.
pub struct ServerLink {
    pub session: ServerSession,
    /// Connected server's soft per-client file limit (`GetSoftFiles()` in
    /// eMule). 0 = unknown. Used to cap `OP_OFFERFILES` like eMule does.
    soft_files: u32,
    encrypted: bool,
    outbound: mpsc::Sender<Vec<u8>>,
    inbound: mpsc::Receiver<ServerInbound>,
    /// Set by the first failed or timed-out write and never cleared. A write
    /// abandoned part-way leaves a partial frame on the wire and, on an
    /// obfuscated connection, an RC4 send keystream the server no longer
    /// agrees with, so nothing written afterwards can be parsed.
    write_failure: Arc<OnceLock<String>>,
    search_replies: SearchReplies,
    reader: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
}

/// The search a server reply is credited to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchTicket {
    pub request_id: u64,
    /// A reply row whose name contains none of these was not an answer to
    /// this search. Empty accepts every row.
    pub match_terms: Vec<String>,
}

/// What became of a search handed to [`ServerLink::send_search_expr_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchSend {
    Sent,
    /// Held until the server answers the request ahead of it, or that answer
    /// is given up on; [`ServerLink::take_deferred_search`] hands it back.
    Deferred,
}

/// Pairs `OP_SEARCHRESULT` replies with the requests that asked for them.
///
/// The reply names no request; a server answers `OP_SEARCHREQUEST` and
/// `OP_QUERY_MORE_RESULT` in the order they arrive, so a reply belongs to the
/// oldest request still owed one. Keeping at most one owed at a time is what
/// makes that unambiguous: a search started while an answer is owed waits for
/// it, and the answer is credited to the search that asked, not the one that
/// replaced it.
///
/// A wait can be given up on so the search held behind it goes out. The
/// request given up on is kept until then: a reply with nothing sent since is
/// its late answer. Once another request has gone out, the next reply could
/// be either one's:
///
/// - Both requests belong to the same search (a related search's co-share
///   request after its own keyword request, a More page): the reply is that
///   search's either way, and the waiting request takes it.
/// - The waiting request has match terms: a reply with a row sharing one is
///   its answer, and the caller drops the rows that share none. A reply none
///   of whose rows shares one is the earlier request's.
/// - It has none (a co-share request, a filter-only search): a reply with a
///   row sharing none of the earlier request's terms is the waiting one's. A
///   reply whose every row shares one is the earlier request's, and so is any
///   reply when neither has terms, since nothing tells them apart and
///   crediting another search's rows is worse than missing a reply.
///
/// A reply judged the earlier request's is discarded and the waiting request
/// stays owed. An empty reply credits no rows, so the waiting request takes
/// it. One the waiting request takes may still have been the earlier one's,
/// so the next reply with nothing sent since is credited to it as well.
#[derive(Debug, Default)]
struct SearchReplies {
    awaiting: Option<Awaiting>,
    deferred: Option<(SearchTicket, Vec<u8>)>,
    /// The request whose wait was given up on, or that was credited with an
    /// answer that might have been its predecessor's, while no request has
    /// been sent after it: an unexpected reply is its answer.
    stale: Option<SearchTicket>,
    /// What `OP_QUERY_MORE_RESULT` continues: the server pages the last
    /// search it answered.
    last_answered: Option<SearchTicket>,
}

#[derive(Debug)]
struct Awaiting {
    ticket: SearchTicket,
    sent_at: std::time::Instant,
    /// The stale request this one was sent after, whose answer might still
    /// arrive ahead of this one's.
    after: Option<SearchTicket>,
}

/// Whether a reply whose rows carry `names`, arriving after `earlier` was
/// given up on and `waiting` was sent, answers `waiting` (see
/// [`SearchReplies`]).
fn ambiguous_reply_answers_waiting(
    waiting: &SearchTicket,
    earlier: &SearchTicket,
    names: &[&str],
) -> bool {
    use crate::search::query::name_contains_any_term;
    if names.is_empty() || waiting.request_id == earlier.request_id {
        return true;
    }
    if !waiting.match_terms.is_empty() {
        return names
            .iter()
            .any(|name| name_contains_any_term(name, &waiting.match_terms));
    }
    !earlier.match_terms.is_empty()
        && names
            .iter()
            .any(|name| !name_contains_any_term(name, &earlier.match_terms))
}

impl SearchReplies {
    fn owed(&self) -> bool {
        self.awaiting.is_some()
    }

    fn defer(&mut self, ticket: SearchTicket, expr: &[u8]) {
        if let Some((replaced, _)) = &self.deferred {
            debug!(
                "Server search {} superseded by {} before it was sent",
                replaced.request_id, ticket.request_id
            );
        }
        self.deferred = Some((ticket, expr.to_vec()));
    }

    fn sent(&mut self, ticket: SearchTicket, now: std::time::Instant) {
        self.awaiting = Some(Awaiting {
            ticket,
            sent_at: now,
            after: self.stale.take(),
        });
    }

    fn more_ticket(&self, request_id: u64) -> SearchTicket {
        self.last_answered
            .as_ref()
            .filter(|t| t.request_id == request_id)
            .cloned()
            .unwrap_or(SearchTicket {
                request_id,
                match_terms: Vec::new(),
            })
    }

    /// The request a reply whose rows carry `names` answers.
    fn answered<'a>(&mut self, names: impl IntoIterator<Item = &'a str>) -> Option<SearchTicket> {
        let Some(awaiting) = self.awaiting.take() else {
            let ticket = self.stale.take()?;
            self.last_answered = Some(ticket.clone());
            return Some(ticket);
        };
        if let Some(earlier) = &awaiting.after {
            let names: Vec<&str> = names.into_iter().collect();
            if !ambiguous_reply_answers_waiting(&awaiting.ticket, earlier, &names) {
                debug!(
                    "Server reply does not look like search {}'s; taking it for search {} given up on before it",
                    awaiting.ticket.request_id, earlier.request_id
                );
                self.awaiting = Some(Awaiting {
                    after: None,
                    ..awaiting
                });
                return None;
            }
            // Its own answer may still be behind this one.
            self.stale = Some(awaiting.ticket.clone());
        }
        self.last_answered = Some(awaiting.ticket.clone());
        Some(awaiting.ticket)
    }

    fn expire(&mut self, wait: std::time::Duration, now: std::time::Instant) -> Option<u64> {
        let awaiting = self.awaiting.as_ref()?;
        if now.saturating_duration_since(awaiting.sent_at) < wait {
            return None;
        }
        let awaiting = self.awaiting.take()?;
        let request_id = awaiting.ticket.request_id;
        self.stale = Some(awaiting.ticket);
        Some(request_id)
    }

    fn take_deferred(&mut self) -> Option<(SearchTicket, Vec<u8>)> {
        if self.owed() {
            return None;
        }
        self.deferred.take()
    }
}

impl Drop for ServerLink {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

async fn run_server_reader(mut half: ServerReadHalf, inbound: mpsc::Sender<ServerInbound>) {
    loop {
        let (opcode, payload) = match half.read_packet().await {
            Ok(packet) => packet,
            Err(e) if is_unreadable_packet(&e) => {
                warn!("{e}; discarded");
                continue;
            }
            Err(e) => {
                debug!("Server packet read error: {e}");
                let _ = inbound.send(ServerInbound::Closed(e.to_string())).await;
                return;
            }
        };
        debug!(
            "Server packet: opcode=0x{opcode:02X}, {} bytes",
            payload.len()
        );
        // Caught so the session ends with the reason attached; an uncaught
        // panic would only show up as the reader having gone away.
        let events = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            parse_server_event(opcode, &payload)
        })) {
            Ok(events) => events,
            Err(panic) => {
                let what = panic
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic payload".to_string());
                let _ = inbound
                    .send(ServerInbound::Closed(format!(
                        "server packet 0x{opcode:02X} parse panicked: {what}"
                    )))
                    .await;
                return;
            }
        };
        for event in events {
            if inbound.send(ServerInbound::Event(event)).await.is_err() {
                return;
            }
        }
    }
}

async fn run_server_writer(
    mut half: ServerWriteHalf,
    mut outbound: mpsc::Receiver<Vec<u8>>,
    write_failure: Arc<OnceLock<String>>,
) {
    while let Some(wire) = outbound.recv().await {
        if let Some(opcode) = wire.get(5) {
            debug!("Server write: opcode=0x{opcode:02X}, wire={} bytes", wire.len());
        }
        if let Err(e) = half.write_packet(&wire).await {
            warn!("Server write failed ({e}); connection marked unusable");
            let _ = write_failure.set(e.to_string());
            return;
        }
    }
}

impl ServerLink {
    fn spawn(
        transport: ServerTransport,
        session: ServerSession,
        write_queue: usize,
        event_queue: usize,
    ) -> Self {
        let encrypted = matches!(transport, ServerTransport::Encrypted(_));
        let (read_half, write_half) = transport.into_halves();
        let (outbound, outbound_rx) = mpsc::channel(write_queue);
        let (inbound_tx, inbound) = mpsc::channel(event_queue);
        let write_failure = Arc::new(OnceLock::new());
        let reader = tokio::spawn(run_server_reader(read_half, inbound_tx));
        let writer = tokio::spawn(run_server_writer(
            write_half,
            outbound_rx,
            write_failure.clone(),
        ));
        Self {
            session,
            soft_files: 0,
            encrypted,
            outbound,
            inbound,
            write_failure,
            search_replies: SearchReplies::default(),
            reader,
            writer,
        }
    }

    /// Why this session can no longer be written to, if a write has failed or
    /// timed out. Once set the session is unusable and should be dropped.
    pub fn write_failure(&self) -> Option<&str> {
        self.write_failure.get().map(String::as_str)
    }

    /// Up to `max` events the reader has decoded since the last call, in
    /// arrival order, and — if the reader has stopped — why. Never waits.
    pub fn drain_events(&mut self, max: usize) -> (Vec<ServerEvent>, Option<String>) {
        let mut events = Vec::new();
        while events.len() < max {
            match self.inbound.try_recv() {
                Ok(ServerInbound::Event(event)) => events.push(event),
                Ok(ServerInbound::Closed(reason)) => return (events, Some(reason)),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return (events, Some("server reader stopped".to_string()));
                }
            }
        }
        (events, None)
    }

    /// Queue one packet for the writer. Fails at once, without waiting, when
    /// the session is already broken or the queue is full.
    fn queue_packet(&mut self, protocol: u8, opcode: u8, payload: &[u8]) -> io::Result<()> {
        if let Some(reason) = self.write_failure() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("server connection unusable after earlier write failure: {reason}"),
            ));
        }
        let wire = server_wire_packet(protocol, opcode, payload)?;
        match self.outbound.try_send(wire) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "server write queue full",
            )),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                let _ = self.write_failure.set("server writer stopped".to_string());
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "server writer stopped",
                ))
            }
        }
    }

    fn queue(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        self.queue_packet(OP_EDONKEYHEADER, opcode, payload)
    }

    /// Record the connected server's soft per-client file limit so
    /// `offer_files_chunk_limit` can cap each OP_OFFERFILES the way eMule does.
    pub fn set_soft_files(&mut self, soft_files: u32) {
        self.soft_files = soft_files;
    }

    /// Send a pre-built search expression (AND tree or single keyword) as
    /// `OP_SEARCHREQUEST`. Multi-word queries MUST use the AND-tree wire
    /// format for reliable results across all eD2K servers.
    ///
    /// The result arrives later as `ServerEvent::SearchResult`, and
    /// [`Self::take_search_reply`] says which search it answers. While an
    /// earlier request is still owed its answer this one is held back rather
    /// than sent (see [`SearchReplies`]); a later search replaces it there.
    pub fn send_search_expr_bytes(
        &mut self,
        ticket: SearchTicket,
        expr: &[u8],
    ) -> anyhow::Result<SearchSend> {
        // A server without large-file support cannot parse a 64-bit size
        // leaf; the UDP sweep leaves such servers out for the same reason.
        if self.session.server_flags & SRV_TCPFLG_LARGEFILES == 0
            && crate::network::kad::messages::search_expression_uses_64bit(expr)
        {
            anyhow::bail!("server lacks large-file support for a size limit past 4 GiB");
        }
        if self.search_replies.owed() {
            info!(
                "Holding OP_SEARCHREQUEST for search {} until the server answers search {}",
                ticket.request_id,
                self.search_replies
                    .awaiting
                    .as_ref()
                    .map_or(0, |a| a.ticket.request_id),
            );
            self.search_replies.defer(ticket, expr);
            return Ok(SearchSend::Deferred);
        }
        info!(
            "Queuing OP_SEARCHREQUEST expression ({} bytes payload)",
            expr.len(),
        );
        self.queue(OP_SEARCHREQUEST, expr)?;
        self.search_replies.sent(ticket, std::time::Instant::now());
        Ok(SearchSend::Sent)
    }

    /// Which search the `OP_SEARCHRESULT` just received, carrying `results`,
    /// answers, or `None` when it answers none still owed one (see
    /// [`SearchReplies`]). The caller still checks that search is waiting.
    pub fn take_search_reply(&mut self, results: &[ServerSearchResult]) -> Option<SearchTicket> {
        self.search_replies
            .answered(results.iter().map(|r| r.file_name.as_str()))
    }

    /// Stop holding the next search behind a request the server has left
    /// unanswered for `wait`, returning its search id. Its answer, if it still
    /// comes before another request goes out, is credited to it.
    pub fn expire_search_reply(&mut self, wait: std::time::Duration) -> Option<u64> {
        self.search_replies.expire(wait, std::time::Instant::now())
    }

    /// The search held back by [`Self::send_search_expr_bytes`], once nothing
    /// is owed ahead of it. The caller decides whether it is still wanted.
    pub fn take_deferred_search(&mut self) -> Option<(SearchTicket, Vec<u8>)> {
        self.search_replies.take_deferred()
    }

    /// Whether a search reply is owed or a search is held back waiting.
    pub fn search_reply_outstanding(&self) -> bool {
        self.search_replies.owed() || self.search_replies.deferred.is_some()
    }

    /// Send a source request to the server (eMule DownloadQueue.cpp format).
    /// Uses OP_GETSOURCES_OBFU only when our connection is encrypted (so our
    /// login advertised crypt) AND the server supports it; otherwise plain
    /// OP_GETSOURCES — see the opcode selection below for why.
    /// Returns the number of bytes sent on the wire (header + opcode +
    /// payload) so callers can attribute the cost to source-exchange
    /// overhead in the Statistics panel. Returns 0 when the request was
    /// silently skipped (e.g. the server lacks LARGEFILES support).
    pub fn send_get_sources(&mut self, file_hash: &[u8; 16], file_size: u64) -> anyhow::Result<u64> {
        let mut payload = Vec::with_capacity(28);
        payload.extend_from_slice(file_hash);
        let srv_flags = self.session.server_flags;
        let supports_large = (srv_flags & SRV_TCPFLG_LARGEFILES) != 0;
        // Match eMule's `CPartFile::IsLargeFile()` boundary (OLD_MAX_EMULE_FILE_SIZE),
        // NOT u32::MAX. Files in the (OLD_MAX_EMULE_FILE_SIZE, u32::MAX] window are
        // large on the wire (uploaders offer them with the 64-bit encoding), so a
        // 32-bit source request won't match the server's large-file index.
        let is_large = file_size > OLD_MAX_EMULE_FILE_SIZE;
        if is_large && !supports_large {
            debug!("Skipping source query for large file — server does not support LARGEFILES");
            return Ok(0);
        }
        if is_large {
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&file_size.to_le_bytes());
        } else {
            payload.extend_from_slice(&(file_size as u32).to_le_bytes());
        }
        // Only request the *obfuscated* source variant when our login actually
        // advertised crypt support to this server. `login()` only sets
        // SRVCAP_SUPPORTCRYPT/REQUESTCRYPT on an encrypted connection (plain
        // Lugdunum connections that claim crypt get dropped), so on a plain
        // connection we announced "no crypt". Sending OP_GETSOURCES_OBFU there
        // is inconsistent with that login — the server sees a non-crypt client
        // asking for obfuscated sources and silently ignores the request,
        // returning no OP_FOUNDSOURCES at all. eMule keeps these in lockstep
        // (it only emits OP_GETSOURCES_OBFU when its crypt layer is enabled,
        // which is also when its login advertises crypt). Mirror that: use the
        // OBFU opcode only when this connection is encrypted AND the server
        // supports it; otherwise send the plain OP_GETSOURCES.
        let is_encrypted = self.encrypted;
        let opcode = if is_encrypted && (srv_flags & SRV_TCPFLG_TCPOBFUSCATION) != 0 {
            OP_GETSOURCES_OBFU
        } else {
            OP_GETSOURCES
        };
        debug!(
            "OP_GETSOURCES: opcode={} (0x{:02X}), file_size={}, conn_encrypted={}, srv_obfu={}",
            if opcode == OP_GETSOURCES_OBFU {
                "OBFU"
            } else {
                "PLAIN"
            },
            opcode,
            file_size,
            is_encrypted,
            (srv_flags & SRV_TCPFLG_TCPOBFUSCATION) != 0,
        );
        self.queue(opcode, &payload)?;
        // Wire framing: 1 protocol + 4 length + 1 opcode + payload.
        Ok(6 + payload.len() as u64)
    }

    /// eMule keep-alive: send empty OP_OFFERFILES (file count = 0). The only
    /// empty offer that is ever sent; servers read it as nothing else.
    pub fn keep_alive(&mut self) -> anyhow::Result<()> {
        self.queue(OP_OFFERFILES, &0u32.to_le_bytes())?;
        Ok(())
    }

    /// Send eMule's `OP_GETSERVERLIST` to ask the server for its known
    /// peer servers. The response arrives later as `OP_SERVERLIST` and
    /// is parsed by `ServerList::add_from_server_list_packet`. Called
    /// after login when `add_servers_from_server` is enabled.
    pub fn request_server_list(&mut self) -> anyhow::Result<()> {
        self.queue(OP_GETSERVERLIST, &[])?;
        debug!("Queued OP_GETSERVERLIST request to server");
        Ok(())
    }

    /// Ask for the next page of the last search the server answered (eMule
    /// `SearchMore`), crediting it to `request_id`. Refused while a reply is
    /// owed or a search is held back: the page would answer the wrong one.
    pub fn request_more_results(&mut self, request_id: u64) -> anyhow::Result<()> {
        if self.search_reply_outstanding() {
            anyhow::bail!("a server search reply is still outstanding");
        }
        self.queue(OP_QUERY_MORE_RESULT, &[])?;
        let ticket = self.search_replies.more_ticket(request_id);
        self.search_replies.sent(ticket, std::time::Instant::now());
        debug!("Queued OP_QUERY_MORE_RESULT to server");
        Ok(())
    }

    pub fn request_callback(&mut self, client_id: u32) -> anyhow::Result<()> {
        self.queue(OP_CALLBACKREQUEST, &client_id.to_le_bytes())?;
        info!("Queued callback request for LowID client {client_id}");
        Ok(())
    }

    /// Soft per-packet file cap, exactly like eMule's
    /// `CSharedFileList::SendListToServer`:
    ///
    /// ```text
    /// limit = GetSoftFiles(); if (limit == 0 || limit > 200) limit = 200;
    /// ```
    ///
    /// eMule truncates to that many files in a single packet. Sending the
    /// rest as extra `OP_OFFERFILES` packets at once looks like republishing
    /// to Lugdunum, which answers "Too many files republished by your client
    /// software. Please upgrade it." and can blacklist the client.
    pub fn offer_files_chunk_limit(&self) -> usize {
        if self.soft_files == 0 || self.soft_files > 200 {
            200
        } else {
            self.soft_files as usize
        }
    }

    /// Send a single OP_OFFERFILES packet (one chunk), compressed when the
    /// server supports SRV_TCPFLG_COMPRESSION and that makes it smaller.
    ///
    /// Refuses a chunk with nothing this server can index rather than send it
    /// empty: a zero-file OP_OFFERFILES is the keep-alive, not an offer.
    pub fn offer_files_chunk(&mut self, files: &[OfferFile], tcp_port: u16) -> anyhow::Result<()> {
        let srv_flags = self.session.server_flags;
        if !files
            .iter()
            .any(|file| server_indexes_file_size(file.size, srv_flags))
        {
            anyhow::bail!("OP_OFFERFILES chunk has no file this server can index");
        }
        let payload = build_offer_files_payload(files, srv_flags, self.session.client_id, tcp_port);
        // Compress payload if server supports compression (eMule SharedFileList.cpp)
        if (srv_flags & SRV_TCPFLG_COMPRESSION) != 0 && payload.len() > 100 {
            use flate2::write::ZlibEncoder;
            use flate2::Compression;
            use std::io::Write as _;
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            match encoder.write_all(&payload).and_then(|_| encoder.finish()) {
                Ok(compressed) if compressed.len() < payload.len() => {
                    debug!(
                        "Compressed OP_OFFERFILES: {} -> {} bytes",
                        payload.len(),
                        compressed.len()
                    );
                    self.queue_packet(OP_PACKEDPROT, OP_OFFERFILES, &compressed)?;
                    info!(
                        "Queued compressed OP_OFFERFILES with {} shared files to server",
                        files.len()
                    );
                    return Ok(());
                }
                Ok(_) => debug!("OP_OFFERFILES compression not smaller, sending uncompressed"),
                Err(e) => debug!("OP_OFFERFILES compression failed: {e}, sending uncompressed"),
            }
        }
        self.queue(OP_OFFERFILES, &payload)?;
        info!(
            "Queued OP_OFFERFILES with {} shared files to server",
            files.len()
        );
        Ok(())
    }

    pub fn is_low_id(&self) -> bool {
        self.session.client_id > 0 && self.session.client_id < LOWID_THRESHOLD
    }

    pub fn our_client_id(&self) -> u32 {
        self.session.client_id
    }
}

/// eMule's `EED2KFileType` protocol value (`OtherFunctions.h`, "eserver
/// 17.6+") for an offer's file-type string, when it has one. Archives and CD
/// images are already folded into "Pro" by [`offer_file_type`], matching
/// `GetED2KFileTypeSearchID`; "EmuleCollection" has no integer form.
fn ed2k_file_type_id(file_type: &str) -> Option<u32> {
    match file_type {
        "Audio" => Some(1),
        "Video" => Some(2),
        "Image" => Some(3),
        "Pro" => Some(4),
        "Doc" => Some(5),
        _ => None,
    }
}

/// The `FT_FILETYPE` string eMule publishes for `file_name`:
/// `GetED2KFileTypeSearchTerm(GetED2KFileTypeID(name))`, which files archives
/// and CD images under "Pro" (`OtherFunctions.cpp:1528-1533`). Empty when the
/// extension maps to no type, in which case no tag is sent.
pub fn offer_file_type(file_name: &str) -> String {
    let extension = file_name
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .unwrap_or_default();
    match crate::search::index::infer_file_type(extension).as_str() {
        "Arc" | "Iso" => "Pro".to_string(),
        other => other.to_string(),
    }
}

/// Whether a server with `server_flags` can index a file of `file_size`:
/// past eMule's old 4 GiB limit only with SRV_TCPFLG_LARGEFILES.
pub fn server_indexes_file_size(file_size: u64, server_flags: u32) -> bool {
    file_size <= OLD_MAX_EMULE_FILE_SIZE || server_flags & SRV_TCPFLG_LARGEFILES != 0
}

/// The OP_OFFERFILES body for `files`, using eMule SharedFileList.cpp's
/// per-file encoding; magic client ID/port values stand in for our address
/// when the server supports SRV_TCPFLG_COMPRESSION.
fn build_offer_files_payload(
    files: &[OfferFile],
    srv_flags: u32,
    client_id: u32,
    tcp_port: u16,
) -> Vec<u8> {
    let use_magic_ids = (srv_flags & SRV_TCPFLG_COMPRESSION) != 0;
    // Our address only means something to a peer when we hold a HighID;
    // otherwise eMule offers 0/0 (`SharedFileList.cpp:907-913`).
    let (offered_id, offered_port) = if client_id >= LOWID_THRESHOLD {
        (client_id, tcp_port)
    } else {
        (0, 0)
    };

    let filtered_files: Vec<&OfferFile> = files
        .iter()
        .filter(|file| server_indexes_file_size(file.size, srv_flags))
        .collect();
    if filtered_files.len() != files.len() {
        debug!(
            "OP_OFFERFILES: omitted {} large file(s) because server lacks LARGEFILES",
            files.len() - filtered_files.len()
        );
    }

    let mut payload = Vec::with_capacity(4 + filtered_files.len() * 64);
    payload.extend_from_slice(&(filtered_files.len() as u32).to_le_bytes());
    for file in filtered_files {
        payload.extend_from_slice(&file.hash);

        if use_magic_ids {
            if file.is_complete {
                payload.extend_from_slice(&0xFBFBFBFBu32.to_le_bytes());
                payload.extend_from_slice(&0xFBFBu16.to_le_bytes());
            } else {
                payload.extend_from_slice(&0xFCFCFCFCu32.to_le_bytes());
                payload.extend_from_slice(&0xFCFCu16.to_le_bytes());
            }
        } else {
            payload.extend_from_slice(&offered_id.to_le_bytes());
            payload.extend_from_slice(&offered_port.to_le_bytes());
        }

        let mut tag_count: u32 = 0;
        let mut tags = Vec::new();
        write_string_tag(&mut tags, 0x01, &file.name); // FT_FILENAME
        tag_count += 1;
        // eMule offers files above OLD_MAX_EMULE_FILE_SIZE (not u32::MAX) as
        // large: FT_FILESIZE (low 32) + FT_FILESIZE_HI (high 32, may be 0).
        // Using the same boundary keeps the server's large-file index aligned
        // with our later OP_GETSOURCES so source lookups for ~4 GiB files match.
        if file.size > OLD_MAX_EMULE_FILE_SIZE {
            write_uint32_tag(&mut tags, 0x02, file.size as u32);
            tag_count += 1;
            write_uint32_tag(&mut tags, 0x3A, (file.size >> 32) as u32);
            tag_count += 1;
        } else {
            write_uint32_tag(&mut tags, 0x02, file.size as u32);
            tag_count += 1;
        }
        // FT_FILETYPE (0x03): the integer form for servers that take it and
        // a type that has one, the string otherwise (SharedFileList.cpp:965-983).
        match ed2k_file_type_id(&file.file_type)
            .filter(|_| srv_flags & SRV_TCPFLG_TYPETAGINTEGER != 0)
        {
            Some(type_id) => {
                write_uint32_tag(&mut tags, 0x03, type_id);
                tag_count += 1;
            }
            None if !file.file_type.is_empty() => {
                write_string_tag(&mut tags, 0x03, &file.file_type);
                tag_count += 1;
            }
            None => {}
        }
        payload.extend_from_slice(&tag_count.to_le_bytes());
        payload.extend_from_slice(&tags);
    }
    payload
}

#[derive(Debug, Clone)]
pub enum ServerEvent {
    CallbackRequested {
        ip: String,
        port: u16,
        crypt_options: Option<u8>,
        user_hash: Option<[u8; 16]>,
    },
    CallbackFailed,
    Message(ServerMessageLine),
    /// The server announced the hostname it can be found by on a dynamic IP.
    DynHost(String),
    StatusUpdate {
        users: u32,
        files: u32,
    },
    ServerIdent {
        name: String,
    },
    ServerList {
        data: Vec<u8>,
    },
    SearchResult {
        results: Vec<ServerSearchResult>,
        /// The server's trailing "more results available" byte.
        more: bool,
    },
    FoundSources {
        file_hash: [u8; 16],
        sources: Vec<ServerSource>,
    },
    /// Mid-session `OP_IDCHANGE` — server reassigned our client ID (e.g. after
    /// a successful port-forward retest promotes LowID → HighID).
    IdChange {
        client_id: u32,
        server_flags: u32,
        server_reported_ip: u32,
    },
}

fn parse_server_event(opcode: u8, payload: &[u8]) -> Vec<ServerEvent> {
    let mut events = Vec::new();
    match opcode {
        OP_CALLBACKREQUESTED => {
            if payload.len() >= 6 {
                let ip = std::net::Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                let port = u16::from_le_bytes([payload[4], payload[5]]);
                let crypt_options = payload.get(6).copied();
                let user_hash = if payload.len() >= 23 {
                    let mut hash = [0u8; 16];
                    hash.copy_from_slice(&payload[7..23]);
                    Some(hash)
                } else {
                    None
                };
                info!("Callback requested: connect to {ip}:{port}");
                events.push(ServerEvent::CallbackRequested {
                    ip: ip.to_string(),
                    port,
                    crypt_options,
                    user_hash,
                });
            }
        }
        OP_CALLBACK_FAIL => {
            debug!("Server reported callback failure");
            events.push(ServerEvent::CallbackFailed);
        }
        OP_SERVERMESSAGE => {
            if let Some((lines, dyn_host)) = read_server_message(payload) {
                events.extend(lines.into_iter().map(ServerEvent::Message));
                events.extend(dyn_host.map(ServerEvent::DynHost));
            }
        }
        OP_SERVERSTATUS => {
            if payload.len() >= 8 {
                let users = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let files = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
                events.push(ServerEvent::StatusUpdate { users, files });
            }
        }
        OP_SERVERIDENT => {
            if let Some(name) = parse_server_ident_name(payload) {
                events.push(ServerEvent::ServerIdent { name });
            }
        }
        OP_SERVERLIST => {
            debug!("Got server list from server ({} bytes)", payload.len());
            events.push(ServerEvent::ServerList {
                data: payload.to_vec(),
            });
        }
        OP_SEARCHRESULT => match parse_search_result(payload) {
            Ok((results, more)) => {
                debug!("Server search result: {} files (more={more})", results.len());
                events.push(ServerEvent::SearchResult { results, more });
            }
            Err(e) => {
                // Still the answer to the request it replies to; dropping it
                // would leave that request owed and credit the next reply to it.
                debug!("Failed to parse search result: {e}");
                events.push(ServerEvent::SearchResult {
                    results: Vec::new(),
                    more: false,
                });
            }
        },
        OP_FOUNDSOURCES | OP_FOUNDSOURCES_OBFU => {
            match parse_found_sources(payload, opcode == OP_FOUNDSOURCES_OBFU) {
                Ok((file_hash, sources)) => {
                    debug!(
                        "Server found {} sources for file {}",
                        sources.len(),
                        hex::encode(file_hash)
                    );
                    events.push(ServerEvent::FoundSources { file_hash, sources });
                }
                Err(e) => {
                    debug!("Failed to parse found sources: {e}");
                }
            }
        }
        OP_IDCHANGE => {
            if payload.len() >= 4 {
                let client_id =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let server_flags = if payload.len() >= 8 {
                    u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]])
                } else {
                    0
                };
                let server_reported_ip = if payload.len() >= 16 {
                    let reported =
                        u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]);
                    if reported >= LOWID_THRESHOLD {
                        reported
                    } else {
                        0
                    }
                } else {
                    0
                };
                events.push(ServerEvent::IdChange {
                    client_id,
                    server_flags,
                    server_reported_ip,
                });
            }
        }
        _ => {
            debug!("Ignoring server opcode 0x{opcode:02X}");
        }
    }
    events
}

fn parse_server_ident_name(payload: &[u8]) -> Option<String> {
    // eMule: server_hash(16) + server_ip(4) + server_port(2) + tag_count(4) + tags
    if payload.len() < 26 {
        return None;
    }
    let tag_count =
        u32::from_le_bytes([payload[22], payload[23], payload[24], payload[25]]) as usize;
    server_name_from_tags(payload, 26, tag_count)
}

/// The `ST_SERVERNAME` string out of `tag_count` tags starting at `offset`.
/// Shared by the TCP `OP_SERVERIDENT` and the UDP `OP_SERVER_DESC_RES`, which
/// carry the same tag list behind different headers.
pub(super) fn server_name_from_tags(
    payload: &[u8],
    mut offset: usize,
    tag_count: usize,
) -> Option<String> {
    for _ in 0..tag_count.min(32) {
        if offset >= payload.len() {
            break;
        }
        let raw_tag_type = payload[offset];
        offset += 1;
        // eD2K tags have two encodings on the wire. eMule builds network-packet
        // tags with `CTag::WriteNewEd2kTag`, which uses the compact form —
        // `type | 0x80` followed by a single name-id byte instead of a
        // length-prefixed name — whenever the tag has a numeric id, and accepts
        // both forms when parsing. We advertise `SRVCAP_NEWTAGS`, so a server may
        // answer `OP_SERVERIDENT` compactly; handling only the old form meant the
        // first such tag fell through to the catch-all `break` below and the
        // server name was dropped, leaving the list showing a dotted quad for any
        // server learned from an `OP_SERVERLIST` push. The `.met` *file* parsers
        // are correct to reject `0x80`: `CTag::WriteTagToFile` always writes the
        // old form to disk, so the two cases genuinely differ.
        let compact = raw_tag_type & 0x80 != 0;
        let tag_type = raw_tag_type & 0x7F;
        let name_id = if compact {
            if offset >= payload.len() {
                break;
            }
            let id = payload[offset];
            offset += 1;
            Some(id)
        } else {
            if offset + 3 > payload.len() {
                break;
            }
            let name_len = u16::from_le_bytes([payload[offset], payload[offset + 1]]) as usize;
            offset += 2;
            if offset + name_len > payload.len() {
                break;
            }
            let id = if name_len == 1 {
                Some(payload[offset])
            } else {
                None
            };
            offset += name_len;
            id
        };

        match tag_type {
            0x02 => {
                if offset + 2 > payload.len() {
                    break;
                }
                let slen = u16::from_le_bytes([payload[offset], payload[offset + 1]]) as usize;
                offset += 2;
                if offset + slen > payload.len() {
                    break;
                }
                if name_id == Some(0x01) {
                    if let Ok(s) = std::str::from_utf8(&payload[offset..offset + slen]) {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            return Some(crate::security::sanitize_remote_text(trimmed, 256));
                        }
                    }
                }
                offset += slen;
            }
            0x01 => offset = offset.saturating_add(16), // HASH
            0x03 | 0x04 => offset = offset.saturating_add(4), // UINT32/FLOAT32
            0x05 | 0x09 => offset = offset.saturating_add(1), // BOOL/UINT8
            0x06 => {
                if offset + 2 > payload.len() {
                    break;
                }
                let bits = u16::from_le_bytes([payload[offset], payload[offset + 1]]) as usize;
                offset = offset.saturating_add(2 + bits.div_ceil(8));
            }
            0x07 => {
                if offset + 4 > payload.len() {
                    break;
                }
                let len = u32::from_le_bytes([
                    payload[offset],
                    payload[offset + 1],
                    payload[offset + 2],
                    payload[offset + 3],
                ]) as usize;
                offset = offset.saturating_add(4 + len);
            }
            0x08 => offset = offset.saturating_add(2), // UINT16
            0x0A => {
                if offset >= payload.len() {
                    break;
                }
                let len = payload[offset] as usize;
                offset = offset.saturating_add(1 + len);
            }
            0x0B => offset = offset.saturating_add(8), // UINT64
            0x11..=0x20 => {
                let len = (tag_type - 0x10) as usize;
                if offset + len > payload.len() {
                    break;
                }
                if name_id == Some(0x01) {
                    if let Ok(s) = std::str::from_utf8(&payload[offset..offset + len]) {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            return Some(crate::security::sanitize_remote_text(trimmed, 256));
                        }
                    }
                }
                offset += len;
            }
            _ => break,
        }
        if offset > payload.len() {
            break;
        }
    }
    None
}

// CT_SERVER_FLAGS capability bits (from eMule Opcodes.h)
const SRVCAP_ZLIB: u32 = 0x0001;
const SRVCAP_NEWTAGS: u32 = 0x0008;
const SRVCAP_UNICODE: u32 = 0x0010;
const SRVCAP_LARGEFILES: u32 = 0x0100;
const SRVCAP_SUPPORTCRYPT: u32 = 0x0200;
const SRVCAP_REQUESTCRYPT: u32 = 0x0400;

const CT_NAME: u8 = 0x01;
const CT_VERSION: u8 = 0x11;
const CT_SERVER_FLAGS: u8 = 0x20;
const CT_EMULE_VERSION: u8 = 0xFB;

fn build_login_request(user_hash: &[u8; 16], tcp_port: u16, nickname: &str, flags: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);

    // eMule: WriteHash16 + WriteUInt32(clientID) + WriteUInt16(port)
    buf.extend_from_slice(user_hash);
    buf.extend_from_slice(&0u32.to_le_bytes()); // client ID 0 = request new
    buf.extend_from_slice(&tcp_port.to_le_bytes());

    // eMule sends exactly 4 tags
    let tag_count: u32 = 4;
    buf.extend_from_slice(&tag_count.to_le_bytes());

    // Tag 1: CT_NAME (0x01) - nickname string
    write_string_tag(&mut buf, CT_NAME, nickname);

    // Tag 2: CT_VERSION (0x11) - EDONKEYVERSION = 0x3C
    write_uint32_tag(&mut buf, CT_VERSION, 0x3C);

    // Tag 3: CT_SERVER_FLAGS (0x20) - capability flags
    write_uint32_tag(&mut buf, CT_SERVER_FLAGS, flags);

    // Tag 4: CT_EMULE_VERSION (0xFB) - (compat << 24) | (major << 17) | (minor << 10) | (update << 7)
    // Claim 0.50a (last official eMule release) — must match build_hello_inner.
    // The update field is the letter's offset from 'a' (`Emule.cpp:316`), so
    // 'a' is 0.
    let emule_version: u32 = 50u32 << 10;
    write_uint32_tag(&mut buf, CT_EMULE_VERSION, emule_version);

    buf
}

fn write_string_tag(buf: &mut Vec<u8>, name_id: u8, value: &str) {
    buf.push(0x02); // TAGTYPE_STRING
    buf.extend_from_slice(&1u16.to_le_bytes()); // name length = 1
    buf.push(name_id);
    // Truncate at a UTF-8 char boundary rather than an arbitrary byte
    // offset, so an overlong value never splits a multi-byte codepoint
    // (the receiving peer decodes this as UTF-8 and would otherwise show
    // a mangled/replacement-character tail).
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
    let clamped = clamped.as_bytes();
    buf.extend_from_slice(&(clamped.len() as u16).to_le_bytes());
    buf.extend_from_slice(clamped);
}

fn write_uint32_tag(buf: &mut Vec<u8>, name_id: u8, value: u32) {
    buf.push(0x03); // TAGTYPE_UINT32
    buf.extend_from_slice(&1u16.to_le_bytes()); // name length = 1
    buf.push(name_id);
    buf.extend_from_slice(&value.to_le_bytes());
}

// ---------------------------------------------------------------------------
// Boolean search tree reference encoder (L12), test builds only
// ---------------------------------------------------------------------------

// The two ED2K search comparison operators `write_search_node` emits
// (SearchFile.h).
#[cfg(test)]
const ED2K_SEARCH_OP_GREATER_EQUAL: u8 = 0x03;
#[cfg(test)]
const ED2K_SEARCH_OP_LESS_EQUAL: u8 = 0x04;

// Wire-format node type bytes for the search tree, read by
// `write_search_node`. An operator node is `SEARCH_NODE_OPERATOR` followed by
// one of the `SEARCH_BOOL_*` bytes.
#[cfg(test)]
const SEARCH_NODE_OPERATOR: u8 = 0x00;
#[cfg(test)]
const SEARCH_BOOL_AND: u8 = 0x00;
#[cfg(test)]
const SEARCH_BOOL_OR: u8 = 0x01;
#[cfg(test)]
const SEARCH_BOOL_NOT: u8 = 0x02;
#[cfg(test)]
const SEARCH_LEAF_STRING: u8 = 0x01;
#[cfg(test)]
const SEARCH_LEAF_META_STRING: u8 = 0x02;
#[cfg(test)]
const SEARCH_LEAF_META_UINT32: u8 = 0x03;

// Single-byte tag-name IDs used inside search meta constraints. Read only by
// `write_search_node`, same as the node bytes above.
#[cfg(test)]
const FT_FILESIZE_TAG: u8 = 0x02;
#[cfg(test)]
const FT_FILETYPE_TAG: u8 = 0x03;
#[cfg(test)]
const FT_FILEFORMAT_TAG: u8 = 0x04;
#[cfg(test)]
const FT_SOURCES_TAG: u8 = 0x15;

/// A boolean search expression tree matching eMule's OP_SEARCHREQUEST wire format.
///
/// Operators carry two children (prefix notation on the wire: operator byte,
/// then left subtree, then right subtree).  Leaf nodes encode either a plain
/// search string or a typed meta-constraint (size, type, extension, sources).
///
/// Test builds only: live searches serialize through
/// [`crate::network::kad::messages::build_search_expression_with_node`], which
/// also covers Kad and 64-bit size leaves, and go out via
/// [`ServerLink::send_search_expr_bytes`]. This tree and its helpers let the
/// `search_tree_*` tests pin the eD2K search wire format byte for byte,
/// independently of that shared builder — which is what would catch the shared
/// builder drifting away from what eD2K servers accept.
#[cfg(test)]
#[derive(Debug, Clone)]
pub enum SearchExpression {
    String(String),
    And(Box<SearchExpression>, Box<SearchExpression>),
    Or(Box<SearchExpression>, Box<SearchExpression>),
    Not(Box<SearchExpression>, Box<SearchExpression>),
    MinSize(u64),
    MaxSize(u64),
    FileType(String),
    FileExtension(String),
    MinAvailability(u32),
}

/// Serialize a [`SearchExpression`] tree into the eMule search-request wire
/// format suitable for use as the payload of an `OP_SEARCHREQUEST` packet.
///
/// Called by the `search_tree_*` tests only — see [`SearchExpression`].
#[cfg(test)]
pub fn build_search_tree(expr: &SearchExpression) -> Vec<u8> {
    let mut buf = Vec::new();
    write_search_node(&mut buf, expr);
    buf
}

// Reached only through `build_search_tree`, and recursively from itself.
#[cfg(test)]
fn write_search_node(buf: &mut Vec<u8>, expr: &SearchExpression) {
    match expr {
        SearchExpression::String(s) => {
            buf.push(SEARCH_LEAF_STRING);
            let bytes = s.as_bytes();
            let max_len = bytes.len().min(u16::MAX as usize);
            let clamped_len = truncate_utf8_safe(bytes, max_len);
            buf.extend_from_slice(&(clamped_len as u16).to_le_bytes());
            buf.extend_from_slice(&bytes[..clamped_len]);
        }
        SearchExpression::And(left, right) => {
            buf.extend([SEARCH_NODE_OPERATOR, SEARCH_BOOL_AND]);
            write_search_node(buf, left);
            write_search_node(buf, right);
        }
        SearchExpression::Or(left, right) => {
            buf.extend([SEARCH_NODE_OPERATOR, SEARCH_BOOL_OR]);
            write_search_node(buf, left);
            write_search_node(buf, right);
        }
        SearchExpression::Not(left, right) => {
            buf.extend([SEARCH_NODE_OPERATOR, SEARCH_BOOL_NOT]);
            write_search_node(buf, left);
            write_search_node(buf, right);
        }
        SearchExpression::MinSize(size) => {
            let clamped = (*size).min(u32::MAX as u64) as u32;
            write_search_meta_uint32(buf, clamped, ED2K_SEARCH_OP_GREATER_EQUAL, FT_FILESIZE_TAG);
        }
        SearchExpression::MaxSize(size) => {
            let clamped = (*size).min(u32::MAX as u64) as u32;
            write_search_meta_uint32(buf, clamped, ED2K_SEARCH_OP_LESS_EQUAL, FT_FILESIZE_TAG);
        }
        SearchExpression::FileType(t) => {
            write_search_meta_string(buf, t, FT_FILETYPE_TAG);
        }
        SearchExpression::FileExtension(ext) => {
            write_search_meta_string(buf, ext, FT_FILEFORMAT_TAG);
        }
        SearchExpression::MinAvailability(avail) => {
            write_search_meta_uint32(buf, *avail, ED2K_SEARCH_OP_GREATER_EQUAL, FT_SOURCES_TAG);
        }
    }
}

/// Find the largest byte index <= max_len that doesn't split a multi-byte UTF-8 codepoint.
///
/// Only `write_search_node` calls it.
#[cfg(test)]
fn truncate_utf8_safe(bytes: &[u8], max_len: usize) -> usize {
    let mut len = max_len.min(bytes.len());
    while len > 0 && (bytes[len - 1] & 0xC0) == 0x80 {
        len -= 1;
    }
    if len > 0 && bytes[len - 1] >= 0xC0 {
        let start = len - 1;
        let expected = if bytes[start] < 0xE0 {
            2
        } else if bytes[start] < 0xF0 {
            3
        } else {
            4
        };
        if start + expected > max_len {
            len = start;
        }
    }
    len
}

/// Wire format: `0x03 | value(u32 LE) | comparison_op(u8) | tag_name_len(u16 LE) | tag_name`
///
/// Only `write_search_node` calls it.
#[cfg(test)]
fn write_search_meta_uint32(buf: &mut Vec<u8>, value: u32, op: u8, tag_name_id: u8) {
    buf.push(SEARCH_LEAF_META_UINT32);
    buf.extend_from_slice(&value.to_le_bytes());
    buf.push(op);
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.push(tag_name_id);
}

/// Wire format: `0x02 | value_len(u16 LE) | value | tag_name_len(u16 LE) | tag_name`
///
/// Only `write_search_node` calls it.
#[cfg(test)]
fn write_search_meta_string(buf: &mut Vec<u8>, value: &str, tag_name_id: u8) {
    buf.push(SEARCH_LEAF_META_STRING);
    let bytes = value.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    buf.extend_from_slice(bytes);
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.push(tag_name_id);
}

/// Read one eMule-style tag (supports both old and "new tags" compressed format).
/// Returns (name_id, tag_type, was read successfully).
fn read_tag_header(cursor: &mut Cursor<&[u8]>) -> Option<(u8, u8, Option<String>)> {
    let raw_type = ReadBytesExt::read_u8(cursor).ok()?;

    if raw_type & 0x80 != 0 {
        // New tag format: high bit set → single-byte name follows, type is low 7 bits
        let tag_type = raw_type & 0x7F;
        let name_id = ReadBytesExt::read_u8(cursor).ok()?;
        Some((name_id, tag_type, None))
    } else {
        // Old format: u16 name length + name bytes
        let name_len = ReadBytesExt::read_u16::<LittleEndian>(cursor).ok()? as usize;
        // Cap the name length before allocating: a hostile/buggy server can
        // advertise name_len up to 65535 on every tag (256 tags/result), and
        // `vec![0u8; name_len]` is allocated before the read can fail. eMule
        // tag names are tiny; 256 matches `messages.rs` MAX_TAG_NAME_LEN.
        const MAX_TAG_NAME_LEN: usize = 256;
        if name_len > MAX_TAG_NAME_LEN {
            return None;
        }
        if name_len == 1 {
            let name_id = ReadBytesExt::read_u8(cursor).ok()?;
            Some((name_id, raw_type, None))
        } else {
            // Preserve the string name: ED2K servers send media metadata under
            // string tag names ("Artist"/"length"/"bitrate"/"codec"/...), which
            // map to no single-byte id. Lowercased so the caller can match
            // case-insensitively.
            let mut name_buf = vec![0u8; name_len];
            Read::read_exact(cursor, &mut name_buf).ok()?;
            let name = String::from_utf8_lossy(&name_buf).to_ascii_lowercase();
            Some((0u8, raw_type, Some(name)))
        }
    }
}

/// FT_FILESIZE (0x02) and FT_FILESIZE_HI (0x3A) as eMule reads them
/// (`SearchFile.cpp`): at whatever integer width they came in, since eMule's
/// tag writer puts a small value such as a high half of 1 in one byte; in
/// either order; and a 64-bit FT_FILESIZE as the whole size, which leaves
/// FT_FILESIZE_HI unread.
#[derive(Default, Clone, Copy)]
pub(super) struct FileSizeTags {
    pub(super) size: u64,
    whole: bool,
}

impl FileSizeTags {
    /// Take `value` when `name_id` is one of the two size tags, and say so.
    /// `wide` is a 64-bit integer tag.
    pub(super) fn apply(&mut self, name_id: u8, value: u64, wide: bool) -> bool {
        match name_id {
            0x02 if wide => {
                self.size = value;
                self.whole = true;
            }
            0x02 if !self.whole => {
                self.size = (self.size & 0xFFFF_FFFF_0000_0000) | (value & 0xFFFF_FFFF)
            }
            0x3A if !self.whole => {
                self.size = (self.size & 0xFFFF_FFFF) | ((value & 0xFFFF_FFFF) << 32)
            }
            0x02 | 0x3A => {}
            _ => return false,
        }
        true
    }
}

/// Accumulator for the per-result tags we care about (filled across the tag
/// loop, then moved into a [`ServerSearchResult`]).
#[derive(Default)]
struct ServerResultTags {
    file_name: String,
    file_size: FileSizeTags,
    source_count: u32,
    complete_sources: u32,
    rating: Option<u8>,
    comment: Option<String>,
    media: crate::types::MediaMetadata,
}

/// Parse an eMule media-length string ("h:mm:ss" / "mm:ss" / "ss") into whole
/// seconds (matches `ConvertED2KTag` in eMule's SearchFile.cpp).
fn parse_media_length_str(s: &str) -> Option<u32> {
    let parts: Vec<u32> = s
        .split(':')
        .map(|p| p.trim().parse::<u32>().ok())
        .collect::<Option<Vec<u32>>>()?;
    match parts.as_slice() {
        // Saturating: a garbage wire string ("99999:99999:99999") would
        // otherwise wrap in release and report a nonsense duration.
        [h, m, sec] => Some(
            h.saturating_mul(3600)
                .saturating_add(m.saturating_mul(60))
                .saturating_add(*sec),
        ),
        [m, sec] => Some(m.saturating_mul(60).saturating_add(*sec)),
        [sec] => Some(*sec),
        _ => None,
    }
}

/// Longest file name a server search result keeps, in characters.
///
/// The row has one name, used for display and as the name a download starts
/// under, and `start_download` already cuts that to 255 bytes, so nothing a
/// download can use is lost; 8192 characters of name only ever reached the
/// results table.
pub(crate) const MAX_RESULT_NAME_CHARS: usize = 512;
/// And in bytes: `mark_spam` refuses a name longer than this
/// (`MAX_MARK_SPAM_FILENAME`), so a row past it could not be marked.
pub(crate) const MAX_RESULT_NAME_BYTES: usize = 1024;

/// `name` cut to [`MAX_RESULT_NAME_CHARS`] and [`MAX_RESULT_NAME_BYTES`],
/// keeping a short extension so the row still has the file type and extension
/// the filters and download read.
pub(crate) fn cap_result_name(name: String) -> String {
    if name.chars().count() <= MAX_RESULT_NAME_CHARS && name.len() <= MAX_RESULT_NAME_BYTES {
        return name;
    }
    let ext = name
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .filter(|ext| !ext.is_empty() && ext.chars().count() <= 16 && !ext.contains(' '));
    let (chars_left, bytes_left) = match ext {
        Some(ext) => (
            MAX_RESULT_NAME_CHARS - ext.chars().count() - 1,
            MAX_RESULT_NAME_BYTES - ext.len() - 1,
        ),
        None => (MAX_RESULT_NAME_CHARS, MAX_RESULT_NAME_BYTES),
    };
    let mut stem = String::new();
    for c in name.chars().take(chars_left) {
        if stem.len() + c.len_utf8() > bytes_left {
            break;
        }
        stem.push(c);
    }
    match ext {
        Some(ext) => format!("{stem}.{ext}"),
        None => stem,
    }
}

/// A string tag's bytes as text: UTF-8, which every Unicode server sends, with
/// any byte that is not part of valid UTF-8 read as Windows-1252, the code page
/// servers without Unicode support relay most Western names in. One stray
/// byte costs only itself.
pub(crate) fn decode_wire_text(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        text.extend(chunk.invalid().iter().map(|&b| cp1252_char(b)));
    }
    text
}

fn cp1252_char(byte: u8) -> char {
    // 0x80..=0x9F; the five bytes Windows-1252 leaves undefined map to the C1
    // control of the same value, as WHATWG's decoder does.
    const HIGH: [char; 32] = [
        '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
        '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
    ];
    match byte {
        0x80..=0x9F => HIGH[usize::from(byte - 0x80)],
        _ => char::from(byte),
    }
}

impl ServerResultTags {
    /// Route a decoded string value to the right field by tag id (KAD-style
    /// byte ids) or, for old-format tags, by lowercased name.
    fn apply_string(&mut self, name_id: u8, name: Option<&str>, value: String) {
        let value = crate::security::sanitize_remote_text(&value, 8192);
        if name_id == 0x01 {
            self.file_name = cap_result_name(value);
            return;
        }
        if value.is_empty() {
            return;
        }
        let is = |n: &str| name == Some(n);
        match name_id {
            0xF6 => self.comment = Some(value),
            0xD0 => self.media.artist = Some(value),
            0xD1 => self.media.album = Some(value),
            0xD2 => self.media.title = Some(value),
            0xD5 => self.media.codec = Some(value),
            0xD3 => self.media.duration = parse_media_length_str(&value),
            _ if is("comment") || is("description") => self.comment = Some(value),
            _ if is("artist") => self.media.artist = Some(value),
            _ if is("album") => self.media.album = Some(value),
            _ if is("title") => self.media.title = Some(value),
            _ if is("codec") => self.media.codec = Some(value),
            _ if is("length") => self.media.duration = parse_media_length_str(&value),
            _ => {}
        }
    }

    /// Route a decoded unsigned-int value to the right field by tag id or name.
    fn apply_uint(&mut self, name_id: u8, name: Option<&str>, value: u64) {
        let is = |n: &str| name == Some(n);
        // Clamp rather than `as`-truncate, exactly as the UDP parser for these
        // same tag ids does (`server_udp.rs::apply_udp_uint_tag`), so an
        // oversized wire value lands somewhere predictable instead of wrapping
        // into an arbitrary one (a truncated 256 reads as 0 stars, 261 as 5).
        // FT_FILERATING is the low byte (`1..=5`); packed DWORDs also carry a
        // vote count in the upper bytes, so clamping the whole integer with
        // `min(5)` used to map those to five stars.
        match name_id {
            0x15 => self.source_count = value.min(u32::MAX as u64) as u32,
            0x30 => self.complete_sources = value.min(u32::MAX as u64) as u32,
            0xD3 if value > 0 => self.media.duration = Some(value as u32),
            0xD4 if value > 0 => self.media.bitrate = Some(value as u32),
            0xF7 => self.rating = super::comments::unpack_file_rating(value),
            _ if is("bitrate") && value > 0 => self.media.bitrate = Some(value as u32),
            _ if is("length") && value > 0 => self.media.duration = Some(value as u32),
            _ if (is("filerating") || is("rating")) => {
                self.rating = super::comments::unpack_file_rating(value)
            }
            _ => {}
        }
    }
}

/// Read and skip a tag value, extracting file metadata we care about.
/// Handles all eMule tag types including TAGTYPE_STR1..STR16 (0x11..0x20).
fn read_tag_value(
    cursor: &mut Cursor<&[u8]>,
    tag_type: u8,
    name_id: u8,
    name: Option<&str>,
    sink: &mut ServerResultTags,
) -> bool {
    match tag_type {
        // TAGTYPE_HASH (0x01)
        0x01 => {
            let mut buf = [0u8; 16];
            Read::read_exact(cursor, &mut buf).is_ok()
        }
        // TAGTYPE_STRING (0x02)
        0x02 => {
            let slen = match ReadBytesExt::read_u16::<LittleEndian>(cursor) {
                Ok(v) => v as usize,
                Err(_) => return false,
            };
            let start = cursor.position() as usize;
            let end = start.saturating_add(slen);
            if end > cursor.get_ref().len() {
                return false;
            }
            let bytes = cursor.get_ref().get(start..end).unwrap_or(&[]);
            cursor.set_position(end as u64);
            sink.apply_string(name_id, name, decode_wire_text(bytes));
            true
        }
        // TAGTYPE_UINT32 (0x03)
        0x03 => {
            let v = match ReadBytesExt::read_u32::<LittleEndian>(cursor) {
                Ok(v) => v,
                Err(_) => return false,
            };
            if !sink.file_size.apply(name_id, v as u64, false) {
                sink.apply_uint(name_id, name, v as u64);
            }
            true
        }
        // TAGTYPE_FLOAT32 (0x04)
        0x04 => {
            let mut buf = [0u8; 4];
            Read::read_exact(cursor, &mut buf).is_ok()
        }
        // TAGTYPE_BOOL (0x05)
        0x05 => {
            let _ = ReadBytesExt::read_u8(cursor);
            true
        }
        // TAGTYPE_BOOLARRAY (0x06): u16 bit count followed by ceil(count/8)
        // bytes. We don't consume the bits, but we MUST advance past them —
        // returning `false` here (as the previous `_ => false` did) aborted
        // the whole tag loop for the result, dropping the file_size/file_name
        // tags that follow. Matches `server_udp.rs`.
        0x06 => {
            if let Ok(count) = ReadBytesExt::read_u16::<LittleEndian>(cursor) {
                let skip = (count as usize + 7) / 8;
                let pos = cursor.position() as usize;
                let len = cursor.get_ref().len();
                if let Some(end) = pos.checked_add(skip) {
                    if end <= len {
                        cursor.set_position(end as u64);
                        return true;
                    }
                }
            }
            false
        }
        // TAGTYPE_BLOB (0x07)
        0x07 => {
            if let Ok(blob_len) = ReadBytesExt::read_u32::<LittleEndian>(cursor) {
                let skip = blob_len as usize;
                let pos = cursor.position() as usize;
                let len = cursor.get_ref().len();
                // checked_add: avoid pos+skip wrapping on 32-bit usize, which
                // could let a bogus length pass the `<= len` gate.
                if let Some(end) = pos.checked_add(skip) {
                    if end <= len {
                        cursor.set_position(end as u64);
                        return true;
                    }
                }
            }
            false
        }
        // TAGTYPE_UINT16 (0x08)
        0x08 => {
            if let Ok(v) = ReadBytesExt::read_u16::<LittleEndian>(cursor) {
                if !sink.file_size.apply(name_id, v as u64, false) {
                    sink.apply_uint(name_id, name, v as u64);
                }
                true
            } else {
                false
            }
        }
        // TAGTYPE_UINT8 (0x09)
        0x09 => {
            if let Ok(v) = ReadBytesExt::read_u8(cursor) {
                if !sink.file_size.apply(name_id, v as u64, false) {
                    sink.apply_uint(name_id, name, v as u64);
                }
                true
            } else {
                false
            }
        }
        // TAGTYPE_BSOB (0x0A)
        0x0A => {
            if let Ok(bsob_len) = ReadBytesExt::read_u8(cursor) {
                let skip = bsob_len as usize;
                let pos = cursor.position() as usize;
                let len = cursor.get_ref().len();
                if let Some(end) = pos.checked_add(skip) {
                    if end <= len {
                        cursor.set_position(end as u64);
                        return true;
                    }
                }
            }
            false
        }
        // TAGTYPE_UINT64 (0x0B)
        0x0B => {
            if let Ok(v) = ReadBytesExt::read_u64::<LittleEndian>(cursor) {
                if !sink.file_size.apply(name_id, v, true) {
                    sink.apply_uint(name_id, name, v);
                }
                true
            } else {
                false
            }
        }
        // TAGTYPE_STR1..TAGTYPE_STR16 (0x11..0x20) — string with length embedded in type
        t if (0x11..=0x20).contains(&t) => {
            let slen = (t - 0x11 + 1) as usize;
            let mut sbuf = vec![0u8; slen];
            if Read::read_exact(cursor, &mut sbuf).is_err() {
                return false;
            }
            sink.apply_string(name_id, name, decode_wire_text(&sbuf));
            true
        }
        _ => false,
    }
}

/// The results in one `OP_SEARCHRESULT`, and whether the server says it has
/// more to give.
///
/// The flag is the single byte eMule reads after the last record
/// (`SearchList.cpp:264-281`): 0x01 means more, 0x00 or anything else does
/// not. It is only meaningful if every declared record was read in step, so a
/// truncated or desynchronised answer never asks for another page.
///
/// A record is kept only when all its tags were read and it names a file and
/// a size: a record cut short by a bad tag has lost whatever followed it.
pub(crate) fn parse_search_result(
    payload: &[u8],
) -> anyhow::Result<(Vec<ServerSearchResult>, bool)> {
    parse_offered_files(payload, 1000)
}

/// Same `<count 4>(<HASH 16><ID 4><PORT 2><tags>)` record stream as
/// [`parse_search_result`], with a caller-chosen cap on records read — eMule
/// uses the identical layout for `OP_ASKSHAREDFILESANSWER` and
/// `OP_ASKSHAREDFILESDIRANS`, where a peer's library can exceed a server
/// search page.
pub(crate) fn parse_offered_files(
    payload: &[u8],
    max_results: usize,
) -> anyhow::Result<(Vec<ServerSearchResult>, bool)> {
    let mut cursor = Cursor::new(payload);
    let count = ReadBytesExt::read_u32::<LittleEndian>(&mut cursor)? as usize;
    let limit = count.min(max_results);
    let mut results = Vec::with_capacity(limit.min(4096));
    let mut records_read = 0usize;
    let mut last_in_sync = true;

    for _ in 0..limit {
        let mut file_hash = [0u8; 16];
        if Read::read_exact(&mut cursor, &mut file_hash).is_err() {
            break;
        }
        let client_id = match ReadBytesExt::read_u32::<LittleEndian>(&mut cursor) {
            Ok(v) => v,
            Err(_) => break,
        };
        let client_port = match ReadBytesExt::read_u16::<LittleEndian>(&mut cursor) {
            Ok(v) => v,
            Err(_) => break,
        };

        let tag_count = match ReadBytesExt::read_u32::<LittleEndian>(&mut cursor) {
            Ok(v) => v,
            Err(_) => break,
        };
        const MAX_DECLARED_RESULT_TAGS: u32 = 4096;
        if tag_count > MAX_DECLARED_RESULT_TAGS {
            debug!(
                "Dropping search-result record with excessive tag count {tag_count} (cap {MAX_DECLARED_RESULT_TAGS})"
            );
            break;
        }
        let mut tags = ServerResultTags::default();

        let tag_limit = tag_count.min(256);
        let mut in_sync = true;
        for _ in 0..tag_limit {
            let (name_id, tag_type, name) = match read_tag_header(&mut cursor) {
                Some(v) => v,
                None => {
                    in_sync = false;
                    break;
                }
            };
            if !read_tag_value(&mut cursor, tag_type, name_id, name.as_deref(), &mut tags) {
                in_sync = false;
                break;
            }
        }
        // A result may legitimately carry more than the cap; consume (and
        // discard) the surplus tags so the cursor stays aligned for the next
        // result record. Without this, tag_count > 256 desyncs the parser and
        // every subsequent result decodes from the wrong offset (garbage
        // hashes/names). Only safe to skip when the capped loop stayed in sync.
        if in_sync && tag_count > tag_limit {
            let mut discard = ServerResultTags::default();
            for _ in tag_limit..tag_count {
                let (name_id, tag_type, name) = match read_tag_header(&mut cursor) {
                    Some(v) => v,
                    None => {
                        in_sync = false;
                        break;
                    }
                };
                if !read_tag_value(
                    &mut cursor,
                    tag_type,
                    name_id,
                    name.as_deref(),
                    &mut discard,
                ) {
                    in_sync = false;
                    break;
                }
            }
        }

        // If a tag failed to decode mid-record the cursor is no longer aligned
        // to the next result; stop rather than decoding subsequent entries from
        // a mid-tag offset (which would emit garbage rows). The surplus-tag
        // path above keeps us aligned on success, so only a desync forces the
        // break. Mirrors the UDP sibling in `server_udp.rs`.
        last_in_sync = in_sync;
        if !in_sync {
            break;
        }
        records_read += 1;
        if tags.file_name.is_empty() || tags.file_size.size == 0 {
            continue;
        }
        results.push(ServerSearchResult {
            file_hash,
            client_id,
            client_port,
            file_name: tags.file_name,
            file_size: tags.file_size.size,
            source_count: tags.source_count,
            complete_source_count: tags.complete_sources,
            rating: tags.rating,
            comment: tags.comment,
            media: tags.media,
        });
    }

    let aligned = records_read == count && last_in_sync;
    let trailing = payload.len().saturating_sub(cursor.position() as usize);
    let more = aligned && trailing == 1 && payload.last() == Some(&0x01);
    Ok((results, more))
}

fn parse_found_sources(
    payload: &[u8],
    obfuscated: bool,
) -> anyhow::Result<([u8; 16], Vec<ServerSource>)> {
    if payload.len() < 17 {
        anyhow::bail!(
            "found_sources payload too short ({} bytes, need at least 17)",
            payload.len()
        );
    }
    let mut cursor = Cursor::new(payload);
    let mut file_hash = [0u8; 16];
    Read::read_exact(&mut cursor, &mut file_hash)?;
    let count = ReadBytesExt::read_u8(&mut cursor)? as usize;
    let mut sources = Vec::with_capacity(count);

    for _ in 0..count {
        // A truncated tail must not discard the sources we already parsed
        // successfully: a short/garbled final record should still leave the
        // earlier (valid) sources usable, matching eMule's tolerant parsing.
        let id = match ReadBytesExt::read_u32::<LittleEndian>(&mut cursor) {
            Ok(v) => v,
            Err(_) => break,
        };
        let port = match ReadBytesExt::read_u16::<LittleEndian>(&mut cursor) {
            Ok(v) => v,
            Err(_) => break,
        };
        let crypt_options = if obfuscated {
            match ReadBytesExt::read_u8(&mut cursor) {
                Ok(v) => Some(v),
                Err(_) => break,
            }
        } else {
            None
        };
        let user_hash = if crypt_options.is_some_and(|opts| (opts & 0x80) != 0) {
            let mut hash = [0u8; 16];
            if Read::read_exact(&mut cursor, &mut hash).is_err() {
                break;
            }
            Some(hash)
        } else {
            None
        };
        // Strip the 0x80 "hash follows" flag — only bits 0-2 are peer connect options
        let connect_opts = crypt_options.map(|opts| opts & 0x7F);
        if id < LOWID_THRESHOLD {
            sources.push(ServerSource {
                ip: String::new(),
                port,
                client_id: id,
                crypt_options: connect_opts,
                user_hash,
            });
        } else {
            let ip = std::net::Ipv4Addr::from(id.to_le_bytes());
            sources.push(ServerSource {
                ip: ip.to_string(),
                port,
                client_id: 0,
                crypt_options: connect_opts,
                user_hash,
            });
        }
    }

    Ok((file_hash, sources))
}

async fn read_server_packet_timeout<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> io::Result<(u8, Vec<u8>)> {
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        read_server_packet(reader),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "server read timed out"))?
}

const OP_PACKEDPROT: u8 = 0xD4;
const MAX_UNCOMPRESSED_SERVER_PACKET: usize = 300_000;

async fn read_server_packet<R: AsyncReadExt + Unpin>(reader: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let protocol = reader.read_u8().await?;
    read_server_packet_after_protocol(reader, protocol).await
}

/// Await `read`, failing with `TimedOut` if it delivers nothing for
/// [`SERVER_PACKET_IDLE_TIMEOUT_SECS`].
///
/// Applied per step rather than once around the whole body so that progress
/// resets the clock: a slow but live transfer is never cut off, while a server
/// that goes quiet mid-packet is detected without waiting out the total budget.
pub(super) async fn read_step<T>(
    read: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    match tokio::time::timeout(
        std::time::Duration::from_secs(SERVER_PACKET_IDLE_TIMEOUT_SECS),
        read,
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "server stopped sending mid-packet",
        )),
    }
}

/// Whether a server packet asks for sources or answers that, which the network
/// loop counts as source exchange.
fn is_source_packet(opcode: u8) -> bool {
    matches!(opcode, OP_GETSOURCES | OP_GETSOURCES_OBFU | OP_FOUNDSOURCES | OP_FOUNDSOURCES_OBFU)
}

/// Count a packet received from the server, of `payload_len` bytes on the wire.
pub(super) fn note_packet_received(opcode: u8, payload_len: usize) {
    if !is_source_packet(opcode) {
        crate::storage::statistics::server_session().record_download(6 + payload_len as u64);
    }
}

/// Count a whole packet sent to the server.
fn note_packet_sent(wire: &[u8]) {
    if !wire.get(5).is_some_and(|opcode| is_source_packet(*opcode)) {
        crate::storage::statistics::server_session().record_upload(wire.len() as u64);
    }
}

/// The rest of a server packet, once its protocol byte has been consumed.
///
/// Split out so the reader can wait indefinitely for the *first* byte — where
/// giving up provably consumed nothing — and read the remainder under a long,
/// fatal budget. `read_exact` is not cancel-safe, so a deadline that fires
/// anywhere after the first byte leaves the reader parked mid-payload with no
/// way to resynchronize.
async fn read_server_packet_after_protocol<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    protocol: u8,
) -> io::Result<(u8, Vec<u8>)> {
    if protocol != OP_EDONKEYHEADER && protocol != OP_PACKEDPROT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected server protocol byte: 0x{protocol:02X}"),
        ));
    }
    let length = read_step(reader.read_u32_le()).await? as usize;
    if length == 0 || length > 5 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid server packet length",
        ));
    }
    let opcode = read_step(reader.read_u8()).await?;
    let payload_len = length - 1;
    let mut payload = Vec::new();
    if payload_len > 0 {
        // Grow the buffer as bytes actually arrive rather than eagerly
        // allocating the full declared length (up to 5 MiB). A slow/hostile
        // server would otherwise pin that memory for the whole read window
        // before sending a single byte.
        payload.reserve(payload_len.min(64 * 1024));
        let mut remaining = payload_len;
        let mut chunk = [0u8; 32 * 1024];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            read_step(reader.read_exact(&mut chunk[..want])).await?;
            payload.extend_from_slice(&chunk[..want]);
            remaining -= want;
        }
    }
    note_packet_received(opcode, payload_len);

    if protocol == OP_PACKEDPROT {
        let decompressed =
            decompress_server_payload(&payload).map_err(|e| unreadable_packet(opcode, e))?;
        debug!(
            "Decompressed server packet: opcode=0x{opcode:02X}, {payload_len} -> {} bytes",
            decompressed.len()
        );
        Ok((opcode, decompressed))
    } else {
        Ok((opcode, payload))
    }
}

/// A packed packet that would not inflate. It was read whole, so the stream is
/// still in step: eMule drops just that packet (`CServerSocket::PacketReceived`)
/// and goes on, where ending the session lost the server over one answer.
#[derive(Debug)]
pub(super) struct UnreadablePacket {
    opcode: u8,
    reason: String,
}

impl std::fmt::Display for UnreadablePacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "server packet 0x{:02X} would not decompress: {}", self.opcode, self.reason)
    }
}

impl std::error::Error for UnreadablePacket {}

pub(super) fn unreadable_packet(opcode: u8, e: io::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, UnreadablePacket { opcode, reason: e.to_string() })
}

fn is_unreadable_packet(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<UnreadablePacket>())
}

fn decompress_server_payload(compressed: &[u8]) -> io::Result<Vec<u8>> {
    use flate2::read::ZlibDecoder;
    use std::io::Read;

    let mut decoder = ZlibDecoder::new(compressed);
    let mut decompressed = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = decoder.read(&mut buf)?;
        if n == 0 {
            break;
        }
        decompressed.extend_from_slice(&buf[..n]);
        if decompressed.len() > MAX_UNCOMPRESSED_SERVER_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed server packet exceeds size limit",
            ));
        }
    }
    Ok(decompressed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    fn message_payload(text: &str) -> Vec<u8> {
        let mut payload = (text.len() as u16).to_le_bytes().to_vec();
        payload.extend_from_slice(text.as_bytes());
        payload
    }

    /// A packed packet that will not inflate is read whole and set apart, and
    /// the packet after it reads as usual.
    #[tokio::test]
    async fn a_packet_that_will_not_decompress_leaves_the_stream_readable() {
        let mut wire = vec![OP_PACKEDPROT];
        wire.extend_from_slice(&4u32.to_le_bytes());
        wire.extend_from_slice(&[0x33, 0x01, 0x02, 0x03]);
        let text = message_payload("hi");
        wire.push(OP_EDONKEYHEADER);
        wire.extend_from_slice(&(1 + text.len() as u32).to_le_bytes());
        wire.push(0x38);
        wire.extend_from_slice(&text);

        let mut reader: &[u8] = &wire;
        let bad = read_server_packet(&mut reader).await.unwrap_err();
        assert!(is_unreadable_packet(&bad), "{bad}");
        let (opcode, payload) = read_server_packet(&mut reader).await.unwrap();
        assert_eq!((opcode, payload), (0x38, text));
    }

    /// A welcome is read line by line as eMule reads it: ERROR and WARNING
    /// lines at their level, the rest as text, and a `[emDynIP: host]` line
    /// for the server's hostname.
    #[test]
    fn a_server_message_is_read_line_by_line() {
        let (lines, dyn_host) = read_server_message(&message_payload(
            "Welcome to Dyn\r\nERROR : you are banned\r\nWARNING: low id\r\n\r\n[emDynIP: Dyn.Example.org]\r\n",
        ))
        .unwrap();
        assert_eq!(
            lines,
            vec![
                ServerMessageLine::Info("Welcome to Dyn".into()),
                ServerMessageLine::Error("you are banned".into()),
                ServerMessageLine::Warning("low id".into()),
                ServerMessageLine::Info("[emDynIP: Dyn.Example.org]".into()),
            ]
        );
        assert_eq!(dyn_host.as_deref(), Some("dyn.example.org"));
        assert_eq!(lines[1].log_line(), "Server error: you are banned");

        let (_, none) = read_server_message(&message_payload("[emDynIP: 1.2.3.4]")).unwrap();
        assert_eq!(none, None, "an address is not a hostname");
        assert!(read_server_message(&[5, 0, b'h']).is_none(), "shorter than it says");
        assert!(read_server_message(&[1]).is_none());
    }

    /// One long welcome cannot grow past the old single-line limit by being
    /// split into lines.
    #[test]
    fn a_server_message_keeps_to_its_character_budget() {
        let text = format!("{}\n{}", "a".repeat(4000), "b".repeat(4000));
        let (lines, _) = read_server_message(&message_payload(&text)).unwrap();
        let kept: usize = lines
            .iter()
            .map(|line| match line {
                ServerMessageLine::Info(t) | ServerMessageLine::Warning(t) | ServerMessageLine::Error(t) => {
                    t.chars().count()
                }
            })
            .sum();
        assert_eq!(kept, MAX_SERVER_MESSAGE_CHARS);
    }

    #[test]
    fn server_ident_skips_standard_unknown_tag_before_name() {
        let mut payload = vec![0u8; 26];
        payload[22..26].copy_from_slice(&2u32.to_le_bytes());
        payload.push(0x07); // TAGTYPE_BLOB
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.push(0x99);
        payload.extend_from_slice(&3u32.to_le_bytes());
        payload.extend_from_slice(&[1, 2, 3]);
        payload.push(0x02); // TAGTYPE_STRING
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.push(0x01); // server-name tag id
        payload.extend_from_slice(&8u16.to_le_bytes());
        payload.extend_from_slice(b"MyServer");

        assert_eq!(
            parse_server_ident_name(&payload).as_deref(),
            Some("MyServer")
        );
    }

    /// eMule writes network-packet tags with `WriteNewEd2kTag`, which uses the
    /// compact `type | 0x80` + name-id form for any tag with a numeric id. Only
    /// handling the old form meant the first compact tag hit the catch-all `break`
    /// and the server name was dropped, leaving a dotted quad in the server list.
    #[test]
    fn server_ident_reads_a_compact_name_tag() {
        let mut payload = vec![0u8; 26];
        payload[22..26].copy_from_slice(&1u32.to_le_bytes());
        payload.push(0x02 | 0x80); // compact TAGTYPE_STRING
        payload.push(0x01); // server-name tag id, no length prefix
        payload.extend_from_slice(&8u16.to_le_bytes());
        payload.extend_from_slice(b"Compact!");

        assert_eq!(
            parse_server_ident_name(&payload).as_deref(),
            Some("Compact!")
        );
    }

    /// A compact tag ahead of the name must be skipped correctly rather than
    /// desynchronising the loop or aborting it.
    #[test]
    fn server_ident_skips_a_compact_tag_before_the_name() {
        let mut payload = vec![0u8; 26];
        payload[22..26].copy_from_slice(&2u32.to_le_bytes());
        payload.push(0x03 | 0x80); // compact TAGTYPE_UINT32
        payload.push(0x99);
        payload.extend_from_slice(&7u32.to_le_bytes());
        payload.push(0x02 | 0x80); // compact TAGTYPE_STRING
        payload.push(0x01);
        payload.extend_from_slice(&6u16.to_le_bytes());
        payload.extend_from_slice(b"Second");

        assert_eq!(parse_server_ident_name(&payload).as_deref(), Some("Second"));
    }

    #[tokio::test]
    async fn read_packet_reads_loopback_server_message() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let payload = {
                let mut p = Vec::new();
                p.extend_from_slice(&2u16.to_le_bytes());
                p.extend_from_slice(b"hi");
                p
            };
            let mut packet = Vec::new();
            packet.push(OP_EDONKEYHEADER);
            packet.extend_from_slice(&((1 + payload.len()) as u32).to_le_bytes());
            packet.push(OP_SERVERMESSAGE);
            packet.extend_from_slice(&payload);
            socket.write_all(&packet).await.unwrap();
            socket.flush().await.unwrap();
            let _ = shutdown_rx.await;
        });

        let mut conn = Ed2kServerConnection::connect(addr).await.unwrap();
        let (opcode, payload) = conn.read_packet().await.unwrap();
        let _ = shutdown_tx.send(());
        let events = parse_server_event(opcode, &payload);

        assert!(matches!(
            events.as_slice(),
            [ServerEvent::Message(ServerMessageLine::Info(msg))] if msg == "hi"
        ));
    }

    async fn loopback_connection() -> (Ed2kServerConnection, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let conn = Ed2kServerConnection::connect(addr).await.unwrap();
        (conn, accept.await.unwrap())
    }

    fn test_session(server_flags: u32) -> ServerSession {
        ServerSession {
            client_id: 0x0102_0304,
            server_flags,
            server_name: String::new(),
            user_count: 0,
            file_count: 0,
            server_list_data: None,
            motd_messages: Vec::new(),
            server_reported_ip: 0,
            dyn_host: None,
        }
    }

    async fn loopback_link(write_queue: usize) -> (ServerLink, TcpStream) {
        let (conn, peer) = loopback_connection().await;
        let link = ServerLink::spawn(conn.transport, test_session(0), write_queue, SERVER_EVENT_QUEUE);
        (link, peer)
    }

    fn server_message(text: &str) -> Vec<u8> {
        let mut payload = (text.len() as u16).to_le_bytes().to_vec();
        payload.extend_from_slice(text.as_bytes());
        server_wire_packet(OP_EDONKEYHEADER, OP_SERVERMESSAGE, &payload).unwrap()
    }

    /// Drain the link until `done` holds for everything collected so far, or
    /// five seconds pass.
    async fn drain_until(
        link: &mut ServerLink,
        done: impl Fn(&[ServerEvent], &Option<String>) -> bool,
    ) -> (Vec<ServerEvent>, Option<String>) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut events = Vec::new();
        let mut closed = None;
        while !done(&events, &closed) && std::time::Instant::now() < deadline {
            let (more, reason) = link.drain_events(SERVER_EVENT_QUEUE);
            events.extend(more);
            closed = closed.or(reason);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        (events, closed)
    }

    /// The network loop counts these as source exchange already.
    #[test]
    fn source_packets_are_left_out_of_the_server_count() {
        for opcode in [OP_GETSOURCES, OP_GETSOURCES_OBFU, OP_FOUNDSOURCES, OP_FOUNDSOURCES_OBFU] {
            assert!(is_source_packet(opcode));
        }
        for opcode in [OP_LOGINREQUEST, OP_OFFERFILES, OP_SEARCHREQUEST, OP_SEARCHRESULT, OP_SERVERLIST] {
            assert!(!is_source_packet(opcode));
        }
    }

    #[tokio::test]
    async fn the_link_frames_queued_writes_and_delivers_decoded_events() {
        let (mut link, mut peer) = loopback_link(SERVER_WRITE_QUEUE).await;

        link.keep_alive().unwrap();
        let mut wire = [0u8; 10];
        tokio::time::timeout(std::time::Duration::from_secs(5), peer.read_exact(&mut wire))
            .await
            .expect("keep-alive never reached the server")
            .unwrap();
        assert_eq!(
            wire.to_vec(),
            server_wire_packet(OP_EDONKEYHEADER, OP_OFFERFILES, &0u32.to_le_bytes()).unwrap()
        );

        peer.write_all(&server_message("hi")).await.unwrap();
        let (events, closed) = drain_until(&mut link, |events, _| !events.is_empty()).await;
        assert!(matches!(events.as_slice(), [ServerEvent::Message(ServerMessageLine::Info(msg))] if msg == "hi"));
        assert!(closed.is_none());
    }

    /// The whole point of the link: a server that stops reading may stall its
    /// own writer, but every send on the network loop returns at once, and a
    /// full queue is reported as back-pressure rather than a broken session.
    #[tokio::test]
    async fn a_server_that_stops_reading_never_blocks_a_send() {
        let (mut link, _peer) = loopback_link(2).await;
        let payload = vec![0x5Au8; 256 * 1024];

        let mut spent = std::time::Duration::ZERO;
        let mut refused = None;
        for _ in 0..4096 {
            let started = std::time::Instant::now();
            let result = link.queue(OP_SEARCHREQUEST, &payload);
            spent += started.elapsed();
            if let Err(e) = result {
                refused = Some(e);
                break;
            }
            tokio::task::yield_now().await;
        }

        let err = refused.expect("the queue never filled against a server that does not read");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(link.write_failure().is_none());
        assert!(spent < std::time::Duration::from_secs(1), "sends took {spent:?}");
    }

    #[tokio::test]
    async fn a_closed_server_is_reported_after_what_it_sent_first() {
        let (mut link, mut peer) = loopback_link(SERVER_WRITE_QUEUE).await;
        peer.write_all(&server_message("bye")).await.unwrap();
        drop(peer);

        let (events, closed) = drain_until(&mut link, |_, closed| closed.is_some()).await;
        assert!(matches!(events.as_slice(), [ServerEvent::Message(ServerMessageLine::Info(msg))] if msg == "bye"));
        assert!(closed.is_some(), "the reader must report the close");
    }

    #[tokio::test]
    async fn dropping_the_link_closes_the_socket() {
        let (link, mut peer) = loopback_link(SERVER_WRITE_QUEUE).await;
        drop(link);

        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), peer.read(&mut buf))
            .await
            .expect("the socket stayed open after the link was dropped")
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn failed_write_makes_every_later_write_fail_fast_without_touching_the_wire() {
        let (mut link, mut peer) = loopback_link(SERVER_WRITE_QUEUE).await;
        assert!(link.write_failure().is_none());

        link.write_failure.set("server write timed out".to_string()).unwrap();

        let err = link.keep_alive().unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::BrokenPipe)
        );
        assert!(link.request_callback(0x00AB_CDEF).is_err());
        assert!(link.request_more_results(1).is_err());
        assert!(link.send_get_sources(&[7u8; 16], 1024).is_err());
        assert!(link.offer_files_chunk(&[offer("movie.avi")], 4662).is_err());
        assert!(link.send_search_expr_bytes(ticket(1, &[]), b"x").is_err());
        assert!(
            !link.search_reply_outstanding(),
            "a request that never reached the queue is owed nothing"
        );
        // A later failure does not overwrite the first, root-cause reason.
        assert_eq!(link.write_failure(), Some("server write timed out"));

        drop(link);
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), peer.read(&mut buf))
            .await
            .expect("peer read timed out")
            .unwrap();
        assert_eq!(n, 0, "a broken connection must not put further frames on the wire");
    }

    fn ticket(request_id: u64, terms: &[&str]) -> SearchTicket {
        SearchTicket {
            request_id,
            match_terms: terms.iter().map(|t| t.to_string()).collect(),
        }
    }

    /// Search B started before the server answered search A: the answer that
    /// arrives next is A's, and B goes out only after it.
    #[tokio::test]
    async fn a_search_started_while_one_is_owed_waits_for_its_answer() {
        let (mut link, mut peer) = loopback_link(SERVER_WRITE_QUEUE).await;

        assert_eq!(
            link.send_search_expr_bytes(ticket(1, &["alpha"]), b"A").unwrap(),
            SearchSend::Sent
        );
        assert_eq!(
            link.send_search_expr_bytes(ticket(2, &["bravo"]), b"B").unwrap(),
            SearchSend::Deferred
        );
        assert_eq!(
            link.send_search_expr_bytes(ticket(3, &["charlie"]), b"C").unwrap(),
            SearchSend::Deferred,
            "a newer search replaces the one held back"
        );
        assert!(link.request_more_results(1).is_err());
        assert!(link.take_deferred_search().is_none(), "search 1 is still owed");

        let mut wire = vec![0u8; 7];
        tokio::time::timeout(std::time::Duration::from_secs(5), peer.read_exact(&mut wire))
            .await
            .expect("search 1 never reached the server")
            .unwrap();
        assert_eq!(wire, server_wire_packet(OP_EDONKEYHEADER, OP_SEARCHREQUEST, b"A").unwrap());

        assert_eq!(link.take_search_reply(&[]), Some(ticket(1, &["alpha"])));
        assert_eq!(link.take_search_reply(&[]), None, "nothing else is owed");
        let (held, expr) = link.take_deferred_search().expect("search 3 was held");
        assert_eq!(held, ticket(3, &["charlie"]));
        assert_eq!(expr, b"C");
        assert!(!link.search_reply_outstanding());
    }

    #[test]
    fn more_results_are_credited_to_the_search_they_continue() {
        let mut replies = SearchReplies::default();
        let now = std::time::Instant::now();
        replies.sent(ticket(7, &["alpha"]), now);
        assert_eq!(replies.answered(std::iter::empty()), Some(ticket(7, &["alpha"])));
        assert_eq!(replies.more_ticket(7), ticket(7, &["alpha"]));
        // Search More for a search the server did not answer last keeps no
        // terms rather than borrowing another search's.
        assert_eq!(replies.more_ticket(8), ticket(8, &[]));
    }

    /// A server that never answers cannot hold the next search back forever.
    #[test]
    fn an_unanswered_request_is_given_up_on_after_the_wait() {
        let mut replies = SearchReplies::default();
        let sent_at = std::time::Instant::now();
        let wait = std::time::Duration::from_secs(28);
        replies.sent(ticket(1, &[]), sent_at);
        replies.defer(ticket(2, &[]), b"B");

        assert_eq!(replies.expire(wait, sent_at + wait / 2), None);
        assert!(replies.take_deferred().is_none());

        assert_eq!(replies.expire(wait, sent_at + wait), Some(1));
        let (held, _) = replies.take_deferred().expect("search 2 is released");
        assert_eq!(held.request_id, 2);
    }

    /// The answer to a request whose wait ran out, arriving before anything
    /// else was sent, is that request's: inside its own timeout it is used.
    #[test]
    fn a_late_answer_with_nothing_sent_since_is_its_own_searchs() {
        let mut replies = SearchReplies::default();
        let sent_at = std::time::Instant::now();
        let wait = std::time::Duration::from_secs(28);
        replies.sent(ticket(1, &["alpha"]), sent_at);
        assert_eq!(replies.expire(wait, sent_at + wait), Some(1));
        assert_eq!(replies.answered(["alpha.avi"]), Some(ticket(1, &["alpha"])));
        assert_eq!(replies.answered(["alpha.avi"]), None, "one reply per request");
    }

    /// Search 2 went out after search 1's wait ran out. A reply sharing none
    /// of search 2's words is search 1's late answer, and search 2 is still
    /// owed its own; a reply that does share one is search 2's.
    #[test]
    fn after_an_expiry_the_waiting_searchs_words_decide_whose_reply_it_is() {
        let wait = std::time::Duration::from_secs(28);
        let start = |replies: &mut SearchReplies| {
            let sent_at = std::time::Instant::now();
            replies.sent(ticket(1, &["alpha"]), sent_at);
            replies.expire(wait, sent_at + wait);
            replies.sent(ticket(2, &["bravo"]), sent_at + wait);
        };

        let mut replies = SearchReplies::default();
        start(&mut replies);
        assert_eq!(replies.answered(["alpha.avi", "alpha 2.avi"]), None);
        assert!(replies.owed(), "search 2's own answer is still to come");
        assert_eq!(replies.answered(["alpha bravo.avi"]), Some(ticket(2, &["bravo"])));
        assert!(!replies.owed());

        let mut replies = SearchReplies::default();
        start(&mut replies);
        assert_eq!(replies.answered(["bravo.avi"]), Some(ticket(2, &["bravo"])));
        // Had that been search 1's answer after all, search 2's follows it.
        assert_eq!(replies.answered(["bravo 2.avi"]), Some(ticket(2, &["bravo"])));

        // An empty reply credits no rows: the waiting search takes it.
        let mut replies = SearchReplies::default();
        start(&mut replies);
        assert_eq!(replies.answered(std::iter::empty()), Some(ticket(2, &["bravo"])));
    }

    /// A search with no words of its own (a co-share request, a filter-only
    /// search) sent after search 1 was given up on cannot take search 1's late
    /// answer: the earlier search's words are what rule a reply in or out.
    #[test]
    fn a_wordless_search_does_not_take_the_earlier_searchs_late_answer() {
        let wait = std::time::Duration::from_secs(28);
        let start = |replies: &mut SearchReplies, earlier: SearchTicket, waiting: SearchTicket| {
            let sent_at = std::time::Instant::now();
            replies.sent(earlier, sent_at);
            replies.expire(wait, sent_at + wait);
            replies.sent(waiting, sent_at + wait);
        };

        let mut replies = SearchReplies::default();
        start(&mut replies, ticket(1, &["alpha"]), ticket(2, &[]));
        assert_eq!(replies.answered(["alpha.avi", "alpha 2.avi"]), None);
        assert!(replies.owed(), "search 2's own answer is still to come");
        assert_eq!(replies.answered(["other.avi"]), Some(ticket(2, &[])));

        let mut replies = SearchReplies::default();
        start(&mut replies, ticket(1, &["alpha"]), ticket(2, &[]));
        assert_eq!(
            replies.answered(["alpha.avi", "unrelated.mkv"]),
            Some(ticket(2, &[])),
            "a row search 1 could not have matched makes it search 2's"
        );

        // Neither has words: nothing tells the replies apart.
        let mut replies = SearchReplies::default();
        start(&mut replies, ticket(1, &[]), ticket(2, &[]));
        assert_eq!(replies.answered(["anything.avi"]), None);
        assert_eq!(replies.answered(["anything.avi"]), Some(ticket(2, &[])));

        // A co-share request after its own search's keyword request: the reply
        // is that search's either way.
        let mut replies = SearchReplies::default();
        start(&mut replies, ticket(5, &["alpha"]), ticket(5, &[]));
        assert_eq!(replies.answered(["alpha.avi"]), Some(ticket(5, &[])));
    }

    #[test]
    fn an_unparsable_search_result_still_answers_its_request() {
        let events = parse_server_event(OP_SEARCHRESULT, &[0x01, 0x00]);
        assert!(matches!(
            events.as_slice(),
            [ServerEvent::SearchResult { results, more: false }] if results.is_empty()
        ));
    }

    #[tokio::test]
    async fn socket_write_error_marks_connection_unusable() {
        let (mut link, peer) = loopback_link(SERVER_WRITE_QUEUE).await;
        drop(peer);

        for _ in 0..200 {
            if link.write_failure().is_some() {
                break;
            }
            let _ = link.keep_alive();
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let reason = link
            .write_failure()
            .expect("writes to a closed peer never failed")
            .to_string();
        assert!(!reason.contains("earlier write failure"));

        let err = link.keep_alive().unwrap_err();
        assert!(err.to_string().contains("earlier write failure"));
    }

    fn offer(name: &str) -> OfferFile {
        OfferFile {
            hash: [1u8; 16],
            name: name.to_string(),
            size: 1000,
            is_complete: true,
            file_type: offer_file_type(name),
        }
    }

    /// FT_FILETYPE of the one file in an OP_OFFERFILES body, as
    /// `(tag type, value bytes)`. Every tag the builder writes uses the old
    /// one-byte-name form.
    fn offered_file_type(payload: &[u8]) -> Option<(u8, Vec<u8>)> {
        let mut pos = 4 + 16 + 4 + 2;
        let tag_count = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap());
        pos += 4;
        for _ in 0..tag_count {
            let tag_type = payload[pos];
            assert_eq!(u16::from_le_bytes([payload[pos + 1], payload[pos + 2]]), 1);
            let name_id = payload[pos + 3];
            pos += 4;
            let len = match tag_type {
                0x02 => {
                    let len = u16::from_le_bytes([payload[pos], payload[pos + 1]]) as usize;
                    pos += 2;
                    len
                }
                0x03 => 4,
                other => panic!("unexpected tag type 0x{other:02X}"),
            };
            let value = payload[pos..pos + len].to_vec();
            pos += len;
            if name_id == 0x03 {
                return Some((tag_type, value));
            }
        }
        None
    }

    #[test]
    fn offer_file_type_follows_emules_search_terms() {
        assert_eq!(offer_file_type("movie.AVI"), "Video");
        assert_eq!(offer_file_type("song.mp3"), "Audio");
        assert_eq!(offer_file_type("photo.jpg"), "Image");
        assert_eq!(offer_file_type("setup.exe"), "Pro");
        assert_eq!(offer_file_type("book.pdf"), "Doc");
        assert_eq!(offer_file_type("backup.tar.gz"), "Pro", "archives publish as Pro");
        assert_eq!(offer_file_type("disc.iso"), "Pro", "CD images publish as Pro");
        assert_eq!(offer_file_type("set.emulecollection"), "EmuleCollection");
        assert_eq!(offer_file_type("README"), "");
        assert_eq!(offer_file_type("odd.unknownext"), "");
    }

    #[test]
    fn offers_carry_the_integer_file_type_to_servers_that_take_it() {
        let flags = SRV_TCPFLG_TYPETAGINTEGER;
        for (name, id) in [("movie.avi", 2u32), ("song.mp3", 1), ("pack.zip", 4), ("book.pdf", 5)] {
            let payload = build_offer_files_payload(&[offer(name)], flags, 0, 4662);
            assert_eq!(
                offered_file_type(&payload),
                Some((0x03, id.to_le_bytes().to_vec())),
                "{name}"
            );
        }
    }

    #[test]
    fn offers_fall_back_to_the_file_type_string() {
        let payload = build_offer_files_payload(&[offer("movie.avi")], 0, 0, 4662);
        assert_eq!(offered_file_type(&payload), Some((0x02, b"Video".to_vec())));

        // No integer form exists for a collection, even on a server that
        // takes integers (`SharedFileList.cpp:975-982`).
        let payload = build_offer_files_payload(
            &[offer("set.emulecollection")],
            SRV_TCPFLG_TYPETAGINTEGER,
            0,
            4662,
        );
        assert_eq!(
            offered_file_type(&payload),
            Some((0x02, b"EmuleCollection".to_vec()))
        );

        let payload = build_offer_files_payload(&[offer("README")], SRV_TCPFLG_TYPETAGINTEGER, 0, 4662);
        assert_eq!(offered_file_type(&payload), None);
    }

    /// `(client id, port)` the first file in an OP_OFFERFILES body is offered
    /// under.
    fn offered_address(payload: &[u8]) -> (u32, u16) {
        let at = 4 + 16;
        (
            u32::from_le_bytes(payload[at..at + 4].try_into().unwrap()),
            u16::from_le_bytes([payload[at + 4], payload[at + 5]]),
        )
    }

    #[test]
    fn only_a_highid_offers_its_address() {
        let highid = 0x0102_0304;
        let lowid = 0x00AB_CDEF;
        let files = [offer("movie.avi")];
        assert_eq!(
            offered_address(&build_offer_files_payload(&files, 0, highid, 4662)),
            (highid, 4662)
        );
        assert_eq!(
            offered_address(&build_offer_files_payload(&files, 0, lowid, 4662)),
            (0, 0)
        );
        assert_eq!(
            offered_address(&build_offer_files_payload(&files, SRV_TCPFLG_COMPRESSION, lowid, 4662)),
            (0xFBFB_FBFB, 0xFBFB),
            "the status markers do not depend on our ID"
        );
    }

    #[tokio::test]
    async fn a_chunk_the_server_cannot_index_is_refused_rather_than_sent_empty() {
        let (mut link, _peer) = loopback_link(SERVER_WRITE_QUEUE).await;
        assert_eq!(link.session.server_flags & SRV_TCPFLG_LARGEFILES, 0);

        assert!(link.offer_files_chunk(&[], 4662).is_err());
        let mut huge = offer("disc.iso");
        huge.size = OLD_MAX_EMULE_FILE_SIZE + 1;
        assert!(link.offer_files_chunk(&[huge], 4662).is_err());
        assert!(link.offer_files_chunk(&[offer("disc.iso")], 4662).is_ok());
        assert!(!server_indexes_file_size(OLD_MAX_EMULE_FILE_SIZE + 1, 0));
        assert!(server_indexes_file_size(OLD_MAX_EMULE_FILE_SIZE + 1, SRV_TCPFLG_LARGEFILES));
    }

    /// One result record: FT_FILENAME, then FT_FILESIZE unless `size` is 0.
    fn search_record(hash: u8, name: &[u8], size: u32) -> Vec<u8> {
        let mut record = [hash; 16].to_vec();
        record.extend_from_slice(&0x0102_0304u32.to_le_bytes());
        record.extend_from_slice(&4662u16.to_le_bytes());
        record.extend_from_slice(&(if size == 0 { 1u32 } else { 2 }).to_le_bytes());
        record.push(0x02 | 0x80);
        record.push(0x01);
        record.extend_from_slice(&(name.len() as u16).to_le_bytes());
        record.extend_from_slice(name);
        if size != 0 {
            record.push(0x03 | 0x80);
            record.push(0x02);
            record.extend_from_slice(&size.to_le_bytes());
        }
        record
    }

    fn search_result_payload(declared: u32, records: u32, trailing: &[u8]) -> Vec<u8> {
        let mut payload = declared.to_le_bytes().to_vec();
        for n in 0..records {
            payload.extend_from_slice(&search_record(n as u8, b"file.avi", 1000));
        }
        payload.extend_from_slice(trailing);
        payload
    }

    /// A record whose tags stopped decoding part-way, or that names no file
    /// or no size, is not a result: it would be a row with whatever the tags
    /// that did decode left behind.
    #[test]
    fn only_whole_records_with_a_name_and_a_size_are_results() {
        let mut payload = 4u32.to_le_bytes().to_vec();
        payload.extend_from_slice(&search_record(1, b"kept.avi", 1000));
        payload.extend_from_slice(&search_record(2, b"no size.avi", 0));
        payload.extend_from_slice(&search_record(3, b"", 1000));
        payload.extend_from_slice(&search_record(4, b"kept too.avi", 2000));
        payload.push(0x01);
        let (results, more) = parse_search_result(&payload).unwrap();
        assert_eq!(
            results.iter().map(|r| r.file_name.as_str()).collect::<Vec<_>>(),
            ["kept.avi", "kept too.avi"]
        );
        assert!(more, "every record was read in step, so the flag still counts");

        // FT_FILESIZE, then a name tag whose length runs past the end.
        let mut broken = 1u32.to_le_bytes().to_vec();
        broken.extend_from_slice(&[5u8; 16]);
        broken.extend_from_slice(&0x0102_0304u32.to_le_bytes());
        broken.extend_from_slice(&4662u16.to_le_bytes());
        broken.extend_from_slice(&2u32.to_le_bytes());
        broken.extend_from_slice(&[0x03 | 0x80, 0x02]);
        broken.extend_from_slice(&1000u32.to_le_bytes());
        broken.extend_from_slice(&[0x02 | 0x80, 0x01, 0x40, 0x00, b'x']);
        let (results, more) = parse_search_result(&broken).unwrap();
        assert!(results.is_empty());
        assert!(!more);
    }

    #[test]
    fn search_result_reads_the_more_results_byte() {
        let more = |payload: Vec<u8>| parse_search_result(&payload).unwrap().1;
        assert!(more(search_result_payload(2, 2, &[0x01])));
        assert!(more(search_result_payload(0, 0, &[0x01])));
        assert!(!more(search_result_payload(2, 2, &[0x00])));
        assert!(!more(search_result_payload(2, 2, &[])));
        assert!(!more(search_result_payload(2, 2, &[0x02])), "only 0x01 means more");
        assert!(!more(search_result_payload(2, 2, &[0x01, 0x01])), "extra data is not a flag");
    }

    #[test]
    fn a_truncated_search_result_never_asks_for_more() {
        let (results, more) = parse_search_result(&search_result_payload(3, 2, &[0x01])).unwrap();
        assert_eq!(results.len(), 2);
        assert!(!more);
    }

    // ---- Boolean search tree tests (L12) ----

    #[test]
    fn search_tree_simple_string() {
        let expr = SearchExpression::String("test".into());
        let buf = build_search_tree(&expr);
        // SEARCH_LEAF_STRING(0x01) + len(u16 LE) + "test"
        assert_eq!(buf, vec![0x01, 0x04, 0x00, b't', b'e', b's', b't']);
    }

    #[test]
    fn search_tree_and_two_strings() {
        let expr = SearchExpression::And(
            Box::new(SearchExpression::String("hello".into())),
            Box::new(SearchExpression::String("world".into())),
        );
        let buf = build_search_tree(&expr);
        assert_eq!(&buf[0..2], &[0x00, 0x00]); // operator, AND
                                               // left leaf
        assert_eq!(buf[2], 0x01); // STRING
        assert_eq!(u16::from_le_bytes([buf[3], buf[4]]), 5);
        assert_eq!(&buf[5..10], b"hello");
        // right leaf
        assert_eq!(buf[10], 0x01); // STRING
        assert_eq!(u16::from_le_bytes([buf[11], buf[12]]), 5);
        assert_eq!(&buf[13..18], b"world");
    }

    #[test]
    fn search_tree_or_not() {
        // OR("a", NOT("b", "c"))
        //  [0]  operator, OR
        //  [2]  STRING leaf "a": 0x01, len_lo, len_hi, 'a'
        //  [6]  operator, NOT
        //  [8]  STRING leaf "b": 0x01, len_lo, len_hi, 'b'
        // [12]  STRING leaf "c": 0x01, len_lo, len_hi, 'c'
        let expr = SearchExpression::Or(
            Box::new(SearchExpression::String("a".into())),
            Box::new(SearchExpression::Not(
                Box::new(SearchExpression::String("b".into())),
                Box::new(SearchExpression::String("c".into())),
            )),
        );
        let buf = build_search_tree(&expr);
        assert_eq!(&buf[0..2], &[0x00, 0x01]); // OR
        assert_eq!(buf[2], 0x01); // STRING leaf "a"
        assert_eq!(&buf[6..8], &[0x00, 0x02]); // NOT
        assert_eq!(buf[8], 0x01); // STRING "b"
        assert_eq!(buf[12], 0x01); // STRING "c"
        assert_eq!(buf.len(), 16);
    }

    /// The reference tree exists to catch the live encoder drifting, so the
    /// two must agree on every boolean shape.
    #[test]
    fn search_tree_matches_the_live_query_encoder() {
        use crate::search::query::QueryExpr;
        let term = |s: &str| QueryExpr::Term(s.to_string());
        let live = QueryExpr::Or(
            Box::new(term("aaa")),
            Box::new(QueryExpr::Not(
                Box::new(QueryExpr::And(Box::new(term("bbb")), Box::new(term("ccc")))),
                Box::new(term("ddd")),
            )),
        )
        .to_wire_bytes();
        let string = |s: &str| Box::new(SearchExpression::String(s.to_string()));
        let reference = SearchExpression::Or(
            string("aaa"),
            Box::new(SearchExpression::Not(
                Box::new(SearchExpression::And(string("bbb"), string("ccc"))),
                string("ddd"),
            )),
        );
        assert_eq!(build_search_tree(&reference), live);
    }

    #[test]
    fn search_tree_min_size() {
        let expr = SearchExpression::MinSize(1_048_576);
        let buf = build_search_tree(&expr);
        assert_eq!(buf[0], 0x03); // META_UINT32
        assert_eq!(
            u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]),
            1_048_576
        );
        assert_eq!(buf[5], 0x03); // GREATER_EQUAL
        assert_eq!(u16::from_le_bytes([buf[6], buf[7]]), 1);
        assert_eq!(buf[8], 0x02); // FT_FILESIZE
    }

    #[test]
    fn search_tree_max_size() {
        let expr = SearchExpression::MaxSize(500_000);
        let buf = build_search_tree(&expr);
        assert_eq!(buf[0], 0x03);
        assert_eq!(
            u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]),
            500_000
        );
        assert_eq!(buf[5], 0x04); // LESS_EQUAL
        assert_eq!(buf[8], 0x02); // FT_FILESIZE
    }

    #[test]
    fn search_tree_file_type() {
        let expr = SearchExpression::FileType("Audio".into());
        let buf = build_search_tree(&expr);
        assert_eq!(buf[0], 0x02); // META_STRING
        assert_eq!(u16::from_le_bytes([buf[1], buf[2]]), 5);
        assert_eq!(&buf[3..8], b"Audio");
        assert_eq!(u16::from_le_bytes([buf[8], buf[9]]), 1);
        assert_eq!(buf[10], 0x03); // FT_FILETYPE
    }

    #[test]
    fn search_tree_file_extension() {
        let expr = SearchExpression::FileExtension("mp3".into());
        let buf = build_search_tree(&expr);
        assert_eq!(buf[0], 0x02); // META_STRING
        assert_eq!(u16::from_le_bytes([buf[1], buf[2]]), 3);
        assert_eq!(&buf[3..6], b"mp3");
        assert_eq!(u16::from_le_bytes([buf[6], buf[7]]), 1);
        assert_eq!(buf[8], 0x04); // FT_FILEFORMAT
    }

    #[test]
    fn search_tree_min_availability() {
        let expr = SearchExpression::MinAvailability(5);
        let buf = build_search_tree(&expr);
        assert_eq!(buf[0], 0x03);
        assert_eq!(u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]), 5);
        assert_eq!(buf[5], 0x03); // GREATER_EQUAL
        assert_eq!(buf[8], 0x15); // FT_SOURCES
    }

    #[test]
    fn search_tree_compound_expression() {
        // "linux" AND FileType("Archive") AND MinSize(1MB)
        let expr = SearchExpression::And(
            Box::new(SearchExpression::And(
                Box::new(SearchExpression::String("linux".into())),
                Box::new(SearchExpression::FileType("Archive".into())),
            )),
            Box::new(SearchExpression::MinSize(1_048_576)),
        );
        let buf = build_search_tree(&expr);
        // Outer AND
        assert_eq!(&buf[0..2], &[0x00, 0x00]);
        // Inner AND
        assert_eq!(&buf[2..4], &[0x00, 0x00]);
        // "linux" string leaf
        assert_eq!(buf[4], 0x01);
        assert!(buf.len() > 25);
    }

    #[test]
    fn search_result_extracts_media_rating_and_comment() {
        fn put_str(buf: &mut Vec<u8>, s: &str) {
            buf.extend_from_slice(&(s.len() as u16).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        fn old_name(buf: &mut Vec<u8>, tag_type: u8, name: &str) {
            buf.push(tag_type); // no high bit => old format
            buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
            buf.extend_from_slice(name.as_bytes());
        }

        let mut payload = Vec::new();
        payload.extend_from_slice(&1u32.to_le_bytes()); // result count
        payload.extend_from_slice(&[0u8; 16]); // file hash
        payload.extend_from_slice(&0x0102_0304u32.to_le_bytes()); // HighID client id
        payload.extend_from_slice(&4662u16.to_le_bytes()); // client port
        payload.extend_from_slice(&7u32.to_le_bytes()); // tag count

        // FT_FILENAME (new-format string, name id 0x01)
        payload.push(0x02 | 0x80);
        payload.push(0x01);
        put_str(&mut payload, "song.mp3");
        // FT_FILESIZE (new-format uint32, name id 0x02)
        payload.push(0x03 | 0x80);
        payload.push(0x02);
        payload.extend_from_slice(&5_000_000u32.to_le_bytes());
        // media length as old-format string "length" = "3:45"
        old_name(&mut payload, 0x02, "length");
        put_str(&mut payload, "3:45");
        // bitrate as old-format uint32 "bitrate" = 192
        old_name(&mut payload, 0x03, "bitrate");
        payload.extend_from_slice(&192u32.to_le_bytes());
        // codec as old-format string "codec" = "mp3"
        old_name(&mut payload, 0x02, "codec");
        put_str(&mut payload, "mp3");
        // FT_FILERATING (new-format uint32, name id 0xF7) = 4
        payload.push(0x03 | 0x80);
        payload.push(0xF7);
        payload.extend_from_slice(&4u32.to_le_bytes());
        // FT_FILECOMMENT (new-format string, name id 0xF6)
        payload.push(0x02 | 0x80);
        payload.push(0xF6);
        put_str(&mut payload, "great rip");

        let (results, more) = parse_search_result(&payload).expect("parse");
        assert!(!more);
        assert_eq!(results.len(), 1);
        let r = &results[0];
        assert_eq!(r.file_name, "song.mp3");
        assert_eq!(r.file_size, 5_000_000);
        assert_eq!(r.media.duration, Some(3 * 60 + 45));
        assert_eq!(r.media.bitrate, Some(192));
        assert_eq!(r.media.codec.as_deref(), Some("mp3"));
        assert_eq!(r.rating, Some(4));
        assert_eq!(r.comment.as_deref(), Some("great rip"));
    }

    fn one_named_result(name: &[u8]) -> Vec<u8> {
        let mut payload = 1u32.to_le_bytes().to_vec();
        payload.extend_from_slice(&search_record(0, name, 1000));
        payload
    }

    #[test]
    fn a_name_that_is_not_utf8_is_read_as_windows_1252() {
        let (results, _) = parse_search_result(&one_named_result(b"Caf\xE9 \x93Live\x94 \x80.mp3"))
            .expect("parse");
        assert_eq!(results[0].file_name, "Café \u{201C}Live\u{201D} €.mp3");

        let utf8 = "Café 東京.mp3";
        let (results, _) = parse_search_result(&one_named_result(utf8.as_bytes())).expect("parse");
        assert_eq!(results[0].file_name, utf8, "valid UTF-8 is left as it is");

        // One stray byte in otherwise valid UTF-8 is the only byte read as
        // Windows-1252.
        let mut stray = "Café 東京".as_bytes().to_vec();
        stray.insert(6, 0x92);
        assert_eq!(decode_wire_text(&stray), "Café \u{2019}東京");
        assert_eq!(decode_wire_text(b"\xE6\x9D"), "\u{E6}\u{9D}", "a cut-off sequence");

        // An undefined byte decodes to a control, which the sanitizer drops.
        assert_eq!(decode_wire_text(b"a\x81b\xFF"), "a\u{81}b\u{FF}");
        let (results, _) = parse_search_result(&one_named_result(b"a\x81b.avi")).expect("parse");
        assert_eq!(results[0].file_name, "ab.avi");
    }

    #[test]
    fn an_absurdly_long_name_is_capped_and_keeps_its_extension() {
        let long = format!("{}.mkv", "é".repeat(5000));
        let (results, _) = parse_search_result(&one_named_result(long.as_bytes())).expect("parse");
        let name = &results[0].file_name;
        assert_eq!(name.chars().count(), MAX_RESULT_NAME_CHARS);
        assert!(name.ends_with("é.mkv"));

        let no_ext = "x".repeat(MAX_RESULT_NAME_CHARS + 10);
        assert_eq!(cap_result_name(no_ext).len(), MAX_RESULT_NAME_CHARS);
        let ordinary = "Some Movie (2024).mkv".to_string();
        assert_eq!(cap_result_name(ordinary.clone()), ordinary);
        let at_cap = "y".repeat(MAX_RESULT_NAME_CHARS);
        assert_eq!(cap_result_name(at_cap.clone()), at_cap);

        // Four-byte characters reach the byte cap well before the character
        // cap; the name must still be one Mark spam accepts.
        let wide = cap_result_name(format!("{}.mp3", "\u{1F600}".repeat(400)));
        assert!(wide.len() <= MAX_RESULT_NAME_BYTES);
        assert!(wide.ends_with("\u{1F600}.mp3"));
    }
}
