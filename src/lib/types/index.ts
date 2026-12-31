export interface FileInfo {
  id: string;
  name: string;
  path: string;
  size: number;
  hash: string;
  aich_hash: string;
  ember_file_hash: string;
  extension: string;
  modified_at: number;
  priority: 'verylow' | 'low' | 'normal' | 'high' | 'release' | 'auto';
  requests: number;
  accepted: number;
  bytes_transferred: number;
  alltime_requests: number;
  alltime_accepted: number;
  alltime_transferred: number;
  complete_sources: number;
  folder: string;
  /** Whether the file is offered. False for one of a type that is never
   *  shared, whatever was chosen for the file itself: see `never_shared`. */
  shared: boolean;
  /** The type on Settings' list of those never shared (`nfo`) that holds the
   *  file back. Absent for any other file. */
  never_shared?: string;
  /** With `never_shared`: the file would be shared but for its type. */
  chosen_shared?: boolean;
  /**
   * Restricts an otherwise-shared file to mutual friends. Such a file is never
   * offered to a server, published to KAD, or served to a non-friend, so both
   * network badges stay dark while it is set.
   */
  friends_only: boolean;
  shared_kad: boolean;
  shared_ed2k: boolean;
  /**
   * A source record for this file is live on the Ember DHT. Set only once
   * storing peers have acknowledged the publish, so it means other Ember
   * users can find the file rather than that a publish was attempted.
   */
  shared_ember: boolean;
}

export interface PeerInfo {
  id: string;
  addresses: string[];
  nickname: string;
  last_seen: number;
  files_shared: number;
  banned: boolean;
}

export interface KadContact {
  id: string;
  type: number;
  version: number;
  distance: string;
  ip_verified: boolean;
  bootstrap: boolean;
}

export interface KadSearchEntry {
  /** K33: the backend id is a Rust u64. In theory it could exceed JS
   *  `Number.MAX_SAFE_INTEGER` (2^53 - 1), but the counter starts at 1 and
   *  increments by 1 per search, so we'd need billions of searches/sec for
   *  ~285 years to hit that. We keep the JSON-native `number` type here but
   *  the cancel command takes a string so there's always a safe escape hatch.
   */
  id: number;
  target: string;
  type: string;
  name: string;
  status: 'active' | 'stopping';
  load: number;
  load_response: number;
  load_total: number;
  packets_sent: number;
  request_answer: number;
  responses: number;
  /** K30: unix seconds; UI derives "age" column from this. */
  started_at: number;
}

/** One configured eMule-style web service.
 *
 *  `url` is a template, not a URL: it may contain eMule's placeholders
 *  (`#hashid`, `#filename`, `#cleanfilename`, `#name`, `#cleanname`,
 *  `#filesize`), which the backend fills and validates at open time. Note that
 *  `#hashid` makes the template parse as a URL with a fragment, which is why
 *  the renderer never builds the final URL itself. */
export interface WebService {
  name: string;
  url: string;
}

export interface Transfer {
  id: string;
  file_name: string;
  file_hash: string;
  peer_id: string;
  peer_name: string;
  direction: 'upload' | 'download';
  status: 'searching' | 'queued' | 'active' | 'paused' | 'stopped' | 'verifying' | 'completing' | 'completed' | 'failed' | 'hashing' | 'insufficient' | 'noneneeded';
  progress: number;
  speed: number;
  total_size: number;
  /** Cumulative wire bytes, in either direction — eMule's `GetTransferred`.
   *  Counts anything transferred twice (a re-requested block, a part re-fetched
   *  after a failed hash check), so it may exceed `total_size`. Never use it for
   *  progress or remaining bytes; use `completed_size`. */
  transferred: number;
  /** Coverage, bounded by `total_size` — eMule's `GetCompletedSize`. Bytes on
   *  disk for downloads; unique per-part coverage this session for uploads
   *  (re-requests do not inflate it). This is what the progress bar, the
   *  percentage and the remaining byte count derive from. */
  completed_size: number;
  started_at: number;
  failure_reason?: string;
  /** Stable discriminator for `failure_reason`, from the
   *  `transfer_failure_codes!` table in `src-tauri/src/network/ed2k/transfer.rs`.
   *  Preferred over the English; absent on rows written before it existed. */
  failure_code?: string;
  failure_kind?: 'transient' | 'permanent' | 'download_timeout' | 'insufficient_disk';
  failure_stage?: string;
  priority: 'verylow' | 'low' | 'normal' | 'high' | 'release' | 'auto';
  sources: number;
  active_sources: number;
  queued_sources: number;
  queue_rank?: number;
  last_seen_complete?: number;
  last_received?: number;
  health: 'healthy' | 'degraded' | 'stalled';
  health_reason?: string;
  /** Stable discriminator for `health_reason`, from the
   *  `transfer_health_codes!` table in `src-tauri/src/sharing/manager.rs`.
   *  `retrying_after` composes with `failure_code`. */
  health_code?: string;
  stalled_since?: number;
  category: string;
  wait_time: number;
  upload_time: number;
  a4af_sources: number;
  max_sources: number;
  preview_priority: boolean;
  /** True when a live preview would currently succeed (first part verified +
   *  previewable media type). Drives the Preview action's enabled state. */
  preview_ready: boolean;
  ember_sources: number;
  client_software?: string;
  country_code?: string;
  user_hash?: string;
  /** Ember identity of an uploading peer. Friends are keyed by this, not `user_hash`. */
  ember_hash?: string;
  expected_aich?: string;
  /** Optional Ember content BLAKE3 (64 hex) from `eh=` / browse / offer. */
  ember_file_hash?: string;
  /** Downloads only: taken from a friend who restricts the file, so it is
   *  never advertised on the open network and completes friends-only. */
  friends_only?: boolean;
  /** Downloads only: absolute path of the finished file on disk. Completion
   *  moves the `.part` to `Downloads/<name>`, but the backend deduplicates
   *  against an existing file by appending ` (n)` to the stem — so rebuilding
   *  the path from `file_name` points at the wrong file after a collision.
   *  Omitted from IPC until the download completes. */
  completed_path?: string;
  /** Upload-direction only: hex bitmap of ED2K parts fully served to this
   *  peer during the current session (byte index = part / 8, bit = part % 8,
   *  LSB-first within each byte). Drives the chunked "Up Status" parts bar —
   *  the analog of eMule's green `m_DoneBlocks_list` fill. */
  up_part_status?: string;
  /** Upload-direction only: total ED2K part count (ceil(total_size / PARTSIZE)),
   *  paired with {@link up_part_status} so the bar renders the right segments. */
  up_part_count?: number;
  /** Upload-direction only: hex, one byte per part (shares
   *  {@link up_part_count}), of how much of each part has been sent this
   *  session — 0 none, 1–254 partly, 255 whole. Draws parts the peer is also
   *  taking from other sources, which {@link up_part_status} never lights. */
  up_part_fill?: string;
  /** Upload-direction only: hex bitmap (same packing as {@link up_part_status},
   *  shares {@link up_part_count}) of parts the downloader advertised it already
   *  had at request time — eMule's `m_abyUpPartStatus`. Shaded dark beneath the
   *  green served-this-session fill. */
  up_peer_part_status?: string;
  /** Upload-direction only: whether the peer lets others view its shared files. */
  browsable?: boolean;
  /** Upload-direction only: verified mutual friend Ember hash (32-char hex). */
  friend_hash?: string;
}

export interface SourceInfo {
  ip: string;
  port: number;
  status: 'connecting' | 'wait_callback' | 'friend_connect' | 'unreachable' | 'queued' | 'stalled' | 'queue_full' | 'no_needed_parts' | 'transferring' | 'completed' | 'failed' | 'parts_busy' | 'waiting_for_slot';
  queue_rank?: number;
  speed: number;
  transferred: number;
  client_software: string;
  peer_name: string;
  available_parts?: number;
  total_parts?: number;
  country_code?: string;
  /** Stable peer identity (eD2k user hash). The backend field is a
   *  `[u8; 16]`, which serde emits as a 16-element byte array — not the hex
   *  string `Transfer.user_hash` carries. Absent while the identity is still
   *  unknown. Used backend-side to coalesce the same peer appearing at both
   *  its advertised listening port and the ephemeral port of an adopted
   *  inbound connection. */
  user_hash?: number[];
  /** Which network first told us about this peer, for the sources list's
   *  Origin column — the backend's `SourceOrigin`, set once at discovery
   *  and persisted in `sources.met`. Absent only when we genuinely never
   *  recorded one. */
  origin?: SourceOrigin;
  /** Seeded from discovery and not contacted yet. */
  placeholder?: boolean;
  /** Whether the peer lets others view its shared files, from its Hello.
   *  Absent until we have spoken to it or when its client does not say;
   *  `true` is still only a maybe, as eMule cannot say "friends only" here. */
  browsable?: boolean;
  /** Verified mutual friend's Ember hash (32-char hex) when this source is
   *  already a mutual friend, so Browse routes through Ember's friend browse. */
  friend_hash?: string;
}

/** The networks a download source can be discovered through. Mirrors the Rust
 *  enum of the same name; see its doc comment for why source exchange is one
 *  value and why there is no passive equivalent. */
export type SourceOrigin = 'server' | 'kad' | 'ember' | 'exchange';

/** Media metadata for a search hit (eMule `FT_MEDIA_*` tags). */
export interface MediaMetadata {
  /** Playback length in whole seconds. */
  duration?: number;
  /** Bitrate in kbps. */
  bitrate?: number;
  codec?: string;
  artist?: string;
  album?: string;
  title?: string;
}

export interface SearchResult {
  file: FileInfo;
  peer_id: string;
  peer_name: string;
  availability: number;
  file_type: string;
  source_addresses: string[];
  rating?: number;
  comment?: string;
  media?: MediaMetadata;
  spam_rating: number;
  is_spam: boolean;
  clean_name: string;
  /** Other names the file is shared under, as sent, first seen first. */
  other_names?: string[];
  /** KAD, Server, UDP, Local, Notes, or combined labels from the backend */
  result_origin?: string;
  /** Connected eD2k server or UDP reply IP this hit was scored against. */
  origin_server_ip?: string | null;
  /** Reasons from the enrich pass; preferred over a one-off explain call. */
  spam_reasons?: string[];
  /** The same reasons, coded and parameterised. Preferred over `spam_reasons`
   *  because it renders in the active locale; see `spamReasonTexts`. */
  spam_reason_details?: SpamReason[];
  /** Set by the search store, never by the backend: this row claims a size
   *  other than the one the tab's row for the same hash has, so it is kept
   *  as its own row (keyed by hash and size) rather than merged into it. */
  size_variant?: boolean;
  /** Set as the row arrives and gone once merged: most answers call the file
   *  this, so the row takes the name over the first one it was given. */
  renames?: boolean;
  /** Set by the search store: what the search itself said against the row, when
   *  a score without the spam filter or on Relaxed left it out. */
  batch_reasons?: SpamReason[];
}

export interface StartDownloadResponse {
  transfer_id: string;
  already_queued: boolean;
  /** The download already queued is a feed's, on the Feeds page rather than
   *  in Transfers. */
  in_feed?: boolean;
  /** Added paused, as the setting asks: it does not start by itself. */
  paused?: boolean;
}

export interface SpamStats {
  spam_hashes: number;
  not_spam_hashes: number;
  spam_filenames: number;
  spam_server_ips: number;
  spam_source_ips: number;
}

export interface DownloadHistoryStats {
  completed: number;
  cancelled: number;
  total: number;
}

/**
 * One scored spam signal, as emitted by the `spam_reason_codes!` table in
 * `src-tauri/src/search/spam.rs`.
 *
 * `code` picks the message; the numeric fields are that message's parameters,
 * present only for the codes whose sentence interpolates them. `text` is the
 * backend's own English rendering, used when this UI has no key for `code`.
 */
export interface SpamReason {
  code: string;
  /** Points this signal added to the spam score. */
  weight?: number;
  /** Similarity or share, 0-100. */
  percent?: number;
  /** How many colliding names or hashes were seen in the same search. */
  count?: number;
  votes?: number;
  total?: number;
  text: string;
}

export interface SpamExplanation {
  score: number;
  threshold: number;
  profile: 'relaxed' | 'balanced' | 'aggressive';
  is_spam: boolean;
  reasons: string[];
  reason_details?: SpamReason[];
}

export type SpamFilterProfile = 'relaxed' | 'balanced' | 'aggressive';

export interface NetworkStats {
  connected_peers: number;
  upload_speed: number;
  download_speed: number;
  total_uploaded: number;
  total_downloaded: number;
  status: 'connected' | 'connecting' | 'disconnected';
  external_ip: string;
  firewalled: boolean;
  buddy_status: 'none' | 'searching' | 'connecting' | 'connecting_lowid' | 'connected' | 'connected_lowid' | 'serving' | 'serving_lowid';
  upnp_mapped: boolean;
  /** UPnP removed its forwards because the router's address is not the one
   *  peers see (a VPN, typically). Not a failure. */
  upnp_stood_down?: boolean;
  /** This run keeps every connection on the network interface chosen in
   *  Settings, so UPnP does not run whatever its setting says. */
  interface_bound?: boolean;
  stores_acknowledged: number;
  kad_users_estimate: number;
  tcp_status?: string;
  udp_status?: string;
  /** STUN-probed NAT class. `'Symmetric'` means friend hole-punching cannot
   *  work, so a firewalled peer needs port forwarding to transfer with a
   *  firewalled friend. `'Unknown'` before the probe resolves. */
  nat_type?: string;
  ember_peers: number;
  epx_sources_received: number;
  server_status?: string;
  /** While on an eD2K server: whether it gave us a LowID; null otherwise. */
  ed2k_low_id?: boolean | null;
  stun_keepalive_active?: boolean;
  public_udp_port?: number;
  public_tcp_port?: number;
  tcp_mapping_hold_ok?: boolean;
  /** Live Ember DHT routing-table contacts for the status-bar peer count. */
  ember_dht_contacts: number;
  /** Contacts that have answered us. Used for connected vs still-joining. */
  ember_dht_verified_contacts?: number;
  /** SecIdent: available | unavailable | broken */
  secident_status?: 'available' | 'unavailable' | 'broken';
  /** The router's own WAN address from UPnP; empty when it said none. */
  upnp_wan_ip?: string;
  /** The TCP listen port is held by another program. */
  tcp_listen_failed?: boolean;
  /** The UDP port actually bound. */
  bound_udp_port?: number;
  /** The TCP port this session listens on; a saved change waits for a restart. */
  session_tcp_port?: number;
  /** The ports peers are told to dial: a live UPnP forward outranks a STUN
   *  remap, and an unconfirmed STUN reading does not count, unlike
   *  `public_tcp_port` / `public_udp_port`. */
  advertised_tcp_port?: number;
  advertised_udp_port?: number;
  /** How long the network loop has run, in seconds, by the monotonic clock. */
  session_age_secs?: number;
  stale?: boolean;
  degraded?: boolean;
  /** Stable reason code (localized at render time via
   *  `degradedReasonText` in `$lib/i18n`), not a display string. */
  degraded_reason?: DegradedReason;
  last_update_at?: number;
  last_poll_ok_at?: number;
}

/** Why the network is considered degraded. Kept as a stable code so the
 *  UI can localize it; the store must never put a display string here. */
export type DegradedReason = 'stale' | 'limited' | 'establishing';

/** Diagnostic counters for the Ember mesh (EPX events, LowID broker
 *  outcomes, native transport ping/pong). Populated by
 *  `invoke('get_ember_diagnostics')`; surfaced separately from
 *  `NetworkStats` to keep the hot status-bar payload focused on
 *  user-visible state. */
export interface EmberDiagnostics {
  epx_events_received: number;
  ember_peers_known: number;
  broker_relay_attempts: number;
  broker_relay_successes: number;
  broker_relay_failures: number;
  broker_active_attempts: number;
  broker_relay_candidates: number;
  broker_oldest_attempt_age_secs: number;
  /** Friend transfers: requests asking a friend to dial us. */
  friend_xfer_connect_back_requested?: number;
  /** Friend transfers: requests asking for a coordinated hole-punch. */
  friend_xfer_punch_requested?: number;
  friend_xfer_accepted?: number;
  friend_xfer_declined?: number;
  /** Connections adopted into a waiting download — proves an end-to-end success. */
  friend_xfer_connected?: number;
  friend_xfer_timed_out?: number;
  friend_xfer_inbound_accepted?: number;
  friend_xfer_inbound_declined?: number;
  /** Sessions this node is bridging for other peers now. */
  relay_sessions_active: number;
  /** Most it bridges at once; 0 while relaying for other peers is off. */
  relay_sessions_max?: number;
  /** Bytes relayed for other peers this session, running sessions included. */
  relay_bytes_relayed: number;
  ember_sessions: number;
  ember_pings_sent: number;
  ember_pings_received: number;
  ember_pongs_received: number;
  local_noise_public_key: string;
  /** Our 128-bit Ember DHT node ID (hex), equal to the ember_hash. */
  ember_dht_node_id: string;
  /** Our Ed25519 public key (hex) — peers need it to add us as a contact. */
  local_ed25519_public_key: string;
  /** Live contacts in the Ember DHT routing table. */
  ember_dht_contacts: number;
  /** Of `ember_dht_contacts`, those that have actually answered us. The rest
   *  are gossip we have been told about and not yet reached, so a table that
   *  looks full while this stays near zero is a node that is not really in the
   *  network — which the total on its own cannot show. */
  ember_dht_verified_contacts: number;
  /** Rough size of the whole Ember network, from how tightly the peers we have
   *  proven are packed around our own ID. Zero while too few have answered for
   *  the density to mean anything. An estimate, and a determined peer could
   *  skew it, so treat it as a diagnostic rather than a fact. */
  ember_dht_estimated_nodes: number;
  /** Records held for other publishers that are due to be replicated onward
   *  and have not been yet. Persistently high means replication is falling
   *  behind its per-cycle budget. */
  ember_dht_republish_backlog: number;
  /** Storer replication is off because the overlay is no larger than one
   *  replica set, so the backlog's zero means "not needed", not "caught up". */
  ember_dht_replication_paused?: boolean;
  /** Our records storers refused: over the 150-per-publisher cap under a key. */
  ember_dht_our_refused_publisher_cap?: number;
  /** Our records refused because the key or the storer's store was full. */
  ember_dht_our_refused_full?: number;
  /** Our records refused because the storer knows closer nodes to the key. */
  ember_dht_our_refused_not_closest?: number;
  /** Our records refused as invalid or out of date. */
  ember_dht_our_refused_invalid?: number;
  /** Our records refused with no reason given (older storers). */
  ember_dht_our_refused_unexplained?: number;
  /** Verified contacts that say unsolicited UDP reaches them. */
  ember_dht_contacts_reach_open?: number;
  /** Verified contacts that say their UDP port is filtered, or probably is. */
  ember_dht_contacts_reach_firewalled?: number;
  /** Verified contacts that say nothing about their UDP port. */
  ember_dht_contacts_reach_unknown?: number;
  /** Seconds since any Ember DHT frame arrived, or null if none ever has (0 is
   *  a frame this second). Separates "still joining" from "joined and quiet"
   *  from "stuck". */
  ember_dht_seconds_since_inbound: number | null;
  ember_dht_pings_sent: number;
  ember_dht_pings_received: number;
  ember_dht_pongs_received: number;
  ember_dht_find_nodes_sent: number;
  ember_dht_find_nodes_received: number;
  ember_dht_active_searches: number;
  ember_dht_stored_keys: number;
  ember_dht_stored_records: number;
  /** Of `ember_dht_stored_keys`, keys holding at least one record authored
   *  by someone other than us — see `ember_dht_stored_for_others_records`. */
  ember_dht_stored_for_others_keys: number;
  /** Of `ember_dht_stored_records`, how many were authored by someone other
   *  than us: what this node is genuinely storing on the network's behalf,
   *  rather than a record of its own that happens to be in its own store. */
  ember_dht_stored_for_others_records: number;
  /** Bytes the local store's records are charged, and the most it may hold,
   *  past which it evicts and refuses. */
  ember_dht_store_bytes: number;
  ember_dht_store_byte_limit: number;
  ember_dht_stores_received: number;
  ember_dht_find_values_received: number;
  /** Single-record publish operations plus `STORE_BATCH` frames awaiting an
   *  ack. A gauge of work in flight, not a record count: one batch carries
   *  many records. */
  ember_dht_active_publishes: number;
  /** Maintenance loop (slice 6) counters. */
  ember_dht_refreshes: number;
  /** Every automatic "does it answer" PING, not only the maintenance pass:
   *  gossip-lead probes and full-bucket incumbent probes land here too. */
  ember_dht_liveness_pings_sent: number;
  ember_dht_contacts_evicted: number;
  /** Contacts moved to a replacement cache because the diversity limits tightened. */
  /** Of ember_dht_contacts, ones parked in a replacement cache. These are never
   *  liveness-pinged, so they cannot verify themselves — only promotion into a
   *  bucket can, and that needs the IP policy to admit them. */
  ember_dht_cached_contacts?: number;
  /** Of ember_dht_contacts, firsthand session peers the public table refused. */
  ember_dht_session_contacts?: number;
  ember_dht_contacts_demoted?: number;
  /** PEER_LIST replies received. Zero while we are sending ANNOUNCE_PEER means
   *  the announces are going unanswered, which is a different failure from
   *  replies that arrive carrying nobody. */
  ember_dht_peer_lists_received?: number;
  /** Contacts carried in inbound gossip, counted before admission. */
  ember_dht_gossip_contacts?: number;
  /** Of those, ones we did not already hold and the table accepted. */
  ember_dht_gossip_new?: number;
  /** Of those, ones the table turned away on IP policy or diversity caps. */
  ember_dht_gossip_refused?: number;
  /** Leads we declined to probe because the peer naming them has a record of
   *  naming addresses that never answer. Always 0 while our table is starved. */
  ember_dht_gossip_leads_rationed?: number;
  /** Introducers currently rationed (gauge). */
  ember_dht_gossip_introducers_rationed?: number;
  /** Times we asked a friend for its DHT contacts over the friend session.
   *  Only while our own table is short of a working set. */
  ember_dht_friend_contact_asks?: number;
  /** Contacts a friend answered with that the routing table accepted. Asks
   *  climbing with this flat means friends have nothing verified to share. */
  ember_dht_friend_contacts_learned?: number;
  /** Times we asked a friend that is not a DHT contact to meet over UDP. */
  ember_dht_friend_meets?: number;
  /** Friends that became verified contacts within a meet's interval. Meets
   *  climbing with this flat is the both-ends-symmetric case. */
  ember_dht_friend_meets_converted?: number;
  ember_dht_records_republished: number;
  /** KAD-bridge bootstrap pings sent this session (slice 13): while the DHT
   *  is still sparse, KAD-learned Ember peers are DHT-pinged so their signed
   *  PONG folds them into the routing table. Self-disables once bootstrapped. */
  ember_dht_kad_bridge_pings: number;
  /** Source records (re)published for our shared files this session (slice 9). */
  ember_dht_sources_published: number;
  /** Source lookups started for active/pending downloads this session (slice 9). */
  ember_dht_source_searches: number;
  /** Verified source records discovered via FIND_VALUE for downloads (slice 9). */
  ember_dht_source_records_found: number;
  /** Keyword records (re)published for our shared files this session (slice 8). */
  ember_dht_keywords_published: number;
  /** Slice 14: inbound Ember DHT frames dropped by per-IP rate limits. */
  ember_dht_rate_limited: number;
  /** Ember datagrams dropped before decryption: sender on the ban list. */
  ember_udp_dropped_banned?: number;
  /** Ember datagrams dropped before decryption by the per-IP packet limit. */
  ember_udp_dropped_rate_limited?: number;
  /** Room frames and EPX dropped because the IP filter lists the sender. */
  ember_udp_dropped_filtered?: number;
  /** Peers that answered us but were refused a routing slot: unroutable or private. */
  ember_dht_refused_ip_policy?: number;
  /** As above, for a /24 at its share of the bucket or table. */
  ember_dht_refused_subnet?: number;
  /** As above, for an address at its share of the table. */
  ember_dht_refused_per_ip?: number;
  /** Slice 14: STORE frames rejected as short-window signature replays. */
  ember_dht_store_replays: number;
  /** Slice 15: TCP firewalled, publishing Ember DHT sources through an endorsed buddy. */
  ember_dht_firewalled_publishing: boolean;
  /** Firewalled with no HighID buddy — Ember source STORE is skipped. */
  ember_dht_waiting_buddy: boolean;
  /** Firewalled Ember users we are relaying for right now (live count). */
  ember_dht_relaying_for?: number;
  /** Slice 15: Ember on but no external IPv4 available for source records. */
  ember_dht_udp_unreachable: boolean;
  /** Whether anything has tested our TCP port. Until then the three flags above say nothing. */
  ember_dht_reachability_known: boolean;
  /** PROXY_STORE requests sent (firewalled publisher → HighID buddies). */
  ember_dht_buddy_publishes: number;
  /** PROXY_STORE requests accepted and fanned out as a buddy. */
  ember_dht_buddy_forwards: number;
  /** Storers that took a record we fanned out as a buddy (not our own records). */
  ember_dht_buddy_forward_stores_acked?: number;
  /** Storers that refused or never answered one of those records. */
  ember_dht_buddy_forward_stores_failed?: number;
  /** Firewalled sources parked because the named buddy never signed for that endpoint. */
  ember_dht_buddy_unendorsed?: number;
  /** Requests sent asking a reachable peer to relay for us while firewalled. */
  ember_dht_buddy_endorse_asks?: number;
  /** Peers that agreed, each one we may name as our buddy. */
  ember_dht_buddy_endorsements?: number;
  ember_dht_source_buddies?: number;
  /** Ember CALLBACK_REQ frames sent (searcher → buddy). */
  ember_dht_callback_sent?: number;
  /** CALLBACK_REQs bounced to a firewalled publisher. */
  ember_dht_callback_forwards?: number;
  /** CALLBACKs honoured by connecting back to the searcher. */
  ember_dht_callback_connects?: number;
  /** Outbound FIND_VALUE frames sent this session. */
  ember_dht_find_values_sent: number;
  /** Completed FIND_VALUE searches that gathered ≥1 record. */
  ember_dht_search_hits: number;
  /** Completed FIND_VALUE searches that returned no records. */
  ember_dht_search_misses: number;
  /** Iterative search rounds that dispatched ≥1 query. */
  ember_dht_search_rounds: number;
  /** Inbound FIND_VALUE answered with FOUND_VALUE. */
  ember_dht_find_value_hits: number;
  /** Inbound FIND_VALUE answered with FOUND_NODE. */
  ember_dht_find_value_misses: number;
  /**
   * Inbound FIND_VALUE answers that could not carry every matching record this
   * node holds. One datagram fits about five, and always the same five, so a
   * publisher behind them is never served from here.
   */
  ember_dht_found_value_truncated?: number;
  /** Records left out of those answers. */
  ember_dht_found_value_withheld?: number;
  /** Outbound STORE_ACK receipts this session. */
  ember_dht_stores_acked: number;
  /** Outbound STORE targets that failed/timed out. */
  ember_dht_stores_failed: number;
  /** Of those two, copies passed on for other publishers. */
  ember_dht_replica_stores_acked?: number;
  ember_dht_replica_stores_failed?: number;
  /** Sum of acked counts across finished publishes. */
  ember_dht_replication_sum: number;
  /** Finished publish operations this session. */
  ember_dht_publishes_completed: number;
  /** Average STORE replication depth (acks per finished publish). */
  ember_dht_avg_replication: number;
  /** Slice 19: inbound frames rejected as malformed. */
  ember_dht_malformed: number;
  /** Frames refused at the version byte rather than misparsed. */
  ember_dht_version_mismatch?: number;
  /** Mismatch frames whose version is below this build (they should update). */
  ember_dht_version_peer_older?: number;
  /** Mismatch frames whose version is above this build (we should update). */
  ember_dht_version_peer_newer?: number;
  /** Networks (/24) that sent an older or a newer version within the last hour. */
  ember_dht_version_older_nets?: number;
  ember_dht_version_newer_nets?: number;
  /** Sessions given up because requests on them went unanswered. */
  ember_sessions_given_up?: number;
  /** Completed lookups of the Ember rendezvous key this session. */
  ember_dht_rendezvous_lookups?: number;
  /** Those lookups that returned no other Ember node after dropping self. */
  ember_dht_rendezvous_empty?: number;
  /** Advertised Ember nodes in the most recent rendezvous lookup (after dropping self). */
  ember_dht_rendezvous_last_peers?: number;
  /** Slice 19: observed-IP votes recorded from PONG payloads. */
  ember_dht_observed_votes: number;
  /** Slice 19: confirmed observed external address (`ip:port`), if any. */
  ember_dht_observed_addr?: string;
  /**
   * Shared files with a confirmed Ember DHT source record right now. Falls
   * again when a file is unshared or the overlay is switched off, unlike the
   * session counters above, and is the same set that lights the Library's
   * Ember badge.
   */
  ember_dht_published_files: number;
  /**
   * Complete, publicly listable shared files Ember will advertise. The
   * denominator for "published of total"; the gap vs
   * `ember_dht_published_files` is files still waiting for a confirmed
   * source record.
   */
  ember_dht_publishable_files?: number;
  /**
   * Every source listed in an EPX payload we accepted, before filtering. The
   * denominator for EPX yield — compare against `epx_sources_received` on
   * `NetworkStats`, which counts only those new to a download of ours.
   */
  epx_sources_offered?: number;
  /**
   * EPX sources for a file we are downloading that were still dropped as
   * IP-filtered, banned, known-dead, or an unreachable LowID peer. A peer
   * feeding us junk shows up here.
   */
  epx_sources_filtered?: number;
  /**
   * Inbound DHT records refused because the store already holds its maximum
   * number of distinct keys. This cap has no eviction path.
   */
  ember_dht_store_key_cap_rejections?: number;
  /** STORE frames whose publisher signature did not parse, or whose DHT key did not match. */
  ember_dht_store_reject_verify?: number;
  /** STORE frames refused because the Ed25519 signature did not verify. */
  ember_dht_store_reject_signature?: number;
  /** STORE frames refused because the signed creation time was implausible. */
  ember_dht_store_reject_timestamp?: number;
  /** Source records refused by the per-IP cap. */
  ember_dht_store_reject_source_ip_cap?: number;
  /** Records refused because one publisher already holds its share of the key. */
  ember_dht_store_reject_publisher_cap?: number;
  /** Records refused because the key already holds its maximum. */
  ember_dht_store_reject_per_key_cap?: number;
  /** Source records whose declared IP did not match the Noise sender. */
  ember_dht_store_reject_source_ip?: number;
  /** STORE records for keys this node is not close enough to hold. */
  ember_dht_store_reject_proximity?: number;
  /** STORE records for new keys refused because our store is full. */
  ember_dht_store_reject_no_room?: number;
  /** Verified inbound keyword records whose key no word in their own signed name hashes to. */
  ember_dht_keyword_key_off_name?: number;
  /** Inbound records of a type this build does not know that were stored (not replicated onward). */
  ember_dht_unknown_record_types?: number;
  /** Peers that have told us which wire versions they can decode. */
  ember_dht_version_advertisers?: number;
  /** Frames refused by the aggregate per-address STORE ceiling. */
  ember_dht_store_addr_ceiling?: number;
  /** Highest load a storer has reported for the rendezvous key (0-100); 90+ means sharding is due. */
  ember_dht_rendezvous_key_load?: number;
  /** Searches where both keyword DHT legs ran — the denominator for the three below. */
  ember_dht_recall_searches?: number;
  /** Files both keyword DHTs found. */
  ember_dht_recall_both?: number;
  /** Files only KAD found; ahead of ember_only means Ember's recall is lagging. */
  ember_dht_recall_kad_only?: number;
  /** Files only Ember found. */
  ember_dht_recall_ember_only?: number;
  /** Completed FIND_VALUE searches this session (hits, misses, and timeouts). */
  ember_dht_search_outcomes?: number;
  /** Sum of shortlist nodes that answered across those searches. */
  ember_dht_search_nodes_answered?: number;
  /** Sum of FIND_VALUE durations in milliseconds. */
  ember_dht_search_elapsed_ms_sum?: number;
  /** Sum of verified records gathered across those searches. */
  ember_dht_search_records_sum?: number;
  /** Of those searches, the user's keyword searches. */
  ember_dht_keyword_search_outcomes?: number;
  /** Sum of keyword-search durations in milliseconds. */
  ember_dht_keyword_search_elapsed_ms_sum?: number;
  /** Highest verified-contact count seen today (UTC). */
  ember_dht_verified_highwater_today?: number;
  /** Highest verified-contact count ever recorded on this node. */
  ember_dht_verified_highwater?: number;
}

/** One Ember DHT routing-table contact, as returned by
 *  `get_ember_dht_contacts`. All key/id fields are hex-encoded.
 *  The UI snapshot omits `addr` so peer IPs never reach the webview. */
export interface EmberDhtContact {
  node_id: string;
  /** Present on harness `FIND_NODE` replies; omitted from the UI snapshot. */
  addr?: string;
  /** Present on harness replies; omitted from the UI snapshot. */
  noise_pub?: string;
  /** Present on harness replies; omitted from the UI snapshot. */
  ed25519_pub?: string;
  last_seen?: number;
  failed_queries?: number;
  /** XOR distance from our node ID, hex (slice 16). */
  distance?: string;
}

/** One in-flight Ember DHT iterative search (slice 16). */
export interface EmberDhtSearchEntry {
  id: number;
  type: string;
  target: string;
  keyword_count: number;
  results: number;
  queried: number;
  in_flight: number;
  responded: number;
  pending: number;
  complete: boolean;
  age_secs: number;
}

/** One live key in the local Ember DHT store (slice 16). */
export interface EmberDhtStoreEntry {
  key: string;
  record_count: number;
  keyword_records: number;
  source_records: number;
}

export interface ServerInfo {
  ip: string;
  port: number;
  name: string;
  description: string;
  user_count: number;
  file_count: number;
  max_users: number;
  soft_files: number;
  hard_files: number;
  is_static: boolean;
  priority: ServerPriority;
  fail_count: number;
  /** The IP filter blocks its address, so it is listed and not used. */
  filtered?: boolean;
  client_id: number;
  is_low_id: boolean;
}

/** Matches `ServerPriority` in `network/ed2k/server_list.rs`. */
export type ServerPriority = 'low' | 'normal' | 'high';

/** One line of the backend's server log. Mirrors `network::ServerLogLine`, and
 *  arrives both as the `server-log` event payload and in the replay returned by
 *  `invoke('get_server_log')`. */
export interface ServerLogLine {
  /** Assigned by the backend, so a replayed line and the live event announcing
   *  it can be told apart from two genuinely repeated messages. */
  seq: number;
  /** Epoch milliseconds the backend recorded the line. */
  at: number;
  /** The line in English, shown when there is nothing for `key`. */
  message: string;
  /** The `server_log_<key>` message to show, filled from `args` and, for its
   *  `{reason}`, from `reason`. Built by `log_line` in `network/server.rs`. */
  key?: string;
  args?: Record<string, string>;
  reason?: ServerLogReason;
}

/** Why a server connection failed or ended: the `server_log_reason_<key>`
 *  message when the backend could tell, and the error as it came, in English,
 *  either way. */
export interface ServerLogReason {
  key?: string;
  detail: string;
}

/** Row in the upload-pane "Queued" tab. Mirrors `crate::types::UploadQueueClient`
 *  in the Rust backend; populated by `invoke('get_upload_queue')`. */
export interface UploadQueueClient {
  user_hash: string;
  /** Best known address: the live socket, or the last one seen. Waiting peers
   *  are usually disconnected, so it is mostly the latter. */
  peer_ip: string;
  /** The peer's advertised listen port. Part of the row key, not displayed. */
  peer_port: number;
  file_hash: string;
  file_name: string;
  wait_seconds: number;
  queue_rank: number;
  /** Whether the peer currently holds a connection; waiting peers usually don't. */
  connected: boolean;
  peer_name: string;
  client_software: string;
  credit_ratio: number;
  uploaded: number;
  downloaded: number;
  ident_state: string;
  country_code: string | null;
  is_friend: boolean;
  /** Verified friend Ember hash (32-char hex) for routing mutual friends to friend browse. */
  friend_hash?: string | null;
  /** Whether the peer's Hello lets others view its shared files. */
  browsable?: boolean;
  emule_version: number;
}

/** Chunk map and part counters behind the downloads "File Details" window.
 *  Mirrors `crate::types::DownloadFileDetails`; populated by
 *  `invoke('get_download_file_details')`.
 *
 *  Every bitmap is `part_count` bits in the encoding `PartsBar` reads — byte
 *  index = part / 8, bit = part % 8, LSB-first, lowercase hex. */
export interface DownloadFileDetails {
  /** Zero when nothing could be read; see `tracked`. */
  part_count: number;
  /** Parts fully on disk. */
  local_part_status: string;
  /** Parts at least one known source holds. */
  swarm_part_status: string;
  /** Parts whose MD4 has been checked. A count, not a bitmap: only the two
   *  bitmaps above are drawn. */
  verified_parts: number;
  /** Parts being fetched right now. */
  in_progress_parts: number;
  /** Holders of the scarcest part, across the sources that have sent a bitmap.
   *  Zero means some part is held by none of them, so the download cannot
   *  finish from what we currently know of. */
  rarest_part_sources: number;
  /** Sources the frequency figures are drawn from, which is fewer than the
   *  transfer's source count while some have yet to send a bitmap. */
  sources_with_bitmaps: number;
  completed_bytes: number;
  verified_bytes: number;
  remaining_bytes: number;
  /** Wire bytes, which can exceed the file size once retries are counted. */
  transferred: number;
  /** False when the download has no registered part tracker, so the window can
   *  explain the absence rather than imply the file has no parts. */
  tracked: boolean;
}

/** Row in the upload-pane "Known ED2K Peers" / "Known Ember Peers"
 *  tabs. Mirrors `crate::types::KnownClient`. Populated by
 *  `invoke('get_known_clients')`. Ember-bound rows (`ember_hash` set)
 *  are shown only on the Ember tab. */
export interface KnownClient {
  user_hash: string;
  /** The eD2K client's own Hello nickname; `nickname` below is an Ember friend name. */
  peer_name: string;
  client_software: string;
  downloaded: number;
  uploaded: number;
  credit_ratio: number;
  last_seen: number;
  ident_state: string;
  last_known_ip: string | null;
  country_code: string | null;
  has_public_key: boolean;
  /** Ember node id hex when known: decides the tab and the hash shown. */
  ember_hash: string | null;
  /** The Ember identity this row is known to be, which friends are matched
   *  on. Unlike `ember_hash` it is never just a key the peer presented: a
   *  friend's key is public. */
  friend_hash?: string | null;
  is_friend: boolean;
  /** Friend nickname from the friends DB when this row is a friend. */
  nickname?: string;
  /** Whether the peer's Hello this session lets others view its shared files. */
  browsable?: boolean;
  /** Listening port this peer advertised in its Hello this session. */
  listen_port?: number;
}

/** Row counts for the two known-peer tabs, split the same way `KnownClient`
 *  rows are: a record with a bound Ember identity is an Ember peer, everything
 *  else is an eD2K peer. Mirrors `crate::types::KnownClientCounts`.
 *  Populated by `invoke('get_known_client_counts')`. */
export interface KnownClientCounts {
  /** Rows each tab lists, after the per-tab trim to the most recently seen. */
  ed2k: number;
  ember: number;
  /** Records the ledger holds for each tab before that trim. Above the listed
   *  count only when the tab is capped. */
  ed2k_total: number;
  ember_total: number;
}

/** Populated by `invoke('get_known_clients')`. Mirrors
 *  `crate::types::KnownClientsSnapshot`. */
export interface KnownClientsSnapshot {
  clients: KnownClient[];
  counts: KnownClientCounts;
}

/** Snapshot of the anti-leech client filter — the eMule-style
 *  AntiLeech.dat equivalent. Populated by `invoke('get_antileech_patterns')`. */
export interface AntiLeechSnapshot {
  enabled: boolean;
  patterns: string[];
  file_path: string;
  pattern_count: number;
}

/** Result of `invoke('set_antileech_patterns')`. The backend accepts as
 *  many patterns as it can — patterns that fail to compile are surfaced
 *  per-row in `compile_errors` instead of failing the whole replacement. */
export interface AntiLeechReplaceResult {
  snapshot: AntiLeechSnapshot;
  compile_errors: Array<[string, string]>;
}

/** What a friend shows while connected. Offline is not one of them: it is
 *  what having no session means. Mirrors `FriendStatus` in
 *  `src-tauri/src/types.rs`. */
export type FriendStatus = 'online' | 'away' | 'busy';

/** One friend's exceptions to the friend settings. A field left out follows
 *  the global setting. Mirrors `FriendOverrides` in `src-tauri/src/types.rs`.
 *  The friend's name is not here: it is their nickname in the friends list. */
export interface FriendOverrides {
  /** Chat both ways. Off also refuses their files. */
  chat?: boolean;
  /** Files from this friend (chat attachments and file offers). Unset follows
   *  chat. */
  files?: boolean;
  /** Their files at or under this many MB download without asking; 0 always
   *  asks. */
  auto_accept_mb?: number;
  /** Let this friend browse our shared files. */
  browse?: boolean;
  /** Read receipts both ways. */
  read_receipts?: boolean;
  notify_online?: boolean;
  /** Messages and files from this friend. */
  notify_messages?: boolean;
  /** Disappearing messages with this friend, in seconds; 0 is off whatever
   *  the default says. */
  disappear_secs?: number;
}

/** How a download category's finished downloads are shared, besides with
 *  everyone: mutual friends only, or not at all. */
export type CategorySharing = 'friends' | 'off';

export interface AppSettings {
  nickname: string;
  /** Add Ember's website after `nickname` where eMule clients and eD2K
   *  servers see it. Ember peers are always given the nickname alone. */
  nickname_site_tag: boolean;
  /** Unique Channels handle claimed on Rendezvous. Empty until chosen. */
  channel_username: string;
  /** Language shown as a flag beside our username in room member lists: a
   *  code from `CHANNEL_LANGUAGES` (`$lib/channelLanguages`), empty for none. */
  channel_language: string;
  /** A second language shown beside the first, for someone who writes in two;
   *  empty for none. Published only beside a first and when it differs. */
  channel_language_secondary: string;
  /** Backend-owned: listed in `BACKEND_OWNED_SETTINGS_FIELDS`
   *  (`src-tauri/src/commands/settings.rs`), so `update_settings` restores it
   *  from the authoritative in-memory config and any value written here is
   *  discarded. Change shared folders through the sharing commands. */
  readonly shared_folders: string[];
  download_folder: string;
  /** Earlier download folders that still hold unfinished downloads, which
   *  finish where they started. Backend-owned, like `shared_folders`. */
  readonly previous_download_folders?: string[];
  /** Where finished downloads land, directly; empty for the download folder's
   *  own `Downloads`. Changed only to a folder the native picker returned. */
  completed_folder: string;
  /** Holds the `Temp` new downloads start in; empty for the download folder. */
  temp_folder: string;
  /** Earlier folders for finished files. Backend-owned, like `shared_folders`. */
  readonly previous_completed_folders?: string[];
  max_upload_speed: number;
  max_download_speed: number;
  max_concurrent_downloads: number;
  max_concurrent_uploads: number;
  tcp_port: number;
  udp_port: number;
  nodes_dat_path: string;
  upnp_enabled: boolean;
  /** The network interface every connection leaves from, empty for any. The
   *  adapter's GUID on Windows, its name elsewhere. Read at startup. */
  bind_interface: string;
  /** The interface's name when it was chosen, to name it by while it is not
   *  connected. */
  bind_interface_name: string;
  /** Keep full-cone/CGNAT mappings alive via STUN + TCP hold; advertise public ports. */
  stun_keepalive_enabled: boolean;
  obfuscation_enabled: boolean;
  ip_filter_enabled: boolean;
  /** Download the bundled default IP filter again once it is a day old. */
  ip_filter_auto_update: boolean;
  filter_incoming_connections: boolean;
  /** Answer standard ed2k "View Files" requests from any compatible client
   *  (eMule, aMule, MLDonkey, ...) with our real shared-file list. Off by
   *  default. Unrelated to `friend_browse_disabled`, which gates the
   *  separate Ember-only friend browse feature. */
  allow_shared_files_browse: boolean;
  /** eMule-style web services: sites openable for one file from its context
   *  menu, with the file's facts substituted into a URL template. A new
   *  profile gets one example; opening any of them tells a third party which
   *  file you are after, and asks first. */
  web_services: WebService[];
  /** Download categories the user made, offered beside the built-in ones. */
  download_categories?: string[];
  /** Each category's folder inside Downloads, `/`-separated; a category with
   *  no entry finishes in Downloads itself. */
  download_category_folders?: Record<string, string>;
  /** How each category's finished downloads are shared: `friends` or `off`;
   *  a category not listed is shared like any other download. */
  download_category_sharing?: Record<string, CategorySharing>;
  block_private_ips: boolean;
  filter_servers_by_ip: boolean;
  add_servers_from_server: boolean;
  add_servers_from_clients: boolean;
  server_list_path: string;
  /** eD2K only. KAD always bootstraps on startup and has no setting. */
  auto_connect_server: boolean;
  max_sources_per_file: number;
  /** eMule `maxconnections`. One machine-wide budget shared by the upload
   *  listener and the outbound download sources. */
  max_connections: number;
  /** eMule `MaxConnectionsPerFiveSeconds`. Caps how fast we open new
   *  connections; accepted ones count toward it but are never refused by it.
   *  0 disables the gate. */
  max_connections_per_five_secs: number;
  add_downloads_paused: boolean;
  /** Open the Transfers page when the user starts a download. See
   *  `$lib/openTransfers`. */
  open_transfers_on_download: boolean;
  remove_finished_downloads: boolean;
  /** Share each download as it finishes. Parts of running downloads are
   *  shared either way. */
  share_completed_downloads: boolean;
  /** Whether files OneDrive or its like syncs in shared folders are shared;
   *  `null` until the Library has asked, and left out until then. */
  share_cloud_files: boolean | null;
  /** Folders emberd's config does not open, so not shared for now. */
  unopened_shares?: { folder: string }[];
  /** File types never shared, by the end of their name: `nfo|txt|url`. */
  never_shared_extensions: string;
  /** Globally prioritize first/last part of every download for faster preview. */
  preview_priority_all: boolean;
  /** Download from the HTTP/HTTPS mirrors (`s=`) an ed2k link names. On by
   *  default. */
  web_sources_enabled: boolean;
  /** A copied eD2K link of a finished file carries the mirrors its download
   *  proved. On by default. */
  copied_links_carry_mirrors: boolean;
  /** External media player for Preview; empty uses the system default handler.
   *  Only settable via `pickPreviewPlayer()` — see that function. */
  preview_player: string;
  /** When on, peers whose advertised client-software string matches any
   *  pattern in `<data_dir>/antileech.dat` are rejected at handshake
   *  (software label plus mod tag). */
  antileech_enabled: boolean;
  uss_enabled: boolean;
  filename_cleanups: string;
  spam_filter_enabled: boolean;
  spam_filter_profile: SpamFilterProfile;
  /** Seconds to wait in remote upload queue before giving up (60–14400) */
  download_queue_wait_secs: number;
  /** Extra multi-source retry rounds after initial tasks (1–20) */
  multisource_retry_rounds: number;
  /** Max download size in GiB (1–593; default 593, the ed2k part-count ceiling) */
  max_download_file_size_gib: number;
  /** Global search / find-sources / find-notes timeout in seconds (30–600) */
  search_timeout_secs: number;
  /** When false, recent search queries are no longer persisted to local
   *  storage (the search-history dropdown), and any existing history is
   *  cleared. Defaults to true. */
  save_search_history: boolean;
  /** Ask before closing a search tab that has results or is still searching.
   *  Close all asks either way. Defaults to true. */
  confirm_close_search_tab: boolean;
  /** Deleting a file (the Library's Delete, Cancel on a finished download)
   *  removes it outright instead of moving it to the Recycle Bin / Trash.
   *  Turning it on asks for a native confirmation; declining leaves it off. */
  delete_permanently: boolean;
  setup_complete: boolean;
  /** Internal migration marker; preserve when round-tripping settings.
   *  Backend-owned via `BACKEND_OWNED_SETTINGS_FIELDS`
   *  (`src-tauri/src/commands/settings.rs`) — a renderer write is discarded. */
  readonly default_shared_folder_seeded: boolean;
  /** Monotonic optimistic-concurrency token for settings saves. */
  settings_revision: number;
  /** Disable incoming chat messages from friends */
  friend_chat_disabled: boolean;
  /** Send and display friend-chat read receipts. Off both ways. */
  friend_chat_read_receipts: boolean;
  /** Disappearing messages by default, in seconds; 0 is off. A friend's own
   *  `disappear_secs` wins. See `CHAT_DISAPPEAR_CHOICES`. */
  chat_disappear_secs: number;
  /** Leave chat for offline friends in the rendezvous chat mailbox, and
   *  collect what they left us there. */
  chat_mailbox_enabled: boolean;
  /** Disable browse-shares responses to friends */
  friend_browse_disabled: boolean;
  /** A friend browsing our files sees the folder each is in, from its shared
   *  folder down. Off by default. */
  friend_browse_shows_folders: boolean;
  /** Decline files friends send (chat attachments and file offers). A friend's
   *  own `files` override wins; chat off refuses files regardless. */
  friend_files_disabled: boolean;
  /** Encrypt friend sessions with RC4 obfuscation */
  friend_session_encryption: boolean;
  /** Who may offer you a file in a channel. Gates the prompt only — accepting
   *  is always a separate, explicit choice. */
  channel_file_offers: 'everyone' | 'friends' | 'nobody';
  /** Who may send a private message through a room you share. */
  room_dm_policy: 'ask' | 'anyone' | 'off';
  /** Room members you ignore, kept by the backend so their private messages
   *  are dropped before they are stored. Null until the webview's own list
   *  has been moved here. Written only through `set_ignored_members`. */
  ignored_members: { pubkey: string; name: string; rooms?: string[] | null }[] | null;
  /** Files a friend sends in chat at or under this many MB download without
   *  asking; larger ones wait for an accept. 0 always asks. At most 2048. */
  chat_attachment_auto_accept_mb: number;
  /** Per-friend exceptions to the friend settings above, keyed by the friend's
   *  lowercase hex hash. Written only through `setFriendOverrides`. */
  friend_overrides?: Record<string, FriendOverrides>;
  /** What friends see while we are online. Written only through
   *  `setFriendStatus`. */
  friend_status?: FriendStatus;
  /** Friends see Away after this many idle minutes while the status is
   *  Online; 0 is off. One of `AUTO_AWAY_CHOICES`. */
  auto_away_minutes: number;
  /** Save each download as `[Ember-P2P] <name>` when it completes. */
  tag_completed_downloads: boolean;
  /**
   * Rendezvous server URL for Ember friend discovery.
   *
   * Backend-owned: `update_settings` restores the stored value over whatever
   * the renderer sends, because registration POSTs our public key, public IP
   * and listening port to this host. No Settings control binds it — it lives in
   * `config.json` — so writes from here are silently ignored rather than
   * rejected.
   */
  rendezvous_url: string;
  /** Join the Ember-native Noise-encrypted overlay (UDP transport + DHT).
   *  Always on: the DHT bootstraps from other clients rather than a
   *  central pool, so it only works when ordinary profiles take part.
   *  Settings and the Ember page show status only; they cannot turn this off.
   *  Enforced by `BACKEND_OWNED_SETTINGS_FIELDS`
   *  (`src-tauri/src/commands/settings.rs`) restoring it on every save. */
  readonly ember_native_enabled: boolean;
  /** Whether this node carries relay traffic for other peers. Relaying is what
   *  lets two firewalled peers reach each other, so it defaults on, but it
   *  spends this node's uplink on strangers and is therefore a choice. */
  relay_for_peers: boolean;
  /** Ceiling on concurrent relay sessions carried for others. `0` means use
   *  the built-in default rather than "relay nothing" — that is
   *  `relay_for_peers`. */
  max_relay_sessions: number;
  /** Whether QUIC shares the KAD / Ember UDP port. `config.json` only, owned
   *  by the backend (`BACKEND_OWNED_SETTINGS_FIELDS`). */
  readonly quic_shares_udp_port: boolean;
  /** What to do when the user closes the main window via the title-bar X.
   *
   *  - `'ask'` (default): show a dialog letting the user pick.
   *  - `'tray'`: hide the window to the system tray; Ember keeps running.
   *  - `'exit'`: fully quit the application.
   */
  close_to_tray_behavior: 'ask' | 'tray' | 'exit';
  /** Hide the main window to the system tray when it is minimized. Without a
   *  visible tray icon the window stays minimized. Off by default. */
  minimize_to_tray: boolean;
  /** Maximize the main window on launch. Applied once at startup (the
   *  window is created at its configured size), so a change only affects
   *  the next launch. Off by default. */
  launch_maximized: boolean;
  /** Install updates without asking, once nothing is transferring and the user
   *  is away, after a one-minute warning. Update checks themselves always run
   *  (at launch and hourly) and have no setting. */
  silent_update_enabled: boolean;
  /** Backend-owned: the once-only offer of silent updates was answered (see
   *  `answerSilentUpdateOffer`). */
  silent_update_offered: boolean;
  /** Keep the installer each update was made with and share it over eD2K,
   *  from `<download folder>/Ember releases`. */
  share_ember_installer: boolean;
  /** Fetch, verify and share every file of each new release (for a computer
   *  that stays on). */
  seed_ember_releases: boolean;

  /** Master switch for desktop notifications. Off silences every category
   *  below, and the backend re-checks it so a stale renderer cannot notify
   *  after it was turned off. */
  notifications_enabled: boolean;
  /** Only notify while Ember is not the focused window (including hidden to
   *  tray). On by default, which is what makes `notifications_enabled`
   *  defaulting to on non-intrusive for an upgrading profile. */
  notifications_only_when_unfocused: boolean;
  notify_download_complete: boolean;
  notify_download_failed: boolean;
  notify_friend_online: boolean;
  /** Friend chat messages and incoming file offers. */
  notify_friend_message: boolean;
  notify_message_text: boolean;
  notify_friend_request: boolean;
  /** Someone viewed our shared files (an ed2k client's "View Files", or a
   *  friend over Ember). Only answered browses notify; refusals go to the
   *  server log alone. */
  notify_shares_browsed: boolean;
  /** Messages in joined rooms. The one category that defaults **off** — a room
   *  can carry hundreds of messages an hour. Muted rooms and ignored members
   *  are excluded regardless. */
  notify_channel_message: boolean;
  /** A followed feed has new files. */
  notify_feed_update: boolean;

  /** Show each part of the window's confirmation and info toasts. Off hides
   *  only those; warnings, errors and Undo offers always show. See
   *  `toastsFor` in `$lib/stores/toast`. */
  popups_downloads: boolean;
  popups_search: boolean;
  popups_library: boolean;
  popups_friends: boolean;
  popups_channels: boolean;
  popups_feeds: boolean;
  popups_network: boolean;
  /** Offer Undo after a download is cancelled or removed from the list, which
   *  holds the cancel back until the offer is gone. Off sends it at once. */
  offer_download_undo: boolean;
  /** Warnings asked not to be shown again; see `$lib/mutedNotices`. Written
   *  only by `setNoticeMuted`. May hold names from a later build. */
  muted_notices: string[];

  /** Hold a system sleep inhibitor while a transfer is working, so an
   *  overnight download survives the OS idle timer. Only the system is kept
   *  awake; the display is free to turn off. Honored where
   *  `RuntimeStatus.sleep_inhibit_supported` is true. */
  prevent_sleep_while_active: boolean;

  /** Apply {@link bandwidth_schedule} instead of using the manual speed limits
   *  at every hour of every day. */
  bandwidth_schedule_enabled: boolean;
  /** Ordered timetable of clock-driven caps. The first rule whose window is
   *  open wins; when none is, the manual limits apply. */
  bandwidth_schedule: BandwidthScheduleRule[];

  /** Use the alternative limits in place of the manual ones and the schedule.
   *  Also switched from the tray and the status bar. */
  alt_speed_enabled: boolean;
  /** Bytes per second; 0 is unlimited. */
  alt_max_upload_speed: number;
  alt_max_download_speed: number;
  /** Hold uploads to `upload_quota_speed` for the rest of the local day once
   *  `upload_quota_gb` has been uploaded since midnight. */
  upload_quota_enabled: boolean;
  /** Gigabytes (10^9 bytes), 1–1000. */
  upload_quota_gb: number;
  /** Bytes per second once the quota is reached; at least 1024. */
  upload_quota_speed: number;
  /** Hash shared files at background CPU and disk priority. */
  hash_low_priority: boolean;
  /** Watch shared folders and index changes as they happen. */
  watch_shared_folders: boolean;
  /** Start Ember when the user signs in. */
  launch_at_login: boolean;
  /** A launch at sign-in comes up in the tray rather than on the desktop. */
  start_hidden_at_login: boolean;
  /** Reopen the main window where it was when Ember last quit. */
  remember_window_position: boolean;
  /** Offer to add eD2K links found on the clipboard when the window gains focus. */
  watch_clipboard_links: boolean;
  /** Free space, in MB, under which the download drive is reported low; 0 off. */
  low_disk_warning_mb: number;
}

/** One window of the bandwidth timetable.
 *
 *  `start_minute` / `end_minute` are minutes from local midnight. When
 *  `end_minute <= start_minute` the window crosses midnight and `days` names
 *  the day it **opens**, so `Mon 22:00 → 06:00` needs only Monday ticked.
 *  Mirrors `BandwidthScheduleRule` in
 *  `src-tauri/src/bandwidth/schedule.rs`. */
export interface BandwidthScheduleRule {
  id: string;
  enabled: boolean;
  label: string;
  /** Weekday bitmask: bit 0 = Monday … bit 6 = Sunday. */
  days: number;
  /** Inclusive start, 0–1439. */
  start_minute: number;
  /** Exclusive end, 1–1440. 1440 is midnight at the end of the day. */
  end_minute: number;
  /** Bytes/sec while in force; 0 is unlimited, as in `AppSettings`. */
  max_upload_speed: number;
  max_download_speed: number;
}

/** The schedule rule in force right now. */
export interface ActiveScheduleRule {
  id: string;
  label: string;
  /** Exclusive end of the open window, minutes from local midnight. */
  end_minute: number;
}

/** eMule's upload ratio holding the download limit down: below 4 KB/s of
 *  upload, downloads get 3× it; below 10 KB/s, 4×. */
export interface DownloadRatioCap {
  /** The download limit in force, bytes/sec. */
  limit: number;
  /** The multiple of the upload limit that `limit` is. */
  ratio: number;
  /** The threshold the upload limit is below, bytes/sec. */
  upload_below: number;
}

/** State that changes without anybody pressing anything: which bandwidth
 *  window is open and whether sleep is being deferred.
 *
 *  Seeded by `get_runtime_status` and refreshed by the `ember:runtime-status`
 *  event, which the backend emits only on change. */
export interface RuntimeStatus {
  /** Caps actually in force, whatever their source. Equal to the manual
   *  settings unless {@link schedule}, {@link alt_speed} or
   *  {@link download_ratio_cap} is set. */
  effective_upload_speed: number;
  effective_download_speed: number;
  /** Absent when the manual limits are in force. */
  schedule?: ActiveScheduleRule;
  /** The alternative limits are in force, overriding manual and schedule. */
  alt_speed: boolean;
  /** Absent unless the upload ratio is what lowered the download limit. */
  download_ratio_cap?: DownloadRatioCap;
  /** Whether this platform can hold a sleep inhibitor at all. False means the
   *  `prevent_sleep_while_active` toggle would do nothing, so the UI disables
   *  it rather than offering a dead switch. */
  sleep_inhibit_supported: boolean;
  sleep_inhibit_held: boolean;
  /** Bytes uploaded since local midnight, in steps of 10 MB. */
  uploaded_today: number;
  /** The daily upload quota is reached and holds uploads to its speed. */
  upload_quota_reached: boolean;
}
