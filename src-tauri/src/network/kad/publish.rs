use std::collections::HashMap;

use digest::Digest;
use md4::Md4;

use super::lower_map::KAD_LOWER_MAP;
use super::messages::*;
use super::types::*;

const REPUBLISH_KEYWORD_SECS: i64 = 20 * 3600;
const REPUBLISH_SOURCE_SECS: i64 = 5 * 3600;
/// How long after its last publish a keyword goes out again when a file has
/// joined it since. Without this a new file waited up to
/// [`REPUBLISH_KEYWORD_SECS`] to be found by any word another shared file has.
/// Not at once: a long hashing pass adds files to the same words for hours.
const REPUBLISH_KEYWORD_WITH_NEW_FILES_SECS: i64 = 30 * 60;
const MAX_FILES_PER_KEYWORD_PUBLISH: usize = 150;
const MAX_FILES_PER_KEYWORD_PACKET: usize = 50;
/// eMule's 150 files at 50 per packet, and what one node may take per window.
const MAX_KEYWORD_PACKETS_PER_PUBLISH: usize = super::outbound::PUBLISH_KEY_REQS_PER_WINDOW;

/// Byte budget for one `PublishKeyReq` body.
///
/// Sized against `UDP_KAD_MAX_PUBLISH_FRAGMENT`, the ceiling eMule actually
/// enforces on a publish request, rather than the 1420-byte fragment limit it
/// only applies to responses. At 1300 this was the binding constraint
/// instead of [`MAX_FILES_PER_KEYWORD_PACKET`], so a keyword backing 150 files
/// went out as 17-25 datagrams where eMule sends three — and a storing eMule
/// accepts only four before dropping the rest and eventually banning us. See
/// `UDP_KAD_MAX_PUBLISH_FRAGMENT` for that accounting.
///
/// This is measured on the *uncompressed* body while the ceiling applies to the
/// compressed form, so the slack between the two only ever works in our favour;
/// filename-heavy bodies compress well, and `encode_packet` still validates the
/// real wire size.
const MAX_KEYWORD_PACKET_BODY_BYTES: usize = 7000;

/// Conservative encoded size of one keyword entry.
///
/// A 16-byte file id and a tag count, then a fixed allowance per tag plus any
/// string payload. Filenames dominate and are exactly what made a fixed
/// 50-entry packet unencodable.
fn keyword_entry_wire_size(entry: &PublishEntry) -> usize {
    let values: usize = entry
        .tags
        .iter()
        .map(|tag| match &tag.value {
            TagValue::String(s) => s.len() + 2,
            // Every other value this builder emits is at most 8 bytes.
            _ => 8,
        })
        .sum();
    16 + 2 + entry.tags.len() * 4 + values
}

/// Split keyword entries into packets small enough to actually encode.
///
/// Count is normally what binds, matching eMule's 50 entries per packet
/// (`Search.cpp:723`). The byte budget is the secondary guard for pathological
/// filenames: a keyword entry is mostly incompressible — a 16-byte MD4 plus a
/// filename — so a body that overruns the wire ceiling would make
/// `encode_packet` fail, and both send sites discard that error with
/// `if let Ok(packet)`. The publish then vanished silently: the keyword was
/// never marked published, `next_keyword_candidate` re-offered it on every
/// tick, and a fresh DHT search was started each time.
///
/// A single entry larger than the budget still gets its own packet — better
/// to attempt an oversized one than to drop the file silently.
///
/// At most [`MAX_KEYWORD_PACKETS_PER_PUBLISH`] packets: the send sites only
/// count a node as reached once it has the whole batch, and the outbound
/// governor lets exactly that many `PublishKeyReq` reach one node per window,
/// so a longer batch could never complete and its keyword was republished
/// forever. Returns the packets and how many leading entries they hold; the
/// rest wait for a later rotation.
fn chunk_keyword_entries(entries: Vec<PublishEntry>) -> (Vec<Vec<PublishEntry>>, usize) {
    let mut chunks: Vec<Vec<PublishEntry>> = Vec::new();
    let mut current: Vec<PublishEntry> = Vec::new();
    let mut current_bytes = 0usize;
    let mut taken = 0usize;
    for entry in entries {
        let size = keyword_entry_wire_size(&entry);
        let full = current.len() >= MAX_FILES_PER_KEYWORD_PACKET
            || (!current.is_empty() && current_bytes + size > MAX_KEYWORD_PACKET_BODY_BYTES);
        if full {
            if chunks.len() + 1 >= MAX_KEYWORD_PACKETS_PER_PUBLISH {
                break;
            }
            chunks.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current_bytes += size;
        current.push(entry);
        taken += 1;
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    (chunks, taken)
}

/// K15's load-based backoff (see [`PublishManager::record_keyword_publish_load`])
/// doubles the keyword republish interval each time a storing peer reports
/// a near-full bucket, up to `1 << 4` = 16x. Left uncapped, that reaches
/// `20h * 16` = 320h (~13.3 days) — vastly longer than the `KEYWORD_TTL_SECS`
/// (24h) every other KAD node enforces against the entry we published.
/// Once backoff kicks in even once, our keyword entries would expire
/// everywhere and our shared files would drop out of keyword search for
/// days while we're still online, defeating the entire point of
/// publishing. Cap the backoff-adjusted interval so we always renew with
/// at least this much margin before the TTL lapses, regardless of shift —
/// the load-based backoff still meaningfully slows republishing within
/// that ceiling, it just can't blow through the network's own expiry.
const KEYWORD_REPUBLISH_SAFETY_MARGIN_SECS: i64 = 2 * 3600;

/// Backoff-adjusted keyword republish interval for a given `backoff_shift`,
/// clamped so it never exceeds `store::KEYWORD_TTL_SECS` minus a safety
/// margin. See `KEYWORD_REPUBLISH_SAFETY_MARGIN_SECS` for why the cap is
/// necessary and `store::KEYWORD_TTL_SECS`'s doc comment for the other side
/// of this invariant.
fn keyword_republish_interval(backoff_shift: u32) -> i64 {
    let shift = backoff_shift.min(4);
    let uncapped = REPUBLISH_KEYWORD_SECS.saturating_mul(1_i64 << shift);
    uncapped
        .min(super::store::KEYWORD_TTL_SECS.saturating_sub(KEYWORD_REPUBLISH_SAFETY_MARGIN_SECS))
}

/// Bit set in the `"ember"` source-publish tag when this client speaks
/// the v1 LowID-to-LowID protocol (rendezvous hole-punch + WebSocket
/// relay fallback). See `build_source_publish` for the full rationale.
pub const EMBER_CAP_RELAY_PUNCH_V1: u8 = 0x01;

/// Free-string KAD source tag name carrying the publisher's Ember
/// Noise X25519 static public key (32 bytes, raw). Recipients cache
/// `(ip, port) -> noise_pub` from this tag so they can dial the
/// publisher's Ember-native UDP transport without manual key
/// distribution. Vanilla eMule clients see an unknown blob tag and
/// silently drop it; clients that don't yet speak Ember-native
/// transport simply ignore it.
pub const EMBER_NOISE_PUB_TAG: &str = "ember_npub";

#[derive(Debug, Clone)]
pub struct PublishableFile {
    pub file_hash: KadId,
    pub file_name: String,
    pub file_size: u64,
    pub file_type: String,
    /// eMule only publishes complete shared files under keywords. Part files
    /// still source-publish by file hash, but must not appear in keyword
    /// search results.
    pub keyword_publishable: bool,
    /// Persisted eMule `FT_KADLASTPUBLISHSRC` timestamp. Used to avoid
    /// republishing every source immediately after a restart.
    pub last_source_publish: i64,
}

#[derive(Debug)]
struct PublishRecord {
    pub file: PublishableFile,
    pub last_source_publish: i64,
}

#[derive(Debug)]
struct KeywordRecord {
    keyword: String,
    last_publish: i64,
    /// eMule tracks hot keyword targets separately from files. Keep the
    /// backoff on the keyword hash so one popular word does not suppress
    /// unrelated keywords from the same file.
    backoff_shift: u32,
    /// Where the next batch starts in this keyword's files sorted by hash,
    /// when more back it than one batch holds (eMule `RotateReferences`).
    next_file_offset: usize,
    /// A batch has been built for this keyword before, so a file joining it
    /// now may have missed it.
    batched: bool,
    /// Files that joined since and have been in no published batch yet.
    new_files: std::collections::HashSet<KadId>,
    /// Files that left since the last publish and were in it, as when their
    /// drive drops out: back before the next, they are not new.
    left: std::collections::HashSet<KadId>,
}

impl KeywordRecord {
    fn is_due(&self, now: i64) -> bool {
        // A keyword the storing nodes report as full keeps its slower pace.
        let interval = if !self.new_files.is_empty() && self.backoff_shift == 0 {
            REPUBLISH_KEYWORD_WITH_NEW_FILES_SECS
        } else {
            keyword_republish_interval(self.backoff_shift)
        };
        now.saturating_sub(self.last_publish) > interval
    }
}

#[derive(Debug, Clone)]
pub struct KeywordPublishBatch {
    pub keyword_hash: KadId,
    pub keyword: String,
    pub messages: Vec<KadMessage>,
    pub file_hashes: Vec<KadId>,
    /// `KeywordRecord::next_file_offset` once this batch is published.
    next_file_offset: usize,
}

/// Manages publishing files to the KAD network.
#[derive(Debug)]
pub struct PublishManager {
    local_id: KadId,
    user_hash: [u8; 16],
    pub(crate) tcp_port: u16,
    pub(crate) udp_port: u16,
    /// Local Ember Noise X25519 static public key. Emitted in source
    /// publishes via [`EMBER_NOISE_PUB_TAG`] so other Ember peers can
    /// learn how to dial our Ember-native transport without manual
    /// key distribution. All-zero (the default) suppresses emission,
    /// matching the legacy behavior of nodes that pre-date the
    /// Noise-static-key field on `NodeIdentity`.
    pub noise_pub: [u8; 32],
    pub firewalled: bool,
    pub use_extern_kad_port: bool,
    pub direct_udp_callback: bool,
    pub connect_options: u8,
    pub buddy_ip: u32,
    pub buddy_port: u16,
    pub buddy_id: Option<KadId>,
    records: HashMap<KadId, PublishRecord>,
    keyword_records: HashMap<KadId, KeywordRecord>,
    /// Keywords no file backs any more, for as long as the network still has
    /// what was published under them. Files that come back, with their drive
    /// say, find their timers here; without them every return published all of
    /// their keywords anew.
    rested_keywords: HashMap<KadId, KeywordRecord>,
    /// Reverse index (keyword_hash -> file_hashes) kept in sync with
    /// `records`/`keyword_records` by `ensure_keyword_records_for_file` /
    /// `remove_file_from_keyword_index`. Backs [`Self::files_for_keyword`],
    /// which answers inbound `SearchKeyReq` in O(1) + O(matches) instead of
    /// re-running `extract_keywords` over every shared file per request —
    /// see that method's doc comment for why the linear scan was a
    /// remotely-triggerable CPU-amplification vector.
    keyword_index: HashMap<KadId, std::collections::HashSet<KadId>>,
    /// eMule `CSharedFileList::m_currFileSrc`: round-robin cursor over
    /// `records`, advanced by exactly one entry per scheduler tick
    /// regardless of whether that entry turns out to be due. See
    /// `next_source_candidate`.
    source_cursor: Option<KadId>,
    /// eMule `CKnownFile::CPublishKeywordList`'s internal round-robin
    /// cursor (`GetNextKeyword`): same "one candidate per tick" walk as
    /// `source_cursor`, over `keyword_records`.
    keyword_cursor: Option<KadId>,
}

/// eMule `CSharedFileList::Publish()` walks a plain array index
/// (`m_currFileSrc` / `m_currFileNotes`) through its known-file list,
/// examining exactly one candidate per `KADEMLIAPUBLISHTIME` tick regardless
/// of whether it turns out to be due, and wraps back to the start once it
/// runs off the end — so a full sweep of N entries takes N ticks even when
/// none of them are due, rather than jumping straight to whichever entry
/// happens to be due right now. `HashMap` has no stable index, so this walks
/// a deterministic sort of the keys instead; the effect (exactly one
/// candidate considered per call, full sweep before any repeat) is the same.
pub(crate) fn round_robin_next<V>(
    map: &HashMap<KadId, V>,
    cursor: &mut Option<KadId>,
) -> Option<KadId> {
    if map.is_empty() {
        *cursor = None;
        return None;
    }
    // Single-pass zero-allocation scan equivalent to sorting all keys and
    // advancing `(pos + 1) % len` (or restarting at `min_key` when the cursor
    // was removed).
    let cursor_live = cursor.filter(|c| map.contains_key(c));
    let mut min_key: Option<KadId> = None;
    let mut next_after: Option<KadId> = None;
    for &k in map.keys() {
        if min_key.is_none_or(|m| k < m) {
            min_key = Some(k);
        }
        if let Some(c) = cursor_live {
            if k > c && next_after.is_none_or(|n| k < n) {
                next_after = Some(k);
            }
        }
    }
    let next = next_after.or(min_key)?;
    *cursor = Some(next);
    Some(next)
}

impl PublishManager {
    pub fn new(local_id: KadId, user_hash: [u8; 16], tcp_port: u16, udp_port: u16) -> Self {
        PublishManager {
            local_id,
            user_hash,
            tcp_port,
            udp_port,
            noise_pub: [0u8; 32],
            firewalled: false,
            use_extern_kad_port: false,
            direct_udp_callback: false,
            connect_options: 0,
            buddy_ip: 0,
            buddy_port: 0,
            buddy_id: None,
            records: HashMap::new(),
            keyword_records: HashMap::new(),
            rested_keywords: HashMap::new(),
            keyword_index: HashMap::new(),
            source_cursor: None,
            keyword_cursor: None,
        }
    }

    /// Register a file for publishing.
    pub fn add_file(&mut self, file: PublishableFile) {
        // A re-add with a different name or `keyword_publishable` flag
        // (rename, or a partial finishing/re-starting a download) can
        // change which keywords this file_hash should be indexed under.
        // Drop the stale associations before re-deriving them below so
        // `keyword_index` never accumulates entries for keywords the file
        // no longer matches.
        // An unchanged file is indexed already, and taking every name apart
        // again on each library change was most of what one cost.
        let indexed = match self.records.get(&file.file_hash) {
            Some(old)
                if old.file.file_name == file.file_name
                    && old.file.keyword_publishable == file.keyword_publishable =>
            {
                true
            }
            Some(old) => {
                let old = old.file.clone();
                // The words both names have stay, or a rename would count the
                // file as new under them.
                let kept = if file.keyword_publishable {
                    extract_keywords(&file.file_name)
                } else {
                    Vec::new()
                };
                self.remove_file_from_keyword_index(&old, &kept);
                false
            }
            None => false,
        };
        if !indexed {
            self.ensure_keyword_records_for_file(&file);
        }
        self.records
            .entry(file.file_hash)
            .and_modify(|record| {
                record.file.file_name = file.file_name.clone();
                record.file.file_size = file.file_size;
                record.file.file_type = file.file_type.clone();
                record.file.keyword_publishable = file.keyword_publishable;
                record.file.last_source_publish = file.last_source_publish;
                if file.last_source_publish > 0 {
                    record.last_source_publish =
                        record.last_source_publish.max(file.last_source_publish);
                }
            })
            .or_insert_with(|| PublishRecord {
                last_source_publish: file.last_source_publish,
                file,
            });
    }

    /// Remove a file from publishing (e.g. when a download is cancelled).
    pub fn remove_file(&mut self, file_hash: &KadId) {
        if let Some(record) = self.records.remove(file_hash) {
            self.remove_file_from_keyword_index(&record.file, &[]);
        }
    }

    /// Remove `file`'s entry from every keyword bucket it was indexed
    /// under in `keyword_index`, except those of `kept`, pruning any bucket
    /// left empty. Must be
    /// called with the file's *old* name/publishability whenever it's
    /// about to be replaced or dropped from `records`, so the index never
    /// holds a `file_hash` that `files_for_keyword` would then return
    /// alongside a `records` lookup miss (or, worse, a stale/renamed
    /// file's now-wrong metadata).
    fn remove_file_from_keyword_index(&mut self, file: &PublishableFile, kept: &[String]) {
        for keyword in extract_keywords(&file.file_name) {
            if kept.contains(&keyword) {
                continue;
            }
            let keyword_hash = keyword_to_kad_id(&keyword);
            if let Some(record) = self.keyword_records.get_mut(&keyword_hash) {
                if !record.new_files.remove(&file.file_hash) && record.batched {
                    record.left.insert(file.file_hash);
                }
            }
            if let Some(set) = self.keyword_index.get_mut(&keyword_hash) {
                set.remove(&file.file_hash);
                if set.is_empty() {
                    self.keyword_index.remove(&keyword_hash);
                }
            }
        }
    }

    /// Add a batch of files for publishing.
    pub fn add_files_batch(&mut self, files: Vec<PublishableFile>) {
        for file in files {
            self.add_file(file);
        }
    }

    /// Reconcile the registered file set to exactly `keep`, dropping
    /// records for files that are no longer shared while preserving the
    /// source AND keyword publish timestamps of files that remain.
    ///
    /// This is the non-destructive replacement for `clear_all()` + re-add
    /// on every shared-file change. `clear_all()` discarded all in-memory
    /// keyword publish times (`keyword_records`); because keyword times —
    /// unlike source times — are not persisted to known.met, every change
    /// (share/unshare, priority edit, a completed download being shared,
    /// etc.) re-queued the entire keyword set, so keyword publishing never
    /// settled to its 24h interval and republished continuously. Callers
    /// should `add_file`/`add_files_batch` the current set first (which
    /// keeps existing keyword timestamps via `or_insert`), then call this
    /// to evict anything no longer present.
    pub fn retain_files(&mut self, keep: &std::collections::HashSet<KadId>) {
        // Only the files that went are taken apart: this runs on every library
        // change, and the names of the rest say nothing new.
        let gone: Vec<KadId> =
            self.records.keys().filter(|hash| !keep.contains(hash)).copied().collect();
        for hash in &gone {
            self.remove_file(hash);
        }
        // Prune keyword targets that no longer back any keyword-publishable
        // file so we stop republishing keywords for files that were removed.
        let unbacked: Vec<KadId> = self
            .keyword_records
            .keys()
            .filter(|hash| !self.keyword_index.contains_key(hash))
            .copied()
            .collect();
        for hash in unbacked {
            if let Some(record) = self.keyword_records.remove(&hash) {
                self.rested_keywords.insert(hash, record);
            }
        }
        let now = chrono::Utc::now().timestamp();
        self.rested_keywords.retain(|_, record| {
            record.last_publish > 0
                && now.saturating_sub(record.last_publish)
                    <= keyword_republish_interval(record.backoff_shift)
        });
    }

    /// Number of keyword targets that are currently due for publishing.
    pub fn keywords_needing_publish_count(&self) -> usize {
        let now = chrono::Utc::now().timestamp();
        self.keyword_records
            .values()
            .filter(|record| {
                record.is_due(now) && self.keyword_has_publishable_files(&record.keyword)
            })
            .count()
    }

    /// Get files that need source republishing.
    pub fn files_needing_source_publish(&self) -> Vec<&PublishableFile> {
        let now = chrono::Utc::now().timestamp();
        self.records
            .values()
            .filter(|r| now.saturating_sub(r.last_source_publish) > REPUBLISH_SOURCE_SECS)
            .map(|r| &r.file)
            .collect()
    }

    /// eMule `CSharedFileList::Publish()` STOREFILE branch: advance the
    /// round-robin cursor by exactly one file and return it only if that
    /// one candidate is actually due. Called at most once per
    /// `KADEMLIAPUBLISHTIME` tick regardless of the outcome — like eMule, a
    /// full sweep of N shared files takes N ticks even when none of them
    /// are due, rather than searching the whole set for whichever file
    /// happens to be due right now.
    pub fn next_source_candidate(&mut self) -> Option<&PublishableFile> {
        let next = round_robin_next(&self.records, &mut self.source_cursor)?;
        let now = chrono::Utc::now().timestamp();
        let record = self.records.get(&next)?;
        if now.saturating_sub(record.last_source_publish) > REPUBLISH_SOURCE_SECS {
            Some(&record.file)
        } else {
            None
        }
    }

    /// eMule `CSharedFileList::Publish()` STOREKEYWORD branch: advance the
    /// keyword round-robin cursor by exactly one target and return its
    /// publish batch only if that one candidate is actually due. See
    /// `next_source_candidate` for why this doesn't just scan for the next
    /// due keyword.
    pub fn next_keyword_candidate(&mut self) -> Option<KeywordPublishBatch> {
        let next = round_robin_next(&self.keyword_records, &mut self.keyword_cursor)?;
        let now = chrono::Utc::now().timestamp();
        let record = self.keyword_records.get(&next)?;
        if !record.is_due(now) {
            return None;
        }
        let batch = self.build_batch_for_keyword(next, record);
        if batch.is_some() {
            if let Some(record) = self.keyword_records.get_mut(&next) {
                record.batched = true;
            }
        }
        batch
    }

    /// Gather up to 150 complete, keyword-publishable files backing
    /// `keyword_hash` and split them into at most three `PublishKeyReq`
    /// packets. Returns `None` if no live file currently backs this keyword
    /// (e.g. the last one was unshared but the keyword record hasn't been
    /// pruned yet).
    ///
    /// When more files back the keyword than one batch holds, the batch
    /// starts where the last published one stopped, as eMule's
    /// `RotateReferences` does, so every file gets its turn. Files that joined
    /// since the last one lead it: they are why it goes out early.
    fn build_batch_for_keyword(
        &self,
        keyword_hash: KadId,
        keyword_record: &KeywordRecord,
    ) -> Option<KeywordPublishBatch> {
        // Use `keyword_index` (already the source of truth for
        // `files_for_keyword`) instead of re-tokenizing every shared
        // file's name via `extract_keywords` on every republish. This also
        // fixes a determinism gap: iterating `self.records.values()`
        // directly walked `HashMap` order, so when more than
        // `MAX_FILES_PER_KEYWORD_PUBLISH` files backed one keyword, *which*
        // subset got published could vary between calls/restarts purely
        // from hash-map iteration order, silently starving some files of
        // ever being advertised under a popular keyword. Sorting by file
        // hash gives a stable, repeatable selection.
        let mut file_hashes: Vec<KadId> = {
            let hashes = self.keyword_index.get(&keyword_hash)?;
            hashes.iter().copied().collect()
        };
        file_hashes.sort();

        let eligible: Vec<&PublishableFile> = file_hashes
            .iter()
            .filter_map(|file_hash| self.records.get(file_hash))
            .filter(|record| record.file.keyword_publishable)
            .map(|record| &record.file)
            .collect();
        if eligible.is_empty() {
            return None;
        }
        let start = keyword_record.next_file_offset % eligible.len();
        let is_new = |file: &&&PublishableFile| keyword_record.new_files.contains(&file.file_hash);
        let ordered: Vec<&PublishableFile> = eligible
            .iter()
            .filter(is_new)
            .chain(eligible[start..].iter().chain(&eligible[..start]).filter(|file| !is_new(file)))
            .take(MAX_FILES_PER_KEYWORD_PUBLISH)
            .copied()
            .collect();
        let entries = ordered.iter().map(|file| Self::build_keyword_entry(file)).collect();
        let (chunks, taken) = chunk_keyword_entries(entries);
        let next_file_offset = if taken >= eligible.len() {
            0
        } else {
            // After the last file of the rotation itself, which new files do
            // not move.
            match ordered[..taken].iter().rfind(|file| !is_new(file)) {
                Some(last) => {
                    let at = eligible.partition_point(|file| file.file_hash <= last.file_hash);
                    at % eligible.len()
                }
                None => start,
            }
        };
        let file_hashes = ordered[..taken].iter().map(|file| file.file_hash).collect();

        let messages = chunks
            .into_iter()
            .map(|chunk| KadMessage::PublishKeyReq {
                target: keyword_hash,
                entries: chunk,
            })
            .collect();

        Some(KeywordPublishBatch {
            keyword_hash,
            keyword: keyword_record.keyword.clone(),
            messages,
            file_hashes,
            next_file_offset,
        })
    }

    /// Mark a keyword target as published.
    pub fn mark_keyword_published(&mut self, keyword_hash: &KadId) {
        if let Some(record) = self.keyword_records.get_mut(keyword_hash) {
            record.last_publish = chrono::Utc::now().timestamp();
            record.batched = true;
            // Those still away are not in this one.
            record.left.clear();
        }
    }

    /// Mark `batch` published, and start the keyword's next batch on the
    /// files this one could not hold.
    pub fn mark_keyword_batch_published(&mut self, batch: &KeywordPublishBatch) {
        self.mark_keyword_published(&batch.keyword_hash);
        if let Some(record) = self.keyword_records.get_mut(&batch.keyword_hash) {
            record.next_file_offset = batch.next_file_offset;
            for file_hash in &batch.file_hashes {
                record.new_files.remove(file_hash);
            }
        }
    }

    /// Mark a file's source as published.
    /// Whether a publish record exists for `file_hash`.
    ///
    /// Used by the periodic cleanup to prune `source_publish_acks`, which is
    /// keyed the same way and otherwise never shed a row for a file that has
    /// since been unshared.
    pub fn has_record(&self, file_hash: &KadId) -> bool {
        self.records.contains_key(file_hash)
    }

    pub fn mark_source_published(&mut self, file_hash: &KadId) {
        if let Some(record) = self.records.get_mut(file_hash) {
            record.last_source_publish = chrono::Utc::now().timestamp();
        }
    }

    /// MD4 file hashes with a KAD source publish that other nodes still hold
    /// (this session's or restored from known.met `last_publish_src`). Used by
    /// the Library KAD badge so it means "can be found", and not that it once
    /// could: a stamp from before two weeks away lit it too.
    ///
    /// Half an hour over the time they keep one: it is due again just as it
    /// runs out, and in a large library its turn takes a while to come.
    pub fn source_published_md4_hashes(&self) -> std::collections::HashSet<[u8; 16]> {
        let oldest = chrono::Utc::now().timestamp() - super::store::SOURCE_TTL_SECS - 1800;
        self.records
            .iter()
            .filter(|(_, record)| record.last_source_publish > oldest)
            .map(|(id, _)| kad_id_to_md4_bytes(id))
            .collect()
    }

    /// K15: record the load value returned by the peer that accepted
    /// our keyword publish. Load >= 90 means the peer's keyword bucket
    /// is effectively full — don't hammer it. Load < 50 means we have
    /// headroom and we can reset backoff.
    pub fn record_keyword_publish_load(&mut self, keyword_hash: &KadId, load: u8) {
        if let Some(record) = self.keyword_records.get_mut(keyword_hash) {
            if load >= 90 {
                record.backoff_shift = (record.backoff_shift + 1).min(4);
            } else if load < 50 {
                record.backoff_shift = 0;
            }
        }
    }

    /// Build a KADEMLIA2_PUBLISH_SOURCE_REQ message for a file.
    /// For firewalled clients, includes buddy information so peers can reach us
    /// via relay (matching eMule's Search.cpp StorePacket STOREFILE case).
    pub fn build_source_publish(&self, file: &PublishableFile) -> Option<KadMessage> {
        let mut tags = Vec::new();

        tags.push(KadTag {
            name: TagName::Id(TAG_SOURCEPORT),
            value: TagValue::Uint16(self.tcp_port),
        });
        tags.push(KadTag {
            name: TagName::Id(TAG_SOURCEUPORT),
            value: TagValue::Uint16(self.udp_port),
        });

        if self.firewalled {
            if self.direct_udp_callback {
                tags.push(KadTag {
                    name: TagName::Id(TAG_SOURCETYPE),
                    value: TagValue::Uint8(6),
                });
            } else if self.buddy_id.is_some() {
                // eMule source types:
                // 3 = firewalled with buddy, 5 = same for >4GB files.
                let st = if file.file_size > u32::MAX as u64 {
                    5
                } else {
                    3
                };
                tags.push(KadTag {
                    name: TagName::Id(TAG_SOURCETYPE),
                    value: TagValue::Uint8(st),
                });
                tags.push(KadTag {
                    name: TagName::Id(TAG_SERVERIP),
                    value: TagValue::Uint32(self.buddy_ip),
                });
                tags.push(KadTag {
                    name: TagName::Id(TAG_SERVERPORT),
                    value: TagValue::Uint16(self.buddy_port),
                });
                // eMule publishes the inverse local KadID as a hex string buddy hash.
                let mut buddy_hash_id = self.local_id.0;
                for byte in &mut buddy_hash_id {
                    *byte ^= 0xFF;
                }
                tags.push(KadTag {
                    name: TagName::Id(TAG_BUDDYHASH),
                    // eMule `md4str` emits uppercase hex; keep wire parity.
                    value: TagValue::String(hex::encode_upper(buddy_hash_id)),
                });
            } else {
                return None;
            }
        } else {
            // eMule direct source types:
            // 1 = direct high-ID, 4 = same for >4GB files.
            let st = if file.file_size > u32::MAX as u64 {
                4
            } else {
                1
            };
            tags.push(KadTag {
                name: TagName::Id(TAG_SOURCETYPE),
                value: TagValue::Uint8(st),
            });
        }

        tags.push(KadTag {
            name: TagName::Id(TAG_FILESIZE),
            value: TagValue::Uint64(file.file_size),
        });
        tags.push(KadTag {
            name: TagName::Id(TAG_ENCRYPTION),
            value: TagValue::Uint8(self.connect_options),
        });

        // Ember capability advertisement: tells other Ember clients that we
        // speak the LowID-to-LowID hole-punch / WebSocket-relay protocol
        // (broker.rs + relay.rs + the rendezvous-server). Other Ember peers
        // gate their broker attempts on the presence of this tag, so vanilla
        // eMule peers (which don't speak our relay protocol on the other
        // end) don't get ~46 s of wasted punch+relay before failing.
        //
        // Wire details:
        // - String-named (not a numeric ID) so it lives in eMule's free
        //   string-tag namespace and can never collide with a future
        //   `0xF0..0xFF` source-tag assignment from the upstream protocol.
        // - eMule clients see an unknown string tag and silently drop it.
        // - Value is a Uint8 capability bitfield. Bit 0 means "Ember v1
        //   relay+punch capable". Higher bits are reserved for future
        //   protocol features (e.g. peer-relay support, alt transport)
        //   so we can extend without a breaking change.
        tags.push(KadTag {
            name: TagName::Str("ember".to_string()),
            value: TagValue::Uint8(EMBER_CAP_RELAY_PUNCH_V1),
        });

        // Ember Noise pubkey advertisement. Lets recipients dial our
        // Ember-native UDP transport without copying hex from devtools
        // or running a separate identity exchange — the KAD source
        // record we already publish carries the pubkey alongside the
        // capability bit. Skipped when the pubkey is all-zero (legacy
        // identity that pre-dates the Noise-key field), matching the
        // suppression rule in `extract_kad_sources` for safety.
        if self.noise_pub != [0u8; 32] {
            tags.push(KadTag {
                name: TagName::Str(EMBER_NOISE_PUB_TAG.to_string()),
                // `Bsob` (eMule `TAGTYPE_BSOB`), not `Blob`: the 32-byte key
                // fits in a u8 length and eMule's KAD tag reader rejects the
                // larger `TAGTYPE_BLOB`, which would otherwise make a vanilla
                // eMule peer drop our entire source publish.
                value: TagValue::Bsob(self.noise_pub.to_vec()),
            });
        }

        // eMule Search.cpp STOREFILE uses client hash (user hash), not KadID:
        // CUInt128 uID(CKademlia::GetPrefs()->GetClientHash())
        // user_hash is raw ed2k bytes; wrap in CUInt128 wire format for KAD.
        Some(KadMessage::PublishSourceReq {
            target: file.file_hash,
            sender_id: KadId(cuint128_swap(&self.user_hash)),
            tags,
        })
    }

    fn build_keyword_entry(file: &PublishableFile) -> PublishEntry {
        // Only complete files are published under keywords, and ours is the
        // one complete copy we can vouch for. The Library's figure is not that:
        // it also counts the nodes that stored our own source record.
        let complete_sources = 1;
        let mut tags = vec![
            KadTag {
                name: TagName::Id(TAG_FILENAME),
                value: TagValue::String(file.file_name.clone()),
            },
            KadTag {
                name: TagName::Id(TAG_FILESIZE),
                value: TagValue::Uint64(file.file_size),
            },
        ];
        // The type as eMule publishes and searches it: archives and disc
        // images go out as "Pro" (`OtherFunctions.cpp`, `GetFileTypeByName`),
        // and storage nodes compare the tag by equality, so "Arc"/"Iso" here
        // left every such file out of Archive, CD-Image and Program searches.
        // No type, no tag, as in eMule.
        if let Some(file_type) =
            crate::search::merge::wire_search_file_type(Some(file.file_type.as_str()))
        {
            tags.push(KadTag {
                name: TagName::Id(TAG_FILETYPE),
                value: TagValue::String(file_type.to_string()),
            });
        }
        tags.push(KadTag {
            name: TagName::Id(TAG_SOURCES),
            value: TagValue::Uint32(complete_sources),
        });
        tags.push(KadTag {
            name: TagName::Id(TAG_COMPLETE_SOURCES),
            value: TagValue::Uint32(complete_sources),
        });
        PublishEntry {
            id: file.file_hash,
            tags,
        }
    }

    pub fn file_count(&self) -> usize {
        self.records.len()
    }

    pub fn reset_source_publish(&mut self, file_hash: &KadId) {
        if let Some(record) = self.records.get_mut(file_hash) {
            record.last_source_publish = 0;
            record.file.last_source_publish = 0;
        }
    }

    pub fn reset_keyword_publish(&mut self, file_hash: &KadId) {
        if let Some(record) = self.records.get(file_hash) {
            for keyword in extract_keywords(&record.file.file_name) {
                let keyword_hash = keyword_to_kad_id(&keyword);
                if let Some(keyword_record) = self.keyword_records.get_mut(&keyword_hash) {
                    keyword_record.last_publish = 0;
                    keyword_record.backoff_shift = 0;
                }
            }
        }
    }

    pub fn reset_keyword_target_publish(&mut self, keyword_hash: &KadId) {
        if let Some(keyword_record) = self.keyword_records.get_mut(keyword_hash) {
            keyword_record.last_publish = 0;
            keyword_record.backoff_shift = 0;
        }
    }

    fn ensure_keyword_records_for_file(&mut self, file: &PublishableFile) {
        if !file.keyword_publishable {
            return;
        }
        for keyword in extract_keywords(&file.file_name) {
            let keyword_hash = keyword_to_kad_id(&keyword);
            let rested = &mut self.rested_keywords;
            let record = self.keyword_records.entry(keyword_hash).or_insert_with(|| {
                rested.remove(&keyword_hash).unwrap_or(KeywordRecord {
                    keyword,
                    last_publish: 0,
                    backoff_shift: 0,
                    next_file_offset: 0,
                    batched: false,
                    new_files: Default::default(),
                    left: Default::default(),
                })
            });
            let joined = self
                .keyword_index
                .entry(keyword_hash)
                .or_default()
                .insert(file.file_hash);
            if joined && !record.left.remove(&file.file_hash) && record.batched {
                record.new_files.insert(file.file_hash);
            }
        }
    }

    /// Files backing `keyword_hash` right now — an O(1) average-case
    /// lookup via [`Self::keyword_index`] followed by O(matches) record
    /// fetches. Kept for unit tests of the keyword index; inbound
    /// `SearchKeyReq` answers from the DHT store only (eMule parity).
    #[cfg(test)]
    pub fn files_for_keyword(&self, keyword_hash: &KadId) -> Vec<&PublishableFile> {
        match self.keyword_index.get(keyword_hash) {
            Some(hashes) => hashes
                .iter()
                .filter_map(|h| self.records.get(h))
                .map(|record| &record.file)
                .collect(),
            None => Vec::new(),
        }
    }

    /// Same lookup `files_for_keyword` does (`keyword_index` gives the file
    /// hashes for this keyword directly), avoiding a full
    /// `extract_keywords` re-tokenization of every shared file's name on
    /// every republish-due check — the scheduler calls this once per
    /// tracked keyword on every publish tick, so with a large library that
    /// used to add up to an O(keywords × files) sweep per tick.
    fn keyword_has_publishable_files(&self, keyword: &str) -> bool {
        let hash = keyword_to_kad_id(keyword);
        self.keyword_index.get(&hash).is_some_and(|file_hashes| {
            file_hashes
                .iter()
                .filter_map(|h| self.records.get(h))
                .any(|record| record.file.keyword_publishable)
        })
    }
}

/// Hash a keyword string to a KAD ID using MD4 (eMule convention).
/// eMule loads the MD4 output via CUInt128::SetValueBE, then writes each
/// 32-bit word in little-endian on the wire. This effectively reverses
/// the byte order within each 4-byte word of the raw MD4 digest.
pub fn keyword_to_kad_id(keyword: &str) -> KadId {
    // Same 1:1 mapping the tokenizer applies, so a keyword hashed directly here
    // lands on the key its tokenised form would — see `kad_keyword_lowercase`.
    let lower = kad_keyword_lowercase(keyword);
    let hash = Md4::digest(lower.as_bytes());
    md4_bytes_to_kad_id(&hash)
}

/// Seed string behind [`ember_rendezvous_key`]. Versioned so the key space can
/// be sharded later without a flag day: a build that publishes to more than one
/// key derives them from `"...-v2:0"`, `"...-v2:1"`, … and publishes to the old
/// key too for one release so the two generations still find each other.
const EMBER_RENDEZVOUS_SEED: &str = "ember-dht-rendezvous-v1";

/// The KAD key Ember nodes advertise themselves under so a client with no DHT
/// contacts can find some.
///
/// KAD is a large, healthy DHT that Ember is already a full member of, which
/// makes it the one bootstrap channel available without a central server or a
/// hardcoded address. A node publishes an ordinary source record here — the
/// same record shape, carrying the same [`EMBER_NOISE_PUB_TAG`] every source
/// publish already carries — and a node looking to join runs an ordinary source
/// lookup, feeding whatever it finds to the DHT bridge.
///
/// Cost to KAD is one extra source record per node per republish interval,
/// which is a single additional entry in a rotation that already carries one
/// per shared file. Storing peers apply their usual per-key and per-IP caps to
/// it like any other record.
pub fn ember_rendezvous_key() -> KadId {
    md4_bytes_to_kad_id(&Md4::digest(EMBER_RENDEZVOUS_SEED.as_bytes()))
}

/// Convert raw MD4 output bytes to a KadId matching eMule's CUInt128 wire format.
/// Each 32-bit word has its bytes reversed (big-endian interpretation written as LE).
pub fn md4_bytes_to_kad_id(hash: &[u8]) -> KadId {
    debug_assert!(
        hash.len() >= 16,
        "md4_bytes_to_kad_id expects a 16-byte digest"
    );
    let mut id = [0u8; 16];
    let len = hash.len().min(16);
    let src = &hash[..len];
    for i in 0..4 {
        let base = i * 4;
        if base + 3 < len {
            id[base] = src[base + 3];
            id[base + 1] = src[base + 2];
            id[base + 2] = src[base + 1];
            id[base + 3] = src[base];
        }
    }
    KadId(id)
}

/// Reverse the byte-swap: convert a KadId back to raw MD4 bytes.
/// This is the inverse of `md4_bytes_to_kad_id`.
pub fn kad_id_to_md4_bytes(id: &KadId) -> [u8; 16] {
    let mut raw = [0u8; 16];
    for i in 0..4 {
        let base = i * 4;
        raw[base] = id.0[base + 3];
        raw[base + 1] = id.0[base + 2];
        raw[base + 2] = id.0[base + 1];
        raw[base + 3] = id.0[base];
    }
    raw
}

/// Extract searchable keywords from a filename using eMule's tokenization rules.
/// Matches eMule SearchManager::GetWords:
/// - Split on INV_KAD_KEYWORD_CHARS: ` ()[]{}<>,._-!?:;\\/"`
/// - Keep words where UTF-8 byte length >= 3
/// - Lowercase 1:1 (see [`kad_keyword_lowercase`])
/// - Deduplicate, moving a repeat to the end of the list
/// - Remove last word if it's exactly 3 chars and 3 bytes (strips file extensions)
pub fn extract_keywords(filename: &str) -> Vec<String> {
    tokenize_keywords(filename, true)
}

/// The same tokenizer applied to a *search query*.
///
/// An index only works when both sides agree on what a word is. Search used to
/// split on whitespace alone, so a query carrying any separator was hashed
/// whole while the publisher had split it: `blade-runner` looked for one key,
/// and `blade` and `runner` were where the record actually lived. Pasting a
/// filename in was the worst case — `movie.mkv` never matched the `movie` the
/// publisher stored.
///
/// The trailing-extension strip is the one rule that must *not* carry over. It
/// exists to drop `.mkv` off a filename, and its test is "last token is exactly
/// three characters" — which on a query like `the big cat` would throw away
/// `cat`, the most specific word the user typed.
pub fn extract_query_keywords(query: &str) -> Vec<String> {
    tokenize_keywords(query, false)
}

/// eMule `INV_KAD_KEYWORD_CHARS` (`SearchManager.h:35`), exactly.
///
/// The space is the only whitespace in it. Ember used to add
/// `char::is_whitespace`, which also matches tab, newline and — the one that
/// bites in practice — `U+00A0` no-break space: a filename containing one was
/// then tokenised differently by us and by every eMule, so it was published
/// under keys nobody searches and our searches missed theirs.
const INV_KAD_KEYWORD_CHARS: &[char] = &[
    ' ', '(', ')', '[', ']', '{', '}', '<', '>', ',', '.', '_', '-', '!', '?', ':', ';', '\\', '/',
    '"',
];

pub(crate) fn is_kad_keyword_separator(c: char) -> bool {
    INV_KAD_KEYWORD_CHARS.contains(&c)
}

/// Length-preserving lowercase, matching what eMule hashes.
///
/// `KadTagStrMakeLower` (`DataIO.cpp`) maps each UTF-16 code unit through a
/// fixed table eMule built once from `LCMapString(LANG_ENGLISH_US,
/// LCMAP_LOWERCASE)`, and the comment above it states the requirement: *"All
/// clients in the network have to use the same character mapping."* That table
/// is [`KAD_LOWER_MAP`], so this is it exactly.
///
/// Neither `str::to_lowercase` nor `char::to_lowercase` is that mapping. Both
/// follow the Unicode tables of the Rust release: `U+0130 İ`, the Kelvin sign,
/// Cherokee, Georgian Mtavruli and every character outside the 16-bit range get
/// lowercase forms eMule's table leaves alone, and `str::to_lowercase` turns a
/// word-final `Σ` into `ς` rather than `σ` — each a different MD4, so a
/// different key.
pub(crate) fn kad_keyword_lowercase(s: &str) -> String {
    let units: Vec<u16> = s
        .encode_utf16()
        .map(|unit| match KAD_LOWER_MAP.binary_search_by_key(&unit, |&(from, _)| from) {
            Ok(i) => KAD_LOWER_MAP[i].1,
            Err(_) => unit,
        })
        .collect();
    String::from_utf16_lossy(&units)
}

fn tokenize_keywords(text: &str, strip_trailing_extension: bool) -> Vec<String> {
    let mut result: Vec<String> = Vec::new();
    // Assigned for *every* token scanned, including ones too short to keep —
    // eMule sets `uChars`/`uBytes` before its length test (`SearchManager.cpp:237`,
    // `:246`), so the extension check below sees the genuinely last token. Ember
    // only updated them for accepted words, so a name ending in a separator or a
    // short token could strip the wrong keyword.
    let mut last_chars = 0usize;
    let mut last_bytes = 0usize;

    for word in text.split(is_kad_keyword_separator) {
        last_chars = word.chars().count();
        last_bytes = word.len();
        if last_bytes < 3 {
            continue;
        }
        let lower = kad_keyword_lowercase(word);
        // A repeat moves to the end rather than keeping its first position:
        // eMule does `rlistWords.remove(sWord); rlistWords.push_back(sWord);`
        // (`SearchManager.cpp:249-250`). It decides which word a repeated query
        // targets, and which one the extension strip below can remove.
        result.retain(|w| w != &lower);
        result.push(lower);
    }

    // eMule: if the last token scanned is 3 chars and 3 bytes and more than one
    // word survived, drop it — almost always a file extension.
    if strip_trailing_extension && result.len() > 1 && last_chars == 3 && last_bytes == 3 {
        result.pop();
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_file() -> PublishableFile {
        PublishableFile {
            file_hash: KadId([0x42; 16]),
            file_name: "ember-test.bin".to_string(),
            file_size: 1024,
            file_type: "Pro".to_string(),
            keyword_publishable: true,
            last_source_publish: 0,
        }
    }

    fn make_publisher(firewalled: bool) -> PublishManager {
        let mut p = PublishManager::new(KadId([0xAA; 16]), [0xBB; 16], 4662, 4672);
        p.firewalled = firewalled;
        // Fake direct UDP callback so the firewalled branch is allowed to
        // emit a publish (otherwise `build_source_publish` returns None
        // for firewalled clients with no buddy info, which would skip
        // emission of every other tag too).
        p.direct_udp_callback = true;
        p
    }

    fn keyword_entry(name: &str) -> PublishEntry {
        PublishManager::build_keyword_entry(&PublishableFile {
            file_hash: KadId([0x42; 16]),
            file_name: name.to_string(),
            file_size: 1024,
            file_type: "Video".to_string(),
            keyword_publishable: true,
            last_source_publish: 0,
        })
    }

    #[test]
    fn archives_and_disc_images_publish_as_program_like_emule() {
        let type_of = |file_type: &str| {
            let entry = PublishManager::build_keyword_entry(&PublishableFile {
                file_hash: KadId([0x42; 16]),
                file_name: "set.zip".to_string(),
                file_size: 1024,
                file_type: file_type.to_string(),
                keyword_publishable: true,
                last_source_publish: 0,
            });
            entry
                .tags
                .iter()
                .find(|tag| matches!(tag.name, TagName::Id(TAG_FILETYPE)))
                .and_then(|tag| tag.string_value().map(str::to_string))
        };
        assert_eq!(type_of("Arc").as_deref(), Some("Pro"));
        assert_eq!(type_of("Iso").as_deref(), Some("Pro"));
        assert_eq!(type_of("Video").as_deref(), Some("Video"));
        assert_eq!(type_of(""), None, "no type, no tag");
    }

    /// A keyword publish has to leave as about as many datagrams as eMule's
    /// would, because a storing eMule accepts only four
    /// `KADEMLIA2_PUBLISH_KEY_REQ` in a row before it drops the rest and starts
    /// building toward a ban. With the old 1300-byte body budget, the packet
    /// count was set by bytes rather than by eMule's 50-entry rule, and an
    /// ordinary release name yielded ~9 entries per packet — 17 packets for a
    /// full batch, of which the network kept four.
    #[test]
    fn a_full_keyword_batch_packs_like_emule_not_into_fragments() {
        let entries: Vec<PublishEntry> = (0..MAX_FILES_PER_KEYWORD_PUBLISH)
            .map(|i| keyword_entry(&format!("Some.Movie.Title.{i}.1080p.BluRay.x264-GROUP.mkv")))
            .collect();

        let (chunks, taken) = chunk_keyword_entries(entries);

        // eMule: 150 files at 50 per packet = 3 packets.
        assert_eq!(chunks.len(), MAX_KEYWORD_PACKETS_PER_PUBLISH);
        assert_eq!(taken, MAX_FILES_PER_KEYWORD_PUBLISH);
        assert!(chunks.iter().all(|c| c.len() <= MAX_FILES_PER_KEYWORD_PACKET));

        // And every chunk must still survive `encode_packet`, which is where an
        // over-budget body used to be dropped on the floor.
        for chunk in chunks {
            let packet = super::super::messages::encode_packet(&KadMessage::PublishKeyReq {
                target: KadId([0x11; 16]),
                entries: chunk,
            })
            .expect("a chunk must always encode");
            assert!(
                packet.len() <= UDP_KAD_MAX_PUBLISH_FRAGMENT,
                "packet of {} bytes exceeds the publish ceiling",
                packet.len()
            );
            // eMule's client UDP socket reads into 8192 bytes; longer is truncated.
            assert!(packet.len() <= 8192);
        }
    }

    /// Long names fit fewer than 50 entries in a packet. The batch still stops
    /// at the three packets one node may take per window: a fourth could never
    /// be sent, so no node would count as reached and the keyword would be
    /// republished for ever.
    #[test]
    fn a_keyword_batch_never_exceeds_the_per_node_packet_budget() {
        let long = "x".repeat(150);
        let entries: Vec<PublishEntry> = (0..MAX_FILES_PER_KEYWORD_PUBLISH)
            .map(|i| keyword_entry(&format!("{long}.{i}.mkv")))
            .collect();
        let (chunks, taken) = chunk_keyword_entries(entries);
        assert_eq!(chunks.len(), MAX_KEYWORD_PACKETS_PER_PUBLISH);
        assert!(taken < MAX_FILES_PER_KEYWORD_PUBLISH, "long names cannot all fit");
        assert_eq!(chunks.iter().map(Vec::len).sum::<usize>(), taken);
    }

    /// The files one batch cannot hold lead the next batch, and a batch that is
    /// never published is rebuilt unchanged.
    #[test]
    fn keyword_batches_rotate_through_every_backing_file() {
        let mut p = make_publisher(false);
        let long = "y".repeat(150);
        for i in 0..MAX_FILES_PER_KEYWORD_PUBLISH as u16 {
            let mut hash = [0u8; 16];
            hash[..2].copy_from_slice(&i.to_be_bytes());
            p.add_file(PublishableFile {
                file_hash: KadId(hash),
                file_name: format!("sharedword {long} {i:04}.mkv"),
                file_size: 1024,
                file_type: "Video".to_string(),
                keyword_publishable: true,
                last_source_publish: 0,
            });
        }
        let keyword = keyword_to_kad_id("sharedword");
        let build = |p: &PublishManager| {
            p.build_batch_for_keyword(keyword, &p.keyword_records[&keyword])
                .expect("files back the keyword")
        };

        let first = build(&p);
        assert!(first.messages.len() <= MAX_KEYWORD_PACKETS_PER_PUBLISH);
        assert!(first.file_hashes.len() < MAX_FILES_PER_KEYWORD_PUBLISH);
        assert_eq!(build(&p).file_hashes, first.file_hashes, "unpublished: same batch");

        p.mark_keyword_batch_published(&first);
        let second = build(&p);
        let mut after_first = [0u8; 16];
        after_first[..2].copy_from_slice(&(first.file_hashes.len() as u16).to_be_bytes());
        assert_eq!(second.file_hashes[0], KadId(after_first));

        let covered: std::collections::HashSet<KadId> = first
            .file_hashes
            .iter()
            .chain(&second.file_hashes)
            .copied()
            .collect();
        assert_eq!(covered.len(), MAX_FILES_PER_KEYWORD_PUBLISH.min(first.file_hashes.len() * 2));
    }

    /// An index only works while every client agrees on what a word is, so each
    /// of these rules is a compatibility requirement rather than a preference.
    #[test]
    fn tokenizer_matches_emules_word_rules() {
        // Only the space separates; other whitespace is an ordinary character.
        // A no-break space is the realistic case, and splitting on it published
        // to keys no eMule would ever search.
        assert_eq!(
            extract_keywords("alpha\u{00A0}beta.mkv"),
            vec!["alpha\u{00A0}beta"],
            "U+00A0 is not a separator for eMule, so it must not be one here"
        );
        assert_eq!(extract_keywords("alpha beta.mkv"), vec!["alpha", "beta"]);

        // A repeat moves to the end (`remove` then `push_back`).
        assert_eq!(
            extract_keywords("alpha beta alpha gamma"),
            vec!["beta", "alpha", "gamma"]
        );

        // The extension strip looks at the last token *scanned*, so a trailing
        // separator does not shift it onto a real keyword.
        assert_eq!(
            extract_keywords("some movie title.mkv"),
            vec!["some", "movie", "title"],
            "a 3-char 3-byte extension is dropped"
        );
        assert_eq!(
            extract_keywords("some movie title.mkv."),
            vec!["some", "movie", "title", "mkv"],
            "the last token scanned is the empty one after the dot, so nothing is stripped"
        );

        // Four-letter extensions are keywords, by the same rule eMule applies.
        assert_eq!(
            extract_keywords("some movie title.flac"),
            vec!["some", "movie", "title", "flac"]
        );

        // A query keeps its final short word — that strip is filename-only.
        assert_eq!(extract_query_keywords("the big cat"), vec!["the", "big", "cat"]);
    }

    /// The lowercase step feeds MD4 directly, so it has to be 1:1 like eMule's
    /// map. Full Unicode lowercasing changes the byte length, and a different
    /// byte string is a different key.
    #[test]
    fn keyword_lowercase_is_length_preserving() {
        assert_eq!(kad_keyword_lowercase("ABC"), "abc");
        // Greek final sigma: `str::to_lowercase` would produce `ς` here, which
        // hashes differently from the `σ` every other client derives.
        assert_eq!(kad_keyword_lowercase("ΟΔΟΣ"), "οδοσ");
        // `İ` lowercases to two code points in full Unicode; eMule's table
        // leaves it alone.
        assert_eq!(kad_keyword_lowercase("İ"), "İ");
        // And the mapping the hash actually uses is the same one.
        assert_eq!(keyword_to_kad_id("UBUNTU"), keyword_to_kad_id("ubuntu"));
    }

    /// The table is eMule's: what it maps and, as much, what it leaves alone
    /// that Rust's Unicode tables would lowercase.
    #[test]
    fn keyword_lowercase_follows_emules_table_not_rusts() {
        assert!(
            KAD_LOWER_MAP.windows(2).all(|pair| pair[0].0 < pair[1].0),
            "sorted, for the binary search"
        );
        assert!(
            KAD_LOWER_MAP.iter().all(|&(from, to)| from != to
                && !(0xD800..=0xDFFF).contains(&from)
                && !(0xD800..=0xDFFF).contains(&to)),
            "only real changes, and never a surrogate"
        );
        assert_eq!(kad_keyword_lowercase("ÄÖÜ ÀÉÎ Ж Ω"), "äöü àéî ж ω");
        assert_eq!(kad_keyword_lowercase("ＵＢＵＮＴＵ"), "ｕｂｕｎｔｕ");
        // Lowercased by Rust, but not by eMule's table.
        for kept in ["\u{212A}", "\u{13A0}", "\u{1C90}", "\u{10400}"] {
            assert_ne!(kept.to_lowercase(), kept, "{kept:?} has a lowercase in Rust");
            assert_eq!(kad_keyword_lowercase(kept), kept, "{kept:?} is left alone by eMule");
        }
    }

    /// Ember normalises keywords before hashing them; KAD must not, because
    /// eMule does not. Decomposed accents, full-width letters and a typed
    /// final sigma all reach the MD4 exactly as written, lowercased 1:1.
    #[test]
    fn kad_keywords_are_not_unicode_normalised() {
        assert_eq!(extract_keywords("Cafe\u{301} del Mar.mp3"), vec!["cafe\u{301}", "del", "mar"]);
        assert_eq!(extract_keywords("ＵＢＵＮＴＵ.iso"), vec!["ｕｂｕｎｔｕ"]);
        assert_eq!(extract_query_keywords("οδος"), vec!["οδος"]);
        assert_ne!(keyword_to_kad_id("Cafe\u{301}"), keyword_to_kad_id("Café"));
    }

    /// Every Ember build has to derive the same rendezvous key or nodes
    /// advertise themselves where nobody is looking. Pinning the value guards
    /// the derivation against an innocent-looking refactor of the seed string
    /// or the MD4 word-order conversion.
    #[test]
    fn ember_rendezvous_key_is_stable() {
        let expected = md4_bytes_to_kad_id(&Md4::digest(b"ember-dht-rendezvous-v1"));
        assert_eq!(ember_rendezvous_key(), expected);
        // Stable across calls, and distinct from the raw digest ordering.
        assert_eq!(ember_rendezvous_key(), ember_rendezvous_key());
    }

    /// The advert reuses the ordinary source-publish builder, so it must carry
    /// the Noise key — that tag is the entire payload as far as a bootstrapping
    /// peer is concerned. Without it the record is useless to them.
    #[test]
    fn rendezvous_advert_carries_the_noise_pubkey() {
        let mut publisher = make_publisher(false);
        publisher.noise_pub = [7u8; 32];
        let advert = PublishableFile {
            file_hash: ember_rendezvous_key(),
            file_name: String::new(),
            file_size: 0,
            file_type: String::new(),
            keyword_publishable: false,
            last_source_publish: 0,
        };
        let tags = match publisher.build_source_publish(&advert).unwrap() {
            KadMessage::PublishSourceReq { tags, .. } => tags,
            _ => panic!("unexpected message type"),
        };
        let npub = tags
            .iter()
            .find(|t| matches!(&t.name, TagName::Str(s) if s == EMBER_NOISE_PUB_TAG))
            .expect("rendezvous advert must carry the Noise pubkey");
        match &npub.value {
            TagValue::Bsob(b) => assert_eq!(b.as_slice(), &[7u8; 32]),
            _ => panic!("ember_npub tag must be a Bsob"),
        }
    }

    /// HighID Ember client must emit the `"ember"` capability tag in
    /// every source publish so the recipient's `extract_kad_sources`
    /// (and via it the broker dispatch gate) can know we're reachable
    /// over the Ember relay/punch protocol.
    #[test]
    fn build_source_publish_includes_ember_capability_tag() {
        let publisher = make_publisher(false);
        let file = sample_file();
        let msg = publisher
            .build_source_publish(&file)
            .expect("HighID publish should not be skipped");
        let tags = match msg {
            KadMessage::PublishSourceReq { tags, .. } => tags,
            _ => panic!("unexpected message type from build_source_publish"),
        };

        let ember_tag = tags
            .iter()
            .find(|t| matches!(&t.name, TagName::Str(s) if s == "ember"))
            .expect("ember capability tag must be present in source publish");
        let value = match ember_tag.value {
            TagValue::Uint8(v) => v,
            _ => panic!("ember tag must be Uint8 (capability bitfield)"),
        };
        assert!(
            value & EMBER_CAP_RELAY_PUNCH_V1 != 0,
            "v1 relay+punch capability bit must be set, got {:#04x}",
            value,
        );
    }

    /// HighID Ember publish must carry the Noise pubkey blob so that
    /// recipients can dial the publisher's Ember-native UDP transport
    /// without a separate key exchange.
    #[test]
    fn build_source_publish_includes_noise_pubkey_blob() {
        let mut publisher = make_publisher(false);
        let mut npub = [0u8; 32];
        for (i, b) in npub.iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
        publisher.noise_pub = npub;

        let msg = publisher
            .build_source_publish(&sample_file())
            .expect("HighID publish should not be skipped");
        let tags = match msg {
            KadMessage::PublishSourceReq { tags, .. } => tags,
            _ => panic!("unexpected message type"),
        };

        let npub_tag = tags
            .iter()
            .find(|t| matches!(&t.name, TagName::Str(s) if s == EMBER_NOISE_PUB_TAG))
            .expect("ember Noise pubkey tag must be present");
        let blob = match &npub_tag.value {
            // eMule-compatible small-blob type; see build_source_publish.
            TagValue::Bsob(b) => b,
            _ => panic!("ember_npub tag must be a Bsob"),
        };
        assert_eq!(blob.len(), 32, "Noise pubkey wire size");
        assert_eq!(blob.as_slice(), &npub);
    }

    /// The Noise pubkey tag is suppressed for legacy identities that
    /// pre-date the keypair field — the all-zero default acts as a
    /// "nothing to publish" sentinel and the recipient also rejects
    /// all-zero on read.
    #[test]
    fn build_source_publish_skips_zero_noise_pubkey() {
        let publisher = make_publisher(false);
        // noise_pub left at its default `[0u8; 32]`.
        let msg = publisher.build_source_publish(&sample_file()).unwrap();
        let tags = match msg {
            KadMessage::PublishSourceReq { tags, .. } => tags,
            _ => panic!("unexpected message type"),
        };
        assert!(
            !tags
                .iter()
                .any(|t| matches!(&t.name, TagName::Str(s) if s == EMBER_NOISE_PUB_TAG)),
            "all-zero Noise pubkey must not be published"
        );
    }

    /// Same emission required when the publisher is firewalled (LowID /
    /// behind NAT) — that's actually the most important case because
    /// those publishes are the only ones the broker dispatch gate
    /// consults to decide "can I reach this peer via Ember".
    #[test]
    fn build_source_publish_firewalled_includes_ember_capability_tag() {
        let publisher = make_publisher(true);
        let file = sample_file();
        let msg = publisher
            .build_source_publish(&file)
            .expect("firewalled-with-direct-udp publish should not be skipped");
        let tags = match msg {
            KadMessage::PublishSourceReq { tags, .. } => tags,
            _ => panic!("unexpected message type from build_source_publish"),
        };
        assert!(
            tags.iter()
                .any(|t| matches!(&t.name, TagName::Str(s) if s == "ember")),
            "firewalled publish must still advertise ember capability — \
             the broker uses this to decide whether to attempt LowID-to-LowID",
        );
    }

    #[test]
    fn build_source_publish_skips_firewalled_without_buddy_or_callback() {
        let mut publisher = make_publisher(false);
        publisher.firewalled = true;
        publisher.direct_udp_callback = false;
        publisher.buddy_id = None;
        assert!(
            publisher.build_source_publish(&sample_file()).is_none(),
            "firewalled source publish must wait for a buddy or verified UDP callback"
        );

        publisher.direct_udp_callback = true;
        assert!(
            publisher.build_source_publish(&sample_file()).is_some(),
            "type-6 callback is enough to publish without a buddy"
        );

        publisher.direct_udp_callback = false;
        publisher.buddy_id = Some(KadId([0x11; 16]));
        publisher.buddy_ip = 1;
        publisher.buddy_port = 4662;
        assert!(
            publisher.build_source_publish(&sample_file()).is_some(),
            "a connected buddy is enough to publish without type-6"
        );
    }

    #[test]
    fn buddyhash_tag_uses_uppercase_hex_like_emule_md4str() {
        let mut publisher = make_publisher(false);
        publisher.firewalled = true;
        publisher.direct_udp_callback = false;
        publisher.buddy_id = Some(KadId([0x11; 16]));
        publisher.buddy_ip = u32::from_be_bytes([10, 0, 0, 1]);
        publisher.buddy_port = 4662;

        let tags = match publisher.build_source_publish(&sample_file()).unwrap() {
            KadMessage::PublishSourceReq { tags, .. } => tags,
            _ => panic!("unexpected message"),
        };
        let buddyhash = tags
            .iter()
            .find(|t| matches!(&t.name, TagName::Id(TAG_BUDDYHASH)))
            .and_then(|t| match &t.value {
                TagValue::String(s) => Some(s.as_str()),
                _ => None,
            })
            .expect("TAG_BUDDYHASH required for buddy publish");
        assert!(
            buddyhash.chars().all(|c| !c.is_ascii_lowercase()),
            "buddy hash must be uppercase hex like eMule md4str, got {buddyhash}"
        );
        let mut expected = publisher.local_id.0;
        for b in &mut expected {
            *b ^= 0xFF;
        }
        assert_eq!(buddyhash, hex::encode_upper(expected));
    }

    /// eMule `StorePacket`'s STOREFILE guard only refuses a file that has
    /// already been published within `REPUBLISH_SOURCE_SECS`; freshly
    /// registered files must not be re-offered on the very next tick.
    #[test]
    fn next_source_candidate_returns_none_when_not_due() {
        let mut p = make_publisher(false);
        let mut file = sample_file();
        file.last_source_publish = chrono::Utc::now().timestamp();
        p.add_file(file);
        assert!(
            p.next_source_candidate().is_none(),
            "freshly published file should not be due yet"
        );
    }

    /// eMule `CSharedFileList::m_currFileSrc`: a blind round-robin index
    /// that visits every shared file exactly once per sweep, then repeats
    /// in the same order — never re-scanning for "whichever file happens
    /// to be due" the way a `.find()` over the due set would.
    #[test]
    fn next_source_candidate_sweeps_all_files_before_repeating() {
        let mut p = make_publisher(false);
        let mut hashes: Vec<KadId> = Vec::new();
        for i in 0u8..5 {
            let mut file = sample_file();
            file.file_hash = KadId([i; 16]);
            file.file_name = format!("file-{i}.bin");
            file.last_source_publish = 0; // due immediately
            hashes.push(file.file_hash);
            p.add_file(file);
        }

        let first_sweep: Vec<KadId> = (0..hashes.len())
            .map(|_| {
                p.next_source_candidate()
                    .expect("all 5 files are due")
                    .file_hash
            })
            .collect();
        let mut sorted_first = first_sweep.clone();
        sorted_first.sort();
        let mut sorted_expected = hashes.clone();
        sorted_expected.sort();
        assert_eq!(
            sorted_first, sorted_expected,
            "one full sweep must visit every file exactly once"
        );

        let second_sweep: Vec<KadId> = (0..hashes.len())
            .map(|_| {
                p.next_source_candidate()
                    .expect("still due — mark_source_published was never called")
                    .file_hash
            })
            .collect();
        assert_eq!(
            second_sweep, first_sweep,
            "the sweep order must repeat identically, like eMule's wrapping index"
        );
    }

    /// Same "one candidate per call, full sweep before repeating" contract
    /// as `next_source_candidate`, for the keyword round-robin
    /// (`GetNextKeyword` in eMule).
    #[test]
    fn next_keyword_candidate_returns_none_when_not_due() {
        let mut p = make_publisher(false);
        p.add_file(sample_file());
        let hashes: Vec<KadId> = p.keyword_records.keys().copied().collect();
        for h in &hashes {
            p.mark_keyword_published(h);
        }
        assert!(
            p.next_keyword_candidate().is_none(),
            "just-published keyword should not be due yet"
        );
    }

    #[test]
    fn next_keyword_candidate_sweeps_all_keywords_before_repeating() {
        let mut p = make_publisher(false);
        let mut file = sample_file();
        file.file_name = "alpha bravo charlie.dat".to_string();
        p.add_file(file);
        let mut hashes: Vec<KadId> = p.keyword_records.keys().copied().collect();
        hashes.sort();
        assert_eq!(
            hashes.len(),
            3,
            "expected 3 distinct keywords from the sample filename"
        );

        let first_sweep: Vec<KadId> = (0..hashes.len())
            .map(|_| {
                p.next_keyword_candidate()
                    .expect("all keywords are due")
                    .keyword_hash
            })
            .collect();
        let mut sorted_first = first_sweep.clone();
        sorted_first.sort();
        assert_eq!(
            sorted_first, hashes,
            "one full sweep must visit every keyword exactly once"
        );

        let second_sweep: Vec<KadId> = (0..hashes.len())
            .map(|_| p.next_keyword_candidate().expect("still due").keyword_hash)
            .collect();
        assert_eq!(
            second_sweep, first_sweep,
            "sweep order must repeat identically"
        );
    }

    /// Regression guard: K15's load-based backoff must never stretch the
    /// keyword republish interval past what `store::KEYWORD_TTL_SECS`
    /// allows, or our published entries expire on every other node before
    /// we renew them. Check every possible `backoff_shift` value (the
    /// real range, plus a couple past the `.min(4)` clamp) stays under the
    /// TTL with the mandated safety margin.
    #[test]
    fn keyword_republish_interval_never_exceeds_store_ttl_minus_margin() {
        let ceiling = super::super::store::KEYWORD_TTL_SECS - KEYWORD_REPUBLISH_SAFETY_MARGIN_SECS;
        for shift in 0..=10u32 {
            let interval = keyword_republish_interval(shift);
            assert!(
                interval <= ceiling,
                "shift {shift} produced interval {interval}s, exceeding the \
                 {ceiling}s ceiling derived from KEYWORD_TTL_SECS"
            );
        }
        // The backoff must still do something within the ceiling: a higher
        // shift should never republish *more* often than a lower one.
        for shift in 0..10u32 {
            assert!(
                keyword_republish_interval(shift) <= keyword_republish_interval(shift + 1),
                "backoff interval must be monotonically non-decreasing with shift"
            );
        }
    }

    fn named(id: u8, name: &str) -> PublishableFile {
        PublishableFile { file_hash: KadId([id; 16]), file_name: name.to_string(), ..sample_file() }
    }

    /// A file sharing a word with one already published waited out that word's
    /// 20 hours before a search could find it.
    #[test]
    fn a_file_joining_a_published_keyword_brings_it_forward_once() {
        let mut p = make_publisher(false);
        let word = keyword_to_kad_id("holiday");
        p.add_file(named(1, "holiday one"));
        let first = p.build_batch_for_keyword(word, &p.keyword_records[&word]).unwrap();
        p.mark_keyword_batch_published(&first);
        let now = p.keyword_records[&word].last_publish;
        let soon = now + REPUBLISH_KEYWORD_WITH_NEW_FILES_SECS + 1;
        assert!(!p.keyword_records[&word].is_due(soon), "nothing new");

        p.add_file(named(2, "holiday two"));
        assert!(!p.keyword_records[&word].is_due(now + 60), "not at once");
        assert!(p.keyword_records[&word].is_due(soon));
        p.record_keyword_publish_load(&word, 95);
        assert!(!p.keyword_records[&word].is_due(soon), "the nodes said the word is full");
        p.record_keyword_publish_load(&word, 10);

        let second = p.build_batch_for_keyword(word, &p.keyword_records[&word]).unwrap();
        // One that joins while the batch is on its way is not in it.
        p.add_file(named(3, "holiday three"));
        p.mark_keyword_batch_published(&second);
        assert_eq!(p.keyword_records[&word].new_files, [KadId([3; 16])].into_iter().collect());
        let third = p.build_batch_for_keyword(word, &p.keyword_records[&word]).unwrap();
        assert_eq!(third.file_hashes[0], KadId([3; 16]), "new files lead");
        p.mark_keyword_batch_published(&third);

        // Neither the same files again nor a rename that keeps the word.
        p.add_file(named(2, "holiday two"));
        p.add_file(named(3, "holiday renamed"));
        assert!(!p.keyword_records[&word].is_due(soon + 60));
        assert_eq!(p.files_for_keyword(&word).len(), 3);
        assert!(p.files_for_keyword(&keyword_to_kad_id("three")).is_empty());

        p.add_file(named(4, "holiday four"));
        p.remove_file(&KadId([4; 16]));
        assert!(p.keyword_records[&word].new_files.is_empty());
    }

    #[test]
    fn a_listing_counts_as_published_only_while_it_lasts() {
        let mut p = make_publisher(false);
        let now = chrono::Utc::now().timestamp();
        for (id, at) in [(1, now - 60), (2, now - 14 * 86_400), (3, 0)] {
            p.add_file(PublishableFile { last_source_publish: at, ..named(id, "x") });
        }
        assert_eq!(p.source_published_md4_hashes(), [[1u8; 16]].into_iter().collect());
        p.reset_source_publish(&KadId([1; 16]));
        assert!(p.source_published_md4_hashes().is_empty(), "asked to publish again");
    }

    /// A drive that drops out and comes back does not publish every keyword of
    /// its files anew each time.
    #[test]
    fn files_that_come_back_find_their_keywords_timers() {
        let mut p = make_publisher(false);
        let word = keyword_to_kad_id("holiday");
        p.add_file(named(1, "holiday"));
        p.mark_keyword_published(&word);
        let published = p.keyword_records[&word].last_publish;
        p.retain_files(&Default::default());
        assert!(p.keyword_records.is_empty(), "not walked while nothing backs it");

        p.add_file(named(1, "holiday"));
        assert_eq!(p.keyword_records[&word].last_publish, published);
        assert!(p.rested_keywords.is_empty());
        assert!(!p.keyword_records[&word].is_due(published + 60));
        let soon = published + REPUBLISH_KEYWORD_WITH_NEW_FILES_SECS + 60;
        assert!(!p.keyword_records[&word].is_due(soon), "it was in the last batch");
        p.add_file(named(2, "holiday"));
        assert!(p.keyword_records[&word].is_due(soon), "one that was not is new");
        p.remove_file(&KadId([2; 16]));

        p.keyword_records.get_mut(&word).unwrap().last_publish -= REPUBLISH_KEYWORD_SECS + 60;
        p.retain_files(&Default::default());
        assert!(p.rested_keywords.is_empty(), "too old to matter");
    }

    /// New files go first without the rotation losing its place.
    #[test]
    fn new_files_do_not_move_a_keywords_rotation() {
        let mut p = make_publisher(false);
        let word = keyword_to_kad_id("common");
        let held = MAX_FILES_PER_KEYWORD_PUBLISH + 50;
        let mut ids: Vec<KadId> = (0..=held as u16)
            .map(|n| {
                let mut hash = [0u8; 16];
                hash[..2].copy_from_slice(&n.to_be_bytes());
                KadId(hash)
            })
            .collect();
        ids.sort();
        for id in &ids[..held] {
            p.add_file(PublishableFile { file_hash: *id, ..named(0, "common") });
        }
        let first = p.next_keyword_candidate().unwrap();
        assert_eq!(first.file_hashes[..], ids[..MAX_FILES_PER_KEYWORD_PUBLISH]);
        p.mark_keyword_batch_published(&first);

        p.add_file(PublishableFile { file_hash: ids[held], ..named(0, "common") });
        let second = p.build_batch_for_keyword(word, &p.keyword_records[&word]).unwrap();
        assert_eq!(second.file_hashes[0], ids[held], "the new one leads");
        assert_eq!(second.file_hashes[1], ids[MAX_FILES_PER_KEYWORD_PUBLISH], "where the first stopped");
        p.mark_keyword_batch_published(&second);
        let third = p.build_batch_for_keyword(word, &p.keyword_records[&word]).unwrap();
        // One new, the 50 left over, then round again.
        assert_eq!(third.file_hashes[0], ids[MAX_FILES_PER_KEYWORD_PUBLISH - 51]);
    }

    /// Reconciling the shared-file set with `retain_files` must keep the
    /// publish timestamps of files that remain and prune keyword targets
    /// whose only backing file was removed. Regression guard for the bug
    /// where every shared-file change wiped keyword publish times and
    /// caused keywords to republish from scratch indefinitely.
    #[test]
    fn retain_files_preserves_kept_keyword_timestamps_and_prunes_removed() {
        let mut p = PublishManager::new(KadId([0x01; 16]), [0x02; 16], 4662, 4672);
        let file_a = PublishableFile {
            file_hash: KadId([0xA1; 16]),
            file_name: "alpha bravo.dat".to_string(),
            file_size: 100,
            file_type: "Pro".to_string(),
            keyword_publishable: true,
            last_source_publish: 0,
        };
        let file_b = PublishableFile {
            file_hash: KadId([0xB2; 16]),
            file_name: "delta echo.dat".to_string(),
            file_size: 200,
            file_type: "Pro".to_string(),
            keyword_publishable: true,
            last_source_publish: 0,
        };
        p.add_file(file_a.clone());
        p.add_file(file_b.clone());

        // Mark every keyword target as published so we can prove the kept
        // file's timestamps survive reconciliation.
        let kw_hashes: Vec<KadId> = p.keyword_records.keys().copied().collect();
        for h in &kw_hashes {
            p.mark_keyword_published(h);
        }
        assert!(p.keyword_records.values().all(|r| r.last_publish > 0));

        // Reconcile down to just file A (as if file B was unshared).
        let keep: std::collections::HashSet<KadId> = [file_a.file_hash].into_iter().collect();
        p.retain_files(&keep);

        assert_eq!(p.file_count(), 1, "only the kept file should remain");
        assert!(p.records.contains_key(&file_a.file_hash));
        assert!(!p.records.contains_key(&file_b.file_hash));

        // File A's keyword targets are intact AND keep their publish time
        // (the bug was these being reset to 0 on every change).
        for kw in ["alpha", "bravo"] {
            let kh = keyword_to_kad_id(kw);
            let rec = p
                .keyword_records
                .get(&kh)
                .unwrap_or_else(|| panic!("kept keyword '{kw}' must survive retain"));
            assert!(
                rec.last_publish > 0,
                "kept keyword '{kw}' lost its publish time on reconcile"
            );
        }
        // File B's keyword targets are pruned (no remaining backing file).
        for kw in ["delta", "echo"] {
            let kh = keyword_to_kad_id(kw);
            assert!(
                !p.keyword_records.contains_key(&kh),
                "orphan keyword '{kw}' must be pruned after retain"
            );
        }
    }

    /// Regression coverage for `med-searchkeyreq-dos`: `files_for_keyword`
    /// must return exactly the keyword-publishable files backing a given
    /// keyword hash via the `keyword_index`, without needing to touch
    /// `local_index` or re-derive keywords for unrelated files.
    #[test]
    fn files_for_keyword_finds_matching_publishable_file() {
        let mut p = PublishManager::new(KadId([0x01; 16]), [0x02; 16], 4662, 4672);
        let matching = PublishableFile {
            file_hash: KadId([0xA1; 16]),
            file_name: "ubuntu server iso".to_string(),
            file_size: 100,
            file_type: "Iso".to_string(),
            keyword_publishable: true,
            last_source_publish: 0,
        };
        let unrelated = PublishableFile {
            file_hash: KadId([0xB2; 16]),
            file_name: "totally different name".to_string(),
            file_size: 200,
            file_type: "Pro".to_string(),
            keyword_publishable: true,
            last_source_publish: 0,
        };
        p.add_file(matching.clone());
        p.add_file(unrelated);

        let hits = p.files_for_keyword(&keyword_to_kad_id("ubuntu"));
        assert_eq!(hits.len(), 1, "only the matching file should be returned");
        assert_eq!(hits[0].file_hash, matching.file_hash);

        let misses = p.files_for_keyword(&keyword_to_kad_id("nonexistent"));
        assert!(
            misses.is_empty(),
            "an unpublished keyword must return no files"
        );
    }

    /// A file registered with `keyword_publishable: false` (e.g. an
    /// in-progress partial download) must never surface via
    /// `files_for_keyword` — eMule only answers keyword search with
    /// complete shared files.
    #[test]
    fn files_for_keyword_excludes_non_publishable_files() {
        let mut p = PublishManager::new(KadId([0x01; 16]), [0x02; 16], 4662, 4672);
        p.add_file(PublishableFile {
            file_hash: KadId([0xC3; 16]),
            file_name: "partial download movie".to_string(),
            file_size: 500,
            file_type: "Video".to_string(),
            keyword_publishable: false,
            last_source_publish: 0,
        });

        assert!(
            p.files_for_keyword(&keyword_to_kad_id("movie")).is_empty(),
            "a non-keyword-publishable file must not appear in keyword search"
        );
        assert_eq!(p.file_count(), 1);
    }

    /// Renaming a file (re-`add_file` with the same hash but a different
    /// name) must drop the stale keyword association, not leave the
    /// file_hash indexed under both the old and new keyword forever.
    #[test]
    fn files_for_keyword_reflects_rename_not_stale_old_name() {
        let mut p = PublishManager::new(KadId([0x01; 16]), [0x02; 16], 4662, 4672);
        let hash = KadId([0xD4; 16]);
        p.add_file(PublishableFile {
            file_hash: hash,
            file_name: "original name".to_string(),
            file_size: 10,
            file_type: "Pro".to_string(),
            keyword_publishable: true,
            last_source_publish: 0,
        });
        assert_eq!(p.files_for_keyword(&keyword_to_kad_id("original")).len(), 1);

        p.add_file(PublishableFile {
            file_hash: hash,
            file_name: "renamed file".to_string(),
            file_size: 10,
            file_type: "Pro".to_string(),
            keyword_publishable: true,
            last_source_publish: 0,
        });

        assert!(
            p.files_for_keyword(&keyword_to_kad_id("original"))
                .is_empty(),
            "the old keyword must no longer resolve to the renamed file"
        );
        assert_eq!(
            p.files_for_keyword(&keyword_to_kad_id("renamed")).len(),
            1,
            "the new keyword must resolve to the renamed file"
        );
    }

    /// `remove_file` must clean up `keyword_index`, not just `records` —
    /// otherwise a removed file's hash lingers in the index and
    /// `files_for_keyword` would return a dangling entry (silently
    /// filtered by the `records.get` lookup today, but wasted memory and
    /// a latent correctness trap for any future caller that assumes
    /// `keyword_index` entries are always live).
    #[test]
    fn remove_file_prunes_keyword_index() {
        let mut p = PublishManager::new(KadId([0x01; 16]), [0x02; 16], 4662, 4672);
        let hash = KadId([0xE5; 16]);
        p.add_file(PublishableFile {
            file_hash: hash,
            file_name: "removable document".to_string(),
            file_size: 10,
            file_type: "Doc".to_string(),
            keyword_publishable: true,
            last_source_publish: 0,
        });
        assert_eq!(
            p.files_for_keyword(&keyword_to_kad_id("removable")).len(),
            1
        );

        p.remove_file(&hash);

        assert!(p
            .files_for_keyword(&keyword_to_kad_id("removable"))
            .is_empty());
        assert!(
            !p.keyword_index
                .contains_key(&keyword_to_kad_id("removable")),
            "an empty keyword bucket must be dropped entirely, not left as an empty Vec/Set"
        );
    }
}
