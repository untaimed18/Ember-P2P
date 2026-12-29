use crate::host::Emitter;
use tokio::sync::oneshot;

use crate::app_state::AppState;
use crate::commands::errors::{await_reply, bounded_send, coded, coded_ctx};
use crate::network::ed2k::hash;
use crate::network::kad::publish::md4_bytes_to_kad_id;
use crate::network::{NetworkCommand, SearchMethod};
use crate::search::cleanup::{cleanup_filename, parse_cleanup_strings, strip_comment_urls};
use crate::search::merge;
use crate::search::spam::{
    BatchSpamContext, CommunityRating, SpamFilter, SpamFilterProfile, SpamKeywords,
};
use crate::types::SearchResult;
use std::collections::HashMap;

const SEARCH_TIMEOUT_MIN: u64 = 30;
const SEARCH_TIMEOUT_MAX: u64 = 600;
/// The longest a KAD keyword search runs before its last rows come back on the
/// `search_files` reply: eMule's `SEARCHKEYWORD_LIFETIME` (45 s) plus the 15 s
/// `PrepareToStop` grace, as `kad::search` runs it.
const KAD_KEYWORD_SEARCH_MAX_SECS: u64 = 60;
/// Slack past [`KAD_KEYWORD_SEARCH_MAX_SECS`] for the network task's poll tick
/// to reap the finished search and send the reply.
const KAD_REPLY_GRACE_SECS: u64 = 15;
/// How long `find_sources` waits for the network task to send the asks. It
/// does not wait for answers, so this only has to cover the task getting to
/// the command and one TCP write to the server — long enough that a busy tick
/// isn't reported as a failure, short enough that a wedged task is.
const SOURCE_ASK_TIMEOUT_SECS: u64 = 15;
const LINK_STATS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Maximum query length accepted from the frontend. eMule keyword
/// searches have hard wire limits well under this; the cap is a
/// memory/IPC bound, not a UX limit.
pub(crate) const MAX_SEARCH_QUERY_LEN: usize = 1024;
const MAX_SEARCH_FILTER_LEN: usize = 128;
const MAX_ED2K_LINK_LEN: usize = 8 * 1024;
/// Maximum source-address strings accepted in a `mark_spam` payload.
/// Each is at most 21 bytes ("xxx.xxx.xxx.xxx:port").
const MAX_MARK_SPAM_SOURCES: usize = 64;
/// Maximum filename length in a `mark_spam` payload (eD2k filenames
/// don't exceed 255 bytes in practice; we allow a little headroom).
const MAX_MARK_SPAM_FILENAME: usize = 1024;
/// Maximum search-keyword count in a `mark_spam` payload.
const MAX_MARK_SPAM_KEYWORDS: usize = 32;
/// Maximum seed files accepted by `plan_related_search`. Only the first seed's
/// filename shapes the keyword query; the rest only contribute hashes to the
/// native eD2k co-share request, which is itself capped further down.
const MAX_RELATED_SEEDS: usize = 16;
/// Maximum keyword length in a `mark_spam` payload.
const MAX_MARK_SPAM_KEYWORD_LEN: usize = 256;
/// Maximum `result_origin` length in a spam payload. A combined origin label
/// (`Ember · KAD · Local · Notes · Server · UDP`) is well under this.
const MAX_SPAM_RESULT_ORIGIN: usize = 128;

/// The origin label a spam payload's row is scored and learned with.
///
/// Absent means a caller that does not send one (empty, as before). A label
/// longer than any the UI produces is not trusted to say the row is UDP, so
/// it can neither stamp nor train a server's reputation.
fn spam_payload_origin(result_origin: Option<String>) -> String {
    match result_origin {
        Some(origin) if origin.len() > MAX_SPAM_RESULT_ORIGIN => "?".to_string(),
        Some(origin) => origin,
        None => String::new(),
    }
}

fn is_allowed_emule_file_type(file_type: &str) -> bool {
    matches!(
        file_type,
        "Audio" | "Video" | "Image" | "Pro" | "Doc" | "Arc" | "Iso" | "EmuleCollection"
    )
}

/// Shared input bounds for the spam IPC payloads (`mark_spam` and
/// `explain_spam_result`). Both accept attacker-influenceable strings from
/// the renderer, so they must reject oversized inputs identically before
/// constructing a `SearchResult` / touching the spam filter.
fn validate_spam_payload(
    file_name: &str,
    source_addresses: &[String],
    search_keywords: &[String],
    server_ip: Option<&str>,
) -> Result<(), String> {
    if file_name.len() > MAX_MARK_SPAM_FILENAME {
        return Err(coded_ctx(
            "search_spam_filename_too_long",
            format!("file_name exceeds {MAX_MARK_SPAM_FILENAME} bytes"),
            MAX_MARK_SPAM_FILENAME,
        ));
    }
    if source_addresses.len() > MAX_MARK_SPAM_SOURCES {
        return Err(coded_ctx(
            "search_spam_too_many_sources",
            format!("Too many source_addresses (max {MAX_MARK_SPAM_SOURCES})"),
            MAX_MARK_SPAM_SOURCES,
        ));
    }
    if search_keywords.len() > MAX_MARK_SPAM_KEYWORDS {
        return Err(coded_ctx(
            "search_spam_too_many_keywords",
            format!("Too many search_keywords (max {MAX_MARK_SPAM_KEYWORDS})"),
            MAX_MARK_SPAM_KEYWORDS,
        ));
    }
    if search_keywords
        .iter()
        .any(|k| k.len() > MAX_MARK_SPAM_KEYWORD_LEN)
    {
        return Err(coded_ctx(
            "search_spam_keyword_too_long",
            format!("a search_keyword exceeds {MAX_MARK_SPAM_KEYWORD_LEN} bytes"),
            MAX_MARK_SPAM_KEYWORD_LEN,
        ));
    }
    if let Some(ip) = server_ip {
        if ip.len() > 64 || ip.parse::<std::net::IpAddr>().is_err() {
            return Err(coded_ctx(
                "search_spam_invalid_server_ip",
                "Invalid spam server IP",
                ip,
            ));
        }
    }
    Ok(())
}

/// How long `search_files` waits for its reply. Every leg but KAD streams its
/// rows as events, and the reply only waits on KAD, so giving up before KAD's
/// own lifetime ends throws away the rows it collected last.
fn search_reply_wait_secs(timeout_secs: u64) -> u64 {
    timeout_secs.max(KAD_KEYWORD_SEARCH_MAX_SECS + KAD_REPLY_GRACE_SECS)
}

/// Whether a filter would reach the wire: zero sizes and empty strings are
/// dropped there and so constrain nothing.
fn has_usable_search_filters(
    min_size: Option<u64>,
    max_size: Option<u64>,
    file_type: Option<&str>,
    file_extension: Option<&str>,
    min_availability: Option<u32>,
) -> bool {
    min_size.is_some_and(|v| v > 0)
        || max_size.is_some_and(|v| v > 0)
        || file_type.is_some_and(|t| !t.is_empty())
        || file_extension.is_some_and(|e| !e.trim_start_matches('.').is_empty())
        || min_availability.is_some_and(|v| v > 0)
}

/// Refuse a search with no word to look for. Typed words that all fall under
/// the keyword minimum (or are all operators, or all exclusions after a word
/// too short to keep) would otherwise go out as "everything" plus whatever the
/// filters say. A related search needs no word, its seed hashes are the query;
/// and an empty box with filters is a deliberate filter-only search, which
/// only the connected server is asked (`network::command`).
fn check_search_has_keyword(
    query: &str,
    keywords: &[String],
    has_related_hashes: bool,
    has_usable_filters: bool,
    method: SearchMethod,
) -> Result<(), String> {
    if !keywords.is_empty() || has_related_hashes {
        return Ok(());
    }
    let filter_only = query.trim().is_empty()
        && has_usable_filters
        && matches!(method, SearchMethod::Global | SearchMethod::Server);
    if filter_only {
        return Ok(());
    }
    Err(coded(
        "search_no_keyword",
        "Type at least one word of 3 or more characters to search for.",
    ))
}

/// The extension filter in the one form every layer compares: no surrounding
/// whitespace or leading dots, lower case, and `None` when nothing is left.
/// The wire encoder trims and dot-strips it as well, and the client filters
/// have to agree with what the network was asked or they drop its answers.
fn normalize_search_extension(file_extension: Option<String>) -> Option<String> {
    let ext = file_extension?;
    let ext = ext.trim().trim_start_matches('.').trim();
    (!ext.is_empty()).then(|| ext.to_lowercase())
}

/// Zero is "no limit" for either bound, as everywhere else.
fn check_search_size_range(min_size: Option<u64>, max_size: Option<u64>) -> Result<(), String> {
    match (min_size, max_size) {
        (Some(min), Some(max)) if min > 0 && max > 0 && min > max => Err(coded(
            "search_size_range_invalid",
            "The minimum size is larger than the maximum size.",
        )),
        _ => Ok(()),
    }
}

fn keywords_for_spam(search_query: Option<&str>, search_keywords: &[String]) -> Vec<String> {
    if let Some(q) = search_query.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = crate::search::query::positive_terms_from_query(q);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    search_keywords.to_vec()
}

/// Which of [`search_files`]' hash lists is being validated.
///
/// This only picks an error code, and a `&str` parameter would do — except that
/// `scripts/error-codes.test.mjs` finds codes by scanning for string literals
/// inside `coded*` calls, so a code reaching `coded_ctx` through a variable is
/// invisible to the check that it has been translated. Matching to a literal
/// per variant keeps both codes discoverable.
#[derive(Debug, Clone, Copy)]
enum HashList {
    Related,
    Exclude,
}

impl HashList {
    fn invalid_hash_error(self, hash: &str) -> String {
        match self {
            HashList::Related => {
                coded_ctx("search_related_invalid_hash", "Invalid file hash", hash)
            }
            HashList::Exclude => {
                coded_ctx("search_exclude_invalid_hash", "Invalid file hash", hash)
            }
        }
    }
}

/// Validate and normalize an optional list of eD2k MD4 hashes from the
/// renderer to lowercase hex, de-duplicated.
///
/// Rejects rather than silently drops a malformed hash: these lists decide
/// which results are hidden and what goes into the native co-share request, so
/// quietly ignoring a typo'd hash would make a related search look like it just
/// found nothing.
fn normalize_hash_list(
    hashes: Option<Vec<String>>,
    list: HashList,
) -> Result<Vec<String>, String> {
    let Some(hashes) = hashes else {
        return Ok(Vec::new());
    };
    if hashes.len() > MAX_RELATED_SEEDS {
        return Err(coded_ctx(
            "search_related_too_many_seeds",
            format!("At most {MAX_RELATED_SEEDS} file hashes"),
            MAX_RELATED_SEEDS,
        ));
    }
    let mut out: Vec<String> = Vec::with_capacity(hashes.len());
    for hash in hashes {
        // Reuse the single 32-hex-char check so this can never diverge from
        // what the rest of the search path considers a valid file hash.
        parse_exact_file_hash(&hash).map_err(|_| list.invalid_hash_error(&hash))?;
        let normalized = hash.to_lowercase();
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn parse_exact_file_hash(file_hash: &str) -> Result<[u8; 16], String> {
    if file_hash.len() != 32 || !file_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(coded(
            "search_invalid_file_hash_hex",
            "Invalid file hash: expected 32 hex characters",
        ));
    }
    let raw =
        hex::decode(file_hash).map_err(|e| coded_ctx("search_invalid_hash", "Invalid hash", e))?;
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&raw);
    Ok(hash)
}

/// Apply spam scoring + filename cleanup + comment URL stripping to a
/// batch of results, given pre-resolved configuration. Pure enrichment
/// — no I/O, no locking. Used by both the streaming network event loop
/// and the invoke return / rescore paths.
///
/// `use_batch_context: false` skips analysing *this* slice as a fresh
/// batch (same-name/many-hashes). Pass `precomputed_batch` when the
/// caller has already absorbed results into a search-wide context.
#[allow(clippy::too_many_arguments)]
pub fn apply_search_enrichment_with_batch(
    results: &mut [SearchResult],
    spam: &SpamFilter,
    search_keywords: &[String],
    server_ip: Option<&str>,
    spam_enabled: bool,
    spam_profile: SpamFilterProfile,
    cleanup_strings: &[String],
    community: &HashMap<String, CommunityRating>,
    use_batch_context: bool,
    precomputed_batch: Option<&BatchSpamContext>,
) {
    let analyzed;
    let batch: &BatchSpamContext = if let Some(pre) = precomputed_batch {
        pre
    } else if spam_enabled && spam_profile != SpamFilterProfile::Relaxed && use_batch_context {
        analyzed = BatchSpamContext::analyze(results);
        &analyzed
    } else {
        analyzed = BatchSpamContext::default();
        &analyzed
    };
    let keywords = SpamKeywords::new(search_keywords);
    for result in results.iter_mut() {
        // Record which server the hit came from, not just score against it.
        // Everything downstream of the emit re-derives from the row alone: the
        // explain tooltip re-scores it, and marking it spam is what trains that
        // server's reputation. Both read `origin_server_ip` (see
        // `SpamFilter::explain_result` / `mark_spam`), and
        // `record_server_clean_batch` redeems with the batch's IP, so the
        // user's own verdict needs the same IP to attribute to.
        //
        // Only UDP rows take it: server reputation is about the UDP server
        // that answered, and a TCP, KAD or Ember row stamped with some server
        // would carry that server's reputation into every later re-score and
        // into Mark spam. Filled only when empty, and only from a batch that
        // has an IP: a `rescore_search_results` pass re-enriches rows handed
        // back by the UI with no server of its own, and must not strip what
        // they already carry. First-seen-wins matches how both merge paths
        // combine the field (`merge::merge_into`, `mergeResult` in
        // `stores/search.ts`).
        if result.origin_server_ip.is_none()
            && crate::search::spam::origin_has_udp_server(&result.result_origin)
        {
            if let Some(ip) = server_ip {
                result.origin_server_ip = Some(ip.to_string());
            }
        }
        if spam_enabled {
            let cr = community
                .get(&result.file.hash)
                .copied()
                .unwrap_or_default();
            let details = spam.explain_result_with_keywords(
                result,
                &keywords,
                server_ip,
                spam_profile,
                cr,
                batch,
            );
            result.spam_rating = details.score;
            result.is_spam = details.is_spam;
            result.spam_reasons = details.reasons;
            result.spam_reason_details = details.reason_details;
        } else {
            result.spam_rating = 0;
            result.is_spam = false;
            result.spam_reasons.clear();
            result.spam_reason_details.clear();
        }
        result.clean_name = cleanup_filename(&result.file.name, cleanup_strings);
        if let Some(ref comment) = result.comment {
            let cleaned = strip_comment_urls(comment);
            if cleaned != *comment {
                result.comment = Some(cleaned);
            }
        }
    }
}

/// `precomputed_batch` carries whatever cross-row context the caller already
/// has. The streaming path passes the search-wide statistical context; the IPC
/// paths pass one built by [`BatchSpamContext::for_owned_hashes`], which holds
/// only the "already in your library" exemption and leaves every statistical
/// signal off.
pub async fn enrich_results_with_batch(
    results: &mut [SearchResult],
    state: &AppState,
    search_keywords: &[String],
    server_ip: Option<&str>,
    use_batch_context: bool,
    precomputed_batch: Option<&BatchSpamContext>,
) {
    let (config, spam) = tokio::join!(state.config.read(), state.spam_filter.read(),);
    let spam_enabled = config.settings.spam_filter_enabled;
    let spam_profile = SpamFilterProfile::from_setting(&config.settings.spam_filter_profile);
    let cleanup_strings = parse_cleanup_strings(&config.settings.filename_cleanups);
    drop(config);

    let cm = state.comment_manager.read().await;
    let community = community_ratings_for(&cm, results, spam_enabled, spam_profile);
    apply_search_enrichment_with_batch(
        results,
        &spam,
        search_keywords,
        server_ip,
        spam_enabled,
        spam_profile,
        &cleanup_strings,
        &community,
        use_batch_context,
        precomputed_batch,
    );
}

/// Community "fake" vote stats for a result batch. Shared by the streaming
/// enrich path and the invoke return path so oneshot-only hashes are not
/// scored without KAD/peer fake ratings.
pub(crate) fn community_ratings_for(
    cm: &crate::network::ed2k::comments::CommentManager,
    results: &[SearchResult],
    spam_enabled: bool,
    spam_profile: SpamFilterProfile,
) -> HashMap<String, CommunityRating> {
    if !spam_enabled || spam_profile == SpamFilterProfile::Relaxed {
        return HashMap::new();
    }
    results
        .iter()
        .filter_map(|r| {
            let (fake, total) = cm.fake_rating_stats(&r.file.hash);
            if total > 0 {
                Some((
                    r.file.hash.clone(),
                    CommunityRating {
                        fake_votes: fake,
                        total_votes: total,
                    },
                ))
            } else {
                None
            }
        })
        .collect()
}

/// A file the user asked for related files of, as it arrives over IPC.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct RelatedSeedInput {
    pub hash: Option<String>,
    pub name: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
}

/// Work out what a "find related files" search should actually look for.
///
/// Pure planning: this runs no search and touches no network. The caller takes
/// [`crate::search::related::RelatedPlan::query`] and
/// `co_share_hashes` and feeds them straight back into [`search_files`], so a
/// related search is an ordinary search and inherits streaming, dedup, spam
/// scoring, filters and cancellation unchanged.
#[ember_macros::command]
pub async fn plan_related_search(
    seeds: Vec<RelatedSeedInput>,
) -> Result<crate::search::related::RelatedPlan, String> {
    if seeds.is_empty() {
        return Err(coded(
            "search_related_no_seed",
            "No file was given to find related files for",
        ));
    }
    if seeds.len() > MAX_RELATED_SEEDS {
        return Err(coded_ctx(
            "search_related_too_many_seeds",
            format!("Select at most {MAX_RELATED_SEEDS} files"),
            MAX_RELATED_SEEDS,
        ));
    }
    if seeds
        .iter()
        .any(|s| s.name.as_deref().is_some_and(|n| n.len() > MAX_MARK_SPAM_FILENAME))
    {
        return Err(coded(
            "search_related_seed_too_long",
            "Related-search seed metadata is too long",
        ));
    }

    // A result's tags run far longer than a search term can be, and are
    // only a hint: cut, a long album still names the album.
    let tag = |tag: Option<String>| {
        tag.map(|t| crate::commands::feeds::clip(&t, MAX_SEARCH_FILTER_LEN))
            .filter(|t| !t.is_empty())
    };
    let seeds: Vec<crate::search::related::SeedFile> = seeds
        .into_iter()
        .map(|s| crate::search::related::SeedFile {
            hash: s.hash.unwrap_or_default(),
            name: s.name.unwrap_or_default(),
            artist: tag(s.artist),
            album: tag(s.album),
        })
        .collect();

    let plan = crate::search::related::plan(
        &seeds,
        crate::network::ed2k::server::related_search_supported(),
    );
    if plan.is_empty() {
        return Err(coded(
            "search_related_nothing_to_search",
            "Could not work out anything to search for from this file",
        ));
    }
    Ok(plan)
}

/// Whether "Find related files" has a server that can answer it.
///
/// eMule offers the menu item only while `CanSearchRelatedFiles()` holds — a
/// connected server advertising `SRV_TCPFLG_RELATEDSEARCH` — and greys it out
/// otherwise, which is what the UI uses this for. The flag mirror is updated on
/// login, on every `OP_IDCHANGE` and on disconnect, so this is an atomic read
/// rather than a round-trip to the network task.
#[ember_macros::command]
pub fn related_search_supported() -> bool {
    crate::network::ed2k::server::related_search_supported()
}

/// Run a search across the selected networks.
///
/// `related_hashes` / `exclude_hashes` are set only by a "find related files"
/// search (see [`plan_related_search`]). `related_hashes` turns the connected
/// eD2k server's leg of the search into eMule's native co-share request when
/// that server advertises `SRV_TCPFLG_RELATEDSEARCH`, and is ignored otherwise
/// — every other leg always runs `query`. `exclude_hashes` withholds the seed
/// files from the results, since a file is not related to itself.
#[ember_macros::command]
#[allow(clippy::too_many_arguments)]
pub async fn search_files(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    query: String,
    method: Option<SearchMethod>,
    request_id: u64,
    min_size: Option<u64>,
    max_size: Option<u64>,
    file_type: Option<String>,
    file_extension: Option<String>,
    min_availability: Option<u32>,
    related_hashes: Option<Vec<String>>,
    exclude_hashes: Option<Vec<String>>,
) -> Result<Vec<SearchResult>, String> {
    if query.len() > MAX_SEARCH_QUERY_LEN {
        return Err(coded_ctx(
            "search_query_too_long",
            format!("Search query exceeds {MAX_SEARCH_QUERY_LEN} bytes; shorten it"),
            MAX_SEARCH_QUERY_LEN,
        ));
    }
    if file_type
        .as_deref()
        .is_some_and(|s| s.len() > MAX_SEARCH_FILTER_LEN)
    {
        return Err(coded_ctx(
            "search_file_type_too_long",
            format!("file_type exceeds {MAX_SEARCH_FILTER_LEN} bytes"),
            MAX_SEARCH_FILTER_LEN,
        ));
    }
    if let Some(ref ft) = file_type {
        if !is_allowed_emule_file_type(ft) {
            return Err(coded_ctx(
                "search_invalid_file_type",
                "Unsupported eMule file_type filter",
                ft,
            ));
        }
    }
    if file_extension
        .as_deref()
        .is_some_and(|s| s.len() > MAX_SEARCH_FILTER_LEN)
    {
        return Err(coded_ctx(
            "search_file_extension_too_long",
            format!("file_extension exceeds {MAX_SEARCH_FILTER_LEN} bytes"),
            MAX_SEARCH_FILTER_LEN,
        ));
    }
    let file_extension = normalize_search_extension(file_extension);
    check_search_size_range(min_size, max_size)?;
    let related_hashes = normalize_hash_list(related_hashes, HashList::Related)?;
    let exclude_hashes = normalize_hash_list(exclude_hashes, HashList::Exclude)?;

    let (tx, rx) = oneshot::channel();

    let keywords = crate::search::query::parse(query.trim())
        .map(|expression| expression.positive_terms())
        .unwrap_or_default();

    // A related search is planned against the server's advertised
    // `SRV_TCPFLG_RELATEDSEARCH`, and when the server has it, the co-share
    // request *is* the whole search — `related::plan` deliberately emits no
    // keyword beside it, because a keyword turns the results into a search for
    // the seed the user already has. The plan is then held until the server
    // session is up, so the capability can be gone by the time it runs
    // (`reset_ed2k_server_session` clears the flag mirror on every disconnect).
    // With no keyword to fall back on the network arm would take the empty-query
    // exit and report success: a tab that opens, fills with nothing, and says
    // nothing. Refuse here instead, where there is still somewhere to say why.
    if !related_hashes.is_empty()
        && keywords.is_empty()
        && !crate::network::ed2k::server::related_search_supported()
    {
        return Err(coded(
            "search_related_server_gone",
            "The server can no longer answer a related-files request",
        ));
    }
    let method = method.unwrap_or(SearchMethod::Global);
    let no_network_keyword = check_search_has_keyword(
        &query,
        &keywords,
        !related_hashes.is_empty(),
        has_usable_search_filters(
            min_size,
            max_size,
            file_type.as_deref(),
            file_extension.as_deref(),
            min_availability,
        ),
        method,
    )
    .err();

    let ui_file_type = file_type.clone();
    let client_min_size = min_size;
    let client_max_size = max_size;
    let client_file_extension = file_extension.clone();
    let client_min_availability = min_availability;
    // Archive/CD-Image keep their type so Pro-wire replies can be narrowed
    // client-side; Program keeps it for the rows no server or KAD node filtered.
    let file_type_filter =
        crate::search::merge::client_search_file_type_filter(ui_file_type.as_deref());

    let (local_hits, timeout_secs) = {
        let (li, c) = tokio::join!(state.local_index.read(), state.config.read(),);
        (
            li.search_with_filters(
                query.trim(),
                file_type_filter.as_deref(),
                client_min_size,
                client_max_size,
                client_file_extension.as_deref(),
            ),
            c.settings
                .search_timeout_secs
                .clamp(SEARCH_TIMEOUT_MIN, SEARCH_TIMEOUT_MAX),
        )
    };
    let filters = if min_size.is_some()
        || max_size.is_some()
        || ui_file_type.is_some()
        || file_extension.is_some()
        || min_availability.is_some()
    {
        Some(crate::network::SearchFilters {
            min_size,
            max_size,
            file_type: ui_file_type.clone(),
            file_extension,
            min_availability,
        })
    } else {
        None
    };

    let mut streamed_local = local_hits.clone();
    streamed_local.retain(|r| {
        !exclude_hashes.contains(&r.file.hash)
            && merge::result_matches_client_filters(
                r,
                file_type_filter.as_deref(),
                client_min_size,
                client_max_size,
                client_file_extension.as_deref(),
                client_min_availability,
            )
    });
    // Every row here came out of the library, so the whole batch is owned. The
    // network task gets the same set on the command below, so a later sighting
    // of one of these hashes from a server or a DHT is judged the same way.
    let owned_ctx = BatchSpamContext::for_owned_hashes(
        local_hits.iter().map(|r| r.file.hash.clone()),
    );
    enrich_results_with_batch(
        &mut streamed_local,
        &state,
        &keywords,
        None,
        false,
        Some(&owned_ctx),
    )
    .await;
    // Emitted only once the search is certain to go ahead: a refused search
    // must not leave rows behind under the request id it was refused for.
    let emit_local_hits = |hits: &[SearchResult]| {
        if !hits.is_empty() {
            let _ = app.emit(
                "search-results",
                serde_json::json!({
                    "request_id": request_id,
                    "results": hits,
                }),
            );
        }
    };

    // A word too short for any network (`U2`) can still name a file in the
    // library; refuse only when there is not even that to show.
    if let Some(refusal) = no_network_keyword {
        if streamed_local.is_empty() {
            return Err(refusal);
        }
        emit_local_hits(&streamed_local);
        let _ = app.emit(
            "search-notice",
            serde_json::json!({ "request_id": request_id, "notice": "NetworkNoKeyword" }),
        );
        let _ = app.emit(
            "search-complete",
            serde_json::json!({ "request_id": request_id, "can_search_more": false }),
        );
        merge::sort_search_results(&mut streamed_local);
        return Ok(streamed_local);
    }

    // Kept on a network interface that is not there, usually a VPN's, Ember is
    // offline and takes no search. It used to fail as "channel closed". What
    // the Library has is listed all the same.
    if crate::net_bind::binding() == crate::net_bind::Binding::Unavailable {
        emit_local_hits(&streamed_local);
        return Err(coded(
            "search_waiting_for_interface",
            "The chosen network interface is not connected",
        ));
    }

    state
        .network_tx
        .try_send(NetworkCommand::SearchFiles {
            query,
            method,
            request_id,
            tx,
            search_filters: filters,
            related_hashes,
            exclude_hashes: exclude_hashes.clone(),
            owned_hashes: local_hits.iter().map(|r| r.file.hash.clone()).collect(),
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    emit_local_hits(&streamed_local);

    let wait_secs = search_reply_wait_secs(timeout_secs);
    let mut results =
        match tokio::time::timeout(std::time::Duration::from_secs(wait_secs), rx).await {
            Ok(Ok(results)) => results,
            Ok(Err(e)) => return Err(coded_ctx("search_failed", "Search failed", e)),
            Err(_) => {
                // `bounded_send`, not `try_send`, for the reason `cancel_search`
                // spells out: the channel is most likely full precisely when the
                // event loop is busy, which is exactly when a dropped cancel
                // costs the most — the KAD and Ember walks keep their
                // routing-table and search-manager slots, and the UDP queue goes
                // on draining, for a search this call has already given up on.
                let _ = bounded_send(
                    &state.network_tx,
                    NetworkCommand::CancelSearch { request_id },
                )
                .await;
                return Err(coded_ctx(
                    "search_timed_out",
                    format!("Search timed out after {wait_secs}s"),
                    wait_secs,
                ));
            }
        };

    results = merge::merge_search_vecs(results, local_hits);
    results.retain(|r| {
        !exclude_hashes.contains(&r.file.hash)
            && merge::result_matches_client_filters(
                r,
                file_type_filter.as_deref(),
                client_min_size,
                client_max_size,
                client_file_extension.as_deref(),
                client_min_availability,
            )
    });
    // Rebuild the exemption by hash now the merged list exists. The set handed
    // to the network task above comes from `local_hits`, which is a *name*
    // match against the query, so a file held under a different local name was
    // never exempt there — and it is also truncated at `LOCAL_SEARCH_MAX`.
    // `rescore_search_results` has always used the hash, which is the actual
    // "do we hold this file" test, and the two disagreeing is what let a row
    // be hidden by the search and then un-hidden the moment the user touched
    // any spam setting. Same lock discipline as the rescore: take the index,
    // build the set, drop it before `enrich_results_with_batch` takes
    // `spam_filter`.
    let owned_ctx = {
        let li = state.local_index.read().await;
        BatchSpamContext::for_owned_hashes(results.iter().filter_map(|r| {
            li.get_by_hash(&r.file.hash.to_ascii_lowercase())
                .map(|_| r.file.hash.clone())
        }))
    };
    // No batch *statistics*: invoke often re-delivers hashes already shown via
    // streamed events, and batch heuristics can flip clean → spam. The owned-file
    // exemption still applies — this list has just been merged with `local_hits`,
    // so it is where a network row and the user's own copy become one row.
    enrich_results_with_batch(
        &mut results,
        &state,
        &keywords,
        None,
        false,
        Some(&owned_ctx),
    )
    .await;
    merge::sort_search_results(&mut results);
    Ok(results)
}

#[ember_macros::command]
pub async fn find_notes(
    state: crate::host::State<'_, AppState>,
    file_hash: String,
    file_size: u64,
) -> Result<Vec<SearchResult>, String> {
    let kad_hash = md4_bytes_to_kad_id(&parse_exact_file_hash(&file_hash)?);

    let (tx, rx) = oneshot::channel();
    // Generated here (not caller-supplied, unlike `search_files`'s
    // `request_id`) purely to give the network task something to match
    // against on cancel; nothing else needs to know it.
    let request_id: u64 = rand::random();

    state
        .network_tx
        .try_send(NetworkCommand::FindNotes {
            file_hash: kad_hash,
            file_size,
            request_id,
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;

    // A notes search runs as long as a keyword search, whatever the setting.
    let timeout_secs = search_reply_wait_secs({
        let c = state.config.read().await;
        c.settings
            .search_timeout_secs
            .clamp(SEARCH_TIMEOUT_MIN, SEARCH_TIMEOUT_MAX)
    });
    let mut results =
        match tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), rx).await {
            Ok(Ok(Ok(results))) => results,
            Ok(Ok(Err(e))) => return Err(e),
            Ok(Err(e)) => {
                return Err(coded_ctx(
                    "search_notes_search_failed",
                    "Notes search failed",
                    e,
                ))
            }
            Err(_) => {
                // Without this, the KAD search stayed alive (holding a
                // routing-table in-use ref and a search-manager slot) until its
                // own lifetime expired, well after this call had already
                // returned an error to the caller. Bounded rather than
                // best-effort for the same reason as the keyword search above.
                let _ = bounded_send(
                    &state.network_tx,
                    NetworkCommand::CancelSearch { request_id },
                )
                .await;
                return Err(coded_ctx(
                    "search_timed_out",
                    format!("Notes search timed out after {timeout_secs}s"),
                    timeout_secs,
                ));
            }
        };
    {
        let mut cm = state.comment_manager.write().await;
        for r in &results {
            let rating = r.rating.unwrap_or(0);
            let comment = r.comment.clone().unwrap_or_default();
            if rating == 0 && comment.is_empty() {
                continue;
            }
            // Publisher identity: Kad notes put the full hex in `peer_id` and
            // a display prefix in `peer_name`. Upsert by the full id so two
            // publishers cannot collapse onto an 8-character prefix.
            let user = if !r.peer_id.is_empty() {
                r.peer_id.clone()
            } else {
                r.peer_name.clone()
            };
            cm.add_peer_comment(&r.file.hash, user, rating, comment, 1);
        }
    }
    // Notes are comments, not search hits: skip spam scoring and batch heuristics.
    enrich_results_with_batch(&mut results, &state, &[], None, false, None).await;
    for result in &mut results {
        result.spam_rating = 0;
        result.is_spam = false;
        result.spam_reasons.clear();
        result.spam_reason_details.clear();
    }
    Ok(results)
}

/// Ask every connected network for the sources of one transfer's file.
///
/// Resolves once the asks are away, which is what the returned outcome
/// describes — one flag per network, `false` for each one that had nowhere to
/// send it. The sources themselves arrive on each network's own schedule and go
/// straight into the transfer, so there is nothing to wait for here and no
/// timeout worth imposing beyond the network task picking the command up.
#[ember_macros::command]
pub async fn find_sources(
    state: crate::host::State<'_, AppState>,
    transfer_id: String,
    file_hash: String,
    file_size: u64,
) -> Result<crate::types::SourceAskOutcome, String> {
    let hash = parse_exact_file_hash(&file_hash)?;

    let (tx, rx) = oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::FindSources {
            transfer_id,
            file_hash: hash,
            file_size,
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;

    match tokio::time::timeout(std::time::Duration::from_secs(SOURCE_ASK_TIMEOUT_SECS), rx).await {
        Ok(Ok(outcome)) => Ok(outcome),
        Ok(Err(e)) => Err(coded_ctx(
            "search_source_search_failed",
            "Source search failed",
            e,
        )),
        Err(_) => Err(coded_ctx(
            "search_timed_out",
            format!("Source search timed out after {SOURCE_ASK_TIMEOUT_SECS}s"),
            SOURCE_ASK_TIMEOUT_SECS,
        )),
    }
}

/// Whether we have a note on this file out on KAD.
#[ember_macros::command]
pub async fn has_published_note(
    state: crate::host::State<'_, AppState>,
    file_hash: String,
) -> Result<bool, String> {
    let key = md4_bytes_to_kad_id(&parse_exact_file_hash(&file_hash)?).to_hex();
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.has_published_note(&key))
        .await
        .map_err(|e| coded_ctx("search_note_lookup_failed", "Could not look up the note", e))?
        .map_err(|e| coded_ctx("search_note_lookup_failed", "Could not look up the note", e))
}

/// One of our notes out on KAD, for the page that lists them.
#[derive(serde::Serialize)]
pub struct OwnNote {
    pub file_hash: String,
    /// Absent for a note published before names were kept with them.
    pub file_name: Option<String>,
    pub file_size: Option<u64>,
    pub rating: u8,
    pub comment: String,
    /// When it last went out, in Unix seconds; 0 when it has yet to.
    pub last_publish: i64,
}

/// Every note Ember publishes for us, the latest first.
#[ember_macros::command]
pub async fn list_published_notes(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<OwnNote>, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let failed = |e: String| coded_ctx("search_note_lookup_failed", "Could not look up the note", e);
    let db = state.db.clone();
    let rows = tokio::task::spawn_blocking(move || db.load_published_notes())
        .await
        .map_err(|e| failed(e.to_string()))?
        .map_err(|e| failed(e.to_string()))?;
    let mut notes: Vec<OwnNote> = rows
        .into_iter()
        .filter_map(|(kad_hash, rating, comment, last_publish, file_name, file_size)| {
            let id = crate::network::kad::types::KadId::from_hex(&kad_hash)?;
            Some(OwnNote {
                file_hash: hex::encode(crate::network::kad::publish::kad_id_to_md4_bytes(&id)),
                file_name: file_name.filter(|name| !name.is_empty()),
                file_size: file_size.filter(|&size| size > 0),
                rating,
                comment,
                last_publish,
            })
        })
        .collect();
    notes.sort_by_key(|note| std::cmp::Reverse(note.last_publish));
    Ok(notes)
}

/// Stop publishing our note on a file. KAD has no message to take one back, so
/// the copies already out go as they expire, within about a day.
#[ember_macros::command]
pub async fn remove_published_note(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    file_hash: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let file_hash = hex::encode(parse_exact_file_hash(&file_hash)?);
    note_network_available()?;
    let (tx, rx) = oneshot::channel();
    let busy = || coded("search_network_busy_retry", "Network is busy, please try again");
    state
        .network_tx
        .try_send(NetworkCommand::RemoveNote { file_hash, tx })
        .map_err(|_| busy())?;
    match tokio::time::timeout(std::time::Duration::from_secs(10), rx).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(e))) => Err(coded_ctx("search_note_remove_failed", "Could not remove the note", e)),
        _ => Err(busy()),
    }
}

/// An error while Ember waits for the network interface it is kept on, when
/// the network task answers nothing and trying again at once would not help.
fn note_network_available() -> Result<(), String> {
    if crate::net_bind::binding() == crate::net_bind::Binding::Unavailable {
        return Err(coded(
            "search_note_waiting_for_interface",
            "The chosen network interface is not connected",
        ));
    }
    Ok(())
}

#[ember_macros::command]
pub async fn publish_note(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    file_hash: String,
    file_name: Option<String>,
    file_size: Option<u64>,
    rating: u8,
    comment: String,
) -> Result<String, String> {
    // Publishes to KAD under this identity.
    crate::commands::chat_window::require_main_window(&window)?;
    if rating > 5 {
        return Err(coded(
            "search_rating_range",
            "Rating must be between 0 and 5",
        ));
    }
    if comment.len() > 4096 {
        return Err(coded(
            "search_comment_too_long",
            "Comment too long (max 4096 bytes)",
        ));
    }
    note_network_available()?;
    if file_name.as_deref().is_some_and(|name| name.len() > 1024) {
        return Err(coded(
            "search_note_file_name_too_long",
            "File name too long (max 1024 bytes)",
        ));
    }
    if rating == 0 && comment.trim().is_empty() {
        return Err(coded(
            "search_empty_note",
            "Add a rating or a comment before publishing",
        ));
    }
    let comment = crate::network::clip_note_comment(&comment).to_string();
    let kad_hash = md4_bytes_to_kad_id(&parse_exact_file_hash(&file_hash)?);
    let (tx, rx) = oneshot::channel();

    state
        .network_tx
        .try_send(NetworkCommand::PublishNote {
            file_hash: kad_hash,
            file_name,
            file_size,
            rating,
            comment,
            tx,
        })
        .map_err(|_| {
            coded(
                "search_network_busy_retry",
                "Network is busy, please try again",
            )
        })?;

    match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
        Ok(Ok(Ok(()))) => Ok("search_note_publish_started".to_string()),
        Ok(Ok(Err(e))) => Err(e),
        Ok(Err(_)) => Err(coded(
            "search_network_busy_retry",
            "Network is busy, please try again",
        )),
        // Oneshot was delivered; the network task may still complete publish
        // after our wait. Soften timeout to a queued ack so the UI does not
        // treat a slow KAD publish as a hard failure.
        Err(_) => Ok("search_note_publish_queued".to_string()),
    }
}

/// Continue the latest search, once it has finished, on the networks that can
/// give more: the eD2K servers it did not reach, and the connected server's
/// next pages when it said it had them. New results stream into the same
/// `request_id`, and `search-complete` fires for it again when they are in.
/// `started` is false when there is nothing left to ask, or the search is no
/// longer the latest one.
#[ember_macros::command]
pub async fn search_more(
    state: crate::host::State<'_, AppState>,
    request_id: u64,
) -> Result<crate::network::SearchMoreOutcome, String> {
    let (tx, rx) = oneshot::channel();
    bounded_send(&state.network_tx, NetworkCommand::SearchMore { request_id, tx }).await?;
    await_reply(rx, "search_more_failed", "Could not search for more results").await
}

#[ember_macros::command]
pub async fn cancel_search(
    state: crate::host::State<'_, AppState>,
    request_id: u64,
) -> Result<(), String> {
    // `bounded_send`, not `try_send`. A cancel that never reaches the network
    // task leaves the KAD and Ember walks running to their own 60s expiry,
    // holding routing-table in-use slots and search-manager slots the next
    // query needs — and the frontend, which rotates the tab's request id on the
    // strength of this call, would already have stopped associating results
    // with it. The channel is most likely full precisely when the event loop is
    // busy, which is exactly when a dropped cancel costs the most, so this
    // waits briefly rather than failing instantly.
    bounded_send(&state.network_tx, NetworkCommand::CancelSearch { request_id }).await
}

/// The mirrors kept with each of `file_hashes` (`library_web_mirrors_for`),
/// for copied links to carry, unless Settings leave them out. A failed read
/// costs the links their mirrors, never the copy.
async fn kept_mirrors(
    state: &AppState,
    file_hashes: Vec<String>,
) -> std::collections::HashMap<String, Vec<String>> {
    if !state.config.read().await.settings.copied_links_carry_mirrors {
        return std::collections::HashMap::new();
    }
    let db = state.db.clone();
    match tokio::task::spawn_blocking(move || db.library_web_mirrors_for(&file_hashes)).await {
        Ok(Ok(mirrors)) => mirrors,
        Ok(Err(e)) => {
            tracing::debug!("Could not read the mirrors kept for copied links: {e}");
            std::collections::HashMap::new()
        }
        Err(_) => std::collections::HashMap::new(),
    }
}

/// Lines the Library's Web sources dialog may send at once, as for a download's
/// Add web mirror (`MAX_WEB_SOURCE_LINES`).
const MAX_LIBRARY_WEB_SOURCE_LINES: usize = 20;

/// What saving a Library file's web sources kept, for the dialog to say.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SavedLibraryWebSources {
    /// The list now kept, in the user's order, as copied links will carry it.
    pub saved: Vec<String>,
    /// Lines that can never be a web source (not http or https, carrying a
    /// password, naming this computer or the local network), whole: the dialog
    /// puts them back for the user to correct.
    pub refused: Vec<String>,
    /// Valid ones past the per-file cap, left out.
    pub over_limit: Vec<String>,
}

/// The Library file `file_hash`, lowercased, or the error that it is not one.
async fn library_file_hash(state: &AppState, file_hash: &str) -> Result<String, String> {
    let hash = file_hash.trim().to_ascii_lowercase();
    let known = hash.len() == 32
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
        && state.local_index.read().await.get_by_hash(&hash).is_some();
    if !known {
        return Err(coded("library_web_sources_not_in_library", "That file is not in your Library"));
    }
    Ok(hash)
}

/// The web sources kept with a Library file, in the order copied links carry
/// them: ones the user added, and ones a finished download proved.
#[ember_macros::command]
pub async fn get_library_web_sources(
    state: crate::host::State<'_, AppState>,
    file_hash: String,
) -> Result<Vec<String>, String> {
    let hash = library_file_hash(&state, &file_hash).await?;
    let db = state.db.clone();
    let lookup = hash.clone();
    let mut held = tokio::task::spawn_blocking(move || db.library_web_mirrors_for(&[lookup]))
        .await
        .map_err(|e| coded_ctx("library_web_sources_failed", "Could not read the file's web sources", e))?
        .map_err(|e| coded_ctx("library_web_sources_failed", "Could not read the file's web sources", e))?;
    Ok(held.remove(&hash).unwrap_or_default())
}

/// Replace a Library file's web sources with the dialog's list, for the links
/// copied from the Library to carry as `s=` parts. Each line is checked as a
/// download's mirrors are (`normalize_web_source_url`) and the list capped the
/// same way. Nothing is fetched from them here: they are for other people's
/// downloads. The main window's alone, as `add_transfer_web_sources` is.
#[ember_macros::command]
pub async fn set_library_web_sources(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    file_hash: String,
    urls: Vec<String>,
) -> Result<SavedLibraryWebSources, String> {
    use crate::network::ed2k::web_sources;
    crate::commands::chat_window::require_main_window(&window)?;
    if urls.len() > MAX_LIBRARY_WEB_SOURCE_LINES {
        return Err(coded(
            "library_web_sources_too_many",
            "Enter at most 20 web sources at once",
        ));
    }
    let hash = library_file_hash(&state, &file_hash).await?;
    let mut result = SavedLibraryWebSources::default();
    for line in urls.iter().map(|line| line.trim()).filter(|line| !line.is_empty()) {
        match web_sources::normalize_web_source_url(line) {
            None => result.refused.push(line.to_string()),
            Some(url) if result.saved.contains(&url) || result.over_limit.contains(&url) => {}
            Some(url) if result.saved.len() >= web_sources::MAX_WEB_SOURCES_PER_FILE => {
                result.over_limit.push(url)
            }
            Some(url) => result.saved.push(url),
        }
    }
    let db = state.db.clone();
    let saved = result.saved.clone();
    tokio::task::spawn_blocking(move || db.replace_library_web_mirrors(&hash, &saved))
        .await
        .map_err(|e| coded_ctx("library_web_sources_failed", "Could not save the file's web sources", e))?
        .map_err(|e| coded_ctx("library_web_sources_failed", "Could not save the file's web sources", e))?;
    Ok(result)
}

#[ember_macros::command]
pub async fn format_ed2k_link(
    state: crate::host::State<'_, AppState>,
    name: String,
    size: u64,
    file_hash: String,
    ember_file_hash: Option<String>,
) -> Result<String, String> {
    if name.is_empty() || name.len() > 4096 {
        return Err(coded(
            "search_file_name_invalid",
            "File name is empty or too long",
        ));
    }
    if file_hash.len() != 32 || !file_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(coded(
            "search_link_invalid_hash",
            "Invalid file hash (expected 32 hex characters)",
        ));
    }
    let ember = ember_file_hash.as_deref().and_then(|h| {
        let t = h.trim();
        (t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit())).then_some(t)
    });
    let mirrors = kept_mirrors(&state, vec![file_hash.clone()]).await;
    Ok(hash::format_ed2k_link_with_mirrors(
        &name,
        size,
        &file_hash,
        None,
        ember,
        mirrors.get(&file_hash.to_ascii_lowercase()).map_or(&[][..], Vec::as_slice),
        &[],
    ))
}

/// One file entry for [`format_ed2k_links`] (bulk clipboard / export).
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ed2kLinkFileInput {
    pub name: String,
    pub size: u64,
    pub hash: String,
    #[serde(default)]
    pub ember_file_hash: Option<String>,
    /// 40 hex digits, as a collection's entry carries it.
    #[serde(default)]
    pub aich_hash: Option<String>,
}

/// Soft cap for a single clipboard batch. Larger libraries should export a
/// collection / text file instead of stuffing the OS clipboard.
const MAX_ED2K_LINK_BATCH: usize = 50_000;

/// Format many standard eD2K links in one IPC round-trip (newline-separated).
#[ember_macros::command]
pub async fn format_ed2k_links(
    state: crate::host::State<'_, AppState>,
    files: Vec<Ed2kLinkFileInput>,
) -> Result<String, String> {
    if files.len() > MAX_ED2K_LINK_BATCH {
        return Err(coded_ctx(
            "search_ed2k_link_batch_too_large",
            format!("Too many links in one batch (max {MAX_ED2K_LINK_BATCH})"),
            MAX_ED2K_LINK_BATCH,
        ));
    }
    let mirrors = kept_mirrors(&state, files.iter().map(|f| f.hash.clone()).collect()).await;
    let mut out = String::new();
    for (i, f) in files.into_iter().enumerate() {
        if f.name.is_empty() || f.name.len() > 4096 {
            return Err(coded(
                "search_file_name_invalid",
                "File name is empty or too long",
            ));
        }
        if f.hash.len() != 32 || !f.hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(coded(
                "search_link_invalid_hash",
                "Invalid file hash (expected 32 hex characters)",
            ));
        }
        if i > 0 {
            out.push('\n');
        }
        let ember = f.ember_file_hash.as_deref().and_then(|h| {
            let t = h.trim();
            (t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit())).then_some(t)
        });
        let aich = f
            .aich_hash
            .as_deref()
            .map(str::trim)
            .filter(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        out.push_str(&hash::format_ed2k_link_with_mirrors(
            &f.name,
            f.size,
            &f.hash,
            aich,
            ember,
            mirrors.get(&f.hash.to_ascii_lowercase()).map_or(&[][..], Vec::as_slice),
            &[],
        ));
    }
    Ok(out)
}

#[derive(serde::Serialize)]
pub struct Ed2kLinkInfo {
    pub name: String,
    pub size: u64,
    pub hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aich: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ember: Option<String>,
    /// The link's `s=` HTTP/HTTPS mirrors that could be used, normalized.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub web_sources: Vec<String>,
    /// The people the link says have the file, as `ip:port`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
}

/// The usable web sources of `link`, normalized and capped.
fn link_web_sources(link: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in hash::ed2k_link_web_sources(link) {
        if out.len() >= crate::network::ed2k::web_sources::MAX_WEB_SOURCES_PER_FILE {
            break;
        }
        if let Some(url) = crate::network::ed2k::web_sources::normalize_web_source_url(&raw) {
            if !out.contains(&url) {
                out.push(url);
            }
        }
    }
    out
}

#[ember_macros::command]
pub fn parse_ed2k_link(link: String) -> Result<Ed2kLinkInfo, String> {
    if link.len() > MAX_ED2K_LINK_LEN {
        return Err(coded_ctx(
            "search_ed2k_link_too_long",
            format!("ed2k link exceeds {MAX_ED2K_LINK_LEN} bytes"),
            MAX_ED2K_LINK_LEN,
        ));
    }
    hash::parse_ed2k_link_strict(&link)
        .map(|(name, size, hash, aich, ember)| Ed2kLinkInfo {
            name,
            size,
            hash,
            aich,
            ember,
            web_sources: link_web_sources(&link),
            sources: hash::ed2k_link_sources(&link),
        })
        .map_err(|error| {
            coded_ctx(
                "search_invalid_ed2k_link",
                "Invalid ed2k link format",
                error,
            )
        })
}

/// Maximum links accepted from one paste. Past this a user is better served by
/// the collection importer, which reads the same one-link-per-line text format
/// from a file and is bounded by `MAX_COLLECTION_FILES` instead.
const MAX_ED2K_PASTE_LINKS: usize = 256;
/// Byte ceiling for the pasted blob, sized to hold `MAX_ED2K_PASTE_LINKS`
/// links of 1 KiB each. Keeps a runaway paste away from the parser entirely.
const MAX_ED2K_PASTE_BYTES: usize = MAX_ED2K_PASTE_LINKS * 1024;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ed2kLinkBatch {
    /// Successfully parsed links, in the order they appeared.
    pub links: Vec<Ed2kLinkInfo>,
    /// Non-blank lines that did not parse as an ed2k file link.
    pub invalid: usize,
    /// Non-blank lines left unread because the cap was already reached.
    pub skipped: usize,
}

/// Parse a pasted block of newline-separated ed2k links.
///
/// Split out from [`parse_ed2k_link`] because that one is deliberately strict
/// about receiving exactly one link, and feeding it a multi-line paste used to
/// *succeed*: the first link's fields parse, and every later line survives only
/// as unrecognised `|`-segments that the tag loop skips in silence. A user who
/// pasted ten links got one download and a success toast. Reporting the invalid
/// and skipped counts here is what lets the caller say so out loud.
#[ember_macros::command]
pub fn parse_ed2k_links(text: String) -> Result<Ed2kLinkBatch, String> {
    if text.len() > MAX_ED2K_PASTE_BYTES {
        return Err(coded_ctx(
            "search_ed2k_paste_too_large",
            format!("Pasted text exceeds {MAX_ED2K_PASTE_BYTES} bytes"),
            MAX_ED2K_PASTE_BYTES,
        ));
    }
    let mut links = Vec::new();
    let mut invalid = 0usize;
    let mut skipped = 0usize;
    for link in text.lines().flat_map(links_on_line) {
        let link = link.trim();
        if link.is_empty() {
            continue;
        }
        if links.len() >= MAX_ED2K_PASTE_LINKS {
            skipped += 1;
            continue;
        }
        match hash::parse_ed2k_link_strict(link) {
            Ok((name, size, hash, aich, ember)) => links.push(Ed2kLinkInfo {
                name,
                size,
                hash,
                aich,
                ember,
                web_sources: link_web_sources(link),
                sources: hash::ed2k_link_sources(link),
            }),
            Err(_) => invalid += 1,
        }
    }
    Ok(Ed2kLinkBatch {
        links,
        invalid,
        skipped,
    })
}

/// The links on one line of pasted text. eMule splits a paste at every space
/// (`AddEd2kLinksToDownload`), but a name here may hold raw spaces, so a line
/// is split only where whitespace is followed by another link.
fn links_on_line(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut starts: Vec<usize> = line
        .char_indices()
        .map(|(at, _)| at)
        .filter(|&at| {
            at > 0
                && bytes[at - 1].is_ascii_whitespace()
                && line[at..].get(..5).is_some_and(|scheme| scheme.eq_ignore_ascii_case("ed2k:"))
        })
        .collect();
    starts.insert(0, 0);
    starts.push(line.len());
    starts.windows(2).map(|w| &line[w[0]..w[1]]).collect()
}

/// Build an ed2k link with optional AICH and/or our own endpoint as a source,
/// matching eMule's "copy link" submenu variants. `aich_hash` is the 40-char
/// hex AICH root from the library row (re-encoded to base32 for `h=`). When
/// `with_sources` is set we append our reachable IP:port — this only makes
/// sense with a HighID, so a firewalled client returns an error the UI can
/// surface rather than emitting an unreachable source.
#[ember_macros::command]
pub async fn build_ed2k_link(
    state: crate::host::State<'_, AppState>,
    name: String,
    size: u64,
    file_hash: String,
    aich_hash: Option<String>,
    ember_file_hash: Option<String>,
    with_sources: bool,
) -> Result<String, String> {
    if name.is_empty() || name.len() > 4096 {
        return Err(coded(
            "search_file_name_invalid",
            "File name is empty or too long",
        ));
    }
    if file_hash.len() != 32 || !file_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(coded(
            "search_link_invalid_hash",
            "Invalid file hash (expected 32 hex characters)",
        ));
    }

    let aich = aich_hash.and_then(|h| {
        let t = h.trim().to_string();
        (t.len() == 40 && t.chars().all(|c| c.is_ascii_hexdigit())).then_some(t)
    });
    let ember = ember_file_hash.and_then(|h| {
        let t = h.trim().to_string();
        (t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit())).then_some(t)
    });

    let mut sources: Vec<(String, u16)> = Vec::new();
    if with_sources {
        let (tx, rx) = oneshot::channel();
        state
            .network_tx
            .try_send(NetworkCommand::GetNetworkStatsSnapshot { tx })
            .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
        let stats = tokio::time::timeout(LINK_STATS_TIMEOUT, rx)
            .await
            .map_err(|_| {
                coded(
                    "search_link_sources_timeout",
                    "Timed out reading network state",
                )
            })?
            .map_err(|e| {
                coded_ctx(
                    "search_link_sources_failed",
                    "Failed to read network state",
                    e,
                )
            })?;
        if stats.firewalled {
            return Err(coded(
                "search_link_firewalled",
                "Cannot add sources to link while firewalled (LowID)",
            ));
        }
        let ip = stats.external_ip.trim();
        let valid_ip = ip.parse::<std::net::Ipv4Addr>().ok().filter(|a| {
            !a.is_loopback() && !a.is_unspecified() && !a.is_private() && !a.is_link_local()
        });
        // Prefer the STUN-confirmed public TCP port (may differ from the
        // configured/bind port behind CGNAT/full-cone NAT) so the generated
        // link points somewhere actually reachable; 0 means "not confirmed".
        let tcp_port = if stats.public_tcp_port > 0 {
            stats.public_tcp_port
        } else {
            let cfg = state.config.read().await;
            cfg.settings.tcp_port
        };
        match (valid_ip, tcp_port) {
            (Some(addr), port) if port > 0 => sources.push((addr.to_string(), port)),
            _ => {
                return Err(coded(
                    "search_link_no_source",
                    "No reachable public address available for a source link",
                ))
            }
        }
    }

    let mirrors = kept_mirrors(&state, vec![file_hash.clone()]).await;
    Ok(hash::format_ed2k_link_with_mirrors(
        &name,
        size,
        &file_hash,
        aich.as_deref(),
        ember.as_deref(),
        mirrors.get(&file_hash.to_ascii_lowercase()).map_or(&[][..], Vec::as_slice),
        &sources,
    ))
}

#[ember_macros::command]
pub async fn mark_spam(
    state: crate::host::State<'_, AppState>,
    file_hash: String,
    file_name: String,
    file_size: u64,
    source_addresses: Vec<String>,
    search_keywords: Vec<String>,
    server_ip: Option<String>,
    search_query: Option<String>,
    result_origin: Option<String>,
) -> Result<crate::search::spam::PriorSpamVerdict, String> {
    if file_hash.len() != 32 || hex::decode(&file_hash).is_err() {
        return Err(coded("search_invalid_file_hash", "Invalid file hash"));
    }
    validate_spam_payload(
        &file_name,
        &source_addresses,
        &search_keywords,
        server_ip.as_deref(),
    )?;
    let keywords = keywords_for_spam(search_query.as_deref(), &search_keywords);
    let result = SearchResult {
        file: crate::types::FileInfo {
            id: file_hash.clone(),
            name: file_name,
            path: String::new(),
            size: file_size,
            hash: file_hash,
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            extension: String::new(),
            modified_at: 0,
            priority: "normal".to_string(),
            requests: 0,
            accepted: 0,
            bytes_transferred: 0,
            alltime_requests: 0,
            alltime_accepted: 0,
            alltime_transferred: 0,
            complete_sources: 0,
            folder: String::new(),
            shared: false,
            friends_only: false,
            shared_kad: false,
            shared_ed2k: false,
            shared_ember: false,
        },
        peer_id: String::new(),
        peer_name: String::new(),
        availability: 0,
        file_type: String::new(),
        source_addresses,
        rating: None,
        comment: None,
        media: None,
        spam_rating: 0,
        is_spam: false,
        clean_name: String::new(),
        other_names: Vec::new(),
        result_origin: spam_payload_origin(result_origin),
        origin_server_ip: server_ip.clone(),
        spam_reasons: Vec::new(),
        spam_reason_details: Vec::new(),
    };
    let (prior, dirty) = {
        let mut spam = state.spam_filter.write().await;
        let prior = spam.mark_spam(&result, &keywords, server_ip.as_deref());
        (prior, spam.is_dirty())
    };
    // Persist off the IPC path so the UI isn't parked on disk I/O. In-memory
    // state is already updated; a crash before the write lands is recovered by
    // the next mark or the periodic spam flush in the network loop.
    spawn_spam_filter_save(state.spam_filter.clone(), dirty);
    Ok(prior)
}

/// Undo a [`mark_spam`], given the verdict it returned.
#[ember_macros::command]
pub async fn undo_mark_spam(
    state: crate::host::State<'_, AppState>,
    file_hash: String,
    prior: crate::search::spam::PriorSpamVerdict,
) -> Result<(), String> {
    if file_hash.len() != 32 || hex::decode(&file_hash).is_err() {
        return Err(coded("search_invalid_file_hash", "Invalid file hash"));
    }
    let dirty = {
        let mut spam = state.spam_filter.write().await;
        spam.undo_mark_spam(&file_hash, prior);
        spam.is_dirty()
    };
    spawn_spam_filter_save(state.spam_filter.clone(), dirty);
    Ok(())
}

#[ember_macros::command]
pub async fn mark_not_spam(
    state: crate::host::State<'_, AppState>,
    file_hash: String,
) -> Result<(), String> {
    if file_hash.len() != 32 || hex::decode(&file_hash).is_err() {
        return Err(coded("search_invalid_file_hash", "Invalid file hash"));
    }
    let dirty = {
        let mut spam = state.spam_filter.write().await;
        spam.mark_not_spam(&file_hash);
        spam.is_dirty()
    };
    spawn_spam_filter_save(state.spam_filter.clone(), dirty);
    Ok(())
}

/// Persist off the IPC path so the UI isn't parked on disk I/O. Writers share
/// [`SpamFilter::save_gate`] with the network-loop flush so concurrent marks
/// cannot leave a stale snapshot on disk.
///
/// Takes a flag rather than a snapshot: `drain_saves` re-takes and re-serializes
/// the database itself, so callers that passed `take_save_data()` here were
/// pretty-printing the whole thing twice — once under `spam_filter.write()`, the
/// one lock the network loop's result enrichment needs — and throwing the first
/// copy away.
fn spawn_spam_filter_save(
    spam_filter: std::sync::Arc<tokio::sync::RwLock<SpamFilter>>,
    dirty: bool,
) {
    if !dirty {
        return;
    }
    tokio::spawn(async move {
        if let Err(e) = SpamFilter::drain_saves(&spam_filter).await {
            tracing::warn!("Failed to save spam filter: {e}");
        }
    });
}

/// Take back the spam mark on a file and what it taught, leaving the file
/// judged like any other whatever it was before the mark, as the learned
/// spam data's Unmark does ([`SpamFilter::unmark_spam`]).
#[ember_macros::command]
pub async fn unmark_spam(
    state: crate::host::State<'_, AppState>,
    file_hash: String,
) -> Result<(), String> {
    if file_hash.len() != 32 || hex::decode(&file_hash).is_err() {
        return Err(coded("search_invalid_file_hash", "Invalid file hash"));
    }
    let dirty = {
        let mut spam = state.spam_filter.write().await;
        spam.unmark_spam(&file_hash);
        spam.is_dirty()
    };
    spawn_spam_filter_save(state.spam_filter.clone(), dirty);
    Ok(())
}

/// Stop trusting a file marked not spam, or a finished download, so it is
/// judged like any other file from then on.
#[ember_macros::command]
pub async fn forget_not_spam(
    state: crate::host::State<'_, AppState>,
    file_hash: String,
) -> Result<(), String> {
    if file_hash.len() != 32 || hex::decode(&file_hash).is_err() {
        return Err(coded("search_invalid_file_hash", "Invalid file hash"));
    }
    let dirty = {
        let mut spam = state.spam_filter.write().await;
        spam.forget_not_spam(&file_hash);
        spam.is_dirty()
    };
    spawn_spam_filter_save(state.spam_filter.clone(), dirty);
    Ok(())
}

#[ember_macros::command]
pub async fn get_spam_stats(
    state: crate::host::State<'_, AppState>,
) -> Result<crate::search::spam::SpamStats, String> {
    let spam = state.spam_filter.read().await;
    Ok(spam.stats())
}

/// The most entries [`get_learned_spam`] returns at once.
const MAX_LEARNED_SPAM_PAGE: usize = 500;

/// A page of one learned spam list.
#[derive(serde::Serialize)]
pub struct LearnedSpamPage {
    pub entries: Vec<crate::search::spam::LearnedEntry>,
    /// How many entries match the query.
    pub matched: usize,
    /// How many entries the list holds.
    pub total: usize,
}

/// The entries of one learned spam list whose name, address or hash holds
/// `query` (any case), newest first, `limit` of them from `offset`. A file the
/// filter kept no name for takes the Library's, or failing that the download
/// history's, where either has it.
#[ember_macros::command]
pub async fn get_learned_spam(
    state: crate::host::State<'_, AppState>,
    list: crate::search::spam::LearnedList,
    query: String,
    offset: usize,
    limit: usize,
) -> Result<LearnedSpamPage, String> {
    let mut entries = state.spam_filter.read().await.learned(list);
    let total = entries.len();
    let unnamed = |e: &crate::search::spam::LearnedEntry| e.hash.is_some() && e.text.is_empty();
    if entries.iter().any(unnamed) {
        let index = state.local_index.read().await;
        for entry in entries.iter_mut().filter(|e| e.text.is_empty()) {
            let Some(hash) = &entry.hash else { continue };
            let file = index
                .get_by_hash(hash)
                .or_else(|| index.get_by_hash(&hash.to_ascii_uppercase()));
            if let Some(file) = file {
                entry.text = file.name.clone();
                if entry.size.is_none() && file.size > 0 {
                    entry.size = Some(file.size);
                }
            }
        }
    }
    let needle: String = query.trim().chars().take(MAX_SEARCH_FILTER_LEN).collect::<String>().to_lowercase();
    // The download history is read for the names a search could match, or
    // with none, only for the page shown.
    if !needle.is_empty() {
        name_from_download_history(&state, &mut entries).await;
        entries.retain(|e| {
            e.text.to_lowercase().contains(&needle) || e.hash.as_deref().is_some_and(|h| h.contains(&needle))
        });
    }
    let matched = entries.len();
    let mut entries: Vec<_> = entries
        .into_iter()
        .skip(offset)
        .take(limit.clamp(1, MAX_LEARNED_SPAM_PAGE))
        .collect();
    if needle.is_empty() {
        name_from_download_history(&state, &mut entries).await;
    }
    Ok(LearnedSpamPage { entries, matched, total })
}

/// Name the files among `entries` that have none yet, and give them a size,
/// from the download history. A history that cannot be read leaves them
/// unnamed: names are all it is read for.
async fn name_from_download_history(state: &AppState, entries: &mut [crate::search::spam::LearnedEntry]) {
    let hashes: Vec<String> = entries
        .iter()
        .filter(|e| e.text.is_empty())
        .filter_map(|e| e.hash.clone())
        .collect();
    if hashes.is_empty() {
        return;
    }
    let db = state.db.clone();
    let history = tokio::task::spawn_blocking(move || db.download_history_names(&hashes))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    for entry in entries.iter_mut().filter(|e| e.text.is_empty()) {
        let Some((name, size)) = entry.hash.as_ref().and_then(|h| history.get(&h.to_ascii_lowercase())) else {
            continue;
        };
        entry.text = name.clone();
        if entry.size.is_none() && *size > 0 {
            entry.size = Some(*size);
        }
    }
}

#[derive(serde::Serialize)]
pub struct SpamExplainResponse {
    pub score: u32,
    pub threshold: u32,
    pub profile: String,
    pub is_spam: bool,
    pub reasons: Vec<String>,
    /// The same reasons carried as codes plus their numbers, which is what the
    /// UI needs to render them in the active locale (`spamReasonTexts` falls
    /// back to the English in `reasons` when this is absent).
    ///
    /// `SpamFilter::explain_result` has produced these all along; this struct
    /// just did not pass them on, so the on-demand spam tooltip — the one path
    /// that asks the backend instead of reading what the row already carries —
    /// rendered English in all nine locales.
    pub reason_details: Vec<crate::search::spam::SpamReason>,
}

#[ember_macros::command]
pub async fn explain_spam_result(
    state: crate::host::State<'_, AppState>,
    file_hash: String,
    file_name: String,
    file_size: u64,
    source_addresses: Vec<String>,
    search_keywords: Vec<String>,
    server_ip: Option<String>,
    search_query: Option<String>,
    rating: Option<u8>,
    result_origin: Option<String>,
    batch_file_hashes: Option<Vec<String>>,
    batch_file_names: Option<Vec<String>>,
    spam_reason_details: Option<Vec<crate::search::spam::SpamReason>>,
) -> Result<SpamExplainResponse, String> {
    if file_hash.len() != 32 || hex::decode(&file_hash).is_err() {
        return Err(coded("search_invalid_file_hash", "Invalid file hash"));
    }
    validate_spam_payload(
        &file_name,
        &source_addresses,
        &search_keywords,
        server_ip.as_deref(),
    )?;
    let keywords = keywords_for_spam(search_query.as_deref(), &search_keywords);
    let hash_for_comments = file_hash.clone();
    let result = SearchResult {
        file: crate::types::FileInfo {
            id: file_hash.clone(),
            name: file_name,
            path: String::new(),
            size: file_size,
            hash: file_hash,
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            extension: String::new(),
            modified_at: 0,
            priority: "normal".to_string(),
            requests: 0,
            accepted: 0,
            bytes_transferred: 0,
            alltime_requests: 0,
            alltime_accepted: 0,
            alltime_transferred: 0,
            complete_sources: 0,
            folder: String::new(),
            shared: false,
            friends_only: false,
            shared_kad: false,
            shared_ed2k: false,
            shared_ember: false,
        },
        peer_id: String::new(),
        peer_name: String::new(),
        availability: 0,
        file_type: String::new(),
        source_addresses,
        rating,
        comment: None,
        media: None,
        spam_rating: 0,
        is_spam: false,
        clean_name: String::new(),
        other_names: Vec::new(),
        result_origin: spam_payload_origin(result_origin),
        origin_server_ip: server_ip.clone(),
        spam_reasons: Vec::new(),
        spam_reason_details: spam_reason_details.unwrap_or_default().into_iter().take(32).collect(),
    };

    let cfg = state.config.read().await;
    let profile = SpamFilterProfile::from_setting(&cfg.settings.spam_filter_profile);
    drop(cfg);

    let community = {
        let cm = state.comment_manager.read().await;
        let (fake_votes, total_votes) = cm.fake_rating_stats(&hash_for_comments);
        CommunityRating {
            fake_votes,
            total_votes,
        }
    };

    const MAX_EXPLAIN_BATCH: usize = 256;
    // Resolve the owned-file exemption before taking `spam_filter`, which is
    // the lock order `rescore_search_results` is careful about.
    //
    // Both scoring paths pass this, so leaving it off here made the one
    // on-demand "why is this flagged?" path disagree with the row it explains:
    // a file you are seeding that a poisoning batch collides with shows
    // "Already in your Library" in the list and a nonzero score with collision
    // reasons in the tooltip the user opened to check it.
    let owned_hashes: Vec<String> = {
        let li = state.local_index.read().await;
        std::iter::once(result.file.hash.clone())
            .chain(
                batch_file_hashes
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .take(MAX_EXPLAIN_BATCH)
                    .cloned(),
            )
            .filter(|h| li.get_by_hash(&h.to_ascii_lowercase()).is_some())
            .collect()
    };

    let spam = state.spam_filter.read().await;
    let mut batch = match (batch_file_hashes.as_deref(), batch_file_names.as_deref()) {
        (Some(hashes), Some(names)) if !hashes.is_empty() && hashes.len() == names.len() => {
            let stubs: Vec<SearchResult> = hashes
                .iter()
                .zip(names.iter())
                .take(MAX_EXPLAIN_BATCH)
                .map(|(hash, name)| SearchResult {
                    file: crate::types::FileInfo {
                        id: hash.clone(),
                        name: name.clone(),
                        path: String::new(),
                        size: 0,
                        hash: hash.clone(),
                        aich_hash: String::new(),
                        ember_file_hash: String::new(),
                        extension: String::new(),
                        modified_at: 0,
                        priority: "normal".to_string(),
                        requests: 0,
                        accepted: 0,
                        bytes_transferred: 0,
                        alltime_requests: 0,
                        alltime_accepted: 0,
                        alltime_transferred: 0,
                        complete_sources: 0,
                        folder: String::new(),
                        shared: false,
                        friends_only: false,
                        shared_kad: false,
                        shared_ed2k: false,
                        shared_ember: false,
                    },
                    peer_id: String::new(),
                    peer_name: String::new(),
                    availability: 0,
                    file_type: String::new(),
                    source_addresses: Vec::new(),
                    rating: None,
                    comment: None,
                    media: None,
                    spam_rating: 0,
                    is_spam: false,
                    clean_name: String::new(),
                    other_names: Vec::new(),
                    result_origin: String::new(),
                    origin_server_ip: None,
                    spam_reasons: Vec::new(),
                    spam_reason_details: Vec::new(),
                })
                .collect();
            BatchSpamContext::analyze(&stubs)
        }
        _ => BatchSpamContext::default(),
    };
    batch.set_owned_hashes(owned_hashes);
    batch.carry_batch_signals(std::slice::from_ref(&result));
    let details = spam.explain_result(
        &result,
        &keywords,
        server_ip.as_deref(),
        profile,
        community,
        &batch,
    );
    Ok(SpamExplainResponse {
        score: details.score,
        threshold: details.threshold,
        profile: details.profile,
        is_spam: details.is_spam,
        reasons: details.reasons,
        reason_details: details.reason_details,
    })
}

#[ember_macros::command]
pub async fn reset_spam_filter(state: crate::host::State<'_, AppState>) -> Result<String, String> {
    {
        let mut spam = state.spam_filter.write().await;
        spam.reset();
    }
    // Said, not only logged: unsaved, everything cleared is back at the next
    // start, and a copy left behind still holds it.
    let mut saved = SpamFilter::drain_saves(&state.spam_filter).await;
    if saved.is_ok() && state.spam_filter.read().await.saving_held() {
        saved = Err("the file cannot be read or replaced".to_string());
    }
    if let Err(e) = saved {
        tracing::warn!("Failed to save the spam filter reset: {e}");
        return Err(coded_ctx("search_spam_reset_not_saved", "Cleared for now, but it could not be saved", e));
    }
    let spam = state.spam_filter.clone();
    let removed = tokio::task::spawn_blocking(move || spam.blocking_read().remove_set_aside())
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)));
    if let Err(e) = removed {
        tracing::warn!("Failed to delete a set-aside copy of the spam data: {e}");
        return Err(coded_ctx("search_spam_copies_not_removed", "Cleared, but an old copy could not be deleted", e));
    }
    Ok("Spam filter learning data cleared.".to_string())
}

/// Re-score an existing search-result list under the current spam profile
/// and community votes. Used when the user changes spam settings so rows
/// already on screen pick up the new classification without a new search.
#[ember_macros::command]
pub async fn rescore_search_results(
    state: crate::host::State<'_, AppState>,
    mut results: Vec<SearchResult>,
    search_keywords: Vec<String>,
    search_query: Option<String>,
) -> Result<Vec<SearchResult>, String> {
    const MAX_RESCORE: usize = 15_000;
    if results.len() > MAX_RESCORE {
        return Err(coded_ctx(
            "search_rescore_too_many",
            format!("Too many results to rescore (max {MAX_RESCORE})"),
            MAX_RESCORE,
        ));
    }
    if search_keywords.len() > MAX_MARK_SPAM_KEYWORDS {
        return Err(coded_ctx(
            "search_spam_too_many_keywords",
            format!("Too many search_keywords (max {MAX_MARK_SPAM_KEYWORDS})"),
            MAX_MARK_SPAM_KEYWORDS,
        ));
    }
    if search_keywords
        .iter()
        .any(|k| k.len() > MAX_MARK_SPAM_KEYWORD_LEN)
    {
        return Err(coded_ctx(
            "search_spam_keyword_too_long",
            format!("a search_keyword exceeds {MAX_MARK_SPAM_KEYWORD_LEN} bytes"),
            MAX_MARK_SPAM_KEYWORD_LEN,
        ));
    }
    let keywords = keywords_for_spam(search_query.as_deref(), &search_keywords);
    let spam_enabled = {
        let config = state.config.read().await;
        config.settings.spam_filter_enabled
    };
    // No batch-local heuristics: this is a re-pass over already-shown rows,
    // and same-name/many-hashes context can flip a clean streamed row to spam.
    // Per-row `origin_server_ip` still feeds server reputation. The batch
    // signals a row was already flagged with are carried rather than recomputed
    // (`BatchSpamContext::carry_batch_signals`): the UI adopts this verdict
    // outright, so dropping them un-flagged a whole poisoning batch whenever the
    // user marked or unmarked one row in it.
    //
    // Chunked, because this is the one enrichment path whose batch is large
    // enough to matter and the only one that can be triggered at will from the
    // UI. `enrich_results_with_batch` holds `spam_filter.read()` for as long as
    // it runs, and scoring a clean row walks all `MAX_SPAM_SIMILAR_NAMES`
    // learned names through Levenshtein — so 15,000 rows is a long time to hold
    // it. The network loop takes `spam_filter.write()` when a download
    // completes, and Tokio's `RwLock` is fair: that writer blocks, and because
    // it blocks *inside* the `select!` loop, UDP receive, every timer and all
    // IPC park behind it. Releasing between chunks bounds that to one chunk,
    // and the yield lets other tasks onto this worker.
    //
    // Safe to split only because `use_batch_context` is false here: nothing in
    // this pass looks across rows, so a chunk boundary changes no verdict.
    // Resolved once, before the chunk loop, so a profile change cannot re-flag a
    // file the library holds. Taken and released here rather than inside the
    // loop: `enrich_results_with_batch` holds `spam_filter.read()` for its whole
    // run, and nothing should hold the index across that.
    let mut owned_ctx = {
        let li = state.local_index.read().await;
        BatchSpamContext::for_owned_hashes(results.iter().filter_map(|r| {
            li.get_by_hash(&r.file.hash.to_ascii_lowercase())
                .map(|_| r.file.hash.clone())
        }))
    };
    owned_ctx.carry_batch_signals(&results);
    const RESCORE_CHUNK: usize = 256;
    for chunk in results.chunks_mut(RESCORE_CHUNK) {
        enrich_results_with_batch(chunk, &state, &keywords, None, false, Some(&owned_ctx)).await;
        tokio::task::yield_now().await;
    }
    if !spam_enabled {
        for result in &mut results {
            result.spam_rating = 0;
            result.is_spam = false;
            result.spam_reasons.clear();
            result.spam_reason_details.clear();
        }
    }
    Ok(results)
}

/// Look up download history for a batch of file hashes.
/// Returns a map of hash → status ("completed" or "cancelled").
#[ember_macros::command]
pub async fn get_download_history(
    state: crate::host::State<'_, AppState>,
    hashes: Vec<String>,
) -> Result<std::collections::HashMap<String, String>, String> {
    // Cap the batch size so the IPC frame and the SQL `IN (?,?,…)`
    // query stay bounded. The frontend already chunks search results
    // (5k visible at most); this guards against a buggy/hostile
    // caller pushing a million-element vector.
    const MAX_HISTORY_BATCH: usize = 5_000;
    if hashes.len() > MAX_HISTORY_BATCH {
        return Err(coded_ctx(
            "search_history_batch_too_large",
            format!("Too many hashes in one batch (max {MAX_HISTORY_BATCH}) — chunk the request"),
            MAX_HISTORY_BATCH,
        ));
    }
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.get_download_history_batch(&hashes))
        .await
        .map_err(|e| coded_ctx("search_task_failed", "Task failed", e))?
        .map_err(|e| coded_ctx("search_history_fetch_failed", "Failed to fetch history", e))
}

/// When each of `hashes` was first seen in search results here (unix seconds),
/// for the Search page's "First seen" column. One not seen before is stamped
/// now, unless search history is off: then only dates already kept are read.
/// Called for the rows the page shows, so it covers every path results arrive
/// by (servers, KAD, the Ember network and Library hits) in one place.
#[ember_macros::command]
pub async fn get_search_first_seen(
    state: crate::host::State<'_, AppState>,
    hashes: Vec<String>,
) -> Result<std::collections::HashMap<String, i64>, String> {
    const MAX_FIRST_SEEN_BATCH: usize = 5_000;
    if hashes.len() > MAX_FIRST_SEEN_BATCH {
        return Err(coded_ctx(
            "search_history_batch_too_large",
            format!("Too many hashes in one batch (max {MAX_FIRST_SEEN_BATCH}) — chunk the request"),
            MAX_FIRST_SEEN_BATCH,
        ));
    }
    let record = state.config.read().await.settings.save_search_history;
    let db = state.db.clone();
    let now = chrono::Utc::now().timestamp();
    tokio::task::spawn_blocking(move || db.note_search_first_seen(&hashes, record, now))
        .await
        .map_err(|e| coded_ctx("search_task_failed", "Task failed", e))?
        .map_err(|e| coded_ctx("search_history_fetch_failed", "Failed to fetch history", e))
}

/// Download history row counts for the settings page summary.
#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub struct DownloadHistoryStats {
    pub completed: u64,
    pub cancelled: u64,
    pub total: u64,
}

/// Return completed / cancelled / total download-history counts.
#[ember_macros::command]
pub async fn get_download_history_stats(
    state: crate::host::State<'_, AppState>,
) -> Result<DownloadHistoryStats, String> {
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<DownloadHistoryStats> {
        let (completed, cancelled) = db.get_download_history_counts()?;
        let completed = completed.max(0) as u64;
        let cancelled = cancelled.max(0) as u64;
        Ok(DownloadHistoryStats {
            completed,
            cancelled,
            total: completed + cancelled,
        })
    })
    .await
    .map_err(|e| coded_ctx("search_task_failed", "Task failed", e))?
    .map_err(|e| {
        coded_ctx(
            "search_history_stats_failed",
            "Failed to fetch history stats",
            e,
        )
    })
}

/// The most entries [`get_download_history_entries`] returns at once.
const MAX_HISTORY_PAGE: usize = 500;

/// A page of the download history.
#[derive(serde::Serialize)]
pub struct DownloadHistoryPage {
    pub entries: Vec<crate::storage::database::DownloadHistoryEntry>,
    /// How many entries match the status and the query.
    pub matched: usize,
}

/// The download history's entries of `status` ("completed", "cancelled" or
/// "all") whose name or hash holds `query` (any case), newest first, `limit`
/// of them from `offset`.
#[ember_macros::command]
pub async fn get_download_history_entries(
    state: crate::host::State<'_, AppState>,
    status: String,
    query: String,
    offset: usize,
    limit: usize,
) -> Result<DownloadHistoryPage, String> {
    if !matches!(status.as_str(), "all" | "completed" | "cancelled") {
        return Err(coded_ctx("search_history_fetch_failed", "Failed to fetch history", format!("status {status}")));
    }
    let db = state.db.clone();
    let entries = tokio::task::spawn_blocking(move || db.download_history_entries())
        .await
        .map_err(|e| coded_ctx("search_task_failed", "Task failed", e))?
        .map_err(|e| coded_ctx("search_history_fetch_failed", "Failed to fetch history", e))?;
    Ok(history_page(entries, &status, &query, offset, limit))
}

fn history_page(
    mut entries: Vec<crate::storage::database::DownloadHistoryEntry>,
    status: &str,
    query: &str,
    offset: usize,
    limit: usize,
) -> DownloadHistoryPage {
    let needle: String = query.trim().chars().take(MAX_SEARCH_FILTER_LEN).collect::<String>().to_lowercase();
    entries.retain(|e| {
        (status == "all" || e.status == status)
            && (needle.is_empty()
                || e.file_name.to_lowercase().contains(&needle)
                || e.file_hash.to_lowercase().contains(&needle))
    });
    let matched = entries.len();
    let entries = entries.into_iter().skip(offset).take(limit.clamp(1, MAX_HISTORY_PAGE)).collect();
    DownloadHistoryPage { entries, matched }
}

/// Clear download history entries by status ("completed", "cancelled", or "all").
#[ember_macros::command]
pub async fn clear_download_history(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    status: String,
) -> Result<(), String> {
    let db = state.db.clone();
    let cleared_status = status.clone();
    tokio::task::spawn_blocking(move || {
        match status.as_str() {
            "all" => {
                db.clear_download_history("completed")?;
                db.clear_download_history("cancelled")?;
            }
            "completed" | "cancelled" => {
                db.clear_download_history(&status)?;
            }
            _ => {
                return Err(anyhow::anyhow!(
                    "Invalid status: {status}. Must be 'completed', 'cancelled', or 'all'"
                ))
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| coded_ctx("search_task_failed", "Task failed", e))?
    .map_err(|e| coded_ctx("search_history_clear_failed", "Failed to clear history", e))?;
    // Notify Search badges / history map that the DB was wiped.
    let _ = app.emit(
        "download-history-cleared",
        serde_json::json!({ "status": cleared_status }),
    );
    Ok(())
}

/// Remove a single download-history row by file hash.
///
/// `clear_download_history(status)` only erases by status ("completed"
/// / "cancelled" / "all"). This is the only IPC path that deletes a
/// specific entry — use it when the UI surfaces a per-row "remove from
/// history" action (e.g. a search-results context menu on a row the
/// user has previously downloaded and wants re-surfaced as fresh).
#[ember_macros::command]
pub async fn remove_download_history_entry(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    file_hash: String,
) -> Result<(), String> {
    let _ = parse_exact_file_hash(&file_hash)?;
    let db = state.db.clone();
    let hash = file_hash.clone();
    let removed = tokio::task::spawn_blocking(move || db.remove_download_history(&file_hash))
        .await
        .map_err(|e| coded_ctx("search_task_failed", "Task failed", e))?
        .map_err(|e| {
            coded_ctx(
                "search_history_remove_failed",
                "Failed to remove history entry",
                e,
            )
        })?;
    // Search badges the file from its own copy of the history; Settings can
    // remove one while Search is open.
    if removed {
        let _ = app.emit("download-history-removed", serde_json::json!({ "hash": hash }));
    }
    Ok(())
}

#[cfg(test)]
mod search_request_gate_tests {
    use super::*;

    fn kw(query: &str) -> Vec<String> {
        crate::search::query::parse(query.trim())
            .map(|e| e.positive_terms())
            .unwrap_or_default()
    }

    fn code(err: String) -> String {
        serde_json::from_str::<serde_json::Value>(&err)
            .ok()
            .and_then(|v| v.get("code").and_then(|c| c.as_str()).map(str::to_string))
            .unwrap_or(err)
    }

    #[test]
    fn a_query_with_no_searchable_word_is_refused() {
        for query in ["a b", "OR", "-", "tv -sport", "  x  "] {
            for filters in [false, true] {
                let err = check_search_has_keyword(query, &kw(query), false, filters, SearchMethod::Global)
                    .expect_err(query);
                assert!(code(err).contains("search_no_keyword"), "{query:?}");
            }
        }
    }

    #[test]
    fn a_searchable_word_or_a_related_seed_passes() {
        assert!(check_search_has_keyword("ubuntu", &kw("ubuntu"), false, false, SearchMethod::Global).is_ok());
        assert!(check_search_has_keyword("", &[], true, false, SearchMethod::Server).is_ok());
        assert!(check_search_has_keyword("a b", &[], true, true, SearchMethod::Server).is_ok());
    }

    /// An empty box with filters is a filter-only search, which only a server
    /// can run; it is never a KAD or Ember walk.
    #[test]
    fn an_empty_box_with_filters_searches_only_where_a_server_answers() {
        assert!(check_search_has_keyword("", &[], false, true, SearchMethod::Global).is_ok());
        assert!(check_search_has_keyword("  ", &[], false, true, SearchMethod::Server).is_ok());
        assert!(check_search_has_keyword("", &[], false, false, SearchMethod::Global).is_err());
        assert!(check_search_has_keyword("", &[], false, true, SearchMethod::Kad).is_err());
        assert!(check_search_has_keyword("", &[], false, true, SearchMethod::Ember).is_err());
    }

    #[test]
    fn the_extension_filter_is_normalized_once_for_every_layer() {
        for typed in ["mp3", "MP3", " mp3 ", ".mp3", "..Mp3", " .mp3"] {
            assert_eq!(
                normalize_search_extension(Some(typed.to_string())).as_deref(),
                Some("mp3"),
                "{typed:?}"
            );
        }
        for empty in ["", "  ", ".", " .. "] {
            assert_eq!(normalize_search_extension(Some(empty.to_string())), None, "{empty:?}");
        }
        assert_eq!(normalize_search_extension(None), None);
    }

    #[test]
    fn a_minimum_size_above_the_maximum_is_refused() {
        let err = check_search_size_range(Some(2_000), Some(1_000)).expect_err("inverted range");
        assert_eq!(code(err), "search_size_range_invalid");
        assert!(check_search_size_range(Some(1_000), Some(1_000)).is_ok());
        assert!(check_search_size_range(Some(1_000), Some(2_000)).is_ok());
        assert!(check_search_size_range(Some(2_000), Some(0)).is_ok(), "0 is no maximum");
        assert!(check_search_size_range(Some(0), Some(1_000)).is_ok());
        assert!(check_search_size_range(Some(2_000), None).is_ok());
        assert!(check_search_size_range(None, Some(1)).is_ok());
    }

    #[test]
    fn filters_that_never_reach_the_wire_do_not_count() {
        assert!(!has_usable_search_filters(Some(0), Some(0), Some(""), Some("."), Some(0)));
        assert!(!has_usable_search_filters(None, None, None, None, None));
        assert!(has_usable_search_filters(Some(1), None, None, None, None));
        assert!(has_usable_search_filters(None, None, Some("Video"), None, None));
        assert!(has_usable_search_filters(None, None, None, Some("mkv"), None));
    }

    #[test]
    fn the_reply_wait_outlasts_a_kad_keyword_search() {
        assert!(search_reply_wait_secs(SEARCH_TIMEOUT_MIN) > KAD_KEYWORD_SEARCH_MAX_SECS);
        assert_eq!(search_reply_wait_secs(SEARCH_TIMEOUT_MAX), SEARCH_TIMEOUT_MAX);
    }
}

#[cfg(test)]
mod ed2k_paste_tests {
    use super::*;

    fn link(name: &str, size: u64, hash_byte: u8) -> String {
        format!(
            "ed2k://|file|{name}|{size}|{}|/",
            hex::encode([hash_byte; 16])
        )
    }

    #[test]
    fn a_multi_line_paste_yields_every_link() {
        let text = format!(
            "{}\n{}\n{}",
            link("a.bin", 1, 0xAA),
            link("b.bin", 2, 0xBB),
            link("c.bin", 3, 0xCC)
        );
        let batch = parse_ed2k_links(text).expect("parse");
        assert_eq!(batch.links.len(), 3);
        assert_eq!(batch.invalid, 0);
        assert_eq!(batch.skipped, 0);
        assert_eq!(batch.links[0].name, "a.bin");
        assert_eq!(batch.links[2].size, 3);
    }

    /// A result's album tag runs longer than any search term; the plan cuts
    /// it rather than refusing the file.
    #[tokio::test]
    async fn a_long_album_tag_is_cut_not_refused() {
        let seed = |album: String| RelatedSeedInput {
            hash: Some("ab".repeat(16)),
            name: Some("Artist - Song.mp3".to_string()),
            artist: Some("Artist".to_string()),
            album: Some(album),
        };
        let plan = plan_related_search(vec![seed("日本語のアルバム".repeat(20))]).await;
        assert!(plan.is_ok(), "{plan:?}");
    }

    /// Links side by side on a line, as forum text gives them, each count; a
    /// raw space inside a name does not split one.
    #[test]
    fn links_side_by_side_on_one_line_are_each_read() {
        let text = format!(
            "{} {}\tED2K://|file|with space.bin|4|{}|/",
            link("a.bin", 1, 0xAA),
            link("b.bin", 2, 0xBB),
            "cc".repeat(16)
        );
        let batch = parse_ed2k_links(text).expect("parse");
        let names: Vec<&str> = batch.links.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, ["a.bin", "b.bin", "with space.bin"]);
        assert_eq!(batch.invalid, 0);
    }

    #[test]
    fn blank_lines_and_crlf_are_not_counted_as_invalid() {
        // Clipboard content from a Windows text editor arrives CRLF-delimited
        // and usually has a trailing newline; neither is a malformed link.
        let text = format!(
            "{}\r\n\r\n{}\r\n",
            link("a.bin", 1, 0xAA),
            link("b.bin", 2, 0xBB)
        );
        let batch = parse_ed2k_links(text).expect("parse");
        assert_eq!(batch.links.len(), 2);
        assert_eq!(batch.invalid, 0);
    }

    #[test]
    fn unparseable_lines_are_reported_rather_than_dropped() {
        let text = format!(
            "{}\nnot a link\ned2k://|file|broken|\n",
            link("a.bin", 1, 0xAA)
        );
        let batch = parse_ed2k_links(text).expect("parse");
        assert_eq!(batch.links.len(), 1);
        assert_eq!(batch.invalid, 2);
    }

    #[test]
    fn links_past_the_cap_are_counted_as_skipped() {
        let mut text = String::new();
        for i in 0..(MAX_ED2K_PASTE_LINKS + 5) {
            text.push_str(&link("a.bin", i as u64 + 1, 0xAA));
            text.push('\n');
        }
        let batch = parse_ed2k_links(text).expect("parse");
        assert_eq!(batch.links.len(), MAX_ED2K_PASTE_LINKS);
        assert_eq!(batch.skipped, 5);
        assert_eq!(batch.invalid, 0);
    }

    #[test]
    fn an_oversized_paste_is_refused_before_parsing() {
        let text = "e".repeat(MAX_ED2K_PASTE_BYTES + 1);
        assert!(parse_ed2k_links(text).is_err());
    }

    #[test]
    fn a_single_link_still_parses_the_same_as_the_singular_command() {
        let one = link("a.bin", 42, 0xAA);
        let batch = parse_ed2k_links(one.clone()).expect("batch");
        let single = parse_ed2k_link(one).expect("single");
        assert_eq!(batch.links.len(), 1);
        assert_eq!(batch.links[0].hash, single.hash);
        assert_eq!(batch.links[0].size, single.size);
    }
}

/// Which server a hit is attributed to, which the row has to carry for
/// `SpamFilter::mark_spam` / `explain_result` to reach it after the emit.
#[cfg(test)]
mod result_attribution_tests {
    use super::*;
    use crate::search::spam::SpamFilter;
    use crate::types::{FileInfo, SearchResult};

    fn row(hash: &str, origin: &str) -> SearchResult {
        SearchResult {
            file: FileInfo {
                id: hash.into(),
                name: "a.bin".into(),
                path: String::new(),
                size: 1,
                hash: hash.into(),
                aich_hash: String::new(),
                ember_file_hash: String::new(),
                extension: "bin".into(),
                modified_at: 0,
                priority: "normal".into(),
                requests: 0,
                accepted: 0,
                bytes_transferred: 0,
                alltime_requests: 0,
                alltime_accepted: 0,
                alltime_transferred: 0,
                complete_sources: 0,
                folder: String::new(),
                shared: false,
                friends_only: false,
                shared_kad: false,
                shared_ed2k: false,
                shared_ember: false,
            },
            peer_id: String::new(),
            peer_name: String::new(),
            availability: 1,
            file_type: String::new(),
            source_addresses: Vec::new(),
            rating: None,
            comment: None,
            media: None,
            spam_rating: 0,
            is_spam: false,
            clean_name: String::new(),
            other_names: Vec::new(),
            result_origin: origin.into(),
            origin_server_ip: None,
            spam_reasons: Vec::new(),
            spam_reason_details: Vec::new(),
        }
    }

    fn enrich(results: &mut [SearchResult], server_ip: Option<&str>) {
        let dir = std::env::temp_dir().join(format!(
            "ember-attrib-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let spam = SpamFilter::load(&dir);
        apply_search_enrichment_with_batch(
            results,
            &spam,
            &[],
            server_ip,
            false,
            SpamFilterProfile::Balanced,
            &[],
            &HashMap::new(),
            false,
            None,
        );
    }

    #[test]
    fn a_udp_batch_stamps_the_server_it_came_from() {
        let mut results = vec![row(&"1".repeat(32), crate::search::merge::ORIGIN_SERVER_UDP)];
        enrich(&mut results, Some("93.184.216.34"));
        assert_eq!(
            results[0].origin_server_ip.as_deref(),
            Some("93.184.216.34"),
            "marking this hit spam has to be able to train the server that served it"
        );
    }

    /// Server reputation is about the UDP server that answered. A TCP, KAD or
    /// Ember row handed a server IP — the connected server, or the UDP server
    /// whose packet triggered a re-score of rows other packets sent — must not
    /// be stamped with it, or Mark spam on it trains that server.
    #[test]
    fn only_udp_rows_are_stamped_with_a_server() {
        let mut results = vec![
            row(&"6".repeat(32), crate::search::merge::ORIGIN_SERVER_TCP),
            row(&"7".repeat(32), crate::search::merge::ORIGIN_KAD),
            row(&"8".repeat(32), crate::search::merge::ORIGIN_EMBER),
        ];
        enrich(&mut results, Some("93.184.216.34"));
        assert!(results.iter().all(|r| r.origin_server_ip.is_none()));
    }

    #[test]
    fn an_oversized_origin_label_is_not_trusted_as_udp() {
        assert_eq!(spam_payload_origin(None), "");
        assert_eq!(spam_payload_origin(Some("UDP".into())), "UDP");
        let huge = format!("UDP{}", " ".repeat(MAX_SPAM_RESULT_ORIGIN));
        assert!(!crate::search::spam::origin_has_udp_server(&spam_payload_origin(Some(huge))));
    }

    #[test]
    fn a_dht_batch_leaves_the_row_unattributed() {
        // KAD, Ember and local batches enrich with no server IP, and inventing
        // one would train the reputation of a server that never sent the hit.
        let mut results = vec![
            row(&"2".repeat(32), crate::search::merge::ORIGIN_KAD),
            row(&"3".repeat(32), crate::search::merge::ORIGIN_EMBER),
        ];
        enrich(&mut results, None);
        assert!(results.iter().all(|r| r.origin_server_ip.is_none()));
    }

    #[test]
    fn a_rescore_pass_keeps_the_server_the_row_arrived_with() {
        // `rescore_search_results` re-enriches rows the UI hands back, with no
        // server of its own; stamping unconditionally would strip attribution
        // from every row on a spam-settings change.
        let mut results = vec![row(&"4".repeat(32), crate::search::merge::ORIGIN_SERVER_UDP)];
        results[0].origin_server_ip = Some("198.51.100.7".to_string());
        enrich(&mut results, None);
        assert_eq!(
            results[0].origin_server_ip.as_deref(),
            Some("198.51.100.7")
        );
    }

    #[test]
    fn the_first_server_to_answer_owns_the_row() {
        // Same rule as the two merge paths: a later leg does not re-attribute a
        // row already credited to the server that first sent it.
        let mut results = vec![row(&"5".repeat(32), crate::search::merge::ORIGIN_SERVER_UDP)];
        results[0].origin_server_ip = Some("198.51.100.7".to_string());
        enrich(&mut results, Some("203.0.113.9"));
        assert_eq!(
            results[0].origin_server_ip.as_deref(),
            Some("198.51.100.7")
        );
    }
}

#[cfg(test)]
mod download_history_page_tests {
    use super::*;
    use crate::storage::database::DownloadHistoryEntry;

    fn entry(hash: &str, name: &str, status: &str, timestamp: i64) -> DownloadHistoryEntry {
        DownloadHistoryEntry {
            file_hash: hash.into(),
            file_name: name.into(),
            file_size: 1,
            status: status.into(),
            timestamp,
        }
    }

    fn names(page: &DownloadHistoryPage) -> Vec<&str> {
        page.entries.iter().map(|e| e.file_name.as_str()).collect()
    }

    #[test]
    fn a_page_takes_its_status_and_any_case_of_a_name_or_hash() {
        let history = || {
            vec![
                entry("AA11", "Écran Noir.mkv", "completed", 3),
                entry("BB22", "Album.flac", "cancelled", 2),
                entry("CC33", "écran blanc.mkv", "cancelled", 1),
            ]
        };
        let all = history_page(history(), "all", "", 0, 100);
        assert_eq!((names(&all), all.matched), (vec!["Écran Noir.mkv", "Album.flac", "écran blanc.mkv"], 3));
        let cancelled = history_page(history(), "cancelled", "", 0, 100);
        assert_eq!(names(&cancelled), vec!["Album.flac", "écran blanc.mkv"]);
        let by_name = history_page(history(), "all", "  ÉCRAN ", 0, 100);
        assert_eq!(names(&by_name), vec!["Écran Noir.mkv", "écran blanc.mkv"], "accents, any case, trimmed");
        let by_hash = history_page(history(), "all", "bb2", 0, 100);
        assert_eq!(names(&by_hash), vec!["Album.flac"]);
        let both = history_page(history(), "completed", "écran", 0, 100);
        assert_eq!(names(&both), vec!["Écran Noir.mkv"]);
    }

    #[test]
    fn pages_follow_on_and_say_how_many_matched() {
        let history: Vec<_> = (0..1200).map(|i| entry(&format!("{i:032X}"), &format!("file {i}"), "completed", -i)).collect();
        let first = history_page(history.clone(), "all", "", 0, 100);
        assert_eq!((first.entries.len(), first.matched), (100, 1200));
        let last = history_page(history.clone(), "all", "", 1150, 100);
        assert_eq!(names(&last).first(), Some(&"file 1150"));
        assert_eq!(last.entries.len(), 50);
        assert_eq!(history_page(history.clone(), "all", "", 0, 10_000).entries.len(), MAX_HISTORY_PAGE);
        assert_eq!(history_page(history.clone(), "all", "", 0, 0).entries.len(), 1, "a page is never empty by its limit");
        assert!(history_page(history, "all", "", 5_000, 100).entries.is_empty());
    }
}
