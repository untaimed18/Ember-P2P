/// Filename cleanup matching eMule's CleanupFilename from OtherFunctions.cpp.
/// This is for display only -- the actual filename on disk is not modified.
pub const DEFAULT_CLEANUP_STRINGS: &str =
    "http|www.|.com|.de|.org|.net|shared|powered|sponsored|sharelive|filedonkey";

const COMMENT_URL_PATTERNS: &[&str] = &["http://", "https://", "ftp://", "www.", "ftp."];

/// Removes every (possibly cascading) occurrence of `pat_lower`
/// (already-lowercased) from `chars`, case-insensitively — the same
/// fixpoint as "find the leftmost match, remove it, repeat until none
/// remain" — but in a single O(len(chars)) pass instead of one O(len)
/// rescan *per removal*.
///
/// Implemented as a stack: each source char is pushed, then we check
/// whether the stack's last `pat_char_len` chars now spell out the
/// pattern; if so we pop them instead of keeping them. Removing a
/// match can make the chars just before and after it adjacent, which
/// can immediately form a *new* match (e.g. pattern "aa" on "a"+"a"+"a"
/// removes the first two, leaving "a"+"a" adjacent, which then also
/// matches) — restarting the scan from scratch handles that correctly
/// but is what made the old loop quadratic; the stack handles it for
/// free, since the next char pushed is always compared against
/// whatever the *current* stack top is, which already reflects every
/// removal so far. Every char is pushed and popped at most once, so
/// this is O(len(chars) * pat_char_len) total — pat_char_len is a
/// small bounded constant (cleanup strings are short words), so this
/// is effectively linear in the filename length.
///
/// This matters because eD2k filenames are fully attacker-controlled
/// (any peer can publish any filename for a shared/searched file): a
/// filename engineered with many repeated short cleanup-pattern
/// instances (e.g. thousands of "www." in a row) drove the old
/// per-removal-rescan loop to quadratic time, i.e. remotely-triggered
/// CPU cost on every UI render of the crafted name.
fn remove_all_case_insensitive(chars: &[char], pat_lower: &str) -> Vec<char> {
    let pat_char_len = pat_lower.chars().count();
    if pat_char_len == 0 {
        return chars.to_vec();
    }
    let mut stack: Vec<char> = Vec::with_capacity(chars.len());
    for &c in chars {
        stack.push(c);
        if stack.len() >= pat_char_len {
            let tail_start = stack.len() - pat_char_len;
            let tail_matches = stack[tail_start..]
                .iter()
                .map(|&c| fold_char(c))
                .eq(pat_lower.chars());
            if tail_matches {
                stack.truncate(tail_start);
            }
        }
    }
    stack
}

/// Lowercase one char to exactly one char, keeping any char whose lowercase is
/// several (`İ`), so a match always spans as many source chars as the pattern
/// and can be cut out without touching its neighbours.
fn fold_char(c: char) -> char {
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(single), None) => single,
        _ => c,
    }
}

fn fold_str(s: &str) -> String {
    s.chars().map(fold_char).collect()
}

/// Cleanup strings that are also parts of ordinary words, and so are removed
/// only as whole ones: "Overpowered" was shown as "Over".
const TITLE_WORDS: &[&str] = &["shared", "powered", "sponsored"];

/// The cleanup strings read as the end of a web address, and removed only from
/// one. Any other, `.rip` say, is the user's own and goes wherever it stands.
const ADDRESS_ENDINGS: &[&str] = &[
    ".com", ".net", ".org", ".info", ".biz", ".de", ".at", ".ch", ".es", ".fr", ".it", ".pl", ".pt", ".br", ".ru",
    ".su", ".cn", ".tw", ".nl", ".be", ".uk", ".us", ".eu", ".co", ".cc", ".io", ".me", ".to", ".tv", ".ws", ".xyz",
];

/// Names that end like an address and are none.
const NOT_ADDRESSES: &[&str] = &["asp.net", "vb.net", "ado.net"];

fn is_address_ending(pattern: &str) -> bool {
    ADDRESS_ENDINGS.contains(&pattern)
}

/// What stands between a web address and the rest of a name.
fn is_address_break(c: char) -> bool {
    c.is_whitespace() || matches!(c, '[' | ']' | '(' | ')' | '{' | '}' | '_' | '-' | '+' | '=' | ',' | '!' | '&' | '@')
}

/// `s` with each run between breaks put through `word`; the breaks stay.
fn map_words(s: &str, is_break: impl Fn(char) -> bool, word: impl Fn(&str) -> String) -> String {
    let mut out = String::with_capacity(s.len());
    for piece in s.split_inclusive(&is_break) {
        let end = piece.char_indices().next_back().filter(|(_, c)| is_break(*c)).map_or(piece.len(), |(at, _)| at);
        out.push_str(&word(&piece[..end]));
        out.push_str(&piece[end..]);
    }
    out
}

/// `word` without the ending of a web address, when it is one: it says so
/// (`www.site.com`), or it is one name and an ending (`site.com`). Only the
/// first, since a title can follow it, and dots between the words of a title
/// are left alone. ".Net" and ".De" used to go from there too, showing
/// "The.Network" as "Thework".
fn strip_address_ending(word: &str, endings: &[String]) -> String {
    let lower = fold_str(word);
    let named = lower.contains("www.") || lower.contains("://");
    if !named && (lower.matches('.').count() != 1 || NOT_ADDRESSES.contains(&lower.as_str())) {
        return word.to_string();
    }
    let chars: Vec<char> = word.chars().collect();
    // `fold_str` maps char for char.
    let lower: Vec<char> = lower.chars().collect();
    let ending_at = |at: usize| {
        endings.iter().map(|end| (end, end.chars().count())).find(|(end, len)| {
            lower[at..].iter().copied().take(*len).eq(end.chars())
                && !lower.get(at + len).is_some_and(|c| c.is_alphanumeric())
        })
    };
    let found = (1..chars.len())
        .filter(|&at| chars[at] == '.')
        .find_map(|at| ending_at(at).map(|(_, len)| (at, len)));
    match found {
        Some((at, len)) => chars[..at].iter().chain(&chars[at + len..]).collect(),
        None => word.to_string(),
    }
}

/// Clean up a filename for display. Removes promotional text, replaces separators
/// with spaces, strips bracketed ads, and applies title case.
pub fn cleanup_filename(name: &str, cleanup_strings: &[String]) -> String {
    if name.is_empty() {
        return String::new();
    }

    let (stem, ext) = split_name_ext(name);
    let ext = crate::security::sanitize_remote_text(&ext, usize::MAX);

    // Percent-decoding can materialise bidi/invisible controls (e.g. `%E2%80%AE`)
    // that the upstream wire-name sanitizer never saw, so sanitize after it.
    let mut result = crate::security::sanitize_remote_text(&url_decode(&stem), usize::MAX);

    // Address endings first, while the `www.` that marks an address is there.
    let (endings, others): (Vec<String>, Vec<String>) = cleanup_strings
        .iter()
        .map(|pattern| fold_str(pattern))
        .filter(|pattern| !pattern.is_empty())
        .partition(|pattern| is_address_ending(pattern));
    if !endings.is_empty() {
        result = map_words(&result, is_address_break, |word| strip_address_ending(word, &endings));
    }
    for pat_lower in &others {
        if TITLE_WORDS.contains(&pat_lower.as_str()) {
            result = map_words(&result, |c| !c.is_alphanumeric(), |word| {
                if fold_str(word) == *pat_lower { String::new() } else { word.to_string() }
            });
            continue;
        }
        let chars: Vec<char> = result.chars().collect();
        result = remove_all_case_insensitive(&chars, pat_lower)
            .into_iter()
            .collect();
    }

    result = replace_dots_with_spaces(&result);

    result = result
        .chars()
        .map(|c| match c {
            '_' | '+' | '=' => ' ',
            c if is_invalid_filename_char(c) => ' ',
            c => c,
        })
        .collect();

    result = strip_brackets(&result);

    result = title_case(&result);

    result = collapse_spaces(&result);

    if !ext.is_empty() {
        format!("{result}.{ext}")
    } else {
        result
    }
}

/// Removes every occurrence of `pat_lower` (already-lowercased) from
/// `s`, together with everything from the start of that occurrence up
/// to (but not including) the next whitespace character — i.e. "drop
/// the whole URL-like word". Same result as the old find-one /
/// remove-one / restart-from-byte-0 loop, but a single left-to-right
/// pass instead of re-lowercasing and re-scanning the *entire
/// remaining string* after every removal.
///
/// Unlike `remove_all_case_insensitive` above, this doesn't need
/// stack/cascading logic: every removed span stops right at a
/// whitespace char (or the string's end), and none of
/// `COMMENT_URL_PATTERNS` contain whitespace, so a removal can never
/// glue two non-whitespace runs together and create a *new* pattern
/// match at the join point. A single forward pass therefore finds
/// every match a from-scratch restart would have found.
///
/// Comment strings are just as attacker-controlled as filenames (any
/// peer can attach any comment to a shared file), so the same
/// quadratic-blowup concern applies — a comment packed with many
/// short "wordN " tokens each starting with one of these patterns
/// drove the old loop to quadratic time.
fn remove_url_words_case_insensitive(s: &str, pat_lower: &str) -> String {
    if pat_lower.is_empty() {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let lower_chars: Vec<char> = chars.iter().map(|&c| fold_char(c)).collect();
    let pat_chars: Vec<char> = pat_lower.chars().collect();
    let pat_len = pat_chars.len();
    let n = chars.len();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < n {
        if i + pat_len <= n && lower_chars[i..i + pat_len] == pat_chars[..] {
            let mut j = i;
            while j < n && !chars[j].is_whitespace() {
                j += 1;
            }
            i = j;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Strip URLs and URL-like patterns from a comment string.
pub fn strip_comment_urls(comment: &str) -> String {
    let mut result = comment.to_string();
    for pattern in COMMENT_URL_PATTERNS {
        let pat_lower = fold_str(pattern);
        result = remove_url_words_case_insensitive(&result, &pat_lower);
    }
    collapse_spaces(&result)
}

/// Parse user-configured cleanup strings (pipe-separated).
pub fn parse_cleanup_strings(config: &str) -> Vec<String> {
    config
        .split('|')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn split_name_ext(name: &str) -> (String, String) {
    if let Some(dot_pos) = name.rfind('.') {
        if dot_pos > 0 && dot_pos < name.len() - 1 {
            let stem = name[..dot_pos].to_string();
            let ext = name[dot_pos + 1..].to_string();
            return (stem, ext);
        }
    }
    (name.to_string(), String::new())
}

fn url_decode(s: &str) -> String {
    let mut decoded_bytes = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                if byte >= 0x20 {
                    decoded_bytes.push(byte);
                    i += 3;
                    continue;
                }
            }
        }
        decoded_bytes.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(decoded_bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn replace_dots_with_spaces(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    let mut result = String::with_capacity(s.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == '.' {
            let prev_digit = i > 0 && chars[i - 1].is_ascii_digit();
            let next_digit = i + 1 < len && chars[i + 1].is_ascii_digit();
            if prev_digit && next_digit {
                // Count digit-run lengths on each side to distinguish real
                // decimals (e.g. "1.5", "3.14") from scene-style separators
                // (e.g. "2024.1080").  Keep the dot only when at least one
                // side is a short (≤2 digit) number.
                let left_digits = (0..i)
                    .rev()
                    .take_while(|&j| chars[j].is_ascii_digit())
                    .count();
                let right_digits = (i + 1..len)
                    .take_while(|&j| chars[j].is_ascii_digit())
                    .count();
                if left_digits <= 2 || right_digits <= 2 {
                    result.push('.');
                } else {
                    result.push(' ');
                }
            } else {
                result.push(' ');
            }
        } else {
            result.push(c);
        }
    }
    result
}

fn is_invalid_filename_char(c: char) -> bool {
    matches!(c, '"' | '*' | '<' | '>' | '?' | '|' | '\\' | '/')
}

/// Drop bracket groups that no longer say anything, and keep the ones that do.
///
/// The pass above has already removed every configured cleanup string, and all
/// of them are advertising (`www.`, `.com`, `sharelive`, `sponsored`, …), so a
/// bracketed ad such as `[www.sharelive.net]` arrives here already gutted to
/// `[]`. Clearing those leftovers is the whole job.
///
/// It used to keep a group only when it was three characters or fewer, which
/// deleted the part of a release name that says what the file *is*:
/// `Grisu Some App v1.2 [PORTABLE].rar` was shown as `Grisu Some App V1.2.rar`,
/// indistinguishable from the non-portable build beside it, and
/// `Album [2024] [FLAC].zip` lost both the year and the format. A user
/// searching for `[PORTABLE]` found the files and could not tell which ones
/// they were, and the in-results text filter could not find the tag either,
/// because it matches on this string rather than on the wire name.
///
/// So the rule is now about content rather than length: a group survives if
/// anything alphanumeric is left in it.
fn strip_brackets(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut depth = 0usize;
    let mut bracket_content = String::new();
    for c in s.chars() {
        match c {
            '[' => {
                if depth == 0 {
                    bracket_content.clear();
                } else {
                    bracket_content.push(c);
                }
                depth += 1;
            }
            ']' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    let trimmed = bracket_content.trim();
                    if trimmed.chars().any(char::is_alphanumeric) {
                        result.push('[');
                        result.push_str(trimmed);
                        result.push(']');
                    }
                } else {
                    bracket_content.push(c);
                }
            }
            _ => {
                if depth > 0 {
                    bracket_content.push(c);
                } else {
                    result.push(c);
                }
            }
        }
    }
    if depth > 0 {
        result.push('[');
        result.push_str(&bracket_content);
    }
    result
}

fn title_case(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut capitalize_next = true;
    for c in s.chars() {
        if c.is_alphabetic() {
            if capitalize_next {
                result.extend(c.to_uppercase());
                capitalize_next = false;
            } else {
                result.push(c);
            }
        } else {
            result.push(c);
            if c != '\'' {
                capitalize_next = !c.is_alphanumeric();
            }
        }
    }
    result
}

fn collapse_spaces(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut last_was_space = true;
    for c in s.chars() {
        if c == ' ' {
            if !last_was_space {
                result.push(' ');
            }
            last_was_space = true;
        } else {
            result.push(c);
            last_was_space = false;
        }
    }
    result.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_cleanup() -> Vec<String> {
        parse_cleanup_strings(DEFAULT_CLEANUP_STRINGS)
    }

    /// A release tag in brackets is part of what the file *is*, and the display
    /// name is what the results list shows, sorts on, and text-filters against.
    /// Dropping every group over three characters meant a portable build looked
    /// exactly like the ordinary one beside it, and searching the results for
    /// the tag found nothing — which is what a user reported as "Ember hides
    /// the files with brackets in the name".
    #[test]
    fn a_bracketed_release_tag_survives_cleanup() {
        let cleanup = default_cleanup();
        for (raw, expected) in [
            (
                "Grisu Some App v1.2 [PORTABLE].rar",
                "Grisu Some App V1.2 [PORTABLE].rar",
            ),
            ("[PORTABLE] Grisu Some App.rar", "[PORTABLE] Grisu Some App.rar"),
            ("Album [2024] [FLAC].zip", "Album [2024] [FLAC].zip"),
            // Short tags kept before and still kept now.
            ("Movie [HD].mkv", "Movie [HD].mkv"),
        ] {
            assert_eq!(cleanup_filename(raw, &cleanup), expected, "cleaning {raw:?}");
        }
    }

    /// The reason the stripping exists: the pass above removes the configured
    /// advertising strings, and this clears the empty brackets they leave.
    #[test]
    fn a_bracketed_advert_is_still_removed() {
        let cleanup = default_cleanup();
        for (raw, expected) in [
            ("[www.sharelive.net] Movie.avi", "Movie.avi"),
            ("Movie [powered by www.example.com].avi", "Movie [By Example].avi"),
            // Nothing alphanumeric left to say, so the group goes.
            ("Movie [ - ].avi", "Movie.avi"),
            ("Movie [].avi", "Movie.avi"),
        ] {
            assert_eq!(cleanup_filename(raw, &cleanup), expected, "cleaning {raw:?}");
        }
    }

    /// Brackets are keyword separators on both sides of the wire, so searching
    /// for a bracketed tag is the same search as the bare word. The query path
    /// was never the problem; pinning it keeps a future "fix" from moving.
    #[test]
    fn a_bracketed_query_searches_the_same_word_as_a_bare_one() {
        let bracketed = crate::search::query::parse("[PORTABLE]").expect("parses");
        let bare = crate::search::query::parse("PORTABLE").expect("parses");
        assert_eq!(bracketed, bare);
        assert_eq!(bracketed.positive_terms(), vec!["portable".to_string()]);
        assert!(bracketed.matches("grisu some app v1.2 [portable].rar"));
    }

    #[test]
    fn test_basic_cleanup() {
        let result = cleanup_filename(
            "Great.Movie.2024.1080p.BluRay.x264-GROUP.mkv",
            &default_cleanup(),
        );
        assert_eq!(result, "Great Movie 2024 1080p BluRay X264-GROUP.mkv");
    }

    #[test]
    fn test_url_removal() {
        let result = cleanup_filename("Song_-_Artist_[www.site.com].mp3", &default_cleanup());
        assert!(!result.contains("www"));
        assert!(!result.contains("site"));
    }

    /// ".net" in "The.Network" is a dot between two words, not a web address.
    #[test]
    fn an_ordinary_title_keeps_its_letters() {
        for (raw, expected) in [
            ("The.Network.2010.avi", "The Network 2010.avi"),
            ("The.Dead.Zone.mkv", "The Dead Zone.mkv"),
            ("La.Casa.De.Papel.mkv", "La Casa De Papel.mkv"),
            ("Learning.ASP.NET.pdf", "Learning ASP NET.pdf"),
            ("ASP.NET Core.pdf", "ASP NET Core.pdf"),
            ("www.site.com.La.Casa.De.Papel.mkv", "Site La Casa De Papel.mkv"),
            ("The.Organization.Community.txt", "The Organization Community.txt"),
            ("Overpowered.2019.mkv", "Overpowered 2019.mkv"),
            // Still an address wherever one is written.
            ("www.site.com.The.Dead.Zone.avi", "Site The Dead Zone.avi"),
            ("The Dead Zone - site.net.avi", "The Dead Zone - Site.avi"),
            ("The Dead Zone (site.org).avi", "The Dead Zone (Site).avi"),
            ("Song shared by Someone.mp3", "Song By Someone.mp3"),
        ] {
            assert_eq!(cleanup_filename(raw, &default_cleanup()), expected, "cleaning {raw:?}");
        }
    }

    #[test]
    fn test_underscore_replacement() {
        let result = cleanup_filename("my_cool_file.txt", &default_cleanup());
        assert_eq!(result, "My Cool File.txt");
    }

    #[test]
    fn test_preserves_decimal() {
        let result = cleanup_filename("version.1.5.patch.zip", &default_cleanup());
        assert!(result.contains("1.5"));
    }

    #[test]
    fn cleanup_filename_strips_percent_encoded_bidi_controls() {
        let cleanup = default_cleanup();
        for raw in [
            "Holiday%E2%80%AEgpj.exe",
            "Holiday%e2%80%aegpj.exe",
            "Holiday%E2%81%A7gpj%E2%81%A9.exe",
            "Holiday%E2%80%8Bgpj%EF%BB%BF.exe",
        ] {
            let result = cleanup_filename(raw, &cleanup);
            assert!(
                !result.chars().any(crate::security::is_invisible_or_bidi_control_pub),
                "{raw:?} -> {result:?} still contains an invisible/bidi control"
            );
            assert!(result.ends_with(".exe"), "{raw:?} -> {result:?}");
        }
        assert_eq!(
            cleanup_filename("Holiday%E2%80%AEgpj.exe", &cleanup),
            "Holidaygpj.exe"
        );
    }

    #[test]
    fn cleanup_filename_strips_bidi_controls_in_extension() {
        let result = cleanup_filename("Holiday.ex\u{202E}e", &default_cleanup());
        assert_eq!(result, "Holiday.exe");
    }

    #[test]
    fn test_strip_comment_urls() {
        let comment = "Great file! Download more at http://spam.com thanks";
        let result = strip_comment_urls(comment);
        assert!(!result.contains("http://"));
        assert!(!result.contains("spam.com"));
    }

    #[test]
    fn test_empty_filename() {
        assert_eq!(cleanup_filename("", &default_cleanup()), "");
    }

    #[test]
    fn test_short_bracket_kept() {
        let result = cleanup_filename("Song [HD] remix.mp3", &default_cleanup());
        assert!(result.contains("[HD]"));
    }

    #[test]
    fn test_cascading_pattern_removal_matches_naive_fixpoint() {
        // Removing one match can make the chars on either side
        // adjacent, forming a *new* match — verify the stack-based
        // single pass still finds cascaded matches, e.g. "aa" applied
        // to "aaaa" must fully collapse (a naive single left-to-right
        // greedy scan without cascading would stop early and leave
        // "aa" remnants when the removal boundaries don't align this
        // way, e.g. patterns overlapping at odd offsets).
        let chars: Vec<char> = "aaaa".chars().collect();
        let result: String = remove_all_case_insensitive(&chars, "aa")
            .into_iter()
            .collect();
        assert_eq!(result, "");

        let chars: Vec<char> = "aabb".chars().collect();
        let result: String = remove_all_case_insensitive(&chars, "ab")
            .into_iter()
            .collect();
        assert_eq!(result, "");
    }

    #[test]
    fn test_many_repeated_patterns_still_fully_removed() {
        // Regression test for the O(N^2) blowup (C3): a filename
        // stuffed with thousands of repeated cleanup-pattern instances
        // used to make `cleanup_filename` quadratic in length. This
        // both checks correctness (every instance is still removed)
        // and, since the test suite has an overall timeout, implicitly
        // guards against the quadratic behaviour regressing.
        let stem = "www.".repeat(5000);
        let name = format!("{stem}real_title.mp3");
        let result = cleanup_filename(&name, &default_cleanup());
        assert!(!result.to_lowercase().contains("www"));
        assert!(result.contains("Real Title"));
    }

    #[test]
    fn a_char_whose_lowercase_is_longer_does_not_switch_cleanup_off() {
        let cleanup = default_cleanup();
        assert_eq!(
            cleanup_filename("İstanbul [www.sharelive.net].avi", &cleanup),
            "İstanbul.avi"
        );
        assert_eq!(
            cleanup_filename("WWW.Site.COM İzmir.mp3", &cleanup),
            "Site İzmir.mp3"
        );
        let result = strip_comment_urls("İyi dosya http://spam.example thanks");
        assert_eq!(result, "İyi dosya thanks");
        // Matching is still case-blind across the rest of the name.
        let chars: Vec<char> = "xİSHAREDy".chars().collect();
        let kept: String = remove_all_case_insensitive(&chars, "shared").into_iter().collect();
        assert_eq!(kept, "xİy");
    }

    #[test]
    fn test_strip_comment_urls_many_tokens() {
        // Many separate short URL-like tokens in a row — regression
        // test for the same O(N^2) blowup class in
        // `strip_comment_urls`.
        let mut comment = String::new();
        for i in 0..5000 {
            comment.push_str(&format!("www.spam{i}.com "));
        }
        comment.push_str("this part should survive");
        let result = strip_comment_urls(&comment);
        assert!(!result.to_lowercase().contains("www"));
        assert!(result.contains("this part should survive"));
    }
}
