//! User-facing search-query parsing (boolean keyword grammar).
//!
//! eMule/eD2k searches support a boolean keyword grammar: implicit AND between
//! adjacent words, explicit `AND` / `OR` / `NOT`, a leading `-` for negation,
//! `"quoted phrases"`, and parentheses for grouping. Historically Ember only
//! ever built a flat AND-tree of a query's keywords, so `matrix OR reloaded`
//! or `movie -cam` were treated as "must contain every word" — the opposite of
//! what the user meant. (The *inbound* parser already evaluates all of these
//! operators; only the outbound side was limited.)
//!
//! [`QueryExpr`] turns a raw query string into a boolean tree that can be
//! 1. serialized to the eD2k wire format ([`QueryExpr::to_wire_bytes`]) so the
//!    remote server / Kad node filters with the correct boolean semantics, and
//! 2. evaluated locally against a filename ([`QueryExpr::matches`]) so the Kad
//!    result set — which is only ever looked up by a single keyword hash — is
//!    narrowed to true matches on our side.
//!
//! An operator-free query is tokenized by
//! [`extract_query_keywords`](crate::network::kad::publish::extract_query_keywords)
//! and folded into a left-leaning AND-tree; the boolean parser only engages
//! when the query actually contains operators, quotes, parentheses, or a `-`
//! negation. Both paths use the eMule separator set and 3-byte minimum, so the
//! terms are the same words the publisher indexed the filename under.
//!
//! Note the query tokenizer, unlike the filename one, does **not** drop a
//! trailing three-character word. That rule exists to strip `.mkv` off a
//! filename; applied to a query it deleted the last word typed, so `linux mint
//! iso` searched for `linux AND mint` on every network at once — and the
//! boolean path never stripped, so quoting one word changed whether another
//! was searched at all.

use crate::network::kad::publish::{
    extract_query_keywords, is_kad_keyword_separator, kad_keyword_lowercase,
};

const MAX_QUERY_BYTES: usize = 16 * 1024;
const MAX_PARSE_DEPTH: usize = 64;

/// Longest run of one operator put on the wire as parsed. eMule writes a run
/// left-leaning, one level of nesting per operand, and its KAD nodes refuse a
/// search tree nested 24 levels deep (Ember's, 32); servers have limits of
/// their own. A longer run goes out as a balanced tree, which means the same
/// and nests only as deep as the log of its length.
const MAX_WIRE_CHAIN: usize = 8;

/// A parsed search query as a boolean tree of keyword terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryExpr {
    /// A single lowercased keyword (already eMule-tokenized, >= 3 bytes).
    Term(String),
    /// A word too short for any network to look up: the `2` of `Rocky 2`, the
    /// `ts` of `movie -ts`. Never sent and never a lookup key, only checked
    /// against the names that come back, where dropping it listed every Rocky
    /// and every TS copy. Always beside a `Term`: see [`parse`].
    Short(ShortWord),
    And(Box<QueryExpr>, Box<QueryExpr>),
    Or(Box<QueryExpr>, Box<QueryExpr>),
    /// `left AND NOT right` — eMule's binary NOT.
    Not(Box<QueryExpr>, Box<QueryExpr>),
}

impl QueryExpr {
    /// Serialize to the eD2k binary search-expression format
    /// (`CSearchExpr`): `0x00 <op>` operator nodes (op `0x00`=AND, `0x01`=OR,
    /// `0x02`=NOT) and `0x01 <u16 len> <bytes>` string leaves. A flat AND-tree
    /// of up to `MAX_WIRE_CHAIN` keywords is byte-identical to the output of
    /// [`build_search_expression`](crate::network::kad::messages::build_search_expression);
    /// a longer chain goes out balanced. Short words are left out.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32);
        if !self.has_short_words() {
            self.write_wire(&mut buf);
        } else if let Some(sent) = self.without_short_words() {
            sent.write_wire(&mut buf);
        }
        buf
    }

    /// Whether any word is too short to be looked up.
    pub fn has_short_words(&self) -> bool {
        match self {
            QueryExpr::Term(_) => false,
            QueryExpr::Short(_) => true,
            QueryExpr::And(l, r) | QueryExpr::Or(l, r) | QueryExpr::Not(l, r) => {
                l.has_short_words() || r.has_short_words()
            }
        }
    }

    /// Whether a word typed is too short to be looked up, leaving out the
    /// phrases, whose words are looked up all the same.
    pub fn has_unlooked_words(&self) -> bool {
        match self {
            QueryExpr::Term(_) => false,
            QueryExpr::Short(word) => word.phrase.is_empty(),
            QueryExpr::And(l, r) | QueryExpr::Or(l, r) | QueryExpr::Not(l, r) => {
                l.has_unlooked_words() || r.has_unlooked_words()
            }
        }
    }

    /// Whether any word a network can look up is left in it.
    fn has_terms(&self) -> bool {
        match self {
            QueryExpr::Term(_) => true,
            QueryExpr::Short(_) => false,
            QueryExpr::And(l, r) | QueryExpr::Or(l, r) => l.has_terms() || r.has_terms(),
            QueryExpr::Not(l, _) => l.has_terms(),
        }
    }

    /// What a network is asked: this without its short words, never narrower
    /// than the whole. `rocky (2 OR two)` is asked as `rocky`, and
    /// `movie -(cam ts)` as `movie`.
    pub fn without_short_words(&self) -> Option<QueryExpr> {
        match self {
            QueryExpr::Term(_) => Some(self.clone()),
            QueryExpr::Short(_) => None,
            QueryExpr::And(l, r) => match (l.without_short_words(), r.without_short_words()) {
                (Some(l), Some(r)) => Some(QueryExpr::And(Box::new(l), Box::new(r))),
                (one, other) => one.or(other),
            },
            QueryExpr::Or(l, r) => {
                let (l, r) = (l.without_short_words()?, r.without_short_words()?);
                Some(QueryExpr::Or(Box::new(l), Box::new(r)))
            }
            QueryExpr::Not(l, r) => {
                let left = l.without_short_words()?;
                Some(match r.excluded_without_short_words() {
                    Some(right) => QueryExpr::Not(Box::new(left), Box::new(right)),
                    None => left,
                })
            }
        }
    }

    /// The same for what a NOT excludes, which must never come out wider: a
    /// name holding both `cam` and `ts` cannot be asked for as one holding
    /// `cam`.
    fn excluded_without_short_words(&self) -> Option<QueryExpr> {
        match self {
            QueryExpr::Term(_) => Some(self.clone()),
            QueryExpr::Short(_) => None,
            QueryExpr::And(l, r) => {
                let (l, r) = (l.excluded_without_short_words()?, r.excluded_without_short_words()?);
                Some(QueryExpr::And(Box::new(l), Box::new(r)))
            }
            QueryExpr::Or(l, r) => {
                match (l.excluded_without_short_words(), r.excluded_without_short_words()) {
                    (Some(l), Some(r)) => Some(QueryExpr::Or(Box::new(l), Box::new(r))),
                    (one, other) => one.or(other),
                }
            }
            QueryExpr::Not(l, r) if !r.has_short_words() => {
                let left = l.excluded_without_short_words()?;
                Some(QueryExpr::Not(Box::new(left), r.clone()))
            }
            QueryExpr::Not(..) => None,
        }
    }

    /// Whether the short words of the query let `name` through, taking the
    /// rest of it as met. For rows a server returned, which has applied the
    /// rest itself by rules of its own.
    pub fn short_words_allow(&self, name: &str) -> bool {
        fn allow(expr: &QueryExpr, name: &str) -> bool {
            match expr {
                QueryExpr::Term(_) => true,
                QueryExpr::Short(word) => word.is_in(name),
                QueryExpr::And(l, r) => allow(l, name) && allow(r, name),
                // Sent without its short words, or not at all, so the server
                // has not told its sides apart.
                QueryExpr::Or(l, r) if expr.has_short_words() => l.matches(name) || r.matches(name),
                QueryExpr::Or(..) => true,
                QueryExpr::Not(l, r) => {
                    allow(l, name) && !(r.has_short_words() && r.matches_whole_words(name))
                }
            }
        }
        allow(self, &kad_keyword_lowercase(name))
    }

    /// This as something to search for, or `None` when nothing is left.
    ///
    /// Drops the short words that say too little to insist on
    /// ([`ShortWord::is_worth_requiring`]), and the side of an OR that no network can look up
    /// (`tv OR movie` is a search for `movie`) — unless `anchored`: beside a
    /// word every match has, as in `rocky (2 OR two)`, the names found by that
    /// word are checked for either. What is excluded is kept as it was typed.
    fn relaxed(self, anchored: bool) -> Option<QueryExpr> {
        match self {
            QueryExpr::Term(_) => Some(self),
            QueryExpr::Short(ref word) => word.is_worth_requiring().then_some(self),
            QueryExpr::And(l, r) => {
                let (left_anchor, right_anchor) =
                    (!l.required_terms().is_empty(), !r.required_terms().is_empty());
                match (l.relaxed(anchored || right_anchor), r.relaxed(anchored || left_anchor)) {
                    (Some(l), Some(r)) => Some(QueryExpr::And(Box::new(l), Box::new(r))),
                    (one, other) => one.or(other),
                }
            }
            QueryExpr::Or(l, r) => {
                if !anchored && l.has_terms() != r.has_terms() {
                    return if l.has_terms() { l.relaxed(false) } else { r.relaxed(false) };
                }
                // A side that asks for nothing is met by every name.
                let (l, r) = (l.relaxed(anchored)?, r.relaxed(anchored)?);
                Some(QueryExpr::Or(Box::new(l), Box::new(r)))
            }
            QueryExpr::Not(l, r) => {
                Some(QueryExpr::Not(Box::new(l.relaxed(anchored)?), r))
            }
        }
    }

    fn write_wire(&self, buf: &mut Vec<u8>) {
        if let QueryExpr::And(..) | QueryExpr::Or(..) = self {
            let operands = self.chain_operands();
            if operands.len() > MAX_WIRE_CHAIN {
                let op = if matches!(self, QueryExpr::And(..)) { 0x00 } else { 0x01 };
                Self::write_balanced(buf, op, &operands);
                return;
            }
        }
        if let QueryExpr::Not(..) = self {
            // One NOT per excluded word, the same nesting a long AND has.
            // `a NOT x NOT y` is `a NOT (x OR y)`, which goes out balanced.
            let (base, excluded) = self.not_chain();
            if excluded.len() > MAX_WIRE_CHAIN {
                buf.push(0x00);
                buf.push(0x02);
                base.write_wire(buf);
                Self::write_balanced(buf, 0x01, &excluded);
                return;
            }
        }
        match self {
            QueryExpr::Term(s) => {
                buf.push(0x01);
                // The wire length prefix is a u16, so a term whose UTF-8
                // encoding exceeds 65535 bytes would otherwise have its
                // length silently wrap (`bytes.len() as u16`), writing a
                // length prefix that doesn't match the bytes that follow
                // and desyncing the remote parser for the rest of the
                // expression. No realistic keyword approaches this size, so
                // truncate defensively at a valid UTF-8 boundary rather than
                // rejecting the whole query — this only ever engages for a
                // pathological single token.
                let mut end = s.len().min(u16::MAX as usize);
                while end > 0 && !s.is_char_boundary(end) {
                    end -= 1;
                }
                let bytes = &s.as_bytes()[..end];
                buf.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
                buf.extend_from_slice(bytes);
            }
            // `to_wire_bytes` has taken these out.
            QueryExpr::Short(_) => {}
            QueryExpr::And(l, r) => Self::write_op(buf, 0x00, l, r),
            QueryExpr::Or(l, r) => Self::write_op(buf, 0x01, l, r),
            QueryExpr::Not(l, r) => Self::write_op(buf, 0x02, l, r),
        }
    }

    fn write_op(buf: &mut Vec<u8>, op: u8, l: &QueryExpr, r: &QueryExpr) {
        buf.push(0x00);
        buf.push(op);
        l.write_wire(buf);
        r.write_wire(buf);
    }

    /// The operands of the run of this node's operator rooted here, in order:
    /// `a b c d` is one AND of four, however it is nested.
    fn chain_operands(&self) -> Vec<&QueryExpr> {
        let same_op = |node: &QueryExpr| {
            matches!(
                (self, node),
                (QueryExpr::And(..), QueryExpr::And(..)) | (QueryExpr::Or(..), QueryExpr::Or(..))
            )
        };
        let mut operands = Vec::new();
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                QueryExpr::And(l, r) | QueryExpr::Or(l, r) if same_op(node) => {
                    stack.push(r);
                    stack.push(l);
                }
                _ => operands.push(node),
            }
        }
        operands
    }

    /// What a run of NOTs rooted here subtracts from, and each thing it
    /// subtracts, in order.
    fn not_chain(&self) -> (&QueryExpr, Vec<&QueryExpr>) {
        let mut excluded = Vec::new();
        let mut node = self;
        while let QueryExpr::Not(left, right) = node {
            excluded.push(right.as_ref());
            node = left;
        }
        excluded.reverse();
        (node, excluded)
    }

    fn write_balanced(buf: &mut Vec<u8>, op: u8, operands: &[&QueryExpr]) {
        match operands {
            [] => {}
            [only] => only.write_wire(buf),
            _ => {
                let (left, right) = operands.split_at(operands.len().div_ceil(2));
                buf.push(0x00);
                buf.push(op);
                Self::write_balanced(buf, op, left);
                Self::write_balanced(buf, op, right);
            }
        }
    }

    /// Evaluate the expression against a *lowercased* haystack (typically a
    /// filename). AND/OR test substring presence, as eD2k servers do, so a
    /// result a server returned for a partial word is not thrown away here.
    /// NOT is "left present and right absent", where the excluded side has to
    /// be a whole word: `-cam` leaves "Camera" alone and `linux -arm` keeps
    /// "Swarm".
    pub fn matches(&self, haystack_lower: &str) -> bool {
        match self {
            QueryExpr::Term(s) => haystack_lower.contains(s.as_str()),
            QueryExpr::Short(word) => word.is_in(haystack_lower),
            QueryExpr::And(l, r) => l.matches(haystack_lower) && r.matches(haystack_lower),
            QueryExpr::Or(l, r) => l.matches(haystack_lower) || r.matches(haystack_lower),
            QueryExpr::Not(l, r) => {
                l.matches(haystack_lower) && !r.matches_whole_words(haystack_lower)
            }
        }
    }

    /// [`Self::matches`] with every term required to be a whole word of the
    /// haystack, split where the keyword tokenizer splits a filename.
    fn matches_whole_words(&self, haystack_lower: &str) -> bool {
        match self {
            QueryExpr::Term(s) => holds_whole_word(haystack_lower, s),
            QueryExpr::Short(word) => word.is_whole_word_of(haystack_lower),
            QueryExpr::And(l, r) => {
                l.matches_whole_words(haystack_lower) && r.matches_whole_words(haystack_lower)
            }
            QueryExpr::Or(l, r) => {
                l.matches_whole_words(haystack_lower) || r.matches_whole_words(haystack_lower)
            }
            QueryExpr::Not(l, r) => {
                l.matches_whole_words(haystack_lower) && !r.matches_whole_words(haystack_lower)
            }
        }
    }

    /// [`Self::matches`] against a file name, lowercased the way the terms
    /// were. `str::to_lowercase` differs on `İ` and word-final `Σ`, so a name
    /// lowercased with it never contained a term holding either.
    pub fn matches_name(&self, name: &str) -> bool {
        self.matches(&kad_keyword_lowercase(name))
    }

    /// Positive (non-negated) terms in first-occurrence order, de-duplicated.
    /// Used to pick the Kad lookup keyword and to seed the spam scorer; negated
    /// terms are intentionally excluded so we never look up / score on a term
    /// the user asked to exclude.
    pub fn positive_terms(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.collect_positive(&mut out);
        let mut seen = std::collections::HashSet::new();
        out.retain(|t| seen.insert(t.clone()));
        out
    }

    /// Terms every match must contain. A DHT lookup on one of these finds
    /// every matching file; a lookup on a term from one side of an OR misses
    /// the files that match through the other side.
    pub fn required_terms(&self) -> Vec<String> {
        match self {
            QueryExpr::Term(s) => vec![s.clone()],
            QueryExpr::Short(_) => Vec::new(),
            QueryExpr::And(l, r) => {
                let mut out = l.required_terms();
                for term in r.required_terms() {
                    if !out.contains(&term) {
                        out.push(term);
                    }
                }
                out
            }
            QueryExpr::Or(l, r) => {
                let right = r.required_terms();
                l.required_terms()
                    .into_iter()
                    .filter(|term| right.contains(term))
                    .collect()
            }
            QueryExpr::Not(l, _r) => l.required_terms(),
        }
    }

    fn collect_positive(&self, out: &mut Vec<String>) {
        match self {
            QueryExpr::Term(s) => out.push(s.clone()),
            QueryExpr::Short(_) => {}
            QueryExpr::And(l, r) | QueryExpr::Or(l, r) => {
                l.collect_positive(out);
                r.collect_positive(out);
            }
            QueryExpr::Not(l, _r) => l.collect_positive(out),
        }
    }

    /// True when this is a single bare keyword with no boolean structure. The
    /// Ember keyword rows (`network::ember_search`) are matched against such a
    /// query by its keyword alone, without the tree.
    pub fn is_trivial(&self) -> bool {
        matches!(self, QueryExpr::Term(_))
    }

    /// True if the tree contains an OR node (eMule Kad strip is AND-only).
    pub fn contains_or(&self) -> bool {
        match self {
            QueryExpr::Or(_, _) => true,
            QueryExpr::And(l, r) | QueryExpr::Not(l, r) => l.contains_or() || r.contains_or(),
            QueryExpr::Term(_) | QueryExpr::Short(_) => false,
        }
    }

    /// True if the tree contains a NOT node.
    pub fn contains_not(&self) -> bool {
        match self {
            QueryExpr::Not(_, _) => true,
            QueryExpr::And(l, r) | QueryExpr::Or(l, r) => l.contains_not() || r.contains_not(),
            QueryExpr::Term(_) | QueryExpr::Short(_) => false,
        }
    }

    /// True when any term is a directive the eD2k server resolves itself
    /// (`related::<hash>` / `ed2k::<hash>`).
    ///
    /// Such a query is a question only a server can answer, so the keyword
    /// DHTs are left out of it (see `network::search_legs`). Both look a
    /// keyword up by its MD4, and the MD4 of the string `ed2k::<hash>` is a
    /// key no publisher has ever written — those legs would spend a search
    /// slot walking to nothing while the server answers correctly. eMule's own
    /// "Search Related Files" is server-side for the same reason; this is what
    /// makes a directive the user typed or pasted behave the same way.
    pub fn contains_server_directive(&self) -> bool {
        match self {
            QueryExpr::Term(s) => is_server_directive(s),
            QueryExpr::Short(_) => false,
            QueryExpr::And(l, r) | QueryExpr::Or(l, r) | QueryExpr::Not(l, r) => {
                l.contains_server_directive() || r.contains_server_directive()
            }
        }
    }

    /// The files this query names outright, when it is nothing but an
    /// `ed2k::<hash>` directive.
    ///
    /// Lets the local library answer a pasted hash by looking it up, rather
    /// than testing the directive text against filenames it cannot appear in —
    /// which could only ever report a file we do share as not shared.
    pub fn exact_file_hashes(&self) -> Option<Vec<String>> {
        match self {
            QueryExpr::Term(s) => ed2k_directive_hashes(s),
            _ => None,
        }
    }

    /// Remove every `Term` equal to `keyword` (case-sensitive; terms are already
    /// lowercased). Used for Kad AND-only restrictive trees: eMule strips the
    /// lookup keyword from the packet because the DHT target already selects
    /// that word. Returns `None` when nothing remains.
    pub fn without_term(&self, keyword: &str) -> Option<QueryExpr> {
        match self {
            QueryExpr::Term(s) => {
                if s == keyword {
                    None
                } else {
                    Some(QueryExpr::Term(s.clone()))
                }
            }
            QueryExpr::Short(_) => Some(self.clone()),
            QueryExpr::And(l, r) => match (l.without_term(keyword), r.without_term(keyword)) {
                (None, None) => None,
                (Some(x), None) | (None, Some(x)) => Some(x),
                (Some(a), Some(b)) => Some(QueryExpr::And(Box::new(a), Box::new(b))),
            },
            QueryExpr::Or(l, r) => {
                // OR trees are not stripped for Kad (eMule keeps the full tree).
                Some(QueryExpr::Or(
                    Box::new(l.as_ref().clone()),
                    Box::new(r.as_ref().clone()),
                ))
            }
            QueryExpr::Not(l, r) => Some(QueryExpr::Not(
                Box::new(l.as_ref().clone()),
                Box::new(r.as_ref().clone()),
            )),
        }
    }
}

/// Whether `word` is a whole word of a lowercased name, split where the keyword
/// tokenizer splits a filename.
pub(crate) fn holds_whole_word(name_lower: &str, word: &str) -> bool {
    name_lower.split(is_kad_keyword_separator).any(|part| part == word)
}

/// What only the names that come back can be checked for: a lowercased word
/// below the keyword minimum, and how names may write it, or a quoted phrase,
/// whose words a network finds in any order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortWord {
    word: String,
    /// What it was typed as part of, without the punctuation that split it
    /// (`10000` for the `10` of `10,000`), or empty when it stood alone.
    joined: String,
    /// The words of a phrase in their order, or empty for a single word.
    phrase: Vec<String>,
}

impl ShortWord {
    /// `quoted` as a phrase, or `None` when it is no more than one word.
    fn phrase(quoted: &str) -> Option<Self> {
        let phrase = phrase_words(&kad_keyword_lowercase(quoted));
        (phrase.len() > 1).then(|| Self { word: String::new(), joined: phrase.concat(), phrase })
    }

    /// Whether the words of the phrase follow each other in a lowercased name,
    /// or are run together in it as one.
    /// `cafe` is met by `café` there, as a server may have it.
    fn follows_in(&self, name_lower: &str) -> bool {
        self.runs_in(name_lower)
            || (!(name_lower.is_ascii() && self.joined.is_ascii())
                && self.spelled(fold_accents).runs_in(&fold_accents(name_lower)))
    }

    fn runs_in(&self, name_lower: &str) -> bool {
        let words = phrase_words(name_lower);
        // Chinese and Japanese have no spaces to end it at.
        let unspaced = self.joined.chars().any(|c| {
            matches!(c, '\u{3040}'..='\u{30ff}' | '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' | '\u{f900}'..='\u{faff}')
        });
        words.windows(self.phrase.len()).any(|run| run == self.phrase)
            || words.iter().any(|word| *word == self.joined || (unspaced && word.contains(&self.joined)))
    }

    /// This with its spellings put through `spell`.
    pub(crate) fn spelled(&self, spell: impl Fn(&str) -> String) -> Self {
        Self {
            word: spell(&self.word),
            joined: spell(&self.joined),
            phrase: self.phrase.iter().map(|word| spell(word)).collect(),
        }
    }

    /// Whether to insist on it in a search. Only on a number, which is what
    /// tells one film, season or version from the next. Names write short words
    /// of letters in every way there is (`AC/DC` and `ACDC`, `feat.` for
    /// `ft`) or leave them out, and a file hidden over one is worse than one
    /// too many listed.
    fn is_worth_requiring(&self) -> bool {
        // The Roman numbers that cannot be anything else; `vi`, `v` and `x` can.
        !self.phrase.is_empty()
            || self.word.chars().any(char::is_numeric) || matches!(self.word.as_str(), "ii" | "iv" | "ix")
    }

    /// Whether a lowercased name holds it standing on its own: not between more
    /// letters or more digits. `2` is in `rocky2`, `rocky 02` and `rocky ii`
    /// but not in `1962`, nor in the `mp4` a name ends in.
    ///
    /// A `1` is also taken as met by a name with no such number at all: the
    /// first film of a series is seldom called one.
    pub(crate) fn is_in(&self, name_lower: &str) -> bool {
        if !self.phrase.is_empty() {
            return self.follows_in(name_lower);
        }
        // Unless the extension is what was typed, as in `office 7z`.
        let only_digits = self.word.chars().all(char::is_numeric);
        let name = without_leading_zeros(if only_digits { without_numbered_extension(name_lower) } else { name_lower });
        let word = without_leading_zeros(&self.word);
        stands_in(&name, &word)
            || (word == "1" && !holds_small_number(&name))
            || stands_in(&name, &without_leading_zeros(&self.joined))
            || ROMAN_NUMBERS.iter().any(|&(number, roman)| {
                (word == number && holds_whole_word(&name, roman))
                    || (word == roman && stands_in(&name, number))
            })
    }

    /// Whether it is a whole word of a lowercased name, as it was typed: what
    /// an exclusion goes by.
    pub(crate) fn is_whole_word_of(&self, name_lower: &str) -> bool {
        if !self.phrase.is_empty() {
            return self.follows_in(name_lower);
        }
        name_lower
            .split(is_kad_keyword_separator)
            .any(|part| part == self.word || trim_punctuation(part) == self.word)
    }
}

/// The numbers sequels are as often written in Roman. Not 1: an `i` is a word.
const ROMAN_NUMBERS: &[(&str, &str)] = &[
    ("2", "ii"), ("3", "iii"), ("4", "iv"), ("5", "v"), ("6", "vi"),
    ("7", "vii"), ("8", "viii"), ("9", "ix"), ("10", "x"),
];

/// Whether a name has a number of one or two digits, or a Roman one that is not
/// also a letter: what a sequel, a season or a volume is told by. Those after
/// the year are about the copy (`10bit`, `AAC2.0`).
fn holds_small_number(name: &str) -> bool {
    let is_year = |digits: &&str| digits.len() == 4 && (digits.starts_with("19") || digits.starts_with("20"));
    name.split(|c: char| !c.is_ascii_digit())
        .take_while(|digits| !is_year(digits))
        .any(|digits| matches!(digits.len(), 1 | 2))
        || ROMAN_NUMBERS.iter().any(|&(_, roman)| roman.len() > 1 && holds_whole_word(name, roman))
}

/// `name` without an extension that has a number in it, which would answer to
/// that number in every name: `rocky 4` listed every `.mp4`.
fn without_numbered_extension(name: &str) -> &str {
    const NUMBERED: &[&str] = &[
        "3g2", "3gp", "7z", "ac3", "bz2", "f4v", "m1v", "m2ts", "m2v", "m3u", "m3u8", "m4a", "m4b", "m4p", "m4v",
        "mk3d", "mp2", "mp3", "mp4",
    ];
    match name.rsplit_once('.') {
        Some((stem, extension)) if NUMBERED.contains(&extension) => stem,
        _ => name,
    }
}

/// `text` with `s01e02` as `s1e2`, so a number is itself however padded.
fn without_leading_zeros(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_number = false;
    while let Some(c) = chars.next() {
        let padding = c == '0' && !in_number && chars.peek().is_some_and(char::is_ascii_digit);
        if !padding {
            in_number = c.is_ascii_digit();
            out.push(c);
        }
    }
    out
}

/// The words of lowercased text as a phrase compares them: without the marks
/// around them, and numbers however padded.
fn phrase_words(lower: &str) -> Vec<String> {
    lower
        .split(|c: char| is_kad_keyword_separator(c) || c.is_whitespace())
        .map(trim_punctuation)
        .filter(|word| !word.is_empty())
        .map(without_leading_zeros)
        .collect()
}

/// `word` without the marks around it: the `1` of `#1`.
fn trim_punctuation(word: &str) -> &str {
    word.trim_matches(|c: char| !c.is_alphanumeric())
}

/// Whether `word` is in `name` without running on into more of the same.
/// Chinese, Japanese and Korean are written up against Latin words, so a change
/// between the two is an end as well.
fn stands_in(name: &str, word: &str) -> bool {
    let is_cjk = |c: char| matches!(c, '\u{2e80}'..='\u{9fff}' | '\u{ac00}'..='\u{d7af}' | '\u{f900}'..='\u{faff}' | '\u{20000}'..='\u{3ffff}');
    let runs_on = |a: Option<char>, b: Option<char>| match (a, b) {
        (Some(a), Some(b)) => {
            (a.is_alphabetic() && b.is_alphabetic() && is_cjk(a) == is_cjk(b))
                || (a.is_numeric() && b.is_numeric())
        }
        _ => false,
    };
    !word.is_empty()
        && name.match_indices(word).any(|(at, _)| {
            let before = name[..at].chars().next_back();
            let after = name[at + word.len()..].chars().next();
            !runs_on(before, word.chars().next()) && !runs_on(word.chars().next_back(), after)
        })
}

/// The words of `raw` below the keyword minimum, each once. Punctuation on its
/// own (`&`) is not a word.
fn short_words(raw: &str) -> Vec<QueryExpr> {
    if is_server_directive(raw) {
        return Vec::new();
    }
    let mut words: Vec<ShortWord> = Vec::new();
    for typed in raw.split_whitespace() {
        let parts: Vec<&str> = typed.split(is_kad_keyword_separator).filter(|p| !p.is_empty()).collect();
        for part in &parts {
            if part.len() >= 3 || !part.chars().any(char::is_alphanumeric) {
                continue;
            }
            let trimmed = trim_punctuation(part);
            // `#1` is a 1, but the mark is all that makes `c#` a word.
            let word = if trimmed.chars().any(char::is_numeric) { trimmed } else { part };
            let word = ShortWord {
                word: kad_keyword_lowercase(word),
                joined: if parts.len() > 1 { kad_keyword_lowercase(&parts.concat()) } else { String::new() },
                phrase: Vec::new(),
            };
            if !words.contains(&word) {
                words.push(word);
            }
        }
    }
    words.into_iter().map(QueryExpr::Short).collect()
}

/// Positive keyword terms for spam scoring / learning, matching the network
/// search path. Empty when the query does not parse to any positive term.
pub fn positive_terms_from_query(query: &str) -> Vec<String> {
    parse(query.trim())
        .map(|e| e.positive_terms())
        .unwrap_or_default()
}

/// Whether `name` contains at least one of `terms` as a substring, lowercased
/// the way the terms were. An empty `terms` accepts every name.
pub fn name_contains_any_term(name: &str, terms: &[String]) -> bool {
    if terms.is_empty() {
        return true;
    }
    let plain = kad_keyword_lowercase(name);
    if terms.iter().any(|term| plain.contains(term.as_str())) {
        return true;
    }
    if name.is_ascii() && terms.iter().all(|term| term.is_ascii()) {
        return false;
    }
    // A server may match `cafe` to `café`, or upper case beyond its table.
    let name = fold_accents(name);
    terms.iter().any(|term| name.contains(&fold_accents(term)))
}

/// `text` in lower case and without its accents.
fn fold_accents(text: &str) -> String {
    icu_normalizer::DecomposingNormalizerBorrowed::new_nfkd()
        .normalize(text)
        .chars()
        .filter(|c| !matches!(c, '\u{300}'..='\u{36f}'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Whether [`name_contains_any_term`] can tell a server's answer to `term` from
/// one to something else. Not for a Latin letter that is no plain one with an
/// accent (`ß`, `ø`), which every server spells out in its own way.
pub fn term_is_comparable(term: &str) -> bool {
    fold_accents(term).chars().all(|c| {
        c.is_ascii() || !matches!(c, '\u{80}'..='\u{24f}' | '\u{1e00}'..='\u{1eff}')
    })
}

/// Parse a raw user query into a [`QueryExpr`], or `None` when it yields no
/// usable keyword (e.g. only sub-3-byte words). Operator-free queries are
/// tokenized exactly like [`extract_keywords`] for full backward compatibility.
/// Words below that minimum come along as [`QueryExpr::Short`], but only beside
/// one that can be looked up.
pub fn parse(query: &str) -> Option<QueryExpr> {
    let query = clamp_query(query);
    // A whole query that is nothing but a server directive is the common case
    // — it is what eMule's "Search Related Files" is a shortcut for, and what
    // a user pastes — and the operator-free path below tokenizes through the
    // Kad publisher's splitter, which knows nothing about directives. Catch it
    // here; `tokenize_term` handles one that appears alongside operators.
    if let Some(term) = server_directive(query.trim()) {
        return Some(QueryExpr::Term(term));
    }
    if !has_operators(query) {
        let mut words: Vec<QueryExpr> =
            extract_query_keywords(query).into_iter().map(QueryExpr::Term).collect();
        if words.is_empty() {
            return None;
        }
        words.extend(short_words(query));
        return fold_and(words)?.relaxed(false);
    }

    let toks = lex(query);
    let mut parser = Parser {
        toks,
        pos: 0,
        dropped_exclusion: false,
    };
    // A `)` with no `(` to close ends `parse_or`; skip it and carry on, or
    // everything after it was dropped (`movie (2019)) 1080p` lost `1080p`).
    let mut parts = Vec::new();
    let mut shorts = Vec::new();
    let mut exclusions = Vec::new();
    loop {
        match parser.parse_or(0) {
            Some(Clause::Search(expr)) => parts.push(expr),
            Some(Clause::Short(expr)) => shorts.push(expr),
            Some(Clause::Exclude(excluded)) => exclusions.extend(excluded),
            None => {}
        }
        if !matches!(parser.peek(), Some(Tok::RParen)) {
            break;
        }
        parser.advance();
    }
    if !parts.is_empty() {
        parts.extend(shorts);
        return apply_exclusions(fold_and(parts)?, exclusions).relaxed(false);
    }
    // The plain tokenizer below cannot tell a negated word from any other, so
    // it would search for exactly the term the user asked to exclude.
    if parser.dropped_exclusion {
        return None;
    }
    // Nothing anywhere in the query to subtract from (e.g. just "-foo"), so
    // search for the negated terms rather than "everything except" them.
    if let Some(expr) = fold_and(exclusions).filter(QueryExpr::has_terms) {
        return expr.relaxed(false);
    }

    // The boolean parse produced nothing usable (e.g. every term was too
    // short). Fall back to the plain tokenizer so the query still searches.
    fold_and(
        fallback_keywords(query)
            .into_iter()
            .map(QueryExpr::Term)
            .collect(),
    )
}

/// [`extract_query_keywords`] over the words the user asked for: not the
/// operator words, which the parser consumed as operators (`ab AND cd` must
/// not become a search for "and"), and not what a `-` or `NOT` excludes,
/// which would become a search for exactly that.
fn fallback_keywords(query: &str) -> Vec<String> {
    let toks = lex(query);
    let mut words: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        match &toks[i] {
            Tok::Not => {
                i = skip_operand(&toks, i + 1);
                continue;
            }
            Tok::Word(w) | Tok::Phrase(w) => words.push(w),
            Tok::LParen | Tok::RParen | Tok::And | Tok::Or => {}
        }
        i += 1;
    }
    extract_query_keywords(&words.join(" "))
}

/// The index just past the operand starting at `i`: one word or phrase, a
/// whole parenthesised group, or a negated one of those.
fn skip_operand(toks: &[Tok], mut i: usize) -> usize {
    while matches!(toks.get(i), Some(Tok::Not)) {
        i += 1;
    }
    match toks.get(i) {
        Some(Tok::LParen) => {
            let mut nested = 0usize;
            while let Some(tok) = toks.get(i) {
                i += 1;
                match tok {
                    Tok::LParen => nested += 1,
                    Tok::RParen => {
                        nested -= 1;
                        if nested == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            i
        }
        Some(_) => i + 1,
        None => i,
    }
}

fn clamp_query(query: &str) -> &str {
    if query.len() <= MAX_QUERY_BYTES {
        return query;
    }
    let mut end = MAX_QUERY_BYTES;
    while end > 0 && !query.is_char_boundary(end) {
        end -= 1;
    }
    &query[..end]
}

/// Whether `query` contains anything that needs the boolean parser. Plain
/// space-separated queries skip it entirely and go through [`extract_keywords`].
///
/// A server directive counts: the plain tokenizer splits on `:`, so
/// `related::<hash> video` would otherwise go out as `related` AND the hash
/// AND `video`.
fn has_operators(query: &str) -> bool {
    for raw in query.split_whitespace() {
        if raw.contains('(') || raw.contains(')') || raw.contains('"') {
            return true;
        }
        if raw.starts_with('-') && raw.len() > 1 {
            return true;
        }
        if is_operator_word(raw) || is_server_directive(raw) {
            return true;
        }
    }
    false
}

/// `AND`, `OR` and `NOT` as operators: upper-case only, as eMule's scanner
/// and the search box's syntax hint have them, so title words stay words:
/// `eminem not afraid` keeps "Not Afraid", and a related search for the title
/// `truth or dare` is not an OR.
fn is_operator_word(raw: &str) -> bool {
    matches!(raw, "AND" | "OR" | "NOT")
}

/// Fold a list of operands into a left-leaning AND chain
/// (`AND(AND(a, b), c)`), matching the wire layout the flat keyword path emits.
fn fold_and(mut nodes: Vec<QueryExpr>) -> Option<QueryExpr> {
    if nodes.is_empty() {
        return None;
    }
    let mut acc = nodes.remove(0);
    for node in nodes {
        acc = QueryExpr::And(Box::new(acc), Box::new(node));
    }
    Some(acc)
}

fn fold_or(mut nodes: Vec<QueryExpr>) -> Option<QueryExpr> {
    if nodes.is_empty() {
        return None;
    }
    let mut acc = nodes.remove(0);
    for node in nodes {
        acc = QueryExpr::Or(Box::new(acc), Box::new(node));
    }
    Some(acc)
}

fn apply_exclusions(expr: QueryExpr, exclusions: Vec<QueryExpr>) -> QueryExpr {
    exclusions.into_iter().fold(expr, |acc, excluded| {
        QueryExpr::Not(Box::new(acc), Box::new(excluded))
    })
}

/// What one parsed operand contributes to the query around it.
enum Clause {
    Search(QueryExpr),
    /// Words to look for, all of them too short for a network to look up.
    Short(QueryExpr),
    /// Only negated terms, as in the group of `movie (-cam -ts)`. Each is
    /// subtracted from whatever the enclosing AND searches for; read as
    /// positives they would search for exactly what the user left out.
    Exclude(Vec<QueryExpr>),
}

impl Clause {
    /// `expr` as what it is: something to look up, or only short words.
    fn of(expr: QueryExpr) -> Clause {
        if expr.has_terms() { Clause::Search(expr) } else { Clause::Short(expr) }
    }

    fn or(left: Clause, right: Clause) -> Clause {
        match (left, right) {
            (Clause::Search(l) | Clause::Short(l), Clause::Search(r) | Clause::Short(r)) => {
                Clause::of(QueryExpr::Or(Box::new(l), Box::new(r)))
            }
            // `a OR NOT b` has no form in eD2k's binary NOT, and as a filter it
            // matches nearly everything; keep the half that searches.
            (Clause::Search(s) | Clause::Short(s), Clause::Exclude(_))
            | (Clause::Exclude(_), Clause::Search(s) | Clause::Short(s)) => Clause::of(s),
            // NOT x OR NOT y is NOT (x AND y).
            (Clause::Exclude(l), Clause::Exclude(r)) => match (fold_or(l), fold_or(r)) {
                (Some(l), Some(r)) => {
                    Clause::Exclude(vec![QueryExpr::And(Box::new(l), Box::new(r))])
                }
                (Some(x), None) | (None, Some(x)) => Clause::Exclude(vec![x]),
                (None, None) => Clause::Exclude(Vec::new()),
            },
        }
    }
}

/// Split a raw word/phrase into eMule keyword tokens: the publisher's own
/// splitter, minus the trailing-extension strip, which only makes sense for an
/// entire filename. De-duplication is per term rather than per query, which
/// changes the shape of the tree a repeated word builds but not the set of
/// keywords it searches.
fn tokenize_term(raw: &str) -> Vec<String> {
    if let Some(term) = server_directive(raw) {
        return vec![term];
    }
    // The same splitter the publisher indexes filenames with, which is the only
    // way a term can hash to a key somebody actually wrote.
    //
    // This used to have a separator set and a lowercaser of its own, and both
    // were wrong in exactly the ways `publish.rs` documents at length. Its
    // separator set ended in `c.is_whitespace()`, which matches `U+00A0` — the
    // no-break space `INV_KAD_KEYWORD_CHARS` deliberately excludes, so a file
    // published under `alpha\u{A0}beta` was searched for as `alpha` AND `beta`.
    // And it lowercased with `str::to_lowercase`, which is full Unicode
    // lowercasing rather than eMule's 1:1 map: word-final `Σ` became `ς` instead
    // of `σ`, so `"ΟΔΟΣ"` hashed a key no publisher has ever written.
    //
    // Neither reached the plain-keyword path, which has always gone through
    // this function — so the bug only bit a query that also contained an
    // operator, a quote, a bracket or a leading `-`. Quoting a word was enough
    // to make the search return nothing.
    extract_query_keywords(raw)
}

/// A term the eD2k server interprets itself rather than matching against
/// filenames: `related::<hash>` (files commonly shared alongside that hash) and
/// `ed2k::<hash>` (that exact file), both optionally naming a size as
/// `related:<size>:<hash>`, and both accepting several hashes.
///
/// These have to survive tokenization whole. `:` is in our separator set, so
/// `related::<hash>` would otherwise come apart into `related` AND the hash and
/// go out as an ordinary filename search that matches nothing — which is how a
/// directive typed into the search box, or a related search built anywhere that
/// routes through this parser, turns silently into a search for nothing.
///
/// eMule keeps them whole by counting `:` as an ordinary keyword character
/// (`Scanner.l`: `keywordchar` is `[^ \"()<>=]`), and its own scanner comment
/// says so outright — "`ed2k::<hash>` is to be handled as any other string
/// term". Its "Search Related Files" menu item is documented as nothing more
/// than a shortcut for typing `related::<hash>` into the search field, and
/// aMule documents the same syntax for users, so this is the form servers
/// actually implement.
///
/// The hash is upper-cased to match the form eMule's own menu item generates
/// (`md4str` uses an upper-case alphabet), since a server free to compare the
/// hex as text rather than parse it would only ever have been tested against
/// that.
/// One parsed server directive: which one it is, and the files it names.
struct ServerDirective<'a> {
    /// `related` or `ed2k`, lower-cased.
    name: String,
    /// The file-size field, empty for the `related::<hash>` form.
    size: &'a str,
    /// Upper-case MD4 hex, in the order written.
    hashes: Vec<String>,
}

fn parse_server_directive(raw: &str) -> Option<ServerDirective<'_>> {
    let (name, rest) = raw
        .split_once(':')
        .map(|(head, rest)| (head.to_ascii_lowercase(), rest))?;
    if name != "related" && name != "ed2k" {
        return None;
    }
    // `related::<hash>` leaves the size field empty; `related:<size>:<hash>`
    // fills it. Anything else is a word that merely began with "ed2k:".
    let mut fields = rest.split(':');
    let size = fields.next()?;
    if !size.is_empty() && !size.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    // Each additional hash arrives as `::<hash>`, so the fields between them
    // are empty — that second colon is a separator, not a field.
    let hashes: Vec<String> = fields
        .filter(|f| !f.is_empty())
        .map(|h| h.to_ascii_uppercase())
        .collect();
    if hashes.is_empty() || !hashes.iter().all(|h| is_md4_hex(h)) {
        return None;
    }
    Some(ServerDirective { name, size, hashes })
}

fn server_directive(raw: &str) -> Option<String> {
    let directive = parse_server_directive(raw)?;
    // Rebuilt in the exact shape eMule writes: `related::H1::H2`, or
    // `related:<size>:<hash>` where a size is given.
    let mut term = directive.name;
    let mut rest = directive.hashes.as_slice();
    if !directive.size.is_empty() {
        term.push(':');
        term.push_str(directive.size);
        term.push(':');
        term.push_str(&directive.hashes[0]);
        rest = &directive.hashes[1..];
    }
    for hash in rest {
        term.push_str("::");
        term.push_str(hash);
    }
    Some(term)
}

/// Whether `term` is a directive the eD2k server resolves from its own index
/// rather than a word to match against filenames.
pub fn is_server_directive(term: &str) -> bool {
    parse_server_directive(term).is_some()
}

/// The files an `ed2k::<hash>` directive names, as upper-case MD4 hex.
///
/// `None` for anything else, `related::<hash>` included: that one asks what is
/// shared *alongside* those hashes, which is a question about the server's
/// index rather than a set of files to look up.
pub fn ed2k_directive_hashes(term: &str) -> Option<Vec<String>> {
    let directive = parse_server_directive(term)?;
    (directive.name == "ed2k").then_some(directive.hashes)
}

fn is_md4_hex(hash: &str) -> bool {
    hash.len() == 32 && hash.chars().all(|c| c.is_ascii_hexdigit())
}

enum Tok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Word(String),
    Phrase(String),
}

fn lex(query: &str) -> Vec<Tok> {
    let chars: Vec<char> = query.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            '"' => {
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != '"' {
                    i += 1;
                }
                let phrase: String = chars[start..i].iter().collect();
                if i < chars.len() {
                    i += 1; // consume closing quote
                }
                toks.push(Tok::Phrase(phrase));
            }
            '-' => {
                // A '-' at a token boundary is negation; consume just the dash
                // so the following run becomes the negated primary. A dash
                // standing alone, as in `Pink Floyd - The Wall (1979)`, is a
                // separator: `has_operators` already reads it so, and taken as
                // NOT it excluded the very file being searched for. So is one
                // right after a bracket or a quote, as in the pasted name
                // `Movie (2019)-1080p`.
                let begins = i == 0 || chars[i - 1].is_whitespace() || chars[i - 1] == '(';
                if begins && chars.get(i + 1).is_some_and(|next| !next.is_whitespace()) {
                    toks.push(Tok::Not);
                }
                i += 1;
            }
            _ => {
                let start = i;
                while i < chars.len()
                    && !chars[i].is_whitespace()
                    && chars[i] != '('
                    && chars[i] != ')'
                    && chars[i] != '"'
                {
                    i += 1;
                }
                let raw: String = chars[start..i].iter().collect();
                // Case-sensitive; see `is_operator_word`.
                match raw.as_str() {
                    "AND" => toks.push(Tok::And),
                    "OR" => toks.push(Tok::Or),
                    "NOT" => toks.push(Tok::Not),
                    _ => toks.push(Tok::Word(raw)),
                }
            }
        }
    }
    toks
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    /// Set when a group's negated terms were discarded because every positive
    /// operand they excluded from tokenized to nothing.
    dropped_exclusion: bool,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn advance(&mut self) {
        self.pos += 1;
    }

    /// `or_expr := and_expr ( OR and_expr )*`
    fn parse_or(&mut self, depth: usize) -> Option<Clause> {
        let mut left = self.parse_and(depth);
        while matches!(self.peek(), Some(Tok::Or)) {
            self.advance();
            let right = self.parse_and(depth);
            left = match (left, right) {
                // `tv OR -sport`: the side that searches came to nothing, so
                // the exclusion has nothing to subtract from, and promoted
                // to a search it would find exactly what was left out.
                (Some(Clause::Exclude(_)), None | Some(Clause::Short(_)))
                | (None | Some(Clause::Short(_)), Some(Clause::Exclude(_))) => {
                    self.dropped_exclusion = true;
                    None
                }
                (Some(l), Some(r)) => Some(Clause::or(l, r)),
                (Some(x), None) | (None, Some(x)) => Some(x),
                (None, None) => None,
            };
        }
        left
    }

    /// `and_expr := ( NOT? primary )+` with implicit AND between primaries.
    fn parse_and(&mut self, depth: usize) -> Option<Clause> {
        let mut positives: Vec<QueryExpr> = Vec::new();
        let mut shorts: Vec<QueryExpr> = Vec::new();
        let mut negatives: Vec<QueryExpr> = Vec::new();
        let mut wrote_positive = false;
        loop {
            match self.peek() {
                None | Some(Tok::Or) | Some(Tok::RParen) => break,
                Some(Tok::And) => self.advance(),
                Some(Tok::Not) => {
                    self.advance();
                    match self.parse_primary(depth) {
                        Some(Clause::Search(p) | Clause::Short(p)) => negatives.push(p),
                        // NOT (NOT a AND NOT b) is a OR b.
                        Some(Clause::Exclude(excluded)) => match fold_or(excluded).map(Clause::of) {
                            Some(Clause::Search(p)) => positives.push(p),
                            Some(Clause::Short(p)) => shorts.push(p),
                            _ => {}
                        },
                        None => {}
                    }
                }
                Some(Tok::LParen) | Some(Tok::Word(_)) | Some(Tok::Phrase(_)) => {
                    match self.parse_primary(depth) {
                        Some(Clause::Search(p)) => {
                            wrote_positive = true;
                            positives.push(p);
                        }
                        Some(Clause::Short(p)) => {
                            wrote_positive = true;
                            shorts.push(p);
                        }
                        Some(Clause::Exclude(excluded)) => negatives.extend(excluded),
                        None => wrote_positive = true,
                    }
                }
            }
        }

        if !positives.is_empty() {
            positives.extend(shorts);
            return fold_and(positives).map(|acc| Clause::Search(apply_exclusions(acc, negatives)));
        }
        if negatives.is_empty() {
            return fold_and(shorts).map(Clause::Short);
        }
        if wrote_positive {
            // `tv -sport`: the user did name something to subtract from, it is
            // just too short to search for. Promoting the exclusion would
            // search for the very term they asked to leave out.
            self.dropped_exclusion = true;
            return None;
        }
        Some(Clause::Exclude(negatives))
    }

    /// `primary := '(' or_expr ')' | quoted | word`
    fn parse_primary(&mut self, depth: usize) -> Option<Clause> {
        match self.peek() {
            Some(Tok::LParen) => {
                self.advance();
                if depth >= MAX_PARSE_DEPTH {
                    self.skip_balanced_group();
                    return None;
                }
                let inner = self.parse_or(depth + 1);
                if matches!(self.peek(), Some(Tok::RParen)) {
                    self.advance();
                }
                inner
            }
            Some(tok @ (Tok::Word(raw) | Tok::Phrase(raw))) => {
                let phrase = matches!(tok, Tok::Phrase(_)) && !is_server_directive(raw);
                let raw = raw.clone();
                self.advance();
                let mut words: Vec<QueryExpr> =
                    tokenize_term(&raw).into_iter().map(QueryExpr::Term).collect();
                words.extend(short_words(&raw));
                if phrase && !words.is_empty() {
                    words.extend(ShortWord::phrase(&raw).map(QueryExpr::Short));
                }
                fold_and(words).map(Clause::of)
            }
            _ => None,
        }
    }

    fn skip_balanced_group(&mut self) {
        let mut nested = 1usize;
        while let Some(tok) = self.peek() {
            match tok {
                Tok::LParen => nested += 1,
                Tok::RParen => {
                    nested = nested.saturating_sub(1);
                    self.advance();
                    if nested == 0 {
                        break;
                    }
                    continue;
                }
                _ => {}
            }
            self.advance();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn term(s: &str) -> QueryExpr {
        QueryExpr::Term(s.to_string())
    }

    const HASH: &str = "AABBCCDDEEFF00112233445566778899";

    /// eMule's "Search Related Files" is documented as a shortcut for typing
    /// `related::<hash>` into the search box, and aMule documents the syntax
    /// for users, so it has to work typed as well as clicked. `:` being a
    /// keyword separator here meant it came apart into `related` AND the hash
    /// and went out as a filename search matching nothing.
    #[test]
    fn a_server_directive_stays_one_term() {
        assert_eq!(parse(&format!("related::{HASH}")), Some(term(&format!("related::{HASH}"))));
        assert_eq!(parse(&format!("ed2k::{HASH}")), Some(term(&format!("ed2k::{HASH}"))));
        // eMule: "related::<file hash> or related:<file size>:<file hash>".
        assert_eq!(
            parse(&format!("related:1234:{HASH}")),
            Some(term(&format!("related:1234:{HASH}")))
        );
        // Several hashes in one request (eserver 17.14 and later).
        assert_eq!(
            parse(&format!("related::{HASH}::{HASH}")),
            Some(term(&format!("related::{HASH}::{HASH}")))
        );
    }

    /// Upper-cased to match what eMule's own menu item puts on the wire
    /// (`md4str` uses an upper-case alphabet), since a server that compares the
    /// hex as text rather than parsing it would only have been tested on that.
    #[test]
    fn a_directive_hash_is_normalized_to_the_form_emule_sends() {
        assert_eq!(
            parse(&format!("RELATED::{}", HASH.to_lowercase())),
            Some(term(&format!("related::{HASH}")))
        );
    }

    /// A directive is only a directive when it really names hashes. Anything
    /// else keeps the ordinary tokenization, including an ed2k link — which the
    /// paste handler deals with, and which must not become one 100-byte term.
    #[test]
    fn near_misses_are_still_ordinary_keywords() {
        for query in [
            "related::not-a-hash",
            "related::aabbcc",
            "ed2k://|file|movie.mkv|734003200|AABBCCDDEEFF00112233445566778899|/",
            "relatedness::stuff",
            &format!("related:size:{HASH}"),
        ] {
            let parsed = parse(query).expect("still a usable keyword query");
            assert!(
                parsed.positive_terms().len() > 1 || !parsed.positive_terms()[0].contains("::"),
                "{query} should tokenize normally, got {:?}",
                parsed.positive_terms()
            );
        }
    }

    /// aMule documents combining a directive with other constraints, e.g.
    /// `related::<hash> AND Video`, so it has to survive the operator path too
    /// — that one tokenizes through `tokenize_term` rather than the flat
    /// splitter the whole-query check covers.
    #[test]
    fn a_directive_survives_alongside_operators() {
        let parsed = parse(&format!("related::{HASH} AND video")).expect("parses");
        assert_eq!(
            parsed.positive_terms(),
            vec![format!("related::{HASH}"), "video".to_string()]
        );
    }

    /// The keyword DHTs look a term up by its MD4, so they have to be able to
    /// tell a directive from a word: hashing `ed2k::<hash>` targets a key no
    /// publisher has ever written, and both legs would walk to nothing while
    /// the server answered correctly.
    #[test]
    fn a_directive_is_recognized_as_server_side() {
        let ed2k = parse(&format!("ed2k::{HASH}")).expect("parses");
        assert!(ed2k.contains_server_directive());
        assert_eq!(ed2k.exact_file_hashes(), Some(vec![HASH.to_string()]));

        let related = parse(&format!("related::{HASH}")).expect("parses");
        assert!(related.contains_server_directive());
        // `related::` asks what is shared alongside the hash — the server's
        // index to answer, not a file the library can look up.
        assert_eq!(related.exact_file_hashes(), None);

        let plain = parse("linux mint iso").expect("parses");
        assert!(!plain.contains_server_directive());
        assert_eq!(plain.exact_file_hashes(), None);

        // Alongside operators the directive is one term of a larger tree: the
        // query stays server-side, but it no longer names one exact file.
        let mixed = parse(&format!("ed2k::{HASH} AND video")).expect("parses");
        assert!(mixed.contains_server_directive());
        assert_eq!(mixed.exact_file_hashes(), None);
    }

    /// Mirror of the flat AND-tree the legacy path emits, for byte-compat checks.
    fn flat_wire(keywords: &[&str]) -> Vec<u8> {
        let nodes: Vec<QueryExpr> = keywords.iter().map(|k| term(k)).collect();
        fold_and(nodes).unwrap().to_wire_bytes()
    }

    #[test]
    fn plain_query_is_left_leaning_and_tree() {
        let expr = parse("the matrix reloaded").unwrap();
        assert_eq!(
            expr,
            QueryExpr::And(
                Box::new(QueryExpr::And(
                    Box::new(term("the")),
                    Box::new(term("matrix"))
                )),
                Box::new(term("reloaded"))
            )
        );
    }

    #[test]
    fn plain_query_wire_matches_flat_keyword_tree() {
        // The boolean path must not change the bytes for operator-free queries.
        let expr = parse("alpha bravo charlie").unwrap();
        assert_eq!(
            expr.to_wire_bytes(),
            flat_wire(&["alpha", "bravo", "charlie"])
        );
    }

    #[test]
    fn single_keyword_is_trivial() {
        let expr = parse("ubuntu").unwrap();
        assert_eq!(expr, term("ubuntu"));
        assert!(expr.is_trivial());
    }

    #[test]
    fn or_operator_builds_or_node() {
        let expr = parse("matrix OR reloaded").unwrap();
        assert_eq!(
            expr,
            QueryExpr::Or(Box::new(term("matrix")), Box::new(term("reloaded")))
        );
        assert!(!expr.is_trivial());
        assert!(expr.matches("the matrix 1999"));
        assert!(expr.matches("reloaded edition"));
        assert!(!expr.matches("unrelated movie"));
    }

    #[test]
    fn dash_negation_excludes_term() {
        let expr = parse("movie -cam").unwrap();
        assert_eq!(
            expr,
            QueryExpr::Not(Box::new(term("movie")), Box::new(term("cam")))
        );
        assert!(expr.matches("great movie bluray"));
        assert!(!expr.matches("great movie cam rip"));
        // Negated terms are not used for Kad lookup / spam scoring.
        assert_eq!(expr.positive_terms(), vec!["movie".to_string()]);
    }

    #[test]
    fn without_term_strips_primary_from_and_tree() {
        let expr = parse("matrix reloaded").unwrap();
        let stripped = expr.without_term("matrix").unwrap();
        assert_eq!(stripped, term("reloaded"));
        assert!(expr
            .without_term("matrix")
            .unwrap()
            .without_term("reloaded")
            .is_none());
        assert!(!expr.contains_or());
        assert!(!expr.contains_not());
        let or_expr = parse("matrix OR reloaded").unwrap();
        assert!(or_expr.contains_or());
        // OR trees keep both terms when "stripping"
        assert_eq!(or_expr.without_term("matrix"), Some(or_expr.clone()));
    }

    #[test]
    fn not_keyword_same_as_dash() {
        let dash = parse("movie -cam").unwrap();
        let word = parse("movie NOT cam").unwrap();
        assert_eq!(dash, word);
    }

    #[test]
    fn required_terms_are_those_every_match_contains() {
        let req = |q: &str| parse(q).unwrap().required_terms();
        assert_eq!(req("matrix reloaded"), vec!["matrix", "reloaded"]);
        assert_eq!(req("ubuntu (desktop OR server)"), vec!["ubuntu"]);
        assert_eq!(req("(ubuntu iso) OR (debian iso)"), vec!["iso"]);
        assert!(req("matrix OR reloaded").is_empty());
        assert_eq!(req("movie -cam"), vec!["movie"]);
    }

    /// Operators are upper-case only, as in eMule and the syntax hint: words
    /// in a title are words.
    #[test]
    fn lower_case_operator_words_are_ordinary_words() {
        let expr = parse("eminem not afraid").unwrap();
        assert!(!expr.contains_not());
        assert!(expr.matches("eminem - not afraid.mp3"));
        assert!(!parse("truth or dare").unwrap().contains_or());
        assert!(parse("truth OR dare").unwrap().contains_or());
    }

    /// A dash with space on both sides separates; it does not negate.
    #[test]
    fn a_standalone_dash_does_not_negate_the_next_word() {
        let expr = parse("Pink Floyd - The Wall (1979)").unwrap();
        assert!(!expr.contains_not());
        assert!(expr.matches("pink floyd - the wall (1979).mp3"));
        // Attached to the word it still negates.
        assert!(parse("pink floyd -live (wall)").unwrap().contains_not());
    }

    /// A `)` with nothing to close used to end the parse there.
    #[test]
    fn a_stray_closing_paren_keeps_the_rest_of_the_query() {
        let expr = parse("movie (2019)) 1080p").unwrap();
        assert!(expr.matches("movie 2019 1080p"));
        assert!(!expr.matches("movie 2019 720p"), "1080p must still be required");
        let expr = parse("alpha) beta").unwrap();
        assert!(!expr.matches("alpha only"));
        assert!(expr.matches("alpha beta"));
    }

    #[test]
    fn quoted_phrase_is_asked_for_as_an_and_of_words() {
        let expr = parse("\"the matrix\"").unwrap();
        assert_eq!(
            expr.without_short_words(),
            Some(QueryExpr::And(Box::new(term("the")), Box::new(term("matrix"))))
        );
    }

    #[test]
    fn parentheses_group_or_under_and() {
        // movie AND (1080p OR 720p)
        let expr = parse("movie (1080p OR 720p)").unwrap();
        assert_eq!(
            expr,
            QueryExpr::And(
                Box::new(term("movie")),
                Box::new(QueryExpr::Or(
                    Box::new(term("1080p")),
                    Box::new(term("720p"))
                ))
            )
        );
        assert!(expr.matches("movie 1080p x264"));
        assert!(expr.matches("movie 720p x264"));
        assert!(!expr.matches("movie 480p x264"));
    }

    #[test]
    fn or_has_lower_precedence_than_and() {
        // a b OR c  ==  (a AND b) OR c
        let expr = parse("alpha bravo OR charlie").unwrap();
        assert_eq!(
            expr,
            QueryExpr::Or(
                Box::new(QueryExpr::And(
                    Box::new(term("alpha")),
                    Box::new(term("bravo"))
                )),
                Box::new(term("charlie"))
            )
        );
    }

    /// `extract_keywords` pops a trailing three-character token because on a
    /// *filename* that is the extension. A query is not a filename: the last
    /// word is usually the most specific thing the user typed.
    #[test]
    fn a_three_letter_last_word_survives_a_query() {
        for (query, expected) in [
            ("linux mint iso", vec!["linux", "mint", "iso"]),
            ("star wars dvd", vec!["star", "wars", "dvd"]),
            ("the big cat", vec!["the", "big", "cat"]),
        ] {
            let expr = parse(query).expect("query parses");
            assert_eq!(expr.positive_terms(), expected, "query {query:?}");
        }
    }

    /// The boolean path never stripped, so the two halves of the parser
    /// disagreed: quoting one word changed whether another was searched at all.
    #[test]
    fn both_parser_paths_agree_on_a_three_letter_last_word() {
        let plain = parse("ubuntu server iso").expect("plain parses");
        let boolean = parse("ubuntu AND server AND iso").expect("boolean parses");
        assert_eq!(plain.positive_terms(), boolean.positive_terms());
    }

    /// Both halves of the parser have to tokenize the way the publisher does,
    /// or a term hashes to a DHT key nobody wrote and the search returns
    /// nothing. The operator path had a splitter of its own that differed in
    /// the two ways `publish.rs` warns about, so quoting a word — or putting any
    /// operator anywhere in the query — was enough to lose the results.
    #[test]
    fn the_operator_path_tokenizes_exactly_like_the_publisher() {
        for raw in [
            "alpha beta",
            "anti-virus",
            "Some.Movie.2019",
            // U+00A0 is not a keyword separator: eMule keeps it inside the word,
            // so a file published under one word must be searched for as one.
            "alpha\u{A0}beta",
            // Word-final sigma lowercases to ς under full Unicode rules and to σ
            // under the 1:1 map every client hashes with.
            "ΟΔΟΣ",
            // Turkish dotted capital I expands to two code points under
            // `str::to_lowercase`.
            "İZMİR",
        ] {
            assert_eq!(
                tokenize_term(raw),
                extract_query_keywords(raw),
                "operator-path tokenization of {raw:?} diverged from the publisher's"
            );
        }
    }

    /// The whole-query paths have to agree with each other too: the only thing
    /// an operator should change is the shape of the tree, never which keys the
    /// terms hash to.
    #[test]
    fn quoting_a_word_does_not_change_the_keys_it_searches() {
        for (plain, quoted) in [
            ("alpha beta", "\"alpha beta\""),
            ("alpha\u{A0}beta", "\"alpha\u{A0}beta\""),
            ("ΟΔΟΣ αλφα", "\"ΟΔΟΣ αλφα\""),
        ] {
            let plain_terms = parse(plain).expect("plain parses").positive_terms();
            let quoted_terms = parse(quoted).expect("quoted parses").positive_terms();
            assert_eq!(
                plain_terms, quoted_terms,
                "quoting {plain:?} changed which keywords are searched"
            );
        }
    }

    #[test]
    fn internal_punctuation_splits_like_extract_keywords() {
        // No leading dash: "anti-virus" is one word that tokenizes to two terms.
        let expr = parse("anti-virus tool").unwrap();
        assert!(expr.matches("best anti virus tool"));
        let pos = expr.positive_terms();
        assert!(pos.contains(&"anti".to_string()));
        assert!(pos.contains(&"virus".to_string()));
        assert!(pos.contains(&"tool".to_string()));
    }

    #[test]
    fn negated_wire_uses_not_opcode() {
        let expr = parse("movie -cam").unwrap();
        let wire = expr.to_wire_bytes();
        // 0x00 0x02 = NOT operator node, then two string leaves.
        assert_eq!(wire[0], 0x00);
        assert_eq!(wire[1], 0x02);
    }

    #[test]
    fn empty_or_too_short_query_is_none() {
        assert!(parse("").is_none());
        assert!(parse("a b").is_none()); // both < 3 bytes
    }

    #[test]
    fn the_fallback_never_searches_for_an_operator_word() {
        assert_eq!(parse("ab AND cd"), None);
        assert_eq!(parse("ab OR cd NOT ef"), None);
        assert_eq!(parse("(ab) AND (cd)"), None);
        let query = format!(
            "{}alpha AND beta{}",
            "(".repeat(MAX_PARSE_DEPTH + 16),
            ")".repeat(MAX_PARSE_DEPTH + 16)
        );
        assert_eq!(
            parse(&query).map(|e| e.positive_terms()),
            Some(vec!["alpha".to_string(), "beta".to_string()])
        );
        // Lower-case words are ordinary words, as on the boolean path.
        assert_eq!(parse("ab and (cd)"), Some(term("and")));
    }

    /// The fallback reads the query the way the parser does, so a negated
    /// word stays out of it rather than becoming a word to search for.
    #[test]
    fn the_fallback_never_searches_for_an_excluded_word() {
        let deep = |inner: &str| {
            format!(
                "{}{inner}{}",
                "(".repeat(MAX_PARSE_DEPTH + 16),
                ")".repeat(MAX_PARSE_DEPTH + 16)
            )
        };
        let terms = |query: &str| parse(query).map(|e| e.positive_terms());
        let only = |words: &[&str]| Some(words.iter().map(|w| w.to_string()).collect());
        assert_eq!(terms(&deep("alpha -beta")), only(&["alpha"]));
        assert_eq!(terms(&deep("alpha NOT beta gamma")), only(&["alpha", "gamma"]));
        assert_eq!(terms(&deep("alpha NOT (beta gamma) delta")), only(&["alpha", "delta"]));
        assert_eq!(terms(&deep("alpha -\"beta gamma\" delta")), only(&["alpha", "delta"]));
    }

    /// `tv` is too short to search for, so the OR has only an exclusion left,
    /// and it must not turn into a search for `sport`.
    #[test]
    fn an_exclusion_whose_alternative_is_too_short_is_never_searched_for() {
        assert_eq!(parse("tv OR -sport"), None);
        assert_eq!(parse("-sport OR tv"), None);
        assert_eq!(parse("tv OR NOT sport"), None);
        assert_eq!(parse("tv OR -sport OR movie"), Some(term("movie")));
        assert_eq!(parse("-sport"), Some(term("sport")), "no OR: as before");
    }

    /// How deeply a wire expression nests, counting a leaf below its parents.
    fn wire_depth(wire: &[u8]) -> usize {
        fn node(wire: &[u8], pos: &mut usize) -> usize {
            let kind = wire[*pos];
            if kind == 0x00 {
                *pos += 2;
                let left = node(wire, pos);
                let right = node(wire, pos);
                1 + left.max(right)
            } else {
                let len = usize::from(u16::from_le_bytes([wire[*pos + 1], wire[*pos + 2]]));
                *pos += 3 + len;
                0
            }
        }
        let mut pos = 0;
        let depth = node(wire, &mut pos);
        assert_eq!(pos, wire.len(), "one whole expression");
        depth
    }

    /// eMule's KAD nodes refuse a tree nested 24 levels deep, and a long
    /// query, or a pasted file name, is one AND per word. Up to
    /// `MAX_WIRE_CHAIN` words the wire is unchanged; past it the run goes out
    /// balanced, meaning the same at a fraction of the depth.
    #[test]
    fn a_long_run_of_words_goes_out_shallow() {
        let words: Vec<String> = (0..40).map(|i| format!("word{i:02}")).collect();
        let short = words[..MAX_WIRE_CHAIN].join(" ");
        assert_eq!(
            parse(&short).unwrap().to_wire_bytes(),
            crate::network::kad::messages::build_search_expression(
                &words[..MAX_WIRE_CHAIN],
                &crate::network::kad::messages::SearchConstraints::default(),
            ),
            "eMule's left-leaning layout"
        );

        let long = parse(&words.join(" ")).unwrap();
        let wire = long.to_wire_bytes();
        assert!(wire_depth(&wire) <= 6, "depth {}", wire_depth(&wire));
        let leaves = wire.iter().filter(|&&b| b == b'w').count();
        assert_eq!(leaves, words.len(), "every word is still asked for");
        assert_eq!(long.positive_terms(), words, "and kept for local filtering");

        let alternatives = parse(&words.join(" OR ")).unwrap().to_wire_bytes();
        assert!(wire_depth(&alternatives) <= 6);
        assert_eq!(&alternatives[..2], &[0x00, 0x01]);

        // A run inside another operator is balanced on its own.
        let mixed = parse(&format!("({}) -cam", words.join(" "))).unwrap().to_wire_bytes();
        assert_eq!(&mixed[..2], &[0x00, 0x02]);
        assert!(wire_depth(&mixed) <= 7);

        // So is a long run of excluded words, as one NOT of their OR.
        let excluded: Vec<String> = words.iter().map(|w| format!("-{w}")).collect();
        let query = parse(&format!("movie {}", excluded.join(" "))).unwrap();
        let wire = query.to_wire_bytes();
        assert!(wire_depth(&wire) <= 8, "depth {}", wire_depth(&wire));
        assert_eq!(&wire[..2], &[0x00, 0x02]);
        assert_eq!(wire.iter().filter(|&&b| b == b'w').count(), words.len());
        assert!(query.matches("movie about nothing"));
        assert!(!query.matches("movie word07 part"));
    }

    #[test]
    fn leading_only_negation_falls_back_to_positive() {
        // "-cam" alone has nothing to subtract from; treat it as a positive
        // search rather than "everything except cam".
        let expr = parse("-cam").unwrap();
        assert_eq!(expr, term("cam"));
    }

    /// `tv` is below the 3-byte keyword minimum, so nothing is left to
    /// subtract `sport` from — and searching for `sport` would return exactly
    /// the files the user asked to leave out.
    #[test]
    fn an_exclusion_after_a_too_short_word_is_never_searched_for() {
        assert_eq!(parse("tv -sport"), None);
        assert_eq!(parse("tv NOT sport"), None);
        assert_eq!(parse("(tv) -sport"), None);
        // Another alternative still searches; the exclusion stays out of it.
        let expr = parse("tv -sport OR movie").unwrap();
        assert_eq!(expr.positive_terms(), vec!["movie".to_string()]);
        // With a searchable word in front the dash is a NOT, as in eMule.
        assert_eq!(
            parse("news -sport"),
            Some(QueryExpr::Not(
                Box::new(term("news")),
                Box::new(term("sport"))
            ))
        );
    }

    /// The flat tokenizer splits on `:`, so a directive followed by a word used
    /// to come apart into `related`, the hash and the word.
    #[test]
    fn a_directive_followed_by_a_word_stays_one_term() {
        let expected = QueryExpr::And(
            Box::new(term(&format!("related::{HASH}"))),
            Box::new(term("video")),
        );
        assert_eq!(parse(&format!("related::{HASH} video")), Some(expected));
        assert_eq!(
            parse(&format!("video related::{HASH}")).map(|e| e.positive_terms()),
            Some(vec!["video".to_string(), format!("related::{HASH}")])
        );
        let parsed = parse(&format!("ed2k::{} video", HASH.to_lowercase())).unwrap();
        assert!(parsed.contains_server_directive());
        assert_eq!(
            parsed.positive_terms(),
            vec![format!("ed2k::{HASH}"), "video".to_string()]
        );
    }

    #[test]
    fn a_group_of_exclusions_subtracts_from_the_words_around_it() {
        let expr = parse("movie (-cam -telesync)").unwrap();
        assert_eq!(
            expr,
            QueryExpr::Not(
                Box::new(QueryExpr::Not(Box::new(term("movie")), Box::new(term("cam")))),
                Box::new(term("telesync"))
            )
        );
        assert_eq!(expr.positive_terms(), vec!["movie".to_string()]);
        assert!(expr.matches("movie 1080p bluray"));
        assert!(!expr.matches("movie cam rip"));
        assert!(!expr.matches("movie telesync rip"));

        // Trailing, after a stray `)`, still excludes.
        let expr = parse("movie) -cam").unwrap();
        assert_eq!(
            expr,
            QueryExpr::Not(Box::new(term("movie")), Box::new(term("cam")))
        );
    }

    /// NOT cam OR NOT rip is NOT (cam AND rip): only a file carrying both is out.
    #[test]
    fn alternative_exclusions_drop_only_files_matching_all_of_them() {
        let expr = parse("movie (-cam OR -rip)").unwrap();
        assert_eq!(
            expr,
            QueryExpr::Not(
                Box::new(term("movie")),
                Box::new(QueryExpr::And(Box::new(term("cam")), Box::new(term("rip"))))
            )
        );
        assert!(expr.matches("movie cam"));
        assert!(!expr.matches("movie cam rip"));
    }

    #[test]
    fn an_excluding_alternative_does_not_become_a_search_for_it() {
        let expr = parse("movie OR -cam").unwrap();
        assert_eq!(expr, term("movie"));
    }

    /// With no positive word anywhere there is nothing to subtract from, so the
    /// negated words are searched for, as before.
    #[test]
    fn a_query_of_nothing_but_exclusions_still_searches() {
        assert_eq!(parse("(-cam)"), Some(term("cam")));
        assert_eq!(
            parse("-cam -rip"),
            Some(QueryExpr::And(Box::new(term("cam")), Box::new(term("rip"))))
        );
        // A double negation is a positive.
        assert_eq!(
            parse("movie -(-cam)"),
            Some(QueryExpr::And(Box::new(term("movie")), Box::new(term("cam"))))
        );
    }

    #[test]
    fn an_excluded_word_must_be_a_whole_word() {
        let expr = parse("movie -cam").unwrap();
        assert!(expr.matches_name("Movie Camera Review.avi"));
        assert!(!expr.matches_name("Movie.CAM.x264.avi"));
        assert!(!expr.matches_name("movie_cam-rip.avi"));

        let expr = parse("linux -arm").unwrap();
        assert!(expr.matches_name("linux-swarm-tools.iso"));
        assert!(!expr.matches_name("Linux (ARM).iso"));

        // Positive words still match inside longer ones, as servers match them.
        assert!(parse("linux").unwrap().matches_name("archlinux.iso"));
    }

    #[test]
    fn whole_word_exclusion_applies_inside_an_excluded_group() {
        let expr = parse("movie -(cam rip)").unwrap();
        assert!(expr.matches_name("movie camera ripper.avi"));
        assert!(!expr.matches_name("movie cam rip.avi"));
    }

    /// `Rocky 2` was a search for `rocky`, with nothing left to tell the two
    /// films apart by.
    #[test]
    fn a_short_word_is_checked_on_the_names_and_never_sent() {
        let expr = parse("Rocky 2").unwrap();
        assert_eq!(expr.positive_terms(), vec!["rocky".to_string()], "nothing looks up a 2");
        assert_eq!(expr.required_terms(), vec!["rocky".to_string()]);
        assert_eq!(expr.to_wire_bytes(), term("rocky").to_wire_bytes());
        for name in ["Rocky.2.1979.avi", "rocky2.avi", "Rocky (2).avi", "[2] rocky.avi"] {
            assert!(expr.matches_name(name), "{name}");
            assert!(expr.short_words_allow(name), "{name}");
        }
        for name in ["Rocky.1976.avi", "Rocky 12.avi", "Rocky 20th.avi"] {
            assert!(!expr.matches_name(name), "{name}");
            assert!(!expr.short_words_allow(name), "{name}");
        }
        assert!(expr.short_words_allow("The Italian Stallion 2.avi"), "the server vouched for the rest");
        // With an operator in it, too.
        assert!(!parse("rocky 2 -german").unwrap().matches_name("rocky 1.avi"));
        assert!(parse("\"rocky 2\"").unwrap().matches_name("rocky 2.avi"));
        assert!(!parse("\"rocky 2\"").unwrap().matches_name("rocky 3.avi"));
    }

    #[test]
    fn a_short_word_can_be_excluded() {
        for query in ["movie -ts", "movie NOT ts", "movie (-ts)", "movie -\"ts\""] {
            let expr = parse(query).unwrap();
            assert!(!expr.matches_name("Movie.TS.x264.avi"), "{query}");
            assert!(!expr.short_words_allow("Movie.TS.x264.avi"), "{query}");
            assert!(expr.matches_name("Movie.DTS.avi"), "{query}: whole words only");
            assert!(expr.short_words_allow("Movie.BluRay.avi"), "{query}");
            assert_eq!(expr.to_wire_bytes(), term("movie").to_wire_bytes(), "{query}");
        }
        // Beside a longer one, which still goes out.
        let expr = parse("movie -(cam OR ts)").unwrap();
        assert_eq!(expr.to_wire_bytes(), parse("movie -cam").unwrap().to_wire_bytes());
        assert!(!expr.matches_name("movie ts.avi") && !expr.matches_name("movie cam.avi"));
        // Leaving out names with both is not leaving out names with one.
        let expr = parse("movie -(cam ts)").unwrap();
        assert_eq!(expr.to_wire_bytes(), term("movie").to_wire_bytes());
        assert!(expr.matches_name("movie cam.avi") && !expr.matches_name("movie cam ts.avi"));
    }

    /// Short words of letters are not worth losing a file over.
    #[test]
    fn only_short_words_with_a_number_are_insisted_on() {
        for (query, name) in [
            ("lord of rings", "Lord.Rings.avi"),
            ("x-men", "XMen.avi"),
            ("tom & jerry", "Tom and Jerry.avi"),
            ("ac/dc thunderstruck", "ACDC - Thunderstruck.mp3"),
            ("guns n' roses", "Guns N Roses.mp3"),
            ("eminem ft rihanna", "Eminem feat. Rihanna.mp3"),
        ] {
            let expr = parse(query).unwrap();
            assert!(!expr.has_short_words(), "{query}");
            assert!(expr.matches_name(name), "{query}");
        }
        // Excluded, they count as typed.
        assert!(!parse("news -de").unwrap().matches_name("news de.avi"));
        assert!(!parse("chart -#1").unwrap().matches_name("chart #1.avi"));
    }

    /// `"the wall"` also found "Wall of the…": a network looks up the words, in
    /// whatever order.
    #[test]
    fn a_phrase_is_its_words_in_their_order() {
        let expr = parse("\"the wall\"").unwrap();
        assert_eq!(expr.positive_terms(), ["the", "wall"], "looked up word by word");
        assert!(!expr.has_unlooked_words());
        for (name, shown) in [
            ("Pink.Floyd.The.Wall.1979.avi", true),
            ("Pink Floyd - (The) Wall.avi", true),
            ("TheWall.avi", true),
            ("Wall of the Dead.avi", false),
            ("The Great Wall.avi", false),
            ("The Wallflowers.avi", false),
        ] {
            assert_eq!(expr.matches_name(name), shown, "{name}");
            assert_eq!(expr.short_words_allow(name), shown, "a server's row: {name}");
        }
        assert!(parse("\"season 1\" lost").unwrap().matches_name("Lost Season 01.avi"));
        assert!(parse("\"guns n' roses\"").unwrap().matches_name("Guns N Roses.mp3"));
        assert!(parse("\"电影 4k\"").unwrap().short_words_allow("电影4K修复版.mkv"));
        assert!(parse("\"cafe noir\"").unwrap().short_words_allow("Café Noir 1986.avi"));
        // One word in quotes is a word.
        assert_eq!(parse("\"matrix\""), Some(term("matrix")));

        // Leaving one out leaves out the phrase, not every name with its words.
        let expr = parse("floyd -\"the wall\"").unwrap();
        assert!(!expr.matches_name("Floyd The Wall.avi"));
        assert!(expr.matches_name("Floyd Wall of the Dead.avi"));
        assert_eq!(expr.to_wire_bytes(), term("floyd").to_wire_bytes(), "which no server can be told");
    }

    /// A pasted file name, whose dash is not a minus.
    #[test]
    fn a_dash_after_a_bracket_leaves_nothing_out() {
        let expr = parse("Movie (2019)-1080p").unwrap();
        assert_eq!(expr.positive_terms(), ["movie", "2019", "1080p"]);
        assert!(!expr.contains_not());
        assert!(parse("movie (bluray -cam)").unwrap().contains_not());
        assert!(parse("movie (-cam)").unwrap().contains_not());
        assert!(parse("-cam movie").unwrap().contains_not());
    }

    /// However a name writes the number, it is the same one.
    #[test]
    fn a_number_is_found_as_names_write_it() {
        for (query, name, shown) in [
            ("friends season 1", "Friends Season 01.avi", true),
            ("friends season 1", "Friends Season 10.avi", false),
            ("dexter s1 e2", "Dexter.S01E02.avi", true),
            ("dexter s1 e2", "Dexter.S01E12.avi", false),
            ("album vol. 4", "Album Vol.04.zip", true),
            ("beatles #1", "Beatles 1.zip", true),
            ("10,000 bc", "10000 BC.avi", true),
            ("10,000 bc", "10.000 BC.avi", true),
            ("ubuntu 24.04", "ubuntu-24.04.iso", true),
            ("ubuntu 24.04", "ubuntu-22.04.iso", false),
            ("电影 4k", "电影4K修复版.mkv", true),
            ("rocky 2", "Rocky II.avi", true),
            ("rocky 2", "Rocky III.avi", false),
            ("rocky ii", "Rocky 2.avi", true),
            ("rocky ii", "Rocky III.avi", false),
            ("rocky 5", "Rocky v2.avi", false),
            ("road 100 0", "Road 100 0.avi", true),
            ("rocky 4", "Rocky.1976.mp4", false),
            ("rocky 4", "Rocky.4.mp4", true),
            ("friends season 3", "Friends Season 2.mp3", false),
            ("rocky 1", "Rocky (1976).mp4", true),
            ("rocky 1", "Rocky I.avi", true),
            ("rocky 1", "Rocky.1976.10bit.AAC2.0.mkv", true),
            ("rocky 1", "Rocky.2.1979.mkv", false),
            ("office 7z", "Office.7z", true),
            ("office 7", "Office.7z", false),
            ("rocky 1", "Rocky 2.avi", false),
            ("rocky 1", "Rocky III.avi", false),
        ] {
            assert_eq!(parse(query).unwrap().matches_name(name), shown, "{query} / {name}");
        }
    }

    #[test]
    fn a_short_word_in_an_or_counts_where_the_other_words_find_it() {
        assert_eq!(parse("tv OR movie"), Some(term("movie")), "nothing could look up tv");
        let expr = parse("rocky (2 OR two)").unwrap();
        assert_eq!(expr.to_wire_bytes(), term("rocky").to_wire_bytes());
        assert!(expr.matches_name("rocky 2.avi") && expr.matches_name("rocky two.avi"));
        assert!(!expr.matches_name("rocky 3.avi"));
        // A server was asked for neither side, so its rows are held to both.
        assert!(expr.short_words_allow("rocky two.avi") && !expr.short_words_allow("rocky 3.avi"));
        let expr = parse("(rocky 2) OR (rambo 3)").unwrap();
        assert!(expr.short_words_allow("rambo 3.avi") && !expr.short_words_allow("rocky 3.avi"));
        assert!(!parse("movie (hd OR ts)").unwrap().has_short_words(), "nothing to insist on");
    }

    /// Short words alone find nothing on a network, as before.
    #[test]
    fn short_words_alone_are_no_query() {
        for query in ["U2", "-ts", "tv 24", "(a2) (b4)", "-(-ts)", "ab OR cd"] {
            assert_eq!(parse(query), None, "{query}");
        }
    }

    #[test]
    fn name_contains_any_term_is_lenient_and_case_blind() {
        let terms = vec!["matrix".to_string(), "reloaded".to_string()];
        assert!(name_contains_any_term("The.MATRIX.1999.avi", &terms));
        assert!(name_contains_any_term("Reloaded-Edition.mkv", &terms));
        assert!(name_contains_any_term("thematrixtrilogy.mkv", &terms));
        assert!(!name_contains_any_term("ubuntu.iso", &terms));
        assert!(name_contains_any_term("anything", &[]));
    }

    #[test]
    fn oversized_term_is_truncated_not_length_wrapped() {
        // A term far longer than u16::MAX bytes must not produce a wire
        // length prefix that undercounts (via `as u16` wraparound) the
        // bytes actually written, which would desync a remote parser
        // reading the rest of the expression.
        let huge = "a".repeat(u16::MAX as usize + 500);
        let expr = term(&huge);
        let wire = expr.to_wire_bytes();
        assert_eq!(wire[0], 0x01);
        let declared_len = u16::from_le_bytes([wire[1], wire[2]]) as usize;
        assert_eq!(declared_len, u16::MAX as usize);
        assert_eq!(wire.len(), 3 + declared_len);
    }

    #[test]
    fn deeply_nested_boolean_query_falls_back_without_recursing_unbounded() {
        let query = format!(
            "{}alpha{}",
            "(".repeat(MAX_PARSE_DEPTH + 16),
            ")".repeat(MAX_PARSE_DEPTH + 16)
        );
        let expr = parse(&query).unwrap();
        assert_eq!(expr, term("alpha"));
    }

    #[test]
    fn very_long_query_is_clamped_before_boolean_parse() {
        let query = format!("{} OR bravo", "alpha ".repeat(MAX_QUERY_BYTES));
        let expr = parse(&query).unwrap();
        assert!(expr.positive_terms().contains(&"alpha".to_string()));
    }

    #[test]
    fn oversized_multibyte_term_truncates_at_char_boundary() {
        // A multi-byte UTF-8 term truncated at exactly u16::MAX bytes could
        // land mid-codepoint; the truncation must back off to a valid
        // boundary so `str::from_utf8` on the receiving end doesn't fail.
        let huge: String = "é".repeat((u16::MAX as usize / 2) + 500);
        let expr = term(&huge);
        let wire = expr.to_wire_bytes();
        let declared_len = u16::from_le_bytes([wire[1], wire[2]]) as usize;
        assert!(declared_len <= u16::MAX as usize);
        let term_bytes = &wire[3..3 + declared_len];
        assert!(std::str::from_utf8(term_bytes).is_ok());
    }
}
