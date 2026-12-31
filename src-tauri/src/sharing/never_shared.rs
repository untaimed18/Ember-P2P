//! File types the user never shares, by the end of the file's name.
//!
//! A rule on top of what is chosen for each file, as [`super::offline`] is:
//! such a file stays in the Library and keeps its own choice, which counts
//! again once its type is taken off the list. Nothing here is ever written to
//! known.met or the share intent.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

/// How many types the list holds.
pub const MAX_ENTRIES: usize = 200;
/// How long one may be, in characters.
pub const MAX_ENTRY_CHARS: usize = 32;

static LIST: parking_lot::RwLock<Vec<String>> = parking_lot::RwLock::new(Vec::new());
/// Whether [`LIST`] holds any, so the usual case costs no lock per file.
static ANY: AtomicBool = AtomicBool::new(false);

/// Why a list cannot be used.
#[derive(Debug, PartialEq, Eq)]
pub enum ListError {
    /// This entry, as it was typed, is not the end of a file name.
    NotAnExtension(String),
    /// This entry is longer than [`MAX_ENTRY_CHARS`].
    TooLong(String),
    /// More than [`MAX_ENTRIES`].
    TooMany,
}

/// The entries of `text` as typed: between `|`, `;`, `,` and white space.
fn typed(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| matches!(c, '|' | ';' | ',') || c.is_whitespace()).filter(|entry| !entry.is_empty())
}

/// One entry in the form it is kept in: `.NFO`, `*.nfo` and `nfo` are `nfo`.
fn entry(typed: &str) -> Result<String, ListError> {
    let visible: String =
        typed.chars().filter(|c| !crate::security::is_invisible_or_bidi_control_pub(*c)).collect();
    let bare = visible.strip_prefix('*').unwrap_or(&visible).trim_matches('.').to_lowercase();
    let not_a_name = |c: char| c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>');
    if bare.is_empty() || bare.contains(not_a_name) {
        return Err(ListError::NotAnExtension(typed.chars().take(MAX_ENTRY_CHARS).collect()));
    }
    if bare.chars().count() > MAX_ENTRY_CHARS {
        return Err(ListError::TooLong(bare.chars().take(MAX_ENTRY_CHARS).collect()));
    }
    Ok(bare)
}

/// `text` as it is stored, `nfo|txt|url`: each type once, in the order typed.
pub fn normalize(text: &str) -> Result<String, ListError> {
    let mut kept: Vec<String> = Vec::new();
    for typed in typed(text) {
        let entry = entry(typed)?;
        if !kept.contains(&entry) {
            kept.push(entry);
        }
    }
    if kept.len() > MAX_ENTRIES {
        return Err(ListError::TooMany);
    }
    Ok(kept.join("|"))
}

/// What of `text` can be used, for a list that was edited by hand: one bad
/// entry must not cost the others, which keep files private.
pub fn repair(text: &str) -> String {
    let mut kept: Vec<String> = Vec::new();
    for entry in typed(text).filter_map(|typed| entry(typed).ok()) {
        if kept.len() < MAX_ENTRIES && !kept.contains(&entry) {
            kept.push(entry);
        }
    }
    kept.join("|")
}

/// The types of a stored list.
fn entries(list: &str) -> Vec<String> {
    repair(list).split('|').filter(|entry| !entry.is_empty()).map(str::to_string).collect()
}

/// Go by `list`, a stored one, from here on.
pub fn set(list: &str) {
    let list = entries(list);
    let any = !list.is_empty();
    *LIST.write() = list;
    ANY.store(any, Ordering::Release);
}

/// Whether a file called `name` is of a type taken onto or off the list since
/// the stored list was `before`.
pub fn changed_for(name: &str, before: &str) -> bool {
    is_never_shared(name) != find(&entries(before), name).is_some()
}

/// The content of `rows` that was offered to anyone while the stored list was
/// `before` and is not any more. Not content that another copy, under a name
/// of another type, still offers.
pub fn no_longer_offered(rows: &[crate::types::FileInfo], before: &str) -> HashSet<[u8; 16]> {
    let before = entries(before);
    let hash_of = |file: &crate::types::FileInfo| {
        let mut hash = [0u8; 16];
        hex::decode_to_slice(&file.hash, &mut hash).ok().map(|()| hash)
    };
    let mut stopped: HashSet<[u8; 16]> = rows
        .iter()
        .filter(|file| file.shared && is_never_shared(&file.name) && find(&before, &file.name).is_none())
        .filter_map(hash_of)
        .collect();
    if !stopped.is_empty() {
        for file in rows.iter().filter(|file| file.is_offered()) {
            if let Some(hash) = hash_of(file) {
                stopped.remove(&hash);
            }
        }
    }
    stopped
}

/// What was offered to everyone earlier in this run, until its type was put on
/// the list, and what the run before published shortly before it ended. Peers
/// were told of it by us and go on asking for a while.
static STOPPED: parking_lot::RwLock<Option<HashSet<[u8; 16]>>> = parking_lot::RwLock::new(None);

/// Remember that `hashes`, offered to everyone until now, are not any more.
pub fn note_stopped(hashes: impl IntoIterator<Item = [u8; 16]>) {
    STOPPED.write().get_or_insert_default().extend(hashes);
}

/// Whether `hash` was offered to everyone until lately, so that asking for it
/// is no guess.
pub fn was_offered(hash: &[u8; 16]) -> bool {
    STOPPED.read().as_ref().is_some_and(|stopped| stopped.contains(hash))
}

/// The type on the list that keeps a file called `name` from being shared.
pub fn matching(name: &str) -> Option<String> {
    if !ANY.load(Ordering::Acquire) {
        return None;
    }
    let list = LIST.read();
    find(&list, name).cloned()
}

/// Whether a file called `name` is of a type that is never shared.
pub fn is_never_shared(name: &str) -> bool {
    ANY.load(Ordering::Acquire) && find(&LIST.read(), name).is_some()
}

/// Asked of every file in passes over the whole library, so a plain name is
/// compared where it stands.
fn find<'a>(list: &'a [String], name: &str) -> Option<&'a String> {
    // Windows drops these from the end of a name, and `a.nfo ` is no less one.
    let name = name.trim_end_matches(['.', ' ']);
    if name.is_ascii() {
        let name = name.as_bytes();
        return list.iter().find(|entry| {
            name.len() > entry.len() && {
                let (rest, end) = name.split_at(name.len() - entry.len());
                rest.ends_with(b".") && end.eq_ignore_ascii_case(entry.as_bytes())
            }
        });
    }
    let name = name.to_lowercase();
    list.iter().find(|entry| name.strip_suffix(entry.as_str()).is_some_and(|rest| rest.ends_with('.')))
}

/// Put `entry` on the list for the rest of the test run. The list is the whole
/// process's and tests run side by side, so each uses a type of its own that
/// no other test has files of.
#[cfg(test)]
pub fn add_for_test(entry: &str) {
    let mut list = LIST.write();
    if !list.iter().any(|held| held == entry) {
        list.push(entry.to_string());
    }
    ANY.store(true, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(list: &str, name: &str) -> bool {
        let list: Vec<String> = normalize(list).unwrap().split('|').map(str::to_string).collect();
        find(&list, name).is_some()
    }

    #[test]
    fn a_list_is_read_however_it_is_typed() {
        for text in ["nfo|txt|url", ".nfo, .TXT; *.url", " NFO\ntxt\turl ", "nfo txt url nfo .nfo", "||nfo,,txt;|url|"] {
            assert_eq!(normalize(text).as_deref(), Ok("nfo|txt|url"), "{text:?}");
        }
        assert_eq!(normalize("  ").as_deref(), Ok(""));
        assert_eq!(normalize("*.tar.gz").as_deref(), Ok("tar.gz"));
        assert_eq!(normalize("\u{200b}nfo").as_deref(), Ok("nfo"), "pasted along with it");
        assert_eq!(normalize("!qb|r00|ß").as_deref(), Ok("!qb|r00|ß"));
        // Stored lists come through unchanged.
        assert_eq!(normalize(&normalize(".A *.b").unwrap()).as_deref(), Ok("a|b"));
    }

    #[test]
    fn an_entry_that_is_no_extension_is_named() {
        for bad in ["*", ".", "*.*", "a/b", r"a\b", "c:", "n?o", "\"nfo\"", "<nfo>"] {
            assert_eq!(normalize(&format!("txt {bad}")), Err(ListError::NotAnExtension(bad.to_string())), "{bad}");
        }
        let long = "x".repeat(MAX_ENTRY_CHARS + 1);
        assert_eq!(normalize(&long), Err(ListError::TooLong("x".repeat(MAX_ENTRY_CHARS))));
        assert!(normalize(&"x".repeat(MAX_ENTRY_CHARS)).is_ok());
        let many = |count: usize| (0..count).map(|n| format!("e{n}")).collect::<Vec<_>>().join("|");
        assert!(normalize(&many(MAX_ENTRIES)).is_ok());
        assert_eq!(normalize(&many(MAX_ENTRIES + 1)), Err(ListError::TooMany));
    }

    #[test]
    fn a_list_edited_by_hand_keeps_what_can_be_used() {
        assert_eq!(repair("nfo|*|a/b|TXT"), "nfo|txt");
        assert_eq!(repair("nfo|txt"), "nfo|txt");
        let many: Vec<String> = (0..MAX_ENTRIES + 5).map(|n| format!("e{n}")).collect();
        assert_eq!(repair(&many.join("|")).split('|').count(), MAX_ENTRIES);
    }

    #[test]
    fn a_name_is_matched_by_its_end() {
        assert!(found("nfo", "Release.nfo"));
        assert!(found("nfo", "Release.NFO"));
        assert!(found("nfo", ".nfo"), "a file called only that");
        assert!(found("nfo", "Release.nfo."), "Windows drops the dot");
        assert!(!found("nfo", "nfo"), "no extension at all");
        assert!(!found("nfo", "Release.xnfo"));
        assert!(!found("nfo", "Release.nfo.txt"));
        assert!(found("tar.gz", "a.tar.gz"));
        assert!(found("gz", "a.tar.gz"));
        assert!(!found("tar.gz", "a.gz"));
        assert!(found("nfo", "Über uns.NFO"));
        assert!(found("ÜX", "a.üx"));
        assert!(!found("nfo", "日本"));
        assert!(!found("", "a.nfo"));
    }

    fn row(path: &str, hash: u8, shared: bool) -> crate::types::FileInfo {
        serde_json::from_value(serde_json::json!({
            "id": path, "name": path, "path": path, "size": 1, "hash": hex::encode([hash; 16]),
            "extension": "", "modified_at": 0, "shared": shared,
        }))
        .unwrap()
    }

    #[test]
    fn only_what_a_change_stopped_is_taken_back() {
        for entry in ["ember-ns-new", "ember-ns-old"] {
            add_for_test(entry);
        }
        let rows = [
            row("a.ember-ns-new", 1, true),
            row("unshared.ember-ns-new", 2, false),
            row("on the list before.ember-ns-old", 3, true),
            row("copied.ember-ns-new", 4, true),
            row("copied.txt", 4, true),
            row("two.ember-ns-new", 5, true),
            row("two.txt", 5, false),
            row("other.txt", 6, true),
        ];
        assert_eq!(no_longer_offered(&rows, "ember-ns-old"), HashSet::from([[1; 16], [5; 16]]));
        let changed: Vec<bool> = rows.iter().map(|row| changed_for(&row.name, "ember-ns-old|txt")).collect();
        assert_eq!(changed, [true, true, false, true, true, true, true, true], "txt is off it since");
        assert!(!was_offered(&[1; 16]));
        note_stopped([[0xE1; 16]]);
        assert!(was_offered(&[0xE1; 16]));
    }

    /// Of two copies, the one whose name may be shared speaks for the content.
    #[test]
    fn a_copy_under_another_name_is_still_served() {
        add_for_test("ember-ns-copy");
        let mut index = crate::search::index::LocalIndex::new();
        let hash = hex::encode([7u8; 16]);
        index.add_file(row("a.ember-ns-copy", 7, true));
        assert!(index.shared_copies(&hash).is_empty());
        index.add_file(row("a much longer name.txt", 7, true));
        assert_eq!(index.get_by_hash(&hash).unwrap().path, "a much longer name.txt");
        let served: Vec<String> = index.shared_copies(&hash).into_iter().map(|file| file.path).collect();
        assert_eq!(served, ["a much longer name.txt"]);
    }

    #[test]
    fn a_type_on_the_list_is_found_by_file_name() {
        add_for_test("ember-ns-find");
        assert!(is_never_shared("a.Ember-NS-Find"));
        assert_eq!(matching("a.ember-ns-find").as_deref(), Some("ember-ns-find"));
        assert_eq!(matching("a.ember-ns-other"), None);
    }
}
