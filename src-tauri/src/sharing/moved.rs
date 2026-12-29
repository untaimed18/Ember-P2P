//! Where files Ember has just renamed or moved are now.
//!
//! A batch renames files on disk for up to a second and a half before the
//! Library follows them. An upload that opened its file by the old path in
//! between found nothing, and told the other side it was gone: eMule then leaves
//! the source alone for 45 minutes.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Far longer than a batch and the bookkeeping after it.
const KEPT: Duration = Duration::from_secs(60);

type Moves = parking_lot::Mutex<HashMap<String, (PathBuf, Instant)>>;

fn moves() -> &'static Moves {
    static MOVES: std::sync::OnceLock<Moves> = std::sync::OnceLock::new();
    MOVES.get_or_init(Default::default)
}

fn key(path: &Path) -> String {
    crate::search::index::normalize_path_key(&path.to_string_lossy())
}

/// The file at `from` is at `to` now.
pub fn note(from: &Path, to: &Path) {
    let mut moves = moves().lock();
    moves.retain(|_, (_, at)| at.elapsed() < KEPT);
    // What is there now is what counts, should the name be used again.
    moves.remove(&key(to));
    moves.insert(key(from), (to.to_path_buf(), Instant::now()));
}

/// Where the file last seen at `path` went, if it was moved just now.
pub fn now_at(path: &Path) -> Option<PathBuf> {
    let moves = moves().lock();
    let mut at = moves.get(&key(path)).filter(|(_, since)| since.elapsed() < KEPT)?.0.clone();
    // Moved on again meanwhile. Bounded, though `note` leaves no circle.
    for _ in 0..8 {
        match moves.get(&key(&at)) {
            Some((next, _)) => at = next.clone(),
            None => break,
        }
    }
    Some(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_moved_file_is_found_where_it_went() {
        let dir = std::env::temp_dir().join(format!("ember-moved-{}", rand::random::<u64>()));
        let (a, b, c) = (dir.join("a"), dir.join("b"), dir.join("c"));
        assert_eq!(now_at(&a), None);
        note(&a, &b);
        note(&b, &c);
        assert_eq!(now_at(&a), Some(c.clone()));
        // Put back, as Undo does.
        note(&c, &a);
        assert_eq!(now_at(&a), None);
        assert_eq!(now_at(&b), Some(a));
    }
}
