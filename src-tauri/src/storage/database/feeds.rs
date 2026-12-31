//! Feeds: the ones this identity publishes, with their items, and the ones it
//! follows, with the items of the list it holds. See `network::ember::feed`.
//!
//! Everything here is public by design — a feed is published under its
//! publisher's identity, and its list is served to anyone — so none of it is
//! sealed with the chat key.

use super::*;

/// Items a publisher removed that a follower keeps showing, per feed.
const REMOVED_ITEMS_KEPT: i64 = 2_000;

/// Followers counted as having downloaded one file of a feed of ours from us,
/// past which no more are kept: each costs a whole file's worth of our upload,
/// but node ids cost nothing, and the table would otherwise grow for good.
const FEED_DOWNLOADS_PER_FILE_MAX: i64 = 10_000;

/// The window auto-download's per-day cap counts over, in seconds: the last
/// 24 hours, not the calendar day, so a cap is not spent twice across
/// midnight.
pub const FEED_AUTO_WINDOW_SECS: i64 = 24 * 3600;

/// Auto-download's caps for a feed just followed, in MiB, matching the
/// column defaults of `feeds_followed`.
const FEED_AUTO_DEFAULT_ITEM_MIB: i64 = 1024;
const FEED_AUTO_DEFAULT_DAY_MIB: i64 = 4096;

/// `feeds_followed_items.downloaded` for an item whose download the user
/// cancelled from the feed: still nonzero, so it reads as asked for.
const DOWNLOAD_CANCELLED: i64 = 2;

/// A feed this identity publishes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OwnFeed {
    /// The feed's salt, lowercase hex.
    pub salt: String,
    pub title: String,
    pub description: String,
    /// The sequence of the last head published; 0 before the first.
    pub sequence: i64,
    /// The list that head names: eD2K hash, BLAKE3 and size; empty before
    /// the first publish.
    pub list_ed2k: String,
    pub list_blake3: String,
    pub list_size: i64,
    pub item_count: i64,
    /// The sum of the sizes of the files that list names.
    pub total_size: i64,
    pub created_at: i64,
    /// When the user last published it.
    pub published_at: i64,
    /// When the service last signed and sent its head again; 0 if not since
    /// it was published.
    #[serde(skip)]
    pub refreshed_at: i64,
    /// The title and description the last head carried, which a republish
    /// signs again: an edit not yet published stays unpublished.
    #[serde(skip)]
    pub published_title: String,
    #[serde(skip)]
    pub published_description: String,
    /// Details or items edited since the last publish.
    pub changed: bool,
    /// A head newer than the last, whose publish ended without knowing
    /// whether any node stored it. Its list is served all the same, as
    /// storers may hold the head; at most one per feed.
    #[serde(skip)]
    pub pending: Option<OwnPublish>,
    /// The lists of pending heads replaced or forgotten since the last publish
    /// recorded, eD2K, the newest last. A node may hold one of those heads, and
    /// found there it is this device's own.
    #[serde(skip)]
    pub replaced_lists: Vec<String>,
    /// Listed in the public feed index, for anyone to find in Discover, as
    /// well as by its link.
    pub listed: bool,
    /// The stamp of the last listing of it sent, not a withdrawal; 0 if none
    /// ever was. Once it is taken out, its withdrawal is sent until that
    /// listing has lapsed, and never for a feed no listing named.
    #[serde(skip)]
    pub listing_sent_at: i64,
    /// A head of it newer than any this device published was found on the
    /// network. This device sends nothing of the feed until the user publishes
    /// it again, over that one: see [`Self::newer_waiting`].
    #[serde(skip)]
    pub newer: Option<NewerHead>,
}

impl OwnFeed {
    /// The newer head the user has yet to answer. One a publish has gone over,
    /// that publish still pending, no longer holds the feed back.
    pub fn newer_waiting(&self) -> Option<NewerHead> {
        let pending = self.pending.as_ref().map_or(0, |pending| pending.sequence);
        self.newer.filter(|newer| newer.sequence >= pending)
    }
}

/// How many of a feed's replaced lists are kept (see [`OwnFeed::replaced_lists`]).
const REPLACED_LISTS_KEPT: usize = 8;

/// A head of a feed of ours another device of this identity published, or this
/// one did after the backup its database was restored from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct NewerHead {
    pub sequence: i64,
    /// It is a tombstone: the feed was deleted there.
    pub deleted: bool,
}

/// A listing or withdrawal of a feed of ours to sign and send now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueListing {
    pub salt: String,
    pub withdrawn: bool,
    /// Its timestamp: past every one sent for the feed before, so it
    /// outranks them.
    pub stamp: i64,
}

/// The tombstone a deleted feed of ours keeps sending, as
/// [`Database::feed_own_delete`] records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedFeed {
    pub sequence: i64,
    pub title: String,
    /// When every live head of it has lapsed at its storers, and the
    /// tombstone need be sent no more.
    pub until: i64,
    pub due_at: i64,
}

/// A deleted feed of ours whose tombstone head is to be sent now (see
/// [`Database::feed_tombstones_due`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueTombstone {
    pub salt: String,
    pub sequence: i64,
    pub title: String,
}

/// A public feed the index listed, as Discover last found it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DiscoveredFeed {
    pub publisher: String,
    pub salt: String,
    pub title: String,
    pub description: String,
    pub item_count: i64,
    pub list_size: i64,
    /// The sum of the sizes of the files its list names, as its listing says.
    pub total_size: i64,
    /// The head's sequence: the publisher's clock, in milliseconds, at its
    /// last publish.
    pub sequence: i64,
    /// When the publisher last signed its listing, which it does with every
    /// publish and daily while it runs.
    pub listed_at: i64,
    /// When this side first found it in the index.
    pub first_seen: i64,
    /// Its listing said followers cannot fetch its files now. Shown only
    /// while its publisher runs, as `DiscoveredFeedInfo::cannot_share`.
    #[serde(skip)]
    pub listing_cannot_share: bool,
}

/// One file in a feed, published or followed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FeedItem {
    pub ed2k: String,
    pub name: String,
    pub size: i64,
    #[serde(default)]
    pub aich: String,
    pub blake3: String,
    #[serde(default)]
    pub note: String,
}

/// A feed this identity follows.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FollowedFeed {
    pub publisher: String,
    pub salt: String,
    pub title: String,
    pub description: String,
    /// The highest sequence accepted; a head with a lower one is ignored.
    pub sequence: i64,
    pub list_ed2k: String,
    pub list_blake3: String,
    pub list_size: i64,
    pub item_count: i64,
    /// The sum of the sizes of the files the newest head's list names, as
    /// its publisher counted them.
    pub total_size: i64,
    /// `"waiting"` (no list yet), `"ok"`, `"fetching"` (a newer list on its
    /// way) or `"broken"` (the list did not match its head, or did not parse).
    pub state: String,
    /// The sequence of the list held, which may trail `sequence` while a
    /// newer one is fetched.
    pub list_sequence: i64,
    /// The list held, which `list_*` stops naming once a newer head is
    /// taken up: what is served to other followers meanwhile.
    pub held_ed2k: String,
    pub held_blake3: String,
    pub held_size: i64,
    pub unread: i64,
    pub followed_at: i64,
    pub checked_at: i64,
    pub auto_download: bool,
    /// Per item, in MiB; 0 for no cap. [`FEED_AUTO_DEFAULT_ITEM_MIB`] for
    /// a new follow.
    pub auto_max_item_mib: i64,
    /// Per [`FEED_AUTO_WINDOW_SECS`], in MiB; 0 for no cap.
    /// [`FEED_AUTO_DEFAULT_DAY_MIB`] for a new follow.
    pub auto_max_day_mib: i64,
    /// The folder in `Feeds` its files finish in, fixed by the first one
    /// downloaded; empty before.
    pub folder: String,
    /// When auto-download was last turned on: it takes the files first seen
    /// since. 0 when it was turned on before this was kept.
    pub auto_since: i64,
    /// When a head of the feed was last found, newer or not: by a lookup or
    /// pushed by a friend. 0 before the first.
    pub seen_at: i64,
    /// Its publisher deleted it: the newest head is a tombstone. Its items
    /// and files stay; no list is fetched for it and nothing more is
    /// auto-downloaded, as nothing newer will come.
    pub deleted: bool,
    /// "Share files from this feed": its downloads are advertised and served
    /// as any download is, and its folder is shared. Off by default.
    pub share_files: bool,
    /// The file types auto-download takes, as eD2K type terms
    /// (`search::index::infer_file_type`) joined by commas; empty for every
    /// type. Kept in the `auto_category` column.
    pub auto_types: String,
}

/// An item of a followed feed's list, with what this side knows of it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FollowedItem {
    #[serde(flatten)]
    pub item: FeedItem,
    /// When this side first saw it in the feed.
    pub first_seen: i64,
    /// Not read yet.
    pub is_new: bool,
    /// Dropped from the list by the publisher; kept here, and shown so.
    pub removed: bool,
    /// Started here, by hand or by auto-download.
    pub downloaded: bool,
    /// Its download was cancelled from the feed since. Still `downloaded`, so
    /// auto-download does not start it again.
    pub cancelled: bool,
    /// The name its finished file was saved under in the feed's folder, which
    /// is not the item's where another file had that one, or once the publisher
    /// renames it. Empty before it finished, and for one finished by a build
    /// that did not keep it.
    #[serde(skip)]
    pub saved_as: String,
}

/// A file another followed feed downloaded, as
/// [`Database::feed_downloaded_elsewhere`] finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElsewhereCopy {
    pub ed2k: String,
    pub folder: String,
    pub title: String,
    pub name: String,
    pub size: i64,
    /// As [`FollowedItem::saved_as`].
    pub saved_as: String,
}

/// A file kept in a feed's folder when the feed was unfollowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftFile {
    pub ed2k: String,
    /// The name it has there; empty when that could not be looked up.
    pub saved_as: String,
    pub size: i64,
}

/// A head just published, as [`Database::feed_own_published`] records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnPublish {
    pub sequence: i64,
    pub list_ed2k: String,
    pub list_blake3: String,
    pub list_size: i64,
    pub item_count: i64,
    pub total_size: i64,
    pub title: String,
    pub description: String,
}

/// A head taken up by a follower, as [`Database::feed_take_head`] records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenHead {
    pub sequence: i64,
    pub title: String,
    pub description: String,
    pub list_ed2k: String,
    pub list_blake3: String,
    pub list_size: i64,
    pub item_count: i64,
    pub total_size: i64,
    /// A tombstone: only the sequence, and the title when none is held, are
    /// taken.
    pub deleted: bool,
}

/// What taking up a new list changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListUpdate {
    pub added: Vec<FeedItem>,
    pub removed: usize,
}

impl Database {
    /// Make the feeds tables, and bring one an earlier build made up to
    /// date. Once per database: every feeds call comes through here, and the
    /// tables stay made. Not marked done until it all succeeded, so a
    /// failure is tried again by the next call.
    fn ensure_feeds_locked(&self, conn: &Connection) -> anyhow::Result<()> {
        use std::sync::atomic::Ordering;
        if self.feeds_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        Self::shape_feeds_locked(conn)?;
        self.feeds_ready.store(true, Ordering::Release);
        Ok(())
    }

    fn shape_feeds_locked(conn: &Connection) -> anyhow::Result<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS feeds_own (
                salt TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                sequence INTEGER NOT NULL DEFAULT 0,
                list_ed2k TEXT NOT NULL DEFAULT '',
                list_blake3 TEXT NOT NULL DEFAULT '',
                list_size INTEGER NOT NULL DEFAULT 0,
                item_count INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                published_at INTEGER NOT NULL DEFAULT 0,
                published_title TEXT NOT NULL DEFAULT '',
                published_description TEXT NOT NULL DEFAULT '',
                changed INTEGER NOT NULL DEFAULT 0,
                pending_sequence INTEGER NOT NULL DEFAULT 0,
                pending_ed2k TEXT NOT NULL DEFAULT '',
                pending_blake3 TEXT NOT NULL DEFAULT '',
                pending_size INTEGER NOT NULL DEFAULT 0,
                pending_item_count INTEGER NOT NULL DEFAULT 0,
                pending_title TEXT NOT NULL DEFAULT '',
                pending_description TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS feeds_own_items (
                salt TEXT NOT NULL,
                position INTEGER NOT NULL,
                ed2k TEXT NOT NULL,
                name TEXT NOT NULL,
                size INTEGER NOT NULL,
                aich TEXT NOT NULL DEFAULT '',
                blake3 TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (salt, ed2k)
            );
            CREATE TABLE IF NOT EXISTS feeds_own_downloads (
                salt TEXT NOT NULL,
                ed2k TEXT NOT NULL,
                follower TEXT NOT NULL,
                at INTEGER NOT NULL,
                PRIMARY KEY (salt, ed2k, follower)
            );
            CREATE TABLE IF NOT EXISTS feeds_followed (
                publisher TEXT NOT NULL,
                salt TEXT NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                sequence INTEGER NOT NULL DEFAULT 0,
                list_ed2k TEXT NOT NULL DEFAULT '',
                list_blake3 TEXT NOT NULL DEFAULT '',
                list_size INTEGER NOT NULL DEFAULT 0,
                item_count INTEGER NOT NULL DEFAULT 0,
                state TEXT NOT NULL DEFAULT 'waiting',
                list_sequence INTEGER NOT NULL DEFAULT 0,
                held_ed2k TEXT NOT NULL DEFAULT '',
                held_blake3 TEXT NOT NULL DEFAULT '',
                held_size INTEGER NOT NULL DEFAULT 0,
                unread INTEGER NOT NULL DEFAULT 0,
                followed_at INTEGER NOT NULL,
                checked_at INTEGER NOT NULL DEFAULT 0,
                auto_download INTEGER NOT NULL DEFAULT 0,
                auto_max_item_mib INTEGER NOT NULL DEFAULT 1024,
                auto_max_day_mib INTEGER NOT NULL DEFAULT 4096,
                auto_category TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (publisher, salt)
            );
            CREATE TABLE IF NOT EXISTS feeds_followed_items (
                publisher TEXT NOT NULL,
                salt TEXT NOT NULL,
                ed2k TEXT NOT NULL,
                name TEXT NOT NULL,
                size INTEGER NOT NULL,
                aich TEXT NOT NULL DEFAULT '',
                blake3 TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                first_seen INTEGER NOT NULL,
                is_new INTEGER NOT NULL DEFAULT 1,
                removed INTEGER NOT NULL DEFAULT 0,
                downloaded INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (publisher, salt, ed2k)
            );
            CREATE TABLE IF NOT EXISTS feeds_auto_started (
                publisher TEXT NOT NULL,
                salt TEXT NOT NULL,
                at INTEGER NOT NULL,
                bytes INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS feeds_auto_started_feed ON feeds_auto_started (publisher, salt, at);
            CREATE TABLE IF NOT EXISTS feeds_discovered (
                publisher TEXT NOT NULL,
                salt TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                item_count INTEGER NOT NULL DEFAULT 0,
                list_size INTEGER NOT NULL DEFAULT 0,
                sequence INTEGER NOT NULL DEFAULT 0,
                listed_at INTEGER NOT NULL DEFAULT 0,
                first_seen INTEGER NOT NULL,
                PRIMARY KEY (publisher, salt)
            );
            -- Deleted feeds of ours whose last listing may still be live: their
            -- withdrawal is sent daily until it lapses.
            CREATE TABLE IF NOT EXISTS feeds_own_withdrawn (
                salt TEXT PRIMARY KEY,
                listing_sent_at INTEGER NOT NULL,
                listing_stamp INTEGER NOT NULL,
                sent_at INTEGER NOT NULL DEFAULT 0
            );
            -- Deleted feeds of ours whose live heads storers may still hold:
            -- their tombstone head, at `sequence`, is signed and sent again
            -- whenever `due_at` comes, until `until`.
            CREATE TABLE IF NOT EXISTS feeds_own_deleted (
                salt TEXT PRIMARY KEY,
                sequence INTEGER NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                until INTEGER NOT NULL,
                due_at INTEGER NOT NULL DEFAULT 0
            );
            -- Feeds and publishers the user hid from Discover; an empty salt
            -- hides every feed of the publisher.
            CREATE TABLE IF NOT EXISTS feeds_hidden (
                publisher TEXT NOT NULL,
                salt TEXT NOT NULL,
                PRIMARY KEY (publisher, salt)
            );
            -- The lists our feeds' heads name, published and pending, as sent:
            -- the files they are served from are not in a backup.
            CREATE TABLE IF NOT EXISTS feeds_own_lists (
                salt TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                bytes BLOB NOT NULL,
                PRIMARY KEY (salt, sequence)
            );
            -- Feeds unfollowed with their files kept: the folder those are in,
            -- given back if the feed is followed again, and the files.
            CREATE TABLE IF NOT EXISTS feeds_left (
                publisher TEXT NOT NULL,
                salt TEXT NOT NULL,
                folder TEXT NOT NULL,
                PRIMARY KEY (publisher, salt)
            );
            CREATE TABLE IF NOT EXISTS feeds_left_items (
                publisher TEXT NOT NULL,
                salt TEXT NOT NULL,
                ed2k TEXT NOT NULL,
                saved_as TEXT NOT NULL,
                size INTEGER NOT NULL,
                PRIMARY KEY (publisher, salt, ed2k)
            );
            -- Per-day counts a development build kept before the rolling window.
            DROP TABLE IF EXISTS feeds_auto_bytes;",
        )?;
        // A table made by a development build before these columns. Each is
        // checked on its own, so one added before a crash is not added twice.
        for (table, column, kind) in [
            ("feeds_own", "published_title", "TEXT NOT NULL DEFAULT ''"),
            ("feeds_own", "published_description", "TEXT NOT NULL DEFAULT ''"),
            ("feeds_own", "changed", "INTEGER NOT NULL DEFAULT 0"),
            ("feeds_own", "pending_sequence", "INTEGER NOT NULL DEFAULT 0"),
            ("feeds_own", "pending_ed2k", "TEXT NOT NULL DEFAULT ''"),
            ("feeds_own", "pending_blake3", "TEXT NOT NULL DEFAULT ''"),
            ("feeds_own", "pending_size", "INTEGER NOT NULL DEFAULT 0"),
            ("feeds_own", "pending_item_count", "INTEGER NOT NULL DEFAULT 0"),
            ("feeds_own", "pending_title", "TEXT NOT NULL DEFAULT ''"),
            ("feeds_own", "pending_description", "TEXT NOT NULL DEFAULT ''"),
            ("feeds_own", "listed", "INTEGER NOT NULL DEFAULT 0"),
            ("feeds_own", "listing_sent_at", "INTEGER NOT NULL DEFAULT 0"),
            ("feeds_own", "listing_stamp", "INTEGER NOT NULL DEFAULT 0"),
            ("feeds_own", "refreshed_at", "INTEGER NOT NULL DEFAULT 0"),
            // What the files a head's list names come to; 0 before this column.
            ("feeds_own", "total_size", "INTEGER NOT NULL DEFAULT 0"),
            ("feeds_own", "pending_total_size", "INTEGER NOT NULL DEFAULT 0"),
            // A newer head found on the network (see `NewerHead`); 0 for none.
            ("feeds_own", "newer_sequence", "INTEGER NOT NULL DEFAULT 0"),
            ("feeds_own", "newer_deleted", "INTEGER NOT NULL DEFAULT 0"),
            // See `OwnFeed::replaced_lists`; joined by commas.
            ("feeds_own", "replaced_lists", "TEXT NOT NULL DEFAULT ''"),
            // The folder in `Feeds` its files finish in; empty until the first.
            ("feeds_followed", "folder", "TEXT NOT NULL DEFAULT ''"),
            // When auto-download was last turned on; 0 if not since this column.
            ("feeds_followed", "auto_since", "INTEGER NOT NULL DEFAULT 0"),
            // When a head was last found.
            ("feeds_followed", "seen_at", "INTEGER NOT NULL DEFAULT 0"),
            ("feeds_followed", "total_size", "INTEGER NOT NULL DEFAULT 0"),
            // The newest head taken up was its publisher's tombstone.
            ("feeds_followed", "deleted", "INTEGER NOT NULL DEFAULT 0"),
            // The follower shares the feed's files; off for every feed before.
            ("feeds_followed", "share_files", "INTEGER NOT NULL DEFAULT 0"),
            // See `FollowedItem::saved_as`.
            ("feeds_followed_items", "saved_as", "TEXT NOT NULL DEFAULT ''"),
            ("feeds_discovered", "total_size", "INTEGER NOT NULL DEFAULT 0"),
            // The listing said its files cannot be fetched now; 0 before this
            // column, until a walk hears the feed again.
            ("feeds_discovered", "cannot_share", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            let present: bool = conn.query_row(
                "SELECT COUNT(*) > 0 FROM pragma_table_info(?1) WHERE name = ?2",
                params![table, column],
                |row| row.get(0),
            )?;
            if !present {
                // The column and what fills it in go in together: a crash
                // between them would leave the column, never filled in.
                let tx = conn.unchecked_transaction()?;
                tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind};"))?;
                // Feeds followed before it was kept count as seen now: one
                // already gone says so once it has been missed long enough,
                // not on the first start after the update.
                if column == "seen_at" {
                    tx.execute(
                        "UPDATE feeds_followed SET seen_at = ?1 WHERE list_sequence != 0",
                        params![chrono::Utc::now().timestamp()],
                    )?;
                }
                tx.commit()?;
            }
        }
        Ok(())
    }

    // ── Publishing ──────────────────────────────────────────────────────

    pub fn feeds_own(&self) -> anyhow::Result<Vec<OwnFeed>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let mut stmt = conn.prepare(
            "SELECT salt, title, description, sequence, list_ed2k, list_blake3, list_size, item_count,
                    created_at, published_at, published_title, published_description, changed,
                    pending_sequence, pending_ed2k, pending_blake3, pending_size, pending_item_count,
                    pending_title, pending_description, listed, listing_sent_at, refreshed_at,
                    total_size, pending_total_size, newer_sequence, newer_deleted, replaced_lists
             FROM feeds_own ORDER BY created_at",
        )?;
        let rows = stmt
            .query_map([], |row| {
                let pending_sequence: i64 = row.get(13)?;
                let pending = if pending_sequence > 0 {
                    Some(OwnPublish {
                        sequence: pending_sequence,
                        list_ed2k: row.get(14)?,
                        list_blake3: row.get(15)?,
                        list_size: row.get(16)?,
                        item_count: row.get(17)?,
                        total_size: row.get(24)?,
                        title: row.get(18)?,
                        description: row.get(19)?,
                    })
                } else {
                    None
                };
                Ok(OwnFeed {
                    salt: row.get(0)?,
                    title: row.get(1)?,
                    description: row.get(2)?,
                    sequence: row.get(3)?,
                    list_ed2k: row.get(4)?,
                    list_blake3: row.get(5)?,
                    list_size: row.get(6)?,
                    item_count: row.get(7)?,
                    total_size: row.get(23)?,
                    created_at: row.get(8)?,
                    published_at: row.get(9)?,
                    published_title: row.get(10)?,
                    published_description: row.get(11)?,
                    changed: row.get::<_, i64>(12)? != 0,
                    pending,
                    replaced_lists: row
                        .get::<_, String>(27)?
                        .split(',')
                        .filter(|list| !list.is_empty())
                        .map(str::to_string)
                        .collect(),
                    listed: row.get::<_, i64>(20)? != 0,
                    listing_sent_at: row.get(21)?,
                    refreshed_at: row.get(22)?,
                    newer: match row.get::<_, i64>(25)? {
                        0 => None,
                        sequence => Some(NewerHead { sequence, deleted: row.get::<_, i64>(26)? != 0 }),
                    },
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn feed_own(&self, salt: &str) -> anyhow::Result<Option<OwnFeed>> {
        Ok(self.feeds_own()?.into_iter().find(|feed| feed.salt == salt))
    }

    /// Start a feed. `false` when the identity already has as many as it may.
    pub fn feed_own_create(
        &self,
        salt: &str,
        title: &str,
        description: &str,
        listed: bool,
        now: i64,
        max: usize,
    ) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM feeds_own", [], |row| row.get(0))?;
        if count as usize >= max {
            return Ok(false);
        }
        conn.execute(
            "INSERT INTO feeds_own (salt, title, description, created_at, listed) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![salt, title, description, now, listed],
        )?;
        Ok(true)
    }

    pub fn feed_own_set_details(&self, salt: &str, title: &str, description: &str) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        Ok(conn.execute(
            "UPDATE feeds_own SET title = ?2, description = ?3,
                    changed = changed OR title != ?2 OR description != ?3
             WHERE salt = ?1",
            params![salt, title, description],
        )? > 0)
    }

    /// A feed's items, in the publisher's order.
    pub fn feed_own_items(&self, salt: &str) -> anyhow::Result<Vec<FeedItem>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        Self::feed_own_items_locked(&conn, salt)
    }

    fn feed_own_items_locked(conn: &Connection, salt: &str) -> anyhow::Result<Vec<FeedItem>> {
        let mut stmt = conn.prepare(
            "SELECT ed2k, name, size, aich, blake3, note FROM feeds_own_items
             WHERE salt = ?1 ORDER BY position",
        )?;
        let rows = stmt
            .query_map(params![salt], |row| {
                Ok(FeedItem {
                    ed2k: row.get(0)?,
                    name: row.get(1)?,
                    size: row.get(2)?,
                    aich: row.get(3)?,
                    blake3: row.get(4)?,
                    note: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Replace a feed's items with `items`, in that order. `false` when
    /// there is no such feed. The feed counts as changed only when the items
    /// differ from those held, in order or in any field: saving the same
    /// list again leaves an up-to-date feed up to date.
    pub fn feed_own_set_items(&self, salt: &str, items: &[FeedItem]) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        let found: bool =
            tx.query_row("SELECT COUNT(*) > 0 FROM feeds_own WHERE salt = ?1", params![salt], |row| row.get(0))?;
        if !found {
            return Ok(false);
        }
        if Self::feed_own_items_locked(&tx, salt)? == items {
            return Ok(true);
        }
        tx.execute("UPDATE feeds_own SET changed = 1 WHERE salt = ?1", params![salt])?;
        tx.execute("DELETE FROM feeds_own_items WHERE salt = ?1", params![salt])?;
        {
            let mut insert = tx.prepare(
                "INSERT OR IGNORE INTO feeds_own_items (salt, position, ed2k, name, size, aich, blake3, note)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for (position, item) in items.iter().enumerate() {
                insert.execute(params![
                    salt,
                    position as i64,
                    item.ed2k,
                    item.name,
                    item.size,
                    item.aich,
                    item.blake3,
                    item.note
                ])?;
            }
        }
        tx.commit()?;
        Ok(true)
    }

    /// Record a head published for `salt`: its list, and the title and
    /// description it carried, in place of any pending head. `items` are
    /// those its list was made from, with any the user knows it leaves out for
    /// their type (`sharing::never_shared`), compared with the items held now so
    /// an edit saved while the head was out still counts as unpublished; `None`
    /// when they are not known, and the feed counts as changed. `false`,
    /// changing nothing, when a later sequence is recorded already.
    pub fn feed_own_published(
        &self,
        salt: &str,
        published: &OwnPublish,
        items: Option<&[FeedItem]>,
        now: i64,
    ) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        let items_changed = match items {
            Some(items) => Self::feed_own_items_locked(&tx, salt)? != items,
            None => true,
        };
        let recorded = tx.execute(
            "UPDATE feeds_own SET sequence = ?2, list_ed2k = ?3, list_blake3 = ?4, list_size = ?5,
                    item_count = ?6, published_at = ?7, published_title = ?8, published_description = ?9,
                    changed = (title != ?8 OR description != ?9 OR ?10), total_size = ?11,
                    pending_sequence = 0, pending_ed2k = '', pending_blake3 = '', pending_size = 0,
                    pending_item_count = 0, pending_title = '', pending_description = '',
                    pending_total_size = 0,
                    newer_sequence = CASE WHEN newer_sequence > ?2 THEN newer_sequence ELSE 0 END,
                    replaced_lists = ''
             WHERE salt = ?1 AND sequence < ?2",
            params![
                salt,
                published.sequence,
                published.list_ed2k,
                published.list_blake3,
                published.list_size,
                published.item_count,
                now,
                published.title,
                published.description,
                items_changed,
                published.total_size,
            ],
        )? > 0;
        if recorded {
            Self::prune_own_lists(&tx, salt)?;
        }
        // Who downloaded a file the feed no longer lists is no longer shown.
        if let Some(items) = items.filter(|_| recorded) {
            let listed: std::collections::HashSet<&str> = items.iter().map(|item| item.ed2k.as_str()).collect();
            let counted: Vec<String> = {
                let mut stmt = tx.prepare("SELECT DISTINCT ed2k FROM feeds_own_downloads WHERE salt = ?1")?;
                let rows = stmt.query_map(params![salt], |row| row.get(0))?.collect::<Result<Vec<String>, _>>()?;
                rows
            };
            for ed2k in counted.iter().filter(|ed2k| !listed.contains(ed2k.as_str())) {
                tx.execute("DELETE FROM feeds_own_downloads WHERE salt = ?1 AND ed2k = ?2", params![salt, ed2k])?;
            }
        }
        tx.commit()?;
        Ok(recorded)
    }

    /// Keep `pending` as `salt`'s pending head, in place of any before it,
    /// or with `None` forget the one kept. The list of the one before is noted
    /// (see [`OwnFeed::replaced_lists`]). `false`, changing nothing, when
    /// `pending` is no newer than the head published.
    pub fn feed_own_set_pending(&self, salt: &str, pending: Option<&OwnPublish>) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let conn = conn.unchecked_transaction()?;
        let before: Option<(i64, String, String)> = conn
            .query_row(
                "SELECT pending_sequence, pending_ed2k, replaced_lists FROM feeds_own WHERE salt = ?1",
                params![salt],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let changed = match pending {
            Some(pending) => conn.execute(
                "UPDATE feeds_own SET pending_sequence = ?2, pending_ed2k = ?3, pending_blake3 = ?4,
                        pending_size = ?5, pending_item_count = ?6, pending_title = ?7, pending_description = ?8,
                        pending_total_size = ?9
                 WHERE salt = ?1 AND sequence < ?2",
                params![
                    salt,
                    pending.sequence,
                    pending.list_ed2k,
                    pending.list_blake3,
                    pending.list_size,
                    pending.item_count,
                    pending.title,
                    pending.description,
                    pending.total_size,
                ],
            )?,
            None => conn.execute(
                "UPDATE feeds_own SET pending_sequence = 0, pending_ed2k = '', pending_blake3 = '', pending_size = 0,
                        pending_item_count = 0, pending_title = '', pending_description = '', pending_total_size = 0
                 WHERE salt = ?1",
                params![salt],
            )?,
        };
        let replaced = before.filter(|(sequence, list, _)| {
            changed > 0 && *sequence > 0 && !list.is_empty() && pending.is_none_or(|pending| pending.list_ed2k != *list)
        });
        if let Some((_, list, held)) = replaced {
            let mut lists: Vec<&str> = held.split(',').filter(|held| !held.is_empty() && *held != list).collect();
            lists.push(&list);
            let kept = lists[lists.len().saturating_sub(REPLACED_LISTS_KEPT)..].join(",");
            conn.execute("UPDATE feeds_own SET replaced_lists = ?2 WHERE salt = ?1", params![salt, kept])?;
        }
        Self::prune_own_lists(&conn, salt)?;
        conn.commit()?;
        Ok(changed > 0)
    }

    /// Forget the lists kept for `salt` that neither of its heads names.
    fn prune_own_lists(conn: &Connection, salt: &str) -> rusqlite::Result<usize> {
        conn.execute(
            "DELETE FROM feeds_own_lists WHERE salt = ?1 AND NOT EXISTS (
                SELECT 1 FROM feeds_own o WHERE o.salt = ?1
                    AND feeds_own_lists.sequence IN (o.sequence, o.pending_sequence))",
            params![salt],
        )
    }

    /// Keep `bytes`, the list head `sequence` of `salt` names, that head being
    /// its published or pending one.
    pub fn feed_own_keep_list(&self, salt: &str, sequence: i64, bytes: &[u8]) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute(
            "INSERT OR REPLACE INTO feeds_own_lists (salt, sequence, bytes) VALUES (?1, ?2, ?3)",
            params![salt, sequence, bytes],
        )?;
        Ok(())
    }

    /// The list kept for head `sequence` of `salt`.
    pub fn feed_own_kept_list(&self, salt: &str, sequence: i64) -> anyhow::Result<Option<Vec<u8>>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        Ok(conn
            .query_row(
                "SELECT bytes FROM feeds_own_lists WHERE salt = ?1 AND sequence = ?2",
                params![salt, sequence],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Record that head `sequence` of `salt` was signed and sent again. When
    /// the user last published stays as it was.
    pub fn feed_own_republished(&self, salt: &str, sequence: i64, now: i64) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute(
            "UPDATE feeds_own SET refreshed_at = ?3 WHERE salt = ?1 AND sequence = ?2",
            params![salt, sequence, now],
        )?;
        Ok(())
    }

    /// Record `newer`, a head of `salt` found on the network past the one
    /// this device published. Whether that is news.
    pub fn feed_own_note_newer(&self, salt: &str, newer: NewerHead) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        Ok(conn.execute(
            "UPDATE feeds_own SET newer_sequence = ?2, newer_deleted = ?3
             WHERE salt = ?1 AND sequence < ?2 AND newer_sequence < ?2",
            params![salt, newer.sequence, newer.deleted],
        )? > 0)
    }

    /// Take `ed2ks` out of `salt`'s items, the rest staying in their order.
    pub fn feed_own_remove_items(&self, salt: &str, ed2ks: &[String]) -> anyhow::Result<()> {
        if ed2ks.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        for ed2k in ed2ks {
            tx.execute("DELETE FROM feeds_own_items WHERE salt = ?1 AND ed2k = ?2", params![salt, ed2k])?;
        }
        tx.execute("UPDATE feeds_own SET changed = 1 WHERE salt = ?1", params![salt])?;
        tx.commit()?;
        Ok(())
    }

    /// The list the last head names is gone and its items no longer make
    /// it: the feed needs publishing again.
    pub fn feed_own_mark_changed(&self, salt: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute("UPDATE feeds_own SET changed = 1 WHERE salt = ?1", params![salt])?;
        Ok(())
    }

    /// Delete a feed of ours. One whose last listing, sent at most
    /// `listing_ttl` seconds before `now`, may still be live is kept as a
    /// withdrawal to send (see [`Self::feed_withdrawals_due`]). With
    /// `tombstone`, its tombstone head is kept to send again until its
    /// `until` (see [`Self::feed_tombstones_due`]), next due at `due_at`:
    /// the delete sends it first itself.
    pub fn feed_own_delete(
        &self,
        salt: &str,
        now: i64,
        listing_ttl: i64,
        tombstone: Option<&DeletedFeed>,
    ) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO feeds_own_withdrawn (salt, listing_sent_at, listing_stamp, sent_at)
             SELECT salt, listing_sent_at, listing_stamp, 0 FROM feeds_own
             WHERE salt = ?1 AND listing_sent_at > 0 AND listing_sent_at >= ?2",
            params![salt, now - listing_ttl],
        )?;
        if let Some(tombstone) = tombstone {
            tx.execute(
                "INSERT OR REPLACE INTO feeds_own_deleted (salt, sequence, title, until, due_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![salt, tombstone.sequence, tombstone.title, tombstone.until, tombstone.due_at],
            )?;
        }
        tx.execute("DELETE FROM feeds_own_items WHERE salt = ?1", params![salt])?;
        tx.execute("DELETE FROM feeds_own_downloads WHERE salt = ?1", params![salt])?;
        tx.execute("DELETE FROM feeds_own_lists WHERE salt = ?1", params![salt])?;
        tx.execute("DELETE FROM feeds_own WHERE salt = ?1", params![salt])?;
        tx.commit()?;
        Ok(())
    }

    /// Note followers who downloaded files of our feeds from us:
    /// `(salt, ed2k, follower)`, lowercase hex, at `now`. Each follower counts
    /// once per file, however often they fetch it again, and a file stops
    /// being counted at [`FEED_DOWNLOADS_PER_FILE_MAX`].
    pub fn feed_own_note_downloads(&self, downloads: &[(String, String, String)], now: i64) -> anyhow::Result<()> {
        if downloads.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        {
            let mut insert = tx.prepare(
                "INSERT OR IGNORE INTO feeds_own_downloads (salt, ed2k, follower, at)
                 SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (SELECT 1 FROM feeds_own WHERE salt = ?1)
                    AND (SELECT COUNT(*) FROM feeds_own_downloads WHERE salt = ?1 AND ed2k = ?2) < ?5",
            )?;
            for (salt, ed2k, follower) in downloads {
                insert.execute(params![salt, ed2k, follower, now, FEED_DOWNLOADS_PER_FILE_MAX])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// How many followers downloaded each file of a feed of ours from us, by
    /// lowercase eD2K hash.
    pub fn feed_own_download_counts(&self, salt: &str) -> anyhow::Result<std::collections::HashMap<String, u32>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let mut stmt = conn.prepare(
            "SELECT ed2k, COUNT(*) FROM feeds_own_downloads WHERE salt = ?1 GROUP BY ed2k",
        )?;
        let rows = stmt
            .query_map(params![salt], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows.into_iter().map(|(ed2k, n)| (ed2k, u32::try_from(n).unwrap_or(u32::MAX))).collect())
    }

    /// List a feed of ours in the public index, or take it out. `false` when
    /// there is no such feed.
    pub fn feed_own_set_listed(&self, salt: &str, listed: bool) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        Ok(conn.execute("UPDATE feeds_own SET listed = ?2 WHERE salt = ?1", params![salt, listed])? > 0)
    }

    /// The stamp of a listing or withdrawal signed at `now`, past `last`: the
    /// newest one stands. One further ahead than storers accept was signed
    /// while the clock ran fast and none of them has it, so the count starts
    /// again from `now` rather than being refused until time catches up.
    fn listing_stamp_after(last: i64, now: i64) -> i64 {
        const LEAD_ACCEPTED_SECS: i64 = 3600;
        if last > now.saturating_add(LEAD_ACCEPTED_SECS) {
            now
        } else {
            now.max(last.saturating_add(1))
        }
    }

    /// What to send of feed `salt` in the public index at `now`, stamped and
    /// recorded as sent in one step, so a listing and a withdrawal decided
    /// apart can never be stamped out of order: its listing while it is
    /// listed and `published`, or its withdrawal while one it was listed
    /// under, sent at most `listing_ttl` seconds before, may be live.
    /// `None` when there is nothing to send.
    pub fn feed_own_take_listing(
        &self,
        salt: &str,
        published: bool,
        now: i64,
        listing_ttl: i64,
    ) -> anyhow::Result<Option<DueListing>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let row: Option<(bool, i64, i64)> = conn
            .query_row(
                "SELECT listed, listing_sent_at, listing_stamp FROM feeds_own WHERE salt = ?1",
                params![salt],
                |row| Ok((row.get::<_, i64>(0)? != 0, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((listed, sent_at, last_stamp)) = row else {
            return Ok(None);
        };
        let withdrawn = match (listed, published) {
            (true, true) => false,
            (false, _) if sent_at > 0 && now - sent_at <= listing_ttl => true,
            _ => return Ok(None),
        };
        let stamp = Self::listing_stamp_after(last_stamp, now);
        conn.execute(
            "UPDATE feeds_own SET listing_stamp = ?2,
                    listing_sent_at = CASE WHEN ?3 THEN listing_sent_at ELSE ?2 END
             WHERE salt = ?1",
            params![salt, stamp, withdrawn],
        )?;
        Ok(Some(DueListing { salt: salt.to_string(), withdrawn, stamp }))
    }

    /// The withdrawals of deleted feeds due at `now`, stamped, each claimed
    /// until `retry` seconds on: sent at once, then every `interval` seconds
    /// from when one was stored (see [`Self::feed_withdrawal_stored`]), until
    /// the listing it displaces has lapsed, `listing_ttl` after it was sent.
    /// One sent at a time still to come was sent before the clock went back,
    /// and is due.
    pub fn feed_withdrawals_due(
        &self,
        now: i64,
        retry: i64,
        interval: i64,
        listing_ttl: i64,
    ) -> anyhow::Result<Vec<DueListing>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute("DELETE FROM feeds_own_withdrawn WHERE listing_sent_at < ?1", params![now - listing_ttl])?;
        let due: Vec<(String, i64)> = {
            let mut stmt = tx.prepare(
                "SELECT salt, listing_stamp FROM feeds_own_withdrawn WHERE sent_at <= ?1 OR sent_at > ?2",
            )?;
            let rows = stmt
                .query_map(params![now - interval, now], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        let mut out = Vec::with_capacity(due.len());
        for (salt, last_stamp) in due {
            let stamp = Self::listing_stamp_after(last_stamp, now);
            tx.execute(
                "UPDATE feeds_own_withdrawn SET listing_stamp = ?2, sent_at = ?3 WHERE salt = ?1",
                params![salt, stamp, now - interval + retry.min(interval)],
            )?;
            out.push(DueListing { salt, withdrawn: true, stamp });
        }
        tx.commit()?;
        Ok(out)
    }

    /// A node stored the withdrawal of the deleted feed `salt` at `now`.
    pub fn feed_withdrawal_stored(&self, salt: &str, now: i64) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute("UPDATE feeds_own_withdrawn SET sent_at = ?2 WHERE salt = ?1", params![salt, now])?;
        Ok(())
    }

    /// The tombstones of deleted feeds due at `now`, each claimed until
    /// `retry` seconds on, so a tick and a send already out never both sign
    /// one: a send that gets through moves it further (see
    /// [`Self::feed_tombstone_due_at`]). One past its `until` is forgotten. A
    /// due time further ahead than `retry` and `interval` together was set
    /// before the clock went back, and counts as due.
    pub fn feed_tombstones_due(&self, now: i64, retry: i64, interval: i64) -> anyhow::Result<Vec<DueTombstone>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute("DELETE FROM feeds_own_deleted WHERE until < ?1", params![now])?;
        let due: Vec<DueTombstone> = {
            let mut stmt = tx.prepare(
                "SELECT salt, sequence, title FROM feeds_own_deleted WHERE due_at <= ?1 OR due_at > ?2",
            )?;
            let rows = stmt
                .query_map(params![now, now.saturating_add(retry).saturating_add(interval)], |row| {
                    Ok(DueTombstone { salt: row.get(0)?, sequence: row.get(1)?, title: row.get(2)? })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        for tombstone in &due {
            tx.execute(
                "UPDATE feeds_own_deleted SET due_at = ?2 WHERE salt = ?1",
                params![tombstone.salt, now.saturating_add(retry)],
            )?;
        }
        tx.commit()?;
        Ok(due)
    }

    /// When the tombstone of the deleted feed `salt` is next to be sent.
    pub fn feed_tombstone_due_at(&self, salt: &str, due_at: i64) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute("UPDATE feeds_own_deleted SET due_at = ?2 WHERE salt = ?1", params![salt, due_at])?;
        Ok(())
    }

    // ── Following ───────────────────────────────────────────────────────

    /// Follow a feed, with auto-download off and its default caps. `false`
    /// when it is followed already. The caps are written out because a
    /// table made by a development build has column defaults of 0.
    ///
    /// One followed before, whose files were kept, has its folder back, unless
    /// another feed has been given that name since.
    pub fn feed_follow(&self, publisher: &str, salt: &str, now: i64) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        let added = tx.execute(
            "INSERT OR IGNORE INTO feeds_followed (publisher, salt, followed_at, auto_max_item_mib, auto_max_day_mib)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![publisher, salt, now, FEED_AUTO_DEFAULT_ITEM_MIB, FEED_AUTO_DEFAULT_DAY_MIB],
        )? > 0;
        let left: Option<String> = tx
            .query_row("SELECT folder FROM feeds_left WHERE publisher = ?1 AND salt = ?2", params![publisher, salt], |row| {
                row.get(0)
            })
            .optional()?;
        if let Some(folder) = left.filter(|_| added) {
            // Compared here: SQLite ignores the case of ASCII letters alone.
            let taken = {
                let mut stmt = tx.prepare("SELECT folder FROM feeds_followed WHERE folder != ''")?;
                let others = stmt.query_map([], |row| row.get(0))?.collect::<Result<Vec<String>, _>>()?;
                others.iter().any(|other| other.to_lowercase() == folder.to_lowercase())
            };
            if !taken {
                tx.execute(
                    "UPDATE feeds_followed SET folder = ?3 WHERE publisher = ?1 AND salt = ?2",
                    params![publisher, salt, folder],
                )?;
            }
        }
        tx.commit()?;
        Ok(added)
    }

    /// Remember, as a feed is unfollowed, the files kept in its folder, in
    /// place of any remembered before. With `reserve` the folder is kept for it
    /// even with none: files may be in it that could not be looked for.
    pub fn feed_remember_left(&self, publisher: &str, salt: &str, files: &[LeftFile], reserve: bool) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        for table in ["feeds_left_items", "feeds_left"] {
            tx.execute(&format!("DELETE FROM {table} WHERE publisher = ?1 AND salt = ?2"), params![publisher, salt])?;
        }
        let kept = (reserve || !files.is_empty())
            && tx.execute(
                "INSERT INTO feeds_left (publisher, salt, folder)
                 SELECT publisher, salt, folder FROM feeds_followed WHERE publisher = ?1 AND salt = ?2 AND folder != ''",
                params![publisher, salt],
            )? > 0;
        if kept {
            for file in files {
                tx.execute(
                    "INSERT OR REPLACE INTO feeds_left_items (publisher, salt, ed2k, saved_as, size)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![publisher, salt, file.ed2k, file.saved_as, file.size],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The files remembered of a followed feed from when it was followed before,
    /// while it has that folder back.
    pub fn feed_left_files(&self, publisher: &str, salt: &str) -> anyhow::Result<Vec<LeftFile>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let mut stmt = conn.prepare(
            "SELECT i.ed2k, i.saved_as, i.size FROM feeds_left_items i
             JOIN feeds_left l ON l.publisher = i.publisher AND l.salt = i.salt
             JOIN feeds_followed f ON f.publisher = i.publisher AND f.salt = i.salt AND f.folder = l.folder
             WHERE i.publisher = ?1 AND i.salt = ?2",
        )?;
        let rows = stmt
            .query_map(params![publisher, salt], |row| {
                Ok(LeftFile { ed2k: row.get(0)?, saved_as: row.get(1)?, size: row.get(2)? })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// The folders in `Feeds` of the feeds followed, for those given one, and
    /// of those unfollowed with files kept: followed again, they look for them.
    pub fn feed_folders(&self) -> anyhow::Result<Vec<String>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let mut stmt = conn.prepare("SELECT folder FROM feeds_followed WHERE folder != '' UNION SELECT folder FROM feeds_left")?;
        let rows = stmt.query_map([], |row| row.get(0))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// The feed downloading into `folder` has its file `ed2k`, saved there as
    /// `saved_as`.
    pub fn feed_note_saved(&self, folder: &str, ed2k: &str, saved_as: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute(
            "UPDATE feeds_followed_items SET saved_as = ?3
             WHERE LOWER(ed2k) = LOWER(?2) AND EXISTS (
                SELECT 1 FROM feeds_followed f WHERE f.publisher = feeds_followed_items.publisher
                    AND f.salt = feeds_followed_items.salt AND f.folder = ?1)",
            params![folder, ed2k, saved_as],
        )?;
        Ok(())
    }

    pub fn feeds_followed(&self) -> anyhow::Result<Vec<FollowedFeed>> {
        self.feeds_followed_where(None)
    }

    pub fn feed_followed(&self, publisher: &str, salt: &str) -> anyhow::Result<Option<FollowedFeed>> {
        Ok(self.feeds_followed_where(Some((publisher, salt)))?.into_iter().next())
    }

    fn feeds_followed_where(&self, key: Option<(&str, &str)>) -> anyhow::Result<Vec<FollowedFeed>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let select = "SELECT publisher, salt, title, description, sequence, list_ed2k, list_blake3, list_size,
                    item_count, state, list_sequence, unread, followed_at, checked_at, auto_download,
                    auto_max_item_mib, auto_max_day_mib, held_ed2k, held_blake3, held_size, folder,
                    auto_since, seen_at, total_size, deleted, share_files, auto_category
             FROM feeds_followed";
        let map = |row: &rusqlite::Row<'_>| {
            Ok(FollowedFeed {
                publisher: row.get(0)?,
                salt: row.get(1)?,
                title: row.get(2)?,
                description: row.get(3)?,
                sequence: row.get(4)?,
                list_ed2k: row.get(5)?,
                list_blake3: row.get(6)?,
                list_size: row.get(7)?,
                item_count: row.get(8)?,
                state: row.get(9)?,
                list_sequence: row.get(10)?,
                unread: row.get(11)?,
                followed_at: row.get(12)?,
                checked_at: row.get(13)?,
                auto_download: row.get::<_, i64>(14)? != 0,
                auto_max_item_mib: row.get(15)?,
                auto_max_day_mib: row.get(16)?,
                held_ed2k: row.get(17)?,
                held_blake3: row.get(18)?,
                held_size: row.get(19)?,
                folder: row.get(20)?,
                auto_since: row.get(21)?,
                seen_at: row.get(22)?,
                total_size: row.get(23)?,
                deleted: row.get::<_, i64>(24)? != 0,
                share_files: row.get::<_, i64>(25)? != 0,
                auto_types: row.get(26)?,
            })
        };
        let rows = match key {
            Some((publisher, salt)) => {
                let mut stmt = conn.prepare(&format!("{select} WHERE publisher = ?1 AND salt = ?2"))?;
                let rows = stmt.query_map(params![publisher, salt], map)?.collect::<Result<Vec<_>, _>>()?;
                rows
            }
            None => {
                let mut stmt = conn.prepare(&format!("{select} ORDER BY followed_at"))?;
                let rows = stmt.query_map([], map)?.collect::<Result<Vec<_>, _>>()?;
                rows
            }
        };
        Ok(rows)
    }

    /// Take up a head newer than the one held. Returns whether it was
    /// newer: an older or equal sequence changes nothing. A tombstone keeps
    /// the list, items and details held, its title filling in only one never
    /// had, and leaves the feed resting on the list it holds, as nothing
    /// newer will come; a live head after it (the publisher published again)
    /// takes the feed back up.
    pub fn feed_take_head(&self, publisher: &str, salt: &str, head: &TakenHead, now: i64) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        if head.deleted {
            return Ok(conn.execute(
                "UPDATE feeds_followed SET sequence = ?3, deleted = 1, checked_at = ?5,
                        title = CASE WHEN title = '' THEN ?4 ELSE title END,
                        state = CASE WHEN list_sequence > 0 THEN 'ok' ELSE 'waiting' END
                 WHERE publisher = ?1 AND salt = ?2 AND sequence < ?3",
                params![publisher, salt, head.sequence, head.title, now],
            )? > 0);
        }
        Ok(conn.execute(
            "UPDATE feeds_followed SET sequence = ?3, title = ?4, description = ?5, list_ed2k = ?6,
                    list_blake3 = ?7, list_size = ?8, item_count = ?9, checked_at = ?10, total_size = ?11,
                    deleted = 0, state = CASE WHEN list_sequence = 0 THEN 'waiting' ELSE 'fetching' END
             WHERE publisher = ?1 AND salt = ?2 AND sequence < ?3",
            params![
                publisher,
                salt,
                head.sequence,
                head.title,
                head.description,
                head.list_ed2k,
                head.list_blake3,
                head.list_size,
                head.item_count,
                now,
                head.total_size,
            ],
        )? > 0)
    }

    /// Note that a head of the feed was found, newer or not.
    pub fn feed_seen(&self, publisher: &str, salt: &str, now: i64) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute(
            "UPDATE feeds_followed SET seen_at = MAX(seen_at, ?3) WHERE publisher = ?1 AND salt = ?2",
            params![publisher, salt, now],
        )?;
        Ok(())
    }

    /// Note a look for the head that found nothing newer.
    pub fn feed_checked(&self, publisher: &str, salt: &str, now: i64) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute(
            "UPDATE feeds_followed SET checked_at = ?3 WHERE publisher = ?1 AND salt = ?2",
            params![publisher, salt, now],
        )?;
        Ok(())
    }

    /// The list held is gone from disk: fetch the current one again. Its
    /// items stay, so what the new one adds is still news. A deleted feed
    /// has no current one to fetch, and keeps its items as they are.
    pub fn feed_lost_held(&self, publisher: &str, salt: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute(
            "UPDATE feeds_followed SET list_sequence = -1, held_ed2k = '', held_blake3 = '', held_size = 0,
                    state = 'fetching'
             WHERE publisher = ?1 AND salt = ?2 AND list_sequence > 0 AND deleted = 0",
            params![publisher, salt],
        )?;
        Ok(())
    }

    /// Take a broken list as owed again, for the user to have it fetched once
    /// more. The sequence whose list was broken, or `None` if none was.
    pub fn feed_clear_broken(&self, publisher: &str, salt: &str) -> anyhow::Result<Option<i64>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let sequence: Option<i64> = conn
            .query_row(
                "SELECT sequence FROM feeds_followed WHERE publisher = ?1 AND salt = ?2 AND state = 'broken'",
                params![publisher, salt],
                |row| row.get(0),
            )
            .optional()?;
        if sequence.is_some() {
            conn.execute(
                "UPDATE feeds_followed SET state = CASE WHEN list_sequence = 0 THEN 'waiting' ELSE 'fetching' END
                 WHERE publisher = ?1 AND salt = ?2 AND state = 'broken'",
                params![publisher, salt],
            )?;
        }
        Ok(sequence)
    }

    /// The list for `sequence` did not match its head, or did not parse.
    pub fn feed_mark_broken(&self, publisher: &str, salt: &str, sequence: i64) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute(
            "UPDATE feeds_followed SET state = 'broken' WHERE publisher = ?1 AND salt = ?2 AND sequence = ?3",
            params![publisher, salt, sequence],
        )?;
        Ok(())
    }

    /// Take up the list of head `sequence`: items new to this side are added
    /// as new, items gone from it are marked removed (and kept), and the
    /// feed counts what is unread. Nothing when a newer head has been taken
    /// up meanwhile.
    pub fn feed_take_list(
        &self,
        publisher: &str,
        salt: &str,
        sequence: i64,
        items: &[FeedItem],
        now: i64,
    ) -> anyhow::Result<Option<ListUpdate>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        let current: Option<i64> = tx
            .query_row(
                "SELECT sequence FROM feeds_followed WHERE publisher = ?1 AND salt = ?2",
                params![publisher, salt],
                |row| row.get(0),
            )
            .optional()?;
        if current != Some(sequence) {
            return Ok(None);
        }
        // The first list of a feed just followed: nothing in it is news.
        let first: bool = tx.query_row(
            "SELECT list_sequence = 0 FROM feeds_followed WHERE publisher = ?1 AND salt = ?2",
            params![publisher, salt],
            |row| row.get(0),
        )?;
        // Auto-download turned on before it came takes none of it either.
        if first {
            tx.execute(
                "UPDATE feeds_followed SET auto_since = MAX(auto_since, ?3)
                 WHERE publisher = ?1 AND salt = ?2 AND auto_since > 0",
                params![publisher, salt, now.saturating_add(1)],
            )?;
        }
        // Each item held, and whether the publisher had removed it.
        let held: std::collections::HashMap<String, bool> = {
            let mut stmt =
                tx.prepare("SELECT ed2k, removed FROM feeds_followed_items WHERE publisher = ?1 AND salt = ?2")?;
            let rows = stmt
                .query_map(params![publisher, salt], |row| Ok((row.get(0)?, row.get::<_, i64>(1)? != 0)))?
                .collect::<Result<_, _>>()?;
            rows
        };
        let mut update = ListUpdate::default();
        let listed: std::collections::HashSet<&str> = items.iter().map(|item| item.ed2k.as_str()).collect();
        for item in items {
            if let Some(&was_removed) = held.get(&item.ed2k) {
                // Listed again after a removal: news again.
                let back = was_removed && !first;
                tx.execute(
                    "UPDATE feeds_followed_items SET name = ?4, size = ?5, aich = ?6, blake3 = ?7, note = ?8,
                            removed = 0, is_new = is_new OR ?9, first_seen = CASE WHEN ?9 THEN ?10 ELSE first_seen END
                     WHERE publisher = ?1 AND salt = ?2 AND ed2k = ?3",
                    params![publisher, salt, item.ed2k, item.name, item.size, item.aich, item.blake3, item.note, back, now],
                )?;
                if back {
                    update.added.push(item.clone());
                }
            } else {
                tx.execute(
                    "INSERT INTO feeds_followed_items
                        (publisher, salt, ed2k, name, size, aich, blake3, note, first_seen, is_new)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        publisher,
                        salt,
                        item.ed2k,
                        item.name,
                        item.size,
                        item.aich,
                        item.blake3,
                        item.note,
                        now,
                        !first
                    ],
                )?;
                if !first {
                    update.added.push(item.clone());
                }
            }
        }
        // Files kept from when the feed was followed before are its again.
        tx.execute(
            "UPDATE feeds_followed_items SET downloaded = 1, saved_as = (
                SELECT l.saved_as FROM feeds_left_items l
                WHERE l.publisher = ?1 AND l.salt = ?2 AND l.ed2k = feeds_followed_items.ed2k)
             WHERE publisher = ?1 AND salt = ?2 AND downloaded = 0 AND ed2k IN (
                SELECT ed2k FROM feeds_left_items WHERE publisher = ?1 AND salt = ?2)
                AND EXISTS (
                    SELECT 1 FROM feeds_followed f JOIN feeds_left l ON l.publisher = f.publisher AND l.salt = f.salt
                    WHERE f.publisher = ?1 AND f.salt = ?2 AND f.folder = l.folder)",
            params![publisher, salt],
        )?;
        for gone in held.keys().filter(|ed2k| !listed.contains(ed2k.as_str())) {
            update.removed += tx.execute(
                "UPDATE feeds_followed_items SET removed = 1, is_new = 0
                 WHERE publisher = ?1 AND salt = ?2 AND ed2k = ?3 AND removed = 0",
                params![publisher, salt, gone],
            )?;
        }
        // Removed items are kept to show, but no more than a list's worth: a
        // publisher replacing its list on every publish would grow this
        // without end.
        tx.execute(
            "DELETE FROM feeds_followed_items
             WHERE publisher = ?1 AND salt = ?2 AND removed = 1 AND rowid NOT IN (
                 SELECT rowid FROM feeds_followed_items
                 WHERE publisher = ?1 AND salt = ?2 AND removed = 1
                 ORDER BY first_seen DESC, rowid DESC LIMIT ?3)",
            params![publisher, salt, REMOVED_ITEMS_KEPT],
        )?;
        tx.execute(
            "UPDATE feeds_followed SET state = 'ok', list_sequence = ?3,
                    held_ed2k = list_ed2k, held_blake3 = list_blake3, held_size = list_size,
                    unread = (SELECT COUNT(*) FROM feeds_followed_items
                              WHERE publisher = ?1 AND salt = ?2 AND is_new = 1)
             WHERE publisher = ?1 AND salt = ?2",
            params![publisher, salt, sequence],
        )?;
        tx.commit()?;
        Ok(Some(update))
    }

    /// A followed feed's items: newest first, removed ones last.
    pub fn feed_followed_items(&self, publisher: &str, salt: &str) -> anyhow::Result<Vec<FollowedItem>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let mut stmt = conn.prepare(
            // Newest first, and each list's new files in the order the
            // publisher put them.
            "SELECT ed2k, name, size, aich, blake3, note, first_seen, is_new, removed, downloaded, saved_as
             FROM feeds_followed_items WHERE publisher = ?1 AND salt = ?2
             ORDER BY removed, first_seen DESC, rowid ASC",
        )?;
        let rows = stmt
            .query_map(params![publisher, salt], |row| {
                Ok(FollowedItem {
                    item: FeedItem {
                        ed2k: row.get(0)?,
                        name: row.get(1)?,
                        size: row.get(2)?,
                        aich: row.get(3)?,
                        blake3: row.get(4)?,
                        note: row.get(5)?,
                    },
                    first_seen: row.get(6)?,
                    is_new: row.get::<_, i64>(7)? != 0,
                    removed: row.get::<_, i64>(8)? != 0,
                    downloaded: row.get::<_, i64>(9)? != 0,
                    cancelled: row.get::<_, i64>(9)? == DOWNLOAD_CANCELLED,
                    saved_as: row.get(10)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Mark a followed feed's new files read: all of them, or those first seen
    /// no later than `shown`, the newest one the user was shown.
    pub fn feed_mark_read(&self, publisher: &str, salt: &str, shown: Option<i64>) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE feeds_followed_items SET is_new = 0
             WHERE publisher = ?1 AND salt = ?2 AND (?3 IS NULL OR first_seen <= ?3)",
            params![publisher, salt, shown],
        )?;
        tx.execute(
            "UPDATE feeds_followed SET unread = (SELECT COUNT(*) FROM feeds_followed_items
                                                 WHERE publisher = ?1 AND salt = ?2 AND is_new = 1)
             WHERE publisher = ?1 AND salt = ?2",
            params![publisher, salt],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn feed_mark_downloaded(&self, publisher: &str, salt: &str, ed2k: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute(
            "UPDATE feeds_followed_items SET downloaded = 1
             WHERE publisher = ?1 AND salt = ?2 AND ed2k = ?3",
            params![publisher, salt, ed2k],
        )?;
        Ok(())
    }

    /// What other followed feeds downloaded, to find copies a feed already
    /// has elsewhere: each file's eD2K hash, the folder in `Feeds` it went to,
    /// that feed's title, and the file's name and size there.
    pub fn feed_downloaded_elsewhere(&self, publisher: &str, salt: &str) -> anyhow::Result<Vec<ElsewhereCopy>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let mut stmt = conn.prepare(
            "SELECT i.ed2k, f.folder, f.title, i.name, i.size, i.saved_as
             FROM feeds_followed_items i
             JOIN feeds_followed f ON f.publisher = i.publisher AND f.salt = i.salt
             WHERE i.downloaded = 1 AND f.folder != '' AND NOT (i.publisher = ?1 AND i.salt = ?2)",
        )?;
        let rows = stmt
            .query_map(params![publisher, salt], |row| {
                Ok(ElsewhereCopy {
                    ed2k: row.get(0)?,
                    folder: row.get(1)?,
                    title: row.get(2)?,
                    name: row.get(3)?,
                    size: row.get(4)?,
                    saved_as: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Record that the user cancelled an item's download from the feed.
    pub fn feed_mark_cancelled(&self, publisher: &str, salt: &str, ed2k: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute(
            "UPDATE feeds_followed_items SET downloaded = ?4
             WHERE publisher = ?1 AND salt = ?2 AND ed2k = ?3",
            params![publisher, salt, ed2k, DOWNLOAD_CANCELLED],
        )?;
        Ok(())
    }

    /// Set a followed feed's auto-download: its caps and the file types it
    /// takes (see [`FollowedFeed::auto_types`]). Turned on from off at `now`,
    /// it takes the files first seen from then.
    #[allow(clippy::too_many_arguments)]
    pub fn feed_set_auto_download(
        &self,
        publisher: &str,
        salt: &str,
        enabled: bool,
        max_item_mib: i64,
        max_day_mib: i64,
        types: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        Ok(conn.execute(
            "UPDATE feeds_followed SET
                    auto_since = CASE WHEN ?3 AND auto_download = 0 THEN ?7 ELSE auto_since END,
                    auto_download = ?3, auto_max_item_mib = ?4, auto_max_day_mib = ?5, auto_category = ?6
             WHERE publisher = ?1 AND salt = ?2",
            params![publisher, salt, enabled, max_item_mib, max_day_mib, types, now],
        )? > 0)
    }

    /// Start a feed's auto-download window at `now` when it has none: one
    /// turned on before the window was kept takes only what comes from now.
    pub fn feed_start_auto_since(&self, publisher: &str, salt: &str, now: i64) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute(
            "UPDATE feeds_followed SET auto_since = ?3 WHERE publisher = ?1 AND salt = ?2 AND auto_since = 0",
            params![publisher, salt, now],
        )?;
        Ok(())
    }

    /// Bytes auto-download has started for a feed in the
    /// [`FEED_AUTO_WINDOW_SECS`] up to `now`.
    pub fn feed_auto_bytes(&self, publisher: &str, salt: &str, now: i64) -> anyhow::Result<i64> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        Ok(conn.query_row(
            // None a day ahead, counted while the clock ran fast.
            "SELECT COALESCE(SUM(bytes), 0) FROM feeds_auto_started
             WHERE publisher = ?1 AND salt = ?2 AND at > ?3 AND at <= ?4",
            params![publisher, salt, now - FEED_AUTO_WINDOW_SECS, now + FEED_AUTO_WINDOW_SECS],
            |row| row.get(0),
        )?)
    }

    /// Files auto-download has started for a feed in the
    /// [`FEED_AUTO_WINDOW_SECS`] up to `now`.
    pub fn feed_auto_files(&self, publisher: &str, salt: &str, now: i64) -> anyhow::Result<i64> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM feeds_auto_started WHERE publisher = ?1 AND salt = ?2 AND at > ?3 AND at <= ?4",
            params![publisher, salt, now - FEED_AUTO_WINDOW_SECS, now + FEED_AUTO_WINDOW_SECS],
            |row| row.get(0),
        )?)
    }

    /// Count `bytes` auto-download started for a feed at `now`. Entries out
    /// of every feed's window go, so the log holds a day at most; so do
    /// entries a day ahead of `now`, left by a clock set back.
    pub fn feed_add_auto_bytes(&self, publisher: &str, salt: &str, now: i64, bytes: i64) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO feeds_auto_started (publisher, salt, at, bytes) VALUES (?1, ?2, ?3, ?4)",
            params![publisher, salt, now, bytes],
        )?;
        tx.execute(
            "DELETE FROM feeds_auto_started WHERE at <= ?1 OR at > ?2",
            params![now - FEED_AUTO_WINDOW_SECS, now + FEED_AUTO_WINDOW_SECS],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Set whether a followed feed's files are shared. False when it is not
    /// followed.
    pub fn feed_set_share_files(&self, publisher: &str, salt: &str, share: bool) -> anyhow::Result<bool> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        Ok(conn.execute(
            "UPDATE feeds_followed SET share_files = ?3 WHERE publisher = ?1 AND salt = ?2",
            params![publisher, salt, share],
        )? > 0)
    }

    /// The folders of the followed feeds whose files are shared, for those
    /// given one by a download.
    pub fn feed_sharing_folders(&self) -> anyhow::Result<Vec<String>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let mut stmt = conn.prepare("SELECT folder FROM feeds_followed WHERE share_files != 0 AND folder != ''")?;
        let rows = stmt.query_map([], |row| row.get(0))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Stop following a feed and forget its items. Files downloaded from it
    /// stay where they are.
    pub fn feed_unfollow(&self, publisher: &str, salt: &str) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        for table in ["feeds_followed_items", "feeds_auto_started", "feeds_followed"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE publisher = ?1 AND salt = ?2"),
                params![publisher, salt],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The folder in `Feeds` the followed feed's files finish in: the one it
    /// was given by its first download, or, for that first, one named after
    /// `title` and unlike every other feed's and every folder already in
    /// `Feeds` (`on_disk`). `None` when it is not followed.
    pub fn feed_followed_folder(
        &self,
        publisher: &str,
        salt: &str,
        title: &str,
        on_disk: &[String],
    ) -> anyhow::Result<Option<String>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        let held: Option<String> = tx
            .query_row(
                "SELECT folder FROM feeds_followed WHERE publisher = ?1 AND salt = ?2",
                params![publisher, salt],
                |row| row.get(0),
            )
            .optional()?;
        let Some(held) = held else {
            return Ok(None);
        };
        if !held.is_empty() {
            return Ok(Some(held));
        }
        let taken: Vec<String> = {
            // One another feed left its files in is that feed's still.
            let mut stmt = tx.prepare("SELECT folder FROM feeds_followed WHERE folder != '' UNION SELECT folder FROM feeds_left")?;
            let rows = stmt.query_map([], |row| row.get(0))?.collect::<Result<Vec<String>, _>>()?;
            rows.into_iter().chain(on_disk.iter().cloned()).collect()
        };
        let folder = crate::sharing::feed_downloads::unique_folder_name(title, salt, &taken);
        tx.execute(
            "UPDATE feeds_followed SET folder = ?3 WHERE publisher = ?1 AND salt = ?2",
            params![publisher, salt, folder],
        )?;
        tx.commit()?;
        Ok(Some(folder))
    }

    // ── Discover ────────────────────────────────────────────────────────

    /// The feeds the last Discover walks found, newest publish first,
    /// leaving out any found more than `max_age` seconds before `now`.
    pub fn feeds_discovered(&self, now: i64, max_age: i64) -> anyhow::Result<Vec<DiscoveredFeed>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute("DELETE FROM feeds_discovered WHERE listed_at < ?1", params![now - max_age])?;
        let mut stmt = conn.prepare(
            "SELECT publisher, salt, title, description, item_count, list_size, sequence, listed_at, first_seen,
                    total_size, cannot_share
             FROM feeds_discovered ORDER BY sequence DESC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(DiscoveredFeed {
                    publisher: row.get(0)?,
                    salt: row.get(1)?,
                    title: row.get(2)?,
                    description: row.get(3)?,
                    item_count: row.get(4)?,
                    list_size: row.get(5)?,
                    total_size: row.get(9)?,
                    sequence: row.get(6)?,
                    listed_at: row.get(7)?,
                    first_seen: row.get(8)?,
                    listing_cannot_share: row.get::<_, i64>(10)? != 0,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Record what a Discover walk found, and forget each feed of `forget`
    /// listed no later than the time given with it: one found withdrawn, as
    /// of its withdrawal, or one whose listing lapsed, as of any time. A feed
    /// already known keeps when it was first found, and is replaced only by
    /// a listing signed later. Returns each written feed's first-seen time,
    /// by `(publisher, salt)`.
    pub fn feeds_discovered_put(
        &self,
        found: &[DiscoveredFeed],
        forget: &[(String, String, i64)],
        now: i64,
    ) -> anyhow::Result<std::collections::HashMap<(String, String), i64>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let tx = conn.unchecked_transaction()?;
        let mut first_seen = std::collections::HashMap::new();
        {
            let mut upsert = tx.prepare(
                "INSERT INTO feeds_discovered
                    (publisher, salt, title, description, item_count, list_size, sequence, listed_at, first_seen,
                     total_size, cannot_share)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(publisher, salt) DO UPDATE SET
                    title = excluded.title, description = excluded.description,
                    item_count = excluded.item_count, list_size = excluded.list_size,
                    sequence = excluded.sequence, listed_at = excluded.listed_at,
                    total_size = excluded.total_size, cannot_share = excluded.cannot_share
                 WHERE excluded.listed_at >= feeds_discovered.listed_at",
            )?;
            let mut seen = tx.prepare("SELECT first_seen FROM feeds_discovered WHERE publisher = ?1 AND salt = ?2")?;
            for feed in found {
                upsert.execute(params![
                    feed.publisher,
                    feed.salt,
                    feed.title,
                    feed.description,
                    feed.item_count,
                    feed.list_size,
                    feed.sequence,
                    feed.listed_at,
                    now,
                    feed.total_size,
                    feed.listing_cannot_share,
                ])?;
                let at: i64 = seen.query_row(params![feed.publisher, feed.salt], |row| row.get(0))?;
                first_seen.insert((feed.publisher.clone(), feed.salt.clone()), at);
            }
            let mut delete = tx.prepare(
                "DELETE FROM feeds_discovered WHERE publisher = ?1 AND salt = ?2 AND listed_at <= ?3",
            )?;
            for (publisher, salt, at) in forget {
                delete.execute(params![publisher, salt, at])?;
            }
        }
        tx.commit()?;
        Ok(first_seen)
    }

    /// The feeds hidden from Discover, as `(publisher, salt)`; an empty salt
    /// hides the publisher.
    pub fn feeds_hidden(&self) -> anyhow::Result<Vec<(String, String)>> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        let mut stmt = conn.prepare("SELECT publisher, salt FROM feeds_hidden")?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Hide a feed from Discover, or with an empty `salt` every feed of its
    /// publisher; with `hidden` false, show it again.
    pub fn feed_set_hidden(&self, publisher: &str, salt: &str, hidden: bool) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        if hidden {
            conn.execute(
                "INSERT OR IGNORE INTO feeds_hidden (publisher, salt) VALUES (?1, ?2)",
                params![publisher, salt],
            )?;
        } else {
            conn.execute(
                "DELETE FROM feeds_hidden WHERE publisher = ?1 AND salt = ?2",
                params![publisher, salt],
            )?;
        }
        Ok(())
    }

    /// Show every hidden feed and publisher in Discover again.
    pub fn feeds_hidden_clear(&self) -> anyhow::Result<()> {
        let conn = self.conn.lock();
        self.ensure_feeds_locked(&conn)?;
        conn.execute("DELETE FROM feeds_hidden", [])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(tag: &str) -> (Database, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("ember-feeds-{tag}-{}-{}.db", std::process::id(), rand::random::<u64>()));
        let _ = std::fs::remove_file(&path);
        (Database::open_at(&path).expect("open db"), path)
    }

    fn drop_db(db: Database, path: std::path::PathBuf) {
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    fn item(ed2k: &str, name: &str) -> FeedItem {
        FeedItem {
            ed2k: ed2k.into(),
            name: name.into(),
            size: 10,
            aich: String::new(),
            blake3: "bb".repeat(32),
            note: String::new(),
        }
    }

    const PUB: &str = "pp";
    const SALT: &str = "ss";

    fn head(sequence: i64) -> TakenHead {
        TakenHead {
            sequence,
            title: "T".into(),
            description: String::new(),
            list_ed2k: "l".into(),
            list_blake3: "b".into(),
            list_size: 5,
            item_count: 1,
            total_size: 10,
            deleted: false,
        }
    }

    fn take_head(db: &Database, sequence: i64) -> bool {
        db.feed_take_head(PUB, SALT, &head(sequence), 100).unwrap()
    }

    #[test]
    fn new_and_removed_items_are_worked_out_across_lists() {
        let (db, path) = db("diff");
        assert!(db.feed_follow(PUB, SALT, 1).unwrap());
        assert!(!db.feed_follow(PUB, SALT, 2).unwrap(), "followed once");

        assert!(take_head(&db, 10));
        let first = db.feed_take_list(PUB, SALT, 10, &[item("a", "A"), item("b", "B")], 100).unwrap().unwrap();
        assert_eq!(first, ListUpdate::default(), "a first list is not news");
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().unread, 0);

        assert!(take_head(&db, 20));
        let second = db.feed_take_list(PUB, SALT, 20, &[item("b", "B2"), item("c", "C")], 200).unwrap().unwrap();
        assert_eq!(second.added.iter().map(|i| i.ed2k.as_str()).collect::<Vec<_>>(), vec!["c"]);
        assert_eq!(second.removed, 1);
        let feed = db.feed_followed(PUB, SALT).unwrap().unwrap();
        assert_eq!((feed.state.as_str(), feed.list_sequence, feed.unread), ("ok", 20, 1));
        let items = db.feed_followed_items(PUB, SALT).unwrap();
        let names: Vec<(&str, bool, bool)> =
            items.iter().map(|i| (i.item.name.as_str(), i.is_new, i.removed)).collect();
        assert_eq!(names, vec![("C", true, false), ("B2", false, false), ("A", false, true)]);

        let seen = db.feed_followed_items(PUB, SALT).unwrap().iter().map(|i| i.first_seen).max().unwrap();
        db.feed_mark_read(PUB, SALT, Some(seen - 1)).unwrap();
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().unread, 1, "it came after what was shown");
        db.feed_mark_read(PUB, SALT, Some(seen)).unwrap();
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().unread, 0);
        drop_db(db, path);
    }

    #[test]
    fn an_older_head_or_a_stale_list_changes_nothing() {
        let (db, path) = db("order");
        db.feed_follow(PUB, SALT, 1).unwrap();
        assert!(take_head(&db, 20));
        assert!(!take_head(&db, 20), "the same sequence again");
        assert!(!take_head(&db, 15), "an older one");
        assert!(db.feed_take_list(PUB, SALT, 15, &[item("a", "A")], 100).unwrap().is_none(), "a list for another head");
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().state, "waiting");
        db.feed_mark_broken(PUB, SALT, 20).unwrap();
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().state, "broken");
        assert_eq!(db.feed_clear_broken(PUB, SALT).unwrap(), Some(20), "Retry takes it as owed again");
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().state, "waiting");
        assert_eq!(db.feed_clear_broken(PUB, SALT).unwrap(), None, "nothing broken now");
        drop_db(db, path);
    }

    #[test]
    fn a_file_another_feed_downloaded_is_found_for_this_one() {
        let (db, path) = db("elsewhere");
        for salt in [SALT, "other"] {
            db.feed_follow(PUB, salt, 1).unwrap();
            db.feed_take_head(PUB, salt, &head(20), 100).unwrap();
            db.feed_take_list(PUB, salt, 20, &[item("a", "A")], 100).unwrap().unwrap();
        }
        assert!(db.feed_downloaded_elsewhere(PUB, SALT).unwrap().is_empty(), "nothing downloaded yet");
        db.feed_mark_downloaded(PUB, "other", "a").unwrap();
        assert!(db.feed_downloaded_elsewhere(PUB, SALT).unwrap().is_empty(), "no folder before the first");
        let folder = db.feed_followed_folder(PUB, "other", "Other", &[]).unwrap().unwrap();
        let found = db.feed_downloaded_elsewhere(PUB, SALT).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].ed2k.as_str(), found[0].folder.as_str(), found[0].name.as_str()), ("a", folder.as_str(), "A"));
        assert!(db.feed_downloaded_elsewhere(PUB, "other").unwrap().is_empty(), "not its own");
        db.feed_mark_cancelled(PUB, "other", "a").unwrap();
        assert!(db.feed_downloaded_elsewhere(PUB, SALT).unwrap().is_empty(), "cancelled there");
        drop_db(db, path);
    }

    /// A tombstone keeps the list and items held and leaves the feed resting
    /// on them; a live head after it takes the feed up again.
    #[test]
    fn a_deleted_feeds_tombstone_keeps_what_is_held() {
        let (db, path) = db("tombstone-taken");
        db.feed_follow(PUB, SALT, 1).unwrap();
        assert!(take_head(&db, 10));
        db.feed_take_list(PUB, SALT, 10, &[item("a", "A")], 100).unwrap().unwrap();
        let held = db.feed_followed(PUB, SALT).unwrap().unwrap();
        assert_eq!(held.total_size, 10);
        let newer = TakenHead { list_ed2k: "m".into(), ..head(20) };
        assert!(db.feed_take_head(PUB, SALT, &newer, 150).unwrap());
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().state, "fetching");

        let tombstone = TakenHead { title: "Gone".into(), total_size: 0, deleted: true, ..head(30) };
        assert!(db.feed_take_head(PUB, SALT, &tombstone, 200).unwrap());
        let feed = db.feed_followed(PUB, SALT).unwrap().unwrap();
        assert!(feed.deleted);
        assert_eq!((feed.sequence, feed.state.as_str(), feed.list_sequence), (30, "ok", 10), "rests on the list held");
        assert_eq!((feed.title.as_str(), feed.total_size), ("T", 10), "its details stay");
        assert!(db.feed_take_list(PUB, SALT, 20, &[], 210).unwrap().is_none(), "the list on its way is not taken");
        assert_eq!(db.feed_followed_items(PUB, SALT).unwrap().len(), 1, "its items stay");
        assert!(!db.feed_take_head(PUB, SALT, &tombstone, 220).unwrap(), "found again");
        db.feed_lost_held(PUB, SALT).unwrap();
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().list_sequence, 10, "nothing to fetch in its place");

        assert!(db.feed_take_head(PUB, SALT, &head(40), 300).unwrap());
        let feed = db.feed_followed(PUB, SALT).unwrap().unwrap();
        assert!(!feed.deleted && feed.state == "fetching", "published again");

        db.feed_follow(PUB, "late", 1).unwrap();
        db.feed_take_head(PUB, "late", &tombstone, 400).unwrap();
        let late = db.feed_followed(PUB, "late").unwrap().unwrap();
        assert_eq!((late.title.as_str(), late.state.as_str(), late.deleted), ("Gone", "waiting", true), "never had a title");
        drop_db(db, path);
    }

    /// A deleted feed's tombstone is sent until its `until`, claimed while a
    /// send is out, and due again when the delete's own send did not land.
    #[test]
    fn a_deleted_feeds_tombstone_is_sent_until_every_live_head_lapses() {
        let (db, path) = db("tombstone-sent");
        db.feed_own_create("s", "One", "", false, 1, 8).unwrap();
        let tombstone = DeletedFeed { sequence: 77, title: "One".into(), until: 10_000, due_at: 110 };
        db.feed_own_delete("s", 100, TTL, Some(&tombstone)).unwrap();
        assert!(db.feed_own("s").unwrap().is_none());
        assert!(db.feed_tombstones_due(105, 10, 50).unwrap().is_empty(), "the delete's own send is out");
        let due = db.feed_tombstones_due(110, 10, 50).unwrap();
        assert_eq!(due, vec![DueTombstone { salt: "s".into(), sequence: 77, title: "One".into() }]);
        assert!(db.feed_tombstones_due(115, 10, 50).unwrap().is_empty(), "claimed by that send");
        db.feed_tombstone_due_at("s", 170).unwrap();
        assert!(db.feed_tombstones_due(169, 10, 50).unwrap().is_empty());
        assert_eq!(db.feed_tombstones_due(170, 10, 50).unwrap().len(), 1);
        db.feed_tombstone_due_at("s", 5_000).unwrap();
        assert_eq!(db.feed_tombstones_due(300, 10, 50).unwrap().len(), 1, "set before the clock went back");
        assert!(db.feed_tombstones_due(10_001, 10, 50).unwrap().is_empty(), "every live head has lapsed");
        assert!(db.feed_tombstones_due(100, 10, 50).unwrap().is_empty(), "and it is forgotten");
        drop_db(db, path);
    }

    #[test]
    fn a_heads_total_size_is_kept_for_its_feed() {
        let (db, path) = db("total-size");
        db.feed_own_create("s", "One", "", false, 1, 8).unwrap();
        db.feed_own_set_pending("s", Some(&OwnPublish { total_size: 99, ..publish(10, "One") })).unwrap();
        assert_eq!(db.feed_own("s").unwrap().unwrap().pending.map(|p| p.total_size), Some(99));
        db.feed_own_published("s", &OwnPublish { total_size: 42, ..publish(20, "One") }, None, 5).unwrap();
        let feed = db.feed_own("s").unwrap().unwrap();
        assert_eq!((feed.total_size, feed.pending), (42, None));
        drop_db(db, path);
    }

    #[test]
    fn a_head_found_again_counts_as_seen() {
        let (db, path) = db("seen");
        db.feed_follow(PUB, SALT, 1).unwrap();
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().seen_at, 0);
        db.feed_seen(PUB, SALT, 500).unwrap();
        db.feed_seen(PUB, SALT, 400).unwrap();
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().seen_at, 500, "never moved back");
        drop_db(db, path);
    }

    /// A table an earlier build made, without `seen_at`, gets it on the next
    /// open, filled in for feeds with a list held.
    #[test]
    fn a_table_from_before_seen_at_gets_it_filled_in() {
        let (db, path) = db("seen-column");
        db.feed_follow(PUB, SALT, 1).unwrap();
        assert!(take_head(&db, 20));
        db.feed_take_list(PUB, SALT, 20, &[item("a", "A")], 100).unwrap().unwrap();
        db.feed_follow(PUB, "unfetched", 1).unwrap();
        db.conn.lock().execute_batch("ALTER TABLE feeds_followed DROP COLUMN seen_at;").unwrap();
        drop(db);
        let db = Database::open_at(&path).expect("open db again");
        assert!(db.feed_followed(PUB, SALT).unwrap().unwrap().seen_at > 0, "a list held counts as seen");
        assert_eq!(db.feed_followed(PUB, "unfetched").unwrap().unwrap().seen_at, 0, "nothing held, nothing seen");
        drop_db(db, path);
    }

    #[test]
    fn a_cancelled_download_stays_asked_for() {
        let (db, path) = db("cancelled");
        db.feed_follow(PUB, SALT, 1).unwrap();
        assert!(take_head(&db, 20));
        db.feed_take_list(PUB, SALT, 20, &[item("a", "A")], 100).unwrap().unwrap();
        let read = |db: &Database| db.feed_followed_items(PUB, SALT).unwrap().remove(0);
        db.feed_mark_downloaded(PUB, SALT, "a").unwrap();
        assert!(read(&db).downloaded && !read(&db).cancelled);
        db.feed_mark_cancelled(PUB, SALT, "a").unwrap();
        assert!(read(&db).downloaded && read(&db).cancelled, "auto-download must not take it again");
        db.feed_mark_downloaded(PUB, SALT, "a").unwrap();
        assert!(!read(&db).cancelled, "downloading it again clears it");
        drop_db(db, path);
    }

    #[test]
    fn own_feeds_are_capped_and_keep_their_order() {
        let (db, path) = db("own");
        assert!(db.feed_own_create("s1", "One", "", false, 1, 2).unwrap());
        assert!(db.feed_own_create("s2", "Two", "", false, 2, 2).unwrap());
        assert!(!db.feed_own_create("s3", "Three", "", false, 3, 2).unwrap(), "past the cap");
        db.feed_own_set_items("s1", &[item("b", "B"), item("a", "A")]).unwrap();
        let names: Vec<String> = db.feed_own_items("s1").unwrap().into_iter().map(|i| i.name).collect();
        assert_eq!(names, vec!["B", "A"]);
        assert!(!db.feed_own_set_items("nope", &[item("a", "A")]).unwrap(), "no such feed");
        db.feed_own_delete("s1", 10, 100, None).unwrap();
        assert!(db.feed_own("s1").unwrap().is_none());
        assert!(db.feed_own_items("s1").unwrap().is_empty());
        drop_db(db, path);
    }

    #[test]
    fn each_follower_counts_once_per_file_and_only_for_a_feed_we_have() {
        let (db, path) = db("downloads");
        assert!(db.feed_own_create("s", "One", "", false, 1, 2).unwrap());
        let row = |salt: &str, ed2k: &str, follower: &str| (salt.to_string(), ed2k.to_string(), follower.to_string());
        db.feed_own_note_downloads(&[row("s", "a", "f1"), row("s", "a", "f2"), row("s", "b", "f1"), row("gone", "a", "f3")], 5)
            .unwrap();
        db.feed_own_note_downloads(&[row("s", "a", "f1")], 6).unwrap();
        let counts = db.feed_own_download_counts("s").unwrap();
        assert_eq!((counts.get("a"), counts.get("b"), counts.len()), (Some(&2), Some(&1), 2), "f1 fetched a twice");
        assert!(db.feed_own_download_counts("gone").unwrap().is_empty(), "no such feed of ours");
        assert!(db.feed_own_published("s", &publish(20, "One"), Some(&[item("a", "A")]), 7).unwrap());
        let counts = db.feed_own_download_counts("s").unwrap();
        assert_eq!((counts.get("a"), counts.len()), (Some(&2), 1), "b left the feed, and its count with it");
        db.feed_own_delete("s", 10, 100, None).unwrap();
        assert!(db.feed_own_download_counts("s").unwrap().is_empty(), "deleted with the feed");
        drop_db(db, path);
    }

    const TTL: i64 = 1000;

    fn take(db: &Database, published: bool, now: i64) -> Option<(bool, i64)> {
        db.feed_own_take_listing("s", published, now, TTL).unwrap().map(|due| (due.withdrawn, due.stamp))
    }

    #[test]
    fn a_feed_never_listed_sends_no_withdrawal() {
        let (db, path) = db("never-listed");
        db.feed_own_create("s", "One", "", true, 1, 8).unwrap();
        assert!(db.feed_own("s").unwrap().unwrap().listed);
        assert_eq!(take(&db, false, 10), None, "not published, so not listed yet");
        assert!(db.feed_own_set_listed("s", false).unwrap());
        assert_eq!(take(&db, true, 20), None, "no listing named it, so none to withdraw");
        assert!(!db.feed_own_set_listed("nope", true).unwrap(), "no such feed");
        drop_db(db, path);
    }

    #[test]
    fn a_listed_feed_is_withdrawn_until_its_listing_lapses() {
        let (db, path) = db("withdrawn");
        db.feed_own_create("s", "One", "", true, 1, 8).unwrap();
        assert_eq!(take(&db, true, 100), Some((false, 100)));
        assert_eq!(take(&db, true, 100), Some((false, 101)), "the same second again goes a second on");
        assert_eq!(db.feed_own("s").unwrap().unwrap().listing_sent_at, 101);
        db.feed_own_set_listed("s", false).unwrap();
        assert_eq!(take(&db, true, 50), Some((true, 102)), "past the last, whatever the clock says");
        assert_eq!(db.feed_own("s").unwrap().unwrap().listing_sent_at, 101, "a withdrawal is not a listing");
        assert_eq!(take(&db, true, 101 + TTL), Some((true, 101 + TTL)));
        assert_eq!(take(&db, true, 102 + TTL), None, "the listing it displaces has lapsed");
        drop_db(db, path);
    }

    #[test]
    fn a_deleted_feed_is_withdrawn_daily_until_its_listing_lapses() {
        let (db, path) = db("tombstone");
        db.feed_own_create("s", "One", "", true, 1, 8).unwrap();
        db.feed_own_create("t", "Two", "", false, 1, 8).unwrap();
        assert_eq!(take(&db, true, 100), Some((false, 100)));
        db.feed_own_delete("s", 200, TTL, None).unwrap();
        db.feed_own_delete("t", 200, TTL, None).unwrap();
        let due = db.feed_withdrawals_due(200, 10, 50, TTL).unwrap();
        assert_eq!(due, vec![DueListing { salt: "s".into(), withdrawn: true, stamp: 200 }], "only the one listed");
        assert!(db.feed_withdrawals_due(209, 10, 50, TTL).unwrap().is_empty(), "claimed meanwhile");
        assert_eq!(db.feed_withdrawals_due(210, 10, 50, TTL).unwrap().len(), 1, "no node stored it: again soon");
        db.feed_withdrawal_stored("s", 210).unwrap();
        assert!(db.feed_withdrawals_due(259, 10, 50, TTL).unwrap().is_empty(), "stored, so not due again yet");
        assert_eq!(db.feed_withdrawals_due(260, 10, 50, TTL).unwrap().len(), 1);
        db.feed_withdrawal_stored("s", 260).unwrap();
        assert_eq!(db.feed_withdrawals_due(150, 10, 50, TTL).unwrap().len(), 1, "the clock went back");
        assert!(db.feed_withdrawals_due(101 + TTL, 10, 50, TTL).unwrap().is_empty(), "lapsed, and forgotten");
        assert!(db.feed_withdrawals_due(2000 + TTL, 0, 0, TTL).unwrap().is_empty());
        drop_db(db, path);
    }

    /// Storers refuse a listing dated over an hour ahead, so one stamped past
    /// such a date would be refused until time caught up with it.
    #[test]
    fn a_listing_signed_by_a_fast_clock_does_not_hold_back_the_next() {
        let (db, path) = db("fast-clock");
        db.feed_own_create("s", "One", "", true, 1, 8).unwrap();
        assert_eq!(take(&db, true, 900_000), Some((false, 900_000)));
        assert_eq!(take(&db, true, 100), Some((false, 100)), "from the time it is now");
        assert_eq!(db.feed_own("s").unwrap().unwrap().listing_sent_at, 100);
        assert_eq!(take(&db, true, 3_000), Some((false, 3_000)));
        assert_eq!(take(&db, true, 100), Some((false, 3_001)), "a lead storers accept: past it still");
        drop_db(db, path);
    }

    fn discovered(salt: &str, listed_at: i64, title: &str) -> DiscoveredFeed {
        DiscoveredFeed {
            publisher: PUB.into(),
            salt: salt.into(),
            title: title.into(),
            description: String::new(),
            item_count: 1,
            list_size: 10,
            total_size: 100,
            sequence: listed_at * 1000,
            listed_at,
            first_seen: 0,
            listing_cannot_share: false,
        }
    }

    #[test]
    fn discovered_feeds_keep_when_first_found_and_the_newest_listing() {
        let (db, path) = db("discovered");
        let cannot = DiscoveredFeed { listing_cannot_share: true, ..discovered("b", 100, "B") };
        let seen = db.feeds_discovered_put(&[discovered("a", 100, "A"), cannot], &[], 1000).unwrap();
        let shares = |feeds: &[DiscoveredFeed], salt: &str| feeds.iter().any(|f| f.salt == salt && !f.listing_cannot_share);
        let kept = db.feeds_discovered(1000, 10_000).unwrap();
        assert!(shares(&kept, "a") && !shares(&kept, "b"), "what a listing said of its files is kept with it");
        assert_eq!(seen[&(PUB.to_string(), "a".to_string())], 1000);
        let seen = db.feeds_discovered_put(&[discovered("a", 200, "A2"), discovered("b", 50, "Older")], &[], 2000).unwrap();
        assert_eq!(seen[&(PUB.to_string(), "a".to_string())], 1000, "first found at 1000");
        let feeds = db.feeds_discovered(2000, 10_000).unwrap();
        let title = |salt: &str| feeds.iter().find(|f| f.salt == salt).map(|f| f.title.clone());
        assert_eq!(title("a").as_deref(), Some("A2"));
        assert_eq!(title("b").as_deref(), Some("B"), "an older listing does not replace a newer");
        assert!(!shares(&feeds, "b"), "nor what the newer said of its files");
        // The same listing heard again, as a walk after an upgrade hears one
        // cached before the column was: what it says is taken.
        db.feeds_discovered_put(&[discovered("b", 100, "B")], &[], 2000).unwrap();
        assert!(shares(&db.feeds_discovered(2000, 10_000).unwrap(), "b"), "the listing heard again is taken");

        db.feeds_discovered_put(&[], &[(PUB.into(), "a".into(), 150), (PUB.into(), "b".into(), 150)], 3000).unwrap();
        let feeds = db.feeds_discovered(3000, 10_000).unwrap();
        assert_eq!(feeds.iter().map(|f| f.salt.as_str()).collect::<Vec<_>>(), vec!["a"], "listed again after it was withdrawn");
        assert!(db.feeds_discovered(200 + 10_001, 10_000).unwrap().is_empty(), "lapsed with its listing");
        drop_db(db, path);
    }

    #[test]
    fn a_feed_keeps_the_folder_its_first_download_gave_it() {
        let (db, path) = db("folder");
        assert_eq!(db.feed_followed_folder(PUB, SALT, "Mixes", &[]).unwrap(), None, "not followed");
        db.feed_follow(PUB, SALT, 1).unwrap();
        db.feed_follow(PUB, "other-salt", 1).unwrap();
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().folder, "");
        assert_eq!(db.feed_followed_folder(PUB, SALT, "Mixes", &[]).unwrap().as_deref(), Some("Mixes"));
        assert_eq!(db.feed_followed_folder(PUB, SALT, "Renamed", &[]).unwrap().as_deref(), Some("Mixes"), "kept");
        assert_eq!(
            db.feed_followed_folder(PUB, "other-salt", "mixes", &[]).unwrap().as_deref(),
            Some("mixes (other-sa)"),
            "another feed of that name"
        );
        db.feed_follow(PUB, "third-salt", 1).unwrap();
        assert_eq!(
            db.feed_followed_folder(PUB, "third-salt", "Live", &["live".to_string()]).unwrap().as_deref(),
            Some("Live (third-sa)"),
            "a folder a feed no longer followed left in Feeds"
        );
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().folder, "Mixes");
        drop_db(db, path);
    }

    #[test]
    fn a_feeds_files_are_shared_only_once_its_follower_says_so() {
        let (db, path) = db("share-files");
        db.feed_follow(PUB, SALT, 1).unwrap();
        db.feed_follow(PUB, "no-folder", 1).unwrap();
        assert!(!db.feed_followed(PUB, SALT).unwrap().unwrap().share_files, "off for a new follow");
        db.feed_followed_folder(PUB, SALT, "Mixes", &[]).unwrap();
        assert!(db.feed_sharing_folders().unwrap().is_empty());

        assert!(db.feed_set_share_files(PUB, SALT, true).unwrap());
        assert!(db.feed_set_share_files(PUB, "no-folder", true).unwrap());
        assert!(db.feed_followed(PUB, SALT).unwrap().unwrap().share_files);
        assert_eq!(db.feed_sharing_folders().unwrap(), vec!["Mixes".to_string()], "only a feed with a folder");

        assert!(db.feed_set_share_files(PUB, SALT, false).unwrap());
        assert!(db.feed_sharing_folders().unwrap().is_empty());
        assert!(!db.feed_set_share_files(PUB, "nope", true).unwrap(), "not followed");
        db.feed_set_share_files(PUB, SALT, true).unwrap();
        db.feed_unfollow(PUB, SALT).unwrap();
        assert!(db.feed_sharing_folders().unwrap().is_empty(), "gone with the follow");
        drop_db(db, path);
    }

    #[test]
    fn auto_download_takes_files_from_when_it_was_last_turned_on() {
        let (db, path) = db("auto-since");
        db.feed_follow(PUB, SALT, 1).unwrap();
        let since = |salt: &str| db.feed_followed(PUB, salt).unwrap().unwrap().auto_since;
        assert_eq!(since(SALT), 0);
        assert!(db.feed_set_auto_download(PUB, SALT, true, 0, 0, "", 100).unwrap());
        assert_eq!(since(SALT), 100);
        db.feed_set_auto_download(PUB, SALT, true, 50, 0, "Video", 200).unwrap();
        assert_eq!(since(SALT), 100, "a cap changed while on");
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().auto_types, "Video", "and the types kept");
        db.feed_set_auto_download(PUB, SALT, false, 50, 0, "Video", 300).unwrap();
        assert_eq!(since(SALT), 100);
        db.feed_set_auto_download(PUB, SALT, true, 50, 0, "", 400).unwrap();
        assert_eq!(since(SALT), 400, "turned on again");
        assert!(!db.feed_set_auto_download(PUB, "nope", true, 0, 0, "", 500).unwrap(), "not followed");

        db.feed_follow(PUB, "older", 1).unwrap();
        db.feed_start_auto_since(PUB, "older", 50).unwrap();
        db.feed_start_auto_since(PUB, "older", 60).unwrap();
        assert_eq!(since("older"), 50, "started once");
        db.feed_start_auto_since(PUB, SALT, 900).unwrap();
        assert_eq!(since(SALT), 400, "one already started is kept");

        assert!(take_head(&db, 10));
        db.feed_take_list(PUB, SALT, 10, &[item("a", "A")], 500).unwrap().unwrap();
        assert_eq!(since(SALT), 501, "turned on before the first list came, which brings nothing to take");
        let first_seen = db.feed_followed_items(PUB, SALT).unwrap()[0].first_seen;
        assert!(first_seen < since(SALT));
        assert!(take_head(&db, 20));
        db.feed_take_list(PUB, SALT, 20, &[item("a", "A"), item("b", "B")], 600).unwrap().unwrap();
        assert_eq!(since(SALT), 501, "a later list leaves it");
        let new = db.feed_followed_items(PUB, SALT).unwrap().into_iter().find(|i| i.item.ed2k == "b").unwrap();
        assert!(new.first_seen >= since(SALT), "what it adds is taken");

        db.feed_follow(PUB, "off", 1).unwrap();
        db.feed_take_head(PUB, "off", &head(10), 100).unwrap();
        db.feed_take_list(PUB, "off", 10, &[item("a", "A")], 700).unwrap().unwrap();
        assert_eq!(since("off"), 0, "never turned on stays so");
        drop_db(db, path);
    }

    #[test]
    fn feeds_and_publishers_are_hidden_and_shown_again() {
        let (db, path) = db("hidden");
        db.feed_set_hidden(PUB, "a", true).unwrap();
        db.feed_set_hidden(PUB, "", true).unwrap();
        db.feed_set_hidden(PUB, "", true).unwrap();
        assert_eq!(db.feeds_hidden().unwrap().len(), 2);
        db.feed_set_hidden(PUB, "a", false).unwrap();
        assert_eq!(db.feeds_hidden().unwrap(), vec![(PUB.to_string(), String::new())]);
        db.feeds_hidden_clear().unwrap();
        assert!(db.feeds_hidden().unwrap().is_empty());
        drop_db(db, path);
    }

    fn publish(sequence: i64, title: &str) -> OwnPublish {
        OwnPublish {
            sequence,
            list_ed2k: "e".into(),
            list_blake3: "b".into(),
            list_size: 5,
            item_count: 1,
            total_size: 7,
            title: title.into(),
            description: String::new(),
        }
    }

    #[test]
    fn a_publish_never_goes_back_and_an_edit_waits_for_the_next() {
        let (db, path) = db("publish");
        db.feed_own_create("s", "One", "", false, 1, 8).unwrap();
        assert!(db.feed_own_published("s", &publish(20, "One"), Some(&[]), 5).unwrap());
        assert!(!db.feed_own_published("s", &publish(10, "One"), Some(&[]), 6).unwrap(), "an older publish finishing late");
        let feed = db.feed_own("s").unwrap().unwrap();
        assert_eq!((feed.sequence, feed.published_at, feed.changed), (20, 5, false));

        db.feed_own_set_details("s", "Two", "").unwrap();
        let feed = db.feed_own("s").unwrap().unwrap();
        assert!(feed.changed);
        assert_eq!(feed.published_title, "One", "the republish keeps what was published");

        db.feed_own_republished("s", 20, 9).unwrap();
        let feed = db.feed_own("s").unwrap().unwrap();
        assert_eq!((feed.published_at, feed.refreshed_at), (5, 9), "a republish is not the user's publish");
        assert!(db.feed_own_published("s", &publish(30, "Two"), Some(&[]), 10).unwrap());
        assert!(!db.feed_own("s").unwrap().unwrap().changed);
        drop_db(db, path);
    }

    /// Our lists are kept while a head of ours names them, and no longer.
    #[test]
    fn a_list_is_kept_while_a_head_names_it() {
        let (db, path) = db("lists");
        db.feed_own_create("s", "One", "", false, 1, 8).unwrap();
        assert!(db.feed_own_set_pending("s", Some(&publish(20, "One"))).unwrap());
        db.feed_own_keep_list("s", 20, b"twenty").unwrap();
        assert!(db.feed_own_published("s", &publish(20, "One"), Some(&[]), 5).unwrap());
        assert_eq!(db.feed_own_kept_list("s", 20).unwrap().as_deref(), Some(&b"twenty"[..]));
        db.feed_own_set_pending("s", Some(&publish(30, "One"))).unwrap();
        db.feed_own_keep_list("s", 30, b"thirty").unwrap();
        assert!(db.feed_own_kept_list("s", 20).unwrap().is_some(), "the published one still");
        db.feed_own_set_pending("s", None).unwrap();
        assert!(db.feed_own_kept_list("s", 30).unwrap().is_none(), "never sent");
        db.feed_own_set_pending("s", Some(&publish(40, "One"))).unwrap();
        db.feed_own_keep_list("s", 40, b"forty").unwrap();
        assert!(db.feed_own_published("s", &publish(40, "One"), Some(&[]), 6).unwrap());
        assert!(db.feed_own_kept_list("s", 20).unwrap().is_none() && db.feed_own_kept_list("s", 40).unwrap().is_some());
        db.feed_own_delete("s", 7, TTL, None).unwrap();
        assert!(db.feed_own_kept_list("s", 40).unwrap().is_none());
        drop_db(db, path);
    }

    /// A feed followed again has its folder and the files kept in it back, and
    /// only it: another feed of its title is given another folder.
    #[test]
    fn a_feed_followed_again_has_its_files_back() {
        let (db, path) = db("again");
        let take = |salt: &str, sequence: i64, items: &[FeedItem]| {
            db.feed_take_head(PUB, salt, &head(sequence), 100).unwrap();
            db.feed_take_list(PUB, salt, sequence, items, 100).unwrap().unwrap();
        };
        db.feed_follow(PUB, SALT, 1).unwrap();
        take(SALT, 10, &[item("a", "A"), item("b", "B")]);
        db.feed_followed_folder(PUB, SALT, "Mixes", &[]).unwrap();
        db.feed_mark_downloaded(PUB, SALT, "a").unwrap();
        db.feed_note_saved("Mixes", "A", "A (1)").unwrap();
        db.feed_note_saved("Other", "b", "no").unwrap();
        let saved = |salt: &str| -> Vec<(String, bool, String)> {
            let items = db.feed_followed_items(PUB, salt).unwrap();
            items.into_iter().map(|i| (i.item.ed2k, i.downloaded, i.saved_as)).collect()
        };
        assert_eq!(saved(SALT), [("a".into(), true, "A (1)".into()), ("b".into(), false, String::new())]);

        let kept = LeftFile { ed2k: "a".into(), saved_as: "A (1)".into(), size: 10 };
        db.feed_remember_left(PUB, SALT, std::slice::from_ref(&kept), false).unwrap();
        db.feed_unfollow(PUB, SALT).unwrap();
        assert_eq!(db.feed_folders().unwrap(), ["Mixes"], "still looked for");
        db.feed_follow(PUB, "other", 2).unwrap();
        let other = db.feed_followed_folder(PUB, "other", "Mixes", &[]).unwrap().unwrap();
        assert_ne!(other, "Mixes", "another feed's files are in that one");
        take("other", 10, &[item("a", "A")]);
        assert_eq!(saved("other"), [("a".into(), false, String::new())]);

        db.feed_follow(PUB, SALT, 3).unwrap();
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().folder, "Mixes");
        assert_eq!(db.feed_left_files(PUB, SALT).unwrap(), [kept], "known before its list comes");
        assert!(db.feed_left_files(PUB, "other").unwrap().is_empty());
        take(SALT, 20, &[item("a", "Renamed"), item("b", "B")]);
        assert_eq!(saved(SALT), [("a".into(), true, "A (1)".into()), ("b".into(), false, String::new())]);
        assert_eq!(db.feed_folders().unwrap().len(), 2);

        db.feed_remember_left(PUB, SALT, &[], true).unwrap();
        db.feed_unfollow(PUB, SALT).unwrap();
        db.feed_follow(PUB, "third", 4).unwrap();
        assert_ne!(db.feed_followed_folder(PUB, "third", "MIXES", &[]).unwrap().unwrap(), "MIXES", "kept for it");
        db.feed_follow(PUB, SALT, 4).unwrap();
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().folder, "Mixes");
        db.feed_remember_left(PUB, SALT, &[], false).unwrap();
        db.feed_unfollow(PUB, SALT).unwrap();
        db.feed_follow(PUB, SALT, 5).unwrap();
        assert_eq!(db.feed_followed(PUB, SALT).unwrap().unwrap().folder, "", "its files were deleted with it");
        drop_db(db, path);
    }

    /// A newer head found on the network is kept until this device publishes
    /// past it, and an older one found later does not replace it.
    #[test]
    fn a_newer_head_stands_until_it_is_published_over() {
        let (db, path) = db("newer");
        db.feed_own_create("s", "One", "", false, 1, 8).unwrap();
        assert!(db.feed_own_published("s", &publish(20, "One"), Some(&[]), 5).unwrap());
        let newer = |sequence, deleted| NewerHead { sequence, deleted };
        let held = || db.feed_own("s").unwrap().unwrap().newer;
        assert_eq!(held(), None);
        assert!(!db.feed_own_note_newer("s", newer(20, false)).unwrap(), "its own head");
        assert!(db.feed_own_note_newer("s", newer(40, false)).unwrap());
        assert!(!db.feed_own_note_newer("s", newer(40, false)).unwrap(), "known already");
        assert!(!db.feed_own_note_newer("s", newer(35, true)).unwrap(), "older than the one known");
        assert_eq!(held(), Some(newer(40, false)));
        assert!(db.feed_own_note_newer("s", newer(50, true)).unwrap());
        assert_eq!(held(), Some(newer(50, true)), "deleted since");

        assert!(db.feed_own_published("s", &publish(45, "One"), Some(&[]), 6).unwrap());
        assert_eq!(held(), Some(newer(50, true)), "a publish short of it");
        assert!(db.feed_own_published("s", &publish(60, "One"), Some(&[]), 7).unwrap());
        assert_eq!(held(), None);
        drop_db(db, path);
    }

    /// Files a publish leaves out go once it is out, and an edit saved while it
    /// was on its way stays, still to be published.
    #[test]
    fn items_left_out_of_a_publish_go_and_an_edit_meanwhile_stays() {
        let (db, path) = db("leftout");
        db.feed_own_create("s", "One", "", false, 1, 8).unwrap();
        db.feed_own_set_items("s", &[item("a", "A"), item("gone", "G"), item("b", "B")]).unwrap();
        let sent = vec![item("a", "A"), item("b", "B")];
        db.feed_own_remove_items("s", &["gone".to_string()]).unwrap();
        assert_eq!(db.feed_own_items("s").unwrap(), sent);
        assert!(db.feed_own_published("s", &publish(20, "One"), Some(&sent), 5).unwrap());
        assert!(!db.feed_own("s").unwrap().unwrap().changed);

        db.feed_own_set_items("s", &[item("a", "A"), item("gone", "G"), item("c", "C")]).unwrap();
        db.feed_own_remove_items("s", &["gone".to_string()]).unwrap();
        assert_eq!(db.feed_own_items("s").unwrap(), vec![item("a", "A"), item("c", "C")]);
        assert!(db.feed_own("s").unwrap().unwrap().changed);

        // One the publish left out for its type alone stays in the feed, which
        // is up to date for all that, until the list of types changes.
        let staying = db.feed_own_items("s").unwrap();
        assert!(db.feed_own_published("s", &publish(30, "One"), Some(&staying), 6).unwrap());
        assert!(!db.feed_own("s").unwrap().unwrap().changed);
        db.feed_own_mark_changed("s").unwrap();
        assert!(db.feed_own("s").unwrap().unwrap().changed);
        drop_db(db, path);
    }

    #[test]
    fn items_saved_while_a_head_was_out_stay_unpublished() {
        let (db, path) = db("midpublish");
        db.feed_own_create("s", "One", "", false, 1, 8).unwrap();
        let sent = vec![item("a", "A")];
        db.feed_own_set_items("s", &sent).unwrap();
        db.feed_own_set_items("s", &[item("a", "A"), item("b", "B")]).unwrap();
        assert!(db.feed_own_published("s", &publish(20, "One"), Some(&sent), 5).unwrap());
        assert!(db.feed_own("s").unwrap().unwrap().changed, "saved after the list was made");
        assert!(db.feed_own_published("s", &publish(30, "One"), None, 6).unwrap());
        assert!(db.feed_own("s").unwrap().unwrap().changed, "items not known");
        drop_db(db, path);
    }

    #[test]
    fn a_pending_head_is_kept_until_a_head_is_recorded() {
        let (db, path) = db("pending");
        db.feed_own_create("s", "One", "", false, 1, 8).unwrap();
        assert!(db.feed_own_published("s", &publish(20, "One"), Some(&[]), 5).unwrap());
        assert!(!db.feed_own_set_pending("s", Some(&publish(20, "One"))).unwrap(), "no newer than the head");
        assert!(db.feed_own("s").unwrap().unwrap().pending.is_none());

        let pending = OwnPublish { list_ed2k: "f".into(), ..publish(25, "One") };
        assert!(db.feed_own_set_pending("s", Some(&pending)).unwrap());
        let feed = db.feed_own("s").unwrap().unwrap();
        assert_eq!((feed.sequence, feed.pending), (20, Some(pending.clone())));
        let replaced = publish(27, "One");
        db.feed_own_set_pending("s", Some(&replaced)).unwrap();
        assert_eq!(db.feed_own("s").unwrap().unwrap().pending, Some(replaced.clone()), "one per feed");
        assert_eq!(db.feed_own("s").unwrap().unwrap().replaced_lists, ["f"], "but the one before is still ours");
        for n in 0..20 {
            db.feed_own_set_pending("s", Some(&OwnPublish { list_ed2k: format!("l{n}"), ..publish(27, "One") })).unwrap();
        }
        let lists = db.feed_own("s").unwrap().unwrap().replaced_lists;
        assert_eq!((lists.len(), lists.last().map(String::as_str)), (REPLACED_LISTS_KEPT, Some("l18")));

        assert!(db.feed_own_published("s", &replaced, Some(&[]), 6).unwrap());
        let feed = db.feed_own("s").unwrap().unwrap();
        assert_eq!((feed.sequence, feed.pending), (27, None));
        assert!(feed.replaced_lists.is_empty(), "older than the head recorded");

        db.feed_own_set_pending("s", Some(&publish(30, "One"))).unwrap();
        assert!(db.feed_own_set_pending("s", None).unwrap());
        assert!(db.feed_own("s").unwrap().unwrap().pending.is_none());
        drop_db(db, path);
    }

    #[test]
    fn saving_the_same_items_again_leaves_a_published_feed_up_to_date() {
        let (db, path) = db("unchanged");
        db.feed_own_create("s", "One", "", false, 1, 8).unwrap();
        let items = vec![item("a", "A"), item("b", "B")];
        db.feed_own_set_items("s", &items).unwrap();
        assert!(db.feed_own_published("s", &publish(20, "One"), Some(&items), 5).unwrap());
        assert!(!db.feed_own("s").unwrap().unwrap().changed);

        assert!(db.feed_own_set_items("s", &items).unwrap());
        assert!(!db.feed_own("s").unwrap().unwrap().changed, "the same items");

        let reordered = vec![item("b", "B"), item("a", "A")];
        db.feed_own_set_items("s", &reordered).unwrap();
        assert!(db.feed_own("s").unwrap().unwrap().changed, "another order");

        assert!(db.feed_own_published("s", &publish(30, "One"), Some(&reordered), 6).unwrap());
        let noted = vec![FeedItem { note: "listen".into(), ..item("b", "B") }, item("a", "A")];
        db.feed_own_set_items("s", &noted).unwrap();
        assert!(db.feed_own("s").unwrap().unwrap().changed, "a note");

        assert!(db.feed_own_published("s", &publish(40, "One"), Some(&noted), 7).unwrap());
        db.feed_own_mark_changed("s").unwrap();
        assert!(db.feed_own("s").unwrap().unwrap().changed);
        drop_db(db, path);
    }

    #[test]
    fn an_item_listed_again_is_news_and_removed_items_are_bounded() {
        let (db, path) = db("relist");
        db.feed_follow(PUB, SALT, 1).unwrap();
        take_head(&db, 10);
        db.feed_take_list(PUB, SALT, 10, &[item("a", "A")], 100).unwrap();
        take_head(&db, 20);
        db.feed_take_list(PUB, SALT, 20, &[], 200).unwrap();
        take_head(&db, 30);
        let back = db.feed_take_list(PUB, SALT, 30, &[item("a", "A")], 300).unwrap().unwrap();
        assert_eq!(back.added.len(), 1, "listed again after a removal");
        let items = db.feed_followed_items(PUB, SALT).unwrap();
        assert!(items[0].is_new && !items[0].removed);

        let many: Vec<FeedItem> = (0..REMOVED_ITEMS_KEPT + 5).map(|i| item(&format!("{i:032x}"), "X")).collect();
        take_head(&db, 40);
        db.feed_take_list(PUB, SALT, 40, &many, 400).unwrap();
        take_head(&db, 50);
        db.feed_take_list(PUB, SALT, 50, &[], 500).unwrap();
        let removed = db.feed_followed_items(PUB, SALT).unwrap().iter().filter(|i| i.removed).count();
        assert_eq!(removed as i64, REMOVED_ITEMS_KEPT);
        drop_db(db, path);
    }

    #[test]
    fn a_new_follow_has_the_default_caps_and_a_cap_of_0_is_kept() {
        let (db, path) = db("caps");
        db.feed_follow(PUB, SALT, 1).unwrap();
        let feed = db.feed_followed(PUB, SALT).unwrap().unwrap();
        assert!(!feed.auto_download);
        assert_eq!(
            (feed.auto_max_item_mib, feed.auto_max_day_mib),
            (FEED_AUTO_DEFAULT_ITEM_MIB, FEED_AUTO_DEFAULT_DAY_MIB)
        );

        db.conn.lock().execute("INSERT INTO feeds_followed (publisher, salt, followed_at) VALUES ('q', 's', 1)", []).unwrap();
        let bare = db.feed_followed("q", "s").unwrap().unwrap();
        assert_eq!(
            (bare.auto_max_item_mib, bare.auto_max_day_mib),
            (FEED_AUTO_DEFAULT_ITEM_MIB, FEED_AUTO_DEFAULT_DAY_MIB),
            "the column defaults"
        );

        db.feed_set_auto_download(PUB, SALT, true, 0, 0, "", 1).unwrap();
        let feed = db.feed_followed(PUB, SALT).unwrap().unwrap();
        assert_eq!((feed.auto_download, feed.auto_max_item_mib, feed.auto_max_day_mib), (true, 0, 0));
        drop_db(db, path);
    }

    #[test]
    fn auto_download_counts_bytes_over_the_last_day_and_unfollow_forgets_everything() {
        let (db, path) = db("auto");
        db.feed_follow(PUB, SALT, 1).unwrap();
        // Late on one UTC day, then early the next: one window, not two.
        let evening = 86_400 * 100 + 23 * 3600;
        db.feed_add_auto_bytes(PUB, SALT, evening, 5).unwrap();
        db.feed_add_auto_bytes(PUB, SALT, evening + 2 * 3600, 7).unwrap();
        assert_eq!(db.feed_auto_bytes(PUB, SALT, evening + 2 * 3600).unwrap(), 12);
        db.feed_add_auto_bytes("other", SALT, evening, 100).unwrap();
        assert_eq!(db.feed_auto_bytes(PUB, SALT, evening + 2 * 3600).unwrap(), 12, "per feed");
        assert_eq!(db.feed_auto_bytes(PUB, SALT, evening + FEED_AUTO_WINDOW_SECS).unwrap(), 7, "the first has aged out");
        db.feed_add_auto_bytes(PUB, SALT, evening + 3 * FEED_AUTO_WINDOW_SECS, 1).unwrap();
        let rows: i64 = db.conn.lock().query_row("SELECT COUNT(*) FROM feeds_auto_started", [], |row| row.get(0)).unwrap();
        assert_eq!(rows, 1, "the log keeps a day at most");
        db.feed_unfollow(PUB, SALT).unwrap();
        assert!(db.feed_followed(PUB, SALT).unwrap().is_none());
        drop_db(db, path);
    }
}
