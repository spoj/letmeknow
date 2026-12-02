//! What the session process keeps beside its node's state, in the same SQLite file.

use anyhow::Result;
use rusqlite::Connection;
use std::path::Path;

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA secure_delete = ON;
-- Chat messages taken in, so that each is printed once, with when, in milliseconds, and the file its attachment is saved
-- in: kept for the group's H.
CREATE TABLE IF NOT EXISTS taken (id BLOB PRIMARY KEY, gid BLOB NOT NULL, at INTEGER NOT NULL, attachment TEXT);
-- The lines that wake the agent of a detached session, in order, until its reader prints it.
CREATE TABLE IF NOT EXISTS held (seq INTEGER PRIMARY KEY, line TEXT NOT NULL);
-- Groups the session left or was removed from whose local cleanup has not finished yet.
CREATE TABLE IF NOT EXISTS pending_forget (gid BLOB PRIMARY KEY);
-- Durable node notification IDs already persisted to log.jsonl (+ held when detached) so crash-replay never duplicates them.
CREATE TABLE IF NOT EXISTS acked_notify (event_id INTEGER PRIMARY KEY);
";

pub fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.busy_timeout(lmk_core::provider::BUSY)?;
    db.execute_batch(SCHEMA)?;
    Ok(db)
}

/// Returns whether `db_path` has any unprinted rows in `held` waiting for a detached reader.
/// Returns `Ok(false)` when the `held` table has not been created yet, while propagating genuine
/// SQLite errors so teardown/GC fail closed instead of deleting unverified session state.
pub(crate) fn has_held_lines(db_path: &Path) -> Result<bool> {
    use rusqlite::{OpenFlags, OptionalExtension};
    let db = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(lmk_core::provider::BUSY)?;
    let has_table: Option<i64> = db
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'held' LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if has_table.is_none() {
        return Ok(false);
    }
    let has_row: Option<i64> = db.query_row("SELECT 1 FROM held LIMIT 1", [], |row| row.get(0)).optional()?;
    Ok(has_row.is_some())
}
