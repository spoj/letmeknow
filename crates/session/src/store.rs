//! What the session process keeps beside its node's state, in the same SQLite file.

use anyhow::Result;
use lmk_proto::Bytes;
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::path::Path;

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA secure_delete = ON;
-- Chat messages taken in, so that each is printed once, with when, in milliseconds, and the file its attachment is saved
-- in: kept for the group's H.
CREATE TABLE IF NOT EXISTS taken (id BLOB PRIMARY KEY, gid BLOB NOT NULL, at INTEGER NOT NULL, attachment TEXT, source TEXT, dispatched INTEGER NOT NULL DEFAULT 0);
-- The lines that wake the agent of a detached session, in order, until its reader prints it.
CREATE TABLE IF NOT EXISTS held (seq INTEGER PRIMARY KEY, line TEXT NOT NULL, route TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS by_route ON held(route,seq);
-- The local destination of a final reply must survive deleting its parent until the
-- removal notification has been acknowledged. No message contents are copied.
CREATE TABLE IF NOT EXISTS final_routes (event BLOB NOT NULL, reply BLOB NOT NULL, route TEXT NOT NULL, PRIMARY KEY(event, reply));
";

pub fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.busy_timeout(lmk_core::provider::BUSY)?;
    db.execute_batch(SCHEMA)?;
    Ok(db)
}

/// Snapshot only local return addresses before forgetting the group's history. A retry
/// after forgetting has no parent rows left and relies on the original snapshot.
pub fn final_routes(db: &Connection, event: u64, gid: &Bytes, messages: &[lmk_node::Message]) -> Result<HashMap<Bytes, String>> {
    if !messages.iter().any(|m| m.reply_to.is_some()) { return Ok(HashMap::new()); }
    let key = event.to_be_bytes();
    let tx = db.unchecked_transaction()?;
    {
        let mut copy = tx.prepare("INSERT OR IGNORE INTO final_routes (event, reply, route)
            SELECT ?1, ?2, source FROM taken WHERE gid=?3 AND id=?4 AND source IS NOT NULL")?;
        for m in messages {
            if let Some(parent) = &m.reply_to {
                copy.execute(params![key, m.id.0, gid.0, parent.0])?;
            }
        }
    }
    tx.commit()?;
    let mut stmt = db.prepare("SELECT reply, route FROM final_routes WHERE event=?")?;
    let rows = stmt.query_map([key], |row| Ok((Bytes(row.get(0)?), row.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn saved_removals(db: &Connection) -> Result<Vec<u64>> {
    let mut stmt = db.prepare("SELECT DISTINCT event FROM final_routes")?;
    let rows = stmt.query_map([], |row| Ok(u64::from_be_bytes(row.get(0)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn clear_final_routes(db: &Connection, event: u64) -> Result<bool> {
    Ok(db.execute("DELETE FROM final_routes WHERE event=?", [event.to_be_bytes()])? > 0)
}

/// Returns whether `db_path` has any unprinted rows in `held` waiting for a detached reader.
/// Returns `Ok(false)` when the `held` table has not been created yet, while propagating genuine
/// SQLite errors so teardown/GC fail closed instead of deleting unverified session state.
#[cfg(test)]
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
