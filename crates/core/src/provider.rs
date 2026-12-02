//! The openmls provider, with room for our own state: one SQLite database. A step's writes, openmls's and ours, commit
//! together; a savepoint within it rolls both back.

use std::borrow::Borrow;
use std::cell::Cell;
use std::path::Path;
use std::rc::Rc;

use anyhow::{Context, Result};
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, Connection, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use rusqlite::OptionalExtension;

/// openmls state as CBOR: compact, and readable back (bincode is not).
#[derive(Default)]
pub struct Cbor;

#[derive(Debug)]
pub struct CborError(String);

impl std::fmt::Display for CborError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CborError {}

impl Codec for Cbor {
    type Error = CborError;

    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, CborError> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).map_err(|e| CborError(e.to_string()))?;
        Ok(out)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, CborError> {
        ciborium::from_reader(slice).map_err(|e| CborError(e.to_string()))
    }
}

/// The one connection, which openmls's storage borrows.
pub struct Db(Rc<Connection>);

impl Borrow<Connection> for Db {
    fn borrow(&self) -> &Connection {
        &self.0
    }
}

/// One SQLite database, a file or, for tests, `:memory:`, and one connection: openmls's tables, and ours (`lmk`).
pub struct SqliteProvider {
    crypto: RustCrypto,
    db: Rc<Connection>,
    storage: SqliteStorageProvider<Cbor, Db>,
    savepoints: Cell<u32>,
}

// SAFETY: the connection's two handles are both in here, so they move between threads together, and `&self` is
// only ever used from one thread at a time: the node holds the provider under a lock.
unsafe impl Send for SqliteProvider {}

/// How long a write waits for another connection to the file, as the session's: a step holds its transaction while it
/// works, and a checkpoint holds off writers, both slow on a slow disk.
pub const BUSY: std::time::Duration = std::time::Duration::from_secs(60);

const PRAGMAS: &str = "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA fullfsync = ON; PRAGMA secure_delete = ON;";

impl SqliteProvider {
    pub fn open(path: &Path) -> Result<Self> {
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(BUSY)?;
        connection.execute_batch(PRAGMAS)?;
        SqliteStorageProvider::<Cbor, &mut Connection>::new(&mut connection).run_migrations()?;
        connection.execute_batch("CREATE TABLE IF NOT EXISTS lmk (key BLOB PRIMARY KEY, value BLOB NOT NULL)")?;
        let db = Rc::new(connection);
        let storage = SqliteStorageProvider::new(Db(db.clone()));
        Ok(SqliteProvider { crypto: RustCrypto::default(), db, storage, savepoints: Cell::new(0) })
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.db.query_row("SELECT value FROM lmk WHERE key = ?1", [key], |row| row.get(0)).optional()?)
    }

    pub fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.db.execute("INSERT OR REPLACE INTO lmk (key, value) VALUES (?1, ?2)", (key, value))?;
        Ok(())
    }

    pub fn delete(&self, key: &[u8]) -> Result<()> {
        self.db.execute("DELETE FROM lmk WHERE key = ?1", [key])?;
        Ok(())
    }

    /// Deletes every row in `lmk` whose key starts with `prefix`, using a half-open range `[prefix, next_prefix)`.
    /// Returns the number of rows deleted.
    pub fn delete_prefix(&self, prefix: &[u8]) -> Result<usize> {
        let deleted = if prefix.is_empty() {
            self.db.execute("DELETE FROM lmk", [])?
        } else if let Some(upper) = next_prefix(prefix) {
            self.db.execute("DELETE FROM lmk WHERE key >= ?1 AND key < ?2", (prefix, upper.as_slice()))?
        } else {
            self.db.execute("DELETE FROM lmk WHERE key >= ?1", [prefix])?
        };
        Ok(deleted)
    }

    /// Streams every `(key, value)` row in `lmk` whose key starts with `prefix` in key order without buffering all
    /// raw serialized rows in memory at once.
    pub fn for_each_prefix<F>(&self, prefix: &[u8], mut f: F) -> Result<()>
    where
        F: FnMut(Vec<u8>, Vec<u8>) -> Result<()>,
    {
        if prefix.is_empty() {
            let mut stmt = self.db.prepare("SELECT key, value FROM lmk ORDER BY key")?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            for row in rows {
                let (k, v) = row?;
                f(k, v)?;
            }
        } else if let Some(upper) = next_prefix(prefix) {
            let mut stmt = self.db.prepare("SELECT key, value FROM lmk WHERE key >= ?1 AND key < ?2 ORDER BY key")?;
            let rows = stmt.query_map((prefix, upper.as_slice()), |row| Ok((row.get(0)?, row.get(1)?)))?;
            for row in rows {
                let (k, v) = row?;
                f(k, v)?;
            }
        } else {
            let mut stmt = self.db.prepare("SELECT key, value FROM lmk WHERE key >= ?1 ORDER BY key")?;
            let rows = stmt.query_map([prefix], |row| Ok((row.get(0)?, row.get(1)?)))?;
            for row in rows {
                let (k, v) = row?;
                f(k, v)?;
            }
        }
        Ok(())
    }

    /// Returns every `(key, value)` row in `lmk` whose key starts with `prefix`, ordered by key.
    pub fn list_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::new();
        self.for_each_prefix(prefix, |k, v| {
            out.push((k, v));
            Ok(())
        })?;
        Ok(out)
    }

    /// Returns up to `limit` `(key, value)` rows in `lmk` whose key lies in the inclusive range `[start, end]`,
    /// ordered by key ascending.
    pub fn list_range(&self, start: &[u8], end: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        if limit == 0 || start > end {
            return Ok(Vec::new());
        }
        let sql_limit = limit.min(i64::MAX as usize) as i64;
        let mut stmt = self.db.prepare("SELECT key, value FROM lmk WHERE key >= ?1 AND key <= ?2 ORDER BY key ASC LIMIT ?3")?;
        let rows = stmt.query_map(rusqlite::params![start, end, sql_limit], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Starts a step: every write until `commit` is kept or lost together.
    pub fn begin(&self) -> Result<()> {
        // A deferred transaction that reads and then writes after the session's other connection wrote fails at
        // once, without waiting.
        Ok(self.db.execute_batch("BEGIN IMMEDIATE")?)
    }

    pub fn commit(&self) -> Result<()> {
        Ok(self.db.execute_batch("COMMIT")?)
    }

    /// Rolls back the active step transaction and resets savepoint nesting depth.
    pub fn rollback(&self) -> Result<()> {
        self.db.execute_batch("ROLLBACK")?;
        self.savepoints.set(0);
        Ok(())
    }

    /// Begins a nested SQLite savepoint guarded by an RAII [`Savepoint`] handle.
    pub fn begin_savepoint(&self) -> Result<Savepoint<'_>> {
        let depth = self.savepoint()?;
        Ok(Savepoint { provider: self, depth, active: true })
    }

    /// A point within the step to roll back to; savepoints nest.
    fn savepoint(&self) -> Result<u32> {
        let next = self.savepoints.get().checked_add(1).context("savepoint nesting overflow")?;
        self.db.execute_batch(&format!("SAVEPOINT s{next}"))?;
        self.savepoints.set(next);
        Ok(next)
    }

    /// Undoes every write since the innermost savepoint, and drops it.
    #[cfg(test)]
    fn rollback_to(&self) -> Result<()> {
        let n = self.savepoints.get();
        anyhow::ensure!(n > 0, "no active savepoint to roll back");
        self.rollback_to_depth(n)
    }

    fn rollback_to_depth(&self, expected: u32) -> Result<()> {
        let n = self.savepoints.get();
        anyhow::ensure!(n == expected && n > 0, "savepoint rollback out of LIFO order (expected depth {expected}, current {n})");
        let next = n - 1;
        self.db.execute_batch(&format!("ROLLBACK TO s{n}; RELEASE s{n}"))?;
        self.savepoints.set(next);
        Ok(())
    }

    /// Drops the innermost savepoint, keeping what was written since.
    #[cfg(test)]
    fn release(&self) -> Result<()> {
        let n = self.savepoints.get();
        anyhow::ensure!(n > 0, "no active savepoint to release");
        self.release_depth(n)
    }

    fn release_depth(&self, expected: u32) -> Result<()> {
        let n = self.savepoints.get();
        anyhow::ensure!(n == expected && n > 0, "savepoint release out of LIFO order (expected depth {expected}, current {n})");
        let next = n - 1;
        self.db.execute_batch(&format!("RELEASE s{n}"))?;
        self.savepoints.set(next);
        Ok(())
    }

    /// Leaves in its files no copy of what was deleted or overwritten, outside a step: `secure_delete` zeroes deleted
    /// records in the database, but the WAL keeps earlier versions of their pages until a checkpoint overwrites it;
    /// TRUNCATE empties it.
    pub fn scrub(&self) -> Result<()> {
        let busy: i64 = self.db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
        anyhow::ensure!(busy == 0, "the database was busy, so deleted records stay in its WAL for now");
        Ok(())
    }

    /// Closes its file, at the node's shutdown, as its peers still hold the node: both handles move to an empty database
    /// in memory, so the file closes, and can be deleted on Windows.
    pub fn close(&mut self) -> Result<()> {
        let memory = Rc::new(Connection::open_in_memory()?);
        self.storage = SqliteStorageProvider::new(Db(memory.clone()));
        self.db = memory;
        self.savepoints.set(0);
        Ok(())
    }

    /// Every row of every table, sorted: the database's state, to compare.
    #[cfg(test)]
    pub(crate) fn rows(&self) -> Vec<(String, Vec<rusqlite::types::Value>)> {
        let mut tables = self.db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").unwrap();
        let tables: Vec<String> = tables.query_map([], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        let mut rows = Vec::new();
        for table in tables {
            let mut select = self.db.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
            let columns = select.column_count();
            let mut query = select.query([]).unwrap();
            while let Some(row) = query.next().unwrap() {
                rows.push((table.clone(), (0..columns).map(|i| row.get(i).unwrap()).collect()));
            }
        }
        rows.sort_by_key(|row| format!("{row:?}"));
        rows
    }

    /// A copy in memory, every row of it: as a stolen or restored device holds it.
    #[cfg(test)]
    pub(crate) fn copy(&self) -> Self {
        let copy = Self::open(Path::new(":memory:")).unwrap();
        for (table, values) in self.rows() {
            let insert = format!("INSERT OR REPLACE INTO \"{table}\" VALUES ({})", vec!["?"; values.len()].join(","));
            copy.db.execute(&insert, rusqlite::params_from_iter(values)).unwrap();
        }
        copy
    }
}

/// Error returned by [`Savepoint::release`], distinguishing a clean rollback from an unrecoverable SQLite failure.
#[derive(Debug)]
pub enum ReleaseError {
    /// `RELEASE` failed, and the savepoint was rolled back cleanly (no half-applied writes remain).
    RolledBack { release: anyhow::Error },
    /// `RELEASE` failed AND the subsequent `ROLLBACK TO` also failed; SQLite state is unrecoverable.
    RollbackFailed { release: anyhow::Error, rollback: anyhow::Error },
}

impl std::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReleaseError::RolledBack { release } => {
                write!(f, "releasing savepoint failed (rolled back cleanly): {release:#}")
            }
            ReleaseError::RollbackFailed { release, rollback } => {
                write!(f, "releasing savepoint failed ({release:#}) and rollback also failed ({rollback:#})")
            }
        }
    }
}

impl std::error::Error for ReleaseError {}

/// RAII guard for a SQLite savepoint created by [`SqliteProvider::begin_savepoint`].
///
/// Rolls back automatically on [`Drop`] unless [`Self::release`] or [`Self::rollback`] has been called.
/// A failed [`Self::release`] immediately rolls back so half-applied writes can never leak into an enclosing step.
#[must_use = "a savepoint rolls back immediately if dropped without calling release() or rollback()"]
pub struct Savepoint<'a> {
    provider: &'a SqliteProvider,
    depth: u32,
    active: bool,
}

impl Savepoint<'_> {
    /// Releases the savepoint, keeping its writes in the enclosing transaction.
    ///
    /// Enforces LIFO nesting against the savepoint's creation depth before issuing SQL.
    /// On SQLite `RELEASE` failure, immediately rolls back the savepoint so no half-applied writes remain.
    pub fn release(mut self) -> std::result::Result<(), ReleaseError> {
        let depth = self.depth;
        match self.provider.release_depth(depth) {
            Ok(()) => {
                self.active = false;
                Ok(())
            }
            Err(release) => {
                self.active = false;
                match self.provider.rollback_to_depth(depth) {
                    Ok(()) => Err(ReleaseError::RolledBack { release }),
                    Err(rollback) => Err(ReleaseError::RollbackFailed { release, rollback }),
                }
            }
        }
    }

    /// Explicitly rolls back every write since the savepoint and drops it, enforcing LIFO depth order.
    pub fn rollback(mut self) -> Result<()> {
        self.active = false;
        self.provider.rollback_to_depth(self.depth)
    }
}

impl Drop for Savepoint<'_> {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            if let Err(err) = self.provider.rollback_to_depth(self.depth) {
                if std::thread::panicking() {
                    return;
                }
                eprintln!("letmeknow: fatal: rolling back dropped savepoint s{} failed: {err:#}", self.depth);
                std::process::abort();
            }
        }
    }
}

/// Smallest byte string strictly greater than every byte string starting with `prefix`, or `None` if `prefix` is all `0xff`.
fn next_prefix(prefix: &[u8]) -> Option<Vec<u8>> {
    let pos = prefix.iter().rposition(|&b| b < 0xff)?;
    let mut upper = prefix[..=pos].to_vec();
    upper[pos] += 1;
    Some(upper)
}

impl OpenMlsProvider for SqliteProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<Cbor, Db>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &RustCrypto {
        &self.crypto
    }

    fn rand(&self) -> &RustCrypto {
        &self.crypto
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commits_sync_the_wal_before_becoming_visible() {
        let dir = std::env::temp_dir().join(format!("lmk-core-durable-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.db");
        let provider = SqliteProvider::open(&path).unwrap();
        assert_eq!(provider.db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0)).unwrap(), "wal");
        assert_eq!(provider.db.query_row("PRAGMA synchronous", [], |r| r.get::<_, u32>(0)).unwrap(), 2);
        assert_eq!(provider.db.query_row("PRAGMA fullfsync", [], |r| r.get::<_, u32>(0)).unwrap(), 1);
        let reader = SqliteProvider::open(&path).unwrap();
        provider.begin().unwrap();
        provider.put(b"head", b"one").unwrap();
        assert_eq!(reader.get(b"head").unwrap(), None);
        provider.commit().unwrap();
        assert_eq!(reader.get(b"head").unwrap(), Some(b"one".to_vec()));
        drop((reader, provider));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rollback_discards_uncommitted_writes_and_resets_savepoints() {
        let provider = SqliteProvider::open(":memory:".as_ref()).unwrap();
        provider.begin().unwrap();
        provider.put(b"committed", b"v1").unwrap();
        provider.commit().unwrap();

        provider.begin().unwrap();
        let _sp = provider.begin_savepoint().unwrap();
        provider.put(b"committed", b"v2").unwrap();
        provider.put(b"uncommitted", b"drop").unwrap();
        std::mem::forget(_sp);
        provider.rollback().unwrap();

        assert_eq!(provider.savepoints.get(), 0);
        assert_eq!(provider.get(b"committed").unwrap(), Some(b"v1".to_vec()));
        assert_eq!(provider.get(b"uncommitted").unwrap(), None);

        provider.begin().unwrap();
        provider.put(b"after_rollback", b"ok").unwrap();
        provider.commit().unwrap();
        assert_eq!(provider.get(b"after_rollback").unwrap(), Some(b"ok".to_vec()));
    }

    /// The database files that hold `secret`. The `-shm` file holds only the WAL's index, and Windows locks parts of it.
    fn in_files(dir: &Path, secret: &[u8]) -> Vec<String> {
        let files = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().path());
        let files = files.filter(|path| !path.to_string_lossy().ends_with("-shm"));
        let holding = files.filter(|path| std::fs::read(path).unwrap().windows(secret.len()).any(|w| w == secret));
        holding.map(|path| path.display().to_string()).collect()
    }

    #[test]
    fn deleted_records_are_in_no_file() {
        let dir = std::env::temp_dir().join(format!("lmk-core-scrub-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let provider = SqliteProvider::open(&dir.join("state.db")).unwrap();
        let small = b"a secret that must not linger".to_vec();
        let large: Vec<u8> = small.iter().cycle().take(20_000).copied().collect();
        provider.put(b"kept", b"something else").unwrap();
        provider.put(b"small", &small).unwrap();
        provider.put(b"large", &large).unwrap();
        provider.put(b"replaced", &[b"old ".as_slice(), &small].concat()).unwrap();
        assert!(!in_files(&dir, &small).is_empty());
        provider.delete(b"small").unwrap();
        provider.delete(b"large").unwrap();
        provider.put(b"replaced", b"new").unwrap();
        provider.scrub().unwrap();
        assert_eq!(in_files(&dir, &small), Vec::<String>::new());
        assert_eq!(provider.get(b"kept").unwrap().unwrap(), b"something else");
        // Windows cannot delete a database that is still open.
        drop(provider);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn delete_and_list_prefix_handle_ranges_and_boundaries() {
        let provider = SqliteProvider::open(Path::new(":memory:")).unwrap();
        provider.put(b"node/carrier/epoch/g1/0", b"e0").unwrap();
        provider.put(b"node/carrier/epoch/g1/1", b"e1").unwrap();
        provider.put(b"node/carrier/epoch/g2/0", b"other").unwrap();
        provider.put(&[0x01, 0xff, 0x00], b"ff0").unwrap();
        provider.put(&[0x01, 0xff, 0xff], b"ffff").unwrap();
        provider.put(&[0x02, 0x00], b"after_ff").unwrap();
        provider.put(&[0xff, 0xff], b"max1").unwrap();
        provider.put(&[0xff, 0xff, 0x01], b"max2").unwrap();

        let listed = provider.list_prefix(b"node/carrier/epoch/g1/").unwrap();
        assert_eq!(listed, vec![
            (b"node/carrier/epoch/g1/0".to_vec(), b"e0".to_vec()),
            (b"node/carrier/epoch/g1/1".to_vec(), b"e1".to_vec()),
        ]);
        assert_eq!(provider.delete_prefix(b"node/carrier/epoch/g1/").unwrap(), 2);
        assert!(provider.list_prefix(b"node/carrier/epoch/g1/").unwrap().is_empty());
        assert_eq!(provider.get(b"node/carrier/epoch/g2/0").unwrap(), Some(b"other".to_vec()));

        // Trailing 0xff byte in prefix increments preceding byte.
        assert_eq!(provider.list_prefix(&[0x01, 0xff]).unwrap().len(), 2);
        assert_eq!(provider.delete_prefix(&[0x01, 0xff]).unwrap(), 2);
        assert_eq!(provider.get(&[0x02, 0x00]).unwrap(), Some(b"after_ff".to_vec()));

        // All-0xff prefix deletes everything >= prefix with no upper bound.
        assert_eq!(provider.list_prefix(&[0xff, 0xff]).unwrap().len(), 2);
        assert_eq!(provider.delete_prefix(&[0xff, 0xff]).unwrap(), 2);
        assert!(provider.list_prefix(&[0xff, 0xff]).unwrap().is_empty());

        // Remaining rows still present; empty prefix clears all.
        assert_eq!(provider.list_prefix(b"").unwrap().len(), 2);
        assert_eq!(provider.delete_prefix(b"").unwrap(), 2);
        assert!(provider.list_prefix(b"").unwrap().is_empty());
    }

    #[test]
    fn list_range_enforces_inclusive_bounds_ordering_and_limit() {
        let provider = SqliteProvider::open(Path::new(":memory:")).unwrap();
        let key = |seq: u64| [b"node/seq/g/".as_slice(), &seq.to_be_bytes()].concat();
        for seq in [1u64, 5, 10, 15, 20, 25, 30] {
            provider.put(&key(seq), &seq.to_be_bytes()).unwrap();
        }
        // Unrelated surrounding prefixes must never bleed into the range.
        provider.put(b"node/seq/f/zzzz", b"before").unwrap();
        provider.put(b"node/seq/h/0000", b"after").unwrap();

        // Inclusive start and end bounds, strictly ordered ascending.
        let full = provider.list_range(&key(5), &key(25), 100).unwrap();
        assert_eq!(
            full,
            vec![5u64, 10, 15, 20, 25]
                .into_iter()
                .map(|s| (key(s), s.to_be_bytes().to_vec()))
                .collect::<Vec<_>>()
        );

        // `limit` truncates to the earliest matching rows in ascending key order.
        let limited = provider.list_range(&key(5), &key(25), 2).unwrap();
        assert_eq!(
            limited,
            vec![(key(5), 5u64.to_be_bytes().to_vec()), (key(10), 10u64.to_be_bytes().to_vec())]
        );

        // Bounds falling between keys include only inner keys.
        let inner = provider.list_range(&key(6), &key(24), 10).unwrap();
        assert_eq!(
            inner.into_iter().map(|(k, _)| k).collect::<Vec<_>>(),
            vec![key(10), key(15), key(20)]
        );

        // Exact single-key match, empty match, limit == 0, and inverted range.
        assert_eq!(
            provider.list_range(&key(15), &key(15), 10).unwrap(),
            vec![(key(15), 15u64.to_be_bytes().to_vec())]
        );
        assert!(provider.list_range(&key(11), &key(14), 10).unwrap().is_empty());
        assert!(provider.list_range(&key(1), &key(30), 0).unwrap().is_empty());
        assert!(provider.list_range(&key(25), &key(5), 10).unwrap().is_empty());
    }

    #[test]
    fn savepoint_counter_is_checked_and_updated_after_sql() {
        let provider = SqliteProvider::open(Path::new(":memory:")).unwrap();

        // Depth-0 rollback/release return Err without panicking or wrapping.
        assert!(provider.rollback_to().is_err());
        assert_eq!(provider.savepoints.get(), 0);
        assert!(provider.release().is_err());
        assert_eq!(provider.savepoints.get(), 0);

        // Overflow at u32::MAX returns Err without panicking or mutating counter.
        provider.savepoints.set(u32::MAX);
        assert!(provider.savepoint().is_err());
        assert_eq!(provider.savepoints.get(), u32::MAX);
        provider.savepoints.set(0);

        // Normal nested savepoints work and roll back cleanly.
        provider.savepoint().unwrap();
        assert_eq!(provider.savepoints.get(), 1);
        provider.put(b"outer", b"1").unwrap();
        provider.savepoint().unwrap();
        assert_eq!(provider.savepoints.get(), 2);
        provider.put(b"inner", b"2").unwrap();
        provider.rollback_to().unwrap();
        assert_eq!(provider.savepoints.get(), 1);
        assert_eq!(provider.get(b"outer").unwrap(), Some(b"1".to_vec()));
        assert_eq!(provider.get(b"inner").unwrap(), None);
        provider.release().unwrap();
        assert_eq!(provider.savepoints.get(), 0);

        // If SQLite fails on RELEASE or ROLLBACK TO, the counter is NOT mutated.
        provider.savepoint().unwrap();
        assert_eq!(provider.savepoints.get(), 1);
        provider.db.execute_batch("RELEASE s1").unwrap();
        assert!(provider.release().is_err());
        assert_eq!(provider.savepoints.get(), 1);
        assert!(provider.rollback_to().is_err());
        assert_eq!(provider.savepoints.get(), 1);
    }

    #[test]
    fn savepoint_guard_release_drop_and_release_failure_rollback() {
        let provider = SqliteProvider::open(Path::new(":memory:")).unwrap();

        // 1. release() commits writes to the enclosing scope and resets the counter.
        {
            let sp = provider.begin_savepoint().unwrap();
            assert_eq!(provider.savepoints.get(), 1);
            provider.put(b"kept", b"yes").unwrap();
            sp.release().unwrap();
        }
        assert_eq!(provider.savepoints.get(), 0);
        assert_eq!(provider.get(b"kept").unwrap(), Some(b"yes".to_vec()));

        // 2. Drop rolls back writes on early return without an explicit rollback() call.
        let early: Result<()> = (|| {
            let _sp = provider.begin_savepoint()?;
            assert_eq!(provider.savepoints.get(), 1);
            provider.put(b"aborted", b"nope")?;
            anyhow::bail!("early exit");
        })();
        assert!(early.is_err());
        assert_eq!(provider.savepoints.get(), 0);
        assert_eq!(provider.get(b"aborted").unwrap(), None);
        assert_eq!(provider.get(b"kept").unwrap(), Some(b"yes".to_vec()));

        // 3. A failed RELEASE rolls back all writes made under the savepoint and returns ReleaseError::RolledBack.
        provider
            .db
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 CREATE TABLE parent_fk (id INTEGER PRIMARY KEY);
                 CREATE TABLE child_fk (pid INTEGER REFERENCES parent_fk(id) DEFERRABLE INITIALLY DEFERRED);",
            )
            .unwrap();
        let sp = provider.begin_savepoint().unwrap();
        provider.put(b"half_applied", b"must_not_survive").unwrap();
        provider.db.execute("INSERT INTO child_fk (pid) VALUES (999)", []).unwrap();
        let err = sp.release().unwrap_err();
        assert!(
            matches!(err, ReleaseError::RolledBack { .. }),
            "expected clean rollback on deferred FK RELEASE failure, got: {err:?}"
        );
        assert_eq!(provider.savepoints.get(), 0);
        assert_eq!(
            provider.get(b"half_applied").unwrap(),
            None,
            "failed RELEASE must roll back writes so enclosing Step cannot commit them"
        );

        // 4. If both RELEASE and ROLLBACK TO fail, ReleaseError::RollbackFailed is reported and Drop does not double-rollback.
        let sp = provider.begin_savepoint().unwrap();
        assert_eq!(provider.savepoints.get(), 1);
        provider.db.execute_batch("RELEASE s1").unwrap();
        let err = sp.release().unwrap_err();
        assert!(
            matches!(err, ReleaseError::RollbackFailed { .. }),
            "expected RollbackFailed when savepoint was externally invalidated, got: {err:?}"
        );
        assert_eq!(provider.savepoints.get(), 1);
    }

    #[test]
    fn savepoint_guard_enforces_lifo_nesting_order() {
        let provider = SqliteProvider::open(Path::new(":memory:")).unwrap();
        let outer = provider.begin_savepoint().unwrap();
        provider.put(b"outer", b"1").unwrap();
        let inner = provider.begin_savepoint().unwrap();
        provider.put(b"inner", b"2").unwrap();
        // Attempting to roll back `outer` while `inner` is still active must fail without touching `inner`.
        assert!(outer.rollback().is_err());
        assert_eq!(provider.savepoints.get(), 2);
        // Inner can still roll back cleanly, followed by rolling back the remaining outer savepoint.
        inner.rollback().unwrap();
        assert_eq!(provider.savepoints.get(), 1);
        assert_eq!(provider.get(b"inner").unwrap(), None);
        assert_eq!(provider.get(b"outer").unwrap(), Some(b"1".to_vec()));
        provider.rollback_to().unwrap();
        assert_eq!(provider.savepoints.get(), 0);
        assert_eq!(provider.get(b"outer").unwrap(), None);
    }
}
