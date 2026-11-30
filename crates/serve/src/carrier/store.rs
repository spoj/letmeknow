//! Disposable SQLite [`MailboxStore`] for Plane 2 (`/sf/1/*`).
//!
//! Isolated from Plane 1 (`membership.db`) in a separate `<carrier_state>/carrier.db` file
//! (or `:memory:` when `ram_only` is set), using `auto_vacuum=INCREMENTAL`, `WAL`,
//! `synchronous=NORMAL`, a 4-connection read-only pool, global monotonic `AUTOINCREMENT`
//! sequences (with power-loss reopen bump), freelist-aware OS free-space guardrails, and
//! fair-share-prioritized eviction with anti-Sybil global FIFO fallback.

use std::{
    fmt, fs,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use lmk_proto::sf::{SF_PULL_MAX_BYTES, SF_PULL_MAX_LIMIT, SF_TTL_SECS, is_valid_bucket};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params, params_from_iter};

/// Schema format version stored in `meta.format`.
pub const STORE_FORMAT: u32 = 1;
/// Number of pooled read-only connections for `/sf/1/pull` and `/sf/1/watch`.
pub const RO_POOL_SIZE: usize = 4;
/// Default on-disk logical cap (`16 GiB`).
pub const SF_DISK_DEFAULT: u64 = 16 << 30;
/// Default in-memory logical cap when `--sf-ram-only` is set (`512 MiB`).
pub const SF_RAM_DISK_DEFAULT: u64 = 512 << 20;

const DAY_MS: u64 = 86_400_000;
const IDLE_TAG_MIN_MS: u64 = 30 * DAY_MS;

/// Bump applied to `sqlite_sequence` on reopening an existing disk DB (`synchronous=NORMAL`)
/// so OS power-loss rollback can never reuse a previously observed `seq`.
pub const POWER_LOSS_SEQ_BUMP: u64 = 1 << 24;
/// Minimum tag payload bytes required to count toward `fair_active_tags` (Sybil 4 KiB defense).
const FAIR_ACTIVE_TAG_MIN_BYTES: u64 = 64 << 10;

/// Bounded work caps per inline PUT / background maintenance pass.
const TTL_PASS_MAX_ROWS: usize = 1_024;
const TTL_PASS_MAX_BYTES: u64 = 64 << 20;
const EVICT_PASS_MAX_ROWS: usize = 4_096;
const EVICT_PASS_MAX_BYTES: u64 = 256 << 20;
const EVICT_BATCH_ROWS: usize = 512;
const IDLE_GC_MAX_ROWS: usize = 1_024;
const FREELIST_VACUUM_THRESHOLD: i64 = 512;
const INCREMENTAL_VACUUM_PAGES: i64 = 4_096;

/// Indexed SQL statements audited for `FullscanStep == 0 && Sort == 0`.
pub const SQL_DEDUP: &str = "SELECT id, created_at, size FROM items WHERE tag = ?1 AND sha256 = ?2";
pub const SQL_PULL_ITEMS: &str =
    "SELECT id, size, wire FROM items WHERE tag = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3";
pub const SQL_TAG_HEAD: &str = "SELECT head_seq FROM tag_meta WHERE tag = ?1";
pub const SQL_TTL_EXPIRE: &str =
    "SELECT id, tag, size FROM items WHERE created_at < ?1 ORDER BY created_at ASC LIMIT ?2";
pub const SQL_FAIR_VICTIM: &str =
    "SELECT tag, total_bytes, item_count FROM tag_meta WHERE total_bytes > ?1 ORDER BY total_bytes DESC, tag ASC LIMIT 1";
pub const SQL_TAG_OLDEST: &str =
    "SELECT id, size FROM items WHERE tag = ?1 ORDER BY id ASC LIMIT ?2";
pub const SQL_GLOBAL_OLDEST: &str =
    "SELECT id, tag, size FROM items WHERE created_at >= 0 ORDER BY created_at ASC LIMIT ?1";
pub const SQL_IDLE_TAGS: &str =
    "SELECT tag FROM tag_meta WHERE item_count = 0 AND updated_at < ?1 ORDER BY updated_at ASC LIMIT ?2";

/// Optional injectable filesystem space probe `(fs_free, fs_total)` for deterministic tests.
pub type SpaceProbe = Arc<dyn Fn() -> Result<(u64, u64)> + Send + Sync>;

/// Configuration for [`MailboxStore`].
#[derive(Clone)]
pub struct StoreConfig {
    /// Logical disk ceiling in bytes (eviction triggers at 85%, targets 70%).
    pub sf_disk: u64,
    /// Optional explicit soft filesystem free-space floor in bytes.
    /// When `None`, defaults to `max(1 GiB, fs_total / 10)`.
    /// Hard floor is `max(512 MiB, soft_floor / 2)`.
    pub sf_min_free: Option<u64>,
    /// Uniform retention TTL for items (bounds `1h..=30d`, default `7d`).
    pub sf_ttl: Duration,
    /// Run entirely in SQLite `:memory:` (zero disk writes, skips `statvfs`).
    pub ram_only: bool,
    /// Per-tag maximum payload bytes before per-tag FIFO trim.
    pub tag_bytes: u64,
    /// Per-tag maximum live items before per-tag FIFO trim.
    pub tag_items: u64,
    /// Upper cap on dynamic fair-share threshold (`min(fair_share_bytes, max(64 KiB, target / fair_active_tags))`).
    pub fair_share_bytes: u64,
    /// Optional filesystem space probe override; `None` queries the OS via `fs_space`.
    pub space_probe: Option<SpaceProbe>,
}

impl fmt::Debug for StoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreConfig")
            .field("sf_disk", &self.sf_disk)
            .field("sf_min_free", &self.sf_min_free)
            .field("sf_ttl", &self.sf_ttl)
            .field("ram_only", &self.ram_only)
            .field("tag_bytes", &self.tag_bytes)
            .field("tag_items", &self.tag_items)
            .field("fair_share_bytes", &self.fair_share_bytes)
            .field("has_space_probe", &self.space_probe.is_some())
            .finish()
    }
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            sf_disk: SF_DISK_DEFAULT,
            sf_min_free: None,
            sf_ttl: Duration::from_secs(SF_TTL_SECS),
            ram_only: false,
            tag_bytes: 128 << 20,
            tag_items: 8_192,
            fair_share_bytes: 16 << 20,
            space_probe: None,
        }
    }
}

/// Outcome of [`MailboxStore::put`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PutResult {
    pub seq: u64,
    pub is_new_tag: bool,
    pub deduplicated: bool,
    /// True when soft-floor pressure freed rows or detected pending freelist pages and
    /// background maintenance should run immediately to reclaim OS disk blocks.
    pub trigger_maintain: bool,
}

/// Errors returned by [`MailboxStore::put`].
#[derive(Debug)]
pub enum PutError {
    /// Partition hard floor breached or incoming blob exceeds `sf_disk`.
    StorageFull,
    /// Caller's `new_tags_per_day` quota callback refused a brand-new tag.
    RateLimited,
    /// Blob exceeds per-tag byte ceiling.
    TooLarge,
    /// Unexpected SQLite or filesystem failure.
    Db(anyhow::Error),
}

impl fmt::Display for PutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PutError::StorageFull => f.write_str("storage full"),
            PutError::RateLimited => f.write_str("rate limited"),
            PutError::TooLarge => f.write_str("item exceeds per-tag limit"),
            PutError::Db(err) => write!(f, "carrier store error: {err}"),
        }
    }
}

impl std::error::Error for PutError {}

impl From<rusqlite::Error> for PutError {
    fn from(err: rusqlite::Error) -> Self {
        PutError::Db(err.into())
    }
}

impl From<anyhow::Error> for PutError {
    fn from(err: anyhow::Error) -> Self {
        PutError::Db(err)
    }
}

/// Outcome of a single-buffer encoded `/sf/1/pull` query bounded by caller in-flight headroom.
#[derive(Debug)]
pub enum PullEncoded {
    /// Complete wire-encoded binary `/sf/1/pull` response ready to stream.
    Ready(Vec<u8>),
    /// Caller lacks in-flight headroom for even the header or first item; no blob payload was read.
    NoHeadroom,
}

/// One bounded `/sf/1/pull` page fetched from [`MailboxStore`].
#[derive(Clone)]
pub struct PullPage {
    pub next_seq: u64,
    pub has_more: bool,
    pub items: Vec<(u64, Vec<u8>)>,
}

impl fmt::Debug for PullPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullPage")
            .field("next_seq", &self.next_seq)
            .field("has_more", &self.has_more)
            .field("item_count", &self.items.len())
            .finish()
    }
}

/// Summary of one [`MailboxStore::maintain`] pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaintainReport {
    pub expired_rows: usize,
    pub gc_tags: usize,
    pub checkpoint_busy: i64,
    pub vacuumed: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct StoreTotals {
    logical_bytes: u64,
    active_tags: u64,
    /// Count of tags with `total_bytes >= 64 KiB` (used for dynamic fair share so 4 KiB Sybil
    /// tags cannot collapse `fair` down to `64 KiB`).
    fair_active_tags: u64,
}

impl StoreTotals {
    fn on_delete(&mut self, size: u64, tag_after: Option<(i64, i64)>) {
        self.logical_bytes = self.logical_bytes.saturating_sub(size);
        if let Some((new_count, new_bytes)) = tag_after {
            let new_bytes = new_bytes.max(0) as u64;
            let old_bytes = new_bytes.saturating_add(size);
            if new_count == 0 {
                self.active_tags = self.active_tags.saturating_sub(1);
            }
            if old_bytes >= FAIR_ACTIVE_TAG_MIN_BYTES && new_bytes < FAIR_ACTIVE_TAG_MIN_BYTES {
                self.fair_active_tags = self.fair_active_tags.saturating_sub(1);
            }
        }
    }

    fn on_insert(&mut self, cur_count: u64, cur_bytes: u64, incoming: u64) {
        let new_bytes = cur_bytes.saturating_add(incoming);
        if cur_count == 0 {
            self.active_tags = self.active_tags.saturating_add(1);
        }
        if cur_bytes < FAIR_ACTIVE_TAG_MIN_BYTES && new_bytes >= FAIR_ACTIVE_TAG_MIN_BYTES {
            self.fair_active_tags = self.fair_active_tags.saturating_add(1);
        }
        self.logical_bytes = self.logical_bytes.saturating_add(incoming);
    }
}

struct WriterState {
    conn: Connection,
    totals: StoreTotals,
}

struct ReadPool {
    conns: Mutex<Vec<Connection>>,
    ready: Condvar,
}

impl ReadPool {
    fn open(db_path: &Path) -> Result<Self> {
        let mut conns = Vec::with_capacity(RO_POOL_SIZE);
        for _ in 0..RO_POOL_SIZE {
            let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            conn.execute_batch(
                "PRAGMA query_only = ON;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA cache_size = -4096;
                 PRAGMA busy_timeout = 250;",
            )?;
            conns.push(conn);
        }
        Ok(Self {
            conns: Mutex::new(conns),
            ready: Condvar::new(),
        })
    }

    fn checkout(&self) -> ReadConn<'_> {
        let mut guard = self.conns.lock().unwrap();
        loop {
            if let Some(conn) = guard.pop() {
                return ReadConn {
                    pool: self,
                    conn: Some(conn),
                };
            }
            guard = self.ready.wait(guard).unwrap();
        }
    }
}

struct ReadConn<'a> {
    pool: &'a ReadPool,
    conn: Option<Connection>,
}

impl ReadConn<'_> {
    fn conn_mut(&mut self) -> &mut Connection {
        self.conn.as_mut().expect("connection present until drop")
    }
}

impl Drop for ReadConn<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let mut guard = self.pool.conns.lock().unwrap();
            guard.push(conn);
            self.pool.ready.notify_one();
        }
    }
}

enum Backing {
    Memory,
    Disk {
        dir: PathBuf,
        db_path: PathBuf,
        readers: ReadPool,
    },
}

/// Isolated SQLite dropbox store for Plane 2.
pub struct MailboxStore {
    config: StoreConfig,
    backing: Backing,
    store_epoch: [u8; 8],
    store_epoch_hex: String,
    writer: Mutex<WriterState>,
}

impl fmt::Debug for MailboxStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailboxStore")
            .field("ram_only", &matches!(self.backing, Backing::Memory))
            .field("store_epoch", &self.store_epoch_hex)
            .finish()
    }
}

/// Returns `(fs_free_bytes, fs_total_bytes)` for the filesystem containing `path`, using
/// unprivileged available space (`f_bavail * f_frsize` on Unix, `FreeBytesAvailableToCaller` on Windows).
#[cfg(unix)]
pub fn fs_space(path: &Path) -> Result<(u64, u64)> {
    use std::{ffi::CString, mem::MaybeUninit, os::unix::ffi::OsStrExt};

    let c_path = CString::new(path.as_os_str().as_bytes())
        .context("carrier state path contains interior NUL byte")?;
    let mut stat = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` points to valid writable storage.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("statvfs failed on carrier directory");
    }
    // SAFETY: `statvfs` returned 0, initializing `stat`.
    let stat = unsafe { stat.assume_init() };
    // Casts are needed on Unix targets (e.g. macOS/Android/32-bit) where statvfs fields are u32/usize.
    #[allow(clippy::unnecessary_cast)]
    let block = if stat.f_frsize != 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let free = (stat.f_bavail as u64).saturating_mul(block);
    #[allow(clippy::unnecessary_cast)]
    let total = (stat.f_blocks as u64).saturating_mul(block);
    Ok((free, total))
}

#[cfg(windows)]
pub fn fs_space(path: &Path) -> Result<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut free_avail: u64 = 0;
    let mut total_bytes: u64 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16 and output pointers are valid stack locals.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail,
            &mut total_bytes,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error())
            .context("GetDiskFreeSpaceExW failed on carrier directory");
    }
    Ok((free_avail, total_bytes))
}

fn ensure_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir)?;
    }
    Ok(())
}

fn init_schema(conn: &mut Connection, bump_existing_seq: bool) -> Result<[u8; 8]> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (
             id          INTEGER PRIMARY KEY CHECK (id = 1),
             format      INTEGER NOT NULL,
             store_epoch BLOB NOT NULL CHECK (length(store_epoch) = 8)
         );
         CREATE TABLE IF NOT EXISTS tag_meta (
             tag         BLOB PRIMARY KEY CHECK (length(tag) = 32),
             head_seq    INTEGER NOT NULL DEFAULT 0,
             item_count  INTEGER NOT NULL DEFAULT 0,
             total_bytes INTEGER NOT NULL DEFAULT 0,
             updated_at  INTEGER NOT NULL
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS tag_meta_by_bytes ON tag_meta (total_bytes DESC, tag);
         CREATE INDEX IF NOT EXISTS tag_meta_idle ON tag_meta (updated_at) WHERE item_count = 0;
         CREATE TABLE IF NOT EXISTS items (
             id          INTEGER PRIMARY KEY AUTOINCREMENT,
             tag         BLOB NOT NULL CHECK (length(tag) = 32),
             sha256      BLOB NOT NULL CHECK (length(sha256) = 32),
             size        INTEGER NOT NULL,
             created_at  INTEGER NOT NULL,
             wire        BLOB NOT NULL
         );
         CREATE UNIQUE INDEX IF NOT EXISTS items_tag_sha256 ON items (tag, sha256);
         CREATE INDEX IF NOT EXISTS items_tag_id ON items (tag, id);
         CREATE INDEX IF NOT EXISTS items_created_at ON items (created_at);",
    )?;
    let existing: Option<(u32, Vec<u8>)> = tx
        .query_row("SELECT format, store_epoch FROM meta WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let epoch: [u8; 8] = match existing {
        Some((format, bytes)) => {
            ensure!(
                format == STORE_FORMAT,
                "incompatible carrier.db format {format}, expected {STORE_FORMAT}"
            );
            if bump_existing_seq {
                // Bump AUTOINCREMENT sequence on reopening an existing disk DB (`synchronous=NORMAL`)
                // so a crash/power-loss rollback can never reuse a previously observed `seq`.
                // Insert a row when `sqlite_sequence` has no `'items'` entry yet (e.g. reopened
                // before the first insert or after an uncheckpointed first insert).
                let updated = tx.execute(
                    "UPDATE sqlite_sequence SET seq = seq + ?1 WHERE name = 'items'",
                    [POWER_LOSS_SEQ_BUMP as i64],
                )?;
                if updated == 0 {
                    tx.execute(
                        "INSERT INTO sqlite_sequence (name, seq) VALUES ('items', COALESCE((SELECT MAX(id) FROM items), 0) + ?1)",
                        [POWER_LOSS_SEQ_BUMP as i64],
                    )?;
                }
            }
            bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid carrier.db store_epoch length"))?
        }
        None => {
            let epoch = lmk_proto::random::random::<8>();
            tx.execute(
                "INSERT INTO meta (id, format, store_epoch) VALUES (1, ?1, ?2)",
                params![STORE_FORMAT, epoch.as_slice()],
            )?;
            epoch
        }
    };
    tx.commit()?;
    Ok(epoch)
}

fn load_totals(conn: &Connection) -> Result<StoreTotals> {
    let (bytes, active, fair_active): (i64, i64, i64) = conn.query_row(
        "SELECT COALESCE(SUM(total_bytes), 0),
                COALESCE(SUM(CASE WHEN item_count > 0 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN total_bytes >= ?1 THEN 1 ELSE 0 END), 0)
         FROM tag_meta",
        [FAIR_ACTIVE_TAG_MIN_BYTES as i64],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok(StoreTotals {
        logical_bytes: bytes.max(0) as u64,
        active_tags: active.max(0) as u64,
        fair_active_tags: fair_active.max(0) as u64,
    })
}

#[derive(Clone, Copy)]
struct TagState {
    head_seq: Option<u64>,
    item_count: u64,
    total_bytes: u64,
}

struct WriteTx<'c> {
    tx: rusqlite::Transaction<'c>,
    totals: StoreTotals,
}

impl<'c> WriteTx<'c> {
    fn begin(conn: &'c mut Connection, totals: StoreTotals) -> rusqlite::Result<Self> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Ok(Self { tx, totals })
    }

    fn totals(&self) -> StoreTotals {
        self.totals
    }

    fn freelist_bytes(&self) -> rusqlite::Result<u64> {
        let (freelist_count, page_size): (i64, i64) = self.tx.query_row(
            "SELECT (SELECT freelist_count FROM pragma_freelist_count),
                    (SELECT page_size FROM pragma_page_size)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((freelist_count.max(0) as u64).saturating_mul(page_size.max(0) as u64))
    }

    fn delete_row_and_update_meta(
        &mut self,
        id: i64,
        tag: &[u8],
        size: u64,
        now_ms: u64,
    ) -> rusqlite::Result<()> {
        let deleted = self.tx.execute("DELETE FROM items WHERE id = ?1", [id])?;
        if deleted == 0 {
            return Ok(());
        }
        let updated: Option<(i64, i64)> = self
            .tx
            .query_row(
                "UPDATE tag_meta
                 SET item_count = MAX(0, item_count - 1),
                     total_bytes = MAX(0, total_bytes - ?2),
                     updated_at = CASE WHEN item_count - 1 <= 0 THEN ?3 ELSE updated_at END
                 WHERE tag = ?1
                 RETURNING item_count, total_bytes",
                params![tag, size.min(i64::MAX as u64) as i64, now_ms as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        self.totals.on_delete(size, updated);
        Ok(())
    }

    fn expire_ttl_batch(&mut self, ttl_cutoff: u64, now_ms: u64) -> rusqlite::Result<(usize, u64)> {
        let expired: Vec<(i64, Vec<u8>, u64)> = {
            let mut stmt = self.tx.prepare_cached(SQL_TTL_EXPIRE)?;
            stmt.query_map(params![ttl_cutoff as i64, TTL_PASS_MAX_ROWS as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)? as u64,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut expired_rows = 0usize;
        let mut ttl_bytes = 0u64;
        for (id, row_tag, size) in expired {
            if ttl_bytes > 0 && ttl_bytes.saturating_add(size) > TTL_PASS_MAX_BYTES {
                break;
            }
            self.delete_row_and_update_meta(id, &row_tag, size, now_ms)?;
            ttl_bytes = ttl_bytes.saturating_add(size);
            expired_rows += 1;
        }
        Ok((expired_rows, ttl_bytes))
    }

    fn evict_to_target(
        &mut self,
        need: u64,
        target: u64,
        fair_share_bytes: u64,
        ttl_cutoff: u64,
        now_ms: u64,
    ) -> rusqlite::Result<u64> {
        // Phase A: TTL expiry first (bounded 1024 rows / 64 MiB).
        let (_, mut freed) = self.expire_ttl_batch(ttl_cutoff, now_ms)?;

        // Phase B1: Fair-share-prioritized eviction (capped 256 MiB / 4096 rows).
        // Uses `fair_active_tags` (tags >= 64 KiB) so 4 KiB Sybil tags cannot collapse `fair`.
        let mut b_rows = 0usize;
        let mut b_bytes = 0u64;
        let fair_cap = fair_share_bytes.max(64 << 10);
        while freed < need && b_rows < EVICT_PASS_MAX_ROWS && b_bytes < EVICT_PASS_MAX_BYTES {
            let fair = (target / self.totals.fair_active_tags.max(1)).clamp(64 << 10, fair_cap);
            let fair_i64 = fair.min(i64::MAX as u64) as i64;
            let victim: Option<(Vec<u8>, u64)> = self
                .tx
                .prepare_cached(SQL_FAIR_VICTIM)?
                .query_row([fair_i64], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)? as u64))
                })
                .optional()?;
            let Some((victim_tag, mut victim_bytes)) = victim else {
                break;
            };
            let limit = EVICT_BATCH_ROWS.min(EVICT_PASS_MAX_ROWS - b_rows);
            let rows: Vec<(i64, u64)> = {
                let mut stmt = self.tx.prepare_cached(SQL_TAG_OLDEST)?;
                stmt.query_map(params![victim_tag.as_slice(), limit as i64], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as u64))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            if rows.is_empty() {
                break;
            }
            for (id, size) in rows {
                self.delete_row_and_update_meta(id, &victim_tag, size, now_ms)?;
                victim_bytes = victim_bytes.saturating_sub(size);
                freed = freed.saturating_add(size);
                b_rows += 1;
                b_bytes = b_bytes.saturating_add(size);
                if victim_bytes <= fair
                    || freed >= need
                    || b_rows >= EVICT_PASS_MAX_ROWS
                    || b_bytes >= EVICT_PASS_MAX_BYTES
                {
                    break;
                }
            }
        }

        // Phase B2: Anti-Sybil global FIFO fallback.
        while freed < need && b_rows < EVICT_PASS_MAX_ROWS && b_bytes < EVICT_PASS_MAX_BYTES {
            let limit = EVICT_BATCH_ROWS.min(EVICT_PASS_MAX_ROWS - b_rows);
            let rows: Vec<(i64, Vec<u8>, u64)> = {
                let mut stmt = self.tx.prepare_cached(SQL_GLOBAL_OLDEST)?;
                stmt.query_map([limit as i64], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)? as u64,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            if rows.is_empty() {
                break;
            }
            for (id, row_tag, size) in rows {
                self.delete_row_and_update_meta(id, &row_tag, size, now_ms)?;
                freed = freed.saturating_add(size);
                b_rows += 1;
                b_bytes = b_bytes.saturating_add(size);
                if freed >= need
                    || b_rows >= EVICT_PASS_MAX_ROWS
                    || b_bytes >= EVICT_PASS_MAX_BYTES
                {
                    break;
                }
            }
        }

        Ok(freed)
    }

    fn trim_tag_fifo(
        &mut self,
        tag: &[u8; 32],
        incoming: u64,
        tag_items: u64,
        tag_bytes: u64,
        now_ms: u64,
    ) -> rusqlite::Result<TagState> {
        let current_meta: Option<(u64, u64, u64)> = self
            .tx
            .query_row(
                "SELECT head_seq, item_count, total_bytes FROM tag_meta WHERE tag = ?1",
                [tag.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)? as u64,
                    ))
                },
            )
            .optional()?;
        let (head_seq, mut item_count, mut total_bytes) = match current_meta {
            Some(v) => (Some(v.0), v.1, v.2),
            None => (None, 0, 0),
        };
        while item_count.saturating_add(1) > tag_items
            || total_bytes.saturating_add(incoming) > tag_bytes
        {
            let rows: Vec<(i64, u64)> = {
                let mut stmt = self.tx.prepare_cached(SQL_TAG_OLDEST)?;
                stmt.query_map(params![tag.as_slice(), 256i64], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? as u64))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            if rows.is_empty() {
                break;
            }
            for (id, size) in rows {
                self.delete_row_and_update_meta(id, tag.as_slice(), size, now_ms)?;
                item_count = item_count.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(size);
                if item_count.saturating_add(1) <= tag_items
                    && total_bytes.saturating_add(incoming) <= tag_bytes
                {
                    break;
                }
            }
        }
        Ok(TagState {
            head_seq,
            item_count,
            total_bytes,
        })
    }

    fn insert_item(
        &mut self,
        tag: &[u8; 32],
        sha256: &[u8; 32],
        wire: &[u8],
        before: TagState,
        now_ms: u64,
    ) -> rusqlite::Result<u64> {
        let incoming = wire.len() as u64;
        self.tx.execute(
            "INSERT INTO items (tag, sha256, size, created_at, wire) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                tag.as_slice(),
                sha256.as_slice(),
                incoming as i64,
                now_ms as i64,
                wire
            ],
        )?;
        let seq = self.tx.last_insert_rowid() as u64;

        let new_count = before.item_count.saturating_add(1);
        let new_bytes = before.total_bytes.saturating_add(incoming);
        match before.head_seq {
            Some(old_head) => {
                self.tx.execute(
                    "UPDATE tag_meta SET head_seq = ?2, item_count = ?3, total_bytes = ?4, updated_at = ?5 WHERE tag = ?1",
                    params![
                        tag.as_slice(),
                        old_head.max(seq) as i64,
                        new_count as i64,
                        new_bytes as i64,
                        now_ms as i64
                    ],
                )?;
            }
            None => {
                self.tx.execute(
                    "INSERT INTO tag_meta (tag, head_seq, item_count, total_bytes, updated_at) VALUES (?1, ?2, 1, ?3, ?4)",
                    params![tag.as_slice(), seq as i64, incoming as i64, now_ms as i64],
                )?;
            }
        }
        self.totals
            .on_insert(before.item_count, before.total_bytes, incoming);
        Ok(seq)
    }

    fn gc_idle_tags(&self, idle_cutoff: u64) -> rusqlite::Result<usize> {
        let idle_tags: Vec<Vec<u8>> = {
            let mut stmt = self.tx.prepare_cached(SQL_IDLE_TAGS)?;
            stmt.query_map(params![idle_cutoff as i64, IDLE_GC_MAX_ROWS as i64], |r| {
                r.get::<_, Vec<u8>>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut gc_tags = 0usize;
        for idle_tag in idle_tags {
            gc_tags += self.tx.execute(
                "DELETE FROM tag_meta WHERE tag = ?1 AND item_count = 0",
                [idle_tag.as_slice()],
            )?;
        }
        Ok(gc_tags)
    }

    fn commit(self, into: &mut StoreTotals) -> rusqlite::Result<()> {
        self.tx.commit()?;
        *into = self.totals;
        Ok(())
    }
}

fn floors(sf_min_free: Option<u64>, fs_total: u64) -> (u64, u64) {
    let soft = sf_min_free.unwrap_or_else(|| (fs_total / 10).max(1 << 30));
    let hard = (soft / 2).max(512 << 20);
    (soft, hard)
}

fn measure_fs_for(dir: &Path, probe: Option<&SpaceProbe>) -> Result<(u64, u64)> {
    match probe {
        Some(f) => f(),
        None => fs_space(dir),
    }
}

impl MailboxStore {
    /// Opens or initializes `<dir>/carrier.db` (or `:memory:` when `config.ram_only` is true).
    pub fn open(dir: Option<PathBuf>, mut config: StoreConfig) -> Result<Self> {
        let min_ttl = Duration::from_secs(3_600);
        let max_ttl = Duration::from_secs(30 * 86_400);
        ensure!(
            config.sf_ttl >= min_ttl && config.sf_ttl <= max_ttl,
            "sf_ttl must be within 1h..=30d"
        );
        if config.ram_only && config.sf_disk == SF_DISK_DEFAULT {
            config.sf_disk = SF_RAM_DISK_DEFAULT;
        }
        ensure!(config.sf_disk > 0, "sf_disk must be positive");
        ensure!(config.tag_items > 0, "tag_items must be positive");
        ensure!(config.tag_bytes > 0, "tag_bytes must be positive");

        let (mut conn, disk_paths) = if config.ram_only {
            let conn = Connection::open_in_memory()?;
            conn.execute_batch(
                "PRAGMA page_size = 8192;
                 PRAGMA auto_vacuum = INCREMENTAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA cache_size = -16384;
                 PRAGMA busy_timeout = 250;",
            )?;
            (conn, None)
        } else {
            let dir = dir.context("carrier state directory required when ram_only is false")?;
            ensure_dir(&dir)?;

            // Fail closed at startup if `sf_disk` exceeds usable partition capacity after hard reserve.
            let (_, fs_total) = measure_fs_for(&dir, config.space_probe.as_ref())?;
            let (_, hard_floor) = floors(config.sf_min_free, fs_total);
            ensure!(
                config.sf_disk <= fs_total.saturating_sub(hard_floor),
                "sf_disk ({} MiB) exceeds usable partition capacity ({} MiB total, {} MiB hard reserve)",
                config.sf_disk >> 20,
                fs_total >> 20,
                hard_floor >> 20,
            );

            let db_path = dir.join("carrier.db");
            let conn = Connection::open_with_flags(
                &db_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
            )?;
            // `page_size` and `auto_vacuum` MUST be applied before WAL/table creation on a fresh DB.
            conn.execute_batch(
                "PRAGMA page_size = 8192;
                 PRAGMA auto_vacuum = INCREMENTAL;
                 PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA cache_size = -16384;
                 PRAGMA busy_timeout = 250;
                 PRAGMA journal_size_limit = 67108864;",
            )?;
            (conn, Some((dir, db_path)))
        };

        let store_epoch = init_schema(&mut conn, disk_paths.is_some())?;
        let auto_vacuum: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
        ensure!(
            auto_vacuum == 2,
            "carrier.db must use auto_vacuum=INCREMENTAL (2), found {auto_vacuum}"
        );

        let totals = load_totals(&conn)?;
        let backing = match disk_paths {
            Some((dir, db_path)) => {
                let readers = ReadPool::open(&db_path)?;
                Backing::Disk {
                    dir,
                    db_path,
                    readers,
                }
            }
            None => Backing::Memory,
        };
        let store_epoch_hex = hex::encode(store_epoch);

        Ok(Self {
            config,
            backing,
            store_epoch,
            store_epoch_hex,
            writer: Mutex::new(WriterState { conn, totals }),
        })
    }

    pub fn config(&self) -> &StoreConfig {
        &self.config
    }

    pub fn db_path(&self) -> Option<&Path> {
        match &self.backing {
            Backing::Memory => None,
            Backing::Disk { db_path, .. } => Some(db_path.as_path()),
        }
    }

    pub fn store_epoch(&self) -> [u8; 8] {
        self.store_epoch
    }

    pub fn store_epoch_hex(&self) -> &str {
        &self.store_epoch_hex
    }

    pub fn logical_bytes(&self) -> u64 {
        self.writer.lock().unwrap().totals.logical_bytes
    }

    pub fn active_tags(&self) -> u64 {
        self.writer.lock().unwrap().totals.active_tags
    }

    pub fn fair_active_tags(&self) -> u64 {
        self.writer.lock().unwrap().totals.fair_active_tags
    }

    fn with_read_conn<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        match &self.backing {
            Backing::Disk { readers, .. } => {
                let mut conn = readers.checkout();
                f(conn.conn_mut())
            }
            Backing::Memory => {
                let mut state = self.writer.lock().unwrap();
                f(&mut state.conn)
            }
        }
    }

    fn ttl_ms(&self) -> u64 {
        self.config.sf_ttl.as_millis().min(u64::MAX as u128) as u64
    }

    /// Inserts `(tag, sha256, wire)` idempotently with freelist-aware disk guard and
    /// fair-share-prioritized eviction. `allow_new_tag` is invoked ONLY when `tag` has no
    /// existing `tag_meta` row, AFTER hard capacity / OS disk-floor checks, and BEFORE any
    /// eviction runs so rate-limited callers cannot trigger evictions and `StorageFull` never
    /// consumes new-tag quota.
    pub fn put(
        &self,
        tag: &[u8; 32],
        sha256: &[u8; 32],
        wire: &[u8],
        now_ms: u64,
        allow_new_tag: impl FnOnce() -> bool,
    ) -> std::result::Result<PutResult, PutError> {
        let now_ms = now_ms.min(i64::MAX as u64);
        let incoming = wire.len() as u64;
        if incoming > self.config.tag_bytes {
            return Err(PutError::TooLarge);
        }

        let mut state_guard = self.writer.lock().unwrap();
        let state = &mut *state_guard;
        let ttl_cutoff = now_ms.saturating_sub(self.ttl_ms());

        // 0. Fast idempotent dedup check (refreshes `created_at` on live hit unless at hard floor
        //    so dedup stays strictly read-only at ENOSPC; purges expired ghost on re-upload).
        let existing: Option<(i64, i64, i64)> = state
            .conn
            .prepare_cached(SQL_DEDUP)?
            .query_row(params![tag.as_slice(), sha256.as_slice()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let expired_ghost = match existing {
            Some((id, created_at, _)) if (created_at.max(0) as u64) >= ttl_cutoff => {
                if (created_at.max(0) as u64) < now_ms {
                    let can_refresh = match &self.backing {
                        Backing::Disk { dir, .. } => {
                            measure_fs_for(dir, self.config.space_probe.as_ref())
                                .ok()
                                .is_some_and(|(free, total)| {
                                    free >= floors(self.config.sf_min_free, total).1
                                })
                        }
                        Backing::Memory => true,
                    };
                    if can_refresh {
                        state.conn.execute(
                            "UPDATE items SET created_at = ?2 WHERE id = ?1 AND created_at < ?2",
                            params![id, now_ms as i64],
                        )?;
                    }
                }
                return Ok(PutResult {
                    seq: id as u64,
                    is_new_tag: false,
                    deduplicated: true,
                    trigger_maintain: false,
                });
            }
            Some((id, _, size)) => Some((id, size.max(0) as u64)),
            None => None,
        };

        // 1. Incoming hard cap & OS free-space measurement (skipped in `ram_only`).
        if incoming > self.config.sf_disk {
            return Err(PutError::StorageFull);
        }
        let fs_info = match &self.backing {
            Backing::Disk { dir, .. } => {
                let (free, total) = measure_fs_for(dir, self.config.space_probe.as_ref())?;
                let (soft, hard) = floors(self.config.sf_min_free, total);
                // Hard floor: refuse immediately with 507 BEFORE consuming `allow_new_tag`
                // or wiping carrier.db.
                if free.saturating_sub(incoming) < hard {
                    return Err(PutError::StorageFull);
                }
                Some((free, soft))
            }
            Backing::Memory => None,
        };

        // 2. Check new-tag quota BEFORE modifying/evicting anything.
        let tag_exists: bool = state
            .conn
            .prepare_cached(SQL_TAG_HEAD)?
            .query_row([tag.as_slice()], |_| Ok(()))
            .optional()?
            .is_some();
        if !tag_exists && !allow_new_tag() {
            return Err(PutError::RateLimited);
        }

        let logical_cap = (self.config.sf_disk / 100)
            .saturating_mul(85)
            .saturating_add(((self.config.sf_disk % 100) * 85) / 100);
        let target = (self.config.sf_disk / 100)
            .saturating_mul(70)
            .saturating_add(((self.config.sf_disk % 100) * 70) / 100);

        let mut trigger_maintain = false;
        let mut wtx = WriteTx::begin(&mut state.conn, state.totals)?;

        // Freelist-aware OS free-space guard inside the write transaction (Opus #7).
        let mut need_soft = 0u64;
        if let Some((fs_free, soft_floor)) = fs_info {
            let freelist_bytes = wtx.freelist_bytes()?;
            let effective_free = fs_free.saturating_add(freelist_bytes);

            // Soft floor: account for reclaimable freelist before evicting live items.
            if fs_free.saturating_sub(incoming) < soft_floor && freelist_bytes > 0 {
                // Pending freelist pages can cover or help cover the soft floor once vacuumed.
                trigger_maintain = true;
            }
            if effective_free.saturating_sub(incoming) < soft_floor {
                let deficit = soft_floor.saturating_sub(effective_free.saturating_sub(incoming));
                // Only run soft-floor eviction when carrier.db's live bytes can actually recover
                // the soft floor (never wipe carrier.db for an unrecoverable external disk fill).
                if wtx.totals().logical_bytes >= deficit {
                    need_soft = deficit;
                }
            }
        }

        // Delete expired dedup ghost atomically before eviction/insert so `(tag, sha256)` is free.
        if let Some((ghost_id, ghost_size)) = expired_ghost {
            wtx.delete_row_and_update_meta(ghost_id, tag.as_slice(), ghost_size, now_ms)?;
        }

        let over_logical = wtx.totals().logical_bytes.saturating_add(incoming) > logical_cap;
        let under_soft = need_soft > 0;

        if over_logical || under_soft {
            let need_logical = wtx
                .totals()
                .logical_bytes
                .saturating_add(incoming)
                .saturating_sub(target);
            let need = need_logical.max(need_soft);
            let freed = wtx.evict_to_target(
                need,
                target,
                self.config.fair_share_bytes,
                ttl_cutoff,
                now_ms,
            )?;

            if under_soft && freed > 0 {
                trigger_maintain = true;
            }
        }

        // 3. Per-tag FIFO cap (8192 items / 128 MiB by default).
        let before = wtx.trim_tag_fifo(
            tag,
            incoming,
            self.config.tag_items,
            self.config.tag_bytes,
            now_ms,
        )?;

        // 4. Insert item (`seq = items.id`, global monotonic AUTOINCREMENT).
        let seq = wtx.insert_item(tag, sha256, wire, before, now_ms)?;

        wtx.commit(&mut state.totals)?;

        Ok(PutResult {
            seq,
            is_new_tag: !tag_exists,
            deduplicated: false,
            trigger_maintain,
        })
    }

    /// Bounded read-only pull (`<= SF_PULL_MAX_BYTES`, always `>= 1` item if any exists).
    /// Drops the RO connection before returning.
    pub fn pull(&self, tag: &[u8; 32], after: u64, limit: u32) -> Result<PullPage> {
        let limit = limit.clamp(1, SF_PULL_MAX_LIMIT) as usize;
        self.with_read_conn(|conn| pull_with_conn(conn, tag, after, limit))
    }

    /// Bounded read-only pull encoded directly into a single binary `/sf/1/pull` response buffer.
    ///
    /// Inspects each row's `size` before reading its `wire` blob so requests lacking in-flight
    /// headroom (`max_bytes`) fail fast with [`PullEncoded::NoHeadroom`] without reading large
    /// blobs from SQLite or double-buffering `32 MiB`.
    pub fn pull_encoded(
        &self,
        tag: &[u8; 32],
        after: u64,
        limit: u32,
        max_bytes: usize,
    ) -> Result<PullEncoded> {
        if max_bytes < 9 {
            return Ok(PullEncoded::NoHeadroom);
        }
        let limit = limit.clamp(1, SF_PULL_MAX_LIMIT) as usize;
        self.with_read_conn(|conn| pull_encoded_with_conn(conn, tag, after, limit, max_bytes))
    }

    /// Runs a final truncating WAL checkpoint (`PRAGMA wal_checkpoint(TRUNCATE)`) on disk DBs.
    pub fn checkpoint(&self) -> Result<()> {
        if matches!(self.backing, Backing::Memory) {
            return Ok(());
        }
        let state = self.writer.lock().unwrap();
        state.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
        Ok(())
    }

    /// Single batched read-only head lookup for `WatchHub` (`1..=64` tags).
    /// Drops the RO connection before returning.
    pub fn heads(&self, tags: &[[u8; 32]]) -> Result<Vec<([u8; 32], u64)>> {
        if tags.is_empty() {
            return Ok(Vec::new());
        }
        self.with_read_conn(|conn| heads_with_conn(conn, tags))
    }

    /// Background maintenance pass (run every `10 s` by `CarrierService`).
    pub fn maintain(&self, now_ms: u64) -> Result<MaintainReport> {
        self.maintain_urgent(now_ms, false)
    }

    /// Background maintenance pass with explicit `urgent` flag (set when woken by soft-floor
    /// eviction/freelist pressure):
    /// 1. Bounded TTL sweep (`<= 1024` rows / `64 MiB`),
    /// 2. Idle `tag_meta` GC (`item_count = 0` older than `max(sf_ttl, 30d)`),
    /// 3. `PRAGMA wal_checkpoint(TRUNCATE)`,
    /// 4. ONLY when `busy == 0` and `freelist_count > threshold` (`0` when `urgent` or under
    ///    soft floor; `512` otherwise), `PRAGMA incremental_vacuum(4096)` followed by a second
    ///    `PRAGMA wal_checkpoint(TRUNCATE)`.
    pub fn maintain_urgent(&self, now_ms: u64, urgent: bool) -> Result<MaintainReport> {
        let now_ms = now_ms.min(i64::MAX as u64);
        let under_soft = match &self.backing {
            Backing::Disk { dir, .. } => measure_fs_for(dir, self.config.space_probe.as_ref())
                .ok()
                .is_some_and(|(free, total)| free < floors(self.config.sf_min_free, total).0),
            Backing::Memory => false,
        };
        let freelist_threshold = if urgent || under_soft {
            0
        } else {
            FREELIST_VACUUM_THRESHOLD
        };
        let mut state_guard = self.writer.lock().unwrap();
        let state = &mut *state_guard;
        let mut report = MaintainReport::default();

        let mut wtx = WriteTx::begin(&mut state.conn, state.totals)?;

        // 1. TTL sweep.
        let ttl_cutoff = now_ms.saturating_sub(self.ttl_ms());
        let (expired_rows, _) = wtx.expire_ttl_batch(ttl_cutoff, now_ms)?;
        report.expired_rows = expired_rows;

        // 2. Idle `tag_meta` GC (safe because `items.id` is `AUTOINCREMENT`).
        let idle_cutoff = now_ms.saturating_sub(self.ttl_ms().max(IDLE_TAG_MIN_MS));
        report.gc_tags = wtx.gc_idle_tags(idle_cutoff)?;

        wtx.commit(&mut state.totals)?;

        // 3 & 4. Checkpoint + conditional incremental vacuum + second checkpoint.
        match &self.backing {
            Backing::Memory => {
                let freelist: i64 = state
                    .conn
                    .query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
                if freelist > freelist_threshold {
                    run_incremental_vacuum(&state.conn, INCREMENTAL_VACUUM_PAGES)?;
                    report.vacuumed = true;
                }
            }
            Backing::Disk { .. } => {
                let (busy, _, _): (i64, i64, i64) = state.conn.query_row(
                    "PRAGMA wal_checkpoint(TRUNCATE)",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                report.checkpoint_busy = busy;
                if busy == 0 {
                    let freelist: i64 = state
                        .conn
                        .query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
                    if freelist > freelist_threshold {
                        run_incremental_vacuum(&state.conn, INCREMENTAL_VACUUM_PAGES)?;
                        let (busy2, _, _): (i64, i64, i64) = state.conn.query_row(
                            "PRAGMA wal_checkpoint(TRUNCATE)",
                            [],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )?;
                        report.checkpoint_busy = busy2;
                        report.vacuumed = true;
                    }
                }
            }
        }

        Ok(report)
    }
}

/// Steps `PRAGMA incremental_vacuum(pages)` to completion.
///
/// SQLite yields one `SQLITE_ROW` per freed page from `PRAGMA incremental_vacuum`, so
/// `execute_batch` only frees a single page; draining the cursor reclaims up to `pages`.
fn run_incremental_vacuum(conn: &Connection, pages: i64) -> Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA incremental_vacuum({pages})"))?;
    let mut rows = stmt.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
}

fn pull_with_conn(
    conn: &mut Connection,
    tag: &[u8; 32],
    after: u64,
    limit: usize,
) -> Result<PullPage> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let tag_head: u64 = tx
        .prepare_cached(SQL_TAG_HEAD)?
        .query_row([tag.as_slice()], |r| r.get::<_, i64>(0))
        .optional()?
        .map_or(0, |v| v.max(0) as u64);

    let Ok(after_i64) = i64::try_from(after) else {
        return Ok(PullPage {
            next_seq: after.max(tag_head),
            has_more: false,
            items: Vec::new(),
        });
    };

    let mut stmt = tx.prepare_cached(SQL_PULL_ITEMS)?;
    let mut rows = stmt.query(params![tag.as_slice(), after_i64, (limit + 1) as i64])?;

    let mut items: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut encoded_bytes: usize = 9; // next_seq (8B) + has_more (1B)
    let mut has_more = false;

    while let Some(row) = rows.next()? {
        if items.len() == limit {
            has_more = true;
            break;
        }
        let seq = row.get::<_, i64>(0)? as u64;
        let size = row.get::<_, i64>(1)? as usize;
        let item_frame = size.saturating_add(12);
        if !items.is_empty() && encoded_bytes.saturating_add(item_frame) > SF_PULL_MAX_BYTES {
            has_more = true;
            break;
        }
        let wire: Vec<u8> = row.get(2)?;
        encoded_bytes = encoded_bytes.saturating_add(12 + wire.len());
        items.push((seq, wire));
    }

    let next_seq = items
        .last()
        .map(|(seq, _)| *seq)
        .unwrap_or_else(|| after.max(tag_head));

    Ok(PullPage {
        next_seq,
        has_more,
        items,
    })
}

fn pull_encoded_with_conn(
    conn: &mut Connection,
    tag: &[u8; 32],
    after: u64,
    limit: usize,
    max_bytes: usize,
) -> Result<PullEncoded> {
    let page_cap = SF_PULL_MAX_BYTES.min(max_bytes);
    if page_cap < 9 {
        return Ok(PullEncoded::NoHeadroom);
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let tag_head: u64 = tx
        .prepare_cached(SQL_TAG_HEAD)?
        .query_row([tag.as_slice()], |r| r.get::<_, i64>(0))
        .optional()?
        .map_or(0, |v| v.max(0) as u64);

    let mut buf = Vec::with_capacity(9);
    buf.extend_from_slice(&[0u8; 9]);

    let Ok(after_i64) = i64::try_from(after) else {
        let next_seq = after.max(tag_head);
        buf[..8].copy_from_slice(&next_seq.to_be_bytes());
        buf[8] = 0;
        return Ok(PullEncoded::Ready(buf));
    };

    let mut stmt = tx.prepare_cached(SQL_PULL_ITEMS)?;
    let mut rows = stmt.query(params![tag.as_slice(), after_i64, (limit + 1) as i64])?;

    let mut item_count = 0usize;
    let mut last_seq = None;
    let mut has_more = false;

    while let Some(row) = rows.next()? {
        if item_count == limit {
            has_more = true;
            break;
        }
        let seq = row.get::<_, i64>(0)? as u64;
        let size = usize::try_from(row.get::<_, i64>(1)?)
            .context("stored carrier item has negative size")?;
        ensure!(
            is_valid_bucket(size),
            "stored carrier item size {size} is not a valid S&F bucket"
        );
        let item_frame = size
            .checked_add(12)
            .context("pull response item length overflow")?;
        if buf.len().saturating_add(item_frame) > page_cap {
            if item_count == 0 {
                return Ok(PullEncoded::NoHeadroom);
            }
            has_more = true;
            break;
        }
        let wire = row.get_ref(2)?.as_blob()?;
        ensure!(
            wire.len() == size && is_valid_bucket(wire.len()),
            "stored carrier item length mismatch ({} != {size})",
            wire.len()
        );
        let len = u32::try_from(wire.len()).context("pull item length exceeds u32")?;
        buf.reserve(item_frame);
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(wire);
        item_count += 1;
        last_seq = Some(seq);
    }

    let next_seq = last_seq.unwrap_or_else(|| after.max(tag_head));
    buf[..8].copy_from_slice(&next_seq.to_be_bytes());
    buf[8] = u8::from(has_more);
    Ok(PullEncoded::Ready(buf))
}

fn heads_with_conn(conn: &Connection, tags: &[[u8; 32]]) -> Result<Vec<([u8; 32], u64)>> {
    let placeholders = std::iter::repeat_n("?", tags.len())
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT tag, head_seq FROM tag_meta WHERE tag IN ({placeholders})");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(tags.iter().map(|t| t.as_slice())), |r| {
            let tag_vec: Vec<u8> = r.get(0)?;
            let head: i64 = r.get(1)?;
            Ok((tag_vec, head.max(0) as u64))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut out = Vec::with_capacity(rows.len());
    for (tag_vec, head) in rows {
        if let Ok(tag) = <[u8; 32]>::try_from(tag_vec) {
            out.push((tag, head));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_totals_tracks_fair_threshold_crossings() {
        let mut t = StoreTotals::default();
        // First 32 KiB item activates tag but stays below 64 KiB fair threshold.
        t.on_insert(0, 0, 32 << 10);
        assert_eq!(
            t,
            StoreTotals {
                logical_bytes: 32 << 10,
                active_tags: 1,
                fair_active_tags: 0,
            }
        );
        // Second 32 KiB item crosses 64 KiB threshold.
        t.on_insert(1, 32 << 10, 32 << 10);
        assert_eq!(
            t,
            StoreTotals {
                logical_bytes: 64 << 10,
                active_tags: 1,
                fair_active_tags: 1,
            }
        );
        // Deleting one 32 KiB item drops below 64 KiB while staying active.
        t.on_delete(32 << 10, Some((1, 32 << 10)));
        assert_eq!(
            t,
            StoreTotals {
                logical_bytes: 32 << 10,
                active_tags: 1,
                fair_active_tags: 0,
            }
        );
        // Deleting the last item deactivates the tag.
        t.on_delete(32 << 10, Some((0, 0)));
        assert_eq!(t, StoreTotals::default());
    }

    #[test]
    fn write_tx_rollback_leaves_store_totals_unchanged() {
        let store = MailboxStore::open(
            None,
            StoreConfig {
                ram_only: true,
                ..StoreConfig::default()
            },
        )
        .unwrap();
        let tag = [0x42u8; 32];
        let sha = [0x99u8; 32];
        let wire = vec![0u8; 64 << 10];
        {
            let mut guard = store.writer.lock().unwrap();
            let state = &mut *guard;
            let mut wtx = WriteTx::begin(&mut state.conn, state.totals).unwrap();
            let before = wtx
                .trim_tag_fifo(&tag, wire.len() as u64, 10, 1 << 20, 1_000)
                .unwrap();
            wtx.insert_item(&tag, &sha, &wire, before, 1_000).unwrap();
            assert_eq!(wtx.totals().logical_bytes, 64 << 10);
            assert_eq!(wtx.totals().active_tags, 1);
            assert_eq!(wtx.totals().fair_active_tags, 1);
            // Drop `wtx` without calling `commit` -> SQLite rolls back and `state.totals` stays 0.
        }
        assert_eq!(store.logical_bytes(), 0);
        assert_eq!(store.active_tags(), 0);
        assert_eq!(store.fair_active_tags(), 0);
        assert!(store.pull(&tag, 0, 10).unwrap().items.is_empty());
    }
}
