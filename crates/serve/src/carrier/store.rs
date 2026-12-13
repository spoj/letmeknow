//! Durable SQLite [`MailboxStore`] for Plane 2 (`/sf/1/*`).
//!
//! Isolated from Plane 1 (`membership.db`) in `<carrier_state>/carrier.db` (or `:memory:` when
//! `ram_only` is set), using `auto_vacuum=INCREMENTAL`, `WAL`, `synchronous=FULL` + `fullfsync=ON`
//! on disk (`synchronous=NORMAL` in memory), a 4-connection read-only pool, global monotonic
//! `AUTOINCREMENT` sequences (with reopen bump), OS free-space floor guardrail (`--sf-min-free`),
//! keyed per-source live-byte cap (`source.key`), and strict TTL-only expiry (`507` on full).

use std::{
    fmt, fs,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Condvar, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use lmk_proto::sf::{
    SF_PULL_MAX_BYTES, SF_PULL_MAX_LIMIT, SF_TTL_SECS, decode_pull_response, is_valid_bucket,
};
use rusqlite::{
    Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior, params,
    params_from_iter,
};
use sha2::{Digest, Sha256};

/// Schema format version stored in `meta.format`.
pub const STORE_FORMAT: u32 = 1;
/// Number of pooled read-only connections for `/sf/1/pull` and `/sf/1/watch`.
pub const RO_POOL_SIZE: usize = 4;
/// Default on-disk logical cap (`16 GiB`).
pub const SF_DISK_DEFAULT: u64 = 16 << 30;
/// Default in-memory logical cap when `ram_only` is set (`512 MiB`).
pub const SF_RAM_DISK_DEFAULT: u64 = 512 << 20;

/// Resolves the effective logical storage cap in bytes, substituting [`SF_RAM_DISK_DEFAULT`] when
/// `ram_only` is enabled and `disk` was left at [`SF_DISK_DEFAULT`].
pub fn effective_disk(ram_only: bool, disk: u64) -> u64 {
    if ram_only && disk == SF_DISK_DEFAULT {
        SF_RAM_DISK_DEFAULT
    } else {
        disk
    }
}

const DAY_MS: u64 = 86_400_000;
const IDLE_TAG_MIN_MS: u64 = 30 * DAY_MS;

/// Bump applied to `sqlite_sequence` on reopening an existing disk DB so an external crash or
/// snapshot rollback can never reuse a previously observed `seq`.
pub const POWER_LOSS_SEQ_BUMP: u64 = 1 << 24;

/// Bounded work caps per TTL expiry / background maintenance pass.
const TTL_PASS_MAX_ROWS: usize = 1_024;
const TTL_PASS_MAX_BYTES: u64 = 64 << 20;
const IDLE_GC_MAX_ROWS: usize = 1_024;
const FREELIST_VACUUM_THRESHOLD: i64 = 512;
const INCREMENTAL_VACUUM_PAGES: i64 = 4_096;

/// Domain separator for HMAC-SHA256 source attribution keyed by `<carrier_state>/source.key`.
const SOURCE_KEY_DOMAIN: &[u8] = b"letmeknow sf source v1\0";

/// Indexed SQL statements audited for `FullscanStep == 0 && Sort == 0`.
pub const SQL_DEDUP: &str =
    "SELECT id, created_at, size, source_key FROM items WHERE tag = ?1 AND sha256 = ?2";
pub const SQL_PULL_ITEMS: &str =
    "SELECT id, size, wire FROM items WHERE tag = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3";
pub const SQL_TAG_HEAD: &str = "SELECT head_seq FROM tag_meta WHERE tag = ?1";
pub const SQL_TTL_EXPIRE: &str =
    "SELECT id, tag, size, source_key FROM items WHERE created_at < ?1 ORDER BY created_at ASC LIMIT ?2";
pub const SQL_TAG_TTL_EXPIRE: &str =
    "SELECT id, size, source_key FROM items WHERE tag = ?1 AND created_at < ?2 ORDER BY created_at ASC LIMIT ?3";
pub const SQL_SOURCE_TTL_EXPIRE: &str =
    "SELECT id, tag, size FROM items WHERE source_key = ?1 AND source_key IS NOT NULL AND created_at < ?2 ORDER BY created_at ASC LIMIT ?3";
pub const SQL_SOURCE_BYTES: &str = "SELECT total_bytes FROM source_meta WHERE source_key = ?1";
pub const SQL_IDLE_TAGS: &str =
    "SELECT tag FROM tag_meta WHERE item_count = 0 AND updated_at < ?1 ORDER BY updated_at ASC LIMIT ?2";

/// Configuration for [`MailboxStore`].
#[derive(Clone, Debug)]
pub struct StoreConfig {
    /// Logical disk ceiling in bytes (`507` if still exceeded after TTL expiry).
    pub sf_disk: u64,
    /// Optional explicit OS filesystem free-space floor in bytes (`None` -> `max(1 GiB, fs_total / 10)`).
    pub sf_min_free: Option<u64>,
    /// Uniform retention TTL for items (`1h..=30d`, default `7d`).
    pub sf_ttl: Duration,
    /// Run entirely in SQLite `:memory:` (ephemeral; zero disk writes, skips `fs_space`).
    pub ram_only: bool,
    /// Per-tag maximum payload bytes.
    pub tag_bytes: u64,
    /// Per-tag maximum live items.
    pub tag_items: u64,
    /// Optional per-source maximum live payload bytes across all tags (`None` disables the cap).
    pub max_source_bytes: Option<u64>,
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
            max_source_bytes: None,
        }
    }
}

/// Outcome of [`MailboxStore::put`] / [`MailboxStore::put_for_source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PutResult {
    pub seq: u64,
    pub is_new_tag: bool,
    pub deduplicated: bool,
}

/// Cause of [`PutError::StorageFull`], emitted in the `X-Lmk-Full` HTTP response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FullScope {
    /// Per-tag byte or item ceiling reached (`X-Lmk-Full: tag`).
    Tag,
    /// Per-source live-byte cap (IPv4 `/32` or IPv6 `/48`) reached (`X-Lmk-Full: source`).
    Source,
    /// Global `sf_disk` logical ceiling or OS filesystem free-space floor reached (`X-Lmk-Full: disk`).
    Disk,
}

impl FullScope {
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Tag => "tag",
            Self::Source => "source",
            Self::Disk => "disk",
        }
    }
}

/// Errors returned by [`MailboxStore::put`] / [`MailboxStore::put_for_source`].
#[derive(Debug)]
pub enum PutError {
    /// Storage budget (`sf_disk`, per-source live-byte cap, per-tag cap, or OS free-space floor) exceeded.
    StorageFull { scope: FullScope },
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
            PutError::StorageFull { .. } => f.write_str("storage full"),
            PutError::RateLimited => f.write_str("rate limited"),
            PutError::TooLarge => f.write_str("item exceeds per-tag limit"),
            PutError::Db(err) => write!(f, "carrier store error: {err}"),
        }
    }
}

impl std::error::Error for PutError {}

fn is_sqlite_disk_full(err: &rusqlite::Error) -> bool {
    matches!(err, rusqlite::Error::SqliteFailure(e, _) if e.code == ErrorCode::DiskFull)
}

impl From<rusqlite::Error> for PutError {
    fn from(err: rusqlite::Error) -> Self {
        if is_sqlite_disk_full(&err) {
            PutError::StorageFull { scope: FullScope::Disk }
        } else {
            PutError::Db(err.into())
        }
    }
}

impl From<anyhow::Error> for PutError {
    fn from(err: anyhow::Error) -> Self {
        if err.chain().any(|c| c.downcast_ref::<rusqlite::Error>().is_some_and(is_sqlite_disk_full)) {
            PutError::StorageFull { scope: FullScope::Disk }
        } else {
            PutError::Db(err)
        }
    }
}

/// Outcome of a single-buffer encoded `/sf/1/pull` query bounded by caller in-flight headroom.
#[derive(Debug)]
pub enum PullEncoded {
    Ready(Vec<u8>),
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
}

impl StoreTotals {
    fn on_delete(&mut self, size: u64, tag_after: Option<(i64, i64)>) {
        self.logical_bytes = self.logical_bytes.saturating_sub(size);
        if let Some((0, _)) = tag_after {
            self.active_tags = self.active_tags.saturating_sub(1);
        }
    }

    fn on_insert(&mut self, cur_count: u64, incoming: u64) {
        if cur_count == 0 {
            self.active_tags = self.active_tags.saturating_add(1);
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

impl Drop for ReadConn<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.pool.conns.lock().unwrap().push(conn);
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
    source_secret: [u8; 32],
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

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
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

fn min_free_bytes(sf_min_free: Option<u64>, fs_total: u64) -> u64 {
    sf_min_free.unwrap_or_else(|| (fs_total / 10).max(1 << 30))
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

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<()> {
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<()> {
    Ok(())
}

/// Loads `<dir>/source.key` (32 bytes) or atomically generates and persists a new mode-`0600`
/// random 32-byte secret outside `carrier.db` so leaking `carrier.db` does not allow offline
/// IP brute-forcing.
fn load_or_create_source_key(dir: &Path) -> Result<[u8; 32]> {
    let path = dir.join("source.key");
    match fs::read(&path) {
        Ok(bytes) => {
            return bytes.try_into().map_err(|_| {
                anyhow::anyhow!("invalid carrier source.key length (expected 32 bytes)")
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).context("reading carrier source.key"),
    }

    let key = lmk_proto::random::random::<32>();
    let tmp_path = dir.join(format!(
        "source.key.tmp.{}",
        hex::encode(lmk_proto::random::random::<8>())
    ));
    let write_res = (|| -> Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut file = opts
            .open(&tmp_path)
            .context("creating temporary carrier source.key")?;
        file.write_all(&key).context("writing carrier source.key")?;
        file.sync_all().context("syncing carrier source.key")?;
        drop(file);
        fs::rename(&tmp_path, &path).context("renaming carrier source.key")?;
        sync_dir(dir).context("syncing carrier state directory")?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(key)
}

/// Standard RFC 2104 HMAC-SHA256 keyed by a 32-byte secret.
fn hmac_sha256(key: &[u8; 32], domain: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    let inner: [u8; 32] = Sha256::new()
        .chain_update(ipad)
        .chain_update(domain)
        .chain_update(msg)
        .finalize()
        .into();
    Sha256::new()
        .chain_update(opad)
        .chain_update(inner)
        .finalize()
        .into()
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
         CREATE TABLE IF NOT EXISTS source_meta (
             source_key  BLOB PRIMARY KEY CHECK (length(source_key) = 32),
             total_bytes INTEGER NOT NULL DEFAULT 0
         ) WITHOUT ROWID;
         DROP INDEX IF EXISTS tag_meta_by_bytes;
         CREATE INDEX IF NOT EXISTS tag_meta_idle ON tag_meta (updated_at) WHERE item_count = 0;
         CREATE TABLE IF NOT EXISTS items (
             id          INTEGER PRIMARY KEY AUTOINCREMENT,
             tag         BLOB NOT NULL CHECK (length(tag) = 32),
             sha256      BLOB NOT NULL CHECK (length(sha256) = 32),
             size        INTEGER NOT NULL,
             created_at  INTEGER NOT NULL,
             wire        BLOB NOT NULL,
             source_key  BLOB CHECK (source_key IS NULL OR length(source_key) = 32)
         );
         CREATE UNIQUE INDEX IF NOT EXISTS items_tag_sha256 ON items (tag, sha256);
         CREATE INDEX IF NOT EXISTS items_tag_id ON items (tag, id);
         CREATE INDEX IF NOT EXISTS items_tag_created_at ON items (tag, created_at);
         CREATE INDEX IF NOT EXISTS items_created_at ON items (created_at);
         DROP INDEX IF EXISTS items_source_group_created_at;
         CREATE INDEX IF NOT EXISTS items_source_created_at
             ON items (source_key, created_at)
             WHERE source_key IS NOT NULL;",
    )?;
    // One-time migration for pre-0.28.6 DBs that stored native IPv6 `/48` keys in `items.source_group_key`
    // and incremented both `/64` and `/48` rows in `source_meta`. Re-attributes live legacy rows onto `/48`
    // and rebuilds `source_meta` so already-expired pre-upgrade rows cannot permanently leak `/48` bytes.
    let user_version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if user_version < 1 {
        let has_legacy_group_key: bool = {
            let mut stmt = tx.prepare("PRAGMA table_info(items)")?;
            let names = stmt.query_map([], |r| r.get::<_, String>(1))?;
            let mut found = false;
            for name in names {
                if name? == "source_group_key" {
                    found = true;
                    break;
                }
            }
            found
        };
        if has_legacy_group_key {
            tx.execute_batch(
                "UPDATE items
                 SET source_key = source_group_key, source_group_key = NULL
                 WHERE source_group_key IS NOT NULL;
                 DELETE FROM source_meta;
                 INSERT INTO source_meta (source_key, total_bytes)
                 SELECT source_key, SUM(size)
                 FROM items
                 WHERE source_key IS NOT NULL
                 GROUP BY source_key;",
            )?;
        }
        tx.execute_batch("PRAGMA user_version = 1;")?;
    }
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
    let (bytes, active): (i64, i64) = conn.query_row(
        "SELECT COALESCE(SUM(total_bytes), 0),
                COALESCE(SUM(CASE WHEN item_count > 0 THEN 1 ELSE 0 END), 0)
         FROM tag_meta",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(StoreTotals {
        logical_bytes: bytes.max(0) as u64,
        active_tags: active.max(0) as u64,
    })
}

#[derive(Clone, Copy)]
struct TagState {
    head_seq: Option<u64>,
    item_count: u64,
    total_bytes: u64,
}

enum ExpireScope<'a> {
    All,
    Tag(&'a [u8; 32]),
    Source(&'a [u8; 32]),
}

struct WriteTx<'c> {
    tx: rusqlite::Transaction<'c>,
    totals: StoreTotals,
}

impl<'c> WriteTx<'c> {
    fn begin(conn: &'c mut Connection, totals: StoreTotals) -> rusqlite::Result<Self> {
        Ok(Self {
            tx: conn.transaction_with_behavior(TransactionBehavior::Immediate)?,
            totals,
        })
    }

    fn delete_row_and_update_meta(
        &mut self,
        id: i64,
        tag: &[u8],
        size: u64,
        source_key: Option<&[u8]>,
        now_ms: u64,
    ) -> rusqlite::Result<()> {
        if self.tx.execute("DELETE FROM items WHERE id = ?1", [id])? == 0 {
            return Ok(());
        }
        let size_i64 = size.min(i64::MAX as u64) as i64;
        let updated: Option<(i64, i64)> = self
            .tx
            .query_row(
                "UPDATE tag_meta
                 SET item_count = MAX(0, item_count - 1),
                     total_bytes = MAX(0, total_bytes - ?2),
                     updated_at = CASE WHEN item_count - 1 <= 0 THEN ?3 ELSE updated_at END
                 WHERE tag = ?1
                 RETURNING item_count, total_bytes",
                params![tag, size_i64, now_ms as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some(src_key) = source_key {
            let remaining: Option<i64> = self
                .tx
                .query_row(
                    "UPDATE source_meta
                     SET total_bytes = MAX(0, total_bytes - ?2)
                     WHERE source_key = ?1
                     RETURNING total_bytes",
                    params![src_key, size_i64],
                    |r| r.get(0),
                )
                .optional()?;
            if remaining.is_some_and(|b| b <= 0) {
                self.tx.execute(
                    "DELETE FROM source_meta WHERE source_key = ?1 AND total_bytes <= 0",
                    [src_key],
                )?;
            }
        }
        self.totals.on_delete(size, updated);
        Ok(())
    }

    fn expire_ttl_batch(
        &mut self,
        scope: ExpireScope<'_>,
        ttl_cutoff: u64,
        now_ms: u64,
    ) -> rusqlite::Result<usize> {
        struct ExpiredRow {
            id: i64,
            tag: Vec<u8>,
            size: u64,
            source_key: Option<Vec<u8>>,
        }
        let cutoff = ttl_cutoff as i64;
        let limit = TTL_PASS_MAX_ROWS as i64;
        let expired: Vec<ExpiredRow> = match scope {
            ExpireScope::All => self
                .tx
                .prepare_cached(SQL_TTL_EXPIRE)?
                .query_map(params![cutoff, limit], |r| {
                    Ok(ExpiredRow {
                        id: r.get(0)?,
                        tag: r.get(1)?,
                        size: r.get::<_, i64>(2)? as u64,
                        source_key: r.get(3)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?,
            ExpireScope::Tag(tag) => self
                .tx
                .prepare_cached(SQL_TAG_TTL_EXPIRE)?
                .query_map(params![tag.as_slice(), cutoff, limit], |r| {
                    Ok(ExpiredRow {
                        id: r.get(0)?,
                        tag: tag.to_vec(),
                        size: r.get::<_, i64>(1)? as u64,
                        source_key: r.get(2)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?,
            ExpireScope::Source(src) => self
                .tx
                .prepare_cached(SQL_SOURCE_TTL_EXPIRE)?
                .query_map(params![src.as_slice(), cutoff, limit], |r| {
                    Ok(ExpiredRow {
                        id: r.get(0)?,
                        tag: r.get(1)?,
                        size: r.get::<_, i64>(2)? as u64,
                        source_key: Some(src.to_vec()),
                    })
                })?
                .collect::<rusqlite::Result<_>>()?,
        };
        let (mut rows, mut bytes) = (0usize, 0u64);
        for row in expired {
            if bytes > 0 && bytes.saturating_add(row.size) > TTL_PASS_MAX_BYTES {
                break;
            }
            self.delete_row_and_update_meta(
                row.id,
                &row.tag,
                row.size,
                row.source_key.as_deref(),
                now_ms,
            )?;
            bytes = bytes.saturating_add(row.size);
            rows += 1;
        }
        Ok(rows)
    }

    fn source_bytes(&self, source_key: &[u8; 32]) -> rusqlite::Result<u64> {
        let bytes: Option<i64> = self
            .tx
            .prepare_cached(SQL_SOURCE_BYTES)?
            .query_row([source_key.as_slice()], |r| r.get(0))
            .optional()?;
        Ok(bytes.map_or(0, |b| b.max(0) as u64))
    }

    fn tag_state(&self, tag: &[u8; 32]) -> rusqlite::Result<TagState> {
        let meta: Option<(u64, u64, u64)> = self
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
        Ok(match meta {
            Some((head_seq, item_count, total_bytes)) => TagState {
                head_seq: Some(head_seq),
                item_count,
                total_bytes,
            },
            None => TagState {
                head_seq: None,
                item_count: 0,
                total_bytes: 0,
            },
        })
    }

    fn insert_item(
        &mut self,
        tag: &[u8; 32],
        sha256: &[u8; 32],
        wire: &[u8],
        before: TagState,
        source_key: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> rusqlite::Result<u64> {
        let incoming = wire.len() as u64;
        // Omit `source_group_key` so existing 0.28.5 `carrier.db` files (where it is nullable)
        // insert cleanly without migration.
        self.tx.execute(
            "INSERT INTO items (tag, sha256, size, created_at, wire, source_key) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                tag.as_slice(),
                sha256.as_slice(),
                incoming as i64,
                now_ms as i64,
                wire,
                source_key.map(|k| k.as_slice())
            ],
        )?;
        let seq = self.tx.last_insert_rowid() as u64;

        match before.head_seq {
            Some(old_head) => {
                self.tx.execute(
                    "UPDATE tag_meta SET head_seq = ?2, item_count = ?3, total_bytes = ?4, updated_at = ?5 WHERE tag = ?1",
                    params![
                        tag.as_slice(),
                        old_head.max(seq) as i64,
                        before.item_count.saturating_add(1) as i64,
                        before.total_bytes.saturating_add(incoming) as i64,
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
        if let Some(src_key) = source_key {
            self.tx.execute(
                "INSERT INTO source_meta (source_key, total_bytes) VALUES (?1, ?2)
                 ON CONFLICT(source_key) DO UPDATE SET total_bytes = total_bytes + excluded.total_bytes",
                params![src_key.as_slice(), incoming as i64],
            )?;
        }
        self.totals.on_insert(before.item_count, incoming);
        Ok(seq)
    }

    fn gc_idle_tags(&self, idle_cutoff: u64) -> rusqlite::Result<usize> {
        let idle_tags: Vec<Vec<u8>> = self
            .tx
            .prepare_cached(SQL_IDLE_TAGS)?
            .query_map(params![idle_cutoff as i64, IDLE_GC_MAX_ROWS as i64], |r| {
                r.get::<_, Vec<u8>>(0)
            })?
            .collect::<rusqlite::Result<_>>()?;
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

impl MailboxStore {
    /// Opens or initializes `<dir>/carrier.db` (or `:memory:` when `config.ram_only` is true).
    pub fn open(dir: Option<PathBuf>, mut config: StoreConfig) -> Result<Self> {
        ensure!(
            config.sf_ttl >= Duration::from_secs(3_600)
                && config.sf_ttl <= Duration::from_secs(30 * 86_400),
            "sf_ttl must be within 1h..=30d"
        );
        config.sf_disk = effective_disk(config.ram_only, config.sf_disk);
        ensure!(config.sf_disk > 0, "sf_disk must be positive");
        ensure!(config.tag_items > 0, "tag_items must be positive");
        ensure!(config.tag_bytes > 0, "tag_bytes must be positive");
        if config.max_source_bytes == Some(0) {
            config.max_source_bytes = None;
        }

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

            let (_, fs_total) = fs_space(&dir)?;
            let min_free = min_free_bytes(config.sf_min_free, fs_total);
            ensure!(
                config.sf_disk <= fs_total.saturating_sub(min_free),
                "sf_disk ({} MiB) exceeds usable partition capacity ({} MiB total, {} MiB min-free)",
                config.sf_disk >> 20,
                fs_total >> 20,
                min_free >> 20,
            );

            let db_path = dir.join("carrier.db");
            let conn = Connection::open_with_flags(
                &db_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
            )?;
            conn.execute_batch(
                "PRAGMA page_size = 8192;
                 PRAGMA auto_vacuum = INCREMENTAL;
                 PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;
                 PRAGMA fullfsync = ON;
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
        let (backing, source_secret) = match disk_paths {
            Some((dir, db_path)) => {
                let source_secret = load_or_create_source_key(&dir)?;
                let readers = ReadPool::open(&db_path)?;
                (
                    Backing::Disk {
                        dir,
                        db_path,
                        readers,
                    },
                    source_secret,
                )
            }
            None => (Backing::Memory, lmk_proto::random::random::<32>()),
        };

        Ok(Self {
            config,
            backing,
            store_epoch,
            store_epoch_hex: hex::encode(store_epoch),
            source_secret,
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

    pub fn source_key_path(&self) -> Option<PathBuf> {
        match &self.backing {
            Backing::Memory => None,
            Backing::Disk { dir, .. } => Some(dir.join("source.key")),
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

    /// Keyed `HMAC-SHA256(source_secret, domain || source_id)` using `<carrier_state>/source.key`.
    pub fn source_key_for_id(&self, source_id: &[u8]) -> [u8; 32] {
        hmac_sha256(&self.source_secret, SOURCE_KEY_DOMAIN, source_id)
    }

    /// Computes the single secret-keyed source hash for a client IP:
    /// IPv4 (and IPv4-mapped IPv6) `/32`, or native IPv6 `/48`.
    pub fn source_key_for_ip(&self, ip: IpAddr) -> [u8; 32] {
        match ip {
            IpAddr::V4(v4) => {
                let mut buf = [0u8; 5];
                buf[0] = 4;
                buf[1..5].copy_from_slice(&v4.octets());
                self.source_key_for_id(&buf)
            }
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => self.source_key_for_ip(IpAddr::V4(v4)),
                None => {
                    let mut buf = [0u8; 7];
                    buf[0] = 48;
                    buf[1..7].copy_from_slice(&v6.octets()[..6]);
                    self.source_key_for_id(&buf)
                }
            },
        }
    }

    /// Current live bytes tracked for `source_key` in `source_meta`.
    pub fn source_live_bytes(&self, source_key: &[u8; 32]) -> Result<u64> {
        self.with_read_conn(|conn| {
            let bytes: Option<i64> = conn
                .prepare_cached(SQL_SOURCE_BYTES)?
                .query_row([source_key.as_slice()], |r| r.get(0))
                .optional()?;
            Ok(bytes.map_or(0, |b| b.max(0) as u64))
        })
    }

    fn with_read_conn<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        match &self.backing {
            Backing::Disk { readers, .. } => {
                let mut conn = readers.checkout();
                f(conn.conn.as_mut().expect("connection present until drop"))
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

    /// Inserts `(tag, sha256, wire)` idempotently with no source attribution.
    pub fn put(
        &self,
        tag: &[u8; 32],
        sha256: &[u8; 32],
        wire: &[u8],
        now_ms: u64,
        allow_new_tag: impl FnOnce() -> bool,
    ) -> std::result::Result<PutResult, PutError> {
        self.put_for_source(None, tag, sha256, wire, now_ms, allow_new_tag)
    }

    /// Inserts `(tag, sha256, wire)` idempotently with hard `--sf-min-free` OS free-space floor,
    /// optional per-source live-byte cap (`max_source_bytes`), per-tag cap, durable TTL renewal on
    /// duplicate hits, and strict TTL-only expiry (`507` on full, never evicting unexpired rows).
    pub fn put_for_source(
        &self,
        source_key: Option<&[u8; 32]>,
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

        // 0. Fast idempotent dedup check: renew TTL on live hit; purge expired ghost on re-upload.
        let existing: Option<(i64, i64, i64, Option<Vec<u8>>)> = state
            .conn
            .prepare_cached(SQL_DEDUP)?
            .query_row(params![tag.as_slice(), sha256.as_slice()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        let expired_ghost = match existing {
            Some((id, created_at, _, _)) if (created_at.max(0) as u64) >= ttl_cutoff => {
                if (created_at.max(0) as u64) < now_ms {
                    let tx = state
                        .conn
                        .transaction_with_behavior(TransactionBehavior::Immediate)?;
                    tx.execute(
                        "UPDATE items SET created_at = ?2 WHERE id = ?1 AND created_at < ?2",
                        params![id, now_ms as i64],
                    )?;
                    tx.commit()?;
                }
                return Ok(PutResult {
                    seq: id as u64,
                    is_new_tag: false,
                    deduplicated: true,
                });
            }
            Some((id, _, size, src)) => Some((id, size.max(0) as u64, src)),
            None => None,
        };

        // 1. Incoming hard caps and OS free-space floor (`--sf-min-free`, skipped in `ram_only`).
        if incoming > self.config.sf_disk {
            return Err(PutError::StorageFull { scope: FullScope::Disk });
        }
        if source_key.is_some()
            && self.config.max_source_bytes.is_some_and(|cap| incoming > cap)
        {
            return Err(PutError::StorageFull { scope: FullScope::Source });
        }
        if let Backing::Disk { dir, .. } = &self.backing {
            let (free, total) = fs_space(dir)?;
            let min_free = min_free_bytes(self.config.sf_min_free, total);
            if free.saturating_sub(incoming) < min_free {
                return Err(PutError::StorageFull { scope: FullScope::Disk });
            }
        }

        let tag_exists = state
            .conn
            .prepare_cached(SQL_TAG_HEAD)?
            .query_row([tag.as_slice()], |_| Ok(()))
            .optional()?
            .is_some();

        let mut wtx = WriteTx::begin(&mut state.conn, state.totals)?;

        if let Some((ghost_id, ghost_size, ghost_src)) = expired_ghost {
            wtx.delete_row_and_update_meta(
                ghost_id,
                tag.as_slice(),
                ghost_size,
                ghost_src.as_deref(),
                now_ms,
            )?;
        }

        // 2. Global `sf_disk` logical cap (TTL-only expiry; never evict unexpired rows).
        while wtx.totals.logical_bytes.saturating_add(incoming) > self.config.sf_disk {
            if wtx.expire_ttl_batch(ExpireScope::All, ttl_cutoff, now_ms)? == 0 {
                wtx.commit(&mut state.totals)?;
                return Err(PutError::StorageFull { scope: FullScope::Disk });
            }
        }

        // 3. Per-source live-byte cap (`max_source_bytes`).
        if let (Some(src), Some(max_src)) = (source_key, self.config.max_source_bytes) {
            while wtx.source_bytes(src)?.saturating_add(incoming) > max_src {
                if wtx.expire_ttl_batch(ExpireScope::Source(src), ttl_cutoff, now_ms)? == 0 {
                    wtx.commit(&mut state.totals)?;
                    return Err(PutError::StorageFull { scope: FullScope::Source });
                }
            }
        }

        // 4. Per-tag cap (`tag_items` / `tag_bytes`).
        let mut before = wtx.tag_state(tag)?;
        while before.item_count.saturating_add(1) > self.config.tag_items
            || before.total_bytes.saturating_add(incoming) > self.config.tag_bytes
        {
            if wtx.expire_ttl_batch(ExpireScope::Tag(tag), ttl_cutoff, now_ms)? == 0 {
                wtx.commit(&mut state.totals)?;
                return Err(PutError::StorageFull { scope: FullScope::Tag });
            }
            before = wtx.tag_state(tag)?;
        }

        // 5. Check new-tag quota only after confirming capacity so `StorageFull` never consumes it.
        if !tag_exists && !allow_new_tag() {
            wtx.commit(&mut state.totals)?;
            return Err(PutError::RateLimited);
        }

        // 6. Insert item (`seq = items.id`, global monotonic AUTOINCREMENT).
        let seq = wtx.insert_item(tag, sha256, wire, before, source_key, now_ms)?;
        wtx.commit(&mut state.totals)?;

        Ok(PutResult {
            seq,
            is_new_tag: !tag_exists,
            deduplicated: false,
        })
    }

    /// Bounded read-only pull (`<= SF_PULL_MAX_BYTES`, always `>= 1` item if any exists).
    pub fn pull(&self, tag: &[u8; 32], after: u64, limit: u32) -> Result<PullPage> {
        let limit = limit.clamp(1, SF_PULL_MAX_LIMIT) as usize;
        let encoded = self.with_read_conn(|conn| {
            pull_encoded_with_conn(conn, tag, after, limit, usize::MAX)
        })?;
        let PullEncoded::Ready(buf) = encoded else {
            bail!("pull_encoded_with_conn returned NoHeadroom without headroom cap");
        };
        let (next_seq, has_more, items) = decode_pull_response(&buf)?;
        Ok(PullPage {
            next_seq,
            has_more,
            items,
        })
    }

    /// Bounded read-only pull encoded directly into a single binary `/sf/1/pull` response buffer.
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
    pub fn heads(&self, tags: &[[u8; 32]]) -> Result<Vec<([u8; 32], u64)>> {
        if tags.is_empty() {
            return Ok(Vec::new());
        }
        self.with_read_conn(|conn| heads_with_conn(conn, tags))
    }

    /// Background maintenance pass (run every `10 s` by `CarrierService`):
    /// bounded TTL sweep, idle `tag_meta` GC, WAL truncate checkpoint, and conditional incremental vacuum.
    pub fn maintain(&self, now_ms: u64) -> Result<MaintainReport> {
        let now_ms = now_ms.min(i64::MAX as u64);
        let mut state_guard = self.writer.lock().unwrap();
        let state = &mut *state_guard;
        let mut report = MaintainReport::default();

        let mut wtx = WriteTx::begin(&mut state.conn, state.totals)?;
        let ttl_cutoff = now_ms.saturating_sub(self.ttl_ms());
        report.expired_rows = wtx.expire_ttl_batch(ExpireScope::All, ttl_cutoff, now_ms)?;
        let idle_cutoff = now_ms.saturating_sub(self.ttl_ms().max(IDLE_TAG_MIN_MS));
        report.gc_tags = wtx.gc_idle_tags(idle_cutoff)?;
        wtx.commit(&mut state.totals)?;

        let wal_truncate = |conn: &Connection| -> rusqlite::Result<i64> {
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        };
        let is_disk = matches!(self.backing, Backing::Disk { .. });
        if is_disk {
            report.checkpoint_busy = wal_truncate(&state.conn)?;
        }
        if !is_disk || report.checkpoint_busy == 0 {
            let freelist: i64 = state.conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
            if freelist > FREELIST_VACUUM_THRESHOLD {
                run_incremental_vacuum(&state.conn, INCREMENTAL_VACUUM_PAGES)?;
                if is_disk {
                    report.checkpoint_busy = wal_truncate(&state.conn)?;
                }
                report.vacuumed = true;
            }
        }

        Ok(report)
    }
}

fn run_incremental_vacuum(conn: &Connection, pages: i64) -> Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA incremental_vacuum({pages})"))?;
    let mut rows = stmt.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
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
        buf[..8].copy_from_slice(&after.max(tag_head).to_be_bytes());
        buf[8] = 0;
        return Ok(PullEncoded::Ready(buf));
    };

    let mut stmt = tx.prepare_cached(SQL_PULL_ITEMS)?;
    let mut rows = stmt.query(params![tag.as_slice(), after_i64, (limit + 1) as i64])?;

    let (mut item_count, mut last_seq, mut has_more) = (0usize, None, false);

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
    // The statement shape depends only on the bounded number of watched tags.
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(tags.iter().map(|t| t.as_slice())), |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?.max(0) as u64))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    Ok(rows
        .into_iter()
        .filter_map(|(t, head)| <[u8; 32]>::try_from(t).ok().map(|tag| (tag, head)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_uses_synchronous_full_and_ram_only_uses_normal() {
        let dir = tempfile::tempdir().unwrap();
        let disk = MailboxStore::open(Some(dir.path().to_path_buf()), StoreConfig::default()).unwrap();
        {
            let conn = &disk.writer.lock().unwrap().conn;
            assert_eq!(conn.query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0)).unwrap(), 2);
            assert_eq!(conn.query_row("PRAGMA fullfsync", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        }
        let ram = MailboxStore::open(
            None,
            StoreConfig { ram_only: true, ..StoreConfig::default() },
        )
        .unwrap();
        let ram_sync: i64 = ram
            .writer
            .lock()
            .unwrap()
            .conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ram_sync, 1);
        assert_eq!(effective_disk(false, SF_DISK_DEFAULT), SF_DISK_DEFAULT);
        assert_eq!(effective_disk(true, SF_DISK_DEFAULT), SF_RAM_DISK_DEFAULT);
        assert_eq!(effective_disk(true, 128 << 20), 128 << 20);
    }

    #[test]
    fn write_tx_rollback_sqlite_full_and_bucket_validation() {
        let store = MailboxStore::open(
            None,
            StoreConfig { ram_only: true, ..StoreConfig::default() },
        )
        .unwrap();
        let tag = [0x42u8; 32];
        let src = store.source_key_for_id(b"src-1");
        {
            let mut guard = store.writer.lock().unwrap();
            let state = &mut *guard;
            let mut wtx = WriteTx::begin(&mut state.conn, state.totals).unwrap();
            let before = wtx.tag_state(&tag).unwrap();
            wtx.insert_item(&tag, &[0x99; 32], &vec![0u8; 64 << 10], before, Some(&src), 1_000)
                .unwrap();
            assert_eq!(wtx.totals.logical_bytes, 64 << 10);
            assert_eq!(wtx.source_bytes(&src).unwrap(), 64 << 10);
        }
        assert_eq!((store.logical_bytes(), store.active_tags()), (0, 0));
        assert_eq!(store.source_live_bytes(&src).unwrap(), 0);

        // Corrupt stored size/bucket validation.
        {
            let guard = store.writer.lock().unwrap();
            guard.conn.execute(
                "INSERT INTO items (tag, sha256, size, wire, created_at) VALUES (?1, ?2, 100, ?3, 1000)",
                params![[0x11u8; 32].as_slice(), [0xAAu8; 32].as_slice(), vec![0u8; 100]],
            ).unwrap();
            guard.conn.execute(
                "INSERT INTO items (tag, sha256, size, wire, created_at) VALUES (?1, ?2, 4096, ?3, 1000)",
                params![[0x22u8; 32].as_slice(), [0xBBu8; 32].as_slice(), vec![0u8; 100]],
            ).unwrap();
        }
        assert!(store.pull(&[0x11; 32], 0, 10).unwrap_err().to_string().contains("not a valid S&F bucket"));
        assert!(store.pull(&[0x22; 32], 0, 10).unwrap_err().to_string().contains("length mismatch"));

        // SQLITE_FULL maps to Disk-scoped StorageFull.
        let full_store = MailboxStore::open(
            None,
            StoreConfig { ram_only: true, ..StoreConfig::default() },
        )
        .unwrap();
        {
            let guard = full_store.writer.lock().unwrap();
            let cur: i64 = guard.conn.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
            guard.conn.query_row(&format!("PRAGMA max_page_count = {cur}"), [], |_| Ok(())).unwrap();
        }
        let err = full_store.put(&[0x55; 32], &[0x66; 32], &vec![0xAB; 128 << 10], 1_000, || true).unwrap_err();
        assert!(matches!(err, PutError::StorageFull { scope: FullScope::Disk }));
        assert_eq!(full_store.logical_bytes(), 0);
    }

    #[test]
    fn upgrades_0285_carrier_db_with_source_group_key_column_and_index() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("carrier.db");
        let old_tag = [0x11u8; 32];
        let old_wire = vec![0xAAu8; 4096];
        let old_sha: [u8; 32] = Sha256::digest(&old_wire).into();
        let old_src = [0x77u8; 32];
        let old_grp = [0x88u8; 32];
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA page_size = 8192;
                 PRAGMA auto_vacuum = INCREMENTAL;
                 PRAGMA journal_mode = WAL;
                 CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK (id = 1), format INTEGER NOT NULL, store_epoch BLOB NOT NULL CHECK (length(store_epoch) = 8));
                 CREATE TABLE tag_meta (tag BLOB PRIMARY KEY CHECK (length(tag) = 32), head_seq INTEGER NOT NULL DEFAULT 0, item_count INTEGER NOT NULL DEFAULT 0, total_bytes INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL) WITHOUT ROWID;
                 CREATE TABLE source_meta (source_key BLOB PRIMARY KEY CHECK (length(source_key) = 32), total_bytes INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
                 CREATE TABLE items (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tag BLOB NOT NULL CHECK (length(tag) = 32),
                     sha256 BLOB NOT NULL CHECK (length(sha256) = 32),
                     size INTEGER NOT NULL,
                     created_at INTEGER NOT NULL,
                     wire BLOB NOT NULL,
                     source_key BLOB CHECK (source_key IS NULL OR length(source_key) = 32),
                     source_group_key BLOB CHECK (source_group_key IS NULL OR length(source_group_key) = 32)
                 );
                 CREATE UNIQUE INDEX items_tag_sha256 ON items (tag, sha256);
                 CREATE INDEX items_tag_id ON items (tag, id);
                 CREATE INDEX items_tag_created_at ON items (tag, created_at);
                 CREATE INDEX items_created_at ON items (created_at);
                 CREATE INDEX items_source_created_at ON items (source_key, created_at) WHERE source_key IS NOT NULL;
                 CREATE INDEX items_source_group_created_at ON items (source_group_key, created_at) WHERE source_group_key IS NOT NULL;",
            ).unwrap();
            conn.execute("INSERT INTO meta VALUES (1, 1, ?1)", [[1u8; 8].as_slice()]).unwrap();
            conn.execute(
                "INSERT INTO items (tag, sha256, size, created_at, wire, source_key, source_group_key) VALUES (?1, ?2, ?3, 1000, ?4, ?5, ?6)",
                params![old_tag.as_slice(), old_sha.as_slice(), old_wire.len() as i64, &old_wire, old_src.as_slice(), old_grp.as_slice()],
            ).unwrap();
            conn.execute(
                "INSERT INTO tag_meta VALUES (?1, 1, 1, ?2, 1000)",
                params![old_tag.as_slice(), old_wire.len() as i64],
            ).unwrap();
            conn.execute("INSERT INTO source_meta VALUES (?1, ?2)", params![old_src.as_slice(), old_wire.len() as i64]).unwrap();
            // Simulate 0.28.5 dual-key /48 accounting plus an already-leaked orphan /48 entry from expired pre-upgrade rows.
            conn.execute("INSERT INTO source_meta VALUES (?1, ?2)", params![old_grp.as_slice(), (old_wire.len() as i64) + 19_000_000]).unwrap();
            let leaked_grp = [0x99u8; 32];
            conn.execute("INSERT INTO source_meta VALUES (?1, ?2)", params![leaked_grp.as_slice(), 19_000_000i64]).unwrap();
        }

        // Opening the 0.28.5 carrier.db drops `items_source_group_created_at`, migrates live legacy rows onto `/48`,
        // rebuilds `source_meta` to heal leaked `/48` bytes, and accepts new inserts cleanly.
        let store = MailboxStore::open(
            Some(dir.path().to_path_buf()),
            StoreConfig { sf_min_free: Some(0), sf_ttl: Duration::from_secs(3600), ..StoreConfig::default() },
        )
        .unwrap();
        let idx_count: i64 = store
            .writer
            .lock()
            .unwrap()
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'items_source_group_created_at'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(idx_count, 0, "legacy items_source_group_created_at index must be dropped");
        assert_eq!(store.source_live_bytes(&old_src).unwrap(), 0, "legacy /64 source_meta must be cleared");
        assert_eq!(store.source_live_bytes(&old_grp).unwrap(), old_wire.len() as u64, "live row must re-attribute onto /48 without leaked bytes");
        assert_eq!(store.source_live_bytes(&[0x99u8; 32]).unwrap(), 0, "leaked orphan /48 source_meta must be healed");

        let new_wire = vec![0xBBu8; 4096];
        let new_sha: [u8; 32] = Sha256::digest(&new_wire).into();
        let v6_key = store.source_key_for_ip("2001:db8:cafe:1::1".parse().unwrap());
        assert_eq!(v6_key, store.source_key_for_ip("2001:db8:cafe:ffff::9".parse().unwrap()));
        let res = store
            .put_for_source(Some(&v6_key), &old_tag, &new_sha, &new_wire, 5_000, || true)
            .unwrap();
        assert!(res.seq > POWER_LOSS_SEQ_BUMP);
        let page = store.pull(&old_tag, 0, 10).unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].1, old_wire);
        assert_eq!(page.items[1].1, new_wire);

        // Expiring the migrated legacy row must decrement its /48 source_meta cleanly to 0.
        store.maintain(1_000 + 3_600_000 + 1).unwrap();
        assert_eq!(store.source_live_bytes(&old_grp).unwrap(), 0);
        assert_eq!(store.source_live_bytes(&v6_key).unwrap(), new_wire.len() as u64);
    }
}
