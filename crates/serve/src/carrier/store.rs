//! Durable SQLite [`MailboxStore`] for Plane 2 (`/sf/1/*`).
//!
//! Isolated from Plane 1 (`membership.db`) in a separate `<carrier_state>/carrier.db` file
//! (or `:memory:` when `ram_only` is set for best-effort ephemeral operation), using
//! `auto_vacuum=INCREMENTAL`, `WAL`, `synchronous=FULL` on disk (`synchronous=NORMAL` in memory),
//! a 4-connection read-only pool, global monotonic `AUTOINCREMENT` sequences (with reopen bump),
//! freelist-aware OS free-space guardrails, and strict TTL-only expiry (never evicting unexpired
//! rows; returning `PutError::StorageFull` / `507` when over per-tag, `sf_disk`, or OS free-space
//! budgets after expiring all TTL-expired rows).

use std::{
    fmt, fs,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use lmk_proto::sf::{
    SF_PULL_MAX_BYTES, SF_PULL_MAX_LIMIT, SF_TTL_SECS, decode_pull_response, is_valid_bucket,
};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior, params, params_from_iter};
use sha2::{Digest, Sha256};

/// Schema format version stored in `meta.format`.
pub const STORE_FORMAT: u32 = 1;
/// Number of pooled read-only connections for `/sf/1/pull` and `/sf/1/watch`.
pub const RO_POOL_SIZE: usize = 4;
/// Default on-disk logical cap (`16 GiB`).
pub const SF_DISK_DEFAULT: u64 = 16 << 30;
/// Default in-memory logical cap when `--sf-ram-only` is set (`512 MiB`).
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
    "SELECT id, created_at, size, source_key, source_group_key FROM items WHERE tag = ?1 AND sha256 = ?2";
pub const SQL_PULL_ITEMS: &str =
    "SELECT id, size, wire FROM items WHERE tag = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3";
pub const SQL_TAG_HEAD: &str = "SELECT head_seq FROM tag_meta WHERE tag = ?1";
pub const SQL_TTL_EXPIRE: &str =
    "SELECT id, tag, size, source_key, source_group_key FROM items WHERE created_at < ?1 ORDER BY created_at ASC LIMIT ?2";
pub const SQL_TAG_TTL_EXPIRE: &str =
    "SELECT id, size, source_key, source_group_key FROM items WHERE tag = ?1 AND created_at < ?2 ORDER BY created_at ASC LIMIT ?3";
pub const SQL_SOURCE_TTL_EXPIRE: &str =
    "SELECT id, tag, size, source_group_key FROM items WHERE source_key = ?1 AND source_key IS NOT NULL AND created_at < ?2 ORDER BY created_at ASC LIMIT ?3";
pub const SQL_SOURCE_GROUP_TTL_EXPIRE: &str =
    "SELECT id, tag, size, source_key FROM items WHERE source_group_key = ?1 AND source_group_key IS NOT NULL AND created_at < ?2 ORDER BY created_at ASC LIMIT ?3";
pub const SQL_SOURCE_BYTES: &str = "SELECT total_bytes FROM source_meta WHERE source_key = ?1";
pub const SQL_IDLE_TAGS: &str =
    "SELECT tag FROM tag_meta WHERE item_count = 0 AND updated_at < ?1 ORDER BY updated_at ASC LIMIT ?2";

/// Optional injectable filesystem space probe `(fs_free, fs_total)` for deterministic tests.
pub type SpaceProbe = Arc<dyn Fn() -> Result<(u64, u64)> + Send + Sync>;

/// Configuration for [`MailboxStore`].
#[derive(Clone)]
pub struct StoreConfig {
    /// Logical disk ceiling in bytes (returns `StorageFull` if still exceeded after TTL expiry).
    pub sf_disk: u64,
    /// Optional explicit soft filesystem free-space floor in bytes.
    /// When `None`, defaults to `max(1 GiB, fs_total / 10)`.
    /// Hard floor is `max(512 MiB, soft_floor / 2)`.
    pub sf_min_free: Option<u64>,
    /// Uniform retention TTL for items (bounds `1h..=30d`, default `7d`).
    pub sf_ttl: Duration,
    /// Run entirely in SQLite `:memory:` (best-effort / ephemeral; zero disk writes, skips `statvfs`).
    pub ram_only: bool,
    /// Per-tag maximum payload bytes (returns `StorageFull` if still exceeded after tag TTL expiry).
    pub tag_bytes: u64,
    /// Per-tag maximum live items (returns `StorageFull` if still exceeded after tag TTL expiry).
    pub tag_items: u64,
    /// Optional per-source maximum live payload bytes across all tags (returns `StorageFull` if
    /// still exceeded after expiring that source's TTL-expired rows). `None` disables the cap in
    /// low-level store tests; `CarrierService` always sets it from `CarrierPolicy`.
    pub max_source_bytes: Option<u64>,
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
            .field("max_source_bytes", &self.max_source_bytes)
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
            max_source_bytes: None,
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

/// Cause of [`PutError::StorageFull`], emitted in the `X-Lmk-Full` HTTP response header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FullScope {
    /// Per-tag byte or item ceiling reached (`X-Lmk-Full: tag`).
    Tag,
    /// Per-source live-byte cap (IPv4 `/32`, IPv6 `/64`, or IPv6 `/48` aggregate) reached (`X-Lmk-Full: source`).
    Source,
    /// Global `sf_disk` logical ceiling or OS filesystem free-space floor reached (`X-Lmk-Full: disk`).
    Disk,
}

impl FullScope {
    /// Canonical lowercase header value for `X-Lmk-Full`.
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Tag => "tag",
            Self::Source => "source",
            Self::Disk => "disk",
        }
    }
}

/// Keyed HMAC-SHA256 source attribution identifiers derived from a client IP (never storing raw IPs).
///
/// - IPv4 (and IPv4-mapped IPv6): `primary` is the keyed `/32` identifier and `group` is `None`.
/// - Native IPv6: `primary` is the keyed `/64` identifier and `group` is `Some` keyed `/48` identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceKeys {
    pub primary: [u8; 32],
    pub group: Option<[u8; 32]>,
}

/// Errors returned by [`MailboxStore::put`].
#[derive(Debug)]
pub enum PutError {
    /// Storage budget (`sf_disk`, per-source live-byte cap, per-tag cap, or OS free-space floor)
    /// exceeded after expiring all TTL-expired rows, or dedup TTL renewal could not be durably
    /// committed under hard-floor / probe failure. `trigger_maintain` is true when TTL deletions
    /// or pending freelist pages under soft-floor pressure warrant an immediate maintenance vacuum.
    StorageFull {
        trigger_maintain: bool,
        scope: FullScope,
    },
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

impl From<rusqlite::Error> for PutError {
    fn from(err: rusqlite::Error) -> Self {
        if matches!(
            err,
            rusqlite::Error::SqliteFailure(e, _) if e.code == ErrorCode::DiskFull
        ) {
            return PutError::StorageFull {
                trigger_maintain: false,
                scope: FullScope::Disk,
            };
        }
        PutError::Db(err.into())
    }
}

impl From<anyhow::Error> for PutError {
    fn from(err: anyhow::Error) -> Self {
        if err.chain().any(|cause| {
            matches!(
                cause.downcast_ref::<rusqlite::Error>(),
                Some(rusqlite::Error::SqliteFailure(e, _)) if e.code == ErrorCode::DiskFull
            )
        }) {
            return PutError::StorageFull {
                trigger_maintain: false,
                scope: FullScope::Disk,
            };
        }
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
}

impl StoreTotals {
    fn on_delete(&mut self, size: u64, tag_after: Option<(i64, i64)>) {
        self.logical_bytes = self.logical_bytes.saturating_sub(size);
        if let Some((new_count, _)) = tag_after
            && new_count == 0
        {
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
/// random 32-byte secret outside `carrier.db` so leaking `carrier.db` does not permit offline
/// brute-forcing of client IP addresses.
fn load_or_create_source_key(dir: &Path) -> Result<[u8; 32]> {
    let path = dir.join("source.key");
    match fs::read(&path) {
        Ok(bytes) => {
            let key: [u8; 32] = bytes.try_into().map_err(|_| {
                anyhow::anyhow!("invalid carrier source.key length (expected 32 bytes)")
            })?;
            return Ok(key);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).context("reading carrier source.key"),
    }

    let key = lmk_proto::random::random::<32>();
    let tmp_name = format!(
        "source.key.tmp.{}",
        hex::encode(lmk_proto::random::random::<8>())
    );
    let tmp_path = dir.join(tmp_name);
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

/// Standard RFC 2104 HMAC-SHA256 keyed by a 32-byte secret (`<= 64`-byte SHA-256 block size).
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
             id               INTEGER PRIMARY KEY AUTOINCREMENT,
             tag              BLOB NOT NULL CHECK (length(tag) = 32),
             sha256           BLOB NOT NULL CHECK (length(sha256) = 32),
             size             INTEGER NOT NULL,
             created_at       INTEGER NOT NULL,
             wire             BLOB NOT NULL,
             source_key       BLOB CHECK (source_key IS NULL OR length(source_key) = 32),
             source_group_key BLOB CHECK (source_group_key IS NULL OR length(source_group_key) = 32)
         );
         CREATE UNIQUE INDEX IF NOT EXISTS items_tag_sha256 ON items (tag, sha256);
         CREATE INDEX IF NOT EXISTS items_tag_id ON items (tag, id);
         CREATE INDEX IF NOT EXISTS items_tag_created_at ON items (tag, created_at);
         CREATE INDEX IF NOT EXISTS items_created_at ON items (created_at);",
    )?;
    // Idempotent in-place migration for existing `format = 1` carrier.db files lacking
    // `source_key` and/or `source_group_key`.
    let (has_source_key, has_source_group_key): (bool, bool) = {
        let mut stmt = tx.prepare("PRAGMA table_info(items)")?;
        let mut rows = stmt.query([])?;
        let mut found_src = false;
        let mut found_grp = false;
        while let Some(row) = rows.next()? {
            match row.get::<_, String>(1)?.as_str() {
                "source_key" => found_src = true,
                "source_group_key" => found_grp = true,
                _ => {}
            }
        }
        (found_src, found_grp)
    };
    if !has_source_key {
        tx.execute_batch(
            "ALTER TABLE items ADD COLUMN source_key BLOB CHECK (source_key IS NULL OR length(source_key) = 32);",
        )?;
    }
    if !has_source_group_key {
        tx.execute_batch(
            "ALTER TABLE items ADD COLUMN source_group_key BLOB CHECK (source_group_key IS NULL OR length(source_group_key) = 32);",
        )?;
    }
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS items_source_created_at
             ON items (source_key, created_at)
             WHERE source_key IS NOT NULL;
         CREATE INDEX IF NOT EXISTS items_source_group_created_at
             ON items (source_group_key, created_at)
             WHERE source_group_key IS NOT NULL;",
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
                // Bump AUTOINCREMENT sequence on reopening an existing disk DB so an external crash
                // or snapshot rollback can never reuse a previously observed `seq`.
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

    fn decrement_source_meta(&self, src_key: &[u8], size_i64: i64) -> rusqlite::Result<()> {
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
        Ok(())
    }

    fn delete_row_and_update_meta(
        &mut self,
        id: i64,
        tag: &[u8],
        size: u64,
        source_key: Option<&[u8]>,
        source_group_key: Option<&[u8]>,
        now_ms: u64,
    ) -> rusqlite::Result<()> {
        let deleted = self.tx.execute("DELETE FROM items WHERE id = ?1", [id])?;
        if deleted == 0 {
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
            self.decrement_source_meta(src_key, size_i64)?;
        }
        if let Some(grp_key) = source_group_key
            && Some(grp_key) != source_key
        {
            self.decrement_source_meta(grp_key, size_i64)?;
        }
        self.totals.on_delete(size, updated);
        Ok(())
    }

    fn expire_ttl_batch(&mut self, ttl_cutoff: u64, now_ms: u64) -> rusqlite::Result<(usize, u64)> {
        struct ExpiredRow {
            id: i64,
            tag: Vec<u8>,
            size: u64,
            source_key: Option<Vec<u8>>,
            source_group_key: Option<Vec<u8>>,
        }
        let expired: Vec<ExpiredRow> = {
            let mut stmt = self.tx.prepare_cached(SQL_TTL_EXPIRE)?;
            stmt.query_map(params![ttl_cutoff as i64, TTL_PASS_MAX_ROWS as i64], |r| {
                Ok(ExpiredRow {
                    id: r.get::<_, i64>(0)?,
                    tag: r.get::<_, Vec<u8>>(1)?,
                    size: r.get::<_, i64>(2)? as u64,
                    source_key: r.get::<_, Option<Vec<u8>>>(3)?,
                    source_group_key: r.get::<_, Option<Vec<u8>>>(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut expired_rows = 0usize;
        let mut ttl_bytes = 0u64;
        for row in expired {
            if ttl_bytes > 0 && ttl_bytes.saturating_add(row.size) > TTL_PASS_MAX_BYTES {
                break;
            }
            self.delete_row_and_update_meta(
                row.id,
                &row.tag,
                row.size,
                row.source_key.as_deref(),
                row.source_group_key.as_deref(),
                now_ms,
            )?;
            ttl_bytes = ttl_bytes.saturating_add(row.size);
            expired_rows += 1;
        }
        Ok((expired_rows, ttl_bytes))
    }

    fn expire_tag_ttl_batch(
        &mut self,
        tag: &[u8; 32],
        ttl_cutoff: u64,
        now_ms: u64,
    ) -> rusqlite::Result<(usize, u64)> {
        struct TagExpiredRow {
            id: i64,
            size: u64,
            source_key: Option<Vec<u8>>,
            source_group_key: Option<Vec<u8>>,
        }
        let expired: Vec<TagExpiredRow> = {
            let mut stmt = self.tx.prepare_cached(SQL_TAG_TTL_EXPIRE)?;
            stmt.query_map(
                params![tag.as_slice(), ttl_cutoff as i64, TTL_PASS_MAX_ROWS as i64],
                |r| {
                    Ok(TagExpiredRow {
                        id: r.get::<_, i64>(0)?,
                        size: r.get::<_, i64>(1)? as u64,
                        source_key: r.get::<_, Option<Vec<u8>>>(2)?,
                        source_group_key: r.get::<_, Option<Vec<u8>>>(3)?,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut expired_rows = 0usize;
        let mut ttl_bytes = 0u64;
        for row in expired {
            if ttl_bytes > 0 && ttl_bytes.saturating_add(row.size) > TTL_PASS_MAX_BYTES {
                break;
            }
            self.delete_row_and_update_meta(
                row.id,
                tag.as_slice(),
                row.size,
                row.source_key.as_deref(),
                row.source_group_key.as_deref(),
                now_ms,
            )?;
            ttl_bytes = ttl_bytes.saturating_add(row.size);
            expired_rows += 1;
        }
        Ok((expired_rows, ttl_bytes))
    }

    fn expire_source_ttl_batch(
        &mut self,
        source_key: &[u8; 32],
        ttl_cutoff: u64,
        now_ms: u64,
    ) -> rusqlite::Result<(usize, u64)> {
        struct SrcExpiredRow {
            id: i64,
            tag: Vec<u8>,
            size: u64,
            source_group_key: Option<Vec<u8>>,
        }
        let expired: Vec<SrcExpiredRow> = {
            let mut stmt = self.tx.prepare_cached(SQL_SOURCE_TTL_EXPIRE)?;
            stmt.query_map(
                params![source_key.as_slice(), ttl_cutoff as i64, TTL_PASS_MAX_ROWS as i64],
                |r| {
                    Ok(SrcExpiredRow {
                        id: r.get::<_, i64>(0)?,
                        tag: r.get::<_, Vec<u8>>(1)?,
                        size: r.get::<_, i64>(2)? as u64,
                        source_group_key: r.get::<_, Option<Vec<u8>>>(3)?,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut expired_rows = 0usize;
        let mut ttl_bytes = 0u64;
        for row in expired {
            if ttl_bytes > 0 && ttl_bytes.saturating_add(row.size) > TTL_PASS_MAX_BYTES {
                break;
            }
            self.delete_row_and_update_meta(
                row.id,
                &row.tag,
                row.size,
                Some(source_key.as_slice()),
                row.source_group_key.as_deref(),
                now_ms,
            )?;
            ttl_bytes = ttl_bytes.saturating_add(row.size);
            expired_rows += 1;
        }
        Ok((expired_rows, ttl_bytes))
    }

    fn expire_source_group_ttl_batch(
        &mut self,
        source_group_key: &[u8; 32],
        ttl_cutoff: u64,
        now_ms: u64,
    ) -> rusqlite::Result<(usize, u64)> {
        struct GrpExpiredRow {
            id: i64,
            tag: Vec<u8>,
            size: u64,
            source_key: Option<Vec<u8>>,
        }
        let expired: Vec<GrpExpiredRow> = {
            let mut stmt = self.tx.prepare_cached(SQL_SOURCE_GROUP_TTL_EXPIRE)?;
            stmt.query_map(
                params![
                    source_group_key.as_slice(),
                    ttl_cutoff as i64,
                    TTL_PASS_MAX_ROWS as i64
                ],
                |r| {
                    Ok(GrpExpiredRow {
                        id: r.get::<_, i64>(0)?,
                        tag: r.get::<_, Vec<u8>>(1)?,
                        size: r.get::<_, i64>(2)? as u64,
                        source_key: r.get::<_, Option<Vec<u8>>>(3)?,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut expired_rows = 0usize;
        let mut ttl_bytes = 0u64;
        for row in expired {
            if ttl_bytes > 0 && ttl_bytes.saturating_add(row.size) > TTL_PASS_MAX_BYTES {
                break;
            }
            self.delete_row_and_update_meta(
                row.id,
                &row.tag,
                row.size,
                row.source_key.as_deref(),
                Some(source_group_key.as_slice()),
                now_ms,
            )?;
            ttl_bytes = ttl_bytes.saturating_add(row.size);
            expired_rows += 1;
        }
        Ok((expired_rows, ttl_bytes))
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
        Ok(match current_meta {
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
        sources: Option<SourceKeys>,
        now_ms: u64,
    ) -> rusqlite::Result<u64> {
        let incoming = wire.len() as u64;
        let source_key = sources.map(|s| s.primary);
        let source_group_key = sources.and_then(|s| s.group.filter(|g| *g != s.primary));
        self.tx.execute(
            "INSERT INTO items (tag, sha256, size, created_at, wire, source_key, source_group_key) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                tag.as_slice(),
                sha256.as_slice(),
                incoming as i64,
                now_ms as i64,
                wire,
                source_key.as_ref().map(|k| k.as_slice()),
                source_group_key.as_ref().map(|k| k.as_slice())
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
        if let Some(src_key) = source_key.as_ref() {
            self.tx.execute(
                "INSERT INTO source_meta (source_key, total_bytes) VALUES (?1, ?2)
                 ON CONFLICT(source_key) DO UPDATE SET total_bytes = total_bytes + excluded.total_bytes",
                params![src_key.as_slice(), incoming as i64],
            )?;
        }
        if let Some(grp_key) = source_group_key.as_ref() {
            self.tx.execute(
                "INSERT INTO source_meta (source_key, total_bytes) VALUES (?1, ?2)
                 ON CONFLICT(source_key) DO UPDATE SET total_bytes = total_bytes + excluded.total_bytes",
                params![grp_key.as_slice(), incoming as i64],
            )?;
        }
        self.totals.on_insert(before.item_count, incoming);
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
        let store_epoch_hex = hex::encode(store_epoch);

        Ok(Self {
            config,
            backing,
            store_epoch,
            store_epoch_hex,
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

    /// Path to the persistent 32-byte HMAC secret (`<dir>/source.key`) outside `carrier.db`,
    /// or `None` for ephemeral `ram_only` stores.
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

    /// Computes a secret-keyed `HMAC-SHA256(source_secret, "letmeknow sf source v1\0" || source_id)`
    /// using the 32-byte secret stored outside `carrier.db` (`<carrier_state>/source.key`), so raw
    /// IP addresses are never written to `carrier.db` and cannot be brute-forced offline if
    /// `carrier.db` is leaked.
    pub fn source_key_for_id(&self, source_id: &[u8]) -> [u8; 32] {
        hmac_sha256(&self.source_secret, SOURCE_KEY_DOMAIN, source_id)
    }

    /// Computes the secret-keyed source attribution identifiers for a client IP address:
    /// - IPv4 and IPv4-mapped IPv6: `primary` = keyed `/32`, `group` = `None`.
    /// - Native IPv6: `primary` = keyed `/64`, `group` = `Some(keyed /48)`.
    pub fn source_keys_for_ip(&self, ip: IpAddr) -> SourceKeys {
        match ip {
            IpAddr::V4(v4) => {
                let mut buf = [0u8; 5];
                buf[0] = 4;
                buf[1..5].copy_from_slice(&v4.octets());
                SourceKeys {
                    primary: self.source_key_for_id(&buf),
                    group: None,
                }
            }
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => {
                    let mut buf = [0u8; 5];
                    buf[0] = 4;
                    buf[1..5].copy_from_slice(&v4.octets());
                    SourceKeys {
                        primary: self.source_key_for_id(&buf),
                        group: None,
                    }
                }
                None => {
                    let octets = v6.octets();
                    let mut buf64 = [0u8; 9];
                    buf64[0] = 64;
                    buf64[1..9].copy_from_slice(&octets[..8]);
                    let mut buf48 = [0u8; 7];
                    buf48[0] = 48;
                    buf48[1..7].copy_from_slice(&octets[..6]);
                    SourceKeys {
                        primary: self.source_key_for_id(&buf64),
                        group: Some(self.source_key_for_id(&buf48)),
                    }
                }
            },
        }
    }

    /// Computes the primary keyed source hash for a client IP address (IPv4 or IPv4-mapped IPv6
    /// `/32`, or native IPv6 `/64` prefix).
    pub fn source_key_for_ip(&self, ip: IpAddr) -> [u8; 32] {
        self.source_keys_for_ip(ip).primary
    }

    /// Computes the aggregate keyed source group hash for a client IP address (`Some` keyed IPv6
    /// `/48` prefix for native IPv6, `None` for IPv4 / IPv4-mapped IPv6).
    pub fn source_group_key_for_ip(&self, ip: IpAddr) -> Option<[u8; 32]> {
        self.source_keys_for_ip(ip).group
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

    /// Inserts `(tag, sha256, wire)` idempotently with no source attribution (see [`Self::put_for_sources`]).
    pub fn put(
        &self,
        tag: &[u8; 32],
        sha256: &[u8; 32],
        wire: &[u8],
        now_ms: u64,
        allow_new_tag: impl FnOnce() -> bool,
    ) -> std::result::Result<PutResult, PutError> {
        self.put_for_sources(None, tag, sha256, wire, now_ms, allow_new_tag)
    }

    /// Inserts `(tag, sha256, wire)` idempotently attributed to a single primary `source_key`
    /// (see [`Self::put_for_sources`] for hierarchical IPv6 `/64` + `/48` attribution).
    pub fn put_for_source(
        &self,
        source_key: Option<&[u8; 32]>,
        tag: &[u8; 32],
        sha256: &[u8; 32],
        wire: &[u8],
        now_ms: u64,
        allow_new_tag: impl FnOnce() -> bool,
    ) -> std::result::Result<PutResult, PutError> {
        self.put_for_sources(
            source_key.map(|k| SourceKeys {
                primary: *k,
                group: None,
            }),
            tag,
            sha256,
            wire,
            now_ms,
            allow_new_tag,
        )
    }

    /// Inserts `(tag, sha256, wire)` idempotently with freelist-aware disk guard, optional
    /// hierarchical per-source live-byte cap (`sources` + `config.max_source_bytes`, enforcing the
    /// same cap on both IPv6 `/64` and its `/48` aggregate), durable TTL renewal on duplicate hits,
    /// and strict TTL-only expiry (never evicting unexpired rows). When per-tag caps (`tag_items` /
    /// `tag_bytes`), per-source live-byte cap, `sf_disk`, or OS free-space floors would be
    /// exceeded, expires TTL-expired rows only; if still over budget after expiring all TTL-expired
    /// rows, returns `Err(PutError::StorageFull { trigger_maintain, scope })` (`507`) while leaving
    /// every unexpired row intact. `allow_new_tag` is invoked ONLY when `tag` has no existing
    /// `tag_meta` row and all pre-insert capacity probes succeed (so quota/cap `StorageFull` never
    /// consumes new-tag quota; only an unexpected SQLite `DiskFull` during the final insert can
    /// still occur after it).
    pub fn put_for_sources(
        &self,
        sources: Option<SourceKeys>,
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

        // 0. Fast idempotent dedup check: on a live hit, durably renew `created_at = now_ms`
        //    (preserving the original `seq`) inside an IMMEDIATE write transaction so the
        //    documented retention window holds from confirmation. If hard free-space floor or a
        //    free-space probe failure prevents committing renewal, return retryable `StorageFull`
        //    (`507`) rather than acknowledging an about-to-expire row. Purges expired ghost on
        //    re-upload. Succeeds even when the tag, source, or store is at capacity.
        struct DedupRow {
            id: i64,
            created_at: i64,
            size: i64,
            source_key: Option<Vec<u8>>,
            source_group_key: Option<Vec<u8>>,
        }
        let existing: Option<DedupRow> = state
            .conn
            .prepare_cached(SQL_DEDUP)?
            .query_row(params![tag.as_slice(), sha256.as_slice()], |r| {
                Ok(DedupRow {
                    id: r.get(0)?,
                    created_at: r.get(1)?,
                    size: r.get(2)?,
                    source_key: r.get(3)?,
                    source_group_key: r.get(4)?,
                })
            })
            .optional()?;
        let expired_ghost = match existing {
            Some(DedupRow { id, created_at, .. }) if (created_at.max(0) as u64) >= ttl_cutoff => {
                if (created_at.max(0) as u64) < now_ms {
                    if let Backing::Disk { dir, .. } = &self.backing {
                        let Ok((free, total)) =
                            measure_fs_for(dir, self.config.space_probe.as_ref())
                        else {
                            return Err(PutError::StorageFull {
                                trigger_maintain: false,
                                scope: FullScope::Disk,
                            });
                        };
                        if free < floors(self.config.sf_min_free, total).1 {
                            return Err(PutError::StorageFull {
                                trigger_maintain: false,
                                scope: FullScope::Disk,
                            });
                        }
                    }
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
                    trigger_maintain: false,
                });
            }
            Some(row) => Some((row.id, row.size.max(0) as u64, row.source_key, row.source_group_key)),
            None => None,
        };

        // 1. Incoming hard caps & OS free-space measurement (skipped in `ram_only`).
        if incoming > self.config.sf_disk {
            return Err(PutError::StorageFull {
                trigger_maintain: false,
                scope: FullScope::Disk,
            });
        }
        if let (Some(_), Some(max_src)) = (sources, self.config.max_source_bytes)
            && incoming > max_src
        {
            return Err(PutError::StorageFull {
                trigger_maintain: false,
                scope: FullScope::Source,
            });
        }
        let fs_info = match &self.backing {
            Backing::Disk { dir, .. } => {
                let (free, total) = measure_fs_for(dir, self.config.space_probe.as_ref())?;
                let (soft, hard) = floors(self.config.sf_min_free, total);
                // Hard floor: refuse immediately with 507 BEFORE consuming `allow_new_tag`
                // or touching carrier.db.
                if free.saturating_sub(incoming) < hard {
                    return Err(PutError::StorageFull {
                        trigger_maintain: false,
                        scope: FullScope::Disk,
                    });
                }
                Some((free, soft))
            }
            Backing::Memory => None,
        };

        let tag_exists: bool = state
            .conn
            .prepare_cached(SQL_TAG_HEAD)?
            .query_row([tag.as_slice()], |_| Ok(()))
            .optional()?
            .is_some();

        let logical_soft = (self.config.sf_disk / 100)
            .saturating_mul(85)
            .saturating_add(((self.config.sf_disk % 100) * 85) / 100);

        let mut trigger_maintain = false;
        let mut wtx = WriteTx::begin(&mut state.conn, state.totals)?;

        // Delete expired dedup ghost atomically before capacity checks/insert so `(tag, sha256)` is free.
        if let Some((ghost_id, ghost_size, ghost_src, ghost_grp)) = expired_ghost {
            wtx.delete_row_and_update_meta(
                ghost_id,
                tag.as_slice(),
                ghost_size,
                ghost_src.as_deref(),
                ghost_grp.as_deref(),
                now_ms,
            )?;
        }

        // 2. Freelist-aware OS soft-floor and `sf_disk` logical cap checks (TTL-only expiry; never evict unexpired rows).
        let is_under_soft = |wtx: &WriteTx<'_>, trigger: &mut bool| -> rusqlite::Result<bool> {
            let Some((fs_free, soft_floor)) = fs_info else {
                return Ok(false);
            };
            let freelist_bytes = wtx.freelist_bytes()?;
            if fs_free.saturating_sub(incoming) < soft_floor && freelist_bytes > 0 {
                *trigger = true;
            }
            let effective_free = fs_free.saturating_add(freelist_bytes);
            Ok(effective_free.saturating_sub(incoming) < soft_floor)
        };

        let mut under_soft = is_under_soft(&wtx, &mut trigger_maintain)?;
        let mut over_disk = wtx.totals().logical_bytes.saturating_add(incoming) > self.config.sf_disk;

        if over_disk || under_soft {
            while over_disk || under_soft {
                let (expired_rows, expired_bytes) = wtx.expire_ttl_batch(ttl_cutoff, now_ms)?;
                if under_soft && expired_bytes > 0 {
                    trigger_maintain = true;
                }
                if expired_rows == 0 {
                    break;
                }
                over_disk = wtx.totals().logical_bytes.saturating_add(incoming) > self.config.sf_disk;
                under_soft = is_under_soft(&wtx, &mut trigger_maintain)?;
            }
            if over_disk || under_soft {
                wtx.commit(&mut state.totals)?;
                return Err(PutError::StorageFull {
                    trigger_maintain,
                    scope: FullScope::Disk,
                });
            }
        } else if wtx.totals().logical_bytes.saturating_add(incoming) > logical_soft {
            // Proactive bounded TTL cleanup past 85% of `sf_disk` (expired rows only).
            let _ = wtx.expire_ttl_batch(ttl_cutoff, now_ms)?;
        }

        // 3. Hierarchical per-source live-byte cap (`max_source_bytes`): enforce the same cap on
        //    primary (IPv4 `/32` or IPv6 `/64`) and, for IPv6, its `/48` aggregate. Expire only
        //    TTL-expired rows; never evict unexpired rows.
        if let (Some(src), Some(max_src)) = (sources, self.config.max_source_bytes) {
            let mut src_bytes = wtx.source_bytes(&src.primary)?;
            while src_bytes.saturating_add(incoming) > max_src {
                let (expired_rows, expired_bytes) =
                    wtx.expire_source_ttl_batch(&src.primary, ttl_cutoff, now_ms)?;
                if fs_info.is_some_and(|(free, soft)| free.saturating_sub(incoming) < soft)
                    && expired_bytes > 0
                {
                    trigger_maintain = true;
                }
                if expired_rows == 0 {
                    break;
                }
                src_bytes = wtx.source_bytes(&src.primary)?;
            }
            if src_bytes.saturating_add(incoming) > max_src {
                wtx.commit(&mut state.totals)?;
                return Err(PutError::StorageFull {
                    trigger_maintain,
                    scope: FullScope::Source,
                });
            }

            if let Some(group) = src.group.filter(|g| *g != src.primary) {
                let mut grp_bytes = wtx.source_bytes(&group)?;
                while grp_bytes.saturating_add(incoming) > max_src {
                    let (expired_rows, expired_bytes) =
                        wtx.expire_source_group_ttl_batch(&group, ttl_cutoff, now_ms)?;
                    if fs_info.is_some_and(|(free, soft)| free.saturating_sub(incoming) < soft)
                        && expired_bytes > 0
                    {
                        trigger_maintain = true;
                    }
                    if expired_rows == 0 {
                        break;
                    }
                    grp_bytes = wtx.source_bytes(&group)?;
                }
                if grp_bytes.saturating_add(incoming) > max_src {
                    wtx.commit(&mut state.totals)?;
                    return Err(PutError::StorageFull {
                        trigger_maintain,
                        scope: FullScope::Source,
                    });
                }
            }
        }

        // 4. Per-tag cap (`tag_items` / `tag_bytes`): expire TTL-expired rows on this tag only;
        //    never evict unexpired rows.
        let mut before = wtx.tag_state(tag)?;
        while before.item_count.saturating_add(1) > self.config.tag_items
            || before.total_bytes.saturating_add(incoming) > self.config.tag_bytes
        {
            let (expired_rows, expired_bytes) = wtx.expire_tag_ttl_batch(tag, ttl_cutoff, now_ms)?;
            if fs_info.is_some_and(|(free, soft)| free.saturating_sub(incoming) < soft) && expired_bytes > 0 {
                trigger_maintain = true;
            }
            if expired_rows == 0 {
                break;
            }
            before = wtx.tag_state(tag)?;
        }
        if before.item_count.saturating_add(1) > self.config.tag_items
            || before.total_bytes.saturating_add(incoming) > self.config.tag_bytes
        {
            wtx.commit(&mut state.totals)?;
            return Err(PutError::StorageFull {
                trigger_maintain,
                scope: FullScope::Tag,
            });
        }

        // 5. Check new-tag quota only after confirming capacity so `StorageFull` never consumes it.
        if !tag_exists && !allow_new_tag() {
            wtx.commit(&mut state.totals)?;
            return Err(PutError::RateLimited);
        }

        // 6. Insert item (`seq = items.id`, global monotonic AUTOINCREMENT).
        let seq = wtx.insert_item(tag, sha256, wire, before, sources, now_ms)?;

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
    fn store_totals_tracks_active_tags_and_bytes() {
        let mut t = StoreTotals::default();
        t.on_insert(0, 32 << 10);
        assert_eq!(
            t,
            StoreTotals {
                logical_bytes: 32 << 10,
                active_tags: 1,
            }
        );
        t.on_insert(1, 32 << 10);
        assert_eq!(
            t,
            StoreTotals {
                logical_bytes: 64 << 10,
                active_tags: 1,
            }
        );
        t.on_delete(32 << 10, Some((1, 32 << 10)));
        assert_eq!(
            t,
            StoreTotals {
                logical_bytes: 32 << 10,
                active_tags: 1,
            }
        );
        t.on_delete(32 << 10, Some((0, 0)));
        assert_eq!(t, StoreTotals::default());
    }

    #[test]
    fn disk_uses_synchronous_full_and_ram_only_uses_normal() {
        let dir = tempfile::tempdir().unwrap();
        let disk = MailboxStore::open(Some(dir.path().to_path_buf()), StoreConfig::default()).unwrap();
        let disk_sync: i64 = disk
            .writer
            .lock()
            .unwrap()
            .conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(disk_sync, 2, "disk carrier.db must use PRAGMA synchronous = FULL (2)");
        let disk_fullfsync: i64 = disk
            .writer
            .lock()
            .unwrap()
            .conn
            .query_row("PRAGMA fullfsync", [], |r| r.get(0))
            .unwrap();
        assert_eq!(disk_fullfsync, 1, "disk carrier.db must use PRAGMA fullfsync = ON (1)");

        let ram = MailboxStore::open(
            None,
            StoreConfig {
                ram_only: true,
                ..StoreConfig::default()
            },
        )
        .unwrap();
        let ram_sync: i64 = ram
            .writer
            .lock()
            .unwrap()
            .conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ram_sync, 1, "ram_only carrier must use PRAGMA synchronous = NORMAL (1)");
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
        let src = SourceKeys {
            primary: store.source_key_for_id(b"src-1"),
            group: Some(store.source_key_for_id(b"grp-1")),
        };
        let wire = vec![0u8; 64 << 10];
        {
            let mut guard = store.writer.lock().unwrap();
            let state = &mut *guard;
            let mut wtx = WriteTx::begin(&mut state.conn, state.totals).unwrap();
            let before = wtx.tag_state(&tag).unwrap();
            wtx.insert_item(&tag, &sha, &wire, before, Some(src), 1_000)
                .unwrap();
            assert_eq!(wtx.totals().logical_bytes, 64 << 10);
            assert_eq!(wtx.totals().active_tags, 1);
            assert_eq!(wtx.source_bytes(&src.primary).unwrap(), 64 << 10);
            assert_eq!(wtx.source_bytes(&src.group.unwrap()).unwrap(), 64 << 10);
            // Drop `wtx` without calling `commit` -> SQLite rolls back and `state.totals` stays 0.
        }
        assert_eq!(store.logical_bytes(), 0);
        assert_eq!(store.active_tags(), 0);
        assert_eq!(store.source_live_bytes(&src.primary).unwrap(), 0);
        assert_eq!(store.source_live_bytes(&src.group.unwrap()).unwrap(), 0);
        assert!(store.pull(&tag, 0, 10).unwrap().items.is_empty());
    }

    #[test]
    fn sqlite_disk_full_on_insert_maps_to_disk_scoped_storage_full() {
        let store = MailboxStore::open(
            None,
            StoreConfig {
                ram_only: true,
                ..StoreConfig::default()
            },
        )
        .unwrap();
        // Force SQLite to raise SQLITE_FULL (`ErrorCode::DiskFull`) during `insert_item`
        // even though preflight checks pass.
        {
            let guard = store.writer.lock().unwrap();
            let cur: i64 = guard
                .conn
                .query_row("PRAGMA page_count", [], |r| r.get(0))
                .unwrap();
            guard
                .conn
                .query_row(&format!("PRAGMA max_page_count = {cur}"), [], |_| Ok(()))
                .unwrap();
        }
        let tag = [0x55u8; 32];
        let sha = [0x66u8; 32];
        let wire = vec![0xABu8; 128 << 10];
        let err = store
            .put(&tag, &sha, &wire, 1_000, || true)
            .expect_err("insert hitting SQLITE_FULL must fail");
        assert!(
            matches!(
                err,
                PutError::StorageFull {
                    scope: FullScope::Disk,
                    ..
                }
            ),
            "expected Disk-scoped StorageFull (507), got {err:?}"
        );
        assert_eq!(store.logical_bytes(), 0);
    }

    #[test]
    fn pull_uses_pull_encoded_validation_for_bucket_and_length_mismatch() {
        let store = MailboxStore::open(
            None,
            StoreConfig {
                ram_only: true,
                ..StoreConfig::default()
            },
        )
        .unwrap();

        let bad_bucket_tag = [0x11u8; 32];
        let mismatch_tag = [0x22u8; 32];
        {
            let guard = store.writer.lock().unwrap();
            guard
                .conn
                .execute(
                    "INSERT INTO items (tag, sha256, size, wire, created_at) VALUES (?1, ?2, ?3, ?4, 1000)",
                    params![bad_bucket_tag.as_slice(), [0xAAu8; 32].as_slice(), 100i64, vec![0u8; 100]],
                )
                .unwrap();
            guard
                .conn
                .execute(
                    "INSERT INTO items (tag, sha256, size, wire, created_at) VALUES (?1, ?2, ?3, ?4, 1000)",
                    params![mismatch_tag.as_slice(), [0xBBu8; 32].as_slice(), 4096i64, vec![0u8; 100]],
                )
                .unwrap();
        }

        let err_bucket = store
            .pull(&bad_bucket_tag, 0, 10)
            .expect_err("pull must reject non-bucket stored size");
        assert!(err_bucket.to_string().contains("not a valid S&F bucket"), "{err_bucket:#}");

        let err_mismatch = store
            .pull(&mismatch_tag, 0, 10)
            .expect_err("pull must reject wire.len() != size");
        assert!(err_mismatch.to_string().contains("length mismatch"), "{err_mismatch:#}");
    }

    #[test]
    fn effective_disk_resolves_ram_only_and_explicit_caps() {
        assert_eq!(effective_disk(false, SF_DISK_DEFAULT), SF_DISK_DEFAULT);
        assert_eq!(effective_disk(true, SF_DISK_DEFAULT), SF_RAM_DISK_DEFAULT);
        assert_eq!(effective_disk(true, 128 << 20), 128 << 20);
        assert_eq!(effective_disk(false, 128 << 20), 128 << 20);
    }
}
