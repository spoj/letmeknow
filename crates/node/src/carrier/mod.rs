//! Blind HTTPS Store-and-Forward carrier runtime (`CarrierManager`), per-URL circuit breaker (`breaker`),
//! store-epoch wipe/recovery protocol (`store_epoch`), epoch key & peer summary/intro persistence (`peer`),
//! outbound upload dispatch (`uplink`), inbound watch/pull/ingest (`downlink`), and sweep coordination (`sweep`).

mod breaker;
mod downlink;
pub(crate) mod keys;
pub(crate) mod peer;
mod store_epoch;
pub(crate) mod sweep;
pub(crate) mod uplink;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use lmk_carrier::{CarrierError, EgressPolicy, EnvelopeCarrier, HttpMailboxCarrier};
use lmk_proto::peer::Seqs;
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use breaker::{AttemptGuard, ServerRegistry};
use downlink::{UrlSubscriptions, WakeupState, WireDedup};
use store_epoch::StoreEpochGen;
use sweep::PullCurrentState;
use uplink::HeldQueueState;

use crate::{Inner, Member};

pub(crate) use keys::{
    cursor_prefix, epoch_key, epoch_prefix, invite_sk_key, invite_sk_prefix, summary_prefix,
};
pub(crate) use peer::{CarrierSummary, EpochCarrier, SavedInviteSk, SlidingWindowLimiter};
pub(crate) use sweep::EvictTarget;
pub(crate) use uplink::{Backoff, CarrierOp, IntroLane, OutboxLane, SummaryLane, Upload, UploadCompletion};

// ── Constants ───────────────────────────────────────────────────────────────────────────────────────────────

/// Maximum serialized Summary body accepted before deserialization (`64 KiB`).
pub(super) const MAX_SUMMARY_BODY: usize = 64 << 10;
/// Maximum raw `Signed` JSON envelope for `SF_KIND_SUMMARY` (base64 overhead + wrapper).
pub(super) const MAX_SUMMARY_SIGNED_JSON: usize = (MAX_SUMMARY_BODY * 4 / 3) + 4096;
/// Maximum author entries in a Summary's `held` or `sealed` list.
pub(super) const MAX_SUMMARY_AUTHORS: usize = 256;
/// Maximum ranges per author in a Summary.
pub(super) const MAX_SUMMARY_RANGES: usize = 512;
/// Maximum Ed25519 Summary verifications per minute per `(member, joined)` (charged only after verify succeeds).
pub(crate) const SUMMARY_VERIFY_PER_MIN: usize = 20;
/// Largest signed Intro accepted (`4 KiB`).
pub(super) const SIGNED_INTRO: usize = 4096;
/// Maximum raw `Signed` JSON envelope for `SF_KIND_INTRO`.
pub(super) const MAX_INTRO_SIGNED_JSON: usize = (SIGNED_INTRO * 4 / 3) + 1024;
/// Maximum verified Intros accepted per minute per `(member, joined)`.
pub(crate) const INTRO_VERIFY_PER_MIN: usize = 20;
/// Maximum raw JSON envelope for `SF_KIND_EPOCH_MOVED`.
pub(super) const MAX_EPOCH_MOVED_JSON: usize = 4096;
/// Maximum `EpochMoved` signature verifications per minute per group.
const EPOCH_MOVED_VERIFY_PER_MIN: usize = 30;
/// Maximum raw JSON envelope for `SF_KIND_JOIN_REQUEST`.
pub(super) const MAX_JOIN_REQUEST_JSON: usize = 64 << 10;
/// Maximum raw JSON envelope for `SF_KIND_JOIN_RESPONSE`.
pub(super) const MAX_JOIN_RESPONSE_JSON: usize = 8 << 20;
/// Maximum concurrent `handle_join_request` tasks across the node.
pub(super) const MAX_CONCURRENT_JOIN_HANDLERS: usize = 8;

/// Base debounce window for publishing a batched `Summary` (`1_000..=2_000 ms`).
pub(crate) const SUMMARY_DEBOUNCE_MIN_MS: u64 = 1_000;
pub(crate) const SUMMARY_DEBOUNCE_JITTER_MS: u64 = 1_000;
/// Minimum spacing between consecutive successful `Summary` publications (`5_000 ms`, <= 12/min, comfortably below
/// `SUMMARY_VERIFY_PER_MIN = 20/min`) so continuous inflow coalesces without hitting receiver verification limits.
pub(crate) const SUMMARY_MIN_SPACING_MS: u64 = 5_000;
/// Cooldown before Rule 2 wipe/eviction re-ack Summary re-publication (`5 min`).
pub(crate) const SUMMARY_REACK_COOLDOWN_MS: u64 = 300_000;

/// Bounded in-process retry backoff ladder for failed carrier outbox PUTs (Summary, Intro, EpochMoved, Admission, Join).
pub(crate) const OUTBOX_RETRY_BACKOFF_MS: [u64; 5] = [2_000, 5_000, 15_000, 30_000, 60_000];
/// Slower periodic re-upload backoff for unexpired `PendingJoin` after an initial PUT succeeded.
pub(crate) const JOIN_REUPLOAD_BACKOFF_MS: [u64; 4] = [15_000, 30_000, 60_000, 120_000];
/// Per-`gid` retry cooldown ladder for non-advancing `PullCurrent` requests.
pub(super) const PULL_CURRENT_COOLDOWN_MS: [u64; 4] = [2_000, 5_000, 15_000, 30_000];

/// Exponential backoff schedule for own unheld message refresh rotations: `5m -> 30m -> 2h -> 12h` (`±15%` jitter).
pub(crate) const REUPLOAD_BACKOFF_MS: [u64; 4] = [
    5 * 60 * 1000,
    30 * 60 * 1000,
    2 * 3600 * 1000,
    12 * 3600 * 1000,
];
/// Minimum interval between paced background refresh sealings per group (`2 s`, <= 30/min/group).
pub(crate) const REFRESH_INTERVAL_MS: u64 = 2_000;
/// Maximum paced background refresh sealings per author per epoch (keeps receiver buffering < 1,000 and within 2,000 quota).
pub(crate) const REFRESH_MAX_PER_EPOCH: u32 = 500;
/// Maximum paced background refresh plaintext bytes per author per epoch (`16 MiB`, leaving `>= 48 MiB` of
/// `MAX_AUTHOR_EPOCH_BYTES = 64 MiB` for fresh attachments).
pub(crate) const REFRESH_MAX_BYTES_PER_EPOCH: u64 = 16 << 20;
/// Maximum total own MLS seals in an epoch before pausing refresh (`900 < 1,000` OpenMLS out-of-order tolerance),
/// so a refresh sealing never evicts an offline receiver's buffered `gen 0` fresh ciphertext.
pub(crate) const REFRESH_MAX_EPOCH_SEALS: u32 = 900;
/// Cooldown per `(gid, url)` for paced refresh rotation trigger on `Open -> Closed` circuit recovery (`5 min`).
pub(super) const RECOVERY_REUPLOAD_COOLDOWN_MS: u64 = 5 * 60 * 1000;
/// Cooldown per `(gid, url)` for paced refresh rotation trigger on `X-Lmk-Store-Epoch` change / cursor rollback (`30 s`).
pub(super) const WIPE_REUPLOAD_COOLDOWN_MS: u64 = 30_000;
/// Rate limit on `X-Lmk-Store-Epoch`-triggered cursor resets per URL (`10 min`).
pub(super) const STORE_EPOCH_RESET_COOLDOWN_MS: u64 = 10 * 60 * 1000;

/// Circuit breaker trip threshold (consecutive breaker-tripping errors).
pub(super) const CB_FAILURE_THRESHOLD: u32 = 3;
/// Circuit breaker Open backoff ladder: `30s -> 60s -> 120s -> 240s -> 480s` (`±15%` jitter).
pub(super) const CB_BACKOFF_MS: [u64; 5] = [30_000, 60_000, 120_000, 240_000, 480_000];

/// `WakeupGate` cooldown ladder on no-op polls: `5s -> 15s -> 45s -> 120s -> 300s`.
pub(super) const WAKEUP_COOLDOWN_MS: [u64; 5] = [5_000, 15_000, 45_000, 120_000, 300_000];

/// Unbatched `/heads` safety timer intervals (`15m ± 20%` watching; `60s ± 20%` when 0 carriers reachable).
pub(crate) const HEADS_WATCHING_MS: u64 = 15 * 60 * 1000;
pub(crate) const HEADS_OFFLINE_MS: u64 = 60_000;

/// Per-request timeout for `EvictPull` `/pull` calls (`10 s`).
pub(super) const EVICT_PULL_TIMEOUT: Duration = Duration::from_secs(10);
/// Default page size for `/sf/1/pull`.
pub(super) const PULL_PAGE_LIMIT: usize = 256;
/// Maximum recent outer wire hashes remembered for cross-URL deduplication.
pub(super) const WIRE_DEDUP_CAP: usize = 8192;
/// TTL for cross-URL outer wire deduplication (`60 s`, strictly `< SUMMARY_REACK_COOLDOWN_MS = 300 s` so Rule 2
/// SIV re-uploads after cooldown are never suppressed by dedup).
pub(super) const WIRE_DEDUP_TTL_MS: u64 = 60_000;

// ── Public factory & Heard API ──────────────────────────────────────────────────────────────────────────────

/// Factory that resolves a canonical carrier base URL (`https://<domain>`) to an `EnvelopeCarrier`.
pub type CarrierFactory = Arc<dyn Fn(&str) -> Result<Arc<dyn EnvelopeCarrier>> + Send + Sync>;

/// Production factory building `HttpMailboxCarrier` instances sharing `http` and `egress`.
pub fn http_carriers(http: reqwest::Client, egress: EgressPolicy) -> CarrierFactory {
    Arc::new(move |url: &str| Ok(Arc::new(HttpMailboxCarrier::new(http.clone(), url, egress)?)))
}

/// A member's latest verified summary of a group: what it holds, and when it was signed (at most when received).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    pub member: Member,
    pub joined: u64,
    pub held: Vec<Seqs>,
    pub at: u64,
}

// ── Deterministic jitter helpers ────────────────────────────────────────────────────────────────────────────

/// Deterministic-seeded `±15%` jitter around `base_ms`.
pub(crate) fn jitter_ms(base_ms: u64, seed: u64) -> u64 {
    jitter_pct(base_ms, 15, seed)
}

/// Deterministic-seeded `±pct%` jitter around `base_ms`.
pub(crate) fn jitter_pct(base_ms: u64, pct: u64, seed: u64) -> u64 {
    let mix = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (seed >> 30);
    let span = base_ms.saturating_mul(pct) / 100;
    if span == 0 {
        return base_ms;
    }
    let offset = mix % (2 * span + 1);
    base_ms.saturating_sub(span).saturating_add(offset)
}

pub(crate) fn epoch_seed(gid: &[u8]) -> u64 {
    let mut bytes = [0u8; 8];
    let n = gid.len().min(8);
    bytes[..n].copy_from_slice(&gid[..n]);
    u64::from_be_bytes(bytes)
}

/// Deterministic 64-bit jitter seed hashed from the full canonical carrier URL so distinct `https://` URLs
/// do not collide on their shared 8-byte scheme prefix.
pub(crate) fn url_seed(url: &str) -> u64 {
    let digest = Sha256::digest(url.as_bytes());
    u64::from_be_bytes(digest[..8].try_into().unwrap())
}

// ── CarrierManager ──────────────────────────────────────────────────────────────────────────────────────────

/// Coordinates blind S&F carrier HTTP clients, per-URL circuit breakers, watchers, uploads, and sweeps.
///
/// ## Lock hierarchy (strict — never invert)
///
/// 1. Outer lock: `Inner::state` (acquired via `Inner::lock()`).
/// 2. Leaf locks on `CarrierManager`: `{registry::servers, handles, subscriptions, watchers, held_queues,
///    wire_dedup, wakeup, pull_current, epoch_moved_verify_times, group_tasks, tasks}`.
///
/// Rules:
/// - `Inner::state` may acquire a leaf lock (e.g., `servers`, `wire_dedup`, `pull_current`).
/// - Leaf locks NEVER nest with each other.
/// - NEVER acquire `Inner::state` while holding any leaf lock.
///   (`breaker::ServerRegistry` enforces `servers` structurally: `breaker.rs` cannot access `Inner` or `State`.)
pub(crate) struct CarrierManager {
    factory: CarrierFactory,
    shutdown: AtomicBool,
    sub_version: AtomicU64,
    sub_notify: Notify,
    /// Per-URL cached `EnvelopeCarrier` instances.
    handles: Mutex<HashMap<String, Arc<dyn EnvelopeCarrier>>>,
    /// Per-URL circuit breaker & `X-Lmk-Store-Epoch` registry (cannot acquire `Inner::state`).
    registry: Arc<ServerRegistry>,
    /// Active tag subscriptions per URL: `url -> tag -> Vec<TagRole>`.
    subscriptions: Mutex<UrlSubscriptions>,
    /// Active per-URL watcher tasks.
    watchers: Mutex<HashMap<String, JoinHandle<()>>>,
    /// Per-`(gid, epoch)` serialized FIFO `HeldInline` upload queues (FIFO order == MLS seal generation order, I1).
    held_queues: Mutex<HashMap<(Vec<u8>, u64), HeldQueueState>>,
    /// Recent outer wire SHA-256 hashes with timestamps for bounded TTL cross-URL deduplication.
    wire_dedup: Mutex<WireDedup>,
    /// Single-flight + no-op backoff gate for `EpochMoved` wakeups.
    wakeup: Mutex<WakeupState>,
    /// Single-flight + retry cooldown gate for `CarrierOp::PullCurrent`.
    pull_current: Mutex<PullCurrentState>,
    /// Concurrency bound on inbound `handle_join_request` tasks.
    join_handler_sem: Arc<Semaphore>,
    /// Per-group sliding-window timestamps for `EpochMoved` signature verification rate limiting.
    epoch_moved_verify_times: Mutex<SlidingWindowLimiter<Vec<u8>>>,
    /// Per-group non-terminal tasks (aborted on `ForgetGroup` and on `shutdown`).
    group_tasks: Mutex<HashMap<Vec<u8>, Vec<JoinHandle<()>>>>,
    /// Group-independent background tasks spawned by `CarrierManager` (aborted on shutdown).
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl CarrierManager {
    pub(crate) fn new(factory: CarrierFactory) -> Self {
        CarrierManager {
            factory,
            shutdown: AtomicBool::new(false),
            sub_version: AtomicU64::new(0),
            sub_notify: Notify::new(),
            handles: Mutex::default(),
            registry: Arc::new(ServerRegistry::default()),
            subscriptions: Mutex::default(),
            watchers: Mutex::default(),
            held_queues: Mutex::default(),
            wire_dedup: Mutex::default(),
            wakeup: Mutex::default(),
            pull_current: Mutex::default(),
            join_handler_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_JOIN_HANDLERS)),
            epoch_moved_verify_times: Mutex::new(SlidingWindowLimiter::new(60_000, EPOCH_MOVED_VERIFY_PER_MIN)),
            group_tasks: Mutex::default(),
            tasks: Mutex::default(),
        }
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    pub(crate) fn shutdown(&self) {
        for h in self.abort_all() {
            drop(h);
        }
    }

    #[cfg(test)]
    pub(crate) async fn shutdown_and_wait(&self) {
        for h in self.abort_all() {
            let _ = h.await;
        }
    }

    fn abort_all(&self) -> Vec<tokio::task::JoinHandle<()>> {
        self.shutdown.store(true, Ordering::SeqCst);
        self.sub_notify.notify_waiters();
        let mut handles = Vec::new();
        for (_, h) in self.watchers.lock().unwrap().drain() {
            h.abort();
            handles.push(h);
        }
        for (_, group_handles) in self.group_tasks.lock().unwrap().drain() {
            for h in group_handles {
                h.abort();
                handles.push(h);
            }
        }
        for h in self.tasks.lock().unwrap().drain(..) {
            h.abort();
            handles.push(h);
        }
        self.subscriptions.lock().unwrap().clear();
        self.held_queues.lock().unwrap().clear();
        handles
    }

    fn spawn_task(&self, fut: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().unwrap();
        tasks.retain(|h| !h.is_finished());
        tasks.push(tokio::spawn(fut));
    }

    fn spawn_group_task(&self, gid: Vec<u8>, fut: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut map = self.group_tasks.lock().unwrap();
        let tasks = map.entry(gid).or_default();
        tasks.retain(|h| !h.is_finished());
        tasks.push(tokio::spawn(fut));
    }

    fn get_carrier(&self, url: &str) -> Result<Arc<dyn EnvelopeCarrier>> {
        let mut handles = self.handles.lock().unwrap();
        if let Some(h) = handles.get(url) {
            return Ok(h.clone());
        }
        let h = (self.factory)(url)?;
        handles.insert(url.to_owned(), h.clone());
        Ok(h)
    }

    fn try_acquire_attempt(&self, url: &str, now_ms: u64) -> Option<AttemptGuard> {
        self.registry.try_acquire_attempt(url, now_ms)
    }

    fn store_epoch_gen(&self, url: &str) -> StoreEpochGen {
        self.registry.store_epoch_gen(url)
    }

    fn breaker_recovery_gen(&self, url: &str) -> u64 {
        self.registry.breaker_recovery_gen(url)
    }

    fn is_backed_off(&self, url: &str, now_ms: u64) -> bool {
        self.registry.is_backed_off(url, now_ms)
    }

    pub(crate) fn is_open(&self, url: &str) -> bool {
        self.registry.is_open(url)
    }

    fn next_open_wait(&self, url: &str, now_ms: u64) -> Option<u64> {
        self.registry.next_open_wait(url, now_ms)
    }

    fn record_error(&self, inner: &Arc<Inner>, url: &str, err: &CarrierError) {
        if self.is_shutdown() {
            return;
        }
        let transitioned_open = self.registry.record_error(url, err, crate::now());
        if transitioned_open {
            self.update_group_health_from_breakers(inner);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_breaker_open_for_test(&self, url: &str) {
        self.registry.set_breaker_for_test(
            url,
            breaker::Breaker::Open { trips: 1, probe_at: crate::now() + 600_000 },
        );
    }
}
