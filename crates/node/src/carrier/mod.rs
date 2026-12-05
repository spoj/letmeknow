//! Blind HTTPS Store-and-Forward single-URL carrier runtime (`CarrierManager`), per-URL circuit breaker (`breaker`),
//! store-epoch wipe/recovery protocol (`store_epoch`), epoch key & peer intro persistence (`peer`), SQLite-authoritative
//! durable outbox & upload dispatch (`uplink`), inbound watch/pull/ingest (`downlink`), and sweep coordination (`sweep`).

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

use anyhow::Result;
use lmk_carrier::{CarrierError, EnvelopeCarrier, HttpMailboxCarrier, HttpTransport};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use breaker::{AttemptGuard, ServerRegistry};
use downlink::{UrlSubscriptions, WakeupState};
use store_epoch::StoreEpochGen;
use sweep::{PullCurrentState, TargetedPullState};
use uplink::{OutboxWorkerState, TerminalOutboxState};

use crate::Inner;

pub(crate) use keys::{
    cursor_prefix, dir_carrier_key, dir_carrier_prefix, epoch_prefix, invite_sk_key,
    invite_sk_prefix, notify_key, notify_msg_key, notify_msg_prefix, notify_prefix, notify_seq_key,
    outbox_meta_all_prefix, outbox_meta_epoch_prefix, outbox_meta_key, outbox_meta_prefix,
    outbox_wire_key, outbox_wire_prefix, parse_dir_carrier_key, parse_outbox_meta_key,
    parse_quota_key, quota_key, quota_prefix, send_failed_key, send_failed_prefix, sig64,
    terminal_outbox_id, terminal_outbox_key, terminal_outbox_prefix, terminal_outbox_wire_key,
};
pub(crate) use peer::{EpochCarrier, SavedInviteSk, SlidingWindowLimiter};
pub(crate) use store_epoch::GenToken;
pub(crate) use sweep::EvictTarget;
pub(crate) use uplink::{CarrierOp, IntroLane, OutboxLane, Upload, UploadCompletion};

// ── Constants ───────────────────────────────────────────────────────────────────────────────────────────────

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

/// Bounded in-process retry backoff ladder for non-held carrier outbox PUTs (Intro, EpochMoved, Admission, Join).
pub(crate) const OUTBOX_RETRY_BACKOFF_MS: [u64; 5] = [2_000, 5_000, 15_000, 30_000, 60_000];
/// Slower periodic re-upload backoff for unexpired `PendingJoin` after an initial PUT succeeded.
pub(crate) const JOIN_REUPLOAD_BACKOFF_MS: [u64; 4] = [15_000, 30_000, 60_000, 120_000];
/// Per-`gid` retry cooldown ladder for non-advancing `PullCurrent` requests.
pub(super) const PULL_CURRENT_COOLDOWN_MS: [u64; 4] = [2_000, 5_000, 15_000, 30_000];

/// Rate limit on expensive post-wipe re-enqueue (Intro, EpochMoved, Admission, Join) per URL (`10 min`).
/// The cursor reset itself is NEVER rate-limited.
pub(super) const STORE_EPOCH_REENQUEUE_COOLDOWN_MS: u64 = 10 * 60 * 1000;

/// Circuit breaker trip threshold (consecutive breaker-tripping errors).
pub(super) const CB_FAILURE_THRESHOLD: u32 = 3;
/// Circuit breaker Open backoff ladder: `30s -> 60s -> 120s -> 240s -> 480s` (`±15%` jitter).
pub(super) const CB_BACKOFF_MS: [u64; 5] = [30_000, 60_000, 120_000, 240_000, 480_000];

/// `WakeupGate` cooldown ladder on no-op polls: `5s -> 15s -> 45s -> 120s -> 300s`.
pub(super) const WAKEUP_COOLDOWN_MS: [u64; 5] = [5_000, 15_000, 45_000, 120_000, 300_000];

/// Unbatched `/heads` safety timer intervals (`15m ± 20%` watching; `60s ± 20%` when carrier is Open/offline).
pub(crate) const HEADS_WATCHING_MS: u64 = 15 * 60 * 1000;
pub(crate) const HEADS_OFFLINE_MS: u64 = 60_000;

/// Default page size for `/sf/1/pull`.
pub(super) const PULL_PAGE_LIMIT: usize = 256;

// ── Public factory ──────────────────────────────────────────────────────────────────────────────────────────

/// Factory that resolves a canonical carrier base URL (`https://<domain>`) to an `EnvelopeCarrier`.
pub type CarrierFactory = Arc<dyn Fn(&str) -> Result<Arc<dyn EnvelopeCarrier>> + Send + Sync>;

/// Production factory building `HttpMailboxCarrier` instances from `transport`.
pub fn http_carriers(transport: HttpTransport) -> CarrierFactory {
    Arc::new(move |url: &str| Ok(Arc::new(HttpMailboxCarrier::from_transport(&transport, url)?)))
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

/// Coordinates blind S&F carrier HTTP clients, per-URL circuit breakers, watchers, durable outbox workers, and sweeps.
///
/// ## Lock hierarchy (strict — never invert)
///
/// 1. Outer lock: `Inner::state` (acquired via `Inner::lock()`).
/// 2. Leaf locks on `CarrierManager`: `{registry::servers, handles, subscriptions, watchers, outbox_workers,
///    terminal_outbox, wakeup, pull_current, epoch_moved_verify_times, group_tasks, tasks}`.
///
/// Rules:
/// - `Inner::state` may acquire a leaf lock (e.g., `servers`, `outbox_workers`, `pull_current`, `fast_commits`).
/// - Strict lock order when serializing fast-commit cap checks with breaker updates:
///   `Inner::state -> Inner::fast_commits -> ServerRegistry::servers` (`fast_commits` never acquires `state`,
///   and `servers` never acquires `state` or `fast_commits`).
/// - Other leaf locks never nest with each other.
/// - NEVER acquire `Inner::state` while holding any leaf lock.
///   (`breaker::ServerRegistry` enforces `servers` structurally: `breaker.rs` cannot access `Inner` or `State`.)
pub(crate) struct CarrierManager {
    factory: CarrierFactory,
    mono: crate::MonoClock,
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
    /// SQLite-authoritative outbox workers, one per `(gid, carrier_url)`.
    outbox_workers: Mutex<HashMap<(Vec<u8>, String), OutboxWorkerState>>,
    /// Single-flight node-scoped worker draining durable `node/terminal_outbox/*` rows.
    terminal_outbox: Mutex<TerminalOutboxState>,
    /// Single-flight + no-op backoff gate for `EpochMoved` wakeups.
    wakeup: Mutex<WakeupState>,
    /// Single-flight + retry cooldown gate for `CarrierOp::PullCurrent`.
    pull_current: Mutex<PullCurrentState>,
    /// Single-flight + merge + retry cooldown gate for `CarrierOp::TargetedPull` (per `(gid, epoch)`).
    targeted_pulls: Mutex<TargetedPullState>,
    /// Concurrency bound on inbound `handle_join_request` tasks.
    join_handler_sem: Arc<Semaphore>,
    /// Per-group sliding-window timestamps for `EpochMoved` signature verification rate limiting.
    pub(crate) epoch_moved_verify_times: Mutex<SlidingWindowLimiter<Vec<u8>>>,
    /// Per-group non-terminal tasks (aborted on `ForgetGroup` and on `shutdown`).
    group_tasks: Mutex<HashMap<Vec<u8>, Vec<JoinHandle<()>>>>,
    /// Group-independent background tasks spawned by `CarrierManager` (aborted on shutdown).
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Counts SQLite I/O error backoff entries in `terminal_outbox_loop` for deterministic backoff tests.
    #[cfg(test)]
    pub(crate) terminal_io_errors: std::sync::atomic::AtomicUsize,
    /// Optional barrier hook invoked inside `record_evict_error_fenced` AFTER validating the active gate
    /// and BEFORE mutating `ServerRegistry`, while still holding `Inner::state` and `Inner::fast_commits`.
    #[cfg(test)]
    pub(crate) evict_error_fence_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Optional barrier hook invoked inside `complete_carrier_success_with_evict` AFTER publishing settled
    /// registry success and BEFORE crediting `record_healthy_url`, while still holding `Inner::state`.
    #[cfg(test)]
    pub(crate) evict_success_fence_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only spawn fence: prevents any new carrier background tasks/watchers/outbox workers from spawning.
    #[cfg(test)]
    pub(crate) block_spawns: AtomicBool,
    /// Optional test hook invoked in `pull_tag_from_inner` AFTER cursor resolution and BEFORE final
    /// `state -> fast_commits` gate validation & attempt stamp (Astra R5 Med #1).
    #[cfg(test)]
    pub(crate) evict_pre_dispatch_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl CarrierManager {
    pub(crate) fn new(factory: CarrierFactory, mono: crate::MonoClock) -> Self {
        let registry = Arc::new(ServerRegistry::new(mono.clone()));
        CarrierManager {
            factory,
            mono,
            shutdown: AtomicBool::new(false),
            sub_version: AtomicU64::new(0),
            sub_notify: Notify::new(),
            handles: Mutex::default(),
            registry,
            subscriptions: Mutex::default(),
            watchers: Mutex::default(),
            outbox_workers: Mutex::default(),
            terminal_outbox: Mutex::default(),
            wakeup: Mutex::default(),
            pull_current: Mutex::default(),
            targeted_pulls: Mutex::default(),
            join_handler_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_JOIN_HANDLERS)),
            epoch_moved_verify_times: Mutex::new(SlidingWindowLimiter::new(60_000, EPOCH_MOVED_VERIFY_PER_MIN)),
            group_tasks: Mutex::default(),
            tasks: Mutex::default(),
            #[cfg(test)]
            terminal_io_errors: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            evict_error_fence_hook: Mutex::default(),
            #[cfg(test)]
            evict_success_fence_hook: Mutex::default(),
            #[cfg(test)]
            block_spawns: AtomicBool::new(false),
            #[cfg(test)]
            evict_pre_dispatch_hook: Mutex::default(),
        }
    }

    pub(crate) fn mono_ms(&self) -> u64 {
        self.mono.ms()
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    pub(super) fn spawns_blocked(&self) -> bool {
        #[cfg(test)]
        {
            self.block_spawns.load(Ordering::SeqCst)
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    #[cfg(test)]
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

    pub(crate) fn abort_all(&self) -> Vec<tokio::task::JoinHandle<()>> {
        self.shutdown.store(true, Ordering::SeqCst);
        self.sub_notify.notify_waiters();
        let mut handles = Vec::new();
        for (_, h) in self.watchers.lock().unwrap().drain() {
            h.abort();
            handles.push(h);
        }
        for (_, w) in self.outbox_workers.lock().unwrap().drain() {
            w.notify.notify_waiters();
            w.handle.abort();
            handles.push(w.handle);
        }
        {
            let mut term = self.terminal_outbox.lock().unwrap();
            term.notify.notify_waiters();
            if let Some(h) = term.handle.take() {
                h.abort();
                handles.push(h);
            }
            term.worker_id = None;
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
        handles
    }

    fn spawn_task(&self, fut: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().unwrap();
        if self.is_shutdown() || self.spawns_blocked() {
            return;
        }
        tasks.retain(|h| !h.is_finished());
        tasks.push(tokio::spawn(fut));
    }

    fn spawn_group_task(&self, gid: Vec<u8>, fut: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut map = self.group_tasks.lock().unwrap();
        if self.is_shutdown() || self.spawns_blocked() {
            return;
        }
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

    fn try_acquire_attempt(&self, url: &str) -> Option<AttemptGuard> {
        self.registry.try_acquire_attempt(url)
    }

    pub(crate) fn store_epoch_gen(&self, url: &str) -> StoreEpochGen {
        self.registry.store_epoch_gen(url)
    }

    pub(crate) fn fence_still_settled(&self, url: &str, token: &GenToken) -> bool {
        self.registry.fence_still_settled(url, token)
    }

    fn breaker_recovery_gen(&self, url: &str) -> u64 {
        self.registry.breaker_recovery_gen(url)
    }

    pub(crate) fn is_backed_off(&self, url: &str) -> bool {
        self.registry.is_backed_off(url)
    }

    #[cfg(test)]
    pub(crate) fn is_open(&self, url: &str) -> bool {
        self.registry.is_open(url)
    }

    #[cfg(test)]
    pub(crate) fn breaker_failures(&self, url: &str) -> Option<u32> {
        self.registry.breaker_failures_for_test(url)
    }

    #[cfg(test)]
    pub(crate) fn breaker_trips(&self, url: &str) -> Option<u32> {
        self.registry.breaker_trips_for_test(url)
    }

    pub(crate) fn open_since(&self, url: &str) -> Option<u64> {
        self.registry.open_since(url)
    }

    pub(crate) fn next_open_wait(&self, url: &str) -> Option<u64> {
        self.registry.next_open_wait(url)
    }

    fn record_error(&self, inner: &Arc<Inner>, url: &str, err: &CarrierError) {
        if self.is_shutdown() {
            return;
        }
        let transitioned_open = self.registry.record_error(url, err);
        if transitioned_open {
            self.update_group_health_from_breakers(inner);
        }
    }

    /// Atomically validates an active eviction gate (including the live fast-commit cap) and records a breaker
    /// error in one critical section (`Inner::state -> Inner::fast_commits -> ServerRegistry::servers`),
    /// preventing a stale eviction failure from mutating the breaker after the gate expires, tightens via
    /// `begin_fast_commit`, or advances. Releases locks before updating group health.
    ///
    /// Returns `true` iff the gate was still active (and the error was recorded); `false` iff the gate had
    /// already expired or advanced (leaving both `attempted_urls` and the breaker untouched).
    pub(super) fn record_evict_error_fenced(
        &self,
        inner: &Arc<Inner>,
        evict_gid: &[u8],
        evict_pos: u64,
        url: &str,
        err: &CarrierError,
        stamp_attempt: bool,
    ) -> bool {
        if self.is_shutdown() {
            return false;
        }
        #[cfg(test)]
        let fence_hook = self.evict_error_fence_hook.lock().unwrap().clone();
        let transitioned_open = {
            let mut st = inner.lock_state();
            let fast_commits = inner.fast_commits.lock().unwrap();
            let mono_now = st.mono_ms();
            let fast_cap = fast_commits
                .get(evict_gid)
                .is_some_and(|&n| n > 0)
                .then_some(crate::reading::EVICT_WAIT_FAST_MS);
            let Some((g, deadline)) = st.groups.get_mut(evict_gid).and_then(|g| {
                (g.mls.active() && g.evict.is_waiting_at(evict_pos))
                    .then(|| g.evict.deadline_capped(fast_cap))
                    .flatten()
                    .filter(|&d| mono_now < d)
                    .map(|d| (g, d))
            }) else {
                return false;
            };
            #[cfg(test)]
            if let Some(hook) = fence_hook {
                hook();
            }
            let Some(transitioned_open) = self.registry.record_error_before_deadline(url, err, Some(deadline)) else {
                return false;
            };
            if stamp_attempt {
                g.evict.record_attempted_url(evict_pos, url, self.mono_ms());
            }
            transitioned_open
        };
        if transitioned_open {
            self.update_group_health_from_breakers(inner);
        }
        true
    }
}
