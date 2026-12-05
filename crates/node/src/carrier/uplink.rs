//! Typed outbox retry lanes (`Backoff`, `OutboxLane`, `IntroLane`), unified single-URL outbound carrier operations
//! (`Upload`, `UploadCompletion`, `UploadScope`, `CarrierOp`), SQLite-authoritative `(gid, carrier_url)` outbox
//! workers, durable group-independent `node/terminal_outbox/*` drainer, and single-URL `put_signed_once`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lmk_carrier::{CarrierError, StorageFullScope};
use lmk_proto::sf;
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::sleep;

use super::keys::{
    outbox_meta_prefix, outbox_wire_key, parse_terminal_outbox_key,
    terminal_outbox_key, terminal_outbox_prefix, terminal_outbox_wire_key,
};
use super::store_epoch::GenToken;
use super::sweep::{EvictTarget, PendingTargetedPull};
use super::{CarrierManager, PULL_CURRENT_COOLDOWN_MS, jitter_ms};
use crate::held::OverflowTarget;
use crate::reading::EVICT_WAIT_FAST_MS;
use crate::sending::{OutboxMeta, TERMINAL_LEAVE_RESERVE_MS, TerminalOutboxMeta};
use crate::{Inner, Work, hex, now, put, resolve_savepoint};

const OUTBOX_RETRY_MIN_MS: u64 = 250;
const OUTBOX_RETRY_MAX_MS: u64 = 60_000;
/// Maximum same-epoch sequence overtaking allowed past a pre-startup held row before pausing same-epoch overtaking
/// and triggering `self_rotate = true` so fresh sends move to `e + 1` well below receiver `WINDOW = 500` and
/// OpenMLS's 1,000-generation out-of-order decryption window (Opus L3 + Neon L2).
pub(crate) const MAX_SAME_EPOCH_OVERTAKE: u64 = 400;
/// Bounded concurrent destinations in `terminal_outbox_loop`: 4 general slots + 4 additional slots reserved for
/// unattempted or reserve-window `Control::Leave` rows so slow destinations never starve healthy Leaves (Astra H11).
const TERMINAL_MAX_CONCURRENT_GENERAL: usize = 4;
const TERMINAL_MAX_CONCURRENT_TOTAL: usize = 8;

static NEXT_OUTBOX_WORKER_ID: AtomicU64 = AtomicU64::new(1);

/// Monotonic exponential backoff state (`1 s -> 2 s -> 4 s`, capped at `5 s`) for transient SQLite I/O failures.
#[derive(Clone, Copy, Debug, Default)]
struct IoBackoff {
    err_count: u32,
    retry_at_mono: u64,
}

impl IoBackoff {
    fn wait_ms(&self, mono_now: u64) -> Option<u64> {
        (mono_now < self.retry_at_mono).then(|| self.retry_at_mono - mono_now)
    }

    fn record_error(&mut self, mono_now: u64) {
        let wait_ms = 1_000u64.saturating_mul(1u64 << self.err_count.min(2)).min(5_000);
        self.err_count = self.err_count.saturating_add(1);
        self.retry_at_mono = mono_now.saturating_add(wait_ms);
    }

    fn reset(&mut self) {
        self.err_count = 0;
        self.retry_at_mono = 0;
    }
}

/// Outcome of a single-URL carrier PUT (`put_signed_once`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PutOutcome {
    /// Carrier returned `200 OK` with verified `seq > 0` and matching `sha256`, fenced by the pre-PUT `GenToken`.
    Ok(GenToken),
    /// Skipped by local breaker / `Retry-After` admission or in-flight store-epoch reset (no RPC attempted).
    AdmissionWait,
    /// Transient / non-semantic failure (`404`/`405`/`401`/`403`/`408`/`429`/`5xx`/transport/timeout): keep and retry.
    Retry,
    /// Carrier returned `507 Insufficient Storage` (scoped by `X-Lmk-Full`; never trips breaker or URL rate limit),
    /// fenced by the pre-PUT `GenToken` so a delayed pre-wipe `507` never fails rows or rotates after wipe (Opus L1).
    StorageFull {
        scope: StorageFullScope,
        retry_after: Option<Duration>,
        token: GenToken,
    },
    /// Semantic client rejection (`400`, `413`, `415`, `422`): fail permanently.
    SemanticRejected(String),
}

/// Immediate permanent failure ONLY on semantic rejections (`400`, `413`, `415`, `422`).
/// All other errors (`404`, `405`, `401`, `403`, `408`, `429`, `5xx`, `507`, transport, timeout, protocol) retry
/// until succeeded or evicted by stale-epoch closure.
pub(crate) fn is_semantic_put_rejection(err: &CarrierError) -> bool {
    matches!(err, CarrierError::Rejected(400 | 413 | 415 | 422, _))
}

/// Advances a monotonic retry `step` along `ladder`, clamping the index at the last rung.
pub(crate) fn advance_backoff(step: u32, now_ms: u64, ladder: &[u64]) -> (u32, u64) {
    let idx = (step as usize).min(ladder.len() - 1);
    (step.saturating_add(1), now_ms.saturating_add(ladder[idx]))
}

/// Saturating retry backoff state (`step` + optional `next_at` timestamp).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Backoff {
    step: u32,
    next_at: Option<u64>,
}

impl Backoff {
    pub(crate) fn reset(&mut self) {
        self.step = 0;
        self.next_at = None;
    }

    pub(crate) fn fail(&mut self, now_ms: u64, ladder: &[u64]) {
        let (step, at) = advance_backoff(self.step, now_ms, ladder);
        self.step = step;
        self.next_at = Some(at);
    }

    pub(crate) fn due(&self, now_ms: u64) -> bool {
        self.next_at.is_none_or(|at| now_ms >= at)
    }
}

/// Single-flight outbox upload lane with backoff on failure and safe recovery re-arming.
///
/// Invariants:
/// - At most one PUT is in flight per lane.
/// - [`Self::rearm`] resets backoff and NEVER clears `in_flight`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OutboxLane {
    in_flight: bool,
    backoff: Backoff,
}

impl OutboxLane {
    pub(crate) fn is_in_flight(&self) -> bool {
        self.in_flight
    }

    pub(crate) fn is_due(&self, now_ms: u64) -> bool {
        !self.in_flight && self.backoff.due(now_ms)
    }

    /// Marks an upload in flight and clears any pending retry timestamp (preserving `step`).
    pub(crate) fn begin(&mut self) {
        self.in_flight = true;
        self.backoff.next_at = None;
    }

    /// Marks a freshly created upload in flight and resets any prior backoff step.
    pub(crate) fn begin_fresh(&mut self) {
        self.in_flight = true;
        self.backoff.reset();
    }

    /// Resets backoff on carrier recovery / wipe without touching `in_flight`.
    pub(crate) fn rearm(&mut self) {
        self.backoff.reset();
    }

    /// Clears `in_flight` without modifying backoff state (e.g. when a superseded upload returns).
    pub(crate) fn clear_in_flight(&mut self) {
        self.in_flight = false;
    }

    /// Completes an in-flight upload: resets backoff on success or advances along `ladder` on failure.
    pub(crate) fn finish(&mut self, ok: bool, now_ms: u64, ladder: &[u64]) {
        self.in_flight = false;
        if ok {
            self.backoff.reset();
        } else {
            self.backoff.fail(now_ms, ladder);
        }
    }

    /// Completes an in-flight upload, advancing the shared `step` counter along `ladder` even on success
    /// (used by the joining lane so periodic re-uploads back off across successful attempts).
    pub(crate) fn finish_always_advance(&mut self, now_ms: u64, ladder: &[u64]) {
        self.in_flight = false;
        self.backoff.fail(now_ms, ladder);
    }

    /// Next poll wakeup when not in flight (`retry_at`, or `now_ms` if immediately due).
    pub(crate) fn wake_at(&self, now_ms: u64) -> Option<u64> {
        (!self.in_flight).then(|| self.backoff.next_at.unwrap_or(now_ms))
    }

    /// Next poll wakeup when not in flight (`retry_at`, or `0` if immediately due).
    pub(crate) fn wake_at_or_zero(&self) -> Option<u64> {
        (!self.in_flight).then(|| self.backoff.next_at.unwrap_or(0))
    }
}

/// Coalesced `Intro` outbox lane (preserves dirty-while-in-flight coalescing).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct IntroLane {
    lane: OutboxLane,
    dirty: bool,
}

impl IntroLane {
    pub(crate) fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub(crate) fn is_in_flight(&self) -> bool {
        self.lane.is_in_flight()
    }

    pub(crate) fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub(crate) fn is_due(&self, now_ms: u64) -> bool {
        self.dirty && self.lane.is_due(now_ms)
    }

    pub(crate) fn wake_at(&self, now_ms: u64) -> Option<u64> {
        self.dirty.then(|| self.lane.wake_at(now_ms)).flatten()
    }

    pub(crate) fn begin(&mut self) {
        self.dirty = false;
        self.lane.begin();
    }

    pub(crate) fn rearm(&mut self) {
        self.lane.rearm();
    }

    pub(crate) fn finish(&mut self, ok: bool, now_ms: u64, ladder: &[u64]) {
        self.lane.finish(ok, now_ms, ladder);
        if !ok {
            self.dirty = true;
        }
    }

    #[cfg(test)]
    pub(crate) fn reset_clean_for_test(&mut self) {
        self.lane.clear_in_flight();
        self.dirty = false;
    }
}

/// Shared single-URL carrier PUT payload carried by non-held upload operations (Intro, EpochMoved, Admission, Join).
#[derive(Clone)]
pub(crate) struct Upload {
    pub tag: [u8; 32],
    pub write_sk: SigningKey,
    pub wire: Vec<u8>,
    pub carrier_url: String,
}

/// Explicit task abort scope for an outbound upload.
pub(crate) enum UploadScope {
    /// Tracked under `group_tasks[gid]`: aborted on `ForgetGroup(gid)` and `shutdown`.
    Group(Vec<u8>),
    /// Tracked under node-wide `tasks`: survives `ForgetGroup`, aborted only on `shutdown`.
    Node,
}

/// Post-PUT completion action and explicit task scope for [`CarrierOp::Upload`].
pub(crate) enum UploadCompletion {
    Intro {
        gid: Vec<u8>,
    },
    EpochMoved {
        gid: Vec<u8>,
        ending_epoch: u64,
    },
    JoinRequest {
        secret_hash: [u8; 32],
    },
    JoinResponse {
        gid: Vec<u8>,
        admitting_epoch: Option<u64>,
    },
}

impl UploadCompletion {
    fn scope(&self) -> UploadScope {
        match self {
            // `EpochMoved` stays node-scoped so `leave --end` (`remove_others()` immediately followed by
            // `leave()` -> `ForgetGroup(gid)`) does not abort the already-committed wakeup hint before it
            // reaches the carrier; `finish_epoch_moved_upload` is a no-op once `gid` is forgotten, and
            // `Node::shutdown` still aborts all node-scoped tasks.
            UploadCompletion::JoinRequest { .. } | UploadCompletion::EpochMoved { .. } => UploadScope::Node,
            UploadCompletion::Intro { gid } | UploadCompletion::JoinResponse { gid, .. } => {
                UploadScope::Group(gid.clone())
            }
        }
    }

    pub(super) fn apply(self, inner: &Arc<Inner>, mgr: &CarrierManager, carrier_url: &str, token: Option<GenToken>) {
        match self {
            UploadCompletion::JoinResponse { admitting_epoch: None, .. } => {}
            UploadCompletion::Intro { gid } => {
                let mut st = inner.lock();
                let ok = token.is_some_and(|tok| mgr.registry.fence_still_settled(carrier_url, &tok));
                let mono_now = st.mono_ms();
                st.finish_intro_upload(&gid, ok, mono_now);
            }
            UploadCompletion::EpochMoved { gid, ending_epoch } => {
                let mut st = inner.lock();
                let ok = token.is_some_and(|tok| mgr.registry.fence_still_settled(carrier_url, &tok));
                let mono_now = st.mono_ms();
                st.finish_epoch_moved_upload(&gid, ending_epoch, ok, mono_now);
            }
            UploadCompletion::JoinRequest { secret_hash } => {
                let mut st = inner.lock();
                let ok = token.is_some_and(|tok| mgr.registry.fence_still_settled(carrier_url, &tok));
                let mono_now = st.mono_ms();
                st.finish_join_request_upload(secret_hash, ok, mono_now);
            }
            UploadCompletion::JoinResponse { gid, admitting_epoch: Some(epoch) } => {
                let mut st = inner.lock();
                let ok = token.is_some_and(|tok| mgr.registry.fence_still_settled(carrier_url, &tok));
                let mono_now = st.mono_ms();
                st.finish_join_response_upload(&gid, epoch, ok, mono_now);
            }
        }
    }
}

pub(crate) enum CarrierOp {
    /// Ensures a SQLite-authoritative outbox worker is running (and woken) for `(gid, carrier_url)`.
    EnsureOutboxWorker {
        gid: Vec<u8>,
        carrier_url: String,
    },
    /// Wakes all outbox workers for `gid` (e.g. after `initial_head_checked` or epoch advance).
    NotifyOutboxWorkers(Vec<u8>),
    /// Synchronously aborts all `(gid, url)` outbox workers before `ForgetGroup` (used by terminal leave).
    AbortOutboxWorkers(Vec<u8>),
    /// Ensures the node-scoped durable `node/terminal_outbox/*` drainer is running.
    DrainTerminalOutbox,
    /// One-shot carrier upload with explicit abort scope and completion callback.
    Upload {
        upload: Box<Upload>,
        then: UploadCompletion,
    },
    EvictPull {
        gid: Vec<u8>,
        position: u64,
        targets: Vec<EvictTarget>,
    },
    PullCurrent {
        gid: Vec<u8>,
    },
    /// Targeted pull from `from_cursor` to recover owning authors' overflow-dropped `SavedUnopened` suffix without
    /// regressing the shared `durable_cursor`.
    TargetedPull {
        gid: Vec<u8>,
        epoch: u64,
        tag: [u8; 32],
        outer_aead_key: [u8; 32],
        carrier_url: String,
        from_cursor: u64,
        gen_token: Option<GenToken>,
        authors: Vec<OverflowTarget>,
    },
    SyncSubscriptions,
    /// Reads a group's current (and any subsequent) membership log after an epoch advance outside `read_group()`.
    ReadGroup(Vec<u8>),
    ForgetGroup(Vec<u8>),
}

/// Live worker entry for one `(gid, carrier_url)` SQLite-authoritative outbox queue.
pub(super) struct OutboxWorkerState {
    pub(super) worker_id: u64,
    pub(super) dirty: bool,
    pub(super) notify: Arc<Notify>,
    pub(super) handle: JoinHandle<()>,
}

/// Single-flight node-scoped worker draining `node/terminal_outbox/*`, owned by a monotonic `worker_id` so an
/// exiting worker can never clear a successor's ownership slot (Astra M8).
pub(super) struct TerminalOutboxState {
    pub(super) worker_id: Option<u64>,
    pub(super) dirty: bool,
    pub(super) notify: Arc<Notify>,
    pub(super) handle: Option<JoinHandle<()>>,
}

impl Default for TerminalOutboxState {
    fn default() -> Self {
        TerminalOutboxState {
            worker_id: None,
            dirty: false,
            notify: Arc::new(Notify::new()),
            handle: None,
        }
    }
}

impl CarrierManager {
    /// Spawns one single-URL upload task under `then.scope()`, fencing completion inside `inner.lock()` (Astra H5 + Neon M1).
    fn spawn_upload(self: &Arc<Self>, inner: &Arc<Inner>, upload: Upload, then: UploadCompletion) {
        let scope = then.scope();
        let mgr = self.clone();
        let inner = inner.clone();
        let fut = async move {
            let (write_pk, put_sig) = sf::put_signature_bytes(&upload.write_sk, &upload.tag, &upload.wire);
            let res = mgr
                .put_signed_once(&inner, &upload.carrier_url, &upload.tag, &write_pk, &put_sig, upload.wire)
                .await;
            let token = match res {
                PutOutcome::Ok(tok) => Some(tok),
                _ => None,
            };
            if mgr.is_shutdown() {
                return;
            }
            then.apply(&inner, &mgr, &upload.carrier_url, token);
        };
        match scope {
            UploadScope::Group(gid) => self.spawn_group_task(gid, fut),
            UploadScope::Node => self.spawn_task(fut),
        }
    }

    /// Dispatches one `CarrierOp` produced by a committed `Step`.
    pub(crate) fn dispatch(self: &Arc<Self>, inner: &Arc<Inner>, op: CarrierOp) {
        if self.is_shutdown() {
            return;
        }
        match op {
            CarrierOp::EnsureOutboxWorker { gid, carrier_url } => {
                self.ensure_outbox_worker(inner, gid, carrier_url);
            }
            CarrierOp::NotifyOutboxWorkers(gid) => {
                self.notify_outbox_workers_for_group(&gid);
            }
            CarrierOp::AbortOutboxWorkers(gid) => {
                self.abort_outbox_workers(&gid);
            }
            CarrierOp::DrainTerminalOutbox => {
                self.drain_terminal_outbox(inner);
            }
            CarrierOp::Upload { upload, then } => {
                self.spawn_upload(inner, *upload, then);
            }
            CarrierOp::EvictPull { gid, position, targets } => {
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    mgr.run_evict_pull(&inner, gid_task, position, targets).await;
                });
            }
            CarrierOp::PullCurrent { gid } => {
                let mono_now = self.mono_ms();
                {
                    let mut pc = self.pull_current.lock().unwrap();
                    if pc.in_flight.contains(&gid) {
                        return;
                    }
                    if let Some(&(_, next_at)) = pc.cooldowns.get(&gid)
                        && mono_now < next_at
                    {
                        return;
                    }
                    pc.in_flight.insert(gid.clone());
                }
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    struct PullCurrentGuard {
                        mgr: Arc<CarrierManager>,
                        gid: Vec<u8>,
                    }
                    impl Drop for PullCurrentGuard {
                        fn drop(&mut self) {
                            if let Ok(mut pc) = self.mgr.pull_current.lock() {
                                pc.in_flight.remove(&self.gid);
                            }
                        }
                    }
                    let guard = PullCurrentGuard { mgr: mgr.clone(), gid: gid_task.clone() };
                    let swept = mgr.pull_current(&inner, &gid_task, lmk_carrier::PULL_TIMEOUT).await;
                    if !mgr.is_shutdown() {
                        let mut pc = mgr.pull_current.lock().unwrap();
                        if swept {
                            pc.cooldowns.remove(&gid_task);
                        } else {
                            let entry = pc.cooldowns.entry(gid_task).or_insert((0, 0));
                            *entry = advance_backoff(entry.0, mgr.mono_ms(), &PULL_CURRENT_COOLDOWN_MS);
                        }
                    }
                    drop(guard);
                });
            }
            CarrierOp::TargetedPull { gid, epoch, tag, outer_aead_key, carrier_url, from_cursor, gen_token, authors } => {
                let key = (gid.clone(), epoch);
                let mono_now = self.mono_ms();
                {
                    let mut tp = self.targeted_pulls.lock().unwrap();
                    if let Some(pending_slot) = tp.in_flight.get_mut(&key) {
                        // Already running for `(gid, epoch)`: merge earlier cursor & authors instead of dropping!
                        match pending_slot {
                            Some(pending) => pending.merge(from_cursor, gen_token, authors),
                            None => {
                                *pending_slot = Some(PendingTargetedPull {
                                    tag,
                                    outer_aead_key,
                                    carrier_url,
                                    from_cursor,
                                    gen_token,
                                    authors,
                                });
                            }
                        }
                        return;
                    }
                    if let Some(&(_, next_at)) = tp.cooldowns.get(&key)
                        && mono_now < next_at
                    {
                        return;
                    }
                    tp.in_flight.insert(key.clone(), None);
                }
                let initial = PendingTargetedPull { tag, outer_aead_key, carrier_url, from_cursor, gen_token, authors };
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    struct TargetedGuard {
                        mgr: Arc<CarrierManager>,
                        key: (Vec<u8>, u64),
                    }
                    impl Drop for TargetedGuard {
                        fn drop(&mut self) {
                            if let Ok(mut tp) = self.mgr.targeted_pulls.lock() {
                                tp.in_flight.remove(&self.key);
                            }
                        }
                    }
                    let _guard = TargetedGuard { mgr: mgr.clone(), key };
                    mgr.run_targeted_pull(&inner, gid_task, epoch, initial).await;
                });
            }
            CarrierOp::SyncSubscriptions => {
                self.sync_subscriptions(inner);
            }
            CarrierOp::ReadGroup(gid) => {
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    let _ = inner.read_group(&gid_task).await;
                });
            }
            CarrierOp::ForgetGroup(gid) => {
                self.abort_outbox_workers(&gid);
                if let Some(handles) = self.group_tasks.lock().unwrap().remove(&gid) {
                    for h in handles {
                        h.abort();
                    }
                }
                {
                    let mut w = self.wakeup.lock().unwrap();
                    w.in_flight.remove(&gid);
                    w.pending.remove(&gid);
                    w.cooldowns.retain(|(g, _), _| *g != gid);
                }
                {
                    let mut pc = self.pull_current.lock().unwrap();
                    pc.in_flight.remove(&gid);
                    pc.cooldowns.remove(&gid);
                }
                {
                    let mut tp = self.targeted_pulls.lock().unwrap();
                    tp.in_flight.retain(|(g, _), _| g != &gid);
                    tp.cooldowns.retain(|(g, _), _| g != &gid);
                }
                self.epoch_moved_verify_times.lock().unwrap().remove(&gid);
                self.sync_subscriptions(inner);
            }
        }
    }

    pub(crate) fn abort_outbox_workers(&self, gid: &[u8]) {
        let mut workers = self.outbox_workers.lock().unwrap();
        let keys: Vec<(Vec<u8>, String)> = workers
            .keys()
            .filter(|(g, _)| g.as_slice() == gid)
            .cloned()
            .collect();
        for key in keys {
            if let Some(w) = workers.remove(&key) {
                w.notify.notify_waiters();
                w.handle.abort();
            }
        }
    }

    pub(crate) fn notify_outbox_workers_for_group(&self, gid: &[u8]) {
        let workers = self.outbox_workers.lock().unwrap();
        for ((g, _), w) in workers.iter() {
            if g.as_slice() == gid {
                w.notify.notify_one();
            }
        }
    }

    pub(super) fn notify_outbox_workers_for_url(&self, url: &str) {
        let workers = self.outbox_workers.lock().unwrap();
        for ((_, u), w) in workers.iter() {
            if u == url {
                w.notify.notify_one();
            }
        }
    }

    pub(super) fn notify_terminal_outbox(&self) {
        self.terminal_outbox.lock().unwrap().notify.notify_one();
    }

    /// Ensures one SQLite-authoritative outbox worker exists for `(gid, carrier_url)`.
    /// Always selects the smallest `(epoch, seq)` row in SQLite for `(gid, carrier_url)`, preserving strict
    /// cross-epoch `(epoch, seq)` MLS generation order on the same URL.
    pub(crate) fn ensure_outbox_worker(self: &Arc<Self>, inner: &Arc<Inner>, gid: Vec<u8>, carrier_url: String) {
        if self.is_shutdown() {
            return;
        }
        let key = (gid.clone(), carrier_url.clone());
        let mut workers = self.outbox_workers.lock().unwrap();
        if self.is_shutdown() || self.spawns_blocked() {
            return;
        }
        if let Some(existing) = workers.get_mut(&key) {
            if !existing.handle.is_finished() {
                existing.dirty = true;
                existing.notify.notify_one();
                return;
            }
            workers.remove(&key);
        }
        let worker_id = NEXT_OUTBOX_WORKER_ID.fetch_add(1, Ordering::Relaxed);
        let notify = Arc::new(Notify::new());
        let mgr = self.clone();
        let inner = inner.clone();
        let notify_task = notify.clone();
        let gid_task = gid.clone();
        let url_task = carrier_url.clone();
        let handle = tokio::spawn(async move {
            mgr.outbox_worker_loop(inner, gid_task, url_task, worker_id, notify_task).await;
        });
        workers.insert(key, OutboxWorkerState { worker_id, dirty: false, notify, handle });
    }

    async fn outbox_worker_loop(
        self: Arc<Self>,
        inner: Arc<Inner>,
        gid: Vec<u8>,
        carrier_url: String,
        worker_id: u64,
        notify: Arc<Notify>,
    ) {
        let key = (gid.clone(), carrier_url.clone());
        struct WorkerGuard {
            mgr: Arc<CarrierManager>,
            key: (Vec<u8>, String),
            worker_id: u64,
        }
        impl Drop for WorkerGuard {
            fn drop(&mut self) {
                if let Ok(mut workers) = self.mgr.outbox_workers.lock()
                    && workers.get(&self.key).is_some_and(|w| w.worker_id == self.worker_id)
                {
                    workers.remove(&self.key);
                }
            }
        }
        let _guard = WorkerGuard { mgr: self.clone(), key: key.clone(), worker_id };
        let mut attempt: u32 = 0;
        let mut io_backoff = IoBackoff::default();
        let mut last_row_id: Option<(u64, u64)> = None;
        // Per-row `Tag`-scoped `507 StorageFull` backoff + store generation (`(epoch, seq) -> (retry_at_ms, token)`).
        // Scoped per attempted row AND store generation (never epoch-wide!) so one oversized 16 MiB refusal never
        // fails smaller queued rows in the same epoch without giving them their own PUT attempt, and a store wipe
        // immediately invalidates pre-wipe `507` decisions (Astra H5 + Opus L1).
        let mut row_tag_full_until: HashMap<(u64, u64), (u64, GenToken)> = HashMap::new();
        // Worker-local backoff for `Other`-scoped `507 StorageFull` (global disk / source cap; never triggers rotation).
        let mut other_full_until: u64 = 0;

        loop {
            if self.is_shutdown() {
                return;
            }
            // Honor SQLite I/O error backoff without shortening on ordinary notifications (Astra Low #1).
            let mono_now = self.mono_ms();
            if let Some(wait_ms) = io_backoff.wait_ms(mono_now) {
                sleep(Duration::from_millis(wait_ms)).await;
                continue;
            }

            // Select the FIRST actionable or upload-eligible row for `(gid, carrier_url)` (Opus N2 + N3 + Astra M1):
            // - Immediate fail-closed rows (stale epoch, a specific past-epoch row that already received `507 Tag` on
            //   the current store generation, dead old carrier) run first.
            // - Held pre-startup rows (while `!initial_head_checked`), held old-epoch rows (while `!at_head && !evict_waiting`),
            //   and individual rows currently backed off on `Tag`-scoped `507` are skipped instead of head-of-line
            //   blocking later eligible rows (fresh sends, smaller same-epoch rows, and post-rotation `e+1` rows upload
            //   immediately). Because fresh sends retire on `200 OK`, `MAX_OUTBOX_ITEMS` does NOT bound cumulative
            //   overtaking; instead we explicitly cap same-epoch overtaking past any pre-startup held row at
            //   `MAX_SAME_EPOCH_OVERTAKE = 400 < WINDOW = 500 < OpenMLS 1000` and request `self_rotate` so subsequent
            //   fresh sends move to `e + 1` rather than stranding the held row beyond OpenMLS's ratchet window
            //   (Opus L3 + Neon L2).
            enum RowAction {
                FailStale,
                FailPastTagFull(GenToken),
                FailDeadOldCarrier,
                Upload,
            }
            enum PeekOutcome {
                Exit,
                IoErr(anyhow::Error),
                Empty,
                Deferred {
                    wake_at: Option<u64>,
                    wait_for_head: bool,
                    request_self_rotate: bool,
                    applied_epoch: u64,
                },
                Row {
                    meta: Box<OutboxMeta>,
                    applied_epoch: u64,
                    action: RowAction,
                    request_self_rotate: bool,
                },
            }

            let epoch_gen = self.store_epoch_gen(&carrier_url);
            let dead_old_carrier = self
                .open_since(&carrier_url)
                .is_some_and(|opened| self.mono_ms().saturating_sub(opened) >= EVICT_WAIT_FAST_MS);

            let next_step = {
                let st = inner.read_state();
                let Some(g) = st.groups.get(&gid) else {
                    return;
                };
                if !g.mls.active() {
                    PeekOutcome::Exit
                } else {
                    let initial_head_checked = g.initial_head_checked;
                    let applied_epoch = g.mls.epoch();
                    let current_carrier_url = g.mls.carrier().to_owned();
                    let evict_waiting = g.evict.is_waiting();
                    let at_head = st.at_head(&gid)
                        && !st.logs.get(&g.rec.log.0).is_some_and(|l| l.behind_seen());
                    match st.provider.list_prefix(&outbox_meta_prefix(&gid)) {
                        Err(err) => PeekOutcome::IoErr(err),
                        Ok(rows) => {
                            // Drop any pre-wipe `507 Tag` entries immediately.
                            row_tag_full_until.retain(|_, (_, tok)| epoch_gen.still(tok));

                            let mut any_matching = false;
                            let mut present_rows: HashSet<(u64, u64)> = HashSet::new();
                            let mut earliest_held_in_epoch: HashMap<u64, u64> = HashMap::new();
                            let mut immediate_fail: Option<(OutboxMeta, RowAction)> = None;
                            let mut eligible_upload: Option<OutboxMeta> = None;
                            let mut wait_for_head = false;
                            let mut request_self_rotate = false;
                            let mut min_backoff_until: Option<u64> = None;

                            for (_, val) in rows {
                                let Ok(meta) = serde_json::from_slice::<OutboxMeta>(&val) else { continue };
                                if meta.carrier_url != carrier_url {
                                    continue;
                                }
                                any_matching = true;
                                let row_key = (meta.epoch, meta.seq);
                                present_rows.insert(row_key);

                                if immediate_fail.is_none() {
                                    if meta.epoch.saturating_add(1) < applied_epoch {
                                        immediate_fail = Some((meta, RowAction::FailStale));
                                        break;
                                    }
                                    if meta.epoch < applied_epoch
                                        && let Some(&(_, tag_full_tok)) = row_tag_full_until.get(&row_key)
                                    {
                                        // Only THIS exact row already got `507 Tag` on this store generation; other
                                        // untouched queued rows in `meta.epoch` still get their own PUT attempt!
                                        immediate_fail = Some((meta, RowAction::FailPastTagFull(tag_full_tok)));
                                        break;
                                    }
                                    if meta.carrier_url != current_carrier_url && dead_old_carrier {
                                        immediate_fail = Some((meta, RowAction::FailDeadOldCarrier));
                                        break;
                                    }
                                }
                                let is_pre_startup = meta.created_at < inner.started_at
                                    || st.pre_startup_outbox.contains(&(gid.clone(), meta.epoch, meta.seq));
                                if !initial_head_checked && is_pre_startup {
                                    earliest_held_in_epoch
                                        .entry(meta.epoch)
                                        .and_modify(|s| *s = (*s).min(meta.seq))
                                        .or_insert(meta.seq);
                                    wait_for_head = true;
                                    continue;
                                }
                                if eligible_upload.is_some() {
                                    continue;
                                }
                                // Bound same-epoch overtaking past a pre-startup held row well below OpenMLS's
                                // 1,000-generation window (Opus L3 + Neon L2); request `self_rotate` so fresh sends
                                // move to `e + 1`.
                                if let Some(&held_seq) = earliest_held_in_epoch.get(&meta.epoch)
                                    && meta.seq.saturating_sub(held_seq) >= MAX_SAME_EPOCH_OVERTAKE
                                {
                                    wait_for_head = true;
                                    if meta.epoch == applied_epoch {
                                        request_self_rotate = true;
                                    }
                                    continue;
                                }
                                if !at_head && !evict_waiting && meta.epoch < applied_epoch {
                                    wait_for_head = true;
                                    continue;
                                }
                                if let Some(&(until, _)) = row_tag_full_until.get(&row_key)
                                    && mono_now < until
                                {
                                    min_backoff_until = Some(min_backoff_until.map_or(until, |m| m.min(until)));
                                    continue;
                                }
                                if mono_now < other_full_until {
                                    min_backoff_until =
                                        Some(min_backoff_until.map_or(other_full_until, |m| m.min(other_full_until)));
                                    continue;
                                }
                                eligible_upload = Some(meta);
                            }

                            if immediate_fail.is_none() {
                                row_tag_full_until.retain(|row_key, _| present_rows.contains(row_key));
                            }

                            if let Some((meta, action)) = immediate_fail {
                                PeekOutcome::Row {
                                    meta: Box::new(meta),
                                    applied_epoch,
                                    action,
                                    request_self_rotate,
                                }
                            } else if let Some(meta) = eligible_upload {
                                PeekOutcome::Row {
                                    meta: Box::new(meta),
                                    applied_epoch,
                                    action: RowAction::Upload,
                                    request_self_rotate,
                                }
                            } else if !any_matching {
                                PeekOutcome::Empty
                            } else {
                                PeekOutcome::Deferred {
                                    wake_at: min_backoff_until,
                                    wait_for_head,
                                    request_self_rotate,
                                    applied_epoch,
                                }
                            }
                        }
                    }
                }
            };

            let (meta, applied_epoch, action) = match next_step {
                PeekOutcome::Exit => return,
                PeekOutcome::IoErr(err) => {
                    tracing::warn!("reading outbox_meta for {} failed: {err:#}", hex(&gid));
                    io_backoff.record_error(self.mono_ms());
                    continue;
                }
                PeekOutcome::Empty => {
                    io_backoff.reset();
                    // No more rows for `(gid, carrier_url)`: exit unless concurrently marked dirty.
                    let mut workers = self.outbox_workers.lock().unwrap();
                    if let Some(w) = workers.get_mut(&key)
                        && w.worker_id == worker_id
                    {
                        if w.dirty {
                            w.dirty = false;
                            continue;
                        }
                        workers.remove(&key);
                    }
                    return;
                }
                PeekOutcome::Deferred { wake_at, wait_for_head, request_self_rotate, applied_epoch } => {
                    if request_self_rotate {
                        trigger_self_rotate_fenced(&inner, &gid, applied_epoch, None);
                    }
                    let sleep_ms = match (wake_at, wait_for_head) {
                        (Some(at), true) => at.saturating_sub(self.mono_ms()).clamp(10, 500),
                        (Some(at), false) => at.saturating_sub(self.mono_ms()).clamp(10, OUTBOX_RETRY_MAX_MS),
                        (None, _) => 500,
                    };
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    tokio::select! {
                        _ = sleep(Duration::from_millis(sleep_ms)) => {}
                        _ = notified => {}
                    }
                    continue;
                }
                PeekOutcome::Row { meta, applied_epoch, action, request_self_rotate } => {
                    if request_self_rotate {
                        trigger_self_rotate_fenced(&inner, &gid, applied_epoch, None);
                    }
                    (meta, applied_epoch, action)
                }
            };

            if last_row_id != Some((meta.epoch, meta.seq)) {
                last_row_id = Some((meta.epoch, meta.seq));
                attempt = 0;
            }

            let fail_row_and_wake = |reason: &str, apply_leave_backoff: bool, precond: FailPrecondition|
             -> anyhow::Result<bool> {
                fail_outbox_row_checked(&inner, &gid, &meta, reason, apply_leave_backoff, precond)
            };

            // 1. Immediate fail-closed actions (stale epoch, past epoch with confirmed full tag, dead old carrier).
            match action {
                RowAction::FailStale => {
                    if let Err(err) = fail_row_and_wake("upload unconfirmed before epoch closed", false, FailPrecondition::None) {
                        tracing::warn!("failing stale outbox row for {} failed: {err:#}", hex(&gid));
                        io_backoff.record_error(self.mono_ms());
                        continue;
                    }
                    io_backoff.reset();
                    attempt = 0;
                    continue;
                }
                RowAction::FailPastTagFull(tag_full_tok) => {
                    if let Err(err) =
                        fail_row_and_wake("carrier tag full in past epoch", false, FailPrecondition::Settled(tag_full_tok))
                    {
                        tracing::warn!("failing tag-full past-epoch outbox row for {} failed: {err:#}", hex(&gid));
                        io_backoff.record_error(self.mono_ms());
                        continue;
                    }
                    row_tag_full_until.remove(&(meta.epoch, meta.seq));
                    io_backoff.reset();
                    attempt = 0;
                    continue;
                }
                RowAction::FailDeadOldCarrier => {
                    if let Err(err) = fail_row_and_wake(
                        "old carrier unreachable after failover",
                        false,
                        FailPrecondition::DeadOldCarrier,
                    ) {
                        tracing::warn!("failing dead-carrier outbox row for {} failed: {err:#}", hex(&gid));
                        io_backoff.record_error(self.mono_ms());
                        continue;
                    }
                    io_backoff.reset();
                    attempt = 0;
                    continue;
                }
                RowAction::Upload => {}
            }

            // 2. Load raw wire bytes from split `outbox_wire` keyspace (NEVER treat SQLite Err as missing payload!).
            let wire_res = {
                let st = inner.read_state();
                st.provider.get(&outbox_wire_key(&gid, meta.epoch, meta.seq))
            };
            let wire = match wire_res {
                Ok(Some(wire)) => wire,
                Ok(None) => {
                    // Truly missing wire blob: clean up dangling meta row.
                    if let Err(err) = fail_row_and_wake("outbox wire payload missing", false, FailPrecondition::None) {
                        tracing::warn!("failing dangling outbox row for {} failed: {err:#}", hex(&gid));
                        io_backoff.record_error(self.mono_ms());
                        continue;
                    }
                    io_backoff.reset();
                    attempt = 0;
                    continue;
                }
                Err(err) => {
                    tracing::warn!("reading outbox_wire for {} failed: {err:#}", hex(&gid));
                    io_backoff.record_error(self.mono_ms());
                    continue;
                }
            };

            // 3. Upload via `put_signed` (uses precomputed `write_pk` + `put_sig`, never stores `write_sk`).
            match self
                .put_signed_once(&inner, &carrier_url, &meta.tag, &meta.write_pk, &meta.put_sig, wire)
                .await
            {
                PutOutcome::Ok(token) => {
                    let mut fenced = false;
                    let retire_res = {
                        let mut st = inner.lock();
                        if !self.registry.fence_still_settled(&carrier_url, &token) {
                            // A store-epoch wipe OR concurrent hydration intervened before retirement: keep the row
                            // and retry exact wire bytes onto the settled store (Astra R7 M1)!
                            fenced = true;
                            Ok(false)
                        } else {
                            let res = st.retire_outbox_row_ok(&gid, meta.epoch, meta.seq, &meta.id);
                            if matches!(res, Ok(true)) {
                                if meta.is_control
                                    && meta.what == "leave"
                                    && let Some(g) = st.groups.get_mut(&gid)
                                {
                                    g.leave_reject_streak = 0;
                                    g.leave_retry_after = 0;
                                }
                                if let Some(g) = st.groups.get_mut(&gid)
                                    && g.evict.is_waiting()
                                {
                                    g.evict.record_healthy_url_if_waiting(&carrier_url);
                                    let _ = inner.advance_and_follow(&mut st, &gid);
                                }
                            }
                            res
                        }
                    };
                    if let Err(err) = retire_res {
                        tracing::warn!("retiring outbox row for {} failed: {err:#}", hex(&gid));
                        io_backoff.record_error(self.mono_ms());
                        continue;
                    }
                    if fenced {
                        if self.store_epoch_gen(&carrier_url).still(&token) {
                            let wait_ms = self.outbox_retry_wait_ms(&carrier_url, meta.epoch, meta.seq, attempt);
                            let notified = notify.notified();
                            tokio::select! {
                                _ = sleep(Duration::from_millis(wait_ms)) => {}
                                _ = notified => {}
                            }
                            attempt = attempt.saturating_add(1);
                        } else {
                            attempt = 0;
                        }
                        continue;
                    }
                    io_backoff.reset();
                    attempt = 0;
                    row_tag_full_until.remove(&(meta.epoch, meta.seq));
                    other_full_until = 0;
                }
                PutOutcome::SemanticRejected(reason) => {
                    if let Err(err) = fail_row_and_wake(
                        &format!("carrier rejected upload: {reason}"),
                        true,
                        FailPrecondition::None,
                    ) {
                        tracing::warn!("failing rejected outbox row for {} failed: {err:#}", hex(&gid));
                        io_backoff.record_error(self.mono_ms());
                        continue;
                    }
                    io_backoff.reset();
                    attempt = 0;
                }
                PutOutcome::AdmissionWait => {
                    if self.is_shutdown() {
                        return;
                    }
                    let wait_ms = self.outbox_retry_wait_ms(&carrier_url, meta.epoch, meta.seq, attempt);
                    let notified = notify.notified();
                    tokio::select! {
                        _ = sleep(Duration::from_millis(wait_ms)) => {}
                        _ = notified => {}
                    }
                }
                PutOutcome::StorageFull { scope, retry_after, token } => {
                    if self.is_shutdown() {
                        return;
                    }
                    let wait_ms = retry_after
                        .map(|d| d.as_millis().clamp(10, OUTBOX_RETRY_MAX_MS as u128) as u64)
                        .unwrap_or_else(|| self.outbox_retry_wait_ms(&carrier_url, meta.epoch, meta.seq, attempt));
                    match scope {
                        StorageFullScope::Tag => {
                            let epoch_gen = self.store_epoch_gen(&carrier_url);
                            if !epoch_gen.still(&token) {
                                // Delayed `507 Tag` from a store wiped while PUT was in flight: ignore completely so
                                // the replacement store gets a clean retry without failing the row or rotating (Opus L1).
                                continue;
                            }
                            let live_epoch = inner
                                .read_state()
                                .groups
                                .get(&gid)
                                .map_or(applied_epoch, |g| g.mls.epoch());
                            if meta.epoch < live_epoch {
                                // Only fail THIS attempted row in the past epoch — verifying `fence_still_settled`
                                // strictly INSIDE `inner.lock()` before deleting the row (Astra R4-4), while smaller
                                // queued rows in `meta.epoch` still get their own PUT attempt (Astra H5 + Opus L1).
                                match fail_row_and_wake(
                                    "carrier tag full in past epoch",
                                    false,
                                    FailPrecondition::Settled(token),
                                ) {
                                    Err(err) => {
                                        tracing::warn!(
                                            "failing past-epoch tag-full row for {} failed: {err:#}",
                                            hex(&gid)
                                        );
                                        io_backoff.record_error(self.mono_ms());
                                        continue;
                                    }
                                    Ok(false) => {
                                        row_tag_full_until.remove(&(meta.epoch, meta.seq));
                                        if epoch_gen.still(&token) {
                                            let notified = notify.notified();
                                            tokio::select! {
                                                _ = sleep(Duration::from_millis(wait_ms)) => {}
                                                _ = notified => {}
                                            }
                                            attempt = attempt.saturating_add(1);
                                        } else {
                                            attempt = 0;
                                        }
                                        continue;
                                    }
                                    Ok(true) => {
                                        row_tag_full_until.remove(&(meta.epoch, meta.seq));
                                        io_backoff.reset();
                                        attempt = 0;
                                    }
                                }
                            } else if trigger_self_rotate_fenced(
                                &inner,
                                &gid,
                                meta.epoch,
                                Some((&carrier_url, &token)),
                            ) {
                                // Current epoch tag rejected THIS row on a settled store: back off ONLY `(meta.epoch, meta.seq)`
                                // fenced by `token` so smaller rows in the same epoch and post-rotation `e+1` rows upload
                                // immediately, and trigger self-rotation!
                                row_tag_full_until
                                    .insert((meta.epoch, meta.seq), (self.mono_ms().saturating_add(wait_ms), token));
                                attempt = attempt.saturating_add(1);
                            } else {
                                // Store is hydrating or wiped before self-rotation could be armed: never set
                                // `self_rotate` or cache `row_tag_full_until`. Keep normal backoff while hydrating,
                                // or retry cleanly if wiped.
                                row_tag_full_until.remove(&(meta.epoch, meta.seq));
                                if epoch_gen.still(&token) {
                                    let notified = notify.notified();
                                    tokio::select! {
                                        _ = sleep(Duration::from_millis(wait_ms)) => {}
                                        _ = notified => {}
                                    }
                                    attempt = attempt.saturating_add(1);
                                } else {
                                    attempt = 0;
                                }
                                continue;
                            }
                        }
                        StorageFullScope::Other => {
                            // Source cap / global disk 507: NEVER trigger epoch-churn rotation; honor `retry_after`
                            // locally without touching URL-wide `rate_limited_until` (Opus N2).
                            other_full_until = self.mono_ms().saturating_add(wait_ms);
                            attempt = attempt.saturating_add(1);
                        }
                    }
                }
                PutOutcome::Retry => {
                    if self.is_shutdown() {
                        return;
                    }
                    let wait_ms = self.outbox_retry_wait_ms(&carrier_url, meta.epoch, meta.seq, attempt);
                    attempt = attempt.saturating_add(1);
                    let notified = notify.notified();
                    tokio::select! {
                        _ = sleep(Duration::from_millis(wait_ms)) => {}
                        _ = notified => {}
                    }
                }
            }
        }
    }

    /// Spawns (or wakes) the single-flight node-scoped worker draining `node/terminal_outbox/*`.
    /// Survives `ForgetGroup` and crashes; dispatches concurrently across destinations while preserving per-destination
    /// predecessor order and reserving dispatch slots for unattempted `Control::Leave` rows (Astra H11 + M8).
    pub(crate) fn drain_terminal_outbox(self: &Arc<Self>, inner: &Arc<Inner>) {
        if self.is_shutdown() {
            return;
        }
        let mut term = self.terminal_outbox.lock().unwrap();
        if self.is_shutdown() || self.spawns_blocked() {
            return;
        }
        if term.worker_id.is_some() && term.handle.as_ref().is_some_and(|h| !h.is_finished()) {
            term.dirty = true;
            term.notify.notify_one();
            return;
        }
        let worker_id = NEXT_OUTBOX_WORKER_ID.fetch_add(1, Ordering::Relaxed);
        term.worker_id = Some(worker_id);
        term.dirty = false;
        let notify = term.notify.clone();
        let mgr = self.clone();
        let inner = inner.clone();
        term.handle = Some(tokio::spawn(async move {
            mgr.terminal_outbox_loop(inner, worker_id, notify).await;
        }));
    }

    fn record_terminal_io_err(&self, io_backoff: &mut IoBackoff) {
        #[cfg(test)]
        self.terminal_io_errors.fetch_add(1, Ordering::SeqCst);
        io_backoff.record_error(self.mono_ms());
    }

    async fn terminal_outbox_loop(self: Arc<Self>, inner: Arc<Inner>, worker_id: u64, notify: Arc<Notify>) {
        struct TermGuard {
            mgr: Arc<CarrierManager>,
            worker_id: u64,
        }
        impl Drop for TermGuard {
            fn drop(&mut self) {
                if let Ok(mut term) = self.mgr.terminal_outbox.lock()
                    && term.worker_id == Some(self.worker_id)
                {
                    term.worker_id = None;
                    term.handle = None;
                }
            }
        }
        struct LiveTermRow {
            row_id: Vec<u8>,
            meta: TerminalOutboxMeta,
            batch: u64,
            ready_at: u64,
            effective_reserve_at: u64,
        }
        struct TermTaskDone {
            url: String,
            row_id: Vec<u8>,
            io_err: bool,
            progressed: bool,
        }

        let delete_rows = |rows: &[(Vec<u8>, Option<Vec<u8>>)]| -> anyhow::Result<()> {
            let mut st = inner.lock();
            st.quiet = true;
            let sp = st.provider.begin_savepoint()?;
            let res = (|| -> anyhow::Result<()> {
                for (raw_key, parsed_id) in rows {
                    st.provider.delete(raw_key)?;
                    if let Some(id) = parsed_id {
                        st.provider.delete(&terminal_outbox_wire_key(id))?;
                    }
                }
                Ok(())
            })();
            resolve_savepoint(sp, "deleting terminal outbox rows", res)?;
            st.scrub = true;
            Ok(())
        };

        let _guard = TermGuard { mgr: self.clone(), worker_id };
        let mut io_backoff = IoBackoff::default();
        let mut in_flight: JoinSet<TermTaskDone> = JoinSet::new();
        let mut in_flight_urls: HashSet<String> = HashSet::new();
        let mut in_flight_rows: HashSet<Vec<u8>> = HashSet::new();

        let apply_done = |done: TermTaskDone,
                          in_flight_urls: &mut HashSet<String>,
                          in_flight_rows: &mut HashSet<Vec<u8>>,
                          io_backoff: &mut IoBackoff| {
            in_flight_urls.remove(&done.url);
            in_flight_rows.remove(&done.row_id);
            if done.io_err {
                self.record_terminal_io_err(io_backoff);
            } else if done.progressed {
                io_backoff.reset();
            }
        };

        loop {
            if self.is_shutdown() {
                in_flight.abort_all();
                return;
            }
            // Drain any already-completed destination tasks without blocking.
            while let Some(res) = in_flight.try_join_next() {
                if let Ok(done) = res {
                    apply_done(done, &mut in_flight_urls, &mut in_flight_rows, &mut io_backoff);
                }
            }
            // Honor SQLite I/O backoff without shortening on ordinary notifications (Astra Low #1, N-M1 monotonic).
            let mono_now = self.mono_ms();
            if let Some(wait_ms) = io_backoff.wait_ms(mono_now) {
                let wait = Duration::from_millis(wait_ms);
                if in_flight.is_empty() {
                    sleep(wait).await;
                } else {
                    tokio::select! {
                        Some(res) = in_flight.join_next() => {
                            if let Ok(done) = res {
                                apply_done(done, &mut in_flight_urls, &mut in_flight_rows, &mut io_backoff);
                            }
                        }
                        _ = sleep(wait) => {}
                    }
                }
                continue;
            }

            let scan_res = {
                let st = inner.read_state();
                st.provider.list_prefix(terminal_outbox_prefix())
            };
            let rows = match scan_res {
                Ok(rows) => rows,
                Err(err) => {
                    tracing::warn!("reading terminal_outbox failed: {err:#}");
                    self.record_terminal_io_err(&mut io_backoff);
                    tokio::task::yield_now().await;
                    continue;
                }
            };
            if rows.is_empty() {
                if !in_flight.is_empty() {
                    if let Some(Ok(done)) = in_flight.join_next().await {
                        apply_done(done, &mut in_flight_urls, &mut in_flight_rows, &mut io_backoff);
                    }
                    continue;
                }
                io_backoff.reset();
                let mut term = self.terminal_outbox.lock().unwrap();
                if term.worker_id == Some(worker_id) {
                    if term.dirty {
                        term.dirty = false;
                        continue;
                    }
                    term.worker_id = None;
                    term.handle = None;
                }
                return;
            }

            let now_ms = now();
            let mut to_drop: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
            let mut live: Vec<LiveTermRow> = Vec::new();
            for (raw_key, val) in rows {
                let Some(row_id) = parse_terminal_outbox_key(&raw_key) else {
                    to_drop.push((raw_key, None));
                    continue;
                };
                if in_flight_rows.contains(&row_id) {
                    // Still include in `live`? No — its `carrier_url` is already in `in_flight_urls`, so no second
                    // row for the same destination can be dispatched while it runs.
                    continue;
                }
                let Ok(meta) = serde_json::from_slice::<TerminalOutboxMeta>(&val) else {
                    to_drop.push((raw_key, Some(row_id)));
                    continue;
                };
                if now_ms >= meta.expires_at {
                    to_drop.push((raw_key, Some(row_id)));
                    continue;
                }
                let batch = if meta.batch != 0 {
                    meta.batch
                } else if row_id.len() >= 8 {
                    u64::from_be_bytes(row_id[..8].try_into().unwrap())
                } else {
                    0
                };
                let url_wait = self.next_open_wait(&meta.carrier_url).unwrap_or(0);
                let ready_at = meta.next_attempt_at.max(now_ms.saturating_add(url_wait));
                let effective_reserve_at = if meta.leave_reserve_at > 0 {
                    meta.leave_reserve_at
                } else {
                    meta.expires_at.saturating_sub(TERMINAL_LEAVE_RESERVE_MS)
                };
                live.push(LiveTermRow { row_id, meta, batch, ready_at, effective_reserve_at });
            }

            if !to_drop.is_empty() {
                if let Err(err) = delete_rows(&to_drop) {
                    tracing::warn!("cleaning expired terminal_outbox rows failed: {err:#}");
                    self.record_terminal_io_err(&mut io_backoff);
                    tokio::task::yield_now().await;
                    continue;
                }
                io_backoff.reset();
            }

            // Spawn bounded concurrent per-destination tasks (at most 1 in-flight per destination URL to preserve
            // predecessor order within a destination; slots 4..8 reserved for unattempted / tail-window Leaves).
            let mut had_sqlite_err = false;
            while in_flight.len() < TERMINAL_MAX_CONCURRENT_TOTAL {
                let leave_reserve_slot_only = in_flight.len() >= TERMINAL_MAX_CONCURRENT_GENERAL;
                let eligible_url = |r: &LiveTermRow| !in_flight_urls.contains(&r.meta.carrier_url);
                let blocked_pred = |i: usize, r: &LiveTermRow| {
                    // Neon L1: do NOT filter by `p.ready_at <= now_ms` so a same-batch, same-URL predecessor gets
                    // its intended 2 attempts (`attempt < 2`) before Leave jumps ahead outside the tail reserve window.
                    live[..i].iter().any(|p| {
                        !p.meta.is_leave
                            && p.batch == r.batch
                            && p.meta.carrier_url == r.meta.carrier_url
                            && p.meta.attempt < 2
                    })
                };

                let chosen_idx = live
                    .iter()
                    .position(|r| {
                        eligible_url(r)
                            && r.ready_at <= now_ms
                            && r.meta.is_leave
                            && now_ms >= r.effective_reserve_at
                            && r.meta.attempt == 0
                    })
                    .or_else(|| {
                        live.iter().position(|r| {
                            eligible_url(r)
                                && r.ready_at <= now_ms
                                && r.meta.is_leave
                                && now_ms >= r.effective_reserve_at
                        })
                    })
                    .or_else(|| {
                        live.iter().enumerate().find_map(|(i, r)| {
                            (eligible_url(r)
                                && r.ready_at <= now_ms
                                && r.meta.is_leave
                                && r.meta.attempt == 0
                                && !blocked_pred(i, r))
                            .then_some(i)
                        })
                    })
                    .or_else(|| {
                        if leave_reserve_slot_only {
                            return None;
                        }
                        live.iter().enumerate().find_map(|(i, r)| {
                            (eligible_url(r)
                                && r.ready_at <= now_ms
                                && r.meta.is_leave
                                && !blocked_pred(i, r))
                            .then_some(i)
                        })
                    })
                    .or_else(|| {
                        if leave_reserve_slot_only {
                            return None;
                        }
                        // Never pick a Leave here: Leaves are governed strictly by the predecessor-ordered and
                        // tail-reserve arms above (Neon L1).
                        live.iter().position(|r| eligible_url(r) && r.ready_at <= now_ms && !r.meta.is_leave)
                    });

                let Some(idx) = chosen_idx else {
                    break;
                };
                let LiveTermRow { row_id, mut meta, .. } = live.remove(idx);
                let wire_res = {
                    let st = inner.read_state();
                    st.provider.get(&terminal_outbox_wire_key(&row_id))
                };
                let wire = match wire_res {
                    Ok(Some(wire)) => wire,
                    Ok(None) => {
                        if let Err(err) = delete_rows(&[(terminal_outbox_key(&row_id), None)]) {
                            tracing::warn!("cleaning dangling terminal_outbox row failed: {err:#}");
                            self.record_terminal_io_err(&mut io_backoff);
                            had_sqlite_err = true;
                            break;
                        }
                        io_backoff.reset();
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!("reading terminal_outbox_wire failed: {err:#}");
                        self.record_terminal_io_err(&mut io_backoff);
                        had_sqlite_err = true;
                        break;
                    }
                };

                let dest_url = meta.carrier_url.clone();
                in_flight_urls.insert(dest_url.clone());
                in_flight_rows.insert(row_id.clone());

                let mgr = self.clone();
                let inner_task = inner.clone();
                in_flight.spawn(async move {
                    let mut idx_seed = 0u64;
                    for b in row_id.iter().take(8) {
                        idx_seed = (idx_seed << 8) | u64::from(*b);
                    }
                    let outcome = mgr
                        .put_signed_once(&inner_task, &meta.carrier_url, &meta.tag, &meta.write_pk, &meta.put_sig, wire)
                        .await;
                    if mgr.is_shutdown() {
                        return TermTaskDone { url: dest_url, row_id, io_err: false, progressed: false };
                    }
                    match outcome {
                        PutOutcome::Ok(token) => {
                            let retire_res = {
                                let mut st = inner_task.lock();
                                st.quiet = true;
                                if !mgr.registry.fence_still_settled(&meta.carrier_url, &token) {
                                    Ok(false)
                                } else {
                                    let out = {
                                        let sp = st.provider.begin_savepoint();
                                        match sp {
                                            Ok(sp) => {
                                                let res = (|| -> anyhow::Result<bool> {
                                                    st.provider.delete(&terminal_outbox_key(&row_id))?;
                                                    st.provider.delete(&terminal_outbox_wire_key(&row_id))?;
                                                    Ok(true)
                                                })();
                                                resolve_savepoint(sp, "retiring terminal outbox row", res)
                                            }
                                            Err(err) => Err(err),
                                        }
                                    };
                                    if matches!(out, Ok(true)) {
                                        st.scrub = true;
                                    }
                                    out
                                }
                            };
                            match retire_res {
                                Ok(progressed) => TermTaskDone { url: dest_url, row_id, io_err: false, progressed },
                                Err(err) => {
                                    tracing::warn!("retiring terminal_outbox row failed: {err:#}");
                                    TermTaskDone { url: dest_url, row_id, io_err: true, progressed: false }
                                }
                            }
                        }
                        PutOutcome::SemanticRejected(_) => {
                            let del_res = {
                                let mut st = inner_task.lock();
                                st.quiet = true;
                                let out = {
                                    let sp = st.provider.begin_savepoint();
                                    match sp {
                                        Ok(sp) => {
                                            let res = (|| -> anyhow::Result<()> {
                                                st.provider.delete(&terminal_outbox_key(&row_id))?;
                                                st.provider.delete(&terminal_outbox_wire_key(&row_id))?;
                                                Ok(())
                                            })();
                                            resolve_savepoint(sp, "deleting rejected terminal outbox row", res)
                                        }
                                        Err(err) => Err(err),
                                    }
                                };
                                if out.is_ok() {
                                    st.scrub = true;
                                }
                                out
                            };
                            match del_res {
                                Ok(()) => TermTaskDone { url: dest_url, row_id, io_err: false, progressed: true },
                                Err(err) => {
                                    tracing::warn!("deleting rejected terminal_outbox row failed: {err:#}");
                                    TermTaskDone { url: dest_url, row_id, io_err: true, progressed: false }
                                }
                            }
                        }
                        PutOutcome::AdmissionWait | PutOutcome::Retry | PutOutcome::StorageFull { .. } => {
                            let wait_ms = match outcome {
                                PutOutcome::StorageFull { retry_after: Some(d), .. } => {
                                    d.as_millis().clamp(10, OUTBOX_RETRY_MAX_MS as u128) as u64
                                }
                                _ => mgr.outbox_retry_wait_ms(&meta.carrier_url, 0, idx_seed, meta.attempt),
                            };
                            meta.attempt = meta.attempt.saturating_add(1);
                            meta.next_attempt_at = now().saturating_add(wait_ms);
                            let save_res = {
                                let mut st = inner_task.lock();
                                st.quiet = true;
                                let key = terminal_outbox_key(&row_id);
                                match st.provider.get(&key) {
                                    Ok(Some(_)) => put(&st.provider, &key, &meta),
                                    Ok(None) => Ok(()),
                                    Err(err) => Err(err),
                                }
                            };
                            match save_res {
                                Ok(()) => TermTaskDone { url: dest_url, row_id, io_err: false, progressed: true },
                                Err(err) => {
                                    tracing::warn!("persisting terminal_outbox retry backoff failed: {err:#}");
                                    TermTaskDone { url: dest_url, row_id, io_err: true, progressed: false }
                                }
                            }
                        }
                    }
                });
            }

            if had_sqlite_err {
                tokio::task::yield_now().await;
                continue;
            }

            // Compute next future wakeup for remaining non-in-flight live rows (never schedule a 1 ms spin for rows
            // that are already ready and only waiting on a general slot or blocked by a same-batch predecessor).
            let now_after_spawn = now();
            let mut wake_at: Option<u64> = None;
            for (i, r) in live.iter().enumerate() {
                if in_flight_urls.contains(&r.meta.carrier_url) {
                    continue;
                }
                let mut bump = |at: u64| {
                    if at > now_after_spawn {
                        wake_at = Some(wake_at.map_or(at, |cur| cur.min(at)));
                    }
                };
                bump(r.meta.expires_at);
                if r.ready_at > now_after_spawn {
                    bump(r.ready_at);
                }
                let pred_blocked = r.meta.is_leave
                    && live[..i].iter().any(|p| {
                        !p.meta.is_leave
                            && p.batch == r.batch
                            && p.meta.carrier_url == r.meta.carrier_url
                            && p.meta.attempt < 2
                    });
                if pred_blocked && r.effective_reserve_at > now_after_spawn {
                    bump(r.effective_reserve_at);
                }
            }
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if in_flight.is_empty() {
                let sleep_ms = wake_at
                    .map(|at| at.saturating_sub(now()).clamp(1, OUTBOX_RETRY_MAX_MS))
                    .unwrap_or(1_000);
                tokio::select! {
                    _ = sleep(Duration::from_millis(sleep_ms)) => {}
                    _ = notified => {}
                }
            } else if let Some(at) = wake_at {
                let sleep_ms = at.saturating_sub(now()).clamp(1, OUTBOX_RETRY_MAX_MS);
                tokio::select! {
                    Some(res) = in_flight.join_next() => {
                        if let Ok(done) = res {
                            apply_done(done, &mut in_flight_urls, &mut in_flight_rows, &mut io_backoff);
                        }
                    }
                    _ = sleep(Duration::from_millis(sleep_ms)) => {}
                    _ = notified => {}
                }
            } else {
                tokio::select! {
                    Some(res) = in_flight.join_next() => {
                        if let Ok(done) = res {
                            apply_done(done, &mut in_flight_urls, &mut in_flight_rows, &mut io_backoff);
                        }
                    }
                    _ = notified => {}
                }
            }
        }
    }

    /// Computes bounded decorrelated retry sleep (`[250 ms, 60 s]`) for an outbox upload: honors `next_open_wait(url)`
    /// with positive jitter when `url` is backed off, or bounded exponential backoff (`250 ms * 2^attempt ± 15%`).
    fn outbox_retry_wait_ms(&self, url: &str, epoch: u64, seq: u64, attempt: u32) -> u64 {
        let mono_now = self.mono_ms();
        let seed = mono_now ^ epoch ^ seq ^ u64::from(attempt);
        if let Some(wait) = self.next_open_wait(url) {
            let mix = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (seed >> 30);
            let extra = mix % (wait / 10).max(50);
            wait.saturating_add(extra).clamp(OUTBOX_RETRY_MIN_MS, OUTBOX_RETRY_MAX_MS)
        } else {
            let base = OUTBOX_RETRY_MIN_MS.saturating_mul(1u64 << attempt.min(8));
            jitter_ms(base, seed).clamp(OUTBOX_RETRY_MIN_MS, OUTBOX_RETRY_MAX_MS)
        }
    }

    /// Executes one single-URL `EnvelopeCarrier::put_signed` call under circuit-breaker / `Retry-After` admission
    /// and fenced against `StoreEpochGen` so a store-epoch wipe during PUT never retires an outbox row.
    pub(super) async fn put_signed_once(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        tag: &[u8; 32],
        write_pk: &[u8; 32],
        put_sig: &[u8; 64],
        wire: Vec<u8>,
    ) -> PutOutcome {
        if self.is_shutdown() {
            return PutOutcome::Retry;
        }
        let epoch_gen = self.store_epoch_gen(url);
        let Some(token) = epoch_gen.token() else {
            return PutOutcome::AdmissionWait;
        };
        let Some(_attempt) = self.try_acquire_attempt(url) else {
            return PutOutcome::AdmissionWait;
        };
        let carrier = match self.get_carrier(url) {
            Ok(c) => c,
            Err(err) => {
                tracing::debug!("carrier handle for {url} failed: {err:#}");
                self.record_error(inner, url, &CarrierError::Transport(format!("{err:#}")));
                return PutOutcome::Retry;
            }
        };
        match carrier.put_signed(tag, write_pk, put_sig, wire).await {
            Ok(store_epoch) => {
                let completion = self.complete_carrier_success(inner, url, store_epoch, token);
                if completion.hydration_failed {
                    PutOutcome::Retry
                } else {
                    PutOutcome::Ok(token)
                }
            }
            Err(err) => {
                tracing::debug!("carrier put to {url} failed: {err}");
                self.record_error(inner, url, &err);
                if is_semantic_put_rejection(&err) {
                    PutOutcome::SemanticRejected(err.to_string())
                } else if let CarrierError::StorageFull { scope, retry_after } = err {
                    PutOutcome::StorageFull { scope, retry_after, token }
                } else {
                    PutOutcome::Retry
                }
            }
        }
    }
}

const LEAVE_REJECT_LADDER_MS: [u64; 6] = [0, 1_000, 2_000, 5_000, 15_000, 60_000];

/// Arms `g.self_rotate = true` and wakes `Work::Duties` under `inner.lock()` iff `g.mls.epoch() == rotate_epoch`
/// and any optional store-epoch generation fence `(&carrier_url, &token)` is still settled (`fence_still_settled`
/// checked strictly INSIDE `inner.lock()`). Returns `false` iff the fence was rejected (hydrating or wiped).
pub(super) fn trigger_self_rotate_fenced(
    inner: &Arc<Inner>,
    gid: &[u8],
    rotate_epoch: u64,
    fence: Option<(&str, &GenToken)>,
) -> bool {
    let mut st = inner.lock();
    if let Some((url, tok)) = fence
        && !inner.carrier.registry.fence_still_settled(url, tok)
    {
        st.quiet = true;
        return false;
    }
    if let Some(g) = st.groups.get_mut(gid)
        && g.mls.epoch() == rotate_epoch
        && !g.self_rotate
    {
        g.self_rotate = true;
        inner.work.send(Work::Duties(gid.to_vec())).ok();
    } else {
        st.quiet = true;
    }
    true
}

/// Precondition verified strictly inside `inner.lock()` before destructively failing an outbox row.
pub(super) enum FailPrecondition {
    None,
    /// Store-epoch generation `GenToken` must still be settled on `meta.carrier_url` (Astra R4-4).
    Settled(GenToken),
    /// `meta.carrier_url` must still differ from the group's current carrier AND its breaker must still have
    /// been open for at least `EVICT_WAIT_FAST_MS` (prevents failing a row after concurrent breaker recovery).
    DeadOldCarrier,
}

#[cfg(test)]
pub(super) fn fail_outbox_row_fenced(
    inner: &Arc<Inner>,
    gid: &[u8],
    meta: &OutboxMeta,
    reason: &str,
    apply_leave_backoff: bool,
    fence: Option<GenToken>,
) -> anyhow::Result<bool> {
    let precond = match fence {
        Some(tok) => FailPrecondition::Settled(tok),
        None => FailPrecondition::None,
    };
    fail_outbox_row_checked(inner, gid, meta, reason, apply_leave_backoff, precond)
}

/// Fails an outbox row under `inner.lock()`, checking `precond` strictly INSIDE `inner.lock()` before deleting
/// the row so concurrent wipes or breaker recovery preserve the row cleanly. Returns `Ok(true)` iff failed.
pub(super) fn fail_outbox_row_checked(
    inner: &Arc<Inner>,
    gid: &[u8],
    meta: &OutboxMeta,
    reason: &str,
    apply_leave_backoff: bool,
    precond: FailPrecondition,
) -> anyhow::Result<bool> {
    let mut st = inner.lock();
    match precond {
        FailPrecondition::None => {}
        FailPrecondition::Settled(tok) => {
            if !inner.carrier.registry.fence_still_settled(&meta.carrier_url, &tok) {
                st.quiet = true;
                return Ok(false);
            }
        }
        FailPrecondition::DeadOldCarrier => {
            let still_dead_old = st
                .groups
                .get(gid)
                .is_some_and(|g| g.mls.carrier() != meta.carrier_url)
                && inner
                    .carrier
                    .open_since(&meta.carrier_url)
                    .is_some_and(|opened| st.mono_ms().saturating_sub(opened) >= EVICT_WAIT_FAST_MS);
            if !still_dead_old {
                st.quiet = true;
                return Ok(false);
            }
        }
    }
    let mono_now = st.mono_ms();
    let (failed_id, wake_duties) = st.fail_outbox_row(gid, meta.epoch, meta.seq, Some(&meta.id), reason)?;
    if wake_duties {
        if apply_leave_backoff {
            if let Some(g) = st.groups.get_mut(gid) {
                g.leave_reject_streak = g.leave_reject_streak.saturating_add(1);
                let idx = (g.leave_reject_streak.saturating_sub(1) as usize).min(LEAVE_REJECT_LADDER_MS.len() - 1);
                let wait_ms = LEAVE_REJECT_LADDER_MS[idx];
                if wait_ms == 0 {
                    g.leave_retry_after = 0;
                    inner.work.send(Work::Duties(gid.to_vec())).ok();
                } else {
                    g.leave_retry_after = mono_now.saturating_add(wait_ms);
                    inner.time(gid, crate::now().saturating_add(wait_ms));
                }
            }
        } else {
            inner.work.send(Work::Duties(gid.to_vec())).ok();
        }
    }
    if st.groups.get(gid).is_some_and(|g| g.evict.is_waiting()) {
        let _ = inner.advance_and_follow(&mut st, gid);
    }
    Ok(failed_id.is_some())
}
