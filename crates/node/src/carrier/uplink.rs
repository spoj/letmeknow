//! Typed outbox retry lanes (`Backoff`, `OutboxLane`, `IntroLane`), unified single-URL outbound carrier operations
//! (`Upload`, `UploadCompletion`, `UploadScope`, `CarrierOp`), SQLite-authoritative `(gid, carrier_url)` outbox
//! workers, durable group-independent `node/terminal_outbox/*` drainer, and single-URL `put_signed_once`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lmk_carrier::CarrierError;
use lmk_proto::sf;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::sleep;

use super::keys::{
    outbox_meta_key, outbox_meta_prefix, outbox_wire_key, parse_terminal_outbox_key,
    terminal_outbox_key, terminal_outbox_prefix, terminal_outbox_wire_key,
};
use super::sweep::EvictTarget;
use super::{CarrierManager, PULL_CURRENT_COOLDOWN_MS, jitter_ms};
use crate::reading::EVICT_WAIT_FAST_MS;
use crate::sending::{OutboxMeta, TerminalOutboxMeta};
use crate::{Inner, Work, now};

const OUTBOX_RETRY_MIN_MS: u64 = 250;
const OUTBOX_RETRY_MAX_MS: u64 = 60_000;
const TERMINAL_UPLOAD_ATTEMPTS: u32 = 8;

static NEXT_OUTBOX_WORKER_ID: AtomicU64 = AtomicU64::new(1);

/// Outcome of a single-URL carrier PUT (`put_signed_once`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PutOutcome {
    /// Carrier returned `200 OK` with verified `seq > 0` and matching `sha256`.
    Ok,
    /// Skipped by local breaker / `Retry-After` admission (no RPC attempted).
    AdmissionWait,
    /// Transient / non-semantic failure (`404`/`405`/`401`/`403`/`408`/`429`/`5xx`/transport/timeout): keep and retry.
    Retry,
    /// Carrier returned `507 Insufficient Storage` (retryable; repeated on current epoch triggers rotation).
    StorageFull,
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
            UploadCompletion::JoinRequest { .. } => UploadScope::Node,
            UploadCompletion::Intro { gid }
            | UploadCompletion::EpochMoved { gid, .. }
            | UploadCompletion::JoinResponse { gid, .. } => UploadScope::Group(gid.clone()),
        }
    }

    fn apply(self, inner: &Arc<Inner>, ok: bool) {
        match self {
            UploadCompletion::JoinResponse { admitting_epoch: None, .. } => {}
            UploadCompletion::Intro { gid } => {
                let mut st = inner.lock();
                let now_ms = st.tick();
                st.finish_intro_upload(&gid, ok, now_ms);
            }
            UploadCompletion::EpochMoved { gid, ending_epoch } => {
                let mut st = inner.lock();
                let now_ms = st.tick();
                st.finish_epoch_moved_upload(&gid, ending_epoch, ok, now_ms);
            }
            UploadCompletion::JoinRequest { secret_hash } => {
                let mut st = inner.lock();
                let now_ms = st.tick();
                st.finish_join_request_upload(secret_hash, ok, now_ms);
            }
            UploadCompletion::JoinResponse { gid, admitting_epoch: Some(epoch) } => {
                let mut st = inner.lock();
                let now_ms = st.tick();
                st.finish_join_response_upload(&gid, epoch, ok, now_ms);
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
    /// Targeted pull from `from_cursor` to recover an author's overflow-dropped `SavedUnopened` suffix without
    /// regressing the shared `durable_cursor`.
    TargetedPull {
        gid: Vec<u8>,
        epoch: u64,
        tag: [u8; 32],
        outer_aead_key: [u8; 32],
        carrier_url: String,
        from_cursor: u64,
    },
    SyncSubscriptions,
    ForgetGroup(Vec<u8>),
}

/// Live worker entry for one `(gid, carrier_url)` SQLite-authoritative outbox queue.
pub(super) struct OutboxWorkerState {
    pub(super) worker_id: u64,
    pub(super) dirty: bool,
    pub(super) notify: Arc<Notify>,
    pub(super) handle: JoinHandle<()>,
}

/// Single-flight node-scoped worker draining `node/terminal_outbox/*`.
pub(super) struct TerminalOutboxState {
    pub(super) running: bool,
    pub(super) dirty: bool,
    pub(super) notify: Arc<Notify>,
    pub(super) handle: Option<JoinHandle<()>>,
}

impl Default for TerminalOutboxState {
    fn default() -> Self {
        TerminalOutboxState {
            running: false,
            dirty: false,
            notify: Arc::new(Notify::new()),
            handle: None,
        }
    }
}

impl CarrierManager {
    /// Spawns one single-URL upload task under `then.scope()`.
    fn spawn_upload(self: &Arc<Self>, inner: &Arc<Inner>, upload: Upload, then: UploadCompletion) {
        let scope = then.scope();
        let mgr = self.clone();
        let inner = inner.clone();
        let fut = async move {
            let (write_pk, put_sig) = sf::put_signature_bytes(&upload.write_sk, &upload.tag, &upload.wire);
            let ok = mgr
                .put_signed_once(&inner, &upload.carrier_url, &upload.tag, &write_pk, &put_sig, upload.wire)
                .await
                == PutOutcome::Ok;
            if mgr.is_shutdown() {
                return;
            }
            then.apply(&inner, ok);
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
                let now_ms = now();
                {
                    let mut pc = self.pull_current.lock().unwrap();
                    if pc.in_flight.contains(&gid) {
                        return;
                    }
                    if let Some(&(_, next_at)) = pc.cooldowns.get(&gid)
                        && now_ms < next_at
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
                    let swept = mgr.pull_current(&inner, &gid_task, Duration::from_secs(10)).await;
                    if !mgr.is_shutdown() {
                        let mut pc = mgr.pull_current.lock().unwrap();
                        if swept {
                            pc.cooldowns.remove(&gid_task);
                        } else {
                            let entry = pc.cooldowns.entry(gid_task).or_insert((0, 0));
                            *entry = advance_backoff(entry.0, now(), &PULL_CURRENT_COOLDOWN_MS);
                        }
                    }
                    drop(guard);
                });
            }
            CarrierOp::TargetedPull { gid, epoch, tag, outer_aead_key, carrier_url, from_cursor } => {
                if !self.targeted_pulls.lock().unwrap().insert((gid.clone(), epoch)) {
                    return;
                }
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
                            if let Ok(mut set) = self.mgr.targeted_pulls.lock() {
                                set.remove(&self.key);
                            }
                        }
                    }
                    let _guard = TargetedGuard { mgr: mgr.clone(), key: (gid_task.clone(), epoch) };
                    mgr.run_targeted_pull(&inner, gid_task, epoch, tag, outer_aead_key, carrier_url, from_cursor)
                        .await;
                });
            }
            CarrierOp::SyncSubscriptions => {
                self.sync_subscriptions(inner);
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
                self.targeted_pulls.lock().unwrap().retain(|(g, _)| g != &gid);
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
        let mut last_row_id: Option<(u64, u64)> = None;
        let mut consecutive_507: u32 = 0;

        loop {
            if self.is_shutdown() {
                return;
            }
            // Peek smallest `(epoch, seq)` row for `(gid, carrier_url)` from SQLite.
            let next_step = {
                let st = inner.read_state();
                let Some(g) = st.groups.get(&gid) else {
                    return;
                };
                if !g.mls.active() {
                    return;
                }
                let initial_head_checked = g.initial_head_checked;
                let applied_epoch = g.mls.epoch();
                let current_carrier_url = g.mls.carrier().to_owned();
                let evict_waiting = g.evict.is_waiting();
                let at_head = st.at_head(&gid)
                    && !st.logs.get(&g.rec.log.0).is_some_and(|l| l.behind_seen());
                let mut found: Option<OutboxMeta> = None;
                if let Ok(rows) = st.provider.list_prefix(&outbox_meta_prefix(&gid)) {
                    for (_, val) in rows {
                        if let Ok(meta) = serde_json::from_slice::<OutboxMeta>(&val)
                            && meta.carrier_url == carrier_url
                        {
                            found = Some(meta);
                            break;
                        }
                    }
                }
                let is_pre_startup = found.as_ref().is_some_and(|m| {
                    m.created_at < inner.started_at
                        || st.pre_startup_outbox.contains(&(gid.clone(), m.epoch, m.seq))
                });
                (found, initial_head_checked, applied_epoch, current_carrier_url, at_head, evict_waiting, is_pre_startup)
            };

            let (Some(meta), initial_head_checked, applied_epoch, current_carrier_url, at_head, evict_waiting, is_pre_startup) =
                next_step
            else {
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
            };

            if last_row_id != Some((meta.epoch, meta.seq)) {
                last_row_id = Some((meta.epoch, meta.seq));
                consecutive_507 = 0;
            }

            // 1. Stale-epoch fail-closed eviction strictly against applied MLS epoch (`row.epoch + 1 < applied_epoch`).
            if meta.epoch.saturating_add(1) < applied_epoch {
                let mut st = inner.lock();
                let _ = st.fail_outbox_row(
                    &gid,
                    meta.epoch,
                    meta.seq,
                    "upload unconfirmed before epoch closed",
                );
                if st.groups.get(&gid).is_some_and(|g| g.evict.is_waiting()) {
                    let _ = inner.advance(&mut st, &gid);
                }
                attempt = 0;
                consecutive_507 = 0;
                continue;
            }

            // 2. Startup `/heads` gate: hold ONLY pre-startup outbox rows until initial `/heads` verification completes
            // so brand-new sends upload immediately even during a Plane 1 outage (fail-open).
            if !initial_head_checked && is_pre_startup {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if inner.read_state().groups.get(&gid).is_some_and(|g| !g.initial_head_checked) {
                    tokio::select! {
                        _ = notified => {}
                        _ = sleep(Duration::from_millis(500)) => {}
                    }
                }
                continue;
            }

            // 3. Hold old-epoch (`e - 1`) uploads while `!at_head && !evict_waiting` (unresolved log entries /
            // catch-up in progress; never irreversibly fail before `judge()` validates an epoch advance!).
            if !at_head && !evict_waiting && meta.epoch < applied_epoch {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                tokio::select! {
                    _ = notified => {}
                    _ = sleep(Duration::from_millis(500)) => {}
                }
                continue;
            }

            // 4. Dead-carrier failover fast failure (Opus L5): once the group moved away from `carrier_url` and this
            // old carrier's breaker has been Open past `EVICT_WAIT_FAST_MS` (`30 s`), fail closed with `SendFailed`.
            if meta.carrier_url != current_carrier_url
                && self
                    .open_since(&carrier_url)
                    .is_some_and(|opened| now().saturating_sub(opened) >= EVICT_WAIT_FAST_MS)
            {
                let mut st = inner.lock();
                let _ = st.fail_outbox_row(
                    &gid,
                    meta.epoch,
                    meta.seq,
                    "old carrier unreachable after failover",
                );
                if st.groups.get(&gid).is_some_and(|g| g.evict.is_waiting()) {
                    let _ = inner.advance(&mut st, &gid);
                }
                attempt = 0;
                consecutive_507 = 0;
                continue;
            }

            // 5. Load raw wire bytes from split `outbox_wire` keyspace.
            let wire_opt = {
                let st = inner.read_state();
                st.provider.get(&outbox_wire_key(&gid, meta.epoch, meta.seq)).ok().flatten()
            };
            let Some(wire) = wire_opt else {
                // Missing wire blob: clean up dangling meta row.
                let mut st = inner.lock();
                let _ = st.fail_outbox_row(&gid, meta.epoch, meta.seq, "outbox wire payload missing");
                if st.groups.get(&gid).is_some_and(|g| g.evict.is_waiting()) {
                    let _ = inner.advance(&mut st, &gid);
                }
                attempt = 0;
                consecutive_507 = 0;
                continue;
            };

            // 6. Upload via `put_signed` (uses precomputed `write_pk` + `put_sig`, never stores `write_sk`).
            match self
                .put_signed_once(&inner, &carrier_url, &meta.tag, &meta.write_pk, &meta.put_sig, wire)
                .await
            {
                PutOutcome::Ok => {
                    let mut st = inner.lock();
                    let meta_k = outbox_meta_key(&gid, meta.epoch, meta.seq);
                    if st.provider.get(&meta_k).ok().flatten().is_some() {
                        let _ = st.provider.delete(&meta_k);
                        let _ = st.provider.delete(&outbox_wire_key(&gid, meta.epoch, meta.seq));
                        st.pre_startup_outbox.remove(&(gid.clone(), meta.epoch, meta.seq));
                        st.scrub = true;
                    }
                    if st.groups.get(&gid).is_some_and(|g| g.evict.is_waiting()) {
                        let _ = inner.advance(&mut st, &gid);
                    }
                    attempt = 0;
                    consecutive_507 = 0;
                }
                PutOutcome::SemanticRejected(reason) => {
                    let mut st = inner.lock();
                    let _ = st.fail_outbox_row(
                        &gid,
                        meta.epoch,
                        meta.seq,
                        &format!("carrier rejected upload: {reason}"),
                    );
                    if st.groups.get(&gid).is_some_and(|g| g.evict.is_waiting()) {
                        let _ = inner.advance(&mut st, &gid);
                    }
                    attempt = 0;
                    consecutive_507 = 0;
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
                PutOutcome::StorageFull => {
                    if self.is_shutdown() {
                        return;
                    }
                    if meta.epoch == applied_epoch {
                        consecutive_507 = consecutive_507.saturating_add(1);
                        if consecutive_507 >= 2 {
                            let mut st = inner.lock();
                            if let Some(g) = st.groups.get_mut(&gid)
                                && g.mls.epoch() == meta.epoch
                                && !g.self_rotate
                            {
                                g.self_rotate = true;
                                inner.work.send(Work::Duties(gid.clone())).ok();
                            }
                        }
                    }
                    let wait_ms = self.outbox_retry_wait_ms(&carrier_url, meta.epoch, meta.seq, attempt);
                    attempt = attempt.saturating_add(1);
                    let notified = notify.notified();
                    tokio::select! {
                        _ = sleep(Duration::from_millis(wait_ms)) => {}
                        _ = notified => {}
                    }
                }
                PutOutcome::Retry => {
                    if self.is_shutdown() {
                        return;
                    }
                    consecutive_507 = 0;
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
    /// Survives `ForgetGroup` and crashes; skips exhausted predecessors so `Control::Leave` always attempts upload.
    pub(crate) fn drain_terminal_outbox(self: &Arc<Self>, inner: &Arc<Inner>) {
        if self.is_shutdown() {
            return;
        }
        let mut term = self.terminal_outbox.lock().unwrap();
        if term.running && term.handle.as_ref().is_some_and(|h| !h.is_finished()) {
            term.dirty = true;
            term.notify.notify_one();
            return;
        }
        term.running = true;
        term.dirty = false;
        let notify = term.notify.clone();
        let mgr = self.clone();
        let inner = inner.clone();
        term.handle = Some(tokio::spawn(async move {
            mgr.terminal_outbox_loop(inner, notify).await;
        }));
    }

    async fn terminal_outbox_loop(self: Arc<Self>, inner: Arc<Inner>, notify: Arc<Notify>) {
        struct TermGuard {
            mgr: Arc<CarrierManager>,
        }
        impl Drop for TermGuard {
            fn drop(&mut self) {
                if let Ok(mut term) = self.mgr.terminal_outbox.lock() {
                    term.running = false;
                }
            }
        }
        let _guard = TermGuard { mgr: self.clone() };

        loop {
            if self.is_shutdown() {
                return;
            }
            let next_row = {
                let st = inner.read_state();
                st.provider
                    .list_prefix(terminal_outbox_prefix())
                    .ok()
                    .and_then(|rows| rows.into_iter().next())
            };
            let Some((raw_key, val)) = next_row else {
                let mut term = self.terminal_outbox.lock().unwrap();
                if term.dirty {
                    term.dirty = false;
                    continue;
                }
                term.running = false;
                term.handle = None;
                return;
            };
            let Some(row_id) = parse_terminal_outbox_key(&raw_key) else {
                let mut st = inner.lock();
                let _ = st.provider.delete(&raw_key);
                st.scrub = true;
                continue;
            };
            let Ok(meta) = serde_json::from_slice::<TerminalOutboxMeta>(&val) else {
                let mut st = inner.lock();
                let _ = st.provider.delete(&terminal_outbox_key(&row_id));
                let _ = st.provider.delete(&terminal_outbox_wire_key(&row_id));
                st.scrub = true;
                continue;
            };
            if now() >= meta.expires_at {
                let mut st = inner.lock();
                let _ = st.provider.delete(&terminal_outbox_key(&row_id));
                let _ = st.provider.delete(&terminal_outbox_wire_key(&row_id));
                st.scrub = true;
                continue;
            }
            let wire_opt = {
                let st = inner.read_state();
                st.provider.get(&terminal_outbox_wire_key(&row_id)).ok().flatten()
            };
            let Some(wire) = wire_opt else {
                let mut st = inner.lock();
                let _ = st.provider.delete(&terminal_outbox_key(&row_id));
                st.scrub = true;
                continue;
            };

            let mut attempt: u32 = 0;
            let mut idx_seed = 0u64;
            for b in row_id.iter().take(8) {
                idx_seed = (idx_seed << 8) | u64::from(*b);
            }
            loop {
                if self.is_shutdown() {
                    return;
                }
                if now() >= meta.expires_at {
                    // Expired: drop row and continue so subsequent items (including Control::Leave) still run.
                    let mut st = inner.lock();
                    let _ = st.provider.delete(&terminal_outbox_key(&row_id));
                    let _ = st.provider.delete(&terminal_outbox_wire_key(&row_id));
                    st.scrub = true;
                    break;
                }
                match self
                    .put_signed_once(&inner, &meta.carrier_url, &meta.tag, &meta.write_pk, &meta.put_sig, wire.clone())
                    .await
                {
                    PutOutcome::Ok | PutOutcome::SemanticRejected(_) => {
                        let mut st = inner.lock();
                        let _ = st.provider.delete(&terminal_outbox_key(&row_id));
                        let _ = st.provider.delete(&terminal_outbox_wire_key(&row_id));
                        st.scrub = true;
                        break;
                    }
                    PutOutcome::AdmissionWait => {
                        if self.is_shutdown() {
                            return;
                        }
                        let wait_ms = self.outbox_retry_wait_ms(&meta.carrier_url, 0, idx_seed, attempt);
                        let rem = meta.expires_at.saturating_sub(now());
                        if rem == 0 {
                            continue;
                        }
                        let notified = notify.notified();
                        tokio::select! {
                            _ = sleep(Duration::from_millis(wait_ms.min(rem))) => {}
                            _ = notified => {}
                        }
                    }
                    PutOutcome::Retry | PutOutcome::StorageFull => {
                        attempt = attempt.saturating_add(1);
                        if attempt >= TERMINAL_UPLOAD_ATTEMPTS || now() >= meta.expires_at {
                            // Exhausted retries on this row: drop it and SKIP to the next row so `Control::Leave`
                            // ALWAYS still attempts upload even when a predecessor failed!
                            let mut st = inner.lock();
                            let _ = st.provider.delete(&terminal_outbox_key(&row_id));
                            let _ = st.provider.delete(&terminal_outbox_wire_key(&row_id));
                            st.scrub = true;
                            break;
                        }
                        if self.is_shutdown() {
                            return;
                        }
                        let wait_ms = self.outbox_retry_wait_ms(&meta.carrier_url, 0, idx_seed, attempt - 1);
                        let rem = meta.expires_at.saturating_sub(now());
                        let notified = notify.notified();
                        tokio::select! {
                            _ = sleep(Duration::from_millis(wait_ms.min(rem.max(1)))) => {}
                            _ = notified => {}
                        }
                    }
                }
            }
        }
    }

    /// Computes bounded decorrelated retry sleep (`[250 ms, 60 s]`) for an outbox upload: honors `next_open_wait(url)`
    /// with positive jitter when `url` is backed off, or bounded exponential backoff (`250 ms * 2^attempt ± 15%`).
    fn outbox_retry_wait_ms(&self, url: &str, epoch: u64, seq: u64, attempt: u32) -> u64 {
        let now_ms = now();
        let seed = now_ms ^ epoch ^ seq ^ u64::from(attempt);
        if let Some(wait) = self.next_open_wait(url, now_ms) {
            let mix = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (seed >> 30);
            let extra = mix % (wait / 10).max(50);
            wait.saturating_add(extra).clamp(OUTBOX_RETRY_MIN_MS, OUTBOX_RETRY_MAX_MS)
        } else {
            let base = OUTBOX_RETRY_MIN_MS.saturating_mul(1u64 << attempt.min(8));
            jitter_ms(base, seed).clamp(OUTBOX_RETRY_MIN_MS, OUTBOX_RETRY_MAX_MS)
        }
    }

    /// Executes one single-URL `EnvelopeCarrier::put_signed` call under circuit-breaker / `Retry-After` admission.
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
        let now_ms = now();
        let Some(_attempt) = self.try_acquire_attempt(url, now_ms) else {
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
                let _ = self.complete_carrier_success(inner, url, store_epoch);
                PutOutcome::Ok
            }
            Err(err) => {
                tracing::debug!("carrier put to {url} failed: {err}");
                self.record_error(inner, url, &err);
                if is_semantic_put_rejection(&err) {
                    PutOutcome::SemanticRejected(err.to_string())
                } else if matches!(err, CarrierError::StorageFull) {
                    PutOutcome::StorageFull
                } else {
                    PutOutcome::Retry
                }
            }
        }
    }
}
