//! Typed outbox retry lanes (`Backoff`, `OutboxLane`, `SummaryLane`, `IntroLane`), unified outbound carrier
//! operations (`Upload`, `UploadCompletion`, `UploadScope`, `CarrierOp`), dispatch, per-`(gid, epoch)` serialized
//! `HeldInline` upload queues, and multi-URL `put_multi`.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lmk_carrier::CarrierError;
use tokio::task::JoinSet;
use tokio::time::sleep;

use super::breaker::AttemptGuard;
use super::sweep::EvictTarget;
use super::{
    CarrierManager, PULL_CURRENT_COOLDOWN_MS, SUMMARY_DEBOUNCE_JITTER_MS, SUMMARY_DEBOUNCE_MIN_MS,
    SUMMARY_MIN_SPACING_MS, epoch_seed, jitter_ms,
};
use crate::{Inner, now};

const HELD_RETRY_MIN_MS: u64 = 250;
const HELD_RETRY_MAX_MS: u64 = 60_000;
const TERMINAL_UPLOAD_ATTEMPTS: u32 = 8;
const TERMINAL_UPLOAD_MAX_WAIT: Duration = Duration::from_secs(900);

static NEXT_HELD_WORKER_ID: AtomicU64 = AtomicU64::new(1);

/// Outcome of a multi-URL lockstep carrier PUT (`put_multi_outcome`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PutOutcome {
    /// At least one attempted URL accepted the upload.
    Ok,
    /// Every URL was skipped by local breaker/rate-limit admission (no RPC attempted).
    AdmissionWait,
    /// Transient RPC failure or shutdown: caller must keep the item and retry.
    Retry,
    /// `urls` is empty or every attempted URL returned a non-retryable 4xx: drop item.
    Permanent,
}

fn is_permanent_put_error(err: &CarrierError) -> bool {
    matches!(err, CarrierError::Rejected(code, _) if (400..=499).contains(code) && !matches!(code, 408 | 429))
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

    pub(crate) fn next_at(&self) -> Option<u64> {
        self.next_at
    }

    /// Arms step 0 of a jittered re-upload ladder (`REUPLOAD_BACKOFF_MS[0] ± 15%`).
    pub(crate) fn arm_first_jittered(&mut self, now_ms: u64, ladder: &[u64], seed: u64) {
        self.step = 0;
        self.next_at = Some(now_ms + jitter_ms(ladder[0], seed));
    }

    /// Advances to the next clamped rung of a jittered re-upload ladder (`(step + 1).min(len - 1)`).
    pub(crate) fn advance_jittered(&mut self, now_ms: u64, ladder: &[u64], seed: u64) {
        let next_step = (self.step + 1).min((ladder.len() - 1) as u32);
        self.step = next_step;
        self.next_at = Some(now_ms + jitter_ms(ladder[next_step as usize], seed));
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

    pub(crate) fn retry_at(&self) -> Option<u64> {
        self.backoff.next_at()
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

    /// Next poll wakeup when not in flight (`retry_at`, or `0` if immediately due — matching `OutboxRetry`).
    pub(crate) fn wake_at_or_zero(&self) -> Option<u64> {
        (!self.in_flight).then(|| self.backoff.next_at.unwrap_or(0))
    }
}

/// Debounced, rate-capped `Summary` outbox lane (`dirty == dirty_since.is_some()`).
///
/// Keeps the prompt first ACK (`1_000..=2_000 ms`) when quiet, enforces at least [`SUMMARY_MIN_SPACING_MS`]
/// (`5_000 ms`, <= 12/min) between consecutive successful publications under continuous inflow, and guarantees a
/// trailing flush whenever new items arrive during an in-flight publication. `StoreEpochWipe` re-acks bypass the
/// minimum spacing via [`Self::mark_dirty_immediate`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SummaryLane {
    lane: OutboxLane,
    dirty_since: Option<u64>,
    last_pub_at: Option<u64>,
    bypass_spacing: bool,
}

impl SummaryLane {
    #[cfg(test)]
    pub(crate) fn is_dirty(&self) -> bool {
        self.dirty_since.is_some()
    }

    #[cfg(test)]
    pub(crate) fn is_in_flight(&self) -> bool {
        self.lane.is_in_flight()
    }

    #[cfg(test)]
    pub(crate) fn retry_at(&self) -> Option<u64> {
        self.lane.retry_at()
    }

    pub(crate) fn mark_dirty(&mut self, now_ms: u64) {
        self.dirty_since.get_or_insert(now_ms);
    }

    /// Marks dirty for an immediate post-wipe re-ack (`StoreEpochWipe`), bypassing [`SUMMARY_MIN_SPACING_MS`].
    pub(crate) fn mark_dirty_immediate(&mut self, now_ms: u64) {
        self.dirty_since.get_or_insert(now_ms);
        self.bypass_spacing = true;
    }

    pub(crate) fn clear_dirty_and_reset(&mut self) {
        self.dirty_since = None;
        self.bypass_spacing = false;
        self.lane.rearm();
    }

    pub(crate) fn rearm(&mut self) {
        self.lane.rearm();
    }

    /// Returns when this dirty summary is due to upload (retry timestamp if backing off, otherwise
    /// `max(dirty_since + [1000..=2000] ms, last_pub_at + SUMMARY_MIN_SPACING_MS)` unless `bypass_spacing` is set),
    /// or `None` if clean or already in flight.
    pub(crate) fn wake_at(&self, signed: u64, gid: &[u8]) -> Option<u64> {
        let dirty_at = self.dirty_since?;
        if self.lane.is_in_flight() {
            return None;
        }
        if let Some(at) = self.lane.retry_at() {
            Some(at)
        } else {
            let debounce = SUMMARY_DEBOUNCE_MIN_MS + ((signed ^ epoch_seed(gid)) % (SUMMARY_DEBOUNCE_JITTER_MS + 1));
            let debounced_at = dirty_at.saturating_add(debounce);
            if self.bypass_spacing {
                Some(debounced_at)
            } else if let Some(last_pub) = self.last_pub_at {
                Some(debounced_at.max(last_pub.saturating_add(SUMMARY_MIN_SPACING_MS)))
            } else {
                Some(debounced_at)
            }
        }
    }

    pub(crate) fn begin(&mut self) {
        self.dirty_since = None;
        self.bypass_spacing = false;
        self.lane.begin();
    }

    pub(crate) fn finish(&mut self, ok: bool, now_ms: u64, ladder: &[u64]) {
        self.lane.finish(ok, now_ms, ladder);
        if ok {
            self.last_pub_at = Some(now_ms);
        } else {
            self.dirty_since.get_or_insert(now_ms);
        }
    }

    #[cfg(test)]
    pub(crate) fn reset_dirty_for_test(&mut self, dirty_at: u64) {
        self.lane.clear_in_flight();
        self.lane.rearm();
        self.dirty_since = Some(dirty_at);
        self.last_pub_at = None;
        self.bypass_spacing = false;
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

/// Shared carrier PUT payload carried by every upload operation.
#[derive(Clone)]
pub(crate) struct Upload {
    pub tag: [u8; 32],
    pub write_sk: SigningKey,
    pub wire: Vec<u8>,
    pub carrier_urls: Vec<String>,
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
    Summary {
        gid: Vec<u8>,
        epoch: u64,
        digest: [u8; 32],
        held_digest: [u8; 32],
        signed_at: u64,
    },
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
            UploadCompletion::Summary { gid, .. }
            | UploadCompletion::Intro { gid }
            | UploadCompletion::EpochMoved { gid, .. }
            | UploadCompletion::JoinResponse { gid, .. } => UploadScope::Group(gid.clone()),
        }
    }

    fn apply(self, inner: &Arc<Inner>, ok: bool) {
        match self {
            UploadCompletion::JoinResponse { admitting_epoch: None, .. } => {}
            UploadCompletion::Summary { gid, epoch, digest, held_digest, signed_at } => {
                let mut st = inner.lock();
                let now_ms = st.tick();
                st.finish_summary_upload(&gid, epoch, digest, held_digest, signed_at, ok, now_ms);
            }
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
    /// Serialized FIFO `HeldInline` upload per `(gid, epoch)` (FIFO order == MLS seal generation order, I1).
    UploadHeld {
        gid: Vec<u8>,
        epoch: u64,
        seq: u64,
        upload: Upload,
    },
    /// Node-scoped terminal `Control::Leave` upload: drains any queued `(gid, epoch)` FIFO predecessors in order and
    /// retries each sequentially with bounded backoff so neither predecessors nor Leave are lost on `ForgetGroup`.
    UploadTerminal {
        gid: Vec<u8>,
        epoch: u64,
        upload: Upload,
    },
    /// One-shot carrier upload with explicit abort scope and completion callback.
    Upload {
        upload: Upload,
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
    SyncSubscriptions,
    ForgetGroup(Vec<u8>),
}

pub(super) struct HeldUpload {
    pub(super) seq: u64,
    pub(super) enqueued_at: u64,
    pub(super) upload: Upload,
}

#[derive(Default)]
pub(super) struct HeldQueueState {
    pub(super) queue: VecDeque<Arc<HeldUpload>>,
    pub(super) worker_id: Option<u64>,
    /// Lowest `seq` popped from this `(gid, epoch)` FIFO after retry/backoff or slow PUT (`>= 500 ms`), consumed
    /// once `epoch <= current_epoch - 2` so a delayed PUT that popped right before `E -> E+2` still triggers refresh.
    pub(super) delayed_min_seq: Option<u64>,
}

impl CarrierManager {
    /// Spawns one upload task under `then.scope()` with the fixed sequence:
    /// `put_multi` -> shutdown check -> `then.apply(inner, ok)`.
    fn spawn_upload(self: &Arc<Self>, inner: &Arc<Inner>, upload: Upload, then: UploadCompletion) {
        let scope = then.scope();
        let mgr = self.clone();
        let inner = inner.clone();
        let fut = async move {
            let ok = mgr
                .put_multi(&inner, &upload.carrier_urls, &upload.tag, &upload.write_sk, upload.wire)
                .await;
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
            CarrierOp::UploadHeld { gid, epoch, seq, upload } => {
                self.enqueue_held(inner, gid, epoch, HeldUpload { seq, enqueued_at: now(), upload });
            }
            CarrierOp::UploadTerminal { gid, epoch, upload } => {
                self.spawn_terminal_upload(inner, gid, epoch, upload);
            }
            CarrierOp::Upload { upload, then } => {
                self.spawn_upload(inner, upload, then);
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
                        // Lock `pull_current` in an explicit inner scope so `pc` is always dropped before `guard`.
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
            CarrierOp::SyncSubscriptions => {
                self.sync_subscriptions(inner);
            }
            CarrierOp::ForgetGroup(gid) => {
                self.held_queues.lock().unwrap().retain(|(g, _), _| *g != gid);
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
                self.epoch_moved_verify_times.lock().unwrap().remove(&gid);
                self.sync_subscriptions(inner);
            }
        }
    }

    /// Drains all queued `(gid, ep)` FIFO predecessors in ascending epoch order and uploads them followed by `upload`
    /// (`Control::Leave`) in a single node-scoped task that survives `ForgetGroup`, retrying each sequentially up to
    /// [`TERMINAL_UPLOAD_ATTEMPTS`] real RPC failures (and within [`TERMINAL_UPLOAD_MAX_WAIT`]) and stopping if a
    /// predecessor exhausts retries.
    fn spawn_terminal_upload(self: &Arc<Self>, inner: &Arc<Inner>, gid: Vec<u8>, epoch: u64, upload: Upload) {
        let mut items: Vec<(u64, Upload)> = {
            let mut queues = self.held_queues.lock().unwrap();
            if self.is_shutdown() {
                return;
            }
            let mut keys: Vec<(Vec<u8>, u64)> =
                queues.keys().filter(|(g, _)| g.as_slice() == gid.as_slice()).cloned().collect();
            keys.sort_by_key(|(_, ep)| *ep);
            let mut drained = Vec::new();
            for k in keys {
                if let Some(entry) = queues.remove(&k) {
                    drained.extend(entry.queue.into_iter().map(|h| (k.1, h.upload.clone())));
                }
            }
            drained
        };
        items.push((epoch, upload));
        let mgr = self.clone();
        let inner = inner.clone();
        self.spawn_task(async move {
            let started = std::time::Instant::now();
            for (idx, (item_ep, item)) in items.into_iter().enumerate() {
                let mut attempt = 0u32;
                let mut ok = false;
                loop {
                    if mgr.is_shutdown() {
                        return;
                    }
                    match mgr
                        .put_multi_outcome(&inner, &item.carrier_urls, &item.tag, &item.write_sk, &item.wire)
                        .await
                    {
                        PutOutcome::Ok | PutOutcome::Permanent => {
                            ok = true;
                            break;
                        }
                        PutOutcome::AdmissionWait => {
                            if started.elapsed() >= TERMINAL_UPLOAD_MAX_WAIT || mgr.is_shutdown() {
                                break;
                            }
                            let wait_ms = mgr.held_retry_wait_ms(&item.carrier_urls, item_ep, idx as u64, attempt);
                            sleep(Duration::from_millis(wait_ms)).await;
                        }
                        PutOutcome::Retry => {
                            attempt = attempt.saturating_add(1);
                            if attempt >= TERMINAL_UPLOAD_ATTEMPTS
                                || started.elapsed() >= TERMINAL_UPLOAD_MAX_WAIT
                                || mgr.is_shutdown()
                            {
                                break;
                            }
                            let wait_ms = mgr.held_retry_wait_ms(&item.carrier_urls, item_ep, idx as u64, attempt - 1);
                            sleep(Duration::from_millis(wait_ms)).await;
                        }
                    }
                }
                if !ok {
                    break;
                }
            }
        });
    }

    /// Returns `true` iff the `(gid, epoch)` held FIFO has no pending or retrying items.
    /// Acquires only the `held_queues` leaf lock.
    pub(crate) fn held_queue_empty(&self, gid: &[u8], epoch: u64) -> bool {
        let queues = self.held_queues.lock().unwrap();
        queues.get(&(gid.to_vec(), epoch)).is_none_or(|e| e.queue.is_empty())
    }

    /// Returns `(still_queued_min_seq, delayed_popped_min_seq)` for `gid` across all epochs `<= current_epoch - 2`
    /// (past `PAST_EPOCHS = 1`), consuming any `delayed_min_seq` markers for those stale epochs so each fires once.
    /// Acquires only the `held_queues` leaf lock.
    pub(crate) fn take_stale_held_seq(&self, gid: &[u8], current_epoch: u64) -> (Option<u64>, Option<u64>) {
        if current_epoch < 2 {
            return (None, None);
        }
        let cutoff = current_epoch - 2;
        let mut queues = self.held_queues.lock().unwrap();
        let mut still_queued: Option<u64> = None;
        let mut delayed_popped: Option<u64> = None;
        for ((g, ep), entry) in queues.iter_mut() {
            if g.as_slice() != gid || *ep > cutoff {
                continue;
            }
            if let Some(min_q) = entry.queue.iter().map(|u| u.seq).min() {
                still_queued = Some(still_queued.map_or(min_q, |cur| cur.min(min_q)));
            }
            if let Some(d) = entry.delayed_min_seq.take() {
                delayed_popped = Some(delayed_popped.map_or(d, |cur| cur.min(d)));
            }
        }
        queues.retain(|_, e| !e.queue.is_empty() || e.worker_id.is_some() || e.delayed_min_seq.is_some());
        (still_queued, delayed_popped)
    }

    /// Serializes own `HeldInline` uploads strictly in FIFO order per `(gid, epoch)` (I1: FIFO order == MLS seal
    /// generation order). The worker peeks the head item and retries the exact same bytes on transient failure/429,
    /// popping only on [`PutOutcome::Ok`] or [`PutOutcome::Permanent`].
    fn enqueue_held(self: &Arc<Self>, inner: &Arc<Inner>, gid: Vec<u8>, epoch: u64, upload: HeldUpload) {
        let key = (gid.clone(), epoch);
        let worker_id = {
            let mut queues = self.held_queues.lock().unwrap();
            if self.is_shutdown() {
                return;
            }
            let entry = queues.entry(key.clone()).or_default();
            entry.queue.push_back(Arc::new(upload));
            if entry.worker_id.is_some() {
                None
            } else {
                let id = NEXT_HELD_WORKER_ID.fetch_add(1, Ordering::Relaxed);
                entry.worker_id = Some(id);
                Some(id)
            }
        };
        let Some(worker_id) = worker_id else {
            return;
        };
        let mgr = self.clone();
        let inner = inner.clone();
        self.spawn_group_task(gid, async move {
            struct HeldWorkerGuard {
                mgr: Arc<CarrierManager>,
                key: (Vec<u8>, u64),
                worker_id: u64,
            }
            impl Drop for HeldWorkerGuard {
                fn drop(&mut self) {
                    if let Ok(mut queues) = self.mgr.held_queues.lock()
                        && let Some(entry) = queues.get_mut(&self.key)
                        && entry.worker_id == Some(self.worker_id)
                    {
                        entry.worker_id = None;
                        if entry.queue.is_empty() && entry.delayed_min_seq.is_none() {
                            queues.remove(&self.key);
                        }
                    }
                }
            }
            let _guard = HeldWorkerGuard { mgr: mgr.clone(), key: key.clone(), worker_id };
            let mut attempt: u32 = 0;
            let mut was_delayed = false;
            loop {
                if mgr.is_shutdown() {
                    break;
                }
                let next = {
                    let mut queues = mgr.held_queues.lock().unwrap();
                    let Some(entry) = queues.get_mut(&key) else {
                        break;
                    };
                    match entry.queue.front().cloned() {
                        Some(item) => item,
                        None => {
                            if entry.worker_id == Some(worker_id) {
                                entry.worker_id = None;
                                if entry.delayed_min_seq.is_none() {
                                    queues.remove(&key);
                                }
                            }
                            break;
                        }
                    }
                };
                match mgr
                    .put_multi_outcome(
                        &inner,
                        &next.upload.carrier_urls,
                        &next.upload.tag,
                        &next.upload.write_sk,
                        &next.upload.wire,
                    )
                    .await
                {
                    PutOutcome::Ok | PutOutcome::Permanent => {
                        let slow_or_retried = was_delayed || now().saturating_sub(next.enqueued_at) >= 500;
                        let mut queues = mgr.held_queues.lock().unwrap();
                        if let Some(entry) = queues.get_mut(&key)
                            && entry.queue.front().is_some_and(|head| Arc::ptr_eq(head, &next))
                        {
                            entry.queue.pop_front();
                            if slow_or_retried {
                                entry.delayed_min_seq =
                                    Some(entry.delayed_min_seq.map_or(next.seq, |cur| cur.min(next.seq)));
                            }
                        }
                        attempt = 0;
                        was_delayed = false;
                    }
                    PutOutcome::AdmissionWait => {
                        if mgr.is_shutdown() {
                            break;
                        }
                        was_delayed = true;
                        let wait_ms = mgr.held_retry_wait_ms(&next.upload.carrier_urls, epoch, next.seq, attempt);
                        sleep(Duration::from_millis(wait_ms)).await;
                    }
                    PutOutcome::Retry => {
                        if mgr.is_shutdown() {
                            break;
                        }
                        was_delayed = true;
                        let wait_ms = mgr.held_retry_wait_ms(&next.upload.carrier_urls, epoch, next.seq, attempt);
                        attempt = attempt.saturating_add(1);
                        sleep(Duration::from_millis(wait_ms)).await;
                    }
                }
            }
        });
    }

    /// Computes bounded decorrelated retry sleep (`[250 ms, 60 s]`) for a head held item: uses the earliest
    /// `next_open_wait` across `urls` (with positive jitter so `Retry-After` has elapsed on wakeup) when every URL is
    /// backed off, or bounded exponential backoff (`250 ms * 2^attempt ± 15%`) when at least one URL is eligible.
    fn held_retry_wait_ms(&self, urls: &[String], epoch: u64, seq: u64, attempt: u32) -> u64 {
        let now_ms = now();
        let seed = now_ms ^ epoch ^ seq ^ u64::from(attempt);
        let mut earliest_wait: Option<u64> = None;
        let mut any_eligible = false;
        for u in urls {
            match self.next_open_wait(u, now_ms) {
                Some(w) => earliest_wait = Some(earliest_wait.map_or(w, |cur| cur.min(w))),
                None => any_eligible = true,
            }
        }
        if !any_eligible && let Some(earliest) = earliest_wait {
            let mix = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (seed >> 30);
            let extra = mix % (earliest / 10).max(50);
            earliest.saturating_add(extra).clamp(HELD_RETRY_MIN_MS, HELD_RETRY_MAX_MS)
        } else {
            let base = HELD_RETRY_MIN_MS.saturating_mul(1u64 << attempt.min(8));
            jitter_ms(base, seed).clamp(HELD_RETRY_MIN_MS, HELD_RETRY_MAX_MS)
        }
    }

    /// Writes `wire` concurrently to ALL non-`Open` URLs in `urls` (succeeding if `>= 1` returns `Ok`).
    /// Uses `JoinSet` so aborting the parent task on `Node::shutdown()` aborts all child PUTs cleanly.
    pub(super) async fn put_multi(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        urls: &[String],
        tag: &[u8; 32],
        write_sk: &SigningKey,
        wire: Vec<u8>,
    ) -> bool {
        self.put_multi_outcome(inner, urls, tag, write_sk, &wire).await == PutOutcome::Ok
    }

    /// Writes `wire` concurrently to ALL non-`Open` URLs in `urls`, returning [`PutOutcome`].
    pub(super) async fn put_multi_outcome(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        urls: &[String],
        tag: &[u8; 32],
        write_sk: &SigningKey,
        wire: &[u8],
    ) -> PutOutcome {
        if self.is_shutdown() {
            return PutOutcome::Retry;
        }
        if urls.is_empty() {
            return PutOutcome::Permanent;
        }
        let now_ms = now();
        let targets: Vec<(String, AttemptGuard)> = urls
            .iter()
            .filter_map(|u| self.try_acquire_attempt(u, now_ms).map(|guard| (u.clone(), guard)))
            .collect();
        if targets.is_empty() {
            return PutOutcome::AdmissionWait;
        }
        let mut set = JoinSet::new();
        for (url, attempt) in targets {
            let mgr = self.clone();
            let inner = inner.clone();
            let tag = *tag;
            let write_sk = write_sk.clone();
            let wire = wire.to_vec();
            set.spawn(async move {
                let _attempt = attempt;
                let carrier = match mgr.get_carrier(&url) {
                    Ok(c) => c,
                    Err(err) => {
                        tracing::debug!("carrier handle for {url} failed: {err:#}");
                        mgr.record_error(&inner, &url, &CarrierError::Transport(format!("{err:#}")));
                        return PutOutcome::Retry;
                    }
                };
                match carrier.put(&tag, &write_sk, wire).await {
                    Ok(store_epoch) => {
                        let _ = mgr.complete_carrier_success(&inner, &url, store_epoch);
                        PutOutcome::Ok
                    }
                    Err(err) => {
                        tracing::debug!("carrier put to {url} failed: {err}");
                        mgr.record_error(&inner, &url, &err);
                        if is_permanent_put_error(&err) {
                            PutOutcome::Permanent
                        } else {
                            PutOutcome::Retry
                        }
                    }
                }
            });
        }
        let mut any_ok = false;
        let mut all_permanent = true;
        while let Some(res) = set.join_next().await {
            match res {
                Ok(PutOutcome::Ok) => any_ok = true,
                Ok(PutOutcome::Permanent) => {}
                Ok(PutOutcome::AdmissionWait | PutOutcome::Retry) | Err(_) => all_permanent = false,
            }
        }
        if any_ok {
            PutOutcome::Ok
        } else if all_permanent {
            PutOutcome::Permanent
        } else {
            PutOutcome::Retry
        }
    }
}
