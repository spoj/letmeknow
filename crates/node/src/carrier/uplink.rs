//! Single-flight retry lane (`OutboxLane`), unified single-URL outbound carrier operations (`Upload`, `CarrierOp`),
//! SQLite-authoritative `(gid, carrier_url)` outbox workers, and single-URL `put_signed_once`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lmk_carrier::{CarrierError, StorageFullScope};
use lmk_proto::{Bytes, sf};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::sleep;

use super::keys::{outbox_meta_prefix, outbox_wire_key};
use super::store_epoch::GenToken;
use super::sweep::EvictTarget;
use super::{CarrierManager, PULL_CURRENT_COOLDOWN_MS, jitter_ms};
use crate::reading::EVICT_WAIT_MS;
use crate::sending::OutboxMeta;
use crate::{Event, Inner, Work, hex};

const OUTBOX_RETRY_MIN_MS: u64 = 250;
const OUTBOX_RETRY_MAX_MS: u64 = 60_000;
const DB_IO_RETRY_SLEEP: Duration = Duration::from_secs(2);
const STORAGE_FULL_WARN_INTERVAL_MS: u64 = 15 * 60 * 1000;

static NEXT_OUTBOX_WORKER_ID: AtomicU64 = AtomicU64::new(1);

/// Outcome of a single-URL carrier PUT (`put_signed_once`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PutOutcome {
    /// Carrier returned `200 OK` with verified `seq > 0` and matching `sha256`, fenced by the pre-PUT `GenToken`.
    Ok(GenToken),
    /// Skipped by local breaker / `Retry-After` admission or in-flight store-epoch reset (no RPC attempted).
    AdmissionWait,
    /// Transient / non-semantic failure (`404`/`405`/`401`/`403`/`408`/`429`/`5xx`/transport/timeout): keep and retry.
    Retry,
    /// Carrier returned `507 Insufficient Storage` (never trips breaker or URL rate limit), fenced by pre-PUT `GenToken`.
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

/// Single-flight upload retry lane (`in_flight` + saturating backoff along a ladder).
/// `rearm()` resets backoff and never clears `in_flight`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OutboxLane {
    in_flight: bool,
    step: u32,
    next_at: Option<u64>,
}

impl OutboxLane {
    pub(crate) fn is_in_flight(&self) -> bool {
        self.in_flight
    }

    pub(crate) fn is_due(&self, now_ms: u64) -> bool {
        !self.in_flight && self.next_at.is_none_or(|at| now_ms >= at)
    }

    /// Marks an upload in flight and clears any pending retry timestamp (preserving `step`).
    pub(crate) fn begin(&mut self) {
        self.in_flight = true;
        self.next_at = None;
    }

    /// Marks a freshly created upload in flight and resets any prior backoff step.
    pub(crate) fn begin_fresh(&mut self) {
        self.in_flight = true;
        self.step = 0;
        self.next_at = None;
    }

    /// Resets backoff on carrier recovery / wipe without touching `in_flight`.
    pub(crate) fn rearm(&mut self) {
        self.step = 0;
        self.next_at = None;
    }

    /// A relay can change store epoch on every RPC. Bring a periodic refresh forward
    /// without clearing failure backoff, creating a second in-flight PUT, or allowing a
    /// stream of resets to postpone an already scheduled refresh.
    pub(super) fn refresh_by(&mut self, deadline: u64) {
        if self.step == 0 && let Some(next) = &mut self.next_at {
            *next = (*next).min(deadline);
        }
    }

    /// Completes an in-flight upload, advancing `step` along `ladder` (used by `PendingJoin` periodic retries).
    pub(crate) fn finish_always_advance(&mut self, now_ms: u64, ladder: &[u64]) {
        self.in_flight = false;
        let (step, at) = advance_backoff(self.step, now_ms, ladder);
        self.step = step;
        self.next_at = Some(at);
    }

    /// Completes a successful upload, resets backoff, and schedules a refresh at `at`.
    pub(super) fn finish_at(&mut self, at: u64) {
        *self = Self { next_at: Some(at), ..Self::default() };
    }

    /// Next poll wakeup when not in flight (`retry_at`, or `0` if immediately due).
    pub(crate) fn wake_at_or_zero(&self) -> Option<u64> {
        (!self.in_flight).then(|| self.next_at.unwrap_or(0))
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
    /// Fire-and-forget one-shot upload (`Intro`, `EpochMoved`, `JoinResponse`).
    OneShot(UploadScope),
    /// Joiner `PendingJoin` periodic-retry request upload.
    JoinRequest { secret_hash: [u8; 32] },
    /// Inviter's public-key publication, needed only until the link (not the saved seed) expires.
    InviteKey { gid: Vec<u8>, hash: [u8; 32], deadline_ms: u64 },
}

impl UploadCompletion {
    fn scope(&self) -> UploadScope {
        match self {
            Self::OneShot(UploadScope::Group(gid)) | Self::InviteKey { gid, .. } => UploadScope::Group(gid.clone()),
            Self::OneShot(UploadScope::Node) | Self::JoinRequest { .. } => UploadScope::Node,
        }
    }

    pub(super) fn apply(self, inner: &Arc<Inner>, mgr: &CarrierManager, carrier_url: &str, token: Option<GenToken>) {
        if matches!(self, Self::OneShot(_)) {
            return;
        }
        let mut st = inner.lock();
        let ok = token.is_some_and(|tok| mgr.registry.fence_still_settled(carrier_url, &tok));
        match self {
            Self::OneShot(_) => (),
            Self::JoinRequest { secret_hash } => {
                let mono_now = st.mono_ms();
                st.finish_join_request_upload(secret_hash, ok, mono_now);
            }
            Self::InviteKey { gid, hash, .. } => st.finish_invite_key_upload(gid, hash, carrier_url, ok),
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
    /// One-shot carrier upload with explicit abort scope and completion callback.
    Upload {
        upload: Box<Upload>,
        then: UploadCompletion,
    },
    EvictPull {
        gid: Vec<u8>,
        position: u64,
        targets: Vec<EvictTarget>,
        deadline_ms: u64,
    },
    PullCurrent {
        gid: Vec<u8>,
    },
    SyncSubscriptions,
    ReadGroup(Vec<u8>),
    ForgetGroup(Vec<u8>),
}

impl CarrierOp {
    pub(crate) fn upload(
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_url: String,
        then: UploadCompletion,
    ) -> Self {
        CarrierOp::Upload {
            upload: Box::new(Upload { tag, write_sk, wire, carrier_url }),
            then,
        }
    }
}

async fn sleep_or_notify(notify: &Notify, dur: Duration) {
    let notified = notify.notified();
    tokio::select! {
        _ = sleep(dur) => {}
        _ = notified => {}
    }
}

/// Live worker entry for one `(gid, carrier_url)` SQLite-authoritative outbox queue.
pub(super) struct OutboxWorkerState {
    pub(super) worker_id: u64,
    pub(super) dirty: bool,
    pub(super) force_wake_gen: u64,
    pub(super) notify: Arc<Notify>,
    pub(super) handle: JoinHandle<()>,
}

impl CarrierManager {
    /// Spawns one single-URL upload task under `then.scope()`, fencing completion inside `inner.lock()`.
    fn spawn_upload(self: &Arc<Self>, inner: &Arc<Inner>, upload: Upload, then: UploadCompletion) {
        let scope = then.scope();
        let mgr = self.clone();
        let inner = inner.clone();
        let fut = async move {
            let (write_pk, put_sig) = sf::put_signature_bytes(&upload.write_sk, &upload.tag, &upload.wire);
            let put = mgr.put_signed_once(&inner, &upload.carrier_url, &upload.tag, &write_pk, &put_sig, upload.wire);
            let res = if let UploadCompletion::InviteKey { deadline_ms, .. } = &then {
                let remaining = Duration::from_millis(deadline_ms.saturating_sub(crate::now()));
                if remaining.is_zero() {
                    PutOutcome::Retry
                } else {
                    // Let the HTTP carrier report its own timeout to the breaker. Still bound custom carriers.
                    let limit = lmk_carrier::PUT_TIMEOUT + Duration::from_secs(1);
                    tokio::time::timeout(remaining.min(limit), put).await.unwrap_or(PutOutcome::Retry)
                }
            } else {
                put.await
            };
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
            CarrierOp::Upload { upload, then } => {
                self.spawn_upload(inner, *upload, then);
            }
            CarrierOp::EvictPull { gid, position, targets, deadline_ms } => {
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    mgr.run_evict_pull(&inner, gid_task, position, targets, deadline_ms).await;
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
                    let mgr_drop = mgr.clone();
                    let gid_drop = gid_task.clone();
                    let _guard = crate::Defer::new(move || {
                        if let Ok(mut pc) = mgr_drop.pull_current.lock() {
                            pc.in_flight.remove(&gid_drop);
                        }
                    });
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
        let mut workers = self.outbox_workers.lock().unwrap();
        for ((g, _), w) in workers.iter_mut() {
            if g.as_slice() == gid {
                w.force_wake_gen = w.force_wake_gen.wrapping_add(1);
                w.notify.notify_one();
            }
        }
    }

    pub(super) fn notify_outbox_workers_for_url(&self, url: &str) {
        let mut workers = self.outbox_workers.lock().unwrap();
        for ((_, u), w) in workers.iter_mut() {
            if u == url {
                w.force_wake_gen = w.force_wake_gen.wrapping_add(1);
                w.notify.notify_one();
            }
        }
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
        workers.insert(key, OutboxWorkerState { worker_id, dirty: false, force_wake_gen: 0, notify, handle });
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
        let mgr_drop = self.clone();
        let key_drop = key.clone();
        let _guard = crate::Defer::new(move || {
            if let Ok(mut workers) = mgr_drop.outbox_workers.lock()
                && workers.get(&key_drop).is_some_and(|w| w.worker_id == worker_id)
            {
                workers.remove(&key_drop);
            }
        });
        let mut attempt: u32 = 0;
        let mut last_row_id: Option<(u64, u64)> = None;
        // Per-row `Tag`-scoped `507 StorageFull` backoff fenced by store generation so one oversized
        // row never head-of-line blocks smaller same-epoch or post-rotation `e + 1` rows.
        let mut row_tag_full_until: HashMap<(u64, u64), (u64, GenToken)> = HashMap::new();
        let mut last_storage_full_warn_mono: Option<u64> = None;

        loop {
            if self.is_shutdown() {
                return;
            }
            let mono_now = self.mono_ms();
            let epoch_gen = self.store_epoch_gen(&carrier_url);
            row_tag_full_until.retain(|_, (until, tok)| mono_now < *until && epoch_gen.still(tok));
            let dead_old_carrier = self
                .open_since(&carrier_url)
                .is_some_and(|opened| mono_now.saturating_sub(opened) >= EVICT_WAIT_MS);

            let peek = {
                let st = inner.read_state();
                let Some(g) = st.groups.get(&gid).filter(|g| g.mls.active()) else {
                    return;
                };
                let initial_head_checked = g.initial_head_checked;
                let applied_epoch = g.mls.epoch();
                let current_carrier_url = g.mls.carrier().to_owned();
                let evict_waiting = g.evict.is_waiting();
                let at_head = st.at_head(&gid) && !st.logs.get(&g.rec.log.0).is_some_and(|l| l.behind_seen());
                match st.provider.list_prefix(&outbox_meta_prefix(&gid)) {
                    Err(err) => Err(err),
                    Ok(rows) => {
                        let mut any_matching = false;
                        let mut earliest_tag_wake: Option<u64> = None;
                        let mut chosen: Option<(OutboxMeta, Option<(&'static str, bool)>)> = None;
                        for (_, val) in rows {
                            let Ok(meta) = serde_json::from_slice::<OutboxMeta>(&val) else { continue };
                            if meta.carrier_url != carrier_url {
                                continue;
                            }
                            any_matching = true;
                            if meta.epoch.saturating_add(1) < applied_epoch {
                                chosen = Some((meta, Some(("upload unconfirmed before epoch closed", false))));
                                break;
                            }
                            if meta.carrier_url != current_carrier_url && dead_old_carrier {
                                chosen = Some((meta, Some(("old carrier unreachable after failover", true))));
                                break;
                            }
                            if let Some(&(until, _)) = row_tag_full_until.get(&(meta.epoch, meta.seq)) {
                                if meta.epoch < applied_epoch {
                                    chosen = Some((meta, Some(("carrier tag full in past epoch", false))));
                                    break;
                                }
                                earliest_tag_wake = Some(earliest_tag_wake.map_or(until, |e| e.min(until)));
                                continue;
                            }
                            let is_pre_startup = meta.created_at < inner.started_at
                                || st.pre_startup_outbox.contains(&(gid.clone(), meta.epoch, meta.seq));
                            if !initial_head_checked && is_pre_startup {
                                continue;
                            }
                            if !at_head && !evict_waiting && meta.epoch < applied_epoch {
                                continue;
                            }
                            chosen = Some((meta, None));
                            break;
                        }
                        Ok((applied_epoch, any_matching, earliest_tag_wake, chosen))
                    }
                }
            };

            let (meta, applied_epoch, immediate_fail) = match peek {
                Err(err) => {
                    tracing::warn!("reading outbox_meta for {} failed: {err:#}", hex(&gid));
                    sleep(DB_IO_RETRY_SLEEP).await;
                    continue;
                }
                Ok((applied_epoch, _, _, Some((meta, fail)))) => (meta, applied_epoch, fail),
                Ok((_, false, _, None)) => {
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
                Ok((_, true, Some(until), None)) => {
                    let wait_ms = until.saturating_sub(self.mono_ms()).clamp(10, OUTBOX_RETRY_MAX_MS);
                    sleep_or_notify(&notify, Duration::from_millis(wait_ms)).await;
                    continue;
                }
                Ok((_, true, None, None)) => {
                    sleep_or_notify(&notify, Duration::from_millis(500)).await;
                    continue;
                }
            };

            if last_row_id != Some((meta.epoch, meta.seq)) {
                last_row_id = Some((meta.epoch, meta.seq));
                attempt = 0;
            }

            if let Some((reason, check_dead_old)) = immediate_fail {
                if let Err(err) = fail_outbox_row_checked(&inner, &gid, &meta, reason, false, check_dead_old) {
                    tracing::warn!("failing outbox row for {} failed: {err:#}", hex(&gid));
                    sleep(DB_IO_RETRY_SLEEP).await;
                    continue;
                }
                row_tag_full_until.remove(&(meta.epoch, meta.seq));
                attempt = 0;
                continue;
            }

            let wire_res = inner.read_state().provider.get(&outbox_wire_key(&gid, meta.epoch, meta.seq));
            let wire = match wire_res {
                Ok(Some(wire)) => wire,
                Ok(None) => {
                    if let Err(err) =
                        fail_outbox_row_checked(&inner, &gid, &meta, "outbox wire payload missing", false, false)
                    {
                        tracing::warn!("failing dangling outbox row for {} failed: {err:#}", hex(&gid));
                        sleep(DB_IO_RETRY_SLEEP).await;
                        continue;
                    }
                    row_tag_full_until.remove(&(meta.epoch, meta.seq));
                    attempt = 0;
                    continue;
                }
                Err(err) => {
                    tracing::warn!("reading outbox_wire for {} failed: {err:#}", hex(&gid));
                    sleep(DB_IO_RETRY_SLEEP).await;
                    continue;
                }
            };

            match self
                .put_signed_once(&inner, &carrier_url, &meta.tag, &meta.write_pk, &meta.put_sig, wire)
                .await
            {
                PutOutcome::Ok(token) => {
                    let mut fenced = false;
                    let retire_res = {
                        let mut st = inner.lock();
                        if !self.store_epoch_gen(&carrier_url).still(&token) {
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
                                if st.groups.get(&gid).is_some_and(|g| g.evict.is_waiting()) {
                                    let _ = inner.advance_and_follow(&mut st, &gid);
                                }
                            }
                            res
                        }
                    };
                    if let Err(err) = retire_res {
                        tracing::warn!("retiring outbox row for {} failed: {err:#}", hex(&gid));
                        sleep(DB_IO_RETRY_SLEEP).await;
                        continue;
                    }
                    attempt = 0;
                    row_tag_full_until.remove(&(meta.epoch, meta.seq));
                    last_storage_full_warn_mono = None;
                    if fenced {
                        continue;
                    }
                }
                PutOutcome::SemanticRejected(reason) => {
                    if let Err(err) = fail_outbox_row_checked(
                        &inner,
                        &gid,
                        &meta,
                        &format!("carrier rejected upload: {reason}"),
                        true,
                        false,
                    ) {
                        tracing::warn!("failing rejected outbox row for {} failed: {err:#}", hex(&gid));
                        sleep(DB_IO_RETRY_SLEEP).await;
                        continue;
                    }
                    row_tag_full_until.remove(&(meta.epoch, meta.seq));
                    attempt = 0;
                }
                PutOutcome::StorageFull { scope, retry_after, token } => {
                    if self.is_shutdown() {
                        return;
                    }
                    let wait_ms = retry_after
                        .map(|d| d.as_millis().clamp(10, OUTBOX_RETRY_MAX_MS as u128) as u64)
                        .unwrap_or_else(|| self.outbox_retry_wait_ms(&carrier_url, meta.epoch, meta.seq, attempt));
                    if scope == StorageFullScope::Tag {
                        let epoch_gen = self.store_epoch_gen(&carrier_url);
                        if !epoch_gen.still(&token) {
                            continue;
                        }
                        let live_epoch = inner
                            .read_state()
                            .groups
                            .get(&gid)
                            .map_or(applied_epoch, |g| g.mls.epoch());
                        if meta.epoch < live_epoch {
                            let res = {
                                let mut st = inner.lock();
                                if !epoch_gen.still(&token) {
                                    st.quiet = true;
                                    Ok(false)
                                } else {
                                    fail_outbox_row_in(&inner, &mut st, &gid, &meta, "carrier tag full in past epoch", false)
                                }
                            };
                            if let Err(err) = res {
                                tracing::warn!("failing past-epoch tag-full row for {} failed: {err:#}", hex(&gid));
                                sleep(DB_IO_RETRY_SLEEP).await;
                                continue;
                            }
                            row_tag_full_until.remove(&(meta.epoch, meta.seq));
                            attempt = 0;
                            continue;
                        }
                        {
                            let mut st = inner.lock();
                            if epoch_gen.still(&token)
                                && let Some(g) = st.groups.get_mut(&gid)
                                && g.mls.epoch() == meta.epoch
                                && !g.self_rotate
                            {
                                g.self_rotate = true;
                                inner.work.send(Work::Duties(gid.clone())).ok();
                            } else {
                                st.quiet = true;
                            }
                        }
                        let retry_at = self.mono_ms().saturating_add(wait_ms);
                        row_tag_full_until.insert((meta.epoch, meta.seq), (retry_at, token));
                        attempt = attempt.saturating_add(1);
                        continue;
                    }
                    let warn_now = self.mono_ms();
                    if last_storage_full_warn_mono
                        .is_none_or(|prev| warn_now.saturating_sub(prev) >= STORAGE_FULL_WARN_INTERVAL_MS)
                    {
                        last_storage_full_warn_mono = Some(warn_now);
                        tracing::warn!(
                            "carrier {carrier_url} returned 507 StorageFull (source/disk) for {}; retrying in {}s",
                            hex(&gid),
                            wait_ms.div_ceil(1_000)
                        );
                        let mut st = inner.lock();
                        st.events.push(Event::Warning {
                            group: Some(Bytes(gid.clone())),
                            text: format!(
                                "carrier storage full at {carrier_url} (source or disk quota); upload waiting for carrier space"
                            ),
                        });
                    }
                    // Honor `Retry-After` across new enqueues (`ensure_outbox_worker`), breaking early
                    // only on explicit force wakes (`notify_outbox_workers_*`, wipe, recovery) or shutdown.
                    let wake_gen = self
                        .outbox_workers
                        .lock()
                        .unwrap()
                        .get(&key)
                        .map_or(0, |w| w.force_wake_gen);
                    let deadline = self.mono_ms().saturating_add(wait_ms);
                    attempt = attempt.saturating_add(1);
                    loop {
                        let rem = deadline.saturating_sub(self.mono_ms());
                        if rem == 0 || self.is_shutdown() {
                            break;
                        }
                        sleep_or_notify(&notify, Duration::from_millis(rem)).await;
                        let cur_gen = self
                            .outbox_workers
                            .lock()
                            .unwrap()
                            .get(&key)
                            .map_or(wake_gen.wrapping_add(1), |w| w.force_wake_gen);
                        if cur_gen != wake_gen {
                            break;
                        }
                    }
                }
                PutOutcome::AdmissionWait | PutOutcome::Retry => {
                    if self.is_shutdown() {
                        return;
                    }
                    let wait_ms = self.outbox_retry_wait_ms(&carrier_url, meta.epoch, meta.seq, attempt);
                    attempt = attempt.saturating_add(1);
                    sleep_or_notify(&notify, Duration::from_millis(wait_ms)).await;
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
        let Some(mut attempt) = self.try_acquire_attempt(url) else {
            return PutOutcome::AdmissionWait;
        };
        let carrier = match self.get_carrier(url) {
            Ok(c) => c,
            Err(err) => {
                tracing::debug!("carrier handle for {url} failed: {err:#}");
                self.record_error(inner, url, attempt.take_probe_id(), &CarrierError::Transport(format!("{err:#}")));
                return PutOutcome::Retry;
            }
        };
        match carrier.put_signed(tag, write_pk, put_sig, wire).await {
            Ok(store_epoch) => {
                let _ = attempt.take_probe_id();
                let completion = self.complete_carrier_success(inner, url, store_epoch, token);
                if completion.persist_failed {
                    PutOutcome::Retry
                } else {
                    PutOutcome::Ok(token)
                }
            }
            Err(err) => {
                tracing::debug!("carrier put to {url} failed: {err}");
                self.record_error(inner, url, attempt.take_probe_id(), &err);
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

fn fail_outbox_row_checked(
    inner: &Arc<Inner>,
    gid: &[u8],
    meta: &OutboxMeta,
    reason: &str,
    apply_leave_backoff: bool,
    check_dead_old_carrier: bool,
) -> anyhow::Result<bool> {
    let mut st = inner.lock();
    if check_dead_old_carrier {
        let still_dead_old = st
            .groups
            .get(gid)
            .is_some_and(|g| g.mls.carrier() != meta.carrier_url)
            && inner
                .carrier
                .open_since(&meta.carrier_url)
                .is_some_and(|opened| st.mono_ms().saturating_sub(opened) >= EVICT_WAIT_MS);
        if !still_dead_old {
            st.quiet = true;
            return Ok(false);
        }
    }
    fail_outbox_row_in(inner, &mut st, gid, meta, reason, apply_leave_backoff)
}

fn fail_outbox_row_in(
    inner: &Arc<Inner>,
    st: &mut crate::State,
    gid: &[u8],
    meta: &OutboxMeta,
    reason: &str,
    apply_leave_backoff: bool,
) -> anyhow::Result<bool> {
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
        let _ = inner.advance_and_follow(st, gid);
    }
    Ok(failed_id.is_some())
}
