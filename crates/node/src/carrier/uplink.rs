//! Outbound carrier operations (`CarrierOp`), dispatch, per-`(gid, epoch)` serialized `HeldInline` upload queues,
//! and multi-URL `put_multi`.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use lmk_carrier::CarrierError;
use tokio::task::JoinSet;

use super::breaker::AttemptGuard;
use super::sweep::EvictTarget;
use super::{CarrierManager, JOIN_REUPLOAD_BACKOFF_MS, OUTBOX_RETRY_BACKOFF_MS, PULL_CURRENT_COOLDOWN_MS};
use crate::admission::admitting_key;
use crate::{Inner, now};

pub(crate) enum CarrierOp {
    UploadHeld {
        gid: Vec<u8>,
        epoch: u64,
        seq: u64,
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    /// Standalone fire-and-forget upload outside `held_queues` and `group_tasks` (used for terminal `Control::Leave`
    /// emitted in the same step as `ForgetGroup`).
    UploadTerminal {
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    UploadSummary {
        gid: Vec<u8>,
        epoch: u64,
        digest: [u8; 32],
        signed_at: u64,
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    UploadIntro {
        gid: Vec<u8>,
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    UploadEpochMoved {
        gid: Vec<u8>,
        ending_epoch: u64,
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    UploadJoinRequest {
        secret_hash: [u8; 32],
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    UploadJoinResponse {
        gid: Vec<u8>,
        admitting_epoch: Option<u64>,
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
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
    pub(super) tag: [u8; 32],
    pub(super) write_sk: SigningKey,
    pub(super) wire: Vec<u8>,
    pub(super) carrier_urls: Vec<String>,
}

#[derive(Default)]
pub(super) struct HeldQueueState {
    pub(super) queue: VecDeque<HeldUpload>,
    pub(super) running: bool,
}

impl CarrierManager {
    /// Dispatches one `CarrierOp` produced by a committed `Step`.
    pub(crate) fn dispatch(self: &Arc<Self>, inner: &Arc<Inner>, op: CarrierOp) {
        if self.is_shutdown() {
            return;
        }
        match op {
            CarrierOp::UploadHeld { gid, epoch, seq, tag, write_sk, wire, carrier_urls } => {
                self.enqueue_held(inner, gid, epoch, HeldUpload { seq, tag, write_sk, wire, carrier_urls });
            }
            CarrierOp::UploadTerminal { tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                self.spawn_task(async move {
                    let _ = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                });
            }
            CarrierOp::UploadSummary { gid, epoch, digest, signed_at, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    let ok = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                    if mgr.is_shutdown() {
                        return;
                    }
                    let mut st = inner.lock();
                    let now_ms = st.tick();
                    if let Some(g) = st.groups.get_mut(&gid_task) {
                        g.summary_in_flight = false;
                        if ok {
                            g.rec.summary_pub_epoch = epoch;
                            g.rec.summary_pub_digest = digest;
                            g.rec.summary_pub_at = signed_at;
                            g.rec.summary_published = true;
                            g.summary_retry_step = 0;
                            g.summary_retry_at = None;
                            let _ = st.save(&gid_task);
                            let _ = st.maybe_mark_summary_dirty(&gid_task, now_ms);
                        } else {
                            let step = g.summary_retry_step;
                            let idx = (step as usize).min(OUTBOX_RETRY_BACKOFF_MS.len() - 1);
                            g.summary_retry_step = step.saturating_add(1);
                            g.summary_retry_at = Some(now_ms.saturating_add(OUTBOX_RETRY_BACKOFF_MS[idx]));
                            g.summary_dirty = true;
                            g.summary_dirty_at.get_or_insert(now_ms);
                        }
                    }
                });
            }
            CarrierOp::UploadIntro { gid, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    let ok = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                    if mgr.is_shutdown() {
                        return;
                    }
                    let mut st = inner.lock();
                    let now_ms = st.tick();
                    if let Some(g) = st.groups.get_mut(&gid_task) {
                        g.intro_in_flight = false;
                        if ok {
                            g.intro_retry_step = 0;
                            g.intro_retry_at = None;
                        } else {
                            let step = g.intro_retry_step;
                            let idx = (step as usize).min(OUTBOX_RETRY_BACKOFF_MS.len() - 1);
                            g.intro_retry_step = step.saturating_add(1);
                            g.intro_retry_at = Some(now_ms.saturating_add(OUTBOX_RETRY_BACKOFF_MS[idx]));
                            g.intro_dirty = true;
                        }
                    }
                });
            }
            CarrierOp::UploadJoinRequest { secret_hash, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                self.spawn_task(async move {
                    let ok = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                    if mgr.is_shutdown() {
                        return;
                    }
                    let mut st = inner.lock();
                    let now_ms = st.tick();
                    if !st.pending_joins.contains_key(&secret_hash) {
                        st.joining_retry.remove(&secret_hash);
                        st.quiet = true;
                        return;
                    }
                    let entry = st.joining_retry.entry(secret_hash).or_default();
                    entry.in_flight = false;
                    let step = entry.step;
                    entry.step = step.saturating_add(1);
                    let delay = if ok {
                        let idx = (step as usize).min(JOIN_REUPLOAD_BACKOFF_MS.len() - 1);
                        JOIN_REUPLOAD_BACKOFF_MS[idx]
                    } else {
                        let idx = (step as usize).min(OUTBOX_RETRY_BACKOFF_MS.len() - 1);
                        OUTBOX_RETRY_BACKOFF_MS[idx]
                    };
                    entry.next_at = now_ms.saturating_add(delay);
                });
            }
            CarrierOp::UploadEpochMoved { gid, ending_epoch, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    let ok = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                    if mgr.is_shutdown() {
                        return;
                    }
                    let mut st = inner.lock();
                    let now_ms = st.tick();
                    if let Some(g) = st.groups.get_mut(&gid_task) {
                        g.epoch_moved_in_flight = false;
                        if ok {
                            if g.rec.pending_epoch_moved.as_ref().is_some_and(|(ep, _)| *ep == ending_epoch) {
                                g.rec.pending_epoch_moved = None;
                                g.epoch_moved_retry_step = 0;
                                g.epoch_moved_retry_at = None;
                                let _ = st.save(&gid_task);
                            }
                        } else if g.rec.pending_epoch_moved.is_some() {
                            let step = g.epoch_moved_retry_step;
                            let idx = (step as usize).min(OUTBOX_RETRY_BACKOFF_MS.len() - 1);
                            g.epoch_moved_retry_step = step.saturating_add(1);
                            g.epoch_moved_retry_at = Some(now_ms.saturating_add(OUTBOX_RETRY_BACKOFF_MS[idx]));
                        }
                    }
                });
            }
            CarrierOp::UploadJoinResponse { gid, admitting_epoch, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    let ok = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                    if mgr.is_shutdown() {
                        return;
                    }
                    let Some(epoch) = admitting_epoch else {
                        return;
                    };
                    let mut st = inner.lock();
                    let now_ms = st.tick();
                    if !st.groups.contains_key(&gid_task) {
                        st.admitting_retry.remove(&(gid_task, epoch));
                        return;
                    }
                    let key = admitting_key(&gid_task, epoch);
                    if ok {
                        st.admitting_retry.remove(&(gid_task, epoch));
                        if st.provider.get(&key).ok().flatten().is_some() {
                            let _ = st.provider.delete(&key);
                            st.scrub = true;
                        }
                    } else if st.provider.get(&key).ok().flatten().is_some() {
                        let entry = st.admitting_retry.entry((gid_task, epoch)).or_default();
                        entry.in_flight = false;
                        let step = entry.step;
                        let idx = (step as usize).min(OUTBOX_RETRY_BACKOFF_MS.len() - 1);
                        entry.step = step.saturating_add(1);
                        entry.next_at = now_ms.saturating_add(OUTBOX_RETRY_BACKOFF_MS[idx]);
                    } else {
                        st.admitting_retry.remove(&(gid_task, epoch));
                    }
                });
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
                            let idx = (entry.0 as usize).min(PULL_CURRENT_COOLDOWN_MS.len() - 1);
                            entry.0 = entry.0.saturating_add(1);
                            entry.1 = now().saturating_add(PULL_CURRENT_COOLDOWN_MS[idx]);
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

    /// Serializes own `HeldInline` uploads strictly in ascending `seq` order per `(gid, epoch)`.
    fn enqueue_held(self: &Arc<Self>, inner: &Arc<Inner>, gid: Vec<u8>, epoch: u64, upload: HeldUpload) {
        let should_spawn = {
            let mut queues = self.held_queues.lock().unwrap();
            let entry = queues.entry((gid.clone(), epoch)).or_default();
            // Insert maintaining ascending seq order (and replacing duplicate seqs with identical wire).
            if let Some(pos) = entry.queue.iter().position(|u| u.seq >= upload.seq) {
                if entry.queue[pos].seq == upload.seq {
                    entry.queue[pos] = upload;
                } else {
                    entry.queue.insert(pos, upload);
                }
            } else {
                entry.queue.push_back(upload);
            }
            if entry.running {
                false
            } else {
                entry.running = true;
                true
            }
        };
        if !should_spawn {
            return;
        }
        let mgr = self.clone();
        let inner = inner.clone();
        let gid_task = gid.clone();
        self.spawn_group_task(gid, async move {
            loop {
                if mgr.is_shutdown() {
                    break;
                }
                let next = {
                    let mut queues = mgr.held_queues.lock().unwrap();
                    let Some(entry) = queues.get_mut(&(gid_task.clone(), epoch)) else {
                        break;
                    };
                    match entry.queue.pop_front() {
                        Some(item) => item,
                        None => {
                            entry.running = false;
                            queues.remove(&(gid_task.clone(), epoch));
                            break;
                        }
                    }
                };
                let _ = mgr
                    .put_multi(&inner, &next.carrier_urls, &next.tag, &next.write_sk, next.wire)
                    .await;
            }
        });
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
        if urls.is_empty() || self.is_shutdown() {
            return false;
        }
        let now_ms = now();
        let targets: Vec<(String, AttemptGuard)> = urls
            .iter()
            .filter_map(|u| self.try_acquire_attempt(u, now_ms).map(|guard| (u.clone(), guard)))
            .collect();
        if targets.is_empty() {
            return false;
        }
        let mut set = JoinSet::new();
        for (url, attempt) in targets {
            let mgr = self.clone();
            let inner = inner.clone();
            let tag = *tag;
            let write_sk = write_sk.clone();
            let wire = wire.clone();
            set.spawn(async move {
                let _attempt = attempt;
                let carrier = match mgr.get_carrier(&url) {
                    Ok(c) => c,
                    Err(err) => {
                        tracing::debug!("carrier handle for {url} failed: {err:#}");
                        mgr.record_error(&inner, &url, &CarrierError::Transport(format!("{err:#}")));
                        return false;
                    }
                };
                match carrier.put(&tag, &write_sk, wire).await {
                    Ok(store_epoch) => {
                        let _ = mgr.complete_carrier_success(&inner, &url, store_epoch);
                        true
                    }
                    Err(err) => {
                        tracing::debug!("carrier put to {url} failed: {err}");
                        mgr.record_error(&inner, &url, &err);
                        false
                    }
                }
            });
        }
        let mut any_ok = false;
        while let Some(res) = set.join_next().await {
            if let Ok(true) = res {
                any_ok = true;
            }
        }
        any_ok
    }
}
