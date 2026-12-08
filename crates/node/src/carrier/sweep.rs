//! Single-URL carrier health updates, per-epoch pull sweeps (`pull_current` across ALL retained `{e-1, e}`), and
//! async `run_evict_pull`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use lmk_carrier::{CarrierError, PULL_TIMEOUT};
use zeroize::Zeroize;

use super::downlink::{PullResult, TagRole};
use super::store_epoch::{GenToken, WatchCursors};
use super::{CarrierManager, HEADS_OFFLINE_MS, epoch_seed, jitter_pct};
use crate::reading::{EVICT_WAIT_FAST_MS, EvictOutcome};
use crate::{Inner, hex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EvictGateState {
    Inactive,
    Expired,
    Remaining(u64),
}

pub(super) fn check_evict_gate(inner: &Inner, gid: &[u8], position: u64) -> EvictGateState {
    let st = inner.read_state();
    inner.with_fast_cap_read(&st, gid, |st, now_ms, fast_cap| {
        let Some(g) = st.groups.get(gid).filter(|g| g.mls.active() && g.evict.is_waiting_at(position)) else {
            return EvictGateState::Inactive;
        };
        match g.evict.deadline_capped(fast_cap) {
            None => EvictGateState::Inactive,
            Some(deadline) if now_ms >= deadline => EvictGateState::Expired,
            Some(deadline) => EvictGateState::Remaining(deadline.saturating_sub(now_ms)),
        }
    })
}

async fn wait_for_gate_end(inner: &Inner, gid: &[u8], position: u64) {
    loop {
        let notified = inner.advanced.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        match check_evict_gate(inner, gid, position) {
            EvictGateState::Inactive | EvictGateState::Expired => return,
            EvictGateState::Remaining(rem_ms) => {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(rem_ms)) => {}
                    _ = &mut notified => {}
                }
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct EvictTarget {
    pub epoch: u64,
    pub tag: [u8; 32],
    pub outer_aead_key: [u8; 32],
    pub carrier_url: String,
}

impl Drop for EvictTarget {
    fn drop(&mut self) {
        self.outer_aead_key.zeroize();
    }
}

#[derive(Default)]
pub(super) struct PullCurrentState {
    pub(super) in_flight: HashSet<Vec<u8>>,
    /// Per-gid retry backoff after a non-advancing `PullCurrent`: `(consecutive_fails, next_allowed_at_ms)`.
    pub(super) cooldowns: HashMap<Vec<u8>, (u32, u64)>,
}

impl CarrierManager {
    /// Updates per-epoch `last_pull_started_at` and single-URL `carrier_healthy` after a watcher pull completes,
    /// fenced on `fence_still_settled(url, &token)` INSIDE `inner.lock()` (Astra H5 / Neon R8 L2).
    pub(super) fn note_group_pull_completed(
        &self,
        inner: &Arc<Inner>,
        url: &str,
        roles: &[TagRole],
        sweep_started: u64,
        token: GenToken,
    ) {
        if self.is_shutdown() {
            return;
        }
        let healthy = self.registry.is_healthy(url);
        let mut st = inner.lock();
        if !self.registry.fence_still_settled(url, &token) {
            st.quiet = true;
            return;
        }
        let mut updated = false;
        for role in roles {
            let TagRole::GroupEpoch { gid, epoch, .. } = role else { continue };
            let Some(g) = st.groups.get_mut(gid) else { continue };
            let Some(ec) = g.epochs.get(epoch) else { continue };
            if ec.carrier_url != url {
                continue;
            }
            let entry = g.last_pull_started_mono.entry(*epoch).or_insert(0);
            *entry = (*entry).max(sweep_started);
            g.evict.clear_catchup_for_url(url);
            if g.mls.epoch() == *epoch {
                g.carrier_healthy = healthy;
            }
            updated = true;
        }
        if !updated {
            st.quiet = true;
        }
    }

    pub(super) fn update_group_health_from_breakers(&self, inner: &Arc<Inner>) {
        if self.is_shutdown() {
            return;
        }
        let mut st = inner.lock();
        let mono_now = self.mono_ms();
        for (gid, g) in st.groups.iter_mut() {
            let epoch = g.mls.epoch();
            if let Some(ec) = g.epochs.get(&epoch) {
                g.carrier_healthy = self.registry.is_healthy(&ec.carrier_url);
                if !g.carrier_healthy && g.next_heads_check_at > 0 {
                    let clamp = mono_now.saturating_add(jitter_pct(HEADS_OFFLINE_MS, 20, mono_now ^ epoch_seed(gid)));
                    g.next_heads_check_at = g.next_heads_check_at.min(clamp);
                }
            }
        }
    }

    /// Pulls a single `(url, tag)` to head under circuit-breaker admission with timeout `limit`.
    /// Returns `Some(PullResult)` iff the pull completed cleanly without error or backpressure.
    #[allow(clippy::too_many_arguments)]
    async fn pull_single_tag(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        tag: [u8; 32],
        roles: &[TagRole],
        cursors: &mut WatchCursors,
        limit: Duration,
        evict_health: Option<(&[u8], u64)>,
        context: &str,
    ) -> Option<PullResult> {
        let _attempt = match self.try_acquire_attempt(url) {
            Some(a) => a,
            None => {
                if let Some((evict_gid, evict_pos)) = evict_health {
                    let mut st = inner.lock_state();
                    let active = inner.with_fast_cap(&mut st, evict_gid, |st, mono_now, fast_cap| {
                        let Some(g) = st.groups.get_mut(evict_gid).filter(|g| {
                            g.mls.active()
                                && g.evict.is_waiting_at(evict_pos)
                                && !g.evict.timed_out_capped(mono_now, fast_cap)
                        }) else {
                            return false;
                        };
                        // Explicit breaker refusal while the gate is live counts as an attempted URL.
                        g.evict.record_attempted_url(evict_pos, url, mono_now);
                        true
                    });
                    if !active {
                        return Some(PullResult::gate_expired(self.mono_ms()));
                    }
                }
                return None;
            }
        };
        let carrier = match self.get_carrier(url) {
            Ok(c) => c,
            Err(err) => {
                let cerr = CarrierError::Transport(format!("{err:#}"));
                if let Some((evict_gid, evict_pos)) = evict_health {
                    if !self.record_evict_error_fenced(inner, evict_gid, evict_pos, url, &cerr, true) {
                        return Some(PullResult::gate_expired(self.mono_ms()));
                    }
                } else {
                    self.record_error(inner, url, &cerr);
                }
                tracing::debug!("{context} handle for {url} failed: {err:#}");
                return None;
            }
        };
        match self
            .pull_tag_from_inner(
                inner,
                url,
                &carrier,
                tag,
                roles,
                cursors,
                Some(limit),
                evict_health,
            )
            .await
        {
            Ok(res) if res.gate_expired => Some(res),
            Ok(res) if !res.backpressure && res.token.is_some() => Some(res),
            Ok(_) => None,
            Err(err) => {
                if let Some((evict_gid, evict_pos)) = evict_health {
                    if !self.record_evict_error_fenced(inner, evict_gid, evict_pos, url, &err, false) {
                        return Some(PullResult::gate_expired(self.mono_ms()));
                    }
                } else {
                    self.record_error(inner, url, &err);
                }
                tracing::debug!("{context} on {url} failed: {err}");
                None
            }
        }
    }

    /// Runs a bounded pull sweep across ALL retained epochs `{e - 1, e}` of `gid` (gated on `initial_head_checked`)
    /// and updates per-epoch `g.last_pull_started_at[ep]` inside `inner.lock()` ONLY while `epoch_gen.still(&token)`
    /// holds (Astra H5 + H8). Returns `true` iff every retained epoch swept cleanly.
    pub(crate) async fn pull_current(self: &Arc<Self>, inner: &Arc<Inner>, gid: &[u8], limit: Duration) -> bool {
        if self.is_shutdown() {
            return false;
        }
        let retained: Vec<(u64, super::EpochCarrier)> = {
            let st = inner.read_state();
            let Some(g) = st.groups.get(gid).filter(|g| g.mls.active() && g.initial_head_checked) else {
                return false;
            };
            g.epochs.iter().map(|(&ep, ec)| (ep, ec.clone())).collect()
        };
        if retained.is_empty() {
            return false;
        }

        let mut cursors = WatchCursors::default();
        let mut pulled: Vec<(u64, u64, String, GenToken)> = Vec::with_capacity(retained.len());
        let mut all_ok = true;
        for (ep, ec) in &retained {
            let roles = vec![TagRole::GroupEpoch {
                gid: gid.to_vec(),
                epoch: *ep,
                outer_aead_key: ec.keys.outer_aead_key,
            }];
            if let Some(res) = self
                .pull_single_tag(
                    inner,
                    &ec.carrier_url,
                    ec.keys.tag,
                    &roles,
                    &mut cursors,
                    limit,
                    None,
                    "pull_current",
                )
                .await
                && let Some(token) = res.token
            {
                pulled.push((*ep, res.sweep_started, ec.carrier_url.clone(), token));
            } else {
                all_ok = false;
            }
        }
        if self.is_shutdown() {
            return false;
        }

        let mut applied_any = false;
        let mut all_valid = all_ok;
        {
            let mut st = inner.lock();
            if let Some(g) = st.groups.get_mut(gid) {
                let cur_ep = g.mls.epoch();
                if let Some(cur_ec) = g.epochs.get(&cur_ep) {
                    g.carrier_healthy = self.registry.is_healthy(&cur_ec.carrier_url);
                }
                for (ep, ts, url, token) in &pulled {
                    if !self.registry.fence_still_settled(url, token) {
                        all_valid = false;
                        continue;
                    }
                    if g.epochs.contains_key(ep) {
                        let entry = g.last_pull_started_mono.entry(*ep).or_insert(0);
                        *entry = (*entry).max(*ts);
                    }
                    g.evict.clear_catchup_for_url(url);
                    applied_any = true;
                }
                st.quiet = !applied_any;
            } else {
                st.quiet = true;
            }
        }
        all_valid && applied_any
    }

    /// Executes async `EvictPull` outside `Step`: pulls each target `(epoch, tag, carrier_url)` bounded by the live
    /// eviction gate deadline (and per-page `PULL_TIMEOUT` / HTTP idle timeout), ingests atomically in `Step`s, marks
    /// drained epochs, reconciles durable `overflow_retry_cursor` only on generation-valid completion without
    /// re-hitting `CapFull` (breaking Neon H2's 0 ms spin loop), arms backoff via `next_open_wait(url)` on failure (no
    /// 1 Hz polling), advances the log on drain or timeout, and continues `read_group` if the epoch moved forward.
    pub(super) async fn run_evict_pull(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        gid: Vec<u8>,
        position: u64,
        targets: Vec<EvictTarget>,
    ) {
        struct EvictGuard {
            inner: Arc<Inner>,
            gid: Vec<u8>,
            position: u64,
            armed: bool,
        }
        impl Drop for EvictGuard {
            fn drop(&mut self) {
                if self.armed {
                    if let Ok(mut st) = self.inner.state.lock()
                        && let Some(g) = st.groups.get_mut(&self.gid)
                    {
                        g.evict.pull_done(self.position);
                    }
                    self.inner.poke.notify_one();
                }
            }
        }
        let mut guard = EvictGuard { inner: inner.clone(), gid: gid.clone(), position, armed: true };

        let mut raw_outcomes: Vec<EvictOutcome> = Vec::with_capacity(targets.len());
        let mut failed_urls: Vec<String> = Vec::new();
        let mut cursors = WatchCursors::default();
        let mut gate_cancelled = false;

        for target in &targets {
            if !matches!(check_evict_gate(inner, &gid, position), EvictGateState::Remaining(_)) {
                gate_cancelled = true;
                break;
            }
            let roles = vec![TagRole::GroupEpoch {
                gid: gid.clone(),
                epoch: target.epoch,
                outer_aead_key: target.outer_aead_key,
            }];

            let pull_res = tokio::select! {
                biased;
                _ = wait_for_gate_end(inner, &gid, position) => {
                    gate_cancelled = true;
                    break;
                }
                res = self.pull_single_tag(
                    inner,
                    &target.carrier_url,
                    target.tag,
                    &roles,
                    &mut cursors,
                    PULL_TIMEOUT,
                    Some((&gid, position)),
                    "EvictPull",
                ) => res,
            };
            if pull_res.as_ref().is_some_and(|r| r.gate_expired) {
                gate_cancelled = true;
                break;
            }
            let (ok, transport_failed, token) = match pull_res.filter(|r| {
                r.token
                    .as_ref()
                    .is_some_and(|t| self.registry.fence_still_settled(&target.carrier_url, t))
            }) {
                Some(res) => (true, false, res.token),
                None => (false, true, None),
            };
            if !ok && !failed_urls.contains(&target.carrier_url) {
                failed_urls.push(target.carrier_url.clone());
            }
            raw_outcomes.push(EvictOutcome {
                epoch: target.epoch,
                carrier_url: target.carrier_url.clone(),
                ok,
                transport_failed,
                token: if ok { token } else { None },
            });
        }

        if self.is_shutdown() {
            guard.armed = false;
            return;
        }

        let continue_reading = {
            let mut st = inner.lock();
            guard.armed = false;
            let mono_now = st.mono_ms();
            let before_epoch = st.groups.get(&gid).map(|g| g.mls.epoch());
            let (any_epoch_drained, timed_out, reevaluate_gate, deferred_local_retry) = if let Some(g) = st.groups.get_mut(&gid) {
                let is_active = g.evict.is_waiting_at(position);
                g.evict.pull_done(position);
                let mut outcomes = Vec::with_capacity(raw_outcomes.len());
                for mut outcome in raw_outcomes {
                    if outcome.ok
                        && !outcome
                            .token
                            .as_ref()
                            .is_some_and(|t| self.registry.fence_still_settled(&outcome.carrier_url, t))
                    {
                        outcome.ok = false;
                        outcome.token = None;
                        if !failed_urls.contains(&outcome.carrier_url) {
                            failed_urls.push(outcome.carrier_url.clone());
                        }
                    }
                    outcomes.push(outcome);
                }
                let any_epoch_drained = if is_active {
                    g.evict.merge_outcomes(position, outcomes, mono_now)
                } else {
                    false
                };
                let timed_out = is_active && {
                    let fast_commits = inner.fast_commits.lock().unwrap();
                    let now_ms = self.mono_ms();
                    let fast_cap = fast_commits.get(&gid).is_some_and(|&n| n > 0).then_some(EVICT_WAIT_FAST_MS);
                    g.evict.timed_out_capped(now_ms, fast_cap)
                };
                // Arm retry backoff ONLY for the active commit when ANY target failed (including partial multi-target
                // success) so a late completion from an older timed-out commit never delays a newer commit (Astra M2).
                if is_active && !failed_urls.is_empty() && !timed_out {
                    let breaker_wait = failed_urls
                        .iter()
                        .filter_map(|u| self.next_open_wait(u))
                        .min();
                    g.evict.arm_retry_backoff(mono_now, breaker_wait);
                }
                let deferred_local_retry = is_active && g.evict.has_future_local_retry(mono_now);
                (any_epoch_drained, timed_out, is_active && gate_cancelled, deferred_local_retry)
            } else {
                st.quiet = true;
                return;
            };
            if (any_epoch_drained || timed_out || reevaluate_gate) && !deferred_local_retry {
                if let Err(err) = inner.advance(&mut st, &gid) {
                    tracing::debug!("advance after EvictPull for {}: {err:#}", hex(&gid));
                    if let Some(g) = st.groups.get_mut(&gid)
                        && g.mls.active()
                        && g.evict.is_waiting_at(position)
                        && !g.evict.is_in_flight()
                    {
                        g.evict.arm_local_retry_backoff(mono_now);
                    }
                }
                let after_epoch = st.groups.get(&gid).filter(|g| g.mls.active()).map(|g| g.mls.epoch());
                after_epoch.is_some() && after_epoch != before_epoch
            } else {
                // Leave `st.quiet = false` so `Step::drop` pokes `polling()` to wake at `retry_at`.
                false
            }
        };

        // If `advance()` moved into a new epoch's log, keep reading subsequent epochs right away so multi-epoch
        // startup or offline catch-up never stalls between epochs.
        if continue_reading && !self.is_shutdown() {
            let _ = inner.read_group(&gid).await;
        }
    }
}
