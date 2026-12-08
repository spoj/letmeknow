//! Single-URL carrier health updates, per-epoch pull sweeps (`pull_current` across retained `{e-1, e}`), and
//! uniform single-pass bounded `run_evict_pull`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use lmk_carrier::{CarrierError, PULL_TIMEOUT};
use zeroize::Zeroize;

use super::downlink::{PullResult, TagRole};
use super::store_epoch::{GenToken, WatchCursors};
use super::{CarrierManager, HEADS_OFFLINE_MS, epoch_seed, jitter_pct};
use crate::reading::EvictOutcome;
use crate::{Inner, hex};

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
    #[allow(clippy::too_many_arguments)]
    async fn pull_single_tag(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        tag: [u8; 32],
        roles: &[TagRole],
        cursors: &mut WatchCursors,
        limit: Duration,
        context: &str,
    ) -> Option<PullResult> {
        let _attempt = self.try_acquire_attempt(url)?;
        let carrier = match self.get_carrier(url) {
            Ok(c) => c,
            Err(err) => {
                self.record_error(inner, url, &CarrierError::Transport(format!("{err:#}")));
                tracing::debug!("{context} handle for {url} failed: {err:#}");
                return None;
            }
        };
        match self.pull_tag_to_head(inner, url, &carrier, tag, roles, cursors, Some(limit)).await {
            Ok(res) if !res.backpressure && res.token.is_some() => Some(res),
            Ok(_) => None,
            Err(err) => {
                self.record_error(inner, url, &err);
                tracing::debug!("{context} on {url} failed: {err}");
                None
            }
        }
    }

    /// Runs a bounded pull sweep across retained epochs `{e - 1, e}` of `gid` (gated on `initial_head_checked`).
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
                .pull_single_tag(inner, &ec.carrier_url, ec.keys.tag, &roles, &mut cursors, limit, "pull_current")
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

    /// Runs a uniform single-pass bounded pre-eviction pull for `(gid, position)`.
    /// Cancels on `deadline_ms` via `tokio::select!` (dropping the pull future without recording a breaker error),
    /// updates `Evict.catchup_since` and drained markers under `inner.lock()`, and advances the log once drained or timed out.
    pub(super) async fn run_evict_pull(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        gid: Vec<u8>,
        position: u64,
        targets: Vec<EvictTarget>,
        deadline_ms: u64,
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

        let mut outcomes: Vec<EvictOutcome> = Vec::with_capacity(targets.len());
        let mut failed_urls: Vec<String> = Vec::new();
        let mut active_url: Option<String> = None;
        let mut cursors = WatchCursors::default();

        let rem_ms = deadline_ms.saturating_sub(self.mono_ms());
        let timed_out_select = {
            let pull_fut = async {
                for target in &targets {
                    if self.is_shutdown() {
                        break;
                    }
                    active_url = Some(target.carrier_url.clone());
                    let roles = vec![TagRole::GroupEpoch {
                        gid: gid.clone(),
                        epoch: target.epoch,
                        outer_aead_key: target.outer_aead_key,
                    }];
                    let res = self
                        .pull_single_tag(
                            inner,
                            &target.carrier_url,
                            target.tag,
                            &roles,
                            &mut cursors,
                            PULL_TIMEOUT,
                            "EvictPull",
                        )
                        .await
                        .filter(|r| {
                            r.token
                                .as_ref()
                                .is_some_and(|t| self.registry.fence_still_settled(&target.carrier_url, t))
                        });
                    active_url = None;
                    match res {
                        Some(r) => outcomes.push(EvictOutcome {
                            epoch: target.epoch,
                            carrier_url: target.carrier_url.clone(),
                            ok: true,
                            token: r.token,
                        }),
                        None => {
                            if !failed_urls.contains(&target.carrier_url) {
                                failed_urls.push(target.carrier_url.clone());
                            }
                            outcomes.push(EvictOutcome {
                                epoch: target.epoch,
                                carrier_url: target.carrier_url.clone(),
                                ok: false,
                                token: None,
                            });
                        }
                    }
                }
            };
            tokio::select! {
                biased;
                _ = tokio::time::sleep(Duration::from_millis(rem_ms)) => true,
                _ = pull_fut => false,
            }
        };

        if let Some(hung_url) = active_url.take()
            && !failed_urls.contains(&hung_url)
        {
            failed_urls.push(hung_url);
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
            let (should_advance, deferred_local_retry) = if let Some(g) = st.groups.get_mut(&gid) {
                let is_active = g.evict.is_waiting_at(position);
                g.evict.pull_done(position);
                for outcome in &mut outcomes {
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
                }
                let any_drained = if is_active {
                    g.evict.merge_outcomes(position, outcomes, &failed_urls, mono_now)
                } else {
                    false
                };
                let timed_out = is_active && (timed_out_select || g.evict.timed_out(mono_now));
                if is_active && !failed_urls.is_empty() && !timed_out {
                    let breaker_wait = failed_urls.iter().filter_map(|u| self.next_open_wait(u)).min();
                    g.evict.arm_retry_backoff(mono_now, breaker_wait);
                }
                let deferred = is_active && g.evict.has_future_local_retry(mono_now);
                (is_active && (any_drained || timed_out), deferred)
            } else {
                st.quiet = true;
                return;
            };
            if should_advance && !deferred_local_retry {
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
                false
            }
        };

        if continue_reading && !self.is_shutdown() {
            let _ = inner.read_group(&gid).await;
        }
    }
}
