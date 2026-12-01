//! Single-URL carrier health updates, per-epoch pull sweeps (`pull_current` across ALL retained `{e-1, e}`), and
//! async `run_evict_pull`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use lmk_carrier::CarrierError;
use zeroize::Zeroize;

use super::downlink::TagRole;
use super::store_epoch::WatchCursors;
use super::{CarrierManager, EVICT_PULL_TIMEOUT, HEADS_OFFLINE_MS, epoch_seed, jitter_pct};
use crate::reading::EvictOutcome;
use crate::{Inner, hex, now};

#[derive(Clone)]
pub(crate) struct EvictTarget {
    pub epoch: u64,
    pub tag: [u8; 32],
    pub outer_aead_key: [u8; 32],
    pub carrier_url: String,
    /// Optional explicit start cursor to re-pull an author's overflow-dropped suffix before evicting `epoch`.
    pub from_cursor: Option<u64>,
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
    /// Updates per-epoch `last_pull_started_at` and single-URL `carrier_healthy` after a watcher pull completes.
    pub(super) fn note_group_pull_completed(
        &self,
        inner: &Arc<Inner>,
        url: &str,
        roles: &[TagRole],
        sweep_started: u64,
    ) {
        if self.is_shutdown() {
            return;
        }
        let healthy = self.registry.is_healthy(url);
        let mut st = inner.lock();
        let mut updated = false;
        for role in roles {
            let TagRole::GroupEpoch { gid, epoch, .. } = role else { continue };
            let Some(g) = st.groups.get_mut(gid) else { continue };
            let Some(ec) = g.epochs.get(epoch) else { continue };
            if ec.carrier_url != url {
                continue;
            }
            let entry = g.last_pull_started_at.entry(*epoch).or_insert(0);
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
        let now_ms = now();
        let mut st = inner.lock();
        for (gid, g) in st.groups.iter_mut() {
            let epoch = g.mls.epoch();
            if let Some(ec) = g.epochs.get(&epoch) {
                g.carrier_healthy = self.registry.is_healthy(&ec.carrier_url);
                if !g.carrier_healthy && g.next_heads_check_at > 0 {
                    let clamp = now_ms + jitter_pct(HEADS_OFFLINE_MS, 20, now_ms ^ epoch_seed(gid));
                    g.next_heads_check_at = g.next_heads_check_at.min(clamp);
                }
            }
        }
    }

    /// Pulls a single `(url, tag)` to head under circuit-breaker admission with timeout `limit`.
    /// Returns `true` iff the pull completed cleanly without error or backpressure.
    #[allow(clippy::too_many_arguments)]
    async fn pull_single_tag(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        tag: [u8; 32],
        roles: &[TagRole],
        cursors: &mut WatchCursors,
        limit: Duration,
        now_ms: u64,
        from_cursor: Option<u64>,
        context: &str,
    ) -> bool {
        let Some(_attempt) = self.try_acquire_attempt(url, now_ms) else {
            return false;
        };
        let carrier = match self.get_carrier(url) {
            Ok(c) => c,
            Err(err) => {
                tracing::debug!("{context} handle for {url} failed: {err:#}");
                self.record_error(inner, url, &CarrierError::Transport(format!("{err:#}")));
                return false;
            }
        };
        match self
            .pull_tag_from(inner, url, &carrier, tag, roles, cursors, Some(limit), from_cursor)
            .await
        {
            Ok(backpressure) => !backpressure,
            Err(err) => {
                tracing::debug!("{context} on {url} failed: {err}");
                self.record_error(inner, url, &err);
                false
            }
        }
    }

    /// Runs a targeted pull from `from_cursor` to recover an author's overflow-dropped `SavedUnopened` suffix.
    /// Restores `overflow_retry_cursor` on transient failure so recovery retries once the carrier is reachable.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_targeted_pull(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        gid: Vec<u8>,
        epoch: u64,
        tag: [u8; 32],
        outer_aead_key: [u8; 32],
        carrier_url: String,
        from_cursor: u64,
    ) {
        if self.is_shutdown() {
            return;
        }
        let sweep_started = now();
        let roles = vec![TagRole::GroupEpoch { gid: gid.clone(), epoch, outer_aead_key }];
        let mut cursors = WatchCursors::default();
        let ok = self
            .pull_single_tag(
                inner,
                &carrier_url,
                tag,
                &roles,
                &mut cursors,
                EVICT_PULL_TIMEOUT,
                sweep_started,
                Some(from_cursor),
                "TargetedPull",
            )
            .await;
        if self.is_shutdown() {
            return;
        }
        let mut st = inner.lock();
        if let Some(g) = st.groups.get_mut(&gid) {
            if ok {
                if g.epochs.contains_key(&epoch) {
                    let entry = g.last_pull_started_at.entry(epoch).or_insert(0);
                    *entry = (*entry).max(sweep_started);
                }
                g.evict.clear_catchup_for_url(&carrier_url);
            } else {
                // Re-arm overflow recovery cursor on any active author that had no newer cursor recorded.
                for a in &mut g.rec.authors {
                    if !a.ended && a.overflow_retry_cursor.is_none() {
                        a.overflow_retry_cursor = Some((epoch, from_cursor));
                    }
                }
                let _ = st.save(&gid);
            }
        }
    }

    /// Runs a bounded pull sweep across ALL retained epochs `{e - 1, e}` of `gid` and updates per-epoch
    /// `g.last_pull_started_at[ep]` for every epoch that completed cleanly. Returns `true` iff every retained epoch
    /// swept cleanly.
    pub(crate) async fn pull_current(self: &Arc<Self>, inner: &Arc<Inner>, gid: &[u8], limit: Duration) -> bool {
        if self.is_shutdown() {
            return false;
        }
        let retained: Vec<(u64, super::EpochCarrier)> = {
            let st = inner.read_state();
            let Some(g) = st.groups.get(gid).filter(|g| g.mls.active()) else {
                return false;
            };
            g.epochs.iter().map(|(&ep, ec)| (ep, ec.clone())).collect()
        };
        if retained.is_empty() {
            return false;
        }

        let mut cursors = WatchCursors::default();
        let mut pulled: Vec<(u64, u64, String)> = Vec::with_capacity(retained.len());
        let mut all_ok = true;
        for (ep, ec) in &retained {
            let sweep_started = now();
            let roles = vec![TagRole::GroupEpoch {
                gid: gid.to_vec(),
                epoch: *ep,
                outer_aead_key: ec.keys.outer_aead_key,
            }];
            let ok = self
                .pull_single_tag(
                    inner,
                    &ec.carrier_url,
                    ec.keys.tag,
                    &roles,
                    &mut cursors,
                    limit,
                    sweep_started,
                    None,
                    "pull_current",
                )
                .await;
            if ok {
                pulled.push((*ep, sweep_started, ec.carrier_url.clone()));
            } else {
                all_ok = false;
            }
        }
        if self.is_shutdown() {
            return false;
        }

        let mut st = inner.lock();
        if let Some(g) = st.groups.get_mut(gid) {
            let cur_ep = g.mls.epoch();
            if let Some(cur_ec) = g.epochs.get(&cur_ep) {
                g.carrier_healthy = self.registry.is_healthy(&cur_ec.carrier_url);
            }
            for (ep, ts, url) in &pulled {
                if g.epochs.contains_key(ep) {
                    let entry = g.last_pull_started_at.entry(*ep).or_insert(0);
                    *entry = (*entry).max(*ts);
                }
                g.evict.clear_catchup_for_url(url);
            }
            st.quiet = pulled.is_empty();
        } else {
            st.quiet = true;
        }
        all_ok && !pulled.is_empty()
    }

    /// Executes async `EvictPull` outside `Step`: pulls each target `(epoch, tag, carrier_url)` with `10 s` timeout,
    /// ingests atomically in `Step`s, marks drained epochs, arms backoff via `next_open_wait(url)` on failure (no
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

        let mut raw_outcomes: Vec<(EvictOutcome, super::store_epoch::StoreEpochGen, Option<super::store_epoch::GenToken>)> =
            Vec::with_capacity(targets.len());
        let mut failed_urls: Vec<String> = Vec::new();
        let mut cursors = WatchCursors::default();
        let now_ms = now();

        for target in &targets {
            let epoch_gen = self.store_epoch_gen(&target.carrier_url);
            let token = epoch_gen.token();
            let roles = vec![TagRole::GroupEpoch {
                gid: gid.clone(),
                epoch: target.epoch,
                outer_aead_key: target.outer_aead_key,
            }];
            let ok = if token.is_some() {
                self.pull_single_tag(
                    inner,
                    &target.carrier_url,
                    target.tag,
                    &roles,
                    &mut cursors,
                    EVICT_PULL_TIMEOUT,
                    now_ms,
                    target.from_cursor,
                    "EvictPull",
                )
                .await
            } else {
                false
            };
            let ok = ok && token.as_ref().is_some_and(|t| epoch_gen.still(t));
            if !ok && !failed_urls.contains(&target.carrier_url) {
                failed_urls.push(target.carrier_url.clone());
            }
            raw_outcomes.push((
                EvictOutcome { epoch: target.epoch, carrier_url: target.carrier_url.clone(), ok },
                epoch_gen,
                token,
            ));
        }

        if self.is_shutdown() {
            guard.armed = false;
            return;
        }

        let continue_reading = {
            let mut st = inner.lock();
            guard.armed = false;
            let now_ms = st.tick();
            // Re-verify store-epoch generation under `inner.lock()` so a concurrent wipe never marks an epoch drained.
            let mut outcomes = Vec::with_capacity(raw_outcomes.len());
            for (mut outcome, epoch_gen, token) in raw_outcomes {
                if outcome.ok && !token.as_ref().is_some_and(|t| epoch_gen.still(t)) {
                    outcome.ok = false;
                    if !failed_urls.contains(&outcome.carrier_url) {
                        failed_urls.push(outcome.carrier_url.clone());
                    }
                }
                outcomes.push(outcome);
            }
            let before_epoch = st.groups.get(&gid).map(|g| g.mls.epoch());
            let (any_epoch_drained, timed_out) = if let Some(g) = st.groups.get_mut(&gid) {
                let is_active = g.evict.is_waiting_at(position);
                g.evict.pull_done(position);
                let any_epoch_drained = if is_active {
                    g.evict.merge_outcomes(position, outcomes, now_ms)
                } else {
                    false
                };
                let timed_out = is_active && g.evict.timed_out(now_ms);
                // Arm retry backoff ONLY for the active commit when ANY target failed (including partial multi-target
                // success) so a late completion from an older timed-out commit never delays a newer commit (Astra M2).
                if is_active && !failed_urls.is_empty() && !timed_out {
                    let breaker_wait = failed_urls
                        .iter()
                        .filter_map(|u| self.next_open_wait(u, now_ms))
                        .min();
                    g.evict.arm_retry_backoff(now_ms, breaker_wait);
                }
                (any_epoch_drained, timed_out)
            } else {
                st.quiet = true;
                return;
            };
            if any_epoch_drained || timed_out {
                if let Err(err) = inner.advance(&mut st, &gid) {
                    tracing::debug!("advance after EvictPull for {}: {err:#}", hex(&gid));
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
