//! Carrier health updates, shared multi-URL tag sweep (`sweep_tag`), `pull_current`, and `run_evict_pull`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use lmk_carrier::CarrierError;
use zeroize::Zeroize;

use super::downlink::TagRole;
use super::store_epoch::WatchCursors;
use super::{CarrierManager, EVICT_PULL_TIMEOUT, HEADS_OFFLINE_MS, epoch_seed, jitter_pct};
use crate::{Inner, hex, now};

#[derive(Clone)]
pub(crate) struct EvictTarget {
    pub epoch: u64,
    pub tag: [u8; 32],
    pub outer_aead_key: [u8; 32],
    pub carrier_urls: Vec<String>,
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

pub(super) struct SweepOutcome {
    pub(super) ok_urls: Vec<String>,
    pub(super) all_non_open_ok: bool,
}

impl CarrierManager {
    /// Updates `sweep_gen`, `last_sweep_started_at`, `active_healthy_servers`, and `carrier_degraded` after a pull
    /// completes on a single-URL group (multi-URL groups update full sweep gen via `pull_current`).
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
        let mut st = inner.lock();
        for role in roles {
            let TagRole::GroupEpoch { gid, epoch, .. } = role else { continue };
            let Some(g) = st.groups.get_mut(gid) else { continue };
            if g.mls.epoch() != *epoch {
                continue;
            }
            let Some(ec) = g.epochs.get(epoch) else { continue };
            let total_urls = ec.carrier_urls.len();
            let degraded = ec.carrier_urls.iter().any(|u| self.is_open(u));
            let healthy = ec.carrier_urls.iter().filter(|u| !self.is_open(u)).count();
            g.active_healthy_servers = healthy;
            g.carrier_degraded = degraded;
            // For single-URL groups (or when only 1 non-Open URL exists), this pull is a complete sweep across all non-Open URLs!
            if (total_urls <= 1 || healthy == 1) && ec.carrier_urls.iter().any(|u| u == url) {
                g.sweep_gen = g.sweep_gen.saturating_add(1);
                g.last_sweep_started_at = g.last_sweep_started_at.max(sweep_started);
            }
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
                g.carrier_degraded = ec.carrier_urls.iter().any(|u| self.is_open(u));
                g.active_healthy_servers = ec.carrier_urls.iter().filter(|u| !self.is_open(u)).count();
                if g.active_healthy_servers == 0 && g.next_heads_check_at > 0 {
                    let clamp = now_ms + jitter_pct(HEADS_OFFLINE_MS, 20, now_ms ^ epoch_seed(gid));
                    g.next_heads_check_at = g.next_heads_check_at.min(clamp);
                }
            }
        }
    }

    /// Sweeps `tag` across all `urls` using `now_ms` captured once by the caller: an `Open` URL is skipped without
    /// failing `all_non_open_ok`, whereas a non-`Open` backoff, transport/handle error, pull error, or local
    /// backpressure clears `all_non_open_ok`.
    #[allow(clippy::too_many_arguments)]
    async fn sweep_tag(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        urls: &[String],
        tag: [u8; 32],
        roles: &[TagRole],
        cursors: &mut WatchCursors,
        limit: Duration,
        now_ms: u64,
        context: &str,
    ) -> SweepOutcome {
        let mut ok_urls = Vec::new();
        let mut all_non_open_ok = true;
        for url in urls {
            let Some(_attempt) = self.try_acquire_attempt(url, now_ms) else {
                if !self.is_open(url) {
                    all_non_open_ok = false;
                }
                continue;
            };
            let carrier = match self.get_carrier(url) {
                Ok(c) => c,
                Err(err) => {
                    tracing::debug!("{context} handle for {url} failed: {err:#}");
                    self.record_error(inner, url, &CarrierError::Transport(format!("{err:#}")));
                    all_non_open_ok = false;
                    continue;
                }
            };
            match self
                .pull_tag_to_head(inner, url, &carrier, tag, roles, cursors, Some(limit))
                .await
            {
                Ok(backpressure) => {
                    if backpressure {
                        all_non_open_ok = false;
                    } else {
                        ok_urls.push(url.clone());
                    }
                }
                Err(err) => {
                    tracing::debug!("{context} on {url} failed: {err}");
                    self.record_error(inner, url, &err);
                    all_non_open_ok = false;
                }
            }
        }
        SweepOutcome { ok_urls, all_non_open_ok }
    }

    /// Runs a bounded full pull sweep of `gid`'s current epoch across ALL non-`Open` carrier URLs.
    /// Increments `g.sweep_gen` and stamps `g.last_sweep_started_at` ONLY when `>= 1` server succeeded across all
    /// non-`Open` URLs. Returns whether a complete sweep succeeded.
    pub(crate) async fn pull_current(self: &Arc<Self>, inner: &Arc<Inner>, gid: &[u8], limit: Duration) -> bool {
        if self.is_shutdown() {
            return false;
        }
        let Some((epoch, ec)) = ({
            let mut st = inner.lock();
            st.quiet = true;
            st.groups
                .get(gid)
                .filter(|g| g.mls.active())
                .and_then(|g| {
                    let ep = g.mls.epoch();
                    g.epochs.get(&ep).cloned().map(|ec| (ep, ec))
                })
        }) else {
            return false;
        };
        let sweep_started = now();
        let roles = vec![TagRole::GroupEpoch {
            gid: gid.to_vec(),
            epoch,
            outer_aead_key: ec.keys.outer_aead_key,
        }];
        let mut cursors = WatchCursors::default();
        let now_ms = now();
        let outcome = self
            .sweep_tag(inner, &ec.carrier_urls, ec.keys.tag, &roles, &mut cursors, limit, now_ms, "pull_current")
            .await;
        if self.is_shutdown() {
            return false;
        }
        let (healthy, degraded) = self.registry.health_snapshot(&ec.carrier_urls);
        let swept_all = !outcome.ok_urls.is_empty() && outcome.all_non_open_ok;
        let mut st = inner.lock();
        if let Some(g) = st.groups.get_mut(gid)
            && g.mls.epoch() == epoch
        {
            g.active_healthy_servers = healthy;
            g.carrier_degraded = degraded;
            if swept_all {
                g.sweep_gen = g.sweep_gen.saturating_add(1);
                g.last_sweep_started_at = g.last_sweep_started_at.max(sweep_started);
            }
            st.quiet = !swept_all;
        } else {
            st.quiet = true;
        }
        swept_all
    }

    /// Executes async `EvictPull` outside `Step`: pulls each target `(epoch, tag, remaining_carrier_urls)` with
    /// `10 s` timeout, ingests atomically in `Step`s, records each drained URL in `g.evict_pulled_urls`, and marks
    /// `g.evict_pulled` ONLY once ALL non-`Open` URLs for that epoch complete (retrying failed URLs until
    /// `EVICT_WAIT_*` elapses).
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
                        && g.evict_in_flight == Some(self.position)
                    {
                        g.evict_in_flight = None;
                    }
                    self.inner.poke.notify_one();
                }
            }
        }
        let mut guard = EvictGuard { inner: inner.clone(), gid: gid.clone(), position, armed: true };

        struct TargetOutcome {
            epoch: u64,
            ok_urls: Vec<String>,
            all_non_open_ok: bool,
        }
        let mut outcomes: Vec<TargetOutcome> = Vec::with_capacity(targets.len());
        let mut any_server_ok = false;
        let mut cursors = WatchCursors::default();
        let now_ms = now();

        for target in &targets {
            let roles = vec![TagRole::GroupEpoch {
                gid: gid.clone(),
                epoch: target.epoch,
                outer_aead_key: target.outer_aead_key,
            }];
            let outcome = self
                .sweep_tag(
                    inner,
                    &target.carrier_urls,
                    target.tag,
                    &roles,
                    &mut cursors,
                    EVICT_PULL_TIMEOUT,
                    now_ms,
                    "EvictPull",
                )
                .await;
            if !outcome.ok_urls.is_empty() {
                any_server_ok = true;
            }
            outcomes.push(TargetOutcome {
                epoch: target.epoch,
                ok_urls: outcome.ok_urls,
                all_non_open_ok: outcome.all_non_open_ok,
            });
        }

        if self.is_shutdown() {
            guard.armed = false;
            return;
        }

        {
            let mut st = inner.lock();
            guard.armed = false;
            let now_ms = st.tick();
            let mut any_epoch_drained = false;
            let timed_out;
            if let Some(g) = st.groups.get_mut(&gid) {
                if g.evict_in_flight == Some(position) {
                    g.evict_in_flight = None;
                }
                if any_server_ok {
                    g.evict_catchup_wait_since = None;
                }
                for outcome in outcomes {
                    let set = g.evict_pulled_urls.entry(outcome.epoch).or_default();
                    let had_some = !set.is_empty();
                    let any_new = !outcome.ok_urls.is_empty();
                    set.extend(outcome.ok_urls);
                    if outcome.all_non_open_ok && (any_new || had_some) {
                        g.evict_pulled.insert(outcome.epoch);
                        any_epoch_drained = true;
                    }
                }
                timed_out = g
                    .evict_wait_since
                    .is_some_and(|s| g.evict_wait_limit > 0 && now_ms.saturating_sub(s) >= g.evict_wait_limit);
            } else {
                st.quiet = true;
                return;
            }
            if any_epoch_drained || timed_out {
                if let Err(err) = inner.advance(&mut st, &gid) {
                    tracing::debug!("advance after EvictPull for {}: {err:#}", hex(&gid));
                }
            } else {
                st.quiet = true;
            }
        }
    }
}
