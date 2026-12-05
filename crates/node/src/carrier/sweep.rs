//! Single-URL carrier health updates, per-epoch pull sweeps (`pull_current` across ALL retained `{e-1, e}`), and
//! async `run_evict_pull`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use lmk_carrier::{CarrierError, PULL_TIMEOUT};
use lmk_proto::Bytes;
use zeroize::Zeroize;

use super::downlink::{PullResult, TagRole};
use super::store_epoch::{GenToken, WatchCursors};
use super::uplink::advance_backoff;
use super::{CarrierManager, HEADS_OFFLINE_MS, PULL_CURRENT_COOLDOWN_MS, epoch_seed, jitter_pct};
use crate::held::OverflowTarget;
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

/// Maximum quiescence + re-pull rounds inside a single `run_evict_pull` target when `CapFull` overflow recurs
/// after freeing `SavedUnopened` space (Astra H3 + Opus L5).
const MAX_EVICT_OVERFLOW_ROUNDS: usize = 16;

/// Per-author removal bounds (`author_key -> optional max allowed global seq`).
pub(crate) type AuthorBounds = BTreeMap<Bytes, Option<u64>>;

#[derive(Clone)]
pub(crate) struct EvictTarget {
    pub epoch: u64,
    pub tag: [u8; 32],
    pub outer_aead_key: [u8; 32],
    pub carrier_url: String,
    /// Optional explicit start cursor to re-pull an author's overflow-dropped suffix before evicting `epoch`.
    pub from_cursor: Option<u64>,
    /// Store-epoch generation sampled when `from_cursor` was captured; invalidates pre-wipe numeric cursors (Astra H4).
    pub from_cursor_token: Option<GenToken>,
    /// Specific owning author entries (with `overflow_gen`) for `from_cursor` in `epoch`.
    pub overflow_authors: Vec<OverflowTarget>,
    /// Optional author filter (`Some(removed_bounds)` when draining the live `ending` epoch during a removal commit,
    /// `None` when draining an evicting `e - 1` epoch for all authors).
    pub only_authors: Option<AuthorBounds>,
    /// Other epochs permanently retiring on this same commit whose already-pulled unopened rows may be quiesced
    /// when `epoch` hits `CapFull` overflow for an affected retiring author (Astra R6 H2 / Neon R7 M1 / Astra R7 H2):
    /// `(other_epoch, author_scope)` where `None` means all authors (on self-removal) and `Some(bounds)` strictly
    /// restricts cross-epoch quiescence to removed authors so surviving peers' live `e` (or non-overflowing `e - 1`)
    /// unopened rows are never prematurely drained.
    pub extra_retiring: Vec<(u64, Option<AuthorBounds>)>,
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

pub(super) struct PendingTargetedPull {
    pub(super) tag: [u8; 32],
    pub(super) outer_aead_key: [u8; 32],
    pub(super) carrier_url: String,
    pub(super) from_cursor: u64,
    pub(super) gen_token: Option<GenToken>,
    pub(super) authors: Vec<OverflowTarget>,
}

impl Drop for PendingTargetedPull {
    fn drop(&mut self) {
        self.outer_aead_key.zeroize();
    }
}

impl PendingTargetedPull {
    pub(super) fn merge(&mut self, from_cursor: u64, gen_token: Option<GenToken>, authors: Vec<OverflowTarget>) {
        if self.gen_token != gen_token {
            // A newer store generation superseded an older queued target: replace with the newer target.
            self.from_cursor = from_cursor;
            self.gen_token = gen_token;
            self.authors = authors;
            return;
        }
        self.from_cursor = self.from_cursor.min(from_cursor);
        for target in authors {
            if let Some(existing) = self
                .authors
                .iter_mut()
                .find(|e| e.key == target.key && e.joined == target.joined)
            {
                existing.from_cursor = existing.from_cursor.min(target.from_cursor);
                existing.overflow_gen = existing.overflow_gen.max(target.overflow_gen);
            } else {
                self.authors.push(target);
            }
        }
    }
}

#[derive(Default)]
pub(super) struct TargetedPullState {
    /// Currently running `(gid, epoch)` -> optional merged pending follow-up pull request.
    pub(super) in_flight: HashMap<(Vec<u8>, u64), Option<PendingTargetedPull>>,
    /// Per-`(gid, epoch)` retry cooldown after failure: `(consecutive_fails, next_allowed_at_ms)`.
    pub(super) cooldowns: HashMap<(Vec<u8>, u64), (u32, u64)>,
}

/// Reconciles durable `author.overflow_retry_cursor[epoch]` for `owning_authors` after a generation-valid pull
/// completed cleanly from `<= started_cursor`: clears an author's cursor ONLY if it did NOT re-hit `CapFull` during
/// this pull, its `overflow_gen` matches the value captured at dispatch (so a concurrent watcher overflow at the
/// same cursor is never erased, Opus L7), and no strictly earlier cursor arrived concurrently (Astra H6 + Opus L-N3).
/// Returns `true` iff any author's persisted cursor changed.
pub(crate) fn reconcile_overflow_cursors(
    g: &mut crate::G,
    gid: &[u8],
    epoch: u64,
    owning_authors: &[OverflowTarget],
    overflows: &HashMap<(Vec<u8>, u64, Bytes, u64), u64>,
) -> bool {
    let mut changed = false;
    for target in owning_authors {
        let Some(author) = g.author_mut(&target.key.0, target.joined) else { continue };
        let ovf_key = (gid.to_vec(), epoch, target.key.clone(), target.joined);
        if let Some(&new_ovf_cursor) = overflows.get(&ovf_key) {
            let cur = author.overflow_retry_cursor.get(&epoch).copied();
            let keep = match cur {
                Some(c) if c < target.from_cursor => c.min(new_ovf_cursor),
                _ => new_ovf_cursor,
            };
            if cur != Some(keep) {
                author.overflow_retry_cursor.insert(epoch, keep);
                changed = true;
            }
        } else if author.overflow_gen == target.overflow_gen
            && author.overflow_retry_cursor.get(&epoch).is_some_and(|&c| c >= target.from_cursor)
        {
            author.overflow_retry_cursor.remove(&epoch);
            changed = true;
        }
    }
    changed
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
        from_cursor: Option<(u64, Option<GenToken>)>,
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
                        return Some(PullResult::gate_expired(self.mono_ms(), HashMap::new()));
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
                        return Some(PullResult::gate_expired(self.mono_ms(), HashMap::new()));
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
                from_cursor,
                evict_health,
                || {},
            )
            .await
        {
            Ok(res) if res.gate_expired => Some(res),
            Ok(res) if !res.backpressure && res.token.is_some() => Some(res),
            Ok(_) => None,
            Err(err) => {
                if let Some((evict_gid, evict_pos)) = evict_health {
                    if !self.record_evict_error_fenced(inner, evict_gid, evict_pos, url, &err, false) {
                        return Some(PullResult::gate_expired(self.mono_ms(), HashMap::new()));
                    }
                } else {
                    self.record_error(inner, url, &err);
                }
                tracing::debug!("{context} on {url} failed: {err}");
                None
            }
        }
    }

    /// Runs a targeted pull from `from_cursor` to recover owning authors' overflow-dropped `SavedUnopened` suffix.
    /// Keeps durable `overflow_retry_cursor` intact across dispatch/failure, clears it ONLY after a generation-valid
    /// pull completes without re-hitting `CapFull` (Astra H6 + Opus L-N3), and drains any concurrently merged requests.
    pub(super) async fn run_targeted_pull(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        gid: Vec<u8>,
        epoch: u64,
        initial: PendingTargetedPull,
    ) {
        let mut current = initial;
        loop {
            if self.is_shutdown() {
                return;
            }
            let tag = current.tag;
            let outer_aead_key = current.outer_aead_key;
            let carrier_url = current.carrier_url.clone();
            let from_cursor = current.from_cursor;
            let gen_token = current.gen_token;
            let authors = current.authors.clone();
            drop(current);
            let epoch_gen = self.store_epoch_gen(&carrier_url);
            // Unified wipe fence (Astra H4): drop pre-wipe queued `TargetedPull` targets before hitting the new store.
            if !gen_token.is_some_and(|t| epoch_gen.still(&t)) {
                let next_pending = {
                    let mut tp = self.targeted_pulls.lock().unwrap();
                    tp.in_flight.get_mut(&(gid.clone(), epoch)).and_then(Option::take)
                };
                match next_pending {
                    Some(next) => {
                        current = next;
                        continue;
                    }
                    None => return,
                }
            }
            let roles = vec![TagRole::GroupEpoch { gid: gid.clone(), epoch, outer_aead_key }];
            let mut cursors = WatchCursors::default();
            let pull_res = self
                .pull_single_tag(
                    inner,
                    &carrier_url,
                    tag,
                    &roles,
                    &mut cursors,
                    PULL_TIMEOUT,
                    Some((from_cursor, gen_token)),
                    None,
                    "TargetedPull",
                )
                .await;
            if self.is_shutdown() {
                return;
            }
            let succeeded = {
                let mut st = inner.lock();
                if let Some(res) = pull_res
                    && let Some(token) = res.token
                    && self.registry.fence_still_settled(&carrier_url, &token)
                {
                    if let Some(g) = st.groups.get_mut(&gid) {
                        if g.epochs.contains_key(&epoch) {
                            let entry = g.last_pull_started_mono.entry(epoch).or_insert(0);
                            *entry = (*entry).max(res.sweep_started);
                        }
                        g.evict.clear_catchup_for_url(&carrier_url);
                        if reconcile_overflow_cursors(g, &gid, epoch, &authors, &res.overflows) {
                            let _ = st.save(&gid);
                        }
                    }
                    true
                } else {
                    // Durable `overflow_retry_cursor` was never cleared before dispatch, so failure or wipe
                    // automatically preserves the exact owning authors' obligation without touching unrelated authors.
                    st.quiet = true;
                    false
                }
            };

            let next_pending = {
                let mut tp = self.targeted_pulls.lock().unwrap();
                let key = (gid.clone(), epoch);
                if succeeded {
                    tp.cooldowns.remove(&key);
                } else {
                    let entry = tp.cooldowns.entry(key.clone()).or_insert((0, 0));
                    *entry = advance_backoff(entry.0, self.mono_ms(), &PULL_CURRENT_COOLDOWN_MS);
                }
                if succeeded {
                    tp.in_flight.get_mut(&key).and_then(Option::take)
                } else {
                    None
                }
            };
            match next_pending {
                Some(next) => current = next,
                None => return,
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

        struct RawEvictOutcome {
            outcome: EvictOutcome,
            from_cursor: Option<u64>,
            overflow_authors: Vec<OverflowTarget>,
            overflows: HashMap<(Vec<u8>, u64, Bytes, u64), u64>,
            only_authors: Option<BTreeMap<Bytes, Option<u64>>>,
        }

        enum EvictOverflowStep {
            /// Quiescence freed space or cursor advanced: run another bounded pull round immediately.
            Retry { from_cursor: Option<u64>, token: Option<GenToken>, authors: Vec<OverflowTarget> },
            /// All target-author overflows on `target.epoch` resolved cleanly.
            Resolved,
            /// Confirmed overflow still remains on `target.epoch` (e.g. shared 32 MiB buffer occupied by epoch `e`
            /// rows) or a local quiescence/storage error occurred: keep `ok = false` so `EvictPull` retries with
            /// backoff instead of marking the epoch drained (Astra R4-2).
            Unresolved,
            /// The eviction gate expired or advanced before starting a new quiescence transaction: cancel cleanly
            /// into finalization without mutating local state (Astra R3 Med #4).
            GateExpired,
        }

        let mut raw_outcomes: Vec<RawEvictOutcome> = Vec::with_capacity(targets.len());
        let mut failed_urls: Vec<String> = Vec::new();
        let mut cursors = WatchCursors::default();
        let mut gate_cancelled = false;

        'targets: for target in &targets {
            if !matches!(check_evict_gate(inner, &gid, position), EvictGateState::Remaining(_)) {
                gate_cancelled = true;
                break 'targets;
            }
            let epoch_gen = self.store_epoch_gen(&target.carrier_url);
            let roles = vec![TagRole::GroupEpoch {
                gid: gid.clone(),
                epoch: target.epoch,
                outer_aead_key: target.outer_aead_key,
            }];

            let mut cur_from_cursor = target.from_cursor;
            let mut cur_from_token = target.from_cursor_token;
            let mut cur_overflow_authors = target.overflow_authors.clone();
            let mut ok = false;
            let mut transport_failed = false;
            let mut token = None;
            let mut overflows = HashMap::new();
            let mut final_from_cursor = cur_from_cursor;
            let mut final_overflow_authors = cur_overflow_authors.clone();

            for round in 0..MAX_EVICT_OVERFLOW_ROUNDS {
                if !matches!(check_evict_gate(inner, &gid, position), EvictGateState::Remaining(_)) {
                    gate_cancelled = true;
                    break 'targets;
                }
                let pull_res = tokio::select! {
                    biased;
                    _ = wait_for_gate_end(inner, &gid, position) => {
                        gate_cancelled = true;
                        break 'targets;
                    }
                    res = self.pull_single_tag(
                        inner,
                        &target.carrier_url,
                        target.tag,
                        &roles,
                        &mut cursors,
                        PULL_TIMEOUT,
                        cur_from_cursor.map(|c| (c, cur_from_token)),
                        Some((&gid, position)),
                        "EvictPull",
                    ) => res,
                };
                if pull_res.as_ref().is_some_and(|r| r.gate_expired) {
                    gate_cancelled = true;
                    break 'targets;
                }
                let Some(res) = pull_res.filter(|r| {
                    r.token
                        .as_ref()
                        .is_some_and(|t| self.registry.fence_still_settled(&target.carrier_url, t))
                }) else {
                    ok = false;
                    transport_failed = true;
                    token = None;
                    overflows.clear();
                    break;
                };
                ok = true;
                transport_failed = false;
                token = res.token;
                // If `pull_tag_from` clamped a pre-wipe explicit cursor to `0`, record `0` (the actual drained start).
                final_from_cursor = if cur_from_cursor.is_some() && cur_from_token != token {
                    Some(0)
                } else {
                    cur_from_cursor
                };
                final_overflow_authors = cur_overflow_authors.clone();
                overflows = res.overflows;

                let overflowing_keys: HashSet<Bytes> = overflows
                    .keys()
                    .filter(|(og, ep, key, _)| {
                        *og == gid
                            && *ep == target.epoch
                            && target.only_authors.as_ref().is_none_or(|b| b.contains_key(key))
                    })
                    .map(|(_, _, key, _)| key.clone())
                    .collect();
                if overflowing_keys.is_empty() {
                    break;
                }
                if self.is_shutdown() || round + 1 >= MAX_EVICT_OVERFLOW_ROUNDS {
                    ok = false;
                    break;
                }

                // Astra H3 + Opus L5 + Astra R4-2: `EvictPull` reached carrier head but hit `CapFull` on an
                // out-of-window suffix (e.g. >32 MiB behind a missing gap within the 64 MiB author epoch cap, or
                // author's shared 32 MiB buffer occupied by unopened rows in epoch `e`). Run local quiescence
                // (`drain_evicting_epoch` + `deliver_ready`) inside the bounded drain loop to skip absent blocking
                // gaps and free `SavedUnopened` space, re-pulling ONLY while strict progress is made, and returning
                // `ok = false` (retryable backoff) if a quiescence error occurs or unresolved overflow still remains.
                let next_step = {
                    let mut st = inner.lock();
                    let live_gate = inner.with_fast_cap_read(&st, &gid, |st, mono_now, fast_cap| {
                        st.groups.get(&gid).is_some_and(|g| {
                            g.mls.active()
                                && g.evict.is_waiting_at(position)
                                && !g.evict.timed_out_capped(mono_now, fast_cap)
                        })
                    });
                    if !live_gate {
                        st.quiet = true;
                        EvictOverflowStep::GateExpired
                    } else if !token
                        .as_ref()
                        .is_some_and(|t| self.registry.fence_still_settled(&target.carrier_url, t))
                    {
                        st.quiet = true;
                        EvictOverflowStep::Unresolved
                    } else {
                        // Astra R6 H2 / Neon R7 M1 / Astra R7 H2 / Astra R8 H2 / Astra R9 H2: On self-removal OR peer
                        // removal, BOTH `e - 1` and `e` are permanently retiring for the removed authors (`None` = all
                        // authors on self-removal, `Some(removed_bounds)` on peer removal). Include any other retiring
                        // epoch that has already been pulled cleanly (and remains settled) in this eviction OR whose
                        // pull itself failed (even on the same carrier URL, e.g. prior-tag-only failure) OR whose
                        // distinct carrier URL has failed, strictly scoped to the overflowing retiring authors so
                        // surviving peers' live `e` (or non-overflowing `e - 1`) rows are never touched.
                        let extra_quiesce: Vec<(u64, BTreeMap<Bytes, Option<u64>>)> = st
                            .groups
                            .get(&gid)
                            .map_or_else(Vec::new, |g| {
                                target
                                    .extra_retiring
                                    .iter()
                                    .filter_map(|(other_ep, scope)| {
                                        let other_drained_settled = g
                                            .evict
                                            .drained_entry(position, *other_ep)
                                            .is_some_and(|(url, tok)| self.registry.fence_still_settled(url, &tok))
                                            || raw_outcomes.iter().any(|r| {
                                                r.outcome.epoch == *other_ep
                                                    && r.outcome.ok
                                                    && r.outcome.token.as_ref().is_some_and(|tok| {
                                                        self.registry.fence_still_settled(&r.outcome.carrier_url, tok)
                                                    })
                                            });
                                        let other_epoch_failed = raw_outcomes
                                            .iter()
                                            .any(|r| r.outcome.epoch == *other_ep && !r.outcome.ok)
                                            || g.evict.has_failed_epoch(position, *other_ep);
                                        let other_carrier_failed = other_epoch_failed
                                            || g.epochs.get(other_ep).is_some_and(|other_ec| {
                                                other_ec.carrier_url != target.carrier_url
                                                    && (failed_urls.contains(&other_ec.carrier_url)
                                                        || g.evict.has_failed_url(&other_ec.carrier_url)
                                                        || !self.registry.is_healthy(&other_ec.carrier_url))
                                            });
                                        if *other_ep == target.epoch
                                            || !g.epochs.contains_key(other_ep)
                                            || !(other_drained_settled || other_carrier_failed)
                                        {
                                            return None;
                                        }
                                        let filtered: BTreeMap<Bytes, Option<u64>> = match scope {
                                            Some(bounds) => bounds
                                                .iter()
                                                .filter(|(k, _)| overflowing_keys.contains(*k))
                                                .map(|(k, v)| (k.clone(), *v))
                                                .collect(),
                                            None => overflowing_keys
                                                .iter()
                                                .map(|k| (k.clone(), None))
                                                .collect(),
                                        };
                                        (!filtered.is_empty()).then_some((*other_ep, filtered))
                                    })
                                    .collect()
                            });
                        let measure_unopened = |st: &crate::State| -> (usize, usize) {
                            st.groups.get(&gid).map_or((0, 0), |g| {
                                g.unopened_meta
                                    .iter()
                                    .filter(|((k, _, _), (ep, _, _))| {
                                        (*ep == target.epoch
                                            && target.only_authors.as_ref().is_none_or(|b| b.contains_key(k)))
                                            || extra_quiesce
                                                .iter()
                                                .any(|(other_ep, scope)| *ep == *other_ep && scope.contains_key(k))
                                    })
                                    .fold((0usize, 0usize), |(n, bytes), (_, (_, _, sz))| {
                                        (n + 1, bytes.saturating_add(*sz))
                                    })
                            })
                        };
                        let (items_before, bytes_before) = measure_unopened(&st);
                        let quiesce_res = (|| -> anyhow::Result<()> {
                            if let Some(g) = st.groups.get_mut(&gid)
                                && !final_overflow_authors.is_empty()
                                && reconcile_overflow_cursors(
                                    g,
                                    &gid,
                                    target.epoch,
                                    &final_overflow_authors,
                                    &overflows,
                                )
                            {
                                st.save(&gid)?;
                            }
                            inner.drain_evicting_epoch(
                                &mut st,
                                &gid,
                                target.epoch,
                                target.only_authors.as_ref(),
                            )?;
                            for (other_ep, scope) in &extra_quiesce {
                                inner.drain_evicting_epoch(&mut st, &gid, *other_ep, Some(scope))?;
                            }
                            inner.deliver_ready(&mut st, &gid)?;
                            st.save(&gid)
                        })();
                        if let Err(err) = quiesce_res {
                            tracing::warn!(
                                "evict quiescence for {} epoch {} failed: {err:#}",
                                hex(&gid),
                                target.epoch
                            );
                            EvictOverflowStep::Unresolved
                        } else {
                            let (items_after, bytes_after) = measure_unopened(&st);
                            let freed_space = bytes_after < bytes_before || items_after < items_before;

                            let next_authors: Vec<OverflowTarget> = st
                                .groups
                                .get(&gid)
                                .map(|g| {
                                    g.rec
                                        .authors
                                        .iter()
                                        .filter(|a| {
                                            !a.ended
                                                && target
                                                    .only_authors
                                                    .as_ref()
                                                    .is_none_or(|b| b.contains_key(&a.key))
                                        })
                                        .filter_map(|a| {
                                            a.overflow_retry_cursor.get(&target.epoch).map(|&c| OverflowTarget {
                                                key: a.key.clone(),
                                                joined: a.joined,
                                                from_cursor: c,
                                                overflow_gen: a.overflow_gen,
                                            })
                                        })
                                        .collect()
                                })
                                .unwrap_or_default();
                            if next_authors.is_empty() {
                                EvictOverflowStep::Resolved
                            } else {
                                let next_cursor = next_authors.iter().map(|t| t.from_cursor).min();
                                let cursor_advanced = match (cur_from_cursor, next_cursor) {
                                    (Some(prev), Some(next)) => next > prev,
                                    (None, Some(_)) => true,
                                    _ => false,
                                };
                                if (freed_space || cursor_advanced)
                                    && let Some(c) = next_cursor
                                {
                                    EvictOverflowStep::Retry {
                                        from_cursor: Some(c),
                                        token: epoch_gen.token(),
                                        authors: next_authors,
                                    }
                                } else {
                                    EvictOverflowStep::Unresolved
                                }
                            }
                        }
                    }
                };
                match next_step {
                    EvictOverflowStep::Retry { from_cursor, token: nt, authors } => {
                        cur_from_cursor = from_cursor;
                        cur_from_token = nt;
                        cur_overflow_authors = authors;
                    }
                    EvictOverflowStep::Resolved => break,
                    EvictOverflowStep::Unresolved => {
                        ok = false;
                        break;
                    }
                    EvictOverflowStep::GateExpired => {
                        gate_cancelled = true;
                        break 'targets;
                    }
                }
            }

            if !ok && !failed_urls.contains(&target.carrier_url) {
                failed_urls.push(target.carrier_url.clone());
            }
            raw_outcomes.push(RawEvictOutcome {
                outcome: EvictOutcome {
                    epoch: target.epoch,
                    carrier_url: target.carrier_url.clone(),
                    ok,
                    transport_failed,
                    token: if ok { token } else { None },
                },
                from_cursor: final_from_cursor,
                overflow_authors: final_overflow_authors,
                overflows,
                only_authors: target.only_authors.clone(),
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
            let mut rec_dirty = false;
            let (any_epoch_drained, timed_out, reevaluate_gate, deferred_local_retry) = if let Some(g) = st.groups.get_mut(&gid) {
                let is_active = g.evict.is_waiting_at(position);
                g.evict.pull_done(position);
                // Re-verify store-epoch settlement (`fence_still_settled`, rejecting both wipes and in-flight
                // `Hydrating` — Astra R8 H3 / Neon R8 L2) AND check for any concurrent newer overflow recorded for a
                // matching author while this pull was in flight (Astra R5 Med #3) strictly under `inner.lock()`
                // BEFORE marking any epoch drained or recording `overflow_pulled`.
                let mut outcomes = Vec::with_capacity(raw_outcomes.len());
                let mut completed_overflows: Vec<(u64, String, u64)> = Vec::new();
                for mut raw in raw_outcomes {
                    if raw.outcome.ok
                        && !raw
                            .outcome
                            .token
                            .as_ref()
                            .is_some_and(|t| self.registry.fence_still_settled(&raw.outcome.carrier_url, t))
                    {
                        raw.outcome.ok = false;
                        raw.outcome.token = None;
                        if !failed_urls.contains(&raw.outcome.carrier_url) {
                            failed_urls.push(raw.outcome.carrier_url.clone());
                        }
                    }
                    if is_active && raw.outcome.ok {
                        if !raw.overflow_authors.is_empty()
                            && reconcile_overflow_cursors(
                                g,
                                &gid,
                                raw.outcome.epoch,
                                &raw.overflow_authors,
                                &raw.overflows,
                            )
                        {
                            rec_dirty = true;
                        }
                        let remaining_overflow = g.rec.authors.iter().any(|a| {
                            !a.ended
                                && raw.only_authors.as_ref().is_none_or(|b| b.contains_key(&a.key))
                                && a.overflow_retry_cursor.contains_key(&raw.outcome.epoch)
                        });
                        if remaining_overflow {
                            // A concurrent pull recorded a newer overflow (higher cursor or different author)
                            // while this clean pull was in flight: refuse to mark the epoch drained or record
                            // `overflow_pulled` so the next retry drains the newly recorded suffix!
                            raw.outcome.ok = false;
                            raw.outcome.token = None;
                            g.evict.clear_overflow_pulled(raw.outcome.epoch);
                            g.evict.unmark_drained(raw.outcome.epoch);
                            if !failed_urls.contains(&raw.outcome.carrier_url) {
                                failed_urls.push(raw.outcome.carrier_url.clone());
                            }
                        } else if let Some(from_cursor) = raw.from_cursor {
                            completed_overflows.push((
                                raw.outcome.epoch,
                                raw.outcome.carrier_url.clone(),
                                from_cursor,
                            ));
                        }
                    }
                    outcomes.push(raw.outcome);
                }
                let any_epoch_drained = if is_active {
                    g.evict.merge_outcomes(position, outcomes, mono_now)
                } else {
                    false
                };
                if is_active {
                    for (ep, url, pulled_cursor) in completed_overflows {
                        g.evict.record_overflow_pulled(position, ep, pulled_cursor, url);
                    }
                }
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
            if rec_dirty {
                let _ = st.save(&gid);
            }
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
