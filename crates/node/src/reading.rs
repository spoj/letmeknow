//! Reading a group's logs of commits strictly in order, each epoch's from the commit that moved the group to it.
//! Before applying a commit that deletes prior-epoch keys, `cleared()` runs a strictly non-blocking single-URL
//! `EvictPull` (and waits for own pending outbox rows of the evicting epoch within the same bound: `<= 30 s` on
//! `has_removals || self_removed || carrier_changed || evicting_url != current_url || fast_commit_pending`, `<= 5 m`
//! on normal commits with shared `catchup_since` across consecutive failing commits and backoff wakeups via
//! `next_open_wait(url)`). Applying a commit runs deterministic `Lost` detection on `e_evicted = ending.checked_sub(1)`,
//! updates memberships & consensus-bound single carrier keys, evicts stale outbox rows with `Event::SendFailed`, wakes
//! child subgroups on removals or `carrier_changed`, and bumps `Intro.shown`/`Intro.version` at head so silent readers
//! stay fresh in `last_seen`.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, Result};
use lmk_core::group::{self as core, Verdict};
use lmk_proto::Bytes;
use lmk_proto::peer::{Admitted, Seqs};
use lmk_proto::ranges::Ranges;

use crate::admission::PendingAdmission;
use crate::carrier::peer::{ensure_epoch_keys_in, unhear_in};
use crate::carrier::{CarrierOp, EvictTarget, GenToken, OUTBOX_RETRY_BACKOFF_MS, jitter_ms};
use crate::held::{Author, unopened_key};
use crate::logs::next_log_in;
use crate::{Event, Inner, Lost, LostOf, Member, State, Work, put, rec_key, reload_or_abort, resolve_savepoint};

/// Bounded offline wait when a commit removes members, changes carrier, evicts a different URL, or an explicit admin
/// removal/failover commit is pending (`30 s`).
pub(crate) const EVICT_WAIT_FAST_MS: u64 = 30_000;
/// Bounded offline wait on normal commits (`5 m`).
pub(crate) const EVICT_WAIT_NORMAL_MS: u64 = 5 * 60 * 1000;
/// Fallback retry ladder when `EvictPull` fails while breaker is not yet `Open` (`1s -> 2s -> 5s -> 15s -> 30s`).
const EVICT_RETRY_BACKOFF_MS: [u64; 5] = [1_000, 2_000, 5_000, 15_000, 30_000];
/// Bounded local retry ladder when a durable stored log entry fails `apply()` (`1s -> 2s -> 5s -> 15s`).
const APPLY_RETRY_BACKOFF_MS: [u64; 4] = [1_000, 2_000, 5_000, 15_000];

/// Per-epoch outcome from one async single-URL `EvictPull`.
pub(crate) struct EvictOutcome {
    pub(crate) epoch: u64,
    pub(crate) carrier_url: String,
    pub(crate) ok: bool,
    /// True iff the carrier network pull itself failed (distinct from local `CapFull` / `EvictOverflowStep::Unresolved`
    /// or concurrent overflow retries on a healthy carrier, Neon R10 M3 / Astra R10 H2).
    pub(crate) transport_failed: bool,
    pub(crate) token: Option<GenToken>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArmOutcome {
    TimedOut,
    Emit,
    AlreadyInFlight,
    WaitingBackoff,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum EvictGate {
    #[default]
    Idle,
    Waiting {
        position: u64,
        since: u64,
        limit: u64,
        in_flight: Option<u64>,
        retry_at: Option<u64>,
        retry_step: u32,
        target_urls: Vec<String>,
    },
}

/// Group-scoped single-URL `EvictPull` state machine: tracks whether commit application is waiting on an async
/// dropbox drain or own evicting-epoch outbox rows, active `final_seqs` for pre-removal drain, per-commit drained
/// epochs (cleared on every `on_epoch_applied()`), and per-URL shared offline catch-up budgets.
#[derive(Clone, Default)]
pub(crate) struct Evict {
    gate: EvictGate,
    /// Per-URL shared offline wait start across consecutive failing commits: `url -> (since_ms, had_failure)`.
    /// Preserved across `on_epoch_applied()`, cleared only on a real successful pull on `url`, breaker recovery,
    /// or verified remote head with non-backed-off carrier.
    catchup_since: HashMap<String, (u64, bool)>,
    /// Epochs drained for the active waiting `position`: `epoch -> (carrier_url, GenToken)`.
    /// Cleared on every `on_epoch_applied()`, invalidated per-URL on `StoreEpochWipe`, and verified against
    /// `CarrierManager::fence_still_settled(url, &token)` before skipping an epoch so an earlier drain marker is
    /// never reused while a replacement store on `url` is hydrating (Astra R9 H3).
    drained: HashMap<u64, (String, GenToken)>,
    /// Epochs that suffered a failed `EvictPull` for the active waiting `position`: `epoch -> carrier_url`.
    /// Cleared on success, `on_epoch_applied()`, position change, or `StoreEpochWipe` for that URL (Astra R9 H2).
    failed_epochs: HashMap<u64, String>,
    /// Carrier URLs that completed at least one healthy network pull during the active commit `drained_position`
    /// (including clean drains and local-only `CapFull`/`Unresolved` pulls). Prevents local overflow timeouts or
    /// mixed-pass prior-tag-only failures from poisoning `catchup_since[url]` across `on_epoch_applied()` into the
    /// next commit (Neon R10 M3 / Astra R10 H2).
    healthy_urls: HashSet<String>,
    /// Carrier URLs that actually began an eviction pull (or own-outbox wait) during the active commit
    /// `drained_position`, mapped to their first attempt timestamp. Prevents a slow carrier A from causing Commit 1's
    /// deadline to poison an unattempted or late-started healthy carrier B (Opus R12 M1 / Astra R12 H1).
    attempted_urls: HashMap<String, u64>,
    /// Active commit `position` that `drained` and `failed_epochs` belong to (late completions for older positions
    /// are discarded).
    drained_position: Option<u64>,
    /// Minimum overflow cursor already cleanly pulled during `EvictPull` for `(drained_position, epoch)`:
    /// `epoch -> (min_cursor, carrier_url)`. Prevents 0 ms `EvictPull` spin loops when `CapFull` recurs at the
    /// same cursor (Neon H2). Cleared on `on_epoch_applied()`, position change, URL wipe, or `open_all > 0`.
    overflow_pulled: HashMap<u64, (u64, String)>,
    /// Per-removed-member `final_seq` bounds enforced during pre-removal drain for the currently waiting commit.
    active_final_seqs: BTreeMap<Bytes, u64>,
    /// Bounded local apply/read-error retry timestamp (distinct from carrier retry backoff), honored even after
    /// the eviction deadline has elapsed so repeated local errors back off instead of spinning at 10 ms.
    local_retry_at: Option<u64>,
    local_retry_step: u8,
}

impl Evict {
    pub(crate) fn is_waiting(&self) -> bool {
        matches!(self.gate, EvictGate::Waiting { .. })
    }

    pub(crate) fn is_waiting_at(&self, position: u64) -> bool {
        matches!(&self.gate, EvictGate::Waiting { position: p, .. } if *p == position)
    }

    pub(crate) fn is_in_flight(&self) -> bool {
        matches!(&self.gate, EvictGate::Waiting { in_flight: Some(_), .. })
    }

    #[cfg(test)]
    pub(crate) fn since(&self) -> Option<u64> {
        match &self.gate {
            EvictGate::Waiting { since, .. } => Some(*since),
            EvictGate::Idle => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn has_attempted_url(&self, url: &str) -> bool {
        self.attempted_urls.contains_key(url)
    }

    /// Resets the active wait gate to `Idle` while keeping `active_final_seqs` intact until the commit applies
    /// (`on_epoch_applied()`) so winning removal bounds stay enforced through pre-removal quiescence and rollback retry.
    pub(crate) fn clear_gate(&mut self) {
        self.gate = EvictGate::Idle;
        self.clear_local_retry_backoff();
    }

    pub(crate) fn arm_local_retry_backoff(&mut self, now_ms: u64) {
        if self.is_waiting() {
            let idx = (self.local_retry_step as usize).min(APPLY_RETRY_BACKOFF_MS.len() - 1);
            self.local_retry_step = self.local_retry_step.saturating_add(1);
            self.local_retry_at = Some(now_ms.saturating_add(APPLY_RETRY_BACKOFF_MS[idx]));
        }
    }

    pub(crate) fn clear_local_retry_backoff(&mut self) {
        self.local_retry_at = None;
        self.local_retry_step = 0;
    }

    /// Returns `true` iff a local apply/read-error backoff timestamp is still in the future at `now_ms`.
    pub(crate) fn has_future_local_retry(&self, now_ms: u64) -> bool {
        self.local_retry_at.is_some_and(|lr| now_ms < lr)
    }

    pub(crate) fn clear_final_seqs(&mut self) {
        self.active_final_seqs.clear();
    }

    pub(crate) fn clear_catchup_for_url(&mut self, url: &str) {
        self.catchup_since.remove(url);
    }

    #[cfg(test)]
    pub(crate) fn clear_catchup(&mut self) {
        self.catchup_since.clear();
    }

    pub(crate) fn invalidate_url(&mut self, url: &str) {
        self.drained.retain(|_, (u, _)| u != url);
        self.failed_epochs.retain(|_, u| u != url);
        self.healthy_urls.remove(url);
        self.attempted_urls.remove(url);
        self.overflow_pulled.retain(|_, (_, u)| u != url);
    }

    pub(crate) fn unmark_drained(&mut self, epoch: u64) {
        self.drained.remove(&epoch);
    }

    pub(crate) fn needs_overflow_pull(&self, position: u64, epoch: u64, cursor: u64) -> bool {
        self.drained_position != Some(position)
            || self.overflow_pulled.get(&epoch).is_none_or(|&(prev, _)| cursor < prev)
    }

    pub(crate) fn record_overflow_pulled(&mut self, position: u64, epoch: u64, cursor: u64, url: String) {
        if self.drained_position == Some(position) {
            self.overflow_pulled
                .entry(epoch)
                .and_modify(|(prev, u)| {
                    *prev = (*prev).min(cursor);
                    *u = url.clone();
                })
                .or_insert((cursor, url));
        }
    }

    pub(crate) fn clear_overflow_pulled(&mut self, epoch: u64) {
        self.overflow_pulled.remove(&epoch);
    }

    pub(crate) fn clear_retry_backoff(&mut self) {
        if let EvictGate::Waiting { retry_at, retry_step, .. } = &mut self.gate {
            *retry_at = None;
            *retry_step = 0;
        }
    }

    pub(crate) fn set_final_seqs(&mut self, final_seqs: &[(Bytes, u64)]) {
        self.active_final_seqs.clear();
        for (k, s) in final_seqs {
            self.active_final_seqs.insert(k.clone(), *s);
        }
    }

    pub(crate) fn exceeds_final_seq(&self, author_key: &[u8], seq: u64) -> bool {
        self.active_final_seqs
            .get(&Bytes(author_key.to_vec()))
            .is_some_and(|&max_seq| seq > max_seq)
    }

    pub(crate) fn drained_entry(&self, position: u64, epoch: u64) -> Option<(&str, GenToken)> {
        if self.drained_position != Some(position) {
            return None;
        }
        self.drained.get(&epoch).map(|(url, tok)| (url.as_str(), *tok))
    }

    pub(crate) fn has_failed_epoch(&self, position: u64, epoch: u64) -> bool {
        self.drained_position == Some(position) && self.failed_epochs.contains_key(&epoch)
    }

    #[cfg(test)]
    pub(crate) fn is_drained(&self, position: u64, epoch: u64) -> bool {
        self.drained_entry(position, epoch).is_some()
    }

    /// Returns `true` iff `url` already recorded a pull/eviction failure in `catchup_since`.
    pub(crate) fn has_failed_url(&self, url: &str) -> bool {
        self.catchup_since.get(url).is_some_and(|&(_, had_failure)| had_failure)
    }

    /// Returns `true` iff `url` already suffered an earlier failed/timed-out attempt whose shared catch-up budget
    /// (`limit`) has elapsed at `now`.
    pub(crate) fn url_budget_exceeded(&self, url: &str, now: u64, limit: u64) -> bool {
        self.catchup_since
            .get(url)
            .is_some_and(|&(since, had_failure)| had_failure && now.saturating_sub(since) >= limit)
    }

    /// Arms or refreshes the `EvictPull` wait gate for `position`. Shares per-URL `catchup_since` across consecutive
    /// failing commits, requires at least one pull attempt for `position` unless every target URL's shared budget is
    /// already exceeded from an earlier failed attempt, and honors backoff `retry_at`.
    #[cfg(test)]
    pub(crate) fn arm(
        &mut self,
        now: u64,
        limit: u64,
        position: u64,
        pull_urls: &[String],
        outbox_urls: &[String],
    ) -> ArmOutcome {
        self.arm_capped(now, limit, None, position, pull_urls, outbox_urls)
    }

    /// Arms or refreshes the `EvictPull` wait gate for `position`, storing the commit's `intrinsic_limit`
    /// separately from any temporary `cap` (such as a live `FastCommitGuard` 30 s cap) so dropping the guard
    /// restores the commit's intrinsic deadline on the active gate.
    pub(crate) fn arm_capped(
        &mut self,
        now: u64,
        intrinsic_limit: u64,
        cap: Option<u64>,
        position: u64,
        pull_urls: &[String],
        outbox_urls: &[String],
    ) -> ArmOutcome {
        let effective_limit = cap.map_or(intrinsic_limit, |c| intrinsic_limit.min(c));
        let mut all_urls: Vec<String> = Vec::with_capacity(pull_urls.len() + outbox_urls.len());
        for u in pull_urls.iter().chain(outbox_urls.iter()) {
            if !all_urls.contains(u) {
                all_urls.push(u.clone());
            }
        }
        if self.drained_position != Some(position) {
            self.drained.clear();
            self.failed_epochs.clear();
            self.healthy_urls.clear();
            self.attempted_urls.clear();
            self.overflow_pulled.clear();
            self.clear_local_retry_backoff();
            self.drained_position = Some(position);
        }

        let same_position = matches!(&self.gate, EvictGate::Waiting { position: p, .. } if *p == position);
        if !same_position
            && !all_urls.is_empty()
            && all_urls.iter().all(|u| self.url_budget_exceeded(u, now, effective_limit))
        {
            self.gate = EvictGate::Idle;
            self.clear_local_retry_backoff();
            return ArmOutcome::TimedOut;
        }

        let (since, prev_in_flight, retry_at, retry_step) = match &self.gate {
            EvictGate::Waiting { position: p, since, in_flight, retry_at, retry_step, .. } if *p == position => {
                (*since, *in_flight, *retry_at, *retry_step)
            }
            _ => (now, None, None, 0),
        };

        for u in &all_urls {
            self.catchup_since.entry(u.clone()).or_insert((now, false));
        }

        if same_position {
            let start = all_urls
                .iter()
                .filter_map(|u| self.catchup_since.get(u).map(|&(c, _)| c))
                .min()
                .map_or(since, |c| c.min(since));
            if now.saturating_sub(start) >= effective_limit {
                for u in &all_urls {
                    if !self.healthy_urls.contains(u)
                        && let Some(attempted_at) = self
                            .attempted_urls
                            .get(u)
                            .copied()
                            .or_else(|| outbox_urls.contains(u).then_some(since))
                        && let Some(entry) = self.catchup_since.get_mut(u)
                    {
                        let effective_wait = if attempted_at <= since.saturating_add(1_000) {
                            now.saturating_sub(entry.0.min(since))
                        } else {
                            now.saturating_sub(attempted_at)
                        };
                        if effective_wait >= effective_limit {
                            entry.1 = true;
                        }
                    }
                }
                self.gate = EvictGate::Idle;
                self.clear_local_retry_backoff();
                return ArmOutcome::TimedOut;
            }
        }

        if prev_in_flight == Some(position) {
            self.gate = EvictGate::Waiting {
                position,
                since,
                limit: intrinsic_limit,
                in_flight: prev_in_flight,
                retry_at,
                retry_step,
                target_urls: all_urls,
            };
            return ArmOutcome::AlreadyInFlight;
        }
        if pull_urls.is_empty() {
            // Waiting solely for own pending outbox rows of the evicting epoch: wake on outbox retire or deadline.
            self.gate = EvictGate::Waiting {
                position,
                since,
                limit: intrinsic_limit,
                in_flight: None,
                retry_at: None,
                retry_step,
                target_urls: all_urls,
            };
            return ArmOutcome::WaitingBackoff;
        }
        if let Some(at) = retry_at
            && now < at
        {
            self.gate = EvictGate::Waiting {
                position,
                since,
                limit: intrinsic_limit,
                in_flight: None,
                retry_at: Some(at),
                retry_step,
                target_urls: all_urls,
            };
            return ArmOutcome::WaitingBackoff;
        }
        self.gate = EvictGate::Waiting {
            position,
            since,
            limit: intrinsic_limit,
            in_flight: Some(position),
            retry_at: None,
            retry_step,
            target_urls: all_urls,
        };
        ArmOutcome::Emit
    }

    /// Clears `in_flight` if it matches `position`, leaving the gate waiting for retry or completion.
    pub(crate) fn pull_done(&mut self, position: u64) {
        if let EvictGate::Waiting { in_flight, .. } = &mut self.gate
            && *in_flight == Some(position)
        {
            *in_flight = None;
        }
    }

    /// Arms the next retry timestamp using `next_open_wait(url)` when backed off or exponential backoff otherwise.
    pub(crate) fn arm_retry_backoff(&mut self, now_ms: u64, breaker_wait_ms: Option<u64>) {
        if let EvictGate::Waiting { retry_at, retry_step, .. } = &mut self.gate {
            let wait_ms = if let Some(w) = breaker_wait_ms {
                let extra = (now_ms % (w / 10).max(50)).max(25);
                w.saturating_add(extra).clamp(250, 60_000)
            } else {
                let idx = (*retry_step as usize).min(EVICT_RETRY_BACKOFF_MS.len() - 1);
                jitter_ms(EVICT_RETRY_BACKOFF_MS[idx], now_ms ^ u64::from(*retry_step))
            };
            *retry_step = retry_step.saturating_add(1);
            *retry_at = Some(now_ms.saturating_add(wait_ms));
        }
    }

    /// Records that `url` actually began an eviction pull for the active eviction at `position`, so deadline expiry
    /// only charges carriers that were genuinely attempted (Opus R12 M1 / Astra R12 H1).
    pub(crate) fn record_attempted_url(&mut self, position: u64, url: &str, now_ms: u64) {
        if self.is_waiting_at(position) && self.drained_position == Some(position) {
            self.attempted_urls.entry(url.to_owned()).or_insert(now_ms);
        }
    }

    /// Records that `url` answered a settled carrier pull for the active eviction at `position`, so a later
    /// deadline expiry while another target or page is still in flight does not poison `catchup_since[url]`
    /// for the next removal commit (Astra R11 H1).
    pub(crate) fn record_healthy_url(&mut self, position: u64, url: &str) {
        if self.is_waiting_at(position) && self.drained_position == Some(position) {
            self.healthy_urls.insert(url.to_owned());
        }
    }

    /// Records that `url` answered a settled carrier PUT while an eviction gate is waiting (Neon R12b M1).
    pub(crate) fn record_healthy_url_if_waiting(&mut self, url: &str) {
        if self.is_waiting() {
            self.healthy_urls.insert(url.to_owned());
        }
    }

    /// Merges per-epoch outcomes from a completed `EvictPull` for `position`:
    /// - Discards late completions immediately when `position` no longer matches the active gate (preventing stale
    ///   completions from mutating retry backoff, `catchup_since`, or `drained` of another commit).
    /// - Clears `catchup_since[url]` for URLs that succeeded; marks `had_failure = true` for URLs that failed.
    /// - Records drained epochs and clears retry backoff only when all outcomes succeeded.
    ///
    /// Returns `true` iff at least one epoch for `position` became drained.
    pub(crate) fn merge_outcomes(&mut self, position: u64, outcomes: Vec<EvictOutcome>, now_ms: u64) -> bool {
        if !self.is_waiting_at(position) || self.drained_position != Some(position) {
            return false;
        }
        let all_ok = !outcomes.is_empty() && outcomes.iter().all(|o| o.ok && o.token.is_some());
        if all_ok {
            self.clear_retry_backoff();
        }
        let transport_failed_urls: HashSet<String> = outcomes
            .iter()
            .filter(|o| o.transport_failed)
            .map(|o| o.carrier_url.clone())
            .collect();
        for outcome in &outcomes {
            if !outcome.transport_failed {
                self.healthy_urls.insert(outcome.carrier_url.clone());
            }
        }
        let mut any_epoch_drained = false;
        for outcome in outcomes {
            if outcome.ok
                && let Some(tok) = outcome.token
            {
                if !transport_failed_urls.contains(&outcome.carrier_url) {
                    self.catchup_since.remove(&outcome.carrier_url);
                }
                self.failed_epochs.remove(&outcome.epoch);
                self.drained.insert(outcome.epoch, (outcome.carrier_url, tok));
                any_epoch_drained = true;
            } else {
                if outcome.transport_failed && !self.healthy_urls.contains(&outcome.carrier_url) {
                    let entry = self.catchup_since.entry(outcome.carrier_url.clone()).or_insert((now_ms, true));
                    if !entry.1
                        && let Some(&attempted_at) = self.attempted_urls.get(&outcome.carrier_url)
                        && attempted_at > entry.0
                    {
                        entry.0 = attempted_at;
                    }
                    entry.1 = true;
                }
                self.failed_epochs.insert(outcome.epoch, outcome.carrier_url);
            }
        }
        any_epoch_drained
    }

    /// Resets the per-commit gate and clears all drained epoch markers on commit application.
    /// Drops non-failed `catchup_since` entries (and any URL that completed a healthy network pull in the applied
    /// commit) while preserving genuinely dead-URL budgets across consecutive failing commits.
    pub(crate) fn on_epoch_applied(&mut self) {
        self.gate = EvictGate::Idle;
        self.active_final_seqs.clear();
        self.drained.clear();
        self.failed_epochs.clear();
        self.attempted_urls.clear();
        self.overflow_pulled.clear();
        self.clear_local_retry_backoff();
        self.drained_position = None;
        let healthy = std::mem::take(&mut self.healthy_urls);
        self.catchup_since
            .retain(|url, &mut (_, had_failure)| had_failure && !healthy.contains(url));
    }

    /// Absolute wait deadline factoring in per-URL shared `catchup_since` and an optional tighter cap
    /// (e.g. `EVICT_WAIT_FAST_MS` when an explicit removal or carrier-failover commit arrives mid-eviction).
    pub(crate) fn deadline_capped(&self, cap: Option<u64>) -> Option<u64> {
        match &self.gate {
            EvictGate::Waiting { since, limit, target_urls, .. } if *limit > 0 => {
                let effective_limit = cap.map_or(*limit, |c| (*limit).min(c));
                let start = target_urls
                    .iter()
                    .filter_map(|u| self.catchup_since.get(u).map(|&(c, _)| c))
                    .min()
                    .map_or(*since, |c| c.min(*since));
                Some(start.saturating_add(effective_limit))
            }
            _ => None,
        }
    }

    /// Absolute wait deadline factoring in per-URL shared `catchup_since`.
    #[cfg(test)]
    pub(crate) fn deadline(&self) -> Option<u64> {
        self.deadline_capped(None)
    }

    /// Returns `true` iff the shared catch-up / commit wait deadline (optionally capped) has elapsed at `now_ms`.
    pub(crate) fn timed_out_capped(&self, now_ms: u64, cap: Option<u64>) -> bool {
        self.deadline_capped(cap).is_some_and(|d| now_ms >= d)
    }

    /// Next poll wakeup (backoff/deadline driven), honoring an optional tighter deadline cap and any
    /// local apply/read-error retry backoff even after the gate deadline has passed.
    pub(crate) fn next_wakeup_capped(&self, cap: Option<u64>) -> Option<u64> {
        match self.gate {
            EvictGate::Idle => None,
            EvictGate::Waiting { in_flight: Some(_), .. } => match (self.deadline_capped(cap), self.local_retry_at) {
                (Some(d), Some(lr)) => Some(d.max(lr)),
                (Some(d), None) => Some(d),
                (None, lr) => lr,
            },
            EvictGate::Waiting { in_flight: None, retry_at, .. } => {
                if let Some(lr) = self.local_retry_at {
                    return Some(lr);
                }
                match (retry_at, self.deadline_capped(cap)) {
                    (Some(r), Some(d)) => Some(r.min(d)),
                    (Some(r), None) => Some(r),
                    (None, d) => d,
                }
            }
        }
    }

    /// Next poll wakeup (backoff/deadline driven).
    #[cfg(test)]
    pub(crate) fn next_wakeup(&self) -> Option<u64> {
        self.next_wakeup_capped(None)
    }

    /// Whether `poll_group` should invoke `advance()` right now for this waiting gate, honoring an optional
    /// tighter deadline cap and any local apply/read-error retry backoff even after expiry.
    pub(crate) fn should_poll_advance_capped(&self, now_ms: u64, cap: Option<u64>) -> bool {
        match self.gate {
            EvictGate::Idle => false,
            EvictGate::Waiting { in_flight: Some(_), .. } => {
                self.local_retry_at.is_none_or(|lr| now_ms >= lr) && self.timed_out_capped(now_ms, cap)
            }
            EvictGate::Waiting { in_flight: None, retry_at, .. } => {
                if let Some(lr) = self.local_retry_at {
                    return now_ms >= lr;
                }
                self.timed_out_capped(now_ms, cap) || retry_at.is_some_and(|r| now_ms >= r)
            }
        }
    }

    /// Whether `poll_group` should invoke `advance()` right now for this waiting gate.
    #[cfg(test)]
    pub(crate) fn should_poll_advance(&self, now_ms: u64) -> bool {
        self.should_poll_advance_capped(now_ms, None)
    }

    #[cfg(test)]
    pub(crate) fn mark_drained(&mut self, position: u64, epoch: u64, url: &str, token: GenToken) {
        self.drained_position = Some(position);
        self.drained.insert(epoch, (url.to_owned(), token));
    }
}

/// The answer to the Add that ended an epoch, which its committer keeps for H for a joiner whose answer was lost.
pub(crate) fn commit_key(gid: &[u8], epoch: u64) -> Vec<u8> {
    [b"node/commit/".as_slice(), gid, b"/", &epoch.to_be_bytes()].concat()
}

#[cfg(test)]
#[path = "reading_tests.rs"]
mod tests;

impl Inner {
    /// Reads the stored entries of a group's log this session has not judged yet, in order.
    pub(crate) fn advance(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        #[cfg(test)]
        {
            let mut cur = self.fail_next_advance.load(std::sync::atomic::Ordering::SeqCst);
            while cur > 0 {
                match self.fail_next_advance.compare_exchange_weak(
                    cur,
                    cur - 1,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                ) {
                    Ok(_) => anyhow::bail!("injected transient advance failure"),
                    Err(next) => cur = next,
                }
            }
        }
        let mut did_advance = false;
        while let Some(g) = st.groups.get(gid)
            && g.mls.active()
            && g.rec.position < st.held_to(gid)?
        {
            let position = g.rec.position + 1;
            let entry = st.group_entry(gid, position)?.context("a stored entry is missing")?;
            match self.judge(st, gid, position, &entry) {
                Ok(true) => {
                    did_advance = true;
                    if let Some(g) = st.groups.get_mut(gid) {
                        g.apply_retry_at = None;
                        g.apply_retry_step = 0;
                        g.evict.clear_local_retry_backoff();
                    }
                }
                Ok(false) => {
                    if let Some(g) = st.groups.get_mut(gid) {
                        g.apply_retry_at = None;
                        g.apply_retry_step = 0;
                        g.evict.clear_local_retry_backoff();
                    }
                    break;
                }
                Err(err) => {
                    // Schedule a bounded local apply retry so a clean savepoint rollback never strands a stored
                    // winning entry until restart (Astra H2).
                    let mono_now = st.mono_ms();
                    if let Ok(held_to) = st.held_to(gid)
                        && let Some(g) = st.groups.get_mut(gid)
                        && g.mls.active()
                        && g.rec.position < held_to
                        && !g.evict.is_waiting()
                    {
                        let idx = (g.apply_retry_step as usize).min(APPLY_RETRY_BACKOFF_MS.len() - 1);
                        g.apply_retry_step = g.apply_retry_step.saturating_add(1);
                        g.apply_retry_at = Some(mono_now.saturating_add(APPLY_RETRY_BACKOFF_MS[idx]));
                    }
                    return Err(err);
                }
            }
        }
        if st.groups.contains_key(gid) {
            st.save(gid)?;
            if st.at_head(gid) {
                if let Some(g) = st.groups.get_mut(gid) {
                    g.apply_retry_at = None;
                    g.apply_retry_step = 0;
                }
                if did_advance && st.group(gid)?.mls.active() {
                    // Silent-reader presence: bump `Intro.shown` + `Intro.version` on epoch advance so active silent
                    // readers stay fresh in peers' `last_seen` / `members` / `groups.recent` without `Control::Present`.
                    st.present(gid)?;
                }
                st.carrier_out.push(CarrierOp::SyncSubscriptions);
                let g = st.group(gid)?;
                if g.head_ready() {
                    self.work.send(Work::Duties(gid.to_vec())).ok();
                }
            }
        }
        self.advanced.notify_waiters();
        Ok(())
    }

    /// Calls [`Self::advance`] and, if an active group moved to a new epoch, queues [`CarrierOp::ReadGroup`] so
    /// callers outside `read_group()` / `caught_up_with()` immediately verify the new log head instead of waiting
    /// for `heads_safety_loop` (Opus R6 M1 / Neon R6 M1).
    pub(crate) fn advance_and_follow(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        let before_epoch = st.groups.get(gid).map(|g| g.mls.epoch());
        let res = self.advance(st, gid);
        if let Some(before) = before_epoch
            && st.groups.get(gid).is_some_and(|g| g.mls.active() && g.mls.epoch() != before)
        {
            st.carrier_out.push(CarrierOp::ReadGroup(gid.to_vec()));
        }
        res
    }

    /// Judges and applies the entry at the next position; false if it waits on `EvictPull`, or the group is gone.
    fn judge(&self, st: &mut State, gid: &[u8], position: u64, entry: &[u8]) -> Result<bool> {
        let g = st.groups.get_mut(gid).unwrap();
        match g.mls.judge(&st.provider, entry)? {
            Verdict::Skipped { .. } => {}
            Verdict::Copied => {
                let text = "a copy of this session's state committed in the group, so this session stops using it: join it again from a new session";
                st.warn(Some(gid), text.into());
                self.work.send(Work::Gone(gid.to_vec())).ok();
                return Ok(false);
            }
            Verdict::Commit { has_removals, self_removed, carrier_changed, removed_keys, final_seqs } => {
                return self.apply(
                    st,
                    gid,
                    position,
                    entry,
                    has_removals,
                    self_removed,
                    carrier_changed,
                    removed_keys,
                    final_seqs,
                );
            }
        }
        st.group_mut(gid)?.rec.position = position;
        Ok(true)
    }

    /// Strictly non-blocking single-URL `EvictPull` + own-outbox gate inside a synchronous `Step`.
    ///
    /// - Skips immediately (`Ok(true)`) if `e == 0 && !has_removals`, or all candidate epochs are drained AND have no
    ///   pending own outbox rows (never skips based on local transition age, respecting carriers with up to 30d TTL
    ///   and late `e - 1` uploads).
    /// - Enforces `EVICT_WAIT_FAST_MS = 30 s` when `has_removals || self_removed || carrier_changed || evicting_url !=
    ///   current_url || fast_commit_pending`, and `EVICT_WAIT_NORMAL_MS = 5 m` otherwise, sharing `catchup_since`
    ///   across consecutive failing commits.
    /// - Enforces `final_seqs` during pre-removal drain.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn cleared(
        &self,
        st: &mut State,
        gid: &[u8],
        position: u64,
        has_removals: bool,
        self_removed: bool,
        carrier_changed: bool,
        final_seqs: &[(Bytes, u64)],
    ) -> Result<bool> {
        let removed_bounds = if has_removals && !final_seqs.is_empty() {
            let map: BTreeMap<Bytes, Option<u64>> = final_seqs.iter().map(|(k, s)| (k.clone(), Some(*s))).collect();
            Some(map)
        } else {
            None
        };
        self.cleared_with_bounds(
            st,
            gid,
            position,
            has_removals,
            self_removed,
            carrier_changed,
            final_seqs,
            removed_bounds.as_ref(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn cleared_with_bounds(
        &self,
        st: &mut State,
        gid: &[u8],
        position: u64,
        has_removals: bool,
        self_removed: bool,
        carrier_changed: bool,
        final_seqs: &[(Bytes, u64)],
        removed_bounds: Option<&BTreeMap<Bytes, Option<u64>>>,
    ) -> Result<bool> {
        if has_removals {
            // Merge `final_seqs` and any tightened `removed_bounds` (`final_seqs` or held `Leave` seq) so both
            // `evict.exceeds_final_seq` and immediate held-record purging enforce the winning removal bound (Astra H2).
            let mut merged_bounds: BTreeMap<Bytes, u64> = final_seqs.iter().cloned().collect();
            if let Some(rb) = removed_bounds {
                for (k, bound) in rb {
                    if let Some(max_seq) = bound {
                        merged_bounds
                            .entry(k.clone())
                            .and_modify(|cur| *cur = (*cur).min(*max_seq))
                            .or_insert(*max_seq);
                    }
                }
            }
            let effective_final_seqs: Vec<(Bytes, u64)> = merged_bounds.into_iter().collect();
            st.group_mut(gid)?.evict.set_final_seqs(&effective_final_seqs);
            st.purge_held_above_final_seqs(gid, &effective_final_seqs)?;
        } else {
            st.group_mut(gid)?.evict.clear_final_seqs();
        }
        let epoch = st.group(gid)?.mls.epoch();
        if epoch == 0 && !has_removals {
            st.group_mut(gid)?.evict.clear_gate();
            return Ok(true);
        }
        let prior = epoch.saturating_sub(1);
        // Open any already-buffered unopened ciphertexts within window before checking drain/evict status.
        if self.open_all(st, gid, prior)? > 0 {
            st.group_mut(gid)?.evict.clear_overflow_pulled(prior);
        }
        if has_removals && self.open_all(st, gid, epoch)? > 0 {
            st.group_mut(gid)?.evict.clear_overflow_pulled(epoch);
        }
        self.deliver_ready(st, gid)?;

        let candidate_epochs: Vec<u64> = if has_removals {
            if epoch == 0 { vec![0] } else { vec![epoch - 1, epoch] }
        } else {
            vec![epoch - 1]
        };

        let current_url = st.group(gid)?.mls.carrier().to_owned();

        let mut targets = Vec::new();
        let mut own_outbox_urls: Vec<String> = Vec::new();
        for &ep in &candidate_epochs {
            let only_authors = if ep == epoch && !self_removed {
                removed_bounds.cloned()
            } else {
                None
            };
            let mut extra_retiring = Vec::new();
            if self_removed {
                if ep == epoch {
                    if let Some(prev) = epoch.checked_sub(1) {
                        extra_retiring.push((prev, None));
                    }
                } else {
                    extra_retiring.push((epoch, None));
                }
            } else if has_removals
                && let Some(bounds) = removed_bounds
                && !bounds.is_empty()
            {
                if ep == epoch {
                    if let Some(prev) = epoch.checked_sub(1) {
                        extra_retiring.push((prev, Some(bounds.clone())));
                    }
                } else {
                    extra_retiring.push((epoch, Some(bounds.clone())));
                }
            }
            let overflow_authors: Vec<crate::held::OverflowTarget> = st
                .group(gid)?
                .rec
                .authors
                .iter()
                .filter(|a| !a.ended && only_authors.as_ref().is_none_or(|b| b.contains_key(&a.key)))
                .filter_map(|a| {
                    a.overflow_retry_cursor.get(&ep).map(|&c| crate::held::OverflowTarget {
                        key: a.key.clone(),
                        joined: a.joined,
                        from_cursor: c,
                        overflow_gen: a.overflow_gen,
                    })
                })
                .collect();
            let overflow_cursor = overflow_authors.iter().map(|t| t.from_cursor).min();
            // Only unmark `ep` drained if we have NOT already completed a clean overflow EvictPull at `<= c`
            // for `(position, ep)`, breaking the 0 ms CapFull spin loop (Neon H2), and NEVER clearing durable
            // `overflow_retry_cursor` until a generation-valid pull completes cleanly (Astra H6)!
            if let Some(c) = overflow_cursor
                && st.group(gid)?.evict.needs_overflow_pull(position, ep, c)
            {
                st.group_mut(gid)?.evict.unmark_drained(ep);
            }
            // Astra R9 H3: re-verify `fence_still_settled(url, &tok)` before trusting any earlier `drained` marker
            // so a commit/removal can never skip an epoch whose replacement store entered `Hydrating` since that pass.
            let drained_settled = st
                .group(gid)?
                .evict
                .drained_entry(position, ep)
                .is_some_and(|(url, tok)| self.carrier.fence_still_settled(url, &tok));
            if !drained_settled
                && let Some(ec) = st.group(gid)?.epochs.get(&ep)
            {
                let from_cursor_token = overflow_cursor
                    .and_then(|_| self.carrier.store_epoch_gen(&ec.carrier_url).token());
                targets.push(EvictTarget {
                    epoch: ep,
                    tag: ec.keys.tag,
                    outer_aead_key: ec.keys.outer_aead_key,
                    carrier_url: ec.carrier_url.clone(),
                    from_cursor: overflow_cursor,
                    from_cursor_token,
                    overflow_authors,
                    only_authors,
                    extra_retiring,
                });
            }
            // Wait within the same bound for this node's own pending outbox rows of `ep` before evicting `ep`,
            // unless we are being removed or still catching up on startup before verifying `/heads`.
            if !self_removed && st.group(gid)?.initial_head_checked {
                for u in st.outbox_urls_for_epoch(gid, ep)? {
                    if !own_outbox_urls.contains(&u) {
                        own_outbox_urls.push(u);
                    }
                }
            }
        }

        if targets.is_empty() && own_outbox_urls.is_empty() {
            st.group_mut(gid)?.evict.clear_gate();
            return Ok(true);
        }

        let evicting_url_differs = targets.iter().any(|t| t.carrier_url != current_url)
            || own_outbox_urls.iter().any(|u| u != &current_url);
        let intrinsic_limit = if has_removals || self_removed || carrier_changed || evicting_url_differs {
            EVICT_WAIT_FAST_MS
        } else {
            EVICT_WAIT_NORMAL_MS
        };
        self.with_fast_cap(st, gid, |st, mono_now, fast_cap| -> Result<bool> {
            let fast_commit = fast_cap.is_some();
            let effective_limit = fast_cap.map_or(intrinsic_limit, |c| intrinsic_limit.min(c));

            // Drop any target or own-outbox URL whose per-URL shared catch-up budget was already exceeded by an earlier
            // failed commit, while still pulling any healthy or unattempted URLs on the same commit.
            {
                let g = st.group(gid)?;
                targets.retain(|t| !g.evict.url_budget_exceeded(&t.carrier_url, mono_now, effective_limit));
                own_outbox_urls.retain(|u| !g.evict.url_budget_exceeded(u, mono_now, effective_limit));
            }
            if targets.is_empty() && own_outbox_urls.is_empty() {
                st.group_mut(gid)?.evict.clear_gate();
                return Ok(true);
            }

            // Ensure outbox workers are active for any pending own outbox rows blocking eviction.
            for u in &own_outbox_urls {
                st.carrier_out.push(CarrierOp::EnsureOutboxWorker {
                    gid: gid.to_vec(),
                    carrier_url: u.clone(),
                });
            }

            let pull_urls: Vec<String> = targets.iter().map(|t| t.carrier_url.clone()).collect();
            let g = st.group_mut(gid)?;
            match g.evict.arm_capped(mono_now, intrinsic_limit, fast_cap, position, &pull_urls, &own_outbox_urls) {
                ArmOutcome::TimedOut => {
                    tracing::debug!(
                        "EvictPull wait bound ({effective_limit} ms) elapsed at position {position} (has_removals={has_removals}, carrier_changed={carrier_changed}, url_differs={evicting_url_differs}, fast_commit={fast_commit}); proceeding"
                    );
                    Ok(true)
                }
                ArmOutcome::Emit => {
                    st.carrier_out.push(CarrierOp::EvictPull {
                        gid: gid.to_vec(),
                        position,
                        targets,
                    });
                    Ok(false)
                }
                ArmOutcome::AlreadyInFlight | ArmOutcome::WaitingBackoff => Ok(false),
            }
        })
    }

    /// Applies the commit at `position`, unless it waits on async `EvictPull` or own evicting-epoch outbox; false if
    /// it waits or removed this session. Wraps the entire epoch transition (MLS apply, epoch key derivation, Welcome
    /// persistence, admission update, membership/author sync & eviction `Lost`, position, new log, and `Rec` save)
    /// in one atomic SQLite savepoint with full in-memory rollback.
    #[allow(clippy::too_many_arguments)]
    fn apply(
        &self,
        st: &mut State,
        gid: &[u8],
        position: u64,
        entry: &[u8],
        has_removals: bool,
        self_removed: bool,
        carrier_changed: bool,
        removed_keys: Vec<Bytes>,
        final_seqs: Vec<(Bytes, u64)>,
    ) -> Result<bool> {
        // Compute removed_bounds BEFORE `cleared_with_bounds` so both pre-removal `EvictPull` quiescence and
        // held-record purging enforce the exact same winning removal bounds (Astra H2 + H3).
        let removed_bounds: BTreeMap<Bytes, Option<u64>> = if has_removals {
            let final_map: BTreeMap<&Bytes, u64> = final_seqs.iter().map(|(k, s)| (k, *s)).collect();
            let g = st.group(gid)?;
            removed_keys
                .iter()
                .map(|k| {
                    let bound = final_map
                        .get(k)
                        .copied()
                        .or_else(|| g.left(&k.0).and_then(|(s, _)| (s > 0).then_some(s)));
                    (k.clone(), bound)
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        let hard_removed_bounds: Vec<(Bytes, u64)> = removed_bounds
            .iter()
            .filter_map(|(k, b)| b.map(|s| (k.clone(), s)))
            .collect();
        if !self.cleared_with_bounds(
            st,
            gid,
            position,
            has_removals,
            self_removed,
            carrier_changed,
            &final_seqs,
            has_removals.then_some(&removed_bounds),
        )? {
            return Ok(false);
        }
        let wall_now = crate::now();
        let mono_now = st.mono_ms();
        let ending = st.group(gid)?.mls.epoch();
        let prev_carrier = st.group(gid)?.mls.carrier().to_owned();
        let ending_log_id = st.group(gid)?.rec.log.0.clone();
        let ending_head = st.logs.get(&ending_log_id).and_then(|l| l.head.clone());

        // Non-destructive pre-savepoint quiescence drain while evicted epoch and removed authors' MLS keys are still
        // alive: drains `ending - 1` (if any) for all authors, and on `has_removals` drains strictly the commit's
        // `removed_keys` in `ending` (using `final_seq` if present, else held `Leave` seq for that incarnation if > 0,
        // else unbounded full-epoch drain — never touching surviving peers in `g.rec.leaves` and never missing
        // `take_leaves`-removed peers).
        if let Some(e_evicted) = ending.checked_sub(1) {
            self.drain_evicting_epoch(st, gid, e_evicted, None)?;
        }
        if has_removals || self_removed {
            self.open_all(st, gid, ending)?;
            if self_removed {
                // Astra R5 High #2: When this session itself is removed (`applied.gone == true`), `apply()` discards
                // ALL unopened rows of ALL epochs. Quiesce every author in `ending` while `evict.exceeds_final_seq`
                // still enforces every named removed sender's bound.
                self.drain_evicting_epoch(st, gid, ending, None)?;
            } else if !removed_bounds.is_empty() {
                self.drain_evicting_epoch(st, gid, ending, Some(&removed_bounds))?;
            }
            st.purge_held_above_final_seqs(gid, &hard_removed_bounds)?;
        }
        self.deliver_ready(st, gid)?;
        st.save(gid)?;

        // Snapshot all in-memory state mutated inside the epoch-transition savepoint so rollback restores it cleanly.
        let me = st.me().to_vec();
        let (
            saved_rec,
            saved_evict,
            saved_unopened_meta,
            saved_epoch_quotas,
            saved_last_pull,
            saved_opened_mono,
            saved_intro_verify,
            saved_self_rotate,
            saved_leave_reject_streak,
            saved_leave_retry_after,
            saved_at_log_head,
            saved_next_heads_check_at,
            saved_initial_heads_retry_step,
            saved_catchup_fence_at,
        ) = {
            let g = st.group(gid)?;
            (
                g.rec.clone(),
                g.evict.clone(),
                g.unopened_meta.clone(),
                g.epoch_quotas.clone(),
                g.last_pull_started_mono.clone(),
                g.opened_mono.clone(),
                g.intro_verify_times.clone(),
                g.self_rotate,
                g.leave_reject_streak,
                g.leave_retry_after,
                g.at_log_head,
                g.next_heads_check_at,
                g.initial_heads_retry_step,
                g.catchup_fence_at,
            )
        };
        let mut added_log: Option<(Vec<u8>, Option<crate::logs::Log>)> = None;

        struct ApplyCommitted {
            applied: core::Applied,
            by: Member,
            evicted_lost: Vec<Seqs>,
            to_enqueue_admission: Option<(PendingAdmission, Admitted)>,
        }

        let savepoint_res = {
            let State { provider, groups, logs, .. } = st;
            let sp = provider.begin_savepoint()?;
            let body_res = (|| -> Result<ApplyCommitted> {
                let (inner, mut applied) = {
                    let g = groups.get_mut(gid).context("this session is not in that group")?;
                    let inner = g.mls.open_entry(provider, entry)?;
                    let applied = g.mls.apply(provider, entry)?;
                    (inner, applied)
                };
                if !applied.gone {
                    let _ = ensure_epoch_keys_in(provider, groups, gid)?;
                }

                let g = groups.get_mut(gid).context("this session is not in that group")?;
                let current = g.mls.epoch();

                // Drop remaining unopened rows of evicted epochs (`ep < current - 1`, or all on `gone`).
                let evicted_claims: Vec<_> = g
                    .unopened_meta
                    .iter()
                    .filter(|&(_, &(ep, _, _))| applied.gone || ep < current.saturating_sub(1))
                    .map(|(claim, _)| claim.clone())
                    .collect();
                for claim in evicted_claims {
                    provider.delete(&unopened_key(gid, &claim.0.0, claim.1, claim.2))?;
                    g.unopened_meta.remove(&claim);
                }

                g.evict.on_epoch_applied();
                g.self_rotate = false;
                g.leave_reject_streak = 0;
                g.leave_retry_after = 0;
                let new_carrier = g.mls.carrier().to_owned();
                if new_carrier != prev_carrier {
                    // Record carrier transitions strictly in the machine-local wall-clock domain (`crate::now()`),
                    // matching `ResolvedDirectory` timestamps (`Live` and raw disk cache `mtime`) regardless of
                    // `clock::READING` initialization, and only when the carrier actually changed so ordinary
                    // commits on `A` never disqualify a sibling's `< FRESH` cache of `B` (Neon M2 / Astra Med #4-5).
                    let ended_at = crate::now();
                    g.rec.prev_epoch_ended_at = ended_at;
                    g.rec.retired_carriers.remove(&new_carrier);
                    g.rec.retired_carriers.insert(prev_carrier, ended_at);
                    while g.rec.retired_carriers.len() > 32 {
                        if let Some(oldest) = g
                            .rec
                            .retired_carriers
                            .iter()
                            .min_by_key(|(_, ts)| **ts)
                            .map(|(url, _)| url.clone())
                        {
                            g.rec.retired_carriers.remove(&oldest);
                        } else {
                            break;
                        }
                    }
                }

                let by = Member::from(
                    g.mls
                        .members()
                        .iter()
                        .find(|m| m.index == applied.by)
                        .expect("a committer stays a member"),
                );
                g.note_seen(&me, &by.key.0, wall_now);

                if !applied.added.is_empty() || !applied.removed.is_empty() {
                    g.rec.stirred = true;
                }
                if applied.own {
                    g.rec.committed = current;
                    if applied.updated {
                        (g.rec.updated, g.rec.stirred) = (wall_now, false);
                    }
                }

                // Durable crash-safe `#17.` admission: persist Welcome & mark PendingAdmission committed atomically.
                let to_enqueue_admission = if applied.own
                    && let Some(core::Admission { welcome, memberships, added, carrier, sig }) = applied.admission.take()
                {
                    let admitted = Admitted {
                        commit: Bytes(inner),
                        welcome: Bytes(welcome),
                        memberships,
                        added,
                        carrier,
                        sig: Bytes(sig),
                    };
                    put(provider, &commit_key(gid, ending), &admitted)?;
                    g.rec.commits.push((ending, wall_now));
                    State::commit_admission_db(provider, g, gid, ending, Some(&admitted))?
                } else {
                    State::commit_admission_db(provider, g, gid, ending, None)?
                };

                if applied.own
                    && let Some(head) = ending_head
                {
                    g.rec.pending_epoch_moved = Some((ending, head));
                }

                // Ensure no undelivered held records above winning removal bounds survive `apply()` (Astra H2).
                if !hard_removed_bounds.is_empty() {
                    let _ = crate::held::purge_held_above_final_seqs_in(provider, g, gid, &hard_removed_bounds)?;
                }

                // Sync active memberships, end removed authors, drop their unopened rows, and detect eviction `Lost`.
                let evicted_lost =
                    sync_memberships_and_evict_lost_in(provider, g, gid, &applied, ending, wall_now)?;

                for member in &applied.removed {
                    unhear_in(g, &member.key);
                }
                g.rec.position = position;

                if !applied.gone {
                    added_log = Some(next_log_in(provider, groups, logs, gid, position, true)?);
                } else {
                    g.rec.removed_by = Some(by.clone());
                    put(provider, &rec_key(gid), &g.rec)?;
                }

                Ok(ApplyCommitted { applied, by, evicted_lost, to_enqueue_admission })
            })();
            resolve_savepoint(sp, "applying a commit", body_res)
        };

        let committed = match savepoint_res {
            Ok(committed) => committed,
            Err(err) => {
                if let Some((log_id, prev_log)) = added_log {
                    match prev_log {
                        Some(prev) => {
                            st.logs.insert(log_id, prev);
                        }
                        None => {
                            st.logs.remove(&log_id);
                        }
                    }
                }
                reload_or_abort(
                    "reloading group state after apply rollback",
                    (|| -> Result<()> {
                        let reloaded = core::Group::load(&st.provider, gid)?;
                        let g = st.group_mut(gid)?;
                        g.mls = reloaded;
                        g.rec = saved_rec;
                        g.evict = saved_evict;
                        g.unopened_meta = saved_unopened_meta;
                        g.epoch_quotas = saved_epoch_quotas;
                        g.last_pull_started_mono = saved_last_pull;
                        g.opened_mono = saved_opened_mono;
                        g.intro_verify_times = saved_intro_verify;
                        g.self_rotate = saved_self_rotate;
                        g.leave_reject_streak = saved_leave_reject_streak;
                        g.leave_retry_after = saved_leave_retry_after;
                        g.at_log_head = saved_at_log_head;
                        g.next_heads_check_at = saved_next_heads_check_at;
                        g.initial_heads_retry_step = saved_initial_heads_retry_step;
                        g.catchup_fence_at = saved_catchup_fence_at;
                        st.load_epoch_keys(gid)?;
                        Ok(())
                    })(),
                );
                return Err(err);
            }
        };

        // Deferred side effects emitted ONLY after the epoch-transition savepoint committed cleanly.
        // Push already-committed `Lost`, `Joined`, and `Left` events BEFORE fallible post-savepoint steps so a
        // post-savepoint error never loses already-committed membership events (Opus L-N2).
        st.scrub = true;
        if !committed.evicted_lost.is_empty() {
            let messages: Vec<LostOf> = committed
                .evicted_lost
                .into_iter()
                .map(|lost| LostOf {
                    from: st.member_by_key(gid, &lost.key.0),
                    joined: lost.joined,
                    seqs: lost.seqs,
                    ids: Vec::new(),
                })
                .collect();
            let member = st.member_by_key(gid, &me);
            st.events.push(Event::Lost(Lost { group: Bytes(gid.to_vec()), member, messages }));
        }

        let core::Applied { added, removed, gone, own, .. } = committed.applied;
        if gone {
            // Astra R5 Med #7 / Neon R6 L1: `g.rec.removed_by` is already persisted inside the apply savepoint, and
            // propagating any transient `deliver_ready_unconditional` failure BEFORE `gone()` / `forget()` runs
            // ensures ready held messages are never destroyed and both `poll_group` and post-restart `Work::Gone`
            // preserve `Event::Removed { by }` on retry.
            self.deliver_ready_unconditional(st, gid)?;
            self.gone(st, gid, Some(committed.by));
            return Ok(false);
        }

        let group = Bytes(gid.to_vec());
        for member in &added {
            st.events.push(Event::Joined {
                group: group.clone(),
                member: Member::from(member),
                by: committed.by.clone(),
            });
        }
        for member in &removed {
            st.events.push(Event::Left {
                group: group.clone(),
                member: Member::from(member),
                by: committed.by.clone(),
            });
        }
        if !removed.is_empty() || carrier_changed {
            for (child, other) in &st.groups {
                if other.mls.settings().subgroup.as_ref().is_some_and(|s| s.parent.0 == gid) {
                    self.work.send(Work::Duties(child.clone())).ok();
                }
            }
        }
        st.carrier_out.push(CarrierOp::NotifyOutboxWorkers(gid.to_vec()));

        let has_pending_admission = committed.to_enqueue_admission.is_some();
        if let Err(err) = st.finish_admission_after_apply(gid, ending, committed.to_enqueue_admission) {
            tracing::warn!("enqueueing committed admission after apply failed: {err:#}");
            if has_pending_admission {
                st.admitting_retry
                    .entry((gid.to_vec(), ending))
                    .or_default()
                    .finish(false, mono_now, &OUTBOX_RETRY_BACKOFF_MS);
            }
        }
        if own && st.groups.get(gid).is_some_and(|g| g.rec.pending_epoch_moved.is_some())
            && let Err(err) = st.enqueue_pending_epoch_moved(gid)
        {
            tracing::warn!("enqueueing pending EpochMoved after apply failed: {err:#}");
            if let Some(g) = st.groups.get_mut(gid) {
                g.epoch_moved.finish(false, mono_now, &OUTBOX_RETRY_BACKOFF_MS);
            }
        }
        if let Err(err) = self.deliver_ready(st, gid) {
            tracing::warn!("delivering ready messages after apply failed: {err:#}");
        }
        match st.evict_stale_outbox(gid) {
            Ok(true) => {
                self.work.send(Work::Duties(gid.to_vec())).ok();
            }
            Ok(false) => {}
            Err(err) => {
                tracing::warn!("evicting stale outbox after apply failed: {err:#}");
            }
        }
        Ok(true)
    }

    #[cfg(test)]
    fn sync_memberships_and_evict_lost(
        &self,
        st: &mut State,
        gid: &[u8],
        applied: &core::Applied,
        ending: u64,
    ) -> Result<()> {
        let wall_now = crate::now();
        let me = st.me().to_vec();
        let evicted_lost = {
            let State { provider, groups, .. } = st;
            let g = groups.get_mut(gid).context("this session is not in that group")?;
            sync_memberships_and_evict_lost_in(provider, g, gid, applied, ending, wall_now)?
        };
        if !evicted_lost.is_empty() {
            let messages: Vec<LostOf> = evicted_lost
                .into_iter()
                .map(|lost| LostOf {
                    from: st.member_by_key(gid, &lost.key.0),
                    joined: lost.joined,
                    seqs: lost.seqs,
                    ids: Vec::new(),
                })
                .collect();
            let member = st.member_by_key(gid, &me);
            st.events.push(Event::Lost(Lost { group: Bytes(gid.to_vec()), member, messages }));
        }
        Ok(())
    }
}

/// Disjoint-borrow implementation of membership sync, ended-author unopened cleanup, and deterministic eviction `Lost`
/// detection on `e_evicted = ending.checked_sub(1)` (runs inside `apply()`'s savepoint).
fn sync_memberships_and_evict_lost_in(
    provider: &lmk_core::provider::SqliteProvider,
    g: &mut crate::G,
    gid: &[u8],
    applied: &core::Applied,
    ending: u64,
    now: u64,
) -> Result<Vec<Seqs>> {
    let active_memberships = &applied.memberships;
    let own = g.rec.since;
    for m in active_memberships {
        if g.author(&m.key.0, m.joined).is_none() {
            g.rec.authors.push(Author::new(m.key.clone(), m.joined, 0, m.joined >= own));
        }
    }
    for author in g
        .rec
        .authors
        .iter_mut()
        .filter(|a| !a.ended && !active_memberships.iter().any(|m| m.key == a.key && m.joined == a.joined))
    {
        author.ended = true;
        author.ended_at = now;
        author.overflow_retry_cursor.clear();
    }
    g.rec.leaves.retain(|(key, joined, _, _)| {
        active_memberships.iter().any(|m| m.key == *key && m.joined == *joined)
    });
    let ended_claims: Vec<(Bytes, u64, u64)> = g
        .unopened_meta
        .keys()
        .filter(|(k, j, _)| g.author(&k.0, *j).is_none_or(|a| a.ended))
        .cloned()
        .collect();
    for claim in ended_claims {
        provider.delete(&unopened_key(gid, &claim.0.0, claim.1, claim.2))?;
        g.unopened_meta.remove(&claim);
    }

    if applied.gone {
        // Local session itself was removed: all epochs `<= ending` are permanently evicted for us. Finalize every
        // author's missing gaps up to their highest opened message in `<= ending` into `author.lost` and advance
        // `g.rec.evicted_epoch = Some(ending)` so `deliver_ready_unconditional()` delivers every recovered held
        // message (e.g. an out-of-window suffix after a carrier gap) with accurate `Message.missing` before `forget()`.
        g.rec.evicted_epoch = Some(g.rec.evicted_epoch.map_or(ending, |prev| prev.max(ending)));
        for author in &mut g.rec.authors {
            let mut newly_lost = Ranges::default();
            let prefix_anchors: Vec<(u64, u64)> = author
                .epoch_bases
                .iter()
                .filter(|&(_, &(_, prior_ep))| prior_ep <= ending)
                .map(|(_, &(base_seq, prior_ep))| (base_seq, prior_ep))
                .collect();
            for (base_seq, prior_ep) in prefix_anchors {
                if !author.baseline_exact {
                    if prior_ep >= own && base_seq > 0 {
                        author.baseline = author.baseline.max(base_seq - 1);
                        author.baseline_exact = true;
                    } else {
                        author.baseline = author.baseline.max(base_seq);
                        author.baseline_exact = true;
                    }
                }
                if author.baseline_exact && base_seq > author.baseline {
                    let missing_prefix = Ranges::range(author.baseline + 1, base_seq)
                        .difference(&author.held)
                        .difference(&author.lost);
                    newly_lost = newly_lost.union(&missing_prefix);
                }
            }
            for (&ep, &(base_seq, _)) in author.epoch_bases.iter().filter(|&(&ep, _)| ep <= ending) {
                let max_opened_es = author
                    .epoch_opened
                    .get(&ep)
                    .and_then(|r| r.ranges().last())
                    .map_or(0, |&(_, last)| last);
                if max_opened_es == 0 {
                    continue;
                }
                let max_seq_in_ep = base_seq.saturating_add(max_opened_es);
                let floor = if author.baseline_exact {
                    base_seq.max(author.baseline)
                } else {
                    base_seq
                };
                if floor < max_seq_in_ep {
                    let holes = Ranges::range(floor + 1, max_seq_in_ep)
                        .difference(&author.held)
                        .difference(&author.lost);
                    newly_lost = newly_lost.union(&holes);
                }
            }
            if !newly_lost.is_empty() {
                if author.ended {
                    author.given_up = author.given_up.union(&newly_lost);
                } else {
                    author.lost = author.lost.union(&newly_lost);
                }
            }
            author.epoch_bases.clear();
            author.epoch_opened.clear();
            author.epoch_skipped.clear();
            author.overflow_retry_cursor.clear();
        }
        return Ok(Vec::new());
    }

    let e_evicted = ending.checked_sub(1);
    let mut evicted_lost: Vec<Seqs> = Vec::new();
    if let Some(ev) = e_evicted {
        g.rec.evicted_epoch = Some(g.rec.evicted_epoch.map_or(ev, |prev| prev.max(ev)));
    }

    for author in &mut g.rec.authors {
        // For ended authors, `ending` itself is permanently closed (no future opens are accepted for `author.ended`),
        // so finalize holes through `ending` into `author.given_up` right away instead of leaving an ended author's
        // already-opened `ending`-epoch suffix blocked behind missing gaps.
        let Some(sweep_through) = (if author.ended { Some(ending) } else { e_evicted }) else {
            continue;
        };
        let mut newly_lost = Ranges::default();

        // 1. Cross-epoch prefix loss & joiner baseline finalization for every `epoch_bases` entry with
        //    `prior_ep <= sweep_through` in ascending `e_prime` order.
        let prefix_anchors: Vec<(u64, u64)> = author
            .epoch_bases
            .iter()
            .filter(|&(_, &(_, prior_ep))| prior_ep <= sweep_through)
            .map(|(_, &(base_seq, prior_ep))| (base_seq, prior_ep))
            .collect();
        for (base_seq, prior_ep) in prefix_anchors {
            if !author.baseline_exact {
                if prior_ep >= own && base_seq > 0 {
                    author.baseline = author.baseline.max(base_seq - 1);
                    author.baseline_exact = true;
                } else {
                    author.baseline = author.baseline.max(base_seq);
                    author.baseline_exact = true;
                }
            }
            if author.baseline_exact && base_seq > author.baseline {
                let missing_prefix = Ranges::range(author.baseline + 1, base_seq)
                    .difference(&author.held)
                    .difference(&author.lost);
                newly_lost = newly_lost.union(&missing_prefix);
            }
        }

        // 2. Intra-epoch sweep for all `ep <= sweep_through` before pruning `epoch_bases[ep]`.
        for (&ep, &(base_seq, _)) in author.epoch_bases.iter().filter(|&(&ep, _)| ep <= sweep_through) {
            let max_opened_es = author
                .epoch_opened
                .get(&ep)
                .and_then(|r| r.ranges().last())
                .map_or(0, |&(_, last)| last);
            if max_opened_es == 0 {
                continue;
            }
            let max_seq_in_ep = base_seq.saturating_add(max_opened_es);
            let floor = if author.baseline_exact {
                base_seq.max(author.baseline)
            } else {
                base_seq
            };
            if floor < max_seq_in_ep {
                let holes = Ranges::range(floor + 1, max_seq_in_ep)
                    .difference(&author.held)
                    .difference(&author.lost);
                newly_lost = newly_lost.union(&holes);
            }
        }

        // 3. Prune evicted epoch maps.
        author.epoch_bases.retain(|&ep, _| ep > sweep_through);
        author.epoch_opened.retain(|&ep, _| ep > sweep_through);
        author.epoch_skipped.retain(|&ep, _| ep > sweep_through);
        author.overflow_retry_cursor.retain(|&ep, _| ep > sweep_through);

        if !newly_lost.is_empty() {
            if author.ended {
                // Ended memberships never emit `Event::Lost` / `Control::Lost`, but MUST still resolve evicted
                // missing holes into `author.given_up` BEFORE pruning `epoch_bases` so already-opened allowed
                // records remain deliverable (including before `forget()` on terminal catch-up, Astra R6 M2).
                author.given_up = author.given_up.union(&newly_lost);
            } else {
                author.lost = author.lost.union(&newly_lost);
                if let Some(s) = author.seqs(&newly_lost) {
                    evicted_lost.push(s);
                }
            }
        }
    }

    for item in &evicted_lost {
        if let Some(existing) = g
            .rec
            .lost
            .iter_mut()
            .find(|l| l.key == item.key && l.joined == item.joined)
        {
            existing.seqs = existing.seqs.union(&item.seqs);
        } else {
            g.rec.lost.push(item.clone());
        }
    }
    Ok(evicted_lost)
}
